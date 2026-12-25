"""Causal anomaly detector and causal chain reconstructor for aligned timelines."""

from __future__ import annotations

import itertools
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .schema import format_utc_timestamp
from .timeline import DIRECT_STATES, AlignedSeries, AlignedTimeline


@dataclass(frozen=True)
class Anomaly:
    anomaly_id: str
    code: str
    severity: str  # critical | high | warning | info
    target: str
    ts_utc: str | None
    offset_s: int | None
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class UpsLagMetrics:
    ups_id: str
    telemetry_available: bool
    realpower_source: str | None
    r_zero: float | None
    best_lag_s: int | None
    best_r: float | None
    baseline_watts: float | None
    peak_delta_at_burst_w: float | None
    peak_voltage_sag_v: float | None
    first_post_burst_spike_lag_s: int | None
    first_post_burst_spike_w: float | None
    max_post_burst_delta_w: float | None
    max_post_burst_lag_s: int | None
    peer_lag_diff_s: int | None
    lag_detected: bool


@dataclass(frozen=True)
class CausalStage:
    stage_num: int
    phase: str  # PRECONDITION | TRIGGER | ESCALATION | TELEMETRY_BLINDSPOT | CONTAINMENT
    severity: str
    ts_utc: str
    offset_s: int
    title: str
    summary: str
    evidence_bullets: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisReport:
    timeline: AlignedTimeline
    anomalies: tuple[Anomaly, ...]
    ups_lag_metrics: dict[str, UpsLagMetrics]
    causal_chain: tuple[CausalStage, ...]
    summary_metrics: dict[str, Any]

    def anomalies_by_code(self, code: str) -> list[Anomaly]:
        return [a for a in self.anomalies if a.code == code]


def _extract_valid_float(
    value: Any,
    *,
    allow_zero: bool = True,
    allow_negative: bool = False,
) -> float | None:
    """Return finite float if ``value`` is a real number (reject bool/None/NaN/Inf), else None."""
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except OverflowError:
        return None
    if not math.isfinite(fval):
        return None
    if not allow_negative and fval < 0.0:
        return None
    if not allow_zero and fval <= 0.0:
        return None
    return fval


def _extract_kill_latency(metrics: Mapping[str, Any]) -> float | None:
    """Extract a strictly validated non-negative finite kill latency from ``ev.metrics``."""
    if "kill_internal_s" in metrics and metrics["kill_internal_s"] is not None:
        return _extract_valid_float(
            metrics["kill_internal_s"], allow_zero=True, allow_negative=False
        )
    if "kill_latency_s" in metrics and metrics["kill_latency_s"] is not None:
        return _extract_valid_float(
            metrics["kill_latency_s"], allow_zero=True, allow_negative=False
        )
    return None


def _pearson_corr(xs: list[float], ys: list[float]) -> float | None:
    n = len(xs)
    if n < 5:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((a - mx) * (b - my) for a, b in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((a - mx) ** 2 for a in xs))
    dy = math.sqrt(sum((b - my) ** 2 for b in ys))
    if dx <= 1e-9 or dy <= 1e-9:
        return None
    return num / (dx * dy)


def _baseline_value(series: AlignedSeries, ref_idx: int) -> float | None:
    """Return baseline value anchored at the pre-onset direct sample at or before ``ref_idx``."""
    # Prefer exact/nearest direct observation at or immediately preceding ref_idx.
    for idx in range(min(ref_idx, len(series.points) - 1), -1, -1):
        pt = series.points[idx]
        if pt.value is not None and pt.state in DIRECT_STATES:
            return pt.value
    # Fallback to earliest valid pre-peak sample.
    pre_vals = [
        p.value
        for p in series.points[: max(1, ref_idx + 1)]
        if p.value is not None and p.state not in {"missing", "quarantined"}
    ]
    if pre_vals:
        return pre_vals[0]
    all_vals = [
        p.value
        for p in series.points
        if p.value is not None and p.state not in {"missing", "quarantined"}
    ]
    return all_vals[0] if all_vals else None


def _find_burst_onset_idx(series: AlignedSeries, peak_idx: int) -> int:
    """Find the last direct pre-burst sample index before RAPL power rises >= 20% of its burst."""
    valid_pre = [
        (i, p.value)
        for i, p in enumerate(series.points[: peak_idx + 1])
        if p.value is not None and p.state in DIRECT_STATES
    ]
    if len(valid_pre) < 2:
        return max(0, peak_idx - 1)
    peak_val = series.points[peak_idx].value
    if peak_val is None:
        return valid_pre[0][0]
    min_pre = min(v for _, v in valid_pre)
    threshold = min_pre + 0.20 * (peak_val - min_pre)
    # Walk backward from peak to locate the last sample still below ramp onset threshold.
    onset = valid_pre[0][0]
    for i, v in valid_pre:
        if v <= threshold:
            onset = i
        else:
            break
    return onset


def _detect_pwm_fan_locks(tl: AlignedTimeline) -> list[Anomaly]:
    th = tl.bundle.thresholds
    anomalies: list[Anomaly] = []

    for host, ht in sorted(tl.qbm_hosts.items()):
        pwm_en_vals = [
            round(p.value)
            for p in ht.pwm1_enable.points
            if p.value is not None and p.state in DIRECT_STATES
        ]
        if not pwm_en_vals or 1 not in pwm_en_vals:
            continue

        pwm_vals = [
            round(p.value)
            for p in ht.pwm1.points
            if p.value is not None and p.state in DIRECT_STATES
        ]
        rpm_direct = [
            p.value
            for p in ht.fan_rpm.points
            if p.value is not None and p.state in DIRECT_STATES
        ]
        if len(rpm_direct) < 2 or ht.peak_temp_c is None or ht.baseline_temp_c is None:
            continue

        temp_rise = ht.peak_temp_c - ht.baseline_temp_c
        if temp_rise < th.pwm_lock_temp_rise_c:
            continue

        rpm_min = min(rpm_direct)
        rpm_max = max(rpm_direct)
        rpm_mean = sum(rpm_direct) / len(rpm_direct)
        rpm_delta = rpm_max - rpm_min
        rpm_rel_rise = rpm_delta / max(rpm_min, 1.0)

        is_flat_rpm = (
            rpm_delta <= th.pwm_lock_max_rpm_delta or rpm_rel_rise <= th.pwm_lock_max_rpm_rel_rise
        )
        if not is_flat_rpm:
            continue

        # Negative-control guard: intentional 100% full-speed override (e.g. FanCtrlOvrd=Enabled,
        # pwm1=255, ~5600 RPM) that keeps temperatures safely below the thermal breach ceiling.
        pwm_max = max(pwm_vals) if pwm_vals else None
        if (
            pwm_max is not None
            and pwm_max >= th.full_speed_pwm_min
            and rpm_mean >= th.full_speed_rpm_min
            and ht.peak_temp_c < th.temp_breach_c
        ):
            continue

        severity = "critical" if ht.peak_temp_c >= th.temp_breach_c else "high"
        peak_idx = (
            tl.nearest_index(
                next(
                    (
                        s.epoch
                        for s in tl.bundle.qbm_thermal
                        if s.host == host and s.ts == ht.peak_temp_ts
                    ),
                    tl.grid_epochs[0],
                )
            )
            if ht.peak_temp_ts
            else 0
        )
        anomalies.append(
            Anomaly(
                anomaly_id=f"pwm_lock:{host}",
                code="MANUAL_PWM_FAN_LOCK",
                severity=severity,
                target=host,
                ts_utc=ht.peak_temp_ts,
                offset_s=tl.grid_offsets_s[peak_idx] if tl.grid_offsets_s else None,
                title=f"Manual PWM fan lock on {host} ({round(rpm_mean):.0f} RPM flat during +{temp_rise:.1f}°C ramp)",
                detail=(
                    f"{host} held pwm1_enable=1"
                    + (f", pwm1={pwm_max}" if pwm_max is not None else "")
                    + f" with fan RPM flat at {rpm_min:.0f}-{rpm_max:.0f} RPM "
                    f"(delta {rpm_delta:.1f} RPM) while CPU temp climbed "
                    f"{ht.baseline_temp_c:.1f}°C -> {ht.peak_temp_c:.1f}°C "
                    f"(+{temp_rise:.1f}°C)."
                ),
                evidence={
                    "host": host,
                    "pwm1_enable": 1,
                    "pwm1": pwm_max,
                    "rpm_min": round(rpm_min, 1),
                    "rpm_max": round(rpm_max, 1),
                    "rpm_mean": round(rpm_mean, 1),
                    "rpm_delta": round(rpm_delta, 1),
                    "temp_baseline_c": round(ht.baseline_temp_c, 2),
                    "temp_peak_c": round(ht.peak_temp_c, 2),
                    "temp_rise_c": round(temp_rise, 2),
                    "max_dt_dt_c_per_s": ht.max_dt_dt_c_per_s,
                    "throttles_delta": ht.throttles_delta_total,
                },
            )
        )
    return anomalies


def _host_or_fleet_ramp(tl: AlignedTimeline, host: str) -> tuple[float, float]:
    """Return (ref_temp_rise_c, ref_power_rise_w) for a host or the fleet fallback."""
    ref_temp_rise = 0.0
    if host in tl.qbm_hosts:
        ht = tl.qbm_hosts[host]
        if ht.peak_temp_c is not None and ht.baseline_temp_c is not None:
            ref_temp_rise = ht.peak_temp_c - ht.baseline_temp_c
    elif tl.fleet_max_temp_c.min_value is not None and tl.fleet_max_temp_c.max_value is not None:
        ref_temp_rise = tl.fleet_max_temp_c.max_value - tl.fleet_max_temp_c.min_value

    ref_power_rise = 0.0
    if host in tl.rapl_per_host_psys_w:
        ps = tl.rapl_per_host_psys_w[host]
        if ps.min_value is not None and ps.max_value is not None:
            ref_power_rise = ps.max_value - ps.min_value
    elif host in tl.rapl_per_host_pkg_w:
        pk = tl.rapl_per_host_pkg_w[host]
        if pk.min_value is not None and pk.max_value is not None:
            ref_power_rise = pk.max_value - pk.min_value
    elif tl.rapl_fleet_psys_w.min_value is not None and tl.rapl_fleet_psys_w.max_value is not None:
        ref_power_rise = tl.rapl_fleet_psys_w.max_value - tl.rapl_fleet_psys_w.min_value

    return ref_temp_rise, ref_power_rise


def _detect_frozen_sensors(tl: AlignedTimeline) -> list[Anomaly]:
    th = tl.bundle.thresholds
    anomalies: list[Anomaly] = []

    # 1. Check auxiliary sensors (e.g. perf_sentinel stuck temp, faulty esxi01 -3.0C inlet).
    for sid, meta in sorted(tl.aux_sensor_meta.items()):
        raw_vals: list[float] = meta["raw_values"]
        qualities: list[str] = meta["qualities"]
        host: str = meta["host"]
        metric: str = meta["metric"]
        unit: str = meta["unit"]
        is_quarantined = "quarantined" in qualities

        if not raw_vals:
            continue
        vmin, vmax = min(raw_vals), max(raw_vals)
        variance = vmax - vmin
        ref_temp_rise, ref_power_rise = _host_or_fleet_ramp(tl, host)
        active_ramp = (
            ref_temp_rise >= th.frozen_sensor_min_ref_temp_rise_c
            or ref_power_rise >= th.frozen_sensor_min_ref_power_rise_w
        )

        # Case A: Quarantined / physically impossible constant thermal reading (e.g. -3.0C indoor inlet).
        is_impossible_temp = (
            ("temp" in metric.lower() or "inlet" in metric.lower() or unit in {"°C", "C"})
            and vmax <= 0.0
        )
        if (is_quarantined or is_impossible_temp) and variance <= 1e-6:
            anomalies.append(
                Anomaly(
                    anomaly_id=f"frozen_sensor:{sid}",
                    code="FROZEN_TELEMETRY_SENSOR",
                    severity="warning" if is_quarantined else "high",
                    target=f"{host}:{sid}",
                    ts_utc=tl.bundle.window.start_utc,
                    offset_s=0,
                    title=f"Faulty/frozen sensor {sid} on {host} stuck at {vmin:.1f}{unit}",
                    detail=(
                        f"Sensor {sid} ({metric}) reported constant {vmin:.1f}{unit} across "
                        f"{len(raw_vals)} sample(s) (variance=0.0; quarantined={is_quarantined})."
                    ),
                    evidence={
                        "sensor_id": sid,
                        "host": host,
                        "metric": metric,
                        "constant_value": round(vmin, 4),
                        "sample_count": len(raw_vals),
                        "variance": 0.0,
                        "quarantined": is_quarantined,
                        "reason": "quarantined_or_out_of_range",
                    },
                )
            )
            continue

        # Case B: Zero variance during an active ramp on the same host (or fleet).
        if len(raw_vals) >= th.frozen_sensor_min_samples and variance <= 1e-6 and active_ramp:
            anomalies.append(
                Anomaly(
                    anomaly_id=f"frozen_sensor:{sid}",
                    code="FROZEN_TELEMETRY_SENSOR",
                    severity="high",
                    target=f"{host}:{sid}",
                    ts_utc=tl.bundle.window.start_utc,
                    offset_s=0,
                    title=f"Frozen sensor {sid} on {host} (flat {vmin:.1f}{unit} during active ramp)",
                    detail=(
                        f"Sensor {sid} ({metric}) showed zero variance (constant {vmin:.1f}{unit} "
                        f"over {len(raw_vals)} samples) while {host} experienced "
                        f"+{ref_temp_rise:.1f}°C thermal ramp / +{ref_power_rise:.1f}W power ramp."
                    ),
                    evidence={
                        "sensor_id": sid,
                        "host": host,
                        "metric": metric,
                        "constant_value": round(vmin, 4),
                        "sample_count": len(raw_vals),
                        "variance": 0.0,
                        "ref_temp_rise_c": round(ref_temp_rise, 2),
                        "ref_power_rise_w": round(ref_power_rise, 2),
                        "reason": "zero_variance_during_active_ramp",
                    },
                )
            )

    # 2. Check primary QBM CPU thermal sensors for zero variance during an active host RAPL ramp.
    for host, ht in sorted(tl.qbm_hosts.items()):
        direct_temps = [
            p.value
            for p in ht.temp_c.points
            if p.value is not None and p.state in DIRECT_STATES
        ]
        if len(direct_temps) < th.frozen_sensor_min_samples:
            continue
        vmin, vmax = min(direct_temps), max(direct_temps)
        if (vmax - vmin) > 1e-6:
            continue
        # Only flag primary temp as frozen if that specific host saw a major RAPL power ramp.
        host_power_rise = 0.0
        if host in tl.rapl_per_host_psys_w:
            ps = tl.rapl_per_host_psys_w[host]
            if ps.min_value is not None and ps.max_value is not None:
                host_power_rise = ps.max_value - ps.min_value
        elif host in tl.rapl_per_host_pkg_w:
            pk = tl.rapl_per_host_pkg_w[host]
            if pk.min_value is not None and pk.max_value is not None:
                host_power_rise = pk.max_value - pk.min_value
        if host_power_rise >= th.frozen_sensor_min_ref_power_rise_w:
            anomalies.append(
                Anomaly(
                    anomaly_id=f"frozen_primary_temp:{host}",
                    code="FROZEN_TELEMETRY_SENSOR",
                    severity="critical",
                    target=f"{host}:primary_temp_c",
                    ts_utc=tl.bundle.window.start_utc,
                    offset_s=0,
                    title=f"Frozen primary thermal sensor on {host} (flat {vmin:.1f}°C during +{host_power_rise:.1f}W ramp)",
                    detail=(
                        f"Primary CPU thermal sensor on {host} remained constant at {vmin:.1f}°C "
                        f"across {len(direct_temps)} measured samples while host RAPL power ramped "
                        f"by +{host_power_rise:.1f}W."
                    ),
                    evidence={
                        "sensor_id": f"{host}:primary_temp_c",
                        "host": host,
                        "metric": "temp_c",
                        "constant_value": round(vmin, 4),
                        "sample_count": len(direct_temps),
                        "variance": 0.0,
                        "ref_power_rise_w": round(host_power_rise, 2),
                        "reason": "primary_temp_flatline_under_power_ramp",
                    },
                )
            )

    return anomalies


def _detect_ups_lag_and_gaps(
    tl: AlignedTimeline,
) -> tuple[dict[str, UpsLagMetrics], list[Anomaly]]:
    th = tl.bundle.thresholds
    step_s = tl.bundle.window.step_s
    anomalies: list[Anomaly] = []
    lag_map: dict[str, UpsLagMetrics] = {}

    # Choose fast reference load series (prefer RAPL PSYS, fallback to RAPL package).
    ref_series = (
        tl.rapl_fleet_psys_w if tl.rapl_fleet_psys_w.direct_count >= 3 else tl.rapl_fleet_pkg_w
    )
    ref_vals = [
        p.value if p.state not in {"missing", "quarantined"} else None for p in ref_series.points
    ]
    valid_ref = [(i, v) for i, v in enumerate(ref_vals) if v is not None]
    if valid_ref:
        ref_peak_idx, ref_peak_w = max(valid_ref, key=lambda iv: iv[1])
        ref_onset_idx = _find_burst_onset_idx(ref_series, ref_peak_idx)
        ref_base_w = _baseline_value(ref_series, ref_onset_idx) or ref_peak_w
        ref_burst_w = ref_peak_w - ref_base_w
    else:
        ref_peak_idx, ref_onset_idx, ref_peak_w, ref_base_w, ref_burst_w = 0, 0, 0.0, 0.0, 0.0

    max_lag_steps = max(1, th.ups_lag_max_search_s // step_s)
    min_lag_steps = -min(12 // step_s, max(1, len(ref_vals) // 10))

    raw_metrics: dict[str, dict[str, Any]] = {}

    for uid, ut in sorted(tl.ups_tracks.items()):
        # Check for single-sample or transient OB DISCHRG blips.
        blip_ts: list[str] = []
        for s in ut.raw_samples:
            if s.status and ("OB" in s.status.upper() or "DISCHRG" in s.status.upper()):
                blip_ts.append(s.ts)
        if blip_ts:
            first_blip_ep = next(
                (s.epoch for s in ut.raw_samples if s.ts == blip_ts[0]), tl.grid_epochs[0]
            )
            blip_idx = tl.nearest_index(first_blip_ep)
            anomalies.append(
                Anomaly(
                    anomaly_id=f"ups_blip:{uid}",
                    code="UPS_TRANSIENT_DISCHARGE_BLIP",
                    severity="warning",
                    target=uid,
                    ts_utc=blip_ts[0],
                    offset_s=tl.grid_offsets_s[blip_idx] if tl.grid_offsets_s else None,
                    title=f"{uid} logged {len(blip_ts)} transient on-battery discharge blip(s)",
                    detail=(
                        f"UPS {uid} reported OB/DISCHRG status at {', '.join(blip_ts)}."
                    ),
                    evidence={"ups_id": uid, "blip_count": len(blip_ts), "timestamps_utc": blip_ts},
                )
            )

        if ut.realpower_watts.direct_count < 3:
            raw_metrics[uid] = {
                "available": False,
                "realpower_source": ut.realpower_source,
            }
            anomalies.append(
                Anomaly(
                    anomaly_id=f"ups_gap:{uid}",
                    code="UPS_TELEMETRY_GAP",
                    severity="warning",
                    target=uid,
                    ts_utc=tl.bundle.window.start_utc,
                    offset_s=0,
                    title=f"{uid} lacks real-power telemetry (missing/uninstrumented)",
                    detail=(
                        f"UPS {uid} has {ut.realpower_watts.direct_count} valid real-power samples "
                        f"across the window"
                        + (" and quarantined firmware runtime sentinel." if ut.runtime_quarantined else ".")
                    ),
                    evidence={
                        "ups_id": uid,
                        "direct_samples": ut.realpower_watts.direct_count,
                        "missing_steps": ut.realpower_watts.missing_count,
                        "runtime_quarantined": ut.runtime_quarantined,
                    },
                )
            )
            continue

        ups_vals = [
            p.value if p.state not in {"missing", "quarantined"} else None
            for p in ut.realpower_watts.points
        ]
        ups_base = _baseline_value(ut.realpower_watts, ref_onset_idx)
        ups_at_peak = ups_vals[ref_peak_idx] if ref_peak_idx < len(ups_vals) else None
        peak_delta_w = (
            round(ups_at_peak - ups_base, 2)
            if ups_at_peak is not None and ups_base is not None
            else None
        )

        # Voltage sag at RAPL peak proves electrical surge arrived at AC input.
        vin_base = _baseline_value(ut.input_voltage, ref_onset_idx)
        vin_at_peak = (
            ut.input_voltage.points[ref_peak_idx].value
            if ref_peak_idx < len(ut.input_voltage.points)
            and ut.input_voltage.points[ref_peak_idx].state not in {"missing", "quarantined"}
            else None
        )
        peak_vin_sag = (
            round(vin_at_peak - vin_base, 2)
            if vin_at_peak is not None and vin_base is not None
            else None
        )

        # Delayed post-burst spike (>= +15W above baseline) when UPS did NOT rise at burst peak.
        first_spike_lag: int | None = None
        first_spike_w: float | None = None
        max_post_delta: float | None = None
        max_post_lag: int | None = None
        already_elevated_at_peak = peak_delta_w is not None and peak_delta_w >= 15.0
        if ups_base is not None and valid_ref:
            for idx in range(ref_peak_idx, len(ups_vals)):
                val = ups_vals[idx]
                pt_state = ut.realpower_watts.points[idx].state
                if val is None or pt_state not in DIRECT_STATES:
                    continue
                delta = val - ups_base
                lag_s = (idx - ref_peak_idx) * step_s
                if (
                    not already_elevated_at_peak
                    and lag_s > 0
                    and delta >= 15.0
                    and first_spike_lag is None
                ):
                    first_spike_lag = lag_s
                    first_spike_w = round(delta, 2)
                if max_post_delta is None or delta > max_post_delta:
                    max_post_delta = round(delta, 2)
                    max_post_lag = lag_s

        # Cross-correlation r(lag) for lag >= 0 (UPS responds AFTER RAPL by lag_s).
        corrs: dict[int, float] = {}
        n = len(ref_vals)
        for lag_steps in range(min_lag_steps, max_lag_steps + 1):
            xs: list[float] = []
            ys: list[float] = []
            for i in range(n):
                j = i + lag_steps
                if 0 <= j < n:
                    rv = ref_vals[i]
                    uv = ups_vals[j]
                    if rv is not None and uv is not None:
                        xs.append(rv)
                        ys.append(uv)
            r = _pearson_corr(xs, ys)
            if r is not None:
                corrs[lag_steps * step_s] = r

        r_zero = round(corrs[0], 4) if 0 in corrs else None
        pos_corrs = [(lag_s, r) for lag_s, r in corrs.items() if lag_s >= 0]
        if pos_corrs:
            best_lag_s, best_r_raw = max(pos_corrs, key=lambda kv: kv[1])
            best_r = round(best_r_raw, 4)
        else:
            best_lag_s, best_r = None, None

        lag_detected = False
        if ref_burst_w >= th.ups_min_rapl_burst_w and (
            (
                best_lag_s is not None
                and best_r is not None
                and r_zero is not None
                and best_lag_s >= th.ups_lag_threshold_s
                and best_r >= 0.35
                and (best_r - r_zero) >= 0.15
            )
            or (
                r_zero is not None
                and r_zero <= 0.10
                and peak_delta_w is not None
                and peak_delta_w <= 2.0
                and max_post_delta is not None
                and max_post_delta >= 15.0
                and max_post_lag is not None
                and max_post_lag >= th.ups_lag_threshold_s
            )
        ):
            lag_detected = True

        raw_metrics[uid] = {
            "available": True,
            "realpower_source": ut.realpower_source,
            "r_zero": r_zero,
            "best_lag_s": best_lag_s,
            "best_r": best_r,
            "baseline_watts": round(ups_base, 2) if ups_base is not None else None,
            "peak_delta_at_burst_w": peak_delta_w,
            "peak_voltage_sag_v": peak_vin_sag,
            "first_post_burst_spike_lag_s": first_spike_lag,
            "first_post_burst_spike_w": first_spike_w,
            "max_post_burst_delta_w": max_post_delta,
            "max_post_burst_lag_s": max_post_lag,
            "lag_detected": lag_detected,
        }

    # Compute peer lag difference against the fastest-responding UPS in the bundle.
    valid_lags = [
        m["best_lag_s"]
        for m in raw_metrics.values()
        if m.get("available") and m.get("best_lag_s") is not None
    ]
    fastest_lag = min(valid_lags) if valid_lags else None

    for uid, m in sorted(raw_metrics.items()):
        if not m.get("available"):
            lag_map[uid] = UpsLagMetrics(
                ups_id=uid,
                telemetry_available=False,
                realpower_source=m.get("realpower_source"),
                r_zero=None,
                best_lag_s=None,
                best_r=None,
                baseline_watts=None,
                peak_delta_at_burst_w=None,
                peak_voltage_sag_v=None,
                first_post_burst_spike_lag_s=None,
                first_post_burst_spike_w=None,
                max_post_burst_delta_w=None,
                max_post_burst_lag_s=None,
                peer_lag_diff_s=None,
                lag_detected=False,
            )
            continue

        best_lag = m["best_lag_s"]
        peer_diff = (
            best_lag - fastest_lag
            if best_lag is not None and fastest_lag is not None and len(valid_lags) >= 2
            else None
        )
        metrics_obj = UpsLagMetrics(
            ups_id=uid,
            telemetry_available=True,
            realpower_source=m["realpower_source"],
            r_zero=m["r_zero"],
            best_lag_s=best_lag,
            best_r=m["best_r"],
            baseline_watts=m["baseline_watts"],
            peak_delta_at_burst_w=m["peak_delta_at_burst_w"],
            peak_voltage_sag_v=m["peak_voltage_sag_v"],
            first_post_burst_spike_lag_s=m["first_post_burst_spike_lag_s"],
            first_post_burst_spike_w=m["first_post_burst_spike_w"],
            max_post_burst_delta_w=m["max_post_burst_delta_w"],
            max_post_burst_lag_s=m["max_post_burst_lag_s"],
            peer_lag_diff_s=peer_diff,
            lag_detected=bool(m["lag_detected"]),
        )
        lag_map[uid] = metrics_obj

        if metrics_obj.lag_detected:
            delta_str = (
                f"{metrics_obj.peak_delta_at_burst_w:+.1f}W"
                if metrics_obj.peak_delta_at_burst_w is not None
                else "N/A"
            )
            best_lag_str = f"+{best_lag}s" if best_lag is not None else "N/A"
            best_r_str = (
                f"{metrics_obj.best_r:+.3f}" if metrics_obj.best_r is not None else "N/A"
            )
            r_zero_str = (
                f"{metrics_obj.r_zero:+.3f}" if metrics_obj.r_zero is not None else "N/A"
            )
            spike_w_str = (
                f"+{metrics_obj.first_post_burst_spike_w:.1f}W"
                if metrics_obj.first_post_burst_spike_w is not None
                else "N/A"
            )
            anomalies.append(
                Anomaly(
                    anomaly_id=f"ups_lag:{uid}",
                    code="UPS_METER_LAG",
                    severity="high",
                    target=uid,
                    ts_utc=tl.grid_utc[ref_peak_idx] if tl.grid_utc else None,
                    offset_s=tl.grid_offsets_s[ref_peak_idx] if tl.grid_offsets_s else None,
                    title=(
                        f"UPS meter lag on {uid} (best_lag=+{best_lag}s, r(0)={metrics_obj.r_zero:+.2f})"
                        if best_lag is not None and metrics_obj.r_zero is not None
                        else f"UPS meter lag on {uid}"
                    ),
                    detail=(
                        f"{uid} realpower_watts moved {delta_str} "
                        f"at RAPL burst peak (+{ref_burst_w:.1f}W)"
                        + (
                            f" despite {metrics_obj.peak_voltage_sag_v:+.1f}V input sag"
                            if metrics_obj.peak_voltage_sag_v is not None
                            and metrics_obj.peak_voltage_sag_v < 0
                            else ""
                        )
                        + f"; cross-correlation peaks at lag={best_lag_str} (r={best_r_str} vs r(0)={r_zero_str})"
                        + (
                            f"; first post-burst spike ({spike_w_str}) arrived +{metrics_obj.first_post_burst_spike_lag_s}s after peak."
                            if metrics_obj.first_post_burst_spike_lag_s is not None
                            else "."
                        )
                    ),
                    evidence={
                        "ups_id": uid,
                        "r_zero": metrics_obj.r_zero,
                        "best_lag_s": metrics_obj.best_lag_s,
                        "best_r": metrics_obj.best_r,
                        "rapl_burst_w": round(ref_burst_w, 2),
                        "peak_delta_at_burst_w": metrics_obj.peak_delta_at_burst_w,
                        "peak_voltage_sag_v": metrics_obj.peak_voltage_sag_v,
                        "first_post_burst_spike_lag_s": metrics_obj.first_post_burst_spike_lag_s,
                        "max_post_burst_delta_w": metrics_obj.max_post_burst_delta_w,
                        "peer_lag_diff_s": metrics_obj.peer_lag_diff_s,
                    },
                )
            )

    return lag_map, anomalies


def _detect_sla_and_thermal_breaches(tl: AlignedTimeline) -> list[Anomaly]:
    th = tl.bundle.thresholds
    anomalies: list[Anomaly] = []

    # 1. Thermal threshold breaches per host.
    for host, ht in sorted(tl.qbm_hosts.items()):
        if ht.peak_temp_c is not None and ht.peak_temp_c >= th.temp_breach_c:
            peak_ep = next(
                (s.epoch for s in tl.bundle.qbm_thermal if s.host == host and s.ts == ht.peak_temp_ts),
                tl.grid_epochs[0],
            )
            peak_idx = tl.nearest_index(peak_ep)
            anomalies.append(
                Anomaly(
                    anomaly_id=f"thermal_breach:{host}",
                    code="THERMAL_THRESHOLD_BREACH",
                    severity="critical",
                    target=host,
                    ts_utc=ht.peak_temp_ts,
                    offset_s=tl.grid_offsets_s[peak_idx] if tl.grid_offsets_s else None,
                    title=f"Thermal limit breach on {host}: {ht.peak_temp_c:.1f}°C >= {th.temp_breach_c:.1f}°C",
                    detail=(
                        f"{host} reached {ht.peak_temp_c:.1f}°C (source={ht.peak_temp_source}) "
                        f"exceeding the {th.temp_breach_c:.1f}°C hard ceiling"
                        + (
                            f" with +{ht.throttles_delta_total:.1f} PROCHOT throttle events."
                            if ht.throttles_delta_total > 0
                            else "."
                        )
                    ),
                    evidence={
                        "host": host,
                        "peak_temp_c": round(ht.peak_temp_c, 2),
                        "threshold_c": th.temp_breach_c,
                        "excess_c": round(ht.peak_temp_c - th.temp_breach_c, 2),
                        "source": ht.peak_temp_source,
                        "throttles_delta": ht.throttles_delta_total,
                    },
                )
            )

    # 2. Kill / containment SLA breaches (`kill_internal_s > 2.0s`).
    default_sla = _extract_valid_float(th.kill_sla_s, allow_zero=False, allow_negative=False)
    for ev in tl.all_events:
        kill_s = _extract_kill_latency(ev.metrics)
        if kill_s is None:
            continue
        sla_override = _extract_valid_float(
            ev.metrics.get("sla_target_s"), allow_zero=False, allow_negative=False
        )
        sla_s = sla_override if sla_override is not None else default_sla
        if sla_s is None or kill_s <= sla_s:
            continue

        excess_s = kill_s - sla_s
        ratio = kill_s / sla_s
        ev_idx = tl.nearest_index(ev.epoch)

        # Integrate excess RAPL PSYS energy burned during the SLA overrun window.
        overrun_start_ep = ev.epoch - excess_s
        overrun_kj = 0.0
        psys_pts = tl.rapl_fleet_psys_w.points
        for p0, p1 in itertools.pairwise(psys_pts):
            if (
                p0.epoch >= overrun_start_ep
                and p1.epoch <= ev.epoch
                and p0.value is not None
                and p1.value is not None
                and p0.state not in {"missing", "quarantined"}
                and p1.state not in {"missing", "quarantined"}
            ):
                overrun_kj += 0.5 * (p0.value + p1.value) * (p1.epoch - p0.epoch) / 1000.0

        anomalies.append(
            Anomaly(
                anomaly_id=f"kill_sla:{ev.event_id}",
                code="KILL_SLA_BREACH",
                severity="critical" if ratio >= 3.0 else "high",
                target=ev.service,
                ts_utc=ev.ts,
                offset_s=tl.grid_offsets_s[ev_idx] if tl.grid_offsets_s else None,
                title=f"Kill SLA breach on {ev.service}: {kill_s:.3f}s > {sla_s:.1f}s ({ratio:.2f}x)",
                detail=(
                    f"{ev.service} recontainment took {kill_s:.3f}s vs {sla_s:.1f}s SLA "
                    f"(+{excess_s:.3f}s overrun, {ratio:.2f}x limit; "
                    f"clean_f1_zero={ev.metrics.get('clean_f1_zero')}; "
                    f"~{overrun_kj:.2f} kJ extra QBM PSYS heat dissipated during overrun)."
                ),
                evidence={
                    "event_id": ev.event_id,
                    "service": ev.service,
                    "kill_internal_s": round(kill_s, 3),
                    "sla_target_s": round(sla_s, 3),
                    "excess_s": round(excess_s, 3),
                    "ratio": round(ratio, 2),
                    "clean_f1_zero": ev.metrics.get("clean_f1_zero"),
                    "exit_status": ev.metrics.get("exit_status"),
                    "overrun_psys_kj": round(overrun_kj, 3),
                },
            )
        )

    return anomalies


def _build_causal_chain(
    tl: AlignedTimeline,
    anomalies: list[Anomaly],
    ups_lag_metrics: dict[str, UpsLagMetrics],
) -> tuple[CausalStage, ...]:
    stages: list[CausalStage] = []
    stage_num = 1

    pwm_locks = [a for a in anomalies if a.code == "MANUAL_PWM_FAN_LOCK"]
    frozen = [a for a in anomalies if a.code == "FROZEN_TELEMETRY_SENSOR"]
    thermal_breaches = [a for a in anomalies if a.code == "THERMAL_THRESHOLD_BREACH"]
    ups_lags = [a for a in anomalies if a.code == "UPS_METER_LAG"]
    sla_breaches = [a for a in anomalies if a.code == "KILL_SLA_BREACH"]

    # Stage 1: Precondition (PWM lock and/or frozen sensors).
    if pwm_locks or frozen:
        bullets: list[str] = []
        if pwm_locks:
            rpms = [float(a.evidence["rpm_mean"]) for a in pwm_locks]
            pwms = sorted(
                {
                    int(p)
                    for a in pwm_locks
                    if (p := a.evidence.get("pwm1")) is not None
                    and not isinstance(p, bool)
                    and isinstance(p, (int, float))
                }
            )
            bullets.append(
                f"{len(pwm_locks)}/{len(tl.qbm_hosts)} QBM host(s) locked in manual PWM "
                f"(pwm1_enable=1"
                + (f", pwm1={pwms[0]}" if len(pwms) == 1 else "")
                + f", {min(rpms):.0f}-{max(rpms):.0f} RPM flat)."
            )
        if frozen:
            bullets.append(
                f"{len(frozen)} auxiliary/telemetry sensor(s) frozen with zero variance: "
                + ", ".join(a.target for a in frozen[:4])
                + ("..." if len(frozen) > 4 else ".")
            )
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="PRECONDITION",
                severity="critical" if pwm_locks else "high",
                ts_utc=tl.bundle.window.start_utc,
                offset_s=0,
                title="Latent Cooling Lock & Blinded Sensors",
                summary=(
                    "Cooling capacity was statically pinned at low RPM before workload arrival, "
                    "leaving zero automatic fan ramp headroom."
                    if pwm_locks
                    else "Telemetry sensors were frozen before workload onset."
                ),
                evidence_bullets=tuple(bullets),
            )
        )
        stage_num += 1

    # Stage 2: Triggering workload & RAPL power surge.
    max_jobs = max(tl.active_jobs_total) if tl.active_jobs_total else 0
    if max_jobs > 0 or (
        tl.rapl_fleet_psys_w.max_value is not None
        and tl.rapl_fleet_psys_w.min_value is not None
        and (tl.rapl_fleet_psys_w.max_value - tl.rapl_fleet_psys_w.min_value) >= 50.0
    ):
        first_job_idx = next((i for i, c in enumerate(tl.active_jobs_total) if c > 0), 0)
        peak_jobs_idx = tl.active_jobs_total.index(max_jobs) if max_jobs > 0 else first_job_idx
        psys_min = tl.rapl_fleet_psys_w.min_value
        psys_max = tl.rapl_fleet_psys_w.max_value
        bullets = []
        if max_jobs > 0:
            workflows = sorted({j.workflow for j in tl.all_jobs})
            bullets.append(
                f"Peak {max_jobs} concurrent runner jobs active across {len(tl.active_jobs_by_host)} host(s) "
                f"(workflow: {', '.join(workflows)})."
            )
        if psys_min is not None and psys_max is not None:
            bullets.append(
                f"QBM fleet RAPL PSYS surged {psys_min:.1f}W -> {psys_max:.1f}W (+{psys_max - psys_min:.1f}W)."
            )
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="TRIGGER",
                severity="warning",
                ts_utc=tl.grid_utc[first_job_idx] if tl.grid_utc else tl.bundle.window.start_utc,
                offset_s=tl.grid_offsets_s[first_job_idx] if tl.grid_offsets_s else 0,
                title=f"Burst Workload Saturation ({max_jobs} Concurrent Jobs)",
                summary=(
                    f"Concurrent runner jobs saturated fleet compute at {tl.grid_utc[peak_jobs_idx] if tl.grid_utc else 'window start'}, "
                    f"driving a steep RAPL power surge."
                ),
                evidence_bullets=tuple(bullets),
            )
        )
        stage_num += 1

    # Stage 3: Thermal escalation & breach.
    if thermal_breaches:
        hottest = max(thermal_breaches, key=lambda a: float(a.evidence["peak_temp_c"]))
        throttled_hosts = [
            f"{h} (+{ht.throttles_delta_total:.0f})"
            for h, ht in sorted(tl.qbm_hosts.items())
            if ht.throttles_delta_total > 0
        ]
        bullets = [
            f"{len(thermal_breaches)} host(s) breached {tl.bundle.thresholds.temp_breach_c:.1f}°C: "
            + ", ".join(
                f"{a.target}={a.evidence['peak_temp_c']:.1f}°C" for a in thermal_breaches
            )
            + "."
        ]
        if throttled_hosts:
            bullets.append(f"Hardware PROCHOT package throttling recorded on: {', '.join(throttled_hosts)}.")
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="ESCALATION",
                severity="critical",
                ts_utc=hottest.ts_utc or tl.bundle.window.start_utc,
                offset_s=hottest.offset_s or 0,
                title=f"Thermal Runaway & Hard Limit Breach (Peak {hottest.evidence['peak_temp_c']:.1f}°C)",
                summary=(
                    f"With fans unable to accelerate, {hottest.target} climbed to "
                    f"{hottest.evidence['peak_temp_c']:.1f}°C and tripped the safety guard."
                ),
                evidence_bullets=tuple(bullets),
            )
        )
        stage_num += 1

    # Stage 4: Telemetry blindspot / UPS meter lag.
    if ups_lags:
        lagged = ups_lags[0]
        fast_peers = [
            f"{uid} (lag={m.best_lag_s}s, r(0)={m.r_zero:+.2f})"
            for uid, m in sorted(ups_lag_metrics.items())
            if m.telemetry_available and not m.lag_detected and m.best_lag_s is not None and m.r_zero is not None
        ]
        bullets = [a.detail for a in ups_lags]
        if fast_peers:
            bullets.append(f"Co-located reference UPS response: {', '.join(fast_peers)}.")
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="TELEMETRY_BLINDSPOT",
                severity="high",
                ts_utc=lagged.ts_utc or tl.bundle.window.start_utc,
                offset_s=lagged.offset_s or 0,
                title=f"UPS Real-Power Metering Lag ({lagged.target})",
                summary=(
                    f"{lagged.target} HID real-power readings lagged the burst peak, proving UPS "
                    "watts cannot serve as a sole sub-60s burst trip."
                ),
                evidence_bullets=tuple(bullets),
            )
        )
        stage_num += 1

    # Stage 5: Guard containment & kill SLA impact.
    kill_events = [
        (e, ks)
        for e in tl.all_events
        if (ks := _extract_kill_latency(e.metrics)) is not None
    ]
    if kill_events:
        kev, kill_s = kill_events[-1]
        ev_idx = tl.nearest_index(kev.epoch)
        sla_target = _extract_valid_float(
            kev.metrics.get("sla_target_s"), allow_zero=False, allow_negative=False
        ) or _extract_valid_float(
            tl.bundle.thresholds.kill_sla_s, allow_zero=False, allow_negative=False
        )
        bullets = [
            f"Service {kev.service} completed recontainment at {kev.ts} "
            f"(kill_internal_s={kill_s:.3f}s, clean_f1_zero={kev.metrics.get('clean_f1_zero')})."
        ]
        for sb in sla_breaches:
            bullets.append(sb.detail)
        if sla_breaches and sla_target is not None:
            breach_summary = f"but graceful-stop wait caused a {kill_s / sla_target:.2f}x SLA breach."
        elif sla_breaches:
            breach_summary = "but graceful-stop wait breached the kill latency SLA."
        else:
            breach_summary = "within the kill latency SLA."
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="CONTAINMENT",
                severity="critical" if sla_breaches else "info",
                ts_utc=kev.ts,
                offset_s=tl.grid_offsets_s[ev_idx] if tl.grid_offsets_s else 0,
                title=(
                    f"Guard Containment Completed with {kill_s:.1f}s Kill SLA Breach"
                    if sla_breaches
                    else f"Clean Guard Containment ({kill_s:.3f}s)"
                ),
                summary=(
                    f"Guard safely zeroed runners (clean_f1_zero={kev.metrics.get('clean_f1_zero')}), "
                    + breach_summary
                ),
                evidence_bullets=tuple(bullets),
            )
        )

    return tuple(stages)


def analyze_timeline(tl: AlignedTimeline) -> AnalysisReport:
    """Run all causal anomaly detectors and reconstruct the incident causal chain."""
    anomalies: list[Anomaly] = []
    anomalies.extend(_detect_pwm_fan_locks(tl))
    anomalies.extend(_detect_frozen_sensors(tl))
    ups_lag_metrics, ups_anomalies = _detect_ups_lag_and_gaps(tl)
    anomalies.extend(ups_anomalies)
    anomalies.extend(_detect_sla_and_thermal_breaches(tl))

    sev_order = {"critical": 0, "high": 1, "warning": 2, "info": 3}
    anomalies.sort(key=lambda a: (sev_order.get(a.severity, 9), a.offset_s or 0, a.anomaly_id))

    causal_chain = _build_causal_chain(tl, anomalies, ups_lag_metrics)

    # Aggregate headline metrics for CLI, HTML HUD, and Diff engine.
    host_peaks = {
        h: ht.peak_temp_c for h, ht in tl.qbm_hosts.items() if ht.peak_temp_c is not None
    }
    if host_peaks:
        peak_host = max(host_peaks, key=lambda h: host_peaks[h])
        peak_temp_c: float | None = host_peaks[peak_host]
    else:
        peak_host = None
        peak_temp_c = tl.fleet_max_temp_c.max_value

    rpm_means = [
        ht.fan_rpm.mean_value for ht in tl.qbm_hosts.values() if ht.fan_rpm.mean_value is not None
    ]
    rpm_spans = [
        (ht.fan_rpm.max_value - ht.fan_rpm.min_value)
        for ht in tl.qbm_hosts.values()
        if ht.fan_rpm.max_value is not None and ht.fan_rpm.min_value is not None
    ]

    kill_latencies = [
        ks
        for e in tl.all_events
        if (ks := _extract_kill_latency(e.metrics)) is not None
    ]

    psys_max = tl.rapl_fleet_psys_w.max_value
    psys_min = tl.rapl_fleet_psys_w.min_value
    pkg_max = tl.rapl_fleet_pkg_w.max_value

    summary_metrics: dict[str, Any] = {
        "incident_id": tl.bundle.incident_id,
        "window_start_utc": tl.bundle.window.start_utc,
        "window_end_utc": tl.bundle.window.end_utc,
        "duration_s": int(tl.bundle.window.duration_s),
        "host_count": len(tl.qbm_hosts),
        "peak_temp_c": round(peak_temp_c, 2) if peak_temp_c is not None else None,
        "peak_temp_host": peak_host,
        "host_peak_temps_c": {h: round(v, 2) for h, v in sorted(host_peaks.items())},
        "fleet_mean_rpm": round(sum(rpm_means) / len(rpm_means), 1) if rpm_means else None,
        "max_host_rpm_delta": round(max(rpm_spans), 1) if rpm_spans else None,
        "peak_rapl_psys_w": round(psys_max, 2) if psys_max is not None else None,
        "delta_rapl_psys_w": (
            round(psys_max - psys_min, 2)
            if psys_max is not None and psys_min is not None
            else None
        ),
        "peak_rapl_pkg_w": round(pkg_max, 2) if pkg_max is not None else None,
        "peak_active_jobs": max(tl.active_jobs_total) if tl.active_jobs_total else 0,
        "total_jobs": len(tl.all_jobs),
        "kill_internal_s": round(max(kill_latencies), 3) if kill_latencies else None,
        "kill_sla_s": tl.bundle.thresholds.kill_sla_s,
        "anomaly_counts": {
            sev: sum(1 for a in anomalies if a.severity == sev)
            for sev in ("critical", "high", "warning", "info")
        },
        "anomaly_codes": sorted({a.code for a in anomalies}),
        "total_throttles_delta": round(
            sum(ht.throttles_delta_total for ht in tl.qbm_hosts.values()), 2
        ),
        "ups_lags_s": {
            uid: m.best_lag_s for uid, m in sorted(ups_lag_metrics.items()) if m.telemetry_available
        },
        "generated_utc_reference": format_utc_timestamp(tl.bundle.window.end_epoch),
    }

    return AnalysisReport(
        timeline=tl,
        anomalies=tuple(anomalies),
        ups_lag_metrics=ups_lag_metrics,
        causal_chain=causal_chain,
        summary_metrics=summary_metrics,
    )
