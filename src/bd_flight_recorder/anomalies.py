"""Causal anomaly detector and causal chain reconstructor for aligned timelines."""

from __future__ import annotations

import itertools
import math
from bisect import bisect_left
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from .rapl_ups_detectors import (
    RAPL_THERMAL_CODES,
    SEVERITY_CRITICAL,
    SEVERITY_WARNING,
    UPS_BATTERY_HEALTH_CODES,
    DetectorValidationError,
    RaplBurstSample,
    RaplHostProfile,
    RaplThermalConfig,
    UpsBatterySnapshot,
    UpsOlLbConfig,
    detect_rapl_thermal_anomalies,
    detect_ups_ol_lb_and_degradation,
)
from .schema import SCHEMA_VERSION, FlightBundle, format_utc_timestamp, parse_utc_timestamp
from .timeline import DIRECT_STATES, AlignedSeries, AlignedTimeline, UpsAligned, align_bundle

POWER_INCIDENT_CODES: Final[tuple[str, ...]] = (
    "UPS_LOAD_SURGE_ABORT",
    "UPS_RUNTIME_CLIFF",
    "CROSS_DOMAIN_POWER_THERMAL_COUPLE",
)
_ABORT_EVENT_KINDS: Final[frozenset[str]] = frozenset({"abort", "auto_abort", "probe_abort"})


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
    phase: str  # PRECONDITION|TRIGGER|ESCALATION|POWER_STEP_LOAD|TELEMETRY_BLINDSPOT|CONTAINMENT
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

    # 1. Check auxiliary sensors (e.g. perf_sentinel stuck temp, faulty hv-01 -3.0C inlet).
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


@dataclass(frozen=True)
class UpsReading:
    """One direct UPS observation; duplicate timestamps are merged to the worst case."""

    epoch: float
    ts: str
    load_pct: float | None
    watts: float | None
    runtime_s: float | None
    low_battery: bool


@dataclass(frozen=True)
class UpsBankSummary:
    ups_id: str
    direct_samples: int
    peak_load_pct: float | None
    peak_watts: float | None
    min_runtime_s: float | None
    low_battery: bool


def _in_window(tl: AlignedTimeline, epoch: float) -> bool:
    win = tl.bundle.window
    return math.isfinite(epoch) and win.start_epoch <= epoch <= win.end_epoch


def _ups_readings(tl: AlignedTimeline, ut: UpsAligned) -> list[UpsReading]:
    """Direct, in-window, finite readings only: never interpolated, held, or quarantined."""
    merged: dict[float, UpsReading] = {}
    for s in ut.raw_samples:
        if s.quality not in DIRECT_STATES or not _in_window(tl, s.epoch):
            continue
        load = _extract_valid_float(s.load_pct)
        watts = _extract_valid_float(s.realpower_watts)
        runtime = None if s.runtime_quarantined else _extract_valid_float(s.runtime_s)
        low = "LB" in (s.status or "").upper().split()
        prev = merged.get(s.epoch)
        if prev is not None:
            load = max((v for v in (load, prev.load_pct) if v is not None), default=None)
            watts = max((v for v in (watts, prev.watts) if v is not None), default=None)
            runtime = min((v for v in (runtime, prev.runtime_s) if v is not None), default=None)
            low = low or prev.low_battery
        merged[s.epoch] = UpsReading(s.epoch, s.ts, load, watts, runtime, low)
    return [merged[ep] for ep in sorted(merged)]


def ups_bank_summaries(tl: AlignedTimeline) -> list[UpsBankSummary]:
    """Worst-case direct observations per UPS bank."""
    out: list[UpsBankSummary] = []
    for uid, ut in sorted(tl.ups_tracks.items()):
        rows = _ups_readings(tl, ut)
        out.append(
            UpsBankSummary(
                ups_id=uid,
                direct_samples=len(rows),
                peak_load_pct=max((r.load_pct for r in rows if r.load_pct is not None), default=None),
                peak_watts=max((r.watts for r in rows if r.watts is not None), default=None),
                min_runtime_s=min(
                    (r.runtime_s for r in rows if r.runtime_s is not None), default=None
                ),
                low_battery=any(r.low_battery for r in rows),
            )
        )
    return out


def _offset_at(tl: AlignedTimeline, epoch: float) -> int | None:
    return tl.grid_offsets_s[tl.nearest_index(epoch)] if tl.grid_offsets_s else None


def _detect_ups_load_surges(tl: AlignedTimeline) -> list[Anomaly]:
    """Load/watt ceiling crossings, and whether the bundle records a clean abort for each.

    The recorder is read-only: it never aborts anything, it audits the recorded abort.
    """
    th = tl.bundle.thresholds
    pct_cap = th.ups_load_ceiling_pct
    watt_cap = th.ups_load_ceiling_w

    def _over_pct(r: UpsReading) -> bool:
        return r.load_pct is not None and r.load_pct >= pct_cap

    def _over_watts(r: UpsReading) -> bool:
        return watt_cap is not None and r.watts is not None and r.watts >= watt_cap

    def _settled(r: UpsReading, *, need_pct: bool, need_watts: bool) -> bool:
        # A missing reading is never proof of settling.
        if _over_pct(r) or _over_watts(r):
            return False
        if need_pct and r.load_pct is None:
            return False
        return not (need_watts and r.watts is None)

    win = tl.bundle.window
    anomalies: list[Anomaly] = []
    for uid, ut in sorted(tl.ups_tracks.items()):
        rows = _ups_readings(tl, ut)
        episodes: list[tuple[list[UpsReading], UpsReading | None]] = []
        active = False
        need_pct = need_watts = False
        for r in rows:
            if _over_pct(r) or _over_watts(r):
                if not active:
                    episodes.append(([], None))
                    active = True
                    need_pct = need_watts = False
                episodes[-1][0].append(r)
                need_pct = need_pct or _over_pct(r)
                need_watts = need_watts or _over_watts(r)
            elif active and _settled(r, need_pct=need_pct, need_watts=need_watts):
                episodes[-1] = (episodes[-1][0], r)
                active = False

        for idx, (episode, recovery) in enumerate(episodes):
            n = idx + 1
            first = episode[0]
            next_episode_start = (
                episodes[idx + 1][0][0].epoch if idx + 1 < len(episodes) else None
            )
            need_pct = any(_over_pct(r) for r in episode)
            need_watts = any(_over_watts(r) for r in episode)
            peak_load = max((r.load_pct for r in episode if r.load_pct is not None), default=None)
            peak_watts = max((r.watts for r in episode if r.watts is not None), default=None)
            abort_upper = min(first.epoch + th.ups_abort_max_latency_s, win.end_epoch)
            if recovery is not None:
                abort_upper = min(abort_upper, recovery.epoch)
            if next_episode_start is not None:
                abort_upper = min(abort_upper, next_episode_start)
            abort_candidates = [
                e
                for e in tl.all_events
                if e.kind in _ABORT_EVENT_KINDS
                and e.quality == "measured"
                and e.metrics.get("ups_id") == uid
                and _in_window(tl, e.epoch)
                and first.epoch <= e.epoch <= abort_upper
                and (next_episode_start is None or e.epoch < next_episode_start)
            ]
            abort = (
                min(abort_candidates, key=lambda e: (e.epoch, e.event_id))
                if abort_candidates
                else None
            )
            settled = None
            if abort is not None:
                settle_upper = min(abort.epoch + th.ups_abort_settle_max_s, win.end_epoch)
                settled = next(
                    (
                        r
                        for r in rows
                        if _in_window(tl, r.epoch)
                        and abort.epoch <= r.epoch <= settle_upper
                        and (next_episode_start is None or r.epoch < next_episode_start)
                        and _settled(r, need_pct=need_pct, need_watts=need_watts)
                    ),
                    None,
                )
            if abort is None:
                outcome = "NO abort recorded"
            elif settled is None:
                outcome = "abort recorded, settling NOT confirmed"
            else:
                outcome = "clean auto-abort"
            crossed = []
            if need_pct:
                crossed.append(f"load {peak_load:.1f}% >= {pct_cap:.1f}%")
            if need_watts:
                crossed.append(f"power {peak_watts:.0f}W >= {watt_cap:.0f}W")
            anomalies.append(
                Anomaly(
                    anomaly_id=f"ups_surge:{uid}:{n}",
                    code="UPS_LOAD_SURGE_ABORT",
                    severity="high" if settled is not None else "critical",
                    target=uid,
                    ts_utc=first.ts,
                    offset_s=_offset_at(tl, first.epoch),
                    title=f"{uid} crossed load ceiling ({', '.join(crossed)}): {outcome}",
                    detail=(
                        f"{uid} crossed its fail-closed ceiling ({', '.join(crossed)}); {outcome}"
                        + (
                            f" (abort {abort.event_id} +{abort.epoch - first.epoch:.0f}s)"
                            if abort is not None
                            else ""
                        )
                        + "."
                    ),
                    evidence={
                        "ups_id": uid,
                        "load_ceiling_pct": pct_cap,
                        "load_ceiling_w": watt_cap,
                        "peak_load_pct": peak_load,
                        "peak_watts": peak_watts,
                        "abort_observed": abort is not None,
                        "abort_event_id": abort.event_id if abort is not None else None,
                        "abort_latency_s": (
                            round(abort.epoch - first.epoch, 3) if abort is not None else None
                        ),
                        "settled": settled is not None,
                        "settled_ts_utc": settled.ts if settled is not None else None,
                        "settled_load_pct": settled.load_pct if settled is not None else None,
                    },
                )
            )
    return anomalies


def _detect_ups_runtime_cliffs(tl: AlignedTimeline) -> list[Anomaly]:
    """Reserve-floor breaches, ``LB`` status, and single-step runtime collapses."""
    th = tl.bundle.thresholds
    anomalies: list[Anomaly] = []
    for uid, ut in sorted(tl.ups_tracks.items()):
        episodes: list[list[tuple[UpsReading, tuple[str, ...], float | None]]] = []
        active = False
        prev: UpsReading | None = None
        for r in _ups_readings(tl, ut):
            reasons: list[str] = []
            drop: float | None = None
            if r.runtime_s is not None:
                if r.runtime_s < th.ups_runtime_floor_s:
                    reasons.append("below_reserve_floor")
                # A drop across a stale gap is not a "single step".
                if (
                    prev is not None
                    and prev.runtime_s is not None
                    and prev.runtime_s > 0.0
                    and r.epoch - prev.epoch <= th.stale_sample_gap_s
                ):
                    frac = (prev.runtime_s - r.runtime_s) / prev.runtime_s
                    if frac >= th.ups_runtime_drop_frac:
                        reasons.append("single_step_drop")
                        drop = frac
                prev = r
            if r.low_battery:
                reasons.append("low_battery_status")
            if reasons:
                if not active:
                    episodes.append([])
                    active = True
                episodes[-1].append((r, tuple(reasons), drop))
            elif r.runtime_s is not None:
                active = False

        for n, episode in enumerate(episodes, 1):
            first = episode[0][0]
            all_reasons = sorted({x for _, rs, _ in episode for x in rs})
            min_runtime = min(
                (r.runtime_s for r, _, _ in episode if r.runtime_s is not None), default=None
            )
            max_drop = max((d for _, _, d in episode if d is not None), default=None)
            load = max((r.load_pct for r, _, _ in episode if r.load_pct is not None), default=None)
            critical = any(x != "single_step_drop" for x in all_reasons)
            rt_txt = f"{min_runtime:.0f}s" if min_runtime is not None else "unreported"
            load_txt = f"{load:.1f}%" if load is not None else "unreported"
            anomalies.append(
                Anomaly(
                    anomaly_id=f"ups_runtime:{uid}:{n}",
                    code="UPS_RUNTIME_CLIFF",
                    severity="critical" if critical else "high",
                    target=uid,
                    ts_utc=first.ts,
                    offset_s=_offset_at(tl, first.epoch),
                    title=f"{uid} battery runtime cliff (min {rt_txt} at load {load_txt})",
                    detail=(
                        f"{uid} runtime fell to {rt_txt} with load {load_txt}"
                        + (f"; largest single-step drop {max_drop:.0%}" if max_drop else "")
                        + f" (reasons: {', '.join(all_reasons)}; floor "
                        f"{th.ups_runtime_floor_s:.0f}s)."
                    ),
                    evidence={
                        "ups_id": uid,
                        "min_runtime_s": min_runtime,
                        "max_step_drop_frac": round(max_drop, 4) if max_drop is not None else None,
                        "peak_load_pct": load,
                        "runtime_floor_s": th.ups_runtime_floor_s,
                        "reasons": all_reasons,
                    },
                )
            )
    return anomalies


def _detect_power_thermal_coupling(
    tl: AlignedTimeline,
) -> tuple[list[dict[str, Any]], list[Anomaly]]:
    """Correlate UPS +dW with host die +dT, only for pairs declared in ``metadata.ups_hosts``.

    Power readings without a die-temperature sample within ``ups_couple_max_skew_s`` are
    rejected and counted, never interpolated.
    """
    th = tl.bundle.thresholds
    mapping: Mapping[str, list[str]] = tl.bundle.metadata.get("ups_hosts", {})
    results: list[dict[str, Any]] = []
    anomalies: list[Anomaly] = []
    for uid, hosts in sorted(mapping.items()):
        ut = tl.ups_tracks.get(uid)
        power = (
            [(r.epoch, r.ts, r.watts) for r in _ups_readings(tl, ut) if r.watts is not None]
            if ut is not None
            else []
        )
        for host in sorted(set(hosts)):
            temps: dict[float, float] = {}
            for s in tl.bundle.qbm_thermal:
                if s.host != host or s.quality not in DIRECT_STATES or not _in_window(tl, s.epoch):
                    continue
                temp = _extract_valid_float(s.temp_c, allow_negative=True)
                if temp is not None:
                    temps[s.epoch] = max(temp, temps.get(s.epoch, temp))
            temp_eps = sorted(temps)

            pairs: list[tuple[float, str, float, float, float]] = []
            rejected = 0
            for ep, ts, watts in power:
                pos = bisect_left(temp_eps, ep)
                near = min(temp_eps[max(0, pos - 1) : pos + 1], key=lambda t: abs(t - ep), default=None)
                if near is None or abs(near - ep) > th.ups_couple_max_skew_s:
                    rejected += 1
                    continue
                pairs.append((ep, ts, watts, temps[near], abs(near - ep)))

            hit = None
            start = 0
            for j, cur in enumerate(pairs):
                while cur[0] - pairs[start][0] > th.ups_couple_max_window_s:
                    start += 1
                candidates = [
                    base
                    for base in pairs[start:j]
                    if cur[2] - base[2] >= th.ups_couple_min_power_rise_w
                    and cur[3] - base[3] >= th.ups_couple_min_temp_rise_c
                ]
                if candidates:
                    hit = (min(candidates, key=lambda b: b[2]), cur)
                    break

            if hit is not None:
                status = "coupled"
            elif len(pairs) < 2 or rejected > len(pairs):
                status = "could_not_evaluate"
            else:
                status = "not_coupled"
            results.append(
                {
                    "ups_id": uid,
                    "host": host,
                    "status": status,
                    "paired_samples": len(pairs),
                    "rejected_unsynchronized": rejected,
                }
            )
            if hit is None:
                continue
            base, cur = hit
            d_w = cur[2] - base[2]
            d_t = cur[3] - base[3]
            anomalies.append(
                Anomaly(
                    anomaly_id=f"power_thermal:{uid}:{host}",
                    code="CROSS_DOMAIN_POWER_THERMAL_COUPLE",
                    severity="critical" if cur[3] >= th.temp_breach_c else "high",
                    target=f"{uid}:{host}",
                    ts_utc=cur[1],
                    offset_s=_offset_at(tl, cur[0]),
                    title=f"{uid} +{d_w:.0f}W coincided with {host} +{d_t:.1f}°C",
                    detail=(
                        f"Within {cur[0] - base[0]:.0f}s, {uid} real power rose {d_w:+.0f}W and "
                        f"{host} die temperature rose {d_t:+.1f}°C to {cur[3]:.1f}°C "
                        "(time-aligned correlation)."
                    ),
                    evidence={
                        "ups_id": uid,
                        "host": host,
                        "baseline_ts_utc": base[1],
                        "power_delta_w": round(d_w, 2),
                        "temp_delta_c": round(d_t, 2),
                        "temp_c": round(cur[3], 2),
                        "max_skew_s": round(max(base[4], cur[4]), 3),
                        "rejected_unsynchronized": rejected,
                    },
                )
            )
    return results, anomalies


def _detect_rapl_uncapped_thermal_detailed(
    tl: AlignedTimeline,
) -> tuple[list[dict[str, Any]], list[Anomaly], int]:
    """Evaluate BIOS/firmware RAPL power limits and active burst-to-throttle signatures."""
    raw_limits = tl.bundle.metadata.get("rapl_limits")
    if not isinstance(raw_limits, Mapping) or not raw_limits:
        return [], [], 0

    th = tl.bundle.thresholds
    cfg = RaplThermalConfig(
        max_pl1_tdp_ratio=th.rapl_max_pl1_tdp_ratio,
        critical_pl1_tdp_ratio=th.rapl_critical_pl1_tdp_ratio,
        critical_pl2_cooler_ratio=th.rapl_critical_pl2_cooler_ratio,
        ramp_rate_c_per_s=th.rapl_burst_ramp_rate_c_per_s,
        high_temp_c=th.rapl_burst_high_temp_c,
        min_fan_pct=th.rapl_burst_min_fan_pct,
        max_ramp_window_s=th.rapl_burst_max_window_s,
    )

    profiles: list[RaplHostProfile] = []
    for host, lim in sorted(raw_limits.items()):
        if not isinstance(host, str) or not host.strip() or not isinstance(lim, Mapping):
            continue
        pl1_w = _extract_valid_float(lim.get("pl1_w"), allow_zero=False)
        pl2_w = _extract_valid_float(lim.get("pl2_w"), allow_zero=False)
        rated_tdp_w = _extract_valid_float(lim.get("rated_tdp_w"), allow_zero=False)
        cooler_w = _extract_valid_float(lim.get("cooler_dissipation_w"), allow_zero=False)
        if pl1_w is None or pl2_w is None or rated_tdp_w is None or cooler_w is None:
            continue

        pkg_by_ep: dict[float, float] = {}
        for rs in tl.bundle.rapl_power:
            if rs.host != host or rs.quality not in DIRECT_STATES or not _in_window(tl, rs.epoch):
                continue
            pkg = _extract_valid_float(rs.pkg_watts)
            if pkg is not None:
                pkg_by_ep[rs.epoch] = max(pkg, pkg_by_ep.get(rs.epoch, pkg))
        pkg_eps = sorted(pkg_by_ep)

        burst_samples: list[RaplBurstSample] = []
        for qs in tl.bundle.qbm_thermal:
            if qs.host != host or qs.quality not in DIRECT_STATES or not _in_window(tl, qs.epoch):
                continue
            temp = _extract_valid_float(qs.temp_c, allow_negative=True)
            if temp is None:
                continue
            fan_pct = _extract_valid_float(qs.fan_pct)
            if fan_pct is None and qs.pwm1 is not None and 0 <= qs.pwm1 <= 255:
                fan_pct = round(qs.pwm1 / 255.0 * 100.0, 2)
            if fan_pct is None or fan_pct > 100.0:
                continue
            pos = bisect_left(pkg_eps, qs.epoch)
            near = min(
                pkg_eps[max(0, pos - 1) : pos + 1],
                key=lambda ep: abs(ep - qs.epoch),
                default=None,
            )
            if near is None or abs(near - qs.epoch) > th.rapl_thermal_max_skew_s:
                continue
            throt = _extract_valid_float(qs.throttles_delta) or 0.0
            burst_samples.append(
                RaplBurstSample(
                    ts_utc=qs.ts,
                    temp_c=temp,
                    fan_pct=fan_pct,
                    rapl_pkg_w=pkg_by_ep[near],
                    throttles_delta=throt,
                )
            )

        profiles.append(
            RaplHostProfile(
                host=host,
                pl1_w=pl1_w,
                pl2_w=pl2_w,
                rated_tdp_w=rated_tdp_w,
                cooler_dissipation_w=cooler_w,
                samples=tuple(burst_samples),
            )
        )

    findings = detect_rapl_thermal_anomalies(profiles, cfg)
    advisories = [f.to_dict() for f in findings]
    anomalies: list[Anomaly] = []
    for f in findings:
        f_dict = f.to_dict()
        ts_utc = f.ts_utc or tl.bundle.window.start_utc
        ep = (
            parse_utc_timestamp(f.ts_utc, field_name="ts_utc")
            if f.ts_utc is not None
            else tl.bundle.window.start_epoch
        )
        anomalies.append(
            Anomaly(
                anomaly_id=f"rapl:{f.code.lower()}:{f.host}",
                code=f.code,
                severity=f.severity.lower(),
                target=f.host,
                ts_utc=ts_utc,
                offset_s=_offset_at(tl, ep),
                title=f.title,
                detail=f.detail,
                evidence={**f_dict["evidence"], "integrity_sha256": f.integrity_sha256},
            )
        )
    return advisories, anomalies, len(profiles)


def _detect_rapl_uncapped_thermal(
    tl: AlignedTimeline,
) -> tuple[list[dict[str, Any]], list[Anomaly]]:
    advisories, anomalies, _ = _detect_rapl_uncapped_thermal_detailed(tl)
    return advisories, anomalies


def _detect_ups_ol_lb_and_aged_battery_detailed(
    tl: AlignedTimeline,
    *,
    require_opt_in: bool = True,
    fail_on_invalid_snapshot: bool = False,
    allow_unlabelled_peer_comparison: bool = False,
) -> tuple[list[dict[str, Any]], list[Anomaly], int, int]:
    """Evaluate UPS OL LB runtime cliffs, OB LB power loss, and aged-battery degradation.

    Returns ``(advisories, anomalies, snapshots_evaluated, rejected_invalid_samples)``.
    """
    raw_profiles_any = tl.bundle.metadata.get("ups_profiles")
    raw_profiles: Mapping[str, Any] = (
        raw_profiles_any if isinstance(raw_profiles_any, Mapping) else {}
    )

    # Always reject contradictory OL + OB statuses on direct, in-window, non-quarantined samples
    # instead of silently dropping them, even when opt-in gating is enabled.
    for uid, ut in sorted(tl.ups_tracks.items()):
        for s in ut.raw_samples:
            if s.quality not in DIRECT_STATES or not _in_window(tl, s.epoch):
                continue
            if s.runtime_quarantined or s.status is None:
                continue
            raw_tokens = s.status.upper().split()
            if "OL" in raw_tokens and "OB" in raw_tokens:
                raise DetectorValidationError(
                    f"tracks.ups ({uid} @ {s.ts}): contradictory NUT status contains both "
                    f"OL and OB ({s.status!r})"
                )

    if require_opt_in:
        has_opt_in_signal = bool(raw_profiles)
        if not has_opt_in_signal:
            for ut in tl.ups_tracks.values():
                for s in ut.raw_samples:
                    if s.quality not in DIRECT_STATES or not _in_window(tl, s.epoch):
                        continue
                    if s.battery_runtime_low_s is not None or s.battery_mfr_date is not None:
                        has_opt_in_signal = True
                        break
                    if s.status and "LB" in s.status.upper().split():
                        has_opt_in_signal = True
                        break
                if has_opt_in_signal:
                    break
        if not has_opt_in_signal:
            return [], [], 0, 0

    th = tl.bundle.thresholds
    cfg = UpsOlLbConfig(
        default_battery_runtime_low_s=th.ups_ol_lb_runtime_low_s,
        runtime_margin_s=th.ups_ol_lb_runtime_margin_s,
        max_battery_age_years=th.ups_aged_battery_max_years,
        max_degraded_peer_ratio=th.ups_degraded_peer_ratio,
        max_degraded_nominal_ratio=th.ups_degraded_nominal_ratio,
        critical_capacity_ratio=th.ups_critical_capacity_ratio,
        full_charge_trap_pct=th.ups_full_charge_trap_pct,
        min_charge_pct_for_capacity_check=th.ups_min_charge_pct_for_capacity,
        min_load_pct_for_normalization=th.ups_min_load_pct_for_normalization,
    )

    snapshots: list[UpsBatterySnapshot] = []
    rejected_invalid = 0
    for uid, ut in sorted(tl.ups_tracks.items()):
        prof_any = raw_profiles.get(uid)
        prof: Mapping[str, Any] = prof_any if isinstance(prof_any, Mapping) else {}
        prof_rt_low = _extract_valid_float(prof.get("battery_runtime_low_s"), allow_zero=False)
        prof_nom_rt = _extract_valid_float(prof.get("nominal_runtime_s"), allow_zero=False)
        prof_nom_load = _extract_valid_float(prof.get("nominal_load_pct"), allow_zero=False)
        prof_nom_watts = _extract_valid_float(prof.get("nominal_watts"), allow_zero=False)
        prof_mfr = prof.get("battery_mfr_date") if isinstance(prof.get("battery_mfr_date"), str) else None
        prof_peer = prof.get("peer_group") if isinstance(prof.get("peer_group"), str) else None

        for s in ut.raw_samples:
            if s.quality not in DIRECT_STATES or not _in_window(tl, s.epoch):
                continue
            if s.runtime_quarantined or s.status is None:
                continue
            eff_rt_low = (
                s.battery_runtime_low_s if s.battery_runtime_low_s is not None else prof_rt_low
            )
            eff_mfr = s.battery_mfr_date if s.battery_mfr_date is not None else prof_mfr
            try:
                snapshots.append(
                    UpsBatterySnapshot(
                        ups_id=uid,
                        observed_utc=s.ts,
                        ups_status=s.status,
                        battery_charge_pct=s.battery_pct,
                        battery_runtime_s=s.runtime_s,
                        load_pct=s.load_pct,
                        battery_runtime_low_s=eff_rt_low,
                        nominal_runtime_s=prof_nom_rt,
                        nominal_load_pct=prof_nom_load if prof_nom_load is not None else 100.0,
                        battery_mfr_date=eff_mfr,
                        peer_group=prof_peer,
                        nominal_watts=prof_nom_watts,
                    )
                )
            except DetectorValidationError:
                if fail_on_invalid_snapshot:
                    raise
                rejected_invalid += 1
                continue

    if not snapshots:
        return [], [], 0, rejected_invalid

    findings = detect_ups_ol_lb_and_degradation(
        snapshots,
        cfg,
        allow_unlabelled_peer_comparison=allow_unlabelled_peer_comparison,
    )
    advisories = [f.to_dict() for f in findings]
    anomalies: list[Anomaly] = []
    for f in findings:
        f_dict = f.to_dict()
        ep = parse_utc_timestamp(f.ts_utc, field_name="ts_utc")
        anomalies.append(
            Anomaly(
                anomaly_id=f"ups_battery:{f.code.lower()}:{f.ups_id}",
                code=f.code,
                severity=f.severity.lower(),
                target=f.ups_id,
                ts_utc=f.ts_utc,
                offset_s=_offset_at(tl, ep),
                title=f.title,
                detail=f.detail,
                evidence={**f_dict["evidence"], "integrity_sha256": f.integrity_sha256},
            )
        )
    return advisories, anomalies, len(snapshots), rejected_invalid


def scan_bundle_rapl_ups(bundle: FlightBundle) -> dict[str, Any]:
    """Run explicit RAPL & UPS ``OL LB`` / ``OB LB`` / aged-battery scan directly on a bundle.

    Unlike legacy ``analyze_timeline`` (which keeps opt-in gating on older bundles), explicit
    bundle scans evaluate every direct in-window non-quarantined UPS snapshot directly — including
    rows omitting optional ``battery_pct``, ``load_pct``, or ``runtime_s`` fields — and fail
    closed on contradictory or invalid snapshot fields.
    """
    tl = align_bundle(bundle)
    rapl_advisories, _, rapl_hosts_scanned = _detect_rapl_uncapped_thermal_detailed(tl)
    ups_advisories, _, ups_snapshots_scanned, _ = _detect_ups_ol_lb_and_aged_battery_detailed(
        tl,
        require_opt_in=False,
        fail_on_invalid_snapshot=True,
        allow_unlabelled_peer_comparison=True,
    )
    all_adv = [*rapl_advisories, *ups_advisories]
    return {
        "schema": SCHEMA_VERSION,
        "incident_id": bundle.incident_id,
        "advisory_only": True,
        "live_actuator_writes": 0,
        "summary": {
            "rapl_hosts_scanned": rapl_hosts_scanned,
            "ups_snapshots_scanned": ups_snapshots_scanned,
            "total_findings": len(all_adv),
            "critical_count": sum(1 for f in all_adv if f.get("severity") == SEVERITY_CRITICAL),
            "warning_count": sum(1 for f in all_adv if f.get("severity") == SEVERITY_WARNING),
            "codes": sorted({str(f["code"]) for f in all_adv}),
        },
        "rapl_findings": rapl_advisories,
        "ups_findings": ups_advisories,
    }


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

    # Power-coupled step-load incidents (UPS ceiling, runtime cliff, thermal co-rise).
    power = [a for a in anomalies if a.code in POWER_INCIDENT_CODES]
    if power:
        earliest = min(power, key=lambda a: (a.offset_s or 0, a.anomaly_id))
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="POWER_STEP_LOAD",
                severity="critical" if any(a.severity == "critical" for a in power) else "high",
                ts_utc=earliest.ts_utc or tl.bundle.window.start_utc,
                offset_s=earliest.offset_s or 0,
                title="Power-Coupled Step-Load Incident",
                summary=(
                    f"{len(power)} UPS load, runtime, or power/thermal finding(s) in this window."
                ),
                evidence_bullets=tuple(a.detail for a in power),
            )
        )
        stage_num += 1

    # RAPL uncapped-burst & cooler dissipation risks (advisory only).
    rapl_risks = [a for a in anomalies if a.code in RAPL_THERMAL_CODES]
    if rapl_risks:
        earliest = min(rapl_risks, key=lambda a: (a.offset_s or 0, a.anomaly_id))
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="RAPL_THERMAL_RISK",
                severity="critical" if any(a.severity == "critical" for a in rapl_risks) else "warning",
                ts_utc=earliest.ts_utc or tl.bundle.window.start_utc,
                offset_s=earliest.offset_s or 0,
                title="RAPL Uncapped-Burst & Cooler Dissipation Risk",
                summary=(
                    f"{len(rapl_risks)} advisory RAPL PL1/PL2 thermal finding(s) "
                    "(advisory_only=True, live_actuator_writes=0)."
                ),
                evidence_bullets=tuple(a.detail for a in rapl_risks),
            )
        )
        stage_num += 1

    # UPS OL LB runtime cliff / OB LB / aged-battery health advisories.
    ups_batt = [a for a in anomalies if a.code in UPS_BATTERY_HEALTH_CODES]
    if ups_batt:
        earliest = min(ups_batt, key=lambda a: (a.offset_s or 0, a.anomaly_id))
        stages.append(
            CausalStage(
                stage_num=stage_num,
                phase="UPS_BATTERY_HEALTH",
                severity="critical" if any(a.severity == "critical" for a in ups_batt) else "warning",
                ts_utc=earliest.ts_utc or tl.bundle.window.start_utc,
                offset_s=earliest.offset_s or 0,
                title="UPS OL LB Runtime-Cliff & Battery Health Advisory",
                summary=(
                    f"{len(ups_batt)} UPS OL LB / OB LB / aged-battery finding(s) in this window."
                ),
                evidence_bullets=tuple(a.detail for a in ups_batt),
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
    anomalies.extend(_detect_ups_load_surges(tl))
    anomalies.extend(_detect_ups_runtime_cliffs(tl))
    coupling, coupling_anomalies = _detect_power_thermal_coupling(tl)
    anomalies.extend(coupling_anomalies)
    rapl_advisories, rapl_anomalies = _detect_rapl_uncapped_thermal(tl)
    anomalies.extend(rapl_anomalies)
    (
        ups_battery_advisories,
        ups_battery_anomalies,
        _,
        ups_battery_rejected,
    ) = _detect_ups_ol_lb_and_aged_battery_detailed(
        tl,
        require_opt_in=True,
        fail_on_invalid_snapshot=False,
        allow_unlabelled_peer_comparison=False,
    )
    anomalies.extend(ups_battery_anomalies)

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

    if coupling:
        summary_metrics["power_thermal_coupling"] = coupling
    if rapl_advisories:
        summary_metrics["rapl_thermal_advisories"] = rapl_advisories
    if ups_battery_advisories:
        summary_metrics["ups_battery_advisories"] = ups_battery_advisories
    if ups_battery_rejected > 0:
        summary_metrics["ups_battery_rejected_samples"] = ups_battery_rejected

    return AnalysisReport(
        timeline=tl,
        anomalies=tuple(anomalies),
        ups_lag_metrics=ups_lag_metrics,
        causal_chain=causal_chain,
        summary_metrics=summary_metrics,
    )
