"""Multi-track causal timeline ingestor and second-by-second time-aligner."""

from __future__ import annotations

import itertools
import math
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from .schema import (
    AuxSensorSample,
    FlightBundle,
    QbmThermalSample,
    RaplPowerSample,
    RunnerJobSpan,
    TimelineEvent,
    UpsSample,
    format_utc_timestamp,
)

# States that represent a direct observation (not interpolated or missing).
DIRECT_STATES = frozenset({"measured", "estimated", "inferred"})


@dataclass(frozen=True)
class AlignedPoint:
    epoch: float
    offset_s: int
    value: float | None
    state: str  # measured | estimated | inferred | interpolated | held | missing | quarantined
    source: str | None = None
    gap_s: float | None = None


@dataclass(frozen=True)
class AlignedSeries:
    track_id: str
    label: str
    unit: str
    points: tuple[AlignedPoint, ...]
    measured_count: int
    estimated_count: int
    inferred_count: int
    interpolated_count: int
    missing_count: int
    quarantined_count: int
    max_gap_s: float | None
    is_stale: bool
    min_value: float | None
    max_value: float | None
    mean_value: float | None

    @property
    def direct_count(self) -> int:
        return self.measured_count + self.estimated_count + self.inferred_count

    def value_at(self, idx: int) -> float | None:
        if 0 <= idx < len(self.points):
            return self.points[idx].value
        return None


@dataclass(frozen=True)
class HostThermalAligned:
    host: str
    temp_c: AlignedSeries
    x86_pkg_temp_c: AlignedSeries | None
    fan_rpm: AlignedSeries
    pwm1: AlignedSeries
    pwm1_enable: AlignedSeries
    guard_probes: tuple[QbmThermalSample, ...]
    peak_temp_c: float | None
    peak_temp_ts: str | None
    peak_temp_source: str | None
    baseline_temp_c: float | None
    max_dt_dt_c_per_s: float | None
    throttles_delta_total: float


@dataclass(frozen=True)
class UpsAligned:
    ups_id: str
    realpower_watts: AlignedSeries
    input_voltage: AlignedSeries
    load_pct: AlignedSeries
    runtime_s: AlignedSeries
    statuses: tuple[str | None, ...]
    status_states: tuple[str, ...]
    raw_samples: tuple[UpsSample, ...]
    runtime_quarantined: bool
    realpower_source: str | None


@dataclass(frozen=True)
class AlignedTimeline:
    bundle: FlightBundle
    grid_epochs: tuple[float, ...]
    grid_utc: tuple[str, ...]
    grid_offsets_s: tuple[int, ...]
    qbm_hosts: dict[str, HostThermalAligned]
    fleet_max_temp_c: AlignedSeries
    fleet_hot_host: tuple[str | None, ...]
    fleet_mean_rpm: AlignedSeries
    aux_sensors: dict[str, AlignedSeries]
    aux_sensor_meta: dict[str, dict[str, Any]]
    rapl_per_host_pkg_w: dict[str, AlignedSeries]
    rapl_per_host_psys_w: dict[str, AlignedSeries]
    rapl_fleet_pkg_w: AlignedSeries
    rapl_fleet_psys_w: AlignedSeries
    ups_tracks: dict[str, UpsAligned]
    active_jobs_total: tuple[int, ...]
    active_jobs_by_host: dict[str, tuple[int, ...]]
    events_by_index: dict[int, tuple[TimelineEvent, ...]]
    all_events: tuple[TimelineEvent, ...]
    all_jobs: tuple[RunnerJobSpan, ...]
    data_quality_summary: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def num_steps(self) -> int:
        return len(self.grid_epochs)

    def nearest_index(self, epoch: float) -> int:
        if not self.grid_epochs:
            return 0
        idx = round((epoch - self.grid_epochs[0]) / self.bundle.window.step_s)
        return max(0, min(len(self.grid_epochs) - 1, idx))


def _summarize_series(
    track_id: str,
    label: str,
    unit: str,
    points: list[AlignedPoint],
    *,
    raw_epochs: list[float],
    stale_gap_s: float,
) -> AlignedSeries:
    measured = sum(1 for p in points if p.state == "measured")
    estimated = sum(1 for p in points if p.state == "estimated")
    inferred = sum(1 for p in points if p.state == "inferred")
    interpolated = sum(1 for p in points if p.state in {"interpolated", "held"})
    missing = sum(1 for p in points if p.state == "missing")
    quarantined = sum(1 for p in points if p.state == "quarantined")

    valid_vals = [
        p.value
        for p in points
        if p.value is not None and p.state not in {"missing", "quarantined"}
    ]
    min_val = min(valid_vals) if valid_vals else None
    max_val = max(valid_vals) if valid_vals else None
    mean_val = (sum(valid_vals) / len(valid_vals)) if valid_vals else None

    max_gap: float | None = None
    if len(raw_epochs) >= 2:
        sorted_ep = sorted(raw_epochs)
        gaps = [b - a for a, b in itertools.pairwise(sorted_ep)]
        max_gap = max(gaps)
    elif len(raw_epochs) == 1 and points:
        span = points[-1].epoch - points[0].epoch
        max_gap = span if span > 0 else 0.0

    direct_total = measured + estimated + inferred
    is_stale = direct_total == 0 or (max_gap is not None and max_gap > stale_gap_s)

    return AlignedSeries(
        track_id=track_id,
        label=label,
        unit=unit,
        points=tuple(points),
        measured_count=measured,
        estimated_count=estimated,
        inferred_count=inferred,
        interpolated_count=interpolated,
        missing_count=missing,
        quarantined_count=quarantined,
        max_gap_s=round(max_gap, 3) if max_gap is not None else None,
        is_stale=is_stale,
        min_value=round(min_val, 4) if min_val is not None else None,
        max_value=round(max_val, 4) if max_val is not None else None,
        mean_value=round(mean_val, 4) if mean_val is not None else None,
    )


def _aggregate_direct_state(
    points: Sequence[AlignedPoint], *, require_all_direct: bool
) -> str:
    """Derive aggregate quality state without falsely upgrading estimated/inferred to measured."""
    direct_states = [p.state for p in points if p.state in DIRECT_STATES]
    if require_all_direct:
        if len(direct_states) != len(points):
            return "interpolated"
    elif not direct_states:
        return "interpolated"
    if all(st == "measured" for st in direct_states):
        return "measured"
    if "estimated" in direct_states and "inferred" not in direct_states:
        return "estimated"
    if "inferred" in direct_states:
        return "inferred"
    return "estimated"


def _align_numeric_samples(
    track_id: str,
    label: str,
    unit: str,
    samples: Sequence[tuple[float, float | None, str, str]],  # (epoch, value, quality, source)
    grid_epochs: tuple[float, ...],
    grid_offsets_s: tuple[int, ...],
    *,
    step_s: int,
    max_interp_gap_s: float,
    stale_gap_s: float,
    discrete: bool = False,
) -> AlignedSeries:
    """Align irregular numeric samples onto a uniform grid with explicit quality states."""
    # Deduplicate same-timestamp observations (prefer non-null, higher quality, later entry).
    quality_rank = {"measured": 4, "estimated": 3, "inferred": 2, "quarantined": 1, "missing": 0}
    dedup: dict[float, tuple[float, float | None, str, str]] = {}
    for ep, val, qual, src in samples:
        key = round(ep, 3)
        prev = dedup.get(key)
        if prev is None:
            dedup[key] = (ep, val, qual, src)
        else:
            prev_score = (prev[1] is not None, quality_rank.get(prev[2], 0))
            curr_score = (val is not None, quality_rank.get(qual, 0))
            if curr_score >= prev_score:
                dedup[key] = (ep, val, qual, src)

    ordered = sorted(dedup.values(), key=lambda x: x[0])

    # Split direct usable observations vs explicit missing/quarantined markers.
    usable = [s for s in ordered if s[1] is not None and s[2] not in {"missing", "quarantined"}]
    usable_epochs = [s[0] for s in usable]
    all_raw_epochs = [s[0] for s in usable]

    # Fast lookup for exact hits within half a step.
    half_step = 0.5 * step_s + 1e-6
    all_epochs = [s[0] for s in ordered]

    points: list[AlignedPoint] = []
    for ep, off in zip(grid_epochs, grid_offsets_s, strict=True):
        # 1. Check for exact/direct sample near grid point.
        exact_hit: tuple[float, float | None, str, str] | None = None
        if all_epochs:
            pos = bisect_right(all_epochs, ep)
            candidates: list[tuple[float, tuple[float, float | None, str, str]]] = []
            if pos > 0:
                d = abs(ep - ordered[pos - 1][0])
                if d <= half_step:
                    candidates.append((d, ordered[pos - 1]))
            if pos < len(ordered):
                d = abs(ordered[pos][0] - ep)
                if d <= half_step:
                    candidates.append((d, ordered[pos]))
            if candidates:
                candidates.sort(key=lambda c: c[0])
                exact_hit = candidates[0][1]

        if exact_hit is not None:
            s_ep, s_val, s_qual, s_src = exact_hit
            if s_qual == "quarantined":
                points.append(
                    AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=s_val,
                        state="quarantined",
                        source=s_src,
                        gap_s=0.0,
                    )
                )
                continue
            if s_val is None or s_qual == "missing":
                points.append(
                    AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=None,
                        state="missing",
                        source=s_src,
                        gap_s=None,
                    )
                )
                continue
            points.append(
                AlignedPoint(
                    epoch=ep,
                    offset_s=off,
                    value=round(s_val, 4),
                    state=s_qual if s_qual in DIRECT_STATES else "measured",
                    source=s_src,
                    gap_s=round(abs(ep - s_ep), 3),
                )
            )
            continue

        # 2. Otherwise check bounded interpolation / zero-order hold between bracketing usable samples.
        if len(usable_epochs) >= 2:
            idx = bisect_right(usable_epochs, ep)
            if 0 < idx < len(usable_epochs):
                left = usable[idx - 1]
                right = usable[idx]
                span = right[0] - left[0]
                if 0.0 < span <= max_interp_gap_s and left[1] is not None and right[1] is not None:
                    # Do NOT bridge across an explicit missing/quarantined marker between left and right!
                    blocked = any(
                        left[0] < s[0] < right[0] and (s[1] is None or s[2] in {"missing", "quarantined"})
                        for s in ordered
                    )
                    if not blocked:
                        nearest_gap = min(ep - left[0], right[0] - ep)
                        if discrete:
                            points.append(
                                AlignedPoint(
                                    epoch=ep,
                                    offset_s=off,
                                    value=round(left[1], 4),
                                    state="held",
                                    source=left[3],
                                    gap_s=round(ep - left[0], 3),
                                )
                            )
                        else:
                            frac = (ep - left[0]) / span
                            interp_val = left[1] + frac * (right[1] - left[1])
                            points.append(
                                AlignedPoint(
                                    epoch=ep,
                                    offset_s=off,
                                    value=round(interp_val, 4),
                                    state="interpolated",
                                    source=left[3],
                                    gap_s=round(nearest_gap, 3),
                                )
                            )
                        continue

        # 3. Check if all samples in the track are quarantined and bracket this timestamp.
        quar_samples = [s for s in ordered if s[2] == "quarantined"]
        if quar_samples and not usable:
            q_epochs = [s[0] for s in quar_samples]
            q_idx = bisect_right(q_epochs, ep)
            if 0 < q_idx < len(q_epochs):
                left_q = quar_samples[q_idx - 1]
                right_q = quar_samples[q_idx]
                if (right_q[0] - left_q[0]) <= max_interp_gap_s:
                    points.append(
                        AlignedPoint(
                            epoch=ep,
                            offset_s=off,
                            value=left_q[1],
                            state="quarantined",
                            source=left_q[3],
                            gap_s=round(min(ep - left_q[0], right_q[0] - ep), 3),
                        )
                    )
                    continue

        # 4. Otherwise explicitly missing (never zero-filled!).
        points.append(
            AlignedPoint(
                epoch=ep,
                offset_s=off,
                value=None,
                state="missing",
                source=None,
                gap_s=None,
            )
        )

    return _summarize_series(
        track_id,
        label,
        unit,
        points,
        raw_epochs=all_raw_epochs,
        stale_gap_s=stale_gap_s,
    )


def _align_string_statuses(
    samples: list[tuple[float, str | None, str]],  # (epoch, status, quality)
    grid_epochs: tuple[float, ...],
    *,
    step_s: int,
    max_hold_gap_s: float,
) -> tuple[tuple[str | None, ...], tuple[str, ...]]:
    ordered = sorted(samples, key=lambda x: x[0])
    epochs = [s[0] for s in ordered]
    half_step = 0.5 * step_s + 1e-6

    values: list[str | None] = []
    states: list[str] = []
    for ep in grid_epochs:
        hit: tuple[float, str | None, str] | None = None
        if epochs:
            pos = bisect_right(epochs, ep)
            if pos > 0 and abs(ep - ordered[pos - 1][0]) <= half_step:
                hit = ordered[pos - 1]
            elif pos < len(ordered) and abs(ordered[pos][0] - ep) <= half_step:
                hit = ordered[pos]
        if hit is not None:
            if hit[1] is None or hit[2] == "missing":
                values.append(None)
                states.append("missing")
            else:
                values.append(hit[1])
                states.append(hit[2] if hit[2] in DIRECT_STATES else "measured")
            continue

        if len(epochs) >= 2:
            pos = bisect_right(epochs, ep)
            if 0 < pos < len(epochs):
                left = ordered[pos - 1]
                right = ordered[pos]
                if (
                    left[1] is not None
                    and left[2] not in {"missing", "quarantined"}
                    and (right[0] - left[0]) <= max_hold_gap_s
                ):
                    values.append(left[1])
                    states.append("held")
                    continue

        values.append(None)
        states.append("missing")

    return tuple(values), tuple(states)


def _compute_max_slope(samples: list[tuple[float, float]]) -> float | None:
    if len(samples) < 2:
        return None
    ordered = sorted(samples, key=lambda x: x[0])
    max_slope: float | None = None
    for (t0, v0), (t1, v1) in itertools.pairwise(ordered):
        dt = t1 - t0
        if dt >= 1.0:
            slope = (v1 - v0) / dt
            if max_slope is None or slope > max_slope:
                max_slope = slope
    return round(max_slope, 4) if max_slope is not None else None


def align_bundle(bundle: FlightBundle) -> AlignedTimeline:
    """Ingest and time-align all tracks of a ``FlightBundle`` onto a unified grid."""
    win = bundle.window
    th = bundle.thresholds
    step_s = win.step_s

    n_steps = math.floor((win.end_epoch - win.start_epoch) / step_s) + 1
    grid_epochs = tuple(win.start_epoch + i * step_s for i in range(n_steps))
    grid_utc = tuple(format_utc_timestamp(ep) for ep in grid_epochs)
    grid_offsets_s = tuple(i * step_s for i in range(n_steps))

    # --- 1. QBM Thermal & Fan RPM/PWM ---
    thermal_by_host: dict[str, list[QbmThermalSample]] = defaultdict(list)
    for qbm_sample in bundle.qbm_thermal:
        thermal_by_host[qbm_sample.host].append(qbm_sample)

    qbm_hosts: dict[str, HostThermalAligned] = {}
    for host in sorted(thermal_by_host):
        host_samples = thermal_by_host[host]
        primary_samples = [s for s in host_samples if s.sensor_channel == "primary"]
        probe_samples = [s for s in host_samples if s.sensor_channel != "primary"]
        curve_samples = primary_samples if primary_samples else host_samples

        temp_series = _align_numeric_samples(
            f"qbm.{host}.temp_c",
            f"{host} CPU Temp",
            "°C",
            [(s.epoch, s.temp_c, s.quality, s.source) for s in curve_samples if s.temp_c is not None or s.quality in {"missing", "quarantined"}],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )

        pkg_temp_inputs = [
            (s.epoch, s.x86_pkg_temp_c, s.quality, s.source)
            for s in curve_samples
            if s.x86_pkg_temp_c is not None
        ]
        pkg_temp_series = (
            _align_numeric_samples(
                f"qbm.{host}.x86_pkg_temp_c",
                f"{host} x86_pkg_temp",
                "°C",
                pkg_temp_inputs,
                grid_epochs,
                grid_offsets_s,
                step_s=step_s,
                max_interp_gap_s=th.max_interp_gap_s,
                stale_gap_s=th.stale_sample_gap_s,
            )
            if pkg_temp_inputs
            else None
        )

        rpm_series = _align_numeric_samples(
            f"qbm.{host}.fan_rpm",
            f"{host} Fan RPM",
            "RPM",
            [(s.epoch, s.fan_rpm, s.quality, s.source) for s in curve_samples if s.fan_rpm is not None or s.quality == "missing"],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )

        pwm1_series = _align_numeric_samples(
            f"qbm.{host}.pwm1",
            f"{host} PWM1",
            "pwm",
            [(s.epoch, float(s.pwm1) if s.pwm1 is not None else None, s.quality, s.source) for s in curve_samples if s.pwm1 is not None],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
            discrete=True,
        )

        pwm_en_series = _align_numeric_samples(
            f"qbm.{host}.pwm1_enable",
            f"{host} PWM1 Enable",
            "mode",
            [
                (s.epoch, float(s.pwm1_enable) if s.pwm1_enable is not None else None, s.quality, s.source)
                for s in curve_samples
                if s.pwm1_enable is not None
            ],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
            discrete=True,
        )

        # Peak temp across ALL valid samples (including guard SSH probes).
        valid_temp_samples = [
            s
            for s in host_samples
            if s.temp_c is not None and s.quality not in {"missing", "quarantined"}
        ]
        peak_sample = max(valid_temp_samples, key=lambda s: s.temp_c or -999.0) if valid_temp_samples else None
        # Baseline temp from earliest primary sample (or earliest valid sample).
        valid_primary = [
            s
            for s in curve_samples
            if s.temp_c is not None and s.quality not in {"missing", "quarantined"}
        ]
        baseline_sample = min(valid_primary, key=lambda s: s.epoch) if valid_primary else None
        slope_pairs = [(s.epoch, s.temp_c) for s in valid_primary if s.temp_c is not None]
        throttles_total = sum(s.throttles_delta or 0.0 for s in host_samples)

        qbm_hosts[host] = HostThermalAligned(
            host=host,
            temp_c=temp_series,
            x86_pkg_temp_c=pkg_temp_series,
            fan_rpm=rpm_series,
            pwm1=pwm1_series,
            pwm1_enable=pwm_en_series,
            guard_probes=tuple(sorted(probe_samples, key=lambda s: s.epoch)),
            peak_temp_c=peak_sample.temp_c if peak_sample else None,
            peak_temp_ts=peak_sample.ts if peak_sample else None,
            peak_temp_source=peak_sample.source if peak_sample else None,
            baseline_temp_c=baseline_sample.temp_c if baseline_sample else None,
            max_dt_dt_c_per_s=_compute_max_slope(slope_pairs),
            throttles_delta_total=round(throttles_total, 3),
        )

    # Fleet aggregate thermal & RPM
    fleet_temp_pts: list[AlignedPoint] = []
    fleet_hot_hosts: list[str | None] = []
    fleet_rpm_pts: list[AlignedPoint] = []
    fleet_temp_raw_epochs: list[float] = []
    fleet_rpm_raw_epochs: list[float] = []

    for i, (ep, off) in enumerate(zip(grid_epochs, grid_offsets_s, strict=True)):
        host_temps: list[tuple[float, str, AlignedPoint]] = []
        for h, ht in qbm_hosts.items():
            pt = ht.temp_c.points[i]
            if pt.value is not None and pt.state not in {"missing", "quarantined"}:
                host_temps.append((pt.value, h, pt))
        # Also include exact-second guard probes if they exceed primary curve at that second!
        for h, ht in qbm_hosts.items():
            for probe in ht.guard_probes:
                if (
                    probe.temp_c is not None
                    and probe.quality not in {"missing", "quarantined"}
                    and abs(probe.epoch - ep) <= 0.5 * step_s + 1e-6
                ):
                    probe_pt = AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=probe.temp_c,
                        state=probe.quality if probe.quality in DIRECT_STATES else "measured",
                        source=probe.source,
                        gap_s=0.0,
                    )
                    host_temps.append((probe.temp_c, h, probe_pt))

        if host_temps:
            max_val, hot_h, hot_pt = max(host_temps, key=lambda x: x[0])
            fleet_temp_pts.append(
                AlignedPoint(
                    epoch=ep,
                    offset_s=off,
                    value=round(max_val, 3),
                    state=hot_pt.state,
                    source=hot_pt.source,
                    gap_s=hot_pt.gap_s,
                )
            )
            fleet_hot_hosts.append(hot_h)
            if hot_pt.state in DIRECT_STATES:
                fleet_temp_raw_epochs.append(ep)
        else:
            fleet_temp_pts.append(AlignedPoint(epoch=ep, offset_s=off, value=None, state="missing"))
            fleet_hot_hosts.append(None)

        host_rpms: list[AlignedPoint] = []
        for ht in qbm_hosts.values():
            pt = ht.fan_rpm.points[i]
            if pt.value is not None and pt.state not in {"missing", "quarantined"}:
                host_rpms.append(pt)
        if host_rpms:
            avg_rpm = sum(p.value for p in host_rpms if p.value is not None) / len(host_rpms)
            any_direct = any(p.state in DIRECT_STATES for p in host_rpms)
            state = _aggregate_direct_state(host_rpms, require_all_direct=False)
            if any_direct:
                fleet_rpm_raw_epochs.append(ep)
            fleet_rpm_pts.append(
                AlignedPoint(
                    epoch=ep,
                    offset_s=off,
                    value=round(avg_rpm, 2),
                    state=state,
                    source=host_rpms[0].source,
                    gap_s=0.0 if any_direct else min((p.gap_s or 0.0) for p in host_rpms),
                )
            )
        else:
            fleet_rpm_pts.append(AlignedPoint(epoch=ep, offset_s=off, value=None, state="missing"))

    fleet_max_temp_c = _summarize_series(
        "fleet.max_temp_c",
        "Fleet Max CPU Temp",
        "°C",
        fleet_temp_pts,
        raw_epochs=fleet_temp_raw_epochs,
        stale_gap_s=th.stale_sample_gap_s,
    )
    fleet_mean_rpm = _summarize_series(
        "fleet.mean_fan_rpm",
        "Fleet Mean Fan RPM",
        "RPM",
        fleet_rpm_pts,
        raw_epochs=fleet_rpm_raw_epochs,
        stale_gap_s=th.stale_sample_gap_s,
    )

    # --- 2. Auxiliary Sensors ---
    aux_by_id: dict[str, list[AuxSensorSample]] = defaultdict(list)
    for aux_sample in bundle.aux_sensors:
        aux_by_id[aux_sample.sensor_id].append(aux_sample)

    aux_sensors: dict[str, AlignedSeries] = {}
    aux_sensor_meta: dict[str, dict[str, Any]] = {}
    for sid in sorted(aux_by_id):
        aux_list = aux_by_id[sid]
        first = aux_list[0]
        aux_sensors[sid] = _align_numeric_samples(
            f"aux.{sid}",
            f"{first.host} {first.metric}",
            first.unit,
            [(s.epoch, s.value, s.quality, s.source) for s in aux_list],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=max(th.max_interp_gap_s, 360.0),  # aux 5m poll sensors still tracked
            stale_gap_s=max(th.stale_sample_gap_s, 360.0),
        )
        raw_vals = [s.value for s in aux_list if s.value is not None]
        aux_sensor_meta[sid] = {
            "sensor_id": sid,
            "host": first.host,
            "metric": first.metric,
            "unit": first.unit,
            "source": first.source,
            "sample_count": len(aux_list),
            "qualities": sorted({s.quality for s in aux_list}),
            "raw_values": raw_vals,
        }

    # --- 3. RAPL Package & PSYS Power ---
    rapl_by_host: dict[str, list[RaplPowerSample]] = defaultdict(list)
    for rapl_sample in bundle.rapl_power:
        rapl_by_host[rapl_sample.host].append(rapl_sample)

    rapl_per_host_pkg_w: dict[str, AlignedSeries] = {}
    rapl_per_host_psys_w: dict[str, AlignedSeries] = {}
    for host in sorted(rapl_by_host):
        rapl_list = rapl_by_host[host]
        rapl_per_host_pkg_w[host] = _align_numeric_samples(
            f"rapl.{host}.pkg_w",
            f"{host} RAPL pkg",
            "W",
            [(s.epoch, s.pkg_watts, s.quality, s.source) for s in rapl_list],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )
        rapl_per_host_psys_w[host] = _align_numeric_samples(
            f"rapl.{host}.psys_w",
            f"{host} RAPL psys",
            "W",
            [(s.epoch, s.psys_watts, s.quality, s.source) for s in rapl_list],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )

    # Aggregate fleet RAPL: use explicit qbm8_sum if it's the only host, else sum non-aggregate hosts.
    # Require full cohort coverage at each timestamp; never silently sum a partial subset of hosts.
    agg_keys = {"qbm8_sum", "fleet_sum", "all_qbm"}
    member_hosts = [h for h in sorted(rapl_by_host) if h not in agg_keys]
    if not member_hosts and rapl_by_host:
        sole_key = next(iter(sorted(rapl_by_host)))
        rapl_fleet_pkg_w = rapl_per_host_pkg_w[sole_key]
        rapl_fleet_psys_w = rapl_per_host_psys_w[sole_key]
    else:
        pkg_pts: list[AlignedPoint] = []
        psys_pts: list[AlignedPoint] = []
        pkg_raw_ep: list[float] = []
        psys_raw_ep: list[float] = []
        expected_hosts = len(member_hosts)
        for i, (ep, off) in enumerate(zip(grid_epochs, grid_offsets_s, strict=True)):
            p_vals = [
                rapl_per_host_pkg_w[h].points[i]
                for h in member_hosts
                if rapl_per_host_pkg_w[h].points[i].value is not None
                and rapl_per_host_pkg_w[h].points[i].state not in {"missing", "quarantined"}
            ]
            if expected_hosts > 0 and len(p_vals) == expected_hosts:
                direct = all(p.state in DIRECT_STATES for p in p_vals)
                if direct:
                    pkg_raw_ep.append(ep)
                pkg_pts.append(
                    AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=round(sum(p.value or 0.0 for p in p_vals), 2),
                        state=_aggregate_direct_state(p_vals, require_all_direct=True),
                        source=p_vals[0].source,
                        gap_s=0.0 if direct else max((p.gap_s or 0.0) for p in p_vals),
                    )
                )
            else:
                pkg_pts.append(
                    AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=None,
                        state="missing",
                        source=(
                            f"partial_cohort:{len(p_vals)}/{expected_hosts}"
                            if 0 < len(p_vals) < expected_hosts
                            else None
                        ),
                    )
                )

            s_vals = [
                rapl_per_host_psys_w[h].points[i]
                for h in member_hosts
                if rapl_per_host_psys_w[h].points[i].value is not None
                and rapl_per_host_psys_w[h].points[i].state not in {"missing", "quarantined"}
            ]
            if expected_hosts > 0 and len(s_vals) == expected_hosts:
                direct = all(p.state in DIRECT_STATES for p in s_vals)
                if direct:
                    psys_raw_ep.append(ep)
                psys_pts.append(
                    AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=round(sum(p.value or 0.0 for p in s_vals), 2),
                        state=_aggregate_direct_state(s_vals, require_all_direct=True),
                        source=s_vals[0].source,
                        gap_s=0.0 if direct else max((p.gap_s or 0.0) for p in s_vals),
                    )
                )
            else:
                psys_pts.append(
                    AlignedPoint(
                        epoch=ep,
                        offset_s=off,
                        value=None,
                        state="missing",
                        source=(
                            f"partial_cohort:{len(s_vals)}/{expected_hosts}"
                            if 0 < len(s_vals) < expected_hosts
                            else None
                        ),
                    )
                )

        rapl_fleet_pkg_w = _summarize_series(
            "rapl.fleet.pkg_w",
            "QBM Fleet RAPL Package Power",
            "W",
            pkg_pts,
            raw_epochs=pkg_raw_ep,
            stale_gap_s=th.stale_sample_gap_s,
        )
        rapl_fleet_psys_w = _summarize_series(
            "rapl.fleet.psys_w",
            "QBM Fleet RAPL PSYS Power",
            "W",
            psys_pts,
            raw_epochs=psys_raw_ep,
            stale_gap_s=th.stale_sample_gap_s,
        )

    # --- 4. UPS Telemetry ---
    ups_by_id: dict[str, list[UpsSample]] = defaultdict(list)
    for ups_sample in bundle.ups:
        ups_by_id[ups_sample.ups_id].append(ups_sample)

    ups_tracks: dict[str, UpsAligned] = {}
    for uid in sorted(ups_by_id):
        u_list = ups_by_id[uid]
        rp_src = next((s.realpower_source for s in u_list if s.realpower_source), None)
        rt_quar = any(s.runtime_quarantined for s in u_list)

        rp_samples: list[tuple[float, float | None, str, str]] = []
        for s in u_list:
            q = s.quality
            if s.realpower_watts is None:
                q = "missing"
            elif s.realpower_source == "estimated" and q == "measured":
                q = "estimated"
            rp_samples.append((s.epoch, s.realpower_watts, q, s.source))

        rp_series = _align_numeric_samples(
            f"ups.{uid}.realpower_w",
            f"{uid} Real Power",
            "W",
            rp_samples,
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )
        vin_series = _align_numeric_samples(
            f"ups.{uid}.input_voltage_v",
            f"{uid} Input Voltage",
            "V",
            [(s.epoch, s.input_voltage, s.quality if s.input_voltage is not None else "missing", s.source) for s in u_list],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )
        load_series = _align_numeric_samples(
            f"ups.{uid}.load_pct",
            f"{uid} Load %",
            "%",
            [(s.epoch, s.load_pct, s.quality if s.load_pct is not None else "missing", s.source) for s in u_list],
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )
        rt_inputs: list[tuple[float, float | None, str, str]] = []
        for s in u_list:
            if s.runtime_quarantined:
                rt_inputs.append((s.epoch, s.runtime_raw_s, "quarantined", s.source))
            elif s.runtime_s is None:
                rt_inputs.append((s.epoch, None, "missing", s.source))
            else:
                rt_inputs.append((s.epoch, s.runtime_s, s.quality, s.source))
        rt_series = _align_numeric_samples(
            f"ups.{uid}.runtime_s",
            f"{uid} Runtime",
            "s",
            rt_inputs,
            grid_epochs,
            grid_offsets_s,
            step_s=step_s,
            max_interp_gap_s=th.max_interp_gap_s,
            stale_gap_s=th.stale_sample_gap_s,
        )
        statuses, status_states = _align_string_statuses(
            [(s.epoch, s.status, s.quality) for s in u_list],
            grid_epochs,
            step_s=step_s,
            max_hold_gap_s=th.max_interp_gap_s,
        )
        ups_tracks[uid] = UpsAligned(
            ups_id=uid,
            realpower_watts=rp_series,
            input_voltage=vin_series,
            load_pct=load_series,
            runtime_s=rt_series,
            statuses=statuses,
            status_states=status_states,
            raw_samples=tuple(u_list),
            runtime_quarantined=rt_quar,
            realpower_source=rp_src,
        )

    # --- 5. Runner Job Execution Spans ---
    active_total = [0] * n_steps
    active_by_host: dict[str, list[int]] = defaultdict(lambda: [0] * n_steps)
    for job in bundle.runner_jobs:
        if job.status.lower() == "queued" or job.started_epoch is None:
            continue
        j_start = job.started_epoch
        j_end = job.completed_epoch if job.completed_epoch is not None else win.end_epoch
        for i, ep in enumerate(grid_epochs):
            # Half-open [start, end) avoids double-counting back-to-back jobs handing off
            # a runner slot on the exact same second (preserve zero-duration point spans).
            is_active = (j_start == j_end and ep == j_start) or (
                job.completed_epoch is None and j_start <= ep <= j_end
            ) or (j_start <= ep < j_end)
            if is_active:
                active_total[i] += 1
                if job.host:
                    active_by_host[job.host][i] += 1

    # --- 6. Discrete Systemd / Guard Events ---
    events_by_idx: dict[int, list[TimelineEvent]] = defaultdict(list)
    for ev in bundle.events:
        if win.start_epoch - step_s <= ev.epoch <= win.end_epoch + step_s:
            idx = round((ev.epoch - win.start_epoch) / step_s)
            idx = max(0, min(n_steps - 1, idx))
            events_by_idx[idx].append(ev)

    # --- 7. Data Quality Summary ---
    quality_summary: dict[str, dict[str, Any]] = {}
    for key, series in (
        ("fleet_max_temp_c", fleet_max_temp_c),
        ("fleet_mean_rpm", fleet_mean_rpm),
        ("rapl_fleet_pkg_w", rapl_fleet_pkg_w),
        ("rapl_fleet_psys_w", rapl_fleet_psys_w),
    ):
        quality_summary[key] = _series_quality_dict(series)
    for uid, ut in ups_tracks.items():
        quality_summary[f"ups.{uid}.realpower_w"] = _series_quality_dict(ut.realpower_watts)
    for sid, ser in aux_sensors.items():
        quality_summary[f"aux.{sid}"] = _series_quality_dict(ser)

    return AlignedTimeline(
        bundle=bundle,
        grid_epochs=grid_epochs,
        grid_utc=grid_utc,
        grid_offsets_s=grid_offsets_s,
        qbm_hosts=qbm_hosts,
        fleet_max_temp_c=fleet_max_temp_c,
        fleet_hot_host=tuple(fleet_hot_hosts),
        fleet_mean_rpm=fleet_mean_rpm,
        aux_sensors=aux_sensors,
        aux_sensor_meta=aux_sensor_meta,
        rapl_per_host_pkg_w=rapl_per_host_pkg_w,
        rapl_per_host_psys_w=rapl_per_host_psys_w,
        rapl_fleet_pkg_w=rapl_fleet_pkg_w,
        rapl_fleet_psys_w=rapl_fleet_psys_w,
        ups_tracks=ups_tracks,
        active_jobs_total=tuple(active_total),
        active_jobs_by_host={h: tuple(v) for h, v in sorted(active_by_host.items())},
        events_by_index={idx: tuple(evs) for idx, evs in sorted(events_by_idx.items())},
        all_events=bundle.events,
        all_jobs=bundle.runner_jobs,
        data_quality_summary=quality_summary,
    )


def _series_quality_dict(series: AlignedSeries) -> dict[str, Any]:
    partial_missing = sum(
        1
        for p in series.points
        if p.state == "missing" and p.source is not None and p.source.startswith("partial_cohort:")
    )
    out: dict[str, Any] = {
        "track_id": series.track_id,
        "unit": series.unit,
        "measured": series.measured_count,
        "estimated": series.estimated_count,
        "inferred": series.inferred_count,
        "interpolated": series.interpolated_count,
        "missing": series.missing_count,
        "quarantined": series.quarantined_count,
        "max_gap_s": series.max_gap_s,
        "is_stale": series.is_stale,
    }
    if partial_missing > 0:
        out["partial_cohort_missing"] = partial_missing
    return out
