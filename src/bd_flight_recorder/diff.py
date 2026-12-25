"""Incident diff engine comparing two Flight Recorder analysis windows."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .anomalies import AnalysisReport


@dataclass(frozen=True)
class HostTempDiff:
    host: str
    before_peak_c: float | None
    after_peak_c: float | None
    delta_c: float | None
    before_mean_rpm: float | None
    after_mean_rpm: float | None
    delta_rpm: float | None


@dataclass(frozen=True)
class UpsLagDiff:
    ups_id: str
    before_lag_s: int | None
    after_lag_s: int | None
    delta_lag_s: int | None
    before_r_zero: float | None
    after_r_zero: float | None
    before_peak_delta_w: float | None
    after_peak_delta_w: float | None


@dataclass(frozen=True)
class IncidentDiff:
    before_id: str
    after_id: str
    before_title: str
    after_title: str
    peak_temp_before_c: float | None
    peak_temp_after_c: float | None
    peak_temp_delta_c: float | None
    peak_host_before: str | None
    peak_host_after: str | None
    mean_rpm_before: float | None
    mean_rpm_after: float | None
    mean_rpm_delta: float | None
    rpm_response_before: float | None
    rpm_response_after: float | None
    rpm_response_delta: float | None
    peak_psys_before_w: float | None
    peak_psys_after_w: float | None
    peak_psys_delta_w: float | None
    kill_latency_before_s: float | None
    kill_latency_after_s: float | None
    kill_latency_delta_s: float | None
    kill_sla_breached_before: bool
    kill_sla_breached_after: bool
    host_diffs: tuple[HostTempDiff, ...]
    ups_lag_diffs: tuple[UpsLagDiff, ...]
    added_anomaly_codes: tuple[str, ...]
    resolved_anomaly_codes: tuple[str, ...]
    persistent_anomaly_codes: tuple[str, ...]
    critical_count_before: int
    critical_count_after: int
    verdict: str  # REGRESSION | IMPROVEMENT | MIXED | EQUIVALENT
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "before_id": self.before_id,
            "after_id": self.after_id,
            "before_title": self.before_title,
            "after_title": self.after_title,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "peak_temp": {
                "before_c": self.peak_temp_before_c,
                "after_c": self.peak_temp_after_c,
                "delta_c": self.peak_temp_delta_c,
                "before_host": self.peak_host_before,
                "after_host": self.peak_host_after,
            },
            "fan_rpm": {
                "mean_before": self.mean_rpm_before,
                "mean_after": self.mean_rpm_after,
                "mean_delta": self.mean_rpm_delta,
                "response_span_before": self.rpm_response_before,
                "response_span_after": self.rpm_response_after,
                "response_span_delta": self.rpm_response_delta,
            },
            "rapl_psys": {
                "peak_before_w": self.peak_psys_before_w,
                "peak_after_w": self.peak_psys_after_w,
                "peak_delta_w": self.peak_psys_delta_w,
            },
            "kill_latency": {
                "before_s": self.kill_latency_before_s,
                "after_s": self.kill_latency_after_s,
                "delta_s": self.kill_latency_delta_s,
                "sla_breached_before": self.kill_sla_breached_before,
                "sla_breached_after": self.kill_sla_breached_after,
            },
            "host_diffs": [
                {
                    "host": h.host,
                    "before_peak_c": h.before_peak_c,
                    "after_peak_c": h.after_peak_c,
                    "delta_c": h.delta_c,
                    "before_mean_rpm": h.before_mean_rpm,
                    "after_mean_rpm": h.after_mean_rpm,
                    "delta_rpm": h.delta_rpm,
                }
                for h in self.host_diffs
            ],
            "ups_lag_diffs": [
                {
                    "ups_id": u.ups_id,
                    "before_lag_s": u.before_lag_s,
                    "after_lag_s": u.after_lag_s,
                    "delta_lag_s": u.delta_lag_s,
                    "before_r_zero": u.before_r_zero,
                    "after_r_zero": u.after_r_zero,
                    "before_peak_delta_w": u.before_peak_delta_w,
                    "after_peak_delta_w": u.after_peak_delta_w,
                }
                for u in self.ups_lag_diffs
            ],
            "anomalies": {
                "added": list(self.added_anomaly_codes),
                "resolved": list(self.resolved_anomaly_codes),
                "persistent": list(self.persistent_anomaly_codes),
                "critical_before": self.critical_count_before,
                "critical_after": self.critical_count_after,
            },
        }


def _opt_sub(after: float | None, before: float | None, digits: int = 3) -> float | None:
    if after is None or before is None:
        return None
    return round(after - before, digits)


def diff_reports(before: AnalysisReport, after: AnalysisReport) -> IncidentDiff:
    """Compare two analyzed incident/canary windows and compute quantitative deltas."""
    bm = before.summary_metrics
    am = after.summary_metrics

    peak_temp_b = bm.get("peak_temp_c")
    peak_temp_a = am.get("peak_temp_c")
    peak_temp_delta = _opt_sub(peak_temp_a, peak_temp_b, 2)

    mean_rpm_b = bm.get("fleet_mean_rpm")
    mean_rpm_a = am.get("fleet_mean_rpm")
    mean_rpm_delta = _opt_sub(mean_rpm_a, mean_rpm_b, 1)

    rpm_resp_b = bm.get("max_host_rpm_delta")
    rpm_resp_a = am.get("max_host_rpm_delta")
    rpm_resp_delta = _opt_sub(rpm_resp_a, rpm_resp_b, 1)

    psys_b = bm.get("peak_rapl_psys_w")
    psys_a = am.get("peak_rapl_psys_w")
    psys_delta = _opt_sub(psys_a, psys_b, 2)

    kill_b = bm.get("kill_internal_s")
    kill_a = am.get("kill_internal_s")
    kill_delta = _opt_sub(kill_a, kill_b, 3)

    sla_b = bool(before.anomalies_by_code("KILL_SLA_BREACH"))
    sla_a = bool(after.anomalies_by_code("KILL_SLA_BREACH"))

    # Per-host comparison
    all_hosts = sorted(set(before.timeline.qbm_hosts) | set(after.timeline.qbm_hosts))
    host_diffs: list[HostTempDiff] = []
    for h in all_hosts:
        hb = before.timeline.qbm_hosts.get(h)
        ha = after.timeline.qbm_hosts.get(h)
        tb = hb.peak_temp_c if hb else None
        ta = ha.peak_temp_c if ha else None
        rb = hb.fan_rpm.mean_value if hb else None
        ra = ha.fan_rpm.mean_value if ha else None
        host_diffs.append(
            HostTempDiff(
                host=h,
                before_peak_c=round(tb, 2) if tb is not None else None,
                after_peak_c=round(ta, 2) if ta is not None else None,
                delta_c=_opt_sub(ta, tb, 2),
                before_mean_rpm=round(rb, 1) if rb is not None else None,
                after_mean_rpm=round(ra, 1) if ra is not None else None,
                delta_rpm=_opt_sub(ra, rb, 1),
            )
        )

    # Per-UPS lag comparison
    all_ups = sorted(set(before.ups_lag_metrics) | set(after.ups_lag_metrics))
    ups_diffs: list[UpsLagDiff] = []
    for uid in all_ups:
        ub = before.ups_lag_metrics.get(uid)
        ua = after.ups_lag_metrics.get(uid)
        lb = ub.best_lag_s if ub and ub.telemetry_available else None
        la = ua.best_lag_s if ua and ua.telemetry_available else None
        dl = (la - lb) if (la is not None and lb is not None) else None
        ups_diffs.append(
            UpsLagDiff(
                ups_id=uid,
                before_lag_s=lb,
                after_lag_s=la,
                delta_lag_s=dl,
                before_r_zero=ub.r_zero if ub else None,
                after_r_zero=ua.r_zero if ua else None,
                before_peak_delta_w=ub.peak_delta_at_burst_w if ub else None,
                after_peak_delta_w=ua.peak_delta_at_burst_w if ua else None,
            )
        )

    codes_b = set(bm.get("anomaly_codes", []))
    codes_a = set(am.get("anomaly_codes", []))
    added = tuple(sorted(codes_a - codes_b))
    resolved = tuple(sorted(codes_b - codes_a))
    persistent = tuple(sorted(codes_a & codes_b))

    crit_b = int(bm["anomaly_counts"]["critical"])
    crit_a = int(am["anomaly_counts"]["critical"])

    # Determine regression vs improvement verdict.
    regressions: list[str] = []
    improvements: list[str] = []

    if peak_temp_delta is not None:
        if peak_temp_delta >= 3.0:
            regressions.append(f"Peak CPU temp rose +{peak_temp_delta:.1f}°C ({peak_temp_b:.1f}°C -> {peak_temp_a:.1f}°C)")
        elif peak_temp_delta <= -3.0:
            improvements.append(f"Peak CPU temp dropped {peak_temp_delta:.1f}°C ({peak_temp_b:.1f}°C -> {peak_temp_a:.1f}°C)")

    if crit_a > crit_b:
        regressions.append(f"Critical anomalies increased ({crit_b} -> {crit_a})")
    elif crit_a < crit_b:
        improvements.append(f"Critical anomalies reduced ({crit_b} -> {crit_a})")

    if sla_a and not sla_b:
        regressions.append(f"New kill SLA breach introduced ({_fmt_num(kill_a, '.3f', 's')})")
    elif sla_b and not sla_a:
        improvements.append(
            f"Kill SLA breach resolved ({_fmt_num(kill_b, '.3f', 's')} -> "
            + (f"{kill_a:.3f}s)" if kill_a is not None else "no trip)")
        )
    elif kill_delta is not None:
        if kill_delta >= 0.5:
            regressions.append(f"Kill latency worsened +{kill_delta:.3f}s ({kill_b:.3f}s -> {kill_a:.3f}s)")
        elif kill_delta <= -0.5:
            improvements.append(f"Kill latency improved {kill_delta:.3f}s ({kill_b:.3f}s -> {kill_a:.3f}s)")

    if "MANUAL_PWM_FAN_LOCK" in added:
        regressions.append("Manual PWM fan lock introduced")
    elif "MANUAL_PWM_FAN_LOCK" in resolved:
        improvements.append("Manual PWM fan lock eliminated")

    for u in ups_diffs:
        if u.delta_lag_s is not None:
            if u.delta_lag_s >= 10:
                regressions.append(f"{u.ups_id} meter lag increased +{u.delta_lag_s}s ({u.before_lag_s}s -> {u.after_lag_s}s)")
            elif u.delta_lag_s <= -10:
                improvements.append(f"{u.ups_id} meter lag reduced {u.delta_lag_s}s ({u.before_lag_s}s -> {u.after_lag_s}s)")

    if regressions and not improvements:
        verdict = "REGRESSION"
    elif improvements and not regressions:
        verdict = "IMPROVEMENT"
    elif regressions and improvements:
        verdict = "MIXED"
    else:
        verdict = "EQUIVALENT"

    reasons = tuple(regressions + improvements) or ("No material thermal, fan, kill-SLA, or UPS-lag delta detected.",)

    return IncidentDiff(
        before_id=before.timeline.bundle.incident_id,
        after_id=after.timeline.bundle.incident_id,
        before_title=before.timeline.bundle.title,
        after_title=after.timeline.bundle.title,
        peak_temp_before_c=peak_temp_b,
        peak_temp_after_c=peak_temp_a,
        peak_temp_delta_c=peak_temp_delta,
        peak_host_before=bm.get("peak_temp_host"),
        peak_host_after=am.get("peak_temp_host"),
        mean_rpm_before=mean_rpm_b,
        mean_rpm_after=mean_rpm_a,
        mean_rpm_delta=mean_rpm_delta,
        rpm_response_before=rpm_resp_b,
        rpm_response_after=rpm_resp_a,
        rpm_response_delta=rpm_resp_delta,
        peak_psys_before_w=psys_b,
        peak_psys_after_w=psys_a,
        peak_psys_delta_w=psys_delta,
        kill_latency_before_s=kill_b,
        kill_latency_after_s=kill_a,
        kill_latency_delta_s=kill_delta,
        kill_sla_breached_before=sla_b,
        kill_sla_breached_after=sla_a,
        host_diffs=tuple(host_diffs),
        ups_lag_diffs=tuple(ups_diffs),
        added_anomaly_codes=added,
        resolved_anomaly_codes=resolved,
        persistent_anomaly_codes=persistent,
        critical_count_before=crit_b,
        critical_count_after=crit_a,
        verdict=verdict,
        reasons=reasons,
    )


def _fmt_num(val: float | int | None, fmt: str = ".1f", suffix: str = "") -> str:
    if val is None:
        return "N/A"
    return f"{val:{fmt}}{suffix}"


def _fmt_delta(val: float | int | None, fmt: str = "+.1f", suffix: str = "") -> str:
    if val is None:
        return "N/A"
    return f"{val:{fmt}}{suffix}"


def format_diff_terminal(diff: IncidentDiff) -> str:
    """Format an ``IncidentDiff`` into a readable terminal report."""
    lines: list[str] = []
    sep = "=" * 86
    lines.append(sep)
    lines.append(f"BOYLENET FLIGHT RECORDER DIFF | VERDICT: {diff.verdict}")
    lines.append(f"  BEFORE: {diff.before_id} — {diff.before_title}")
    lines.append(f"  AFTER : {diff.after_id} — {diff.after_title}")
    lines.append(sep)

    lines.append("\n[KEY METRIC DELTAS]")
    lines.append(f"  {'Metric':<28} {'Before':>16} {'After':>16} {'Delta':>16}")
    lines.append("  " + "-" * 78)
    lines.append(
        f"  {'Peak CPU Temp (°C)':<28} "
        f"{_fmt_num(diff.peak_temp_before_c, '.1f', '°C'):>16} "
        f"{_fmt_num(diff.peak_temp_after_c, '.1f', '°C'):>16} "
        f"{_fmt_delta(diff.peak_temp_delta_c, '+.1f', '°C'):>16}"
    )
    lines.append(
        f"  {'Fleet Mean Fan RPM':<28} "
        f"{_fmt_num(diff.mean_rpm_before, '.0f', ' RPM'):>16} "
        f"{_fmt_num(diff.mean_rpm_after, '.0f', ' RPM'):>16} "
        f"{_fmt_delta(diff.mean_rpm_delta, '+.0f', ' RPM'):>16}"
    )
    lines.append(
        f"  {'Max Host RPM Ramp Span':<28} "
        f"{_fmt_num(diff.rpm_response_before, '.0f', ' RPM'):>16} "
        f"{_fmt_num(diff.rpm_response_after, '.0f', ' RPM'):>16} "
        f"{_fmt_delta(diff.rpm_response_delta, '+.0f', ' RPM'):>16}"
    )
    lines.append(
        f"  {'Peak QBM RAPL PSYS (W)':<28} "
        f"{_fmt_num(diff.peak_psys_before_w, '.1f', ' W'):>16} "
        f"{_fmt_num(diff.peak_psys_after_w, '.1f', ' W'):>16} "
        f"{_fmt_delta(diff.peak_psys_delta_w, '+.1f', ' W'):>16}"
    )
    lines.append(
        f"  {'Kill Internal Latency (s)':<28} "
        f"{_fmt_num(diff.kill_latency_before_s, '.3f', 's'):>16} "
        f"{_fmt_num(diff.kill_latency_after_s, '.3f', 's'):>16} "
        f"{_fmt_delta(diff.kill_latency_delta_s, '+.3f', 's'):>16}"
    )
    lines.append(
        f"  {'Critical Anomalies':<28} "
        f"{diff.critical_count_before:>16d} "
        f"{diff.critical_count_after:>16d} "
        f"{diff.critical_count_after - diff.critical_count_before:>+16d}"
    )

    if diff.ups_lag_diffs:
        lines.append("\n[UPS CROSS-CORRELATION LAG DIFF]")
        lines.append(f"  {'UPS':<18} {'Before Lag':>12} {'After Lag':>12} {'Delta':>10} {'r(0) B -> A':>20}")
        lines.append("  " + "-" * 78)
        for u in diff.ups_lag_diffs:
            rz = f"{_fmt_num(u.before_r_zero, '+.2f')} -> {_fmt_num(u.after_r_zero, '+.2f')}"
            lines.append(
                f"  {u.ups_id:<18} "
                f"{_fmt_num(u.before_lag_s, '+d', 's'):>12} "
                f"{_fmt_num(u.after_lag_s, '+d', 's'):>12} "
                f"{_fmt_delta(u.delta_lag_s, '+d', 's'):>10} "
                f"{rz:>20}"
            )

    if diff.host_diffs:
        lines.append("\n[PER-HOST PEAK TEMP & FAN RPM DIFF]")
        lines.append(f"  {'Host':<12} {'Peak B':>9} {'Peak A':>9} {'dTemp':>9} {'RPM B':>9} {'RPM A':>9} {'dRPM':>9}")
        lines.append("  " + "-" * 72)
        for h in diff.host_diffs:
            lines.append(
                f"  {h.host:<12} "
                f"{_fmt_num(h.before_peak_c, '.1f', 'C'):>9} "
                f"{_fmt_num(h.after_peak_c, '.1f', 'C'):>9} "
                f"{_fmt_delta(h.delta_c, '+.1f', 'C'):>9} "
                f"{_fmt_num(h.before_mean_rpm, '.0f'):>9} "
                f"{_fmt_num(h.after_mean_rpm, '.0f'):>9} "
                f"{_fmt_delta(h.delta_rpm, '+.0f'):>9}"
            )

    lines.append("\n[ANOMALY STATE TRANSITIONS]")
    lines.append(f"  Added     : {', '.join(diff.added_anomaly_codes) or 'none'}")
    lines.append(f"  Resolved  : {', '.join(diff.resolved_anomaly_codes) or 'none'}")
    lines.append(f"  Persistent: {', '.join(diff.persistent_anomaly_codes) or 'none'}")

    lines.append("\n[ASSESSMENT REASONS]")
    for reason in diff.reasons:
        lines.append(f"  - {reason}")

    return "\n".join(lines) + "\n"
