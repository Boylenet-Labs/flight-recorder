"""Terminal ASCII/Unicode sparkline and aligned second-by-second causal table renderer."""

from __future__ import annotations

from typing import Any

from .anomalies import POWER_INCIDENT_CODES, AnalysisReport, ups_bank_summaries
from .rapl_ups_detectors import sanitize_terminal_text
from .timeline import AlignedPoint, AlignedSeries

UNICODE_BLOCKS = "▁▂▃▄▅▆▇█"
ASCII_BLOCKS = "._-=+*#@"

STATE_TAG = {
    "measured": "M",
    "estimated": "E",
    "inferred": "N",
    "interpolated": "I",
    "held": "H",
    "missing": "?",
    "quarantined": "Q",
}


def render_sparkline(
    values: list[float | None] | tuple[float | None, ...],
    *,
    width: int = 56,
    ascii_only: bool = False,
) -> str:
    """Render a compact terminal sparkline; missing points are marked explicitly."""
    if not values:
        return ""
    glyphs = ASCII_BLOCKS if ascii_only else UNICODE_BLOCKS
    missing_char = "." if ascii_only else "·"

    # Bucket values into `width` columns while preserving explicit missing bins.
    n = len(values)
    bins: list[float | None] = []
    if n <= width:
        bins = list(values)
    else:
        for col in range(width):
            start = int(col * n / width)
            end = max(start + 1, int((col + 1) * n / width))
            chunk = [v for v in values[start:end] if v is not None]
            bins.append(max(chunk) if chunk else None)

    valid = [v for v in bins if v is not None]
    if not valid:
        return missing_char * len(bins)

    vmin = min(valid)
    vmax = max(valid)
    span = vmax - vmin
    out: list[str] = []
    for v in bins:
        if v is None:
            out.append(missing_char)
        elif span <= 1e-9:
            out.append(glyphs[len(glyphs) // 2])
        else:
            idx = round((v - vmin) / span * (len(glyphs) - 1))
            idx = max(0, min(len(glyphs) - 1, idx))
            out.append(glyphs[idx])
    return "".join(out)


def _series_spark(series: AlignedSeries, *, width: int, ascii_only: bool) -> str:
    vals = [
        p.value if p.state not in {"missing", "quarantined"} else None for p in series.points
    ]
    return render_sparkline(vals, width=width, ascii_only=ascii_only)


def _fmt_point(pt: AlignedPoint, fmt: str = ".1f", width: int = 7) -> str:
    tag = STATE_TAG.get(pt.state, "?")
    if pt.value is None or pt.state == "missing":
        return f"{'---':>{width - 1}}{tag}"
    if pt.state == "quarantined":
        return f"{'QRN':>{width - 1}}{tag}"
    return f"{pt.value:{width - 1}{fmt}}{tag}"


def _fmt_range(series: AlignedSeries, fmt: str = ".1f") -> str:
    if series.min_value is None or series.max_value is None:
        return "MISSING"
    return f"{series.min_value:{fmt}}..{series.max_value:{fmt}} {series.unit}"


def render_terminal_report(
    report: AnalysisReport,
    *,
    stride: int = 1,
    ascii_only: bool = False,
    include_table: bool = True,
    spark_width: int = 50,
) -> str:
    """Render a full terminal inspection report with sparklines and aligned causal table."""
    tl = report.timeline
    bundle = tl.bundle
    sm = report.summary_metrics
    stride = max(1, stride)

    lines: list[str] = []
    bar = "=" * 98
    lines.append(bar)
    lines.append(
        f"BOYLENET FLIGHT RECORDER | {sanitize_terminal_text(bundle.incident_id)} | "
        f"{sanitize_terminal_text(bundle.title)}"
    )
    lines.append(
        f"Window: {bundle.window.start_utc} -> {bundle.window.end_utc} "
        f"({int(bundle.window.duration_s)}s @ {bundle.window.step_s}s grid) | "
        f"Hosts: {sm['host_count']} | Jobs: {sm['total_jobs']} (peak {sm['peak_active_jobs']}) | "
        f"Anomalies: {len(report.anomalies)} "
        f"(CRIT={sm['anomaly_counts']['critical']} HIGH={sm['anomaly_counts']['high']} "
        f"WARN={sm['anomaly_counts']['warning']})"
    )
    if bundle.summary:
        lines.append(f"Summary: {sanitize_terminal_text(bundle.summary)}")
    lines.append(bar)

    # --- Multi-track Sparklines ---
    lines.append("\n[MULTI-TRACK SPARKLINES]  (missing='.'/'·'; direct=M/E/N, interp=I, missing=?)")
    spark_rows: list[tuple[str, str, str, str]] = [
        (
            "Fleet Max Temp",
            _series_spark(tl.fleet_max_temp_c, width=spark_width, ascii_only=ascii_only),
            _fmt_range(tl.fleet_max_temp_c, ".1f"),
            f"M={tl.fleet_max_temp_c.direct_count} I={tl.fleet_max_temp_c.interpolated_count} ?={tl.fleet_max_temp_c.missing_count}",
        ),
        (
            "Fleet Mean RPM",
            _series_spark(tl.fleet_mean_rpm, width=spark_width, ascii_only=ascii_only),
            _fmt_range(tl.fleet_mean_rpm, ".0f"),
            f"M={tl.fleet_mean_rpm.direct_count} I={tl.fleet_mean_rpm.interpolated_count} ?={tl.fleet_mean_rpm.missing_count}",
        ),
        (
            "QBM RAPL PSYS",
            _series_spark(tl.rapl_fleet_psys_w, width=spark_width, ascii_only=ascii_only),
            _fmt_range(tl.rapl_fleet_psys_w, ".1f"),
            f"M={tl.rapl_fleet_psys_w.direct_count} I={tl.rapl_fleet_psys_w.interpolated_count} ?={tl.rapl_fleet_psys_w.missing_count}",
        ),
        (
            "QBM RAPL PKG",
            _series_spark(tl.rapl_fleet_pkg_w, width=spark_width, ascii_only=ascii_only),
            _fmt_range(tl.rapl_fleet_pkg_w, ".1f"),
            f"M={tl.rapl_fleet_pkg_w.direct_count} I={tl.rapl_fleet_pkg_w.interpolated_count} ?={tl.rapl_fleet_pkg_w.missing_count}",
        ),
    ]
    for uid, ut in sorted(tl.ups_tracks.items()):
        spark_rows.append(
            (
                f"UPS {sanitize_terminal_text(uid)}",
                _series_spark(ut.realpower_watts, width=spark_width, ascii_only=ascii_only),
                _fmt_range(ut.realpower_watts, ".1f"),
                f"M/E={ut.realpower_watts.direct_count} I={ut.realpower_watts.interpolated_count} ?={ut.realpower_watts.missing_count}",
            )
        )
    spark_rows.append(
        (
            "Active CI Jobs",
            render_sparkline(
                [float(c) for c in tl.active_jobs_total], width=spark_width, ascii_only=ascii_only
            ),
            f"0..{sm['peak_active_jobs']} jobs",
            f"spans={len(tl.all_jobs)}",
        )
    )
    for label, spark, rng, qual in spark_rows:
        lines.append(f"  {label:<18} |{spark}| {rng:<22} ({qual})")

    # --- UPS Cross-Correlation Lag Table ---
    if report.ups_lag_metrics:
        lines.append("\n[UPS CROSS-CORRELATION LAG ANALYSIS vs RAPL LOAD]")
        lines.append(
            f"  {'UPS':<18} {'Source':<11} {'r(0)':>7} {'BestLag':>8} {'Best r':>7} "
            f"{'Burst dW':>9} {'Vin Sag':>8} {'1stSpike':>9} {'Flag':<10}"
        )
        lines.append("  " + "-" * 92)
        for uid, m in sorted(report.ups_lag_metrics.items()):
            safe_uid = sanitize_terminal_text(uid)
            if not m.telemetry_available:
                lines.append(f"  {safe_uid:<18} {'MISSING':<11} {'---':>7} {'---':>8} {'---':>7} {'---':>9} {'---':>8} {'---':>9} {'GAP':<10}")
                continue
            r0 = f"{m.r_zero:+.3f}" if m.r_zero is not None else "N/A"
            bl = f"{m.best_lag_s:+d}s" if m.best_lag_s is not None else "N/A"
            br = f"{m.best_r:+.3f}" if m.best_r is not None else "N/A"
            dw = f"{m.peak_delta_at_burst_w:+.1f}W" if m.peak_delta_at_burst_w is not None else "N/A"
            vs = f"{m.peak_voltage_sag_v:+.1f}V" if m.peak_voltage_sag_v is not None else "N/A"
            sp = (
                f"+{m.first_post_burst_spike_lag_s}s"
                if m.first_post_burst_spike_lag_s is not None
                else "none"
            )
            flag = "LAG_ANOM" if m.lag_detected else "OK"
            lines.append(
                f"  {safe_uid:<18} {sanitize_terminal_text(m.realpower_source or 'measured'):<11} {r0:>7} {bl:>8} {br:>7} "
                f"{dw:>9} {vs:>8} {sp:>9} {flag:<10}"
            )

    # --- Power-coupled incidents (only when detected or a UPS/host mapping is declared) ---
    coupling = sm.get("power_thermal_coupling", [])
    if coupling or any(a.code in POWER_INCIDENT_CODES for a in report.anomalies):
        lines.append("\n[UPS POWER INCIDENTS (worst direct reading per bank)]")
        lines.append(
            f"  {'UPS':<18} {'PeakLoad':>9} {'PeakW':>8} {'MinRuntime':>11}  Findings"
        )
        for bank in ups_bank_summaries(tl):
            load = f"{bank.peak_load_pct:.1f}%" if bank.peak_load_pct is not None else "N/A"
            watts = f"{bank.peak_watts:.0f}W" if bank.peak_watts is not None else "N/A"
            runtime = f"{bank.min_runtime_s:.0f}s" if bank.min_runtime_s is not None else "N/A"
            codes = sorted(
                {
                    a.code
                    for a in report.anomalies
                    if a.code in POWER_INCIDENT_CODES and a.evidence.get("ups_id") == bank.ups_id
                }
            )
            lines.append(
                f"  {sanitize_terminal_text(bank.ups_id):<18} {load:>9} {watts:>8} {runtime:>11}  {', '.join(codes) or '-'}"
            )
        for c in coupling:
            lines.append(
                f"  coupling {sanitize_terminal_text(c['ups_id'])} -> {sanitize_terminal_text(c['host'])}: {c['status']} "
                f"(paired={c['paired_samples']} unsynchronized={c['rejected_unsynchronized']})"
            )

    # --- RAPL Power-Limit & Cooler Advisories (only when detected) ---
    rapl_advs = sm.get("rapl_thermal_advisories", [])
    if rapl_advs:
        lines.append(
            "\n[RAPL POWER-LIMIT & COOLER ADVISORIES (advisory_only=True, live_actuator_writes=0)]"
        )
        lines.append(
            f"  {'Host':<14} {'Sev':<9} {'Code':<28} {'PL1/PL2':>13} {'TDP/Cooler':>13} {'Rec PL1/PL2':>13}"
        )
        for adv in rapl_advs:
            cur_lim = f"{adv['pl1_w']:.0f}/{adv['pl2_w']:.0f}W"
            rated = f"{adv['rated_tdp_w']:.0f}/{adv['cooler_dissipation_w']:.0f}W"
            rec_lim = (
                f"{adv['recommended_reversible_pl1_w']:.1f}/"
                f"{adv['recommended_reversible_pl2_w']:.1f}W"
            )
            safe_host = sanitize_terminal_text(adv["host"])
            safe_sev = sanitize_terminal_text(adv["severity"])
            safe_code = sanitize_terminal_text(adv["code"])
            lines.append(
                f"  {safe_host:<14} {safe_sev:<9} {safe_code:<28} "
                f"{cur_lim:>13} {rated:>13} {rec_lim:>13}"
            )

    # --- UPS OL LB & Aged-Battery Advisories (only when detected) ---
    ups_advs = sm.get("ups_battery_advisories", [])
    if ups_advs:
        lines.append("\n[UPS OL LB & AGED-BATTERY ADVISORIES (advisory_only=True)]")
        lines.append(
            f"  {'UPS':<16} {'Sev':<9} {'Code':<28} {'State':<6} {'Chg/Load':>11} {'Rt/Low':>11}  Advisory"
        )
        for adv in ups_advs:
            chg = adv["battery_charge_pct"]
            ld = adv["load_pct"]
            rt = adv["battery_runtime_s"]
            chg_s = f"{chg:.0f}%" if chg is not None else "N/A"
            ld_s = f"{ld:.0f}%" if ld is not None else "N/A"
            rt_s = f"{rt:.0f}" if rt is not None else "N/A"
            chg_ld = f"{chg_s}/{ld_s}"
            rt_lo = f"{rt_s}/{adv['battery_runtime_low_s']:.0f}s"
            safe_ups = sanitize_terminal_text(adv["ups_id"])
            safe_sev = sanitize_terminal_text(adv["severity"])
            safe_code = sanitize_terminal_text(adv["code"])
            safe_state = sanitize_terminal_text(adv["power_source_state"])
            safe_action = sanitize_terminal_text(adv["action_advisory"])
            lines.append(
                f"  {safe_ups:<16} {safe_sev:<9} {safe_code:<28} "
                f"{safe_state:<6} {chg_ld:>11} {rt_lo:>11}  {safe_action}"
            )

    # --- Detected Anomalies ---
    lines.append(f"\n[DETECTED ANOMALIES ({len(report.anomalies)})]")
    if not report.anomalies:
        lines.append("  None detected (all checks within nominal envelope).")
    else:
        for anom in report.anomalies:
            ts_part = f"@{anom.ts_utc} (t+{anom.offset_s}s)" if anom.ts_utc else ""
            safe_target = sanitize_terminal_text(anom.target)
            safe_detail = sanitize_terminal_text(anom.detail)
            lines.append(f"  [{anom.severity.upper():<8}] {anom.code:<28} {safe_target:<24} {ts_part}")
            lines.append(f"             {safe_detail}")

    # --- Reconstructed Causal Chain ---
    if report.causal_chain:
        lines.append(f"\n[RECONSTRUCTED CAUSAL CHAIN ({len(report.causal_chain)} STAGES)]")
        for st in report.causal_chain:
            lines.append(
                f"  {st.stage_num}. [{st.phase} | {st.severity.upper()}] {st.ts_utc} (t+{st.offset_s}s) — {sanitize_terminal_text(st.title)}"
            )
            lines.append(f"     {sanitize_terminal_text(st.summary)}")
            for b in st.evidence_bullets:
                lines.append(f"     * {sanitize_terminal_text(b)}")

    # --- Provenance ---
    if bundle.provenance:
        lines.append(f"\n[EVIDENCE PROVENANCE ({len(bundle.provenance)} SOURCES)]")
        for pr in bundle.provenance:
            sha_str = f"sha256={pr.sha256[:12]}..." if pr.sha256 else "sha256=unhashed"
            cad_str = f"cadence={pr.cadence_s:.0f}s" if pr.cadence_s is not None else "cadence=event"
            lines.append(
                f"  - {sanitize_terminal_text(pr.source_id):<22} "
                f"({sanitize_terminal_text(pr.kind):<12} | {cad_str:<13} | {sha_str}) -> "
                f"{sanitize_terminal_text(pr.logical_ref)}"
            )

    # --- Aligned Second-by-Second Causal Table ---
    if include_table:
        ups_keys: list[str] = [
            uid
            for uid in ("apc_1500", "cyberpower_1500")
            if uid in tl.ups_tracks
        ]
        if not ups_keys:
            ups_keys = [
                uid
                for uid, ut in sorted(tl.ups_tracks.items())
                if ut.realpower_watts.direct_count > 0
            ][:2]
        u1_name = ups_keys[0] if len(ups_keys) >= 1 else None
        u2_name = ups_keys[1] if len(ups_keys) >= 2 else None

        lines.append(
            f"\n[ALIGNED CAUSAL TIMELINE TABLE (stride={stride}s; M=measured E=estimated N=inferred I=interp ?=missing)]"
        )
        hdr = (
            f"  {'t+s':>4} {'UTC':<9} {'MaxTemp':>8} {'HotHost':<9} {'AvgRPM':>7} "
            f"{'PSYS_W':>8} "
            + (f"{sanitize_terminal_text(u1_name)[:8]:>8} " if u1_name else "")
            + (f"{sanitize_terminal_text(u2_name)[:8]:>8} " if u2_name else "")
            + f"{'Jobs':>4}  Events"
        )
        lines.append(hdr)
        lines.append("  " + "-" * max(88, len(hdr)))

        for i in range(tl.num_steps):
            evs = tl.events_by_index.get(i, ())
            # Always include rows with discrete events even if stride > 1.
            if i % stride != 0 and not evs and i != tl.num_steps - 1:
                continue
            utc_hms = tl.grid_utc[i][11:19]
            t_pt = tl.fleet_max_temp_c.points[i]
            hot_h = sanitize_terminal_text(tl.fleet_hot_host[i]) if tl.fleet_hot_host[i] else "---"
            rpm_pt = tl.fleet_mean_rpm.points[i]
            psys_pt = tl.rapl_fleet_psys_w.points[i]
            u1_str = _fmt_point(tl.ups_tracks[u1_name].realpower_watts.points[i], ".0f", 8) if u1_name else ""
            u2_str = _fmt_point(tl.ups_tracks[u2_name].realpower_watts.points[i], ".0f", 8) if u2_name else ""
            jobs_n = tl.active_jobs_total[i]
            ev_txt = "; ".join(
                f"[{e.severity.upper()}] {sanitize_terminal_text(e.title)}" for e in evs
            )
            row = (
                f"  {tl.grid_offsets_s[i]:>4d} {utc_hms:<9} "
                f"{_fmt_point(t_pt, '.1f', 8)} {hot_h:<9} "
                f"{_fmt_point(rpm_pt, '.0f', 7)} "
                f"{_fmt_point(psys_pt, '.1f', 8)} "
                + (f"{u1_str} " if u1_name else "")
                + (f"{u2_str} " if u2_name else "")
                + f"{jobs_n:>4d}  {ev_txt}"
            )
            lines.append(row.rstrip())

    return "\n".join(lines) + "\n"


def report_to_json_dict(report: AnalysisReport) -> dict[str, Any]:
    """Serialize an ``AnalysisReport`` to a clean JSON-compatible dictionary."""
    tl = report.timeline
    return {
        "schema": tl.bundle.schema,
        "incident_id": tl.bundle.incident_id,
        "title": tl.bundle.title,
        "summary": tl.bundle.summary,
        "summary_metrics": report.summary_metrics,
        "data_quality": tl.data_quality_summary,
        "ups_lag_metrics": {
            uid: {
                "telemetry_available": m.telemetry_available,
                "realpower_source": m.realpower_source,
                "r_zero": m.r_zero,
                "best_lag_s": m.best_lag_s,
                "best_r": m.best_r,
                "baseline_watts": m.baseline_watts,
                "peak_delta_at_burst_w": m.peak_delta_at_burst_w,
                "peak_voltage_sag_v": m.peak_voltage_sag_v,
                "first_post_burst_spike_lag_s": m.first_post_burst_spike_lag_s,
                "first_post_burst_spike_w": m.first_post_burst_spike_w,
                "max_post_burst_delta_w": m.max_post_burst_delta_w,
                "max_post_burst_lag_s": m.max_post_burst_lag_s,
                "peer_lag_diff_s": m.peer_lag_diff_s,
                "lag_detected": m.lag_detected,
            }
            for uid, m in sorted(report.ups_lag_metrics.items())
        },
        "anomalies": [
            {
                "anomaly_id": a.anomaly_id,
                "code": a.code,
                "severity": a.severity,
                "target": a.target,
                "ts_utc": a.ts_utc,
                "offset_s": a.offset_s,
                "title": a.title,
                "detail": a.detail,
                "evidence": a.evidence,
            }
            for a in report.anomalies
        ],
        "causal_chain": [
            {
                "stage_num": s.stage_num,
                "phase": s.phase,
                "severity": s.severity,
                "ts_utc": s.ts_utc,
                "offset_s": s.offset_s,
                "title": s.title,
                "summary": s.summary,
                "evidence_bullets": list(s.evidence_bullets),
            }
            for s in report.causal_chain
        ],
        "provenance": [
            {
                "source_id": p.source_id,
                "kind": p.kind,
                "logical_ref": p.logical_ref,
                "sha256": p.sha256,
                "cadence_s": p.cadence_s,
                "notes": p.notes,
            }
            for p in tl.bundle.provenance
        ],
    }
