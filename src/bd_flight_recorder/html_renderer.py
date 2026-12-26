"""Self-contained zero-network interactive HTML scrubber & multi-track SVG renderer."""

from __future__ import annotations

import html
import json
import math
import re
from typing import Any

from .anomalies import POWER_INCIDENT_CODES, AnalysisReport, ups_bank_summaries
from .timeline import DIRECT_STATES, AlignedSeries, AlignedTimeline

# Distinct high-contrast color palette (dark aerospace console theme).
HOST_PALETTE = (
    "#ff5c77",  # host-01 / hot rose
    "#ff9f43",  # host-02 / amber
    "#ffd166",  # host-03 / gold
    "#4cc9f0",  # host-04 / sky
    "#f72585",  # host-05 / magenta
    "#80ed99",  # host-06 / mint
    "#a78bfa",  # host-07 / violet
    "#38bdf8",  # host-08 / cyan
)

SVG_W = 1040
PAD_L = 74
PAD_R = 26
PAD_T = 22
PAD_B = 26
PLOT_W = SVG_W - PAD_L - PAD_R


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside HTML ``<script>`` tags (XSS-safe)."""
    raw = json.dumps(obj, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _x_pos(idx: int, n_steps: int) -> float:
    if n_steps <= 1:
        return float(PAD_L)
    return PAD_L + (idx / (n_steps - 1)) * PLOT_W


def _y_pos(val: float, ymin: float, ymax: float, plot_h: int) -> float:
    span = ymax - ymin
    if span <= 1e-9:
        return PAD_T + plot_h / 2.0
    clamped = max(ymin, min(ymax, val))
    return PAD_T + plot_h - ((clamped - ymin) / span) * plot_h


def _nice_bounds(values: list[float], *, floor_zero: bool = False, extra: list[float] | None = None) -> tuple[float, float]:
    all_v = list(values)
    if extra:
        all_v.extend(extra)
    if not all_v:
        return (0.0, 100.0)
    lo = min(all_v)
    hi = max(all_v)
    if abs(hi - lo) < 1e-6:
        lo -= 5.0
        hi += 5.0
    pad = (hi - lo) * 0.12
    lo -= pad
    hi += pad
    if floor_zero:
        lo = min(0.0, lo) if lo < 0 else 0.0
    return (math.floor(lo), math.ceil(hi))


def _svg_grid_and_axes(
    tl: AlignedTimeline,
    ymin: float,
    ymax: float,
    svg_h: int,
    unit: str,
    *,
    show_x_labels: bool = True,
) -> list[str]:
    plot_h = svg_h - PAD_T - PAD_B
    parts: list[str] = []
    # Background plot frame
    parts.append(
        f'<rect x="{PAD_L}" y="{PAD_T}" width="{PLOT_W}" height="{plot_h}" '
        f'fill="#0c1220" stroke="#22304a" stroke-width="1" rx="3"/>'
    )
    # Horizontal Y gridlines (5 ticks)
    for k in range(5):
        frac = k / 4.0
        yv = ymin + frac * (ymax - ymin)
        yp = _y_pos(yv, ymin, ymax, plot_h)
        parts.append(
            f'<line x1="{PAD_L}" y1="{yp:.1f}" x2="{PAD_L + PLOT_W}" y2="{yp:.1f}" '
            f'stroke="#1b2740" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{PAD_L - 8}" y="{yp + 3.5:.1f}" fill="#8fa3bf" '
            f'font-size="10.5" text-anchor="end">{yv:.0f}{_esc(unit)}</text>'
        )
    # Vertical time gridlines (~7 ticks)
    n = tl.num_steps
    if n > 1:
        tick_count = min(8, n)
        for k in range(tick_count):
            idx = round(k * (n - 1) / max(1, tick_count - 1))
            xp = _x_pos(idx, n)
            parts.append(
                f'<line x1="{xp:.1f}" y1="{PAD_T}" x2="{xp:.1f}" y2="{PAD_T + plot_h}" '
                f'stroke="#172236" stroke-width="1"/>'
            )
            if show_x_labels:
                hms = tl.grid_utc[idx][11:19]
                parts.append(
                    f'<text x="{xp:.1f}" y="{PAD_T + plot_h + 15}" fill="#7f95b2" '
                    f'font-size="10" text-anchor="middle">{_esc(hms)}</text>'
                )
    return parts


def _svg_missing_bands(series: AlignedSeries, n_steps: int, svg_h: int, pattern_id: str) -> list[str]:
    """Render diagonal-hatched translucent bands over missing telemetry spans."""
    plot_h = svg_h - PAD_T - PAD_B
    parts: list[str] = []
    start: int | None = None
    for i, pt in enumerate(series.points):
        is_miss = pt.state == "missing" or pt.value is None
        if is_miss and start is None:
            start = i
        elif not is_miss and start is not None:
            x0 = _x_pos(start, n_steps)
            x1 = _x_pos(i - 1, n_steps)
            w = max(3.0, x1 - x0)
            parts.append(
                f'<rect x="{x0:.1f}" y="{PAD_T}" width="{w:.1f}" height="{plot_h}" '
                f'fill="url(#{pattern_id})" opacity="0.55" pointer-events="none"/>'
            )
            start = None
    if start is not None:
        x0 = _x_pos(start, n_steps)
        x1 = _x_pos(n_steps - 1, n_steps)
        w = max(3.0, x1 - x0)
        parts.append(
            f'<rect x="{x0:.1f}" y="{PAD_T}" width="{w:.1f}" height="{plot_h}" '
            f'fill="url(#{pattern_id})" opacity="0.55" pointer-events="none"/>'
        )
    return parts


def _svg_series_trace(
    series: AlignedSeries,
    n_steps: int,
    ymin: float,
    ymax: float,
    svg_h: int,
    *,
    color: str,
    stroke_width: float = 1.9,
    css_class: str = "",
    data_host: str = "",
    show_direct_dots: bool = True,
    force_dashed: bool = False,
) -> list[str]:
    """Render a numeric series distinguishing measured/direct points from interpolated segments."""
    plot_h = svg_h - PAD_T - PAD_B
    parts: list[str] = []
    extra_attr = ""
    if css_class:
        extra_attr += f' class="{_esc(css_class)}"'
    if data_host:
        extra_attr += f' data-host="{_esc(data_host)}"'

    # Group contiguous valid segments into runs, splitting on missing/quarantined gaps.
    direct_pts: list[tuple[float, float, str]] = []
    current_interp_run: list[tuple[float, float]] = []
    current_direct_run: list[tuple[float, float]] = []

    def _flush_run(run: list[tuple[float, float]], *, dashed: bool) -> None:
        if len(run) < 2:
            return
        # Linearly interpolated bridges between two measured anchors are straight lines;
        # emitting just the endpoints eliminates redundant collinear vertices.
        pts = [run[0], run[-1]] if dashed else run
        d_str = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        dash = ' stroke-dasharray="5 3" opacity="0.78"' if (dashed or force_dashed) else ""
        parts.append(
            f'<polyline fill="none" stroke="{color}" stroke-width="{stroke_width}" '
            f'stroke-linejoin="round" stroke-linecap="round"{dash}{extra_attr} points="{d_str}"/>'
        )

    for i, pt in enumerate(series.points):
        if pt.value is None or pt.state in {"missing", "quarantined"}:
            _flush_run(current_interp_run, dashed=True)
            _flush_run(current_direct_run, dashed=False)
            current_interp_run = []
            current_direct_run = []
            continue

        x = _x_pos(i, n_steps)
        y = _y_pos(pt.value, ymin, ymax, plot_h)

        if pt.state in DIRECT_STATES:
            direct_pts.append((x, y, pt.state))
            if current_interp_run:
                current_interp_run.append((x, y))
                _flush_run(current_interp_run, dashed=True)
                current_interp_run = []
            current_direct_run.append((x, y))
        else:
            # Interpolated or held: draw dashed between direct anchor points.
            if current_direct_run:
                last_anchor = current_direct_run[-1]
                _flush_run(current_direct_run, dashed=False)
                current_direct_run = []
                current_interp_run = [last_anchor, (x, y)]
            else:
                current_interp_run.append((x, y))

    _flush_run(current_interp_run, dashed=True)
    _flush_run(current_direct_run, dashed=False)

    if show_direct_dots:
        for x, y, st in direct_pts:
            if st == "inferred":
                # Diamond glyph for inferred points
                pts = f"{x:.1f},{y - 4.2:.1f} {x + 4.2:.1f},{y:.1f} {x:.1f},{y + 4.2:.1f} {x - 4.2:.1f},{y:.1f}"
                parts.append(
                    f'<polygon points="{pts}" fill="#fbbf24" stroke="#0c1220" stroke-width="1"{extra_attr}/>'
                )
            elif st == "estimated":
                # Hollow ring for estimated values (e.g. APC1 load_pct*865W)
                parts.append(
                    f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.1" fill="#0c1220" '
                    f'stroke="{color}" stroke-width="1.8"{extra_attr}/>'
                )
            else:
                # Filled circle for directly measured raw samples
                parts.append(
                    f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.0" fill="{color}" '
                    f'stroke="#0c1220" stroke-width="0.9"{extra_attr}/>'
                )
    return parts


def _svg_event_lines(tl: AlignedTimeline, svg_h: int) -> list[str]:
    plot_h = svg_h - PAD_T - PAD_B
    sev_color = {"critical": "#ff4d6d", "high": "#fb923c", "warning": "#fbbf24", "info": "#38bdf8"}
    parts: list[str] = []
    for idx, evs in sorted(tl.events_by_index.items()):
        top_sev = min(evs, key=lambda e: {"critical": 0, "high": 1, "warning": 2, "info": 3}.get(e.severity, 9))
        xp = _x_pos(idx, tl.num_steps)
        col = sev_color.get(top_sev.severity, "#38bdf8")
        parts.append(
            f'<line x1="{xp:.1f}" y1="{PAD_T}" x2="{xp:.1f}" y2="{PAD_T + plot_h}" '
            f'stroke="{col}" stroke-width="1.3" stroke-dasharray="3 3" opacity="0.72" '
            f'class="ev-marker-line" data-idx="{idx}" pointer-events="none"/>'
        )
        parts.append(
            f'<circle cx="{xp:.1f}" cy="{PAD_T + 5}" r="4.5" fill="{col}" stroke="#0b101d" '
            f'stroke-width="1.2" class="ev-dot" data-idx="{idx}" style="cursor:pointer">'
            f'<title>{_esc(top_sev.ts)} — {_esc(top_sev.title)}</title></circle>'
        )
    return parts


def _svg_scrub_hit_rect(svg_h: int, track_idx: int) -> str:
    """Transparent hit target placed BEHIND interactive SVG tooltips, bars, and event dots."""
    plot_h = svg_h - PAD_T - PAD_B
    return (
        f'<rect class="scrub-hit" data-track="{track_idx}" x="{PAD_L}" y="{PAD_T}" '
        f'width="{PLOT_W}" height="{plot_h}" fill="transparent" style="cursor:crosshair"/>'
    )


def _svg_scrubber_cursor_line(svg_h: int, track_idx: int) -> str:
    """Non-interactive vertical cursor line rendered on top without intercepting pointer events."""
    plot_h = svg_h - PAD_T - PAD_B
    return (
        f'<line id="cursor-{track_idx}" x1="{PAD_L}" y1="{PAD_T}" x2="{PAD_L}" '
        f'y2="{PAD_T + plot_h}" stroke="#e2e8f0" stroke-width="1.4" opacity="0.9" pointer-events="none"/>'
    )


def _render_thermal_svg(report: AnalysisReport) -> str:
    tl = report.timeline
    svg_h = 220
    plot_h = svg_h - PAD_T - PAD_B
    th_c = tl.bundle.thresholds.temp_breach_c

    all_t: list[float] = [th_c]
    for ht in tl.qbm_hosts.values():
        if ht.temp_c.min_value is not None:
            all_t.append(ht.temp_c.min_value)
        if ht.temp_c.max_value is not None:
            all_t.append(ht.temp_c.max_value)
        if ht.peak_temp_c is not None:
            all_t.append(ht.peak_temp_c)
    for sid, ser in tl.aux_sensors.items():
        meta = tl.aux_sensor_meta[sid]
        if "temp" in meta["metric"].lower() and "quarantined" not in meta["qualities"] and ser.min_value is not None:
            all_t.append(ser.min_value)

    ymin, ymax = _nice_bounds(all_t)
    parts: list[str] = [
        f'<svg class="track-svg" data-track="0" viewBox="0 0 {SVG_W} {svg_h}" width="100%" role="img" aria-label="QBM CPU Temperatures">',
        '<defs><pattern id="miss-pat-0" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="8" stroke="#64748b" stroke-width="2"/></pattern></defs>',
    ]
    parts.extend(_svg_grid_and_axes(tl, ymin, ymax, svg_h, "°C"))
    parts.extend(_svg_missing_bands(tl.fleet_max_temp_c, tl.num_steps, svg_h, "miss-pat-0"))
    parts.append(_svg_scrub_hit_rect(svg_h, 0))

    # Hard thermal threshold dashed line (e.g. 85.0°C)
    y_th = _y_pos(th_c, ymin, ymax, plot_h)
    parts.append(
        f'<line x1="{PAD_L}" y1="{y_th:.1f}" x2="{PAD_L + PLOT_W}" y2="{y_th:.1f}" '
        f'stroke="#ff4d6d" stroke-width="1.5" stroke-dasharray="6 4"/>'
    )
    parts.append(
        f'<text x="{PAD_L + PLOT_W - 4}" y="{y_th - 5:.1f}" fill="#ff758f" '
        f'font-size="10.5" font-weight="600" text-anchor="end">HARD TRIP LIMIT {th_c:.1f}°C</text>'
    )

    # Frozen auxiliary temp sensors (dashed slate flatline)
    for sid, ser in sorted(tl.aux_sensors.items()):
        meta = tl.aux_sensor_meta[sid]
        if "temp" in meta["metric"].lower() and "quarantined" not in meta["qualities"]:
            parts.extend(
                _svg_series_trace(
                    ser,
                    tl.num_steps,
                    ymin,
                    ymax,
                    svg_h,
                    color="#64748b",
                    stroke_width=1.2,
                    show_direct_dots=False,
                    force_dashed=True,
                )
            )

    # Per-host QBM curves + guard probe diamond markers
    for idx_h, (host, ht) in enumerate(sorted(tl.qbm_hosts.items())):
        col = HOST_PALETTE[idx_h % len(HOST_PALETTE)]
        parts.extend(
            _svg_series_trace(
                ht.temp_c,
                tl.num_steps,
                ymin,
                ymax,
                svg_h,
                color=col,
                stroke_width=1.9,
                css_class="host-trace",
                data_host=host,
            )
        )
        for probe in ht.guard_probes:
            if probe.temp_c is None or probe.quality in {"missing", "quarantined"}:
                continue
            p_idx = tl.nearest_index(probe.epoch)
            px = _x_pos(p_idx, tl.num_steps)
            py = _y_pos(probe.temp_c, ymin, ymax, plot_h)
            d_pts = f"{px:.1f},{py - 5.2:.1f} {px + 5.2:.1f},{py:.1f} {px:.1f},{py + 5.2:.1f} {px - 5.2:.1f},{py:.1f}"
            fill = "#fbbf24" if probe.quality == "inferred" else col
            parts.append(
                f'<polygon points="{d_pts}" fill="{fill}" stroke="#ffffff" stroke-width="1.1" '
                f'class="host-trace" data-host="{_esc(host)}">'
                f'<title>{_esc(host)} {_esc(probe.source)} ({_esc(probe.quality)}): {probe.temp_c:.1f}°C @ {_esc(probe.ts)}</title></polygon>'
            )

    parts.extend(_svg_event_lines(tl, svg_h))
    parts.append(_svg_scrubber_cursor_line(svg_h, 0))
    parts.append("</svg>")
    return "\n".join(parts)


def _render_rpm_svg(report: AnalysisReport) -> str:
    tl = report.timeline
    svg_h = 155
    all_r: list[float] = []
    for ht in tl.qbm_hosts.values():
        if ht.fan_rpm.min_value is not None:
            all_r.append(ht.fan_rpm.min_value)
        if ht.fan_rpm.max_value is not None:
            all_r.append(ht.fan_rpm.max_value)
    # Show full physical context (0..6000 RPM) if locked low, so flatline vs 5600 RPM ceiling is obvious!
    if all_r and max(all_r) < 3000.0:
        ymin, ymax = (0.0, 6000.0)
    else:
        ymin, ymax = _nice_bounds(all_r, floor_zero=True)

    parts: list[str] = [
        f'<svg class="track-svg" data-track="1" viewBox="0 0 {SVG_W} {svg_h}" width="100%" role="img" aria-label="QBM Fan RPM">',
        '<defs><pattern id="miss-pat-1" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="8" stroke="#64748b" stroke-width="2"/></pattern></defs>',
    ]
    parts.extend(_svg_grid_and_axes(tl, ymin, ymax, svg_h, ""))
    parts.extend(_svg_missing_bands(tl.fleet_mean_rpm, tl.num_steps, svg_h, "miss-pat-1"))
    parts.append(_svg_scrub_hit_rect(svg_h, 1))

    plot_h = svg_h - PAD_T - PAD_B
    if ymax >= 5500.0 and all_r and max(all_r) < 3000.0:
        y_ref = _y_pos(5600.0, ymin, ymax, plot_h)
        parts.append(
            f'<line x1="{PAD_L}" y1="{y_ref:.1f}" x2="{PAD_L + PLOT_W}" y2="{y_ref:.1f}" '
            f'stroke="#38bdf8" stroke-width="1.1" stroke-dasharray="5 4" opacity="0.65"/>'
        )
        parts.append(
            f'<text x="{PAD_L + PLOT_W - 4}" y="{y_ref - 4:.1f}" fill="#7dd3fc" '
            f'font-size="10" text-anchor="end">Nominal Max Cooling (~5600 RPM)</text>'
        )

    for idx_h, (host, ht) in enumerate(sorted(tl.qbm_hosts.items())):
        col = HOST_PALETTE[idx_h % len(HOST_PALETTE)]
        parts.extend(
            _svg_series_trace(
                ht.fan_rpm,
                tl.num_steps,
                ymin,
                ymax,
                svg_h,
                color=col,
                stroke_width=1.7,
                css_class="host-trace",
                data_host=host,
            )
        )

    parts.extend(_svg_event_lines(tl, svg_h))
    parts.append(_svg_scrubber_cursor_line(svg_h, 1))
    parts.append("</svg>")
    return "\n".join(parts)


def _render_rapl_svg(report: AnalysisReport) -> str:
    tl = report.timeline
    svg_h = 165
    all_w: list[float] = []
    for s in (tl.rapl_fleet_psys_w, tl.rapl_fleet_pkg_w):
        if s.min_value is not None:
            all_w.append(s.min_value)
        if s.max_value is not None:
            all_w.append(s.max_value)
    ymin, ymax = _nice_bounds(all_w, floor_zero=True)

    parts: list[str] = [
        f'<svg class="track-svg" data-track="2" viewBox="0 0 {SVG_W} {svg_h}" width="100%" role="img" aria-label="RAPL Power">',
        '<defs><pattern id="miss-pat-2" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="8" stroke="#64748b" stroke-width="2"/></pattern></defs>',
    ]
    parts.extend(_svg_grid_and_axes(tl, ymin, ymax, svg_h, "W"))
    parts.extend(_svg_missing_bands(tl.rapl_fleet_psys_w, tl.num_steps, svg_h, "miss-pat-2"))
    parts.append(_svg_scrub_hit_rect(svg_h, 2))
    parts.extend(
        _svg_series_trace(
            tl.rapl_fleet_psys_w,
            tl.num_steps,
            ymin,
            ymax,
            svg_h,
            color="#38bdf8",
            stroke_width=2.3,
        )
    )
    parts.extend(
        _svg_series_trace(
            tl.rapl_fleet_pkg_w,
            tl.num_steps,
            ymin,
            ymax,
            svg_h,
            color="#a78bfa",
            stroke_width=1.8,
            force_dashed=True,
        )
    )
    parts.extend(_svg_event_lines(tl, svg_h))
    parts.append(_svg_scrubber_cursor_line(svg_h, 2))
    parts.append("</svg>")
    return "\n".join(parts)


def _render_ups_svg(report: AnalysisReport) -> str:
    tl = report.timeline
    svg_h = 175
    ups_colors = {
        "apc_1500": "#34d399",
        "cyberpower_1500": "#fb923c",
        "smart_battery": "#f472b6",
    }
    all_w: list[float] = []
    for ut in tl.ups_tracks.values():
        if ut.realpower_watts.min_value is not None:
            all_w.append(ut.realpower_watts.min_value)
        if ut.realpower_watts.max_value is not None:
            all_w.append(ut.realpower_watts.max_value)
    ymin, ymax = _nice_bounds(all_w)

    parts: list[str] = [
        f'<svg class="track-svg" data-track="3" viewBox="0 0 {SVG_W} {svg_h}" width="100%" role="img" aria-label="UPS Real Power">',
        '<defs><pattern id="miss-pat-3" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="8" stroke="#64748b" stroke-width="2"/></pattern></defs>',
    ]
    parts.extend(_svg_grid_and_axes(tl, ymin, ymax, svg_h, "W"))
    parts.append(_svg_scrub_hit_rect(svg_h, 3))

    for i_u, (uid, ut) in enumerate(sorted(tl.ups_tracks.items())):
        col = ups_colors.get(uid, HOST_PALETTE[i_u % len(HOST_PALETTE)])
        if ut.realpower_watts.direct_count == 0:
            continue
        parts.extend(
            _svg_series_trace(
                ut.realpower_watts,
                tl.num_steps,
                ymin,
                ymax,
                svg_h,
                color=col,
                stroke_width=2.2,
            )
        )

    # Annotate detected UPS lag directly on the SVG!
    plot_h = svg_h - PAD_T - PAD_B
    for uid, m in sorted(report.ups_lag_metrics.items()):
        if m.lag_detected and m.best_lag_s is not None:
            r0_str = f"{m.r_zero:+.2f}" if m.r_zero is not None else "N/A"
            dw_str = (
                f"{m.peak_delta_at_burst_w:+.1f}W"
                if m.peak_delta_at_burst_w is not None
                else "N/A"
            )
            parts.append(
                f'<text x="{PAD_L + 8}" y="{PAD_T + 15}" fill="#fdba74" font-size="10.5" font-weight="600">'
                f"{_esc(uid)} LAG: best_lag=+{m.best_lag_s}s (r(0)={r0_str}, burst dW={dw_str})"
                f"</text>"
            )
            break

    # Annotate uninstrumented UPSs (e.g. smart_battery)
    missing_ups = [uid for uid, ut in sorted(tl.ups_tracks.items()) if ut.realpower_watts.direct_count == 0]
    if missing_ups:
        parts.append(
            f'<text x="{PAD_L + PLOT_W - 6}" y="{PAD_T + plot_h - 6}" fill="#f472b6" '
            f'font-size="10" text-anchor="end">MISSING realpower_watts: {_esc(", ".join(missing_ups))}</text>'
        )

    parts.extend(_svg_event_lines(tl, svg_h))
    parts.append(_svg_scrubber_cursor_line(svg_h, 3))
    parts.append("</svg>")
    return "\n".join(parts)


def _render_jobs_svg(report: AnalysisReport) -> str:
    tl = report.timeline
    jobs = tl.all_jobs
    n_jobs = len(jobs)
    row_h = 14
    plot_h = max(68, min(320, n_jobs * row_h + 18))
    svg_h = plot_h + PAD_T + PAD_B

    parts: list[str] = [
        f'<svg class="track-svg" data-track="4" viewBox="0 0 {SVG_W} {svg_h}" width="100%" role="img" aria-label="Runner Job Spans">',
    ]
    # Plot background & vertical time grid
    parts.append(
        f'<rect x="{PAD_L}" y="{PAD_T}" width="{PLOT_W}" height="{plot_h}" '
        f'fill="#0c1220" stroke="#22304a" stroke-width="1" rx="3"/>'
    )
    n = tl.num_steps
    if n > 1:
        tick_count = min(8, n)
        for k in range(tick_count):
            idx = round(k * (n - 1) / max(1, tick_count - 1))
            xp = _x_pos(idx, n)
            parts.append(
                f'<line x1="{xp:.1f}" y1="{PAD_T}" x2="{xp:.1f}" y2="{PAD_T + plot_h}" '
                f'stroke="#172236" stroke-width="1"/>'
            )
            hms = tl.grid_utc[idx][11:19]
            parts.append(
                f'<text x="{xp:.1f}" y="{PAD_T + plot_h + 15}" fill="#7f95b2" '
                f'font-size="10" text-anchor="middle">{_esc(hms)}</text>'
            )
    parts.append(_svg_scrub_hit_rect(svg_h, 4))

    if not jobs:
        parts.append(
            f'<text x="{PAD_L + PLOT_W / 2:.1f}" y="{PAD_T + plot_h / 2:.1f}" fill="#64748b" '
            f'font-size="12" text-anchor="middle">No runner job spans recorded in this window</text>'
        )
    else:
        max_rows = max(1, (plot_h - 10) // row_h)
        shown = jobs[:max_rows]
        win_start = tl.bundle.window.start_epoch
        win_end = tl.bundle.window.end_epoch
        win_span = max(1.0, win_end - win_start)

        for r_idx, job in enumerate(shown):
            y = PAD_T + 6 + r_idx * row_h
            conc = (job.conclusion or "").lower()
            if job.status.lower() == "queued" or job.started_epoch is None:
                bar_col = "#64748b"
                s_ep = job.started_epoch or win_start
                x0 = PAD_L + max(0.0, min(1.0, (s_ep - win_start) / win_span)) * PLOT_W
                parts.append(
                    f'<rect x="{x0:.1f}" y="{y:.1f}" width="6" height="9" rx="2" fill="{bar_col}" opacity="0.8">'
                    f'<title>{_esc(job.name)} (queued — never started)</title></rect>'
                )
            else:
                bar_col = "#34d399" if conc == "success" else ("#ff4d6d" if conc in {"failure", "cancelled", "aborted"} else "#38bdf8")
                s_ep = max(win_start, job.started_epoch)
                e_ep = min(win_end, job.completed_epoch if job.completed_epoch is not None else win_end)
                x0 = PAD_L + ((s_ep - win_start) / win_span) * PLOT_W
                x1 = PAD_L + ((e_ep - win_start) / win_span) * PLOT_W
                w = max(3.0, x1 - x0)
                qual_tag = f" [{job.quality}]" if job.quality != "measured" else ""
                stroke_attr = (
                    ' stroke="#fbbf24" stroke-width="0.9" stroke-dasharray="3 2"'
                    if job.quality != "measured"
                    else ""
                )
                parts.append(
                    f'<rect x="{x0:.1f}" y="{y:.1f}" width="{w:.1f}" height="9" rx="2" fill="{bar_col}" opacity="0.88"{stroke_attr}>'
                    f'<title>{_esc(job.name)} on {_esc(job.runner or job.host or "unassigned")}: '
                    f'{_esc(job.started_utc or "?")} -> {_esc(job.completed_utc or "open")} ({_esc(job.conclusion or job.status)}){_esc(qual_tag)}</title></rect>'
                )
            label_txt = (job.host or job.runner or job.name)[:10]
            parts.append(
                f'<text x="{PAD_L - 6}" y="{y + 8:.1f}" fill="#8fa3bf" font-size="9.2" '
                f'text-anchor="end">{_esc(label_txt)}</text>'
            )

    parts.extend(_svg_event_lines(tl, svg_h))
    parts.append(_svg_scrubber_cursor_line(svg_h, 4))
    parts.append("</svg>")
    return "\n".join(parts)


_STATE_CODE = {
    "measured": "M",
    "estimated": "E",
    "inferred": "N",
    "interpolated": "I",
    "held": "H",
    "missing": "?",
    "quarantined": "Q",
}


def _pack_states(points: tuple[Any, ...]) -> str:
    return "".join(_STATE_CODE.get(p.state, "?") for p in points)


def _pack_vals(points: tuple[Any, ...], digits: int = 1) -> list[float | None]:
    return [
        round(p.value, digits)
        if p.value is not None and p.state not in {"missing", "quarantined"}
        else None
        for p in points
    ]


def _pack_gaps(points: tuple[Any, ...]) -> list[int | None]:
    return [round(p.gap_s) if p.gap_s is not None else None for p in points]


def _build_client_payload(report: AnalysisReport) -> dict[str, Any]:
    """Compact JSON payload powering the offline client-side interactive scrubber."""
    tl = report.timeline
    ups_payload: dict[str, dict[str, Any]] = {}
    for uid, ut in sorted(tl.ups_tracks.items()):
        if ut.realpower_watts.direct_count == 0:
            continue
        ups_payload[uid] = {
            "source": ut.realpower_source,
            "w": _pack_vals(ut.realpower_watts.points, 1),
            "ws": _pack_states(ut.realpower_watts.points),
            "wg": _pack_gaps(ut.realpower_watts.points),
            "v": _pack_vals(ut.input_voltage.points, 1),
        }

    # Find notable jump targets for quick scrubber buttons.
    peak_temp_idx = 0
    best_t = -999.0
    for i, pt in enumerate(tl.fleet_max_temp_c.points):
        if pt.value is not None and pt.state not in {"missing", "quarantined"} and pt.value > best_t:
            best_t = pt.value
            peak_temp_idx = i

    peak_psys_idx = 0
    best_p = -999.0
    for i, pt in enumerate(tl.rapl_fleet_psys_w.points):
        if pt.value is not None and pt.state not in {"missing", "quarantined"} and pt.value > best_p:
            best_p = pt.value
            peak_psys_idx = i

    kill_idx = next(
        (
            tl.nearest_index(e.epoch)
            for e in tl.all_events
            if "kill_internal_s" in e.metrics or "kill_latency_s" in e.metrics
        ),
        tl.num_steps - 1,
    )

    return {
        "n_steps": tl.num_steps,
        "pad_l": PAD_L,
        "plot_w": PLOT_W,
        "svg_w": SVG_W,
        "grid_hms": [u[11:19] for u in tl.grid_utc],
        "offsets_s": list(tl.grid_offsets_s),
        "ft": _pack_vals(tl.fleet_max_temp_c.points, 1),
        "fts": _pack_states(tl.fleet_max_temp_c.points),
        "ftg": _pack_gaps(tl.fleet_max_temp_c.points),
        "fhh": list(tl.fleet_hot_host),
        "fr": _pack_vals(tl.fleet_mean_rpm.points, 0),
        "frs": _pack_states(tl.fleet_mean_rpm.points),
        "rp": _pack_vals(tl.rapl_fleet_psys_w.points, 1),
        "rps": _pack_states(tl.rapl_fleet_psys_w.points),
        "rpg": _pack_gaps(tl.rapl_fleet_psys_w.points),
        "rk": _pack_vals(tl.rapl_fleet_pkg_w.points, 1),
        "jobs": list(tl.active_jobs_total),
        "ups": ups_payload,
        "events": [
            {
                "idx": tl.nearest_index(e.epoch),
                "title": e.title,
            }
            for e in tl.all_events
        ],
        "jumps": {
            "peak_temp_idx": peak_temp_idx,
            "peak_psys_idx": peak_psys_idx,
            "kill_idx": kill_idx,
        },
    }


def _render_power_incidents(report: AnalysisReport) -> str:
    """Per-bank summary; empty unless power findings or a UPS/host mapping exist."""
    coupling = report.summary_metrics.get("power_thermal_coupling", [])
    power = [a for a in report.anomalies if a.code in POWER_INCIDENT_CODES]
    if not coupling and not power:
        return ""
    rows: list[str] = []
    for bank in ups_bank_summaries(report.timeline):
        load = f"{bank.peak_load_pct:.1f}%" if bank.peak_load_pct is not None else "N/A"
        watts = f"{bank.peak_watts:.0f} W" if bank.peak_watts is not None else "N/A"
        runtime = f"{bank.min_runtime_s:.0f}s" if bank.min_runtime_s is not None else "N/A"
        codes = sorted({a.code for a in power if a.evidence.get("ups_id") == bank.ups_id})
        rows.append(
            "<tr>"
            + "".join(
                f'<td class="mono">{_esc(v)}</td>'
                for v in (bank.ups_id, load, watts, runtime, ", ".join(codes) or "-")
            )
            + "</tr>"
        )
    links = "".join(
        f"<li>{_esc(c['ups_id'])} &rarr; {_esc(c['host'])}: <strong>{_esc(c['status'])}</strong> "
        f"(paired={c['paired_samples']}, unsynchronized={c['rejected_unsynchronized']})</li>"
        for c in coupling
    )
    return (
        "<h2>UPS Power Incidents</h2><table><thead><tr><th>UPS</th><th>Peak Load</th>"
        "<th>Peak Power</th><th>Min Runtime</th><th>Findings</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        + (f'<ul class="small">{links}</ul>' if links else "")
        + "\n\n  "
    )


def _render_rapl_and_ups_battery_advisories(report: AnalysisReport) -> str:
    """Render additive RAPL & UPS OL LB / aged-battery advisory tables only when present."""
    rapl_advs = report.summary_metrics.get("rapl_thermal_advisories", [])
    ups_advs = report.summary_metrics.get("ups_battery_advisories", [])
    sections: list[str] = []
    if rapl_advs:
        rows = "".join(
            "<tr>"
            + "".join(
                f'<td class="mono">{_esc(v)}</td>'
                for v in (
                    adv["host"],
                    adv["severity"],
                    adv["code"],
                    f"{adv['pl1_w']:.0f}W / {adv['pl2_w']:.0f}W",
                    f"{adv['rated_tdp_w']:.0f}W / {adv['cooler_dissipation_w']:.0f}W",
                    f"{adv['recommended_reversible_pl1_w']:.1f}W / {adv['recommended_reversible_pl2_w']:.1f}W",
                    f"advisory_only={adv['advisory_only']}, writes={adv['live_actuator_writes']}",
                )
            )
            + "</tr>"
            for adv in rapl_advs
        )
        sections.append(
            "<h2>RAPL Power-Limit &amp; Cooler Advisories</h2>"
            "<table><thead><tr><th>Host</th><th>Severity</th><th>Code</th>"
            "<th>PL1 / PL2</th><th>TDP / Cooler</th><th>Recommended Reversible PL1 / PL2</th>"
            "<th>Safety</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    if ups_advs:
        def _fmt_opt_num(val: Any, suffix: str) -> str:
            return f"{val:.0f}{suffix}" if val is not None else "N/A"

        rows = "".join(
            "<tr>"
            + "".join(
                f'<td class="mono">{_esc(v)}</td>'
                for v in (
                    adv["ups_id"],
                    adv["severity"],
                    adv["code"],
                    adv["ups_status"],
                    f"wall={adv['on_wall_power']} batt={adv['on_battery']}",
                    f"{_fmt_opt_num(adv['battery_charge_pct'], '%')} / {_fmt_opt_num(adv['load_pct'], '%')}",
                    f"{_fmt_opt_num(adv['battery_runtime_s'], 's')} / {adv['battery_runtime_low_s']:.0f}s",
                    adv["action_advisory"],
                )
            )
            + "</tr>"
            for adv in ups_advs
        )
        sections.append(
            "<h2>UPS OL LB &amp; Aged-Battery Health Advisories</h2>"
            "<table><thead><tr><th>UPS</th><th>Severity</th><th>Code</th>"
            "<th>Status</th><th>Power Source</th><th>Charge / Load</th>"
            "<th>Runtime / Low</th><th>Advisory</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    if not sections:
        return ""
    return "\n\n  ".join(sections) + "\n\n  "


def render_html_report(report: AnalysisReport) -> str:
    """Render a completely self-contained, zero-network interactive HTML flight recorder report."""
    tl = report.timeline
    bundle = tl.bundle
    sm = report.summary_metrics

    thermal_svg = _render_thermal_svg(report)
    rpm_svg = _render_rpm_svg(report)
    rapl_svg = _render_rapl_svg(report)
    ups_svg = _render_ups_svg(report)
    jobs_svg = _render_jobs_svg(report)

    payload_json = _safe_json_for_script(_build_client_payload(report))

    # Build host filter pills
    host_chips_html: list[str] = ['<button type="button" class="chip active" data-host-filter="ALL">All Hosts</button>']
    for i_h, host in enumerate(sorted(tl.qbm_hosts)):
        col = HOST_PALETTE[i_h % len(HOST_PALETTE)]
        ht = tl.qbm_hosts[host]
        pk = f"{ht.peak_temp_c:.1f}°C" if ht.peak_temp_c is not None else "N/A"
        host_chips_html.append(
            f'<button type="button" class="chip" data-host-filter="{_esc(host)}">'
            f'<span class="swatch" style="background:{col}"></span>{_esc(host)} ({_esc(pk)})</button>'
        )

    # Build causal chain cards
    causal_cards_html: list[str] = []
    for st in report.causal_chain:
        ev_idx = tl.nearest_index(bundle.window.start_epoch + st.offset_s)
        bullets = "".join(f"<li>{_esc(b)}</li>" for b in st.evidence_bullets)
        causal_cards_html.append(
            f'<article class="card causal-card sev-{_esc(st.severity)}" data-jump-idx="{ev_idx}" tabindex="0">'
            f'<div class="card-head"><span class="badge sev-bg-{_esc(st.severity)}">STAGE {st.stage_num} · {_esc(st.phase)}</span>'
            f'<span class="mono muted">{_esc(st.ts_utc)} (t+{st.offset_s}s)</span></div>'
            f'<h3>{_esc(st.title)}</h3>'
            f'<p>{_esc(st.summary)}</p>'
            f'<ul>{bullets}</ul>'
            f"</article>"
        )
    if not causal_cards_html:
        causal_cards_html.append('<div class="card"><p class="muted">No causal fault stages detected in this window.</p></div>')

    # Build anomaly cards
    anom_cards_html: list[str] = []
    for a in report.anomalies:
        jump_idx = tl.nearest_index(bundle.window.start_epoch + (a.offset_s or 0))
        anom_cards_html.append(
            f'<article class="card anom-card sev-{_esc(a.severity)}" data-jump-idx="{jump_idx}" tabindex="0">'
            f'<div class="card-head"><span class="badge sev-bg-{_esc(a.severity)}">{_esc(a.severity.upper())}</span>'
            f'<span class="mono">{_esc(a.code)}</span>'
            f'<span class="mono muted">{_esc(a.target)}</span></div>'
            f'<h4>{_esc(a.title)}</h4>'
            f'<p>{_esc(a.detail)}</p>'
            f"</article>"
        )
    if not anom_cards_html:
        anom_cards_html.append('<div class="card"><p class="ok-text">Zero anomalies detected across all checks.</p></div>')

    # Build clickable event feed
    event_rows_html: list[str] = []
    for e in tl.all_events:
        e_idx = tl.nearest_index(e.epoch)
        event_rows_html.append(
            f'<tr class="ev-row" data-jump-idx="{e_idx}">'
            f'<td class="mono">{_esc(e.ts[11:19])}</td>'
            f'<td class="mono">t+{tl.grid_offsets_s[e_idx]}s</td>'
            f'<td><span class="badge sev-bg-{_esc(e.severity)}">{_esc(e.severity.upper())}</span></td>'
            f'<td class="mono">{_esc(e.quality)}</td>'
            f'<td class="mono">{_esc(e.service)}</td>'
            f'<td><strong>{_esc(e.title)}</strong><div class="muted small">{_esc(e.detail)}</div></td>'
            f"</tr>"
        )

    # Build provenance & data-quality tables
    prov_rows_html: list[str] = []
    for pr in bundle.provenance:
        sha = pr.sha256[:16] + "..." if pr.sha256 else "none"
        cad = f"{pr.cadence_s:.0f}s" if pr.cadence_s is not None else "event"
        prov_rows_html.append(
            f"<tr>"
            f'<td class="mono">{_esc(pr.source_id)}</td>'
            f'<td class="mono">{_esc(pr.kind)}</td>'
            f'<td class="mono">{_esc(cad)}</td>'
            f'<td class="mono">{_esc(sha)}</td>'
            f'<td class="mono">{_esc(pr.logical_ref)}</td>'
            f"<td>{_esc(pr.notes)}</td>"
            f"</tr>"
        )

    qual_rows_html: list[str] = []
    for key, qd in sorted(tl.data_quality_summary.items()):
        stale_badge = '<span class="badge sev-bg-warning">STALE/GAP</span>' if qd["is_stale"] else '<span class="badge sev-bg-info">OK</span>'
        mg = f"{qd['max_gap_s']:.1f}s" if qd["max_gap_s"] is not None else "N/A"
        partial_miss = qd.get("partial_cohort_missing", 0)
        miss_cell = (
            f"{qd['missing']} ({partial_miss} partial)" if partial_miss > 0 else str(qd["missing"])
        )
        qual_rows_html.append(
            f"<tr>"
            f'<td class="mono">{_esc(key)}</td>'
            f'<td class="mono">{qd["measured"]}</td>'
            f'<td class="mono">{qd["estimated"]}</td>'
            f'<td class="mono">{qd["inferred"]}</td>'
            f'<td class="mono">{qd["interpolated"]}</td>'
            f'<td class="mono">{_esc(miss_cell)}</td>'
            f'<td class="mono">{qd["quarantined"]}</td>'
            f'<td class="mono">{_esc(mg)}</td>'
            f"<td>{stale_badge}</td>"
            f"</tr>"
        )

    # KPI tiles
    peak_t_str = f"{sm['peak_temp_c']:.1f}°C" if sm["peak_temp_c"] is not None else "N/A"
    peak_host_str = sm["peak_temp_host"] or "none"
    rpm_str = f"{sm['fleet_mean_rpm']:.0f} RPM" if sm["fleet_mean_rpm"] is not None else "N/A"
    psys_str = f"{sm['peak_rapl_psys_w']:.1f} W" if sm["peak_rapl_psys_w"] is not None else "N/A"
    psys_delta_str = f"+{sm['delta_rapl_psys_w']:.1f} W burst" if sm["delta_rapl_psys_w"] is not None else "N/A"
    kill_str = f"{sm['kill_internal_s']:.3f}s" if sm["kill_internal_s"] is not None else "No trip"
    kill_sub = (
        f"SLA {sm['kill_sla_s']:.1f}s ({sm['kill_internal_s'] / sm['kill_sla_s']:.2f}x BREACH)"
        if sm["kill_internal_s"] is not None
        and sm["kill_sla_s"] > 0
        and sm["kill_internal_s"] > sm["kill_sla_s"]
        else f"SLA <= {sm['kill_sla_s']:.1f}s"
    )
    lag_entries = [
        f"{uid}: {m.best_lag_s:+d}s"
        for uid, m in sorted(report.ups_lag_metrics.items())
        if m.telemetry_available and m.best_lag_s is not None
    ]
    ups_lag_str = " / ".join(lag_entries) if lag_entries else "N/A"

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>Boylenet Flight Recorder — {_esc(bundle.incident_id)}</title>
<style>
:root {{
  --bg: #070b14;
  --panel: #0e1626;
  --panel-alt: #121d32;
  --border: #22324d;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --crit: #ff4d6d;
  --high: #fb923c;
  --warn: #fbbf24;
  --ok: #34d399;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.45;
}}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
.muted {{ color: var(--muted); }}
.small {{ font-size: 0.84rem; }}
.ok-text {{ color: var(--ok); }}
.container {{ max-width: 1220px; margin: 0 auto; padding: 20px 18px 48px; }}
header {{
  background: linear-gradient(135deg, #0d172a 0%, #13213c 100%);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 22px;
  margin-bottom: 16px;
}}
.eyebrow {{
  font-size: 0.75rem;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: var(--accent);
  font-weight: 700;
}}
h1 {{ margin: 4px 0 6px; font-size: 1.45rem; }}
h2 {{ margin: 22px 0 10px; font-size: 1.08rem; letter-spacing: 0.03em; color: #cbd5e1; border-bottom: 1px solid var(--border); padding-bottom: 5px; }}
h3, h4 {{ margin: 6px 0; }}
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 10px;
  margin-bottom: 16px;
}}
.kpi {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}}
.kpi-label {{ font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
.kpi-val {{ font-size: 1.32rem; font-weight: 700; margin: 3px 0; }}
.kpi-sub {{ font-size: 0.79rem; color: var(--muted); }}
.kpi-crit {{ border-left: 3px solid var(--crit); }}
.kpi-high {{ border-left: 3px solid var(--high); }}
.kpi-ok {{ border-left: 3px solid var(--ok); }}

.scrubber-bar {{
  position: sticky;
  top: 0;
  z-index: 20;
  background: rgba(11, 18, 32, 0.96);
  border: 1px solid #2c4166;
  border-radius: 9px;
  padding: 12px 16px;
  margin-bottom: 14px;
  backdrop-filter: blur(6px);
}}
.scrubber-controls {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}}
button {{
  background: #172540;
  color: var(--text);
  border: 1px solid #2e4369;
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 0.82rem;
  cursor: pointer;
}}
button:hover {{ background: #213457; border-color: var(--accent); }}
input[type="range"] {{ flex: 1; min-width: 180px; accent-color: var(--accent); }}

.hud-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
  gap: 8px;
}}
.hud-cell {{
  background: #090f1d;
  border: 1px solid #1c2a42;
  border-radius: 6px;
  padding: 6px 9px;
}}
.hud-k {{ font-size: 0.71rem; text-transform: uppercase; color: var(--muted); }}
.hud-v {{ font-size: 0.95rem; font-weight: 600; }}
.state-pill {{
  display: inline-block;
  font-size: 0.67rem;
  padding: 1px 5px;
  border-radius: 4px;
  margin-left: 5px;
  font-weight: 700;
  vertical-align: middle;
}}
.st-measured {{ background: #064e3b; color: #6ee7b7; }}
.st-estimated {{ background: #1e3a5f; color: #7dd3fc; }}
.st-inferred {{ background: #5c3d0e; color: #fcd34d; }}
.st-interpolated, .st-held {{ background: #2a2852; color: #c4b5fd; }}
.st-missing {{ background: #4c1d24; color: #fda4af; }}
.st-quarantined {{ background: #5c3d0e; color: #fb923c; }}

.legend-strip {{
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  align-items: center;
  font-size: 0.8rem;
  color: var(--muted);
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 14px;
  margin-bottom: 12px;
}}
.chip-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0 12px; }}
.chip {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 0.78rem;
  padding: 4px 9px;
  border-radius: 999px;
}}
.chip.active {{ background: #1e3a5f; border-color: var(--accent); }}
.swatch {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; }}

.track-panel {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 10px 12px 6px;
  margin-bottom: 10px;
}}
.track-head {{
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  margin-bottom: 4px;
  font-size: 0.86rem;
}}
.track-svg {{ display: block; width: 100%; height: auto; }}
.dimmed {{ opacity: 0.14; }}

.card-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
  gap: 10px;
}}
.card {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}}
.causal-card, .anom-card {{ cursor: pointer; transition: border-color 0.15s; }}
.causal-card:hover, .anom-card:hover {{ border-color: var(--accent); }}
.sev-critical {{ border-left: 3px solid var(--crit); }}
.sev-high {{ border-left: 3px solid var(--high); }}
.sev-warning {{ border-left: 3px solid var(--warn); }}
.sev-info {{ border-left: 3px solid var(--accent); }}
.card-head {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px; font-size: 0.78rem; }}
.badge {{
  display: inline-block;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.04em;
}}
.sev-bg-critical {{ background: #581224; color: #ff8fa3; }}
.sev-bg-high {{ background: #52290e; color: #fdba74; }}
.sev-bg-warning {{ background: #4f3a0a; color: #fde047; }}
.sev-bg-info {{ background: #10324a; color: #7dd3fc; }}
.card ul {{ margin: 6px 0 0; padding-left: 18px; font-size: 0.84rem; color: #cbd5e1; }}

table {{ width: 100%; border-collapse: collapse; font-size: 0.83rem; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }}
th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid #1b2840; vertical-align: top; }}
th {{ background: var(--panel-alt); color: #cbd5e1; font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }}
.ev-row {{ cursor: pointer; }}
.ev-row:hover {{ background: #16243d; }}
.ev-row.active-ev {{ background: #1d3154; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="eyebrow">Boylenet Flight Recorder · Offline Zero-Network Causal Timeline Reconstructor</div>
    <h1>{_esc(bundle.title)}</h1>
    <div class="mono small muted">
      Incident: {_esc(bundle.incident_id)} &nbsp;|&nbsp;
      Window: {_esc(bundle.window.start_utc)} &rarr; {_esc(bundle.window.end_utc)} ({int(bundle.window.duration_s)}s @ {bundle.window.step_s}s grid) &nbsp;|&nbsp;
      Schema: {_esc(bundle.schema)}
    </div>
    <p class="small" style="margin:8px 0 0">{_esc(bundle.summary)}</p>
  </header>

  <section class="kpi-grid">
    <div class="kpi {'kpi-crit' if sm['peak_temp_c'] is not None and sm['peak_temp_c'] >= bundle.thresholds.temp_breach_c else 'kpi-ok'}">
      <div class="kpi-label">Peak CPU Temp</div>
      <div class="kpi-val mono">{_esc(peak_t_str)}</div>
      <div class="kpi-sub">Host: {_esc(peak_host_str)} (limit {bundle.thresholds.temp_breach_c:.1f}°C)</div>
    </div>
    <div class="kpi {'kpi-crit' if report.anomalies_by_code('MANUAL_PWM_FAN_LOCK') else 'kpi-ok'}">
      <div class="kpi-label">Fleet Mean Fan RPM</div>
      <div class="kpi-val mono">{_esc(rpm_str)}</div>
      <div class="kpi-sub">PWM Locks: {len(report.anomalies_by_code('MANUAL_PWM_FAN_LOCK'))} host(s)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Peak QBM RAPL PSYS</div>
      <div class="kpi-val mono">{_esc(psys_str)}</div>
      <div class="kpi-sub">{_esc(psys_delta_str)}</div>
    </div>
    <div class="kpi {'kpi-crit' if report.anomalies_by_code('KILL_SLA_BREACH') else 'kpi-ok'}">
      <div class="kpi-label">Guard Kill Latency</div>
      <div class="kpi-val mono">{_esc(kill_str)}</div>
      <div class="kpi-sub">{_esc(kill_sub)}</div>
    </div>
    <div class="kpi {'kpi-high' if report.anomalies_by_code('UPS_METER_LAG') else 'kpi-ok'}">
      <div class="kpi-label">UPS Cross-Corr Lag</div>
      <div class="kpi-val mono" style="font-size:1.05rem">{_esc(ups_lag_str)}</div>
      <div class="kpi-sub">vs fast RAPL PSYS burst</div>
    </div>
    <div class="kpi {'kpi-crit' if sm['anomaly_counts']['critical'] > 0 else 'kpi-ok'}">
      <div class="kpi-label">Anomalies Detected</div>
      <div class="kpi-val mono">{len(report.anomalies)}</div>
      <div class="kpi-sub">CRIT {sm['anomaly_counts']['critical']} · HIGH {sm['anomaly_counts']['high']} · WARN {sm['anomaly_counts']['warning']}</div>
    </div>
  </section>

  <section class="scrubber-bar" aria-label="Master Time Scrubber">
    <div class="scrubber-controls">
      <button type="button" id="btn-play">Play</button>
      <button type="button" id="btn-prev">-1s</button>
      <button type="button" id="btn-next">+1s</button>
      <input type="range" id="time-slider" min="0" max="{max(0, tl.num_steps - 1)}" value="0" aria-label="Timeline second scrubber">
      <button type="button" id="btn-jump-psys">Peak PSYS</button>
      <button type="button" id="btn-jump-temp">Peak Temp</button>
      <button type="button" id="btn-jump-kill">Kill Event</button>
      <span class="mono" id="hud-clock" style="min-width:140px;text-align:right;font-weight:700">{_esc(bundle.window.start_utc[11:19])} (t+0s)</span>
    </div>
    <div class="hud-grid">
      <div class="hud-cell"><div class="hud-k">Fleet Max Temp</div><div class="hud-v mono" id="hud-temp">--</div></div>
      <div class="hud-cell"><div class="hud-k">Fleet Mean RPM</div><div class="hud-v mono" id="hud-rpm">--</div></div>
      <div class="hud-cell"><div class="hud-k">QBM RAPL PSYS / PKG</div><div class="hud-v mono" id="hud-rapl">--</div></div>
      <div class="hud-cell"><div class="hud-k">UPS Power</div><div class="hud-v mono" id="hud-ups">--</div></div>
      <div class="hud-cell"><div class="hud-k">Active Runner Jobs</div><div class="hud-v mono" id="hud-jobs">--</div></div>
      <div class="hud-cell"><div class="hud-k">Events @ Cursor</div><div class="hud-v small" id="hud-event">None</div></div>
    </div>
  </section>

  <div class="legend-strip">
    <strong>Sample Provenance Glyphs:</strong>
    <span>&#9679; Solid dot = <strong>Measured</strong> raw sample</span>
    <span>&#9675; Ring dot = <strong>Estimated</strong> (e.g. UPS load% &times; nominal W)</span>
    <span>&#9670; Diamond = <strong>Guard Probe / Inferred</strong> timestamp</span>
    <span>&#9476;&#9476; Dashed line = <strong>Interpolated</strong> (bounded cadence bridge)</span>
    <span>&#9618; Hatched band = <strong>Missing</strong> (never zero-filled)</span>
  </div>

  <div class="chip-row" aria-label="Host trace highlight filter">
    {"".join(host_chips_html)}
  </div>

  <section class="track-panel">
    <div class="track-head"><strong>Track 1 · QBM CPU Temperature (°C) &amp; Guard Probe Overlays</strong><span class="muted small">Solid dots = Prometheus 15s · Diamonds = Guard SSH probes · Gray dashed = Frozen sentinel</span></div>
    {thermal_svg}
  </section>

  <section class="track-panel">
    <div class="track-head"><strong>Track 2 · QBM Fan Speed (RPM) &amp; PWM Mode</strong><span class="muted small">Flat RPM during rising temperature indicates manual PWM lock (pwm1_enable=1)</span></div>
    {rpm_svg}
  </section>

  <section class="track-panel">
    <div class="track-head"><strong>Track 3 · QBM Fleet RAPL Power (PSYS Solid / Package Dashed, Watts)</strong><span class="muted small">12s energy counter telemetry</span></div>
    {rapl_svg}
  </section>

  <section class="track-panel">
    <div class="track-head"><strong>Track 4 · UPS Real Power Telemetry (APC1 Green vs CP1500 Orange)</strong><span class="muted small">Ring dots = estimated W · Solid dots = direct measured W</span></div>
    {ups_svg}
  </section>

  <section class="track-panel">
    <div class="track-head"><strong>Track 5 · Runner Job Execution Spans &amp; Systemd/Guard Event Markers</strong><span class="muted small">Green = success · Red = failure/aborted · Gray = queued · Click event dots to jump</span></div>
    {jobs_svg}
  </section>

  {_render_power_incidents(report)}{_render_rapl_and_ups_battery_advisories(report)}<h2>Reconstructed Causal Chain (Click Any Stage to Scrub)</h2>
  <section class="card-grid">
    {"".join(causal_cards_html)}
  </section>

  <h2>Automated Anomaly Diagnostics ({len(report.anomalies)})</h2>
  <section class="card-grid">
    {"".join(anom_cards_html)}
  </section>

  <h2>Discrete Systemd &amp; Guard Event Timeline ({len(tl.all_events)})</h2>
  <table>
    <thead><tr><th>UTC</th><th>Offset</th><th>Severity</th><th>Quality</th><th>Service</th><th>Event</th></tr></thead>
    <tbody>{"".join(event_rows_html) if event_rows_html else '<tr><td colspan="6" class="muted">No discrete events in window.</td></tr>'}</tbody>
  </table>

  <h2>Evidence Provenance &amp; Data Quality Accounting</h2>
  <table>
    <thead><tr><th>Source ID</th><th>Kind</th><th>Cadence</th><th>SHA-256</th><th>Logical Ref</th><th>Notes</th></tr></thead>
    <tbody>{"".join(prov_rows_html) if prov_rows_html else '<tr><td colspan="6" class="muted">No provenance records supplied.</td></tr>'}</tbody>
  </table>

  <div style="height:12px"></div>
  <table>
    <thead><tr><th>Track</th><th>Measured</th><th>Estimated</th><th>Inferred</th><th>Interpolated</th><th>Missing</th><th>Quarantined</th><th>Max Gap</th><th>Status</th></tr></thead>
    <tbody>{"".join(qual_rows_html)}</tbody>
  </table>
</div>

<script id="fr-payload" type="application/json">{payload_json}</script>
<script>
(function() {{
  "use strict";
  const rawEl = document.getElementById("fr-payload");
  if (!rawEl) return;
  const DATA = JSON.parse(rawEl.textContent || "{{}}");
  const N = DATA.n_steps || 1;
  const slider = document.getElementById("time-slider");
  const clockEl = document.getElementById("hud-clock");
  const tempEl = document.getElementById("hud-temp");
  const rpmEl = document.getElementById("hud-rpm");
  const raplEl = document.getElementById("hud-rapl");
  const upsEl = document.getElementById("hud-ups");
  const jobsEl = document.getElementById("hud-jobs");
  const eventEl = document.getElementById("hud-event");
  const playBtn = document.getElementById("btn-play");

  let curIdx = 0;
  let timerId = null;

  const STATE_NAME = {{
    M: "measured", E: "estimated", N: "inferred",
    I: "interpolated", H: "held", "?": "missing", Q: "quarantined"
  }};

  function makePill(code, gap) {{
    const state = STATE_NAME[code] || "missing";
    const sp = document.createElement("span");
    sp.className = "state-pill st-" + state;
    let txt = state.toUpperCase();
    if ((state === "interpolated" || state === "held") && typeof gap === "number") {{
      txt += " (±" + gap + "s)";
    }}
    sp.textContent = txt;
    return sp;
  }}

  function setHudVal(container, text, code, gap) {{
    container.textContent = "";
    const span = document.createElement("span");
    span.textContent = text;
    container.appendChild(span);
    if (code) container.appendChild(makePill(code, gap));
  }}

  function xForIdx(idx) {{
    if (N <= 1) return DATA.pad_l;
    return DATA.pad_l + (idx / (N - 1)) * DATA.plot_w;
  }}

  function setIdx(idx) {{
    curIdx = Math.max(0, Math.min(N - 1, Math.round(idx)));
    slider.value = String(curIdx);
    const x = xForIdx(curIdx);
    for (let t = 0; t < 5; t++) {{
      const line = document.getElementById("cursor-" + t);
      if (line) {{
        line.setAttribute("x1", x.toFixed(1));
        line.setAttribute("x2", x.toFixed(1));
      }}
    }}
    const utc = DATA.grid_hms[curIdx] || "";
    const off = DATA.offsets_s[curIdx] || 0;
    clockEl.textContent = utc + " (t+" + off + "s)";

    const tv = DATA.ft[curIdx];
    const ts = DATA.fts.charAt(curIdx) || "?";
    const tg = DATA.ftg[curIdx];
    const hh = DATA.fhh[curIdx] || "";
    setHudVal(tempEl, tv === null ? "MISSING" : tv.toFixed(1) + "°C " + hh, ts, tg);

    const rv = DATA.fr[curIdx];
    const rs = DATA.frs.charAt(curIdx) || "?";
    setHudVal(rpmEl, rv === null ? "MISSING" : Math.round(rv) + " RPM", rs, null);

    const pv = DATA.rp[curIdx];
    const ps = DATA.rps.charAt(curIdx) || "?";
    const pg = DATA.rpg[curIdx];
    const kv = DATA.rk[curIdx];
    const raplTxt = (pv === null ? "MISSING" : pv.toFixed(1) + "W") + " / " + (kv === null ? "--" : kv.toFixed(1) + "W");
    setHudVal(raplEl, raplTxt, ps, pg);

    const upsNames = Object.keys(DATA.ups || {{}}).sort();
    const uParts = [];
    let primaryUpsCode = "?";
    let primaryUpsGap = null;
    for (let i = 0; i < upsNames.length; i++) {{
      const uname = upsNames[i];
      const u = DATA.ups[uname];
      const wv = u.w[curIdx];
      const ws = u.ws.charAt(curIdx) || "?";
      if (wv !== null) {{
        uParts.push(uname.replace("cyberpower_", "CP").replace("apc_", "APC") + ":" + Math.round(wv) + "W");
        if (primaryUpsCode === "?") {{
          primaryUpsCode = ws;
          primaryUpsGap = u.wg[curIdx];
        }}
      }}
    }}
    setHudVal(upsEl, uParts.length ? uParts.join(" · ") : "MISSING", primaryUpsCode, primaryUpsGap);

    jobsEl.textContent = String(DATA.jobs[curIdx] || 0) + " running";

    const evMatches = (DATA.events || []).filter(function(e) {{ return Math.abs(e.idx - curIdx) <= 1; }});
    eventEl.textContent = evMatches.length ? evMatches.map(function(e) {{ return e.title; }}).join(" | ") : "None";

    document.querySelectorAll(".ev-row").forEach(function(row) {{
      const rIdx = Number(row.getAttribute("data-jump-idx"));
      row.classList.toggle("active-ev", Math.abs(rIdx - curIdx) <= 1);
    }});
  }}

  function idxFromSvgEvent(svg, evt) {{
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return curIdx;
    const svgX = ((evt.clientX - rect.left) / rect.width) * DATA.svg_w;
    const frac = (svgX - DATA.pad_l) / DATA.plot_w;
    return Math.round(Math.max(0, Math.min(1, frac)) * (N - 1));
  }}

  let dragging = false;
  document.querySelectorAll(".track-svg").forEach(function(svg) {{
    svg.addEventListener("pointerdown", function(evt) {{
      if (evt.target && evt.target.classList && evt.target.classList.contains("ev-dot")) return;
      dragging = true;
      setIdx(idxFromSvgEvent(svg, evt));
    }});
    svg.addEventListener("pointermove", function(evt) {{
      if (dragging || evt.buttons === 1) {{
        setIdx(idxFromSvgEvent(svg, evt));
      }}
    }});
  }});
  window.addEventListener("pointerup", function() {{ dragging = false; }});

  slider.addEventListener("input", function() {{ setIdx(Number(slider.value)); }});
  document.getElementById("btn-prev").addEventListener("click", function() {{ setIdx(curIdx - 1); }});
  document.getElementById("btn-next").addEventListener("click", function() {{ setIdx(curIdx + 1); }});
  document.getElementById("btn-jump-psys").addEventListener("click", function() {{ setIdx(DATA.jumps.peak_psys_idx); }});
  document.getElementById("btn-jump-temp").addEventListener("click", function() {{ setIdx(DATA.jumps.peak_temp_idx); }});
  document.getElementById("btn-jump-kill").addEventListener("click", function() {{ setIdx(DATA.jumps.kill_idx); }});

  function togglePlay() {{
    if (timerId !== null) {{
      window.clearInterval(timerId);
      timerId = null;
      playBtn.textContent = "Play";
      return;
    }}
    playBtn.textContent = "Pause";
    timerId = window.setInterval(function() {{
      setIdx((curIdx + 1) % N);
    }}, 120);
  }}
  playBtn.addEventListener("click", togglePlay);

  document.querySelectorAll("[data-jump-idx], .ev-dot").forEach(function(el) {{
    const jump = function() {{
      const attr = el.getAttribute("data-jump-idx") || el.getAttribute("data-idx");
      if (attr !== null) setIdx(Number(attr));
    }};
    el.addEventListener("click", jump);
    el.addEventListener("keydown", function(evt) {{
      if (evt.key === "Enter" || evt.key === " ") {{ evt.preventDefault(); jump(); }}
    }});
  }});

  document.querySelectorAll("[data-host-filter]").forEach(function(btn) {{
    btn.addEventListener("click", function() {{
      const sel = btn.getAttribute("data-host-filter");
      document.querySelectorAll("[data-host-filter]").forEach(function(b) {{
        b.classList.toggle("active", b === btn);
      }});
      document.querySelectorAll(".host-trace").forEach(function(tr) {{
        const h = tr.getAttribute("data-host");
        tr.classList.toggle("dimmed", sel !== "ALL" && h !== sel);
      }});
    }});
  }});

  window.addEventListener("keydown", function(evt) {{
    if (evt.key === "ArrowLeft") {{ setIdx(curIdx - 1); }}
    else if (evt.key === "ArrowRight") {{ setIdx(curIdx + 1); }}
    else if (evt.key === " " && document.activeElement === document.body) {{
      evt.preventDefault();
      togglePlay();
    }}
  }});

  setIdx(DATA.jumps.peak_temp_idx || 0);
}})();
</script>
</body>
</html>
"""
    # The static UPS track caption names specific banks; use a neutral one for incident bundles.
    if _render_power_incidents(report):
        document = re.sub(
            r"(Track 4 · UPS Real Power Telemetry) \([^)<]*\)", r"\1 (per bank)", document, count=1
        )
    return document
