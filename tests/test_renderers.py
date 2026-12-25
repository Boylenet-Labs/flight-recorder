"""Tests for terminal ASCII/Unicode rendering, HTML zero-network self-containment, and XSS escaping."""

from __future__ import annotations

import json
import pathlib
import re
from dataclasses import replace

from bd_flight_recorder import (
    SCHEMA_VERSION,
    align_bundle,
    analyze_timeline,
    load_bundle,
    parse_bundle,
    render_html_report,
    render_terminal_report,
)
from bd_flight_recorder.terminal import render_sparkline

FIXTURES_DIR = pathlib.Path(__file__).resolve().parent.parent / "fixtures"


def test_sparkline_marks_missing_explicitly_in_unicode_and_ascii() -> None:
    vals = [10.0, 20.0, None, None, 50.0]
    uni = render_sparkline(vals, width=5, ascii_only=False)
    asc = render_sparkline(vals, width=5, ascii_only=True)
    assert len(uni) == 5 and uni[2] == "·" and uni[3] == "·"
    assert len(asc) == 5 and asc[2] == "." and asc[3] == "."
    assert asc.isascii()


def test_terminal_report_ascii_and_causal_table_alignment() -> None:
    bundle = load_bundle(FIXTURES_DIR / "q74_20261225T0522Z_replay.json")
    rep = analyze_timeline(align_bundle(bundle))
    txt = render_terminal_report(rep, stride=15, ascii_only=True)
    assert "[MULTI-TRACK SPARKLINES]" in txt
    assert "[ALIGNED CAUSAL TIMELINE TABLE" in txt
    assert "MANUAL_PWM_FAN_LOCK" in txt
    assert "UPS_METER_LAG" in txt
    assert "KILL_SLA_BREACH" in txt
    assert "FROZEN_TELEMETRY_SENSOR" in txt
    # Explicit missing tail marker in table
    assert "---?" in txt


def test_html_self_contained_zero_network_and_missing_markers() -> None:
    bundle = load_bundle(FIXTURES_DIR / "q74_20261225T0522Z_replay.json")
    rep = analyze_timeline(align_bundle(bundle))
    out = render_html_report(rep)

    # Strictly zero external network references, CDNs, or remote stylesheets/scripts!
    assert "http://" not in out.lower()
    assert "https://" not in out.lower()
    assert "@import" not in out.lower()
    assert not re.search(r"<script[^>]+src=", out, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", out, re.IGNORECASE)
    assert "default-src 'none'" in out
    assert "base-uri 'none'" in out
    assert "form-action 'none'" in out

    # Explicit visual markings for missing/interpolated/measured points and synchronized SVG tracks
    assert out.count('class="track-svg"') == 5
    assert "miss-pat-" in out
    assert "stroke-dasharray=" in out
    assert "MISSING" in out
    assert "Interpolated" in out

    # Verify scrub-hit transparent overlay sits BEHIND event dots, guard probes, and job bars in all 5 tracks!
    svgs = re.findall(r"<svg class=\"track-svg\".*?</svg>", out, re.S)
    assert len(svgs) == 5
    for idx, svg in enumerate(svgs):
        hit_pos = svg.index('class="scrub-hit"')
        first_ev_dot = svg.index('class="ev-dot"')
        assert hit_pos < first_ev_dot, f"Track {idx}: scrub-hit occludes .ev-dot!"
        assert f'id="cursor-{idx}"' in svg
        assert 'pointer-events="none"' in svg[svg.index(f'id="cursor-{idx}"') :]
        if idx == 0:
            # Track 1: guard probe diamond tooltips must sit in front of scrub-hit
            assert hit_pos < svg.index("<polygon ")
        if idx == 4:
            # Track 5: job bar tooltips must sit in front of scrub-hit
            first_job_title = svg.index("<title>")
            assert hit_pos < first_job_title

    # Embedded payload must be strict valid JSON
    m = re.search(r'<script id="fr-payload" type="application/json">(.*?)</script>', out, re.S)
    assert m is not None
    payload = json.loads(m.group(1))
    assert payload["n_steps"] == rep.timeline.num_steps


def test_html_xss_escaping_in_markup_and_script_payload() -> None:
    xss_script = '</script><script>alert("xss1")</script>'
    xss_attr = '" onmouseover="alert(2)" /><img src=x onerror=alert(3)>'
    raw = {
        "schema": SCHEMA_VERSION,
        "incident_id": f"xss-{xss_attr}",
        "title": f"Incident {xss_script}",
        "summary": f"Summary {xss_attr}",
        "window": {
            "start_utc": "2026-12-25T05:00:00Z",
            "end_utc": "2026-12-25T05:00:10Z",
            "step_s": 1,
        },
        "provenance": [
            {
                "source_id": "src-xss",
                "kind": "log",
                "logical_ref": f"ref://{xss_script}",
                "notes": xss_attr,
            }
        ],
        "tracks": {
            "qbm_thermal": [
                {
                    "ts": "2026-12-25T05:00:00Z",
                    "host": f"host-{xss_attr}",
                    "temp_c": 60.0,
                    "fan_rpm": 1680.0,
                    "source": xss_script,
                },
                {
                    "ts": "2026-12-25T05:00:10Z",
                    "host": f"host-{xss_attr}",
                    "temp_c": 88.0,
                    "fan_rpm": 1680.0,
                    "pwm1_enable": 1,
                    "pwm1": 128,
                    "source": xss_script,
                },
            ],
            "aux_sensors": [],
            "rapl_power": [],
            "ups": [],
            "runner_jobs": [
                {
                    "job_id": "j-xss",
                    "name": f"job-{xss_script}",
                    "runner": f"r-{xss_attr}",
                    "host": f"host-{xss_attr}",
                    "workflow": xss_attr,
                    "started_utc": "2026-12-25T05:00:01Z",
                    "completed_utc": "2026-12-25T05:00:08Z",
                    "status": "completed",
                    "conclusion": "failure",
                    "source": "ci",
                }
            ],
            "events": [
                {
                    "event_id": "ev-xss",
                    "ts": "2026-12-25T05:00:05Z",
                    "kind": "trip",
                    "service": f"svc-{xss_attr}",
                    "severity": "critical",
                    "title": xss_script,
                    "detail": xss_attr,
                    "source": "guard",
                    "metrics": {"kill_internal_s": 5.0},
                }
            ],
        },
    }
    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    out = render_html_report(rep)

    # Zero unescaped script breakout or HTML tag injection!
    assert "<script>alert" not in out
    assert "<img src=x" not in out
    assert 'onmouseover="alert' not in out
    # Exactly two script tags in the whole document (fr-payload + inline controller)
    assert len(re.findall(r"<script\b", out)) == 2
    assert len(re.findall(r"</script>", out)) == 2
    # Payload JSON must still parse cleanly and preserve the literal string data safely
    m = re.search(r'<script id="fr-payload" type="application/json">(.*?)</script>', out, re.S)
    assert m is not None
    payload = json.loads(m.group(1))
    assert payload["events"][0]["title"] == xss_script
    # Inline JS must never use innerHTML
    assert "innerHTML" not in out


def test_html_ups_annotation_handles_none_r_zero_and_none_peak_delta() -> None:
    bundle = load_bundle(FIXTURES_DIR / "q74_20261225T0522Z_replay.json")
    rep = analyze_timeline(align_bundle(bundle))
    patched_metrics = dict(rep.ups_lag_metrics)
    patched_metrics["cyberpower_1500"] = replace(
        patched_metrics["cyberpower_1500"],
        r_zero=None,
        peak_delta_at_burst_w=None,
        lag_detected=True,
    )
    patched_rep = replace(rep, ups_lag_metrics=patched_metrics)
    out = render_html_report(patched_rep)
    assert "r(0)=N/A, burst dW=N/A" in out
