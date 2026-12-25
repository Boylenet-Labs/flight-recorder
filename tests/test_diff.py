"""Tests for the incident diff engine comparing before vs after windows."""

from __future__ import annotations

import pathlib

import pytest

from bd_flight_recorder import (
    align_bundle,
    analyze_timeline,
    diff_reports,
    format_diff_terminal,
    load_bundle,
)

FIXTURES_DIR = pathlib.Path(__file__).resolve().parent.parent / "fixtures"


def test_diff_q71_baseline_to_q74_trip_detects_regression() -> None:
    q71 = analyze_timeline(align_bundle(load_bundle(FIXTURES_DIR / "q71_20261225T0129Z_baseline.json")))
    q74 = analyze_timeline(align_bundle(load_bundle(FIXTURES_DIR / "q74_20261225T0522Z_replay.json")))

    d = diff_reports(q71, q74)
    assert d.verdict == "REGRESSION"
    assert d.peak_temp_before_c == pytest.approx(74.0)
    assert d.peak_temp_after_c == pytest.approx(90.0)
    assert d.peak_temp_delta_c == pytest.approx(16.0)
    assert d.mean_rpm_delta is not None and d.mean_rpm_delta < -3800.0
    assert d.kill_latency_before_s is None
    assert d.kill_latency_after_s == pytest.approx(15.045)
    assert d.kill_sla_breached_before is False
    assert d.kill_sla_breached_after is True
    assert "MANUAL_PWM_FAN_LOCK" in d.added_anomaly_codes
    assert "KILL_SLA_BREACH" in d.added_anomaly_codes
    assert "THERMAL_THRESHOLD_BREACH" in d.added_anomaly_codes

    ups_by_id = {u.ups_id: u for u in d.ups_lag_diffs}
    assert ups_by_id["apc_1500"].after_lag_s == 0
    assert ups_by_id["cyberpower_1500"].before_lag_s is not None and ups_by_id["cyberpower_1500"].before_lag_s >= 45
    assert ups_by_id["cyberpower_1500"].after_lag_s is not None and ups_by_id["cyberpower_1500"].after_lag_s >= 80

    txt = format_diff_terminal(d)
    assert "VERDICT: REGRESSION" in txt
    assert "+16.0°C" in txt
    assert "15.045s" in txt


def test_diff_q74_to_q71_detects_improvement() -> None:
    q71 = analyze_timeline(align_bundle(load_bundle(FIXTURES_DIR / "q71_20261225T0129Z_baseline.json")))
    q74 = analyze_timeline(align_bundle(load_bundle(FIXTURES_DIR / "q74_20261225T0522Z_replay.json")))

    d = diff_reports(q74, q71)
    assert d.verdict == "IMPROVEMENT"
    assert d.peak_temp_delta_c == pytest.approx(-16.0)
    assert "MANUAL_PWM_FAN_LOCK" in d.resolved_anomaly_codes
    assert "KILL_SLA_BREACH" in d.resolved_anomaly_codes


def test_diff_identical_bundles_is_equivalent() -> None:
    q71 = analyze_timeline(align_bundle(load_bundle(FIXTURES_DIR / "q71_20261225T0129Z_baseline.json")))
    d = diff_reports(q71, q71)
    assert d.verdict == "EQUIVALENT"
    assert d.peak_temp_delta_c == pytest.approx(0.0)
    assert d.mean_rpm_delta == pytest.approx(0.0)
    assert d.added_anomaly_codes == ()
    assert d.resolved_anomaly_codes == ()
    payload = d.to_dict()
    assert payload["verdict"] == "EQUIVALENT"
