"""Positive and negative control tests for all causal anomaly detectors."""

from __future__ import annotations

import math
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from bd_flight_recorder import (
    SCHEMA_VERSION,
    BundleValidationError,
    align_bundle,
    analyze_timeline,
    parse_bundle,
    render_html_report,
)
from bd_flight_recorder.schema import TimelineEvent


def _ts(offset_s: int) -> str:
    base = datetime(2026, 12, 25, 5, 0, 0, tzinfo=UTC)
    return (base + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _base_bundle(duration_s: int = 180) -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "incident_id": "synth-anom",
        "title": "Synthetic Anomaly Test",
        "summary": "",
        "window": {"start_utc": _ts(0), "end_utc": _ts(duration_s), "step_s": 1},
        "provenance": [],
        "tracks": {
            "qbm_thermal": [],
            "aux_sensors": [],
            "rapl_power": [],
            "ups": [],
            "runner_jobs": [],
            "events": [],
        },
    }


def test_pwm_lock_positive_control_manual_low_rpm_during_ramp() -> None:
    raw = _base_bundle(60)
    temps = [58.0, 60.0, 74.0, 86.0, 88.0]
    rpms = [1680.0, 1681.0, 1682.0, 1683.0, 1683.0]
    for i, (t_c, rpm) in enumerate(zip(temps, rpms, strict=True)):
        raw["tracks"]["qbm_thermal"].append(
            {
                "ts": _ts(i * 15),
                "host": "bm-qbm01",
                "temp_c": t_c,
                "fan_rpm": rpm,
                "pwm1": 128,
                "pwm1_enable": 1,
                "source": "prom",
            }
        )
    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    locks = rep.anomalies_by_code("MANUAL_PWM_FAN_LOCK")
    assert len(locks) == 1
    assert locks[0].severity == "critical"
    assert locks[0].target == "bm-qbm01"
    assert locks[0].evidence["temp_rise_c"] == pytest.approx(30.0)
    assert locks[0].evidence["rpm_delta"] == pytest.approx(3.0)


def test_pwm_lock_negative_controls_auto_ramp_and_fullspeed_override_and_idle() -> None:
    raw = _base_bundle(60)
    # Host A: healthy automatic fan curve (pwm1_enable=2, RPM ramps 1800 -> 4600)
    for i, (t_c, rpm) in enumerate([(55.0, 1800.0), (65.0, 2900.0), (76.0, 4100.0), (80.0, 4600.0)]):
        raw["tracks"]["qbm_thermal"].append(
            {
                "ts": _ts(i * 15),
                "host": "host-auto",
                "temp_c": t_c,
                "fan_rpm": rpm,
                "pwm1": 200,
                "pwm1_enable": 2,
                "source": "prom",
            }
        )
    # Host B: intentional 100% full-speed override (FanCtrlOvrd=Enabled, pwm1=255, 5600 RPM, safe 72C)
    for i, (t_c, rpm) in enumerate([(49.0, 5600.0), (60.0, 5605.0), (72.0, 5602.0), (55.0, 5600.0)]):
        raw["tracks"]["qbm_thermal"].append(
            {
                "ts": _ts(i * 15),
                "host": "host-fullspeed",
                "temp_c": t_c,
                "fan_rpm": rpm,
                "pwm1": 255,
                "pwm1_enable": 1,
                "source": "prom",
            }
        )
    # Host C: idle manual low RPM with NO temperature climb
    for i, t_c in enumerate([54.0, 55.0, 54.0, 55.0]):
        raw["tracks"]["qbm_thermal"].append(
            {
                "ts": _ts(i * 15),
                "host": "host-idle",
                "temp_c": t_c,
                "fan_rpm": 1680.0,
                "pwm1": 128,
                "pwm1_enable": 1,
                "source": "prom",
            }
        )
    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    assert rep.anomalies_by_code("MANUAL_PWM_FAN_LOCK") == []


def test_frozen_sensor_positive_and_negative_controls() -> None:
    # Positive: aux sensor stuck at 47.0C while host ramps +26C, plus primary sensor stuck on host2 under +80W ramp
    raw = _base_bundle(60)
    for i, t_c in enumerate([58.0, 72.0, 84.0, 66.0]):
        raw["tracks"]["qbm_thermal"].append(
            {"ts": _ts(i * 15), "host": "host-ramp", "temp_c": t_c, "fan_rpm": 3500.0, "source": "prom"}
        )
        raw["tracks"]["aux_sensors"].append(
            {
                "ts": _ts(i * 15),
                "sensor_id": "sentinel_frozen",
                "host": "host-ramp",
                "metric": "cpu_temp_c",
                "value": 47.0,
                "unit": "°C",
                "source": "sentinel",
            }
        )
        # Host 2 primary temp frozen at 50.0C while RAPL jumps 25W -> 115W!
        raw["tracks"]["qbm_thermal"].append(
            {"ts": _ts(i * 15), "host": "host-stuck-primary", "temp_c": 50.0, "fan_rpm": 2000.0, "source": "prom"}
        )
        raw["tracks"]["rapl_power"].append(
            {
                "ts": _ts(i * 15),
                "host": "host-stuck-primary",
                "pkg_watts": 10.0 + (70.0 if i == 2 else 0.0),
                "psys_watts": 25.0 + (90.0 if i == 2 else 0.0),
                "source": "rapl",
            }
        )
        # Host 3 truly idle: constant aux sensor 42.0C with NO ramp (negative control!)
        raw["tracks"]["qbm_thermal"].append(
            {"ts": _ts(i * 15), "host": "host-idle", "temp_c": 42.0, "fan_rpm": 1800.0, "source": "prom"}
        )
        raw["tracks"]["rapl_power"].append(
            {"ts": _ts(i * 15), "host": "host-idle", "pkg_watts": 10.0, "psys_watts": 25.0, "source": "rapl"}
        )
        raw["tracks"]["aux_sensors"].append(
            {
                "ts": _ts(i * 15),
                "sensor_id": "sentinel_idle",
                "host": "host-idle",
                "metric": "cpu_temp_c",
                "value": 42.0,
                "unit": "°C",
                "source": "sentinel",
            }
        )

    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    frozen = rep.anomalies_by_code("FROZEN_TELEMETRY_SENSOR")
    targets = {a.target for a in frozen}
    assert "host-ramp:sentinel_frozen" in targets
    assert "host-stuck-primary:primary_temp_c" in targets
    # Negative control: genuinely idle host MUST NOT be flagged as frozen!
    assert "host-idle:sentinel_idle" not in targets
    assert "host-idle:primary_temp_c" not in targets


def test_ups_cross_correlation_lag_positive_and_negative_controls() -> None:
    raw = _base_bundle(180)
    # Create a clean Gaussian-like RAPL burst peaking at t=48s (+400W).
    # ups_fast responds in-phase (lag=0s); ups_lagged responds identically shifted by +42s!
    def burst(t: int) -> float:
        return 400.0 * math.exp(-((t - 48) ** 2) / (2 * 10.0**2))

    for t in range(0, 181, 6):
        b_now = burst(t)
        b_lag = burst(t - 42)
        raw["tracks"]["rapl_power"].append(
            {"ts": _ts(t), "host": "qbm8_sum", "pkg_watts": 90.0 + 0.6 * b_now, "psys_watts": 210.0 + b_now, "source": "rapl"}
        )
        raw["tracks"]["ups"].append(
            {
                "ts": _ts(t),
                "ups_id": "ups_fast",
                "realpower_watts": 420.0 + 0.25 * b_now,
                "realpower_source": "estimated",
                "input_voltage": 114.0 - (2.0 if b_now > 150 else 0.0),
                "status": "OL",
                "source": "nut",
            }
        )
        raw["tracks"]["ups"].append(
            {
                "ts": _ts(t),
                "ups_id": "ups_lagged",
                "realpower_watts": 520.0 + 0.15 * b_lag,
                "realpower_source": "measured",
                "input_voltage": 115.0 - (2.0 if b_now > 150 else 0.0),
                "status": "OL",
                "source": "nut",
            }
        )
        raw["tracks"]["ups"].append(
            {
                "ts": _ts(t),
                "ups_id": "ups_blind",
                "realpower_watts": None,
                "status": "OL",
                "source": "nut",
                "quality": "missing",
                "runtime_quarantined": True,
                "runtime_raw_s": 125040.0,
            }
        )

    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    fast_m = rep.ups_lag_metrics["ups_fast"]
    lag_m = rep.ups_lag_metrics["ups_lagged"]
    blind_m = rep.ups_lag_metrics["ups_blind"]

    assert fast_m.lag_detected is False
    assert fast_m.best_lag_s is not None and abs(fast_m.best_lag_s) <= 2
    assert fast_m.r_zero is not None and fast_m.r_zero > 0.95

    assert lag_m.lag_detected is True
    assert lag_m.best_lag_s is not None and 39 <= lag_m.best_lag_s <= 45
    assert lag_m.best_r is not None and lag_m.best_r > 0.95
    assert lag_m.peer_lag_diff_s is not None and lag_m.peer_lag_diff_s >= 38

    assert blind_m.telemetry_available is False
    assert blind_m.lag_detected is False
    assert {a.target for a in rep.anomalies_by_code("UPS_METER_LAG")} == {"ups_lagged"}
    assert {a.target for a in rep.anomalies_by_code("UPS_TELEMETRY_GAP")} == {"ups_blind"}


def test_kill_sla_breach_positive_and_negative_controls() -> None:
    # Positive: 15.045s > 2.0s SLA
    raw_bad = _base_bundle(60)
    for t in range(0, 61, 10):
        raw_bad["tracks"]["rapl_power"].append(
            {"ts": _ts(t), "host": "qbm8_sum", "pkg_watts": 300.0, "psys_watts": 600.0, "source": "rapl"}
        )
    raw_bad["tracks"]["events"] = [
        {
            "event_id": "kill-slow",
            "ts": _ts(30),
            "kind": "systemd_trip_recontained",
            "service": "bd-q74-48-guard.service",
            "severity": "critical",
            "title": "Slow recontainment",
            "detail": "Took 15.045s",
            "source": "receipt",
            "metrics": {"kill_internal_s": 15.045, "sla_target_s": 2.0, "clean_f1_zero": True},
        }
    ]
    rep_bad = analyze_timeline(align_bundle(parse_bundle(raw_bad)))
    sla = rep_bad.anomalies_by_code("KILL_SLA_BREACH")
    assert len(sla) == 1
    assert sla[0].severity == "critical"
    assert sla[0].evidence["ratio"] == pytest.approx(7.52, abs=0.02)
    assert sla[0].evidence["overrun_psys_kj"] > 5.0

    # Negative control: 1.088s <= 2.0s SLA
    raw_ok = _base_bundle(60)
    raw_ok["tracks"]["events"] = [
        {
            "event_id": "kill-fast",
            "ts": _ts(30),
            "kind": "systemd_trip_recontained",
            "service": "bd-q74-48-guard.service",
            "severity": "info",
            "title": "Fast recontainment",
            "detail": "Took 1.088s",
            "source": "receipt",
            "metrics": {"kill_internal_s": 1.088, "sla_target_s": 2.0, "clean_f1_zero": True},
        }
    ]
    rep_ok = analyze_timeline(align_bundle(parse_bundle(raw_ok)))
    assert rep_ok.anomalies_by_code("KILL_SLA_BREACH") == []


def test_ups_lag_with_missing_sample_at_rapl_peak_handles_none_delta_safely() -> None:
    raw = _base_bundle(180)

    def burst(t: int) -> float:
        return 400.0 * math.exp(-((t - 48) ** 2) / (2 * 10.0**2))

    for t in range(0, 181, 6):
        b_now = burst(t)
        raw["tracks"]["rapl_power"].append(
            {
                "ts": _ts(t),
                "host": "qbm8_sum",
                "pkg_watts": 90.0 + 0.6 * b_now,
                "psys_watts": 210.0 + b_now,
                "source": "rapl",
            }
        )
        # Drop UPS telemetry across t=30..66 (gap > max_interp_gap_s=30s) so ups_vals at RAPL peak (t=48) is None!
        if 30 <= t <= 66:
            continue
        b_lag = burst(t - 42)
        raw["tracks"]["ups"].append(
            {
                "ts": _ts(t),
                "ups_id": "ups_gapped_lag",
                "realpower_watts": 520.0 + 0.15 * b_lag,
                "realpower_source": "measured",
                "status": "OL",
                "source": "nut",
            }
        )

    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    m = rep.ups_lag_metrics["ups_gapped_lag"]
    assert m.lag_detected is True
    assert m.peak_delta_at_burst_w is None
    lags = rep.anomalies_by_code("UPS_METER_LAG")
    assert len(lags) == 1
    assert "moved N/A" in lags[0].detail

    # HTML renderer must also handle peak_delta_at_burst_w=None without NoneType.__format__ crash!
    html_out = render_html_report(rep)
    assert "burst dW=N/A" in html_out


def test_event_metrics_invalid_floats_and_non_positive_divisors_rejected() -> None:
    # 1. Parser MUST fail closed (BundleValidationError) on malformed kill_internal_s / kill_latency_s
    #    (including string numbers like "15.045", bools, negatives, NaN, Inf, and huge ints).
    bad_kill_values: list[Any] = [
        True,
        False,
        "15.045",
        float("nan"),
        float("inf"),
        float("-inf"),
        -5.0,
        10**400,
    ]
    for key in ("kill_internal_s", "kill_latency_s"):
        for val in bad_kill_values:
            raw = _base_bundle(60)
            raw["tracks"]["events"] = [
                {
                    "event_id": "bad-kill",
                    "ts": _ts(10),
                    "kind": "systemd_trip_recontained",
                    "service": "guard.service",
                    "severity": "warning",
                    "title": "Bad kill metric",
                    "source": "test",
                    "metrics": {key: val},
                }
            ]
            with pytest.raises(BundleValidationError):
                parse_bundle(raw)

    # 2. Parser MUST fail closed on non-positive / malformed sla_target_s divisors.
    bad_sla_values: list[Any] = [0, 0.0, -2.0, False, True, "bad", float("nan"), float("inf")]
    for sla_val in bad_sla_values:
        raw = _base_bundle(60)
        raw["tracks"]["events"] = [
            {
                "event_id": "bad-sla",
                "ts": _ts(10),
                "kind": "systemd_trip_recontained",
                "service": "guard.service",
                "severity": "critical",
                "title": "Bad SLA divisor",
                "source": "test",
                "metrics": {"kill_internal_s": 5.0, "sla_target_s": sla_val},
            }
        ]
        with pytest.raises(BundleValidationError):
            parse_bundle(raw)

    # 3. Explicit null kill_internal_s / sla_target_s is allowed (treated as absent / default SLA).
    raw_null = _base_bundle(60)
    raw_null["tracks"]["events"] = [
        {
            "event_id": "null-kill",
            "ts": _ts(10),
            "kind": "info",
            "service": "guard.service",
            "severity": "info",
            "title": "Null metrics",
            "source": "test",
            "metrics": {"kill_internal_s": None, "sla_target_s": None},
        }
    ]
    rep_null = analyze_timeline(align_bundle(parse_bundle(raw_null)))
    assert rep_null.anomalies_by_code("KILL_SLA_BREACH") == []

    # 4. Defense-in-depth: programmatic TimelineEvent bypassing parse_bundle must never crash.
    base_bundle = parse_bundle(_base_bundle(60))
    epoch0 = base_bundle.window.start_epoch
    prog_bad_kill = replace(
        base_bundle,
        events=tuple(
            TimelineEvent(
                event_id=f"prog-bad-kill-{idx}",
                ts=_ts(10 + idx),
                epoch=epoch0 + 10 + idx,
                kind="systemd_trip_recontained",
                service="guard.service",
                severity="warning",
                title=f"Programmatic bad kill {idx}",
                detail="",
                source="test",
                metrics={"kill_internal_s": val},
            )
            for idx, val in enumerate([*bad_kill_values, None])
        ),
    )
    rep_prog_kill = analyze_timeline(align_bundle(prog_bad_kill))
    assert rep_prog_kill.anomalies_by_code("KILL_SLA_BREACH") == []
    assert rep_prog_kill.summary_metrics["kill_internal_s"] is None
    assert not any(s.phase == "CONTAINMENT" for s in rep_prog_kill.causal_chain)

    prog_bad_sla = replace(
        base_bundle,
        events=tuple(
            TimelineEvent(
                event_id=f"prog-bad-sla-{idx}",
                ts=_ts(10 + idx),
                epoch=epoch0 + 10 + idx,
                kind="systemd_trip_recontained",
                service="guard.service",
                severity="critical",
                title=f"Programmatic bad SLA {idx}",
                detail="",
                source="test",
                metrics={"kill_internal_s": 5.0, "sla_target_s": sla_val},
            )
            for idx, sla_val in enumerate([*bad_sla_values, None])
        ),
    )
    rep_prog_sla = analyze_timeline(align_bundle(prog_bad_sla))
    breaches = rep_prog_sla.anomalies_by_code("KILL_SLA_BREACH")
    assert len(breaches) == len(bad_sla_values) + 1
    for b in breaches:
        assert b.evidence["sla_target_s"] == pytest.approx(2.0)
        assert b.evidence["ratio"] == pytest.approx(2.5)
    assert "<!DOCTYPE html>" in render_html_report(rep_prog_sla)
