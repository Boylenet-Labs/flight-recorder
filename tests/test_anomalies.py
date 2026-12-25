"""Positive and negative control tests for all causal anomaly detectors."""

from __future__ import annotations

import hashlib
import json
import math
import pathlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from bd_flight_recorder import (
    SCHEMA_VERSION,
    BundleValidationError,
    align_bundle,
    analyze_timeline,
    assert_opsec_clean,
    load_bundle,
    parse_bundle,
    render_html_report,
    render_terminal_report,
    verify_audit_chain_jsonl,
)
from bd_flight_recorder.anomalies import POWER_INCIDENT_CODES
from bd_flight_recorder.cli import main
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
                "host": "host-01",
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
    assert locks[0].target == "host-01"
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
            "service": "thermal-guard.service",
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
            "service": "thermal-guard.service",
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


# --- Power-coupled step-load incidents ---

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
UPS_FIXTURE = ROOT_DIR / "fixtures" / "synthetic_multi_ups_probe_abort_replay.json"
UPS_FIXTURE_AUDIT_HEAD = "2409441ff2ef3c91e8c5d969d963131bee1ec665ba78806ac4c689baeea0a432"


def _ups(offset_s: int, **fields: Any) -> dict[str, Any]:
    return {"ts": _ts(offset_s), "ups_id": "ups-bank-a", "source": "synth", **fields}


def _abort(offset_s: int, ups_id: str = "ups-bank-a", quality: str = "measured") -> dict[str, Any]:
    return {
        "event_id": f"abort-{offset_s}",
        "ts": _ts(offset_s),
        "kind": "auto_abort",
        "service": "probe",
        "severity": "high",
        "title": "Auto-abort",
        "quality": quality,
        "metrics": {"ups_id": ups_id},
    }


def _run(
    ups: list[dict[str, Any]],
    *,
    events: list[dict[str, Any]] | None = None,
    thresholds: dict[str, Any] | None = None,
) -> Any:
    raw = _base_bundle(180)
    raw["tracks"]["ups"] = ups
    raw["tracks"]["events"] = events or []
    raw["thresholds"] = thresholds or {}
    return analyze_timeline(align_bundle(parse_bundle(raw)))


@pytest.mark.parametrize(
    ("events", "after_pct", "severity", "abort_observed", "settled"),
    [
        ([_abort(12)], 40.0, "high", True, True),
        ([], 40.0, "critical", False, False),
        ([_abort(12)], 81.0, "critical", True, False),
        ([_abort(12)], None, "critical", True, False),
        ([_abort(12, "ups-bank-b")], 40.0, "critical", False, False),
        ([_abort(12, quality="inferred")], 40.0, "critical", False, False),
        ([_abort(40)], 40.0, "critical", False, False),
        ([_abort(5)], 40.0, "critical", False, False),
    ],
)
def test_load_surge_abort_outcomes(
    events: list[dict[str, Any]],
    after_pct: float | None,
    severity: str,
    abort_observed: bool,
    settled: bool,
) -> None:
    rows = [_ups(0, load_pct=40.0), _ups(10, load_pct=82.0), _ups(15, load_pct=after_pct)]
    [found] = _run(rows, events=events).anomalies_by_code("UPS_LOAD_SURGE_ABORT")
    assert found.severity == severity
    assert found.evidence["abort_observed"] is abort_observed
    assert found.evidence["settled"] is settled


def test_load_ceiling_boundary_watt_ceiling_and_episodes() -> None:
    code = "UPS_LOAD_SURGE_ABORT"
    assert not _run([_ups(0, load_pct=79.9)]).anomalies_by_code(code)
    assert _run([_ups(0, load_pct=80.0)]).anomalies_by_code(code)
    watts = [_ups(0, realpower_watts=900.0)]
    assert not _run(watts).anomalies_by_code(code)
    assert _run(watts, thresholds={"ups_load_ceiling_w": 850.0}).anomalies_by_code(code)
    # A gap in telemetry does not split one surge; a measured recovery does.
    rows = [_ups(0, load_pct=85.0), _ups(5, load_pct=None), _ups(10, load_pct=85.0)]
    assert len(_run(rows).anomalies_by_code(code)) == 1
    rows[1] = _ups(5, load_pct=20.0)
    assert len(_run(rows).anomalies_by_code(code)) == 2


def test_load_surge_abort_isolated_across_episodes() -> None:
    rows = [
        _ups(0, load_pct=85.0),
        _ups(3, load_pct=30.0),
        _ups(6, load_pct=85.0),
        _ups(9, load_pct=30.0),
    ]
    found = sorted(
        _run(rows, events=[_abort(7)]).anomalies_by_code("UPS_LOAD_SURGE_ABORT"),
        key=lambda a: a.offset_s or 0,
    )
    assert len(found) == 2
    ep1, ep2 = found

    assert ep1.offset_s == 0
    assert ep1.severity == "critical"
    assert ep1.evidence["abort_observed"] is False
    assert ep1.evidence["abort_event_id"] is None
    assert ep1.evidence["settled"] is False
    assert ep1.evidence["settled_ts_utc"] is None

    assert ep2.offset_s == 6
    assert ep2.severity == "high"
    assert ep2.evidence["abort_observed"] is True
    assert ep2.evidence["abort_event_id"] == "abort-7"
    assert ep2.evidence["abort_latency_s"] == pytest.approx(1.0)
    assert ep2.evidence["settled"] is True
    assert ep2.evidence["settled_ts_utc"] == _ts(9)
    assert ep2.evidence["settled_load_pct"] == pytest.approx(30.0)

    # An abort occurring after an episode has already recovered must not be attributed retroactively.
    [late] = _run(
        [_ups(0, load_pct=85.0), _ups(3, load_pct=30.0)],
        events=[_abort(5)],
    ).anomalies_by_code("UPS_LOAD_SURGE_ABORT")
    assert late.severity == "critical"
    assert late.evidence["abort_observed"] is False
    assert late.evidence["abort_event_id"] is None
    assert late.evidence["settled"] is False


def test_load_surge_rejects_out_of_window_abort() -> None:
    [found] = _run(
        [_ups(178, load_pct=85.0)],
        events=[_abort(181)],
    ).anomalies_by_code("UPS_LOAD_SURGE_ABORT")
    assert found.severity == "critical"
    assert found.evidence["abort_observed"] is False
    assert found.evidence["abort_event_id"] is None
    assert found.evidence["settled"] is False


def test_load_surge_rejects_out_of_window_settlement() -> None:
    [found] = _run(
        [_ups(175, load_pct=85.0), _ups(181, load_pct=30.0)],
        events=[_abort(178)],
    ).anomalies_by_code("UPS_LOAD_SURGE_ABORT")
    assert found.severity == "critical"
    assert found.evidence["abort_observed"] is True
    assert found.evidence["abort_event_id"] == "abort-178"
    assert found.evidence["settled"] is False
    assert found.evidence["settled_ts_utc"] is None
    assert found.evidence["settled_load_pct"] is None


@pytest.mark.parametrize(
    ("first", "second", "gap_s", "reasons"),
    [
        (600.0, 390.0, 10, ["single_step_drop"]),
        (600.0, 391.0, 10, None),
        (600.0, 390.0, 90, None),
        (200.0, 179.0, 10, ["below_reserve_floor"]),
        (200.0, 180.0, 10, None),
        (600.0, 100.0, 10, ["below_reserve_floor", "single_step_drop"]),
    ],
)
def test_runtime_cliff_boundaries(
    first: float, second: float, gap_s: int, reasons: list[str] | None
) -> None:
    rows = [_ups(0, runtime_s=first, load_pct=45.0), _ups(gap_s, runtime_s=second, load_pct=45.0)]
    found = _run(rows).anomalies_by_code("UPS_RUNTIME_CLIFF")
    assert [a.evidence["reasons"] for a in found] == ([reasons] if reasons else [])


def test_runtime_cliff_low_battery_status_and_untrusted_samples() -> None:
    code = "UPS_RUNTIME_CLIFF"
    [found] = _run([_ups(0, status="OB LB", load_pct=30.0)]).anomalies_by_code(code)
    assert found.severity == "critical"
    for untrusted in (
        {"runtime_s": 10.0, "quality": "quarantined"},
        {"runtime_s": 10.0, "quality": "missing"},
        {"runtime_s": 10.0, "runtime_quarantined": True},
    ):
        assert not _run([_ups(0, **untrusted)]).anomalies_by_code(code)
    # Conflicting duplicates resolve to the worst case.
    rows = [_ups(0, runtime_s=900.0), _ups(0, runtime_s=100.0)]
    assert _run(rows).anomalies_by_code(code)


def _coupling_bundle(temp_offset_s: int = 0) -> dict[str, Any]:
    raw = _base_bundle(180)
    raw["metadata"] = {"ups_hosts": {"ups-bank-a": ["host-01"]}}
    for off, watts, temp in [(0, 300.0, 45.0), (20, 500.0, 58.0), (40, 500.0, 59.0)]:
        raw["tracks"]["ups"].append(_ups(off, realpower_watts=watts))
        raw["tracks"]["qbm_thermal"].append(
            {"ts": _ts(off + temp_offset_s), "host": "host-01", "temp_c": temp, "source": "synth"}
        )
    return raw


@pytest.mark.parametrize(
    ("skew_s", "status", "rejected"),
    [(0, "coupled", 0), (5, "coupled", 0), (6, "could_not_evaluate", 3), (90, "could_not_evaluate", 3)],
)
def test_power_thermal_coupling_fails_closed_on_clock_skew(
    skew_s: int, status: str, rejected: int
) -> None:
    rep = analyze_timeline(align_bundle(parse_bundle(_coupling_bundle(skew_s))))
    [pair] = rep.summary_metrics["power_thermal_coupling"]
    assert (pair["status"], pair["rejected_unsynchronized"]) == (status, rejected)
    found = rep.anomalies_by_code("CROSS_DOMAIN_POWER_THERMAL_COUPLE")
    assert len(found) == (1 if status == "coupled" else 0)


def test_power_thermal_coupling_needs_mapping_and_a_timely_step() -> None:
    raw = _coupling_bundle()
    del raw["metadata"]
    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    assert "power_thermal_coupling" not in rep.summary_metrics
    raw = _coupling_bundle()
    raw["thresholds"] = {"ups_couple_max_window_s": 10.0}
    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    assert rep.summary_metrics["power_thermal_coupling"][0]["status"] == "not_coupled"


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
@pytest.mark.parametrize("field", ["load_pct", "runtime_s", "realpower_watts"])
def test_ups_non_finite_telemetry_rejected(field: str, bad: float) -> None:
    with pytest.raises(BundleValidationError):
        _run([_ups(0, **{field: bad})])


@pytest.mark.parametrize(
    "patch",
    [
        {"thresholds": {"ups_load_ceiling_pct": 0}},
        {"thresholds": {"ups_load_ceiling_w": 0}},
        {"thresholds": {"ups_runtime_drop_frac": 1.5}},
        {"thresholds": {"ups_couple_min_temp_rise_c": 0}},
        {"metadata": {"ups_hosts": ["host-01"]}},
        {"metadata": {"ups_hosts": {"ups-bank-a": []}}},
        {"tracks": {"ups": [{"ups_id": "ups-bank-a", "load_pct": 90.0}]}},
    ],
)
def test_power_incident_invalid_input_rejected(patch: dict[str, Any]) -> None:
    with pytest.raises(BundleValidationError):
        parse_bundle({**_base_bundle(), **patch})


def test_synthetic_multi_ups_fixture_findings_and_renderers() -> None:
    rep = analyze_timeline(align_bundle(load_bundle(UPS_FIXTURE, check_opsec=True)))
    assert [a.target for a in rep.anomalies_by_code("UPS_LOAD_SURGE_ABORT")] == ["ups-bank-c"]
    cliffs = rep.anomalies_by_code("UPS_RUNTIME_CLIFF")
    assert {a.target for a in cliffs} == {"ups-bank-b"}
    assert min(a.evidence["min_runtime_s"] for a in cliffs) < 120.0
    assert {a.target for a in rep.anomalies_by_code("CROSS_DOMAIN_POWER_THERMAL_COUPLE")} == {
        "ups-bank-b:host-02",
        "ups-bank-c:host-03",
    }
    assert [s.phase for s in rep.causal_chain] == ["POWER_STEP_LOAD"]

    text = render_terminal_report(rep, ascii_only=True)
    page = render_html_report(rep)
    assert "[UPS POWER INCIDENTS" in text
    assert "UPS Power Incidents" in page
    assert "UPS Real Power Telemetry (per bank)" in page
    for code in POWER_INCIDENT_CODES:
        assert code in text
        assert code in page
    assert_opsec_clean(page, label="html")
    assert_opsec_clean(text, label="terminal")


def test_synthetic_multi_ups_fixture_audit_chain_and_tamper_control() -> None:
    doc = json.loads(UPS_FIXTURE.read_text(encoding="utf-8"))
    chain = doc["metadata"]["audit_chain"]

    def _verify() -> bool:
        jsonl = "".join(json.dumps(e) + "\n" for e in chain)
        return verify_audit_chain_jsonl(
            jsonl,
            expected_count=5,
            expected_head_hash=UPS_FIXTURE_AUDIT_HEAD,
            require_closure=True,
        ).valid

    assert _verify()
    canonical = json.dumps(doc["tracks"], sort_keys=True, separators=(",", ":"))
    assert hashlib.sha256(canonical.encode()).hexdigest() == chain[-1]["payload"]["tracks_sha256"]
    chain[1]["payload"]["stage"] = 9
    assert not _verify()


def test_synthetic_multi_ups_fixture_cli_and_opsec_positive_control(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["validate", "--check-opsec", str(UPS_FIXTURE)]) == 0
    assert main(["inspect", "--fail-on-anomaly", "--no-table", str(UPS_FIXTURE)]) == 1
    out_html = tmp_path / "ups.html"
    assert main(["render-html", "--check-opsec", str(UPS_FIXTURE), "-o", str(out_html)]) == 0
    capsys.readouterr()

    doc = json.loads(UPS_FIXTURE.read_text(encoding="utf-8"))
    doc["summary"] = "probe at " + ".".join(["10", "1", "2", "3"])
    dirty = tmp_path / "dirty.json"
    dirty.write_text(json.dumps(doc), encoding="utf-8")
    assert main(["validate", "--check-opsec", str(dirty)]) == 2
    assert "private_ipv4" in capsys.readouterr().err
