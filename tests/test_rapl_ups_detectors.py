"""Comprehensive tests for RAPL uncapped-burst thermal & UPS OL LB / aged-battery detectors.

Covers positive/negative controls, exact boundaries, OL LB vs OB LB semantics, fail-closed
validation (NaN/Inf, bool-as-int, negative values, missing fields, bad dates/statuses),
dataclasses.replace() anti-forgery, CLI integration, synthetic fixtures, OPSEC hygiene,
and zero bare asserts in src/ (passes under both normal pytest and python3 -B -O).
"""

from __future__ import annotations

import ast
import importlib
import inspect
import json
import math
import os
import pathlib
import re
import subprocess
import sys
from dataclasses import MISSING, FrozenInstanceError, fields, is_dataclass, replace
from types import SimpleNamespace
from typing import Any

import pytest

from bd_flight_recorder import (
    CODE_RAPL_PL2_COOLER_EXCEEDANCE,
    CODE_RAPL_UNCAPPED_THERMAL_RISK,
    CODE_UPS_AGED_BATTERY_DEGRADATION,
    CODE_UPS_OB_LB_POWER_LOSS,
    CODE_UPS_OL_LB_RUNTIME_CLIFF,
    SCAN_SCHEMA_VERSION,
    SEVERITY_CRITICAL,
    SEVERITY_WARNING,
    BundleValidationError,
    DetectorIntegrityError,
    DetectorValidationError,
    RaplBurstSample,
    RaplHostProfile,
    RaplThermalConfig,
    RaplThermalFinding,
    UpsBatteryFinding,
    UpsBatterySnapshot,
    UpsOlLbConfig,
    align_bundle,
    analyze_timeline,
    assert_opsec_clean,
    detect_rapl_thermal_anomalies,
    detect_ups_ol_lb_and_degradation,
    format_rapl_ups_scan_terminal,
    load_bundle,
    parse_battery_mfr_date,
    parse_bundle,
    parse_rapl_ups_scan_payload,
    parse_ups_status_tokens,
    render_html_report,
    render_terminal_report,
    run_rapl_ups_scan,
    sanitize_terminal_text,
    scan_bundle_rapl_ups,
    verify_finding_integrity,
)
from bd_flight_recorder.cli import main
from bd_flight_recorder.rapl_ups_detectors import _compute_rapl_digest, _compute_ups_digest

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT_DIR / "fixtures"
BUNDLE_FIXTURE = FIXTURES_DIR / "synthetic_rapl_uncapped_and_ups_ol_lb_replay.json"
SCAN_FIXTURE = FIXTURES_DIR / "synthetic_rapl_ups_scan_example.json"


# ============================================================================
# Detector 1: RAPL Uncapped-Burst Thermal & PL2 Cooler Exceedance
# ============================================================================


def test_rapl_uncapped_burst_and_pl2_cooler_exceedance_positive_control() -> None:
    profile = RaplHostProfile(
        host="host-01",
        pl1_w=180.0,
        pl2_w=241.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=95.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=56.0, fan_pct=62.0, rapl_pkg_w=24.0),
            RaplBurstSample(
                "2026-12-26T00:00:15Z",
                temp_c=91.0,
                fan_pct=98.0,
                rapl_pkg_w=148.0,
                throttles_delta=6.0,
            ),
        ),
    )
    findings = detect_rapl_thermal_anomalies([profile])
    by_code = {f.code: f for f in findings}
    assert set(by_code) == {CODE_RAPL_PL2_COOLER_EXCEEDANCE, CODE_RAPL_UNCAPPED_THERMAL_RISK}

    for finding in findings:
        assert finding.severity == SEVERITY_CRITICAL
        assert finding.advisory_only is True
        assert type(finding.live_actuator_writes) is int
        assert finding.live_actuator_writes == 0
        assert finding.active_burst_throttle is True
        assert finding.recommended_reversible_pl1_w == pytest.approx(65.0)
        assert finding.recommended_reversible_pl2_w == pytest.approx(81.25)
        assert finding.recommended_reversible_pl1_w <= finding.recommended_reversible_pl2_w
        assert finding.recommended_reversible_pl2_w <= profile.cooler_dissipation_w
        assert finding.evidence["advisory_only"] is True
        assert finding.evidence["live_actuator_writes"] == 0
        assert finding.evidence["burst_signature"]["ramp_rate_c_per_s"] == pytest.approx(
            35.0 / 15.0, abs=1e-3
        )
        assert verify_finding_integrity(finding) is True


def test_rapl_severity_warning_vs_critical_and_isolated_triggers() -> None:
    # 1. Moderate PL2 exceedance only (125W vs 100W cooler = 1.25x < 1.5x, PL1 <= TDP*1.25, no burst)
    moderate_pl2 = RaplHostProfile(
        host="host-warn-pl2",
        pl1_w=65.0,
        pl2_w=125.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
    )
    [f_pl2_warn] = detect_rapl_thermal_anomalies([moderate_pl2])
    assert f_pl2_warn.code == CODE_RAPL_PL2_COOLER_EXCEEDANCE
    assert f_pl2_warn.severity == SEVERITY_WARNING
    assert f_pl2_warn.recommended_reversible_pl1_w == pytest.approx(65.0)
    assert f_pl2_warn.recommended_reversible_pl2_w == pytest.approx(87.75)

    # 2. Severe static PL2 exceedance (160W vs 100W cooler = 1.60x >= 1.50x) -> CRITICAL
    severe_pl2 = RaplHostProfile(
        host="host-crit-pl2",
        pl1_w=65.0,
        pl2_w=160.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
    )
    [f_pl2_crit] = detect_rapl_thermal_anomalies([severe_pl2])
    assert f_pl2_crit.code == CODE_RAPL_PL2_COOLER_EXCEEDANCE
    assert f_pl2_crit.severity == SEVERITY_CRITICAL

    # 3. Moderate PL1 exceedance only (95W > 65*1.25=81.25W, PL2 <= cooler=120W) -> WARNING
    moderate_pl1 = RaplHostProfile(
        host="host-warn-pl1",
        pl1_w=95.0,
        pl2_w=110.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=120.0,
    )
    [f_pl1_warn] = detect_rapl_thermal_anomalies([moderate_pl1])
    assert f_pl1_warn.code == CODE_RAPL_UNCAPPED_THERMAL_RISK
    assert f_pl1_warn.severity == SEVERITY_WARNING
    assert f_pl1_warn.recommended_reversible_pl1_w == pytest.approx(65.0)
    assert f_pl1_warn.recommended_reversible_pl2_w == pytest.approx(87.75)

    # 4. Severe static PL1 exceedance (120W >= 65*1.75=113.75W, cooler=140W) -> CRITICAL
    severe_pl1 = RaplHostProfile(
        host="host-crit-pl1",
        pl1_w=120.0,
        pl2_w=135.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=140.0,
    )
    [f_pl1_crit] = detect_rapl_thermal_anomalies([severe_pl1])
    assert f_pl1_crit.code == CODE_RAPL_UNCAPPED_THERMAL_RISK
    assert f_pl1_crit.severity == SEVERITY_CRITICAL

    # 5. Active burst-to-throttle even when PL1/PL2 are nominally within cooler rating
    burst_only = RaplHostProfile(
        host="host-burst",
        pl1_w=65.0,
        pl2_w=115.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=120.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=55.0, fan_pct=70.0, rapl_pkg_w=30.0),
            RaplBurstSample("2026-12-26T00:00:15Z", temp_c=88.0, fan_pct=96.0, rapl_pkg_w=110.0),
        ),
    )
    [f_burst] = detect_rapl_thermal_anomalies([burst_only])
    assert f_burst.code == CODE_RAPL_UNCAPPED_THERMAL_RISK
    assert f_burst.severity == SEVERITY_CRITICAL
    assert f_burst.active_burst_throttle is True
    assert f_burst.recommended_reversible_pl2_w == pytest.approx(81.25)

    # 6. Undersized cooler (TDP 125W > cooler 95W) caps recommended PL1 below cooler*0.85
    undersized = RaplHostProfile(
        host="host-undersized",
        pl1_w=125.0,
        pl2_w=219.0,
        rated_tdp_w=125.0,
        cooler_dissipation_w=95.0,
    )
    u_findings = detect_rapl_thermal_anomalies([undersized])
    assert len(u_findings) == 2
    for uf in u_findings:
        assert uf.severity == SEVERITY_CRITICAL
        assert uf.recommended_reversible_pl1_w == pytest.approx(80.75)
        assert uf.recommended_reversible_pl2_w == pytest.approx(90.25)
        assert uf.recommended_reversible_pl2_w <= undersized.cooler_dissipation_w


def test_rapl_boundaries_and_negative_controls() -> None:
    # Exact static boundaries (strict >) must NOT fire.
    exact_ok = RaplHostProfile(
        host="host-exact",
        pl1_w=65.0 * 1.25,
        pl2_w=100.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=55.0, fan_pct=50.0, rapl_pkg_w=20.0),
        ),
    )
    assert detect_rapl_thermal_anomalies([exact_ok]) == ()

    # Negative controls on active burst-to-throttle:
    # A) Rapid ramp & fan>=95% & temp>=85C, BUT rapl_pkg_w <= rated_tdp_w (not RAPL burst!)
    low_pkg = RaplHostProfile(
        host="host-low-pkg",
        pl1_w=65.0,
        pl2_w=90.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=55.0, fan_pct=60.0, rapl_pkg_w=20.0),
            RaplBurstSample("2026-12-26T00:00:10Z", temp_c=88.0, fan_pct=98.0, rapl_pkg_w=65.0),
        ),
    )
    assert detect_rapl_thermal_anomalies([low_pkg]) == ()

    # B) Rapid ramp & rapl_pkg_w > rated_tdp_w & temp>=85C, BUT fan_pct < 95% (fan lock, not saturated cooler)
    low_fan = RaplHostProfile(
        host="host-low-fan",
        pl1_w=65.0,
        pl2_w=95.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=55.0, fan_pct=50.0, rapl_pkg_w=20.0),
            RaplBurstSample("2026-12-26T00:00:10Z", temp_c=88.0, fan_pct=94.9, rapl_pkg_w=90.0),
        ),
    )
    assert detect_rapl_thermal_anomalies([low_fan]) == ()

    # C) Slow ramp (1.4 C/s < 1.5 C/s) or ramp exceeding max_ramp_window_s (60s)
    slow_ramp = RaplHostProfile(
        host="host-slow-ramp",
        pl1_w=65.0,
        pl2_w=95.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=71.0, fan_pct=60.0, rapl_pkg_w=20.0),
            RaplBurstSample("2026-12-26T00:00:10Z", temp_c=85.0, fan_pct=98.0, rapl_pkg_w=90.0),
        ),
    )
    assert detect_rapl_thermal_anomalies([slow_ramp]) == ()

    # D) Exact inclusive active burst boundary (1.5 C/s, 85.0 C, 95.0% fan, 65.1W > 65.0W) MUST fire
    exact_burst = RaplHostProfile(
        host="host-exact-burst",
        pl1_w=65.0,
        pl2_w=95.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=70.0, fan_pct=60.0, rapl_pkg_w=25.0),
            RaplBurstSample("2026-12-26T00:00:10Z", temp_c=85.0, fan_pct=95.0, rapl_pkg_w=65.1),
        ),
    )
    [hit] = detect_rapl_thermal_anomalies([exact_burst])
    assert hit.code == CODE_RAPL_UNCAPPED_THERMAL_RISK
    assert hit.severity == SEVERITY_CRITICAL


# ============================================================================
# Detector 2: UPS OL LB Runtime-Cliff, OB LB Power Loss & Aged Battery
# ============================================================================


def test_ups_ol_lb_subtle_wall_power_cliff_and_aged_battery_positive_control() -> None:
    healthy_peer_a = UpsBatterySnapshot(
        ups_id="ups-rack-a",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=660.0,
        battery_runtime_low_s=120.0,
        load_pct=60.0,
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2024-06-01",
        peer_group="rack-1500va",
    )
    degraded_ol_lb = UpsBatterySnapshot(
        ups_id="ups-rack-b",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OL LB",
        battery_charge_pct=100.0,
        battery_runtime_s=111.0,
        battery_runtime_low_s=120.0,
        load_pct=67.0,
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2020-02-15",
        peer_group="rack-1500va",
    )
    findings = detect_ups_ol_lb_and_degradation([healthy_peer_a, degraded_ol_lb])
    assert {f.ups_id for f in findings} == {"ups-rack-b"}
    by_code = {f.code: f for f in findings}
    assert set(by_code) == {CODE_UPS_OL_LB_RUNTIME_CLIFF, CODE_UPS_AGED_BATTERY_DEGRADATION}

    ol_lb = by_code[CODE_UPS_OL_LB_RUNTIME_CLIFF]
    assert ol_lb.severity == SEVERITY_CRITICAL
    assert ol_lb.ups_status == "OL LB"
    assert ol_lb.power_source_state == "OL"
    assert ol_lb.on_wall_power is True
    assert ol_lb.on_battery is False
    assert ol_lb.power_outage_in_progress is False
    assert ol_lb.action_advisory == "IMMEDIATE_LOAD_SHEDDING_AND_PAUSE_NEW_TESTS"
    assert ol_lb.evidence["false_high_charge_trap"] is True
    assert ol_lb.evidence["runtime_above_low_s"] == pytest.approx(-9.0)
    assert ol_lb.advisory_only is True
    assert ol_lb.live_actuator_writes == 0
    assert verify_finding_integrity(ol_lb) is True

    aged = by_code[CODE_UPS_AGED_BATTERY_DEGRADATION]
    assert aged.severity == SEVERITY_CRITICAL
    assert aged.on_wall_power is True
    assert aged.on_battery is False
    assert aged.evidence["peer_capacity_ratio"] == pytest.approx((111.0 * 0.67) / 396.0, abs=1e-3)
    assert aged.evidence["nominal_capacity_ratio"] == pytest.approx(
        (111.0 * 0.67) / 300.0, abs=1e-3
    )
    assert aged.evidence["battery_age_years"] > 6.5
    assert set(aged.evidence["reasons"]) == {
        "battery_age_exceeded",
        "below_nominal_runtime",
        "below_peer_normalized_runtime",
    }
    assert verify_finding_integrity(aged) is True


def test_ups_distinguishes_ol_lb_from_ob_lb_and_handles_safety_margin() -> None:
    # 1. OB LB -> imminent power-loss critical alert, NOT OL LB!
    ob_lb = UpsBatterySnapshot(
        ups_id="ups-outage",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OB DISCHRG LB",
        battery_charge_pct=18.0,
        battery_runtime_s=55.0,
        battery_runtime_low_s=120.0,
        load_pct=60.0,
    )
    [f_ob] = detect_ups_ol_lb_and_degradation([ob_lb])
    assert f_ob.code == CODE_UPS_OB_LB_POWER_LOSS
    assert f_ob.severity == SEVERITY_CRITICAL
    assert f_ob.power_source_state == "OB"
    assert f_ob.on_wall_power is False
    assert f_ob.on_battery is True
    assert f_ob.power_outage_in_progress is True
    assert f_ob.action_advisory == "IMMINENT_POWER_LOSS_EMERGENCY_SHUTDOWN_ADVISORY"
    assert verify_finding_integrity(f_ob) is True

    # 2. Healthy OB discharge above runtime floor -> 0 findings (not LB, not degraded)
    ob_ok = UpsBatterySnapshot(
        ups_id="ups-ob-ok",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OB DISCHRG",
        battery_charge_pct=75.0,
        battery_runtime_s=600.0,
        battery_runtime_low_s=120.0,
        load_pct=50.0,
    )
    assert detect_ups_ol_lb_and_degradation([ob_ok]) == ()

    # 3. OL within runtime_margin_s (120 < 135 <= 150) -> WARNING (not CRITICAL, still wall power!)
    margin_warn = UpsBatterySnapshot(
        ups_id="ups-margin",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=135.0,
        battery_runtime_low_s=120.0,
        load_pct=65.0,
    )
    [f_warn] = detect_ups_ol_lb_and_degradation([margin_warn])
    assert f_warn.code == CODE_UPS_OL_LB_RUNTIME_CLIFF
    assert f_warn.severity == SEVERITY_WARNING
    assert f_warn.on_wall_power is True
    assert f_warn.on_battery is False
    assert f_warn.power_outage_in_progress is False
    assert "runtime_within_safety_margin" in f_warn.evidence["reasons"]

    # 4. Just outside safety margin (150.1 > 120 + 30) -> 0 findings
    just_ok = replace(margin_warn, battery_runtime_s=150.1)
    assert detect_ups_ol_lb_and_degradation([just_ok]) == ()

    # 5. Post-outage OL CHRG at 25% charge: triggers OL runtime cliff (not high-charge trap)
    #    and MUST NOT falsely blame aged-battery degradation while discharged!
    recharging = UpsBatterySnapshot(
        ups_id="ups-recharging",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OL CHRG",
        battery_charge_pct=25.0,
        battery_runtime_s=90.0,
        battery_runtime_low_s=120.0,
        load_pct=50.0,
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
    )
    [f_rech] = detect_ups_ol_lb_and_degradation([recharging])
    assert f_rech.code == CODE_UPS_OL_LB_RUNTIME_CLIFF
    assert f_rech.evidence["false_high_charge_trap"] is False


def test_ups_aged_battery_peer_groups_mfr_date_and_zero_load_safety() -> None:
    # Peer group isolation: small UPS in group A is NOT compared to large UPS in group B.
    small_a = UpsBatterySnapshot(
        ups_id="ups-small",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=300.0,
        load_pct=50.0,
        peer_group="desktop-600va",
    )
    large_b = UpsBatterySnapshot(
        ups_id="ups-large",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=2400.0,
        load_pct=50.0,
        peer_group="rack-3000va",
    )
    assert detect_ups_ol_lb_and_degradation([small_a, large_b]) == ()

    # Battery age >= 5.0y (using NUT YYYY/MM/DD date format) with healthy runtime -> WARNING
    aged_ok_rt = UpsBatterySnapshot(
        ups_id="ups-old-cells",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=600.0,
        load_pct=0.0,  # zero load must not divide by zero!
        battery_mfr_date="2021/12/20",
    )
    [f_age] = detect_ups_ol_lb_and_degradation([aged_ok_rt])
    assert f_age.code == CODE_UPS_AGED_BATTERY_DEGRADATION
    assert f_age.severity == SEVERITY_WARNING
    assert f_age.evidence["battery_mfr_date"] == "2021-12-20"
    assert f_age.evidence["normalized_runtime_100pct_s"] is None
    assert f_age.evidence["reasons"] == ("battery_age_exceeded",)

    # Moderate capacity degradation (40% of nominal, age < 5y) -> WARNING
    mod_deg = UpsBatterySnapshot(
        ups_id="ups-mod-deg",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=240.0,
        load_pct=50.0,  # norm_100 = 120s vs nominal 300s = 0.40
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2023-06-01",
    )
    [f_mod] = detect_ups_ol_lb_and_degradation([mod_deg])
    assert f_mod.code == CODE_UPS_AGED_BATTERY_DEGRADATION
    assert f_mod.severity == SEVERITY_WARNING
    assert f_mod.evidence["nominal_capacity_ratio"] == pytest.approx(0.4)


# ============================================================================
# Fail-Closed Validation & dataclasses.replace() Anti-Forgery Tests
# ============================================================================


@pytest.mark.parametrize("bad_num", [math.nan, math.inf, -math.inf, True, False, "100", 10**400])
def test_fail_closed_nan_inf_bool_rejected_in_configs_and_inputs(bad_num: Any) -> None:
    with pytest.raises(DetectorValidationError):
        RaplThermalConfig(max_pl1_tdp_ratio=bad_num)
    with pytest.raises(DetectorValidationError):
        RaplBurstSample("2026-12-26T00:00:00Z", temp_c=bad_num, fan_pct=50.0, rapl_pkg_w=20.0)
    with pytest.raises(DetectorValidationError):
        RaplHostProfile(
            host="host-01",
            pl1_w=bad_num,
            pl2_w=100.0,
            rated_tdp_w=65.0,
            cooler_dissipation_w=95.0,
        )
    with pytest.raises(DetectorValidationError):
        UpsOlLbConfig(max_battery_age_years=bad_num)
    with pytest.raises(DetectorValidationError):
        UpsBatterySnapshot(
            ups_id="ups-a",
            observed_utc="2026-12-26T00:00:00Z",
            ups_status="OL",
            battery_charge_pct=100.0,
            battery_runtime_s=bad_num,
            load_pct=50.0,
        )
    with pytest.raises(DetectorValidationError):
        UpsBatterySnapshot(
            ups_id="ups-a",
            observed_utc="2026-12-26T00:00:00Z",
            ups_status="OL",
            battery_charge_pct=100.0,
            battery_runtime_s=300.0,
            load_pct=bad_num,
        )
    with pytest.raises(DetectorValidationError):
        UpsBatterySnapshot(
            ups_id="ups-a",
            observed_utc="2026-12-26T00:00:00Z",
            ups_status="OL",
            battery_charge_pct=bad_num,
            battery_runtime_s=300.0,
            load_pct=50.0,
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ups_id": ""},
        {"ups_status": ""},
        {"ups_status": "OL OB"},
        {"ups_status": "UNKNOWN_STATE"},
        {"battery_runtime_s": -1.0},
        {"load_pct": -0.1},
        {"battery_charge_pct": -1.0},
        {"battery_charge_pct": 100.1},
        {"battery_runtime_low_s": 0.0},
        {"nominal_runtime_s": 0.0},
        {"nominal_load_pct": 0.0},
        {"nominal_load_pct": 101.0},
        {"battery_mfr_date": "2021-02-30"},
        {"battery_mfr_date": "2027-01-01"},
        {"battery_mfr_date": "1965-01-01"},
        {"battery_mfr_date": "not-a-date"},
        {"observed_utc": "2026-12-26 00:00:00"},
    ],
)
def test_ups_snapshot_rejects_invalid_domains_statuses_and_dates(kwargs: dict[str, Any]) -> None:
    base: dict[str, Any] = {
        "ups_id": "ups-a",
        "observed_utc": "2026-12-26T00:00:00Z",
        "ups_status": "OL",
        "battery_charge_pct": 100.0,
        "battery_runtime_s": 300.0,
        "load_pct": 50.0,
    }
    base.update(kwargs)
    with pytest.raises(DetectorValidationError):
        UpsBatterySnapshot(**base)


def test_parse_helpers_and_missing_required_fields_fail_closed() -> None:
    assert parse_ups_status_tokens("ol lb") == frozenset({"OL", "LB"})
    assert parse_battery_mfr_date("2020/03/15").isoformat() == "2020-03-15"

    with pytest.raises(DetectorValidationError):
        parse_rapl_ups_scan_payload({"schema": "wrong.schema"})
    with pytest.raises(DetectorValidationError):
        parse_rapl_ups_scan_payload(
            {
                "schema": SCAN_SCHEMA_VERSION,
                "rapl_hosts": [{"host": "host-01", "pl1_w": 100.0}],  # missing pl2_w/tdp/cooler
            }
        )
    with pytest.raises(DetectorValidationError):
        parse_rapl_ups_scan_payload(
            {
                "schema": SCAN_SCHEMA_VERSION,
                "ups_snapshots": [
                    {
                        "ups_id": "ups-a",
                        "observed_utc": "2026-12-26T00:00:00Z",
                        "ups_status": "OL LB",
                        # missing battery_charge_pct, battery_runtime_s, load_pct
                    }
                ],
            }
        )


def test_dataclasses_replace_tampering_defeated_on_inputs_configs_and_findings() -> None:
    rapl_cfg = RaplThermalConfig()
    ups_cfg = UpsOlLbConfig()
    snap = UpsBatterySnapshot(
        ups_id="ups-rack-b",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OL LB",
        battery_charge_pct=100.0,
        battery_runtime_s=111.0,
        battery_runtime_low_s=120.0,
        load_pct=67.0,
    )
    profile = RaplHostProfile(
        host="host-01",
        pl1_w=180.0,
        pl2_w=241.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=95.0,
        samples=(
            RaplBurstSample("2026-12-26T00:00:00Z", temp_c=56.0, fan_pct=62.0, rapl_pkg_w=24.0),
            RaplBurstSample("2026-12-26T00:00:15Z", temp_c=91.0, fan_pct=98.0, rapl_pkg_w=148.0),
        ),
    )

    # 1. Input & config replace() tampering fails closed.
    with pytest.raises(DetectorValidationError):
        replace(rapl_cfg, max_pl1_tdp_ratio=math.nan)
    with pytest.raises(DetectorValidationError):
        replace(ups_cfg, max_battery_age_years=True)
    with pytest.raises(DetectorValidationError):
        replace(snap, battery_runtime_s=-10.0)
    with pytest.raises(DetectorValidationError):
        replace(snap, battery_charge_pct=False)
    with pytest.raises(DetectorValidationError):
        replace(snap, ups_status="OL OB")
    with pytest.raises(DetectorValidationError):
        replace(profile, cooler_dissipation_w=0.0)

    # 2. RAPL finding replace() tampering fails closed (both with preserved and cleared digest).
    rapl_finding = detect_rapl_thermal_anomalies([profile])[0]
    with pytest.raises(FrozenInstanceError):
        rapl_finding.advisory_only = False  # type: ignore[misc]
    with pytest.raises(TypeError):
        rapl_finding.evidence["advisory_only"] = False  # type: ignore[index]
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, advisory_only=False)
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, advisory_only=False, integrity_sha256="")
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, live_actuator_writes=1)
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, live_actuator_writes=False, integrity_sha256="")
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, severity=SEVERITY_WARNING)
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, recommended_reversible_pl2_w=999.0)
    with pytest.raises(DetectorIntegrityError):
        replace(rapl_finding, recommended_reversible_pl2_w=999.0, integrity_sha256="")
    with pytest.raises(DetectorIntegrityError):
        replace(
            rapl_finding,
            evidence={"host": "host-01", "advisory_only": True, "live_actuator_writes": 0},
        )

    # 3. UPS OL LB finding replace() tampering fails closed (cannot forge OB outage or downgrade).
    [ol_finding] = detect_ups_ol_lb_and_degradation([snap])
    with pytest.raises(FrozenInstanceError):
        ol_finding.on_battery = True  # type: ignore[misc]
    with pytest.raises(TypeError):
        ol_finding.evidence["on_battery"] = True  # type: ignore[index]
    with pytest.raises(DetectorIntegrityError):
        replace(ol_finding, on_battery=True)
    with pytest.raises(DetectorIntegrityError):
        replace(
            ol_finding,
            on_wall_power=False,
            on_battery=True,
            power_outage_in_progress=True,
            power_source_state="OB",
            integrity_sha256="",
        )
    with pytest.raises(DetectorIntegrityError):
        replace(ol_finding, severity=SEVERITY_WARNING)
    with pytest.raises(DetectorIntegrityError):
        replace(ol_finding, advisory_only=False, integrity_sha256="")
    with pytest.raises(DetectorIntegrityError):
        replace(ol_finding, live_actuator_writes=1, integrity_sha256="")

    # 4. UPS OB LB finding cannot be downgraded to WARNING even with cleared digest.
    ob_snap = replace(snap, ups_status="OB LB", battery_charge_pct=15.0, battery_runtime_s=40.0)
    [ob_finding] = detect_ups_ol_lb_and_degradation([ob_snap])
    with pytest.raises(DetectorIntegrityError):
        replace(ob_finding, severity=SEVERITY_WARNING, integrity_sha256="")


# ============================================================================
# End-to-End Bundle Integration, Renderers, CLI, Synthetic Fixtures & AST Gate
# ============================================================================


def test_bundle_fixture_unified_pipeline_renderers_and_provenance() -> None:
    bundle = load_bundle(BUNDLE_FIXTURE, check_opsec=True)
    prov_ids = {p.source_id for p in bundle.provenance}
    used = (
        {s.source for s in bundle.qbm_thermal}
        | {s.source for s in bundle.rapl_power}
        | {s.source for s in bundle.ups}
    )
    assert used <= prov_ids

    rep = analyze_timeline(align_bundle(bundle))
    assert {a.target for a in rep.anomalies_by_code(CODE_RAPL_PL2_COOLER_EXCEEDANCE)} == {
        "host-01",
        "host-02",
    }
    assert {a.target for a in rep.anomalies_by_code(CODE_RAPL_UNCAPPED_THERMAL_RISK)} == {"host-01"}
    assert {a.target for a in rep.anomalies_by_code(CODE_UPS_OL_LB_RUNTIME_CLIFF)} == {"ups-rack-b"}
    assert {a.target for a in rep.anomalies_by_code(CODE_UPS_AGED_BATTERY_DEGRADATION)} == {
        "ups-rack-b"
    }
    assert rep.anomalies_by_code(CODE_UPS_OB_LB_POWER_LOSS) == []

    # Healthy controls host-03, ups-rack-a, ups-rack-c produce zero findings.
    all_targets = {a.target for a in rep.anomalies}
    assert "host-03" not in all_targets
    assert "ups-rack-a" not in all_targets
    assert "ups-rack-c" not in all_targets

    phases = [s.phase for s in rep.causal_chain]
    assert "RAPL_THERMAL_RISK" in phases
    assert "UPS_BATTERY_HEALTH" in phases

    term = render_terminal_report(rep, ascii_only=True, include_table=False)
    html_out = render_html_report(rep)
    assert "[RAPL POWER-LIMIT & COOLER ADVISORIES" in term
    assert "[UPS OL LB & AGED-BATTERY ADVISORIES" in term
    assert "RAPL Power-Limit &amp; Cooler Advisories" in html_out
    assert "UPS OL LB &amp; Aged-Battery Health Advisories" in html_out
    assert "http://" not in html_out.lower()
    assert "https://" not in html_out.lower()
    assert_opsec_clean(term, label="terminal")
    assert_opsec_clean(html_out, label="html")


def test_bundle_schema_rejects_malformed_rapl_limits_and_ups_profiles() -> None:
    base = json.loads(BUNDLE_FIXTURE.read_text(encoding="utf-8"))
    for bad_meta in (
        {
            "rapl_limits": {
                "host-01": {
                    "pl1_w": -10.0,
                    "pl2_w": 100.0,
                    "rated_tdp_w": 65.0,
                    "cooler_dissipation_w": 95.0,
                }
            }
        },
        {
            "rapl_limits": {
                "host-01": {
                    "pl1_w": True,
                    "pl2_w": 100.0,
                    "rated_tdp_w": 65.0,
                    "cooler_dissipation_w": 95.0,
                }
            }
        },
        {"rapl_limits": {"host-01": {"pl1_w": 65.0}}},
        {"ups_profiles": {"ups-rack-a": {"battery_mfr_date": "2027-01-01"}}},
        {"ups_profiles": {"ups-rack-a": {"battery_runtime_low_s": 0.0}}},
        {"ups_profiles": {"ups-rack-a": {"nominal_load_pct": 150.0}}},
    ):
        doc = {**base, "metadata": bad_meta}
        with pytest.raises(BundleValidationError):
            parse_bundle(doc)


def test_cli_scan_rapl_ups_bundle_standalone_exit_codes_and_opsec(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Bundle fixture via validate, inspect, render-html, and scan-rapl-ups
    assert main(["validate", "--check-opsec", str(BUNDLE_FIXTURE)]) == 0
    capsys.readouterr()

    assert main(["inspect", "--no-table", "--fail-on-anomaly", str(BUNDLE_FIXTURE)]) == 1
    capsys.readouterr()

    out_html = tmp_path / "rapl_ups.html"
    assert main(["render-html", "--check-opsec", str(BUNDLE_FIXTURE), "-o", str(out_html)]) == 0
    assert out_html.exists()
    capsys.readouterr()

    assert main(["scan-rapl-ups", "--check-opsec", "--json", str(BUNDLE_FIXTURE)]) == 0
    bundle_scan = json.loads(capsys.readouterr().out)
    assert bundle_scan["advisory_only"] is True
    assert bundle_scan["live_actuator_writes"] == 0
    assert set(bundle_scan["summary"]["codes"]) == {
        CODE_RAPL_PL2_COOLER_EXCEEDANCE,
        CODE_RAPL_UNCAPPED_THERMAL_RISK,
        CODE_UPS_OL_LB_RUNTIME_CLIFF,
        CODE_UPS_AGED_BATTERY_DEGRADATION,
    }

    # 2. Standalone scan fixture via scan-rapl-ups (contains BOTH OL LB and OB LB)
    assert main(["scan-rapl-ups", "--check-opsec", "--json", str(SCAN_FIXTURE)]) == 0
    standalone_scan = json.loads(capsys.readouterr().out)
    assert set(standalone_scan["summary"]["codes"]) == {
        CODE_RAPL_PL2_COOLER_EXCEEDANCE,
        CODE_RAPL_UNCAPPED_THERMAL_RISK,
        CODE_UPS_OL_LB_RUNTIME_CLIFF,
        CODE_UPS_AGED_BATTERY_DEGRADATION,
        CODE_UPS_OB_LB_POWER_LOSS,
    }

    # Terminal formatting path + --fail-on-critical exit code 1
    assert main(["scan-rapl-ups", "--fail-on-critical", str(SCAN_FIXTURE)]) == 1
    term_out = capsys.readouterr().out
    assert "RAPL THERMAL & UPS OL LB / AGED-BATTERY SCAN" in term_out
    assert "advisory_only=True" in term_out

    # 3. Clean scan -> exit 0 under --fail-on-warning and --fail-on-critical
    clean_doc = {
        "schema": SCAN_SCHEMA_VERSION,
        "rapl_hosts": [
            {
                "host": "host-clean",
                "pl1_w": 65.0,
                "pl2_w": 90.0,
                "rated_tdp_w": 65.0,
                "cooler_dissipation_w": 100.0,
            }
        ],
        "ups_snapshots": [
            {
                "ups_id": "ups-clean",
                "observed_utc": "2026-12-26T00:00:00Z",
                "ups_status": "OL",
                "battery_charge_pct": 100.0,
                "battery_runtime_s": 700.0,
                "battery_runtime_low_s": 120.0,
                "load_pct": 50.0,
                "battery_mfr_date": "2025-01-01",
            }
        ],
    }
    clean_path = tmp_path / "clean_scan.json"
    clean_path.write_text(json.dumps(clean_doc), encoding="utf-8")
    assert main(["scan-rapl-ups", "--fail-on-warning", "--fail-on-critical", str(clean_path)]) == 0
    assert "No RAPL uncapped-burst" in capsys.readouterr().out

    # 4. Warning-only scan -> 0 with --fail-on-critical, 1 with --fail-on-warning
    warn_doc = {
        "schema": SCAN_SCHEMA_VERSION,
        "rapl_hosts": [
            {
                "host": "host-warn",
                "pl1_w": 65.0,
                "pl2_w": 120.0,
                "rated_tdp_w": 65.0,
                "cooler_dissipation_w": 100.0,
            }
        ],
    }
    warn_path = tmp_path / "warn_scan.json"
    warn_path.write_text(json.dumps(warn_doc), encoding="utf-8")
    assert main(["scan-rapl-ups", "--fail-on-critical", str(warn_path)]) == 0
    capsys.readouterr()
    assert main(["scan-rapl-ups", "--fail-on-warning", str(warn_path)]) == 1
    capsys.readouterr()

    # 5. NaN JSON rejected fail-closed with exit 2
    nan_path = tmp_path / "nan_scan.json"
    nan_path.write_text(
        json.dumps(clean_doc).replace("700.0", "NaN"),
        encoding="utf-8",
    )
    assert main(["scan-rapl-ups", str(nan_path)]) == 2
    assert "ERROR:" in capsys.readouterr().err

    # 6. OPSEC violation in scan payload rejected fail-closed with exit 2
    dirty_doc = json.loads(SCAN_FIXTURE.read_text(encoding="utf-8"))
    dirty_doc["rapl_hosts"][0]["host"] = "10." + "0.0.42"
    dirty_path = tmp_path / "dirty_scan.json"
    dirty_path.write_text(json.dumps(dirty_doc), encoding="utf-8")
    assert main(["scan-rapl-ups", "--check-opsec", str(dirty_path)]) == 2
    assert "private_ipv4" in capsys.readouterr().err

    # 7. Direct API run_rapl_ups_scan matches CLI result deterministically
    res = run_rapl_ups_scan(json.loads(SCAN_FIXTURE.read_text(encoding="utf-8")))
    assert res == standalone_scan


def test_bundle_pwm1_fallback_skew_rejection_quarantine_and_ob_lb_transition() -> None:
    raw: dict[str, Any] = {
        "schema": "boylenet.flight_recorder.bundle.v1",
        "incident_id": "synth-edge-integration",
        "title": "Edge Integration Controls",
        "window": {
            "start_utc": "2026-12-26T00:00:00Z",
            "end_utc": "2026-12-26T00:01:00Z",
            "step_s": 1,
        },
        "provenance": [],
        "tracks": {
            "qbm_thermal": [
                # host-pwm: fan_pct omitted, pwm1=245 -> 96.08% >= 95%
                {
                    "ts": "2026-12-26T00:00:00Z",
                    "host": "host-pwm",
                    "temp_c": 55.0,
                    "pwm1": 150,
                    "source": "s",
                },
                {
                    "ts": "2026-12-26T00:00:15Z",
                    "host": "host-pwm",
                    "temp_c": 89.0,
                    "pwm1": 245,
                    "source": "s",
                },
                # host-skew: RAPL sample is 20s away (> 5s max skew), must NOT fabricate burst!
                {
                    "ts": "2026-12-26T00:00:00Z",
                    "host": "host-skew",
                    "temp_c": 55.0,
                    "fan_pct": 60.0,
                    "source": "s",
                },
                {
                    "ts": "2026-12-26T00:00:15Z",
                    "host": "host-skew",
                    "temp_c": 90.0,
                    "fan_pct": 99.0,
                    "source": "s",
                },
            ],
            "aux_sensors": [],
            "rapl_power": [
                {
                    "ts": "2026-12-26T00:00:00Z",
                    "host": "host-pwm",
                    "pkg_watts": 25.0,
                    "source": "s",
                },
                {
                    "ts": "2026-12-26T00:00:15Z",
                    "host": "host-pwm",
                    "pkg_watts": 110.0,
                    "source": "s",
                },
                {
                    "ts": "2026-12-26T00:00:35Z",
                    "host": "host-skew",
                    "pkg_watts": 110.0,
                    "source": "s",
                },
            ],
            "ups": [
                # Quarantined OL LB runtime must be ignored fail-closed
                {
                    "ts": "2026-12-26T00:00:10Z",
                    "ups_id": "ups-quar",
                    "status": "OL LB",
                    "battery_pct": 100.0,
                    "runtime_s": 50.0,
                    "load_pct": 60.0,
                    "runtime_quarantined": True,
                    "source": "s",
                },
                # Transition from OL LB at t=15s to OB LB at t=45s
                {
                    "ts": "2026-12-26T00:00:15Z",
                    "ups_id": "ups-trans",
                    "status": "OL LB",
                    "battery_pct": 100.0,
                    "runtime_s": 111.0,
                    "battery_runtime_low_s": 120.0,
                    "load_pct": 67.0,
                    "source": "s",
                },
                {
                    "ts": "2026-12-26T00:00:45Z",
                    "ups_id": "ups-trans",
                    "status": "OB LB",
                    "battery_pct": 22.0,
                    "runtime_s": 42.0,
                    "battery_runtime_low_s": 120.0,
                    "load_pct": 65.0,
                    "source": "s",
                },
            ],
            "runner_jobs": [],
            "events": [],
        },
        "metadata": {
            "rapl_limits": {
                "host-pwm": {
                    "pl1_w": 65.0,
                    "pl2_w": 115.0,
                    "rated_tdp_w": 65.0,
                    "cooler_dissipation_w": 120.0,
                },
                "host-skew": {
                    "pl1_w": 65.0,
                    "pl2_w": 115.0,
                    "rated_tdp_w": 65.0,
                    "cooler_dissipation_w": 120.0,
                },
            }
        },
    }
    rep = analyze_timeline(align_bundle(parse_bundle(raw)))
    assert [a.target for a in rep.anomalies_by_code(CODE_RAPL_UNCAPPED_THERMAL_RISK)] == [
        "host-pwm"
    ]
    assert [a.target for a in rep.anomalies_by_code(CODE_UPS_OL_LB_RUNTIME_CLIFF)] == ["ups-trans"]
    assert [a.target for a in rep.anomalies_by_code(CODE_UPS_OB_LB_POWER_LOSS)] == ["ups-trans"]

    # Mutable list rejected on RaplHostProfile.samples
    with pytest.raises(DetectorValidationError):
        RaplHostProfile(
            host="host-01",
            pl1_w=65.0,
            pl2_w=90.0,
            rated_tdp_w=65.0,
            cooler_dissipation_w=100.0,
            samples=[],  # type: ignore[arg-type]
        )


def test_aged_peers_excluded_from_healthy_peer_baseline() -> None:
    young_healthy = UpsBatterySnapshot(
        ups_id="ups-young",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=700.0,
        load_pct=60.0,  # norm_100 = 420s
        battery_mfr_date="2024-06-01",
        peer_group="rack-1500va",
    )
    aged_peer = UpsBatterySnapshot(
        ups_id="ups-aged-peer",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=260.0,
        load_pct=60.0,  # norm_100 = 156s (37% of young -> aged & degraded)
        battery_mfr_date="2019-01-01",
        peer_group="rack-1500va",
    )
    target = UpsBatterySnapshot(
        ups_id="ups-target",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=280.0,
        load_pct=60.0,  # norm_100 = 168s (40% of young 420s -> WARNING; would be missed if aged_peer diluted median!)
        battery_mfr_date="2023-06-01",
        peer_group="rack-1500va",
    )
    findings = detect_ups_ol_lb_and_degradation([young_healthy, aged_peer, target])
    by_ups = {f.ups_id: f for f in findings if f.code == CODE_UPS_AGED_BATTERY_DEGRADATION}
    assert "ups-young" not in by_ups
    assert "ups-aged-peer" in by_ups
    assert "ups-target" in by_ups
    assert by_ups["ups-target"].evidence["peer_ids_used"] == ("ups-young",)
    assert by_ups["ups-target"].evidence["peer_capacity_ratio"] == pytest.approx(0.4)


def test_existing_fixtures_remain_backwards_compatible() -> None:
    for fname in (
        "q71_20261225T0129Z_baseline.json",
        "q74_20261225T0522Z_replay.json",
        "synthetic_multi_ups_probe_abort_replay.json",
    ):
        rep = analyze_timeline(align_bundle(load_bundle(FIXTURES_DIR / fname, check_opsec=True)))
        assert "rapl_thermal_advisories" not in rep.summary_metrics
        assert "ups_battery_advisories" not in rep.summary_metrics
    q74_rep = analyze_timeline(
        align_bundle(load_bundle(FIXTURES_DIR / "q74_20261225T0522Z_replay.json", check_opsec=True))
    )
    rendered_html = render_html_report(q74_rep)
    committed_html = (ROOT_DIR / "q74_flight_recorder_demo.html").read_text(encoding="utf-8")
    if sys.version_info >= (3, 12):
        assert rendered_html == committed_html
    else:
        # CPython 3.12+ switched sum() to compensated summation, shifting one .x5 half-way
        # rounding point in the embedded JSON track by 0.1 vs Python 3.11. Verify exact HTML
        # markup equality outside fr-payload and identical parsed payload structure/events.
        payload_re = re.compile(
            r'(<script id="fr-payload" type="application/json">)(.*?)(</script>)', re.S
        )
        m_got = payload_re.search(rendered_html)
        m_exp = payload_re.search(committed_html)
        assert m_got is not None and m_exp is not None
        assert payload_re.sub(r"\1\3", rendered_html) == payload_re.sub(r"\1\3", committed_html)
        got_payload = json.loads(m_got.group(2))
        exp_payload = json.loads(m_exp.group(2))
        assert set(got_payload) == set(exp_payload)
        assert got_payload["n_steps"] == exp_payload["n_steps"]
        assert got_payload["events"] == exp_payload["events"]
        assert got_payload["jobs"] == exp_payload["jobs"]
        assert "RAPL Power-Limit" not in rendered_html
        assert "UPS OL LB" not in rendered_html


def test_src_contains_zero_bare_asserts_and_detector_is_read_only() -> None:
    src_dir = ROOT_DIR / "src" / "bd_flight_recorder"
    assert_locations: list[str] = []
    for py_path in sorted(src_dir.glob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                assert_locations.append(f"{py_path.name}:{node.lineno}")
    assert assert_locations == [], f"bare assert statements in src/: {assert_locations}"

    # Verify rapl_ups_detectors.py never imports hardware/process/fs writers or calls open().
    det_path = src_dir / "rapl_ups_detectors.py"
    det_text = det_path.read_text(encoding="utf-8")
    det_tree = ast.parse(det_text, filename=str(det_path))
    forbidden_imports = {"subprocess", "os", "ctypes", "fcntl", "socket", "urllib", "http"}
    for node in ast.walk(det_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open"
    assert "/sys/class/powercap" not in det_text
    assert "/dev/cpu" not in det_text


# ============================================================================
# R2 Hardening Regressions (Python 3.11, Bundle Scan, Anti-Reseal, Sanitizer)
# ============================================================================


def test_src_dataclasses_have_no_bare_mappingproxy_or_unhashable_defaults() -> None:
    """Guard against Python 3.11 dataclass ValueError on bare MappingProxyType / mutable defaults."""
    src_dir = ROOT_DIR / "src" / "bd_flight_recorder"
    bad_ast_defaults: list[str] = []

    for py_path in sorted(src_dir.glob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            is_dc = any(
                (isinstance(d, ast.Name) and d.id == "dataclass")
                or (
                    isinstance(d, ast.Call)
                    and isinstance(d.func, ast.Name)
                    and d.func.id == "dataclass"
                )
                or (isinstance(d, ast.Attribute) and d.attr == "dataclass")
                or (
                    isinstance(d, ast.Call)
                    and isinstance(d.func, ast.Attribute)
                    and d.func.attr == "dataclass"
                )
                for d in node.decorator_list
            )
            if not is_dc:
                continue
            for stmt in node.body:
                if not isinstance(stmt, ast.AnnAssign) or stmt.value is None:
                    continue
                val = stmt.value
                is_field_call = (
                    isinstance(val, ast.Call)
                    and isinstance(val.func, ast.Name)
                    and val.func.id == "field"
                )
                if is_field_call:
                    continue
                if isinstance(val, (ast.Dict, ast.List, ast.Set)):
                    bad_ast_defaults.append(f"{py_path.name}:{stmt.lineno} ({node.name})")
                elif isinstance(val, ast.Call):
                    bad_ast_defaults.append(
                        f"{py_path.name}:{stmt.lineno} ({node.name}: {ast.unparse(val)})"
                    )

    assert bad_ast_defaults == [], f"Python 3.11-incompatible dataclass defaults: {bad_ast_defaults}"

    # Runtime verification across every dataclass in every src module: all non-MISSING defaults
    # must be hashable (matching Python 3.11 dataclasses._process_class invariant).
    unhashable_defaults: list[str] = []
    for py_path in sorted(src_dir.glob("*.py")):
        if py_path.stem.startswith("__"):
            continue
        mod = importlib.import_module(f"bd_flight_recorder.{py_path.stem}")
        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if not is_dataclass(obj):
                continue
            for f in fields(obj):
                if f.default is MISSING:
                    continue
                try:
                    hash(f.default)
                except TypeError:
                    unhashable_defaults.append(f"{py_path.stem}.{name}.{f.name}={f.default!r}")
    assert unhashable_defaults == [], f"Unhashable dataclass defaults: {unhashable_defaults}"


def _minimal_ups_bundle(ups_samples: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": "boylenet.flight_recorder.bundle.v1",
        "incident_id": "synth-scan-bundle-ups",
        "title": "Minimal UPS Scan Bundle",
        "window": {
            "start_utc": "2026-12-26T00:00:00Z",
            "end_utc": "2026-12-26T00:01:00Z",
            "step_s": 1,
        },
        "provenance": [],
        "tracks": {
            "qbm_thermal": [],
            "aux_sensors": [],
            "rapl_power": [],
            "ups": ups_samples,
            "runner_jobs": [],
            "events": [],
        },
        "metadata": {},
    }


def test_scan_rapl_ups_on_bundle_evaluates_ol_low_runtime_and_ob_without_opt_in(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. OL sample with runtime=90s < 120s default and NO ups_profiles / battery_runtime_low_s / LB
    ol_bundle = _minimal_ups_bundle(
        [
            {
                "ts": "2026-12-26T00:00:15Z",
                "ups_id": "ups-ol-90s",
                "status": "OL",
                "battery_pct": 100.0,
                "runtime_s": 90.0,
                "load_pct": 60.0,
                "source": "synthetic_nut",
            }
        ]
    )
    # Legacy analyze_timeline keeps opt-in backwards compatibility.
    legacy_rep = analyze_timeline(align_bundle(parse_bundle(ol_bundle)))
    assert "ups_battery_advisories" not in legacy_rep.summary_metrics

    # Explicit scan-rapl-ups evaluates directly and catches CRITICAL OL runtime cliff!
    ol_path = tmp_path / "ol_90s_bundle.json"
    ol_path.write_text(json.dumps(ol_bundle), encoding="utf-8")
    assert main(["scan-rapl-ups", "--json", "--fail-on-critical", str(ol_path)]) == 1
    ol_out = json.loads(capsys.readouterr().out)
    assert ol_out["summary"]["ups_snapshots_scanned"] == 1
    assert ol_out["summary"]["critical_count"] == 1
    assert ol_out["summary"]["codes"] == [CODE_UPS_OL_LB_RUNTIME_CLIFF]
    assert ol_out["ups_findings"][0]["on_wall_power"] is True
    assert ol_out["ups_findings"][0]["on_battery"] is False

    # 2. OB sample with runtime=90s < 120s default (no LB flag, no ups_profiles)
    ob_bundle = _minimal_ups_bundle(
        [
            {
                "ts": "2026-12-26T00:00:15Z",
                "ups_id": "ups-ob-90s",
                "status": "OB",
                "battery_pct": 30.0,
                "runtime_s": 90.0,
                "load_pct": 60.0,
                "source": "synthetic_nut",
            }
        ]
    )
    ob_path = tmp_path / "ob_90s_bundle.json"
    ob_path.write_text(json.dumps(ob_bundle), encoding="utf-8")
    assert main(["scan-rapl-ups", "--json", "--fail-on-critical", str(ob_path)]) == 1
    ob_out = json.loads(capsys.readouterr().out)
    assert ob_out["summary"]["ups_snapshots_scanned"] == 1
    assert ob_out["summary"]["critical_count"] == 1
    assert ob_out["summary"]["codes"] == [CODE_UPS_OB_LB_POWER_LOSS]
    assert ob_out["ups_findings"][0]["on_battery"] is True
    assert ob_out["ups_findings"][0]["power_outage_in_progress"] is True

    # 3. OL sample inside safety margin (135s <= 120s + 30s) -> WARNING
    margin_bundle = _minimal_ups_bundle(
        [
            {
                "ts": "2026-12-26T00:00:15Z",
                "ups_id": "ups-ol-margin",
                "status": "OL",
                "battery_pct": 100.0,
                "runtime_s": 135.0,
                "load_pct": 60.0,
                "source": "synthetic_nut",
            }
        ]
    )
    margin_res = scan_bundle_rapl_ups(parse_bundle(margin_bundle))
    assert margin_res["summary"]["ups_snapshots_scanned"] == 1
    assert margin_res["summary"]["warning_count"] == 1
    assert margin_res["summary"]["codes"] == [CODE_UPS_OL_LB_RUNTIME_CLIFF]

    # 4. Existing baseline fixtures stay clean under scan-rapl-ups too.
    for clean_fixture in ("q71_20261225T0129Z_baseline.json", "q74_20261225T0522Z_replay.json"):
        assert (
            main(["scan-rapl-ups", "--fail-on-warning", str(FIXTURES_DIR / clean_fixture)]) == 0
        )
        capsys.readouterr()


def test_reject_empty_digest_resealing_and_severity_downgrades() -> None:
    # 1. Static CRITICAL RAPL findings (active_burst=False)
    static_pl2 = RaplHostProfile(
        host="host-static-crit",
        pl1_w=120.0,  # > cooler 100W AND >= 1.75x TDP 65W
        pl2_w=160.0,  # >= 1.50x cooler 100W
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
    )
    rapl_findings = detect_rapl_thermal_anomalies([static_pl2])
    assert len(rapl_findings) == 2

    for rf in rapl_findings:
        assert rf.severity == SEVERITY_CRITICAL
        # Empty-digest silent resealing MUST be rejected for any edit (even title-only!).
        with pytest.raises(DetectorIntegrityError):
            replace(rf, title="harmless title", integrity_sha256="")
        with pytest.raises(DetectorIntegrityError):
            replace(rf, severity=SEVERITY_WARNING, integrity_sha256="")

        # Even if a caller manually recomputes a valid SHA-256 digest, downgrading a CRITICAL
        # static RAPL finding to WARNING violates __post_init__ invariants and MUST fail closed!
        recomputed_rapl = _compute_rapl_digest(
            code=rf.code,
            severity=SEVERITY_WARNING,
            host=rf.host,
            ts_utc=rf.ts_utc,
            title=rf.title,
            detail=rf.detail,
            pl1_w=rf.pl1_w,
            pl2_w=rf.pl2_w,
            rated_tdp_w=rf.rated_tdp_w,
            cooler_dissipation_w=rf.cooler_dissipation_w,
            recommended_reversible_pl1_w=rf.recommended_reversible_pl1_w,
            recommended_reversible_pl2_w=rf.recommended_reversible_pl2_w,
            active_burst_throttle=rf.active_burst_throttle,
            advisory_only=rf.advisory_only,
            live_actuator_writes=rf.live_actuator_writes,
            action_advisory=rf.action_advisory,
            evidence=rf.evidence,
        )
        with pytest.raises(DetectorIntegrityError):
            replace(rf, severity=SEVERITY_WARNING, integrity_sha256=recomputed_rapl)

    # Also test static PL2 >= 1.5x cooler where pl1 <= cooler (downgrade still blocked via reasons)
    pl2_only_crit = detect_rapl_thermal_anomalies(
        [
            RaplHostProfile(
                host="host-pl2-crit",
                pl1_w=65.0,
                pl2_w=160.0,
                rated_tdp_w=65.0,
                cooler_dissipation_w=100.0,
            )
        ]
    )[0]
    with pytest.raises(DetectorIntegrityError):
        replace(pl2_only_crit, severity=SEVERITY_WARNING, integrity_sha256="")

    # 2. UPS OL LB (CRITICAL), OB LB (CRITICAL), and AGED+DEGRADED (CRITICAL)
    ol_snap = UpsBatterySnapshot(
        ups_id="ups-ol-crit",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OL LB",
        battery_charge_pct=100.0,
        battery_runtime_s=111.0,
        battery_runtime_low_s=120.0,
        load_pct=67.0,
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2020-01-01",
    )
    ob_snap = UpsBatterySnapshot(
        ups_id="ups-ob-crit",
        observed_utc="2026-12-26T00:00:15Z",
        ups_status="OB LB",
        battery_charge_pct=18.0,
        battery_runtime_s=45.0,
        battery_runtime_low_s=120.0,
        load_pct=60.0,
    )
    ups_findings = detect_ups_ol_lb_and_degradation([ol_snap, ob_snap])
    assert {f.code for f in ups_findings} == {
        CODE_UPS_OL_LB_RUNTIME_CLIFF,
        CODE_UPS_AGED_BATTERY_DEGRADATION,
        CODE_UPS_OB_LB_POWER_LOSS,
    }
    for uf in ups_findings:
        assert uf.severity == SEVERITY_CRITICAL
        with pytest.raises(DetectorIntegrityError):
            replace(uf, title="forged harmless", integrity_sha256="")
        with pytest.raises(DetectorIntegrityError):
            replace(uf, severity=SEVERITY_WARNING, integrity_sha256="")

        recomputed_ups = _compute_ups_digest(
            code=uf.code,
            severity=SEVERITY_WARNING,
            ups_id=uf.ups_id,
            ts_utc=uf.ts_utc,
            title=uf.title,
            detail=uf.detail,
            ups_status=uf.ups_status,
            power_source_state=uf.power_source_state,
            on_wall_power=uf.on_wall_power,
            on_battery=uf.on_battery,
            power_outage_in_progress=uf.power_outage_in_progress,
            action_advisory=uf.action_advisory,
            battery_charge_pct=uf.battery_charge_pct,
            battery_runtime_s=uf.battery_runtime_s,
            battery_runtime_low_s=uf.battery_runtime_low_s,
            load_pct=uf.load_pct,
            advisory_only=uf.advisory_only,
            live_actuator_writes=uf.live_actuator_writes,
            evidence=uf.evidence,
        )
        with pytest.raises(DetectorIntegrityError):
            replace(uf, severity=SEVERITY_WARNING, integrity_sha256=recomputed_ups)

    # Direct construction with empty integrity_sha256="" MUST fail closed.
    with pytest.raises(DetectorIntegrityError):
        RaplThermalFinding(
            code=CODE_RAPL_PL2_COOLER_EXCEEDANCE,
            severity=SEVERITY_WARNING,
            host="host-x",
            ts_utc=None,
            title="t",
            detail="d",
            pl1_w=65.0,
            pl2_w=120.0,
            rated_tdp_w=65.0,
            cooler_dissipation_w=100.0,
            recommended_reversible_pl1_w=65.0,
            recommended_reversible_pl2_w=87.75,
            active_burst_throttle=False,
            evidence={
                "host": "host-x",
                "pl1_w": 65.0,
                "pl2_w": 120.0,
                "rated_tdp_w": 65.0,
                "cooler_dissipation_w": 100.0,
                "active_burst_throttle": False,
                "recommended_reversible_pl1_w": 65.0,
                "recommended_reversible_pl2_w": 87.75,
                "advisory_only": True,
                "live_actuator_writes": 0,
            },
            integrity_sha256="",
        )
    with pytest.raises(DetectorIntegrityError):
        UpsBatteryFinding(
            code=CODE_UPS_OL_LB_RUNTIME_CLIFF,
            severity=SEVERITY_WARNING,
            ups_id="ups-x",
            ts_utc="2026-12-26T00:00:00Z",
            title="t",
            detail="d",
            ups_status="OL",
            power_source_state="OL",
            on_wall_power=True,
            on_battery=False,
            power_outage_in_progress=False,
            action_advisory="IMMEDIATE_LOAD_SHEDDING_AND_PAUSE_NEW_TESTS",
            battery_charge_pct=100.0,
            battery_runtime_s=135.0,
            battery_runtime_low_s=120.0,
            load_pct=60.0,
            evidence={
                "ups_id": "ups-x",
                "ups_status": "OL",
                "power_source_state": "OL",
                "on_wall_power": True,
                "on_battery": False,
                "power_outage_in_progress": False,
                "battery_charge_pct": 100.0,
                "battery_runtime_s": 135.0,
                "battery_runtime_low_s": 120.0,
                "load_pct": 60.0,
                "advisory_only": True,
                "live_actuator_writes": 0,
            },
            integrity_sha256="",
        )


def test_terminal_output_sanitizes_ansi_escape_and_newlines(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evil_host = "host-1\x1b[31mRED\x1b[0m\r\n  [CRITICAL] FORGED_HOST_LINE"
    evil_ups = "ups-1\x1b]0;pwn\x07\x9b32m\r\n  [CRITICAL] FORGED_UPS_LINE"

    assert "\x1b" not in sanitize_terminal_text(evil_host)
    assert "\r" not in sanitize_terminal_text(evil_host)
    assert "\n" not in sanitize_terminal_text(evil_host)
    assert "\x07" not in sanitize_terminal_text(evil_ups)
    assert "\x9b" not in sanitize_terminal_text(evil_ups)

    # 1. Standalone scan-rapl-ups CLI terminal stdout
    scan_doc = {
        "schema": SCAN_SCHEMA_VERSION,
        "rapl_hosts": [
            {
                "host": evil_host,
                "pl1_w": 65.0,
                "pl2_w": 160.0,
                "rated_tdp_w": 65.0,
                "cooler_dissipation_w": 100.0,
            }
        ],
        "ups_snapshots": [
            {
                "ups_id": evil_ups,
                "observed_utc": "2026-12-26T00:00:15Z",
                "ups_status": "OL LB",
                "battery_charge_pct": 100.0,
                "battery_runtime_s": 90.0,
                "load_pct": 60.0,
            }
        ],
    }
    scan_path = tmp_path / "ansi_scan.json"
    scan_path.write_text(json.dumps(scan_doc), encoding="utf-8")
    assert main(["scan-rapl-ups", str(scan_path)]) == 0
    cli_out = capsys.readouterr().out
    assert cli_out == format_rapl_ups_scan_terminal(run_rapl_ups_scan(scan_doc))
    for ctrl in ("\x1b", "\x07", "\x9b", "\r"):
        assert ctrl not in cli_out
    assert not any(
        line.lstrip().startswith("[CRITICAL] FORGED_") for line in cli_out.splitlines()
    )
    assert "\\x1b[31m" in cli_out
    assert "\\r\\n" in cli_out

    # 2. Bundle terminal report (render_terminal_report) also sanitizes control chars / newlines
    bundle_doc = _minimal_ups_bundle(
        [
            {
                "ts": "2026-12-26T00:00:15Z",
                "ups_id": evil_ups,
                "status": "OL LB",
                "battery_pct": 100.0,
                "runtime_s": 90.0,
                "load_pct": 60.0,
                "source": "s",
            }
        ]
    )
    bundle_doc["metadata"] = {
        "rapl_limits": {
            evil_host: {
                "pl1_w": 65.0,
                "pl2_w": 160.0,
                "rated_tdp_w": 65.0,
                "cooler_dissipation_w": 100.0,
            }
        }
    }
    rep = analyze_timeline(align_bundle(parse_bundle(bundle_doc)))
    term_rep = render_terminal_report(rep, ascii_only=True, include_table=False)
    for ctrl in ("\x1b", "\x07", "\x9b", "\r"):
        assert ctrl not in term_rep
    assert not any(
        line.lstrip().startswith("[CRITICAL] FORGED_") for line in term_rep.splitlines()
    )


def test_standalone_scan_rejects_unknown_top_level_and_nested_keys(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Misspelled top-level key "ups_snapshot" MUST fail closed (NOT silently return rc 0 clean!).
    typo_payload = {
        "schema": SCAN_SCHEMA_VERSION,
        "ups_snapshot": [
            {
                "ups_id": "ups-a",
                "observed_utc": "2026-12-26T00:00:00Z",
                "ups_status": "OL LB",
                "battery_charge_pct": 100.0,
                "battery_runtime_s": 90.0,
                "load_pct": 60.0,
            }
        ],
    }
    with pytest.raises(DetectorValidationError, match="ups_snapshot"):
        parse_rapl_ups_scan_payload(typo_payload)

    typo_path = tmp_path / "typo_scan.json"
    typo_path.write_text(json.dumps(typo_payload), encoding="utf-8")
    assert main(["scan-rapl-ups", str(typo_path)]) == 2
    assert "ups_snapshot" in capsys.readouterr().err

    # Unknown nested keys in configs, hosts, samples, and snapshots also fail closed.
    for bad_doc in (
        {"schema": SCAN_SCHEMA_VERSION, "rapl_config": {"unknown_knob": 1.0}},
        {"schema": SCAN_SCHEMA_VERSION, "ups_config": {"runtime_maring_s": 30.0}},
        {
            "schema": SCAN_SCHEMA_VERSION,
            "rapl_hosts": [
                {
                    "host": "h1",
                    "pl1_w": 65.0,
                    "pl2_w": 90.0,
                    "rated_tdp_w": 65.0,
                    "cooler_dissipation_w": 100.0,
                    "extra_host_field": 1,
                }
            ],
        },
        {
            "schema": SCAN_SCHEMA_VERSION,
            "ups_snapshots": [
                {
                    "ups_id": "ups-a",
                    "observed_utc": "2026-12-26T00:00:00Z",
                    "ups_status": "OL",
                    "battery_charge_pct": 100.0,
                    "battery_runtime_s": 500.0,
                    "load_pct": 50.0,
                    "extra_ups_field": True,
                }
            ],
        },
    ):
        with pytest.raises(DetectorValidationError):
            parse_rapl_ups_scan_payload(bad_doc)


def test_detectors_validate_elements_before_sorting_no_attribute_error() -> None:
    valid_host = RaplHostProfile(
        host="host-ok",
        pl1_w=65.0,
        pl2_w=90.0,
        rated_tdp_w=65.0,
        cooler_dissipation_w=100.0,
    )
    for bad_hosts in (
        [None],
        [SimpleNamespace()],
        [valid_host, None],
        "not-a-profile-list",
    ):
        with pytest.raises(DetectorValidationError):
            detect_rapl_thermal_anomalies(bad_hosts)  # type: ignore[arg-type]

    for bad_snaps in ([None], [SimpleNamespace()], "not-a-snapshot-list"):
        with pytest.raises(DetectorValidationError):
            detect_ups_ol_lb_and_degradation(bad_snaps)  # type: ignore[arg-type]


def test_ups_peer_comparison_nominal_watts_compatibility_guard() -> None:
    # 1. Two unlabelled UPSes with wildly different capacities and NO nominal_watts -> 0 findings!
    small_unlabelled = UpsBatterySnapshot(
        ups_id="ups-desktop-600va",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=300.0,
        load_pct=50.0,  # norm_100 = 150s
    )
    large_unlabelled = UpsBatterySnapshot(
        ups_id="ups-rack-3000va",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=2400.0,
        load_pct=50.0,  # norm_100 = 1200s (would have been 12.5% -> false CRITICAL before!)
    )
    assert detect_ups_ol_lb_and_degradation([small_unlabelled, large_unlabelled]) == ()

    # 2. Unlabelled UPSes with explicit nominal_watts > 2x apart (360W vs 1500W = 4.17x) -> 0 findings!
    small_360w = replace(small_unlabelled, nominal_watts=360.0)
    large_1500w = replace(large_unlabelled, nominal_watts=1500.0)
    assert detect_ups_ol_lb_and_degradation([small_360w, large_1500w]) == ()

    # 3. Unlabelled UPSes with compatible nominal_watts within 2x (900W vs 1000W = 1.11x) -> detects!
    degraded_900w = UpsBatterySnapshot(
        ups_id="ups-degraded",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=200.0,
        load_pct=50.0,  # norm_100 = 100s
        nominal_watts=900.0,
    )
    healthy_1000w = UpsBatterySnapshot(
        ups_id="ups-healthy",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=800.0,
        load_pct=50.0,  # norm_100 = 400s -> ratio 0.25 <= 0.30 CRITICAL
        nominal_watts=1000.0,
    )
    [hit] = detect_ups_ol_lb_and_degradation([degraded_900w, healthy_1000w])
    assert hit.code == CODE_UPS_AGED_BATTERY_DEGRADATION
    assert hit.ups_id == "ups-degraded"
    assert hit.evidence["peer_ids_used"] == ("ups-healthy",)
    assert hit.evidence["peer_capacity_ratio"] == pytest.approx(0.25)

    # 4. Exact 2.0x boundary is compatible; just above 2.0x (500W vs 1001W) is rejected!
    exact_2x_a = replace(degraded_900w, nominal_watts=500.0)
    exact_2x_b = replace(healthy_1000w, nominal_watts=1000.0)
    assert len(detect_ups_ol_lb_and_degradation([exact_2x_a, exact_2x_b])) == 1
    over_2x_b = replace(healthy_1000w, nominal_watts=1001.0)
    assert detect_ups_ol_lb_and_degradation([exact_2x_a, over_2x_b]) == ()

    # 5. Even in the same explicit peer_group, mismatched nominal_watts (>2x) are NOT compared.
    assert (
        detect_ups_ol_lb_and_degradation(
            [
                replace(small_360w, peer_group="shared-rack"),
                replace(large_1500w, peer_group="shared-rack"),
            ]
        )
        == ()
    )

    # 6. Invalid nominal_watts fails closed.
    for bad_w in (0.0, -100.0, math.nan, True):
        with pytest.raises(DetectorValidationError):
            UpsBatterySnapshot(
                ups_id="ups-bad-w",
                observed_utc="2026-12-26T00:00:00Z",
                ups_status="OL",
                battery_charge_pct=100.0,
                battery_runtime_s=500.0,
                load_pct=50.0,
                nominal_watts=bad_w,
            )


def test_contradictory_ol_ob_lb_bundle_samples_fail_closed(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for contradictory_status in ("OL OB LB", "OL OB"):
        doc = _minimal_ups_bundle(
            [
                {
                    "ts": "2026-12-26T00:00:15Z",
                    "ups_id": "ups-contra",
                    "status": contradictory_status,
                    "battery_pct": 100.0,
                    "runtime_s": 90.0,
                    "load_pct": 60.0,
                    "source": "synthetic_nut",
                }
            ]
        )
        bundle = parse_bundle(doc)
        with pytest.raises(DetectorValidationError, match="contradictory NUT status"):
            analyze_timeline(align_bundle(bundle))
        with pytest.raises(DetectorValidationError, match="contradictory NUT status"):
            scan_bundle_rapl_ups(bundle)

        bad_path = tmp_path / f"contra_{contradictory_status.replace(' ', '_')}.json"
        bad_path.write_text(json.dumps(doc), encoding="utf-8")
        assert main(["scan-rapl-ups", str(bad_path)]) == 2
        assert "contradictory NUT status" in capsys.readouterr().err

    # Non-contradictory invalid NUT status token: counted in analyze_timeline, fail-closed in scan!
    invalid_tok_doc = _minimal_ups_bundle(
        [
            {
                "ts": "2026-12-26T00:00:15Z",
                "ups_id": "ups-bad-tok",
                "status": "BOGUS_VENDOR_FLAG",
                "battery_pct": 100.0,
                "runtime_s": 90.0,
                "battery_runtime_low_s": 120.0,
                "load_pct": 60.0,
                "source": "synthetic_nut",
            }
        ]
    )
    bad_tok_bundle = parse_bundle(invalid_tok_doc)
    rep = analyze_timeline(align_bundle(bad_tok_bundle))
    assert rep.summary_metrics["ups_battery_rejected_samples"] == 1
    with pytest.raises(DetectorValidationError):
        scan_bundle_rapl_ups(bad_tok_bundle)


# ============================================================================
# R3 Regressions: Missing battery_pct/load_pct/runtime_s, Bidi, Severe Floor
# ============================================================================


def test_scan_rapl_ups_evaluates_synthetic_multi_ups_fixture_without_battery_pct(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Fixture omits battery_pct across all 75 UPS rows; scan-rapl-ups must evaluate all 75."""
    multi_ups = FIXTURES_DIR / "synthetic_multi_ups_probe_abort_replay.json"

    # Legacy analyze_timeline keeps opt-in backwards compatibility (no new advisory keys).
    legacy_rep = analyze_timeline(align_bundle(load_bundle(multi_ups, check_opsec=True)))
    assert "ups_battery_advisories" not in legacy_rep.summary_metrics

    # Explicit scan-rapl-ups evaluates all 75 direct UPS snapshots and catches ups-bank-b (112s < 120s).
    rc_warn = main(["scan-rapl-ups", "--fail-on-warning", "--json", str(multi_ups)])
    assert rc_warn == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["advisory_only"] is True
    assert payload["live_actuator_writes"] == 0
    assert payload["summary"]["ups_snapshots_scanned"] == 75
    assert payload["summary"]["total_findings"] == 1
    assert payload["summary"]["critical_count"] == 1
    assert payload["summary"]["codes"] == [CODE_UPS_OL_LB_RUNTIME_CLIFF]

    [finding] = payload["ups_findings"]
    assert finding["ups_id"] == "ups-bank-b"
    assert finding["severity"] == SEVERITY_CRITICAL
    assert finding["ups_status"] == "OL"
    assert finding["on_wall_power"] is True
    assert finding["on_battery"] is False
    assert finding["power_outage_in_progress"] is False
    assert finding["battery_charge_pct"] is None
    assert finding["battery_runtime_s"] == pytest.approx(112.0)
    assert finding["battery_runtime_low_s"] == pytest.approx(120.0)
    assert finding["load_pct"] == pytest.approx(58.0)
    assert finding["evidence"]["false_high_charge_trap"] is False

    # Terminal path + --fail-on-critical also exits non-zero and prints 75 snapshots.
    assert main(["scan-rapl-ups", "--fail-on-critical", str(multi_ups)]) == 1
    term_out = capsys.readouterr().out
    assert "UPS snapshots: 75" in term_out
    assert "ups-bank-b" in term_out
    assert CODE_UPS_OL_LB_RUNTIME_CLIFF in term_out


@pytest.mark.parametrize(
    ("status", "runtime_s", "battery_pct", "load_pct", "expected_code", "expected_wall", "expected_batt"),
    [
        # OB LB at 30s missing load_pct and battery_pct
        ("OB LB", 30.0, None, None, CODE_UPS_OB_LB_POWER_LOSS, False, True),
        # OB LB at 30s missing only battery_pct
        ("OB LB", 30.0, None, 62.0, CODE_UPS_OB_LB_POWER_LOSS, False, True),
        # OB LB at 30s missing only load_pct
        ("OB LB", 30.0, 20.0, None, CODE_UPS_OB_LB_POWER_LOSS, False, True),
        # OB LB missing runtime_s, battery_pct, and load_pct
        ("OB LB", None, None, None, CODE_UPS_OB_LB_POWER_LOSS, False, True),
        # OB (no LB) at 30s missing battery_pct and load_pct
        ("OB", 30.0, None, None, CODE_UPS_OB_LB_POWER_LOSS, False, True),
        # OL LB at 30s missing load_pct and battery_pct
        ("OL LB", 30.0, None, None, CODE_UPS_OL_LB_RUNTIME_CLIFF, True, False),
        # OL LB at 30s missing only battery_pct
        ("OL LB", 30.0, None, 58.0, CODE_UPS_OL_LB_RUNTIME_CLIFF, True, False),
        # OL LB at 30s missing only load_pct
        ("OL LB", 30.0, 100.0, None, CODE_UPS_OL_LB_RUNTIME_CLIFF, True, False),
        # OL LB missing runtime_s, battery_pct, and load_pct
        ("OL LB", None, None, None, CODE_UPS_OL_LB_RUNTIME_CLIFF, True, False),
        # OL (no LB) at 112s missing battery_pct and load_pct
        ("OL", 112.0, None, None, CODE_UPS_OL_LB_RUNTIME_CLIFF, True, False),
    ],
)
def test_bundle_ups_rows_missing_optional_fields_never_silently_dropped(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    status: str,
    runtime_s: float | None,
    battery_pct: float | None,
    load_pct: float | None,
    expected_code: str,
    expected_wall: bool,
    expected_batt: bool,
) -> None:
    row: dict[str, Any] = {
        "ts": "2026-12-26T00:00:30Z",
        "ups_id": "ups-partial",
        "status": status,
        "source": "synthetic_nut",
    }
    if runtime_s is not None:
        row["runtime_s"] = runtime_s
    if battery_pct is not None:
        row["battery_pct"] = battery_pct
    if load_pct is not None:
        row["load_pct"] = load_pct

    bundle_doc = _minimal_ups_bundle([row])
    bundle_path = tmp_path / "partial_ups_bundle.json"
    bundle_path.write_text(json.dumps(bundle_doc), encoding="utf-8")

    # 1. CLI scan-rapl-ups evaluates the row, emits CRITICAL finding, and exits 1.
    assert main(["scan-rapl-ups", "--fail-on-critical", "--json", str(bundle_path)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["ups_snapshots_scanned"] == 1
    assert out["summary"]["critical_count"] == 1
    assert out["summary"]["codes"] == [expected_code]
    [finding] = out["ups_findings"]
    assert finding["on_wall_power"] is expected_wall
    assert finding["on_battery"] is expected_batt
    assert finding["battery_charge_pct"] == battery_pct
    assert finding["battery_runtime_s"] == runtime_s
    assert finding["load_pct"] == load_pct

    # 2. When LB is present, analyze_timeline + terminal/HTML renderers also handle None cleanly!
    if "LB" in status.split():
        rep = analyze_timeline(align_bundle(parse_bundle(bundle_doc)))
        assert [a.code for a in rep.anomalies_by_code(expected_code)] == [expected_code]
        term = render_terminal_report(rep, ascii_only=True, include_table=False)
        html_out = render_html_report(rep)
        assert expected_code in term
        assert expected_code in html_out
        if battery_pct is None or load_pct is None or runtime_s is None:
            assert "N/A" in term
            assert "N/A" in html_out

    # 3. Contradictory OL OB omitting all numeric fields MUST still fail closed!
    contra_doc = _minimal_ups_bundle(
        [
            {
                "ts": "2026-12-26T00:00:30Z",
                "ups_id": "ups-contra-sparse",
                "status": "OL OB",
                "source": "synthetic_nut",
            }
        ]
    )
    with pytest.raises(DetectorValidationError, match="contradictory NUT status"):
        scan_bundle_rapl_ups(parse_bundle(contra_doc))
    with pytest.raises(DetectorValidationError, match="contradictory NUT status"):
        analyze_timeline(align_bundle(parse_bundle(contra_doc)))


def test_sanitize_terminal_text_escapes_bidi_lrm_rlm_alm() -> None:
    sample = "ups\u200e-lrm-\u200f-rlm-\u061c-alm-\u202e-rlo"
    sanitized = sanitize_terminal_text(sample)
    for ch in ("\u200e", "\u200f", "\u061c", "\u202e"):
        assert ch not in sanitized
    assert "\\u200e" in sanitized
    assert "\\u200f" in sanitized
    assert "\\u061c" in sanitized
    assert "\\u202e" in sanitized


def test_ups_aged_battery_severe_capacity_loss_enforces_critical_floor() -> None:
    # Young battery (<5y) with severe capacity loss via nominal ratio (0.25 <= 0.30) -> CRITICAL
    severe_nom = UpsBatterySnapshot(
        ups_id="ups-severe-nom",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=150.0,
        load_pct=50.0,  # norm_100 = 75s vs nominal 300s = 0.25 <= 0.30
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2025-01-01",
    )
    # Exact 0.30 boundary via nominal comparison on a young battery -> CRITICAL
    severe_nom_exact = UpsBatterySnapshot(
        ups_id="ups-severe-nom-exact",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=180.0,
        load_pct=50.0,  # norm_100 = 90s vs nominal 300s = 0.30 <= 0.30
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2025-01-01",
    )
    # Exact 0.30 boundary via peer comparison on a young battery -> CRITICAL
    severe_peer = UpsBatterySnapshot(
        ups_id="ups-severe-peer",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=240.0,
        load_pct=50.0,  # norm_100 = 120s vs healthy peer 400s = 0.30 <= 0.30
        peer_group="rack-1500va",
        battery_mfr_date="2025-01-01",
    )
    healthy_peer = UpsBatterySnapshot(
        ups_id="ups-healthy-peer",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=800.0,
        load_pct=50.0,  # norm_100 = 400s
        peer_group="rack-1500va",
        battery_mfr_date="2025-01-01",
    )
    findings = detect_ups_ol_lb_and_degradation(
        [severe_nom, severe_nom_exact, severe_peer, healthy_peer]
    )
    aged_findings = [f for f in findings if f.code == CODE_UPS_AGED_BATTERY_DEGRADATION]
    assert {f.ups_id for f in aged_findings} == {
        "ups-severe-nom",
        "ups-severe-nom-exact",
        "ups-severe-peer",
    }

    def _reseal_ups(
        finding: UpsBatteryFinding, *, severity: str, evidence: dict[str, Any]
    ) -> str:
        return _compute_ups_digest(
            code=finding.code,
            severity=severity,
            ups_id=finding.ups_id,
            ts_utc=finding.ts_utc,
            title=finding.title,
            detail=finding.detail,
            ups_status=finding.ups_status,
            power_source_state=finding.power_source_state,
            on_wall_power=finding.on_wall_power,
            on_battery=finding.on_battery,
            power_outage_in_progress=finding.power_outage_in_progress,
            action_advisory=finding.action_advisory,
            battery_charge_pct=finding.battery_charge_pct,
            battery_runtime_s=finding.battery_runtime_s,
            battery_runtime_low_s=finding.battery_runtime_low_s,
            load_pct=finding.load_pct,
            advisory_only=finding.advisory_only,
            live_actuator_writes=finding.live_actuator_writes,
            evidence=evidence,
        )

    for af in aged_findings:
        assert af.severity == SEVERITY_CRITICAL
        assert af.evidence["severe_capacity_loss"] is True
        assert af.evidence["critical_capacity_ratio"] == pytest.approx(0.30)

        # Downgrading to WARNING MUST fail closed even with a recomputed valid SHA-256 digest
        # whether severe_capacity_loss is True, forged False, or omitted altogether!
        ev_orig = dict(af.evidence)
        ev_false = {**ev_orig, "severe_capacity_loss": False}
        ev_omitted = {k: v for k, v in ev_orig.items() if k != "severe_capacity_loss"}
        for forged_ev in (ev_orig, ev_false, ev_omitted):
            recomputed = _reseal_ups(af, severity=SEVERITY_WARNING, evidence=forged_ev)
            with pytest.raises(DetectorIntegrityError, match="severe capacity loss"):
                replace(
                    af,
                    severity=SEVERITY_WARNING,
                    evidence=forged_ev,
                    integrity_sha256=recomputed,
                )

        # Contradictory severe_capacity_loss=False at <= 0.30 is rejected even at CRITICAL!
        contra_digest = _reseal_ups(af, severity=SEVERITY_CRITICAL, evidence=ev_false)
        with pytest.raises(DetectorIntegrityError, match="severe_capacity_loss"):
            replace(af, evidence=ev_false, integrity_sha256=contra_digest)

    # Legitimate ratios just above 0.30 (0.30004) MUST remain WARNING for both peer and nominal,
    # without 4-decimal rounding collapsing them down to 0.3000 and falsely tripping CRITICAL!
    warn_nom = UpsBatterySnapshot(
        ups_id="ups-warn-nom-030004",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=180.024,
        load_pct=50.0,  # norm_100 = 90.012s vs nominal 300s = 0.30004 > 0.30
        nominal_runtime_s=600.0,
        nominal_load_pct=50.0,
        battery_mfr_date="2025-01-01",
    )
    warn_peer = UpsBatterySnapshot(
        ups_id="ups-warn-peer-030004",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=600.08,
        load_pct=50.0,  # norm_100 = 300.04s vs healthy peer 1000s = 0.30004 > 0.30
        peer_group="rack-030004",
        battery_mfr_date="2025-01-01",
    )
    healthy_peer_030004 = UpsBatterySnapshot(
        ups_id="ups-healthy-030004",
        observed_utc="2026-12-26T00:00:00Z",
        ups_status="OL",
        battery_charge_pct=100.0,
        battery_runtime_s=2000.0,
        load_pct=50.0,  # norm_100 = 1000s
        peer_group="rack-030004",
        battery_mfr_date="2025-01-01",
    )
    warn_findings = [
        f
        for f in detect_ups_ol_lb_and_degradation([warn_nom, warn_peer, healthy_peer_030004])
        if f.code == CODE_UPS_AGED_BATTERY_DEGRADATION
    ]
    warn_by_ups = {f.ups_id: f for f in warn_findings}
    assert set(warn_by_ups) == {"ups-warn-nom-030004", "ups-warn-peer-030004"}
    assert warn_by_ups["ups-warn-nom-030004"].severity == SEVERITY_WARNING
    assert warn_by_ups["ups-warn-nom-030004"].evidence["severe_capacity_loss"] is False
    assert warn_by_ups["ups-warn-nom-030004"].evidence["nominal_capacity_ratio"] > 0.30
    assert warn_by_ups["ups-warn-nom-030004"].evidence["nominal_capacity_ratio"] == pytest.approx(
        0.30004
    )
    assert verify_finding_integrity(warn_by_ups["ups-warn-nom-030004"]) is True
    assert warn_by_ups["ups-warn-peer-030004"].severity == SEVERITY_WARNING
    assert warn_by_ups["ups-warn-peer-030004"].evidence["severe_capacity_loss"] is False
    assert warn_by_ups["ups-warn-peer-030004"].evidence["peer_capacity_ratio"] > 0.30
    assert warn_by_ups["ups-warn-peer-030004"].evidence["peer_capacity_ratio"] == pytest.approx(
        0.30004
    )
    assert verify_finding_integrity(warn_by_ups["ups-warn-peer-030004"]) is True


def test_cli_module_entrypoint_help_and_scan_rapl_ups() -> None:
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT_DIR / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    help_proc = subprocess.run(
        [sys.executable, "-B", "-m", "bd_flight_recorder.cli", "--help"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert help_proc.returncode == 0
    assert "bd-flight-recorder" in help_proc.stdout
    assert "scan-rapl-ups" in help_proc.stdout

    scan_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "bd_flight_recorder.cli",
            "scan-rapl-ups",
            "--check-opsec",
            "--json",
            str(SCAN_FIXTURE),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert scan_proc.returncode == 0
    payload = json.loads(scan_proc.stdout)
    assert payload["advisory_only"] is True
    assert payload["live_actuator_writes"] == 0
    assert set(payload["summary"]["codes"]) == {
        CODE_RAPL_PL2_COOLER_EXCEEDANCE,
        CODE_RAPL_UNCAPPED_THERMAL_RISK,
        CODE_UPS_OL_LB_RUNTIME_CLIFF,
        CODE_UPS_AGED_BATTERY_DEGRADATION,
        CODE_UPS_OB_LB_POWER_LOSS,
    }

    fail_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "bd_flight_recorder.cli",
            "scan-rapl-ups",
            "--fail-on-critical",
            str(SCAN_FIXTURE),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert fail_proc.returncode == 1
