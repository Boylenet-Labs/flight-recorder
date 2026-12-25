"""Tests for bundle schema validation, time-alignment, and missing/stale/corrupt inputs."""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest

from bd_flight_recorder import (
    SCHEMA_VERSION,
    BundleValidationError,
    OpsecViolationError,
    align_bundle,
    assert_opsec_clean,
    load_bundle,
    parse_bundle,
)


def _minimal_bundle(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "incident_id": "test-align-01",
        "title": "Test Alignment Bundle",
        "summary": "Synthetic hermetic test fixture.",
        "window": {
            "start_utc": "2026-12-25T05:00:00Z",
            "end_utc": "2026-12-25T05:01:00Z",
            "step_s": 1,
        },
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
    base.update(overrides)
    return base


def test_alignment_distinguishes_measured_interpolated_and_missing() -> None:
    raw = _minimal_bundle()
    # Samples at t=0, t=10 (bridged <= 30s), then t=55 (gap 45s > 30s -> must be missing!)
    raw["tracks"]["qbm_thermal"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "synth-1", "temp_c": 50.0, "fan_rpm": 2000.0, "source": "s"},
        {"ts": "2026-12-25T05:00:10Z", "host": "synth-1", "temp_c": 60.0, "fan_rpm": 2200.0, "source": "s"},
        {"ts": "2026-12-25T05:00:55Z", "host": "synth-1", "temp_c": 70.0, "fan_rpm": 2400.0, "source": "s"},
    ]
    tl = align_bundle(parse_bundle(raw))
    pts = tl.qbm_hosts["synth-1"].temp_c.points

    assert len(pts) == 61
    assert pts[0].state == "measured" and pts[0].value == 50.0
    assert pts[5].state == "interpolated" and pts[5].value == pytest.approx(55.0)
    assert pts[5].gap_s == pytest.approx(5.0)
    assert pts[10].state == "measured" and pts[10].value == 60.0
    # Gap between t=10 and t=55 is 45s > max_interp_gap_s (30s): MUST be missing, never zero-filled!
    for idx in range(11, 55):
        assert pts[idx].state == "missing"
        assert pts[idx].value is None
    assert pts[55].state == "measured" and pts[55].value == 70.0
    # Trailing points after last sample MUST be missing, never extrapolated.
    for idx in range(56, 61):
        assert pts[idx].state == "missing"
        assert pts[idx].value is None


def test_alignment_does_not_bridge_across_explicit_missing_marker() -> None:
    raw = _minimal_bundle()
    raw["tracks"]["rapl_power"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "synth-1", "pkg_watts": 20.0, "psys_watts": 40.0, "source": "s"},
        {"ts": "2026-12-25T05:00:05Z", "host": "synth-1", "pkg_watts": None, "psys_watts": None, "source": "s", "quality": "missing"},
        {"ts": "2026-12-25T05:00:10Z", "host": "synth-1", "pkg_watts": 60.0, "psys_watts": 100.0, "source": "s"},
    ]
    tl = align_bundle(parse_bundle(raw))
    pts = tl.rapl_fleet_psys_w.points
    assert pts[0].state == "measured" and pts[0].value == 40.0
    # Must NOT linearly bridge t=0..10 across the explicit missing sample at t=5!
    assert pts[3].state == "missing" and pts[3].value is None
    assert pts[5].state == "missing" and pts[5].value is None
    assert pts[7].state == "missing" and pts[7].value is None
    assert pts[10].state == "measured" and pts[10].value == 100.0


def test_stale_telemetry_gap_flagged() -> None:
    raw = _minimal_bundle(
        window={"start_utc": "2026-12-25T05:00:00Z", "end_utc": "2026-12-25T05:02:00Z", "step_s": 1},
        thresholds={"stale_sample_gap_s": 30.0},
    )
    raw["tracks"]["rapl_power"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "synth-1", "pkg_watts": 20.0, "psys_watts": 40.0, "source": "s"},
        {"ts": "2026-12-25T05:01:30Z", "host": "synth-1", "pkg_watts": 25.0, "psys_watts": 45.0, "source": "s"},
    ]
    tl = align_bundle(parse_bundle(raw))
    assert tl.rapl_fleet_psys_w.is_stale is True
    assert tl.rapl_fleet_psys_w.max_gap_s == pytest.approx(90.0)


def test_runner_job_half_open_handoff_no_double_count() -> None:
    raw = _minimal_bundle()
    raw["tracks"]["runner_jobs"] = [
        {
            "job_id": "j1",
            "name": "fast-lint",
            "runner": "synth-1-runner-1",
            "host": "synth-1",
            "started_utc": "2026-12-25T05:00:10Z",
            "completed_utc": "2026-12-25T05:00:20Z",
            "status": "completed",
            "conclusion": "success",
            "source": "ci",
        },
        {
            "job_id": "j2",
            "name": "shard-1",
            "runner": "synth-1-runner-1",
            "host": "synth-1",
            "started_utc": "2026-12-25T05:00:20Z",
            "completed_utc": "2026-12-25T05:00:40Z",
            "status": "completed",
            "conclusion": "failure",
            "source": "ci",
        },
        {
            "job_id": "j3",
            "name": "queued-job",
            "runner": None,
            "host": None,
            "started_utc": "2026-12-25T05:00:10Z",
            "completed_utc": None,
            "status": "queued",
            "conclusion": None,
            "source": "ci",
        },
    ]
    tl = align_bundle(parse_bundle(raw))
    assert tl.active_jobs_total[9] == 0
    assert tl.active_jobs_total[10] == 1
    assert tl.active_jobs_total[20] == 1  # handoff second must NOT double-count!
    assert tl.active_jobs_total[39] == 1
    assert tl.active_jobs_total[40] == 0
    assert max(tl.active_jobs_total) == 1


@pytest.mark.parametrize(
    ("mutator", "err_match"),
    [
        (lambda d: d.update({"schema": "wrong.v99"}), "Unsupported bundle schema"),
        (
            lambda d: d["window"].update(
                {"start_utc": "2026-12-25T05:02:00Z", "end_utc": "2026-12-25T05:01:00Z"}
            ),
            "precedes start_utc",
        ),
        (
            lambda d: d["window"].update({"start_utc": "2026-12-25T05:00:00"}),
            "explicit timezone",
        ),
        (
            lambda d: d["window"].update({"step_s": 0}),
            "must be >= 1",
        ),
        (
            lambda d: d["tracks"]["qbm_thermal"].append(
                {"ts": "2026-12-25T05:00:00Z", "host": "n1", "temp_c": "hot", "source": "s"}
            ),
            "expected number or null",
        ),
        (
            lambda d: d["tracks"]["rapl_power"].append(
                {"ts": "2026-12-25T05:00:00Z", "host": "n1", "pkg_watts": -5.0, "source": "s"}
            ),
            "non-negative",
        ),
        (
            lambda d: d["tracks"]["runner_jobs"].append(
                {
                    "job_id": "bad",
                    "name": "bad",
                    "started_utc": "2026-12-25T05:00:30Z",
                    "completed_utc": "2026-12-25T05:00:10Z",
                    "status": "completed",
                    "source": "ci",
                }
            ),
            "precedes started_utc",
        ),
    ],
)
def test_corrupt_bundles_rejected(mutator: Any, err_match: str) -> None:
    raw = _minimal_bundle()
    mutator(raw)
    with pytest.raises(BundleValidationError, match=err_match):
        parse_bundle(raw)


def test_non_finite_json_rejected_on_load(tmp_path: pathlib.Path) -> None:
    bad_file = tmp_path / "nan.json"
    bad_file.write_text(
        json.dumps(_minimal_bundle()).replace('"step_s": 1', '"step_s": 1, "x": NaN'),
        encoding="utf-8",
    )
    with pytest.raises(BundleValidationError, match="Non-finite JSON"):
        load_bundle(bad_file)


def test_opsec_gate_blocks_secrets_ips_home_paths_and_service_tags() -> None:
    dirty_vectors = (
        {"note": "host at " + ".".join(["10", "255", "0", "1"])},
        {"note": "file " + "/".join(["", "home", "alice", "secret.json"])},
        {"note": "contact " + "@".join(["ops", "example.com"])},
        {"note": "-".join(["bm", "7010", "0" * 7])},
        {"note": "token " + "github_" + "pat_" + "A" * 24},
        {"note": "key " + "AI" + "za" + "B" * 35},
        {"note": "gitlab " + "gl" + "pat-" + "C" * 20},
        {"note": "slack " + "xox" + "b-" + "1234567890-abcdef"},
        {"note": "slack2 " + "xox" + "p-" + "1234567890-abcdef"},
        {"note": "ipv6_ll " + "fe" + "80::1"},
        {"note": "ipv6_ula " + "fd" + "00::1234"},
        {"note": "PHASE2_" + "DOT" + "999_RECEIPT.json"},
        {"note": "ref " + "DOT" + "42"},
        {"api_key": "placeholder"},
    )
    for dirty in dirty_vectors:
        with pytest.raises(OpsecViolationError):
            assert_opsec_clean(dirty)

    assert_opsec_clean(
        {
            "host": "host-" + "0000000",
            "node": "bm-" + "generic01",
            "ref": "receipt://synthetic/PHASE2_ANTIDOT" + "9_SUMMARY.json",
        }
    )


def test_parse_thresholds_preserves_explicit_zero_and_rejects_non_positive_divisors() -> None:
    raw = _minimal_bundle(
        thresholds={
            "max_interp_gap_s": 0.0,
            "pwm_lock_max_rpm_delta": 0.0,
            "pwm_lock_max_rpm_rel_rise": 0.0,
            "full_speed_pwm_min": 0,
            "ups_lag_threshold_s": 0.0,
            "stale_sample_gap_s": 0.0,
        }
    )
    raw["tracks"]["qbm_thermal"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "n1", "temp_c": 50.0, "fan_rpm": 2000.0, "source": "s"},
        {"ts": "2026-12-25T05:00:10Z", "host": "n1", "temp_c": 60.0, "fan_rpm": 2000.0, "source": "s"},
    ]
    bundle = parse_bundle(raw)
    assert bundle.thresholds.max_interp_gap_s == 0.0
    assert bundle.thresholds.pwm_lock_max_rpm_delta == 0.0
    assert bundle.thresholds.pwm_lock_max_rpm_rel_rise == 0.0
    assert bundle.thresholds.full_speed_pwm_min == 0
    assert bundle.thresholds.ups_lag_threshold_s == 0.0
    assert bundle.thresholds.stale_sample_gap_s == 0.0

    # With max_interp_gap_s=0.0, interior points between t=0 and t=10 MUST NOT be interpolated.
    tl = align_bundle(bundle)
    pts = tl.qbm_hosts["n1"].temp_c.points
    assert pts[0].state == "measured"
    assert pts[5].state == "missing" and pts[5].value is None
    assert pts[10].state == "measured"

    for bad_thresholds in (
        {"kill_sla_s": 0.0},
        {"frozen_sensor_min_samples": 0},
        {"ups_lag_max_search_s": 0},
    ):
        with pytest.raises(BundleValidationError, match="must be"):
            parse_bundle(_minimal_bundle(thresholds=bad_thresholds))


def test_load_bundle_rejects_invalid_utf8(tmp_path: pathlib.Path) -> None:
    bad_file = tmp_path / "binary.json"
    bad_file.write_bytes(b"\xff\xfe\x00\x80not-utf8")
    with pytest.raises(BundleValidationError, match="Unable to read bundle"):
        load_bundle(bad_file)


def test_runner_job_quality_parsing() -> None:
    raw = _minimal_bundle()
    raw["tracks"]["runner_jobs"] = [
        {
            "job_id": "j-inf",
            "name": "cohort summary",
            "started_utc": "2026-12-25T05:00:05Z",
            "completed_utc": "2026-12-25T05:00:35Z",
            "status": "completed",
            "conclusion": "success",
            "source": "receipt",
            "quality": "inferred",
        }
    ]
    b = parse_bundle(raw)
    assert b.runner_jobs[0].quality == "inferred"

    raw["tracks"]["runner_jobs"][0]["quality"] = "bogus"
    with pytest.raises(BundleValidationError, match="quality"):
        parse_bundle(raw)


def test_fleet_rapl_partial_cohort_marked_missing_never_measured() -> None:
    """Partial-host RAPL intervals MUST be marked missing (never silently summed as measured/interpolated)."""
    raw = _minimal_bundle(
        window={
            "start_utc": "2026-12-25T05:00:00Z",
            "end_utc": "2026-12-25T05:00:24Z",
            "step_s": 1,
        }
    )
    # 3-host cohort:
    # - t=0s:  all 3 hosts have pkg (10+10+10=30W) and psys (30+30+30=90W) -> full cohort measured
    # - t=12s: host-c lacks psys_watts (None), host-b lacks pkg_watts (None) -> partial 2/3 cohort!
    # - t=24s: all 3 hosts have pkg (40+40+40=120W) and psys (100+100+100=300W) -> full cohort measured
    raw["tracks"]["rapl_power"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "host-a", "pkg_watts": 10.0, "psys_watts": 30.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:00Z", "host": "host-b", "pkg_watts": 10.0, "psys_watts": 30.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:00Z", "host": "host-c", "pkg_watts": 10.0, "psys_watts": 30.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:12Z", "host": "host-a", "pkg_watts": 20.0, "psys_watts": 60.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:12Z", "host": "host-b", "pkg_watts": None, "psys_watts": 60.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:12Z", "host": "host-c", "pkg_watts": 20.0, "psys_watts": None, "source": "rapl"},
        {"ts": "2026-12-25T05:00:24Z", "host": "host-a", "pkg_watts": 40.0, "psys_watts": 100.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:24Z", "host": "host-b", "pkg_watts": 40.0, "psys_watts": 100.0, "source": "rapl"},
        {"ts": "2026-12-25T05:00:24Z", "host": "host-c", "pkg_watts": 40.0, "psys_watts": 100.0, "source": "rapl"},
    ]
    tl = align_bundle(parse_bundle(raw))

    # Full-cohort endpoints are measured accurately.
    assert tl.rapl_fleet_psys_w.points[0].state == "measured"
    assert tl.rapl_fleet_psys_w.points[0].value == pytest.approx(90.0)
    assert tl.rapl_fleet_psys_w.points[24].state == "measured"
    assert tl.rapl_fleet_psys_w.points[24].value == pytest.approx(300.0)
    assert tl.rapl_fleet_pkg_w.points[0].state == "measured"
    assert tl.rapl_fleet_pkg_w.points[0].value == pytest.approx(30.0)
    assert tl.rapl_fleet_pkg_w.points[24].state == "measured"
    assert tl.rapl_fleet_pkg_w.points[24].value == pytest.approx(120.0)

    # Every interior second (t=1..23) has only 2/3 hosts due to the unbridgeable null at t=12:
    # MUST be marked missing with value=None and partial_cohort:2/3 source — NEVER measured or interpolated!
    for idx in range(1, 24):
        for series in (tl.rapl_fleet_psys_w, tl.rapl_fleet_pkg_w):
            pt = series.points[idx]
            assert pt.state == "missing"
            assert pt.value is None
            assert pt.source == "partial_cohort:2/3"

    # Full-cohort range and data-quality accounting must reflect 23 partial-cohort missing seconds.
    assert tl.rapl_fleet_psys_w.min_value == pytest.approx(90.0)
    assert tl.rapl_fleet_psys_w.max_value == pytest.approx(300.0)
    assert tl.rapl_fleet_psys_w.missing_count == 23
    assert tl.data_quality_summary["rapl_fleet_psys_w"]["missing"] == 23
    assert tl.data_quality_summary["rapl_fleet_psys_w"]["partial_cohort_missing"] == 23
    assert tl.rapl_fleet_pkg_w.min_value == pytest.approx(30.0)
    assert tl.rapl_fleet_pkg_w.max_value == pytest.approx(120.0)
    assert tl.rapl_fleet_pkg_w.missing_count == 23
    assert tl.data_quality_summary["rapl_fleet_pkg_w"]["partial_cohort_missing"] == 23


def test_parser_fails_closed_on_extreme_numbers_bad_dates_deep_nesting_and_surrogates(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Extreme numbers (huge ints and float overflow)
    raw_huge = _minimal_bundle()
    raw_huge["tracks"]["qbm_thermal"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "n1", "temp_c": 10**400, "source": "s"}
    ]
    with pytest.raises(BundleValidationError, match="out of supported range"):
        parse_bundle(raw_huge)

    raw_big_f = _minimal_bundle()
    raw_big_f["tracks"]["qbm_thermal"] = [
        {"ts": "2026-12-25T05:00:00Z", "host": "n1", "temp_c": 1e308, "source": "s"}
    ]
    with pytest.raises(BundleValidationError, match="exceeds supported bound"):
        parse_bundle(raw_big_f)

    # 1e309 overflows to inf during JSON decoding and must be rejected anywhere in the bundle.
    overflow_json = tmp_path / "overflow.json"
    overflow_json.write_text(
        json.dumps(_minimal_bundle()).replace('"metadata": {}', '"metadata": {"x": 1e309}')
        if '"metadata": {}' in json.dumps(_minimal_bundle())
        else json.dumps({**_minimal_bundle(), "metadata": {"x": 1}}).replace(
            '"x": 1', '"x": 1e309'
        ),
        encoding="utf-8",
    )
    with pytest.raises(BundleValidationError, match="non-finite"):
        load_bundle(overflow_json)

    # 2. Out-of-range dates (timezone shift overflows datetime bounds)
    for bad_ts in ("9999-12-31T23:59:59-14:00", "0001-01-01T00:00:00+14:00"):
        raw_ts = _minimal_bundle(window={"start_utc": bad_ts, "end_utc": bad_ts, "step_s": 1})
        with pytest.raises(BundleValidationError, match="out of supported range"):
            parse_bundle(raw_ts)

    # 3. Very deep nesting (both >64 depth in parse_bundle and >2000 depth in load_bundle)
    nested: Any = "leaf"
    for _ in range(80):
        nested = {"k": nested}
    with pytest.raises(BundleValidationError, match="nesting depth"):
        parse_bundle(_minimal_bundle(metadata=nested))

    deep_json = tmp_path / "deep.json"
    deep_json.write_text('{"a":' * 2500 + "1" + "}" * 2500, encoding="utf-8")
    with pytest.raises(BundleValidationError, match=r"Malformed JSON|nesting depth"):
        load_bundle(deep_json)

    # 4. Lone UTF-16 surrogate character (escaped in JSON)
    surr_json = tmp_path / "surrogate.json"
    surr_json.write_text(
        json.dumps(_minimal_bundle()).replace("Test Alignment Bundle", "Bad \\uD800 Title"),
        encoding="utf-8",
    )
    with pytest.raises(BundleValidationError, match="surrogate"):
        load_bundle(surr_json)
