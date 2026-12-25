"""End-to-end CLI exit code, real Q74/Q71 fixture verification, and Rule 116 OPSEC tests."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess

import pytest

from bd_flight_recorder import align_bundle, analyze_timeline, assert_opsec_clean, load_bundle
from bd_flight_recorder.cli import main

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT_DIR / "fixtures"
Q74_FIXTURE = FIXTURES_DIR / "q74_20261225T0522Z_replay.json"
Q71_FIXTURE = FIXTURES_DIR / "q71_20261225T0129Z_baseline.json"

# Internal cluster hostnames (and runner names derived from them) must never ship.
# Written with character classes so that this file cannot match its own pattern.
INTERNAL_HOSTNAME_RE = re.compile(r"(?i)bm[-_]?qbm|qbm[-_]?0\d|node[-_]?\d|esxi[-_]?\d")


def _tracked_files() -> list[pathlib.Path]:
    """Every git-tracked file, or every source file when run outside a git checkout."""
    if (ROOT_DIR / ".git").exists():
        listing = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT_DIR, check=True, capture_output=True, text=True
        ).stdout
        return [ROOT_DIR / name for name in listing.split("\0") if name]
    generated = {"__pycache__", "build", "dist", "venv"}
    return [
        path
        for path in sorted(ROOT_DIR.rglob("*"))
        if path.is_file()
        and not any(
            part in generated or part.endswith(".egg-info") or (part.startswith(".") and part != ".gitignore")
            for part in path.relative_to(ROOT_DIR).parts
        )
    ]


def test_q74_fixture_real_incident_invariants() -> None:
    bundle = load_bundle(Q74_FIXTURE, check_opsec=True)
    tl = align_bundle(bundle)
    rep = analyze_timeline(tl)
    sm = rep.summary_metrics

    assert sm["peak_temp_c"] == pytest.approx(90.0)
    assert sm["peak_temp_host"] == "host-01"
    assert sm["peak_rapl_psys_w"] == pytest.approx(827.89, abs=0.1)
    assert sm["delta_rapl_psys_w"] == pytest.approx(615.5, abs=0.1)
    assert sm["peak_active_jobs"] == 16
    assert sm["kill_internal_s"] == pytest.approx(15.045)
    assert sm["total_throttles_delta"] == pytest.approx(12.0)

    # All 4 core anomaly classes must fire on tonight's real Q74 replay!
    assert len(rep.anomalies_by_code("MANUAL_PWM_FAN_LOCK")) == 8
    assert len(rep.anomalies_by_code("FROZEN_TELEMETRY_SENSOR")) >= 7
    assert {a.target for a in rep.anomalies_by_code("UPS_METER_LAG")} == {"cyberpower_1500"}
    assert len(rep.anomalies_by_code("KILL_SLA_BREACH")) == 1
    assert len(rep.causal_chain) == 5

    # Explicit provenance distinction: missing Prometheus tail after 05:24:00Z + uninstrumented UPSs
    assert tl.fleet_max_temp_c.missing_count > 0
    assert tl.fleet_max_temp_c.measured_count > 0
    assert tl.fleet_max_temp_c.interpolated_count > 0
    assert rep.ups_lag_metrics["apc_1500"].lag_detected is False
    assert rep.ups_lag_metrics["apc_1500"].peak_delta_at_burst_w == pytest.approx(103.8, abs=0.2)
    assert rep.ups_lag_metrics["cyberpower_1500"].peak_delta_at_burst_w == pytest.approx(-3.0, abs=0.2)
    assert rep.ups_lag_metrics["smart_battery"].telemetry_available is False


def test_q71_fixture_provenance_honesty_and_delta_alignment() -> None:
    bundle = load_bundle(Q71_FIXTURE, check_opsec=True)
    tl = align_bundle(bundle)
    rep = analyze_timeline(tl)

    prov_ids = {p.source_id for p in bundle.provenance}
    assert "prometheus_node_exporter" in prov_ids
    assert "q71_fan_policy_snapshot" in prov_ids
    assert "q71_soak_receipt" in prov_ids
    assert "power_log_1_nut" in prov_ids

    # Temps are measured, held/static fan RPM snapshots are explicitly estimated (never measured!)
    assert tl.fleet_max_temp_c.measured_count > 0
    assert tl.fleet_mean_rpm.measured_count == 0
    assert tl.fleet_mean_rpm.estimated_count > 0
    for ht in tl.qbm_hosts.values():
        assert ht.temp_c.measured_count > 0
        assert ht.fan_rpm.measured_count == 0
        assert ht.fan_rpm.estimated_count > 0

    # Synthesized 8-host cohort job summary spans are explicitly inferred (never measured!)
    assert len(bundle.runner_jobs) == 8
    assert all(j.quality == "inferred" for j in bundle.runner_jobs)

    # Full 8/8-cohort RAPL PSYS range (252.21..866.35 W = +614.14 W); 58 partial-cohort seconds
    # from the 3 single-host PSYS dropouts MUST be excluded as missing (never summed partially!).
    assert tl.rapl_fleet_psys_w.min_value == pytest.approx(252.21, abs=0.01)
    assert tl.rapl_fleet_psys_w.max_value == pytest.approx(866.35, abs=0.01)
    assert rep.summary_metrics["delta_rapl_psys_w"] == pytest.approx(614.14, abs=0.05)
    assert tl.rapl_fleet_psys_w.missing_count == 58
    assert tl.data_quality_summary["rapl_fleet_psys_w"]["missing"] == 58
    assert tl.data_quality_summary["rapl_fleet_psys_w"]["partial_cohort_missing"] == 58
    assert tl.rapl_fleet_pkg_w.missing_count == 0


def test_fixtures_every_track_source_registered_in_provenance() -> None:
    for fixture_path in (Q71_FIXTURE, Q74_FIXTURE):
        bundle = load_bundle(fixture_path, check_opsec=True)
        prov_ids = {p.source_id for p in bundle.provenance}
        used_sources = (
            {s.source for s in bundle.qbm_thermal}
            | {s.source for s in bundle.aux_sensors}
            | {s.source for s in bundle.rapl_power}
            | {s.source for s in bundle.ups}
            | {j.source for j in bundle.runner_jobs}
            | {e.source for e in bundle.events}
        )
        missing_prov = used_sources - prov_ids
        assert missing_prov == set(), f"{fixture_path.name} unregistered sources: {missing_prov}"


def test_cli_validate_and_inspect_exit_codes(capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path) -> None:
    assert main(["validate", "--check-opsec", str(Q74_FIXTURE)]) == 0
    assert "OK: q74_20261225T0522Z" in capsys.readouterr().out

    # Inspect default succeeds (0)
    assert main(["inspect", "--no-table", str(Q74_FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "BOYLENET FLIGHT RECORDER" in out

    # Inspect --json emits strict JSON
    assert main(["inspect", "--json", str(Q74_FIXTURE)]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["incident_id"] == "q74_20261225T0522Z"
    assert "MANUAL_PWM_FAN_LOCK" in parsed["summary_metrics"]["anomaly_codes"]

    # Inspect --fail-on-anomaly returns 1 when anomalies exist
    assert main(["inspect", "--no-table", "--fail-on-anomaly", str(Q74_FIXTURE)]) == 1
    capsys.readouterr()

    # Invalid stride -> exit 2
    assert main(["inspect", "--stride", "0", str(Q74_FIXTURE)]) == 2
    assert "ERROR:" in capsys.readouterr().err

    # Missing file -> exit 2
    assert main(["inspect", str(tmp_path / "does_not_exist.json")]) == 2
    assert "ERROR:" in capsys.readouterr().err

    # Corrupt JSON -> exit 2
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    assert main(["validate", str(corrupt)]) == 2
    assert "ERROR:" in capsys.readouterr().err

    # Invalid UTF-8 binary file -> exit 2 cleanly (no unhandled UnicodeDecodeError)
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x80\x81")
    for argv in (
        ["validate", str(bad_utf8)],
        ["inspect", str(bad_utf8)],
        ["render-html", str(bad_utf8), "-o", str(tmp_path / "never.html")],
    ):
        assert main(argv) == 2
        assert "ERROR:" in capsys.readouterr().err

    # String kill_internal_s ("15.045") -> exit 2 (never silently ignored with exit 0!)
    q74_raw = json.loads(Q74_FIXTURE.read_text(encoding="utf-8"))
    for ev in q74_raw["tracks"]["events"]:
        if "kill_internal_s" in ev.get("metrics", {}):
            ev["metrics"]["kill_internal_s"] = "15.045"
    bad_kill_path = tmp_path / "bad_kill.json"
    bad_kill_path.write_text(json.dumps(q74_raw), encoding="utf-8")
    for argv in (
        ["validate", str(bad_kill_path)],
        ["inspect", "--no-table", str(bad_kill_path)],
        ["render-html", str(bad_kill_path), "-o", str(tmp_path / "never_kill.html")],
    ):
        assert main(argv) == 2
        assert "ERROR:" in capsys.readouterr().err

    # Lone surrogate in bundle -> exit 2 cleanly across validate, inspect, and render-html
    surr_path = tmp_path / "surrogate.json"
    surr_path.write_text(
        Q71_FIXTURE.read_text(encoding="utf-8").replace(
            "q71_20261225T0129Z_baseline", "bad_\\uD800_id", 1
        ),
        encoding="utf-8",
    )
    for argv in (
        ["validate", str(surr_path)],
        ["inspect", "--no-table", str(surr_path)],
        ["render-html", str(surr_path), "-o", str(tmp_path / "never_surr.html")],
    ):
        assert main(argv) == 2
        assert "ERROR:" in capsys.readouterr().err


def test_cli_render_html_and_diff_exit_codes(
    capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    out_html = tmp_path / "demo.html"
    assert main(["render-html", "--check-opsec", str(Q74_FIXTURE), "-o", str(out_html)]) == 0
    assert out_html.exists()
    html_text = out_html.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert_opsec_clean(html_text, label="rendered_html")
    capsys.readouterr()

    # Diff regression exit codes
    assert main(["diff", str(Q71_FIXTURE), str(Q74_FIXTURE)]) == 0
    assert "VERDICT: REGRESSION" in capsys.readouterr().out

    assert main(["diff", "--fail-on-regression", str(Q71_FIXTURE), str(Q74_FIXTURE)]) == 1
    capsys.readouterr()

    assert main(["diff", "--fail-on-regression", str(Q74_FIXTURE), str(Q71_FIXTURE)]) == 0
    assert "VERDICT: IMPROVEMENT" in capsys.readouterr().out

    assert main(["diff", "--json", str(Q71_FIXTURE), str(Q74_FIXTURE)]) == 0
    diff_doc = json.loads(capsys.readouterr().out)
    assert diff_doc["verdict"] == "REGRESSION"


def test_cli_render_html_check_opsec_scans_rendered_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: pathlib.Path,
) -> None:
    import bd_flight_recorder.cli as cli_mod

    dirty_marker = "github_" + "pat_" + "Z" * 24
    monkeypatch.setattr(
        cli_mod,
        "render_html_report",
        lambda _rep: f"<!DOCTYPE html><html><body>{dirty_marker}</body></html>",
    )
    out_html = tmp_path / "blocked.html"
    assert main(["render-html", "--check-opsec", str(Q74_FIXTURE), "-o", str(out_html)]) == 2
    assert "OPSEC violation" in capsys.readouterr().err
    assert not out_html.exists()


def test_deliverable_package_rule116_opsec_clean() -> None:
    """Verify Rule 116 hygiene across source, tests, docs, fixtures, checksums, and demo HTML."""
    files_to_scan = [
        ROOT_DIR / "pyproject.toml",
        ROOT_DIR / "README.md",
        *sorted((ROOT_DIR / "src" / "bd_flight_recorder").glob("*.py")),
        *sorted((ROOT_DIR / "tests").glob("*.py")),
        *sorted(FIXTURES_DIR.glob("*.json")),
    ]
    for extra in (
        ROOT_DIR / "LICENSE",
        ROOT_DIR / ".gitignore",
        ROOT_DIR / "SHA256SUMS.txt",
        ROOT_DIR / "q74_flight_recorder_demo.html",
    ):
        if extra.exists():
            files_to_scan.append(extra)

    assert len(files_to_scan) >= 15
    for fpath in files_to_scan:
        assert_opsec_clean(fpath.read_text(encoding="utf-8"), label=fpath.name)


def test_internal_hostname_pattern_positive_and_negative_controls() -> None:
    # Samples are assembled at runtime so that no literal hostname is committed.
    leaked = (
        "bm-q" + "bm99",
        "BM_Q" + "BM99_c",
        "qbm" + "-09",
        "node" + "9",
        "node-" + "99-runner-1",
        "esxi" + "09_ilo",
        "ESXi-" + "9",
    )
    for sample in leaked:
        assert INTERNAL_HOSTNAME_RE.search(sample), sample
    for sample in ("host-01", "hv-01", "synth-1", "QBM1250", "qbm_thermal", "qbm8_sum", "node_exporter"):
        assert INTERNAL_HOSTNAME_RE.search(sample) is None, sample


def test_tracked_files_contain_no_internal_hostnames() -> None:
    files = _tracked_files()
    scanned = {path.relative_to(ROOT_DIR).as_posix() for path in files}
    assert {
        "README.md",
        "q74_flight_recorder_demo.html",
        "fixtures/q71_20261225T0129Z_baseline.json",
        "fixtures/q74_20261225T0522Z_replay.json",
    } <= scanned

    # Report path:line only, so a failing CI log never republishes the name.
    offenders: list[str] = []
    for path in files:
        name = path.relative_to(ROOT_DIR).as_posix()
        if INTERNAL_HOSTNAME_RE.search(name):
            offenders.append(f"{name} (file name)")
        lines = path.read_bytes().decode("utf-8", errors="replace").splitlines()
        offenders += [f"{name}:{n}" for n, line in enumerate(lines, 1) if INTERNAL_HOSTNAME_RE.search(line)]
    assert offenders == [], f"internal hostnames found at: {offenders[:20]}"
