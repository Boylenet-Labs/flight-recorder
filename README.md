# Boylenet Flight Recorder & Causal Timeline Reconstructor (`bd-flight-recorder`)

Pure Python stdlib (`dependencies = []`, Python `>=3.11`) forensic flight recorder that ingests, time-aligns, analyzes, diffs, and visualizes multi-track infrastructure telemetry bundles with explicit provenance accounting (`measured` vs `estimated` vs `inferred` vs `interpolated` vs `missing` vs `quarantined`).

## Capabilities

1. **Multi-Track Causal Timeline Ingestor & Time-Aligner (`timeline.py`)**
   - Ingests QBM CPU thermal & fan PWM/RPM series (with separate guard SSH probe overlays), auxiliary telemetry sensors, RAPL `pkg` and `psys` power, NUT UPS telemetry (`apc_1500`, `cyberpower_1500`, `smart_battery`, etc.), runner job execution spans (half-open `[start, end)`), and discrete systemd/guard trip events.
   - Aligns irregular cadences (e.g., 12 s RAPL/UPS, 15 s Prometheus, 1 s CI job spans) onto a unified 1-second grid using bounded interpolation (`max_interp_gap_s`), never bridging across explicit missing/quarantined gaps and never silently zero-filling missing intervals.

2. **Causal Anomaly Detector & Chain Reconstructor (`anomalies.py`)**
   - `MANUAL_PWM_FAN_LOCK`: Flags hosts held at `pwm1_enable=1` with flat fan RPM while CPU temperature actively climbs (with a negative-control guard so intentional 100% full-speed overrides keeping temps below ceiling do not false-positive).
   - `FROZEN_TELEMETRY_SENSOR`: Flags zero-variance auxiliary or primary sensors during an active host/fleet thermal or RAPL power ramp, as well as quarantined/out-of-range probes (while keeping genuinely idle sensors clean).
   - `UPS_METER_LAG` & `UPS_TELEMETRY_GAP`: Computes exact Pearson cross-correlation `r(lag)` against fast RAPL `psys` load, plus burst-peak `ΔW`, input voltage sag, first delayed spike lag, and peer UPS lag delta.
   - `KILL_SLA_BREACH` & `THERMAL_THRESHOLD_BREACH`: Evaluates guard containment `kill_internal_s > 2.0s` SLA compliance, quantifies excess RAPL heat (`kJ`) dissipated during the overrun, and synthesizes numbered causal chain stages.

3. **Dual Output Renderers (`terminal.py`, `html_renderer.py`)**
   - Terminal sparklines (Unicode or `--ascii`) + anomaly diagnostics + UPS lag table + aligned second-by-second causal table (`M`/`E`/`N`/`I`/`?`/`Q` sample tags).
   - Self-contained, **zero-network** interactive HTML scrubber (`Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'`, zero external CDN/JS/fonts/URLs, strict XSS escaping) with 5 synchronized SVG tracks, host trace filters, clickable event markers, causal chain jump cards, and explicit visual glyphs for measured, estimated, inferred, interpolated, and missing data.

4. **Incident Diff Engine (`diff.py`)**
   - Compares any two incident/canary windows across peak temperature delta (fleet + per-host), fan RPM response delta, peak RAPL PSYS delta, kill latency delta, UPS cross-correlation lag delta, and anomaly state transitions (`REGRESSION` / `IMPROVEMENT` / `MIXED` / `EQUIVALENT`).

5. **Tamper-Evident Hash-Chain Audit Trail Verifier & Outrigger Relay Event Recorder (`audit_chain.py`)**
   - Append-only, domain-separated SHA-256 linked JSONL event streams covering the Outrigger relay lifecycle (`order`, `ack`, `progress`, `draft_pr`, `validation_receipt`, `correction`, `closure`).
   - Deterministic verification detects insertion, deletion, tail truncation (with pinned head hash/count/closure), reordering, field mutation, cross-stream splicing, duplicate JSON keys, framing corruption, invalid `ref_event_id` links, post-closure appends, and stale fencing epochs.
   - Strict fail-closed OPSEC and secret-hygiene rejection (reusing `schema.scan_text_for_opsec()` plus Bearer/Basic/Cookie/JWT/webhook/inline-credential/provider-prefix, URL-decoded, and bounded Base64 checks) without echoing secret values, and runtime validation free of `assert` (`python3 -O` safe).

6. **Power-Coupled Step-Load Detectors (`anomalies.py`)**
   - `UPS_LOAD_SURGE_ABORT`: a bank reached its load ceiling (`ups_load_ceiling_pct`, default `80`; optional `ups_load_ceiling_w`). The evidence records whether a `measured` abort event (`abort` / `auto_abort` / `probe_abort` with `metrics.ups_id`) followed and load settled. The recorder is read-only and aborts nothing itself.
   - `UPS_RUNTIME_CLIFF`: battery runtime below `ups_runtime_floor_s` (default `180`), a drop of at least `ups_runtime_drop_frac` (default `0.35`) between samples, or an `LB` status, even at moderate load.
   - `CROSS_DOMAIN_POWER_THERMAL_COUPLE`: UPS watts and host die temperature rising together (defaults `+100 W`, `+10 °C`, within `60 s`), only for pairs declared in `metadata.ups_hosts`. Power samples with no temperature sample within `ups_couple_max_skew_s` (default `5`) are rejected and counted, and a pair that cannot be judged reports `could_not_evaluate`. This is time correlation, not proof of causation, and a constant clock offset between sources cannot be detected from timestamps alone.
   - All three use only direct (non-interpolated, non-quarantined) in-window samples.

7. **RAPL Uncapped-Burst Thermal & UPS `OL LB` / Aged-Battery Detectors (`rapl_ups_detectors.py`)**
   - `RAPL_PL2_COOLER_EXCEEDANCE` & `RAPL_UNCAPPED_THERMAL_RISK`: Flags hosts whose BIOS/firmware RAPL power limits exceed cooler dissipation (`pl2_w > cooler_dissipation_w`) or rated TDP ratio (`pl1_w > rated_tdp_w * max_pl1_tdp_ratio`), and detects active burst-to-throttle signatures (rapid thermal ramp `>= ramp_rate_c_per_s` reaching `>= high_temp_c` while `fan_pct >= 95%` and `rapl_pkg_w > rated_tdp_w`). Computes conservative, reversible `recommended_reversible_pl1_w` / `recommended_reversible_pl2_w` caps with strict read-only guarantees (`advisory_only=True`, `live_actuator_writes=0` — zero sysfs/MSR writes).
   - `UPS_OL_LB_RUNTIME_CLIFF`, `UPS_AGED_BATTERY_DEGRADATION`, & `UPS_OB_LB_POWER_LOSS`: Detects the subtle `OL LB` (Online, Low Battery) hazard where a UPS remains on wall power (`OL` without `OB`) at `100%` charge while estimated `battery_runtime_s <= battery_runtime_low_s` (or within `runtime_margin_s`), cleanly separated from `OB LB` imminent power-loss alerts (`on_battery=True`). Also detects aged-battery degradation by normalizing runtime-at-load against compatible healthy peers (same explicit `peer_group`, or unlabelled peers with explicit `nominal_watts` within a `2×` ratio) or rated nominal runtime plus optional `battery_mfr_date` age (`>= max_battery_age_years`, default `5.0`).
   - All configs, inputs, and findings enforce fail-closed validation (rejecting NaN/Inf, bool-as-int, negative values, contradictory statuses, invalid calendar dates, unknown scan payload keys) and deep-frozen evidence with an unkeyed structural SHA-256 tamper-evidence seal plus enforced `__post_init__` safety/severity invariants (defeating stale-digest `dataclasses.replace()` edits, empty-digest resealing, and severity downgrades — note that unkeyed SHA-256 provides structural tamper-evidence rather than a secret-keyed cryptographic MAC) with zero bare `assert` statements (`python3 -B -O` safe).

## Quick Usage

```bash
# Validate a bundle (with optional Rule 116 OPSEC hygiene gate)
PYTHONPATH=src python3 -m bd_flight_recorder validate --check-opsec fixtures/q74_20261225T0522Z_replay.json

# Terminal inspection (sparklines, anomalies, causal chain, second-by-second aligned table)
PYTHONPATH=src python3 -m bd_flight_recorder inspect fixtures/q74_20261225T0522Z_replay.json

# Render self-contained zero-network interactive HTML scrubber
PYTHONPATH=src python3 -m bd_flight_recorder render-html fixtures/q74_20261225T0522Z_replay.json -o q74_flight_recorder_demo.html

# Compare healthy Q71 c=16 baseline (5600 RPM) against Q74 thermal trip (1680 RPM PWM lock)
PYTHONPATH=src python3 -m bd_flight_recorder diff fixtures/q71_20261225T0129Z_baseline.json fixtures/q74_20261225T0522Z_replay.json

# Append and deterministically verify a tamper-evident Outrigger relay JSONL audit chain
PYTHONPATH=src python3 -m bd_flight_recorder audit-record relay.jsonl \
  --stream-id outrigger-demo-01 --event-type order --actor coordinator \
  --fencing-epoch 1 --payload '{"task_id":"task-01"}'
PYTHONPATH=src python3 -m bd_flight_recorder audit-verify relay.jsonl \
  --stream-id outrigger-demo-01 --min-epoch 1

# Run strictly advisory RAPL uncapped-burst & UPS OL LB / aged-battery scan (bundle or standalone JSON)
PYTHONPATH=src python3 -m bd_flight_recorder scan-rapl-ups --check-opsec \
  fixtures/synthetic_rapl_uncapped_and_ups_ol_lb_replay.json
PYTHONPATH=src python3 -m bd_flight_recorder scan-rapl-ups --check-opsec --json \
  fixtures/synthetic_rapl_ups_scan_example.json
```

## Included Sanitized Fixtures

- `fixtures/q74_20261225T0522Z_replay.json`: Verified sanitized replay of the `2026-12-25T05:22:32Z` Q74-48 thermal recontainment (8× QBM1250 locked at `pwm1_enable=1, pwm1=128, 1666-1694 RPM`; `host-01` peaked at `90.0°C` with `+12` PROCHOT throttles; QBM8 RAPL PSYS surged `+615.5 W` to `827.89 W`; `apc_1500` responded at `lag=0s` `+103.8 W est`, while `cyberpower_1500` read `-3.0 W` at peak and lagged `+36..91 s`; `kill_internal_s = 15.045 s` vs `2.0 s` SLA, `clean_f1_zero=True`).
- `fixtures/q71_20261225T0129Z_baseline.json`: Verified sanitized Q71 `c=16` healthy soak baseline (`2026-12-25T01:29Z`, `FanCtrlOvrd=Enabled`, `pwm1=255`, static `~5600 RPM` policy snapshots marked `estimated`, 8-host cohort summary job spans marked `inferred`, QBM8 RAPL PSYS full 8/8-cohort range `252.21..866.35 W` = `+614.1 W` with 3 single-host PSYS dropouts excluded as `missing`, peak `74.0°C`, `0` breaches, `21/21` passed) for side-by-side `diff` verification.
- `fixtures/synthetic_multi_ups_probe_abort_replay.json`: 100% synthetic 2-step staged probe across three UPS banks (`ups-bank-a` keeps headroom, `ups-bank-b` drops below `120 s` runtime, `ups-bank-c` reaches `82%` load and auto-aborts). `metadata.audit_chain` carries a hash-linked event stream whose closure pins the SHA-256 of `tracks`; the test suite verifies it (`validate` does not).
- `fixtures/synthetic_rapl_uncapped_and_ups_ol_lb_replay.json`: 100% synthetic Flight Recorder bundle exercising `RAPL_PL2_COOLER_EXCEEDANCE`, `RAPL_UNCAPPED_THERMAL_RISK` (with active burst-to-throttle), `UPS_OL_LB_RUNTIME_CLIFF` (`OL LB`, `100%` charge, `111 s < 120 s` at `67%` load on wall power), and `UPS_AGED_BATTERY_DEGRADATION`, alongside clean host and peer UPS controls.
- `fixtures/synthetic_rapl_ups_scan_example.json`: 100% synthetic standalone scan input (`boylenet.flight_recorder.rapl_ups_scan.v1`) demonstrating `scan-rapl-ups` across uncapped RAPL hosts, healthy controls, `OL LB` (wall-power load-shed advisory), and `OB LB` (imminent power-loss critical alert).
- `q74_flight_recorder_demo.html`: Pre-rendered interactive zero-network flight recorder report generated directly from `fixtures/q74_20261225T0522Z_replay.json`.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q
ruff check --no-cache .
mypy --strict --no-incremental --cache-dir /dev/null src/bd_flight_recorder tests/
sha256sum -c SHA256SUMS.txt
```
