"""Tests for tamper-evident SHA-256 hash-chain audit trail & Outrigger relay recorder."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
from typing import Any

import pytest

from bd_flight_recorder import (
    AUDIT_CHAIN_SCHEMA,
    GENESIS_PREV_HASH,
    VALID_EVENT_TYPES,
    AuditChainError,
    OpsecViolationError,
    OutriggerEventRecorder,
    StaleFencingEpochError,
    assert_audit_payload_clean,
    compute_event_hash,
    create_audit_event,
    verify_audit_chain_file,
    verify_audit_chain_jsonl,
)
from bd_flight_recorder.cli import main

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent


def _record_full_lifecycle(
    path: pathlib.Path,
    *,
    stream_id: str = "outrigger-run-01",
    epoch_after_ack: int = 2,
) -> list[dict[str, Any]]:
    recorder = OutriggerEventRecorder(path, stream_id=stream_id)
    events = [
        recorder.append(
            event_type="order",
            actor="coordinator",
            fencing_epoch=1,
            event_id="ev-order-00",
            timestamp_utc="2026-12-25T12:00:00.000Z",
            payload={"task_id": "task-01", "target": "relay-01", "token_count": 120},
        ),
        recorder.append(
            event_type="ack",
            actor="relay-01",
            fencing_epoch=1,
            event_id="ev-ack-01",
            timestamp_utc="2026-12-25T12:00:05.000Z",
            ref_event_id="ev-order-00",
            payload={"accepted": True},
        ),
        recorder.append(
            event_type="progress",
            actor="relay-01",
            fencing_epoch=epoch_after_ack,
            event_id="ev-prog-02",
            timestamp_utc="2026-12-25T12:01:00.000Z",
            ref_event_id="ev-order-00",
            payload={"phase": "testing", "percent": 60},
        ),
        recorder.append(
            event_type="draft_pr",
            actor="relay-01",
            fencing_epoch=epoch_after_ack,
            event_id="ev-pr-03",
            timestamp_utc="2026-12-25T12:02:00.000Z",
            ref_event_id="ev-order-00",
            payload={
                "pr_url": "https://github.com/example-org/example-repo/pull/42",
                "tree_sha256": "a" * 64,
                "commit_sha": "b" * 40,
            },
        ),
        recorder.append(
            event_type="validation_receipt",
            actor="verifier-01",
            fencing_epoch=epoch_after_ack,
            event_id="ev-val-04",
            timestamp_utc="2026-12-25T12:03:00.000Z",
            ref_event_id="ev-pr-03",
            payload={"verdict": "PASS", "tests_passed": 42},
        ),
        recorder.append(
            event_type="correction",
            actor="verifier-01",
            fencing_epoch=epoch_after_ack,
            event_id="ev-corr-05",
            timestamp_utc="2026-12-25T12:03:30.000Z",
            ref_event_id="ev-val-04",
            payload={"note": "Updated summary test count after rerun", "tests_passed": 45},
        ),
        recorder.append(
            event_type="closure",
            actor="coordinator",
            fencing_epoch=epoch_after_ack,
            event_id="ev-close-06",
            timestamp_utc="2026-12-25T12:04:00.000Z",
            ref_event_id="ev-corr-05",
            payload={"outcome": "COMPLETED"},
        ),
    ]
    return [ev.to_dict() for ev in events]


def _write_chain(path: pathlib.Path, rows: list[dict[str, Any]]) -> None:
    text = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows)
    path.write_text(text, encoding="utf-8")


def _rehash_chain(rows: list[dict[str, Any]], *, renumber_seq: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    prev = GENESIS_PREV_HASH
    for idx, row in enumerate(rows):
        copy = {k: v for k, v in row.items() if k != "event_hash"}
        if renumber_seq:
            copy["seq"] = idx
        copy["prev_hash"] = prev
        copy["event_hash"] = compute_event_hash(copy)
        prev = copy["event_hash"]
        out.append(copy)
    return out


def test_full_outrigger_lifecycle_and_deterministic_hashing(tmp_path: pathlib.Path) -> None:
    chain_path = tmp_path / "relay.jsonl"
    rows = _record_full_lifecycle(chain_path)

    assert tuple(r["event_type"] for r in rows) == VALID_EVENT_TYPES
    assert rows[0]["prev_hash"] == GENESIS_PREV_HASH
    assert rows[0]["schema"] == AUDIT_CHAIN_SCHEMA
    for idx in range(1, len(rows)):
        assert rows[idx]["seq"] == idx
        assert rows[idx]["prev_hash"] == rows[idx - 1]["event_hash"]

    # File created with restrictive 0600 permissions on POSIX.
    if os.name == "posix":
        mode = stat.S_IMODE(chain_path.stat().st_mode)
        assert mode == 0o600

    res = verify_audit_chain_file(
        chain_path,
        expected_stream_id="outrigger-run-01",
        expected_head_hash=rows[-1]["event_hash"],
        expected_count=len(rows),
        min_fencing_epoch=2,
        require_closure=True,
        allow_empty=False,
        enforce_monotonic_timestamps=True,
    )
    assert res.valid is True
    assert res.stream_id == "outrigger-run-01"
    assert res.event_count == 7
    assert res.head_seq == 6
    assert res.head_hash == rows[-1]["event_hash"]
    assert res.head_fencing_epoch == 2
    assert res.closed is True
    assert res.closure_event_id == "ev-close-06"
    assert res.issues == ()

    # Hashing must be independent of dict insertion order and timezone formatting at creation.
    ev_a = create_audit_event(
        stream_id="s1",
        seq=0,
        fencing_epoch=0,
        event_type="order",
        actor="coord",
        event_id="ev-0",
        timestamp_utc="2026-12-25T14:00:00+02:00",
        payload={"z": 1, "a": {"d": True, "b": [1, 2]}},
    )
    ev_b = create_audit_event(
        stream_id="s1",
        seq=0,
        fencing_epoch=0,
        event_type="order",
        actor="coord",
        event_id="ev-0",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={"a": {"b": [1, 2], "d": True}, "z": 1},
    )
    assert ev_a.event_hash == ev_b.event_hash
    assert ev_a.to_json_line() == ev_b.to_json_line()

    # Caller mutating input payload dict after create_audit_event must not mutate AuditEvent.
    src_payload: dict[str, Any] = {"nested": {"k": "v"}}
    ev_c = create_audit_event(
        stream_id="s1",
        seq=0,
        fencing_epoch=0,
        event_type="order",
        actor="coord",
        event_id="ev-1",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload=src_payload,
    )
    src_payload["nested"]["k"] = "mutated"
    assert ev_c.payload["nested"]["k"] == "v"


def test_empty_stream_options() -> None:
    ok_empty = verify_audit_chain_jsonl("")
    assert ok_empty.valid is True
    assert ok_empty.event_count == 0
    assert ok_empty.head_hash == GENESIS_PREV_HASH
    assert ok_empty.head_seq is None

    disallowed = verify_audit_chain_jsonl(b"", allow_empty=False, require_closure=True, min_fencing_epoch=1)
    codes = {i.code for i in disallowed.issues}
    assert disallowed.valid is False
    assert {"EMPTY_STREAM", "MISSING_CLOSURE", "STALE_FENCING_EPOCH"} <= codes


@pytest.mark.parametrize(
    ("field", "new_value"),
    [
        ("payload", {"phase": "tampered", "percent": 60}),
        ("actor", "attacker-01"),
        ("timestamp_utc", "2026-12-25T12:01:01.000Z"),
        ("event_type", "ack"),
        ("event_id", "ev-prog-tampered"),
        ("stream_id", "other-stream"),
        ("fencing_epoch", 99),
        ("seq", 9),
        ("ref_event_id", "ev-ack-01"),
        ("schema", "boylenet.outrigger.audit_chain.v0"),
        ("prev_hash", "c" * 64),
    ],
)
def test_detects_single_field_mutation(
    tmp_path: pathlib.Path, field: str, new_value: Any
) -> None:
    chain_path = tmp_path / "relay.jsonl"
    rows = _record_full_lifecycle(chain_path)
    rows[2][field] = new_value
    _write_chain(chain_path, rows)

    res = verify_audit_chain_file(chain_path)
    assert res.valid is False
    codes = {i.code for i in res.issues}
    assert "EVENT_HASH_MISMATCH" in codes


def test_detects_recomputed_single_event_and_full_tail_rewrites(tmp_path: pathlib.Path) -> None:
    chain_path = tmp_path / "relay.jsonl"
    rows = _record_full_lifecycle(chain_path)
    original_head = rows[-1]["event_hash"]

    # Attacker edits event 2 AND recomputes event 2's hash without rewriting tail.
    rows[2]["payload"] = {"phase": "forged", "percent": 100}
    unsigned = {k: v for k, v in rows[2].items() if k != "event_hash"}
    rows[2]["event_hash"] = compute_event_hash(unsigned)
    _write_chain(chain_path, rows)

    res = verify_audit_chain_file(chain_path)
    assert res.valid is False
    assert any(i.code == "PREV_HASH_MISMATCH" and i.line_no == 4 for i in res.issues)

    # Attacker rewrites entire tail with valid internal hashes; pinned head catches it.
    rewritten = _rehash_chain(rows)
    _write_chain(chain_path, rewritten)
    assert verify_audit_chain_file(chain_path).valid is True
    pinned = verify_audit_chain_file(chain_path, expected_head_hash=original_head)
    assert pinned.valid is False
    assert {i.code for i in pinned.issues} == {"HEAD_HASH_MISMATCH"}


def test_detects_insertion_deletion_truncation_and_reordering(tmp_path: pathlib.Path) -> None:
    base_path = tmp_path / "base.jsonl"
    base_rows = _record_full_lifecycle(base_path)
    original_head = base_rows[-1]["event_hash"]

    # Insertion at start
    extra_start = create_audit_event(
        stream_id="outrigger-run-01",
        seq=0,
        fencing_epoch=1,
        event_type="order",
        actor="intruder",
        event_id="ev-ins-start",
        timestamp_utc="2026-12-25T11:59:59.000Z",
        payload={"injected": True},
    ).to_dict()
    p_ins_start = tmp_path / "ins_start.jsonl"
    _write_chain(p_ins_start, [extra_start, *base_rows])
    codes = {i.code for i in verify_audit_chain_file(p_ins_start).issues}
    assert {"SEQ_MISMATCH", "PREV_HASH_MISMATCH"} <= codes

    # Insertion in middle (even with a valid prev_hash pointing at event 1)
    extra_mid = create_audit_event(
        stream_id="outrigger-run-01",
        seq=2,
        fencing_epoch=2,
        event_type="progress",
        actor="intruder",
        event_id="ev-ins-mid",
        timestamp_utc="2026-12-25T12:00:30.000Z",
        prev_hash=base_rows[1]["event_hash"],
        payload={"injected": True},
    ).to_dict()
    p_ins_mid = tmp_path / "ins_mid.jsonl"
    _write_chain(p_ins_mid, [*base_rows[:2], extra_mid, *base_rows[2:]])
    codes = {i.code for i in verify_audit_chain_file(p_ins_mid).issues}
    assert {"SEQ_MISMATCH", "PREV_HASH_MISMATCH"} <= codes

    # Deletion at start
    p_del_start = tmp_path / "del_start.jsonl"
    _write_chain(p_del_start, base_rows[1:])
    codes = {i.code for i in verify_audit_chain_file(p_del_start).issues}
    assert {"SEQ_MISMATCH", "PREV_HASH_MISMATCH", "UNKNOWN_REF_EVENT_ID"} <= codes

    # Deletion in middle
    p_del_mid = tmp_path / "del_mid.jsonl"
    _write_chain(p_del_mid, [*base_rows[:2], *base_rows[3:]])
    codes = {i.code for i in verify_audit_chain_file(p_del_mid).issues}
    assert {"SEQ_MISMATCH", "PREV_HASH_MISMATCH"} <= codes

    # Tail truncation (caught by closure, head hash, count, and min epoch)
    p_trunc = tmp_path / "trunc.jsonl"
    _write_chain(p_trunc, base_rows[:2])
    trunc_res = verify_audit_chain_file(
        p_trunc,
        expected_head_hash=original_head,
        expected_count=len(base_rows),
        min_fencing_epoch=2,
        require_closure=True,
    )
    assert trunc_res.valid is False
    assert {
        "HEAD_HASH_MISMATCH",
        "EVENT_COUNT_MISMATCH",
        "STALE_FENCING_EPOCH",
        "MISSING_CLOSURE",
    } <= {i.code for i in trunc_res.issues}

    # Reordering (swap events 2 and 3)
    swapped = list(base_rows)
    swapped[2], swapped[3] = swapped[3], swapped[2]
    p_swap = tmp_path / "swap.jsonl"
    _write_chain(p_swap, swapped)
    codes = {i.code for i in verify_audit_chain_file(p_swap).issues}
    assert {"SEQ_MISMATCH", "PREV_HASH_MISMATCH"} <= codes


def test_stale_fencing_epoch_rejected_at_record_and_verify(tmp_path: pathlib.Path) -> None:
    chain_path = tmp_path / "relay.jsonl"
    rec_a = OutriggerEventRecorder(chain_path, stream_id="s-fence")
    rec_b = OutriggerEventRecorder(chain_path, stream_id="s-fence")

    rec_a.append(
        event_type="order",
        actor="coord-a",
        fencing_epoch=2,
        event_id="ev-0",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={"step": "init"},
    )
    # Failover raises epoch to 5 via rec_b.
    rec_b.append(
        event_type="ack",
        actor="coord-b",
        fencing_epoch=5,
        event_id="ev-1",
        timestamp_utc="2026-12-25T12:00:05Z",
        ref_event_id="ev-0",
        payload={"step": "takeover"},
    )
    # Stale zombie writer rec_a tries epoch 4 (< 5) and must fail closed.
    with pytest.raises(StaleFencingEpochError):
        rec_a.append(
            event_type="progress",
            actor="coord-a",
            fencing_epoch=4,
            event_id="ev-stale",
            timestamp_utc="2026-12-25T12:00:10Z",
            payload={"step": "zombie"},
        )

    # Even if an attacker injects a stale-epoch record with valid recomputed hashes, verify catches it.
    rows = [ev.to_dict() for ev in rec_b.read_events()]
    forged = dict(rows[-1])
    forged["seq"] = 2
    forged["event_id"] = "ev-2-stale"
    forged["event_type"] = "progress"
    forged["fencing_epoch"] = 3
    forged["ref_event_id"] = "ev-0"
    rows.append(forged)
    tampered = _rehash_chain(rows, renumber_seq=True)
    _write_chain(chain_path, tampered)

    res = verify_audit_chain_file(chain_path)
    assert res.valid is False
    assert any(i.code == "STALE_FENCING_EPOCH" and i.line_no == 3 for i in res.issues)

    # Recorder itself refuses to append onto the corrupted chain.
    with pytest.raises(AuditChainError, match="refusing to append"):
        rec_b.append(
            event_type="closure",
            actor="coord-b",
            fencing_epoch=6,
            payload={"done": True},
        )


def test_cross_stream_splicing_duplicate_id_ref_and_closure_guards(tmp_path: pathlib.Path) -> None:
    chain_a = tmp_path / "a.jsonl"
    chain_b = tmp_path / "b.jsonl"
    rows_a = _record_full_lifecycle(chain_a, stream_id="stream-a")
    rec_b = OutriggerEventRecorder(chain_b, stream_id="stream-b")
    ev_b = rec_b.append(
        event_type="order",
        actor="coord",
        fencing_epoch=1,
        event_id="ev-b-0",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={},
    ).to_dict()

    # Cross-stream splice
    spliced = _rehash_chain([*rows_a[:2], ev_b], renumber_seq=True)
    res_splice = verify_audit_chain_jsonl("".join(json.dumps(r) + "\n" for r in spliced))
    assert res_splice.valid is False
    assert "STREAM_ID_MISMATCH" in {i.code for i in res_splice.issues}

    # Post-closure append rejected by default, permitted when opted in.
    rec_a = OutriggerEventRecorder(chain_a, stream_id="stream-a")
    with pytest.raises(AuditChainError, match="after closure"):
        rec_a.append(
            event_type="progress",
            actor="relay-01",
            fencing_epoch=2,
            payload={"late": True},
        )
    rec_open = OutriggerEventRecorder(chain_a, stream_id="stream-a", allow_after_closure=True)
    rec_open.append(
        event_type="correction",
        actor="verifier-01",
        fencing_epoch=2,
        ref_event_id="ev-val-04",
        timestamp_utc="2026-12-25T12:05:00Z",
        payload={"post_closure": True},
    )
    assert verify_audit_chain_file(chain_a).valid is False
    assert "POST_CLOSURE_EVENT" in {i.code for i in verify_audit_chain_file(chain_a).issues}
    assert verify_audit_chain_file(chain_a, allow_after_closure=True).valid is True

    # Correction without ref_event_id and self-reference rejected.
    with pytest.raises(AuditChainError, match="ref_event_id"):
        create_audit_event(
            stream_id="s", seq=0, fencing_epoch=0, event_type="correction", actor="a", payload={}
        )
    with pytest.raises(AuditChainError, match="itself"):
        create_audit_event(
            stream_id="s",
            seq=0,
            fencing_epoch=0,
            event_type="ack",
            actor="a",
            event_id="ev-self",
            ref_event_id="ev-self",
            payload={},
        )

    # Duplicate event_id & unknown ref_event_id detected by verifier.
    dup = dict(rows_a[1])
    dup["event_id"] = rows_a[0]["event_id"]
    dup["ref_event_id"] = "ev-missing"
    dup_chain = _rehash_chain([rows_a[0], dup], renumber_seq=True)
    dup_res = verify_audit_chain_jsonl("".join(json.dumps(r) + "\n" for r in dup_chain))
    assert {"DUPLICATE_EVENT_ID", "UNKNOWN_REF_EVENT_ID"} <= {i.code for i in dup_res.issues}


def test_framing_json_schema_timestamp_and_symlink_guards(tmp_path: pathlib.Path) -> None:
    ev0 = create_audit_event(
        stream_id="s1",
        seq=0,
        fencing_epoch=1,
        event_type="order",
        actor="coord",
        event_id="ev-0",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={"ok": True},
    )
    line0 = ev0.to_json_line()

    assert "INVALID_UTF8" in {i.code for i in verify_audit_chain_jsonl(b"\xff\xfe").issues}
    assert "INVALID_FRAMING" in {i.code for i in verify_audit_chain_jsonl(line0 + "\r\n").issues}
    assert "BLANK_LINE" in {i.code for i in verify_audit_chain_jsonl(line0 + "\n\n" + line0 + "\n").issues}
    assert "INVALID_JSON" in {i.code for i in verify_audit_chain_jsonl("{bad json\n").issues}
    assert "INVALID_JSON" in {
        i.code for i in verify_audit_chain_jsonl(line0.replace("true", "NaN") + "\n").issues
    }
    assert "DUPLICATE_JSON_KEY" in {
        i.code
        for i in verify_audit_chain_jsonl(
            '{"actor":"a","actor":"b","seq":0}\n'
        ).issues
    }
    assert "INVALID_RECORD_TYPE" in {i.code for i in verify_audit_chain_jsonl("[1,2,3]\n").issues}

    # Unknown extra field and missing required field
    extra = ev0.to_dict()
    extra["shadow"] = "unhashed"
    assert "UNKNOWN_FIELD" in {i.code for i in verify_audit_chain_jsonl(json.dumps(extra) + "\n").issues}
    missing = {k: v for k, v in ev0.to_dict().items() if k != "actor"}
    assert "MISSING_FIELD" in {i.code for i in verify_audit_chain_jsonl(json.dumps(missing) + "\n").issues}

    # Naive timestamp, unsupported event_type, bool-as-int, uppercase hash
    bad_ts = ev0.to_dict()
    bad_ts["timestamp_utc"] = "2026-12-25T12:00:00"
    assert "INVALID_TIMESTAMP" in {i.code for i in verify_audit_chain_jsonl(json.dumps(bad_ts) + "\n").issues}

    bad_type = ev0.to_dict()
    bad_type["event_type"] = "delete_history"
    assert "INVALID_EVENT_TYPE" in {
        i.code for i in verify_audit_chain_jsonl(json.dumps(bad_type) + "\n").issues
    }

    bad_bool = ev0.to_dict()
    bad_bool["fencing_epoch"] = True
    assert "INVALID_FIELD" in {i.code for i in verify_audit_chain_jsonl(json.dumps(bad_bool) + "\n").issues}

    bad_hash = ev0.to_dict()
    bad_hash["event_hash"] = "A" * 64
    assert "INVALID_FIELD" in {i.code for i in verify_audit_chain_jsonl(json.dumps(bad_hash) + "\n").issues}

    # Missing trailing newline blocks append
    no_nl = tmp_path / "nonl.jsonl"
    no_nl.write_text(line0, encoding="utf-8")
    rec_nonl = OutriggerEventRecorder(no_nl, stream_id="s1")
    with pytest.raises(AuditChainError, match="trailing newline"):
        rec_nonl.append(event_type="ack", actor="relay-01", fencing_epoch=1, payload={})

    # Monotonic timestamp enforcement
    mono_chain = tmp_path / "mono.jsonl"
    rec_mono = OutriggerEventRecorder(mono_chain, stream_id="s1", enforce_monotonic_timestamps=True)
    rec_mono.append(
        event_type="order",
        actor="coord",
        fencing_epoch=1,
        timestamp_utc="2026-12-25T12:01:00Z",
        payload={},
    )
    with pytest.raises(AuditChainError, match="precedes prior"):
        rec_mono.append(
            event_type="ack",
            actor="relay-01",
            fencing_epoch=1,
            timestamp_utc="2026-12-25T12:00:59Z",
            payload={},
        )

    # Symlink target rejected when O_NOFOLLOW is available.
    if hasattr(os, "O_NOFOLLOW"):
        real = tmp_path / "real.jsonl"
        real.write_text("", encoding="utf-8")
        sym = tmp_path / "link.jsonl"
        sym.symlink_to(real)
        with pytest.raises(OSError):
            OutriggerEventRecorder(sym, stream_id="s1").append(
                event_type="order", actor="coord", fencing_epoch=0, payload={}
            )


def test_secret_and_opsec_rejection_without_echoing_values(tmp_path: pathlib.Path) -> None:
    # Assemble secret samples dynamically so this test file remains secret-hygiene clean.
    secret_samples = {
        "gh_pat": "github_" + "pat_" + "Z" * 24,
        "gh_classic": "gh" + "p_" + "A" * 28,
        "anthropic": "sk-" + "ant-" + "api03-" + "Q" * 24,
        "aws_temp": "AS" + "IA" + "B" * 16,
        "aws_perm": "AK" + "IA" + "C" * 16,
        "hf_tok": "h" + "f_" + "D" * 24,
        "npm_tok": "np" + "m_" + "E" * 24,
        "pypi_tok": "py" + "pi-" + "F" * 24,
        "bearer": "Bear" + "er " + "T" * 24,
        "basic_hdr": "Authori" + "zation: Ba" + "sic " + "dXNlcjpwYXNz",
        "jwt": "ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
        "url_cred": "https://" + "svcuser:" + "supersecret99" + "@example.invalid/repo",
        "slack_hook": "https://hooks." + "slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXX",
        "discord_hook": "https://discord." + "com/api/webhooks/" + "123456789/ABCDEFGHIJKLMNO",
        "inline_pw": "pass" + "word=" + "hunter22secret",
        "email": "operator" + "@" + "example.org",
        "priv_ip": "192." + "168." + "10." + "25",
        "home_path": "/" + "home/" + "someuser/repo",
        "mac": "AA:" + "BB:CC:" + "DD:EE:FF",
        "pgp": "-----BEGIN " + "PGP PRIVATE KEY " + "BLOCK-----",
    }

    for name, sample in secret_samples.items():
        with pytest.raises(OpsecViolationError) as exc_info:
            assert_audit_payload_clean({"note": sample}, label=name)
        assert sample not in str(exc_info.value), f"secret value leaked in error for {name}"

    for bad_key in ("api_key", "password", "client_secret", "github_token", "authorization", "cookie", "device_serial"):
        with pytest.raises(OpsecViolationError, match="forbidden_key"):
            create_audit_event(
                stream_id="s1",
                seq=0,
                fencing_epoch=0,
                event_type="order",
                actor="coord",
                payload={bad_key: "redacted-placeholder"},
            )

    # Verify a secret written directly to disk is flagged without echoing its value.
    leaked_secret = "gh" + "o_" + "R" * 28
    raw_ev = create_audit_event(
        stream_id="s1",
        seq=0,
        fencing_epoch=0,
        event_type="order",
        actor="coord",
        event_id="ev-leak",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={"note": leaked_secret},
        check_opsec=False,
    )
    leaked_file = tmp_path / "leaked.jsonl"
    leaked_file.write_text(raw_ev.to_json_line() + "\n", encoding="utf-8")

    res = verify_audit_chain_file(leaked_file)
    assert res.valid is False
    assert {i.code for i in res.issues} == {"SECRET_OR_OPSEC_VIOLATION"}
    assert leaked_secret not in json.dumps(res.to_dict())

    # Benign metadata must never false-positive.
    assert_audit_payload_clean(
        {
            "tree_sha256": "0123456789abcdef" * 4,
            "commit_sha": "abcdef0123" * 4,
            "pr_url": "https://github.com/example-org/example-repo/pull/7",
            "token_count": 512,
            "note": "Basic verification passed cleanly.",
        }
    )


def test_cli_audit_record_and_verify_end_to_end(
    capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    chain_path = tmp_path / "cli_relay.jsonl"
    payload_file = tmp_path / "val.json"
    payload_file.write_text(json.dumps({"verdict": "PASS", "checks": 12}), encoding="utf-8")

    assert (
        main(
            [
                "audit-record",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--event-type",
                "order",
                "--actor",
                "coordinator",
                "--fencing-epoch",
                "1",
                "--event-id",
                "ev-cli-0",
                "--timestamp",
                "2026-12-25T12:00:00Z",
                "--payload",
                '{"task":"verify"}',
                "--json",
            ]
        )
        == 0
    )
    ev0 = json.loads(capsys.readouterr().out)

    assert (
        main(
            [
                "audit-record",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--event-type",
                "validation_receipt",
                "--actor",
                "verifier-01",
                "--fencing-epoch",
                "2",
                "--event-id",
                "ev-cli-1",
                "--ref-event-id",
                "ev-cli-0",
                "--payload-file",
                str(payload_file),
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Stale epoch fails closed (exit 2)
    assert (
        main(
            [
                "audit-record",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--event-type",
                "progress",
                "--actor",
                "relay-01",
                "--fencing-epoch",
                "1",
            ]
        )
        == 2
    )
    assert "older than active chain epoch" in capsys.readouterr().err

    # Secret payload rejected (exit 2) without echoing secret
    secret_val = "xox" + "b-" + "1234567890-abcdefghij"
    assert (
        main(
            [
                "audit-record",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--event-type",
                "progress",
                "--actor",
                "relay-01",
                "--fencing-epoch",
                "2",
                "--payload",
                json.dumps({"note": secret_val}),
            ]
        )
        == 2
    )
    err_text = capsys.readouterr().err
    assert "OPSEC" in err_text
    assert secret_val not in err_text

    # Duplicate key inside --payload rejected (exit 2)
    assert (
        main(
            [
                "audit-record",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--event-type",
                "progress",
                "--actor",
                "relay-01",
                "--fencing-epoch",
                "2",
                "--payload",
                '{"a":1,"a":2}',
            ]
        )
        == 2
    )
    assert "duplicate JSON key" in capsys.readouterr().err

    # Verify passes without --require-closure, fails with --require-closure (exit 1).
    assert main(["audit-verify", str(chain_path), "--stream-id", "cli-stream-01", "--min-epoch", "2"]) == 0
    assert "AUDIT-CHAIN: VALID" in capsys.readouterr().out

    assert (
        main(
            [
                "audit-verify",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--require-closure",
                "--json",
            ]
        )
        == 1
    )
    ver_json = json.loads(capsys.readouterr().out)
    assert ver_json["valid"] is False
    assert ver_json["issues"][0]["code"] == "MISSING_CLOSURE"

    # Append closure and verify pinned head hash + count + closure.
    assert (
        main(
            [
                "audit-record",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--event-type",
                "closure",
                "--actor",
                "coordinator",
                "--fencing-epoch",
                "2",
                "--ref-event-id",
                ev0["event_id"],
                "--json",
            ]
        )
        == 0
    )
    ev2 = json.loads(capsys.readouterr().out)
    assert (
        main(
            [
                "audit-verify",
                str(chain_path),
                "--stream-id",
                "cli-stream-01",
                "--expected-head-hash",
                ev2["event_hash"],
                "--expected-count",
                "3",
                "--min-epoch",
                "2",
                "--require-closure",
            ]
        )
        == 0
    )
    assert "closed=True" in capsys.readouterr().out


def test_python_optimize_flag_safe(tmp_path: pathlib.Path) -> None:
    """All runtime guards must remain active under ``python3 -O`` (__debug__ == False)."""
    script = """
import json, pathlib, sys
from bd_flight_recorder import (
    OpsecViolationError,
    OutriggerEventRecorder,
    StaleFencingEpochError,
    verify_audit_chain_file,
)
if __debug__:
    raise SystemExit("expected __debug__ to be False under -O")
p = pathlib.Path(sys.argv[1])
rec = OutriggerEventRecorder(p, stream_id="opt-stream")
e0 = rec.append(event_type="order", actor="coord", fencing_epoch=2, event_id="ev-0", payload={"ok": True})
try:
    rec.append(event_type="ack", actor="relay", fencing_epoch=1, payload={})
except StaleFencingEpochError:
    pass
else:
    raise SystemExit("stale epoch was not rejected under -O")
tok = "sk-" + "ant-" + "X" * 24
try:
    rec.append(event_type="ack", actor="relay", fencing_epoch=2, payload={"note": tok})
except OpsecViolationError:
    pass
else:
    raise SystemExit("secret was not rejected under -O")
doc = e0.to_dict()
doc["payload"]["ok"] = False
p.write_text(json.dumps(doc) + "\\n", encoding="utf-8")
res = verify_audit_chain_file(p)
if res.valid or "EVENT_HASH_MISMATCH" not in {i.code for i in res.issues}:
    raise SystemExit(f"tamper was not detected under -O: {res}")
print("OPT-SAFE-OK")
"""
    env = {**os.environ, "PYTHONPATH": str(ROOT_DIR / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run(
        [sys.executable, "-O", "-c", script, str(tmp_path / "opt.jsonl")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "OPT-SAFE-OK" in proc.stdout


def test_secret_echo_redaction_keys_malformed_and_event_id(
    capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    """Fail-closed OPSEC: secrets in keys, duplicate keys, extra fields, or IDs are never echoed."""
    from bd_flight_recorder import format_verification_terminal, scan_audit_payload_for_secrets

    tok = "gh" + "p_" + "S" * 28
    opaque_key = "custom_" + "opaque_" + "K" * 16

    # 1. Secret token used as JSON payload key (API + CLI + verifier).
    with pytest.raises(OpsecViolationError) as exc_key:
        assert_audit_payload_clean({tok: "x"}, label="payload")
    assert tok not in str(exc_key.value)

    with pytest.raises(OpsecViolationError) as exc_opaque:
        assert_audit_payload_clean({opaque_key: {"note": tok}}, label="payload")
    assert opaque_key not in str(exc_opaque.value)
    assert tok not in str(exc_opaque.value)

    # 2. CLI audit-record with secret JSON key (never creates 0-byte orphan file).
    orphan_path = tmp_path / "orphan.jsonl"
    assert (
        main(
            [
                "audit-record",
                str(orphan_path),
                "--stream-id",
                "redact-s1",
                "--event-type",
                "order",
                "--actor",
                "coord",
                "--fencing-epoch",
                "1",
                "--payload",
                json.dumps({tok: "x"}),
            ]
        )
        == 2
    )
    err = capsys.readouterr().err
    assert tok not in err
    assert not orphan_path.exists()

    # 3. Duplicate secret key in CLI --payload and verifier.
    dup_line = f'{{"{tok}":1,"{tok}":2}}\n'
    assert (
        main(
            [
                "audit-record",
                str(orphan_path),
                "--stream-id",
                "redact-s1",
                "--event-type",
                "order",
                "--actor",
                "coord",
                "--fencing-epoch",
                "1",
                "--payload",
                dup_line.strip(),
            ]
        )
        == 2
    )
    err = capsys.readouterr().err
    assert "duplicate JSON key" in err
    assert tok not in err
    assert not orphan_path.exists()

    dup_res = verify_audit_chain_jsonl(dup_line)
    assert dup_res.valid is False
    assert {i.code for i in dup_res.issues} == {"DUPLICATE_JSON_KEY"}
    assert tok not in json.dumps(dup_res.to_dict())
    assert tok not in format_verification_terminal(dup_res)

    # 4. Unexpected extra top-level secret field in verifier and compute_event_hash().
    ev0 = create_audit_event(
        stream_id="redact-s1",
        seq=0,
        fencing_epoch=1,
        event_type="order",
        actor="coord",
        event_id="ev-0",
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={},
    )
    extra_doc = ev0.to_dict()
    extra_doc[tok] = "shadow"
    extra_res = verify_audit_chain_jsonl(json.dumps(extra_doc) + "\n")
    assert extra_res.valid is False
    assert {i.code for i in extra_res.issues} == {"UNKNOWN_FIELD"}
    assert tok not in json.dumps(extra_res.to_dict())
    assert tok not in format_verification_terminal(extra_res)

    unsigned_extra = ev0.unsigned_dict()
    unsigned_extra[tok] = "shadow"
    with pytest.raises(AuditChainError) as exc_hash:
        compute_event_hash(unsigned_extra)
    assert tok not in str(exc_hash.value)

    # 5. Secret in event_id, stream_id, closure_event_id, timestamp_utc, schema, and event_type.
    secret_ev = create_audit_event(
        stream_id=tok,
        seq=0,
        fencing_epoch=1,
        event_type="closure",
        actor="coord",
        event_id=tok,
        timestamp_utc="2026-12-25T12:00:00Z",
        payload={tok: "x"},
        check_opsec=False,
    )
    secret_res = verify_audit_chain_jsonl(secret_ev.to_json_line() + "\n")
    assert secret_res.valid is False
    assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in secret_res.issues}
    assert tok not in json.dumps(secret_res.to_dict())
    assert tok not in format_verification_terminal(secret_res)

    bad_ts_doc = ev0.to_dict()
    bad_ts_doc["timestamp_utc"] = tok
    bad_ts_doc["event_id"] = tok
    bad_ts_res = verify_audit_chain_jsonl(json.dumps(bad_ts_doc) + "\n")
    assert bad_ts_res.valid is False
    assert tok not in json.dumps(bad_ts_res.to_dict())

    bad_meta_doc = ev0.to_dict()
    bad_meta_doc["schema"] = tok
    bad_meta_doc["event_type"] = tok
    bad_meta_doc["event_id"] = tok
    bad_meta_res = verify_audit_chain_jsonl(json.dumps(bad_meta_doc) + "\n")
    assert bad_meta_res.valid is False
    assert tok not in json.dumps(bad_meta_res.to_dict())

    # 6. Secret key paired with non-finite float or non-string sibling key never leaks.
    with pytest.raises(AuditChainError) as exc_nan:
        create_audit_event(
            stream_id="redact-s1",
            seq=0,
            fencing_epoch=1,
            event_type="order",
            actor="coord",
            payload={tok: {"bad": float("nan")}},
        )
    assert tok not in str(exc_nan.value)

    # 7. audit_chain.py itself must not self-match scan_audit_payload_for_secrets().
    audit_src = (ROOT_DIR / "src" / "bd_flight_recorder" / "audit_chain.py").read_text(
        encoding="utf-8"
    )
    assert scan_audit_payload_for_secrets(audit_src, label="audit_chain.py") == []

    # 8. Extended forbidden key & token pattern coverage (no false positives on benign metadata).
    extra_secret_values = {
        "stripe_live": "sk_" + "live_" + "M" * 24,
        "google_oauth": "ya" + "29." + "N" * 28,
        "inline_token": "tok" + "en=" + "secretvalue123",
    }
    for name, val in extra_secret_values.items():
        with pytest.raises(OpsecViolationError) as exc_extra:
            assert_audit_payload_clean({"note": val}, label=name)
        assert val not in str(exc_extra.value)

    for bad_key in ("accessToken", "clientSecret", "privateKey", "aws_secret_access_key"):
        with pytest.raises(OpsecViolationError, match="forbidden_key"):
            assert_audit_payload_clean({bad_key: "placeholder"})

    assert_audit_payload_clean({"token_count": 100, "auth_mode": "none", "note": "token: ok"})


def test_recorder_prevents_oversize_max_events_and_clock_regression(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Recorder must fail closed before writing if line size, event cap, or timestamp regresses."""
    import bd_flight_recorder.audit_chain as ac

    # 1. Oversized first event fails closed and leaves no 0-byte orphan file.
    fresh_path = tmp_path / "oversize_fresh.jsonl"
    fresh_rec = OutriggerEventRecorder(fresh_path, stream_id="size-s1")
    with pytest.raises(AuditChainError, match="maximum line size"):
        fresh_rec.append(
            event_type="order",
            actor="coord",
            fencing_epoch=1,
            payload={"blob": "a" * (ac.MAX_LINE_BYTES + 16)},
        )
    assert not fresh_path.exists()

    # 2. Oversized subsequent event fails closed without corrupting existing valid chain.
    chain_path = tmp_path / "size_chain.jsonl"
    rec = OutriggerEventRecorder(chain_path, stream_id="size-s1")
    rec.append(event_type="order", actor="coord", fencing_epoch=1, payload={"ok": True})
    before = chain_path.read_bytes()
    with pytest.raises(AuditChainError, match="maximum line size"):
        rec.append(
            event_type="progress",
            actor="relay-01",
            fencing_epoch=1,
            payload={"blob": "b" * ac.MAX_LINE_BYTES},
        )
    assert chain_path.read_bytes() == before
    assert rec.verify().valid is True

    # 3. MAX_CHAIN_EVENTS cap enforced before appending.
    monkeypatch.setattr(ac, "MAX_CHAIN_EVENTS", 1)
    with pytest.raises(AuditChainError, match="maximum allowed events"):
        rec.append(event_type="ack", actor="relay-01", fencing_epoch=1, payload={})
    assert chain_path.read_bytes() == before
    monkeypatch.undo()
    assert rec.verify().valid is True

    # 4. Monotonic timestamp guard applies even when timestamp_utc=None (NTP step-back).
    mono_path = tmp_path / "mono_auto.jsonl"
    mono_rec = OutriggerEventRecorder(
        mono_path, stream_id="mono-s1", enforce_monotonic_timestamps=True
    )
    mono_rec.append(
        event_type="order",
        actor="coord",
        fencing_epoch=1,
        timestamp_utc="2099-01-01T00:00:00.000Z",
        payload={},
    )
    mono_before = mono_path.read_bytes()
    with pytest.raises(AuditChainError, match="precedes prior"):
        mono_rec.append(event_type="ack", actor="relay-01", fencing_epoch=1, payload={})
    assert mono_path.read_bytes() == mono_before
    assert mono_rec.verify().valid is True

    # 5. Refused first event due to secret leaves no 0-byte orphan file.
    secret_path = tmp_path / "secret_first.jsonl"
    tok = "sk-" + "ant-" + "api03-" + "W" * 24
    with pytest.raises(OpsecViolationError):
        OutriggerEventRecorder(secret_path, stream_id="sec-s1").append(
            event_type="order", actor="coord", fencing_epoch=1, payload={"note": tok}
        )
    assert not secret_path.exists()

    # 6. Refused first event with dangling ref_event_id leaves no 0-byte orphan file or parent dir.
    dangling_dir = tmp_path / "dangling_parent"
    dangling_path = dangling_dir / "ref_first.jsonl"
    with pytest.raises(AuditChainError, match="does not reference an earlier event"):
        OutriggerEventRecorder(dangling_path, stream_id="ref-s1").append(
            event_type="ack",
            actor="relay-01",
            fencing_epoch=1,
            ref_event_id="ev-missing",
            payload={},
        )
    assert not dangling_path.exists()
    assert not dangling_dir.exists()

    # 7. Early INVALID_UTF8 and CHAIN_TOO_LARGE exits redact secret expected_stream_id.
    secret_stream = "gh" + "p_" + "R" * 28
    utf8_res = verify_audit_chain_jsonl(b"\xff\xfe", expected_stream_id=secret_stream)
    assert utf8_res.valid is False
    assert {i.code for i in utf8_res.issues} == {"INVALID_UTF8"}
    assert utf8_res.stream_id is not None and utf8_res.stream_id.startswith("<redacted:")
    assert secret_stream not in json.dumps(utf8_res.to_dict())

    monkeypatch.setattr(ac, "MAX_CHAIN_EVENTS", 1)
    too_large_res = verify_audit_chain_jsonl("{}\n{}\n", expected_stream_id=secret_stream)
    monkeypatch.undo()
    assert too_large_res.valid is False
    assert {i.code for i in too_large_res.issues} == {"CHAIN_TOO_LARGE"}
    assert too_large_res.stream_id is not None and too_large_res.stream_id.startswith("<redacted:")
    assert secret_stream not in json.dumps(too_large_res.to_dict())


def test_comprehensive_secret_shapes_rejected_on_append_and_verify(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Every common secret shape is rejected on append() and verify() without echoing."""
    import base64
    import urllib.parse

    import bd_flight_recorder.audit_chain as ac

    def _b64(raw: str) -> str:
        return base64.b64encode(raw.encode("utf-8")).decode("ascii")

    def _b64url(raw: str) -> str:
        return base64.urlsafe_b64encode(raw.encode("utf-8")).rstrip(b"=").decode("ascii")

    # Assemble every sample dynamically so no raw secret literal exists in this file.
    samples: dict[str, str] = {
        # GitHub tokens (full + shorter synthetic)
        "ghp_full": "gh" + "p_" + "A" * 24,
        "ghp_short": "gh" + "p_" + "fake1234",
        "gho": "gh" + "o_" + "B" * 20,
        "ghu": "gh" + "u_" + "C" * 20,
        "ghs": "gh" + "s_" + "D" * 20,
        "ghr": "gh" + "r_" + "E" * 20,
        "github_pat": "github_" + "pat_" + "Z" * 16,
        # OpenAI / Anthropic / Slack / Stripe / Google / AWS / HF / PyPI / npm / JWT
        "openai_legacy": "sk-" + "L" * 24,
        "openai_proj": "sk-" + "proj-" + "M1234567890",
        "openai_short": "sk-" + "FakeKey12345",
        "anthropic": "sk-" + "ant-" + "api03-" + "Q" * 12,
        "slack_bot": "xox" + "b-" + "12345678-abcdefgh",
        "slack_app": "xap" + "p-" + "1-A123456789-XYZ",
        "stripe_live": "sk_" + "live_" + "S" * 16,
        "stripe_test": "rk_" + "test_" + "T" * 16,
        "stripe_whsec": "whs" + "ec_" + "W" * 16,
        "google_api": "AI" + "za" + "G" * 16,
        "google_oauth": "ya" + "29." + "Y" * 16,
        "google_client_secret": "GOC" + "SPX-" + "G" * 16,
        "aws_akia": "AK" + "IA" + "1" * 16,
        "aws_asia": "AS" + "IA" + "2" * 16,
        "aws_secret_kv": "aws_secret_" + "access_key=" + "wJalrXUtnFEMI/K7MDENG",
        "hf": "h" + "f_" + "H" * 14,
        "pypi": "py" + "pi-" + "P" * 16,
        "npm": "np" + "m_" + "N" * 16,
        "jwt_signed": "ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0.sig123456",
        "jwt_unsigned": "ey" + "JhbGciOiJub25lIn0.ey" + "JzdWIiOiJhZG1pbiJ9.",
        # PEM private key headers
        "pem_bare": "-----BEGIN " + "PR" + "IVATE KEY-----",
        "pem_rsa": "-----BEGIN RSA " + "PR" + "IVATE KEY-----\nMIIE",
        "pem_openssh": "-----BEGIN OPENSSH " + "PR" + "IVATE KEY-----",
        "pem_pkcs8": "-----BEGIN PKCS8 " + "PR" + "IVATE KEY-----",
        "pem_encrypted": "-----BEGIN ENCRYPTED " + "PR" + "IVATE KEY-----",
        "pem_pgp": "-----BEGIN PGP " + "PR" + "IVATE KEY BLOCK-----",
        # Authorization / Cookie / Set-Cookie headers (incl. multiline & URL-encoded)
        "auth_bearer_hdr": "Authori" + "zation: Bear" + "er abc123",
        "auth_bearer_multiline": "Authori" + "zation:\n  Bear" + "er tok987654",
        "auth_bearer_urlenc": urllib.parse.quote("Authori" + "zation: Bear" + "er tok987654"),
        "bearer_standalone_short": "Bear" + "er tok123",
        "auth_basic_hdr": "Authori" + "zation: Ba" + "sic " + _b64("user:pass"),
        "cookie_hdr": "Coo" + "kie: sid=" + "abc123def",
        "set_cookie_hdr": "Set-" + "Cookie: session=" + "xyz789; HttpOnly",
        "set_cookie_multiline": "Set-" + "Cookie:\n  sid=" + "xyz789",
        "set_cookie_urlenc": urllib.parse.quote("Set-" + "Cookie: sid=" + "xyz789"),
        # Inline assignments (=, :, quotes, prefixed, JSON-in-string, query string, nested, URL-encoded)
        "inline_password": "pass" + "word=" + "hunter22",
        "inline_passwd": "pass" + "wd:" + "secret99",
        "inline_secret": "sec" + "ret=" + "myval123",
        "inline_token": "tok" + "en=" + "abc98765",
        "inline_api_key": "api_" + "key=" + "k1234567",
        "inline_apikey": "api" + "key:" + "k9876543",
        "inline_access_token": "access_" + "token=" + "at123456",
        "inline_refresh_token": "refresh_" + "token=" + "rt123456",
        "inline_private_key": "private_" + "key=" + "pk123456",
        "inline_client_secret": "client_" + "secret=" + "cs123456",
        "inline_quoted_json": '{"pass' + 'word": "my secret pass"}',
        "inline_prefixed_env": "MY_APP_PASS" + "WORD=" + "hunter22",
        "inline_shadowed_msg": "msg=pass" + "word=" + "hunter22",
        "inline_query_url": "https://example.invalid/cb?foo=1&pass" + "word=" + "hunter22",
        "inline_urlenc": urllib.parse.quote("pass" + "word=" + "hunter22"),
        "inline_double_urlenc": urllib.parse.quote(urllib.parse.quote("pass" + "word=" + "hunter22")),
        "inline_escaped_nl": "note\\nSet-" + "Cookie: sid=abc123",
        # Private RFC1918 IPs and user home paths (raw, forward-slash, URL-encoded, escaped)
        "ip_10": "10." + "20.30.40",
        "ip_172_16": "172." + "16.5.9",
        "ip_172_31": "172." + "31.255.1",
        "ip_192": "192." + "168.1.42",
        "ip_urlenc": "192%2E" + "168%2E1%2E42",
        "home_linux": "/" + "home/alice/project",
        "home_macos": "/" + "Users/bob/work",
        "home_win_bs": "C:\\" + "Users\\carol\\file.txt",
        "home_win_fwd": "C:/" + "Users/carol/file.txt",
        "home_urlenc": urllib.parse.quote("/" + "home/alice/.ssh/id_rsa"),
        "home_json_esc": "\\/" + "home\\/alice\\/key",
        # Base64-encoded secrets (standard, URL-safe unpadded, embedded after '=', wrapped, double, b64+urlenc)
        "b64_github": _b64("gh" + "p_" + "A" * 20),
        "b64_inline_pw": _b64("pass" + "word=" + "hunter22"),
        "b64_pem": _b64("-----BEGIN RSA " + "PR" + "IVATE KEY-----"),
        "b64_ip": _b64("192." + "168.1.42"),
        "b64_10_ip": _b64("10." + "0.0.1"),
        "b64_home": _b64("/" + "home/alice/secret"),
        "b64_embedded_eq": "blob=" + _b64("gh" + "o_" + "B" * 20),
        "b64_embedded_prefix": "tag_" + _b64("gh" + "u_" + "C" * 20),
        "b64_url_unpadded": _b64url("pass" + "word=" + "hunter22?x=1"),
        "b64_wrapped": "\n".join(
            [_b64("gh" + "s_" + "D" * 20)[i : i + 12] for i in range(0, len(_b64("gh" + "s_" + "D" * 20)), 12)]
        ),
        "b64_double": _b64(_b64("gh" + "r_" + "E" * 20)),
        "b64_of_urlenc": _b64(urllib.parse.quote("pass" + "word=" + "hunter22")),
        "urlenc_of_b64": urllib.parse.quote(_b64("pass" + "word=" + "hunter22")),
    }

    for name, secret in samples.items():
        # 1. Nested across summary/details/metadata fields on recorder.append()
        p_rec = tmp_path / f"rec_{name}.jsonl"
        rec = OutriggerEventRecorder(p_rec, stream_id="sec-matrix")
        with pytest.raises(OpsecViolationError) as exc_info:
            rec.append(
                event_type="order",
                actor="coord",
                fencing_epoch=1,
                payload={"summary": "ok", "details": {"metadata": {"items": [secret]}}},
            )
        assert secret not in str(exc_info.value), f"append leaked secret for {name}"
        assert not p_rec.exists(), f"orphan file created for {name}"

        # 2. Written directly to JSONL with valid hash chain: verify() MUST reject (never VALID)
        ev = create_audit_event(
            stream_id="sec-matrix",
            seq=0,
            fencing_epoch=1,
            event_type="order",
            actor="coord",
            event_id=f"ev-{name}",
            timestamp_utc="2026-12-25T12:00:00Z",
            payload={"summary": "ok", "details": {"metadata": {"note": secret}}},
            check_opsec=False,
        )
        res = verify_audit_chain_jsonl(ev.to_json_line() + "\n")
        assert res.valid is False, f"secret shape {name} verified as VALID"
        assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in res.issues}, name
        assert secret not in json.dumps(res.to_dict()), f"verify leaked secret for {name}"

    # 3. Secrets in envelope fields (event_id, stream_id, actor)
    env_tok = "gh" + "p_" + "Z" * 16
    for field_name in ("event_id", "stream_id", "actor"):
        kwargs: dict[str, Any] = {
            "stream_id": "env-s1",
            "seq": 0,
            "fencing_epoch": 1,
            "event_type": "order",
            "actor": "coord",
            "event_id": "ev-0",
            "timestamp_utc": "2026-12-25T12:00:00Z",
            "payload": {},
        }
        kwargs[field_name] = env_tok
        ev = create_audit_event(**kwargs, check_opsec=False)
        res = verify_audit_chain_jsonl(ev.to_json_line() + "\n")
        assert res.valid is False, f"secret in {field_name} verified as VALID"
        assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in res.issues}
        assert env_tok not in json.dumps(res.to_dict())

    # 4. Forbidden key names across case/separator styles + URL-encoded keys + key/value descriptor pairs
    forbidden_keys = [
        "apiKey",
        "APIKey",
        "api-key",
        "x-api-key",
        "clientSecret",
        "client-secret",
        "db.password",
        "set-cookie",
        "aws_secret_access_key",
        "aws_access_key_id",
        "aws_session_token",
        "refreshToken",
        "privateKeyPem",
        "myAppPassword",
        "api%5Fkey",
    ]
    for fkey in forbidden_keys:
        with pytest.raises(OpsecViolationError) as exc_fk:
            assert_audit_payload_clean({"metadata": {fkey: "placeholder"}})
        assert fkey not in str(exc_fk.value)

    pair_cases = [
        {"name": "pass" + "word", "value": "hunter22"},
        {"header": "Authori" + "zation", "value": "Bear" + "er abc123"},
        {"header_name": "Set-" + "Cookie", "header_value": "sid=xyz789"},
        {"key": "x-api-key", "val": "k1234567"},
        {"env": "AWS_SECRET_" + "ACCESS_KEY", "value": "wJalrXUtnFEMI"},
    ]
    for pair in pair_cases:
        with pytest.raises(OpsecViolationError):
            assert_audit_payload_clean({"details": pair})
        ev_pair = create_audit_event(
            stream_id="pair-s1",
            seq=0,
            fencing_epoch=1,
            event_type="order",
            actor="coord",
            event_id="ev-pair",
            timestamp_utc="2026-12-25T12:00:00Z",
            payload={"details": pair},
            check_opsec=False,
        )
        res_pair = verify_audit_chain_jsonl(ev_pair.to_json_line() + "\n")
        assert res_pair.valid is False
        assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in res_pair.issues}

    # 5. Nested bytes and sets inside direct scan_audit_payload_for_secrets() calls
    from bd_flight_recorder import scan_audit_payload_for_secrets

    assert scan_audit_payload_for_secrets({"raw": (env_tok).encode("utf-8")})
    assert scan_audit_payload_for_secrets({"items": {env_tok}})

    # 6. Bounded Base64 scanning fails closed on excess candidates, single length, or total decoded bytes
    benign_b64 = _b64("benign-payload-item-123")
    monkeypatch.setattr(ac, "_MAX_BASE64_CANDIDATES", 3)
    with pytest.raises(OpsecViolationError, match="base64_scan_limit_exceeded"):
        assert_audit_payload_clean({"items": [f"{benign_b64}" if i == 0 else _b64(f"benign-item-{i:04d}") for i in range(4)]})
    monkeypatch.undo()

    monkeypatch.setattr(ac, "_MAX_BASE64_SINGLE_LEN", 32)
    with pytest.raises(OpsecViolationError, match="base64_scan_limit_exceeded"):
        assert_audit_payload_clean({"blob": _b64("benign-longer-than-thirty-two-bytes-12345")})
    monkeypatch.undo()

    monkeypatch.setattr(ac, "_MAX_BASE64_TOTAL_DECODED_BYTES", 16)
    with pytest.raises(OpsecViolationError, match="base64_scan_limit_exceeded"):
        assert_audit_payload_clean({"blob": _b64("benign-twenty-four-bytes")})
    monkeypatch.undo()

    # 7. Benign metadata, hashes, URLs, and sentinel values must remain clean
    assert_audit_payload_clean(
        {
            "summary": "Basic verification passed cleanly.",
            "tree_sha256": "0123456789abcdef" * 4,
            "commit_sha": "abcdef0123" * 4,
            "pr_url": "https://github.com/example-org/example-repo/pull/42",
            "token_count": 512,
            "auth_mode": "none",
            "details": {
                "note": "token: ok",
                "name": "token_count",
                "value": "512",
                "flag": "password_policy: strict",
                "empty_pw": 'password=""',
                "hf_model": "hf_model_v1",
                "task_ref": "task-1234567890abcdef",
            },
        }
    )


def test_r4_regressions_ansi_keys_redos_identifiers_and_redaction(
    capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    """Regression coverage for ANSI stripping, extended forbidden keys, linear scanning,
    strict identifier anchors, exception suppression, CLI argparse redaction, and edge shapes.
    """
    import base64
    import time

    def _b64(raw: str) -> str:
        return base64.b64encode(raw.encode("utf-8")).decode("ascii")

    def _b64url(raw: str) -> str:
        return base64.urlsafe_b64encode(raw.encode("utf-8")).rstrip(b"=").decode("ascii")

    # 1. ANSI escape sequences (CSI, OSC, 8-bit, escaped \u001b/\x1b, URL-encoded) cannot hide secrets.
    gh_tok = "gh" + "p_" + "M" * 24
    aws_tok = "AK" + "IA" + "9" * 16
    ansi_samples = {
        "ansi_csi_ghp": f"\x1b[32m{gh_tok}\x1b[0m",
        "ansi_csi_aws": f"\x1b[1;31m{aws_tok}\x1b[0m",
        "ansi_split_tok": f"gh\x1b[32mp_{'M' * 24}\x1b[0m",
        "ansi_osc_ghp": f"\x1b]0;build\x07{gh_tok}\x1b]0;\x07",
        "ansi_osc_st_aws": f"\x1b]8;;https://example.invalid\x1b\\{aws_tok}\x1b]8;;\x1b\\",
        "ansi_8bit_csi": f"\x9b32m{gh_tok}\x9b0m",
        "ansi_nf_sgr0_aws": f"\x1b(B{aws_tok}",
        "ansi_nf_split_ghp": f"gh\x1b(Bp_{'M' * 24}",
        "ansi_nf_g1_aws": f"\x1b)0{aws_tok}",
        "ansi_json_esc": f"\\u001b[32m{gh_tok}\\u001b[0m",
        "ansi_lit_hex_esc": f"\\x1b[32m{aws_tok}\\x1b[0m",
        "ansi_lit_octal_esc": f"\\033[32m{aws_tok}\\033[0m",
        "ansi_lit_e_esc": f"\\e[32m{aws_tok}\\e[0m",
        "ansi_lit_octal_nf": f"\\033(B{aws_tok}",
        "ansi_lit_e_nf": f"\\e(B{aws_tok}",
        "ansi_urlenc": f"%1b%5b32m{gh_tok}%1b%5b0m",
        "ansi_double_urlenc": f"%251b%255b32m{aws_tok}%251b%255b0m",
    }
    for name, sample in ansi_samples.items():
        p = tmp_path / f"ansi_{name}.jsonl"
        rec = OutriggerEventRecorder(p, stream_id="ansi-s1")
        with pytest.raises(OpsecViolationError) as exc_info:
            rec.append(event_type="order", actor="coord", fencing_epoch=1, payload={"log": sample})
        assert gh_tok not in str(exc_info.value)
        assert aws_tok not in str(exc_info.value)
        assert not p.exists()

        ev = create_audit_event(
            stream_id="ansi-s1",
            seq=0,
            fencing_epoch=1,
            event_type="order",
            actor="coord",
            event_id=f"ev-{name}",
            timestamp_utc="2026-12-25T12:00:00Z",
            payload={"log": sample},
            check_opsec=False,
        )
        res = verify_audit_chain_jsonl(ev.to_json_line() + "\n")
        assert res.valid is False, f"{name} verified as VALID"
        assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in res.issues}
        assert gh_tok not in json.dumps(res.to_dict())
        assert aws_tok not in json.dumps(res.to_dict())

    # Benign ANSI-colored status text stays clean.
    assert_audit_payload_clean(
        {
            "log": "\x1b[32mOK\x1b[0m\x1b(B verification passed",
            "lit_octal": r"\033[32mOK\033[0m",
            "lit_e": r"\e[32mOK\e[0m",
        }
    )

    # 2. Extended forbidden key names and plurals rejected end-to-end without echoing key or value.
    missed_keys = (
        "PGPASSWORD",
        "DB_PASS",
        "clientsecret",
        "secretkey",
        "accesstoken",
        "authtoken",
        "privatekey",
        "private_token",
        "auth",
        "secrets",
        "tokens",
        "passwords",
        "api_keys",
        "cookies",
        "DB_PASSES",
        "PGPASS",
        "myClientSecret",
        "svc_private_token",
    )
    for fkey in missed_keys:
        p = tmp_path / f"fk_{fkey}.jsonl"
        with pytest.raises(OpsecViolationError) as exc_fk:
            OutriggerEventRecorder(p, stream_id="fk-s1").append(
                event_type="order",
                actor="coord",
                fencing_epoch=1,
                payload={"env": {fkey: "placeholder-val"}},
            )
        assert fkey not in str(exc_fk.value)
        assert "placeholder-val" not in str(exc_fk.value)
        assert not p.exists()

    # Inline assignment and benign non-secret lookalikes.
    with pytest.raises(OpsecViolationError):
        assert_audit_payload_clean({"line": "PGPASSWORD=" + "hunter22"})
    assert_audit_payload_clean(
        {
            "bypass": True,
            "compass": "north",
            "author": "verifier",
            "auth_mode": "none",
            "max_tokens": 2048,
            "token_count": 128,
            "pass_rate": 1.0,
            "password_policy": "strict",
            "note": "pass: ok",
        }
    )

    # 3. Linear-time scanning on 64 KiB adversarial strings and dict keys (no quadratic ReDoS).
    adversarial_inputs = (
        ("a.a.a." * 10923)[:65_536],
        ("a-" * 32_768)[:65_536],
        ("a://b:" * 10923)[:65_536],
        ("curl " * 13_108)[:65_536],
        ('--password "" ' * 4_682)[:65_536],
        "\x9d" * 65_536,
    )
    for adv in adversarial_inputs:
        t0 = time.perf_counter()
        assert_audit_payload_clean({"blob": adv})
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"scanner took {elapsed:.3f}s on 64 KiB input"

    t0_key = time.perf_counter()
    assert_audit_payload_clean({"A" * 65_536: "ok"})
    elapsed_key = time.perf_counter() - t0_key
    assert elapsed_key < 0.5, f"scanner took {elapsed_key:.3f}s on 64 KiB uppercase dict key"

    # 4. Additional MED/LOW secret shapes rejected on append() and verify().
    extra_shapes: dict[str, str] = {
        "root_bare": "HOME=/" + "root",
        "root_only": "/" + "root",
        "var_home": "/var/" + "home/alice/.config",
        "basic_short": "Ba" + "sic " + _b64("user:pass"),
        "basic_tiny": "Ba" + "sic " + _b64("a:b"),
        "b64_after_slash": "blob/" + _b64(gh_tok),
        "b64_in_url_path": "https://example.invalid/blob/" + _b64(aws_tok) + "/raw",
        "b64_after_slash_padded_with_slash": "blob/" + _b64("?/?/" + "192." + "168.1.42"),
        "b64_url_unpadded_10_0_0_1": _b64url("10." + "0.0.1"),
        "b64_url_unpadded_10_1_2_3": _b64url("10." + "1.2.3"),
        "b64_url_unpadded_slash_10": "blob/" + _b64url("10." + "0.0.1"),
        "redis_empty_user": "redis://" + ":pw" + "@redis:6379",
        "cli_password_flag": "mysql --pass" + "word x",
        "cli_password_eq": "tool --pass" + "word=x",
        "cli_token_flag": "svc --tok" + "en abc123",
        "curl_u_flag": "curl -u " + "a:b https://example.invalid",
        "curl_user_flag": "curl --user " + "alice:pw https://example.invalid",
    }
    for name, sample in extra_shapes.items():
        with pytest.raises(OpsecViolationError) as exc_s:
            assert_audit_payload_clean({"log": sample}, label=name)
        assert sample not in str(exc_s.value), f"leaked secret for {name}"
        ev = create_audit_event(
            stream_id="edge-s1",
            seq=0,
            fencing_epoch=1,
            event_type="order",
            actor="coord",
            event_id=f"ev-{name}",
            timestamp_utc="2026-12-25T12:00:00Z",
            payload={"log": sample},
            check_opsec=False,
        )
        res = verify_audit_chain_jsonl(ev.to_json_line() + "\n")
        assert res.valid is False, f"{name} verified as VALID"
        assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in res.issues}
        assert sample not in json.dumps(res.to_dict())

    # Benign lookalikes for the extra shapes must remain clean.
    assert_audit_payload_clean(
        {
            "line": "Basic verification passed cleanly.",
            "note": "Basic internationalization check ok.",
            "url": "https://example.invalid/root",
            "cmd": "curl -s https://example.invalid/health",
            "flag": "mkdir -p /tmp/work",
            "empty_flag": '--password ""',
            "path": "/rootfs/bin",
        }
    )

    # 5. Trailing newline rejected on identifiers via \Z (not $).
    for bad_id in ("s1\n", "ev-0\n", "coord\n"):
        with pytest.raises(AuditChainError):
            create_audit_event(
                stream_id=bad_id if bad_id.startswith("s") else "s1",
                seq=0,
                fencing_epoch=0,
                event_type="order",
                actor=bad_id if bad_id.startswith("c") else "coord",
                event_id=bad_id if bad_id.startswith("e") else "ev-ok",
                payload={},
            )
    with pytest.raises(AuditChainError):
        OutriggerEventRecorder(tmp_path / "nl.jsonl", stream_id="s1\n")

    # 6. timestamp_utc AuditChainError does not chain (__cause__ / __context__ suppressed via from None).
    ts_secret = "sk-" + "proj-" + "Z" * 20
    with pytest.raises(AuditChainError) as exc_ts:
        OutriggerEventRecorder(tmp_path / "ts.jsonl", stream_id="ts-s1").append(
            event_type="order",
            actor="coord",
            fencing_epoch=0,
            timestamp_utc=ts_secret,
            payload={},
        )
    assert exc_ts.value.__cause__ is None
    assert exc_ts.value.__suppress_context__ is True
    assert ts_secret not in str(exc_ts.value)

    # 7. CLI audit-record argparse errors never echo secrets (bad --event-type, --fencing-epoch, extra arg).
    cli_secret = "gh" + "p_" + "Q" * 24
    cli_bad_cases = (
        [
            "audit-record",
            str(tmp_path / "c.jsonl"),
            "--stream-id",
            "cli-s1",
            "--event-type",
            cli_secret,
            "--actor",
            "coord",
            "--fencing-epoch",
            "1",
        ],
        [
            "audit-record",
            str(tmp_path / "c.jsonl"),
            "--stream-id",
            "cli-s1",
            "--event-type",
            "order",
            "--actor",
            "coord",
            "--fencing-epoch",
            cli_secret,
        ],
        [
            "audit-record",
            str(tmp_path / "c.jsonl"),
            "--stream-id",
            "cli-s1",
            "--event-type",
            "order",
            "--actor",
            "coord",
            "--fencing-epoch",
            "1",
            cli_secret,
        ],
        [
            "audit-record",
            str(tmp_path / "c.jsonl"),
            "--stream-id",
            "cli-s1",
            "--event-type",
            "order",
            "--actor",
            "coord",
            "--fencing-epoch",
            "1",
            f"--{cli_secret}",
        ],
    )
    for bad_argv in cli_bad_cases:
        with pytest.raises(SystemExit) as exc_cli:
            main(bad_argv)
        assert exc_cli.value.code == 2
        captured = capsys.readouterr()
        assert cli_secret not in captured.err
        assert cli_secret not in captured.out

    # Missing --payload-file never echoes raw secret-like path argument.
    assert (
        main(
            [
                "audit-record",
                str(tmp_path / "missing_payload_file.jsonl"),
                "--stream-id",
                "cli-s1",
                "--event-type",
                "order",
                "--actor",
                "coord",
                "--fencing-epoch",
                "1",
                "--payload-file",
                cli_secret,
            ]
        )
        == 2
    )
    pf_captured = capsys.readouterr()
    assert "--payload-file" in pf_captured.err
    assert cli_secret not in pf_captured.err
    assert cli_secret not in pf_captured.out


def test_validation_receipt_benign_keys_and_secret_rejection(
    capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    """Validation receipts with primitive pass/passes/tokens/_auth metadata and bare PASS:
    summaries are accepted, while real secrets and non-primitive values stay rejected.
    """
    # 1. Benign validation receipt payloads accepted via scanner, recorder, verifier, and CLI.
    benign_payloads: list[dict[str, Any]] = [
        {"summary": "PASS: 67 tests"},
        {"summary": "pass: 67 fail: 0"},
        {"summary": "PASS: all 67 checks completed cleanly"},
        {"pass": 67, "fail": 0},
        {"pass": True, "fail": False},
        {"pass": 1.0},
        {"pass": None},
        {"passes": 2},
        {"test_passes": 67},
        {"first_pass": True},
        {"first_pass": None},
        {"tokens": 1500},
        {"tokens": 12.5},
        {"tokens": None},
        {"tokens": True},
        {"requires_auth": True},
        {"requires_auth": False},
        {"requires_auth": None},
        {
            "summary": "PASS: 67 tests; test_passes: 67, tokens: 1500, requires_auth: true",
            "pass": 67,
            "fail": 0,
            "passes": 2,
            "test_passes": 67,
            "first_pass": True,
            "tokens": 1500,
            "requires_auth": True,
        },
    ]
    chain_path = tmp_path / "receipts.jsonl"
    rec = OutriggerEventRecorder(chain_path, stream_id="receipt-s1")
    for idx, payload in enumerate(benign_payloads):
        assert_audit_payload_clean(payload, label=f"benign[{idx}]")
        rec.append(
            event_type="validation_receipt",
            actor="verifier-01",
            fencing_epoch=1,
            payload=payload,
        )
    res = rec.verify()
    assert res.valid is True
    assert res.event_count == len(benign_payloads)

    # CLI audit-record --event-type validation_receipt with {"summary":"PASS: 67 tests"} + verify.
    cli_chain = tmp_path / "cli_receipt.jsonl"
    assert (
        main(
            [
                "audit-record",
                str(cli_chain),
                "--stream-id",
                "cli-receipt-s1",
                "--event-type",
                "validation_receipt",
                "--actor",
                "verifier-01",
                "--fencing-epoch",
                "1",
                "--payload",
                '{"summary":"PASS: 67 tests","pass":67,"fail":0,"passes":2,'
                '"test_passes":67,"first_pass":true,"tokens":1500,"requires_auth":true}',
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["audit-verify", str(cli_chain), "--stream-id", "cli-receipt-s1"]) == 0
    capsys.readouterr()

    # 2. Unconditional secret keys remain rejected even for numeric/boolean/null values.
    always_forbidden_payloads: list[dict[str, Any]] = [
        {"DB_PASS": "hunter22"},
        {"DB_PASS": 12345},
        {"DB_PASS": True},
        {"DB_PASSES": "hunter22"},
        {"DB_PASSES": 2},
        {"PGPASS": "hunter22"},
        {"PGPASS": 12345},
        {"PGPASSWORD": "hunter22"},
        {"PGPASSWORD": 12345},
        {"token": 123456},
        {"auth": True},
    ]
    for idx, bad_payload in enumerate(always_forbidden_payloads):
        with pytest.raises(OpsecViolationError, match="forbidden_key"):
            assert_audit_payload_clean(bad_payload, label=f"always_bad[{idx}]")

    # 3. String and non-primitive values under pass/passes/_pass/tokens/_auth remain rejected.
    non_primitive_bad_payloads: list[dict[str, Any]] = [
        {"pass": "secret123"},
        {"pass": "67"},
        {"pass": ""},
        {"pass": [67]},
        {"pass": {"v": 67}},
        {"passes": "secret123"},
        {"passes": ["a"]},
        {"test_passes": "secret123"},
        {"first_pass": "secret123"},
        {"redis_pass": "hunter22"},
        {"tokens": "placeholder-val"},
        {"tokens": "1500"},
        {"tokens": ["tok1"]},
        {"tokens": {"access": "x"}},
        {"requires_auth": "placeholder-val"},
        {"requires_auth": ["basic"]},
        {"service_auth": {"user": "x"}},
    ]
    for idx, bad_payload in enumerate(non_primitive_bad_payloads):
        p = tmp_path / f"bad_nonprim_{idx}.jsonl"
        with pytest.raises(OpsecViolationError) as exc_np:
            OutriggerEventRecorder(p, stream_id="np-s1").append(
                event_type="validation_receipt",
                actor="verifier-01",
                fencing_epoch=1,
                payload=bad_payload,
            )
        assert "forbidden_key" in str(exc_np.value)
        assert not p.exists()

        ev = create_audit_event(
            stream_id="np-s1",
            seq=0,
            fencing_epoch=1,
            event_type="validation_receipt",
            actor="verifier-01",
            event_id=f"ev-np-{idx}",
            timestamp_utc="2026-12-25T12:00:00Z",
            payload=bad_payload,
            check_opsec=False,
        )
        v_res = verify_audit_chain_jsonl(ev.to_json_line() + "\n")
        assert v_res.valid is False, f"non-primitive bad payload {idx} verified as VALID"
        assert "SECRET_OR_OPSEC_VIOLATION" in {i.code for i in v_res.issues}

    # 4. Inline secret assignments remain caught (while bare PASS:/pass: stayed clean above).
    bad_inline_texts = (
        "pass" + "word: hunter22",
        "db_" + "pass: hunter22",
        "DB_" + "PASS: 12345",
        "PG" + "PASS: hunter22",
        "PG" + "PASSWORD=hunter22",
        "pa" + "ss=secret123",
        "pa" + "ss=123456",
        "pass" + "wd: secret99",
        '{"pa' + 'ss": "hunter22"}',
        "tok" + "ens: secret_tok_123",
        "tok" + "ens=secret_tok_123",
        "first_" + "pass: secret_val",
        "requires_" + "auth: secret_val",
        "PASS: pass" + "word=hunter22",
    )
    for idx, bad_text in enumerate(bad_inline_texts):
        with pytest.raises(OpsecViolationError) as exc_inl:
            assert_audit_payload_clean({"summary": bad_text}, label=f"bad_inline[{idx}]")
        assert "inline_secret_assignment" in str(exc_inl.value)
        assert bad_text not in str(exc_inl.value)


