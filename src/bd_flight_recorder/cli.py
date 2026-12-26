"""CLI entry point for ``bd-flight-recorder``."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections.abc import Sequence
from typing import Any, Final, NoReturn

from .anomalies import analyze_timeline, scan_bundle_rapl_ups
from .audit_chain import (
    VALID_EVENT_TYPES,
    AuditChainError,
    OutriggerEventRecorder,
    _strict_json_loads,
    _summarize_keys_redacted,
    format_verification_terminal,
    verify_audit_chain_file,
)
from .diff import diff_reports, format_diff_terminal
from .html_renderer import render_html_report
from .rapl_ups_detectors import (
    SCAN_SCHEMA_VERSION,
    DetectorIntegrityError,
    DetectorValidationError,
    format_rapl_ups_scan_terminal,
    run_rapl_ups_scan,
    sanitize_terminal_text,
)
from .schema import (
    SCHEMA_VERSION,
    BundleValidationError,
    OpsecViolationError,
    _reject_non_finite_constant,
    assert_opsec_clean,
    load_bundle,
    parse_bundle,
)
from .terminal import render_terminal_report, report_to_json_dict
from .timeline import align_bundle

_SAFE_ARGPARSE_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"^the following arguments are required: [A-Za-z0-9_, /-]+$"),
    re.compile(r"^argument --[a-z0-9-]+: expected [a-z0-9_ -]+$"),
    re.compile(r"^argument --[a-z0-9-]+: not allowed with argument --[a-z0-9-]+$"),
)
_ARGPARSE_CHOICE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(argument --[a-z0-9-]+): invalid choice:.*(\(choose from [A-Za-z0-9_, ']+\))$"
)
_ARGPARSE_INVALID_VAL_RE: Final[re.Pattern[str]] = re.compile(
    r"^(argument --[a-z0-9-]+): (invalid [a-z0-9_ -]+ value):"
)
_ARGPARSE_IGNORED_ARG_RE: Final[re.Pattern[str]] = re.compile(
    r"^(argument --[a-z0-9-]+): ignored explicit argument\b"
)


def _sanitize_argparse_error(message: str) -> str:
    """Return an argparse error summary that never echoes raw user-supplied values."""
    for pat in _SAFE_ARGPARSE_PATTERNS:
        if pat.match(message):
            return message
    m_choice = _ARGPARSE_CHOICE_RE.match(message)
    if m_choice is not None:
        return f"{m_choice.group(1)}: invalid choice {m_choice.group(2)}"
    m_val = _ARGPARSE_INVALID_VAL_RE.match(message)
    if m_val is not None:
        return f"{m_val.group(1)}: {m_val.group(2)} (redacted)"
    m_ign = _ARGPARSE_IGNORED_ARG_RE.match(message)
    if m_ign is not None:
        return f"{m_ign.group(1)}: ignored explicit argument (redacted)"
    if message.startswith("unrecognized arguments:"):
        return "unrecognized arguments (redacted)"
    if message.startswith("ambiguous option:"):
        return "ambiguous option (redacted)"
    return "invalid command-line arguments (redacted)"


class _RedactingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that redacts raw CLI values when enabled."""

    _redact_errors: bool = False

    def error(self, message: str) -> NoReturn:
        if self._redact_errors:
            message = _sanitize_argparse_error(message)
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")


def _build_parser() -> _RedactingArgumentParser:
    parser = _RedactingArgumentParser(
        prog="bd-flight-recorder",
        description="Boylenet Flight Recorder & Causal Timeline Reconstructor (pure stdlib).",
    )
    sub = parser.add_subparsers(
        dest="command", required=True, parser_class=_RedactingArgumentParser
    )

    # inspect
    p_ins = sub.add_parser(
        "inspect",
        help="Inspect a bundle with terminal sparklines, anomaly report, and aligned causal table.",
    )
    p_ins.add_argument("bundle", type=pathlib.Path, help="Path to Flight Recorder JSON bundle.")
    p_ins.add_argument(
        "--stride",
        type=int,
        default=1,
        help="Table output stride in grid steps (default: 1 = second-by-second).",
    )
    p_ins.add_argument(
        "--ascii",
        action="store_true",
        help="Use pure ASCII sparkline glyphs instead of Unicode block elements.",
    )
    p_ins.add_argument(
        "--no-table",
        action="store_true",
        help="Omit the aligned second-by-second table (summary, sparklines, and anomalies only).",
    )
    p_ins.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON analysis report instead of terminal text.",
    )
    p_ins.add_argument(
        "--fail-on-anomaly",
        action="store_true",
        help="Return exit code 1 if any critical or high anomaly is detected.",
    )
    p_ins.add_argument(
        "--check-opsec",
        action="store_true",
        help="Fail closed (exit 2) if the bundle contains Rule 116 / OPSEC violations.",
    )

    # render-html
    p_html = sub.add_parser(
        "render-html",
        help="Render a self-contained zero-network interactive HTML flight recorder scrubber.",
    )
    p_html.add_argument("bundle", type=pathlib.Path, help="Path to Flight Recorder JSON bundle.")
    p_html.add_argument(
        "-o",
        "--output",
        type=pathlib.Path,
        required=True,
        help="Output HTML file path.",
    )
    p_html.add_argument(
        "--check-opsec",
        action="store_true",
        help="Fail closed (exit 2) if the bundle or rendered HTML contains Rule 116 / OPSEC violations.",
    )

    # diff
    p_diff = sub.add_parser(
        "diff",
        help="Compare two incident or canary bundles (temp, RPM, kill latency, UPS lag deltas).",
    )
    p_diff.add_argument("before", type=pathlib.Path, help="Baseline/before bundle JSON path.")
    p_diff.add_argument("after", type=pathlib.Path, help="Candidate/after bundle JSON path.")
    p_diff.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON diff.",
    )
    p_diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Return exit code 1 when verdict is REGRESSION or MIXED.",
    )
    p_diff.add_argument(
        "--check-opsec",
        action="store_true",
        help="Fail closed (exit 2) if either bundle contains Rule 116 / OPSEC violations.",
    )

    # validate
    p_val = sub.add_parser(
        "validate",
        help="Validate bundle JSON structure, timestamps, finiteness, and optional OPSEC hygiene.",
    )
    p_val.add_argument("bundle", type=pathlib.Path, help="Path to Flight Recorder JSON bundle.")
    p_val.add_argument(
        "--check-opsec",
        action="store_true",
        help="Enforce Rule 116 / OPSEC hygiene gate.",
    )

    # audit-record
    p_arec = sub.add_parser(
        "audit-record",
        help="Append a tamper-evident Outrigger relay event to a SHA-256 hash-chained JSONL file.",
    )
    p_arec._redact_errors = True
    p_arec.add_argument("path", type=pathlib.Path, help="Path to JSONL audit chain file.")
    p_arec.add_argument("--stream-id", required=True, help="Stable audit stream identifier.")
    p_arec.add_argument(
        "--event-type",
        required=True,
        choices=VALID_EVENT_TYPES,
        help="Outrigger relay event type.",
    )
    p_arec.add_argument("--actor", required=True, help="Pseudonymous actor/role identifier.")
    p_arec.add_argument(
        "--fencing-epoch",
        required=True,
        type=int,
        help="Non-negative monotonic fencing epoch (>= active chain epoch).",
    )
    p_arec.add_argument("--event-id", help="Optional explicit event identifier.")
    p_arec.add_argument("--timestamp", help="Optional ISO-8601 UTC timestamp string.")
    p_arec.add_argument(
        "--ref-event-id",
        help="Prior event_id referenced by this event (required for correction).",
    )
    payload_grp = p_arec.add_mutually_exclusive_group()
    payload_grp.add_argument("--payload", help="JSON object payload string.")
    payload_grp.add_argument(
        "--payload-file", type=pathlib.Path, help="Path to JSON object payload file."
    )
    p_arec.add_argument(
        "--allow-after-closure",
        action="store_true",
        help="Permit appending after a closure event.",
    )
    p_arec.add_argument(
        "--enforce-monotonic-timestamps",
        action="store_true",
        help="Reject timestamps earlier than the prior event.",
    )
    p_arec.add_argument(
        "--json",
        action="store_true",
        help="Emit appended event envelope as JSON.",
    )

    # audit-verify
    p_aver = sub.add_parser(
        "audit-verify",
        help="Deterministically verify a SHA-256 hash-chained Outrigger relay JSONL audit stream.",
    )
    p_aver._redact_errors = True
    p_aver.add_argument("path", type=pathlib.Path, help="Path to JSONL audit chain file.")
    p_aver.add_argument("--stream-id", help="Expected stream_id across all events.")
    p_aver.add_argument("--expected-head-hash", help="Expected 64-hex SHA-256 head event hash.")
    p_aver.add_argument("--expected-count", type=int, help="Expected total event count.")
    p_aver.add_argument(
        "--min-epoch", type=int, help="Required minimum head fencing epoch."
    )
    p_aver.add_argument(
        "--require-closure",
        action="store_true",
        help="Fail verification if no closure event is present.",
    )
    p_aver.add_argument(
        "--no-allow-empty",
        action="store_true",
        help="Fail verification if the stream contains zero events.",
    )
    p_aver.add_argument(
        "--allow-after-closure",
        action="store_true",
        help="Permit events recorded after a closure event.",
    )
    p_aver.add_argument(
        "--enforce-monotonic-timestamps",
        action="store_true",
        help="Fail verification if any event timestamp precedes an earlier event.",
    )
    p_aver.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON verification report.",
    )

    # scan-rapl-ups
    p_scan = sub.add_parser(
        "scan-rapl-ups",
        help=(
            "Run strictly advisory RAPL uncapped-burst thermal & UPS OL LB / "
            "aged-battery detectors on a Flight Recorder bundle or standalone scan JSON."
        ),
    )
    p_scan.add_argument(
        "input_path",
        type=pathlib.Path,
        help="Path to Flight Recorder bundle JSON or standalone RAPL/UPS scan JSON.",
    )
    p_scan.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON scan report instead of terminal text.",
    )
    p_scan.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Return exit code 1 if any CRITICAL RAPL or UPS finding is detected.",
    )
    p_scan.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Return exit code 1 if any WARNING or CRITICAL RAPL or UPS finding is detected.",
    )
    p_scan.add_argument(
        "--check-opsec",
        action="store_true",
        help="Fail closed (exit 2) if input contains Rule 116 / OPSEC violations.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    parser._redact_errors = bool(raw_args) and raw_args[0] in {"audit-record", "audit-verify"}
    args = parser.parse_args(argv)

    try:
        if args.command == "validate":
            bundle = load_bundle(args.bundle, check_opsec=args.check_opsec)
            print(
                f"OK: {bundle.incident_id} ({bundle.schema}, "
                f"{int(bundle.window.duration_s)}s @ {bundle.window.step_s}s, "
                f"qbm={len(bundle.qbm_thermal)}, rapl={len(bundle.rapl_power)}, "
                f"ups={len(bundle.ups)}, jobs={len(bundle.runner_jobs)}, events={len(bundle.events)})"
            )
            return 0

        if args.command == "inspect":
            if args.stride < 1:
                print("ERROR: --stride must be >= 1", file=sys.stderr)
                return 2
            bundle = load_bundle(args.bundle, check_opsec=args.check_opsec)
            tl = align_bundle(bundle)
            report = analyze_timeline(tl)
            if args.json:
                print(json.dumps(report_to_json_dict(report), indent=2, allow_nan=False))
            else:
                print(
                    render_terminal_report(
                        report,
                        stride=args.stride,
                        ascii_only=args.ascii,
                        include_table=not args.no_table,
                    ),
                    end="",
                )
            if args.fail_on_anomaly and any(
                a.severity in {"critical", "high"} for a in report.anomalies
            ):
                return 1
            return 0

        if args.command == "render-html":
            bundle = load_bundle(args.bundle, check_opsec=args.check_opsec)
            tl = align_bundle(bundle)
            report = analyze_timeline(tl)
            html_out = render_html_report(report)
            if args.check_opsec:
                assert_opsec_clean(html_out, label=args.output.name)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(html_out, encoding="utf-8")
            print(
                f"Wrote self-contained zero-network HTML report: {args.output} "
                f"({len(html_out):,} bytes, {len(report.anomalies)} anomalies, "
                f"{len(report.causal_chain)} causal stages)"
            )
            return 0

        if args.command == "diff":
            b_bundle = load_bundle(args.before, check_opsec=args.check_opsec)
            a_bundle = load_bundle(args.after, check_opsec=args.check_opsec)
            b_rep = analyze_timeline(align_bundle(b_bundle))
            a_rep = analyze_timeline(align_bundle(a_bundle))
            result = diff_reports(b_rep, a_rep)
            if args.json:
                print(json.dumps(result.to_dict(), indent=2, allow_nan=False))
            else:
                print(format_diff_terminal(result), end="")
            if args.fail_on_regression and result.verdict in {"REGRESSION", "MIXED"}:
                return 1
            return 0

        if args.command == "audit-record":
            payload_obj: dict[str, object] = {}
            raw_payload_text: str | None = None
            payload_flag = "--payload"
            if args.payload is not None:
                raw_payload_text = args.payload
            elif args.payload_file is not None:
                try:
                    raw_payload_text = args.payload_file.read_text(encoding="utf-8")
                except OSError as exc:
                    reason = exc.strerror or type(exc).__name__
                    raise AuditChainError(
                        f"--payload-file: unable to read file ({reason})"
                    ) from None
                payload_flag = "--payload-file"
            if raw_payload_text is not None:
                parsed_payload, dup_keys = _strict_json_loads(raw_payload_text)
                if dup_keys:
                    raise AuditChainError(
                        f"{payload_flag} contains duplicate JSON key(s) "
                        f"({_summarize_keys_redacted(dup_keys)})"
                    )
                if not isinstance(parsed_payload, dict):
                    raise AuditChainError(f"{payload_flag} must decode to a JSON object")
                payload_obj = parsed_payload
            recorder = OutriggerEventRecorder(
                args.path,
                stream_id=args.stream_id,
                allow_after_closure=args.allow_after_closure,
                enforce_monotonic_timestamps=args.enforce_monotonic_timestamps,
                check_opsec=True,
            )
            event = recorder.append(
                event_type=args.event_type,
                actor=args.actor,
                fencing_epoch=args.fencing_epoch,
                payload=payload_obj,
                event_id=args.event_id,
                timestamp_utc=args.timestamp,
                ref_event_id=args.ref_event_id,
            )
            if args.json:
                print(json.dumps(event.to_dict(), indent=2, sort_keys=True, allow_nan=False))
            else:
                print(
                    f"APPENDED: stream_id={event.stream_id} seq={event.seq} "
                    f"type={event.event_type} epoch={event.fencing_epoch} "
                    f"event_id={event.event_id} event_hash={event.event_hash}"
                )
            return 0

        if args.command == "audit-verify":
            audit_result = verify_audit_chain_file(
                args.path,
                expected_stream_id=args.stream_id,
                expected_head_hash=args.expected_head_hash,
                expected_count=args.expected_count,
                min_fencing_epoch=args.min_epoch,
                require_closure=args.require_closure,
                allow_empty=not args.no_allow_empty,
                allow_after_closure=args.allow_after_closure,
                enforce_monotonic_timestamps=args.enforce_monotonic_timestamps,
                check_opsec=True,
            )
            if args.json:
                print(json.dumps(audit_result.to_dict(), indent=2, allow_nan=False))
            else:
                print(format_verification_terminal(audit_result), end="")
            return 0 if audit_result.valid else 1

        if args.command == "scan-rapl-ups":
            try:
                raw_text = args.input_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise BundleValidationError(
                    f"Unable to read scan input {args.input_path}: {exc}"
                ) from exc
            try:
                decoded = json.loads(raw_text, parse_constant=_reject_non_finite_constant)
            except (json.JSONDecodeError, RecursionError, ValueError) as exc:
                raise BundleValidationError(
                    f"Malformed JSON in {args.input_path}: {exc}"
                ) from exc
            if args.check_opsec:
                assert_opsec_clean(decoded, label=args.input_path.name)
            if not isinstance(decoded, dict):
                raise DetectorValidationError("Scan input root must be a JSON object")

            schema_id = decoded.get("schema")
            scan_result: dict[str, Any]
            if schema_id == SCHEMA_VERSION:
                bundle = parse_bundle(decoded)
                scan_result = scan_bundle_rapl_ups(bundle)
            elif schema_id == SCAN_SCHEMA_VERSION:
                scan_result = run_rapl_ups_scan(decoded)
            else:
                raise DetectorValidationError(
                    f"Unsupported schema {schema_id!r}; expected "
                    f"{SCHEMA_VERSION!r} or {SCAN_SCHEMA_VERSION!r}"
                )

            if args.json:
                print(json.dumps(scan_result, indent=2, allow_nan=False))
            else:
                print(format_rapl_ups_scan_terminal(scan_result), end="")

            summary_obj = scan_result["summary"]
            if isinstance(summary_obj, dict):
                crit_n = int(summary_obj.get("critical_count", 0))
                total_n = int(summary_obj.get("total_findings", 0))
                if args.fail_on_warning and total_n > 0:
                    return 1
                if args.fail_on_critical and crit_n > 0:
                    return 1
            return 0

    except (
        AuditChainError,
        BundleValidationError,
        DetectorIntegrityError,
        DetectorValidationError,
        OpsecViolationError,
        OSError,
        UnicodeError,
        OverflowError,
        RecursionError,
        ValueError,
    ) as exc:
        print(f"ERROR: {sanitize_terminal_text(exc)}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
