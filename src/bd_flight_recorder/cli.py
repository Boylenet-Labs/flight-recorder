"""CLI entry point for ``bd-flight-recorder``."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections.abc import Sequence

from .anomalies import analyze_timeline
from .diff import diff_reports, format_diff_terminal
from .html_renderer import render_html_report
from .schema import (
    BundleValidationError,
    OpsecViolationError,
    assert_opsec_clean,
    load_bundle,
)
from .terminal import render_terminal_report, report_to_json_dict
from .timeline import align_bundle


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bd-flight-recorder",
        description="Boylenet Flight Recorder & Causal Timeline Reconstructor (pure stdlib).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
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

    except (
        BundleValidationError,
        OpsecViolationError,
        OSError,
        UnicodeError,
        OverflowError,
        RecursionError,
        ValueError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    return 0
