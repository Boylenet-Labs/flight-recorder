"""Boylenet Flight Recorder & Causal Timeline Reconstructor (pure stdlib)."""

from __future__ import annotations

from .anomalies import (
    AnalysisReport,
    Anomaly,
    CausalStage,
    UpsLagMetrics,
    analyze_timeline,
)
from .audit_chain import (
    AUDIT_CHAIN_SCHEMA,
    GENESIS_PREV_HASH,
    VALID_EVENT_TYPES,
    AuditChainError,
    AuditEvent,
    ChainIssue,
    ChainVerificationResult,
    OutriggerEventRecorder,
    StaleFencingEpochError,
    assert_audit_payload_clean,
    compute_event_hash,
    create_audit_event,
    format_verification_terminal,
    scan_audit_payload_for_secrets,
    verify_audit_chain_file,
    verify_audit_chain_jsonl,
)
from .diff import IncidentDiff, diff_reports, format_diff_terminal
from .html_renderer import render_html_report
from .schema import (
    SCHEMA_VERSION,
    BundleValidationError,
    FlightBundle,
    OpsecViolationError,
    assert_opsec_clean,
    load_bundle,
    parse_bundle,
)
from .terminal import render_terminal_report
from .timeline import AlignedPoint, AlignedSeries, AlignedTimeline, align_bundle

__version__ = "0.1.0"

__all__ = [
    "AUDIT_CHAIN_SCHEMA",
    "GENESIS_PREV_HASH",
    "SCHEMA_VERSION",
    "VALID_EVENT_TYPES",
    "AlignedPoint",
    "AlignedSeries",
    "AlignedTimeline",
    "AnalysisReport",
    "Anomaly",
    "AuditChainError",
    "AuditEvent",
    "BundleValidationError",
    "CausalStage",
    "ChainIssue",
    "ChainVerificationResult",
    "FlightBundle",
    "IncidentDiff",
    "OpsecViolationError",
    "OutriggerEventRecorder",
    "StaleFencingEpochError",
    "UpsLagMetrics",
    "__version__",
    "align_bundle",
    "analyze_timeline",
    "assert_audit_payload_clean",
    "assert_opsec_clean",
    "compute_event_hash",
    "create_audit_event",
    "diff_reports",
    "format_diff_terminal",
    "format_verification_terminal",
    "load_bundle",
    "parse_bundle",
    "render_html_report",
    "render_terminal_report",
    "scan_audit_payload_for_secrets",
    "verify_audit_chain_file",
    "verify_audit_chain_jsonl",
]
