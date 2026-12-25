"""Boylenet Flight Recorder & Causal Timeline Reconstructor (pure stdlib)."""

from __future__ import annotations

from .anomalies import (
    AnalysisReport,
    Anomaly,
    CausalStage,
    UpsLagMetrics,
    analyze_timeline,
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
    "SCHEMA_VERSION",
    "AlignedPoint",
    "AlignedSeries",
    "AlignedTimeline",
    "AnalysisReport",
    "Anomaly",
    "BundleValidationError",
    "CausalStage",
    "FlightBundle",
    "IncidentDiff",
    "OpsecViolationError",
    "UpsLagMetrics",
    "__version__",
    "align_bundle",
    "analyze_timeline",
    "assert_opsec_clean",
    "diff_reports",
    "format_diff_terminal",
    "load_bundle",
    "parse_bundle",
    "render_html_report",
    "render_terminal_report",
]
