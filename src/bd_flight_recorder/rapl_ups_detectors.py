"""Deterministic, pure-stdlib RAPL uncapped-burst thermal and UPS OL LB / aged-battery detectors.

All detectors in this module are strictly read-only and advisory:
- ``advisory_only`` is enforced as ``True`` on every emitted finding.
- ``live_actuator_writes`` is enforced as exact integer ``0`` (zero sysfs/MSR/NUT writes).
- Every config, input, and finding dataclass validates invariants in ``__post_init__`` using
  explicit exceptions (zero bare ``assert`` statements; safe under ``python3 -B -O``).
- Emitted findings deep-freeze ``evidence`` and seal fields with an unkeyed, domain-separated
  SHA-256 structural tamper-evidence digest (not a secret-keyed cryptographic MAC) computed by
  detector factory helpers. ``__post_init__`` rejects empty digests (preventing silent
  ``dataclasses.replace(..., integrity_sha256="")`` resealing), digest mismatches, and
  safety/severity invariant violations.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from statistics import median
from types import MappingProxyType
from typing import Any, Final

from .schema import (
    _MAX_SAFE_FLOAT,
    _SURROGATE_RE,
    BundleValidationError,
    format_utc_timestamp,
    parse_utc_timestamp,
)

SCAN_SCHEMA_VERSION: Final[str] = "boylenet.flight_recorder.rapl_ups_scan.v1"

SEVERITY_WARNING: Final[str] = "WARNING"
SEVERITY_CRITICAL: Final[str] = "CRITICAL"
VALID_DETECTOR_SEVERITIES: Final[frozenset[str]] = frozenset({SEVERITY_WARNING, SEVERITY_CRITICAL})

CODE_RAPL_PL2_COOLER_EXCEEDANCE: Final[str] = "RAPL_PL2_COOLER_EXCEEDANCE"
CODE_RAPL_UNCAPPED_THERMAL_RISK: Final[str] = "RAPL_UNCAPPED_THERMAL_RISK"
CODE_UPS_OL_LB_RUNTIME_CLIFF: Final[str] = "UPS_OL_LB_RUNTIME_CLIFF"
CODE_UPS_AGED_BATTERY_DEGRADATION: Final[str] = "UPS_AGED_BATTERY_DEGRADATION"
CODE_UPS_OB_LB_POWER_LOSS: Final[str] = "UPS_OB_LB_POWER_LOSS"

RAPL_THERMAL_CODES: Final[tuple[str, ...]] = (
    CODE_RAPL_PL2_COOLER_EXCEEDANCE,
    CODE_RAPL_UNCAPPED_THERMAL_RISK,
)
UPS_BATTERY_HEALTH_CODES: Final[tuple[str, ...]] = (
    CODE_UPS_OL_LB_RUNTIME_CLIFF,
    CODE_UPS_AGED_BATTERY_DEGRADATION,
    CODE_UPS_OB_LB_POWER_LOSS,
)
RAPL_AND_UPS_DETECTOR_CODES: Final[tuple[str, ...]] = (
    *RAPL_THERMAL_CODES,
    *UPS_BATTERY_HEALTH_CODES,
)

_RAPL_FINDING_DOMAIN: Final[bytes] = b"boylenet.flight_recorder.rapl_finding.v1\x00"
_UPS_FINDING_DOMAIN: Final[bytes] = b"boylenet.flight_recorder.ups_battery_finding.v1\x00"
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")
_DATE_YMD_RE: Final[re.Pattern[str]] = re.compile(r"\A(\d{4})([-/.])(\d{2})\2(\d{2})\Z")
_NUT_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Z][A-Z0-9_-]{0,15}\Z")
_TERMINAL_CTRL_RE: Final[re.Pattern[str]] = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
_RAPL_CRITICAL_REASONS: Final[frozenset[str]] = frozenset(
    {
        "active_burst_to_throttle",
        "pl1_exceeds_cooler_dissipation",
        "pl1_tdp_ratio_critical",
        "pl2_cooler_ratio_critical",
    }
)


def _escape_terminal_ctrl(match: re.Match[str]) -> str:
    ch = match.group(0)
    if ch == "\n":
        return "\\n"
    if ch == "\r":
        return "\\r"
    if ch == "\t":
        return "\\t"
    code = ord(ch)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}"


def sanitize_terminal_text(value: Any) -> str:
    """Escape ANSI ESC, control chars, newlines, and bidi formatting chars for safe stdout."""
    text = str(value)
    if not _TERMINAL_CTRL_RE.search(text):
        return text
    return _TERMINAL_CTRL_RE.sub(_escape_terminal_ctrl, text)
_NUT_PRIMARY_STATE_ORDER: Final[tuple[str, ...]] = (
    "OL",
    "OB",
    "OFF",
    "BYPASS",
    "CAL",
    "FSD",
)
_NUT_PRIMARY_STATE_TOKENS: Final[frozenset[str]] = frozenset(_NUT_PRIMARY_STATE_ORDER)


def _canonicalize_nut_status(tokens: frozenset[str]) -> str:
    primary = [tok for tok in _NUT_PRIMARY_STATE_ORDER if tok in tokens]
    rest = sorted(tokens - _NUT_PRIMARY_STATE_TOKENS)
    return " ".join([*primary, *rest])


_DAYS_PER_YEAR: Final[float] = 365.25
_MIN_MFR_YEAR: Final[int] = 1970

ACTION_ADVISORY_RAPL_REVERSIBLE_CAP: Final[str] = "APPLY_REVERSIBLE_RAPL_PL1_PL2_CAP_ADVISORY_ONLY"
ACTION_ADVISORY_OL_LB_SHED: Final[str] = "IMMEDIATE_LOAD_SHEDDING_AND_PAUSE_NEW_TESTS"
ACTION_ADVISORY_OB_LB_SHUTDOWN: Final[str] = "IMMINENT_POWER_LOSS_EMERGENCY_SHUTDOWN_ADVISORY"
ACTION_ADVISORY_AGED_BATTERY_REPLACE: Final[str] = (
    "SCHEDULE_UPS_BATTERY_REPLACEMENT_AND_DERATE_LOAD"
)


class DetectorValidationError(ValueError):
    """Raised when detector configuration or telemetry fails fail-closed validation."""


class DetectorIntegrityError(ValueError):
    """Raised when a finding violates safety invariants or fails anti-forgery verification."""


# --- Strict fail-closed validation & freezing helpers (zero bare asserts) ---


def _require_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DetectorValidationError(f"{field_name}: expected non-empty string")
    if _SURROGATE_RE.search(value):
        raise DetectorValidationError(f"{field_name}: lone UTF-16 surrogate rejected")
    return value.strip()


def _require_optional_non_empty_str(value: Any, *, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_str(value, field_name=field_name)


def _require_finite_float(
    value: Any,
    *,
    field_name: str,
    min_value: float | None = None,
    exclusive_min: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DetectorValidationError(
            f"{field_name}: expected finite number (not bool), got {type(value).__name__}"
        )
    try:
        fval = float(value)
    except OverflowError as exc:
        raise DetectorValidationError(
            f"{field_name}: numeric value out of supported range"
        ) from exc
    if not math.isfinite(fval):
        raise DetectorValidationError(f"{field_name}: non-finite number rejected ({value!r})")
    if abs(fval) > _MAX_SAFE_FLOAT:
        raise DetectorValidationError(
            f"{field_name}: numeric magnitude exceeds supported bound ({_MAX_SAFE_FLOAT:g})"
        )
    if exclusive_min is not None and fval <= exclusive_min:
        raise DetectorValidationError(f"{field_name}: must be > {exclusive_min}, got {fval}")
    if min_value is not None and fval < min_value:
        raise DetectorValidationError(f"{field_name}: must be >= {min_value}, got {fval}")
    if max_value is not None and fval > max_value:
        raise DetectorValidationError(f"{field_name}: must be <= {max_value}, got {fval}")
    return fval


def _require_optional_finite_float(
    value: Any,
    *,
    field_name: str,
    min_value: float | None = None,
    exclusive_min: float | None = None,
    max_value: float | None = None,
) -> float | None:
    if value is None:
        return None
    return _require_finite_float(
        value,
        field_name=field_name,
        min_value=min_value,
        exclusive_min=exclusive_min,
        max_value=max_value,
    )


def _require_integrity_finite_float(
    value: Any,
    *,
    field_name: str,
    min_value: float | None = None,
    exclusive_min: float | None = None,
    max_value: float | None = None,
) -> float:
    try:
        return _require_finite_float(
            value,
            field_name=field_name,
            min_value=min_value,
            exclusive_min=exclusive_min,
            max_value=max_value,
        )
    except DetectorValidationError as exc:
        raise DetectorIntegrityError(str(exc)) from exc


def _evidence_capacity_ratio(ratio: float, critical_threshold: float) -> float:
    """Round ratio to 4 decimals unless rounding would cross critical_threshold."""
    rounded = round(ratio, 4)
    if (ratio <= critical_threshold) != (rounded <= critical_threshold):
        return ratio
    return rounded


def _require_exact_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise DetectorValidationError(f"{field_name}: expected bool, got {type(value).__name__}")
    return value


def _require_advisory_safety(advisory_only: Any, live_actuator_writes: Any) -> None:
    if advisory_only is not True:
        raise DetectorIntegrityError(
            "advisory_only must be strictly True; live hardware writes are forbidden"
        )
    if type(live_actuator_writes) is not int or live_actuator_writes != 0:
        raise DetectorIntegrityError(
            "live_actuator_writes must be exact integer 0; live sysfs/MSR/UPS writes are forbidden"
        )


def _parse_strict_utc(value: Any, *, field_name: str) -> tuple[str, float]:
    try:
        epoch = parse_utc_timestamp(value, field_name=field_name)
    except BundleValidationError as exc:
        raise DetectorValidationError(str(exc)) from exc
    return format_utc_timestamp(epoch), epoch


def parse_battery_mfr_date(
    value: Any,
    *,
    field_name: str = "battery_mfr_date",
    observed_date: date | None = None,
) -> date:
    """Strictly parse a NUT/ISO ``battery_mfr_date`` (``YYYY-MM-DD`` or ``YYYY/MM/DD``)."""
    raw = _require_non_empty_str(value, field_name=field_name)
    match = _DATE_YMD_RE.match(raw)
    if match is None or match.group(2) not in {"-", "/"}:
        raise DetectorValidationError(
            f"{field_name}: expected YYYY-MM-DD or YYYY/MM/DD date, got {value!r}"
        )
    year, month, day = int(match.group(1)), int(match.group(3)), int(match.group(4))
    if year < _MIN_MFR_YEAR:
        raise DetectorValidationError(
            f"{field_name}: manufacture year {year} precedes minimum supported year {_MIN_MFR_YEAR}"
        )
    try:
        parsed = date(year, month, day)
    except ValueError as exc:
        raise DetectorValidationError(f"{field_name}: invalid calendar date {value!r}") from exc
    if observed_date is not None and parsed > observed_date:
        raise DetectorValidationError(
            f"{field_name}: manufacture date {parsed.isoformat()} is after observation date "
            f"{observed_date.isoformat()}"
        )
    return parsed


def parse_ups_status_tokens(
    value: Any,
    *,
    field_name: str = "ups_status",
) -> frozenset[str]:
    """Strictly parse and validate a NUT ``ups.status`` token string."""
    raw = _require_non_empty_str(value, field_name=field_name)
    raw_tokens = raw.upper().split()
    if not raw_tokens:
        raise DetectorValidationError(f"{field_name}: expected at least one NUT status token")
    for token in raw_tokens:
        if _NUT_TOKEN_RE.match(token) is None:
            raise DetectorValidationError(f"{field_name}: invalid NUT status token {token!r}")
    tokens = frozenset(raw_tokens)
    if "OL" in tokens and "OB" in tokens:
        raise DetectorValidationError(
            f"{field_name}: contradictory NUT status contains both OL and OB ({raw!r})"
        )
    if not (tokens & _NUT_PRIMARY_STATE_TOKENS):
        raise DetectorValidationError(
            f"{field_name}: missing primary NUT state token "
            f"(expected one of {sorted(_NUT_PRIMARY_STATE_TOKENS)}), got {raw!r}"
        )
    return tokens


def _deep_freeze_evidence(value: Any, *, path: str = "evidence", _depth: int = 0) -> Any:
    """Recursively validate JSON-safety and freeze dicts/lists into immutable structures."""
    if _depth > 32:
        raise DetectorValidationError(f"{path}: nesting depth exceeded")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > 10**12:
            raise DetectorValidationError(f"{path}: integer magnitude out of bounds")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DetectorValidationError(f"{path}: non-finite float rejected")
        return value
    if isinstance(value, str):
        if _SURROGATE_RE.search(value):
            raise DetectorValidationError(f"{path}: lone UTF-16 surrogate rejected")
        return value
    if isinstance(value, (list, tuple)):
        return tuple(
            _deep_freeze_evidence(item, path=f"{path}[{idx}]", _depth=_depth + 1)
            for idx, item in enumerate(value)
        )
    if isinstance(value, Mapping):
        frozen_dict: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k:
                raise DetectorValidationError(f"{path}: mapping keys must be non-empty strings")
            if _SURROGATE_RE.search(k):
                raise DetectorValidationError(f"{path}.{k}: lone UTF-16 surrogate in key rejected")
            frozen_dict[k] = _deep_freeze_evidence(v, path=f"{path}.{k}", _depth=_depth + 1)
        return MappingProxyType(frozen_dict)
    raise DetectorValidationError(f"{path}: unsupported evidence value type {type(value).__name__}")


def _thaw_evidence(value: Any) -> Any:
    """Convert deep-frozen MappingProxyType/tuple structures back to JSON-compatible dicts/lists."""
    if isinstance(value, Mapping):
        return {str(k): _thaw_evidence(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_evidence(v) for v in value]
    return value


def _compute_digest(domain: bytes, payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        _thaw_evidence(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(domain + canonical).hexdigest()


# ============================================================================
# Detector 1: RAPL Uncapped-Burst Thermal & PL2 Cooler Exceedance
# ============================================================================


@dataclass(frozen=True)
class RaplThermalConfig:
    """Threshold configuration for RAPL uncapped-burst thermal risk detection."""

    max_pl1_tdp_ratio: float = 1.25
    critical_pl1_tdp_ratio: float = 1.75
    critical_pl2_cooler_ratio: float = 1.50
    ramp_rate_c_per_s: float = 1.5
    high_temp_c: float = 85.0
    min_fan_pct: float = 95.0
    max_ramp_window_s: float = 60.0
    pl1_cooler_headroom_ratio: float = 0.85
    pl2_cooler_headroom_ratio: float = 0.95
    active_burst_pl2_cooler_ratio: float = 0.90
    static_pl2_tdp_ratio: float = 1.35
    active_burst_pl2_tdp_ratio: float = 1.25

    def __post_init__(self) -> None:
        max_pl1 = _require_finite_float(
            self.max_pl1_tdp_ratio, field_name="max_pl1_tdp_ratio", exclusive_min=0.0
        )
        crit_pl1 = _require_finite_float(
            self.critical_pl1_tdp_ratio,
            field_name="critical_pl1_tdp_ratio",
            min_value=max_pl1,
        )
        crit_pl2 = _require_finite_float(
            self.critical_pl2_cooler_ratio,
            field_name="critical_pl2_cooler_ratio",
            min_value=1.0,
        )
        ramp = _require_finite_float(
            self.ramp_rate_c_per_s, field_name="ramp_rate_c_per_s", exclusive_min=0.0
        )
        high_t = _require_finite_float(
            self.high_temp_c, field_name="high_temp_c", exclusive_min=0.0, max_value=150.0
        )
        min_fan = _require_finite_float(
            self.min_fan_pct, field_name="min_fan_pct", min_value=0.0, max_value=100.0
        )
        max_win = _require_finite_float(
            self.max_ramp_window_s, field_name="max_ramp_window_s", exclusive_min=0.0
        )
        pl1_cool = _require_finite_float(
            self.pl1_cooler_headroom_ratio,
            field_name="pl1_cooler_headroom_ratio",
            exclusive_min=0.0,
            max_value=1.0,
        )
        pl2_cool = _require_finite_float(
            self.pl2_cooler_headroom_ratio,
            field_name="pl2_cooler_headroom_ratio",
            min_value=pl1_cool,
            max_value=1.0,
        )
        active_pl2_cool = _require_finite_float(
            self.active_burst_pl2_cooler_ratio,
            field_name="active_burst_pl2_cooler_ratio",
            min_value=pl1_cool,
            max_value=pl2_cool,
        )
        static_pl2_tdp = _require_finite_float(
            self.static_pl2_tdp_ratio, field_name="static_pl2_tdp_ratio", min_value=1.0
        )
        active_pl2_tdp = _require_finite_float(
            self.active_burst_pl2_tdp_ratio,
            field_name="active_burst_pl2_tdp_ratio",
            min_value=1.0,
            max_value=static_pl2_tdp,
        )
        object.__setattr__(self, "max_pl1_tdp_ratio", max_pl1)
        object.__setattr__(self, "critical_pl1_tdp_ratio", crit_pl1)
        object.__setattr__(self, "critical_pl2_cooler_ratio", crit_pl2)
        object.__setattr__(self, "ramp_rate_c_per_s", ramp)
        object.__setattr__(self, "high_temp_c", high_t)
        object.__setattr__(self, "min_fan_pct", min_fan)
        object.__setattr__(self, "max_ramp_window_s", max_win)
        object.__setattr__(self, "pl1_cooler_headroom_ratio", pl1_cool)
        object.__setattr__(self, "pl2_cooler_headroom_ratio", pl2_cool)
        object.__setattr__(self, "active_burst_pl2_cooler_ratio", active_pl2_cool)
        object.__setattr__(self, "static_pl2_tdp_ratio", static_pl2_tdp)
        object.__setattr__(self, "active_burst_pl2_tdp_ratio", active_pl2_tdp)


@dataclass(frozen=True)
class RaplBurstSample:
    """One direct thermal + fan + RAPL package-power observation on a host."""

    ts_utc: str
    temp_c: float
    fan_pct: float
    rapl_pkg_w: float
    throttles_delta: float = 0.0

    def __post_init__(self) -> None:
        canon_ts, _ = _parse_strict_utc(self.ts_utc, field_name="ts_utc")
        temp = _require_finite_float(
            self.temp_c, field_name="temp_c", min_value=-50.0, max_value=200.0
        )
        fan = _require_finite_float(
            self.fan_pct, field_name="fan_pct", min_value=0.0, max_value=100.0
        )
        pkg = _require_finite_float(self.rapl_pkg_w, field_name="rapl_pkg_w", min_value=0.0)
        throt = _require_finite_float(
            self.throttles_delta, field_name="throttles_delta", min_value=0.0
        )
        object.__setattr__(self, "ts_utc", canon_ts)
        object.__setattr__(self, "temp_c", temp)
        object.__setattr__(self, "fan_pct", fan)
        object.__setattr__(self, "rapl_pkg_w", pkg)
        object.__setattr__(self, "throttles_delta", throt)

    @property
    def epoch_s(self) -> float:
        return parse_utc_timestamp(self.ts_utc, field_name="ts_utc")


@dataclass(frozen=True)
class RaplHostProfile:
    """BIOS/firmware RAPL power limits, thermal ratings, and optional burst samples for one host."""

    host: str
    pl1_w: float
    pl2_w: float
    rated_tdp_w: float
    cooler_dissipation_w: float
    samples: tuple[RaplBurstSample, ...] = ()

    def __post_init__(self) -> None:
        host = _require_non_empty_str(self.host, field_name="host")
        pl1 = _require_finite_float(self.pl1_w, field_name="pl1_w", exclusive_min=0.0)
        pl2 = _require_finite_float(self.pl2_w, field_name="pl2_w", exclusive_min=0.0)
        tdp = _require_finite_float(self.rated_tdp_w, field_name="rated_tdp_w", exclusive_min=0.0)
        cooler = _require_finite_float(
            self.cooler_dissipation_w, field_name="cooler_dissipation_w", exclusive_min=0.0
        )
        if not isinstance(self.samples, tuple):
            raise DetectorValidationError(
                f"samples: expected tuple of RaplBurstSample, got {type(self.samples).__name__}"
            )
        for idx, sample in enumerate(self.samples):
            if not isinstance(sample, RaplBurstSample):
                raise DetectorValidationError(
                    f"samples[{idx}]: expected RaplBurstSample, got {type(sample).__name__}"
                )
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "pl1_w", pl1)
        object.__setattr__(self, "pl2_w", pl2)
        object.__setattr__(self, "rated_tdp_w", tdp)
        object.__setattr__(self, "cooler_dissipation_w", cooler)


@dataclass(frozen=True)
class RaplThermalFinding:
    """Strictly advisory, tamper-evident RAPL uncapped-burst thermal risk finding."""

    code: str
    severity: str
    host: str
    ts_utc: str | None
    title: str
    detail: str
    pl1_w: float
    pl2_w: float
    rated_tdp_w: float
    cooler_dissipation_w: float
    recommended_reversible_pl1_w: float
    recommended_reversible_pl2_w: float
    active_burst_throttle: bool
    advisory_only: bool = True
    live_actuator_writes: int = 0
    action_advisory: str = ACTION_ADVISORY_RAPL_REVERSIBLE_CAP
    evidence: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    integrity_sha256: str = ""

    def __post_init__(self) -> None:
        if self.code not in RAPL_THERMAL_CODES:
            raise DetectorIntegrityError(
                f"code: invalid RAPL detector code {self.code!r}; "
                f"expected one of {RAPL_THERMAL_CODES}"
            )
        if self.severity not in VALID_DETECTOR_SEVERITIES:
            raise DetectorIntegrityError(
                f"severity: invalid value {self.severity!r}; expected WARNING or CRITICAL"
            )
        host = _require_non_empty_str(self.host, field_name="host")
        ts_utc = (
            _parse_strict_utc(self.ts_utc, field_name="ts_utc")[0]
            if self.ts_utc is not None
            else None
        )
        title = _require_non_empty_str(self.title, field_name="title")
        detail = _require_non_empty_str(self.detail, field_name="detail")
        action = _require_non_empty_str(self.action_advisory, field_name="action_advisory")
        pl1 = _require_finite_float(self.pl1_w, field_name="pl1_w", exclusive_min=0.0)
        pl2 = _require_finite_float(self.pl2_w, field_name="pl2_w", exclusive_min=0.0)
        tdp = _require_finite_float(self.rated_tdp_w, field_name="rated_tdp_w", exclusive_min=0.0)
        cooler = _require_finite_float(
            self.cooler_dissipation_w, field_name="cooler_dissipation_w", exclusive_min=0.0
        )
        rec_pl1 = _require_finite_float(
            self.recommended_reversible_pl1_w,
            field_name="recommended_reversible_pl1_w",
            exclusive_min=0.0,
        )
        rec_pl2 = _require_finite_float(
            self.recommended_reversible_pl2_w,
            field_name="recommended_reversible_pl2_w",
            exclusive_min=0.0,
        )
        active_burst = _require_exact_bool(
            self.active_burst_throttle, field_name="active_burst_throttle"
        )
        _require_advisory_safety(self.advisory_only, self.live_actuator_writes)

        if rec_pl1 > rec_pl2 + 1e-9:
            raise DetectorIntegrityError(
                f"recommended_reversible_pl1_w ({rec_pl1}) must be <= "
                f"recommended_reversible_pl2_w ({rec_pl2})"
            )
        if rec_pl2 > cooler + 1e-9:
            raise DetectorIntegrityError(
                f"recommended_reversible_pl2_w ({rec_pl2}) must not exceed "
                f"cooler_dissipation_w ({cooler})"
            )
        if active_burst and self.severity != SEVERITY_CRITICAL:
            raise DetectorIntegrityError(
                "active_burst_throttle findings must have CRITICAL severity"
            )
        if pl1 > cooler and self.severity != SEVERITY_CRITICAL:
            raise DetectorIntegrityError(
                "findings where pl1_w exceeds cooler_dissipation_w must have CRITICAL severity"
            )
        if self.code == CODE_RAPL_PL2_COOLER_EXCEEDANCE and pl2 <= cooler:
            raise DetectorIntegrityError(
                "RAPL_PL2_COOLER_EXCEEDANCE requires pl2_w > cooler_dissipation_w"
            )
        if not isinstance(self.evidence, Mapping):
            raise DetectorIntegrityError("evidence: expected mapping")
        frozen_ev = _deep_freeze_evidence(self.evidence)
        if frozen_ev.get("advisory_only") is not True:
            raise DetectorIntegrityError("evidence.advisory_only must be strictly True")
        if (
            type(frozen_ev.get("live_actuator_writes")) is not int
            or frozen_ev.get("live_actuator_writes") != 0
        ):
            raise DetectorIntegrityError("evidence.live_actuator_writes must be exact integer 0")
        if frozen_ev.get("host") != host:
            raise DetectorIntegrityError("evidence.host must match finding host")
        if frozen_ev.get("active_burst_throttle") is not active_burst:
            raise DetectorIntegrityError(
                "evidence.active_burst_throttle must match finding active_burst_throttle"
            )
        if frozen_ev.get("recommended_reversible_pl1_w") != rec_pl1:
            raise DetectorIntegrityError(
                "evidence.recommended_reversible_pl1_w must match finding recommendation"
            )
        if frozen_ev.get("recommended_reversible_pl2_w") != rec_pl2:
            raise DetectorIntegrityError(
                "evidence.recommended_reversible_pl2_w must match finding recommendation"
            )
        if frozen_ev.get("pl1_w") != round(pl1, 2):
            raise DetectorIntegrityError("evidence.pl1_w must match finding pl1_w")
        if frozen_ev.get("pl2_w") != round(pl2, 2):
            raise DetectorIntegrityError("evidence.pl2_w must match finding pl2_w")
        if frozen_ev.get("rated_tdp_w") != round(tdp, 2):
            raise DetectorIntegrityError("evidence.rated_tdp_w must match finding rated_tdp_w")
        if frozen_ev.get("cooler_dissipation_w") != round(cooler, 2):
            raise DetectorIntegrityError(
                "evidence.cooler_dissipation_w must match finding cooler_dissipation_w"
            )
        ev_reasons = frozen_ev.get("reasons")
        if (
            isinstance(ev_reasons, tuple)
            and any(r in _RAPL_CRITICAL_REASONS for r in ev_reasons)
            and self.severity != SEVERITY_CRITICAL
        ):
            raise DetectorIntegrityError(
                "RAPL finding with critical reason(s) cannot be downgraded below CRITICAL severity"
            )

        object.__setattr__(self, "host", host)
        object.__setattr__(self, "ts_utc", ts_utc)
        object.__setattr__(self, "title", title)
        object.__setattr__(self, "detail", detail)
        object.__setattr__(self, "action_advisory", action)
        object.__setattr__(self, "pl1_w", pl1)
        object.__setattr__(self, "pl2_w", pl2)
        object.__setattr__(self, "rated_tdp_w", tdp)
        object.__setattr__(self, "cooler_dissipation_w", cooler)
        object.__setattr__(self, "recommended_reversible_pl1_w", rec_pl1)
        object.__setattr__(self, "recommended_reversible_pl2_w", rec_pl2)
        object.__setattr__(self, "active_burst_throttle", active_burst)
        object.__setattr__(self, "evidence", frozen_ev)

        expected = self._compute_expected_digest()
        if not isinstance(self.integrity_sha256, str) or not self.integrity_sha256:
            raise DetectorIntegrityError(
                "integrity_sha256 must be a non-empty 64-hex SHA-256 seal; "
                "empty digest / silent resealing is forbidden"
            )
        if _SHA256_HEX_RE.match(self.integrity_sha256) is None:
            raise DetectorIntegrityError("integrity_sha256 has invalid hex format")
        if self.integrity_sha256 != expected:
            raise DetectorIntegrityError(
                "RAPL finding integrity_sha256 mismatch: tampering detected"
            )

    def _compute_expected_digest(self) -> str:
        return _compute_rapl_digest(
            code=self.code,
            severity=self.severity,
            host=self.host,
            ts_utc=self.ts_utc,
            title=self.title,
            detail=self.detail,
            pl1_w=self.pl1_w,
            pl2_w=self.pl2_w,
            rated_tdp_w=self.rated_tdp_w,
            cooler_dissipation_w=self.cooler_dissipation_w,
            recommended_reversible_pl1_w=self.recommended_reversible_pl1_w,
            recommended_reversible_pl2_w=self.recommended_reversible_pl2_w,
            active_burst_throttle=self.active_burst_throttle,
            advisory_only=self.advisory_only,
            live_actuator_writes=self.live_actuator_writes,
            action_advisory=self.action_advisory,
            evidence=self.evidence,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "host": self.host,
            "ts_utc": self.ts_utc,
            "title": self.title,
            "detail": self.detail,
            "pl1_w": self.pl1_w,
            "pl2_w": self.pl2_w,
            "rated_tdp_w": self.rated_tdp_w,
            "cooler_dissipation_w": self.cooler_dissipation_w,
            "recommended_reversible_pl1_w": self.recommended_reversible_pl1_w,
            "recommended_reversible_pl2_w": self.recommended_reversible_pl2_w,
            "active_burst_throttle": self.active_burst_throttle,
            "advisory_only": self.advisory_only,
            "live_actuator_writes": self.live_actuator_writes,
            "action_advisory": self.action_advisory,
            "evidence": _thaw_evidence(self.evidence),
            "integrity_sha256": self.integrity_sha256,
        }


def _compute_rapl_digest(
    *,
    code: str,
    severity: str,
    host: str,
    ts_utc: str | None,
    title: str,
    detail: str,
    pl1_w: float,
    pl2_w: float,
    rated_tdp_w: float,
    cooler_dissipation_w: float,
    recommended_reversible_pl1_w: float,
    recommended_reversible_pl2_w: float,
    active_burst_throttle: bool,
    advisory_only: bool,
    live_actuator_writes: int,
    action_advisory: str,
    evidence: Mapping[str, Any],
) -> str:
    return _compute_digest(
        _RAPL_FINDING_DOMAIN,
        {
            "code": code,
            "severity": severity,
            "host": host,
            "ts_utc": ts_utc,
            "title": title,
            "detail": detail,
            "pl1_w": pl1_w,
            "pl2_w": pl2_w,
            "rated_tdp_w": rated_tdp_w,
            "cooler_dissipation_w": cooler_dissipation_w,
            "recommended_reversible_pl1_w": recommended_reversible_pl1_w,
            "recommended_reversible_pl2_w": recommended_reversible_pl2_w,
            "active_burst_throttle": active_burst_throttle,
            "advisory_only": advisory_only,
            "live_actuator_writes": live_actuator_writes,
            "action_advisory": action_advisory,
            "evidence": evidence,
        },
    )


def _build_rapl_thermal_finding(
    *,
    code: str,
    severity: str,
    host: str,
    ts_utc: str | None,
    title: str,
    detail: str,
    pl1_w: float,
    pl2_w: float,
    rated_tdp_w: float,
    cooler_dissipation_w: float,
    recommended_reversible_pl1_w: float,
    recommended_reversible_pl2_w: float,
    active_burst_throttle: bool,
    evidence: Mapping[str, Any],
    action_advisory: str = ACTION_ADVISORY_RAPL_REVERSIBLE_CAP,
) -> RaplThermalFinding:
    norm_host = _require_non_empty_str(host, field_name="host")
    norm_ts = _parse_strict_utc(ts_utc, field_name="ts_utc")[0] if ts_utc is not None else None
    norm_title = _require_non_empty_str(title, field_name="title")
    norm_detail = _require_non_empty_str(detail, field_name="detail")
    norm_action = _require_non_empty_str(action_advisory, field_name="action_advisory")
    frozen_ev = _deep_freeze_evidence(evidence)
    digest = _compute_rapl_digest(
        code=code,
        severity=severity,
        host=norm_host,
        ts_utc=norm_ts,
        title=norm_title,
        detail=norm_detail,
        pl1_w=float(pl1_w),
        pl2_w=float(pl2_w),
        rated_tdp_w=float(rated_tdp_w),
        cooler_dissipation_w=float(cooler_dissipation_w),
        recommended_reversible_pl1_w=float(recommended_reversible_pl1_w),
        recommended_reversible_pl2_w=float(recommended_reversible_pl2_w),
        active_burst_throttle=active_burst_throttle,
        advisory_only=True,
        live_actuator_writes=0,
        action_advisory=norm_action,
        evidence=frozen_ev,
    )
    return RaplThermalFinding(
        code=code,
        severity=severity,
        host=norm_host,
        ts_utc=norm_ts,
        title=norm_title,
        detail=norm_detail,
        pl1_w=float(pl1_w),
        pl2_w=float(pl2_w),
        rated_tdp_w=float(rated_tdp_w),
        cooler_dissipation_w=float(cooler_dissipation_w),
        recommended_reversible_pl1_w=float(recommended_reversible_pl1_w),
        recommended_reversible_pl2_w=float(recommended_reversible_pl2_w),
        active_burst_throttle=active_burst_throttle,
        advisory_only=True,
        live_actuator_writes=0,
        action_advisory=norm_action,
        evidence=frozen_ev,
        integrity_sha256=digest,
    )


def _dedup_rapl_samples(samples: Sequence[RaplBurstSample]) -> list[tuple[float, RaplBurstSample]]:
    merged: dict[float, RaplBurstSample] = {}
    for sample in samples:
        ep = sample.epoch_s
        prev = merged.get(ep)
        if prev is None:
            merged[ep] = sample
        else:
            merged[ep] = RaplBurstSample(
                ts_utc=sample.ts_utc,
                temp_c=max(prev.temp_c, sample.temp_c),
                fan_pct=max(prev.fan_pct, sample.fan_pct),
                rapl_pkg_w=max(prev.rapl_pkg_w, sample.rapl_pkg_w),
                throttles_delta=max(prev.throttles_delta, sample.throttles_delta),
            )
    return [(ep, merged[ep]) for ep in sorted(merged)]


def _find_active_burst_signature(
    profile: RaplHostProfile, cfg: RaplThermalConfig
) -> dict[str, Any] | None:
    """Detect rapid thermal ramp >= ramp_rate reaching >= high_temp while fan>=95% and pkg>TDP."""
    ordered = _dedup_rapl_samples(profile.samples)
    if len(ordered) < 2:
        return None

    best_hit: dict[str, Any] | None = None
    best_key: tuple[float, float, float] | None = None
    start = 0
    for j, (peak_ep, peak) in enumerate(ordered):
        while peak_ep - ordered[start][0] > cfg.max_ramp_window_s:
            start += 1
        if (
            peak.temp_c < cfg.high_temp_c
            or peak.fan_pct < cfg.min_fan_pct
            or peak.rapl_pkg_w <= profile.rated_tdp_w
        ):
            continue
        for i in range(start, j):
            base_ep, base = ordered[i]
            dt = peak_ep - base_ep
            if dt <= 0.0:
                continue
            rate = (peak.temp_c - base.temp_c) / dt
            if rate < cfg.ramp_rate_c_per_s:
                continue
            peak_temp_r = round(peak.temp_c, 2)
            rate_r = round(rate, 4)
            cand_key = (peak_temp_r, rate_r, -peak_ep)
            if best_key is None or cand_key > best_key:
                best_key = cand_key
                best_hit = {
                    "baseline_ts_utc": base.ts_utc,
                    "baseline_temp_c": round(base.temp_c, 2),
                    "peak_ts_utc": peak.ts_utc,
                    "peak_temp_c": peak_temp_r,
                    "temp_delta_c": round(peak.temp_c - base.temp_c, 2),
                    "ramp_duration_s": round(dt, 3),
                    "ramp_rate_c_per_s": rate_r,
                    "fan_pct_at_peak": round(peak.fan_pct, 2),
                    "rapl_pkg_w_at_peak": round(peak.rapl_pkg_w, 2),
                    "pkg_over_tdp_w": round(peak.rapl_pkg_w - profile.rated_tdp_w, 2),
                    "throttles_delta_at_peak": round(peak.throttles_delta, 2),
                }

    return best_hit


def _compute_reversible_rapl_recommendations(
    profile: RaplHostProfile,
    cfg: RaplThermalConfig,
    *,
    active_burst_throttle: bool,
) -> tuple[float, float]:
    """Compute strictly conservative, reversible advisory PL1/PL2 caps."""
    safe_pl1_ceiling = min(
        profile.rated_tdp_w,
        profile.cooler_dissipation_w * cfg.pl1_cooler_headroom_ratio,
    )
    if active_burst_throttle:
        safe_pl2_ceiling = min(
            profile.cooler_dissipation_w * cfg.active_burst_pl2_cooler_ratio,
            profile.rated_tdp_w * cfg.active_burst_pl2_tdp_ratio,
        )
    else:
        safe_pl2_ceiling = min(
            profile.cooler_dissipation_w * cfg.pl2_cooler_headroom_ratio,
            profile.rated_tdp_w * cfg.static_pl2_tdp_ratio,
        )
    raw_pl2 = min(profile.pl2_w, safe_pl2_ceiling)
    raw_pl1 = min(profile.pl1_w, safe_pl1_ceiling, raw_pl2)
    rec_pl2 = math.floor(raw_pl2 * 100.0) / 100.0 if raw_pl2 >= 0.01 else raw_pl2
    rec_pl1 = math.floor(raw_pl1 * 100.0) / 100.0 if raw_pl1 >= 0.01 else raw_pl1
    if rec_pl1 > rec_pl2:
        rec_pl1 = rec_pl2
    return rec_pl1, rec_pl2


def detect_rapl_thermal_anomalies(
    hosts: Sequence[RaplHostProfile],
    config: RaplThermalConfig | None = None,
) -> tuple[RaplThermalFinding, ...]:
    """Detect BIOS/firmware RAPL limit exceedances and active burst-to-throttle thermal risks.

    Strictly read-only and advisory (``advisory_only=True``, ``live_actuator_writes=0``).
    """
    cfg = config if config is not None else RaplThermalConfig()
    if not isinstance(cfg, RaplThermalConfig):
        raise DetectorValidationError("config: expected RaplThermalConfig or None")
    if isinstance(hosts, (str, bytes)) or not isinstance(hosts, Sequence):
        raise DetectorValidationError(
            f"hosts: expected sequence of RaplHostProfile, got {type(hosts).__name__}"
        )
    validated_hosts: list[RaplHostProfile] = []
    for idx, item in enumerate(hosts):
        if not isinstance(item, RaplHostProfile):
            raise DetectorValidationError(
                f"hosts[{idx}]: expected RaplHostProfile, got {type(item).__name__}"
            )
        validated_hosts.append(item)

    findings: list[RaplThermalFinding] = []
    for profile in sorted(validated_hosts, key=lambda h: h.host):

        pl1_tdp_limit_w = profile.rated_tdp_w * cfg.max_pl1_tdp_ratio
        pl1_tdp_ratio = profile.pl1_w / profile.rated_tdp_w
        pl2_cooler_ratio = profile.pl2_w / profile.cooler_dissipation_w
        pl1_exceeds_cooler = profile.pl1_w > profile.cooler_dissipation_w
        pl2_exceeds_cooler = profile.pl2_w > profile.cooler_dissipation_w
        pl1_exceeds_tdp_ratio = profile.pl1_w > pl1_tdp_limit_w

        burst = _find_active_burst_signature(profile, cfg)
        active_burst = burst is not None

        if not (pl2_exceeds_cooler or pl1_exceeds_tdp_ratio or pl1_exceeds_cooler or active_burst):
            continue

        rec_pl1, rec_pl2 = _compute_reversible_rapl_recommendations(
            profile, cfg, active_burst_throttle=active_burst
        )
        burst_ts = burst["peak_ts_utc"] if burst is not None else None
        base_evidence: dict[str, Any] = {
            "host": profile.host,
            "pl1_w": round(profile.pl1_w, 2),
            "pl2_w": round(profile.pl2_w, 2),
            "rated_tdp_w": round(profile.rated_tdp_w, 2),
            "cooler_dissipation_w": round(profile.cooler_dissipation_w, 2),
            "pl1_tdp_ratio": round(pl1_tdp_ratio, 4),
            "max_pl1_tdp_ratio": round(cfg.max_pl1_tdp_ratio, 4),
            "pl2_cooler_ratio": round(pl2_cooler_ratio, 4),
            "pl1_exceeds_cooler": pl1_exceeds_cooler,
            "pl2_exceeds_cooler": pl2_exceeds_cooler,
            "pl1_exceeds_tdp_ratio": pl1_exceeds_tdp_ratio,
            "active_burst_throttle": active_burst,
            "burst_signature": burst,
            "recommended_reversible_pl1_w": rec_pl1,
            "recommended_reversible_pl2_w": rec_pl2,
            "advisory_only": True,
            "live_actuator_writes": 0,
            "reversibility": (
                "Advisory only (0 live sysfs/MSR writes): reversible runtime cap via "
                "intel-rapl powercap or BIOS PL1/PL2 profile."
            ),
        }

        if pl2_exceeds_cooler:
            is_crit_pl2 = (
                active_burst
                or pl1_exceeds_cooler
                or pl2_cooler_ratio >= cfg.critical_pl2_cooler_ratio
            )
            severity_pl2 = SEVERITY_CRITICAL if is_crit_pl2 else SEVERITY_WARNING
            reasons_pl2 = ["pl2_exceeds_cooler_dissipation"]
            if pl1_exceeds_cooler:
                reasons_pl2.append("pl1_exceeds_cooler_dissipation")
            if pl2_cooler_ratio >= cfg.critical_pl2_cooler_ratio:
                reasons_pl2.append("pl2_cooler_ratio_critical")
            if active_burst:
                reasons_pl2.append("active_burst_to_throttle")
            ev_pl2 = {
                **base_evidence,
                "pl2_excess_w": round(profile.pl2_w - profile.cooler_dissipation_w, 2),
                "reasons": tuple(sorted(reasons_pl2)),
            }
            findings.append(
                _build_rapl_thermal_finding(
                    code=CODE_RAPL_PL2_COOLER_EXCEEDANCE,
                    severity=severity_pl2,
                    host=profile.host,
                    ts_utc=burst_ts,
                    title=(
                        f"{profile.host} RAPL PL2 {profile.pl2_w:.1f}W exceeds "
                        f"{profile.cooler_dissipation_w:.1f}W cooler ceiling "
                        f"({pl2_cooler_ratio:.2f}x)"
                    ),
                    detail=(
                        f"{profile.host} BIOS/firmware RAPL PL2={profile.pl2_w:.1f}W exceeds "
                        f"cooler dissipation ceiling {profile.cooler_dissipation_w:.1f}W "
                        f"({pl2_cooler_ratio:.2f}x, PL1={profile.pl1_w:.1f}W vs "
                        f"TDP={profile.rated_tdp_w:.1f}W)"
                        + (
                            f"; active burst reached {burst['peak_temp_c']:.1f}°C at "
                            f"{burst['ramp_rate_c_per_s']:.2f}°C/s with fan {burst['fan_pct_at_peak']:.1f}% "
                            f"and pkg {burst['rapl_pkg_w_at_peak']:.1f}W"
                            if burst is not None
                            else ""
                        )
                        + f". Advisory reversible cap: PL1={rec_pl1:.1f}W, PL2={rec_pl2:.1f}W "
                        "(advisory_only=True, live_actuator_writes=0)."
                    ),
                    pl1_w=profile.pl1_w,
                    pl2_w=profile.pl2_w,
                    rated_tdp_w=profile.rated_tdp_w,
                    cooler_dissipation_w=profile.cooler_dissipation_w,
                    recommended_reversible_pl1_w=rec_pl1,
                    recommended_reversible_pl2_w=rec_pl2,
                    active_burst_throttle=active_burst,
                    evidence=ev_pl2,
                )
            )

        if pl1_exceeds_tdp_ratio or pl1_exceeds_cooler or active_burst:
            is_crit_risk = (
                active_burst or pl1_exceeds_cooler or pl1_tdp_ratio >= cfg.critical_pl1_tdp_ratio
            )
            severity_risk = SEVERITY_CRITICAL if is_crit_risk else SEVERITY_WARNING
            reasons_risk: list[str] = []
            if pl1_exceeds_tdp_ratio:
                reasons_risk.append("pl1_exceeds_rated_tdp_ratio")
            if pl1_tdp_ratio >= cfg.critical_pl1_tdp_ratio:
                reasons_risk.append("pl1_tdp_ratio_critical")
            if pl1_exceeds_cooler:
                reasons_risk.append("pl1_exceeds_cooler_dissipation")
            if active_burst:
                reasons_risk.append("active_burst_to_throttle")
            ev_risk = {
                **base_evidence,
                "pl1_excess_over_tdp_limit_w": round(max(0.0, profile.pl1_w - pl1_tdp_limit_w), 2),
                "reasons": tuple(sorted(reasons_risk)),
            }
            if active_burst and burst is not None:
                title_risk = (
                    f"{profile.host} uncapped RAPL burst-to-throttle: "
                    f"{burst['peak_temp_c']:.1f}°C ({burst['ramp_rate_c_per_s']:.2f}°C/s) "
                    f"at {burst['fan_pct_at_peak']:.0f}% fan & {burst['rapl_pkg_w_at_peak']:.1f}W"
                )
            else:
                title_risk = (
                    f"{profile.host} RAPL PL1 {profile.pl1_w:.1f}W exceeds "
                    f"{cfg.max_pl1_tdp_ratio:.2f}x rated TDP ({profile.rated_tdp_w:.1f}W)"
                )
            findings.append(
                _build_rapl_thermal_finding(
                    code=CODE_RAPL_UNCAPPED_THERMAL_RISK,
                    severity=severity_risk,
                    host=profile.host,
                    ts_utc=burst_ts,
                    title=title_risk,
                    detail=(
                        f"{profile.host} RAPL uncapped thermal risk (PL1={profile.pl1_w:.1f}W, "
                        f"PL2={profile.pl2_w:.1f}W, TDP={profile.rated_tdp_w:.1f}W, "
                        f"cooler={profile.cooler_dissipation_w:.1f}W; reasons: "
                        f"{', '.join(sorted(reasons_risk))})"
                        + (
                            f"; burst ramped +{burst['temp_delta_c']:.1f}°C in "
                            f"{burst['ramp_duration_s']:.1f}s ({burst['ramp_rate_c_per_s']:.2f}°C/s) "
                            f"to {burst['peak_temp_c']:.1f}°C at fan {burst['fan_pct_at_peak']:.1f}% "
                            f"and RAPL pkg {burst['rapl_pkg_w_at_peak']:.1f}W"
                            if burst is not None
                            else ""
                        )
                        + f". Advisory reversible cap: PL1={rec_pl1:.1f}W, PL2={rec_pl2:.1f}W "
                        "(advisory_only=True, live_actuator_writes=0)."
                    ),
                    pl1_w=profile.pl1_w,
                    pl2_w=profile.pl2_w,
                    rated_tdp_w=profile.rated_tdp_w,
                    cooler_dissipation_w=profile.cooler_dissipation_w,
                    recommended_reversible_pl1_w=rec_pl1,
                    recommended_reversible_pl2_w=rec_pl2,
                    active_burst_throttle=active_burst,
                    evidence=ev_risk,
                )
            )

    sev_rank = {SEVERITY_CRITICAL: 0, SEVERITY_WARNING: 1}
    findings.sort(key=lambda f: (sev_rank[f.severity], f.host, f.code))
    return tuple(findings)


# ============================================================================
# Detector 2: UPS OL LB Runtime-Cliff & Aged-Battery Degradation
# ============================================================================


@dataclass(frozen=True)
class UpsOlLbConfig:
    """Threshold configuration for UPS OL LB runtime-cliff and aged-battery detection."""

    default_battery_runtime_low_s: float = 120.0
    runtime_margin_s: float = 30.0
    max_battery_age_years: float = 5.0
    max_degraded_peer_ratio: float = 0.50
    max_degraded_nominal_ratio: float = 0.50
    critical_capacity_ratio: float = 0.30
    full_charge_trap_pct: float = 95.0
    min_charge_pct_for_capacity_check: float = 90.0
    min_load_pct_for_normalization: float = 5.0
    max_peer_nominal_watts_ratio: float = 2.0

    def __post_init__(self) -> None:
        rt_low = _require_finite_float(
            self.default_battery_runtime_low_s,
            field_name="default_battery_runtime_low_s",
            exclusive_min=0.0,
        )
        margin = _require_finite_float(
            self.runtime_margin_s, field_name="runtime_margin_s", min_value=0.0
        )
        max_age = _require_finite_float(
            self.max_battery_age_years,
            field_name="max_battery_age_years",
            exclusive_min=0.0,
        )
        peer_ratio = _require_finite_float(
            self.max_degraded_peer_ratio,
            field_name="max_degraded_peer_ratio",
            exclusive_min=0.0,
            max_value=0.99,
        )
        nom_ratio = _require_finite_float(
            self.max_degraded_nominal_ratio,
            field_name="max_degraded_nominal_ratio",
            exclusive_min=0.0,
            max_value=0.99,
        )
        crit_ratio = _require_finite_float(
            self.critical_capacity_ratio,
            field_name="critical_capacity_ratio",
            exclusive_min=0.0,
            max_value=min(peer_ratio, nom_ratio),
        )
        full_trap = _require_finite_float(
            self.full_charge_trap_pct,
            field_name="full_charge_trap_pct",
            exclusive_min=0.0,
            max_value=100.0,
        )
        min_chg = _require_finite_float(
            self.min_charge_pct_for_capacity_check,
            field_name="min_charge_pct_for_capacity_check",
            exclusive_min=0.0,
            max_value=100.0,
        )
        min_load = _require_finite_float(
            self.min_load_pct_for_normalization,
            field_name="min_load_pct_for_normalization",
            exclusive_min=0.0,
            max_value=100.0,
        )
        watts_ratio = _require_finite_float(
            self.max_peer_nominal_watts_ratio,
            field_name="max_peer_nominal_watts_ratio",
            min_value=1.0,
        )
        object.__setattr__(self, "default_battery_runtime_low_s", rt_low)
        object.__setattr__(self, "runtime_margin_s", margin)
        object.__setattr__(self, "max_battery_age_years", max_age)
        object.__setattr__(self, "max_degraded_peer_ratio", peer_ratio)
        object.__setattr__(self, "max_degraded_nominal_ratio", nom_ratio)
        object.__setattr__(self, "critical_capacity_ratio", crit_ratio)
        object.__setattr__(self, "full_charge_trap_pct", full_trap)
        object.__setattr__(self, "min_charge_pct_for_capacity_check", min_chg)
        object.__setattr__(self, "min_load_pct_for_normalization", min_load)
        object.__setattr__(self, "max_peer_nominal_watts_ratio", watts_ratio)


@dataclass(frozen=True)
class UpsBatterySnapshot:
    """One validated direct NUT UPS battery/runtime observation."""

    ups_id: str
    observed_utc: str
    ups_status: str
    battery_charge_pct: float | None = None
    battery_runtime_s: float | None = None
    load_pct: float | None = None
    battery_runtime_low_s: float | None = None
    nominal_runtime_s: float | None = None
    nominal_load_pct: float = 100.0
    battery_mfr_date: str | None = None
    peer_group: str | None = None
    nominal_watts: float | None = None

    def __post_init__(self) -> None:
        uid = _require_non_empty_str(self.ups_id, field_name="ups_id")
        canon_ts, epoch = _parse_strict_utc(self.observed_utc, field_name="observed_utc")
        obs_date = datetime.fromtimestamp(epoch, tz=UTC).date()
        tokens = parse_ups_status_tokens(self.ups_status, field_name="ups_status")
        charge = _require_optional_finite_float(
            self.battery_charge_pct,
            field_name="battery_charge_pct",
            min_value=0.0,
            max_value=100.0,
        )
        runtime = _require_optional_finite_float(
            self.battery_runtime_s, field_name="battery_runtime_s", min_value=0.0
        )
        load = _require_optional_finite_float(self.load_pct, field_name="load_pct", min_value=0.0)
        rt_low = _require_optional_finite_float(
            self.battery_runtime_low_s,
            field_name="battery_runtime_low_s",
            exclusive_min=0.0,
        )
        nom_rt = _require_optional_finite_float(
            self.nominal_runtime_s, field_name="nominal_runtime_s", exclusive_min=0.0
        )
        nom_load = _require_finite_float(
            self.nominal_load_pct,
            field_name="nominal_load_pct",
            exclusive_min=0.0,
            max_value=100.0,
        )
        mfr_iso: str | None = None
        if self.battery_mfr_date is not None:
            mfr_iso = parse_battery_mfr_date(
                self.battery_mfr_date,
                field_name="battery_mfr_date",
                observed_date=obs_date,
            ).isoformat()
        peer_grp = _require_optional_non_empty_str(self.peer_group, field_name="peer_group")
        nom_watts = _require_optional_finite_float(
            self.nominal_watts, field_name="nominal_watts", exclusive_min=0.0
        )

        object.__setattr__(self, "ups_id", uid)
        object.__setattr__(self, "observed_utc", canon_ts)
        object.__setattr__(self, "ups_status", _canonicalize_nut_status(tokens))
        object.__setattr__(self, "battery_charge_pct", charge)
        object.__setattr__(self, "battery_runtime_s", runtime)
        object.__setattr__(self, "load_pct", load)
        object.__setattr__(self, "battery_runtime_low_s", rt_low)
        object.__setattr__(self, "nominal_runtime_s", nom_rt)
        object.__setattr__(self, "nominal_load_pct", nom_load)
        object.__setattr__(self, "battery_mfr_date", mfr_iso)
        object.__setattr__(self, "peer_group", peer_grp)
        object.__setattr__(self, "nominal_watts", nom_watts)

    @property
    def status_tokens(self) -> frozenset[str]:
        return frozenset(self.ups_status.split())

    @property
    def observed_epoch(self) -> float:
        return parse_utc_timestamp(self.observed_utc, field_name="observed_utc")

    @property
    def observed_date(self) -> date:
        return datetime.fromtimestamp(self.observed_epoch, tz=UTC).date()

    @property
    def normalized_runtime_100pct_s(self) -> float | None:
        if self.battery_runtime_s is None or self.load_pct is None or self.load_pct <= 0.0:
            return None
        return self.battery_runtime_s * (self.load_pct / 100.0)

    @property
    def nominal_normalized_100pct_s(self) -> float | None:
        if self.nominal_runtime_s is None:
            return None
        return self.nominal_runtime_s * (self.nominal_load_pct / 100.0)

    @property
    def battery_age_years(self) -> float | None:
        if self.battery_mfr_date is None:
            return None
        mfr = date.fromisoformat(self.battery_mfr_date)
        return (self.observed_date - mfr).days / _DAYS_PER_YEAR


@dataclass(frozen=True)
class UpsBatteryFinding:
    """Strictly advisory, tamper-evident UPS OL LB / OB LB / aged-battery finding."""

    code: str
    severity: str
    ups_id: str
    ts_utc: str
    title: str
    detail: str
    ups_status: str
    power_source_state: str  # "OL" | "OB" | "OTHER"
    on_wall_power: bool
    on_battery: bool
    power_outage_in_progress: bool
    action_advisory: str
    battery_charge_pct: float | None
    battery_runtime_s: float | None
    battery_runtime_low_s: float
    load_pct: float | None
    advisory_only: bool = True
    live_actuator_writes: int = 0
    evidence: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    integrity_sha256: str = ""

    def __post_init__(self) -> None:
        if self.code not in UPS_BATTERY_HEALTH_CODES:
            raise DetectorIntegrityError(
                f"code: invalid UPS battery finding code {self.code!r}; "
                f"expected one of {UPS_BATTERY_HEALTH_CODES}"
            )
        if self.severity not in VALID_DETECTOR_SEVERITIES:
            raise DetectorIntegrityError(
                f"severity: invalid value {self.severity!r}; expected WARNING or CRITICAL"
            )
        uid = _require_non_empty_str(self.ups_id, field_name="ups_id")
        ts_utc, _ = _parse_strict_utc(self.ts_utc, field_name="ts_utc")
        title = _require_non_empty_str(self.title, field_name="title")
        detail = _require_non_empty_str(self.detail, field_name="detail")
        tokens = parse_ups_status_tokens(self.ups_status, field_name="ups_status")
        canonical_status = _canonicalize_nut_status(tokens)
        action = _require_non_empty_str(self.action_advisory, field_name="action_advisory")
        on_wall = _require_exact_bool(self.on_wall_power, field_name="on_wall_power")
        on_batt = _require_exact_bool(self.on_battery, field_name="on_battery")
        outage = _require_exact_bool(
            self.power_outage_in_progress, field_name="power_outage_in_progress"
        )
        charge = _require_optional_finite_float(
            self.battery_charge_pct,
            field_name="battery_charge_pct",
            min_value=0.0,
            max_value=100.0,
        )
        runtime = _require_optional_finite_float(
            self.battery_runtime_s, field_name="battery_runtime_s", min_value=0.0
        )
        rt_low = _require_finite_float(
            self.battery_runtime_low_s,
            field_name="battery_runtime_low_s",
            exclusive_min=0.0,
        )
        load = _require_optional_finite_float(self.load_pct, field_name="load_pct", min_value=0.0)
        _require_advisory_safety(self.advisory_only, self.live_actuator_writes)

        if on_wall and on_batt:
            raise DetectorIntegrityError("on_wall_power and on_battery cannot both be True")
        if self.power_source_state not in {"OL", "OB", "OTHER"}:
            raise DetectorIntegrityError(
                f"power_source_state must be 'OL', 'OB', or 'OTHER', got {self.power_source_state!r}"
            )
        if on_wall and (self.power_source_state != "OL" or outage):
            raise DetectorIntegrityError(
                "on_wall_power=True requires power_source_state='OL' and power_outage_in_progress=False"
            )
        if on_batt and (self.power_source_state != "OB" or not outage):
            raise DetectorIntegrityError(
                "on_battery=True requires power_source_state='OB' and power_outage_in_progress=True"
            )

        # Strict OL LB vs OB LB separation & severity floor invariants.
        if self.code == CODE_UPS_OL_LB_RUNTIME_CLIFF:
            if not on_wall or on_batt or outage or self.power_source_state != "OL":
                raise DetectorIntegrityError(
                    "UPS_OL_LB_RUNTIME_CLIFF must keep on_wall_power=True, on_battery=False, "
                    "power_outage_in_progress=False, and power_source_state='OL'"
                )
            if "OL" not in tokens or "OB" in tokens:
                raise DetectorIntegrityError(
                    "UPS_OL_LB_RUNTIME_CLIFF requires OL status without OB"
                )
            if "LB" not in tokens and runtime is None:
                raise DetectorIntegrityError(
                    "UPS_OL_LB_RUNTIME_CLIFF without LB token requires battery_runtime_s"
                )
            if (
                (runtime is not None and runtime <= rt_low)
                or ("LB" in tokens and runtime is None)
            ) and self.severity != SEVERITY_CRITICAL:
                raise DetectorIntegrityError(
                    "UPS_OL_LB_RUNTIME_CLIFF with battery_runtime_s <= battery_runtime_low_s "
                    "or OL LB with unreported runtime must have CRITICAL severity"
                )
        elif self.code == CODE_UPS_OB_LB_POWER_LOSS:
            if on_wall or not on_batt or not outage or self.power_source_state != "OB":
                raise DetectorIntegrityError(
                    "UPS_OB_LB_POWER_LOSS must keep on_wall_power=False, on_battery=True, "
                    "power_outage_in_progress=True, and power_source_state='OB'"
                )
            if "OB" not in tokens:
                raise DetectorIntegrityError("UPS_OB_LB_POWER_LOSS requires OB status")
            if "LB" not in tokens and (runtime is None or runtime > rt_low):
                raise DetectorIntegrityError(
                    "UPS_OB_LB_POWER_LOSS requires LB token or battery_runtime_s <= battery_runtime_low_s"
                )
            if self.severity != SEVERITY_CRITICAL:
                raise DetectorIntegrityError("UPS_OB_LB_POWER_LOSS must have CRITICAL severity")

        if not isinstance(self.evidence, Mapping):
            raise DetectorIntegrityError("evidence: expected mapping")
        frozen_ev = _deep_freeze_evidence(self.evidence)
        if frozen_ev.get("advisory_only") is not True:
            raise DetectorIntegrityError("evidence.advisory_only must be strictly True")
        if (
            type(frozen_ev.get("live_actuator_writes")) is not int
            or frozen_ev.get("live_actuator_writes") != 0
        ):
            raise DetectorIntegrityError("evidence.live_actuator_writes must be exact integer 0")
        if frozen_ev.get("ups_id") != uid:
            raise DetectorIntegrityError("evidence.ups_id must match finding ups_id")
        if frozen_ev.get("ups_status") != canonical_status:
            raise DetectorIntegrityError("evidence.ups_status must match finding ups_status")
        if frozen_ev.get("on_wall_power") is not on_wall:
            raise DetectorIntegrityError("evidence.on_wall_power must match finding on_wall_power")
        if frozen_ev.get("on_battery") is not on_batt:
            raise DetectorIntegrityError("evidence.on_battery must match finding on_battery")
        if frozen_ev.get("power_outage_in_progress") is not outage:
            raise DetectorIntegrityError(
                "evidence.power_outage_in_progress must match finding power_outage_in_progress"
            )
        if frozen_ev.get("power_source_state") != self.power_source_state:
            raise DetectorIntegrityError(
                "evidence.power_source_state must match finding power_source_state"
            )
        expected_charge = round(charge, 2) if charge is not None else None
        expected_runtime = round(runtime, 2) if runtime is not None else None
        expected_load = round(load, 2) if load is not None else None
        if frozen_ev.get("battery_charge_pct") != expected_charge:
            raise DetectorIntegrityError(
                "evidence.battery_charge_pct must match finding battery_charge_pct"
            )
        if frozen_ev.get("battery_runtime_s") != expected_runtime:
            raise DetectorIntegrityError(
                "evidence.battery_runtime_s must match finding battery_runtime_s"
            )
        if frozen_ev.get("battery_runtime_low_s") != round(rt_low, 2):
            raise DetectorIntegrityError(
                "evidence.battery_runtime_low_s must match finding battery_runtime_low_s"
            )
        if frozen_ev.get("load_pct") != expected_load:
            raise DetectorIntegrityError("evidence.load_pct must match finding load_pct")
        if self.code == CODE_UPS_AGED_BATTERY_DEGRADATION:
            ev_reasons = frozen_ev.get("reasons")
            crit_cap_raw = frozen_ev.get("critical_capacity_ratio")
            crit_cap = (
                0.30
                if crit_cap_raw is None
                else _require_integrity_finite_float(
                    crit_cap_raw,
                    field_name="evidence.critical_capacity_ratio",
                    exclusive_min=0.0,
                    max_value=0.99,
                )
            )
            if (
                "severe_capacity_loss" in frozen_ev
                and not isinstance(frozen_ev["severe_capacity_loss"], bool)
            ):
                raise DetectorIntegrityError("evidence.severe_capacity_loss must be a bool")
            severe_flag = frozen_ev.get("severe_capacity_loss") is True
            peer_ratio_raw = frozen_ev.get("peer_capacity_ratio")
            nom_ratio_raw = frozen_ev.get("nominal_capacity_ratio")
            peer_ratio = (
                _require_integrity_finite_float(
                    peer_ratio_raw,
                    field_name="evidence.peer_capacity_ratio",
                    min_value=0.0,
                )
                if peer_ratio_raw is not None
                else None
            )
            nom_ratio = (
                _require_integrity_finite_float(
                    nom_ratio_raw,
                    field_name="evidence.nominal_capacity_ratio",
                    min_value=0.0,
                )
                if nom_ratio_raw is not None
                else None
            )
            peer_severe = peer_ratio is not None and peer_ratio <= crit_cap
            nom_severe = nom_ratio is not None and nom_ratio <= crit_cap
            if (severe_flag or peer_severe or nom_severe) and self.severity != SEVERITY_CRITICAL:
                raise DetectorIntegrityError(
                    "UPS_AGED_BATTERY_DEGRADATION with severe capacity loss "
                    "(capacity ratio <= critical_capacity_ratio) must have CRITICAL severity"
                )
            if (peer_severe or nom_severe) and frozen_ev.get("severe_capacity_loss") is False:
                raise DetectorIntegrityError(
                    "evidence.severe_capacity_loss cannot be False when "
                    "capacity ratio <= critical_capacity_ratio"
                )
            if isinstance(ev_reasons, tuple) and "battery_age_exceeded" in ev_reasons:
                has_cap_deg = (
                    "below_peer_normalized_runtime" in ev_reasons
                    or "below_nominal_runtime" in ev_reasons
                    or (runtime is not None and runtime <= rt_low)
                    or frozen_ev.get("ol_runtime_cliff_present") is True
                )
                if has_cap_deg and self.severity != SEVERITY_CRITICAL:
                    raise DetectorIntegrityError(
                        "UPS_AGED_BATTERY_DEGRADATION combining age exceedance with "
                        "capacity degradation or low runtime must have CRITICAL severity"
                    )

        object.__setattr__(self, "ups_id", uid)
        object.__setattr__(self, "ts_utc", ts_utc)
        object.__setattr__(self, "title", title)
        object.__setattr__(self, "detail", detail)
        object.__setattr__(self, "ups_status", canonical_status)
        object.__setattr__(self, "action_advisory", action)
        object.__setattr__(self, "battery_charge_pct", charge)
        object.__setattr__(self, "battery_runtime_s", runtime)
        object.__setattr__(self, "battery_runtime_low_s", rt_low)
        object.__setattr__(self, "load_pct", load)
        object.__setattr__(self, "evidence", frozen_ev)

        expected = self._compute_expected_digest()
        if not isinstance(self.integrity_sha256, str) or not self.integrity_sha256:
            raise DetectorIntegrityError(
                "integrity_sha256 must be a non-empty 64-hex SHA-256 seal; "
                "empty digest / silent resealing is forbidden"
            )
        if _SHA256_HEX_RE.match(self.integrity_sha256) is None:
            raise DetectorIntegrityError("integrity_sha256 has invalid hex format")
        if self.integrity_sha256 != expected:
            raise DetectorIntegrityError(
                "UPS battery finding integrity_sha256 mismatch: tampering detected"
            )

    def _compute_expected_digest(self) -> str:
        return _compute_ups_digest(
            code=self.code,
            severity=self.severity,
            ups_id=self.ups_id,
            ts_utc=self.ts_utc,
            title=self.title,
            detail=self.detail,
            ups_status=self.ups_status,
            power_source_state=self.power_source_state,
            on_wall_power=self.on_wall_power,
            on_battery=self.on_battery,
            power_outage_in_progress=self.power_outage_in_progress,
            action_advisory=self.action_advisory,
            battery_charge_pct=self.battery_charge_pct,
            battery_runtime_s=self.battery_runtime_s,
            battery_runtime_low_s=self.battery_runtime_low_s,
            load_pct=self.load_pct,
            advisory_only=self.advisory_only,
            live_actuator_writes=self.live_actuator_writes,
            evidence=self.evidence,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "ups_id": self.ups_id,
            "ts_utc": self.ts_utc,
            "title": self.title,
            "detail": self.detail,
            "ups_status": self.ups_status,
            "power_source_state": self.power_source_state,
            "on_wall_power": self.on_wall_power,
            "on_battery": self.on_battery,
            "power_outage_in_progress": self.power_outage_in_progress,
            "action_advisory": self.action_advisory,
            "battery_charge_pct": self.battery_charge_pct,
            "battery_runtime_s": self.battery_runtime_s,
            "battery_runtime_low_s": self.battery_runtime_low_s,
            "load_pct": self.load_pct,
            "advisory_only": self.advisory_only,
            "live_actuator_writes": self.live_actuator_writes,
            "evidence": _thaw_evidence(self.evidence),
            "integrity_sha256": self.integrity_sha256,
        }


def _compute_ups_digest(
    *,
    code: str,
    severity: str,
    ups_id: str,
    ts_utc: str,
    title: str,
    detail: str,
    ups_status: str,
    power_source_state: str,
    on_wall_power: bool,
    on_battery: bool,
    power_outage_in_progress: bool,
    action_advisory: str,
    battery_charge_pct: float | None,
    battery_runtime_s: float | None,
    battery_runtime_low_s: float,
    load_pct: float | None,
    advisory_only: bool,
    live_actuator_writes: int,
    evidence: Mapping[str, Any],
) -> str:
    return _compute_digest(
        _UPS_FINDING_DOMAIN,
        {
            "code": code,
            "severity": severity,
            "ups_id": ups_id,
            "ts_utc": ts_utc,
            "title": title,
            "detail": detail,
            "ups_status": ups_status,
            "power_source_state": power_source_state,
            "on_wall_power": on_wall_power,
            "on_battery": on_battery,
            "power_outage_in_progress": power_outage_in_progress,
            "action_advisory": action_advisory,
            "battery_charge_pct": battery_charge_pct,
            "battery_runtime_s": battery_runtime_s,
            "battery_runtime_low_s": battery_runtime_low_s,
            "load_pct": load_pct,
            "advisory_only": advisory_only,
            "live_actuator_writes": live_actuator_writes,
            "evidence": evidence,
        },
    )


def _build_ups_battery_finding(
    *,
    code: str,
    severity: str,
    ups_id: str,
    ts_utc: str,
    title: str,
    detail: str,
    ups_status: str,
    power_source_state: str,
    on_wall_power: bool,
    on_battery: bool,
    power_outage_in_progress: bool,
    action_advisory: str,
    battery_charge_pct: float | None,
    battery_runtime_s: float | None,
    battery_runtime_low_s: float,
    load_pct: float | None,
    evidence: Mapping[str, Any],
) -> UpsBatteryFinding:
    norm_uid = _require_non_empty_str(ups_id, field_name="ups_id")
    norm_ts, _ = _parse_strict_utc(ts_utc, field_name="ts_utc")
    norm_title = _require_non_empty_str(title, field_name="title")
    norm_detail = _require_non_empty_str(detail, field_name="detail")
    norm_status = _canonicalize_nut_status(
        parse_ups_status_tokens(ups_status, field_name="ups_status")
    )
    norm_action = _require_non_empty_str(action_advisory, field_name="action_advisory")
    norm_charge = float(battery_charge_pct) if battery_charge_pct is not None else None
    norm_runtime = float(battery_runtime_s) if battery_runtime_s is not None else None
    norm_load = float(load_pct) if load_pct is not None else None
    frozen_ev = _deep_freeze_evidence(evidence)
    digest = _compute_ups_digest(
        code=code,
        severity=severity,
        ups_id=norm_uid,
        ts_utc=norm_ts,
        title=norm_title,
        detail=norm_detail,
        ups_status=norm_status,
        power_source_state=power_source_state,
        on_wall_power=on_wall_power,
        on_battery=on_battery,
        power_outage_in_progress=power_outage_in_progress,
        action_advisory=norm_action,
        battery_charge_pct=norm_charge,
        battery_runtime_s=norm_runtime,
        battery_runtime_low_s=float(battery_runtime_low_s),
        load_pct=norm_load,
        advisory_only=True,
        live_actuator_writes=0,
        evidence=frozen_ev,
    )
    return UpsBatteryFinding(
        code=code,
        severity=severity,
        ups_id=norm_uid,
        ts_utc=norm_ts,
        title=norm_title,
        detail=norm_detail,
        ups_status=norm_status,
        power_source_state=power_source_state,
        on_wall_power=on_wall_power,
        on_battery=on_battery,
        power_outage_in_progress=power_outage_in_progress,
        action_advisory=norm_action,
        battery_charge_pct=norm_charge,
        battery_runtime_s=norm_runtime,
        battery_runtime_low_s=float(battery_runtime_low_s),
        load_pct=norm_load,
        advisory_only=True,
        live_actuator_writes=0,
        evidence=frozen_ev,
        integrity_sha256=digest,
    )


def verify_finding_integrity(finding: RaplThermalFinding | UpsBatteryFinding) -> bool:
    """Deterministically verify safety invariants and SHA-256 digest of a finding."""
    if not isinstance(finding, (RaplThermalFinding, UpsBatteryFinding)):
        raise DetectorIntegrityError(
            f"Unsupported finding type for verification: {type(finding).__name__}"
        )
    if finding.advisory_only is not True:
        return False
    if type(finding.live_actuator_writes) is not int or finding.live_actuator_writes != 0:
        return False
    if not isinstance(finding.integrity_sha256, str) or not _SHA256_HEX_RE.match(
        finding.integrity_sha256
    ):
        return False
    return finding.integrity_sha256 == finding._compute_expected_digest()


def _effective_runtime_low_s(snap: UpsBatterySnapshot, cfg: UpsOlLbConfig) -> float:
    return (
        snap.battery_runtime_low_s
        if snap.battery_runtime_low_s is not None
        else cfg.default_battery_runtime_low_s
    )


def _select_capacity_rep(
    snaps: Sequence[UpsBatterySnapshot], cfg: UpsOlLbConfig
) -> UpsBatterySnapshot | None:
    """Choose the representative full-charge, loaded OL snapshot for capacity normalization."""
    eligible = [
        s
        for s in snaps
        if "OL" in s.status_tokens
        and "OB" not in s.status_tokens
        and s.battery_charge_pct is not None
        and s.battery_runtime_s is not None
        and s.load_pct is not None
        and s.battery_charge_pct >= cfg.min_charge_pct_for_capacity_check
        and s.load_pct >= cfg.min_load_pct_for_normalization
    ]
    if not eligible:
        return None
    # Worst-case normalized runtime-at-load under full charge, deterministic tie-break by epoch.
    return min(
        eligible,
        key=lambda s: (s.normalized_runtime_100pct_s or 0.0, s.observed_epoch),
    )


def _nominal_watts_compatible(a_w: float, b_w: float, max_ratio: float) -> bool:
    """Return True iff two UPS nominal wattage ratings are within ``max_ratio`` of each other."""
    lo = min(a_w, b_w)
    hi = max(a_w, b_w)
    if lo <= 0.0:
        return False
    return (hi / lo) <= max_ratio


def detect_ups_ol_lb_and_degradation(
    snapshots: Sequence[UpsBatterySnapshot],
    config: UpsOlLbConfig | None = None,
    *,
    allow_unlabelled_peer_comparison: bool = True,
) -> tuple[UpsBatteryFinding, ...]:
    """Detect UPS ``OL LB`` runtime cliffs, ``OB LB`` power loss, and aged-battery degradation.

    Distinguishes:
    - ``UPS_OL_LB_RUNTIME_CLIFF``: still on wall power (``OL`` without ``OB``); immediate
      load-shedding / pause-new-tests advisory with NO false ``OB`` outage claim.
    - ``UPS_OB_LB_POWER_LOSS``: on battery (``OB``) with ``LB`` or runtime at/below low floor;
      imminent power-loss critical alert.
    - ``UPS_AGED_BATTERY_DEGRADATION``: normalized runtime-at-load degraded vs compatible healthy
      peers (same explicit ``peer_group``, or unlabelled peers with explicit ``nominal_watts``
      within ``max_peer_nominal_watts_ratio``) or rated nominal runtime, and/or
      ``battery_mfr_date`` age >= ``max_battery_age_years``.
    """
    cfg = config if config is not None else UpsOlLbConfig()
    if not isinstance(cfg, UpsOlLbConfig):
        raise DetectorValidationError("config: expected UpsOlLbConfig or None")
    if isinstance(snapshots, (str, bytes)) or not isinstance(snapshots, Sequence):
        raise DetectorValidationError(
            f"snapshots: expected sequence of UpsBatterySnapshot, got {type(snapshots).__name__}"
        )

    by_ups: dict[str, list[UpsBatterySnapshot]] = {}
    for idx, snap in enumerate(snapshots):
        if not isinstance(snap, UpsBatterySnapshot):
            raise DetectorValidationError(
                f"snapshots[{idx}]: expected UpsBatterySnapshot, got {type(snap).__name__}"
            )
        by_ups.setdefault(snap.ups_id, []).append(snap)

    for uid in by_ups:
        by_ups[uid].sort(key=lambda s: s.observed_epoch)

    # Precompute capacity representatives per UPS for peer-group comparison.
    capacity_reps: dict[str, UpsBatterySnapshot] = {}
    for uid, snaps in by_ups.items():
        rep = _select_capacity_rep(snaps, cfg)
        if rep is not None:
            capacity_reps[uid] = rep

    # Determine peer groups. Explicit peer_group cohorts group matching labels; unlabelled UPSes
    # (peer_group is None) are ONLY eligible for unlabelled peer comparison when nominal_watts is
    # explicitly present (preventing false CRITICAL across mismatched unlabelled capacities).
    peer_groups: dict[str, list[str]] = {}
    for uid, rep in capacity_reps.items():
        if rep.peer_group is not None:
            peer_groups.setdefault(rep.peer_group, []).append(uid)
        elif allow_unlabelled_peer_comparison and rep.nominal_watts is not None:
            peer_groups.setdefault("__unlabelled_watts__", []).append(uid)

    findings: list[UpsBatteryFinding] = []

    for uid, snaps in sorted(by_ups.items()):
        # --- 1. Detect OL LB / OL runtime-margin cliff (wall power, NOT OB!) ---
        ol_candidates: list[tuple[int, float, float, UpsBatterySnapshot, tuple[str, ...]]] = []
        for s in snaps:
            tokens = s.status_tokens
            if "OL" not in tokens or "OB" in tokens:
                continue
            rt_low = _effective_runtime_low_s(s, cfg)
            has_lb = "LB" in tokens
            rt = s.battery_runtime_s
            at_or_below_low = rt is not None and rt <= rt_low
            within_margin = rt is not None and rt <= (rt_low + cfg.runtime_margin_s)
            if not (has_lb or within_margin):
                continue
            reasons: list[str] = []
            if has_lb:
                reasons.append("ol_lb_status_flag")
            if at_or_below_low:
                reasons.append("runtime_at_or_below_low_threshold")
            elif within_margin:
                reasons.append("runtime_within_safety_margin")
            if (
                s.battery_charge_pct is not None
                and s.battery_charge_pct >= cfg.full_charge_trap_pct
            ):
                reasons.append("high_charge_low_runtime_trap")
            is_crit = at_or_below_low or (has_lb and rt is None)
            sort_rt = rt if rt is not None else float("inf")
            ol_candidates.append(
                (
                    0 if is_crit else 1,
                    sort_rt,
                    s.observed_epoch,
                    s,
                    tuple(sorted(reasons)),
                )
            )

        ol_cliff_hit = False
        if ol_candidates:
            ol_cliff_hit = True
            ol_candidates.sort(key=lambda item: (item[0], item[1], item[2]))
            sev_rank, _, _, worst_ol, ol_reasons = ol_candidates[0]
            rt_low = _effective_runtime_low_s(worst_ol, cfg)
            sev_ol = SEVERITY_CRITICAL if sev_rank == 0 else SEVERITY_WARNING
            ol_rt = worst_ol.battery_runtime_s
            ol_chg = worst_ol.battery_charge_pct
            ol_ld = worst_ol.load_pct
            margin_remaining = round(ol_rt - rt_low, 2) if ol_rt is not None else None
            false_trap = (
                ol_chg is not None
                and ol_chg >= cfg.full_charge_trap_pct
                and (
                    "LB" in worst_ol.status_tokens
                    or (ol_rt is not None and ol_rt <= (rt_low + cfg.runtime_margin_s))
                )
            )
            norm_rt = worst_ol.normalized_runtime_100pct_s
            chg_title = f"{ol_chg:.0f}% charge" if ol_chg is not None else "charge unreported"
            ld_title = f"{ol_ld:.0f}% load" if ol_ld is not None else "load unreported"
            chg_det = f"{ol_chg:.1f}%" if ol_chg is not None else "unreported"
            ld_det = f"{ol_ld:.1f}%" if ol_ld is not None else "unreported"
            rt_det = f"{ol_rt:.1f}s" if ol_rt is not None else "unreported"
            margin_det = f"{margin_remaining:+.1f}s" if margin_remaining is not None else "unreported"
            if ol_rt is not None and ol_rt <= rt_low:
                ol_title = (
                    f"{uid} OL LB runtime cliff on wall power: "
                    f"{ol_rt:.0f}s <= {rt_low:.0f}s low threshold "
                    f"at {chg_title} / {ld_title}"
                )
            elif ol_rt is None:
                ol_title = (
                    f"{uid} OL LB low-battery flag on wall power "
                    f"(runtime unreported, low={rt_low:.0f}s) "
                    f"at {chg_title} / {ld_title}"
                )
            else:
                ol_title = (
                    f"{uid} OL low-runtime margin hazard on wall power: "
                    f"{ol_rt:.0f}s (low={rt_low:.0f}s, "
                    f"margin={cfg.runtime_margin_s:.0f}s) at {chg_title} / {ld_title}"
                )
            findings.append(
                _build_ups_battery_finding(
                    code=CODE_UPS_OL_LB_RUNTIME_CLIFF,
                    severity=sev_ol,
                    ups_id=uid,
                    ts_utc=worst_ol.observed_utc,
                    title=ol_title,
                    detail=(
                        f"{uid} remains ON WALL POWER (status={worst_ol.ups_status!r}, no utility OB outage) "
                        f"with battery_charge_pct={chg_det} yet estimated "
                        f"runtime is {rt_det} vs battery_runtime_low_s={rt_low:.1f}s "
                        f"(margin={margin_det}) at {ld_det} load. "
                        "Advisory: shed non-critical load immediately and pause new stress tests; "
                        "do NOT treat as an active OB utility outage "
                        "(advisory_only=True, live_actuator_writes=0)."
                    ),
                    ups_status=worst_ol.ups_status,
                    power_source_state="OL",
                    on_wall_power=True,
                    on_battery=False,
                    power_outage_in_progress=False,
                    action_advisory=ACTION_ADVISORY_OL_LB_SHED,
                    battery_charge_pct=ol_chg,
                    battery_runtime_s=ol_rt,
                    battery_runtime_low_s=rt_low,
                    load_pct=ol_ld,
                    evidence={
                        "ups_id": uid,
                        "ups_status": worst_ol.ups_status,
                        "power_source_state": "OL",
                        "on_wall_power": True,
                        "on_battery": False,
                        "power_outage_in_progress": False,
                        "battery_charge_pct": round(ol_chg, 2) if ol_chg is not None else None,
                        "battery_runtime_s": round(ol_rt, 2) if ol_rt is not None else None,
                        "battery_runtime_low_s": round(rt_low, 2),
                        "runtime_margin_s": round(cfg.runtime_margin_s, 2),
                        "runtime_above_low_s": margin_remaining,
                        "load_pct": round(ol_ld, 2) if ol_ld is not None else None,
                        "normalized_runtime_100pct_s": (
                            round(norm_rt, 2) if norm_rt is not None else None
                        ),
                        "false_high_charge_trap": false_trap,
                        "reasons": ol_reasons,
                        "action_advisory": ACTION_ADVISORY_OL_LB_SHED,
                        "advisory_only": True,
                        "live_actuator_writes": 0,
                    },
                )
            )

        # --- 2. Detect OB LB imminent power-loss critical alert (distinct from OL LB!) ---
        ob_candidates: list[tuple[float, float, UpsBatterySnapshot, tuple[str, ...]]] = []
        for s in snaps:
            tokens = s.status_tokens
            if "OB" not in tokens:
                continue
            rt_low = _effective_runtime_low_s(s, cfg)
            has_lb = "LB" in tokens
            rt = s.battery_runtime_s
            at_or_below_low = rt is not None and rt <= rt_low
            if not (has_lb or at_or_below_low):
                continue
            reasons = []
            if has_lb:
                reasons.append("ob_lb_status_flag")
            if at_or_below_low:
                reasons.append("on_battery_runtime_at_or_below_low_threshold")
            sort_rt = rt if rt is not None else float("inf")
            ob_candidates.append((sort_rt, s.observed_epoch, s, tuple(sorted(reasons))))

        if ob_candidates:
            ob_candidates.sort(key=lambda item: (item[0], item[1]))
            _, _, worst_ob, ob_reasons = ob_candidates[0]
            rt_low = _effective_runtime_low_s(worst_ob, cfg)
            ob_rt = worst_ob.battery_runtime_s
            ob_chg = worst_ob.battery_charge_pct
            ob_ld = worst_ob.load_pct
            ob_rt_title = f"{ob_rt:.0f}s remaining" if ob_rt is not None else "runtime unreported"
            ob_chg_title = f"{ob_chg:.0f}% charge" if ob_chg is not None else "charge unreported"
            ob_ld_title = f"{ob_ld:.0f}% load" if ob_ld is not None else "load unreported"
            ob_rt_det = f"{ob_rt:.1f}s" if ob_rt is not None else "unreported"
            ob_chg_det = f"{ob_chg:.1f}%" if ob_chg is not None else "unreported"
            ob_ld_det = f"{ob_ld:.1f}%" if ob_ld is not None else "unreported"
            findings.append(
                _build_ups_battery_finding(
                    code=CODE_UPS_OB_LB_POWER_LOSS,
                    severity=SEVERITY_CRITICAL,
                    ups_id=uid,
                    ts_utc=worst_ob.observed_utc,
                    title=(
                        f"{uid} IMMINENT POWER LOSS (OB LB): "
                        f"{ob_rt_title} at {ob_chg_title} / {ob_ld_title}"
                    ),
                    detail=(
                        f"{uid} is ON BATTERY with low battery (status={worst_ob.ups_status!r}), "
                        f"estimated runtime {ob_rt_det} vs low threshold "
                        f"{rt_low:.1f}s at {ob_chg_det} charge and "
                        f"{ob_ld_det} load. Imminent power-loss emergency shutdown "
                        "advisory (advisory_only=True, live_actuator_writes=0)."
                    ),
                    ups_status=worst_ob.ups_status,
                    power_source_state="OB",
                    on_wall_power=False,
                    on_battery=True,
                    power_outage_in_progress=True,
                    action_advisory=ACTION_ADVISORY_OB_LB_SHUTDOWN,
                    battery_charge_pct=ob_chg,
                    battery_runtime_s=ob_rt,
                    battery_runtime_low_s=rt_low,
                    load_pct=ob_ld,
                    evidence={
                        "ups_id": uid,
                        "ups_status": worst_ob.ups_status,
                        "power_source_state": "OB",
                        "on_wall_power": False,
                        "on_battery": True,
                        "power_outage_in_progress": True,
                        "battery_charge_pct": round(ob_chg, 2) if ob_chg is not None else None,
                        "battery_runtime_s": round(ob_rt, 2) if ob_rt is not None else None,
                        "battery_runtime_low_s": round(rt_low, 2),
                        "load_pct": round(ob_ld, 2) if ob_ld is not None else None,
                        "reasons": ob_reasons,
                        "action_advisory": ACTION_ADVISORY_OB_LB_SHUTDOWN,
                        "advisory_only": True,
                        "live_actuator_writes": 0,
                    },
                )
            )

        # --- 3. Detect Aged-Battery Degradation (peer normalized runtime / nominal / mfr age) ---
        cap_rep = capacity_reps.get(uid)
        age_snap = max(
            (s for s in snaps if s.battery_age_years is not None),
            key=lambda s: (s.battery_age_years or -1.0, s.observed_epoch),
            default=None,
        )
        age_years = age_snap.battery_age_years if age_snap is not None else None
        age_exceeded = age_years is not None and age_years >= cfg.max_battery_age_years

        peer_baseline_norm_s: float | None = None
        peer_capacity_ratio: float | None = None
        peer_ids_used: tuple[str, ...] = ()
        peer_degraded = False

        if cap_rep is not None and cap_rep.normalized_runtime_100pct_s is not None:
            if cap_rep.peer_group is not None:
                grp_key: str | None = cap_rep.peer_group
            elif allow_unlabelled_peer_comparison and cap_rep.nominal_watts is not None:
                grp_key = "__unlabelled_watts__"
            else:
                grp_key = None
            if grp_key is not None:
                candidate_peers: list[tuple[str, float, bool]] = []
                for p_uid in sorted(peer_groups.get(grp_key, [])):
                    if p_uid == uid:
                        continue
                    p_rep = capacity_reps[p_uid]
                    # Enforce nominal_watts compatibility whenever both specify wattage (and
                    # unconditionally for unlabelled cohorts).
                    if grp_key == "__unlabelled_watts__":
                        if cap_rep.nominal_watts is None or p_rep.nominal_watts is None:
                            continue
                        if not _nominal_watts_compatible(
                            cap_rep.nominal_watts,
                            p_rep.nominal_watts,
                            cfg.max_peer_nominal_watts_ratio,
                        ):
                            continue
                    elif (
                        cap_rep.nominal_watts is not None
                        and p_rep.nominal_watts is not None
                        and not _nominal_watts_compatible(
                            cap_rep.nominal_watts,
                            p_rep.nominal_watts,
                            cfg.max_peer_nominal_watts_ratio,
                        )
                    ):
                        continue
                    p_tokens = p_rep.status_tokens
                    p_low = _effective_runtime_low_s(p_rep, cfg)
                    if (
                        "LB" in p_tokens
                        or p_rep.battery_runtime_s is None
                        or p_rep.battery_runtime_s <= p_low
                    ):
                        continue
                    p_norm = p_rep.normalized_runtime_100pct_s
                    if p_norm is None or p_norm <= 0.0:
                        continue
                    p_age = p_rep.battery_age_years
                    p_is_aged = p_age is not None and p_age >= cfg.max_battery_age_years
                    candidate_peers.append((p_uid, p_norm, p_is_aged))

                # Prefer non-aged healthy peers when present; fallback to all healthy peers.
                unaged_peers = [p for p in candidate_peers if not p[2]]
                ref_peers = unaged_peers if unaged_peers else candidate_peers
                if ref_peers:
                    peer_baseline_norm_s = float(median(p[1] for p in ref_peers))
                    peer_ids_used = tuple(p[0] for p in ref_peers)
                    if peer_baseline_norm_s > 0.0:
                        peer_capacity_ratio = (
                            cap_rep.normalized_runtime_100pct_s / peer_baseline_norm_s
                        )
                        peer_degraded = peer_capacity_ratio <= cfg.max_degraded_peer_ratio

        nominal_norm_s: float | None = None
        nominal_capacity_ratio: float | None = None
        nominal_degraded = False
        if (
            cap_rep is not None
            and cap_rep.normalized_runtime_100pct_s is not None
            and cap_rep.nominal_normalized_100pct_s is not None
            and cap_rep.nominal_normalized_100pct_s > 0.0
        ):
            nominal_norm_s = cap_rep.nominal_normalized_100pct_s
            nominal_capacity_ratio = cap_rep.normalized_runtime_100pct_s / nominal_norm_s
            nominal_degraded = nominal_capacity_ratio <= cfg.max_degraded_nominal_ratio

        if peer_degraded or nominal_degraded or age_exceeded:
            ref_snap = cap_rep if cap_rep is not None else (age_snap or snaps[-1])
            rt_low = _effective_runtime_low_s(ref_snap, cfg)
            ref_rt = ref_snap.battery_runtime_s
            ref_chg = ref_snap.battery_charge_pct
            ref_ld = ref_snap.load_pct
            tokens = ref_snap.status_tokens
            is_ol = "OL" in tokens and "OB" not in tokens
            is_ob = "OB" in tokens
            power_state = "OL" if is_ol else ("OB" if is_ob else "OTHER")

            deg_reasons: list[str] = []
            if peer_degraded:
                deg_reasons.append("below_peer_normalized_runtime")
            if nominal_degraded:
                deg_reasons.append("below_nominal_runtime")
            if age_exceeded:
                deg_reasons.append("battery_age_exceeded")

            capacity_degraded = peer_degraded or nominal_degraded
            severe_capacity = (
                peer_capacity_ratio is not None
                and peer_capacity_ratio <= cfg.critical_capacity_ratio
            ) or (
                nominal_capacity_ratio is not None
                and nominal_capacity_ratio <= cfg.critical_capacity_ratio
            )
            is_crit_deg = (
                severe_capacity
                or (age_exceeded and capacity_degraded)
                or (
                    age_exceeded
                    and (ol_cliff_hit or (ref_rt is not None and ref_rt <= rt_low))
                )
            )
            sev_deg = SEVERITY_CRITICAL if is_crit_deg else SEVERITY_WARNING

            parts: list[str] = []
            if peer_capacity_ratio is not None and peer_degraded:
                parts.append(
                    f"normalized runtime {cap_rep.normalized_runtime_100pct_s:.1f}s is "
                    f"{peer_capacity_ratio:.1%} of healthy peer median {peer_baseline_norm_s:.1f}s"
                    if cap_rep is not None
                    and cap_rep.normalized_runtime_100pct_s is not None
                    and peer_baseline_norm_s is not None
                    else f"peer capacity ratio {peer_capacity_ratio:.1%}"
                )
            if nominal_capacity_ratio is not None and nominal_degraded:
                parts.append(
                    f"{nominal_capacity_ratio:.1%} of rated nominal {nominal_norm_s:.1f}s @100% load"
                    if nominal_norm_s is not None
                    else f"nominal capacity ratio {nominal_capacity_ratio:.1%}"
                )
            if age_exceeded and age_years is not None and age_snap is not None:
                parts.append(
                    f"battery age {age_years:.2f}y >= {cfg.max_battery_age_years:.1f}y "
                    f"(mfr_date={age_snap.battery_mfr_date})"
                )

            ref_rt_det = f"{ref_rt:.1f}s" if ref_rt is not None else "unreported"
            ref_ld_det = f"{ref_ld:.1f}%" if ref_ld is not None else "unreported"
            ref_chg_det = f"{ref_chg:.1f}%" if ref_chg is not None else "unreported"

            findings.append(
                _build_ups_battery_finding(
                    code=CODE_UPS_AGED_BATTERY_DEGRADATION,
                    severity=sev_deg,
                    ups_id=uid,
                    ts_utc=ref_snap.observed_utc,
                    title=f"{uid} aged/degraded battery capacity ({'; '.join(parts)})",
                    detail=(
                        f"{uid} exhibits battery capacity degradation ({'; '.join(parts)}; "
                        f"status={ref_snap.ups_status!r}, runtime={ref_rt_det} "
                        f"at {ref_ld_det} load, charge={ref_chg_det}). "
                        "Advisory: schedule UPS battery replacement and derate rack load until replaced "
                        "(advisory_only=True, live_actuator_writes=0)."
                    ),
                    ups_status=ref_snap.ups_status,
                    power_source_state=power_state,
                    on_wall_power=is_ol,
                    on_battery=is_ob,
                    power_outage_in_progress=is_ob,
                    action_advisory=ACTION_ADVISORY_AGED_BATTERY_REPLACE,
                    battery_charge_pct=ref_chg,
                    battery_runtime_s=ref_rt,
                    battery_runtime_low_s=rt_low,
                    load_pct=ref_ld,
                    evidence={
                        "ups_id": uid,
                        "ups_status": ref_snap.ups_status,
                        "power_source_state": power_state,
                        "on_wall_power": is_ol,
                        "on_battery": is_ob,
                        "power_outage_in_progress": is_ob,
                        "battery_charge_pct": round(ref_chg, 2) if ref_chg is not None else None,
                        "battery_runtime_s": round(ref_rt, 2) if ref_rt is not None else None,
                        "battery_runtime_low_s": round(rt_low, 2),
                        "load_pct": round(ref_ld, 2) if ref_ld is not None else None,
                        "normalized_runtime_100pct_s": (
                            round(cap_rep.normalized_runtime_100pct_s, 2)
                            if cap_rep is not None
                            and cap_rep.normalized_runtime_100pct_s is not None
                            else None
                        ),
                        "peer_group": cap_rep.peer_group if cap_rep is not None else None,
                        "nominal_watts": cap_rep.nominal_watts if cap_rep is not None else None,
                        "peer_ids_used": peer_ids_used,
                        "peer_baseline_normalized_100pct_s": (
                            round(peer_baseline_norm_s, 2)
                            if peer_baseline_norm_s is not None
                            else None
                        ),
                        "peer_capacity_ratio": (
                            _evidence_capacity_ratio(
                                peer_capacity_ratio, cfg.critical_capacity_ratio
                            )
                            if peer_capacity_ratio is not None
                            else None
                        ),
                        "nominal_normalized_100pct_s": (
                            round(nominal_norm_s, 2) if nominal_norm_s is not None else None
                        ),
                        "nominal_capacity_ratio": (
                            _evidence_capacity_ratio(
                                nominal_capacity_ratio, cfg.critical_capacity_ratio
                            )
                            if nominal_capacity_ratio is not None
                            else None
                        ),
                        "critical_capacity_ratio": cfg.critical_capacity_ratio,
                        "severe_capacity_loss": severe_capacity,
                        "ol_runtime_cliff_present": ol_cliff_hit,
                        "battery_mfr_date": (
                            age_snap.battery_mfr_date if age_snap is not None else None
                        ),
                        "battery_age_years": (
                            round(age_years, 3) if age_years is not None else None
                        ),
                        "max_battery_age_years": round(cfg.max_battery_age_years, 2),
                        "reasons": tuple(sorted(deg_reasons)),
                        "action_advisory": ACTION_ADVISORY_AGED_BATTERY_REPLACE,
                        "advisory_only": True,
                        "live_actuator_writes": 0,
                    },
                )
            )

    severity_order = {SEVERITY_CRITICAL: 0, SEVERITY_WARNING: 1}
    findings.sort(key=lambda f: (severity_order[f.severity], f.ups_id, f.code))
    return tuple(findings)


# ============================================================================
# Standalone Scan Payload Parser & Formatter (for CLI `scan-rapl-ups`)
# ============================================================================

_SCAN_PAYLOAD_TOP_LEVEL_KEYS: Final[frozenset[str]] = frozenset(
    {"schema", "rapl_config", "ups_config", "rapl_hosts", "ups_snapshots"}
)
_RAPL_CONFIG_KEYS: Final[frozenset[str]] = frozenset(
    {
        "max_pl1_tdp_ratio",
        "critical_pl1_tdp_ratio",
        "critical_pl2_cooler_ratio",
        "ramp_rate_c_per_s",
        "high_temp_c",
        "min_fan_pct",
        "max_ramp_window_s",
        "pl1_cooler_headroom_ratio",
        "pl2_cooler_headroom_ratio",
        "active_burst_pl2_cooler_ratio",
        "static_pl2_tdp_ratio",
        "active_burst_pl2_tdp_ratio",
    }
)
_UPS_CONFIG_KEYS: Final[frozenset[str]] = frozenset(
    {
        "default_battery_runtime_low_s",
        "runtime_margin_s",
        "max_battery_age_years",
        "max_degraded_peer_ratio",
        "max_degraded_nominal_ratio",
        "critical_capacity_ratio",
        "full_charge_trap_pct",
        "min_charge_pct_for_capacity_check",
        "min_load_pct_for_normalization",
        "max_peer_nominal_watts_ratio",
    }
)
_RAPL_HOST_KEYS: Final[frozenset[str]] = frozenset(
    {"host", "pl1_w", "pl2_w", "rated_tdp_w", "cooler_dissipation_w", "samples"}
)
_RAPL_SAMPLE_KEYS: Final[frozenset[str]] = frozenset(
    {"ts_utc", "temp_c", "fan_pct", "rapl_pkg_w", "throttles_delta"}
)
_UPS_SNAPSHOT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "ups_id",
        "observed_utc",
        "ups_status",
        "battery_charge_pct",
        "battery_runtime_s",
        "load_pct",
        "battery_runtime_low_s",
        "nominal_runtime_s",
        "nominal_load_pct",
        "battery_mfr_date",
        "peer_group",
        "nominal_watts",
    }
)


def _reject_unknown_keys(
    mapping: Mapping[str, Any], allowed: frozenset[str], *, ctx: str
) -> None:
    unknown = sorted(
        str(k) for k in mapping if not isinstance(k, str) or k not in allowed
    )
    if unknown:
        raise DetectorValidationError(
            f"{ctx}: unknown key(s) rejected fail-closed: {unknown!r}; "
            f"allowed keys are {sorted(allowed)}"
        )


def _require_key(mapping: Mapping[str, Any], key: str, *, ctx: str) -> Any:
    if key not in mapping or mapping[key] is None:
        raise DetectorValidationError(f"{ctx}.{key}: missing required field")
    return mapping[key]


def _parse_rapl_config_mapping(raw: Any) -> RaplThermalConfig:
    if raw is None:
        return RaplThermalConfig()
    if not isinstance(raw, Mapping):
        raise DetectorValidationError("rapl_config: expected JSON object")
    _reject_unknown_keys(raw, _RAPL_CONFIG_KEYS, ctx="rapl_config")
    defaults = RaplThermalConfig()
    return RaplThermalConfig(
        max_pl1_tdp_ratio=raw.get("max_pl1_tdp_ratio", defaults.max_pl1_tdp_ratio),
        critical_pl1_tdp_ratio=raw.get("critical_pl1_tdp_ratio", defaults.critical_pl1_tdp_ratio),
        critical_pl2_cooler_ratio=raw.get(
            "critical_pl2_cooler_ratio", defaults.critical_pl2_cooler_ratio
        ),
        ramp_rate_c_per_s=raw.get("ramp_rate_c_per_s", defaults.ramp_rate_c_per_s),
        high_temp_c=raw.get("high_temp_c", defaults.high_temp_c),
        min_fan_pct=raw.get("min_fan_pct", defaults.min_fan_pct),
        max_ramp_window_s=raw.get("max_ramp_window_s", defaults.max_ramp_window_s),
        pl1_cooler_headroom_ratio=raw.get(
            "pl1_cooler_headroom_ratio", defaults.pl1_cooler_headroom_ratio
        ),
        pl2_cooler_headroom_ratio=raw.get(
            "pl2_cooler_headroom_ratio", defaults.pl2_cooler_headroom_ratio
        ),
        active_burst_pl2_cooler_ratio=raw.get(
            "active_burst_pl2_cooler_ratio", defaults.active_burst_pl2_cooler_ratio
        ),
        static_pl2_tdp_ratio=raw.get("static_pl2_tdp_ratio", defaults.static_pl2_tdp_ratio),
        active_burst_pl2_tdp_ratio=raw.get(
            "active_burst_pl2_tdp_ratio", defaults.active_burst_pl2_tdp_ratio
        ),
    )


def _parse_ups_config_mapping(raw: Any) -> UpsOlLbConfig:
    if raw is None:
        return UpsOlLbConfig()
    if not isinstance(raw, Mapping):
        raise DetectorValidationError("ups_config: expected JSON object")
    _reject_unknown_keys(raw, _UPS_CONFIG_KEYS, ctx="ups_config")
    defaults = UpsOlLbConfig()
    return UpsOlLbConfig(
        default_battery_runtime_low_s=raw.get(
            "default_battery_runtime_low_s", defaults.default_battery_runtime_low_s
        ),
        runtime_margin_s=raw.get("runtime_margin_s", defaults.runtime_margin_s),
        max_battery_age_years=raw.get("max_battery_age_years", defaults.max_battery_age_years),
        max_degraded_peer_ratio=raw.get(
            "max_degraded_peer_ratio", defaults.max_degraded_peer_ratio
        ),
        max_degraded_nominal_ratio=raw.get(
            "max_degraded_nominal_ratio", defaults.max_degraded_nominal_ratio
        ),
        critical_capacity_ratio=raw.get(
            "critical_capacity_ratio", defaults.critical_capacity_ratio
        ),
        full_charge_trap_pct=raw.get("full_charge_trap_pct", defaults.full_charge_trap_pct),
        min_charge_pct_for_capacity_check=raw.get(
            "min_charge_pct_for_capacity_check", defaults.min_charge_pct_for_capacity_check
        ),
        min_load_pct_for_normalization=raw.get(
            "min_load_pct_for_normalization", defaults.min_load_pct_for_normalization
        ),
        max_peer_nominal_watts_ratio=raw.get(
            "max_peer_nominal_watts_ratio", defaults.max_peer_nominal_watts_ratio
        ),
    )


def parse_rapl_ups_scan_payload(
    data: Any,
) -> tuple[
    tuple[RaplHostProfile, ...],
    RaplThermalConfig,
    tuple[UpsBatterySnapshot, ...],
    UpsOlLbConfig,
]:
    """Strictly parse a standalone RAPL + UPS ``OL LB`` scan JSON payload."""
    if not isinstance(data, Mapping):
        raise DetectorValidationError("scan payload root must be a JSON object")
    _reject_unknown_keys(data, _SCAN_PAYLOAD_TOP_LEVEL_KEYS, ctx="scan payload")
    schema = _require_non_empty_str(data.get("schema"), field_name="schema")
    if schema != SCAN_SCHEMA_VERSION:
        raise DetectorValidationError(
            f"Unsupported scan schema {schema!r}; expected {SCAN_SCHEMA_VERSION!r}"
        )

    rapl_cfg = _parse_rapl_config_mapping(data.get("rapl_config"))
    ups_cfg = _parse_ups_config_mapping(data.get("ups_config"))

    raw_hosts = data.get("rapl_hosts", [])
    if not isinstance(raw_hosts, list):
        raise DetectorValidationError("rapl_hosts: expected list")
    hosts: list[RaplHostProfile] = []
    for idx, item in enumerate(raw_hosts):
        ctx = f"rapl_hosts[{idx}]"
        if not isinstance(item, Mapping):
            raise DetectorValidationError(f"{ctx}: expected JSON object")
        _reject_unknown_keys(item, _RAPL_HOST_KEYS, ctx=ctx)
        raw_samples = item.get("samples", [])
        if not isinstance(raw_samples, list):
            raise DetectorValidationError(f"{ctx}.samples: expected list")
        samples: list[RaplBurstSample] = []
        for s_idx, s_item in enumerate(raw_samples):
            s_ctx = f"{ctx}.samples[{s_idx}]"
            if not isinstance(s_item, Mapping):
                raise DetectorValidationError(f"{s_ctx}: expected JSON object")
            _reject_unknown_keys(s_item, _RAPL_SAMPLE_KEYS, ctx=s_ctx)
            samples.append(
                RaplBurstSample(
                    ts_utc=_require_key(s_item, "ts_utc", ctx=s_ctx),
                    temp_c=_require_key(s_item, "temp_c", ctx=s_ctx),
                    fan_pct=_require_key(s_item, "fan_pct", ctx=s_ctx),
                    rapl_pkg_w=_require_key(s_item, "rapl_pkg_w", ctx=s_ctx),
                    throttles_delta=(
                        0.0 if s_item.get("throttles_delta") is None else s_item["throttles_delta"]
                    ),
                )
            )
        hosts.append(
            RaplHostProfile(
                host=_require_key(item, "host", ctx=ctx),
                pl1_w=_require_key(item, "pl1_w", ctx=ctx),
                pl2_w=_require_key(item, "pl2_w", ctx=ctx),
                rated_tdp_w=_require_key(item, "rated_tdp_w", ctx=ctx),
                cooler_dissipation_w=_require_key(item, "cooler_dissipation_w", ctx=ctx),
                samples=tuple(samples),
            )
        )

    raw_snaps = data.get("ups_snapshots", [])
    if not isinstance(raw_snaps, list):
        raise DetectorValidationError("ups_snapshots: expected list")
    snaps: list[UpsBatterySnapshot] = []
    for idx, item in enumerate(raw_snaps):
        ctx = f"ups_snapshots[{idx}]"
        if not isinstance(item, Mapping):
            raise DetectorValidationError(f"{ctx}: expected JSON object")
        _reject_unknown_keys(item, _UPS_SNAPSHOT_KEYS, ctx=ctx)
        snaps.append(
            UpsBatterySnapshot(
                ups_id=_require_key(item, "ups_id", ctx=ctx),
                observed_utc=_require_key(item, "observed_utc", ctx=ctx),
                ups_status=_require_key(item, "ups_status", ctx=ctx),
                battery_charge_pct=_require_key(item, "battery_charge_pct", ctx=ctx),
                battery_runtime_s=_require_key(item, "battery_runtime_s", ctx=ctx),
                load_pct=_require_key(item, "load_pct", ctx=ctx),
                battery_runtime_low_s=item.get("battery_runtime_low_s"),
                nominal_runtime_s=item.get("nominal_runtime_s"),
                nominal_load_pct=(
                    100.0 if item.get("nominal_load_pct") is None else item["nominal_load_pct"]
                ),
                battery_mfr_date=item.get("battery_mfr_date"),
                peer_group=item.get("peer_group"),
                nominal_watts=item.get("nominal_watts"),
            )
        )

    return tuple(hosts), rapl_cfg, tuple(snaps), ups_cfg


def run_rapl_ups_scan(data: Any) -> dict[str, Any]:
    """Parse and run both RAPL and UPS ``OL LB`` / aged-battery detectors on a scan payload."""
    hosts, rapl_cfg, snaps, ups_cfg = parse_rapl_ups_scan_payload(data)
    rapl_findings = detect_rapl_thermal_anomalies(hosts, rapl_cfg)
    ups_findings = detect_ups_ol_lb_and_degradation(snaps, ups_cfg)
    all_findings: list[RaplThermalFinding | UpsBatteryFinding] = [
        *rapl_findings,
        *ups_findings,
    ]
    crit_count = sum(1 for f in all_findings if f.severity == SEVERITY_CRITICAL)
    warn_count = sum(1 for f in all_findings if f.severity == SEVERITY_WARNING)
    return {
        "schema": SCAN_SCHEMA_VERSION,
        "advisory_only": True,
        "live_actuator_writes": 0,
        "summary": {
            "rapl_hosts_scanned": len(hosts),
            "ups_snapshots_scanned": len(snaps),
            "total_findings": len(all_findings),
            "critical_count": crit_count,
            "warning_count": warn_count,
            "codes": sorted({f.code for f in all_findings}),
        },
        "rapl_findings": [f.to_dict() for f in rapl_findings],
        "ups_findings": [f.to_dict() for f in ups_findings],
    }


def format_rapl_ups_scan_terminal(scan_result: Mapping[str, Any]) -> str:
    """Format a RAPL + UPS ``OL LB`` scan result dict as deterministic terminal text."""
    summary = scan_result["summary"]
    lines: list[str] = [
        "=" * 92,
        "BOYLENET FLIGHT RECORDER | RAPL THERMAL & UPS OL LB / AGED-BATTERY SCAN",
        (
            f"Mode: advisory_only={scan_result['advisory_only']} "
            f"(live_actuator_writes={scan_result['live_actuator_writes']}) | "
            f"RAPL hosts: {summary['rapl_hosts_scanned']} | "
            f"UPS snapshots: {summary['ups_snapshots_scanned']} | "
            f"Findings: {summary['total_findings']} "
            f"(CRITICAL={summary['critical_count']} WARNING={summary['warning_count']})"
        ),
        "=" * 92,
    ]
    rapl_list = scan_result.get("rapl_findings", [])
    ups_list = scan_result.get("ups_findings", [])
    if not rapl_list and not ups_list:
        lines.append("\nNo RAPL uncapped-burst or UPS OL LB / aged-battery anomalies detected.")
        return "\n".join(lines) + "\n"

    if rapl_list:
        lines.append(f"\n[RAPL THERMAL & COOLER ADVISORIES ({len(rapl_list)})]")
        for f in rapl_list:
            sev = sanitize_terminal_text(f["severity"])
            code = sanitize_terminal_text(f["code"])
            host = sanitize_terminal_text(f["host"])
            detail = sanitize_terminal_text(f["detail"])
            lines.append(
                f"  [{sev:<8}] {code:<28} {host:<16} "
                f"rec_pl1={f['recommended_reversible_pl1_w']:.1f}W "
                f"rec_pl2={f['recommended_reversible_pl2_w']:.1f}W"
            )
            lines.append(f"             {detail}")

    if ups_list:
        lines.append(f"\n[UPS OL LB & AGED-BATTERY ADVISORIES ({len(ups_list)})]")
        for f in ups_list:
            sev = sanitize_terminal_text(f["severity"])
            code = sanitize_terminal_text(f["code"])
            ups_id = sanitize_terminal_text(f["ups_id"])
            state = sanitize_terminal_text(f["power_source_state"])
            action = sanitize_terminal_text(f["action_advisory"])
            detail = sanitize_terminal_text(f["detail"])
            lines.append(
                f"  [{sev:<8}] {code:<28} {ups_id:<16} "
                f"state={state} wall={f['on_wall_power']} "
                f"batt={f['on_battery']} action={action}"
            )
            lines.append(f"             {detail}")

    return "\n".join(lines) + "\n"
