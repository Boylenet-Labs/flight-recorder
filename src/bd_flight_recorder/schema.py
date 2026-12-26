"""Strict schema, parser, validator, and OPSEC hygiene gate for Flight Recorder bundles."""

from __future__ import annotations

import json
import math
import pathlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any, Final

SCHEMA_VERSION: Final[str] = "boylenet.flight_recorder.bundle.v1"

VALID_SAMPLE_QUALITIES: Final[frozenset[str]] = frozenset(
    {"measured", "estimated", "inferred", "missing", "quarantined"}
)
VALID_EVENT_QUALITIES: Final[frozenset[str]] = frozenset({"measured", "inferred"})
VALID_JOB_QUALITIES: Final[frozenset[str]] = frozenset({"measured", "estimated", "inferred"})
VALID_SEVERITIES: Final[frozenset[str]] = frozenset({"info", "warning", "high", "critical"})

MAX_WINDOW_SECONDS: Final[int] = 86_400  # 24h cap to prevent runaway memory allocation
_MAX_JSON_DEPTH: Final[int] = 64
_MAX_SAFE_FLOAT: Final[float] = 1e15
_MAX_SAFE_INT: Final[int] = 10**12
_SURROGATE_RE: Final[re.Pattern[str]] = re.compile(r"[\ud800-\udfff]")
_MFR_DATE_RE: Final[re.Pattern[str]] = re.compile(r"\A(\d{4})([-/.])(\d{2})\2(\d{2})\Z")


class BundleValidationError(ValueError):
    """Raised when an incident bundle fails structural, numeric, or temporal validation."""


class OpsecViolationError(ValueError):
    """Raised when a bundle or rendered artifact contains disallowed identifiers or secrets."""


# --- OPSEC Rule 116 hygiene scanner (pure stdlib) ---

_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?<![\d.]){_IPV4_OCTET}\.{_IPV4_OCTET}\.{_IPV4_OCTET}\.{_IPV4_OCTET}(?!\d|\.\d)"
)
_PRIVATE_IPV4_RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x0A000000, 0x0AFFFFFF),  # RFC 1918 /8
    (0x64400000, 0x647FFFFF),  # RFC 6598 CGNAT /10
    (0x7F000000, 0x7FFFFFFF),  # Loopback /8
    (0xA9FE0000, 0xA9FEFFFF),  # Link-local /16
    (0xAC100000, 0xAC1FFFFF),  # RFC 1918 /12
    (0xC0A80000, 0xC0A8FFFF),  # RFC 1918 /16
)

_FORBIDDEN_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("user_home_path", re.compile(r"(?i)(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+")),
    ("root_home_path", re.compile(r"(?<![A-Za-z0-9_])/[r]oot/(?:[A-Za-z0-9._-]+)?")),
    ("windows_user_path", re.compile(r"(?i)[A-Z]:\\Users\\[A-Za-z0-9._-]+")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "mac_address",
        re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"),
    ),
    (
        "internal_dns_suffix",
        re.compile(r"(?i)(?<![a-z0-9-])[a-z0-9-]+\.(?:local|lan|home\.arpa|internal|corp)\b"),
    ),
    (
        "private_key_header",
        re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("token_prefix_github", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("token_prefix_github_pat", re.compile(r"\bgithub[_]pat_[A-Za-z0-9_]{8,}\b")),
    ("token_prefix_google_api", re.compile(r"\bAI[z]a[0-9A-Za-z_-]{10,}\b")),
    ("token_prefix_gitlab", re.compile(r"\bgl[p]at-[A-Za-z0-9_-]{8,}\b")),
    ("token_prefix_slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b")),
    ("token_prefix_openai", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("token_prefix_aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "ipv6_private_or_link_local",
        re.compile(
            r"(?i)(?<![0-9A-Fa-f:])(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):(?:[0-9a-f]{0,4}:)+[0-9a-f]{0,4}(?![0-9A-Fa-f:])"
        ),
    ),
    (
        "internal_octet_tag",
        re.compile(r"(?i)(?<![A-Za-z0-9])D[O]T\d+(?![A-Za-z0-9])"),
    ),
    (
        "dell_7010_service_tag_host",
        re.compile(r"(?i)\bbm-7010-[a-z0-9]{7}\b"),
    ),
)

_FORBIDDEN_KEY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "api_key",
        "access_token",
        "private_key",
        "password",
        "secret",
        "ssh_key",
        "mac_address",
        "bmc_ip",
        "mgmt_ip",
        "host_ip",
        "internal_ip",
        "device_serial",
        "serial_number",
    }
)


def _ipv4_to_int(addr: str) -> int:
    a, b, c, d = (int(part) for part in addr.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def scan_text_for_opsec(text: str) -> list[str]:
    """Return OPSEC violation codes found in ``text`` (empty if clean)."""
    findings: list[str] = []
    for match in _IPV4_RE.finditer(text):
        ip_int = _ipv4_to_int(match.group(0))
        if any(lo <= ip_int <= hi for lo, hi in _PRIVATE_IPV4_RANGES):
            findings.append("private_ipv4")
            break
    for code, pattern in _FORBIDDEN_PATTERNS:
        if pattern.search(text):
            findings.append(code)
    return findings


def _scan_value(value: Any, path: str, findings: list[str], *, _depth: int = 0) -> None:
    if _depth > 64:
        findings.append(f"max_depth_exceeded:{path}")
        return
    if isinstance(value, str):
        for code in scan_text_for_opsec(value):
            findings.append(f"{code}:{path}")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_value(item, f"{path}[{idx}]", findings, _depth=_depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in _FORBIDDEN_KEY_NAMES:
                findings.append(f"forbidden_key:{path}.{key_str}")
            for code in scan_text_for_opsec(key_str):
                findings.append(f"{code}:{path}.{key_str}")
            _scan_value(item, f"{path}.{key_str}", findings, _depth=_depth + 1)


def assert_opsec_clean(payload: Any, *, label: str = "payload") -> None:
    """Raise ``OpsecViolationError`` if any Rule 116 / OPSEC violation is present."""
    findings: list[str] = []
    if isinstance(payload, bytes):
        decoded = payload.decode("utf-8", errors="strict")
        findings.extend(scan_text_for_opsec(decoded))
    elif isinstance(payload, str):
        findings.extend(scan_text_for_opsec(payload))
    else:
        _scan_value(payload, label, findings)
    if findings:
        unique = sorted(set(findings))
        raise OpsecViolationError(f"{label}: OPSEC violation(s): {', '.join(unique[:8])}")


# --- Timestamp & numeric validation helpers ---


def _assert_json_safe(value: Any, path: str, *, _depth: int = 0) -> None:
    """Reject non-finite floats, lone UTF-16 surrogates, and excessive nesting depth."""
    if _depth > _MAX_JSON_DEPTH:
        raise BundleValidationError(
            f"{path}: nesting depth exceeds maximum allowed ({_MAX_JSON_DEPTH})"
        )
    if isinstance(value, str):
        if _SURROGATE_RE.search(value):
            raise BundleValidationError(f"{path}: lone UTF-16 surrogate character rejected")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise BundleValidationError(f"{path}: non-finite number {value!r}")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_json_safe(item, f"{path}[{idx}]", _depth=_depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and _SURROGATE_RE.search(key):
                raise BundleValidationError(
                    f"{path}: lone UTF-16 surrogate character in object key rejected"
                )
            _assert_json_safe(item, f"{path}.{key}", _depth=_depth + 1)


def parse_utc_timestamp(value: Any, *, field_name: str) -> float:
    """Parse an ISO-8601 UTC timestamp string into POSIX epoch seconds."""
    if not isinstance(value, str) or not value.strip():
        raise BundleValidationError(f"{field_name}: expected non-empty ISO-8601 UTC string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise BundleValidationError(f"{field_name}: invalid ISO-8601 timestamp {value!r}") from exc
    if parsed.tzinfo is None:
        raise BundleValidationError(
            f"{field_name}: timestamp {value!r} must include explicit timezone (Z or offset)"
        )
    try:
        epoch = parsed.astimezone(UTC).timestamp()
        format_utc_timestamp(epoch)
    except (OverflowError, OSError, ValueError) as exc:
        raise BundleValidationError(
            f"{field_name}: timestamp {value!r} out of supported range"
        ) from exc
    return epoch


def format_utc_timestamp(epoch: float, *, include_millis: bool = False) -> str:
    """Format POSIX epoch seconds as canonical ISO-8601 UTC string."""
    dt = datetime.fromtimestamp(epoch, tz=UTC)
    if include_millis:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _opt_float(
    mapping: Mapping[str, Any], key: str, *, ctx: str, allow_negative: bool = True
) -> float | None:
    val = mapping.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise BundleValidationError(f"{ctx}.{key}: expected number or null, got {type(val).__name__}")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise BundleValidationError(f"{ctx}.{key}: numeric value out of supported range") from exc
    if not math.isfinite(fval):
        raise BundleValidationError(f"{ctx}.{key}: non-finite number {val!r}")
    if abs(fval) > _MAX_SAFE_FLOAT:
        raise BundleValidationError(
            f"{ctx}.{key}: numeric magnitude exceeds supported bound ({_MAX_SAFE_FLOAT:g})"
        )
    if not allow_negative and fval < 0.0:
        raise BundleValidationError(f"{ctx}.{key}: expected non-negative number, got {fval}")
    return fval


def _opt_int(
    mapping: Mapping[str, Any], key: str, *, ctx: str, allow_negative: bool = False
) -> int | None:
    val = mapping.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        if isinstance(val, float) and math.isfinite(val) and val.is_integer():
            if abs(val) > _MAX_SAFE_INT:
                raise BundleValidationError(
                    f"{ctx}.{key}: integer magnitude exceeds supported bound ({_MAX_SAFE_INT})"
                )
            val = int(val)
        else:
            raise BundleValidationError(
                f"{ctx}.{key}: expected integer or null, got {type(val).__name__}"
            )
    if abs(val) > _MAX_SAFE_INT:
        raise BundleValidationError(
            f"{ctx}.{key}: integer magnitude exceeds supported bound ({_MAX_SAFE_INT})"
        )
    if not allow_negative and val < 0:
        raise BundleValidationError(f"{ctx}.{key}: expected non-negative integer, got {val}")
    return val


def _req_str(mapping: Mapping[str, Any], key: str, *, ctx: str) -> str:
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise BundleValidationError(f"{ctx}.{key}: expected non-empty string")
    return val.strip()


def _opt_str(mapping: Mapping[str, Any], key: str, *, ctx: str, default: str | None = None) -> str | None:
    val = mapping.get(key)
    if val is None:
        return default
    if not isinstance(val, str):
        raise BundleValidationError(f"{ctx}.{key}: expected string or null")
    stripped = val.strip()
    return stripped if stripped else default


def _validate_quality(
    mapping: Mapping[str, Any],
    *,
    ctx: str,
    allowed: frozenset[str] = VALID_SAMPLE_QUALITIES,
    default: str = "measured",
) -> str:
    raw = mapping.get("quality", default)
    if not isinstance(raw, str) or raw not in allowed:
        raise BundleValidationError(
            f"{ctx}.quality: invalid value {raw!r}; expected one of {sorted(allowed)}"
        )
    return raw


# --- Typed data structures ---


@dataclass(frozen=True)
class TimeWindow:
    start_utc: str
    end_utc: str
    start_epoch: float
    end_epoch: float
    step_s: int = 1

    @property
    def duration_s(self) -> float:
        return self.end_epoch - self.start_epoch


@dataclass(frozen=True)
class ThresholdConfig:
    temp_breach_c: float = 85.0
    kill_sla_s: float = 2.0
    pwm_lock_temp_rise_c: float = 10.0
    pwm_lock_max_rpm_delta: float = 50.0
    pwm_lock_max_rpm_rel_rise: float = 0.05
    full_speed_pwm_min: int = 240
    full_speed_rpm_min: float = 4500.0
    frozen_sensor_min_samples: int = 3
    frozen_sensor_min_ref_temp_rise_c: float = 10.0
    frozen_sensor_min_ref_power_rise_w: float = 25.0
    ups_lag_threshold_s: float = 15.0
    ups_lag_max_search_s: int = 105
    ups_min_rapl_burst_w: float = 100.0
    max_interp_gap_s: float = 30.0
    stale_sample_gap_s: float = 60.0
    ups_load_ceiling_pct: float = 80.0
    ups_load_ceiling_w: float | None = None
    ups_abort_max_latency_s: float = 10.0
    ups_abort_settle_max_s: float = 30.0
    ups_runtime_floor_s: float = 180.0
    ups_runtime_drop_frac: float = 0.35
    ups_couple_min_power_rise_w: float = 100.0
    ups_couple_min_temp_rise_c: float = 10.0
    ups_couple_max_skew_s: float = 5.0
    ups_couple_max_window_s: float = 60.0
    rapl_max_pl1_tdp_ratio: float = 1.25
    rapl_critical_pl1_tdp_ratio: float = 1.75
    rapl_critical_pl2_cooler_ratio: float = 1.50
    rapl_burst_ramp_rate_c_per_s: float = 1.5
    rapl_burst_high_temp_c: float = 85.0
    rapl_burst_min_fan_pct: float = 95.0
    rapl_burst_max_window_s: float = 60.0
    rapl_thermal_max_skew_s: float = 5.0
    ups_ol_lb_runtime_low_s: float = 120.0
    ups_ol_lb_runtime_margin_s: float = 30.0
    ups_aged_battery_max_years: float = 5.0
    ups_degraded_peer_ratio: float = 0.50
    ups_degraded_nominal_ratio: float = 0.50
    ups_critical_capacity_ratio: float = 0.30
    ups_full_charge_trap_pct: float = 95.0
    ups_min_charge_pct_for_capacity: float = 90.0
    ups_min_load_pct_for_normalization: float = 5.0


@dataclass(frozen=True)
class ProvenanceRecord:
    source_id: str
    kind: str
    logical_ref: str
    sha256: str | None = None
    cadence_s: float | None = None
    notes: str = ""


@dataclass(frozen=True)
class QbmThermalSample:
    ts: str
    epoch: float
    host: str
    temp_c: float | None
    x86_pkg_temp_c: float | None
    fan_rpm: float | None
    pwm1: int | None
    pwm1_enable: int | None
    load1: float | None
    throttles_delta: float | None
    source: str
    quality: str = "measured"
    sensor_channel: str = "primary"
    fan_pct: float | None = None


@dataclass(frozen=True)
class AuxSensorSample:
    ts: str
    epoch: float
    sensor_id: str
    host: str
    metric: str
    value: float | None
    unit: str
    source: str
    quality: str = "measured"


@dataclass(frozen=True)
class RaplPowerSample:
    ts: str
    epoch: float
    host: str
    pkg_watts: float | None
    psys_watts: float | None
    source: str
    quality: str = "measured"


@dataclass(frozen=True)
class UpsSample:
    ts: str
    epoch: float
    ups_id: str
    realpower_watts: float | None
    realpower_source: str | None
    load_pct: float | None
    apparent_va: float | None
    input_voltage: float | None
    runtime_s: float | None
    status: str | None
    battery_pct: float | None
    source: str
    quality: str = "measured"
    runtime_quarantined: bool = False
    runtime_raw_s: float | None = None
    battery_runtime_low_s: float | None = None
    battery_mfr_date: str | None = None


@dataclass(frozen=True)
class RunnerJobSpan:
    job_id: str
    name: str
    runner: str | None
    host: str | None
    workflow: str
    started_utc: str | None
    started_epoch: float | None
    completed_utc: str | None
    completed_epoch: float | None
    status: str
    conclusion: str | None
    source: str
    quality: str = "measured"


@dataclass(frozen=True)
class TimelineEvent:
    event_id: str
    ts: str
    epoch: float
    kind: str
    service: str
    severity: str
    title: str
    detail: str
    source: str
    quality: str = "measured"
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FlightBundle:
    schema: str
    incident_id: str
    title: str
    summary: str
    window: TimeWindow
    thresholds: ThresholdConfig
    provenance: tuple[ProvenanceRecord, ...]
    qbm_thermal: tuple[QbmThermalSample, ...]
    aux_sensors: tuple[AuxSensorSample, ...]
    rapl_power: tuple[RaplPowerSample, ...]
    ups: tuple[UpsSample, ...]
    runner_jobs: tuple[RunnerJobSpan, ...]
    events: tuple[TimelineEvent, ...]
    metadata: dict[str, Any] = field(default_factory=dict)


def _reject_non_finite_constant(token: str) -> Any:
    raise BundleValidationError(f"Non-finite JSON constant rejected: {token!r}")


def _parse_thresholds(raw: Any) -> ThresholdConfig:
    if raw is None:
        return ThresholdConfig()
    if not isinstance(raw, Mapping):
        raise BundleValidationError("thresholds: expected JSON object")
    defaults = ThresholdConfig()

    def _flt(key: str, default: float, *, strictly_positive: bool = False) -> float:
        val = _opt_float(raw, key, ctx="thresholds", allow_negative=False)
        if val is None:
            return default
        if strictly_positive and val <= 0.0:
            raise BundleValidationError(f"thresholds.{key}: must be > 0, got {val}")
        return val

    def _int(
        key: str, default: int, *, min_value: int = 0, max_value: int | None = None
    ) -> int:
        val = _opt_int(raw, key, ctx="thresholds")
        if val is None:
            return default
        if val < min_value:
            raise BundleValidationError(f"thresholds.{key}: must be >= {min_value}, got {val}")
        if max_value is not None and val > max_value:
            raise BundleValidationError(f"thresholds.{key}: must be <= {max_value}, got {val}")
        return val

    def _positive(key: str, default: float) -> float:
        return _flt(key, default, strictly_positive=True)

    watt_ceiling = _opt_float(raw, "ups_load_ceiling_w", ctx="thresholds", allow_negative=False)
    if watt_ceiling is not None and watt_ceiling <= 0.0:
        raise BundleValidationError(f"thresholds.ups_load_ceiling_w: must be > 0, got {watt_ceiling}")
    drop_frac = _positive("ups_runtime_drop_frac", defaults.ups_runtime_drop_frac)
    if drop_frac > 1.0:
        raise BundleValidationError(f"thresholds.ups_runtime_drop_frac: must be <= 1, got {drop_frac}")

    rapl_max_pl1_tdp_ratio = _positive("rapl_max_pl1_tdp_ratio", defaults.rapl_max_pl1_tdp_ratio)
    rapl_critical_pl1_tdp_ratio = _positive(
        "rapl_critical_pl1_tdp_ratio", defaults.rapl_critical_pl1_tdp_ratio
    )
    if rapl_critical_pl1_tdp_ratio < rapl_max_pl1_tdp_ratio:
        raise BundleValidationError(
            "thresholds.rapl_critical_pl1_tdp_ratio: must be >= rapl_max_pl1_tdp_ratio"
        )
    rapl_critical_pl2_cooler_ratio = _positive(
        "rapl_critical_pl2_cooler_ratio", defaults.rapl_critical_pl2_cooler_ratio
    )
    if rapl_critical_pl2_cooler_ratio < 1.0:
        raise BundleValidationError("thresholds.rapl_critical_pl2_cooler_ratio: must be >= 1.0")
    rapl_burst_high_temp_c = _positive("rapl_burst_high_temp_c", defaults.rapl_burst_high_temp_c)
    if rapl_burst_high_temp_c > 150.0:
        raise BundleValidationError("thresholds.rapl_burst_high_temp_c: must be <= 150.0")
    rapl_burst_min_fan_pct = _flt("rapl_burst_min_fan_pct", defaults.rapl_burst_min_fan_pct)
    if rapl_burst_min_fan_pct > 100.0:
        raise BundleValidationError("thresholds.rapl_burst_min_fan_pct: must be <= 100.0")

    ups_degraded_peer_ratio = _positive("ups_degraded_peer_ratio", defaults.ups_degraded_peer_ratio)
    if ups_degraded_peer_ratio > 0.99:
        raise BundleValidationError("thresholds.ups_degraded_peer_ratio: must be <= 0.99")
    ups_degraded_nominal_ratio = _positive(
        "ups_degraded_nominal_ratio", defaults.ups_degraded_nominal_ratio
    )
    if ups_degraded_nominal_ratio > 0.99:
        raise BundleValidationError("thresholds.ups_degraded_nominal_ratio: must be <= 0.99")
    ups_critical_capacity_ratio = _positive(
        "ups_critical_capacity_ratio", defaults.ups_critical_capacity_ratio
    )
    if ups_critical_capacity_ratio > min(ups_degraded_peer_ratio, ups_degraded_nominal_ratio):
        raise BundleValidationError(
            "thresholds.ups_critical_capacity_ratio: must be <= min(peer, nominal) ratios"
        )
    ups_full_charge_trap_pct = _positive(
        "ups_full_charge_trap_pct", defaults.ups_full_charge_trap_pct
    )
    if ups_full_charge_trap_pct > 100.0:
        raise BundleValidationError("thresholds.ups_full_charge_trap_pct: must be <= 100.0")
    ups_min_charge_pct_for_capacity = _positive(
        "ups_min_charge_pct_for_capacity", defaults.ups_min_charge_pct_for_capacity
    )
    if ups_min_charge_pct_for_capacity > 100.0:
        raise BundleValidationError("thresholds.ups_min_charge_pct_for_capacity: must be <= 100.0")
    ups_min_load_pct_for_normalization = _positive(
        "ups_min_load_pct_for_normalization", defaults.ups_min_load_pct_for_normalization
    )
    if ups_min_load_pct_for_normalization > 100.0:
        raise BundleValidationError(
            "thresholds.ups_min_load_pct_for_normalization: must be <= 100.0"
        )

    return ThresholdConfig(
        temp_breach_c=_flt("temp_breach_c", defaults.temp_breach_c),
        kill_sla_s=_flt("kill_sla_s", defaults.kill_sla_s, strictly_positive=True),
        pwm_lock_temp_rise_c=_flt("pwm_lock_temp_rise_c", defaults.pwm_lock_temp_rise_c),
        pwm_lock_max_rpm_delta=_flt("pwm_lock_max_rpm_delta", defaults.pwm_lock_max_rpm_delta),
        pwm_lock_max_rpm_rel_rise=_flt(
            "pwm_lock_max_rpm_rel_rise", defaults.pwm_lock_max_rpm_rel_rise
        ),
        full_speed_pwm_min=_int("full_speed_pwm_min", defaults.full_speed_pwm_min),
        full_speed_rpm_min=_flt("full_speed_rpm_min", defaults.full_speed_rpm_min),
        frozen_sensor_min_samples=_int(
            "frozen_sensor_min_samples", defaults.frozen_sensor_min_samples, min_value=1
        ),
        frozen_sensor_min_ref_temp_rise_c=_flt(
            "frozen_sensor_min_ref_temp_rise_c", defaults.frozen_sensor_min_ref_temp_rise_c
        ),
        frozen_sensor_min_ref_power_rise_w=_flt(
            "frozen_sensor_min_ref_power_rise_w", defaults.frozen_sensor_min_ref_power_rise_w
        ),
        ups_lag_threshold_s=_flt("ups_lag_threshold_s", defaults.ups_lag_threshold_s),
        ups_lag_max_search_s=_int(
            "ups_lag_max_search_s",
            defaults.ups_lag_max_search_s,
            min_value=1,
            max_value=MAX_WINDOW_SECONDS,
        ),
        ups_min_rapl_burst_w=_flt("ups_min_rapl_burst_w", defaults.ups_min_rapl_burst_w),
        max_interp_gap_s=_flt("max_interp_gap_s", defaults.max_interp_gap_s),
        stale_sample_gap_s=_flt("stale_sample_gap_s", defaults.stale_sample_gap_s),
        ups_load_ceiling_pct=_positive("ups_load_ceiling_pct", defaults.ups_load_ceiling_pct),
        ups_load_ceiling_w=watt_ceiling,
        ups_abort_max_latency_s=_flt("ups_abort_max_latency_s", defaults.ups_abort_max_latency_s),
        ups_abort_settle_max_s=_flt("ups_abort_settle_max_s", defaults.ups_abort_settle_max_s),
        ups_runtime_floor_s=_positive("ups_runtime_floor_s", defaults.ups_runtime_floor_s),
        ups_runtime_drop_frac=drop_frac,
        ups_couple_min_power_rise_w=_positive(
            "ups_couple_min_power_rise_w", defaults.ups_couple_min_power_rise_w
        ),
        ups_couple_min_temp_rise_c=_positive(
            "ups_couple_min_temp_rise_c", defaults.ups_couple_min_temp_rise_c
        ),
        ups_couple_max_skew_s=_flt("ups_couple_max_skew_s", defaults.ups_couple_max_skew_s),
        ups_couple_max_window_s=_positive(
            "ups_couple_max_window_s", defaults.ups_couple_max_window_s
        ),
        rapl_max_pl1_tdp_ratio=rapl_max_pl1_tdp_ratio,
        rapl_critical_pl1_tdp_ratio=rapl_critical_pl1_tdp_ratio,
        rapl_critical_pl2_cooler_ratio=rapl_critical_pl2_cooler_ratio,
        rapl_burst_ramp_rate_c_per_s=_positive(
            "rapl_burst_ramp_rate_c_per_s", defaults.rapl_burst_ramp_rate_c_per_s
        ),
        rapl_burst_high_temp_c=rapl_burst_high_temp_c,
        rapl_burst_min_fan_pct=rapl_burst_min_fan_pct,
        rapl_burst_max_window_s=_positive(
            "rapl_burst_max_window_s", defaults.rapl_burst_max_window_s
        ),
        rapl_thermal_max_skew_s=_flt(
            "rapl_thermal_max_skew_s", defaults.rapl_thermal_max_skew_s
        ),
        ups_ol_lb_runtime_low_s=_positive(
            "ups_ol_lb_runtime_low_s", defaults.ups_ol_lb_runtime_low_s
        ),
        ups_ol_lb_runtime_margin_s=_flt(
            "ups_ol_lb_runtime_margin_s", defaults.ups_ol_lb_runtime_margin_s
        ),
        ups_aged_battery_max_years=_positive(
            "ups_aged_battery_max_years", defaults.ups_aged_battery_max_years
        ),
        ups_degraded_peer_ratio=ups_degraded_peer_ratio,
        ups_degraded_nominal_ratio=ups_degraded_nominal_ratio,
        ups_critical_capacity_ratio=ups_critical_capacity_ratio,
        ups_full_charge_trap_pct=ups_full_charge_trap_pct,
        ups_min_charge_pct_for_capacity=ups_min_charge_pct_for_capacity,
        ups_min_load_pct_for_normalization=ups_min_load_pct_for_normalization,
    )


def _validate_mfr_date_str(value: str, *, ctx: str, observed_epoch: float | None = None) -> str:
    match = _MFR_DATE_RE.match(value)
    if match is None or match.group(2) not in {"-", "/"}:
        raise BundleValidationError(f"{ctx}: expected YYYY-MM-DD or YYYY/MM/DD date, got {value!r}")
    year, month, day = int(match.group(1)), int(match.group(3)), int(match.group(4))
    if year < 1970:
        raise BundleValidationError(f"{ctx}: year {year} precedes minimum supported year 1970")
    try:
        parsed = date(year, month, day)
    except ValueError as exc:
        raise BundleValidationError(f"{ctx}: invalid calendar date {value!r}") from exc
    if observed_epoch is not None:
        obs_date = datetime.fromtimestamp(observed_epoch, tz=UTC).date()
        if parsed > obs_date:
            raise BundleValidationError(
                f"{ctx}: manufacture date {parsed.isoformat()} is after {obs_date.isoformat()}"
            )
    return parsed.isoformat()


def _validate_rapl_limits(raw: Any) -> None:
    """``metadata.rapl_limits`` maps each host to BIOS/firmware PL1/PL2 & thermal ratings."""
    if not isinstance(raw, Mapping):
        raise BundleValidationError("bundle.metadata.rapl_limits: expected object")
    for host, cfg in raw.items():
        if not isinstance(host, str) or not host.strip():
            raise BundleValidationError("bundle.metadata.rapl_limits: host key must be non-empty")
        ctx = f"bundle.metadata.rapl_limits.{host}"
        if not isinstance(cfg, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        for key in ("pl1_w", "pl2_w", "rated_tdp_w", "cooler_dissipation_w"):
            val = _opt_float(cfg, key, ctx=ctx, allow_negative=False)
            if val is None or val <= 0.0:
                raise BundleValidationError(f"{ctx}.{key}: expected positive number")


def _validate_ups_profiles(raw: Any, *, window_end_epoch: float) -> None:
    """``metadata.ups_profiles`` maps each UPS id to optional battery/runtime metadata."""
    if not isinstance(raw, Mapping):
        raise BundleValidationError("bundle.metadata.ups_profiles: expected object")
    for ups_id, prof in raw.items():
        if not isinstance(ups_id, str) or not ups_id.strip():
            raise BundleValidationError("bundle.metadata.ups_profiles: ups_id must be non-empty")
        ctx = f"bundle.metadata.ups_profiles.{ups_id}"
        if not isinstance(prof, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        rt_low = _opt_float(prof, "battery_runtime_low_s", ctx=ctx, allow_negative=False)
        if rt_low is not None and rt_low <= 0.0:
            raise BundleValidationError(f"{ctx}.battery_runtime_low_s: must be > 0")
        nom_rt = _opt_float(prof, "nominal_runtime_s", ctx=ctx, allow_negative=False)
        if nom_rt is not None and nom_rt <= 0.0:
            raise BundleValidationError(f"{ctx}.nominal_runtime_s: must be > 0")
        nom_load = _opt_float(prof, "nominal_load_pct", ctx=ctx, allow_negative=False)
        if nom_load is not None and (nom_load <= 0.0 or nom_load > 100.0):
            raise BundleValidationError(f"{ctx}.nominal_load_pct: must be in (0, 100]")
        nom_watts = _opt_float(prof, "nominal_watts", ctx=ctx, allow_negative=False)
        if nom_watts is not None and nom_watts <= 0.0:
            raise BundleValidationError(f"{ctx}.nominal_watts: must be > 0")
        mfr_date = _opt_str(prof, "battery_mfr_date", ctx=ctx)
        if mfr_date is not None:
            _validate_mfr_date_str(
                mfr_date, ctx=f"{ctx}.battery_mfr_date", observed_epoch=window_end_epoch
            )
        _opt_str(prof, "peer_group", ctx=ctx)


def _validate_ups_hosts(raw: Any) -> None:
    """``metadata.ups_hosts`` maps a UPS bank id to the hosts it powers."""
    if not isinstance(raw, Mapping):
        raise BundleValidationError("bundle.metadata.ups_hosts: expected object")
    for ups_id, hosts in raw.items():
        if (
            not isinstance(hosts, list)
            or not hosts
            or not all(isinstance(h, str) and h.strip() for h in hosts)
        ):
            raise BundleValidationError(
                f"bundle.metadata.ups_hosts.{ups_id}: expected non-empty list of host names"
            )


def parse_bundle(data: Any) -> FlightBundle:
    """Validate and deserialize a raw decoded JSON mapping into a ``FlightBundle``."""
    if not isinstance(data, Mapping):
        raise BundleValidationError("Bundle root must be a JSON object")
    _assert_json_safe(data, "bundle")

    schema = _req_str(data, "schema", ctx="bundle")
    if schema != SCHEMA_VERSION:
        raise BundleValidationError(
            f"Unsupported bundle schema {schema!r}; expected {SCHEMA_VERSION!r}"
        )

    incident_id = _req_str(data, "incident_id", ctx="bundle")
    title = _req_str(data, "title", ctx="bundle")
    summary = _opt_str(data, "summary", ctx="bundle", default="") or ""

    raw_window = data.get("window")
    if not isinstance(raw_window, Mapping):
        raise BundleValidationError("bundle.window: expected JSON object")
    start_utc = _req_str(raw_window, "start_utc", ctx="bundle.window")
    end_utc = _req_str(raw_window, "end_utc", ctx="bundle.window")
    start_epoch = parse_utc_timestamp(start_utc, field_name="bundle.window.start_utc")
    end_epoch = parse_utc_timestamp(end_utc, field_name="bundle.window.end_utc")
    if end_epoch < start_epoch:
        raise BundleValidationError(
            f"bundle.window: end_utc ({end_utc}) precedes start_utc ({start_utc})"
        )
    if (end_epoch - start_epoch) > MAX_WINDOW_SECONDS:
        raise BundleValidationError(
            f"bundle.window: span {end_epoch - start_epoch:.1f}s exceeds max {MAX_WINDOW_SECONDS}s"
        )
    step_s = _opt_int(raw_window, "step_s", ctx="bundle.window")
    if step_s is None:
        step_s = 1
    if step_s < 1:
        raise BundleValidationError(f"bundle.window.step_s: must be >= 1, got {step_s}")
    if step_s > MAX_WINDOW_SECONDS:
        raise BundleValidationError(
            f"bundle.window.step_s: must be <= {MAX_WINDOW_SECONDS}, got {step_s}"
        )

    window = TimeWindow(
        start_utc=format_utc_timestamp(start_epoch),
        end_utc=format_utc_timestamp(end_epoch),
        start_epoch=start_epoch,
        end_epoch=end_epoch,
        step_s=step_s,
    )
    thresholds = _parse_thresholds(data.get("thresholds"))

    raw_prov = data.get("provenance", [])
    if not isinstance(raw_prov, list):
        raise BundleValidationError("bundle.provenance: expected list")
    provenance: list[ProvenanceRecord] = []
    for i, item in enumerate(raw_prov):
        ctx = f"bundle.provenance[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        provenance.append(
            ProvenanceRecord(
                source_id=_req_str(item, "source_id", ctx=ctx),
                kind=_req_str(item, "kind", ctx=ctx),
                logical_ref=_req_str(item, "logical_ref", ctx=ctx),
                sha256=_opt_str(item, "sha256", ctx=ctx),
                cadence_s=_opt_float(item, "cadence_s", ctx=ctx, allow_negative=False),
                notes=_opt_str(item, "notes", ctx=ctx, default="") or "",
            )
        )

    raw_tracks = data.get("tracks")
    if not isinstance(raw_tracks, Mapping):
        raise BundleValidationError("bundle.tracks: expected JSON object")

    # 1. qbm_thermal
    qbm_thermal: list[QbmThermalSample] = []
    raw_qbm = raw_tracks.get("qbm_thermal", [])
    if not isinstance(raw_qbm, list):
        raise BundleValidationError("bundle.tracks.qbm_thermal: expected list")
    for i, item in enumerate(raw_qbm):
        ctx = f"tracks.qbm_thermal[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        ts = _req_str(item, "ts", ctx=ctx)
        epoch = parse_utc_timestamp(ts, field_name=f"{ctx}.ts")
        fan_pct = _opt_float(item, "fan_pct", ctx=ctx, allow_negative=False)
        if fan_pct is not None and fan_pct > 100.0:
            raise BundleValidationError(f"{ctx}.fan_pct: must be <= 100.0, got {fan_pct}")
        qbm_thermal.append(
            QbmThermalSample(
                ts=format_utc_timestamp(epoch),
                epoch=epoch,
                host=_req_str(item, "host", ctx=ctx),
                temp_c=_opt_float(item, "temp_c", ctx=ctx),
                x86_pkg_temp_c=_opt_float(item, "x86_pkg_temp_c", ctx=ctx),
                fan_rpm=_opt_float(item, "fan_rpm", ctx=ctx, allow_negative=False),
                pwm1=_opt_int(item, "pwm1", ctx=ctx),
                pwm1_enable=_opt_int(item, "pwm1_enable", ctx=ctx),
                load1=_opt_float(item, "load1", ctx=ctx, allow_negative=False),
                throttles_delta=_opt_float(item, "throttles_delta", ctx=ctx, allow_negative=False),
                source=_opt_str(item, "source", ctx=ctx, default="unknown") or "unknown",
                quality=_validate_quality(item, ctx=ctx),
                sensor_channel=_opt_str(item, "sensor_channel", ctx=ctx, default="primary")
                or "primary",
                fan_pct=fan_pct,
            )
        )

    # 2. aux_sensors
    aux_sensors: list[AuxSensorSample] = []
    raw_aux = raw_tracks.get("aux_sensors", [])
    if not isinstance(raw_aux, list):
        raise BundleValidationError("bundle.tracks.aux_sensors: expected list")
    for i, item in enumerate(raw_aux):
        ctx = f"tracks.aux_sensors[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        ts = _req_str(item, "ts", ctx=ctx)
        epoch = parse_utc_timestamp(ts, field_name=f"{ctx}.ts")
        aux_sensors.append(
            AuxSensorSample(
                ts=format_utc_timestamp(epoch),
                epoch=epoch,
                sensor_id=_req_str(item, "sensor_id", ctx=ctx),
                host=_req_str(item, "host", ctx=ctx),
                metric=_req_str(item, "metric", ctx=ctx),
                value=_opt_float(item, "value", ctx=ctx),
                unit=_opt_str(item, "unit", ctx=ctx, default="") or "",
                source=_opt_str(item, "source", ctx=ctx, default="unknown") or "unknown",
                quality=_validate_quality(item, ctx=ctx),
            )
        )

    # 3. rapl_power
    rapl_power: list[RaplPowerSample] = []
    raw_rapl = raw_tracks.get("rapl_power", [])
    if not isinstance(raw_rapl, list):
        raise BundleValidationError("bundle.tracks.rapl_power: expected list")
    for i, item in enumerate(raw_rapl):
        ctx = f"tracks.rapl_power[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        ts = _req_str(item, "ts", ctx=ctx)
        epoch = parse_utc_timestamp(ts, field_name=f"{ctx}.ts")
        rapl_power.append(
            RaplPowerSample(
                ts=format_utc_timestamp(epoch),
                epoch=epoch,
                host=_req_str(item, "host", ctx=ctx),
                pkg_watts=_opt_float(item, "pkg_watts", ctx=ctx, allow_negative=False),
                psys_watts=_opt_float(item, "psys_watts", ctx=ctx, allow_negative=False),
                source=_opt_str(item, "source", ctx=ctx, default="unknown") or "unknown",
                quality=_validate_quality(item, ctx=ctx),
            )
        )

    # 4. ups
    ups_samples: list[UpsSample] = []
    raw_ups = raw_tracks.get("ups", [])
    if not isinstance(raw_ups, list):
        raise BundleValidationError("bundle.tracks.ups: expected list")
    for i, item in enumerate(raw_ups):
        ctx = f"tracks.ups[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        ts = _req_str(item, "ts", ctx=ctx)
        epoch = parse_utc_timestamp(ts, field_name=f"{ctx}.ts")
        rt_quar = item.get("runtime_quarantined", False)
        if not isinstance(rt_quar, bool):
            raise BundleValidationError(f"{ctx}.runtime_quarantined: expected bool")
        rt_low = _opt_float(item, "battery_runtime_low_s", ctx=ctx, allow_negative=False)
        if rt_low is not None and rt_low <= 0.0:
            raise BundleValidationError(f"{ctx}.battery_runtime_low_s: must be > 0, got {rt_low}")
        mfr_date_raw = _opt_str(item, "battery_mfr_date", ctx=ctx)
        mfr_date = (
            _validate_mfr_date_str(
                mfr_date_raw, ctx=f"{ctx}.battery_mfr_date", observed_epoch=epoch
            )
            if mfr_date_raw is not None
            else None
        )
        ups_samples.append(
            UpsSample(
                ts=format_utc_timestamp(epoch),
                epoch=epoch,
                ups_id=_req_str(item, "ups_id", ctx=ctx),
                realpower_watts=_opt_float(item, "realpower_watts", ctx=ctx, allow_negative=False),
                realpower_source=_opt_str(item, "realpower_source", ctx=ctx),
                load_pct=_opt_float(item, "load_pct", ctx=ctx, allow_negative=False),
                apparent_va=_opt_float(item, "apparent_va", ctx=ctx, allow_negative=False),
                input_voltage=_opt_float(item, "input_voltage", ctx=ctx, allow_negative=False),
                runtime_s=_opt_float(item, "runtime_s", ctx=ctx, allow_negative=False),
                status=_opt_str(item, "status", ctx=ctx),
                battery_pct=_opt_float(item, "battery_pct", ctx=ctx, allow_negative=False),
                source=_opt_str(item, "source", ctx=ctx, default="unknown") or "unknown",
                quality=_validate_quality(item, ctx=ctx),
                runtime_quarantined=rt_quar,
                runtime_raw_s=_opt_float(item, "runtime_raw_s", ctx=ctx, allow_negative=False),
                battery_runtime_low_s=rt_low,
                battery_mfr_date=mfr_date,
            )
        )

    # 5. runner_jobs
    runner_jobs: list[RunnerJobSpan] = []
    raw_jobs = raw_tracks.get("runner_jobs", [])
    if not isinstance(raw_jobs, list):
        raise BundleValidationError("bundle.tracks.runner_jobs: expected list")
    for i, item in enumerate(raw_jobs):
        ctx = f"tracks.runner_jobs[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        started_utc = _opt_str(item, "started_utc", ctx=ctx)
        completed_utc = _opt_str(item, "completed_utc", ctx=ctx)
        started_epoch = (
            parse_utc_timestamp(started_utc, field_name=f"{ctx}.started_utc")
            if started_utc
            else None
        )
        completed_epoch = (
            parse_utc_timestamp(completed_utc, field_name=f"{ctx}.completed_utc")
            if completed_utc
            else None
        )
        if (
            started_epoch is not None
            and completed_epoch is not None
            and completed_epoch < started_epoch
        ):
            raise BundleValidationError(
                f"{ctx}: completed_utc ({completed_utc}) precedes started_utc ({started_utc})"
            )
        runner_jobs.append(
            RunnerJobSpan(
                job_id=_req_str(item, "job_id", ctx=ctx),
                name=_req_str(item, "name", ctx=ctx),
                runner=_opt_str(item, "runner", ctx=ctx),
                host=_opt_str(item, "host", ctx=ctx),
                workflow=_opt_str(item, "workflow", ctx=ctx, default="ci") or "ci",
                started_utc=format_utc_timestamp(started_epoch) if started_epoch is not None else None,
                started_epoch=started_epoch,
                completed_utc=(
                    format_utc_timestamp(completed_epoch) if completed_epoch is not None else None
                ),
                completed_epoch=completed_epoch,
                status=_req_str(item, "status", ctx=ctx),
                conclusion=_opt_str(item, "conclusion", ctx=ctx),
                source=_opt_str(item, "source", ctx=ctx, default="unknown") or "unknown",
                quality=_validate_quality(item, ctx=ctx, allowed=VALID_JOB_QUALITIES),
            )
        )

    # 6. events
    events: list[TimelineEvent] = []
    raw_events = raw_tracks.get("events", [])
    if not isinstance(raw_events, list):
        raise BundleValidationError("bundle.tracks.events: expected list")
    for i, item in enumerate(raw_events):
        ctx = f"tracks.events[{i}]"
        if not isinstance(item, Mapping):
            raise BundleValidationError(f"{ctx}: expected object")
        ts = _req_str(item, "ts", ctx=ctx)
        epoch = parse_utc_timestamp(ts, field_name=f"{ctx}.ts")
        severity = _opt_str(item, "severity", ctx=ctx, default="info") or "info"
        if severity not in VALID_SEVERITIES:
            raise BundleValidationError(
                f"{ctx}.severity: invalid {severity!r}; expected one of {sorted(VALID_SEVERITIES)}"
            )
        raw_metrics = item.get("metrics", {})
        if not isinstance(raw_metrics, Mapping):
            raise BundleValidationError(f"{ctx}.metrics: expected object")
        # Strictly validate well-known kill-SLA numeric metrics so malformed values fail closed.
        _opt_float(raw_metrics, "kill_internal_s", ctx=f"{ctx}.metrics", allow_negative=False)
        _opt_float(raw_metrics, "kill_latency_s", ctx=f"{ctx}.metrics", allow_negative=False)
        sla_target = _opt_float(
            raw_metrics, "sla_target_s", ctx=f"{ctx}.metrics", allow_negative=False
        )
        if sla_target is not None and sla_target <= 0.0:
            raise BundleValidationError(f"{ctx}.metrics.sla_target_s: must be > 0, got {sla_target}")
        events.append(
            TimelineEvent(
                event_id=_req_str(item, "event_id", ctx=ctx),
                ts=format_utc_timestamp(epoch),
                epoch=epoch,
                kind=_req_str(item, "kind", ctx=ctx),
                service=_req_str(item, "service", ctx=ctx),
                severity=severity,
                title=_req_str(item, "title", ctx=ctx),
                detail=_opt_str(item, "detail", ctx=ctx, default="") or "",
                source=_opt_str(item, "source", ctx=ctx, default="unknown") or "unknown",
                quality=_validate_quality(item, ctx=ctx, allowed=VALID_EVENT_QUALITIES),
                metrics=dict(raw_metrics),
            )
        )

    raw_meta = data.get("metadata", {})
    if not isinstance(raw_meta, Mapping):
        raise BundleValidationError("bundle.metadata: expected object")
    if "ups_hosts" in raw_meta:
        _validate_ups_hosts(raw_meta["ups_hosts"])
    if "rapl_limits" in raw_meta:
        _validate_rapl_limits(raw_meta["rapl_limits"])
    if "ups_profiles" in raw_meta:
        _validate_ups_profiles(raw_meta["ups_profiles"], window_end_epoch=window.end_epoch)

    return FlightBundle(
        schema=schema,
        incident_id=incident_id,
        title=title,
        summary=summary,
        window=window,
        thresholds=thresholds,
        provenance=tuple(provenance),
        qbm_thermal=tuple(sorted(qbm_thermal, key=lambda s: (s.epoch, s.host))),
        aux_sensors=tuple(sorted(aux_sensors, key=lambda s: (s.epoch, s.sensor_id))),
        rapl_power=tuple(sorted(rapl_power, key=lambda s: (s.epoch, s.host))),
        ups=tuple(sorted(ups_samples, key=lambda s: (s.epoch, s.ups_id))),
        runner_jobs=tuple(
            sorted(runner_jobs, key=lambda j: (j.started_epoch or window.end_epoch, j.job_id))
        ),
        events=tuple(sorted(events, key=lambda e: (e.epoch, e.event_id))),
        metadata=dict(raw_meta),
    )


def load_bundle(path: str | pathlib.Path, *, check_opsec: bool = False) -> FlightBundle:
    """Load, strictly parse, and validate a Flight Recorder JSON bundle from disk."""
    bundle_path = pathlib.Path(path)
    try:
        raw_text = bundle_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BundleValidationError(f"Unable to read bundle {bundle_path}: {exc}") from exc

    try:
        decoded = json.loads(raw_text, parse_constant=_reject_non_finite_constant)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise BundleValidationError(f"Malformed JSON in {bundle_path}: {exc}") from exc

    if check_opsec:
        assert_opsec_clean(decoded, label=bundle_path.name)

    return parse_bundle(decoded)
