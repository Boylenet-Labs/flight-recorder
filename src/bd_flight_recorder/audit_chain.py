"""Tamper-evident SHA-256 hash-chain audit trail verifier and Outrigger relay event recorder.

Pure Python stdlib implementation supporting append-only JSONL event streams with:
- Domain-separated canonical SHA-256 chaining across every envelope field
- Strict Outrigger relay lifecycle event types
- Monotonic fencing-epoch enforcement (rejects stale writers and tail rollbacks)
- Deterministic verification detecting insertion, deletion, reordering, field mutation,
  cross-stream splicing, duplicate JSON keys, framing corruption, and stale epochs
- Strict fail-closed OPSEC and secret-hygiene rejection without echoing secret values
- Runtime validation implemented with explicit exceptions (safe under ``python3 -O``)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import pathlib
import re
import stat
import urllib.parse
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from .schema import (
    _FORBIDDEN_KEY_NAMES,
    _MAX_SAFE_INT,
    _SURROGATE_RE,
    OpsecViolationError,
    format_utc_timestamp,
    parse_utc_timestamp,
    scan_text_for_opsec,
)

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

AUDIT_CHAIN_SCHEMA: Final[str] = "boylenet.outrigger.audit_chain.v1"
_HASH_DOMAIN_PREFIX: Final[bytes] = b"boylenet.outrigger.audit_chain.v1\x00"
GENESIS_PREV_HASH: Final[str] = "0" * 64

VALID_EVENT_TYPES: Final[tuple[str, ...]] = (
    "order",
    "ack",
    "progress",
    "draft_pr",
    "validation_receipt",
    "correction",
    "closure",
)
VALID_EVENT_TYPE_SET: Final[frozenset[str]] = frozenset(VALID_EVENT_TYPES)

MAX_LINE_BYTES: Final[int] = 1_048_576  # 1 MiB per JSONL event record
MAX_CHAIN_EVENTS: Final[int] = 100_000
_MAX_SCAN_DEPTH: Final[int] = 64
_MAX_DECODE_PASSES: Final[int] = 2
_MAX_BASE64_DECODE_DEPTH: Final[int] = 2
_MAX_BASE64_CANDIDATES: Final[int] = 512
_MAX_BASE64_SINGLE_LEN: Final[int] = 65_536
_MAX_BASE64_TOTAL_DECODED_BYTES: Final[int] = 524_288

_REQUIRED_ENVELOPE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema",
        "stream_id",
        "seq",
        "fencing_epoch",
        "event_id",
        "event_type",
        "timestamp_utc",
        "actor",
        "ref_event_id",
        "payload",
        "prev_hash",
        "event_hash",
    }
)
_UNSIGNED_ENVELOPE_KEYS: Final[frozenset[str]] = _REQUIRED_ENVELOPE_KEYS - {"event_hash"}

_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")
_ID_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")

# Additional secret patterns beyond schema.scan_text_for_opsec().
# Regex literals avoid self-matching this source file via character classes.
_EXTRA_SECRET_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "pem_private_key_header",
        re.compile(r"-----BEGIN\s+(?:[A-Z0-9_-]+\s+){0,4}PR[I]VATE\s+KEY(?:\s+BLOCK)?-----"),
    ),
    (
        "windows_user_path_fwd",
        re.compile(r"(?i)[A-Z]:/Users/[A-Za-z0-9._-]+"),
    ),
    (
        "root_home_path_bare",
        re.compile(r"(?<![A-Za-z0-9_])/[r]oot(?![A-Za-z0-9_-])"),
    ),
    (
        "var_home_path",
        re.compile(r"(?i)(?<![A-Za-z0-9_])/var/h[o]me/[A-Za-z0-9._-]+"),
    ),
    (
        "token_prefix_github_short",
        re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr])_[A-Za-z0-9_]{8,}"),
    ),
    (
        "token_prefix_github_pat_any",
        re.compile(r"(?<![A-Za-z0-9])github[_]pat_[A-Za-z0-9_]{8,}"),
    ),
    (
        "token_prefix_anthropic",
        re.compile(r"(?<![A-Za-z0-9])sk-[a]nt-[A-Za-z0-9_-]{8,}"),
    ),
    (
        "token_prefix_openai_scoped",
        re.compile(r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{8,}"),
    ),
    (
        "token_prefix_openai_short",
        re.compile(r"(?<![A-Za-z0-9])sk-(?:[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{12,})"),
    ),
    (
        "token_prefix_slack_ext",
        re.compile(r"(?<![A-Za-z0-9])(?:xox[a-z]-[A-Za-z0-9-]{8,}|xapp-[0-9A-Za-z-]{12,})"),
    ),
    (
        "token_prefix_aws_ext",
        re.compile(r"(?<![A-Za-z0-9])(?:AK[I]A|AS[I]A|AB[I]A|AC[C]A)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    ),
    (
        "token_prefix_huggingface",
        re.compile(r"(?<![A-Za-z0-9])h[f]_[A-Za-z0-9]{10,}(?![A-Za-z0-9_])"),
    ),
    (
        "token_prefix_npm",
        re.compile(r"(?<![A-Za-z0-9])np[m]_[A-Za-z0-9]{12,}(?![A-Za-z0-9_])"),
    ),
    (
        "token_prefix_pypi",
        re.compile(r"(?<![A-Za-z0-9])py[p]i-[A-Za-z0-9_-]{12,}"),
    ),
    (
        "token_prefix_stripe",
        re.compile(r"(?<![A-Za-z0-9])(?:(?:sk|rk)_(?:live|test)|whsec)_[A-Za-z0-9]{12,}"),
    ),
    (
        "token_prefix_google_oauth",
        re.compile(r"(?<![A-Za-z0-9])ya[2]9\.[A-Za-z0-9_-]{10,}"),
    ),
    (
        "token_prefix_google_client_secret",
        re.compile(r"(?<![A-Za-z0-9])GOC[S]PX-[A-Za-z0-9_-]{12,}"),
    ),
    (
        "bearer_auth_header",
        re.compile(r"(?i)(?<![A-Za-z0-9_])(?:proxy[-_])?authorization\s*[:=]\s*bearer\s+\S+"),
    ),
    (
        "bearer_auth_token",
        re.compile(
            r"(?i)\bBearer\s+(?:[A-Za-z0-9._~+/=-]{12,}"
            r"|(?=[A-Za-z0-9._~+/=-]*[\d._~+/=-])[A-Za-z0-9._~+/=-]{6,})"
        ),
    ),
    (
        "basic_auth_header",
        re.compile(r"(?i)(?<![A-Za-z0-9_])(?:proxy[-_])?authorization\s*[:=]\s*basic\s+\S+"),
    ),
    (
        "cookie_header",
        re.compile(r"(?i)(?<![A-Za-z0-9_])(?:set[-_])?cookie\s*[:=]\s*\S+"),
    ),
    (
        "jwt_token",
        re.compile(r"(?<![A-Za-z0-9])e[y]J[A-Za-z0-9_-]{6,}\.e[y]J[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*"),
    ),
    (
        "slack_webhook_url",
        re.compile(r"https?://hooks\.slack(?:-gov)?\.com/services/[A-Za-z0-9/_-]{12,}"),
    ),
    (
        "discord_webhook_url",
        re.compile(r"https?://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{12,}"),
    ),
)

_BASIC_AUTH_CAND_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\bBasic\s+([A-Za-z0-9+/]{4,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_URL_SCHEME_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*://"
)
_WHITESPACE_CHARS: Final[frozenset[str]] = frozenset(" \t\r\n\v\f")
_CLI_SECRET_FLAG_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])--?"
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|access[-_]?token|"
    r"auth[-_]?token|private[-_]?key|client[-_]?secret)"
    r"(?:=|\s+)(?:\"([^\"]{0,512})\"|'([^']{0,512})'|([^\s\"'`;|&)]+))"
)
_CMD_SEP_RE: Final[re.Pattern[str]] = re.compile(r"[\n;|&]+")
_LINE_CONT_RE: Final[re.Pattern[str]] = re.compile(r"\\\r?\n")
_CURL_CMD_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bcurl\b")
_CURL_USER_FLAG_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:^|\s)(?:-u|--user)(?:=|\s+)[\"']?([^\s:\"';|&]*:[^\s\"';|&]+)"
)
_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[@-Z\\-_]"
)
_ESCAPED_ANSI_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"\\x(1[bB]|9[bBcCdD])")
_ESCAPED_LITERAL_ESC_RE: Final[re.Pattern[str]] = re.compile(
    r"\\(?:033|e)(?=\[|\]|[ -/]+[0-~])"
)

_INLINE_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_.-]{0,127})([\"']?)\s*(:(?!//)|=)\s*"
    r"(?=(?:\"([^\"]{1,512})\"|'([^']{1,512})'|([^\s\"',;}\]\r\n&?]{1,512})))"
)
_INLINE_NUMERIC_RE: Final[re.Pattern[str]] = re.compile(
    r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z"
)
_INLINE_KV_SENTINELS: Final[frozenset[str]] = frozenset(
    {"ok", "no", "yes", "none", "null", "true", "false", "n/a", "na", "unset", "empty"}
)
_JSON_UNICODE_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"\\u([0-9a-fA-F]{4})")
_BASE64_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:[A-Za-z0-9+/_-]{11,}={0,2}|[A-Za-z0-9+/_-]{10}={1,2})"
)
_BASE64_WHOLE_WS_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9+/_=\s-]{11,}\Z")
_BASE64_SUBTOKEN_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"[-_]+")
_BASE64_SLASH_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"/+")
_HEX_DIGEST_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-fA-F]+\Z")
_HEX_DIGEST_LENGTHS: Final[frozenset[int]] = frozenset({32, 40, 64, 128})
_NON_ALNUM_RUN_RE: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9]+")

_PAIR_NAME_KEYS: Final[frozenset[str]] = frozenset(
    {
        "attr",
        "attribute",
        "env",
        "env_var",
        "field",
        "header",
        "header_name",
        "k",
        "key",
        "label",
        "name",
        "param",
        "parameter",
        "property",
        "secret_name",
        "setting",
        "var",
        "variable",
    }
)
_PAIR_VALUE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "content",
        "data",
        "header_value",
        "raw",
        "secret_value",
        "text",
        "v",
        "val",
        "value",
    }
)

_EXTRA_FORBIDDEN_KEY_NAMES: Final[frozenset[str]] = _FORBIDDEN_KEY_NAMES | frozenset(
    {
        "access_key",
        "access_key_id",
        "api_secret",
        "api_token",
        "apikey",
        "auth",
        "auth_cookie",
        "auth_header",
        "auth_token",
        "authorization",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "basic_auth",
        "bearer",
        "bearer_token",
        "bot_token",
        "client_key",
        "client_secret",
        "cookie",
        "credential",
        "credentials",
        "csrf_token",
        "db_pass",
        "db_password",
        "encryption_key",
        "github_token",
        "gitlab_token",
        "hf_token",
        "huggingface_token",
        "id_token",
        "jwt",
        "jwt_token",
        "master_key",
        "npm_token",
        "oauth_token",
        "openai_api_key",
        "anthropic_api_key",
        "passwd",
        "passphrase",
        "pem_key",
        "pgpass",
        "pgpassword",
        "private_key_pem",
        "private_pem",
        "private_token",
        "proxy_authorization",
        "pwd",
        "pypi_token",
        "refresh_token",
        "secret_access_key",
        "secret_key",
        "service_account_key",
        "session_id",
        "session_key",
        "session_token",
        "set_cookie",
        "signing_key",
        "slack_token",
        "ssh_private_key",
        "stripe_key",
        "tls_key",
        "token",
        "webhook_secret",
        "webhook_token",
        "x_api_key",
        "x_auth_token",
        "x_csrf_token",
        "x_session_token",
        "xsrf_token",
    }
)
_EXTRA_FORBIDDEN_KEY_NAMES_COMPACT: Final[frozenset[str]] = frozenset(
    name.replace("_", "") for name in _EXTRA_FORBIDDEN_KEY_NAMES
)

_FORBIDDEN_KEY_SUFFIXES: Final[tuple[str, ...]] = (
    "_access_key",
    "_access_key_id",
    "_access_token",
    "_api_key",
    "_api_secret",
    "_api_token",
    "_apikey",
    "_auth_cookie",
    "_auth_header",
    "_auth_token",
    "_authorization",
    "_basic_auth",
    "_bearer_token",
    "_bot_token",
    "_client_secret",
    "_cookie",
    "_credential",
    "_credentials",
    "_csrf_token",
    "_encryption_key",
    "_github_token",
    "_gitlab_token",
    "_hf_token",
    "_id_token",
    "_jwt",
    "_jwt_token",
    "_master_key",
    "_npm_token",
    "_oauth_token",
    "_passphrase",
    "_passwd",
    "_password",
    "_pem",
    "_private_key",
    "_private_token",
    "_pwd",
    "_pypi_token",
    "_refresh_token",
    "_secret",
    "_secret_access_key",
    "_secret_key",
    "_session_key",
    "_session_token",
    "_signing_key",
    "_slack_token",
    "_ssh_key",
    "_webhook_secret",
    "_webhook_token",
    "_xsrf_token",
)

_COMPACT_FORBIDDEN_KEY_SUFFIXES: Final[tuple[str, ...]] = (
    "accesskey",
    "accesskeyid",
    "accesstoken",
    "apikey",
    "apisecret",
    "apitoken",
    "authcookie",
    "authheader",
    "authorization",
    "authtoken",
    "basicauth",
    "bearertoken",
    "bottoken",
    "clientsecret",
    "cookie",
    "credential",
    "csrftoken",
    "dbpass",
    "encryptionkey",
    "githubtoken",
    "gitlabtoken",
    "hftoken",
    "idtoken",
    "jwttoken",
    "masterkey",
    "npmtoken",
    "oauthtoken",
    "passphrase",
    "passwd",
    "password",
    "pgpass",
    "privatekey",
    "privatekeypem",
    "privatetoken",
    "pypitoken",
    "refreshtoken",
    "secret",
    "secretaccesskey",
    "secretkey",
    "sessionkey",
    "sessiontoken",
    "signingkey",
    "slacktoken",
    "sshkey",
    "sshprivatekey",
    "webhooktoken",
    "xsrftoken",
)

_VALUE_SENSITIVE_FORBIDDEN_KEY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "pass",
        "passes",
        "tokens",
    }
)
_VALUE_SENSITIVE_FORBIDDEN_KEY_SUFFIXES: Final[tuple[str, ...]] = (
    "_pass",
    "_auth",
)

_CAMEL_BOUNDARY_1_RE: Final[re.Pattern[str]] = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2_RE: Final[re.Pattern[str]] = re.compile(r"([A-Z])([A-Z][a-z])")


class AuditChainError(ValueError):
    """Raised when an audit event or chain violates schema, framing, or integrity rules."""


class StaleFencingEpochError(AuditChainError):
    """Raised when an event carries a fencing epoch older than the chain's active epoch."""


def _hash8(value: str) -> str:
    """Return the first 8 lowercase hex chars of SHA-256(value) for OPSEC-safe correlation."""
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()[:8]


def _redacted_key_label(key: object) -> str:
    return f"<key:{_hash8(str(key))}>"


def _summarize_keys_redacted(keys: list[str] | set[str] | frozenset[str]) -> str:
    hashes = sorted({_hash8(str(k)) for k in keys})
    shown = ", ".join(hashes[:8])
    if len(hashes) > 8:
        shown += f", +{len(hashes) - 8} more"
    return f"count={len(hashes)}, sha256_8=[{shown}]"


def _safe_id_for_output(value: str | None) -> str | None:
    if value is None:
        return None
    if not _ID_RE.match(value) or _scan_text(value):
        return f"<redacted:{_hash8(value)}>"
    return value


def _safe_display_token(value: Any) -> str:
    if isinstance(value, str) and _ID_RE.match(value) and not _scan_text(value):
        return repr(value)
    return f"<redacted:{_hash8(repr(value))}>"


def _parse_utc_timestamp_redacted(value: Any, *, field_name: str) -> float:
    if not isinstance(value, str) or not value.strip():
        raise AuditChainError(f"{field_name}: expected non-empty ISO-8601 UTC string")
    try:
        return parse_utc_timestamp(value, field_name=field_name)
    except ValueError:
        raise AuditChainError(
            f"{field_name}: invalid ISO-8601 UTC timestamp (must include explicit timezone)"
        ) from None


class _ScanBudget:
    __slots__ = ("b64_candidates", "b64_decoded_bytes")

    def __init__(self) -> None:
        self.b64_candidates = 0
        self.b64_decoded_bytes = 0


def _normalize_key_name(key: str) -> str:
    split = _CAMEL_BOUNDARY_2_RE.sub(r"\1_\2", key.strip())
    split = _CAMEL_BOUNDARY_1_RE.sub(r"\1_\2", split)
    return _NON_ALNUM_RUN_RE.sub("_", split.lower()).strip("_")


def _singularize_key(value: str) -> str:
    if len(value) > 5 and value.endswith("passes"):
        return value[:-2]
    if len(value) > 3 and value.endswith("s") and not value.endswith(("ss", "us", "is")):
        return value[:-1]
    return value


def _is_non_secret_primitive_value(value: Any) -> bool:
    return value is None or isinstance(value, (bool, int, float))


def _is_forbidden_key(key: str, *, allow_primitive_exempt: bool = False) -> bool:
    normalized = _normalize_key_name(key)
    if not normalized:
        return False
    compact = normalized.replace("_", "")
    if allow_primitive_exempt and normalized in _VALUE_SENSITIVE_FORBIDDEN_KEY_NAMES:
        return False
    candidates = {normalized, _singularize_key(normalized)}
    compact_candidates = {compact, _singularize_key(compact)}
    if candidates & _EXTRA_FORBIDDEN_KEY_NAMES:
        return True
    if compact_candidates & _EXTRA_FORBIDDEN_KEY_NAMES_COMPACT:
        return True
    if any(cand.endswith(_FORBIDDEN_KEY_SUFFIXES) for cand in candidates):
        return True
    if any(cand.endswith(_COMPACT_FORBIDDEN_KEY_SUFFIXES) for cand in compact_candidates):
        return True
    if not allow_primitive_exempt:
        if candidates & _VALUE_SENSITIVE_FORBIDDEN_KEY_NAMES:
            return True
        if any(cand.endswith(_VALUE_SENSITIVE_FORBIDDEN_KEY_SUFFIXES) for cand in candidates):
            return True
    return False


def _strip_ansi(text: str) -> str:
    if "\x1b" not in text and "\x9b" not in text and "\x9d" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


def _decode_escaped_ansi(match: re.Match[str]) -> str:
    return chr(int(match.group(1), 16))


def _has_basic_auth_token(text: str) -> bool:
    if "basic" not in text.lower():
        return False
    for match in _BASIC_AUTH_CAND_RE.finditer(text):
        tok = match.group(1)
        if len(tok) >= 16 and not tok.islower():
            return True
        stripped = tok.rstrip("=")
        if len(stripped) < 4 or len(stripped) % 4 == 1:
            continue
        padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=True)
        except (ValueError, binascii.Error):
            continue
        if b":" in decoded and all(32 <= b <= 126 for b in decoded):
            return True
    return False


def _has_url_embedded_credentials(text: str) -> bool:
    if "://" not in text or "@" not in text:
        return False
    n = len(text)
    no_at_until = -1
    for match in _URL_SCHEME_RE.finditer(text):
        pos = match.end()
        if pos < no_at_until:
            continue
        i = pos
        while i < n:
            ch = text[i]
            if ch == ":":
                break
            if ch in _WHITESPACE_CHARS or ch == "/" or ch == "@":
                i = -1
                break
            i += 1
        if i < 0 or i >= n:
            continue
        j = i + 1
        if j >= n or text[j] in _WHITESPACE_CHARS or text[j] == "@":
            continue
        while j < n:
            ch = text[j]
            if ch == "@":
                return True
            if ch in _WHITESPACE_CHARS:
                no_at_until = j
                break
            j += 1
        else:
            no_at_until = n
    return False


def _has_cli_secret_flag(text: str) -> bool:
    if "-" not in text:
        return False
    for match in _CLI_SECRET_FLAG_RE.finditer(text):
        val = (match.group(1) if match.group(1) is not None else (
            match.group(2) if match.group(2) is not None else match.group(3)
        )).strip()
        if not val or val.lower() in _INLINE_KV_SENTINELS:
            continue
        return True
    return False


def _has_curl_user_flag(text: str) -> bool:
    if "curl" not in text.lower():
        return False
    normalized = _LINE_CONT_RE.sub(" ", text) if "\\\n" in text or "\\\r\n" in text else text
    for seg in _CMD_SEP_RE.split(normalized):
        m_curl = _CURL_CMD_RE.search(seg)
        if m_curl is not None and _CURL_USER_FLAG_RE.search(seg, m_curl.end()):
            return True
    return False


def _decode_json_unicode_escape(match: re.Match[str]) -> str:
    cp = int(match.group(1), 16)
    if 0xD800 <= cp <= 0xDFFF:
        return match.group(0)
    return chr(cp)


def _decode_text_variants(text: str) -> list[str]:
    """Return bounded unique decoded forms (URL-decoded and escaped literals) of ``text``."""
    variants: list[str] = [text]
    seen: set[str] = {text}
    ansi_checked: set[str] = set()

    def _add(candidate: str) -> None:
        if candidate and candidate not in seen:
            seen.add(candidate)
            variants.append(candidate)

    frontier = [text]
    for _ in range(_MAX_DECODE_PASSES):
        next_frontier: list[str] = []
        for item in frontier:
            if "%" in item:
                uq = urllib.parse.unquote(item)
                if uq != item and uq not in seen:
                    _add(uq)
                    next_frontier.append(uq)
            if "%" in item or "+" in item:
                uqp = urllib.parse.unquote_plus(item)
                if uqp != item and uqp not in seen:
                    _add(uqp)
                    next_frontier.append(uqp)
            if (
                "\\u" in item
                or "\\x" in item
                or "\\033" in item
                or "\\e" in item
                or "\\/" in item
                or "\\\\" in item
                or "\\n" in item
                or "\\r" in item
                or "\\t" in item
            ):
                unesc = (
                    item.replace("\\/", "/")
                    .replace("\\\\", "\\")
                    .replace("\\r", "\r")
                    .replace("\\n", "\n")
                    .replace("\\t", "\t")
                )
                if "\\u" in unesc:
                    unesc = _JSON_UNICODE_ESCAPE_RE.sub(_decode_json_unicode_escape, unesc)
                if "\\x" in unesc:
                    unesc = _ESCAPED_ANSI_PREFIX_RE.sub(_decode_escaped_ansi, unesc)
                if "\\033" in unesc or "\\e" in unesc:
                    unesc = _ESCAPED_LITERAL_ESC_RE.sub("\x1b", unesc)
                if unesc != item and unesc not in seen:
                    _add(unesc)
                    next_frontier.append(unesc)
            if item not in ansi_checked and ("\x1b" in item or "\x9b" in item or "\x9d" in item):
                ansi_checked.add(item)
                stripped = _strip_ansi(item)
                if stripped != item and stripped not in seen:
                    _add(stripped)
                    next_frontier.append(stripped)
        if not next_frontier:
            break
        frontier = next_frontier
    for item in list(variants):
        if item not in ansi_checked and ("\x1b" in item or "\x9b" in item or "\x9d" in item):
            ansi_checked.add(item)
            stripped = _strip_ansi(item)
            if stripped != item:
                _add(stripped)
    return variants


def _scan_text_raw(text: str) -> list[str]:
    findings = scan_text_for_opsec(text)
    for code, pattern in _EXTRA_SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(code)
    if _has_basic_auth_token(text):
        findings.append("basic_auth_token")
    if _has_url_embedded_credentials(text):
        findings.append("url_embedded_credentials")
    if _has_cli_secret_flag(text):
        findings.append("cli_secret_flag")
    if _has_curl_user_flag(text):
        findings.append("curl_basic_auth_flag")
    if "=" in text or ":" in text:
        for match in _INLINE_KV_RE.finditer(text):
            key_name = match.group(1)
            if len(key_name) < 3:
                continue
            key_quote = match.group(2)
            sep = match.group(3)
            quoted_val = match.group(4) or match.group(5)
            unquoted_val = match.group(6)
            raw_val = (quoted_val or unquoted_val or "").strip()
            if not raw_val or raw_val.lower() in _INLINE_KV_SENTINELS:
                continue
            if (
                sep == ":"
                and not key_quote
                and quoted_val is None
                and _normalize_key_name(key_name) in {"pass", "passes"}
            ):
                continue
            allow_primitive_exempt = (
                sep == ":"
                and quoted_val is None
                and unquoted_val is not None
                and _INLINE_NUMERIC_RE.match(raw_val) is not None
            )
            if not _is_forbidden_key(key_name, allow_primitive_exempt=allow_primitive_exempt):
                continue
            findings.append("inline_secret_assignment")
            break
    return findings


def _decode_b64_to_text(candidate: str, budget: _ScanBudget) -> str | None:
    if len(candidate) < 11 or len(set(candidate)) == 1:
        return None
    if len(candidate) > _MAX_BASE64_SINGLE_LEN:
        return None
    stripped = candidate.rstrip("=")
    if len(stripped) < 10 or len(stripped) % 4 == 1:
        return None
    if len(stripped) in _HEX_DIGEST_LENGTHS and _HEX_DIGEST_RE.match(stripped):
        return None
    normalized = stripped.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
    try:
        decoded_bytes = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    budget.b64_decoded_bytes += len(decoded_bytes)
    if budget.b64_decoded_bytes > _MAX_BASE64_TOTAL_DECODED_BYTES:
        return None
    try:
        return decoded_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        if not decoded_bytes:
            return None
        printable = sum(1 for b in decoded_bytes if b in (9, 10, 13) or 32 <= b <= 126)
        if printable / len(decoded_bytes) >= 0.75:
            return decoded_bytes.decode("utf-8", errors="ignore")
        return None


def _scan_b64_candidate(
    candidate: str,
    findings: list[str],
    budget: _ScanBudget,
    *,
    _b64_depth: int,
) -> None:
    if len(candidate) < 11 or len(set(candidate)) == 1:
        return
    if len(candidate) > _MAX_BASE64_SINGLE_LEN:
        findings.append("base64_scan_limit_exceeded")
        return
    stripped = candidate.rstrip("=")
    if len(stripped) in _HEX_DIGEST_LENGTHS and _HEX_DIGEST_RE.match(stripped):
        return
    budget.b64_candidates += 1
    if budget.b64_candidates > _MAX_BASE64_CANDIDATES:
        findings.append("base64_scan_limit_exceeded")
        return
    decoded = _decode_b64_to_text(candidate, budget)
    if budget.b64_decoded_bytes > _MAX_BASE64_TOTAL_DECODED_BYTES:
        findings.append("base64_scan_limit_exceeded")
        return
    if decoded is not None:
        for code in _scan_text(decoded, _budget=budget, _b64_depth=_b64_depth + 1):
            findings.append(code if code.startswith("base64_") else f"base64_{code}")


def _iter_b64_subtokens(cand: str) -> list[str]:
    pieces: list[str] = []
    if "-" in cand or "_" in cand:
        pieces.extend(_BASE64_SUBTOKEN_SPLIT_RE.split(cand))
    if "/" in cand:
        slash_sources = pieces if pieces else [cand]
        for src in list(slash_sources):
            if "/" in src:
                pieces.extend(_BASE64_SLASH_SPLIT_RE.split(src))
                if src.endswith("="):
                    idx = -1
                    for _ in range(2):
                        idx = src.find("/", idx + 1)
                        if idx < 0:
                            break
                        pieces.append(src[idx + 1 :])
    return [sub for sub in pieces if len(sub) >= 11]


def _scan_text(
    text: str,
    *,
    _budget: _ScanBudget | None = None,
    _b64_depth: int = 0,
    _check_b64: bool = True,
) -> list[str]:
    budget = _budget if _budget is not None else _ScanBudget()
    findings: list[str] = []
    variants = _decode_text_variants(text)
    for idx, variant in enumerate(variants):
        raw_hits = _scan_text_raw(variant)
        if idx == 0:
            findings.extend(raw_hits)
        else:
            for code in raw_hits:
                findings.append(f"encoded_{code}")

    if not _check_b64 or _b64_depth >= _MAX_BASE64_DECODE_DEPTH:
        return findings

    seen_cands: set[str] = set()
    for variant in variants:
        if any(ch.isspace() for ch in variant) and _BASE64_WHOLE_WS_RE.match(variant):
            compact = "".join(variant.split())
            if compact not in seen_cands:
                seen_cands.add(compact)
                _scan_b64_candidate(compact, findings, budget, _b64_depth=_b64_depth)
                if "base64_scan_limit_exceeded" in findings:
                    return findings
        for match in _BASE64_CANDIDATE_RE.finditer(variant):
            cand = match.group(0)
            if cand not in seen_cands:
                seen_cands.add(cand)
                _scan_b64_candidate(cand, findings, budget, _b64_depth=_b64_depth)
            if "-" in cand or "_" in cand or "/" in cand:
                for sub in _iter_b64_subtokens(cand):
                    if sub not in seen_cands:
                        seen_cands.add(sub)
                        _scan_b64_candidate(sub, findings, budget, _b64_depth=_b64_depth)
            if "base64_scan_limit_exceeded" in findings:
                return findings
    return findings


def _scan_key_is_forbidden(key_str: str, *, allow_primitive_exempt: bool = False) -> bool:
    return any(
        _is_forbidden_key(variant, allow_primitive_exempt=allow_primitive_exempt)
        for variant in _decode_text_variants(key_str)
    )


def _scan_audit_value(
    value: Any,
    path: str,
    findings: list[str],
    budget: _ScanBudget,
    *,
    _depth: int = 0,
) -> None:
    if _depth > _MAX_SCAN_DEPTH:
        findings.append(f"max_depth_exceeded:{path}")
        return
    if isinstance(value, str):
        for code in _scan_text(value, _budget=budget):
            findings.append(f"{code}:{path}")
        return
    if isinstance(value, (bytes, bytearray)):
        try:
            decoded = bytes(value).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            findings.append(f"invalid_utf8:{path}")
            decoded = bytes(value).decode("utf-8", errors="replace")
        for code in _scan_text(decoded, _budget=budget):
            findings.append(f"{code}:{path}")
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for idx, item in enumerate(value):
            _scan_audit_value(item, f"{path}[{idx}]", findings, budget, _depth=_depth + 1)
        return
    if isinstance(value, Mapping):
        pair_names: list[str] = []
        pair_values: list[str] = []
        for key, item in value.items():
            if isinstance(key, (bytes, bytearray)):
                try:
                    key_str = bytes(key).decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    findings.append(f"invalid_utf8_key:{path}")
                    key_str = bytes(key).decode("utf-8", errors="replace")
            else:
                key_str = str(key)
            key_label = _redacted_key_label(key_str)
            if _scan_key_is_forbidden(
                key_str, allow_primitive_exempt=_is_non_secret_primitive_value(item)
            ):
                findings.append(f"forbidden_key:{path}.{key_label}")
            for code in _scan_text(key_str, _budget=budget):
                findings.append(f"{code}:{path}.{key_label}")
            if isinstance(item, str):
                item_prefix = item.lstrip()[:1024]
                for code in _scan_text(
                    f"{key_str}={item_prefix}", _budget=budget, _check_b64=False
                ):
                    findings.append(f"{code}:{path}.{key_label}")
                for code in _scan_text(
                    f"{key_str}: {item_prefix}", _budget=budget, _check_b64=False
                ):
                    findings.append(f"{code}:{path}.{key_label}")
                norm_k = _normalize_key_name(key_str)
                if norm_k in _PAIR_NAME_KEYS:
                    pair_names.append(item)
                if norm_k in _PAIR_VALUE_KEYS:
                    pair_values.append(item)
            _scan_audit_value(item, f"{path}.{key_label}", findings, budget, _depth=_depth + 1)
        for p_name in pair_names:
            for p_val in pair_values:
                val_stripped = p_val.strip()
                if (
                    _scan_key_is_forbidden(p_name)
                    and val_stripped
                    and val_stripped.lower() not in _INLINE_KV_SENTINELS
                ):
                    findings.append(f"forbidden_key_pair:{path}")
                for code in _scan_text(f"{p_name}={p_val}", _budget=budget, _check_b64=False):
                    findings.append(f"{code}:{path}")
                for code in _scan_text(f"{p_name}: {p_val}", _budget=budget, _check_b64=False):
                    findings.append(f"{code}:{path}")


def scan_audit_payload_for_secrets(payload: Any, *, label: str = "audit_event") -> list[str]:
    """Return sorted unique secret/OPSEC finding descriptors without echoing secret values."""
    findings: list[str] = []
    budget = _ScanBudget()
    if isinstance(payload, (bytes, bytearray)):
        decoded = bytes(payload).decode("utf-8", errors="strict")
        findings.extend(_scan_text(decoded, _budget=budget))
    elif isinstance(payload, str):
        findings.extend(_scan_text(payload, _budget=budget))
    else:
        _scan_audit_value(payload, label, findings, budget)
    return sorted(set(findings))


def assert_audit_payload_clean(payload: Any, *, label: str = "audit_event") -> None:
    """Raise ``OpsecViolationError`` if any secret or OPSEC pattern is present."""
    findings = scan_audit_payload_for_secrets(payload, label=label)
    if findings:
        raise OpsecViolationError(f"{label}: secret/OPSEC violation(s): {', '.join(findings[:8])}")


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-safe object into deterministic canonical UTF-8 bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _validate_identifier(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise AuditChainError(
            f"{field_name}: must match {_ID_RE.pattern!r} (non-empty safe identifier)"
        )
    return value


def _validate_non_negative_int(value: Any, *, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise AuditChainError(f"{field_name}: expected integer, got {type(value).__name__}")
    if value < 0 or value > _MAX_SAFE_INT:
        raise AuditChainError(f"{field_name}: integer must be in [0, {_MAX_SAFE_INT}]")
    return value


def _validate_sha256_hex(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise AuditChainError(f"{field_name}: expected 64-character lowercase SHA-256 hex digest")
    return value


def _assert_json_safe_redacted(value: Any, path: str, *, _depth: int = 0) -> None:
    """Reject non-finite floats, lone UTF-16 surrogates, and excessive nesting without echoing keys."""
    if _depth > _MAX_SCAN_DEPTH:
        raise AuditChainError(f"{path}: nesting depth exceeds maximum ({_MAX_SCAN_DEPTH})")
    if isinstance(value, str):
        if _SURROGATE_RE.search(value):
            raise AuditChainError(f"{path}: lone UTF-16 surrogate character rejected")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AuditChainError(f"{path}: non-finite number {value!r}")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_json_safe_redacted(item, f"{path}[{idx}]", _depth=_depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and _SURROGATE_RE.search(key):
                raise AuditChainError(
                    f"{path}: lone UTF-16 surrogate character in object key rejected"
                )
            _assert_json_safe_redacted(
                item, f"{path}.{_redacted_key_label(key)}", _depth=_depth + 1
            )


def _validate_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise AuditChainError(f"payload: expected JSON object, got {type(payload).__name__}")
    _assert_json_safe_redacted(payload, "payload")
    # Ensure keys are strictly strings so canonical serialization round-trips identically.
    _assert_string_keys(payload, "payload")
    # Return a deep JSON round-tripped copy to prevent caller mutation after hashing.
    return json.loads(_canonical_json_bytes(payload).decode("utf-8"))  # type: ignore[no-any-return]


def _assert_string_keys(value: Any, path: str, *, _depth: int = 0) -> None:
    if _depth > _MAX_SCAN_DEPTH:
        raise AuditChainError(f"{path}: nesting depth exceeds maximum ({_MAX_SCAN_DEPTH})")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise AuditChainError(f"{path}: object keys must be strings, got {type(key).__name__}")
            _assert_string_keys(item, f"{path}.{_redacted_key_label(key)}", _depth=_depth + 1)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_string_keys(item, f"{path}[{idx}]", _depth=_depth + 1)


def _strict_json_loads(line: str) -> tuple[Any, list[str]]:
    """Parse JSON rejecting duplicate keys and non-finite constants (NaN/Infinity)."""
    dup_keys: list[str] = []

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                dup_keys.append(key)
            obj[key] = val
        return obj

    def _reject_constant(literal: str) -> Any:
        raise AuditChainError(f"non-finite JSON constant rejected: {literal!r}")

    parsed = json.loads(
        line,
        object_pairs_hook=_pairs_hook,
        parse_constant=_reject_constant,
    )
    return parsed, dup_keys


def compute_event_hash(unsigned_event: Mapping[str, Any]) -> str:
    """Compute the domain-separated SHA-256 hex digest of an unsigned audit event envelope."""
    if not isinstance(unsigned_event, Mapping):
        raise AuditChainError("unsigned_event must be a mapping")
    keys = frozenset(unsigned_event.keys())
    if "event_hash" in keys:
        raise AuditChainError("unsigned_event must not include 'event_hash'")
    if keys != _UNSIGNED_ENVELOPE_KEYS:
        missing = sorted(_UNSIGNED_ENVELOPE_KEYS - keys)
        extra = sorted(keys - _UNSIGNED_ENVELOPE_KEYS)
        parts: list[str] = []
        if missing:
            parts.append(f"missing={missing}")
        if extra:
            parts.append(f"extra=({_summarize_keys_redacted(extra)})")
        raise AuditChainError(f"unsigned_event keys mismatch ({', '.join(parts)})")
    _assert_json_safe_redacted(unsigned_event, "unsigned_event")
    _assert_string_keys(unsigned_event, "unsigned_event")
    canonical = _canonical_json_bytes(dict(unsigned_event))
    return hashlib.sha256(_HASH_DOMAIN_PREFIX + canonical).hexdigest()


@dataclass(frozen=True)
class AuditEvent:
    """Immutable Outrigger relay audit event bound into a SHA-256 hash chain."""

    schema: str
    stream_id: str
    seq: int
    fencing_epoch: int
    event_id: str
    event_type: str
    timestamp_utc: str
    actor: str
    ref_event_id: str | None
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "stream_id": self.stream_id,
            "seq": self.seq,
            "fencing_epoch": self.fencing_epoch,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp_utc": self.timestamp_utc,
            "actor": self.actor,
            "ref_event_id": self.ref_event_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        doc = self.unsigned_dict()
        doc["event_hash"] = self.event_hash
        return doc

    def to_json_line(self) -> str:
        return _canonical_json_bytes(self.to_dict()).decode("utf-8")


@dataclass(frozen=True)
class ChainIssue:
    """Single deterministic verification failure in an audit trail."""

    code: str
    message: str
    line_no: int | None = None
    seq: int | None = None
    event_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "line_no": self.line_no,
            "seq": self.seq,
            "event_id": self.event_id,
        }


@dataclass(frozen=True)
class ChainVerificationResult:
    """Complete deterministic verification summary for an audit trail stream."""

    valid: bool
    stream_id: str | None
    event_count: int
    head_seq: int | None
    head_hash: str
    head_fencing_epoch: int | None
    closed: bool
    closure_event_id: str | None
    issues: tuple[ChainIssue, ...]
    events: tuple[AuditEvent, ...]

    def to_dict(self, *, include_events: bool = False) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "valid": self.valid,
            "stream_id": self.stream_id,
            "event_count": self.event_count,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "head_fencing_epoch": self.head_fencing_epoch,
            "closed": self.closed,
            "closure_event_id": self.closure_event_id,
            "issues": [issue.to_dict() for issue in self.issues],
        }
        if include_events:
            doc["events"] = [event.to_dict() for event in self.events]
        return doc


def create_audit_event(
    *,
    stream_id: str,
    seq: int,
    fencing_epoch: int,
    event_type: str,
    actor: str,
    payload: Mapping[str, Any] | None = None,
    prev_hash: str = GENESIS_PREV_HASH,
    event_id: str | None = None,
    timestamp_utc: str | None = None,
    ref_event_id: str | None = None,
    check_opsec: bool = True,
) -> AuditEvent:
    """Construct and sign a validated ``AuditEvent`` without touching the filesystem."""
    clean_stream_id = _validate_identifier(stream_id, field_name="stream_id")
    clean_seq = _validate_non_negative_int(seq, field_name="seq")
    clean_epoch = _validate_non_negative_int(fencing_epoch, field_name="fencing_epoch")
    clean_actor = _validate_identifier(actor, field_name="actor")
    clean_prev_hash = _validate_sha256_hex(prev_hash, field_name="prev_hash")

    if clean_seq == 0 and clean_prev_hash != GENESIS_PREV_HASH:
        raise AuditChainError("seq=0 must link to GENESIS_PREV_HASH")
    if clean_seq > 0 and clean_prev_hash == GENESIS_PREV_HASH:
        raise AuditChainError("seq>0 must link to the preceding event hash, not GENESIS_PREV_HASH")

    if event_type not in VALID_EVENT_TYPE_SET:
        raise AuditChainError(
            f"event_type: {_safe_display_token(event_type)} is not valid; "
            f"expected one of {list(VALID_EVENT_TYPES)}"
        )

    if event_id is None:
        clean_event_id = f"ev-{clean_seq:06d}-{uuid.uuid4().hex[:12]}"
    else:
        clean_event_id = _validate_identifier(event_id, field_name="event_id")

    if ref_event_id is None:
        if event_type == "correction":
            raise AuditChainError("correction events require ref_event_id referencing a prior event")
        clean_ref: str | None = None
    else:
        clean_ref = _validate_identifier(ref_event_id, field_name="ref_event_id")
        if clean_ref == clean_event_id:
            raise AuditChainError("ref_event_id cannot reference the event itself")

    if timestamp_utc is None:
        clean_ts = format_utc_timestamp(datetime.now(tz=UTC).timestamp(), include_millis=True)
    else:
        parsed_epoch = _parse_utc_timestamp_redacted(timestamp_utc, field_name="timestamp_utc")
        clean_ts = format_utc_timestamp(parsed_epoch, include_millis=True)

    raw_payload = {} if payload is None else dict(payload)
    clean_payload = _validate_payload(raw_payload)

    unsigned: dict[str, Any] = {
        "schema": AUDIT_CHAIN_SCHEMA,
        "stream_id": clean_stream_id,
        "seq": clean_seq,
        "fencing_epoch": clean_epoch,
        "event_id": clean_event_id,
        "event_type": event_type,
        "timestamp_utc": clean_ts,
        "actor": clean_actor,
        "ref_event_id": clean_ref,
        "payload": clean_payload,
        "prev_hash": clean_prev_hash,
    }

    if check_opsec:
        assert_audit_payload_clean(unsigned, label=f"audit_event[{clean_seq}]")

    event_hash = compute_event_hash(unsigned)
    return AuditEvent(
        schema=AUDIT_CHAIN_SCHEMA,
        stream_id=clean_stream_id,
        seq=clean_seq,
        fencing_epoch=clean_epoch,
        event_id=clean_event_id,
        event_type=event_type,
        timestamp_utc=clean_ts,
        actor=clean_actor,
        ref_event_id=clean_ref,
        payload=clean_payload,
        prev_hash=clean_prev_hash,
        event_hash=event_hash,
    )


def verify_audit_chain_jsonl(
    raw_jsonl: str | bytes,
    *,
    expected_stream_id: str | None = None,
    expected_head_hash: str | None = None,
    expected_count: int | None = None,
    min_fencing_epoch: int | None = None,
    require_closure: bool = False,
    allow_empty: bool = True,
    allow_after_closure: bool = False,
    enforce_monotonic_timestamps: bool = False,
    check_opsec: bool = True,
) -> ChainVerificationResult:
    """Deterministically verify a SHA-256 hash-chained JSONL audit stream."""
    issues: list[ChainIssue] = []
    events: list[AuditEvent] = []

    norm_expected_stream: str | None = None
    if expected_stream_id is not None:
        norm_expected_stream = _validate_identifier(expected_stream_id, field_name="expected_stream_id")
    norm_expected_head: str | None = None
    if expected_head_hash is not None:
        norm_expected_head = _validate_sha256_hex(expected_head_hash, field_name="expected_head_hash")
    if expected_count is not None:
        expected_count = _validate_non_negative_int(expected_count, field_name="expected_count")
    if min_fencing_epoch is not None:
        min_fencing_epoch = _validate_non_negative_int(min_fencing_epoch, field_name="min_fencing_epoch")

    if isinstance(raw_jsonl, bytes):
        try:
            text = raw_jsonl.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            issues.append(ChainIssue(code="INVALID_UTF8", message=f"stream is not valid UTF-8: {exc}"))
            return ChainVerificationResult(
                valid=False,
                stream_id=_safe_id_for_output(norm_expected_stream),
                event_count=0,
                head_seq=None,
                head_hash=GENESIS_PREV_HASH,
                head_fencing_epoch=None,
                closed=False,
                closure_event_id=None,
                issues=tuple(issues),
                events=(),
            )
    elif isinstance(raw_jsonl, str):
        text = raw_jsonl
    else:
        raise AuditChainError(f"raw_jsonl must be str or bytes, got {type(raw_jsonl).__name__}")

    if text == "":
        lines: list[str] = []
    else:
        parts = text.split("\n")
        if parts[-1] == "":
            parts.pop()
        lines = parts

    if len(lines) > MAX_CHAIN_EVENTS:
        issues.append(
            ChainIssue(
                code="CHAIN_TOO_LARGE",
                message=f"event count {len(lines)} exceeds maximum allowed ({MAX_CHAIN_EVENTS})",
            )
        )
        return ChainVerificationResult(
            valid=False,
            stream_id=_safe_id_for_output(norm_expected_stream),
            event_count=0,
            head_seq=None,
            head_hash=GENESIS_PREV_HASH,
            head_fencing_epoch=None,
            closed=False,
            closure_event_id=None,
            issues=tuple(issues),
            events=(),
        )

    stream_id: str | None = norm_expected_stream
    expected_seq = 0
    expected_prev_hash = GENESIS_PREV_HASH
    max_epoch: int | None = None
    last_timestamp: float | None = None
    seen_event_ids: set[str] = set()
    closed = False
    closure_event_id: str | None = None

    for idx, line in enumerate(lines):
        line_no = idx + 1
        line_bytes = line.encode("utf-8", errors="surrogatepass")
        if len(line_bytes) > MAX_LINE_BYTES:
            issues.append(
                ChainIssue(
                    code="LINE_TOO_LARGE",
                    message=f"line exceeds maximum size ({MAX_LINE_BYTES} bytes)",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
            expected_seq += 1
            continue
        if "\r" in line:
            issues.append(
                ChainIssue(
                    code="INVALID_FRAMING",
                    message="carriage return (CR) is not permitted inside JSONL audit records",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
            expected_seq += 1
            continue
        if line == "" or line.strip() == "":
            issues.append(
                ChainIssue(
                    code="BLANK_LINE",
                    message="blank or whitespace-only line is not permitted in an append-only chain",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
            expected_seq += 1
            continue

        try:
            doc, dup_keys = _strict_json_loads(line)
        except (ValueError, RecursionError) as exc:
            issues.append(
                ChainIssue(
                    code="INVALID_JSON",
                    message=f"malformed JSON record: {exc}",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
            expected_seq += 1
            continue

        if dup_keys:
            issues.append(
                ChainIssue(
                    code="DUPLICATE_JSON_KEY",
                    message=f"duplicate JSON key(s) rejected ({_summarize_keys_redacted(dup_keys)})",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
            expected_seq += 1
            continue

        if not isinstance(doc, dict):
            issues.append(
                ChainIssue(
                    code="INVALID_RECORD_TYPE",
                    message=f"expected JSON object, got {type(doc).__name__}",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
            expected_seq += 1
            continue

        keys = frozenset(doc.keys())
        missing_keys = sorted(_REQUIRED_ENVELOPE_KEYS - keys)
        extra_keys = sorted(keys - _REQUIRED_ENVELOPE_KEYS)
        if missing_keys:
            issues.append(
                ChainIssue(
                    code="MISSING_FIELD",
                    message=f"missing required field(s): {missing_keys}",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
        if extra_keys:
            issues.append(
                ChainIssue(
                    code="UNKNOWN_FIELD",
                    message=f"unexpected top-level field(s) ({_summarize_keys_redacted(extra_keys)})",
                    line_no=line_no,
                    seq=expected_seq,
                )
            )
        if missing_keys or extra_keys:
            expected_seq += 1
            continue

        raw_event_id = doc.get("event_id")
        ev_id_hint = (
            _safe_id_for_output(raw_event_id)
            if isinstance(raw_event_id, str) and len(raw_event_id) <= 128
            else None
        )
        raw_seq = doc.get("seq")
        seq_hint = raw_seq if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else None

        try:
            _assert_json_safe_redacted(doc, f"line[{line_no}]")
            _assert_string_keys(doc, f"line[{line_no}]")
        except ValueError as exc:
            issues.append(
                ChainIssue(
                    code="INVALID_FIELD",
                    message=str(exc),
                    line_no=line_no,
                    seq=seq_hint,
                    event_id=ev_id_hint,
                )
            )
            expected_seq += 1
            continue

        row_schema = doc["schema"]
        if row_schema != AUDIT_CHAIN_SCHEMA:
            issues.append(
                ChainIssue(
                    code="INVALID_SCHEMA",
                    message=f"expected schema {AUDIT_CHAIN_SCHEMA!r}, got {_safe_display_token(row_schema)}",
                    line_no=line_no,
                    seq=seq_hint,
                    event_id=ev_id_hint,
                )
            )

        row_valid_fields = True
        try:
            row_stream_id = _validate_identifier(doc["stream_id"], field_name="stream_id")
            row_seq = _validate_non_negative_int(doc["seq"], field_name="seq")
            row_epoch = _validate_non_negative_int(doc["fencing_epoch"], field_name="fencing_epoch")
            row_event_id = _validate_identifier(doc["event_id"], field_name="event_id")
            row_actor = _validate_identifier(doc["actor"], field_name="actor")
            row_prev_hash = _validate_sha256_hex(doc["prev_hash"], field_name="prev_hash")
            row_event_hash = _validate_sha256_hex(doc["event_hash"], field_name="event_hash")
            row_payload = _validate_payload(doc["payload"])
        except AuditChainError as exc:
            issues.append(
                ChainIssue(
                    code="INVALID_FIELD",
                    message=str(exc),
                    line_no=line_no,
                    seq=seq_hint,
                    event_id=ev_id_hint,
                )
            )
            row_valid_fields = False
            expected_seq += 1
            continue

        safe_row_event_id = _safe_id_for_output(row_event_id)

        row_event_type = doc["event_type"]
        if not isinstance(row_event_type, str) or row_event_type not in VALID_EVENT_TYPE_SET:
            issues.append(
                ChainIssue(
                    code="INVALID_EVENT_TYPE",
                    message=f"unsupported event_type {_safe_display_token(row_event_type)}",
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )
            row_valid_fields = False

        raw_ref = doc["ref_event_id"]
        row_ref: str | None = None
        if raw_ref is None:
            if row_event_type == "correction":
                issues.append(
                    ChainIssue(
                        code="MISSING_REF_EVENT_ID",
                        message="correction events must specify ref_event_id referencing a prior event",
                        line_no=line_no,
                        seq=row_seq,
                        event_id=safe_row_event_id,
                    )
                )
        else:
            try:
                row_ref = _validate_identifier(raw_ref, field_name="ref_event_id")
            except AuditChainError as exc:
                issues.append(
                    ChainIssue(
                        code="INVALID_FIELD",
                        message=str(exc),
                        line_no=line_no,
                        seq=row_seq,
                        event_id=safe_row_event_id,
                    )
                )
                row_valid_fields = False

        raw_ts = doc["timestamp_utc"]
        row_ts_epoch: float | None = None
        row_ts = ""
        if not isinstance(raw_ts, str):
            issues.append(
                ChainIssue(
                    code="INVALID_TIMESTAMP",
                    message=f"timestamp_utc: expected string, got {type(raw_ts).__name__}",
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )
            row_valid_fields = False
        else:
            try:
                row_ts_epoch = _parse_utc_timestamp_redacted(raw_ts, field_name="timestamp_utc")
                row_ts = raw_ts
            except ValueError as exc:
                issues.append(
                    ChainIssue(
                        code="INVALID_TIMESTAMP",
                        message=str(exc),
                        line_no=line_no,
                        seq=row_seq,
                        event_id=safe_row_event_id,
                    )
                )
                row_valid_fields = False

        # Stream ID consistency check (blocks cross-stream splicing).
        if stream_id is None:
            stream_id = row_stream_id
        elif row_stream_id != stream_id:
            issues.append(
                ChainIssue(
                    code="STREAM_ID_MISMATCH",
                    message=(
                        f"expected stream_id {_safe_display_token(stream_id)}, "
                        f"got {_safe_display_token(row_stream_id)}"
                    ),
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )

        # Sequence continuity check (blocks insertion, deletion, reordering).
        if row_seq != expected_seq:
            issues.append(
                ChainIssue(
                    code="SEQ_MISMATCH",
                    message=f"expected seq {expected_seq}, got {row_seq}",
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )

        # Hash-chain link check.
        if row_prev_hash != expected_prev_hash:
            issues.append(
                ChainIssue(
                    code="PREV_HASH_MISMATCH",
                    message=(
                        f"expected prev_hash {expected_prev_hash[:16]}..., "
                        f"got {row_prev_hash[:16]}..."
                    ),
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )

        # Recompute event hash over all envelope fields except event_hash.
        unsigned_doc = {k: v for k, v in doc.items() if k != "event_hash"}
        computed_hash = compute_event_hash(unsigned_doc)
        if row_event_hash != computed_hash:
            issues.append(
                ChainIssue(
                    code="EVENT_HASH_MISMATCH",
                    message=(
                        f"stored event_hash {row_event_hash[:16]}... does not match "
                        f"recomputed {computed_hash[:16]}..."
                    ),
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )

        # Fencing-epoch monotonicity (blocks stale zombie writers).
        if max_epoch is not None and row_epoch < max_epoch:
            issues.append(
                ChainIssue(
                    code="STALE_FENCING_EPOCH",
                    message=f"fencing_epoch {row_epoch} is older than active epoch {max_epoch}",
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )
        else:
            max_epoch = row_epoch

        # Event ID uniqueness and reference integrity.
        if row_event_id in seen_event_ids:
            issues.append(
                ChainIssue(
                    code="DUPLICATE_EVENT_ID",
                    message=f"duplicate event_id {_safe_display_token(row_event_id)}",
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )
        if row_ref is not None and row_ref not in seen_event_ids:
            issues.append(
                ChainIssue(
                    code="UNKNOWN_REF_EVENT_ID",
                    message=f"ref_event_id {_safe_display_token(row_ref)} does not reference an earlier event",
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )

        # Optional monotonic timestamp check.
        if enforce_monotonic_timestamps and row_ts_epoch is not None:
            if last_timestamp is not None and row_ts_epoch < last_timestamp:
                issues.append(
                    ChainIssue(
                        code="TIMESTAMP_REGRESSION",
                        message=f"timestamp_utc {row_ts!r} precedes prior event timestamp",
                        line_no=line_no,
                        seq=row_seq,
                        event_id=safe_row_event_id,
                    )
                )
            last_timestamp = row_ts_epoch

        # Post-closure append guard.
        if closed and not allow_after_closure:
            issues.append(
                ChainIssue(
                    code="POST_CLOSURE_EVENT",
                    message=(
                        f"event {_safe_display_token(row_event_type)} recorded after "
                        f"closure {_safe_display_token(closure_event_id)}"
                    ),
                    line_no=line_no,
                    seq=row_seq,
                    event_id=safe_row_event_id,
                )
            )

        # Strict fail-closed OPSEC and secret-hygiene check (reports codes + redacted key hashes only).
        if check_opsec:
            secret_findings = scan_audit_payload_for_secrets(
                unsigned_doc, label=f"line[{line_no}]"
            )
            if secret_findings:
                issues.append(
                    ChainIssue(
                        code="SECRET_OR_OPSEC_VIOLATION",
                        message=f"secret/OPSEC finding(s): {', '.join(secret_findings[:8])}",
                        line_no=line_no,
                        seq=row_seq,
                        event_id=safe_row_event_id,
                    )
                )

        if row_event_type == "closure" and not closed:
            closed = True
            closure_event_id = row_event_id

        seen_event_ids.add(row_event_id)
        # Advance to the stored hash so a single mutated field does not cascade noisily.
        expected_prev_hash = row_event_hash
        expected_seq = row_seq + 1

        if row_valid_fields:
            events.append(
                AuditEvent(
                    schema=AUDIT_CHAIN_SCHEMA,
                    stream_id=row_stream_id,
                    seq=row_seq,
                    fencing_epoch=row_epoch,
                    event_id=row_event_id,
                    event_type=row_event_type,
                    timestamp_utc=row_ts,
                    actor=row_actor,
                    ref_event_id=row_ref,
                    payload=row_payload,
                    prev_hash=row_prev_hash,
                    event_hash=row_event_hash,
                )
            )

    event_count = len(events)
    head_hash = expected_prev_hash if lines else GENESIS_PREV_HASH
    head_seq = events[-1].seq if events else None

    if not lines and not allow_empty:
        issues.append(ChainIssue(code="EMPTY_STREAM", message="audit stream contains no events"))

    if expected_count is not None and len(lines) != expected_count:
        issues.append(
            ChainIssue(
                code="EVENT_COUNT_MISMATCH",
                message=f"expected {expected_count} event(s), found {len(lines)}",
            )
        )

    if norm_expected_head is not None and head_hash != norm_expected_head:
        issues.append(
            ChainIssue(
                code="HEAD_HASH_MISMATCH",
                message=(
                    f"expected head_hash {norm_expected_head[:16]}..., "
                    f"found {head_hash[:16]}..."
                ),
            )
        )

    if min_fencing_epoch is not None and (max_epoch is None or max_epoch < min_fencing_epoch):
        issues.append(
            ChainIssue(
                code="STALE_FENCING_EPOCH",
                message=(
                    f"stream head fencing_epoch {max_epoch!r} is older than "
                    f"required minimum {min_fencing_epoch}"
                ),
            )
        )

    if require_closure and not closed:
        issues.append(
            ChainIssue(
                code="MISSING_CLOSURE",
                message="audit stream does not contain a closure event",
            )
        )

    return ChainVerificationResult(
        valid=len(issues) == 0,
        stream_id=_safe_id_for_output(stream_id),
        event_count=event_count,
        head_seq=head_seq,
        head_hash=head_hash,
        head_fencing_epoch=max_epoch,
        closed=closed,
        closure_event_id=_safe_id_for_output(closure_event_id),
        issues=tuple(issues),
        events=tuple(events),
    )


def verify_audit_chain_file(
    path: pathlib.Path | str,
    *,
    expected_stream_id: str | None = None,
    expected_head_hash: str | None = None,
    expected_count: int | None = None,
    min_fencing_epoch: int | None = None,
    require_closure: bool = False,
    allow_empty: bool = True,
    allow_after_closure: bool = False,
    enforce_monotonic_timestamps: bool = False,
    check_opsec: bool = True,
) -> ChainVerificationResult:
    """Read and deterministically verify a JSONL audit trail file."""
    target = pathlib.Path(path)
    raw = target.read_bytes()
    return verify_audit_chain_jsonl(
        raw,
        expected_stream_id=expected_stream_id,
        expected_head_hash=expected_head_hash,
        expected_count=expected_count,
        min_fencing_epoch=min_fencing_epoch,
        require_closure=require_closure,
        allow_empty=allow_empty,
        allow_after_closure=allow_after_closure,
        enforce_monotonic_timestamps=enforce_monotonic_timestamps,
        check_opsec=check_opsec,
    )


@contextmanager
def _exclusive_fd_lock(fd: int) -> Iterator[None]:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)


def _format_issues_summary(issues: tuple[ChainIssue, ...]) -> str:
    return "; ".join(
        f"{issue.code}"
        + (f"@L{issue.line_no}" if issue.line_no is not None else "")
        + f": {issue.message}"
        for issue in issues[:5]
    )


class OutriggerEventRecorder:
    """Append-only tamper-evident JSONL event recorder for Outrigger relay streams.

    Every ``append()`` acquires an exclusive POSIX file lock (when available), verifies
    the existing chain state fail-closed, validates fencing-epoch monotonicity and
    strict OPSEC/secret hygiene, appends a single canonical UTF-8 JSONL record, and
    optionally ``fsync``s the file descriptor.
    """

    def __init__(
        self,
        path: pathlib.Path | str,
        *,
        stream_id: str,
        min_fencing_epoch: int = 0,
        allow_after_closure: bool = False,
        enforce_monotonic_timestamps: bool = False,
        check_opsec: bool = True,
        fsync: bool = True,
    ) -> None:
        self.path = pathlib.Path(path)
        self.stream_id = _validate_identifier(stream_id, field_name="stream_id")
        self.min_fencing_epoch = _validate_non_negative_int(
            min_fencing_epoch, field_name="min_fencing_epoch"
        )
        self.allow_after_closure = allow_after_closure
        self.enforce_monotonic_timestamps = enforce_monotonic_timestamps
        self.check_opsec = check_opsec
        self.fsync = fsync

    def append(
        self,
        *,
        event_type: str,
        actor: str,
        fencing_epoch: int,
        payload: Mapping[str, Any] | None = None,
        event_id: str | None = None,
        timestamp_utc: str | None = None,
        ref_event_id: str | None = None,
    ) -> AuditEvent:
        """Validate, hash-link, and atomically append one Outrigger relay event."""
        epoch = _validate_non_negative_int(fencing_epoch, field_name="fencing_epoch")
        if epoch < self.min_fencing_epoch:
            raise StaleFencingEpochError(
                f"fencing_epoch {epoch} is older than recorder minimum {self.min_fencing_epoch}"
            )

        # Validate event fields, secret-hygiene checks, and encoded size before touching disk
        # so a refused first event never leaves a 0-byte orphan file.
        preflight_event = create_audit_event(
            stream_id=self.stream_id,
            seq=0,
            fencing_epoch=epoch,
            event_type=event_type,
            actor=actor,
            payload=payload,
            prev_hash=GENESIS_PREV_HASH,
            event_id=event_id,
            timestamp_utc=timestamp_utc,
            ref_event_id=ref_event_id,
            check_opsec=self.check_opsec,
        )
        preflight_line_len = len(preflight_event.to_json_line().encode("utf-8"))
        if preflight_line_len > MAX_LINE_BYTES:
            raise AuditChainError(
                f"encoded audit event exceeds maximum line size "
                f"({preflight_line_len} > {MAX_LINE_BYTES} bytes)"
            )

        if preflight_event.ref_event_id is not None:
            flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(self.path, flags, 0o600)
            except FileNotFoundError as exc:
                raise AuditChainError(
                    f"ref_event_id {_safe_display_token(preflight_event.ref_event_id)} "
                    "does not reference an earlier event"
                ) from exc
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags, 0o600)
        try:
            mode = os.fstat(fd).st_mode
            if not stat.S_ISREG(mode):
                raise AuditChainError(f"{self.path}: target must be a regular file")
            with _exclusive_fd_lock(fd):
                os.lseek(fd, 0, os.SEEK_SET)
                chunks: list[bytes] = []
                while True:
                    chunk = os.read(fd, 65_536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                existing_raw = b"".join(chunks)

                prior_ts_epoch: float | None = None
                if existing_raw:
                    if not existing_raw.endswith(b"\n"):
                        raise AuditChainError(
                            "refusing to append to audit chain file missing trailing newline"
                        )
                    state = verify_audit_chain_jsonl(
                        existing_raw,
                        expected_stream_id=self.stream_id,
                        allow_empty=False,
                        allow_after_closure=self.allow_after_closure,
                        enforce_monotonic_timestamps=self.enforce_monotonic_timestamps,
                        check_opsec=self.check_opsec,
                    )
                    if not state.valid:
                        raise AuditChainError(
                            f"refusing to append to invalid audit chain: "
                            f"{_format_issues_summary(state.issues)}"
                        )
                    if state.head_fencing_epoch is not None and epoch < state.head_fencing_epoch:
                        raise StaleFencingEpochError(
                            f"fencing_epoch {epoch} is older than active chain epoch "
                            f"{state.head_fencing_epoch}"
                        )
                    if state.closed and not self.allow_after_closure:
                        raise AuditChainError(
                            f"cannot append {_safe_display_token(event_type)} after "
                            f"closure {_safe_display_token(state.closure_event_id)}"
                        )
                    next_seq = state.event_count
                    if next_seq >= MAX_CHAIN_EVENTS:
                        raise AuditChainError(
                            f"audit chain already contains maximum allowed events "
                            f"({MAX_CHAIN_EVENTS})"
                        )
                    if self.enforce_monotonic_timestamps:
                        prior_ts_epoch = _parse_utc_timestamp_redacted(
                            state.events[-1].timestamp_utc, field_name="timestamp_utc"
                        )
                    prev_hash = state.head_hash
                    seen_ids = {ev.event_id for ev in state.events}
                    event = create_audit_event(
                        stream_id=self.stream_id,
                        seq=next_seq,
                        fencing_epoch=epoch,
                        event_type=event_type,
                        actor=actor,
                        payload=payload,
                        prev_hash=prev_hash,
                        event_id=event_id,
                        timestamp_utc=timestamp_utc,
                        ref_event_id=ref_event_id,
                        check_opsec=self.check_opsec,
                    )
                else:
                    seen_ids = set()
                    event = preflight_event

                if prior_ts_epoch is not None:
                    candidate_ts = _parse_utc_timestamp_redacted(
                        event.timestamp_utc, field_name="timestamp_utc"
                    )
                    if candidate_ts < prior_ts_epoch:
                        raise AuditChainError("timestamp_utc precedes prior event timestamp")

                if event.event_id in seen_ids:
                    raise AuditChainError(
                        f"duplicate event_id {_safe_display_token(event.event_id)}"
                    )
                if event.ref_event_id is not None and event.ref_event_id not in seen_ids:
                    raise AuditChainError(
                        f"ref_event_id {_safe_display_token(event.ref_event_id)} "
                        "does not reference an earlier event"
                    )

                encoded = (event.to_json_line() + "\n").encode("utf-8")
                line_byte_len = len(encoded) - 1
                if line_byte_len > MAX_LINE_BYTES:
                    raise AuditChainError(
                        f"encoded audit event exceeds maximum line size "
                        f"({line_byte_len} > {MAX_LINE_BYTES} bytes)"
                    )
                os.lseek(fd, 0, os.SEEK_END)
                view = memoryview(encoded)
                written = 0
                while written < len(encoded):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write while appending audit event")
                    written += n
                if self.fsync:
                    os.fsync(fd)
                return event
        finally:
            os.close(fd)

    def verify(
        self,
        *,
        expected_head_hash: str | None = None,
        expected_count: int | None = None,
        min_fencing_epoch: int | None = None,
        require_closure: bool = False,
    ) -> ChainVerificationResult:
        """Verify the underlying JSONL audit stream against this recorder's invariants."""
        return verify_audit_chain_file(
            self.path,
            expected_stream_id=self.stream_id,
            expected_head_hash=expected_head_hash,
            expected_count=expected_count,
            min_fencing_epoch=min_fencing_epoch,
            require_closure=require_closure,
            allow_empty=True,
            allow_after_closure=self.allow_after_closure,
            enforce_monotonic_timestamps=self.enforce_monotonic_timestamps,
            check_opsec=self.check_opsec,
        )

    def read_events(self) -> tuple[AuditEvent, ...]:
        """Return verified events in order; raise ``AuditChainError`` if chain is invalid."""
        result = self.verify()
        if not result.valid:
            raise AuditChainError(
                f"invalid audit chain: {_format_issues_summary(result.issues)}"
            )
        return result.events


def format_verification_terminal(result: ChainVerificationResult) -> str:
    """Format a concise human-readable audit chain verification summary."""
    status = "VALID" if result.valid else "INVALID"
    lines = [
        f"AUDIT-CHAIN: {status}",
        f"stream_id={result.stream_id or '(empty)'} "
        f"events={result.event_count} "
        f"head_seq={result.head_seq if result.head_seq is not None else 'none'} "
        f"head_epoch={result.head_fencing_epoch if result.head_fencing_epoch is not None else 'none'} "
        f"closed={result.closed}",
        f"head_hash={result.head_hash}",
    ]
    if result.issues:
        lines.append(f"issues={len(result.issues)}")
        for issue in result.issues:
            loc = f" line={issue.line_no}" if issue.line_no is not None else ""
            seq = f" seq={issue.seq}" if issue.seq is not None else ""
            ev = f" event_id={issue.event_id}" if issue.event_id is not None else ""
            lines.append(f"  - [{issue.code}]{loc}{seq}{ev}: {issue.message}")
    return "\n".join(lines) + "\n"


__all__ = [
    "AUDIT_CHAIN_SCHEMA",
    "GENESIS_PREV_HASH",
    "MAX_CHAIN_EVENTS",
    "MAX_LINE_BYTES",
    "VALID_EVENT_TYPES",
    "VALID_EVENT_TYPE_SET",
    "AuditChainError",
    "AuditEvent",
    "ChainIssue",
    "ChainVerificationResult",
    "OutriggerEventRecorder",
    "StaleFencingEpochError",
    "assert_audit_payload_clean",
    "compute_event_hash",
    "create_audit_event",
    "format_verification_terminal",
    "scan_audit_payload_for_secrets",
    "verify_audit_chain_file",
    "verify_audit_chain_jsonl",
]
