"""HMAC-SHA256 webhook and inbound-trigger signature verification for SmartMCP Cloud."""

from __future__ import annotations

from collections.abc import Mapping, MutableSet
from datetime import datetime, timezone
import hashlib
import hmac
import re
import time
from typing import Any

_NUMERIC_TS_RE = re.compile(r"^\d{9,13}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


def _decode_raw_body(raw_body: bytes | str) -> str:
    if isinstance(raw_body, bytes):
        return raw_body.decode("utf-8")
    if isinstance(raw_body, str):
        return raw_body
    raise TypeError(f"raw_body must be bytes or str, got {type(raw_body).__name__}")


def _parse_timestamp_epoch(timestamp: str | int) -> tuple[str, float] | None:
    ts_str = str(timestamp).strip()
    if not ts_str:
        return None
    if _NUMERIC_TS_RE.match(ts_str):
        val = int(ts_str)
        # Support 13-digit epoch milliseconds if provided, otherwise epoch seconds.
        epoch = val / 1000.0 if len(ts_str) == 13 else float(val)
        return ts_str, epoch
    try:
        normalized = ts_str[:-1] + "+00:00" if ts_str.endswith("Z") else ts_str
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return ts_str, dt.timestamp()
    except ValueError:
        return None


def sign_smartmcp_webhook(
    raw_body: bytes | str,
    timestamp: str | int,
    nonce: str,
    signing_secret: str,
) -> str:
    """Compute SmartMCP `v1=<hex>` HMAC-SHA256 signature over `f\"{timestamp}.{nonce}.{raw_body}\"`."""
    if not signing_secret:
        raise ValueError("signing_secret must be non-empty.")
    ts_str = str(timestamp).strip()
    nonce_str = nonce.strip()
    if not ts_str or not nonce_str:
        raise ValueError("timestamp and nonce must be non-empty.")
    body_str = _decode_raw_body(raw_body)
    signing_input = f"{ts_str}.{nonce_str}.{body_str}".encode("utf-8")
    digest = hmac.new(signing_secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def verify_smartmcp_webhook(
    raw_body: bytes | str,
    timestamp: str | int,
    nonce: str,
    signature: str,
    signing_secret: str,
    *,
    tolerance_sec: int = 300,
    seen_nonces: MutableSet[str] | set[str] | None = None,
    now: float | None = None,
) -> bool:
    """Verify a SmartMCP signed webhook (`X-SmartMCP-Signature-256: v1=<hex>`).

    Validates constant-time HMAC-SHA256 over `f"{timestamp}.{nonce}.{raw_body}"`,
    checks timestamp freshness within `tolerance_sec` (ISO-8601 or Unix epoch),
    and optionally rejects/records replayed nonces in `seen_nonces`.
    """
    if tolerance_sec < 0:
        raise ValueError("tolerance_sec must be >= 0.")
    if not signing_secret or not nonce or not signature:
        return False

    nonce_clean = nonce.strip()
    sig_clean = signature.strip()
    if not nonce_clean or not sig_clean.startswith("v1="):
        return False

    provided_hex = sig_clean[3:].lower()
    if not _HEX_64_RE.match(provided_hex):
        return False

    parsed_ts = _parse_timestamp_epoch(timestamp)
    if parsed_ts is None:
        return False
    ts_str, ts_epoch = parsed_ts

    current_epoch = time.time() if now is None else float(now)
    if abs(current_epoch - ts_epoch) > tolerance_sec:
        return False

    if seen_nonces is not None and nonce_clean in seen_nonces:
        return False

    try:
        body_str = _decode_raw_body(raw_body)
    except (UnicodeDecodeError, TypeError):
        return False

    signing_input = f"{ts_str}.{nonce_clean}.{body_str}".encode("utf-8")
    expected_digest = hmac.new(
        signing_secret.encode("utf-8"), signing_input, hashlib.sha256
    ).hexdigest()
    expected_sig = f"v1={expected_digest}"

    if not hmac.compare_digest(f"v1={provided_hex}", expected_sig):
        return False

    if seen_nonces is not None and hasattr(seen_nonces, "add"):
        seen_nonces.add(nonce_clean)
    return True


def verify_smartmcp_webhook_headers(
    raw_body: bytes | str,
    headers: Mapping[str, Any],
    signing_secret: str,
    *,
    tolerance_sec: int = 300,
    seen_nonces: MutableSet[str] | set[str] | None = None,
    now: float | None = None,
) -> bool:
    """Verify a SmartMCP webhook directly from an HTTP header mapping."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items() if v is not None}
    timestamp = lowered.get("x-smartmcp-timestamp", "")
    nonce = lowered.get("x-smartmcp-nonce", "")
    signature = lowered.get("x-smartmcp-signature-256") or lowered.get("x-smartmcp-signature", "")
    return verify_smartmcp_webhook(
        raw_body,
        timestamp,
        nonce,
        signature,
        signing_secret,
        tolerance_sec=tolerance_sec,
        seen_nonces=seen_nonces,
        now=now,
    )
