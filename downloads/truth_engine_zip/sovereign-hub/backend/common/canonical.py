"""Canonical serialization and hashing.

Every hash in the Sovereign Hub is computed over canonical JSON: sorted keys,
no insignificant whitespace, UTF-8, and Decimals written as strings. The same
input therefore always produces the same hash on any machine.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

GENESIS_HASH = "0" * 64


def _default(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return format(obj, "f")
    if isinstance(obj, datetime):
        return to_utc_iso(obj)
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    if isinstance(obj, tuple):
        return list(obj)
    raise TypeError(f"Not canonically serializable: {type(obj).__name__}")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=_default, allow_nan=False)


def sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def to_decimal(value: Any, field: str = "value") -> Decimal:
    """Convert to Decimal without binary-float drift. Rejects NaN/inf/bool."""
    if isinstance(value, bool):
        raise ValueError(f"{field}: booleans are not numbers")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, (int, str)):
        try:
            d = Decimal(str(value).strip())
        except InvalidOperation as exc:
            raise ValueError(f"{field}: not a number: {value!r}") from exc
    elif isinstance(value, float):
        d = Decimal(repr(value))
    else:
        raise ValueError(f"{field}: not a number: {value!r}")
    if not d.is_finite():
        raise ValueError(f"{field}: must be finite")
    return d


def to_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("naive datetime rejected; timestamps must carry a timezone")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("naive datetime rejected; timestamps must carry a timezone")
    return dt.astimezone(timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
