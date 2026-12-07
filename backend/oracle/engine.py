"""Oracle consensus: turn n source answers into one value, or refuse.

Values are coerced to the oracle's value_kind (decimal, text, boolean)
exactly; nothing is rounded or guessed. Then:

  decimal  find the largest set of answers spanning at most `tolerance`
           (ties broken by the lowest values, so the result is deterministic);
           the value is the median of that set
  text,    the most common answer; a tie for first place is a disagreement
  boolean

If fewer than `quorum` answers agree, the oracle has no value. The executor
treats that as a veto, never as a pass.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..common.canonical import to_decimal
from .definitions import OracleDef
from .sources import FetchError, Fetchers

AGREED, DISAGREEMENT, UNAVAILABLE = "agreed", "disagreement", "unavailable"


@dataclass(frozen=True)
class Observation:
    oracle_id: str
    status: str
    value: Any
    quorum: int
    agreeing: int
    sources: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        v = format(self.value, "f") if isinstance(self.value, Decimal) else self.value
        return {"oracle_id": self.oracle_id, "status": self.status, "value": v, "quorum": self.quorum,
                "agreeing": self.agreeing, "sources": list(self.sources)}


def coerce(kind: str, raw: Any) -> Any:
    if kind == "decimal":
        if isinstance(raw, bool):
            raise FetchError("expected a number, got a boolean")
        try:
            return to_decimal(raw, "value")
        except ValueError as exc:
            raise FetchError(str(exc)) from exc
    if kind == "boolean":
        if not isinstance(raw, bool):
            raise FetchError("expected true or false")
        return raw
    if not isinstance(raw, str) or len(raw) > 256:
        raise FetchError("expected text up to 256 characters")
    return raw


def consensus(defn: OracleDef, values: list[Any]) -> tuple[str, Any, int]:
    if not values:
        return UNAVAILABLE, None, 0
    if defn.value_kind == "decimal":
        vs = sorted(values)
        best_i, best_n = 0, 0
        j = 0
        for i in range(len(vs)):
            while vs[i] - vs[j] > defn.tolerance:
                j += 1
            if i - j + 1 > best_n:
                best_i, best_n = j, i - j + 1
        window = vs[best_i:best_i + best_n]
        if best_n < defn.quorum:
            return DISAGREEMENT, None, best_n
        mid = len(window) // 2
        if len(window) % 2 or window[mid - 1] == window[mid]:
            value = window[mid]
        else:
            value = (window[mid - 1] + window[mid]) / 2
        return AGREED, value, best_n
    counts = Counter(values).most_common()
    top, n = counts[0]
    if n < defn.quorum or (len(counts) > 1 and counts[1][1] == n):
        return DISAGREEMENT, None, n
    return AGREED, top, n


class OracleEngine:
    def __init__(self, fetchers: Fetchers):
        self.fetchers = fetchers

    def observe(self, defn: OracleDef, ctx: Mapping[str, Any]) -> Observation:
        results, values = [], []
        for src in defn.sources:
            try:
                f = self.fetchers.fetch(src, ctx)
                v = coerce(defn.value_kind, f.raw)
                values.append(v)
                results.append({"source_id": src.source_id, "ok": True, "response_sha256": f.response_sha256,
                                "value": format(v, "f") if isinstance(v, Decimal) else v})
            except FetchError as exc:
                results.append({"source_id": src.source_id, "ok": False, "error": str(exc)[:200]})
            except Exception as exc:  # noqa: BLE001 - a broken source is unavailable, never fatal
                results.append({"source_id": src.source_id, "ok": False, "error": type(exc).__name__})
        if len(values) < defn.quorum:
            return Observation(defn.oracle_id, UNAVAILABLE, None, defn.quorum, len(values), tuple(results))
        status, value, n = consensus(defn, values)
        return Observation(defn.oracle_id, status, value, defn.quorum, n, tuple(results))
