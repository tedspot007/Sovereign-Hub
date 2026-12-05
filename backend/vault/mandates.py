"""Mandate schema and deterministic rule evaluation.

A mandate is data, never code: a list of (field, op, value) rules drawn from a
fixed whitelist of fields and operators. Nothing in a mandate is passed to
eval(), a template engine, or a model. Unknown fields or operators are
rejected at commit time, so an invalid mandate never enters the vault.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..common.canonical import to_decimal

# Fields a rule may reference, and their type. Market fields come from the
# MarketSnapshot; order fields are derived from the OrderIntent.
NUMERIC_FIELDS = {
    "price", "market_cap", "avg_volume_20d", "spread_bps", "float_shares",
    "limit_price", "quantity", "notional", "conviction_score",
}
TEXT_FIELDS = {"ticker", "exchange", "sector", "side", "security_type"}
ALLOWED_FIELDS = NUMERIC_FIELDS | TEXT_FIELDS

NUMERIC_OPS = {">=", "<=", ">", "<", "==", "!=", "between"}
TEXT_OPS = {"==", "!=", "in", "not_in"}

MANDATE_ID_RE = re.compile(r"^MND-[0-9]{4,8}$")
TICKER_RE = re.compile(r"^[A-Z][A-Z0-9.\-]{0,9}$")


class MandateError(ValueError):
    """A mandate failed validation and must not be committed."""


@dataclass(frozen=True)
class Rule:
    field: str
    op: str
    value: Any  # Decimal | tuple[Decimal, Decimal] | str | tuple[str, ...]

    def describe(self) -> str:
        if self.op == "between":
            return f"{self.field} between {self.value[0]} and {self.value[1]}"
        if self.op in ("in", "not_in"):
            return f"{self.field} {self.op} [{', '.join(self.value)}]"
        return f"{self.field} {self.op} {self.value}"

    def limit_repr(self) -> str:
        if self.op == "between":
            return f"[{self.value[0]}, {self.value[1]}]"
        if isinstance(self.value, tuple):
            return "[" + ", ".join(self.value) + "]"
        return str(self.value)

    def evaluate(self, observed: Any) -> bool:
        """True if the observed value satisfies the rule. Caller handles missing."""
        if self.field in NUMERIC_FIELDS:
            x = to_decimal(observed, self.field)
            v = self.value
            if self.op == "between":
                return v[0] <= x <= v[1]
            return {
                ">=": x >= v, "<=": x <= v, ">": x > v, "<": x < v,
                "==": x == v, "!=": x != v,
            }[self.op]
        x = str(observed).upper()
        if self.op == "==":
            return x == self.value
        if self.op == "!=":
            return x != self.value
        if self.op == "in":
            return x in self.value
        return x not in self.value  # not_in


@dataclass(frozen=True)
class Mandate:
    mandate_id: str
    description: str
    scope: tuple[str, ...]  # ("*",) = every ticker
    sides: tuple[str, ...]  # ("BUY",), ("SELL",) or ("BUY", "SELL")
    rules: tuple[Rule, ...]

    def applies_to(self, ticker: str, side: str) -> bool:
        return ("*" in self.scope or ticker in self.scope) and side in self.sides

    def to_payload(self) -> dict[str, Any]:
        def enc(rule: Rule) -> dict[str, Any]:
            if rule.op == "between":
                val: Any = [format(rule.value[0], "f"), format(rule.value[1], "f")]
            elif isinstance(rule.value, tuple):
                val = list(rule.value)
            elif isinstance(rule.value, Decimal):
                val = format(rule.value, "f")
            else:
                val = rule.value
            return {"field": rule.field, "op": rule.op, "value": val}

        return {
            "mandate_id": self.mandate_id,
            "description": self.description,
            "scope": list(self.scope),
            "sides": list(self.sides),
            "rules": [enc(r) for r in self.rules],
        }


def parse_rule(raw: Mapping[str, Any]) -> Rule:
    try:
        field, op, value = raw["field"], raw["op"], raw["value"]
    except (KeyError, TypeError) as exc:
        raise MandateError("rule needs field, op and value") from exc
    if field not in ALLOWED_FIELDS:
        raise MandateError(f"unknown field {field!r}; allowed: {sorted(ALLOWED_FIELDS)}")
    if field in NUMERIC_FIELDS:
        if op not in NUMERIC_OPS:
            raise MandateError(f"op {op!r} not allowed on numeric field {field!r}")
        try:
            if op == "between":
                if not isinstance(value, (list, tuple)) or len(value) != 2:
                    raise MandateError("between needs [low, high]")
                lo, hi = to_decimal(value[0], field), to_decimal(value[1], field)
                if lo > hi:
                    raise MandateError(f"between low {lo} > high {hi}")
                return Rule(field, op, (lo, hi))
            return Rule(field, op, to_decimal(value, field))
        except ValueError as exc:
            raise MandateError(str(exc)) from exc
    if op not in TEXT_OPS:
        raise MandateError(f"op {op!r} not allowed on text field {field!r}")
    if op in ("in", "not_in"):
        if not isinstance(value, (list, tuple)) or not value:
            raise MandateError(f"{op} needs a non-empty list")
        return Rule(field, op, tuple(sorted({str(v).upper() for v in value})))
    return Rule(field, op, str(value).upper())


def parse_mandate(raw: Mapping[str, Any]) -> Mandate:
    if not isinstance(raw, Mapping):
        raise MandateError("mandate must be an object")
    mid = str(raw.get("mandate_id", ""))
    if not MANDATE_ID_RE.match(mid):
        raise MandateError("mandate_id must look like MND-0001")
    scope = tuple(sorted({str(t).upper() for t in raw.get("scope", ["*"])}))
    for t in scope:
        if t != "*" and not TICKER_RE.match(t):
            raise MandateError(f"bad ticker in scope: {t!r}")
    sides = tuple(sorted({str(s).upper() for s in raw.get("sides", ["BUY", "SELL"])}))
    if not sides or any(s not in ("BUY", "SELL") for s in sides):
        raise MandateError("sides must be BUY and/or SELL")
    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise MandateError("mandate needs at least one rule")
    rules = tuple(parse_rule(r) for r in rules_raw)
    desc = str(raw.get("description", ""))[:280]
    return Mandate(mid, desc, scope, sides, rules)


def default_mandates() -> list[dict[str, Any]]:
    """The baseline Cold Vault checklist from the brief."""
    return [
        {
            "mandate_id": "MND-0001",
            "description": "Price band: only trade between $3 and $25",
            "scope": ["*"], "sides": ["BUY"],
            "rules": [{"field": "price", "op": "between", "value": ["3", "25"]}],
        },
        {
            "mandate_id": "MND-0002",
            "description": "Size floor: market cap at least $500M",
            "scope": ["*"], "sides": ["BUY"],
            "rules": [{"field": "market_cap", "op": ">=", "value": "500000000"}],
        },
    ]
