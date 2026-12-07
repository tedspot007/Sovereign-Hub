"""Mandate schema (mandate/v2) and deterministic rule evaluation.

A mandate is data, never code: a scope, a set of verbs, and a list of
(field, op, value) rules over the Universal State Variables
(backend/schema/state.py). Nothing in a mandate is passed to eval(), a
template engine or a model. Unknown fields, operators, enum values or types
are rejected at commit time, so an invalid mandate never enters the vault.

    {"schema": "mandate/v2", "mandate_id": "MND-0001",
     "description": "Logic floor: verification score at least 90",
     "scope": ["*"],                  # entity ids; "*" = all, "game:*" = prefix
     "verbs": ["*"],                  # action verbs; "deploy.*" = prefix
     "rules": [{"field": "logic.verification_score", "op": ">=", "value": "90"}]}

Oracle rules read a value the Hub fetched itself (see backend/oracle):
     {"field": "oracle.ORC-0001", "type": "text", "op": "==", "value": "success"}

Domain rules must declare their type:
     {"field": "domain.price", "type": "decimal", "op": "between", "value": ["3", "25"]}

Vault entries written before v2 (trading-only, with "sides") are still read:
their hashes are part of the chain and cannot be rewritten. parse_mandate()
translates them on replay (see _from_legacy); new commits must be v2.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..common.canonical import to_decimal
from ..schema.state import (BOOLEAN, DECIMAL, DOMAIN_KINDS, ENUM, INTEGER, KIND_OPS, TEXT, MAX_TEXT,
                            is_domain_path, lookup)

SCHEMA_V2 = "mandate/v2"
MANDATE_ID_RE = re.compile(r"^MND-[0-9]{4,8}$")
SCOPE_PATTERN_RE = re.compile(r"^(\*|[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}\*?)$")
VERB_PATTERN_RE = re.compile(r"^(\*|[a-z][a-z0-9_.]{0,63}\*?)$")
ORACLE_FIELD_RE = re.compile(r"^oracle\.ORC-[0-9]{4,8}$")
MAX_RULES = 32
MAX_PATTERNS = 64


class MandateError(ValueError):
    """A mandate failed validation and must not be committed."""


def pattern_matches(pattern: str, value: str) -> bool:
    """'*' matches everything; 'abc*' matches by prefix; anything else is exact."""
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return value == pattern


# -- rules -----------------------------------------------------------------------
@dataclass(frozen=True)
class Rule:
    field: str
    op: str
    value: Any  # Decimal | (Decimal, Decimal) | str | tuple[str, ...] | bool
    kind: str

    @property
    def is_domain(self) -> bool:
        return self.field.startswith("domain.") or self.field.startswith("oracle.")

    @property
    def oracle_id(self) -> str | None:
        return self.field.split(".", 1)[1] if self.field.startswith("oracle.") else None

    def _fmt(self, v: Any) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, Decimal):
            return format(v, "f")
        return str(v)

    def describe(self) -> str:
        if self.op == "between":
            return f"{self.field} between {self._fmt(self.value[0])} and {self._fmt(self.value[1])}"
        if self.op in ("in", "not_in"):
            return f"{self.field} {self.op} [{', '.join(self.value)}]"
        return f"{self.field} {self.op} {self._fmt(self.value)}"

    def limit_repr(self) -> str:
        if self.op == "between":
            return f"[{self._fmt(self.value[0])}, {self._fmt(self.value[1])}]"
        if isinstance(self.value, tuple):
            return "[" + ", ".join(self.value) + "]"
        return self._fmt(self.value)

    def evaluate(self, observed: Any) -> bool:
        """True if the observed value satisfies the rule. Raises ValueError if the
        value cannot be read as this rule's type (the executor reports MALFORMED_DATA)."""
        if self.kind in (DECIMAL, INTEGER):
            if isinstance(observed, bool):
                raise ValueError(f"{self.field}: boolean is not a number")
            x = to_decimal(observed, self.field)
            v = self.value
            if self.op == "between":
                return v[0] <= x <= v[1]
            return {">=": x >= v, "<=": x <= v, ">": x > v, "<": x < v, "==": x == v, "!=": x != v}[self.op]
        if self.kind == BOOLEAN:
            if not isinstance(observed, bool):
                raise ValueError(f"{self.field}: must be true or false")
            return (observed == self.value) if self.op == "==" else (observed != self.value)
        if not isinstance(observed, str):
            raise ValueError(f"{self.field}: must be text")
        x = observed.strip().lower() if self.kind == ENUM else observed
        if self.op == "==":
            return x == self.value
        if self.op == "!=":
            return x != self.value
        if self.op == "in":
            return x in self.value
        return x not in self.value  # not_in

    def to_payload(self) -> dict[str, Any]:
        if self.op == "between":
            val: Any = [self._fmt(self.value[0]), self._fmt(self.value[1])]
        elif isinstance(self.value, tuple):
            val = list(self.value)
        elif isinstance(self.value, Decimal):
            val = format(self.value, "f")
        else:
            val = self.value
        out = {"field": self.field, "op": self.op, "value": val}
        if self.is_domain:
            out["type"] = self.kind
        return out


def _text_value(v: Any, kind: str, field: str, choices: tuple[str, ...]) -> str:
    if not isinstance(v, str) or not v or len(v) > MAX_TEXT:
        raise MandateError(f"{field}: values must be non-empty text")
    if kind == ENUM:
        v = v.strip().lower()
        if v not in choices:
            raise MandateError(f"{field}: {v!r} is not one of {list(choices)}")
    return v


def parse_rule(raw: Mapping[str, Any]) -> Rule:
    if not isinstance(raw, Mapping):
        raise MandateError("each rule must be an object")
    try:
        field, op, value = raw["field"], raw["op"], raw["value"]
    except KeyError as exc:
        raise MandateError("rule needs field, op and value") from exc
    field = str(field)
    var = lookup(field)
    if var is not None:
        kind, choices = var.kind, var.choices
        if "type" in raw and raw["type"] != kind:
            raise MandateError(f"{field} is {kind}; type {raw['type']!r} does not match")
    elif is_domain_path(field) or ORACLE_FIELD_RE.match(field):
        kind, choices = raw.get("type"), ()
        if kind not in DOMAIN_KINDS:
            raise MandateError(f"{field}: domain and oracle rules need a type: one of {list(DOMAIN_KINDS)}")
    else:
        raise MandateError(f"unknown field {field!r}; use a registered variable, domain.<name> or oracle.ORC-<n>")
    if op not in KIND_OPS[kind]:
        raise MandateError(f"op {op!r} not allowed on {kind} field {field}; allowed {list(KIND_OPS[kind])}")

    if kind in (DECIMAL, INTEGER):
        def num(v: Any) -> Decimal:
            if isinstance(v, bool):
                raise MandateError(f"{field}: boolean is not a number")
            try:
                d = to_decimal(v, field)
            except ValueError as exc:
                raise MandateError(str(exc)) from exc
            if kind == INTEGER and d != d.to_integral_value():
                raise MandateError(f"{field}: integer field needs a whole number")
            return d
        if op == "between":
            if not isinstance(value, (list, tuple)) or len(value) != 2:
                raise MandateError("between needs [low, high]")
            lo, hi = num(value[0]), num(value[1])
            if lo > hi:
                raise MandateError(f"between low {lo} > high {hi}")
            return Rule(field, op, (lo, hi), kind)
        return Rule(field, op, num(value), kind)
    if kind == BOOLEAN:
        if not isinstance(value, bool):
            raise MandateError(f"{field}: value must be true or false")
        return Rule(field, op, value, kind)
    if op in ("in", "not_in"):
        if not isinstance(value, (list, tuple)) or not value:
            raise MandateError(f"{op} needs a non-empty list")
        return Rule(field, op, tuple(sorted({_text_value(v, kind, field, choices) for v in value})), kind)
    return Rule(field, op, _text_value(value, kind, field, choices), kind)


# -- mandates -----------------------------------------------------------------------
@dataclass(frozen=True)
class Mandate:
    mandate_id: str
    description: str
    scope: tuple[str, ...]
    verbs: tuple[str, ...]
    rules: tuple[Rule, ...]
    legacy: bool = False  # read from a pre-v2 vault entry

    def applies_to(self, scope: str, verb: str) -> bool:
        return any(pattern_matches(p, scope) for p in self.scope) and any(pattern_matches(p, verb) for p in self.verbs)

    def fields(self) -> set[str]:
        return {r.field for r in self.rules}

    def to_payload(self) -> dict[str, Any]:
        return {"schema": SCHEMA_V2, "mandate_id": self.mandate_id, "description": self.description,
                "scope": list(self.scope), "verbs": list(self.verbs), "rules": [r.to_payload() for r in self.rules]}


def _patterns(raw: Any, name: str, regex: re.Pattern) -> tuple[str, ...]:
    if raw is None:
        raw = ["*"]
    if not isinstance(raw, (list, tuple)) or not raw or len(raw) > MAX_PATTERNS:
        raise MandateError(f"{name} must be a non-empty list (up to {MAX_PATTERNS})")
    out = set()
    for p in raw:
        if not isinstance(p, str) or not regex.match(p):
            raise MandateError(f"bad {name} pattern {str(p)[:40]!r}")
        out.add(p)
    return ("*",) if "*" in out else tuple(sorted(out))


def parse_mandate(raw: Mapping[str, Any], *, allow_legacy: bool = False) -> Mandate:
    if not isinstance(raw, Mapping):
        raise MandateError("mandate must be an object")
    if raw.get("schema") != SCHEMA_V2:
        if allow_legacy and "schema" not in raw:
            return _from_legacy(raw)
        raise MandateError(f'mandate must declare "schema": "{SCHEMA_V2}"')
    mid = str(raw.get("mandate_id", ""))
    if not MANDATE_ID_RE.match(mid):
        raise MandateError("mandate_id must look like MND-0001")
    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw or len(rules_raw) > MAX_RULES:
        raise MandateError(f"mandate needs between 1 and {MAX_RULES} rules")
    return Mandate(mid, str(raw.get("description", ""))[:280],
                   _patterns(raw.get("scope"), "scope", SCOPE_PATTERN_RE),
                   _patterns(raw.get("verbs"), "verbs", VERB_PATTERN_RE),
                   tuple(parse_rule(r) for r in rules_raw))


# -- legacy (pre-v2, trading-only) vault entries -----------------------------------------
_LEGACY_NUMERIC = {"price", "market_cap", "avg_volume_20d", "spread_bps", "float_shares",
                   "limit_price", "quantity", "notional"}
_LEGACY_TEXT = {"exchange", "sector", "security_type"}
_LEGACY_SIDES = {"BUY": "trade.buy", "SELL": "trade.sell"}


def _from_legacy(raw: Mapping[str, Any]) -> Mandate:
    """Translate a v1 trading mandate. Only used when replaying the chain.

    price, market_cap, ...   -> domain.<name> (decimal)
    conviction_score         -> logic.evidence_score
    ticker                   -> action.scope
    side BUY/SELL            -> action.verb trade.buy/trade.sell
    exchange, sector, ...    -> domain.<name> (text, upper case as stored)
    """
    mid = str(raw.get("mandate_id", ""))
    if not MANDATE_ID_RE.match(mid):
        raise MandateError("legacy mandate has a bad mandate_id")
    sides = raw.get("sides", ["BUY", "SELL"])
    try:
        verbs = tuple(sorted({_LEGACY_SIDES[str(s).upper()] for s in sides}))
    except KeyError as exc:
        raise MandateError("legacy sides must be BUY and/or SELL") from exc
    scope = tuple(sorted({str(t).upper() for t in raw.get("scope", ["*"])}))
    rules = []
    for r in raw.get("rules") or []:
        f, op, val = r.get("field"), r.get("op"), r.get("value")
        if f in _LEGACY_NUMERIC:
            rules.append(parse_rule({"field": f"domain.{f}", "type": DECIMAL, "op": op, "value": val}))
        elif f == "conviction_score":
            rules.append(parse_rule({"field": "logic.evidence_score", "op": op, "value": val}))
        elif f == "ticker":
            vals = [str(v).upper() for v in val] if isinstance(val, list) else str(val).upper()
            rules.append(parse_rule({"field": "action.scope", "op": op, "value": vals}))
        elif f == "side":
            conv = lambda v: _LEGACY_SIDES.get(str(v).upper(), str(v).lower())  # noqa: E731
            vals = [conv(v) for v in val] if isinstance(val, list) else conv(val)
            rules.append(parse_rule({"field": "action.verb", "op": op, "value": vals}))
        elif f in _LEGACY_TEXT:
            vals = [str(v).upper() for v in val] if isinstance(val, list) else str(val).upper()
            rules.append(parse_rule({"field": f"domain.{f}", "type": TEXT, "op": op, "value": vals}))
        else:
            raise MandateError(f"legacy mandate {mid} uses unknown field {f!r}")
    if not rules:
        raise MandateError(f"legacy mandate {mid} has no rules")
    return Mandate(mid, str(raw.get("description", ""))[:280], scope or ("*",), verbs, tuple(rules), legacy=True)


# -- profiles ---------------------------------------------------------------------------
def _m(mid, desc, rules, scope=("*",), verbs=("*",)) -> dict[str, Any]:
    return {"schema": SCHEMA_V2, "mandate_id": mid, "description": desc,
            "scope": list(scope), "verbs": list(verbs), "rules": rules}


def mandate_profiles() -> dict[str, list[dict[str, Any]]]:
    """Starter rule sets. 'universal' governs every action; the others add
    domain rules for a kind of project. Commit them with `cli init --profile`."""
    return {
        "universal": [
            _m("MND-0001", "Logic floor: verification score at least 90",
               [{"field": "logic.verification_score", "op": ">=", "value": "90"}]),
            _m("MND-0002", "No unresolved contradictions",
               [{"field": "logic.contradiction_count", "op": "==", "value": "0"}]),
            _m("MND-0003", "Principal must be authenticated",
               [{"field": "security.auth_status", "op": "in", "value": ["verified", "mfa_verified"]}]),
            _m("MND-0004", "Quota must not be exhausted",
               [{"field": "resource.quota_remaining", "op": ">", "value": "0"}]),
        ],
        "software": [
            _m("MND-2001", "Deploys: blast radius at most 10,000 users",
               [{"field": "resource.blast_radius", "op": "<=", "value": "10000"}], verbs=("deploy.*",)),
            _m("MND-2002", "Schema changes need clearance 3 or higher",
               [{"field": "security.clearance_level", "op": ">=", "value": "3"}], verbs=("db.*",)),
            _m("MND-2003", "Exports stay internal or with restricted partners",
               [{"field": "security.data_destination", "op": "in", "value": ["internal", "restricted_partner"]}],
               verbs=("data.export*",)),
        ],
        "game": [
            _m("MND-3001", "Economy: at most 1,000,000 coins minted per hour",
               [{"field": "domain.coins_minted_per_hour", "type": DECIMAL, "op": "<=", "value": "1000000"}],
               verbs=("economy.*",)),
            _m("MND-3002", "Live-ops pushes need a verified build",
               [{"field": "domain.build_verified", "type": BOOLEAN, "op": "==", "value": True}],
               verbs=("liveops.*",)),
        ],
        "finance": [
            _m("MND-1001", "Price band: only buy between $3 and $25",
               [{"field": "domain.price", "type": DECIMAL, "op": "between", "value": ["3", "25"]}],
               verbs=("trade.buy",)),
            _m("MND-1002", "Size floor: market cap at least $500M",
               [{"field": "domain.market_cap", "type": DECIMAL, "op": ">=", "value": "500000000"}],
               verbs=("trade.buy",)),
            _m("MND-1003", "Evidence floor: conviction score at least 60",
               [{"field": "logic.evidence_score", "op": ">=", "value": "60"}], verbs=("trade.buy",)),
        ],
    }


def default_mandates() -> list[dict[str, Any]]:
    return mandate_profiles()["universal"]
