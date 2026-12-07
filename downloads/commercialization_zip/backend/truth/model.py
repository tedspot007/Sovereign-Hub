"""Truth model: facts, truth bindings and claims.

A FACT is a typed value for a (subject, predicate) pair:
    subject   = "build:4f2a9c1"      predicate = "ci.status"      value = "success"

Facts enter the Fact Store two ways:
  verified  the Hub ran a bound oracle itself and k-of-n sources agreed
            (hub-signed entry in facts.jsonl, with every source's response hash)
  asserted  a majority of L4 signers wrote it into the vault (fact.assert)
A fact.retract (majority) removes a fact; the next claim re-verifies it.

A TRUTH BINDING (vault, majority) says which oracle may establish which
predicate for which subjects, and how long the answer stays true:

    {"binding_id": "TRB-0001", "predicate": "ci.status", "subjects": ["build:*"],
     "subject_prefix": "build:", "oracle_id": "ORC-0001", "ttl_s": null}

ttl_s null = permanent (a build's CI result never changes); a number = the
fact expires and is re-verified (a balance, a deploy count).

A CLAIM is something an AI says, in structured form:
    {"fact": {"subject": "build:4f2a9c1", "predicate": "ci.status"}, "asserted": "success"}
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..common.canonical import to_decimal
from ..vault.mandates import SCOPE_PATTERN_RE, pattern_matches

SUBJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
PREDICATE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
BINDING_ID_RE = re.compile(r"^TRB-[0-9]{4,8}$")
VALUE_KINDS = ("decimal", "text", "boolean")
MAX_TTL = 10 * 365 * 24 * 3600


class TruthError(ValueError):
    """A binding, fact or claim is malformed."""


def check_key(subject: Any, predicate: Any) -> tuple[str, str]:
    if not isinstance(subject, str) or not SUBJECT_RE.match(subject):
        raise TruthError("subject must be an entity id like build:4f2a9c1")
    if not isinstance(predicate, str) or len(predicate) > 64 or not PREDICATE_RE.match(predicate):
        raise TruthError("predicate must be dotted lowercase, like ci.status")
    return subject, predicate


def coerce_value(kind: str, raw: Any) -> Any:
    if kind == "decimal":
        if isinstance(raw, (bool, float)):
            raise TruthError("decimal values must be written as text or integers")
        try:
            return to_decimal(raw, "value")
        except ValueError as exc:
            raise TruthError(str(exc)) from exc
    if kind == "boolean":
        if not isinstance(raw, bool):
            raise TruthError("expected true or false")
        return raw
    if not isinstance(raw, str) or len(raw) > 256:
        raise TruthError("expected text up to 256 characters")
    return raw


def encode_value(v: Any) -> Any:
    return format(v, "f") if isinstance(v, Decimal) else v


def same(kind: str, tolerance: Decimal, a: Any, b: Any) -> bool:
    return abs(a - b) <= tolerance if kind == "decimal" else a == b


def _ttl(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or not 60 <= raw <= MAX_TTL:
        raise TruthError(f"ttl_s must be null (permanent) or 60..{MAX_TTL}")
    return raw


@dataclass(frozen=True)
class Binding:
    binding_id: str
    description: str
    predicate: str
    subjects: tuple[str, ...]
    subject_prefix: str
    oracle_id: str
    ttl_s: int | None

    def covers(self, subject: str, predicate: str) -> bool:
        return predicate == self.predicate and any(pattern_matches(p, subject) for p in self.subjects)

    def oracle_context(self, subject: str) -> dict[str, Any]:
        """What the bound oracle's {scope} and {param.id} placeholders see."""
        ident = subject[len(self.subject_prefix):] if self.subject_prefix and subject.startswith(self.subject_prefix) \
            else subject
        return {"scope": subject, "verb": "truth.verify", "params": {"id": ident, "subject": subject}}

    def to_payload(self) -> dict[str, Any]:
        return {"binding_id": self.binding_id, "description": self.description, "predicate": self.predicate,
                "subjects": list(self.subjects), "subject_prefix": self.subject_prefix, "oracle_id": self.oracle_id,
                "ttl_s": self.ttl_s}


def parse_binding(raw: Any) -> Binding:
    if not isinstance(raw, Mapping):
        raise TruthError("binding must be an object")
    bid = raw.get("binding_id")
    if not isinstance(bid, str) or not BINDING_ID_RE.match(bid):
        raise TruthError("binding_id must look like TRB-0001")
    pred = raw.get("predicate")
    if not isinstance(pred, str) or len(pred) > 64 or not PREDICATE_RE.match(pred):
        raise TruthError("predicate must be dotted lowercase, like ci.status")
    subs = raw.get("subjects")
    if not isinstance(subs, list) or not subs or len(subs) > 64 or \
            not all(isinstance(s, str) and SCOPE_PATTERN_RE.match(s) for s in subs):
        raise TruthError("subjects must be a non-empty list of entity patterns")
    prefix = raw.get("subject_prefix", "")
    if not isinstance(prefix, str) or len(prefix) > 64:
        raise TruthError("subject_prefix must be text")
    oid = raw.get("oracle_id")
    if not isinstance(oid, str) or not re.match(r"^ORC-[0-9]{4,8}$", oid):
        raise TruthError("oracle_id must look like ORC-0001")
    return Binding(bid, str(raw.get("description", ""))[:280], pred,
                   ("*",) if "*" in subs else tuple(sorted(set(subs))), prefix, oid, _ttl(raw.get("ttl_s")))


def parse_asserted_fact(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise TruthError("fact must be an object")
    subject, predicate = check_key(raw.get("subject"), raw.get("predicate"))
    kind = raw.get("value_kind")
    if kind not in VALUE_KINDS:
        raise TruthError(f"value_kind must be one of {list(VALUE_KINDS)}")
    value = coerce_value(kind, raw.get("value"))
    try:
        tol = to_decimal(raw.get("tolerance", "0"), "tolerance")
    except ValueError as exc:
        raise TruthError(str(exc)) from exc
    if tol < 0 or (kind != "decimal" and tol != 0):
        raise TruthError("tolerance must be >= 0, and 0 unless value_kind is decimal")
    return {"subject": subject, "predicate": predicate, "value_kind": kind, "value": encode_value(value),
            "tolerance": format(tol, "f"), "ttl_s": _ttl(raw.get("ttl_s")), "reason": str(raw.get("reason", ""))[:280]}


@dataclass(frozen=True)
class Fact:
    subject: str
    predicate: str
    value_kind: str
    value: Any
    tolerance: Decimal
    origin: str            # "verified" (oracle) or "asserted" (quorum)
    ref: str               # facts.jsonl entry hash, or "vault:<seq>"
    established_at: str
    expires_at: str | None

    def to_dict(self) -> dict[str, Any]:
        return {"subject": self.subject, "predicate": self.predicate, "value_kind": self.value_kind,
                "value": encode_value(self.value), "tolerance": format(self.tolerance, "f"), "origin": self.origin,
                "ref": self.ref, "established_at": self.established_at, "expires_at": self.expires_at}
