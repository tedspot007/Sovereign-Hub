"""Contradiction Engine: judge each claim against the Fact Store, verifying unknown
facts autonomously through their truth binding.

Verdicts
  consistent     matches the stored or freshly verified fact
  hallucination  contradicts a fact that was ALREADY verified (or quorum-asserted)
  contradicted   contradicts what the bound oracle says right now
  unverified     no stored fact, and no binding or no source agreement to check it

Anything but "consistent" is an absolute veto for an action.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..oracle.engine import AGREED, OracleEngine
from ..vault.governance import VaultState
from .facts import FactStore
from .model import Fact, TruthError, check_key, coerce_value, encode_value, same

CONSISTENT, HALLUCINATION, CONTRADICTED, UNVERIFIED = "consistent", "hallucination", "contradicted", "unverified"


@dataclass(frozen=True)
class Verdict:
    claim: dict[str, Any]
    verdict: str
    detail: str
    fact: dict[str, Any] | None = None
    observation: dict[str, Any] | None = None
    recorded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


class TruthEngine:
    def __init__(self, facts: FactStore | None, oracles: OracleEngine | None):
        self.facts = facts
        self.oracles = oracles

    def judge(self, vstate: VaultState, claim: Mapping[str, Any], *, record: bool) -> Verdict:
        c = {"fact": dict(claim["fact"]), "asserted": claim["asserted"]}
        subject, predicate = c["fact"]["subject"], c["fact"]["predicate"]
        if self.facts is None:
            return Verdict(c, UNVERIFIED, "no Fact Store configured")
        fact = self.facts.current(vstate, subject, predicate)
        if fact is not None:
            return self._compare(c, fact, HALLUCINATION, f"contradicts the fact established {fact.established_at} "
                                                           f"({fact.origin}, {fact.ref[:16]})")
        binding = next((b for b in sorted(vstate.bindings.values(), key=lambda b: b.binding_id)
                        if b.covers(subject, predicate)), None)
        if binding is None:
            return Verdict(c, UNVERIFIED, f"no verified fact for {subject} {predicate}, and no truth binding to check it")
        defn = vstate.oracles.get(binding.oracle_id)
        if defn is None or self.oracles is None:
            return Verdict(c, UNVERIFIED, f"{binding.binding_id} names {binding.oracle_id}, which is not available")
        obs = self.oracles.observe(defn, binding.oracle_context(subject))
        if obs.status != AGREED:
            return Verdict(c, UNVERIFIED, f"{binding.oracle_id}: {obs.agreeing} of {len(defn.sources)} sources agree; "
                                          f"{obs.quorum} required", observation=obs.to_dict())
        proof = {"binding_id": binding.binding_id, "oracle_id": defn.oracle_id, "observation": obs.to_dict()}
        if record:
            fact = self.facts.record(subject, predicate, defn.value_kind, obs.value, defn.tolerance, binding.ttl_s, proof)
        else:
            fact = Fact(subject, predicate, defn.value_kind, obs.value, defn.tolerance, "verified", "preflight (not recorded)",
                        "now", None)
        v = self._compare(c, fact, CONTRADICTED, f"{binding.oracle_id} sources say otherwise")
        return Verdict(v.claim, v.verdict, v.detail, v.fact, obs.to_dict(), record)

    @staticmethod
    def _compare(c: dict[str, Any], fact: Fact, false_verdict: str, why: str) -> Verdict:
        try:
            asserted = coerce_value(fact.value_kind, c["asserted"])
            ok = same(fact.value_kind, fact.tolerance, fact.value, asserted)
        except TruthError:
            ok = False
        if ok:
            return Verdict(c, CONSISTENT, f"matches {fact.origin} fact", fact.to_dict())
        return Verdict(c, false_verdict, f"claimed {encode_value(c['asserted'])!s}; fact is "
                                         f"{encode_value(fact.value)!s}: {why}", fact.to_dict())


def parse_fact_claim(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping) or not isinstance(raw.get("fact"), Mapping):
        raise TruthError("fact claims look like {fact: {subject, predicate}, asserted}")
    subject, predicate = check_key(raw["fact"].get("subject"), raw["fact"].get("predicate"))
    a = raw.get("asserted")
    if isinstance(a, float) or not isinstance(a, (str, int, bool)) or (isinstance(a, str) and len(a) > 256):
        raise TruthError("asserted must be text, an integer or a boolean (decimals as text)")
    return {"fact": {"subject": subject, "predicate": predicate}, "asserted": a}


__all__ = ["TruthEngine", "Verdict", "parse_fact_claim", "CONSISTENT", "HALLUCINATION", "CONTRADICTED", "UNVERIFIED",
           "Decimal"]
