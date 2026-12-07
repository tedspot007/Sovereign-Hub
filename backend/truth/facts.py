"""The Fact Store: long-term memory of what has been verified.

facts.jsonl is a hash-chained ledger of oracle-verified facts. Each entry is
also signed by the Hub key over the fact and its proof (the oracle
observation, including every source's response hash), so editing the file
breaks both the chain and the signature.

The current value of a fact merges this ledger with the vault's quorum-signed
fact.assert and fact.retract entries, in time order: the latest establishment
wins, a retraction clears everything before it, and an expired fact is gone.

Facts only ever cause vetoes (HALLUCINATION), never approvals. A forged fact
can therefore block actions, but cannot let a false claim through.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Callable, Iterable

from ..common import signing
from ..common.canonical import parse_utc, sha256_hex, to_utc_iso, utc_now
from ..vault.governance import VaultState
from ..vault.hash_chain import ChainIntegrityError, HashChain
from .model import Fact, coerce_value, encode_value

KIND_VERIFIED = "fact.verified"


class FactStore:
    def __init__(self, path: str | os.PathLike, hub_key, clock: Callable[[], datetime] = utc_now):
        self.chain = HashChain(path, clock)
        self._key = hub_key
        self.public_key = signing.public_b64(hub_key)
        self._clock = clock

    # -- writing ------------------------------------------------------------
    def record(self, subject: str, predicate: str, value_kind: str, value: Any, tolerance: Decimal,
               ttl_s: int | None, proof: dict[str, Any]) -> Fact:
        now = self._clock()
        fact = {"subject": subject, "predicate": predicate, "value_kind": value_kind, "value": encode_value(value),
                "tolerance": format(tolerance, "f"), "established_at": to_utc_iso(now),
                "expires_at": None if ttl_s is None else to_utc_iso(now + timedelta(seconds=ttl_s))}
        body = {"fact": fact, "proof": proof}
        entry = self.chain.append(KIND_VERIFIED, {**body, "hub_key_id": signing.key_id(self.public_key),
                                                  "signature": signing.sign(self._key, signing.FACT, sha256_hex(body))},
                                  "sovereign-truth")
        return self._fact_from_entry(entry.payload, entry.hash)

    # -- reading ------------------------------------------------------------
    def _fact_from_entry(self, payload: dict[str, Any], ref: str) -> Fact:
        f = payload["fact"]
        return Fact(f["subject"], f["predicate"], f["value_kind"], coerce_value(f["value_kind"], f["value"]),
                    Decimal(f["tolerance"]), "verified", ref, f["established_at"], f["expires_at"])

    def verified_entries(self) -> list[tuple[Fact, int]]:
        out = []
        for e in self.chain.entries():
            p = e.payload
            if e.kind != KIND_VERIFIED or not isinstance(p, dict):
                raise ChainIntegrityError(f"facts seq {e.seq}: unexpected entry")
            body = {"fact": p.get("fact"), "proof": p.get("proof")}
            if not signing.verify(self.public_key, signing.FACT, sha256_hex(body), str(p.get("signature"))):
                raise ChainIntegrityError(f"facts seq {e.seq}: Hub signature does not verify")
            try:
                out.append((self._fact_from_entry(p, e.hash), e.seq))
            except (KeyError, ValueError, TypeError) as exc:
                raise ChainIntegrityError(f"facts seq {e.seq}: malformed fact") from exc
        return out

    def _timeline(self, vstate: VaultState) -> Iterable[tuple[str, int, int, str, Any]]:
        """(time, rank, seq, kind, data) for every establishment and retraction."""
        for fact, seq in self.verified_entries():
            yield fact.established_at, 0, seq, "set", fact
        for a in vstate.asserted_facts:
            kind = a["value_kind"]
            ttl = a.get("ttl_s")
            at = a["committed_at"]
            exp = None if ttl is None else to_utc_iso(parse_utc(at) + timedelta(seconds=ttl))
            yield at, 1, a["seq"], "set", Fact(a["subject"], a["predicate"], kind, coerce_value(kind, a["value"]),
                                               Decimal(a["tolerance"]), "asserted", f"vault:{a['seq']}", at, exp)
        for r in vstate.retractions:
            yield r["committed_at"], 2, r["seq"], "retract", (r["subject"], r["predicate"])

    def current_all(self, vstate: VaultState) -> dict[tuple[str, str], Fact]:
        now = self._clock()
        cur: dict[tuple[str, str], Fact] = {}
        for _, _, _, kind, data in sorted(self._timeline(vstate), key=lambda t: (parse_utc(t[0]), t[1], t[2])):
            if kind == "set":
                cur[(data.subject, data.predicate)] = data
            else:
                cur.pop(data, None)
        return {k: f for k, f in cur.items() if f.expires_at is None or parse_utc(f.expires_at) > now}

    def current(self, vstate: VaultState, subject: str, predicate: str) -> Fact | None:
        return self.current_all(vstate).get((subject, predicate))

    def verify(self) -> bool:
        try:
            self.verified_entries()
            return True
        except ChainIntegrityError:
            return False
