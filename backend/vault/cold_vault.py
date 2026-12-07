"""The Cold Vault: the only source of truth for governance.

It holds the quorum policy, mandates, oracle definitions, mesh projects and
cross-project rules. state() replays the verified chain from genesis on every
call (no cache to go stale) and re-checks every quorum signature on the way;
any entry that fails is a ChainIntegrityError, which halts everything
downstream.

Entry formats
  unsigned (before any quorum.policy): payload is the change itself
  genesis policy:                      {"change": {...}, "genesis": true}
  signed (after the first policy):     {"change": {...}, "proposal": {...}, "approvals": [...]}
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Callable, Mapping

from ..common.canonical import utc_now
from .governance import (COMMIT, KINDS, POLICY, REVOKE, GovernanceError, QuorumError, VaultState, apply_change,
                         count_valid_approvals, normalize_change, proposal_hash, verify_signed_entry)
from .hash_chain import ChainEntry, ChainIntegrityError, HashChain
from .mandates import Mandate, MandateError, parse_mandate

KIND_COMMIT, KIND_REVOKE = COMMIT, REVOKE


class QuorumRequired(Exception):
    """A quorum policy exists: single-operator changes are refused."""


class ColdVault:
    def __init__(self, path: str | os.PathLike, clock: Callable[[], datetime] = utc_now,
                 genesis_anchor: str | None = None):
        """genesis_anchor: the hash of the genesis quorum.policy entry, configured out of band.
        Without it, someone able to replace the whole file could start a new chain with their
        own signers; with it, the vault refuses any chain whose genesis policy differs."""
        self.chain = HashChain(path, clock)
        self.genesis_anchor = genesis_anchor

    # -- replay -------------------------------------------------------------
    def _replay(self, entries: list[ChainEntry]) -> VaultState:
        state = VaultState()
        if self.genesis_anchor:
            genesis = [e for e in entries if e.kind == POLICY and isinstance(e.payload, Mapping)
                       and e.payload.get("genesis") is True]
            if not genesis or genesis[0].hash != self.genesis_anchor:
                raise ChainIntegrityError("genesis quorum policy does not match the configured anchor")
        for e in entries:
            p = e.payload
            if e.kind not in KINDS:
                raise ChainIntegrityError(f"unknown entry kind {e.kind!r} at seq {e.seq}")
            try:
                if isinstance(p, Mapping) and "change" in p:
                    change = p["change"]
                    if not isinstance(change, Mapping) or change.get("kind") != e.kind:
                        raise ChainIntegrityError(f"seq {e.seq}: malformed change")
                    payload = change.get("payload", {})
                    if p.get("genesis") is True:
                        if state.policy is not None or e.kind != POLICY:
                            raise ChainIntegrityError(f"seq {e.seq}: genesis entry after a policy exists")
                    else:
                        if state.policy is None:
                            raise ChainIntegrityError(f"seq {e.seq}: signed entry before any quorum policy")
                        verify_signed_entry(state.policy, e.prev_hash, e.committed_at, p, e.kind)
                    # Re-validate against the state as it was: an entry that was invalid when
                    # applied cannot become valid by being on the chain.
                    if normalize_change(e.kind, payload, state) != payload:
                        raise ChainIntegrityError(f"seq {e.seq}: payload is not in canonical form")
                    apply_change(state, e.kind, payload, e.seq, e.committed_at)
                else:
                    if state.policy is not None:
                        raise ChainIntegrityError(f"seq {e.seq}: unsigned entry after the quorum policy")
                    if e.kind not in (COMMIT, REVOKE):
                        raise ChainIntegrityError(f"seq {e.seq}: only mandates may be unsigned")
                    if e.kind == COMMIT:
                        m = parse_mandate(p, allow_legacy=True)  # pre-v2 entries stay readable
                        state.mandates[m.mandate_id] = m
                    else:
                        state.mandates.pop(p["mandate_id"], None)
            except (QuorumError, GovernanceError, MandateError, KeyError, TypeError) as exc:
                raise ChainIntegrityError(f"seq {e.seq}: {exc}") from exc
        return state

    def state(self) -> VaultState:
        """Replay the verified chain. Raises ChainIntegrityError if anything fails."""
        return self._replay(self.chain.entries())

    def active_mandates(self) -> dict[str, Mandate]:
        return self.state().mandates

    def head(self) -> dict[str, Any]:
        return self.chain.head()

    def verify(self) -> bool:
        try:
            self.state()
            return True
        except ChainIntegrityError:
            return False

    # -- single-operator path (only before a quorum policy) ------------------------
    def _single(self, kind: str, payload: Mapping[str, Any], operator_id: str) -> ChainEntry:
        def build(entries: list[ChainEntry]) -> dict[str, Any]:
            st = self._replay(entries)
            if st.policy is not None:
                raise QuorumRequired("a quorum policy is active: propose the change and collect signatures")
            try:
                return normalize_change(kind, payload, st)
            except GovernanceError as exc:
                raise MandateError(str(exc)) from exc
        return self.chain.append(kind, build, operator_id)

    def commit(self, raw_mandate: Mapping[str, Any], operator_id: str) -> ChainEntry:
        return self._single(COMMIT, raw_mandate, operator_id)

    def revoke(self, mandate_id: str, reason: str, operator_id: str) -> ChainEntry:
        return self._single(REVOKE, {"mandate_id": mandate_id, "reason": reason}, operator_id)

    def establish_policy(self, policy: Mapping[str, Any], operator_id: str) -> ChainEntry:
        """Write the genesis quorum policy. After this, every change needs M-of-N signatures."""
        def build(entries: list[ChainEntry]) -> dict[str, Any]:
            st = self._replay(entries)
            if st.policy is not None:
                raise QuorumRequired("a quorum policy already exists; change it by proposal")
            return {"change": {"kind": POLICY, "payload": normalize_change(POLICY, policy, st)}, "genesis": True}
        return self.chain.append(POLICY, build, operator_id)

    # -- quorum path ------------------------------------------------------------
    def apply_proposal(self, kind: str, payload: Mapping[str, Any], base_head: str, expires_at: str,
                       approvals: list[dict[str, Any]], operator_id: str) -> ChainEntry:
        """Append a signed change. The chain head must still be base_head."""
        def build(entries: list[ChainEntry]) -> dict[str, Any]:
            st = self._replay(entries)
            if st.policy is None:
                raise QuorumError("no quorum policy: nothing to verify signatures against")
            if normalize_change(kind, payload, st) != payload:
                raise GovernanceError("payload is not in canonical form; re-propose")
            phash = proposal_hash(kind, payload, base_head, expires_at)
            n, valid = count_valid_approvals(st.policy, phash, approvals)
            if n < st.policy.required(kind):
                raise QuorumError(f"{n} valid signatures; {kind} requires {st.policy.required(kind)}")
            return {"change": {"kind": kind, "payload": dict(payload)},
                    "proposal": {"base_head": base_head, "expires_at": expires_at, "proposal_hash": phash},
                    "approvals": valid}
        entry = self.chain.append(kind, build, operator_id, expect_prev=base_head)
        self.state()  # the committed entry must pass the same replay every reader runs
        return entry
