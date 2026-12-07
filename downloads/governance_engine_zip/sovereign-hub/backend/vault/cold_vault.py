"""The Cold Vault: the only source of truth for active mandates.

Mandates enter by commit and leave by revoke; both are ledger entries, so the
full history stays on the chain. active_mandates() replays the verified chain
from genesis every time it is called; there is no cache to go stale.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Callable

from ..common.canonical import utc_now
from .hash_chain import ChainEntry, ChainIntegrityError, HashChain
from .mandates import Mandate, MandateError, parse_mandate

KIND_COMMIT = "mandate.commit"
KIND_REVOKE = "mandate.revoke"


class ColdVault:
    def __init__(self, path: str | os.PathLike, clock: Callable[[], datetime] = utc_now):
        self.chain = HashChain(path, clock)

    def commit(self, raw_mandate: dict[str, Any], operator_id: str) -> ChainEntry:
        mandate = parse_mandate(raw_mandate)  # raises MandateError before any write
        if mandate.mandate_id in self.active_mandates():
            raise MandateError(f"{mandate.mandate_id} is already active; revoke it first")
        return self.chain.append(KIND_COMMIT, mandate.to_payload(), operator_id)

    def revoke(self, mandate_id: str, reason: str, operator_id: str) -> ChainEntry:
        if mandate_id not in self.active_mandates():
            raise MandateError(f"{mandate_id} is not active")
        return self.chain.append(KIND_REVOKE, {"mandate_id": mandate_id, "reason": reason[:280]}, operator_id)

    def active_mandates(self) -> dict[str, Mandate]:
        """Replay the verified chain. Raises ChainIntegrityError if tampered."""
        active: dict[str, Mandate] = {}
        for entry in self.chain.entries():
            if entry.kind == KIND_COMMIT:
                m = parse_mandate(entry.payload, allow_legacy=True)  # pre-v2 entries stay readable
                active[m.mandate_id] = m
            elif entry.kind == KIND_REVOKE:
                active.pop(entry.payload["mandate_id"], None)
            else:
                raise ChainIntegrityError(f"unknown entry kind {entry.kind!r} at seq {entry.seq}")
        return active

    def head(self) -> dict[str, Any]:
        return self.chain.head()

    def verify(self) -> bool:
        return self.chain.verify()
