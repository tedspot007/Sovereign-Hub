"""Pending proposals awaiting signatures.

This file is a convenience, not a source of trust: it only collects
signatures until there are enough. Trust comes from the signatures, which are
verified when each approval arrives, again when the change is applied, and
again on every replay of the vault. Tampering with this file can at worst
delay a change; it cannot make one.
"""
from __future__ import annotations

import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class ProposalStore:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _locked(self) -> Iterator[dict[str, Any]]:
        lock = self.path.with_suffix(".lock")
        with open(lock, "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    data = json.loads(self.path.read_text(encoding="utf-8"))
                    if not isinstance(data, dict):
                        data = {}
                except (FileNotFoundError, ValueError):
                    data = {}
                yield data
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, sort_keys=True, indent=1), encoding="utf-8")
                os.replace(tmp, self.path)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def create(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._locked() as data:
            existing = data.get(record["proposal_id"])
            if existing:
                return existing
            data[record["proposal_id"]] = {**record, "approvals": []}
            return data[record["proposal_id"]]

    def get(self, proposal_id: str) -> dict[str, Any] | None:
        with self._locked() as data:
            return data.get(proposal_id)

    def all(self) -> list[dict[str, Any]]:
        with self._locked() as data:
            return sorted(data.values(), key=lambda r: r.get("created_at", ""))

    def add_approval(self, proposal_id: str, approval: dict[str, str]) -> dict[str, Any] | None:
        with self._locked() as data:
            rec = data.get(proposal_id)
            if rec is None:
                return None
            rec["approvals"] = [a for a in rec["approvals"] if a["operator_id"] != approval["operator_id"]] + [approval]
            return rec

    def remove(self, proposal_id: str) -> None:
        with self._locked() as data:
            data.pop(proposal_id, None)
