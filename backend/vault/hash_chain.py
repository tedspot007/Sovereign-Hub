"""Append-only, hash-chained ledger stored as JSON Lines.

Each entry commits to the previous entry's hash, so editing, deleting or
reordering any past line breaks every hash after it. verify() recomputes the
whole chain; callers must treat a broken chain as a hard failure.

Tamper-evidence is not tamper-proofing: anyone with write access to the file
can rewrite the entire chain consistently. Anchor head() externally (WORM
bucket, signed log, a second machine) to make a full rewrite detectable.
"""
from __future__ import annotations

import json
import os
import platform
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

if platform.system() == "Windows":
    import msvcrt
else:
    import fcntl

from ..common.canonical import GENESIS_HASH, sha256_hex, to_utc_iso, utc_now


class ChainIntegrityError(Exception):
    """The ledger on disk does not verify. Everything downstream must halt."""


@dataclass(frozen=True)
class ChainEntry:
    seq: int
    prev_hash: str
    kind: str
    payload: dict[str, Any]
    operator_id: str
    committed_at: str
    hash: str

    def body(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "prev_hash": self.prev_hash,
            "kind": self.kind,
            "payload": self.payload,
            "operator_id": self.operator_id,
            "committed_at": self.committed_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.body(), "hash": self.hash}


class HashChain:
    def __init__(self, path: str | os.PathLike, clock: Callable[[], datetime] = utc_now):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._clock = clock

    # -- reading -----------------------------------------------------------
    def _iter_raw(self) -> Iterator[tuple[int, str]]:
        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if line.strip():
                    yield lineno, line

    def entries(self) -> list[ChainEntry]:
        """Return all entries after verifying the full chain."""
        out: list[ChainEntry] = []
        prev = GENESIS_HASH
        for lineno, line in self._iter_raw():
            try:
                raw = json.loads(line)
                entry = ChainEntry(**raw)
            except (ValueError, TypeError) as exc:
                raise ChainIntegrityError(f"line {lineno}: unreadable entry") from exc
            if entry.seq != len(out):
                raise ChainIntegrityError(f"line {lineno}: seq {entry.seq}, expected {len(out)}")
            if entry.prev_hash != prev:
                raise ChainIntegrityError(f"line {lineno}: prev_hash does not match entry {len(out) - 1}")
            if sha256_hex(entry.body()) != entry.hash:
                raise ChainIntegrityError(f"line {lineno}: content hash mismatch (entry edited)")
            out.append(entry)
            prev = entry.hash
        return out

    def verify(self) -> bool:
        try:
            self.entries()
            return True
        except ChainIntegrityError:
            return False

    def head(self) -> dict[str, Any]:
        entries = self.entries()
        if not entries:
            return {"seq": -1, "hash": GENESIS_HASH}
        last = entries[-1]
        return {"seq": last.seq, "hash": last.hash}

    # -- writing -----------------------------------------------------------
    def append(self, kind: str, payload: dict[str, Any], operator_id: str) -> ChainEntry:
        """Append one entry under an exclusive file lock, verified and fsynced."""
        with self.path.open("a+", encoding="utf-8") as fh:
            if platform.system() == "Windows":
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                entries = self.entries()  # refuse to extend a broken chain
                prev = entries[-1].hash if entries else GENESIS_HASH
                body = {
                    "seq": len(entries),
                    "prev_hash": prev,
                    "kind": kind,
                    "payload": json.loads(_canonical_roundtrip(payload)),
                    "operator_id": operator_id,
                    "committed_at": to_utc_iso(self._clock()),
                }
                entry = ChainEntry(**body, hash=sha256_hex(body))
                fh.seek(0, os.SEEK_END)
                fh.write(json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
                return entry
            finally:
                if platform.system() == "Windows":
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _canonical_roundtrip(payload: dict[str, Any]) -> str:
    # Normalise Decimals/datetimes to their canonical string form before storing,
    # so the stored payload re-hashes identically when read back.
    from ..common.canonical import canonical_json

    return canonical_json(payload)
