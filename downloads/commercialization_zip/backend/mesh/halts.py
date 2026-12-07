"""Per-project halts raised by cross-project rules. Fail-closed.

halted(project) is True if the store cannot be read, is malformed, or holds any
halt for that project. Halts are added automatically when a signed event
matches a rule; they are removed only by a quorum-signed mesh.clear entry in
the vault. Every add and clear is also on the audit chain.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from typing import Any


class ProjectHaltStore:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._write({"halts": {}, "seen_events": []})

    def _read(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("halts"), dict) \
                or not isinstance(data.get("seen_events"), list):
            return None
        return data

    def _write(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def _update(self, fn) -> Any:
        with open(self.path.with_suffix(".lock"), "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                data = self._read()
                if data is None:
                    raise RuntimeError("project halt store unreadable; refusing to modify it")
                out = fn(data)
                self._write(data)
                return out
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def halts_for(self, project_id: str) -> list[dict[str, Any]] | None:
        """None means unreadable: treat every project as halted."""
        data = self._read()
        if data is None:
            return None
        h = data["halts"].get(project_id, [])
        return h if isinstance(h, list) else None

    def all(self) -> dict[str, list[dict[str, Any]]] | None:
        data = self._read()
        return None if data is None else data["halts"]

    def record_event(self, event_key: str) -> bool:
        """False if this event was already processed (replay)."""
        def fn(data):
            if event_key in data["seen_events"]:
                return False
            data["seen_events"] = (data["seen_events"] + [event_key])[-100_000:]
            return True
        return self._update(fn)

    def add(self, project_id: str, record: dict[str, Any]) -> None:
        def fn(data):
            lst = data["halts"].setdefault(project_id, [])
            if not any(r.get("halt_id") == record["halt_id"] for r in lst):
                lst.append(record)
        self._update(fn)

    def clear(self, project_id: str, halt_ids: list[str]) -> list[str]:
        def fn(data):
            lst = data["halts"].get(project_id, [])
            removed = [r["halt_id"] for r in lst if r.get("halt_id") in halt_ids]
            data["halts"][project_id] = [r for r in lst if r.get("halt_id") not in halt_ids]
            if not data["halts"][project_id]:
                del data["halts"][project_id]
            return removed
        return self._update(fn)
