"""Global kill switch (system_halt).

Fail-closed by construction: is_halted() returns True unless it can read a
well-formed state file that explicitly says {"halted": false}. A missing file,
a corrupt file, a permissions error, or an unexpected value all mean HALTED.
A fresh install therefore starts halted; an operator must arm it deliberately.

Every change is also written to the audit chain, so the halt history is on
the record.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from ..common.canonical import to_utc_iso, utc_now
from ..vault.hash_chain import HashChain


class HaltSwitch:
    def __init__(self, path: str | os.PathLike, audit: Optional[HashChain] = None,
                 clock: Callable[[], datetime] = utc_now):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._audit = audit
        self._clock = clock

    def state(self) -> dict[str, Any]:
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return {"halted": True, "reason": "halt state missing (fail-closed)", "set_by": None, "set_at": None}
        except Exception as exc:  # noqa: BLE001 - any read failure means halted
            return {"halted": True, "reason": f"halt state unreadable: {type(exc).__name__} (fail-closed)",
                    "set_by": None, "set_at": None}
        if not isinstance(data, dict) or data.get("halted") is not False:
            # Only the literal JSON false arms the system. "false", 0, null -> halted.
            reason = data.get("reason") if isinstance(data, dict) else None
            return {"halted": True, "reason": reason or "halt flag set", "set_by": data.get("set_by") if isinstance(data, dict) else None,
                    "set_at": data.get("set_at") if isinstance(data, dict) else None}
        return {"halted": False, "reason": data.get("reason", ""), "set_by": data.get("set_by"),
                "set_at": data.get("set_at")}

    def is_halted(self) -> bool:
        return bool(self.state()["halted"])

    def set(self, halted: bool, reason: str, operator_id: str) -> dict[str, Any]:
        if not isinstance(halted, bool):
            raise ValueError("halted must be a boolean")
        record = {"halted": halted, "reason": reason[:280], "set_by": operator_id,
                  "set_at": to_utc_iso(self._clock())}
        # Audit first: if the ledger cannot record the change, the change does not happen.
        if self._audit is not None:
            self._audit.append("system.halt" if halted else "system.arm", record, operator_id)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".halt.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(record, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)  # atomic on POSIX
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        return self.state()
