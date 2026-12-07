"""Operator authentication and tier levels.

Tokens are never stored, only their SHA-256. Levels map to the HUD's
Governance Tiers: L1 Observe, L2 Advise, L3 Execute, L4 Sovereign.

Permissions (enforced server-side; the UI only mirrors them):
  engage kill switch        L1+   (anyone can stop the system)
  disengage kill switch     L4    (only Sovereign can restart it)
  schema, vault, evidence,
  preflight (dry run)       L1+
  execute action            L3+
  propose / approve change  L4 (and the change applies only with M-of-N signatures)
  commit / revoke mandate   L4, only before a quorum policy exists
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

L1_OBSERVE, L2_ADVISE, L3_EXECUTE, L4_SOVEREIGN = 1, 2, 3, 4


@dataclass(frozen=True)
class Operator:
    operator_id: str
    level: int
    projects: tuple[str, ...] = ("*",)  # mesh projects this token may act on
    kind: str = "legacy"                # "member" (key-based session) or "legacy" (static token)

    def may_act_on(self, project_id: str | None) -> bool:
        return "*" in self.projects or (project_id is not None and project_id in self.projects)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class OperatorRegistry:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)

    def _load(self) -> list[dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            ops = data.get("operators", [])
            return ops if isinstance(ops, list) else []
        except (FileNotFoundError, ValueError):
            return []  # no registry -> nobody authenticates (fail-closed)

    def authenticate(self, token: str | None) -> Operator | None:
        if not token:
            return None
        presented = hash_token(token)
        match: Operator | None = None
        for op in self._load():  # check every entry; no early exit on match
            stored = str(op.get("token_sha256", ""))
            level = op.get("level")
            if hmac.compare_digest(presented, stored) and isinstance(level, int) and 1 <= level <= 4:
                projects = op.get("projects", ["*"])
                if not isinstance(projects, list) or not projects:
                    projects = []  # malformed scope list -> may act on nothing
                match = Operator(str(op.get("id")), level, tuple(str(p) for p in projects))
        return match

    def add(self, operator_id: str, level: int, projects: tuple[str, ...] = ("*",)) -> str:
        """Create an operator and return its token. The token is shown once."""
        if level not in (1, 2, 3, 4):
            raise ValueError("level must be 1-4")
        ops = [o for o in self._load() if o.get("id") != operator_id]
        token = secrets.token_urlsafe(32)
        ops.append({"id": operator_id, "level": level, "projects": list(projects), "token_sha256": hash_token(token)})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"operators": ops}, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        return token
