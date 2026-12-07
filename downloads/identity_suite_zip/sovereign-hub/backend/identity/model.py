"""Identity model: Sovereign IDs, members, invites.

A member IS a key: the Sovereign ID is derived from the Ed25519 public key
(SOV-XXXX-XXXX-XXXX = the first 12 hex digits of its SHA-256 thumbprint).
The private key is generated in the member's browser and never sent anywhere.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..common import signing
from ..mesh.registry import PROJECT_ID_RE
from ..vault.governance import ID_INVITE, ID_LEVEL, ID_REINSTATE, GovernanceError

MEMBER_ID_RE = re.compile(r"^SOV-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$")
INVITE_ID_RE = re.compile(r"^INV-[0-9a-f]{16}$")
TOKEN_PREFIX = "sov_inv_"
LEVEL_NAMES = {1: "Observe", 2: "Advise", 3: "Execute", 4: "Sovereign"}
QUORUM_LEVELS = (3, 4)  # entering or leaving these needs M-of-N


def thumbprint(public_key_b64: str) -> str:
    """Full SHA-256 of the raw public key, hex."""
    return hashlib.sha256(signing.b64d(public_key_b64)).hexdigest()


def sovereign_id(public_key_b64: str) -> str:
    t = thumbprint(public_key_b64)[:12].upper()
    return f"SOV-{t[0:4]}-{t[4:8]}-{t[8:12]}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def check_level(level: Any) -> int:
    if isinstance(level, bool) or level not in (1, 2, 3, 4):
        raise GovernanceError("level must be 1, 2, 3 or 4")
    return level


def check_projects(raw: Any) -> list[str]:
    if raw is None:
        return ["*"]
    if not isinstance(raw, list) or not raw or len(raw) > 64 or \
            not all(isinstance(p, str) and (p == "*" or PROJECT_ID_RE.match(p)) for p in raw):
        raise GovernanceError("projects must be ['*'] or a list of project ids")
    return ["*"] if "*" in raw else sorted(set(raw))


def needs_quorum(from_level: int | None, to_level: int) -> bool:
    return to_level in QUORUM_LEVELS or (from_level is not None and from_level in QUORUM_LEVELS)


def normalize_identity_change(kind: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Shape checks for the quorum identity kinds. Membership checks (does the member exist,
    are they revoked) run when the change is proposed and again when the ledger is replayed."""
    reason = str(payload.get("reason", ""))[:280]
    if kind == ID_INVITE:
        iid, th = payload.get("invite_id"), payload.get("token_sha256")
        if not isinstance(iid, str) or not INVITE_ID_RE.match(iid):
            raise GovernanceError("invite_id malformed")
        if not isinstance(th, str) or not re.fullmatch(r"[0-9a-f]{64}", th):
            raise GovernanceError("token_sha256 must be a sha256 hex digest (the token itself never enters the vault)")
        level = check_level(payload.get("level"))
        if level not in QUORUM_LEVELS:
            raise GovernanceError("only L3/L4 invites go through the vault")
        exp = payload.get("expires_at")
        if not isinstance(exp, str):
            raise GovernanceError("expires_at required")
        return {"invite_id": iid, "token_sha256": th, "level": level, "projects": check_projects(payload.get("projects")),
                "note": str(payload.get("note", ""))[:280], "expires_at": exp, "created_by": str(payload.get("created_by", ""))[:64]}
    mid = payload.get("member_id")
    if not isinstance(mid, str) or not MEMBER_ID_RE.match(mid):
        raise GovernanceError("member_id must look like SOV-XXXX-XXXX-XXXX")
    if kind == ID_LEVEL:
        return {"member_id": mid, "level": check_level(payload.get("level")), "reason": reason}
    if kind == ID_REINSTATE:
        return {"member_id": mid, "reason": reason}
    raise GovernanceError(f"not an identity kind: {kind}")


@dataclass
class Member:
    member_id: str
    display_name: str
    public_key: str
    level: int
    projects: list[str]
    status: str                      # active | revoked
    registered_at: str
    invited_by: str
    invite_id: str
    history: list[dict[str, Any]] = field(default_factory=list)

    @property
    def active(self) -> bool:
        return self.status == "active"

    def to_dict(self) -> dict[str, Any]:
        return {"member_id": self.member_id, "display_name": self.display_name, "public_key": self.public_key,
                "thumbprint": thumbprint(self.public_key), "key_id": signing.key_id(self.public_key),
                "level": self.level, "level_name": LEVEL_NAMES[self.level], "projects": self.projects,
                "status": self.status, "registered_at": self.registered_at, "invited_by": self.invited_by,
                "invite_id": self.invite_id, "history": self.history}


@dataclass
class Invite:
    invite_id: str
    token_sha256: str
    level: int
    projects: list[str]
    note: str
    expires_at: str
    created_by: str
    via: str                         # ledger | quorum
    status: str = "open"             # open | used | cancelled

    def public(self) -> dict[str, Any]:
        return {"invite_id": self.invite_id, "level": self.level, "level_name": LEVEL_NAMES[self.level],
                "projects": self.projects, "note": self.note, "expires_at": self.expires_at,
                "created_by": self.created_by, "via": self.via, "status": self.status}


@dataclass
class Membership:
    members: dict[str, Member] = field(default_factory=dict)
    invites: dict[str, Invite] = field(default_factory=dict)

    def by_token(self, token: str) -> Invite | None:
        h = token_hash(token)
        return next((i for i in self.invites.values() if i.token_sha256 == h), None)

    def revoked(self) -> set[str]:
        return {m for m, x in self.members.items() if not x.active}
