"""
Membership and Identity Management for the Sovereign Hub.
Handles public-key registration, identity levels, and member lifecycle.
"""
from __future__ import annotations
import json
import os
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from backend.common.signing import SignatureVerifier

class MembershipManager:
    def __init__(self, members_path: str = "var/sovereign/members.json"):
        self.path = members_path
        self._ensure_storage()
        self.members = self._load()

    def _ensure_storage(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        if not os.path.exists(self.path):
            with open(self.path, "w") as f:
                json.dump({"members": [], "invites": {}}, f)

    def _load(self) -> Dict[str, Any]:
        with open(self.path, "r") as f:
            return json.load(f)

    def _save(self):
        with open(self.path, "w") as f:
            json.dump(self.members, f, indent=2)

    def create_invite(self, email: str, level: int = 1) -> str:
        import secrets
        invite_token = secrets.token_urlsafe(32)
        self.members["invites"][invite_token] = {
            "email": email,
            "level": level,
            "created_at": datetime.now(timezone.utc).isoformat()
        }
        self._save()
        return invite_token

    def register_member(self, invite_token: str, public_key: str, identity_id: str) -> Dict[str, Any]:
        if invite_token not in self.members["invites"]:
            raise ValueError("Invalid or expired invite token")

        invite = self.members["invites"].pop(invite_token)
        member = {
            "id": identity_id,
            "email": invite["email"],
            "public_key": public_key,
            "level": invite["level"],
            "joined_at": datetime.now(timezone.utc).isoformat(),
            "status": "active"
        }
        self.members["members"].append(member)
        self._save()
        return member

    def get_member(self, identity_id: str) -> Optional[Dict[str, Any]]:
        return next((m for m in self.members["members"] if m["id"] == identity_id), None)

    def list_members(self) -> List[Dict[str, Any]]:
        return self.members["members"]
