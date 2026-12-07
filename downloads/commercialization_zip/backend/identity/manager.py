"""Membership Manager: Invitation -> Registration -> Level change -> Revocation.

Two stores, merged in time order:

  identity.jsonl (this ledger)  hash-chained, every entry signed by the Hub key
      identity.invite          L1/L2 invites (single L4)
      identity.invite.cancel
      identity.register        a member's public key, with their own signature proving they hold it
      identity.level           changes that stay within L1/L2 (single L4)
      identity.revoke          the Purge (single L4, or billing; instant). cause: security | billing
      identity.restore         undo a billing purge of an L1/L2 member when payment resumes
  vault.jsonl (Cold Vault)      M-of-N signed
      identity.invite          L3/L4 invites
      identity.level           any change into or out of L3/L4
      identity.reinstate       undo a Purge

Replay re-checks every registration signature and every Hub signature; any
failure is a ChainIntegrityError, and authentication then fails closed.
"""
from __future__ import annotations

import os
import secrets
import threading
from datetime import datetime, timedelta
from typing import Any, Callable

from ..common import signing
from ..common.canonical import parse_utc, sha256_hex, to_utc_iso, utc_now
from ..vault.cold_vault import ColdVault
from ..vault.governance import ID_INVITE, ID_LEVEL, ID_REINSTATE, GovernanceError
from ..vault.hash_chain import ChainEntry, ChainIntegrityError, HashChain
from .model import (QUORUM_LEVELS, TOKEN_PREFIX, Invite, Member, Membership, check_level, check_projects,
                    sovereign_id, token_hash)

L_INVITE, L_CANCEL, L_REGISTER, L_LEVEL, L_REVOKE = ("identity.invite", "identity.invite.cancel", "identity.register",
                                                     "identity.level", "identity.revoke")
L_RESTORE = "identity.restore"  # undo a BILLING purge of an L1/L2 member (security purges need the quorum)
MAX_INVITE_TTL = 14 * 24 * 3600
NAME_MAX = 64


class IdentityError(ValueError):
    """The membership operation is not allowed. Nothing was written."""


def registration_digest(token: str, public_key: str, display_name: str) -> str:
    """What a new member signs with their fresh key (the browser computes the same)."""
    return sha256_hex({"v": "sovereign-register/1", "invite_token_sha256": token_hash(token),
                       "public_key": public_key, "display_name": display_name})


class MembershipManager:
    def __init__(self, path: str | os.PathLike, vault: ColdVault, hub_key, clock: Callable[[], datetime] = utc_now):
        self.chain = HashChain(path, clock)
        self.vault = vault
        self._key = hub_key
        self._hub_pub = signing.public_b64(hub_key)
        self._clock = clock
        self._lock = threading.Lock()

    # -- replay -------------------------------------------------------------
    def _signed(self, kind: str, payload: dict[str, Any], by: str, vault_seq: int) -> dict[str, Any]:
        body = {"kind": kind, "payload": payload, "by": by, "vault_seq": vault_seq}
        return {**body, "hub_signature": signing.sign(self._key, signing.IDENTITY, sha256_hex(body))}

    def _events(self, entries: list[ChainEntry]) -> list[tuple[datetime, int, int, str, dict[str, Any], str, str]]:
        """Causal order, not clock order: each ledger entry records how far the vault had got
        (vault_seq) when it was written, and vault events up to that point come before it."""
        vault = sorted(self.vault.state().identity_events, key=lambda v: v["seq"])
        out, vi = [], 0
        for e in entries:
            p = e.payload
            body = {"kind": p.get("kind"), "payload": p.get("payload"), "by": p.get("by"), "vault_seq": p.get("vault_seq")}
            if body["kind"] != e.kind or not signing.verify(self._hub_pub, signing.IDENTITY, sha256_hex(body),
                                                             str(p.get("hub_signature"))):
                raise ChainIntegrityError(f"identity seq {e.seq}: Hub signature does not verify")
            vseq = p.get("vault_seq")
            if not isinstance(vseq, int):
                raise ChainIntegrityError(f"identity seq {e.seq}: vault_seq missing")
            while vi < len(vault) and vault[vi]["seq"] <= vseq:
                v = vault[vi]
                out.append((parse_utc(v["committed_at"]), 1, v["seq"], "vault:" + v["kind"], v["payload"], "quorum",
                            v["committed_at"]))
                vi += 1
            out.append((parse_utc(e.committed_at), 0, e.seq, e.kind, p["payload"], str(p.get("by")), e.committed_at))
        for v in vault[vi:]:
            out.append((parse_utc(v["committed_at"]), 1, v["seq"], "vault:" + v["kind"], v["payload"], "quorum",
                        v["committed_at"]))
        return out

    def _pre_quorum(self, head_seq: Any, head_hash: Any) -> bool:
        """True if the vault, at the head recorded in a founding invite, had no quorum policy."""
        if head_seq == -1:
            return True
        entries = self.vault.chain.entries()
        if not isinstance(head_seq, int) or not 0 <= head_seq < len(entries) or entries[head_seq].hash != head_hash:
            return False
        return not any(e.kind == "quorum.policy" for e in entries[:head_seq + 1])

    def _replay(self, entries: list[ChainEntry]) -> Membership:
        ms = Membership()
        for at, _, seq, kind, p, by, at_s in self._events(entries):
            ref = f"{'vault' if kind.startswith('vault:') else 'identity'}:{seq}"
            try:
                if kind == L_INVITE and p["level"] in QUORUM_LEVELS and \
                        not self._pre_quorum(p.get("vault_head_seq"), p.get("vault_head")):
                    raise ChainIntegrityError(f"identity seq {seq}: L3/L4 invite without a quorum")
                if kind in (L_INVITE, "vault:" + ID_INVITE):
                    ms.invites[p["invite_id"]] = Invite(p["invite_id"], p["token_sha256"], p["level"], p["projects"],
                                                        p.get("note", ""), p["expires_at"],
                                                        p.get("created_by") or by, "quorum" if kind.startswith("vault:") else "ledger")
                elif kind == L_CANCEL:
                    ms.invites[p["invite_id"]].status = "cancelled"
                elif kind == L_REGISTER:
                    inv = ms.invites[p["invite_id"]]
                    if inv.status != "open" or parse_utc(inv.expires_at) < at:
                        raise ChainIntegrityError(f"identity seq {seq}: registration on an invite that was not open")
                    if sovereign_id(p["public_key"]) != p["member_id"] or p["member_id"] in ms.members:
                        raise ChainIntegrityError(f"identity seq {seq}: member id does not match its key")
                    if not signing.verify(p["public_key"], signing.REGISTER, p["digest"], p["signature"]):
                        raise ChainIntegrityError(f"identity seq {seq}: registration signature does not verify")
                    inv.status = "used"
                    ms.members[p["member_id"]] = Member(p["member_id"], p["display_name"], p["public_key"], inv.level,
                                                        list(inv.projects), "active", at_s, inv.created_by, inv.invite_id,
                                                        [{"at": at_s, "event": "registered", "level": inv.level, "ref": ref}])
                elif kind in (L_LEVEL, "vault:" + ID_LEVEL):
                    m = ms.members[p["member_id"]]
                    if kind == L_LEVEL and (m.level in QUORUM_LEVELS or p["level"] in QUORUM_LEVELS):
                        raise ChainIntegrityError(f"identity seq {seq}: L3/L4 change without a quorum")
                    m.history.append({"at": at_s, "event": "level", "from": m.level, "to": p["level"], "by": by, "ref": ref,
                                      "reason": p.get("reason", "")})
                    m.level = p["level"]
                elif kind == L_REVOKE:
                    m = ms.members[p["member_id"]]
                    m.status = "revoked"
                    m.history.append({"at": at_s, "event": "revoked", "by": by, "ref": ref, "reason": p.get("reason", ""),
                                      "cause": p.get("cause", "security")})
                elif kind == L_RESTORE:
                    m = ms.members[p["member_id"]]
                    last = next((h for h in reversed(m.history) if h["event"] in ("revoked", "reinstated", "restored")), None)
                    if m.active or not last or last.get("cause") != "billing" or m.level in QUORUM_LEVELS:
                        raise ChainIntegrityError(f"identity seq {seq}: restore of a member not billing-purged at L1/L2")
                    m.status = "active"
                    m.history.append({"at": at_s, "event": "restored", "by": by, "ref": ref, "reason": p.get("reason", "")})
                elif kind == "vault:" + ID_REINSTATE:
                    m = ms.members[p["member_id"]]
                    m.status = "active"
                    m.history.append({"at": at_s, "event": "reinstated", "by": by, "ref": ref, "reason": p.get("reason", "")})
                else:
                    raise ChainIntegrityError(f"identity seq {seq}: unknown kind {kind}")
            except KeyError as exc:
                raise ChainIntegrityError(f"{ref}: refers to an unknown invite or member ({exc})") from exc
        return ms

    def state(self) -> Membership:
        return self._replay(self.chain.entries())

    def verify(self) -> bool:
        try:
            self.state()
            return True
        except ChainIntegrityError:
            return False

    # -- writes (validated against the merged state while the ledger lock is held) ----
    def _append(self, kind: str, by: str, build: Callable[[Membership], dict[str, Any]]) -> ChainEntry:
        def payload(entries: list[ChainEntry]) -> dict[str, Any]:
            vault_seq = self.vault.head()["seq"]
            return self._signed(kind, build(self._replay(entries)), by, vault_seq)
        with self._lock:
            return self.chain.append(kind, payload, by)

    def create_invite(self, level: int, projects: Any, note: str, ttl_s: int, by: str) -> tuple[str, dict[str, Any]]:
        """L1/L2 only. Returns (token, invite). The token is shown once and stored only as a hash."""
        level = check_level(level)
        if level in QUORUM_LEVELS:
            raise IdentityError("L3/L4 invites need a quorum: use invite_for_quorum()")
        token, payload = self._new_invite(level, projects, note, ttl_s, by)
        self._append(L_INVITE, by, lambda ms: payload)
        return token, payload

    def bootstrap_invite(self, level: int, note: str, ttl_s: int) -> tuple[str, dict[str, Any]]:
        """Founding members, before any quorum policy exists (cli invite). Refused afterwards."""
        level = check_level(level)
        token, payload = self._new_invite(level, ["*"], note, ttl_s, "BOOTSTRAP")

        def build(ms: Membership) -> dict[str, Any]:
            head = self.vault.head()
            if not self._pre_quorum(head["seq"], head["hash"]):
                raise IdentityError("a quorum policy exists: L3/L4 invites must be approved by the quorum")
            # Pin the vault head: replay proves this invite predates the quorum.
            payload.update(vault_head_seq=head["seq"], vault_head=head["hash"])
            return payload
        self._append(L_INVITE, "BOOTSTRAP", build)
        return token, payload

    def invite_for_quorum(self, level: int, projects: Any, note: str, ttl_s: int, by: str) -> tuple[str, dict[str, Any]]:
        """Build an L3/L4 invite payload for an identity.invite proposal. Nothing is written here."""
        level = check_level(level)
        if level not in QUORUM_LEVELS:
            raise IdentityError("L1/L2 invites do not need a quorum")
        return self._new_invite(level, projects, note, ttl_s, by)

    def _new_invite(self, level, projects, note, ttl_s, by):
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or not 300 <= ttl_s <= MAX_INVITE_TTL:
            raise IdentityError(f"ttl_s must be 300..{MAX_INVITE_TTL}")
        try:
            projects = check_projects(projects)
        except GovernanceError as exc:
            raise IdentityError(str(exc)) from exc
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        return token, {"invite_id": "INV-" + secrets.token_hex(8), "token_sha256": token_hash(token), "level": level,
                       "projects": projects, "note": str(note or "")[:280],
                       "expires_at": to_utc_iso(self._clock() + timedelta(seconds=ttl_s)), "created_by": by}

    def inspect(self, token: str) -> Invite:
        inv = self.state().by_token(str(token))
        if inv is None:
            raise IdentityError("invite not found or not yet approved by the quorum")
        if inv.status != "open":
            raise IdentityError(f"invite is {inv.status}")
        if parse_utc(inv.expires_at) < self._clock():
            raise IdentityError("invite has expired")
        return inv

    def register(self, token: str, display_name: str, public_key: str, signature: str) -> Member:
        name = " ".join(str(display_name or "").split())[:NAME_MAX]
        if not name:
            raise IdentityError("display name required")
        if not isinstance(public_key, str) or not signing.valid_public_key(public_key):
            raise IdentityError("public_key must be a base64url Ed25519 public key")
        digest = registration_digest(token, public_key, name)
        if not signing.verify(public_key, signing.REGISTER, digest, str(signature)):
            raise IdentityError("signature does not prove possession of the private key")
        member_id = sovereign_id(public_key)

        def build(ms: Membership) -> dict[str, Any]:
            inv = ms.by_token(str(token))
            if inv is None or inv.status != "open" or parse_utc(inv.expires_at) < self._clock():
                raise IdentityError("invite not found, already used, cancelled, expired or not yet approved")
            if member_id in ms.members:
                raise IdentityError("this key is already registered")
            return {"member_id": member_id, "display_name": name, "public_key": public_key,
                    "invite_id": inv.invite_id, "digest": digest, "signature": signature}
        self._append(L_REGISTER, member_id, build)
        return self.state().members[member_id]

    def change_level(self, member_id: str, level: int, by: str, reason: str) -> None:
        level = check_level(level)

        def build(ms: Membership) -> dict[str, Any]:
            m = ms.members.get(member_id)
            if m is None or not m.active:
                raise IdentityError("member not found or revoked")
            if m.level in QUORUM_LEVELS or level in QUORUM_LEVELS:
                raise IdentityError("changes into or out of L3/L4 need a quorum proposal")
            if m.level == level:
                raise IdentityError(f"member is already L{level}")
            return {"member_id": member_id, "level": level, "reason": str(reason)[:280]}
        self._append(L_LEVEL, by, build)

    def revoke(self, member_id: str, by: str, reason: str, guard: Callable[[Membership], None] | None = None,
               cause: str = "security") -> None:
        def build(ms: Membership) -> dict[str, Any]:
            m = ms.members.get(member_id)
            if m is None:
                raise IdentityError("member not found")
            if not m.active:
                raise IdentityError("member is already revoked")
            if guard:
                guard(ms)
            return {"member_id": member_id, "reason": str(reason)[:280],
                    "cause": "billing" if cause == "billing" else "security"}
        self._append(L_REVOKE, by, build)

    def restore(self, member_id: str, by: str, reason: str) -> None:
        """Payment resumed: lift a billing purge. Never lifts a security purge, never L3/L4."""
        def build(ms: Membership) -> dict[str, Any]:
            m = ms.members.get(member_id)
            if m is None or m.active:
                raise IdentityError("member not found or not revoked")
            last = next((h for h in reversed(m.history) if h["event"] in ("revoked", "reinstated", "restored")), None)
            if not last or last.get("cause") != "billing":
                raise IdentityError("only a billing purge can be lifted by payment")
            if m.level in QUORUM_LEVELS:
                raise IdentityError("L3/L4 members are reinstated by the quorum")
            return {"member_id": member_id, "reason": str(reason)[:280]}
        self._append(L_RESTORE, by, build)

    def cancel_invite(self, invite_id: str, by: str) -> None:
        def build(ms: Membership) -> dict[str, Any]:
            inv = ms.invites.get(invite_id)
            if inv is None or inv.status != "open":
                raise IdentityError("invite not found or not open")
            if inv.via == "quorum":
                raise IdentityError("quorum invites expire on their own")
            return {"invite_id": invite_id}
        self._append(L_CANCEL, by, build)

    # -- for the executor --------------------------------------------------------
    def actor_status(self, member_id: str) -> str | None:
        """None if the member may act; otherwise the veto code. Reads the ledger every time."""
        try:
            ms = self.state()
        except ChainIntegrityError:
            return "IDENTITY_INTEGRITY"
        m = ms.members.get(member_id)
        if m is None:
            return "MEMBER_UNKNOWN"
        return None if m.active else "MEMBER_REVOKED"
