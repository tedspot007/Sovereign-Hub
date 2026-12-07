"""Key-based sign-in: challenge -> signature -> short-lived session.

The member's browser signs a one-time challenge with the private key from
their .pem file (imported as non-extractable; it never leaves the device).
Sessions carry only a member id: level and revocation are re-read from the
Membership Manager on every request, so a Purge or demotion takes effect on
the very next call.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from ..common.canonical import parse_utc, sha256_hex, to_utc_iso, utc_now

CHALLENGE_TTL = timedelta(seconds=120)
SESSION_TTL = timedelta(hours=12)
SESSION_PREFIX = "sov_ses_"


def login_digest(member_id: str, nonce: str, hub_key_id: str) -> str:
    """Bound to this Hub (hub_key_id), so a signature cannot be replayed at another."""
    return sha256_hex({"v": "sovereign-login/1", "member_id": member_id, "nonce": nonce, "hub": hub_key_id})


class SessionStore:
    def __init__(self, path: str | os.PathLike, clock: Callable[[], datetime] = utc_now):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self._challenges: dict[str, tuple[str, datetime]] = {}
        self._lock = threading.Lock()

    def challenge(self, member_id: str) -> tuple[str, str]:
        nonce = secrets.token_hex(24)
        exp = self._clock() + CHALLENGE_TTL
        with self._lock:
            now = self._clock()
            self._challenges = {n: v for n, v in self._challenges.items() if v[1] > now}
            self._challenges[nonce] = (member_id, exp)
        return nonce, to_utc_iso(exp)

    def take_challenge(self, member_id: str, nonce: str) -> bool:
        """Single use: a nonce is consumed whether or not the signature turns out valid."""
        with self._lock:
            v = self._challenges.pop(str(nonce), None)
        return v is not None and v[0] == member_id and v[1] >= self._clock()

    def _rw(self, fn):
        with open(self.path.with_suffix(".lock"), "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    data = json.loads(self.path.read_text(encoding="utf-8"))
                    if not isinstance(data, dict):
                        data = {}
                except (FileNotFoundError, ValueError):
                    data = {}
                out = fn(data)
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data), encoding="utf-8")
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.path)
                return out
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def create(self, member_id: str) -> tuple[str, str]:
        token = SESSION_PREFIX + secrets.token_urlsafe(32)
        exp = to_utc_iso(self._clock() + SESSION_TTL)
        now = self._clock()

        def fn(data):
            for k in [k for k, v in data.items() if parse_utc(v["expires_at"]) < now]:
                del data[k]
            data[hashlib.sha256(token.encode()).hexdigest()] = {"member_id": member_id, "expires_at": exp,
                                                                "created_at": to_utc_iso(now)}
        self._rw(fn)
        return token, exp

    def resolve(self, token: str | None) -> str | None:
        if not token or not token.startswith(SESSION_PREFIX):
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            return None
        rec = data.get(hashlib.sha256(token.encode()).hexdigest()) if isinstance(data, dict) else None
        if not isinstance(rec, dict) or parse_utc(rec["expires_at"]) < self._clock():
            return None
        return rec["member_id"]

    def end(self, token: str) -> None:
        self._rw(lambda d: d.pop(hashlib.sha256(str(token).encode()).hexdigest(), None))

    def end_member(self, member_id: str) -> int:
        def fn(data):
            ks = [k for k, v in data.items() if v.get("member_id") == member_id]
            for k in ks:
                del data[k]
            return len(ks)
        return self._rw(fn)
