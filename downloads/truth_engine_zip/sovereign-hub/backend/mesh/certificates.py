"""Approval certificates: how a remote project knows the Hub approved an action.

In the mesh, actions run on other servers, so the Hub cannot hold every
project's credentials. Instead, on approval it signs a short-lived, single-use
certificate bound to the exact action (its canonical hash), the project, and
the decision hash on the Hub's audit chain. The project's own executor must
call EdgeVerifier.verify() and refuse to act without a valid certificate.

EdgeVerifier depends only on the Hub's public key: copy this module and
backend/common/{canonical,signing}.py onto the project server.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping

from ..common import signing
from ..common.canonical import parse_utc, sha256_hex, to_utc_iso, utc_now

CERT_VERSION = "sovereign-approval/1"
DEFAULT_TTL = timedelta(seconds=30)


class EdgeRejected(Exception):
    """The certificate does not authorise this action. Do not act."""


def action_hash(action: Mapping[str, Any]) -> str:
    """Hash of the normalised action dict (ActionIntent.to_dict())."""
    return sha256_hex(dict(action))


class CertificateIssuer:
    def __init__(self, key, ttl: timedelta = DEFAULT_TTL, clock: Callable[[], datetime] = utc_now):
        self._key = key
        self.public_key = signing.public_b64(key)
        self.key_id = signing.key_id(self.public_key)
        self._ttl = ttl
        self._clock = clock

    def issue(self, action: Mapping[str, Any], decision_hash: str, project_id: str | None) -> dict[str, Any]:
        now = self._clock()
        body = {"v": CERT_VERSION, "cert_id": secrets.token_hex(16), "action_id": action.get("action_id"),
                "action_hash": action_hash(action), "project_id": project_id, "decision_hash": decision_hash,
                "issued_at": to_utc_iso(now), "expires_at": to_utc_iso(now + self._ttl), "hub_key_id": self.key_id}
        return {**body, "signature": signing.sign(self._key, signing.CERTIFICATE, sha256_hex(body))}


class EdgeVerifier:
    """Runs on the project server, in front of its own actuator."""

    def __init__(self, hub_public_key: str, project_id: str | None, clock: Callable[[], datetime] = utc_now,
                 max_skew: timedelta = timedelta(seconds=5)):
        self.hub_public_key = hub_public_key
        self.project_id = project_id
        self._clock = clock
        self._skew = max_skew
        self._used: dict[str, datetime] = {}

    def verify(self, cert: Mapping[str, Any], action: Mapping[str, Any]) -> None:
        if not isinstance(cert, Mapping) or cert.get("v") != CERT_VERSION:
            raise EdgeRejected("not a Sovereign approval certificate")
        body = {k: v for k, v in cert.items() if k != "signature"}
        if not signing.verify(self.hub_public_key, signing.CERTIFICATE, sha256_hex(body), str(cert.get("signature"))):
            raise EdgeRejected("signature does not verify against the Hub key")
        if cert.get("project_id") != self.project_id:
            raise EdgeRejected("certificate is for another project")
        if cert.get("action_hash") != action_hash(action):
            raise EdgeRejected("action differs from the one the Hub approved")
        now = self._clock()
        try:
            issued, expires = parse_utc(cert["issued_at"]), parse_utc(cert["expires_at"])
        except (KeyError, ValueError) as exc:
            raise EdgeRejected("bad timestamps") from exc
        if now + self._skew < issued or now - self._skew > expires:
            raise EdgeRejected("certificate is not valid at this time")
        for cid, exp in list(self._used.items()):  # forget expired ids
            if exp < now - self._skew:
                del self._used[cid]
        cid = str(cert.get("cert_id"))
        if cid in self._used:
            raise EdgeRejected("certificate already used")
        self._used[cid] = expires
