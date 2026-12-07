"""Ed25519 signatures for quorum approvals, project events and approval certificates.

Keys travel as raw 32-byte values in unpadded URL-safe base64. Every signed
message carries a domain prefix (PURPOSE), so a signature made for one
purpose can never be replayed as another.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PROPOSAL = b"SOVEREIGN-PROPOSAL-V1:"
EVENT = b"SOVEREIGN-MESH-EVENT-V1:"
CERTIFICATE = b"SOVEREIGN-APPROVAL-CERT-V1:"
FACT = b"SOVEREIGN-VERIFIED-FACT-V1:"
REGISTER = b"SOVEREIGN-REGISTER-V1:"
LOGIN = b"SOVEREIGN-LOGIN-V1:"
IDENTITY = b"SOVEREIGN-IDENTITY-LEDGER-V1:"


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def b64d(s: str) -> bytes:
    if not isinstance(s, str) or len(s) > 200:
        raise ValueError("not base64")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def generate() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_b64(key: Ed25519PrivateKey) -> str:
    return b64e(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def key_id(public_key_b64: str) -> str:
    """Short, stable fingerprint of a public key."""
    return hashlib.sha256(b64d(public_key_b64)).hexdigest()[:16]


def valid_public_key(public_key_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(b64d(public_key_b64))
        return True
    except Exception:  # noqa: BLE001
        return False


def sign(key: Ed25519PrivateKey, purpose: bytes, digest_hex: str) -> str:
    return b64e(key.sign(purpose + digest_hex.encode("ascii")))


def verify(public_key_b64: str, purpose: bytes, digest_hex: str, signature_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64d(public_key_b64))
        pub.verify(b64d(signature_b64), purpose + str(digest_hex).encode("ascii"))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def save_private(key: Ed25519PrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)


def load_private(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 private key")
    return key
