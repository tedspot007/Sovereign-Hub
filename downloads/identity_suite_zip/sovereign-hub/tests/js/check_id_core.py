"""Check WebCrypto-made identities against the backend."""
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from backend.common import signing
from backend.identity.manager import registration_digest
from backend.identity.model import sovereign_id
from backend.identity.sessions import login_digest

rows = json.load(open(sys.argv[1]))
for r in rows:
    assert r["sovereign_id"] == sovereign_id(r["public_key"]), r["sovereign_id"]
    assert r["key_id"] == signing.key_id(r["public_key"])
    assert r["reg_digest"] == registration_digest(r["token"], r["public_key"], r["name"])
    assert signing.verify(r["public_key"], signing.REGISTER, r["reg_digest"], r["reg_sig"])
    assert r["login_digest"] == login_digest(r["sovereign_id"], "n" * 48, "abcdef0123456789")
    assert signing.verify(r["public_key"], signing.LOGIN, r["login_digest"], r["login_sig"])
    key = serialization.load_pem_private_key(r["pem"].encode(), password=None)  # the downloaded file works in Python too
    assert signing.public_b64(key) == r["public_key"]
print(f"identity core: {len(rows)} browser-generated identities verified by the backend "
      "(Sovereign ID, registration and login signatures, PEM round trip)")
