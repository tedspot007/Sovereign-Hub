"""Embed a realistic membership into frontend/registry.html for demo mode.

Everything is produced by the real backend: founders bootstrap, a 2-of-3 quorum
of their keys, invites, a quorum promotion, a pending promotion and a Purge.

    python -m scripts.build_identity_fixtures
"""
from __future__ import annotations

import json
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.api.service import Config, SovereignService
from backend.common import signing
from backend.common.canonical import to_utc_iso
from backend.identity.manager import registration_digest
from backend.identity.model import sovereign_id
from backend.identity.sessions import login_digest
from backend.vault.mandates import mandate_profiles

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "frontend" / "registry.html"
T0 = datetime(2026, 11, 20, 15, 0, tzinfo=timezone.utc)


class P:
    def __init__(self, name):
        self.name, self.key = name, signing.generate()
        self.pub = signing.public_b64(self.key)
        self.id = sovereign_id(self.pub)
        self.session = None


def build() -> dict:
    now = [T0]

    def clock():
        return now[0]

    def tick(minutes=9):
        now[0] += timedelta(minutes=minutes)

    with tempfile.TemporaryDirectory() as d:
        svc = SovereignService(Config(data_dir=Path(d)), clock=clock)
        for m in mandate_profiles()["universal"] + mandate_profiles()["software"]:
            svc.vault.commit(m, "GENESIS")
        svc.halt.set(False, "armed", "GENESIS")

        def join(p, token):
            tick()
            sig = signing.sign(p.key, signing.REGISTER, registration_digest(token, p.pub, p.name))
            st, out = svc.identity_register({"invite_token": token, "display_name": p.name, "public_key": p.pub, "signature": sig})
            assert st == 201, out
            _, ch = svc.identity_challenge({"member_id": p.id})
            _, out = svc.identity_login({"member_id": p.id, "nonce": ch["nonce"],
                                         "signature": signing.sign(p.key, signing.LOGIN, ch["digest"])})
            p.session = out["session_token"]

        founders = [P("Ada Okafor"), P("Bo Lindqvist"), P("Cy Haddad")]
        for p in founders:
            join(p, svc.members.bootstrap_invite(4, "founder", 3600)[0])
        svc.vault.establish_policy({"threshold": 2, "signers": [{"operator_id": p.id, "public_key": p.pub} for p in founders]},
                                   "GENESIS")
        ada, bo, cy = founders

        def approve(p, pid):
            tick(11)
            return svc.approve(p.session, {"proposal_id": pid, "signature": signing.sign(p.key, signing.PROPOSAL, pid)})

        people = {n: P(n) for n in ("Dee Marsh", "Eli Vance", "Fen Ito", "Gus Abara", "Hana Reyes", "Ivo Petrov")}
        for name, lvl in (("Dee Marsh", 2), ("Eli Vance", 2), ("Fen Ito", 1), ("Gus Abara", 1), ("Hana Reyes", 2), ("Ivo Petrov", 1)):
            _, inv = svc.identity_invite(ada.session, {"level": lvl, "note": "seat for " + name.split()[0]})
            join(people[name], inv["invite_token"])
        # quorum promotion Dee -> L3
        _, out = svc.identity_level(ada.session, {"member_id": people["Dee Marsh"].id, "level": 3, "reason": "payments on-call"})
        approve(ada, out["proposal"]["proposal_id"])
        approve(bo, out["proposal"]["proposal_id"])
        # Dee acts; her audit trail
        from backend.executor.sober_executor import ActionIntent  # noqa: F401
        st = {"resource": {"resource_cost": "4.10", "quota_remaining": "120", "execution_time_ms": 30000, "blast_radius": 40},
              "security": {"clearance_level": 3, "auth_status": "mfa_verified", "data_destination": "internal",
                           "data_classification": "internal"},
              "logic": {"verification_score": "96", "contradiction_count": 0, "confidence_delta": "0"}}
        for i, (score, build_id) in enumerate((("96", "4f2a9c1"), ("82", "77b0e3d"))):
            tick(25)
            st["logic"]["verification_score"] = score
            svc.execute(people["Dee Marsh"].session, {
                "action": {"action_id": f"ACT-07{i}", "scope": "repo:payments-api", "verb": "deploy.production",
                           "params": {"build": build_id}},
                "state": {"scope": "repo:payments-api", "as_of": to_utc_iso(now[0]), "state": st}})
        # L2 change, a pending promotion, an open invite, a pending L4 invite, and a Purge
        tick(40)
        svc.identity_level(ada.session, {"member_id": people["Gus Abara"].id, "level": 2, "reason": "joined analysis"})
        tick(20)
        svc.identity_level(bo.session, {"member_id": people["Eli Vance"].id, "level": 3, "reason": "release manager"})
        svc.identity_invite(ada.session, {"level": 1, "note": "auditor, read-only", "ttl_s": 7 * 24 * 3600})
        svc.identity_invite(cy.session, {"level": 4, "note": "fourth signer"})
        tick(60)
        svc.identity_revoke(ada.session, {"member_id": people["Ivo Petrov"].id, "reason": "laptop reported stolen"})

        status, members = svc.identity_members(ada.session)
        assert status == 200, (status, members, svc.members.verify())
        audit = {m["member_id"]: svc.identity_member_audit(ada.session, m["member_id"])[1]
                 for tier in members["ladder"].values() for m in tier}
        return {"viewer": {"operator_id": ada.id, "level": 4, "level_name": "Sovereign", "kind": "member", "projects": ["*"],
                           "display_name": ada.name},
                "members": members, "audit": audit}


def main() -> None:
    blob = json.dumps(build(), indent=1, ensure_ascii=False)
    html = HTML.read_text(encoding="utf-8")
    pat = re.compile(r'(<script type="application/json" id="reg-fixtures">)(.*?)(</script>)', re.S)
    if not pat.search(html):
        raise SystemExit("fixture block not found")
    HTML.write_text(pat.sub(lambda m: m.group(1) + "\n" + blob + "\n" + m.group(3), html), encoding="utf-8")
    print("embedded registry fixtures into", HTML.relative_to(ROOT))


if __name__ == "__main__":
    main()
