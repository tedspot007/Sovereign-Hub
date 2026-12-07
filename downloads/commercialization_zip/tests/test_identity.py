"""Sovereign Identity Suite: invitation, registration, key sign-in, levels, the Purge."""
import json

import pytest

from backend.api.service import Config, SovereignService
from backend.common import signing
from backend.common.canonical import sha256_hex
from backend.executor.sober_executor import VetoException
from backend.identity.manager import registration_digest
from backend.identity.model import sovereign_id
from backend.identity.sessions import login_digest
from backend.vault.mandates import mandate_profiles

from .test_ecosystem import _rewrite_chain
from .test_sober import NOW, GOOD_STATE, FakeActuator, action, clock, codes, state


class Person:
    """A member's browser: generates a key locally, signs, never sends the private key."""

    def __init__(self, name):
        self.name = name
        self.key = signing.generate()
        self.pub = signing.public_b64(self.key)
        self.id = sovereign_id(self.pub)
        self.session = None

    def register(self, svc, token):
        sig = signing.sign(self.key, signing.REGISTER, registration_digest(token, self.pub, self.name))
        return svc.identity_register({"invite_token": token, "display_name": self.name, "public_key": self.pub,
                                      "signature": sig})

    def login(self, svc, key=None):
        _, ch = svc.identity_challenge({"member_id": self.id})
        sig = signing.sign(key or self.key, signing.LOGIN, login_digest(self.id, ch["nonce"], svc.hub_key_id))
        status, out = svc.identity_login({"member_id": self.id, "nonce": ch["nonce"], "signature": sig})
        if status == 200:
            self.session = out["session_token"]
        return status, out

    def approve(self, svc, proposal_id):
        return svc.approve(self.session, {"proposal_id": proposal_id,
                                          "signature": signing.sign(self.key, signing.PROPOSAL, proposal_id)})


def make(tmp_path, **cfg):
    act = FakeActuator()
    svc = SovereignService(Config(data_dir=tmp_path, **cfg), actuator=act, clock=clock)
    for m in mandate_profiles()["universal"] + mandate_profiles()["software"]:
        svc.vault.commit(m, "GENESIS")
    svc.halt.set(False, "armed", "T")
    return svc, act


@pytest.fixture
def founded(tmp_path):
    """Three founding L4 members (bootstrap invites), then a 2-of-3 quorum made of their keys."""
    svc, act = make(tmp_path)
    founders = [Person(n) for n in ("Ada Okafor", "Bo Lindqvist", "Cy Haddad")]
    for p in founders:
        tok, _ = svc.members.bootstrap_invite(4, "founder", 3600)
        assert p.register(svc, tok)[0] == 201
        assert p.login(svc)[0] == 200
    svc.vault.establish_policy({"threshold": 2, "signers": [{"operator_id": p.id, "public_key": p.pub}
                                                            for p in founders]}, "GENESIS")
    return svc, act, founders


def invite(svc, by, level, **kw):
    status, out = svc.identity_invite(by.session, {"level": level, **kw})
    assert status == 201, out
    return out


# -- Registration ------------------------------------------------------------------------
def test_identity_is_derived_from_the_key(founded):
    svc, _, (ada, _, _) = founded
    m = svc.members.state().members[ada.id]
    assert m.member_id == ada.id and m.level == 4 and m.public_key == ada.pub
    assert ada.id.startswith("SOV-") and len(ada.id) == 18
    entry = [e for e in svc.members.chain.entries() if e.kind == "identity.register"][0]
    assert "PRIVATE" not in json.dumps(entry.payload)  # only the public key and a signature are stored


def test_registration_requires_proof_of_key_possession(founded):
    svc, _, (ada, _, _) = founded
    tok = invite(svc, ada, 2)["invite_token"]
    eve, mallory = Person("Eve"), Person("Mallory")
    forged = signing.sign(mallory.key, signing.REGISTER, registration_digest(tok, eve.pub, "Eve"))
    status, out = svc.identity_register({"invite_token": tok, "display_name": "Eve", "public_key": eve.pub,
                                         "signature": forged})
    assert status == 422 and "possession" in out["error"]
    assert eve.register(svc, tok)[0] == 201
    assert Person("Late").register(svc, tok)[0] == 422            # invites are single use
    assert Person("X").register(svc, "sov_inv_guess")[0] == 422


def test_inspect_shows_the_level_before_keys_are_made(founded):
    svc, _, (ada, _, _) = founded
    tok = invite(svc, ada, 2, note="analyst seat", projects=["*"])["invite_token"]
    status, out = svc.identity_inspect({"invite_token": tok})
    assert status == 200 and (out["level"], out["level_name"], out["note"]) == (2, "Advise", "analyst seat")
    assert svc.identity_inspect({"invite_token": "nope"})[0] == 404


# -- Sign-in ---------------------------------------------------------------------------------
def test_key_sign_in_and_single_use_challenges(founded):
    svc, _, (ada, bo, _) = founded
    assert svc.identity_whoami(ada.session)[1] == {"operator_id": ada.id, "level": 4, "level_name": "Sovereign",
                                                  "kind": "member", "projects": ["*"]}
    assert ada.login(svc, key=bo.key)[0] == 401                     # wrong key
    _, ch = svc.identity_challenge({"member_id": ada.id})
    sig = signing.sign(ada.key, signing.LOGIN, ch["digest"])
    assert svc.identity_login({"member_id": ada.id, "nonce": ch["nonce"], "signature": sig})[0] == 200
    assert svc.identity_login({"member_id": ada.id, "nonce": ch["nonce"], "signature": sig})[0] == 401  # replay
    other_hub = signing.sign(ada.key, signing.LOGIN, login_digest(ada.id, "x" * 48, "0" * 16))
    assert svc.identity_login({"member_id": ada.id, "nonce": "x" * 48, "signature": other_hub})[0] == 401


# -- Levels: L1/L2 by one L4, L3/L4 by the quorum ---------------------------------------------
def test_l1_l2_changes_are_immediate(founded):
    svc, _, (ada, _, _) = founded
    dee = Person("Dee")
    dee.register(svc, invite(svc, ada, 2)["invite_token"])
    assert svc.identity_level(ada.session, {"member_id": dee.id, "level": 1, "reason": "rotation"})[0] == 200
    assert svc.members.state().members[dee.id].level == 1


def test_promotion_to_l3_needs_the_quorum(founded):
    svc, _, (ada, bo, cy) = founded
    dee = Person("Dee")
    dee.register(svc, invite(svc, ada, 2)["invite_token"])
    status, out = svc.identity_level(ada.session, {"member_id": dee.id, "level": 3, "reason": "on-call"})
    assert status == 202 and out["status"] == "pending_quorum"
    pid = out["proposal"]["proposal_id"]
    assert svc.members.state().members[dee.id].level == 2
    assert ada.approve(svc, pid)[0] == 202
    assert bo.approve(svc, pid)[0] == 201
    m = svc.members.state().members[dee.id]
    assert m.level == 3 and m.history[-1]["by"] == "quorum"
    assert svc.identity_level(ada.session, {"member_id": ada.id, "level": 2})[0] == 403  # not your own


def test_l3_l4_invites_open_only_after_the_quorum(founded):
    svc, _, (ada, bo, _) = founded
    out = invite(svc, ada, 4, note="new sovereign")
    assert out["status"] == "pending_quorum"
    assert svc.identity_inspect({"invite_token": out["invite_token"]})[0] == 404
    assert "token_sha256" in out["proposal"]["payload"] and out["invite_token"] not in json.dumps(out["proposal"])
    pid = out["proposal"]["proposal_id"]
    ada.approve(svc, pid)
    assert bo.approve(svc, pid)[0] == 201
    eve = Person("Eve")
    assert eve.register(svc, out["invite_token"])[0] == 201
    assert svc.members.state().members[eve.id].level == 4


def test_founding_invites_close_once_a_quorum_exists(founded):
    svc, _, _ = founded
    from backend.identity.manager import IdentityError
    with pytest.raises(IdentityError):
        svc.members.bootstrap_invite(4, "sneaky", 3600)


# -- The Purge ---------------------------------------------------------------------------------
def test_purge_is_instant_everywhere(founded):
    svc, act, (ada, _, _) = founded
    dee = Person("Dee")
    dee.register(svc, invite(svc, ada, 2)["invite_token"])
    svc.identity_level  # noqa: B018
    dee.login(svc)
    assert svc.identity_whoami(dee.session)[0] == 200
    assert svc.identity_revoke(ada.session, {"member_id": dee.id, "reason": "key on a stolen laptop"})[0] == 200
    assert svc.identity_whoami(dee.session)[0] == 401                 # session dead
    assert dee.login(svc)[0] == 401                                  # cannot sign back in
    with pytest.raises(VetoException) as e:                          # executor checks the list itself
        svc.executor.execute(action(), state(), None, None, actor=dee.id)
    assert codes(e) == {"MEMBER_REVOKED"} and act.executed == []
    assert dee.id in svc.identity_members(ada.session)[1]["revocation_list"]


def test_reinstatement_needs_the_quorum(founded):
    svc, _, (ada, bo, _) = founded
    dee = Person("Dee")
    dee.register(svc, invite(svc, ada, 1)["invite_token"])
    svc.identity_revoke(ada.session, {"member_id": dee.id})
    _, prop = svc.propose(ada.session, {"kind": "identity.reinstate", "payload": {"member_id": dee.id, "reason": "cleared"}})
    ada.approve(svc, prop["proposal_id"])
    assert bo.approve(svc, prop["proposal_id"])[0] == 201
    assert dee.login(svc)[0] == 200


def test_purge_cannot_strand_the_quorum(founded):
    svc, _, (ada, bo, cy) = founded
    assert svc.identity_revoke(ada.session, {"member_id": cy.id})[0] == 200  # 2 of 3 signers remain: enough
    status, out = svc.identity_revoke(ada.session, {"member_id": bo.id})
    assert status == 409 and "signer list" in out["error"]
    assert svc.members.state().members[bo.id].active


def test_purged_signers_cannot_approve(founded):
    svc, _, (ada, bo, cy) = founded
    _, prop = svc.propose(ada.session, {"kind": "mandate.revoke", "payload": {"mandate_id": "MND-2001"}})
    svc.identity_revoke(ada.session, {"member_id": cy.id})
    assert cy.approve(svc, prop["proposal_id"])[0] == 401


# -- Zero trust ---------------------------------------------------------------------------------
def test_legacy_tokens_can_be_switched_off(tmp_path):
    svc, _ = make(tmp_path, legacy_tokens=False)
    from backend.api.auth import OperatorRegistry
    tok = OperatorRegistry(svc.operators.path).add("OPR-OLD", 4)
    assert svc.identity_whoami(tok)[0] == 401


def test_actions_without_a_member_can_be_refused(tmp_path):
    svc, _ = make(tmp_path, require_member_actor=True)
    with pytest.raises(VetoException) as e:
        svc.executor.execute(action(), state(), None, None)
    assert codes(e) == {"ACTOR_UNIDENTIFIED"}


def test_tampered_identity_ledger_fails_closed(founded):
    svc, act, (ada, _, _) = founded
    dee = Person("Dee")
    dee.register(svc, invite(svc, ada, 1)["invite_token"])

    def promote(entries):  # try to make Dee a Sovereign by editing the ledger
        inv = [x for x in entries if x["kind"] == "identity.invite" and x["payload"]["payload"]["level"] == 1][0]
        inv["payload"]["payload"]["level"] = 4
    _rewrite_chain(svc.members.chain.path, promote)
    assert not svc.members.verify()
    assert svc.identity_whoami(ada.session)[0] == 503
    with pytest.raises(VetoException) as e:
        svc.executor.execute(action(), state(), None, None, actor=ada.id)
    assert codes(e) == {"IDENTITY_INTEGRITY"} and act.executed == []


def test_member_actions_carry_the_actor_and_link_to_their_audit(founded):
    svc, _, (ada, _, _) = founded
    body = {"action": action().to_dict(), "state": {"scope": "repo:payments-api", "as_of": NOW.isoformat(),
                                                    "state": GOOD_STATE}}
    assert svc.execute(ada.session, body)[0] == 200
    entry = [e for e in svc.audit.entries() if e.kind == "executor.approve"][-1]
    assert entry.payload["actor"] == ada.id
    status, out = svc.identity_member_audit(ada.session, ada.id)
    kinds = [r["kind"] for r in out["entries"]]
    assert status == 200 and "executor.approve" in kinds and "identity.login" in kinds
    assert any(r["summary"].startswith("deploy.production on repo:payments-api") for r in out["entries"])


def test_registry_view(founded):
    svc, _, (ada, _, _) = founded
    dee = Person("Dee")
    dee.register(svc, invite(svc, ada, 2)["invite_token"])
    dee.login(svc)
    _, mine = svc.identity_members(ada.session)
    assert [m["display_name"] for m in mine["ladder"]["4"]] == ["Ada Okafor", "Bo Lindqvist", "Cy Haddad"]
    assert mine["ladder"]["4"][0]["quorum_signer"] is True and len(mine["invites"]) >= 4
    _, theirs = svc.identity_members(dee.session)
    assert "invites" not in theirs  # only L4 sees invites
    assert svc.identity_invite(dee.session, {"level": 1})[0] == 403
