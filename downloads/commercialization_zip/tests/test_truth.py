"""Truth Engine: autonomous verification, Fact Store, hallucination vetoes, majority rule."""
import json
from datetime import timedelta

import pytest

from backend.api.auth import OperatorRegistry
from backend.api.service import Config, SovereignService
from backend.common import signing
from backend.common.canonical import sha256_hex
from backend.executor.sober_executor import ActionIntent, VetoException
from backend.vault.hash_chain import ChainIntegrityError
from backend.vault.mandates import mandate_profiles

from .test_ecosystem import FakeTransport, _rewrite_chain
from .test_sober import NOW, FakeActuator, action, codes, state

SIGNERS = ("S1", "S2", "S3", "S4", "S5")
CI = "https://ci.acme.example/api/builds/{param.id}"
GH = "https://api.github.com/repos/acme/payments/commits/{param.id}/status"
ORACLE = {"oracle_id": "ORC-0010", "description": "CI result of a build", "value_kind": "text", "quorum": 2,
          "sources": [{"source_id": "ci", "type": "http_json", "url": CI, "json_pointer": "/result"},
                      {"source_id": "github", "type": "http_json", "url": GH, "json_pointer": "/state"}]}
BINDING = {"binding_id": "TRB-0001", "description": "CI results are permanent", "predicate": "ci.status",
           "subjects": ["build:*"], "subject_prefix": "build:", "oracle_id": "ORC-0010", "ttl_s": None}


def ci(tr, build, a, b=None):
    tr.routes[CI.replace("{param.id}", build)] = {"result": a}
    tr.routes[GH.replace("{param.id}", build)] = {"state": a if b is None else b}


class Env:
    def __init__(self, tmp_path):
        self.now = NOW
        self.tr = FakeTransport()
        self.act = FakeActuator()
        self.svc = SovereignService(Config(data_dir=tmp_path), actuator=self.act, clock=lambda: self.now,
                                    oracle_transport=self.tr)
        for m in mandate_profiles()["universal"] + mandate_profiles()["software"]:
            self.svc.vault.commit(m, "GENESIS")
        self.keys = {s: signing.generate() for s in SIGNERS}
        # threshold 2 of 5: ordinary rules need 2, truth rules need a majority (3)
        self.svc.vault.establish_policy({"threshold": 2, "signers": [
            {"operator_id": s, "public_key": signing.public_b64(k)} for s, k in self.keys.items()]}, "GENESIS")
        self.svc.halt.set(False, "armed", "T")
        reg = OperatorRegistry(self.svc.operators.path)
        self.tok = {s: reg.add(s, 4) for s in SIGNERS}
        self.tok.update(L1=reg.add("O1", 1), L2=reg.add("O2", 2))

    def enact(self, kind, payload, n=3):
        _, p = self.svc.propose(self.tok["S1"], {"kind": kind, "payload": payload})
        out = None
        for s in SIGNERS[:n]:
            status, out = self.svc.approve(self.tok[s], {"proposal_id": p["proposal_id"],
                                                         "signature": signing.sign(self.keys[s], signing.PROPOSAL,
                                                                                   p["proposal_id"])})
        return status, out

    def run(self, claims, action_id="ACT-1", record=True):
        a = ActionIntent.from_dict({**action(action_id=action_id).to_dict(), "claims": claims})
        if record:
            return self.svc.executor.execute(a, state(), None, None)
        return self.svc.executor.evaluate(a, state(), None, None)


def claim(build, value, predicate="ci.status"):
    return {"fact": {"subject": f"build:{build}", "predicate": predicate}, "asserted": value}


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    assert e.enact("oracle.register", ORACLE)[1]["applied"]
    assert e.enact("truth.binding", BINDING)[1]["applied"]
    return e


# -- Zero-Trust Multi-Sig: truth rules need a majority ---------------------------------------
def test_truth_rules_need_a_majority_not_just_the_threshold(tmp_path):
    e = Env(tmp_path)
    status, out = e.enact("mandate.revoke", {"mandate_id": "MND-2002"}, n=2)
    assert status == 201  # ordinary rule: threshold 2
    status, out = e.enact("oracle.register", ORACLE, n=2)
    assert status == 202 and out["threshold"] == 3 and not out["applied"]
    assert e.svc.vault.state().oracles == {}
    status, out = e.enact("oracle.register", {**ORACLE, "oracle_id": "ORC-0011"}, n=3)
    assert status == 201
    assert e.svc.vault.state().policy.to_payload()["truth_threshold"] == 3


def test_a_truth_entry_with_too_few_signatures_breaks_the_vault(env):
    def drop(entries):
        binding = [x for x in entries if x["kind"] == "truth.binding"][0]
        binding["payload"]["approvals"] = binding["payload"]["approvals"][:2]
    _rewrite_chain(env.svc.vault.chain.path, drop)
    with pytest.raises(ChainIntegrityError, match="requires 3"):
        env.svc.vault.state()


# -- Verification Oracle: unknown facts are checked before the action runs ------------------------
def test_claims_are_verified_autonomously_and_remembered(env):
    ci(env.tr, "4f2a9c1", "success")
    r = env.run([claim("4f2a9c1", "success")])
    assert r.execution_id == "EXE-1"
    assert len(env.tr.calls) == 2
    status, out = env.svc.truth_facts(env.tok["L1"])
    f = out["facts"][0]
    assert (f["subject"], f["predicate"], f["value"], f["origin"]) == ("build:4f2a9c1", "ci.status", "success", "verified")
    proof = env.svc.facts.chain.entries()[0].payload["proof"]
    assert proof["binding_id"] == "TRB-0001" and all(len(s["response_sha256"]) == 64 for s in proof["observation"]["sources"])


def test_contradicting_a_verified_fact_is_a_hallucination(env):
    ci(env.tr, "4f2a9c1", "failure")
    with pytest.raises(VetoException) as e:
        env.run([claim("4f2a9c1", "success")])  # first time: sources contradict the claim
    assert codes(e) == {"CLAIM_CONTRADICTED"}
    calls = len(env.tr.calls)
    ci(env.tr, "4f2a9c1", "success")  # even if a source later flips, the permanent fact stands
    with pytest.raises(VetoException) as e:
        env.run([claim("4f2a9c1", "success")], action_id="ACT-2")
    v = e.value.violations[0]
    assert (v.code, v.observed, v.limit) == ("HALLUCINATION", "failure", "success")
    assert len(env.tr.calls) == calls  # answered from the Fact Store, no new lookup
    assert env.run([claim("4f2a9c1", "failure")], action_id="ACT-3").execution_id == "EXE-1"


def test_false_claims_are_logged_on_the_audit_chain(env):
    ci(env.tr, "9e81d07", "failure")
    for i in range(2):
        with pytest.raises(VetoException):
            env.run([claim("9e81d07", "success")], action_id=f"A{i}")  # direct executor calls: not logged
    body = {"action": {**action(action_id="A9").to_dict(), "claims": [claim("9e81d07", "success")]},
            "state": {"scope": "repo:payments-api", "as_of": NOW.isoformat(), "state": state().state}}
    reg = OperatorRegistry(env.svc.operators.path)
    status, out = env.svc.execute(reg.add("EXEC", 3), body)
    assert status == 409 and out["violations"][0]["code"] == "HALLUCINATION"
    _, log = env.svc.truth_log(env.tok["L1"])
    assert log["total"] == 1 and log["false_claims"][0]["verdict"] == "hallucination"


@pytest.mark.parametrize("setup,detail", [
    (lambda e: None, "sources agree"),                               # sources unreachable
    (lambda e: ci(e.tr, "abc1234", "success", "failure"), "sources agree"),  # sources disagree
])
def test_unprovable_claims_are_vetoed_and_nothing_is_recorded(env, setup, detail):
    setup(env)
    with pytest.raises(VetoException) as e:
        env.run([claim("abc1234", "success")])
    assert codes(e) == {"CLAIM_UNVERIFIED"} and detail in e.value.violations[0].detail
    assert env.svc.facts.chain.entries() == []


def test_claims_with_no_way_to_verify_them_are_refused(env):
    with pytest.raises(VetoException) as e:
        env.run([claim("4f2a9c1", "42", predicate="test.coverage_pct")])
    assert codes(e) == {"CLAIM_UNVERIFIED"} and "no truth binding" in e.value.violations[0].detail


def test_preflight_verifies_but_never_writes_facts(env):
    ci(env.tr, "4f2a9c1", "success")
    ev = env.run([claim("4f2a9c1", "success")], record=False)
    assert ev.approved and ev.verdicts[0]["verdict"] == "consistent"
    assert env.svc.facts.chain.entries() == []


def test_expiring_facts_are_re_verified(env):
    assert env.enact("truth.binding.retire", {"binding_id": "TRB-0001"})[0] == 201
    assert env.enact("truth.binding", {**BINDING, "binding_id": "TRB-0002", "ttl_s": 3600})[0] == 201
    ci(env.tr, "4f2a9c1", "running")
    env.run([claim("4f2a9c1", "running")])
    ci(env.tr, "4f2a9c1", "success")
    with pytest.raises(VetoException) as e:
        env.run([claim("4f2a9c1", "success")], action_id="A2")
    assert codes(e) == {"HALLUCINATION"}  # within the hour, the stored fact still holds
    env.now = NOW + timedelta(hours=2)
    env.svc.halt.set(False, "armed", "T")
    st = {**state().state}
    a = ActionIntent.from_dict({**action(action_id="A3").to_dict(), "claims": [claim("4f2a9c1", "success")]})
    from backend.executor.sober_executor import StateSnapshot
    s = StateSnapshot.from_dict({"scope": "repo:payments-api", "as_of": env.now.isoformat(), "state": st})
    assert env.svc.executor.execute(a, s, None, None).execution_id


def test_quorum_can_assert_and_retract_facts(env):
    fact = {"subject": "build:legacy01", "predicate": "ci.status", "value_kind": "text", "value": "success",
            "reason": "built before CI existed; signed off manually"}
    assert env.enact("fact.assert", fact, n=2)[0] == 202   # needs a majority
    assert env.enact("fact.assert", fact)[0] == 201
    with pytest.raises(VetoException) as e:
        env.run([claim("legacy01", "failure")])
    assert codes(e) == {"HALLUCINATION"} and "asserted" in e.value.violations[0].detail
    assert env.enact("fact.retract", {"subject": "build:legacy01", "predicate": "ci.status", "reason": "wrong"})[0] == 201
    ci(env.tr, "legacy01", "failure")
    assert env.run([claim("legacy01", "failure")], action_id="A2").execution_id


def test_tampered_fact_store_fails_closed(env):
    ci(env.tr, "4f2a9c1", "failure")
    with pytest.raises(VetoException):
        env.run([claim("4f2a9c1", "success")])

    def flip(entries):
        entries[0]["payload"]["fact"]["value"] = "success"
    _rewrite_chain(env.svc.facts.chain.path, flip)
    with pytest.raises(VetoException) as e:
        env.run([claim("4f2a9c1", "success")], action_id="A2")
    assert codes(e) == {"FACTS_INTEGRITY"}
    assert env.svc.truth_facts(env.tok["L1"])[0] == 503


def test_malformed_fact_claims_are_invalid_actions(env):
    with pytest.raises(VetoException) as e:
        env.run([{"fact": {"subject": "build 1", "predicate": "CI Status"}, "asserted": "x"}])
    assert "ACTION_INVALID" in codes(e)


# -- checking answers without an action, and mesh consequences ---------------------------------
def test_truth_check_endpoint(env):
    ci(env.tr, "4f2a9c1", "success")
    assert env.svc.truth_check(env.tok["L1"], {"claims": [claim("4f2a9c1", "success")]})[0] == 403
    status, out = env.svc.truth_check(env.tok["L2"], {"claims": [claim("4f2a9c1", "success")]})
    assert status == 200 and out["verdict"] == "true"
    _, out = env.svc.truth_check(env.tok["L2"], {"claims": [claim("4f2a9c1", "failure"), claim("zzz9999", "x")]})
    assert out["verdict"] == "false" and [c["verdict"] for c in out["claims"]] == ["hallucination", "unverified"]
    assert env.svc.truth_check(env.tok["L2"], {"claims": [{"fact": {}, "asserted": 1}]})[0] == 422


def test_a_hallucinating_agent_halts_its_own_project(env):
    key = signing.generate()
    assert env.enact("mesh.project", {"project_id": "payments", "scopes": ["repo:payments-*"],
                                      "public_key": signing.public_b64(key)}, n=2)[0] == 201
    assert env.enact("mesh.rule", {"rule_id": "XPR-0009", "description": "A project whose agent hallucinates stops",
                                   "when": {"projects": ["*"], "event_types": ["truth.hallucination"],
                                            "min_severity": "high"},
                                   "then": {"halt_projects": ["$source"]}}, n=2)[0] == 201
    ci(env.tr, "4f2a9c1", "failure")
    env.svc.truth_check(env.tok["L2"], {"claims": [claim("4f2a9c1", "failure")]})  # establishes the fact
    status, out = env.svc.truth_check(env.tok["L2"], {"scope": "repo:payments-api",
                                                      "claims": [claim("4f2a9c1", "success")]})
    assert out["verdict"] == "false" and [h["project_id"] for h in out["halts"]] == ["payments"]
    with pytest.raises(VetoException) as e:
        env.run([], action_id="A5")
    assert codes(e) == {"PROJECT_HALT"}


def test_facts_signed_by_another_key_are_rejected(env):
    ci(env.tr, "4f2a9c1", "success")
    env.run([claim("4f2a9c1", "success")])
    p = env.svc.facts.chain.path
    entries = [json.loads(x) for x in p.read_text().splitlines()]
    evil = signing.generate()
    body = {"fact": {**entries[0]["payload"]["fact"], "value": "failure"}, "proof": entries[0]["payload"]["proof"]}
    entries[0]["payload"] = {**body, "hub_key_id": "x", "signature": signing.sign(evil, signing.FACT, sha256_hex(body))}
    _rewrite_chain(p, lambda es: es.__setitem__(0, entries[0]))
    assert not env.svc.facts.verify()
