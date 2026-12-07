"""Multi-Sig Sovereign, Oracle Layer and Sovereign Mesh."""
import json
import sqlite3
from datetime import timedelta

import pytest

from backend.api.auth import OperatorRegistry
from backend.api.service import Config, SovereignService
from backend.common import signing
from backend.common.canonical import sha256_hex, to_utc_iso
from backend.executor.sober_executor import ActionIntent, VetoException
from backend.mesh.certificates import EdgeRejected, EdgeVerifier
from backend.oracle.definitions import OracleError, parse_oracle
from backend.oracle.sources import FetchError, Fetchers, HttpTransport, sqlite_readonly
from backend.vault.cold_vault import ColdVault
from backend.vault.governance import GovernanceError, parse_policy
from backend.vault.hash_chain import ChainIntegrityError
from backend.vault.mandates import mandate_profiles

from .test_sober import NOW, FakeActuator, action, clock, codes, state

SIGNERS = ("OPR-A", "OPR-B", "OPR-C")


class FakeTransport:
    """url -> bytes | Exception. Records every request."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls = []

    def request(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), body))
        r = self.routes.get(url)
        if r is None:
            raise FetchError("no route")
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, bytes) else json.dumps(r).encode()


def build(tmp_path, transport=None, **cfg):
    act = FakeActuator()
    svc = SovereignService(Config(data_dir=tmp_path, **cfg), actuator=act, clock=clock,
                           oracle_transport=transport or FakeTransport())
    for name in ("universal", "software"):
        for m in mandate_profiles()[name]:
            svc.vault.commit(m, "GENESIS")
    keys = {s: signing.generate() for s in SIGNERS}
    svc.vault.establish_policy({"threshold": 2, "signers": [{"operator_id": s, "public_key": signing.public_b64(k)}
                                                            for s, k in keys.items()]}, "GENESIS")
    svc.halt.set(False, "armed for test", "OPR-TEST")
    reg = OperatorRegistry(svc.operators.path)
    tokens = {s: reg.add(s, 4) for s in SIGNERS}
    tokens.update({"L4X": reg.add("OPR-X", 4), "L3": reg.add("OPR-L3", 3), "L1": reg.add("OPR-L1", 1)})
    return svc, act, keys, tokens


@pytest.fixture
def gov(tmp_path):
    return build(tmp_path)


def enact(svc, keys, tokens, kind, payload, signers=("OPR-A", "OPR-B")):
    status, prop = svc.propose(tokens[signers[0]], {"kind": kind, "payload": payload})
    assert status == 201, prop
    pid = prop["proposal_id"]
    out = None
    for s in signers:
        status, out = svc.approve(tokens[s], {"proposal_id": pid, "signature": signing.sign(keys[s], signing.PROPOSAL, pid)})
    assert status == 201 and out["applied"], out
    return out


def deploy(svc, scope="repo:payments-api", **kw):
    a = action(scope=scope, **kw)
    return svc.executor.execute(a, state(scope=scope), None, None)


# == Multi-Sig Sovereign ========================================================================
def test_single_token_can_no_longer_change_the_rules(gov):
    svc, _, keys, t = gov
    m = {"schema": "mandate/v2", "mandate_id": "MND-0500", "rules": [
        {"field": "resource.resource_cost", "op": "<=", "value": "10"}]}
    assert svc.vault_commit(t["OPR-A"], {"mandate": m})[0] == 409
    assert svc.vault_revoke(t["OPR-A"], {"mandate_id": "MND-0001"})[0] == 409
    status, prop = svc.propose(t["OPR-A"], {"kind": "mandate.commit", "payload": m})
    assert status == 201 and prop["threshold"] == 2 and prop["approvals"] == []
    sig_a = signing.sign(keys["OPR-A"], signing.PROPOSAL, prop["proposal_id"])
    status, out = svc.approve(t["OPR-A"], {"proposal_id": prop["proposal_id"], "signature": sig_a})
    assert status == 202 and out["approvals"] == ["OPR-A"] and not out["applied"]
    assert "MND-0500" not in svc.vault.active_mandates()
    sig_b = signing.sign(keys["OPR-B"], signing.PROPOSAL, prop["proposal_id"])
    status, out = svc.approve(t["OPR-B"], {"proposal_id": prop["proposal_id"], "signature": sig_b})
    assert status == 201 and out["applied"]
    assert "MND-0500" in svc.vault.active_mandates()
    with pytest.raises(VetoException):
        deploy(svc)  # resource_cost 12.50 > 10


def test_signatures_must_belong_to_the_approving_signer(gov):
    svc, _, keys, t = gov
    _, prop = svc.propose(t["OPR-A"], {"kind": "mandate.revoke", "payload": {"mandate_id": "MND-2001"}})
    pid = prop["proposal_id"]
    ok = signing.sign(keys["OPR-A"], signing.PROPOSAL, pid)
    assert svc.approve(t["L4X"], {"proposal_id": pid, "signature": ok})[0] == 403          # not in policy
    assert svc.approve(t["OPR-B"], {"proposal_id": pid, "signature": ok})[0] == 422        # A's signature, B's token
    other = signing.sign(keys["OPR-B"], signing.PROPOSAL, "0" * 64)
    assert svc.approve(t["OPR-B"], {"proposal_id": pid, "signature": other})[0] == 422     # wrong proposal
    assert svc.approve(t["L3"], {"proposal_id": pid, "signature": ok})[0] == 403           # not L4
    assert svc.approve(t["OPR-A"], {"proposal_id": pid, "signature": ok})[0] == 202
    assert svc.approve(t["OPR-A"], {"proposal_id": pid, "signature": ok})[0] == 202        # same signer twice: still 1
    assert "MND-2001" in svc.vault.active_mandates()


def test_proposals_are_bound_to_the_vault_head(gov):
    svc, _, keys, t = gov
    _, p1 = svc.propose(t["OPR-A"], {"kind": "mandate.revoke", "payload": {"mandate_id": "MND-2001"}})
    enact(svc, keys, t, "mandate.revoke", {"mandate_id": "MND-2002"})  # vault moves on
    sig = signing.sign(keys["OPR-A"], signing.PROPOSAL, p1["proposal_id"])
    status, out = svc.approve(t["OPR-A"], {"proposal_id": p1["proposal_id"], "signature": sig})
    assert status == 409 and "propose again" in out["error"]


def test_expired_proposals_are_refused(tmp_path):
    now = [NOW]
    svc, _, keys, t = build(tmp_path)
    svc._clock = lambda: now[0]
    _, p = svc.propose(t["OPR-A"], {"kind": "mandate.revoke", "payload": {"mandate_id": "MND-2001"}, "ttl_s": 60})
    now[0] = NOW + timedelta(seconds=61)
    sig = signing.sign(keys["OPR-A"], signing.PROPOSAL, p["proposal_id"])
    assert svc.approve(t["OPR-A"], {"proposal_id": p["proposal_id"], "signature": sig})[0] == 410


@pytest.mark.parametrize("policy", [
    {"threshold": 1, "signers": [{"operator_id": "A", "public_key": signing.public_b64(signing.generate())}]},
    {"threshold": 3, "signers": [{"operator_id": f"S{i}", "public_key": signing.public_b64(signing.generate())}
                                 for i in range(2)]},
    {"threshold": 2, "signers": [{"operator_id": "A", "public_key": "not-a-key"},
                                 {"operator_id": "B", "public_key": signing.public_b64(signing.generate())}]},
])
def test_policy_needs_at_least_two_real_keys(policy):
    with pytest.raises(GovernanceError):
        parse_policy(policy)


def _rewrite_chain(path, mutate):
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    mutate(entries)
    prev = "0" * 64
    for e in entries:  # a forger with file access re-hashes everything consistently
        e["prev_hash"] = prev
        e["hash"] = sha256_hex({k: e[k] for k in ("seq", "prev_hash", "kind", "payload", "operator_id", "committed_at")})
        prev = e["hash"]
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n")


def test_rewriting_a_signed_entry_breaks_the_vault_even_with_hashes_recomputed(gov):
    svc, act, keys, t = gov
    enact(svc, keys, t, "mandate.revoke", {"mandate_id": "MND-2002"})

    def lower_floor(entries):
        entries[0]["payload"]["rules"][0]["value"] = "0"  # an early, pre-quorum entry
    _rewrite_chain(svc.vault.chain.path, lower_floor)
    assert not svc.vault.verify()  # the signed entry was bound to the old head
    with pytest.raises(VetoException) as e:
        deploy(svc)
    assert codes(e) == {"VAULT_INTEGRITY"}
    assert act.executed == []


@pytest.mark.parametrize("mutate", [
    lambda es: es[-1]["payload"]["change"]["payload"].__setitem__("mandate_id", "MND-0001"),
    lambda es: es[-1]["payload"].__setitem__("approvals", es[-1]["payload"]["approvals"][:1]),
    lambda es: es[-1]["payload"]["approvals"][0].__setitem__("operator_id", "OPR-C"),
    lambda es: es.append({**es[-1], "seq": len(es), "kind": "mandate.revoke",
                          "payload": {"mandate_id": "MND-0001", "reason": "unsigned"}}),
])
def test_forged_quorum_entries_are_rejected_on_replay(gov, mutate):
    svc, _, keys, t = gov
    enact(svc, keys, t, "mandate.revoke", {"mandate_id": "MND-2002"})
    _rewrite_chain(svc.vault.chain.path, mutate)
    with pytest.raises(ChainIntegrityError):
        svc.vault.state()


def test_genesis_anchor_stops_a_whole_chain_replacement(tmp_path):
    svc, _, _, _ = build(tmp_path / "real")
    anchor = [e for e in svc.vault.chain.entries() if e.kind == "quorum.policy"][0].hash
    attacker = ColdVault(tmp_path / "fake.jsonl")
    mine = [signing.generate(), signing.generate()]
    attacker.establish_policy({"threshold": 2, "signers": [{"operator_id": f"EVIL-{i}", "public_key": signing.public_b64(k)}
                                                           for i, k in enumerate(mine)]}, "X")
    assert attacker.verify()  # without an anchor, a brand-new chain looks valid
    anchored = ColdVault(tmp_path / "fake.jsonl", genesis_anchor=anchor)
    assert not anchored.verify()
    assert ColdVault(svc.vault.chain.path, genesis_anchor=anchor).verify()


def test_rotating_signers_by_quorum(gov):
    svc, _, keys, t = gov
    new_key = signing.generate()
    pol = {"threshold": 2, "signers": [{"operator_id": "OPR-A", "public_key": signing.public_b64(keys["OPR-A"])},
                                       {"operator_id": "OPR-B", "public_key": signing.public_b64(keys["OPR-B"])},
                                       {"operator_id": "OPR-D", "public_key": signing.public_b64(new_key)}]}
    enact(svc, keys, t, "quorum.policy", pol)
    assert set(svc.vault.state().policy.signers) == {"OPR-A", "OPR-B", "OPR-D"}
    _, p = svc.propose(t["OPR-A"], {"kind": "mandate.revoke", "payload": {"mandate_id": "MND-2001"}})
    sig_c = signing.sign(keys["OPR-C"], signing.PROPOSAL, p["proposal_id"])
    assert svc.approve(t["OPR-C"], {"proposal_id": p["proposal_id"], "signature": sig_c})[0] == 403  # removed signer


def test_restart_needs_quorum_but_stopping_does_not(gov):
    svc, _, keys, t = gov
    assert svc.system_halt(t["L1"], {"halted": True, "reason": "drill"})[0] == 200
    status, out = svc.system_halt(t["OPR-A"], {"halted": False})
    assert status == 409 and out["error"] == "quorum required"
    out = enact(svc, keys, t, "system.arm", {"reason": "drill over"})
    assert out["effects"]["system_halt"]["halted"] is False
    assert deploy(svc).execution_id == "EXE-1"


# == Oracle Layer ===============================================================================
CI_A = "https://api.github.com/repos/acme/payments/commits/{param.build}/status"
CI_B = "https://ci.acme.example/api/builds/{param.build}"
ORC_CI = {"oracle_id": "ORC-0001", "description": "CI status of the build", "value_kind": "text", "quorum": 2,
          "sources": [{"source_id": "github", "type": "http_json", "url": CI_A, "json_pointer": "/state"},
                      {"source_id": "ci", "type": "http_json", "url": CI_B, "json_pointer": "/result/status"}]}
CI_RULE = {"schema": "mandate/v2", "mandate_id": "MND-2100", "description": "Deploy only builds CI passed",
           "verbs": ["deploy.*"], "rules": [{"field": "oracle.ORC-0001", "type": "text", "op": "==", "value": "success"}]}


def ci_routes(a="success", b="success", build="4f2a9c1"):
    return {CI_A.replace("{param.build}", build): {"state": a},
            CI_B.replace("{param.build}", build): {"result": {"status": b}}}


@pytest.fixture
def oracle_env(tmp_path):
    tr = FakeTransport(ci_routes())
    svc, act, keys, t = build(tmp_path, tr)
    enact(svc, keys, t, "oracle.register", ORC_CI)
    enact(svc, keys, t, "mandate.commit", CI_RULE)
    return svc, act, tr


def test_the_hub_checks_ci_itself(oracle_env):
    svc, act, tr = oracle_env
    r = deploy(svc)
    assert "MND-2100" in r.mandates_checked and r.execution_id == "EXE-1"
    assert {c[1] for c in tr.calls} == set(ci_routes())
    obs = [x for x in svc.audit.entries() if x.kind == "executor.approve"][-1].payload["oracle_observations"][0]
    assert obs["status"] == "agreed" and obs["value"] == "success"
    assert all(len(s["response_sha256"]) == 64 for s in obs["sources"])


@pytest.mark.parametrize("a,b,code", [
    ("failure", "failure", "MANDATE_BREACH"),
    ("success", "failure", "ORACLE_DISAGREEMENT"),
    ("success", FetchError("timeout"), "ORACLE_UNAVAILABLE"),
])
def test_oracle_outcomes_are_vetoes_unless_sources_agree_on_success(oracle_env, a, b, code):
    svc, act, tr = oracle_env
    tr.routes.update(ci_routes(a, "x"))
    tr.routes[CI_B.replace("{param.build}", "4f2a9c1")] = b if isinstance(b, Exception) else {"result": {"status": b}}
    with pytest.raises(VetoException) as e:
        deploy(svc)
    assert codes(e) == {code}
    assert act.executed == []


def test_contradicted_claims_are_killed(oracle_env):
    svc, act, tr = oracle_env
    tr.routes.update(ci_routes("failure", "failure"))
    a = ActionIntent.from_dict({**action().to_dict(), "claims": [{"oracle": "ORC-0001", "asserted": "success"}]})
    with pytest.raises(VetoException) as e:
        svc.executor.execute(a, state(), None, None)
    v = [x for x in e.value.violations if x.code == "CLAIM_CONTRADICTED"][0]
    assert (v.observed, v.limit) == ("failure", "success")


def test_claims_on_unknown_oracles_are_unverified(oracle_env):
    svc, _, _ = oracle_env
    a = ActionIntent.from_dict({**action().to_dict(), "claims": [{"oracle": "ORC-0999", "asserted": True}]})
    with pytest.raises(VetoException) as e:
        svc.executor.execute(a, state(), None, None)
    assert codes(e) == {"ORACLE_UNKNOWN", "CLAIM_UNVERIFIED"}


def test_oracles_are_not_queried_for_refused_actions(oracle_env):
    svc, _, tr = oracle_env
    svc.halt.set(True, "incident", "X")
    with pytest.raises(VetoException) as e:
        deploy(svc)
    assert codes(e) == {"SYSTEM_HALT"} and tr.calls == []


def test_decimal_consensus_with_tolerance(tmp_path):
    urls = [f"https://p{i}.example/price" for i in range(3)]
    tr = FakeTransport({urls[0]: {"p": "100.0"}, urls[1]: {"p": "100.2"}, urls[2]: {"p": "140"}})
    svc, _, keys, t = build(tmp_path, tr)
    enact(svc, keys, t, "oracle.register", {
        "oracle_id": "ORC-0002", "value_kind": "decimal", "quorum": 2, "tolerance": "0.5",
        "sources": [{"source_id": f"p{i}", "type": "http_json", "url": u, "json_pointer": "/p"} for i, u in enumerate(urls)]})
    defn = svc.vault.state().oracles["ORC-0002"]
    obs = svc.oracles.observe(defn, {"scope": "x", "verb": "y", "params": {}})
    assert (obs.status, obs.value, obs.agreeing) == ("agreed", __import__("decimal").Decimal("100.1"), 2)
    tr.routes[urls[1]] = {"p": "120"}
    assert svc.oracles.observe(defn, {"scope": "x", "verb": "y", "params": {}}).status == "disagreement"


def test_evm_and_sql_sources(tmp_path):
    db = tmp_path / "ledger.db"
    with sqlite3.connect(db) as c:
        c.execute("create table reserves (entity text, usd text)")
        c.execute("insert into reserves values ('repo:payments-api', '1250000.50')")
    rpc = "https://rpc.example/eth"
    tr = FakeTransport({rpc: {"jsonrpc": "2.0", "id": 1, "result": hex(1_250_000_500_000)}})
    fx = Fetchers(tr, {"ledger": sqlite_readonly(str(db))})
    evm = parse_oracle({"oracle_id": "ORC-0003", "value_kind": "decimal", "quorum": 2, "sources": [
        {"source_id": "chain", "type": "evm_rpc", "url": rpc, "method": "eth_getBalance",
         "address": "0x" + "ab" * 20, "block": "finalized", "decimals": 6},
        {"source_id": "books", "type": "sql", "connection": "ledger",
         "query": "SELECT usd FROM reserves WHERE entity = :scope"}]})
    from backend.oracle.engine import OracleEngine
    obs = OracleEngine(fx).observe(evm, {"scope": "repo:payments-api", "verb": "v", "params": {}})
    assert obs.status == "agreed" and obs.value == __import__("decimal").Decimal("1250000.50")
    body = json.loads(tr.calls[0][3])
    assert body["params"] == ["0x" + "ab" * 20, "finalized"]


def test_url_placeholders_are_encoded(tmp_path):
    tr = FakeTransport()
    fx = Fetchers(tr)
    src = parse_oracle(ORC_CI).sources[0]
    with pytest.raises(FetchError):
        fx.fetch(src, {"scope": "s", "verb": "v", "params": {"build": "../../admin?x=1"}})
    assert tr.calls[0][1].endswith("/commits/..%2F..%2Fadmin%3Fx%3D1/status")


@pytest.mark.parametrize("bad", [
    {**ORC_CI, "sources": [{**ORC_CI["sources"][0], "url": "http://api.github.com/x"}]},
    {**ORC_CI, "sources": [{**ORC_CI["sources"][0], "url": "https://{param.host}/x"}]},
    {**ORC_CI, "sources": [{**ORC_CI["sources"][0], "url": "https://user:pw@api.github.com/x"}]},
    {**ORC_CI, "sources": [{**ORC_CI["sources"][0], "headers": {"Authorization": "Bearer abc"}, "secret_env": {"X": "bad value"}}]},
    {**ORC_CI, "quorum": 3},
    {**ORC_CI, "oracle_id": "ORACLE-1"},
    {**ORC_CI, "sources": [{"source_id": "db", "type": "sql", "connection": "x", "query": "SELECT 1; DROP TABLE t"}]},
    {**ORC_CI, "sources": [{"source_id": "db", "type": "sql", "connection": "x", "query": "DELETE FROM t"}]},
    {**ORC_CI, "sources": [{"source_id": "db", "type": "sql", "connection": "x", "query": "SELECT * FROM t WHERE a = :evil"}]},
    {"oracle_id": "ORC-0009", "value_kind": "decimal", "quorum": 1, "sources": [
        {"source_id": "c", "type": "evm_rpc", "url": "https://rpc.example", "method": "eth_getBalance",
         "address": "0x" + "ab" * 20, "block": "latest"}]},
])
def test_unsafe_oracle_definitions_never_enter_the_vault(bad):
    with pytest.raises(OracleError):
        parse_oracle(bad)


def test_transport_guards():
    tr = HttpTransport({"api.example.com", "internal.example.com"},
                       resolver=lambda h: ["10.0.0.7"] if h.startswith("internal") else ["93.184.216.34"])
    for url, why in [("http://api.example.com/x", "https"), ("https://evil.example.net/x", "allowlist"),
                     ("https://internal.example.com/x", "non-public")]:
        with pytest.raises(FetchError) as e:
            tr.request("GET", url, {}, None)
        assert why in str(e.value)


# == Sovereign Mesh ===============================================================================
@pytest.fixture
def mesh(tmp_path):
    svc, act, keys, t = build(tmp_path)
    pk = {p: signing.generate() for p in ("payments", "checkout")}
    for p, scope in (("payments", "repo:payments-*"), ("checkout", "repo:checkout-*")):
        enact(svc, keys, t, "mesh.project", {"project_id": p, "description": p, "scopes": [scope],
                                              "public_key": signing.public_b64(pk[p])})
    enact(svc, keys, t, "mesh.rule", {"rule_id": "XPR-0001", "description": "Breach in payments halts checkout",
                                      "when": {"projects": ["payments"], "event_types": ["security.breach*"],
                                               "min_severity": "high"},
                                      "then": {"halt_projects": ["checkout"]}})
    return svc, act, keys, t, pk


def report(svc, key, project, event_id="EV-1", type_="security.breach.credentials", severity="critical", at=NOW):
    ev = {"project_id": project, "event_id": event_id, "type": type_, "severity": severity,
          "occurred_at": to_utc_iso(at), "detail": "leaked API key detected"}
    return svc.mesh_event({"event": ev, "signature": signing.sign(key, signing.EVENT, sha256_hex(ev))})


def test_breach_in_one_project_halts_another(mesh):
    svc, act, keys, t, pk = mesh
    deploy(svc, "repo:checkout-web")  # fine before the event
    status, out = report(svc, pk["payments"], "payments")
    assert status == 202 and [h["project_id"] for h in out["halts"]] == ["checkout"]
    with pytest.raises(VetoException) as e:
        deploy(svc, "repo:checkout-web", action_id="ACT-2")
    assert codes(e) == {"PROJECT_HALT"}
    deploy(svc, "repo:payments-api", action_id="ACT-3")  # the rule does not halt payments itself
    halt_id = out["halts"][0]["halt_id"]
    enact(svc, keys, t, "mesh.clear", {"project_id": "checkout", "halt_ids": [halt_id], "reason": "keys rotated"})
    deploy(svc, "repo:checkout-web", action_id="ACT-4")
    kinds = [x.kind for x in svc.audit.entries()]
    assert {"mesh.event", "mesh.halt", "mesh.cleared"} <= set(kinds)


def test_events_must_be_signed_fresh_and_unique(mesh):
    svc, _, _, _, pk = mesh
    assert report(svc, pk["checkout"], "payments")[0] == 401                       # wrong project key
    assert report(svc, pk["payments"], "payments", at=NOW - timedelta(hours=1))[0] == 422
    assert report(svc, pk["payments"], "payments", severity="low")[0] == 202       # accepted, below threshold
    assert svc.project_halts.halts_for("checkout") == []
    assert report(svc, pk["payments"], "payments", event_id="EV-2")[0] == 202
    assert report(svc, pk["payments"], "payments", event_id="EV-2")[0] == 409       # replay
    assert report(svc, signing.generate(), "ghost")[0] == 403


def test_every_action_must_belong_to_exactly_one_project(mesh):
    svc, _, keys, t, _ = mesh
    with pytest.raises(VetoException) as e:
        deploy(svc, "repo:billing-api")
    assert codes(e) == {"MESH_UNREGISTERED"}
    enact(svc, keys, t, "mesh.project", {"project_id": "everything", "scopes": ["repo:*"],
                                          "public_key": signing.public_b64(signing.generate())})
    with pytest.raises(VetoException) as e:
        deploy(svc, "repo:payments-api", action_id="A2")
    assert codes(e) == {"MESH_AMBIGUOUS"}


def test_exit_valve_and_fail_closed_halt_store(tmp_path):
    svc, act, keys, t = build(tmp_path, halt_exempt_verbs=("deploy.rollback",))
    pk = signing.generate()
    enact(svc, keys, t, "mesh.project", {"project_id": "checkout", "scopes": ["repo:checkout-*"],
                                          "public_key": signing.public_b64(pk)})
    svc.project_halts.path.write_text("{corrupt")
    with pytest.raises(VetoException) as e:
        deploy(svc, "repo:checkout-web")
    assert codes(e) == {"PROJECT_HALT"}
    assert deploy(svc, "repo:checkout-web", action_id="A2", verb="deploy.rollback").execution_id == "EXE-1"


def test_project_scoped_tokens(mesh):
    svc, _, _, _, _ = mesh
    tok = OperatorRegistry(svc.operators.path).add("OPR-PAY", 3, ("payments",))
    body = lambda scope: {"action": action(scope=scope).to_dict(),  # noqa: E731
                          "state": {"scope": scope, "as_of": NOW.isoformat(), "state": state(scope=scope).state}}
    assert svc.execute(tok, body("repo:payments-api"))[0] == 200
    assert svc.execute(tok, body("repo:checkout-web"))[0] == 403


def test_rules_cannot_name_unknown_projects(mesh):
    svc, _, _, t, _ = mesh
    status, out = svc.propose(t["OPR-A"], {"kind": "mesh.rule", "payload": {
        "rule_id": "XPR-0002", "when": {"projects": ["ghost"], "event_types": ["*"]}, "then": {"halt_projects": ["*"]}}})
    assert status == 422 and "ghost" in out["detail"]


# -- approval certificates for remote actuators --------------------------------------------
@pytest.fixture
def certs(tmp_path):
    svc, act, keys, t = build(tmp_path, issue_certificates=True)
    enact(svc, keys, t, "mesh.project", {"project_id": "payments", "scopes": ["repo:payments-*"],
                                          "public_key": signing.public_b64(signing.generate())})
    return svc, act


def test_hub_issues_certificates_that_remote_edges_verify_once(certs):
    svc, act = certs
    r = deploy(svc)
    assert act.executed == [] and r.execution_id.startswith("cert:")
    edge = EdgeVerifier(svc.certifier.public_key, "payments", clock=clock)
    edge.verify(r.certificate, action().to_dict())
    with pytest.raises(EdgeRejected, match="already used"):
        edge.verify(r.certificate, action().to_dict())


@pytest.mark.parametrize("attack", ["other_action", "other_project", "expired", "wrong_key", "forged_field"])
def test_edges_reject_bad_certificates(certs, attack):
    svc, _ = certs
    cert = dict(deploy(svc).certificate)
    act_dict, project, now, key = action().to_dict(), "payments", NOW, svc.certifier.public_key
    if attack == "other_action":
        act_dict = action(params={"build": "evil"}).to_dict()
    elif attack == "other_project":
        project = "checkout"
    elif attack == "expired":
        now = NOW + timedelta(minutes=5)
    elif attack == "wrong_key":
        key = signing.public_b64(signing.generate())
    else:
        cert["expires_at"] = to_utc_iso(NOW + timedelta(days=365))
    with pytest.raises(EdgeRejected):
        EdgeVerifier(key, project, clock=lambda: now).verify(cert, act_dict)
