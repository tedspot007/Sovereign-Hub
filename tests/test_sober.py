import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from backend.analyst.conviction import ConvictionInputs, score_conviction
from backend.api.auth import OperatorRegistry
from backend.api.service import Config, SovereignService
from backend.executor.sober_executor import ActionIntent, StateSnapshot, VetoException
from backend.schema.state import REGISTRY, parse_state
from backend.vault.hash_chain import ChainIntegrityError
from backend.vault.mandates import MandateError, mandate_profiles, parse_mandate

NOW = datetime(2026, 12, 7, 14, 32, 7, 412000, tzinfo=timezone.utc)
clock = lambda: NOW  # noqa: E731

GOOD_STATE = {
    "resource": {"resource_cost": "12.50", "quota_remaining": "940", "execution_time_ms": 42000, "blast_radius": 120},
    "security": {"clearance_level": 3, "auth_status": "mfa_verified", "data_destination": "internal",
                 "data_classification": "internal"},
    "logic": {"verification_score": "97.5", "contradiction_count": 0, "confidence_delta": "-1.5"},
}

# Finance profile inputs, used where evidence matters.
GOOD_SIGNALS = {
    "insider": {"net_buy_usd_90d": "1500000", "buyers_90d": 3, "sellers_90d": 0},
    "politician": {"net_buys_45d": 2, "median_disclosure_lag_days": 20},
    "sentiment": {"score": "0.42", "sample_size": 180},
    "volume": {"volume_today": "61200000", "avg_volume_20d": "34000000", "price_change_pct": "3.85"},
    "macro": {"regime": "risk_on", "vix": "16.2"},
}
MODEL = "conviction-v2.0.0"


class FakeActuator:
    def __init__(self):
        self.executed = []

    def execute(self, action):
        self.executed.append(action)
        return f"EXE-{len(self.executed)}"


def seed(svc, *profiles):
    p = mandate_profiles()
    for name in ("universal", *profiles):
        for m in p[name]:
            svc.vault.commit(m, "GENESIS")


@pytest.fixture
def env(tmp_path):
    act = FakeActuator()
    svc = SovereignService(Config(data_dir=tmp_path), actuator=act, clock=clock)
    seed(svc, "software", "game", "finance")
    svc.halt.set(False, "armed for test", "OPR-TEST")
    reg = OperatorRegistry(svc.operators.path)
    tokens = {lvl: reg.add(f"OPR-L{lvl}", lvl) for lvl in (1, 3, 4)}
    return svc, act, tokens


def action(**kw):
    base = {"action_id": "ACT-1", "scope": "repo:payments-api", "verb": "deploy.production",
            "params": {"build": "4f2a9c1", "region": "us-east-1"}}
    return ActionIntent.from_dict({**base, **kw})


def state(scope="repo:payments-api", age_s=1, drop=(), **dims):
    st = copy.deepcopy(GOOD_STATE)
    for dim, vals in dims.items():
        st.setdefault(dim, {}).update(vals)
    for path in drop:
        d, n = path.split(".")
        st[d].pop(n, None)
    return StateSnapshot.from_dict({"scope": scope, "as_of": (NOW - timedelta(seconds=age_s)).isoformat(), "state": st})


def ref_for(signals, subject="SOFI"):
    return score_conviction(ConvictionInputs.from_dict({**signals, "ticker": subject})).ref()


def run(svc, a, s, signals=None, ref="auto"):
    """Execute the way the HUD does: with the reference of the evidence the operator reviewed."""
    evidence = None if signals is None else {"model": MODEL, "inputs": signals}
    if ref == "auto":
        try:
            ref = ref_for(signals, a.scope) if signals is not None else None
        except Exception:  # noqa: BLE001
            ref = None
    return svc.executor.execute(a, s, evidence, ref)


def trade(svc, signals=GOOD_SIGNALS, ref="auto", price="14.18", cap="15000000000", **dims):
    a = action(scope="SOFI", verb="trade.buy", params={"quantity": 100, "limit_price": "14.20"})
    s = state(scope="SOFI", domain={"price": price, "market_cap": cap}, **dims)
    return run(svc, a, s, signals, ref)


def codes(exc):
    return {v.code for v in exc.value.violations}


# -- approvals ------------------------------------------------------------------
def test_clean_deploy_is_approved_and_actuated(env):
    svc, act, _ = env
    r = run(svc, action(), state())
    assert r.execution_id == "EXE-1" and len(act.executed) == 1
    assert r.mandates_checked == ["MND-0001", "MND-0002", "MND-0003", "MND-0004", "MND-2001"]


def test_finance_is_just_a_profile(env):
    svc, act, _ = env
    r = trade(svc)
    assert r.mandates_checked == ["MND-0001", "MND-0002", "MND-0003", "MND-0004", "MND-1001", "MND-1002", "MND-1003"]
    assert r.evidence["score"] == "78.40"


# -- Logic is an absolute veto, whatever the evidence says ---------------------------------
@pytest.mark.parametrize("logic,mid", [
    ({"verification_score": "89.99"}, "MND-0001"),
    ({"verification_score": "0"}, "MND-0001"),
    ({"contradiction_count": 1}, "MND-0002"),
])
def test_failed_logic_kills_the_action_regardless_of_evidence(env, logic, mid):
    svc, act, _ = env
    with pytest.raises(VetoException) as e:
        trade(svc, logic=logic)  # evidence score 78.40, comfortably above its own floor of 60
    assert codes(e) == {"MANDATE_BREACH"}
    assert [v.mandate_id for v in e.value.violations] == [mid]
    assert act.executed == []


def test_verification_edge_is_inclusive(env):
    svc, _, _ = env
    run(svc, action(), state(logic={"verification_score": "90"}))
    with pytest.raises(VetoException):
        run(svc, action(action_id="ACT-2"), state(logic={"verification_score": "89.999999"}))


@pytest.mark.parametrize("dims,mid", [
    ({"security": {"auth_status": "expired"}}, "MND-0003"),
    ({"security": {"auth_status": "unverified"}}, "MND-0003"),
    ({"resource": {"quota_remaining": "0"}}, "MND-0004"),
    ({"resource": {"blast_radius": 10001}}, "MND-2001"),
])
def test_security_and_resource_rules_veto(env, dims, mid):
    svc, act, _ = env
    with pytest.raises(VetoException) as e:
        run(svc, action(), state(**dims))
    assert [v.mandate_id for v in e.value.violations] == [mid]
    assert act.executed == []


def test_every_breach_is_reported_not_just_the_first(env):
    svc, _, _ = env
    with pytest.raises(VetoException) as e:
        run(svc, action(), state(logic={"verification_score": "40", "contradiction_count": 3},
                                 security={"auth_status": "revoked"}, resource={"quota_remaining": "-5"}))
    assert sorted(v.mandate_id for v in e.value.violations) == ["MND-0001", "MND-0002", "MND-0003", "MND-0004"]


# -- state contract --------------------------------------------------------------------
@pytest.mark.parametrize("dims", [
    {"logic": {"verification_score": "140"}},           # above max 100
    {"logic": {"contradiction_count": -1}},             # below min 0
    {"security": {"clearance_level": "2.5"}},           # integer field
    {"security": {"clearance_level": 9}},               # above max 5
    {"security": {"auth_status": "admin"}},             # not an allowed value
    {"security": {"data_destination": "pastebin"}},
    {"logic": {"verification_score": float("nan")}},
    {"logic": {"verification_score": True}},
    {"logic": {"evidence_score": "99"}},                # derived: caller may not supply it
    {"resource": {"cpu_secret_sauce": "1"}},            # unknown variable
    {"vibes": {"good": True}},                          # unknown dimension
    {"domain": {"Price": "1"}},                         # bad domain name
    {"domain": {"ratio": 0.5}},                         # floats refused in domain
])
def test_out_of_contract_state_is_a_veto(env, dims):
    svc, act, _ = env
    with pytest.raises(VetoException) as e:
        run(svc, action(), state(**dims))
    assert "STATE_INVALID" in codes(e)
    assert act.executed == []


def test_typo_in_a_variable_name_cannot_slip_through(env):
    svc, _, _ = env
    s = state(drop=["logic.verification_score"], logic={"verfication_score": "99"})
    with pytest.raises(VetoException) as e:
        run(svc, action(), s)
    assert codes(e) == {"STATE_INVALID", "MISSING_DATA"}


def test_missing_state_is_a_veto_not_a_pass(env):
    svc, _, _ = env
    with pytest.raises(VetoException) as e:
        run(svc, action(), state(drop=["security.auth_status"]))
    v = [x for x in e.value.violations if x.code == "MISSING_DATA"][0]
    assert v.mandate_id == "MND-0003"


def test_stale_future_mismatched_and_undated_state(env):
    svc, _, _ = env
    for s, code in [(state(age_s=30), "STATE_STALE"), (state(age_s=-60), "STATE_FUTURE"),
                    (state(scope="repo:other"), "STATE_MISMATCH"),
                    (StateSnapshot.from_dict({"scope": "repo:payments-api", "state": GOOD_STATE}), "STATE_INVALID"),
                    (StateSnapshot.from_dict({"scope": "repo:payments-api", "as_of": "2026-12-07T14:32:00",
                                              "state": GOOD_STATE}), "STATE_INVALID")]:
        with pytest.raises(VetoException) as e:
            run(svc, action(), s)
        assert code in codes(e)


def test_enum_values_are_case_insensitive_but_closed():
    values, errors = parse_state({"security": {"auth_status": "  MFA_Verified "}})
    assert values == {"security.auth_status": "mfa_verified"} and errors == []


# -- actions ----------------------------------------------------------------------------
@pytest.mark.parametrize("kw", [
    {"action_id": ""}, {"scope": ""}, {"scope": "drop table x"}, {"verb": "DROP TABLE"},
    {"verb": "deploy..prod"}, {"verb": "x" * 70}, {"params": "rm -rf /"}, {"params": {"blob": "x" * 20000}},
])
def test_malformed_actions_veto(env, kw):
    svc, _, _ = env
    a = action(**kw)
    with pytest.raises(VetoException) as e:
        run(svc, a, state(scope=a.scope))
    assert "ACTION_INVALID" in codes(e)


def test_ungoverned_actions_are_refused(tmp_path):
    svc = SovereignService(Config(data_dir=tmp_path), actuator=FakeActuator(), clock=clock)
    seed_only = mandate_profiles()["software"]
    for m in seed_only:
        svc.vault.commit(m, "GENESIS")
    svc.halt.set(False, "", "X")
    run(svc, action(), state())  # deploy.* is governed by MND-2001
    with pytest.raises(VetoException) as e:
        run(svc, action(action_id="ACT-2", verb="email.send_all"), state())
    assert codes(e) == {"UNGOVERNED"}


def test_empty_vault_refuses_everything(tmp_path):
    svc = SovereignService(Config(data_dir=tmp_path), actuator=FakeActuator(), clock=clock)
    svc.halt.set(False, "", "X")
    with pytest.raises(VetoException) as e:
        run(svc, action(), state())
    assert codes(e) == {"UNGOVERNED"}


# -- scopes, verbs and domain rules ----------------------------------------------------------
def test_scope_and_verb_patterns(env):
    svc, _, t = env
    svc.vault_commit(t[4], {"mandate": {"schema": "mandate/v2", "mandate_id": "MND-0500",
                                        "description": "Main shard economy needs clearance 4",
                                        "scope": ["game:main*"], "verbs": ["economy.*"],
                                        "rules": [{"field": "security.clearance_level", "op": ">=", "value": "4"}]}})
    eco = dict(verb="economy.grant", params={"coins": 500})
    dom = {"coins_minted_per_hour": "900000"}
    with pytest.raises(VetoException) as e:
        run(svc, action(scope="game:main-eu", **eco), state(scope="game:main-eu", domain=dom))
    assert {v.mandate_id for v in e.value.violations} == {"MND-0500"}
    run(svc, action(action_id="A2", scope="game:side", **eco), state(scope="game:side", domain=dom))


@pytest.mark.parametrize("dom,code", [
    ({"coins_minted_per_hour": "2000000"}, "MANDATE_BREACH"),
    ({"coins_minted_per_hour": "lots"}, "MALFORMED_DATA"),
    ({}, "MISSING_DATA"),
])
def test_domain_decimal_rules(env, dom, code):
    svc, _, _ = env
    with pytest.raises(VetoException) as e:
        run(svc, action(scope="game:main", verb="economy.grant"), state(scope="game:main", domain=dom))
    assert codes(e) == {code}


def test_domain_boolean_rules(env):
    svc, _, _ = env
    a = action(scope="game:main", verb="liveops.push_event")
    run(svc, a, state(scope="game:main", domain={"build_verified": True}))
    for bad, code in [(False, "MANDATE_BREACH"), ("true", "MALFORMED_DATA")]:
        with pytest.raises(VetoException) as e:
            run(svc, action(action_id="A3", scope="game:main", verb="liveops.push_event"),
                state(scope="game:main", domain={"build_verified": bad}))
        assert codes(e) == {code}


def test_finance_mandates_apply_to_buys_only(env):
    svc, _, _ = env
    with pytest.raises(VetoException) as e:
        trade(svc, price="31.40")
    assert {v.mandate_id for v in e.value.violations} == {"MND-1001"}
    sell = action(scope="SOFI", verb="trade.sell", params={"quantity": 100, "limit_price": "31"})
    run(svc, sell, state(scope="SOFI", domain={"price": "31.40"}))  # exits are not gated on price or evidence


def test_evidence_floor_lives_in_the_vault(env):
    svc, _, _ = env
    weak = {**GOOD_SIGNALS, "macro": {"regime": "risk_off", "vix": "34"},
            "insider": {"net_buy_usd_90d": "-2000000", "buyers_90d": 0, "sellers_90d": 4}}
    with pytest.raises(VetoException) as e:
        trade(svc, weak)
    v = e.value.violations[0]
    assert (v.code, v.mandate_id, v.rule) == ("MANDATE_BREACH", "MND-1003", "logic.evidence_score >= 60")
    with pytest.raises(VetoException) as e:
        trade(svc, signals=None)
    assert {(v.code, v.mandate_id) for v in e.value.violations} == {("MISSING_DATA", "MND-1003")}


# -- legacy (pre-v2) vault entries ---------------------------------------------------------
LEGACY = [
    {"mandate_id": "MND-0001", "description": "Price band: only trade between $3 and $25",
     "scope": ["*"], "sides": ["BUY"], "rules": [{"field": "price", "op": "between", "value": ["3", "25"]}]},
    {"mandate_id": "MND-0002", "description": "Size floor: market cap at least $500M",
     "scope": ["*"], "sides": ["BUY"], "rules": [{"field": "market_cap", "op": ">=", "value": "500000000"}]},
]


def test_legacy_vault_still_replays_and_governs(tmp_path):
    svc = SovereignService(Config(data_dir=tmp_path), actuator=FakeActuator(), clock=clock)
    for m in LEGACY:  # written exactly as the v1 engine wrote them
        svc.vault.chain.append("mandate.commit", m, "GENESIS")
    svc.halt.set(False, "", "X")
    active = svc.vault.active_mandates()
    assert all(m.legacy for m in active.values())
    assert active["MND-0001"].to_payload()["verbs"] == ["trade.buy"]
    assert trade(svc, signals=None).mandates_checked == ["MND-0001", "MND-0002"]
    with pytest.raises(VetoException) as e:
        trade(svc, signals=None, price="40")
    assert [v.mandate_id for v in e.value.violations] == ["MND-0001"]


def test_new_commits_must_be_v2(env):
    svc, _, _ = env
    with pytest.raises(MandateError):
        svc.vault.commit({**LEGACY[0], "mandate_id": "MND-0777"}, "OPR-L4")


# -- kill switch and exit valve -----------------------------------------------------------
def test_halt_vetoes_everything_even_a_perfect_action(env):
    svc, act, _ = env
    svc.halt.set(True, "operator drill", "OPR-L1")
    with pytest.raises(VetoException) as e:
        run(svc, action(), state())
    assert codes(e) == {"SYSTEM_HALT"}
    assert act.executed == []


@pytest.mark.parametrize("contents", [None, "", "{not json", '{"halted": "false"}', '{"halted": 0}',
                                      '{"halted": null}', "[]"])
def test_halt_is_fail_closed(env, contents):
    svc, act, _ = env
    if contents is None:
        svc.halt.path.unlink()
    else:
        svc.halt.path.write_text(contents)
    assert svc.halt.is_halted()
    with pytest.raises(VetoException):
        run(svc, action(), state())
    assert act.executed == []


def test_halt_engaged_mid_evaluation_is_caught_by_final_gate(env):
    svc, act, _ = env
    svc.halt.is_halted = lambda: True  # first read armed, final gate halted
    with pytest.raises(VetoException) as e:
        run(svc, action(), state())
    assert codes(e) == {"SYSTEM_HALT"}
    assert act.executed == []


@pytest.fixture
def valve(tmp_path):
    act = FakeActuator()
    svc = SovereignService(Config(data_dir=tmp_path, halt_exempt_verbs=("deploy.rollback", "trade.sell")),
                           actuator=act, clock=clock)
    seed(svc, "software", "finance")
    svc.halt.set(True, "incident", "OPR-L1")
    return svc, act


def test_exit_valve_lets_only_exempt_verbs_through_a_halt(valve):
    svc, act = valve
    r = run(svc, action(verb="deploy.rollback"), state())
    assert r.execution_id == "EXE-1"
    entry = [x for x in svc.audit.entries() if x.kind == "executor.approve"][-1]
    assert entry.payload["halt"] == {"halted": True, "exempt": True, "exempt_verbs": ["deploy.rollback", "trade.sell"],
                                     "project_halted": False}
    with pytest.raises(VetoException) as e:
        run(svc, action(action_id="ACT-2"), state())
    assert codes(e) == {"SYSTEM_HALT"}


def test_exit_valve_does_not_bypass_mandates(valve):
    svc, act = valve
    with pytest.raises(VetoException) as e:
        run(svc, action(verb="deploy.rollback"), state(logic={"verification_score": "50"}))
    assert codes(e) == {"MANDATE_BREACH"}
    assert act.executed == []


# -- vault integrity -----------------------------------------------------------------
def test_tampered_vault_vetoes_and_refuses_commits(env):
    svc, act, _ = env
    lines = svc.vault.chain.path.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["payload"]["rules"][0]["value"] = "0"  # lower the verification floor from 90 to 0
    lines[0] = json.dumps(entry)
    svc.vault.chain.path.write_text("\n".join(lines) + "\n")
    with pytest.raises(VetoException) as e:
        run(svc, action(), state(logic={"verification_score": "10"}))
    assert codes(e) == {"VAULT_INTEGRITY"}
    with pytest.raises(ChainIntegrityError):
        svc.vault.commit(mandate_profiles()["universal"][0] | {"mandate_id": "MND-0099"}, "X")
    assert act.executed == []


def test_deleted_vault_line_detected(env):
    svc, _, _ = env
    lines = svc.vault.chain.path.read_text().splitlines()
    svc.vault.chain.path.write_text("\n".join(lines[1:]) + "\n")
    assert not svc.vault.verify()


def _m(rules, **kw):
    return {"schema": "mandate/v2", "mandate_id": "MND-0100", "rules": rules, **kw}


@pytest.mark.parametrize("bad", [
    {"mandate_id": "MND-0100", "rules": [{"field": "logic.verification_score", "op": ">=", "value": "90"}]},  # no schema
    _m([{"field": "__import__('os')", "op": ">", "value": 1}]),
    _m([{"field": "logic.verification_score", "op": "~=", "value": 1}]),
    _m([{"field": "logic.verification_score", "op": "between", "value": [95, 90]}]),
    _m([{"field": "logic.verification_score", "op": ">", "value": "inf"}]),
    _m([{"field": "security.auth_status", "op": ">=", "value": "verified"}]),        # ordering on an enum
    _m([{"field": "security.auth_status", "op": "in", "value": ["verifed"]}]),       # typo in enum value
    _m([{"field": "security.clearance_level", "op": ">=", "value": "2.5"}]),         # integer field
    _m([{"field": "domain.price", "op": ">=", "value": "3"}]),                       # domain without type
    _m([{"field": "domain.price", "type": "float", "op": ">=", "value": "3"}]),
    _m([{"field": "domain.flag", "type": "boolean", "op": "==", "value": "true"}]),
    _m([{"field": "logic.verification_score", "type": "text", "op": "==", "value": "90"}]),
    _m([]),
    _m([{"field": "logic.verification_score", "op": ">=", "value": "90"}], mandate_id="nope"),
    _m([{"field": "logic.verification_score", "op": ">=", "value": "90"}], scope=["game:*x"]),
    _m([{"field": "logic.verification_score", "op": ">=", "value": "90"}], verbs=["Deploy"]),
    _m([{"field": "logic.verification_score", "op": ">=", "value": "90"}], scope=[]),
])
def test_invalid_mandates_never_reach_the_chain(env, bad):
    svc, _, _ = env
    before = svc.vault.head()
    with pytest.raises(MandateError):
        svc.vault.commit(bad, "OPR-L4")
    assert svc.vault.head() == before


def test_profiles_are_valid_and_round_trip():
    ids = set()
    for name, ms in mandate_profiles().items():
        for raw in ms:
            m = parse_mandate(raw)
            assert parse_mandate(m.to_payload()).to_payload() == m.to_payload()
            assert m.mandate_id not in ids
            ids.add(m.mandate_id)


# -- audit and preflight ---------------------------------------------------------------------
def test_vetoes_and_approvals_are_on_the_audit_chain(env):
    svc, _, _ = env
    run(svc, action(), state())
    with pytest.raises(VetoException) as e:
        run(svc, action(action_id="ACT-2"), state(logic={"verification_score": "1"}))
    kinds = [x.kind for x in svc.audit.entries()]
    assert "executor.approve" in kinds and "executor.actuated" in kinds and "executor.veto" in kinds
    veto = [x for x in svc.audit.entries() if x.kind == "executor.veto"][-1]
    assert veto.payload["decision_hash"] == e.value.decision_hash
    assert veto.payload["action"]["params_hash"] == action().params_hash


def test_preflight_runs_every_gate_and_records_nothing(env):
    svc, act, t = env
    before = len(svc.audit.entries())
    status, out = svc.preflight(t[1], {"action": action().to_dict(),
                                       "state": {"scope": "repo:payments-api", "as_of": NOW.isoformat(),
                                                 "state": {**GOOD_STATE, "logic": {"verification_score": "70",
                                                                                   "contradiction_count": 0}}}})
    assert status == 200 and out["approved"] is False
    assert [g["gate"] for g in out["gates"]] == ["identity", "halt", "vault", "action", "state", "evidence", "truth", "mandates"]
    assert [g["status"] for g in out["gates"]] == ["pass", "pass", "pass", "pass", "pass", "skip", "skip", "fail"]
    assert len(svc.audit.entries()) == before and act.executed == []


# -- API -------------------------------------------------------------------------------------
def test_schema_endpoint_mirrors_the_registry(env):
    svc, _, t = env
    status, out = svc.schema(t[1])
    assert status == 200
    assert {v["path"] for v in out["variables"]} == set(REGISTRY)
    assert {"resource", "security", "logic", "domain"} <= set(out["dimensions"])
    assert out["ops"]["enum"] == ["==", "!=", "in", "not_in"]
    assert svc.schema(None)[0] == 401


def test_validate_normalizes_without_writing(env):
    svc, _, t = env
    before = svc.vault.head()
    draft = _m([{"field": "security.auth_status", "op": "in", "value": ["MFA_VERIFIED", "verified"]}],
               scope=["repo:*"], verbs=["db.*"])
    status, out = svc.vault_validate(t[1], {"mandate": draft})
    assert status == 200 and out["normalized"]["rules"][0]["value"] == ["mfa_verified", "verified"]
    assert svc.vault_validate(t[1], {"mandate": _m([])})[0] == 422
    assert svc.vault.head() == before


def test_commit_requires_l4_and_binds_immediately(env):
    svc, _, t = env
    m = {"mandate": _m([{"field": "resource.resource_cost", "op": "<=", "value": "10"}],
                       mandate_id="MND-0142", description="Cost ceiling $10", verbs=["deploy.*"])}
    assert svc.vault_commit(None, m)[0] == 401
    assert svc.vault_commit(t[3], m)[0] == 403
    status, body = svc.vault_commit(t[4], m)
    assert status == 201 and len(body["vault_hash"]) == 64
    assert svc.vault.head()["hash"] == body["vault_hash"]
    with pytest.raises(VetoException) as e:
        run(svc, action(), state())  # cost 12.50 > 10
    assert {v.mandate_id for v in e.value.violations} == {"MND-0142"}


def test_halt_permissions_asymmetric(env):
    svc, _, t = env
    assert svc.system_halt(t[1], {"halted": True, "reason": "drill"})[0] == 200
    assert svc.system_halt(t[1], {"halted": False})[0] == 403
    assert svc.system_halt(t[4], {"halted": False, "reason": "resume"})[0] == 200
    assert svc.system_halt(t[4], {"halted": "no"})[0] == 422


def test_execute_status_codes(env):
    svc, _, t = env
    body = {"action": action().to_dict(),
            "state": {"scope": "repo:payments-api", "as_of": NOW.isoformat(), "state": GOOD_STATE}}
    assert svc.execute(t[1], body)[0] == 403
    assert svc.execute(t[3], body)[0] == 200
    bad = {**body, "state": {**body["state"], "state": {**GOOD_STATE, "logic": {"verification_score": "5",
                                                                                "contradiction_count": 0}}}}
    status, out = svc.execute(t[3], {**bad, "action": {**body["action"], "action_id": "ACT-9"}})
    assert status == 409 and out["veto"] is True
    assert svc.execute(t[3], {"action": "nonsense", "state": None})[0] == 409  # garbage is a veto, not a crash
