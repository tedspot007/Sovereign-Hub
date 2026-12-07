import copy
import itertools
from decimal import Decimal

import pytest

from backend.analyst.conviction import (MODEL_VERSION, SIGNALS, WEIGHTS, ConvictionInputs, SignalError,
                                        score_conviction, verify_scorecard)
from backend.api.service import Config, SovereignService
from backend.executor.sober_executor import VetoException

from .test_sober import (GOOD_SIGNALS, MODEL, NOW, FakeActuator, GOOD_STATE, clock, codes, env, ref_for,  # noqa: F401
                         seed, trade)


def card(**over):
    return score_conviction(ConvictionInputs.from_dict({**GOOD_SIGNALS, "ticker": "SOFI", **over}))


def contrib(r, sid):
    return r.contributions()[sid]


# -- the breakdown ----------------------------------------------------------------
def test_every_signal_has_raw_weight_and_contribution():
    sc = card().to_dict()
    assert [s["id"] for s in sc["signals"]] == [sid for sid, _ in SIGNALS]
    for s in sc["signals"]:
        assert set(s) >= {"raw", "weight", "contribution", "normalized", "capacity", "steps", "direction"}
        assert Decimal(s["weight"]) == WEIGHTS[s["id"]]
        assert Decimal(s["contribution"]) == (Decimal(s["normalized"]) * Decimal(s["weight"]) * 50).quantize(
            Decimal("0.01"))
        assert abs(Decimal(s["contribution"])) <= Decimal(s["capacity"])
        assert s["steps"], "every signal must show the rule that fired"


def test_known_scorecard():
    r = card()
    assert r.score == Decimal("78.40")
    assert r.contributions() == {"insider": Decimal("13.50"), "politician": Decimal("2.00"),
                                 "sentiment": Decimal("3.15"), "volume": Decimal("3.75"), "macro": Decimal("6.00")}


def test_bars_sum_exactly_to_the_score_across_input_grid():
    grid = itertools.product(["-2500000", "-300000", "0", "400000", "5000000"], [(0, 5), (2, 2), (6, 0)],
                             [-6, 0, 3], [10, 44], ["-1", "-0.333", "0.5", "1"], [0, 10, 500],
                             ["0", "30000000", "70000000", "150000000"], ["-4.2", "0", "2.1"],
                             ["risk_on", "neutral", "risk_off"], ["12", "25", "41"])
    n = 0
    for usd, (b, s), pb, lag, sent, ss, vol, pct, reg, vix in grid:
        r = score_conviction(ConvictionInputs.from_dict({
            "ticker": "T", "insider": {"net_buy_usd_90d": usd, "buyers_90d": b, "sellers_90d": s},
            "politician": {"net_buys_45d": pb, "median_disclosure_lag_days": lag},
            "sentiment": {"score": sent, "sample_size": ss},
            "volume": {"volume_today": vol, "avg_volume_20d": "30000000", "price_change_pct": pct},
            "macro": {"regime": reg, "vix": vix}}))
        sc = r.to_dict()
        assert Decimal(sc["score"]) == Decimal(sc["neutral"]) + sum(r.contributions().values())
        assert Decimal(0) <= r.score <= Decimal(100)
        n += 1
    assert n > 30000


def test_negative_signals_are_negative_contributions():
    r = card(macro={"regime": "risk_off", "vix": "34"}, sentiment={"score": "-0.8", "sample_size": 300},
             volume={"volume_today": "100000000", "avg_volume_20d": "30000000", "price_change_pct": "-6.1"})
    by_id = {s["id"]: s for s in r.to_dict()["signals"]}
    assert by_id["macro"]["contribution"] == "-15.00" and by_id["macro"]["direction"] == "negative"
    assert by_id["macro"]["steps"] == ["regime risk_off -> -0.60", "VIX 34 > 30: -0.40"]
    assert by_id["sentiment"]["contribution"] == "-6.00"
    assert by_id["volume"]["contribution"] == "-7.50"


@pytest.mark.parametrize("over,sid,expected", [
    ({"politician": {"net_buys_45d": 4, "median_disclosure_lag_days": 44}}, "politician", "2.00"),  # 0.8 halved
    ({"sentiment": {"score": "0.6", "sample_size": 12}}, "sentiment", "2.25"),                    # 0.6 halved
    ({"sentiment": {"score": "0.9", "sample_size": 0}}, "sentiment", "0.00"),
    ({"volume": {"volume_today": "90000000", "avg_volume_20d": "30000000", "price_change_pct": "0"}}, "volume", "0.00"),
    ({"volume": {"volume_today": "20000000", "avg_volume_20d": "30000000", "price_change_pct": "5"}}, "volume", "0.00"),
    ({"volume": {"volume_today": "90000000", "avg_volume_20d": "30000000", "price_change_pct": "5"}}, "volume", "7.50"),
    ({"macro": {"regime": "neutral", "vix": "25"}}, "macro", "-3.00"),
    ({"insider": {"net_buy_usd_90d": "0", "buyers_90d": 0, "sellers_90d": 0}}, "insider", "0.00"),
])
def test_bands(over, sid, expected):
    assert contrib(card(**over), sid) == Decimal(expected)


# -- hashes -------------------------------------------------------------------------
def test_same_evidence_same_hashes_regardless_of_spelling():
    a = score_conviction(ConvictionInputs.from_dict({**GOOD_SIGNALS, "ticker": "sofi"}))
    b = score_conviction(ConvictionInputs.from_dict({
        **GOOD_SIGNALS, "ticker": "SOFI", "macro": {"regime": "RISK_ON", "vix": "16.20"},
        "insider": {"net_buy_usd_90d": "1.5E+6", "buyers_90d": 3, "sellers_90d": 0}}))
    assert a == b
    assert a.scorecard_hash == b.scorecard_hash and a.inputs_hash == b.inputs_hash


def test_any_change_in_evidence_changes_the_inputs_hash():
    base = card()
    assert card(sentiment={"score": "0.43", "sample_size": 180}).inputs_hash != base.inputs_hash
    assert card(ticker="PLTR").inputs_hash != base.inputs_hash


def test_returned_scorecard_verifies_and_tampering_is_detected():
    sc = card().to_dict()
    assert verify_scorecard(sc)
    for mutate in (
        lambda c: c["signals"][0].__setitem__("contribution", "14.50"),
        lambda c: c["signals"][2]["raw"].__setitem__("score", "0.9"),
        lambda c: c["signals"][4].__setitem__("weight", "0.40"),
        lambda c: c["signals"][1]["steps"].append("extra"),
        lambda c: c.__setitem__("score", "88.40"),
    ):
        bad = copy.deepcopy(sc)
        mutate(bad)
        assert not verify_scorecard(bad)


def test_missing_signal_blocks_are_rejected():
    for drop in ("sentiment", "volume"):
        sig = {k: v for k, v in GOOD_SIGNALS.items() if k != drop}
        with pytest.raises(SignalError):
            ConvictionInputs.from_dict({**sig, "ticker": "X"})
    with pytest.raises(SignalError):
        card(sentiment={"score": "1.5", "sample_size": 10})
    with pytest.raises(SignalError):
        card(volume={"volume_today": "1", "avg_volume_20d": "0", "price_change_pct": "1"})


# -- executor drift check (evidence gate) ----------------------------------------------
def test_executor_accepts_matching_reference(env):
    svc, act, _ = env
    r = trade(svc)
    assert r.evidence["scorecard_hash"] == ref_for(GOOD_SIGNALS)["scorecard_hash"]
    assert len(act.executed) == 1


def test_signals_changed_after_review_is_drift(env):
    svc, act, _ = env
    seen = ref_for(GOOD_SIGNALS)                       # operator reviewed this scorecard
    sent = {**GOOD_SIGNALS, "sentiment": {"score": "0.95", "sample_size": 180}}  # ...then the inputs changed
    with pytest.raises(VetoException) as e:
        trade(svc, sent, ref=seen)
    assert "EVIDENCE_DRIFT" in codes(e)
    assert {v.rule for v in e.value.violations if v.code == "EVIDENCE_DRIFT"} == {"inputs_hash", "scorecard_hash"}
    # drifted evidence never feeds logic.evidence_score: the floor rule reports it as missing
    assert ("MISSING_DATA", "MND-1003") in {(v.code, v.mandate_id) for v in e.value.violations}
    assert act.executed == []


def test_forged_or_stale_reference_is_drift(env):
    svc, _, _ = env
    good = ref_for(GOOD_SIGNALS)
    for ref in ({**good, "scorecard_hash": "0" * 64},
                {**good, "model_version": "conviction-v1.0.0"},
                {**good, "inputs_hash": good["inputs_hash"][:-1] + "0"}):
        with pytest.raises(VetoException) as e:
            trade(svc, ref=ref)
        assert "EVIDENCE_DRIFT" in codes(e)


def test_reference_for_another_subject_is_drift(env):
    svc, _, _ = env
    with pytest.raises(VetoException) as e:
        trade(svc, ref=ref_for(GOOD_SIGNALS, "PLTR"))
    assert "EVIDENCE_DRIFT" in codes(e)


def test_no_reference_is_a_veto_by_default(env):
    svc, _, _ = env
    with pytest.raises(VetoException) as e:
        trade(svc, ref=None)
    assert "EVIDENCE_UNREFERENCED" in codes(e)


def test_unknown_model_or_bad_inputs(env):
    svc, _, _ = env
    from .test_sober import action, state
    a = action(scope="SOFI", verb="trade.buy")
    s = state(scope="SOFI", domain={"price": "14", "market_cap": "15000000000"})
    for ev in ({"model": "vibes-v1", "inputs": {}}, {"model": MODEL, "inputs": {"macro": {}}}, "nope"):
        with pytest.raises(VetoException) as e:
            svc.executor.execute(a, s, ev, None)
        assert "EVIDENCE_INVALID" in codes(e)


def test_reference_can_be_made_optional_for_harnesses(tmp_path):
    svc = SovereignService(Config(data_dir=tmp_path, require_evidence_ref=False), actuator=FakeActuator(), clock=clock)
    seed(svc, "finance")
    svc.halt.set(False, "", "X")
    assert trade(svc, ref=None).execution_id == "EXE-1"


def test_drift_veto_is_on_the_audit_chain(env):
    svc, _, _ = env
    with pytest.raises(VetoException):
        trade(svc, ref={**ref_for(GOOD_SIGNALS), "scorecard_hash": "f" * 64})
    entry = [x for x in svc.audit.entries() if x.kind == "executor.veto"][-1]
    assert entry.payload["evidence_ref"]["scorecard_hash"] == "f" * 64
    assert entry.payload["evidence"]["scorecard_hash"] == ref_for(GOOD_SIGNALS)["scorecard_hash"]


# -- API round trip ---------------------------------------------------------------------
def test_evidence_endpoint_shape(env):
    svc, _, t = env
    status, out = svc.evidence(t[1], {"model": MODEL, "subject": "SOFI", "inputs": GOOD_SIGNALS})
    assert status == 200
    assert out["scorecard"]["score"] == "78.40" and out["scorecard"]["model_version"] == MODEL_VERSION
    assert out["floors"] == [{"mandate_id": "MND-1003", "verbs": ["trade.buy"],
                              "rule": "logic.evidence_score >= 60", "op": ">=", "value": "60", "passes": True}]
    assert out["executor_ref"]["scorecard_hash"] == out["scorecard"]["scorecard_hash"]
    assert verify_scorecard(out["scorecard"])
    assert svc.evidence(t[1], {"model": MODEL, "subject": "SOFI", "inputs": {}})[0] == 422
    assert svc.evidence(t[1], {"model": "nope", "subject": "SOFI", "inputs": GOOD_SIGNALS})[0] == 422
    assert svc.evidence(None, {"model": MODEL, "subject": "SOFI", "inputs": GOOD_SIGNALS})[0] == 401
    # the finance shortcut returns the same scorecard
    assert svc.conviction(t[1], {**GOOD_SIGNALS, "ticker": "SOFI"})[1]["scorecard"] == out["scorecard"]


def test_hud_flow_review_then_execute(env):
    svc, act, t = env
    _, card = svc.evidence(t[1], {"model": MODEL, "subject": "SOFI", "inputs": GOOD_SIGNALS})
    body = {"action": {"action_id": "ACT-7", "scope": "SOFI", "verb": "trade.buy",
                       "params": {"quantity": 10, "limit_price": "14.20"}},
            "state": {"scope": "SOFI", "as_of": NOW.isoformat(),
                      "state": {**GOOD_STATE, "domain": {"price": "14.18", "market_cap": "15000000000"}}},
            "evidence": {"model": MODEL, "inputs": GOOD_SIGNALS}, "evidence_ref": card["executor_ref"]}
    status, receipt = svc.execute(t[3], body)
    assert status == 200 and receipt["evidence"]["scorecard_hash"] == card["executor_ref"]["scorecard_hash"]
    status, veto = svc.execute(t[3], {**body, "action": {**body["action"], "action_id": "ACT-8"},
                                      "evidence": {"model": MODEL, "inputs": {**GOOD_SIGNALS,
                                                   "macro": {"regime": "neutral", "vix": "16.2"}}}})
    assert status == 409 and "EVIDENCE_DRIFT" in {v["code"] for v in veto["violations"]}
