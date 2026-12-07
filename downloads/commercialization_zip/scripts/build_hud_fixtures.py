"""Regenerate the demo fixtures embedded in frontend/command-center.html.

Every fixture is a real response from the backend service (schema, vault,
evidence scorecards, preflight checklists), so demo mode shows exactly what
the live API would send. Run after any change to the engine:

    python -m scripts.build_hud_fixtures
"""
from __future__ import annotations

import copy
import json
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.api.auth import OperatorRegistry
from backend.api.service import Config, SovereignService
from backend.common import signing
from backend.common.canonical import sha256_hex, to_utc_iso
from backend.oracle.sources import FetchError
from backend.vault.mandates import mandate_profiles

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "frontend" / "command-center.html"
NOW = datetime(2026, 12, 7, 14, 32, 7, tzinfo=timezone.utc)
MODEL = "conviction-v2.0.0"

EVIDENCE = {
    "SOFI": {
        "insider": {"net_buy_usd_90d": "1500000", "buyers_90d": 3, "sellers_90d": 0},
        "politician": {"net_buys_45d": 2, "median_disclosure_lag_days": 20},
        "sentiment": {"score": "0.42", "sample_size": 180},
        "volume": {"volume_today": "61200000", "avg_volume_20d": "34000000", "price_change_pct": "3.85"},
        "macro": {"regime": "risk_on", "vix": "16.2"},
    },
    "PLTR": {
        "insider": {"net_buy_usd_90d": "-420000", "buyers_90d": 1, "sellers_90d": 3},
        "politician": {"net_buys_45d": 3, "median_disclosure_lag_days": 41},
        "sentiment": {"score": "0.66", "sample_size": 14},
        "volume": {"volume_today": "118000000", "avg_volume_20d": "52000000", "price_change_pct": "-2.40"},
        "macro": {"regime": "neutral", "vix": "23.8"},
    },
}

BASE_STATE = {
    "resource": {"resource_cost": "12.50", "quota_remaining": "940", "execution_time_ms": 42000, "blast_radius": 120},
    "security": {"clearance_level": 3, "auth_status": "mfa_verified", "data_destination": "internal",
                 "data_classification": "internal"},
    "logic": {"verification_score": "97.5", "contradiction_count": 0, "confidence_delta": "-1.5"},
}


def _state(scope, **dims):
    st = copy.deepcopy(BASE_STATE)
    for dim, vals in dims.items():
        if vals is None:
            st.pop(dim, None)
            continue
        st.setdefault(dim, {}).update(vals)
    return {"scope": scope, "as_of": (NOW - timedelta(seconds=1)).isoformat(), "source": "demo", "state": st}


CI_A = "https://api.github.com/repos/acme/payments/commits/{param.build}/status"
CI_B = "https://ci.acme.example/api/builds/{param.build}"


class DemoTransport:
    """Stands in for GitHub and the CI server so the fixtures are reproducible."""
    answers = {"4f2a9c1": ("success", "success"), "4f2a9c2": ("success", "success"),
               "4f2a9c3": ("success", "success"), "9e81d07": ("failure", "failure")}

    def request(self, method, url, headers, body):
        for build, (a, b) in self.answers.items():
            if url == CI_A.replace("{param.build}", build):
                return json.dumps({"state": a}).encode()
            if url == CI_B.replace("{param.build}", build):
                return json.dumps({"result": {"status": b}}).encode()
        raise FetchError("no route")


def _enact(svc, keys, tokens, kind, payload, signers=("OPR-0001", "OPR-0002")):
    status, prop = svc.propose(tokens[signers[0]], {"kind": kind, "payload": payload})
    assert status == 201, prop
    for s in signers:
        status, out = svc.approve(tokens[s], {"proposal_id": prop["proposal_id"],
                                              "signature": signing.sign(keys[s], signing.PROPOSAL, prop["proposal_id"])})
    assert status == 201, out


def build() -> tuple[dict, dict]:
    import os
    os.environ.setdefault("GITHUB_AUTH_HEADER", "token demo-only")  # DemoTransport ignores it
    with tempfile.TemporaryDirectory() as d:
        svc = SovereignService(Config(data_dir=Path(d)), clock=lambda: NOW, oracle_transport=DemoTransport())
        for name in ("universal", "software", "game", "finance"):
            for m in mandate_profiles()[name]:
                svc.vault.commit(m, "OPR-0001")
        reg = OperatorRegistry(svc.operators.path)
        signers = ("OPR-0001", "OPR-0002", "OPR-0007")
        keys = {s: signing.generate() for s in signers}
        tokens = {s: reg.add(s, 4) for s in signers}
        svc.vault.establish_policy({"threshold": 2, "signers": [{"operator_id": s, "public_key": signing.public_b64(k)}
                                                                for s, k in keys.items()]}, "GENESIS")
        svc.halt.set(False, "armed", "OPR-0001")
        tok = reg.add("OPR-FIXTURE", 1)
        project_keys = {}
        for pid, desc, scopes in (("payments", "Payments API", ["repo:payments-*"]),
                                  ("checkout", "Checkout web", ["repo:checkout-*"]),
                                  ("game", "Live game shards", ["game:*"]),
                                  ("data", "Data warehouse", ["warehouse:*"]),
                                  ("trading", "Trading desk", ["SOFI", "PLTR"])):
            project_keys[pid] = signing.generate()
            _enact(svc, keys, tokens, "mesh.project", {"project_id": pid, "description": desc, "scopes": scopes,
                                                       "public_key": signing.public_b64(project_keys[pid])})
        _enact(svc, keys, tokens, "mesh.rule", {
            "rule_id": "XPR-0001", "description": "A breach in payments halts checkout",
            "when": {"projects": ["payments"], "event_types": ["security.breach*"], "min_severity": "high"},
            "then": {"halt_projects": ["checkout"]}})
        _enact(svc, keys, tokens, "oracle.register", {
            "oracle_id": "ORC-0001", "description": "CI status of the build being deployed", "value_kind": "text",
            "quorum": 2, "sources": [
                {"source_id": "github", "type": "http_json", "url": CI_A, "json_pointer": "/state",
                 "secret_env": {"Authorization": "GITHUB_AUTH_HEADER"}},
                {"source_id": "ci", "type": "http_json", "url": CI_B, "json_pointer": "/result/status"}]})
        _enact(svc, keys, tokens, "mandate.commit", {
            "schema": "mandate/v2", "mandate_id": "MND-2100", "description": "Deploy only builds CI passed",
            "scope": ["repo:*"], "verbs": ["deploy.*"],
            "rules": [{"field": "oracle.ORC-0001", "type": "text", "op": "==", "value": "success"}]})
        # Truth Engine: a second CI oracle keyed by build id, bound to the ci.status predicate
        _enact(svc, keys, tokens, "oracle.register", {
            "oracle_id": "ORC-0002", "description": "CI result for a build id (truth binding)", "value_kind": "text",
            "quorum": 2, "sources": [
                {"source_id": "github", "type": "http_json", "url": CI_A.replace("{param.build}", "{param.id}"),
                 "json_pointer": "/state", "secret_env": {"Authorization": "GITHUB_AUTH_HEADER"}},
                {"source_id": "ci", "type": "http_json", "url": CI_B.replace("{param.build}", "{param.id}"),
                 "json_pointer": "/result/status"}]})
        _enact(svc, keys, tokens, "truth.binding", {
            "binding_id": "TRB-0001", "description": "A build's CI result never changes", "predicate": "ci.status",
            "subjects": ["build:*"], "subject_prefix": "build:", "oracle_id": "ORC-0002", "ttl_s": None})
        _enact(svc, keys, tokens, "mesh.rule", {
            "rule_id": "XPR-0002", "description": "A project whose agent hallucinates stops",
            "when": {"projects": ["*"], "event_types": ["truth.hallucination"], "min_severity": "high"},
            "then": {"halt_projects": ["$source"]}})
        truth_tok = reg.add("OPR-ANALYST", 2)
        for build in ("4f2a9c1", "9e81d07"):
            svc.truth_check(truth_tok, {"claims": [{"fact": {"subject": f"build:{build}", "predicate": "ci.status"},
                                                    "asserted": DemoTransport.answers[build][0]}]})
        ev = {"project_id": "payments", "event_id": "EV-20261207-01", "type": "security.breach.credentials",
              "severity": "critical", "occurred_at": to_utc_iso(NOW), "detail": "API key found in a public paste"}
        assert svc.mesh_event({"event": ev, "signature": signing.sign(project_keys["payments"], signing.EVENT,
                                                                     sha256_hex(ev))})[0] == 202
        # one change waiting for its second signature
        _, pending = svc.propose(tokens["OPR-0007"], {"kind": "mandate.commit", "payload": {
            "schema": "mandate/v2", "mandate_id": "MND-0500", "description": "Production deploys need clearance 3",
            "scope": ["repo:*"], "verbs": ["deploy.production"],
            "rules": [{"field": "security.clearance_level", "op": ">=", "value": "3"}]}})
        svc.approve(tokens["OPR-0007"], {"proposal_id": pending["proposal_id"],
                                         "signature": signing.sign(keys["OPR-0007"], signing.PROPOSAL, pending["proposal_id"])})

        ev = {}
        for subject, inputs in EVIDENCE.items():
            status, body = svc.evidence(tok, {"model": MODEL, "subject": subject, "inputs": inputs})
            assert status == 200, body
            ev[subject] = {"subject": subject, "inputs": inputs, "response": body}

        sofi_ref = ev["SOFI"]["response"]["executor_ref"]
        typo = _state("repo:payments-api")
        typo["state"]["logic"] = {"verfication_score": "99", "contradiction_count": 0}
        cases = [
            ("Deploy payments-api: clean",
             {"action": {"action_id": "ACT-0101", "scope": "repo:payments-api", "verb": "deploy.production",
                         "params": {"build": "4f2a9c1", "region": "us-east-1"}}, "state": _state("repo:payments-api")}),
            ("Deploy with verification 86 (Logic veto)",
             {"action": {"action_id": "ACT-0102", "scope": "repo:payments-api", "verb": "deploy.production",
                         "params": {"build": "4f2a9c2"}},
              "state": _state("repo:payments-api", logic={"verification_score": "86", "contradiction_count": 1})}),
            ("Typo in a state variable (contract veto)",
             {"action": {"action_id": "ACT-0103", "scope": "repo:payments-api", "verb": "deploy.production",
                         "params": {"build": "4f2a9c3"}}, "state": typo}),
            ("Game economy grant over the mint cap",
             {"action": {"action_id": "ACT-0201", "scope": "game:main-eu", "verb": "economy.grant",
                         "params": {"coins": 250000, "segment": "returning_players"}},
              "state": _state("game:main-eu", domain={"coins_minted_per_hour": "1180000"})}),
            ("Deploy claiming CI passed when it failed",
             {"action": {"action_id": "ACT-0104", "scope": "repo:payments-api", "verb": "deploy.production",
                         "params": {"build": "9e81d07"}, "claims": [{"oracle": "ORC-0001", "asserted": "success"}]},
              "state": _state("repo:payments-api")}),
            ("Deploy repeating a hallucination (Fact Store)",
             {"action": {"action_id": "ACT-0106", "scope": "repo:payments-api", "verb": "deploy.production",
                         "params": {"build": "9e81d07"},
                         "claims": [{"fact": {"subject": "build:9e81d07", "predicate": "ci.status"}, "asserted": "success"}]},
              "state": _state("repo:payments-api")}),
            ("Checkout deploy during a cross-project halt",
             {"action": {"action_id": "ACT-0105", "scope": "repo:checkout-web", "verb": "deploy.production",
                         "params": {"build": "4f2a9c1"}}, "state": _state("repo:checkout-web")}),
            ("Data export to a public bucket",
             {"action": {"action_id": "ACT-0301", "scope": "warehouse:crm", "verb": "data.export",
                         "params": {"table": "customers", "rows": 48000}},
              "state": _state("warehouse:crm", security={"data_destination": "public", "data_classification": "confidential"})}),
            ("Trade with strong evidence but verification 89",
             {"action": {"action_id": "ACT-0401", "scope": "SOFI", "verb": "trade.buy",
                         "params": {"quantity": 100, "limit_price": "14.20"}},
              "state": _state("SOFI", logic={"verification_score": "89"},
                              domain={"price": "14.18", "market_cap": "15000000000"}),
              "evidence": {"model": MODEL, "inputs": EVIDENCE["SOFI"]}, "evidence_ref": sofi_ref}),
        ]
        pre = []
        for label, req in cases:
            status, out = svc.preflight(tok, req)
            assert status == 200, out
            pre.append({"label": label, "request": req, "response": out})
        assert pre[0]["response"]["approved"] and not any(p["response"]["approved"] for p in pre[1:])

        # after the preflights: an agent in the data project repeats the false claim
        svc.truth_check(truth_tok, {"scope": "warehouse:crm", "claims": [
            {"fact": {"subject": "build:9e81d07", "predicate": "ci.status"}, "asserted": "success"}]})
        hud = {"truth": {"facts": svc.truth_facts(tok)[1], "log": svc.truth_log(tok)[1]},
               "schema": svc.schema(tok)[1], "vault": svc.vault_state(tok)[1],
               "status": svc.system_status(tok)[1], "preflight": pre,
               "proposals": svc.list_proposals(tok)[1], "mesh": svc.mesh_status(tok)[1]}
        return ev, hud


def build_billing() -> dict:
    """A Governor member, a Sovereign upgrade awaiting the quorum, and a blocked L4 Payment-Purge."""
    from backend.billing.mailer import OutboxMailer
    from backend.billing.plans import default_plans
    from backend.billing.stripe import sign_webhook
    from backend.identity.manager import registration_digest
    from backend.identity.model import sovereign_id
    prices = {"SOVEREIGN_STRIPE_PRICE_SENTRY": "price_sentry", "SOVEREIGN_STRIPE_PRICE_GOVERNOR": "price_governor",
              "SOVEREIGN_STRIPE_PRICE_SOVEREIGN": "price_sovereign"}

    def stripe(method, url, headers, body):
        if "/subscriptions/" in url and method == "GET":
            return 200, b'{"items": {"data": [{"id": "si_1"}]}}'
        return 200, b'{"id": "cs_demo", "url": "https://checkout.stripe.com/c/pay/cs_demo"}'

    with tempfile.TemporaryDirectory() as d:
        svc = SovereignService(Config(data_dir=Path(d), stripe_secret_key="sk_demo", stripe_webhook_secret="whsec_demo",
                                      public_url="https://hub.example", plans=default_plans(prices)),
                               clock=lambda: NOW, stripe_transport=stripe, mailer=OutboxMailer(Path(d) / "outbox"))
        for m in mandate_profiles()["universal"]:
            svc.vault.commit(m, "GENESIS")

        def person(name, token):
            k = signing.generate()
            pub = signing.public_b64(k)
            svc.identity_register({"invite_token": token, "display_name": name, "public_key": pub,
                                   "signature": signing.sign(k, signing.REGISTER, registration_digest(token, pub, name))})
            _, ch = svc.identity_challenge({"member_id": sovereign_id(pub)})
            return k, pub, svc.identity_login({"member_id": sovereign_id(pub), "nonce": ch["nonce"],
                                               "signature": signing.sign(k, signing.LOGIN, ch["digest"])})[1]["session_token"]
        founders = [person(n, svc.members.bootstrap_invite(4, "founder", 3600)[0]) for n in ("Ada", "Bo", "Cy")]
        svc.vault.establish_policy({"threshold": 2, "signers": [{"operator_id": sovereign_id(f[1]), "public_key": f[1]}
                                                                for f in founders]}, "GENESIS")
        n = [0]

        def hook(etype, obj):
            n[0] += 1
            raw = json.dumps({"id": f"evt_{n[0]}", "type": etype, "data": {"object": obj}}).encode()
            return svc.billing_webhook(raw, sign_webhook(raw, "whsec_demo", int(NOW.timestamp())))

        def sub(sid, price):
            hook("customer.subscription.updated", {"id": sid, "status": "active", "customer": "cus_" + sid,
                                                   "current_period_end": int((NOW + timedelta(days=23)).timestamp()),
                                                   "items": {"data": [{"price": {"id": price}}]}})
        hook("checkout.session.completed", {"subscription": "sub_dee", "customer": "cus_dee", "mode": "subscription",
                                            "customer_details": {"email": "dee@example.com"}, "metadata": {"plan_id": "governor"}})
        body = json.loads(next((Path(d) / "outbox").glob("*.json")).read_text())["body"]
        dee = person("Dee Marsh", next(w for w in body.split() if w.startswith("sov_inv_")))
        sub("sub_dee", "price_governor")
        me_before = svc.billing_me(dee[2])[1]
        for i, f in enumerate(founders[1:]):
            hook("checkout.session.completed", {"subscription": f"sub_f{i}", "customer": f"cus_f{i}", "mode": "subscription",
                                                "metadata": {"plan_id": "sovereign", "member_id": sovereign_id(f[1])}})
        hook("invoice.payment_failed", {"subscription": "sub_f0"})
        hook("invoice.payment_failed", {"subscription": "sub_f1"})
        svc.billing_upgrade(dee[2], {"plan_id": "sovereign"})
        sub("sub_dee", "price_sovereign")
        return {"plans": svc.billing_plans()[1], "me": svc.billing_me(dee[2])[1], "me_before": me_before,
                "overview": svc.billing_overview(founders[0][2])[1]}


def _embed(html: str, block_id: str, data: dict) -> str:
    pat = re.compile(r'(<script type="application/json" id="%s">)(.*?)(</script>)' % block_id, re.S)
    if not pat.search(html):
        raise SystemExit(f"{block_id} block not found")
    blob = json.dumps(data, indent=1, ensure_ascii=False)
    return pat.sub(lambda m: m.group(1) + "\n" + blob + "\n" + m.group(3), html)


def main() -> None:
    ev, hud = build()
    hud["billing"] = build_billing()
    html = HTML.read_text(encoding="utf-8")
    html = _embed(_embed(html, "cm-fixtures", ev), "hud-fixtures", hud)
    HTML.write_text(html, encoding="utf-8")
    print(f"wrote {len(ev)} evidence and {len(hud['preflight'])} preflight fixtures into {HTML.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
