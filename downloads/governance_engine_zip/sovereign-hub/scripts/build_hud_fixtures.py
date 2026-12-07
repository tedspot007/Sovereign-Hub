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


def build() -> tuple[dict, dict]:
    with tempfile.TemporaryDirectory() as d:
        svc = SovereignService(Config(data_dir=Path(d)), clock=lambda: NOW)
        for name in ("universal", "software", "game", "finance"):
            for m in mandate_profiles()[name]:
                svc.vault.commit(m, "OPR-0001")
        svc.halt.set(False, "armed", "OPR-0001")
        tok = OperatorRegistry(svc.operators.path).add("OPR-FIXTURE", 1)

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

        hud = {"schema": svc.schema(tok)[1], "vault": svc.vault_state(tok)[1],
               "status": svc.system_status(tok)[1], "preflight": pre}
        return ev, hud


def _embed(html: str, block_id: str, data: dict) -> str:
    pat = re.compile(r'(<script type="application/json" id="%s">)(.*?)(</script>)' % block_id, re.S)
    if not pat.search(html):
        raise SystemExit(f"{block_id} block not found")
    blob = json.dumps(data, indent=1, ensure_ascii=False)
    return pat.sub(lambda m: m.group(1) + "\n" + blob + "\n" + m.group(3), html)


def main() -> None:
    ev, hud = build()
    html = HTML.read_text(encoding="utf-8")
    html = _embed(_embed(html, "cm-fixtures", ev), "hud-fixtures", hud)
    HTML.write_text(html, encoding="utf-8")
    print(f"wrote {len(ev)} evidence and {len(hud['preflight'])} preflight fixtures into {HTML.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
