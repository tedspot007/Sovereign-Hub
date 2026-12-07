"""Embed a real Cold Vault chain into frontend/product-hub.html.

The landing page still demonstrates the original trading engine, so its blocks
are v1 (pre-mandate/v2) entries, appended through backend/vault/hash_chain.py
with a fixed clock. The v2 engine replays such entries through its legacy
adapter, so this chain is also a valid vault for the current backend.

    python -m scripts.build_landing_vault
"""
from __future__ import annotations

import json
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.vault.cold_vault import ColdVault

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "frontend" / "product-hub.html"

PRICE = {"mandate_id": "MND-0001", "description": "Price band: only trade between $3 and $25",
         "scope": ["*"], "sides": ["BUY"], "rules": [{"field": "price", "op": "between", "value": ["3", "25"]}]}
SIZE = {"mandate_id": "MND-0002", "description": "Size floor: market cap at least $500M",
        "scope": ["*"], "sides": ["BUY"], "rules": [{"field": "market_cap", "op": ">=", "value": "500000000"}]}
LIQUIDITY = {"mandate_id": "MND-0142",
             "description": "Liquidity floor: 20-day average volume at least 1,000,000 shares",
             "scope": ["*"], "sides": ["BUY"],
             "rules": [{"field": "avg_volume_20d", "op": ">=", "value": "1000000"}]}


def build() -> list[dict]:
    t = [datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)]

    def clock():
        t[0] += timedelta(days=3, minutes=17)
        return t[0]

    with tempfile.TemporaryDirectory() as d:
        vault = ColdVault(Path(d) / "vault.jsonl", clock=clock)
        for m, op in ((PRICE, "OPR-0001"), (SIZE, "OPR-0001"), (LIQUIDITY, "OPR-0007")):
            vault.chain.append("mandate.commit", m, op)
        assert vault.verify()
        return [e.to_dict() for e in vault.chain.entries()]


def main() -> None:
    blob = json.dumps(build(), indent=1, ensure_ascii=False)
    html = HTML.read_text(encoding="utf-8")
    pat = re.compile(r'(<script type="application/json" id="vault-data">)(.*?)(</script>)', re.S)
    if not pat.search(html):
        raise SystemExit("vault block not found")
    HTML.write_text(pat.sub(lambda m: m.group(1) + "\n" + blob + "\n" + m.group(3), html), encoding="utf-8")
    print("embedded vault into", HTML.relative_to(ROOT))


if __name__ == "__main__":
    main()
