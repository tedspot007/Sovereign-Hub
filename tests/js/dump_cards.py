"""Dump a spread of real scorecards as JSON for tests/js/verify_core.mjs."""
import itertools
import json

from backend.analyst.conviction import ConvictionInputs, score_conviction

cards = []
for usd, (b, s), pb, lag, sent, ss, vol, pct, reg, vix in itertools.product(
        ["-2500000", "-300000", "0", "1.5E+6"], [(0, 5), (6, 0)], [-6, 3], [10, 44],
        ["-1", "-0.333", "0.475", "0.66"], [0, 12, 500], ["29000000", "52000000", "150000000"],
        ["-4.2", "0", "2.10"], ["risk_on", "risk_off"], ["12", "25", "41"]):
    cards.append(score_conviction(ConvictionInputs.from_dict({
        "ticker": "Tést" if len(cards) % 97 == 0 else "T",
        "insider": {"net_buy_usd_90d": usd, "buyers_90d": b, "sellers_90d": s},
        "politician": {"net_buys_45d": pb, "median_disclosure_lag_days": lag},
        "sentiment": {"score": sent, "sample_size": ss},
        "volume": {"volume_today": vol, "avg_volume_20d": "30000000", "price_change_pct": pct},
        "macro": {"regime": reg, "vix": vix}})).to_dict())
print(json.dumps(cards, ensure_ascii=False))
