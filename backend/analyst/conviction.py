"""Conviction Scorecard: deterministic aggregation of Insider, Politician and
Macro signals into a 0-100 score.

Pure function of its inputs. No randomness, no clock, no model calls, no
floats: Decimal arithmetic with fixed banding and a pinned MODEL_VERSION.
The inputs_hash lets anyone recompute and confirm a historical score.

The bands and weights below are starting assumptions, not calibrated values.
Changing any of them must bump MODEL_VERSION so old scores stay reproducible.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any, Mapping

from ..common.canonical import sha256_hex, to_decimal

MODEL_VERSION = "conviction-v1.0.0"

WEIGHTS = {"insider": Decimal("0.45"), "politician": Decimal("0.15"), "macro": Decimal("0.40")}
assert sum(WEIGHTS.values()) == Decimal("1"), "weights must sum to 1"

REGIMES = {"risk_on": Decimal(70), "neutral": Decimal(50), "risk_off": Decimal(20)}

# Politician disclosures can lag trades by up to 45 days (STOCK Act). Past this
# lag the signal is pulled halfway back toward neutral.
POLITICIAN_STALE_DAYS = 30

ZERO, HUNDRED, FIFTY = Decimal(0), Decimal(100), Decimal(50)
TWO_DP = Decimal("0.01")


class SignalError(ValueError):
    """Signals are missing or malformed. No score is produced."""


def _clamp(x: Decimal, lo: Decimal = ZERO, hi: Decimal = HUNDRED) -> Decimal:
    return max(lo, min(hi, x))


def _int(raw: Mapping[str, Any], key: str, lo: int = 0, hi: int = 10_000) -> int:
    v = raw.get(key)
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise SignalError(f"{key} must be an integer in [{lo}, {hi}]")
    return v


@dataclass(frozen=True)
class ConvictionInputs:
    ticker: str
    insider_net_buy_usd_90d: Decimal
    insider_buyers_90d: int
    insider_sellers_90d: int
    politician_net_buys_45d: int
    politician_median_lag_days: int
    macro_regime: str
    macro_vix: Decimal

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ConvictionInputs":
        try:
            ins, pol, mac = raw["insider"], raw["politician"], raw["macro"]
            ticker = str(raw["ticker"]).upper()
        except (KeyError, TypeError) as exc:
            raise SignalError("need ticker, insider, politician and macro blocks") from exc
        regime = str(mac.get("regime", "")).lower()
        if regime not in REGIMES:
            raise SignalError(f"macro.regime must be one of {sorted(REGIMES)}")
        try:
            net_usd = to_decimal(ins.get("net_buy_usd_90d"), "insider.net_buy_usd_90d")
            vix = to_decimal(mac.get("vix"), "macro.vix")
        except ValueError as exc:
            raise SignalError(str(exc)) from exc
        if vix < 0:
            raise SignalError("macro.vix must be non-negative")
        return cls(
            ticker=ticker,
            insider_net_buy_usd_90d=net_usd,
            insider_buyers_90d=_int(ins, "buyers_90d"),
            insider_sellers_90d=_int(ins, "sellers_90d"),
            politician_net_buys_45d=_int(pol, "net_buys_45d", -1000, 1000),
            politician_median_lag_days=_int(pol, "median_disclosure_lag_days", 0, 3650),
            macro_regime=regime,
            macro_vix=vix,
        )

    def canonical(self) -> dict[str, Any]:
        return {
            "ticker": self.ticker,
            "insider": {"net_buy_usd_90d": self.insider_net_buy_usd_90d,
                        "buyers_90d": self.insider_buyers_90d, "sellers_90d": self.insider_sellers_90d},
            "politician": {"net_buys_45d": self.politician_net_buys_45d,
                           "median_disclosure_lag_days": self.politician_median_lag_days},
            "macro": {"regime": self.macro_regime, "vix": self.macro_vix},
        }


@dataclass(frozen=True)
class ConvictionResult:
    ticker: str
    score: Decimal
    components: dict[str, Decimal]
    notes: tuple[str, ...]
    model_version: str
    inputs_hash: str
    weights: dict[str, Decimal] = field(default_factory=lambda: dict(WEIGHTS))

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticker": self.ticker,
            "score": format(self.score, "f"),
            "components": {k: format(v, "f") for k, v in self.components.items()},
            "weights": {k: format(v, "f") for k, v in self.weights.items()},
            "notes": list(self.notes),
            "model_version": self.model_version,
            "inputs_hash": self.inputs_hash,
        }


def _insider(i: ConvictionInputs, notes: list[str]) -> Decimal:
    s = FIFTY
    usd = i.insider_net_buy_usd_90d
    if usd >= Decimal(1_000_000):
        s += 30
    elif usd >= Decimal(250_000):
        s += 15
    elif usd <= Decimal(-1_000_000):
        s -= 30
    elif usd <= Decimal(-250_000):
        s -= 15
    breadth = max(-3, min(3, i.insider_buyers_90d - i.insider_sellers_90d))
    s += Decimal(breadth * 5)
    if i.insider_buyers_90d == 0 and i.insider_sellers_90d == 0:
        notes.append("insider: no Form 4 activity in 90d, neutral")
    return _clamp(s)


def _politician(i: ConvictionInputs, notes: list[str]) -> Decimal:
    s = FIFTY + Decimal(max(-4, min(4, i.politician_net_buys_45d)) * 10)
    if i.politician_median_lag_days > POLITICIAN_STALE_DAYS:
        s = FIFTY + (s - FIFTY) / 2
        notes.append(f"politician: median lag {i.politician_median_lag_days}d > {POLITICIAN_STALE_DAYS}d, signal halved")
    return _clamp(s)


def _macro(i: ConvictionInputs, notes: list[str]) -> Decimal:
    s = REGIMES[i.macro_regime]
    if i.macro_vix > 30:
        s -= 20
        notes.append("macro: VIX > 30")
    elif i.macro_vix > 20:
        s -= 10
    return _clamp(s)


def score_conviction(inputs: ConvictionInputs) -> ConvictionResult:
    notes: list[str] = []
    comps = {
        "insider": _insider(inputs, notes),
        "politician": _politician(inputs, notes),
        "macro": _macro(inputs, notes),
    }
    total = sum((comps[k] * WEIGHTS[k] for k in WEIGHTS), ZERO)
    total = _clamp(total).quantize(TWO_DP, rounding=ROUND_HALF_EVEN)
    inputs_hash = sha256_hex({"model_version": MODEL_VERSION, "inputs": inputs.canonical()})
    return ConvictionResult(
        ticker=inputs.ticker,
        score=total,
        components={k: v.quantize(TWO_DP, rounding=ROUND_HALF_EVEN) for k, v in comps.items()},
        notes=tuple(notes),
        model_version=MODEL_VERSION,
        inputs_hash=inputs_hash,
    )
