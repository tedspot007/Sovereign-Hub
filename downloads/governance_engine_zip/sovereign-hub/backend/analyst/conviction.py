"""Conviction Scorecard: a deterministic, fully itemised 0-100 score.

    score = 50 (neutral) + sum(contribution_i)
    contribution_i = normalized_i x weight_i x 50          (rounded to 0.01)

Each signal maps its raw values to a normalized value in [-1, +1] using fixed
bands. Weights sum to 1, so the score can never leave [0, 100] and the bars
on the HUD always add up to the number shown, to the cent.

Pure function of its inputs: no randomness, no clock, no model calls, no
floats. Two hashes make every score auditable:

  inputs_hash     sha256 of {model_version, weights, ticker, raw inputs}
  scorecard_hash  sha256 of the entire scorecard (every raw value, step,
                  weight, contribution and the score), minus this field

The SoberExecutor recomputes the scorecard from the raw signals it is handed
and vetoes the trade if either hash differs from the one the operator saw.

The bands and weights are starting assumptions, not calibrated values.
Changing any of them must bump MODEL_VERSION so old scores stay reproducible.
(If someone forgets, scorecard_hash still changes and the executor vetoes.)
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any, Callable, Mapping

from ..common.canonical import sha256_hex, to_decimal

MODEL_VERSION = "conviction-v2.0.0"

# Display order on the HUD is this order. Never sort by contribution: the map
# must look the same for the same inputs.
SIGNALS: tuple[tuple[str, str], ...] = (
    ("insider", "Insider Trades"),
    ("politician", "Politician Trades"),
    ("sentiment", "Sentiment"),
    ("volume", "Volume"),
    ("macro", "Macro-Trends"),
)

WEIGHTS: dict[str, Decimal] = {
    "insider": Decimal("0.30"),
    "politician": Decimal("0.10"),
    "sentiment": Decimal("0.15"),
    "volume": Decimal("0.15"),
    "macro": Decimal("0.30"),
}
assert sum(WEIGHTS.values()) == Decimal("1"), "weights must sum to 1"
assert [s for s, _ in SIGNALS] == list(WEIGHTS), "signal order and weights must match"

NEUTRAL = Decimal("50")
SPAN = Decimal("50")  # points a signal moves the score at normalized = +/-1 and weight = 1
ONE, ZERO = Decimal(1), Decimal(0)
TWO_DP, FOUR_DP = Decimal("0.01"), Decimal("0.0001")

POLITICIAN_STALE_DAYS = 30   # STOCK Act disclosures can lag up to 45 days
SENTIMENT_MIN_SAMPLE = 25    # fewer items than this and sentiment counts half
VIX_ELEVATED, VIX_STRESS = Decimal(20), Decimal(30)

REGIMES = {"risk_on": Decimal("0.40"), "neutral": Decimal("0"), "risk_off": Decimal("-0.60")}

# Relative-volume bands: (lower bound inclusive, magnitude)
RVOL_BANDS: tuple[tuple[Decimal, Decimal], ...] = (
    (Decimal("3.0"), Decimal("1.00")),
    (Decimal("2.0"), Decimal("0.75")),
    (Decimal("1.5"), Decimal("0.50")),
    (Decimal("1.0"), Decimal("0.25")),
)


class SignalError(ValueError):
    """Signals are missing or malformed. No score is produced."""


# -- helpers ------------------------------------------------------------------
def _clamp(x: Decimal, lo: Decimal = -ONE, hi: Decimal = ONE) -> Decimal:
    return max(lo, min(hi, x))


def _q(x: Decimal, places: Decimal) -> Decimal:
    q = x.quantize(places, rounding=ROUND_HALF_EVEN)
    return q.copy_abs() if q == 0 else q  # never emit "-0.00"


def _s(x: Decimal) -> str:
    """Decimal -> fixed-point string (no exponent)."""
    return format(x, "f")


def _signed(x: Decimal) -> str:
    return ("+" if x > 0 else "") + _s(x)


def canon_dec(d: Decimal) -> str:
    """One spelling per value: '16.20', '16.2' and '1.62E+1' all become '16.2'."""
    if d == 0:
        return "0"
    return format(d.normalize(), "f")


def canon_and_dec(d: Decimal) -> Decimal:
    return Decimal(canon_dec(d))


def _dec(block: Mapping[str, Any], key: str, path: str, lo: Decimal | None = None,
         hi: Decimal | None = None) -> Decimal:
    try:
        d = to_decimal(block.get(key), f"{path}.{key}")
    except ValueError as exc:
        raise SignalError(str(exc)) from exc
    if (lo is not None and d < lo) or (hi is not None and d > hi):
        raise SignalError(f"{path}.{key} must be in [{lo}, {hi}]")
    return d


def _int(block: Mapping[str, Any], key: str, path: str, lo: int = 0, hi: int = 10_000) -> int:
    v = block.get(key)
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise SignalError(f"{path}.{key} must be an integer in [{lo}, {hi}]")
    return v


def _block(raw: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    b = raw.get(name)
    if not isinstance(b, Mapping):
        raise SignalError(f"signal block '{name}' missing")
    return b


# -- inputs ---------------------------------------------------------------------
@dataclass(frozen=True)
class ConvictionInputs:
    ticker: str
    insider_net_buy_usd_90d: Decimal
    insider_buyers_90d: int
    insider_sellers_90d: int
    politician_net_buys_45d: int
    politician_median_lag_days: int
    sentiment_score: Decimal
    sentiment_sample_size: int
    volume_today: Decimal
    volume_avg_20d: Decimal
    volume_price_change_pct: Decimal
    macro_regime: str
    macro_vix: Decimal

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ConvictionInputs":
        if not isinstance(raw, Mapping):
            raise SignalError("signals must be an object")
        ticker = str(raw.get("ticker", "")).strip().upper()
        if not ticker:
            raise SignalError("ticker missing")
        ins, pol = _block(raw, "insider"), _block(raw, "politician")
        sen, vol, mac = _block(raw, "sentiment"), _block(raw, "volume"), _block(raw, "macro")
        regime = str(mac.get("regime", "")).lower()
        if regime not in REGIMES:
            raise SignalError(f"macro.regime must be one of {sorted(REGIMES)}")
        avg = _dec(vol, "avg_volume_20d", "volume", lo=ZERO)
        if avg == 0:
            raise SignalError("volume.avg_volume_20d must be greater than 0")
        return cls(
            ticker=ticker,
            insider_net_buy_usd_90d=_dec(ins, "net_buy_usd_90d", "insider"),
            insider_buyers_90d=_int(ins, "buyers_90d", "insider"),
            insider_sellers_90d=_int(ins, "sellers_90d", "insider"),
            politician_net_buys_45d=_int(pol, "net_buys_45d", "politician", -1000, 1000),
            politician_median_lag_days=_int(pol, "median_disclosure_lag_days", "politician", 0, 3650),
            sentiment_score=_dec(sen, "score", "sentiment", -ONE, ONE),
            sentiment_sample_size=_int(sen, "sample_size", "sentiment", 0, 10_000_000),
            volume_today=_dec(vol, "volume_today", "volume", lo=ZERO),
            volume_avg_20d=avg,
            volume_price_change_pct=_dec(vol, "price_change_pct", "volume", Decimal(-100), Decimal(1000)),
            macro_regime=regime,
            macro_vix=_dec(mac, "vix", "macro", lo=ZERO),
        )

    def raw(self) -> dict[str, dict[str, Any]]:
        """Canonical raw values per signal. This is exactly what gets hashed."""
        return {
            "insider": {"net_buy_usd_90d": canon_dec(self.insider_net_buy_usd_90d),
                        "buyers_90d": self.insider_buyers_90d, "sellers_90d": self.insider_sellers_90d},
            "politician": {"net_buys_45d": self.politician_net_buys_45d,
                           "median_disclosure_lag_days": self.politician_median_lag_days},
            "sentiment": {"score": canon_dec(self.sentiment_score), "sample_size": self.sentiment_sample_size},
            "volume": {"volume_today": canon_dec(self.volume_today),
                       "avg_volume_20d": canon_dec(self.volume_avg_20d),
                       "price_change_pct": canon_dec(self.volume_price_change_pct)},
            "macro": {"regime": self.macro_regime, "vix": canon_dec(self.macro_vix)},
        }


# -- signal rules -------------------------------------------------------------------
# Each returns (normalized in [-1, 1], steps). Steps are the human-readable
# evidence the HUD prints under each bar: which band fired and what it added.
Rule = Callable[[ConvictionInputs], "tuple[Decimal, list[str]]"]


def _insider(i: ConvictionInputs) -> tuple[Decimal, list[str]]:
    steps, n, usd = [], ZERO, i.insider_net_buy_usd_90d
    if usd >= 1_000_000:
        n, band = Decimal("0.60"), "net buying >= $1,000,000"
    elif usd >= 250_000:
        n, band = Decimal("0.30"), "net buying >= $250,000"
    elif usd <= -1_000_000:
        n, band = Decimal("-0.60"), "net selling >= $1,000,000"
    elif usd <= -250_000:
        n, band = Decimal("-0.30"), "net selling >= $250,000"
    else:
        band = "net flow within +/- $250,000"
    steps.append(f"{band} -> {_signed(n)}")
    diff = i.insider_buyers_90d - i.insider_sellers_90d
    breadth = Decimal(max(-3, min(3, diff))) * Decimal("0.10")
    steps.append(f"breadth: {i.insider_buyers_90d} buyers - {i.insider_sellers_90d} sellers = {diff:+d}"
                 f" (capped +/-3) x 0.10 -> {_signed(breadth)}")
    n += breadth
    if i.insider_buyers_90d == 0 and i.insider_sellers_90d == 0:
        steps.append("no Form 4 activity in 90 days")
    return n, steps


def _politician(i: ConvictionInputs) -> tuple[Decimal, list[str]]:
    capped = max(-4, min(4, i.politician_net_buys_45d))
    n = Decimal(capped) * Decimal("0.20")
    steps = [f"net buys {i.politician_net_buys_45d:+d} (capped +/-4) x 0.20 -> {_signed(n)}"]
    if i.politician_median_lag_days > POLITICIAN_STALE_DAYS:
        n = n / 2
        steps.append(f"median disclosure lag {i.politician_median_lag_days}d > {POLITICIAN_STALE_DAYS}d:"
                     f" halved -> {_signed(n)}")
    return n, steps


def _sentiment(i: ConvictionInputs) -> tuple[Decimal, list[str]]:
    n = canon_and_dec(i.sentiment_score)
    steps = [f"aggregate score {_signed(n)} on a -1..+1 scale, used as-is -> {_signed(n)}"]
    if i.sentiment_sample_size == 0:
        n = ZERO
        steps.append("sample size 0: no evidence -> 0")
    elif i.sentiment_sample_size < SENTIMENT_MIN_SAMPLE:
        n = n / 2
        steps.append(f"sample size {i.sentiment_sample_size} < {SENTIMENT_MIN_SAMPLE}: halved -> {_signed(n)}")
    return n, steps


def _volume(i: ConvictionInputs) -> tuple[Decimal, list[str]]:
    rvol = i.volume_today / i.volume_avg_20d
    mag = Decimal("0.00")  # below 1.0x average: volume confirms nothing
    for floor, m in RVOL_BANDS:
        if rvol >= floor:
            mag = m
            break
    steps = [f"relative volume {_s(_q(rvol, Decimal('0.01')))}x"
             f" ({canon_dec(i.volume_today)} / {canon_dec(i.volume_avg_20d)}) -> magnitude {_s(mag)}"]
    pct = i.volume_price_change_pct
    direction = 1 if pct > 0 else -1 if pct < 0 else 0
    word = {1: "up", -1: "down", 0: "flat"}[direction]
    n = mag * direction if mag and direction else ZERO
    if not direction:
        steps.append("price flat: volume confirms nothing -> 0")
    elif not mag:
        steps.append(f"price {word} {_signed(canon_and_dec(pct))}%: below-average volume confirms nothing -> 0")
    else:
        steps.append(f"price {word} {_signed(canon_and_dec(pct))}%: volume confirms {word} move -> {_signed(n)}")
    return n, steps


def _macro(i: ConvictionInputs) -> tuple[Decimal, list[str]]:
    n = REGIMES[i.macro_regime]
    steps = [f"regime {i.macro_regime} -> {_signed(n)}"]
    if i.macro_vix > VIX_STRESS:
        n -= Decimal("0.40")
        steps.append(f"VIX {canon_dec(i.macro_vix)} > {VIX_STRESS}: -0.40")
    elif i.macro_vix > VIX_ELEVATED:
        n -= Decimal("0.20")
        steps.append(f"VIX {canon_dec(i.macro_vix)} > {VIX_ELEVATED}: -0.20")
    else:
        steps.append(f"VIX {canon_dec(i.macro_vix)} <= {VIX_ELEVATED}: no adjustment")
    return n, steps


RULES: dict[str, Rule] = {"insider": _insider, "politician": _politician, "sentiment": _sentiment,
                          "volume": _volume, "macro": _macro}


# -- result ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ConvictionResult:
    scorecard: dict[str, Any]   # exactly what is hashed into scorecard_hash (plus the hash itself)
    score: Decimal
    inputs_hash: str
    scorecard_hash: str

    @property
    def ticker(self) -> str:
        return self.scorecard["ticker"]

    @property
    def model_version(self) -> str:
        return self.scorecard["model_version"]

    def contributions(self) -> dict[str, Decimal]:
        return {s["id"]: Decimal(s["contribution"]) for s in self.scorecard["signals"]}

    def ref(self) -> dict[str, str]:
        """What the operator approves and the executor must match."""
        return {"model_version": self.model_version, "inputs_hash": self.inputs_hash,
                "scorecard_hash": self.scorecard_hash, "score": _s(self.score)}

    def to_dict(self) -> dict[str, Any]:
        return dict(self.scorecard)


def inputs_hash_material(ticker: str, raw: Mapping[str, Any]) -> dict[str, Any]:
    return {"model_version": MODEL_VERSION, "weights": {k: _s(v) for k, v in WEIGHTS.items()},
            "ticker": ticker, "inputs": dict(raw)}


def score_conviction(inputs: ConvictionInputs) -> ConvictionResult:
    raw = inputs.raw()
    inputs_hash = sha256_hex(inputs_hash_material(inputs.ticker, raw))

    signals, total = [], ZERO
    for sid, label in SIGNALS:
        n, steps = RULES[sid](inputs)
        clamped = _clamp(n)
        if clamped != n:
            steps.append(f"clamped to [-1, +1] -> {_signed(clamped)}")
        n = _q(clamped, FOUR_DP)
        w = WEIGHTS[sid]
        capacity = _q(w * SPAN, TWO_DP)
        contribution = _q(n * w * SPAN, TWO_DP)
        total += contribution
        signals.append({
            "id": sid,
            "label": label,
            "raw": raw[sid],
            "steps": steps,
            "normalized": _s(n),
            "weight": _s(w),
            "capacity": _s(capacity),
            "contribution": _s(contribution),
            "direction": "positive" if contribution > 0 else "negative" if contribution < 0 else "neutral",
        })

    score = NEUTRAL + total
    # Weights sum to 1 and |normalized| <= 1, so this cannot fail; assert anyway.
    if not (ZERO <= score <= Decimal(100)):
        raise AssertionError(f"score {score} outside [0, 100]")

    card = {
        "model_version": MODEL_VERSION,
        "ticker": inputs.ticker,
        "formula": "score = neutral + sum(contribution); contribution = normalized x weight x 50",
        "neutral": _s(_q(NEUTRAL, TWO_DP)),
        "signals": signals,
        "sum_contributions": _s(_q(total, TWO_DP)),
        "score": _s(_q(score, TWO_DP)),
        "inputs_hash": inputs_hash,
    }
    scorecard_hash = sha256_hex(card)
    return ConvictionResult({**card, "scorecard_hash": scorecard_hash}, _q(score, TWO_DP),
                            inputs_hash, scorecard_hash)


def verify_scorecard(card: Mapping[str, Any]) -> bool:
    """Re-hash a returned scorecard. True only if nothing in it was altered."""
    body = {k: v for k, v in card.items() if k != "scorecard_hash"}
    try:
        inputs = {s["id"]: s["raw"] for s in card["signals"]}
        ok_inputs = sha256_hex(inputs_hash_material(card["ticker"], inputs)) == card["inputs_hash"]
    except (KeyError, TypeError):
        return False
    return ok_inputs and sha256_hex(body) == card.get("scorecard_hash")
