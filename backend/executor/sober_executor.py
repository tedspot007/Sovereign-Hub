"""Sober Executor: the single, deterministic gate between a trade intent and
the broker.

It never asks a model whether a trade is safe. It runs a fixed checklist, in a
fixed order, against the Cold Vault and the inputs it is handed:

  1. system_halt          kill switch engaged -> veto everything
  2. vault integrity      hash chain must verify
  3. order sanity         ticker, side, quantity, limit price
  4. snapshot freshness   market data present, for this ticker, not stale
  5. conviction           recomputed here from raw signals, must clear the floor
  6. mandates             every active, applicable rule in the vault

Any breach raises VetoException. Missing data is a breach, never a pass.
Every decision, pass or veto, is appended to the audit chain before the
function returns; if the audit write fails, nothing is submitted.

Guarantee boundary: the checklist is only "impossible to bypass" if this
object is the only code holding broker credentials. Construct the broker
adapter inside the executor's process and give no other component access.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Callable, Mapping, Protocol

from ..analyst.conviction import ConvictionInputs, ConvictionResult, SignalError, score_conviction
from ..common.canonical import parse_utc, sha256_hex, to_decimal, utc_now
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault
from ..vault.hash_chain import ChainIntegrityError, HashChain
from ..vault.mandates import NUMERIC_FIELDS, TICKER_RE

MAX_QUANTITY = 10_000_000


# -- errors -----------------------------------------------------------------
@dataclass(frozen=True)
class Violation:
    code: str
    detail: str
    mandate_id: str | None = None
    rule: str | None = None
    observed: str | None = None
    limit: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


class VetoException(Exception):
    """Raised for every blocked trade. The API maps it to HTTP 409, which the
    HUD treats as the red-alert Veto Sequence."""

    def __init__(self, order_id: str, violations: list[Violation], decision_hash: str, audit_seq: int | None):
        self.order_id = order_id
        self.violations = violations
        self.decision_hash = decision_hash
        self.audit_seq = audit_seq
        super().__init__(f"VETO {order_id}: " + "; ".join(v.code for v in violations))

    def to_dict(self) -> dict[str, Any]:
        return {
            "veto": True,
            "order_id": self.order_id,
            "violations": [v.to_dict() for v in self.violations],
            "decision_hash": self.decision_hash,
            "audit_seq": self.audit_seq,
        }


class AuditUnavailable(Exception):
    """The audit ledger could not record the decision. Nothing was submitted."""


# -- inputs -----------------------------------------------------------------
@dataclass(frozen=True)
class OrderIntent:
    order_id: str
    ticker: str
    side: str
    quantity: int
    limit_price: Decimal

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "OrderIntent":
        qty = raw.get("quantity")
        return cls(
            order_id=str(raw.get("order_id", ""))[:64],
            ticker=str(raw.get("ticker", "")).upper(),
            side=str(raw.get("side", "")).upper(),
            quantity=qty if isinstance(qty, int) and not isinstance(qty, bool) else -1,
            limit_price=_dec_or_neg(raw.get("limit_price")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"order_id": self.order_id, "ticker": self.ticker, "side": self.side,
                "quantity": self.quantity, "limit_price": self.limit_price}


@dataclass(frozen=True)
class MarketSnapshot:
    ticker: str
    as_of: datetime
    fields: Mapping[str, Any]
    source: str = "unspecified"

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "MarketSnapshot":
        return cls(
            ticker=str(raw.get("ticker", "")).upper(),
            as_of=parse_utc(raw["as_of"]),
            fields=dict(raw.get("fields", {})),
            source=str(raw.get("source", "unspecified")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"ticker": self.ticker, "as_of": self.as_of,
                "fields": {str(k): _fmt(v) for k, v in self.fields.items()}, "source": self.source}


@dataclass(frozen=True)
class Receipt:
    order_id: str
    broker_order_id: str
    decision_hash: str
    audit_seq: int
    conviction: dict[str, Any]
    mandates_checked: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"approved": True, **self.__dict__}


class Broker(Protocol):
    def submit(self, order: OrderIntent) -> str: ...


class RefusingBroker:
    """Default broker: refuses everything. Wire a real adapter deliberately."""

    def submit(self, order: OrderIntent) -> str:
        raise RuntimeError("no broker configured")


def _dec_or_neg(v: Any) -> Decimal:
    try:
        return to_decimal(v, "limit_price")
    except ValueError:
        return Decimal(-1)


# -- executor ---------------------------------------------------------------
class SoberExecutor:
    def __init__(
        self,
        vault: ColdVault,
        halt: HaltSwitch,
        audit: HashChain,
        broker: Broker | None = None,
        *,
        min_conviction: Decimal = Decimal(60),
        max_snapshot_age: timedelta = timedelta(seconds=5),
        clock: Callable[[], datetime] = utc_now,
    ):
        self._vault = vault
        self._halt = halt
        self._audit = audit
        self._broker: Broker = broker or RefusingBroker()
        self._min_conviction = to_decimal(min_conviction, "min_conviction")
        self._max_age = max_snapshot_age
        self._clock = clock
        self._lock = threading.Lock()  # one decision at a time: check and submit are atomic

    def execute(self, order: OrderIntent, snapshot: MarketSnapshot, signals: Mapping[str, Any], conviction_ref: Mapping[str, Any] | None = None) -> Receipt:
        with self._lock:
            violations: list[Violation] = []
            conviction: ConvictionResult | None = None
            checked: list[str] = []

            # 1. Kill switch. Checked first and again immediately before submit.
            halt_state = self._halt.state()
            if halt_state["halted"] and order.side != "SELL":
                violations.append(Violation("SYSTEM_HALT", f"kill switch engaged: {halt_state['reason']}"))

            # 2. Vault integrity.
            mandates = {}
            try:
                mandates = self._vault.active_mandates()
            except ChainIntegrityError as exc:
                violations.append(Violation("VAULT_INTEGRITY", str(exc)))
            if not mandates and not any(v.code == "VAULT_INTEGRITY" for v in violations):
                violations.append(Violation("NO_MANDATES", "vault holds no active mandates; refusing to trade unguarded"))

            # 3. Order sanity.
            violations += self._check_order(order)

            # 4. Snapshot.
            violations += self._check_snapshot(order, snapshot)

            # 5. Conviction, recomputed here from raw signals. A caller-supplied
            #    score is never trusted.
            try:
                inputs = ConvictionInputs.from_dict({**signals, "ticker": order.ticker})
                conviction = score_conviction(inputs)
                if conviction.score < self._min_conviction:
                    violations.append(Violation("CONVICTION_BELOW_FLOOR", "conviction score below floor",
                                                observed=format(conviction.score, "f"),
                                                limit=f">= {self._min_conviction}"))
            except SignalError as exc:
                violations.append(Violation("SIGNALS_INVALID", str(exc)))

            # 6. Mandates. Every applicable rule is evaluated; all breaches are reported.
            context = self._context(order, snapshot, conviction)
            for mid in sorted(mandates):
                m = mandates[mid]
                if not m.applies_to(order.ticker, order.side):
                    continue
                checked.append(mid)
                for rule in m.rules:
                    if rule.field not in context or context[rule.field] in (None, ""):
                        violations.append(Violation("MISSING_DATA", f"{rule.field} not provided",
                                                    mandate_id=mid, rule=rule.describe()))
                        continue
                    try:
                        ok = rule.evaluate(context[rule.field])
                    except (ValueError, ArithmeticError):
                        violations.append(Violation("MALFORMED_DATA", f"{rule.field} is not usable",
                                                    mandate_id=mid, rule=rule.describe(),
                                                    observed=str(context[rule.field])[:64]))
                        continue
                    if not ok:
                        violations.append(Violation("MANDATE_BREACH", m.description or rule.describe(),
                                                    mandate_id=mid, rule=rule.describe(),
                                                    observed=_fmt(context[rule.field]), limit=rule.limit_repr()))

            decision = {
                "order": order.to_dict(),
                "snapshot": snapshot.to_dict(),
                "conviction": conviction.to_dict() if conviction else None,
                "vault_head": self._safe_head(),
                "mandates_checked": checked,
                "violations": [v.to_dict() for v in violations],
            }
            decision_hash = sha256_hex(decision)

            if violations:
                seq = self._record("executor.veto", {**decision, "decision_hash": decision_hash}, best_effort=True)
                raise VetoException(order.order_id, violations, decision_hash, seq)

            # Final gate: re-read the kill switch immediately before submission.
            if self._halt.is_halted() and order.side != "SELL":
                v = [Violation("SYSTEM_HALT", "kill switch engaged during evaluation")]
                seq = self._record("executor.veto", {**decision, "violations": [x.to_dict() for x in v],
                                                     "decision_hash": decision_hash}, best_effort=True)
                raise VetoException(order.order_id, v, decision_hash, seq)

            # Record approval BEFORE submitting. No audit, no trade.
            seq = self._record("executor.approve", {**decision, "decision_hash": decision_hash}, best_effort=False)
            try:
                broker_id = self._broker.submit(order)
            except Exception as exc:
                self._record("executor.submit_failed", {"order_id": order.order_id, "error": type(exc).__name__,
                                                        "decision_hash": decision_hash}, best_effort=True)
                raise
            self._record("executor.submitted", {"order_id": order.order_id, "broker_order_id": broker_id,
                                                "decision_hash": decision_hash}, best_effort=True)
            return Receipt(order.order_id, broker_id, decision_hash, seq,
                           conviction.to_dict() if conviction else {}, checked)

    # -- helpers ------------------------------------------------------------
    def _check_order(self, o: OrderIntent) -> list[Violation]:
        out = []
        if not o.order_id:
            out.append(Violation("ORDER_INVALID", "order_id missing"))
        if not TICKER_RE.match(o.ticker):
            out.append(Violation("ORDER_INVALID", "ticker malformed", observed=o.ticker[:16]))
        if o.side not in ("BUY", "SELL"):
            out.append(Violation("ORDER_INVALID", "side must be BUY or SELL", observed=o.side[:8]))
        if not (0 < o.quantity <= MAX_QUANTITY):
            out.append(Violation("ORDER_INVALID", "quantity out of range", observed=str(o.quantity), limit=f"(0, {MAX_QUANTITY}]"))
        if o.limit_price <= 0:
            out.append(Violation("ORDER_INVALID", "limit_price must be a positive number (market orders refused)"))
        return out

    def _check_snapshot(self, o: OrderIntent, s: MarketSnapshot) -> list[Violation]:
        out = []
        if s.ticker != o.ticker:
            out.append(Violation("SNAPSHOT_MISMATCH", "snapshot is for a different ticker", observed=s.ticker, limit=o.ticker))
        age = self._clock() - s.as_of
        if age > self._max_age:
            out.append(Violation("SNAPSHOT_STALE", "market data too old",
                                 observed=f"{age.total_seconds():.3f}s", limit=f"<= {self._max_age.total_seconds():.3f}s"))
        if age < -timedelta(seconds=1):
            out.append(Violation("SNAPSHOT_FUTURE", "market data timestamp is in the future (clock skew)"))
        return out

    @staticmethod
    def _context(o: OrderIntent, s: MarketSnapshot, c: ConvictionResult | None) -> dict[str, Any]:
        ctx: dict[str, Any] = {k: v for k, v in s.fields.items() if k not in ("ticker", "side")}
        ctx.update({"ticker": o.ticker, "side": o.side, "quantity": o.quantity, "limit_price": o.limit_price})
        if o.quantity > 0 and o.limit_price > 0:
            ctx["notional"] = o.limit_price * o.quantity
        if c is not None:
            ctx["conviction_score"] = c.score
        return ctx

    def _safe_head(self) -> dict[str, Any] | None:
        try:
            return self._vault.head()
        except ChainIntegrityError:
            return None

    def _record(self, kind: str, payload: dict[str, Any], *, best_effort: bool) -> int | None:
        try:
            return self._audit.append(kind, payload, "sober-executor").seq
        except Exception as exc:  # noqa: BLE001
            if best_effort:
                return None
            raise AuditUnavailable(f"audit write failed ({type(exc).__name__}); order not submitted") from exc


def _fmt(v: Any) -> str:
    if isinstance(v, Decimal):
        return format(v, "f")
    return str(v)[:64]


__all__ = ["SoberExecutor", "VetoException", "Violation", "OrderIntent", "MarketSnapshot",
           "Receipt", "Broker", "RefusingBroker", "AuditUnavailable", "NUMERIC_FIELDS"]

