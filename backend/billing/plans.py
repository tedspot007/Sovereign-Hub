"""Plan catalog: what each subscription buys.

Prices live in Stripe; this maps each Stripe price id to a plan and an
authority level. Configure the price ids with environment variables:

    SOVEREIGN_STRIPE_PRICE_SENTRY=price_...      Sentry     $10 / month  -> L1
    SOVEREIGN_STRIPE_PRICE_GOVERNOR=price_...    Governor   $25 / month  -> L2
    SOVEREIGN_STRIPE_PRICE_SOVEREIGN=price_...   Sovereign  $50 / month  -> L4 (quorum-approved)
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    plan_id: str
    name: str
    level: int
    amount_cents: int
    interval: str
    price_id: str
    summary: str
    features: tuple[str, ...]

    @property
    def needs_quorum(self) -> bool:
        return self.level >= 3

    def public(self) -> dict:
        return {"plan_id": self.plan_id, "name": self.name, "level": self.level, "amount_cents": self.amount_cents,
                "price": f"${self.amount_cents // 100}", "interval": self.interval, "summary": self.summary,
                "features": list(self.features), "quorum_approved": self.needs_quorum, "available": bool(self.price_id)}


def default_plans(env=None) -> dict[str, Plan]:
    env = env if env is not None else os.environ
    return {p.plan_id: p for p in (
        Plan("sentry", "Sentry", 1, 1000, "month", env.get("SOVEREIGN_STRIPE_PRICE_SENTRY", ""),
             "Watch the system and stop it.",
             ("Read the vault, facts and audit ledger", "Engage the kill switch", "Key-based sign-in")),
        Plan("governor", "Governor", 2, 2500, "month", env.get("SOVEREIGN_STRIPE_PRICE_GOVERNOR", ""),
             "Check what the AI claims before anyone acts on it.",
             ("Everything in Sentry", "Check AI answers against the Fact Store", "Score evidence")),
        Plan("sovereign", "Sovereign", 4, 5000, "month", env.get("SOVEREIGN_STRIPE_PRICE_SOVEREIGN", ""),
             "Govern the rules themselves, with the quorum.",
             ("Everything in Governor", "Propose and sign rule changes (M-of-N)", "Invite and manage members",
              "Granted only after the existing quorum approves")),
    )}


def plan_for_price(plans: dict[str, Plan], price_id: str | None) -> Plan | None:
    return next((p for p in plans.values() if p.price_id and p.price_id == price_id), None)
