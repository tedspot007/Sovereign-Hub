"""BillingManager: the bridge from subscriptions to authority.

Stripe webhooks are the only input that changes billing state, and every one
is signature-checked, de-duplicated by event id, and written to the audit
chain with its outcome.

  payment completes        -> invite for the plan's level, emailed
                              (Sovereign/L4: an identity.invite proposal; the
                              invite opens when the quorum signs)
  plan changes             -> L1 <-> L2 applied at once; into or out of L3/L4
                              becomes an identity.level proposal
  payment fails / lapses   -> Payment-Purge: the member is revoked at once
                              (cause "billing"), sessions end, the executor
                              refuses their actions. Blocked, and flagged, if
                              it would leave the quorum unable to act.
  payment resumes          -> L1/L2: access restored automatically
                              L3/L4: an identity.reinstate proposal
                              a security purge is never lifted by payment

Billing never writes to the Cold Vault except through quorum proposals, so it
cannot break or bypass the vault's hash chain.
"""
from __future__ import annotations

import fcntl
import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from ..common.canonical import to_utc_iso
from ..identity.manager import IdentityError
from ..identity.model import needs_quorum
from .plans import Plan, plan_for_price

ACTIVE = ("active", "trialing")
LAPSED = ("past_due", "unpaid", "canceled", "incomplete_expired", "paused")


class BillingStore:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def tx(self) -> Iterator[dict[str, Any]]:
        with open(self.path.with_suffix(".lock"), "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    data = json.loads(self.path.read_text(encoding="utf-8"))
                except (FileNotFoundError, ValueError):
                    data = {}
                data.setdefault("subscriptions", {})
                data.setdefault("seen_events", [])
                yield data
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, sort_keys=True, indent=1), encoding="utf-8")
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.path)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            data = {}
        data.setdefault("subscriptions", {})
        return data


class BillingManager:
    """svc is the SovereignService; billing acts through its identity and governance paths."""

    def __init__(self, svc, plans: dict[str, Plan], mailer, public_url: str):
        self.svc = svc
        self.plans = plans
        self.mailer = mailer
        self.public_url = public_url.rstrip("/")
        self.store = BillingStore(svc.config.data_dir / "billing.json")

    # -- helpers ------------------------------------------------------------------
    def _audit(self, kind: str, payload: dict[str, Any]) -> None:
        self.svc.audit.append(kind, payload, "billing")

    def _link(self, rec: dict[str, Any]) -> None:
        """Attach the member once they have registered with the invite billing sent."""
        if rec.get("member_id") or not rec.get("invite_id"):
            return
        for m in self.svc.members.state().members.values():
            if m.invite_id == rec["invite_id"]:
                rec["member_id"] = m.member_id
                rec["invite_status"] = "used"

    def _flag(self, rec: dict[str, Any], flag: str, on: bool = True) -> None:
        flags = set(rec.get("flags", []))
        flags.add(flag) if on else flags.discard(flag)
        rec["flags"] = sorted(flags)

    def _proposal(self, kind: str, payload: dict[str, Any]) -> str | None:
        from ..api.auth import Operator
        from ..vault.governance import normalize_change
        st = self.svc.vault.state()
        if st.policy is None:
            return None
        for p in self.svc.proposals.all():  # one pending proposal per change, not one per webhook
            if p["kind"] == kind and p["payload"] == normalize_change(kind, payload, st):
                return p["proposal_id"]
        status, out = self.svc._create_proposal(Operator("billing", 4, ("*",), "system"), kind,
                                                normalize_change(kind, payload, st), 7 * 24 * 3600, st)
        return out.get("proposal_id") if status == 201 else None

    # -- lifecycle -----------------------------------------------------------------
    def _issue_invite(self, rec: dict[str, Any], plan: Plan) -> str:
        email = rec.get("email")
        if not email:
            return "no email on the checkout; invite not sent"
        note = f"{plan.name} subscription"
        if plan.needs_quorum:
            tok, payload = self.svc.members.invite_for_quorum(plan.level, ["*"], note, 14 * 24 * 3600, "billing")
            pid = self._proposal("identity.invite", payload)
            if pid is None:
                return "Sovereign invites need a quorum policy; invite not issued"
            rec.update(invite_id=payload["invite_id"], invite_status="pending_quorum", proposal_id=pid)
            extra = ("Your Sovereign seat opens when the existing signers approve it (M-of-N). "
                     "The token below starts working at that moment.")
        else:
            tok, payload = self.svc.members.create_invite(plan.level, ["*"], note, 7 * 24 * 3600, "billing")
            rec.update(invite_id=payload["invite_id"], invite_status="open")
            extra = "The token works once and expires in 7 days."
        body = (f"Welcome to Sovereign Hub ({plan.name}, L{plan.level}).\n\n{extra}\n\n"
                f"1. Open {self.public_url}/initiate\n2. Paste this invite token:\n\n   {tok}\n\n"
                "3. Your browser creates your key. Save the .pem file: it is your only way to sign in.\n")
        ref = self.mailer.send(email, "Your Sovereign Hub invitation", body)
        rec["invite_emailed"] = ref
        return f"invite {payload['invite_id']} emailed ({rec['invite_status']})"

    def _sync_level(self, rec: dict[str, Any], plan: Plan) -> str:
        ms = self.svc.members.state()
        m = ms.members.get(rec.get("member_id") or "")
        if m is None:
            return "no registered member yet"
        if not m.active:
            return "member revoked; level not changed"
        if m.level == plan.level:
            self._flag(rec, "awaiting_quorum", False)
            return f"already L{m.level}"
        if needs_quorum(m.level, plan.level):
            pid = self._proposal("identity.level", {"member_id": m.member_id, "level": plan.level,
                                                    "reason": f"billing: plan {plan.name}"})
            self._flag(rec, "awaiting_quorum", True)
            rec["proposal_id"] = pid
            return f"L{m.level} -> L{plan.level} proposed to the quorum ({pid and pid[:16]})"
        self.svc.members.change_level(m.member_id, plan.level, "billing", f"plan {plan.name}")
        return f"L{m.level} -> L{plan.level} applied"

    def _purge(self, rec: dict[str, Any], why: str) -> str:
        ms = self.svc.members.state()
        m = ms.members.get(rec.get("member_id") or "")
        if m is None:
            # not registered yet: withdraw the unused invite so the lapsed payment cannot be redeemed
            if rec.get("invite_status") == "open":
                try:
                    self.svc.members.cancel_invite(rec["invite_id"], "billing")
                    rec["invite_status"] = "cancelled"
                    return "unused invite cancelled"
                except IdentityError as exc:
                    return f"invite not cancelled: {exc}"
            return "nothing to purge"
        if not m.active:
            return "already revoked"
        st = self.svc.vault.state()

        def guard(ms_) -> None:
            if st.policy is None or m.member_id not in st.policy.signers:
                return
            alive = [s for s in st.policy.signers if s != m.member_id and (s not in ms_.members or ms_.members[s].active)]
            if len(alive) < st.policy.required("quorum.policy"):
                raise IdentityError("purge would leave too few active signers for the quorum to act")
        try:
            self.svc.members.revoke(m.member_id, "billing", f"payment: {why}", guard, cause="billing")
        except IdentityError as exc:
            self._flag(rec, "purge_blocked_quorum", True)
            self._audit("billing.purge_blocked", {"member_id": m.member_id, "subscription_id": rec["subscription_id"],
                                                  "why": why, "detail": str(exc)})
            return f"Payment-Purge BLOCKED: {exc}"
        ended = self.svc.sessions.end_member(m.member_id)
        self._flag(rec, "purge_blocked_quorum", False)
        self._audit("identity.revoked", {"member_id": m.member_id, "reason": f"payment: {why}", "cause": "billing",
                                         "sessions_ended": ended})
        return f"Payment-Purge: {m.member_id} revoked, {ended} sessions ended"

    def _restore(self, rec: dict[str, Any]) -> str:
        ms = self.svc.members.state()
        m = ms.members.get(rec.get("member_id") or "")
        if m is None or m.active:
            return "nothing to restore"
        last = next((h for h in reversed(m.history) if h["event"] in ("revoked", "reinstated", "restored")), None)
        if not last or last.get("cause") != "billing":
            return "security purge: payment does not restore access"
        if m.level >= 3:
            pid = self._proposal("identity.reinstate", {"member_id": m.member_id, "reason": "billing: payment resumed"})
            self._flag(rec, "awaiting_quorum", True)
            return f"L{m.level} reinstatement proposed to the quorum"
        self.svc.members.restore(m.member_id, "billing", "payment resumed")
        return f"{m.member_id} restored"

    # -- webhook ------------------------------------------------------------------
    def handle(self, event: Mapping[str, Any]) -> dict[str, Any]:
        etype, eid = event["type"], event["id"]
        obj = ((event.get("data") or {}).get("object") or {})
        with self.store.tx() as data:
            if eid in data["seen_events"]:
                return {"event_id": eid, "duplicate": True}
            data["seen_events"] = (data["seen_events"] + [eid])[-50_000:]
            subs = data["subscriptions"]
            sub_id = obj.get("subscription") if etype in ("checkout.session.completed", "invoice.paid",
                                                          "invoice.payment_failed", "invoice.payment_succeeded") else obj.get("id")
            if not isinstance(sub_id, str) or not sub_id:
                outcome = "ignored: no subscription"
                self._audit("billing.event", {"event_id": eid, "type": etype, "outcome": outcome})
                return {"event_id": eid, "outcome": outcome}
            rec = subs.setdefault(sub_id, {"subscription_id": sub_id, "flags": []})
            self._link(rec)
            outcomes: list[str] = []
            try:
                if etype == "checkout.session.completed":
                    md = obj.get("metadata") or {}
                    plan = self.plans.get(md.get("plan_id", ""))
                    rec.update(customer_id=obj.get("customer"), plan_id=plan.plan_id if plan else None,
                               email=(obj.get("customer_details") or {}).get("email") or obj.get("customer_email"),
                               status="active")
                    if md.get("member_id"):
                        rec["member_id"] = md["member_id"]
                    if plan is None:
                        outcomes.append("unknown plan in checkout metadata")
                    elif rec.get("member_id"):
                        outcomes.append(self._sync_level(rec, plan))
                    elif not rec.get("invite_id"):
                        outcomes.append(self._issue_invite(rec, plan))
                elif etype in ("customer.subscription.created", "customer.subscription.updated",
                               "customer.subscription.deleted"):
                    items = ((obj.get("items") or {}).get("data") or [])
                    price = ((items[0].get("price") or {}).get("id")) if items else None
                    plan = plan_for_price(self.plans, price)
                    status = "canceled" if etype.endswith("deleted") else str(obj.get("status", ""))
                    end = obj.get("current_period_end") or (items[0].get("current_period_end") if items else None)
                    rec.update(customer_id=obj.get("customer") or rec.get("customer_id"), status=status,
                               plan_id=plan.plan_id if plan else rec.get("plan_id"),
                               current_period_end=to_utc_iso(datetime.fromtimestamp(end, timezone.utc)) if isinstance(end, int) else rec.get("current_period_end"))
                    if (obj.get("metadata") or {}).get("member_id") and not rec.get("member_id"):
                        rec["member_id"] = obj["metadata"]["member_id"]
                    if status in LAPSED:
                        outcomes.append(self._purge(rec, f"subscription {status}"))
                    elif status in ACTIVE and plan is not None:
                        outcomes.append(self._restore(rec))
                        outcomes.append(self._sync_level(rec, plan))
                elif etype == "invoice.payment_failed":
                    rec["status"] = "past_due"
                    outcomes.append(self._purge(rec, "invoice payment failed"))
                elif etype in ("invoice.paid", "invoice.payment_succeeded"):
                    rec["status"] = "active"
                    outcomes.append(self._restore(rec))
                else:
                    outcomes.append("ignored")
            except IdentityError as exc:
                outcomes.append(f"identity refused: {exc}")
            rec["last_event"] = {"id": eid, "type": etype}
            outcome = "; ".join(o for o in outcomes if o) or "recorded"
            self._audit("billing.event", {"event_id": eid, "type": etype, "subscription_id": sub_id,
                                          "member_id": rec.get("member_id"), "outcome": outcome})
            return {"event_id": eid, "subscription_id": sub_id, "outcome": outcome, "record": dict(rec)}

    # -- views ----------------------------------------------------------------------
    def record_for_member(self, member_id: str) -> dict[str, Any] | None:
        data = self.store.read()
        recs = list(data["subscriptions"].values())
        for r in recs:
            self._link(r)
        mine = [r for r in recs if r.get("member_id") == member_id]
        return sorted(mine, key=lambda r: (r.get("status") in ACTIVE, r.get("current_period_end") or ""))[-1] if mine else None

    def all_records(self) -> list[dict[str, Any]]:
        recs = list(self.store.read()["subscriptions"].values())
        for r in recs:
            self._link(r)
        return recs


__all__ = ["BillingManager", "ACTIVE", "LAPSED"]

