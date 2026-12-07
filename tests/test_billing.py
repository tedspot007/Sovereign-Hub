"""Commercialization Layer: subscriptions -> invites, levels and the Payment-Purge."""
import json
from datetime import timedelta

import pytest

from backend.api.service import Config, SovereignService
from backend.billing.mailer import OutboxMailer
from backend.billing.plans import default_plans
from backend.billing.stripe import form_encode, sign_webhook
from backend.common import signing
from backend.executor.sober_executor import VetoException
from backend.vault.mandates import mandate_profiles

from .test_identity import Person
from .test_sober import NOW, action, clock, codes, state

PRICES = {"SOVEREIGN_STRIPE_PRICE_SENTRY": "price_sentry", "SOVEREIGN_STRIPE_PRICE_GOVERNOR": "price_governor",
          "SOVEREIGN_STRIPE_PRICE_SOVEREIGN": "price_sovereign"}
WHSEC = "whsec_test_secret"


class FakeStripe:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), (body or b"").decode()))
        if self.fail:
            return 402, json.dumps({"error": {"message": self.fail}}).encode()
        if url.endswith("/checkout/sessions"):
            return 200, json.dumps({"id": f"cs_test_{len(self.calls)}", "url": "https://checkout.stripe.com/c/pay/cs_test"}).encode()
        if "/subscriptions/" in url and method == "GET":
            return 200, json.dumps({"id": url.rsplit("/", 1)[1], "items": {"data": [{"id": "si_1"}]}}).encode()
        return 200, json.dumps({"id": url.rsplit("/", 1)[1], "status": "active"}).encode()


class Env:
    def __init__(self, tmp_path):
        self.stripe = FakeStripe()
        self.outbox = OutboxMailer(tmp_path / "outbox")
        self.svc = SovereignService(Config(data_dir=tmp_path / "hub", stripe_secret_key="sk_test_x", stripe_webhook_secret=WHSEC,
                                           public_url="https://hub.example", plans=default_plans(PRICES)),
                                    clock=clock, stripe_transport=self.stripe, mailer=self.outbox)
        for m in mandate_profiles()["universal"] + mandate_profiles()["software"]:
            self.svc.vault.commit(m, "GENESIS")
        self.svc.halt.set(False, "armed", "T")
        self.founders = [Person(n) for n in ("Ada Okafor", "Bo Lindqvist", "Cy Haddad")]
        for p in self.founders:
            p.register(self.svc, self.svc.members.bootstrap_invite(4, "founder", 3600)[0])
            p.login(self.svc)
        self.svc.vault.establish_policy({"threshold": 2, "signers": [{"operator_id": p.id, "public_key": p.pub}
                                                                     for p in self.founders]}, "GENESIS")
        self.n = 0

    def hook(self, etype, obj, *, t=None, secret=WHSEC, event_id=None):
        self.n += 1
        raw = json.dumps({"id": event_id or f"evt_{self.n}", "type": etype, "data": {"object": obj}}).encode()
        return self.svc.billing_webhook(raw, sign_webhook(raw, secret, t or int(NOW.timestamp())))

    def paid(self, sub, plan, email=None, member_id=None):
        md = {"plan_id": plan, **({"member_id": member_id} if member_id else {})}
        return self.hook("checkout.session.completed", {"object": "checkout.session", "mode": "subscription",
                                                        "subscription": sub, "customer": "cus_" + sub,
                                                        "customer_details": {"email": email}, "metadata": md})

    def sub(self, sub, price, status="active", etype="customer.subscription.updated"):
        return self.hook(etype, {"object": "subscription", "id": sub, "customer": "cus_" + sub, "status": status,
                                 "current_period_end": int((NOW + timedelta(days=30)).timestamp()),
                                 "items": {"data": [{"id": "si_1", "price": {"id": price}}]}})

    def invoice(self, sub, paid):
        return self.hook("invoice.paid" if paid else "invoice.payment_failed", {"object": "invoice", "subscription": sub})

    def mail(self):
        return [json.loads(p.read_text()) for p in sorted(self.outbox.dir.glob("*.json"), key=lambda p: p.stat().st_mtime)]

    def token_from_last_mail(self):
        body = self.mail()[-1]["body"]
        return next(w for w in body.split() if w.startswith("sov_inv_"))

    def approve_all(self, pid, n=2):
        out = None
        for p in self.founders[:n]:
            out = self.svc.approve(p.session, {"proposal_id": pid, "signature": signing.sign(p.key, signing.PROPOSAL, pid)})
        return out


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def subscribe(env, plan, sub="sub_1", name="Dee Marsh", email="dee@example.com"):
    """Visitor pays -> invite emailed -> registers with their own key."""
    assert env.paid(sub, plan, email=email)[0] == 200
    p = Person(name)
    assert p.register(env.svc, env.token_from_last_mail())[0] == 201
    p.login(env.svc)
    env.sub(sub, PRICES[f"SOVEREIGN_STRIPE_PRICE_{plan.upper()}"])
    return p


# -- plans and checkout ------------------------------------------------------------------
def test_plans_map_to_levels(env):
    status, out = env.svc.billing_plans()
    assert [(p["name"], p["price"], p["level"], p["quorum_approved"]) for p in out["plans"]] == [
        ("Sentry", "$10", 1, False), ("Governor", "$25", 2, False), ("Sovereign", "$50", 4, True)]


def test_checkout_for_visitors(env):
    assert env.svc.billing_checkout(None, {"plan_id": "governor"})[0] == 422            # email required
    assert env.svc.billing_checkout(None, {"plan_id": "platinum", "email": "a@b.co"})[0] == 422
    status, out = env.svc.billing_checkout(None, {"plan_id": "governor", "email": "dee@example.com"})
    assert status == 201 and out["checkout_url"].startswith("https://checkout.stripe.com/")
    method, url, headers, body = env.stripe.calls[-1]
    assert url.endswith("/v1/checkout/sessions") and headers["Authorization"] == "Bearer sk_test_x"
    assert "line_items%5B0%5D%5Bprice%5D=price_governor" not in body  # brackets stay literal
    assert "line_items[0][price]=price_governor" in body and "metadata[plan_id]=governor" in body
    assert "customer_email=dee%40example.com" in body and "Idempotency-Key" in headers
    env.stripe.fail = "Your card was declined"
    assert env.svc.billing_checkout(None, {"plan_id": "governor", "email": "x@example.com"})[0] == 502


def test_form_encoding_matches_stripe():
    assert form_encode({"a": {"b": [{"c": 1}, "x"]}, "d": True}) == [("a[b][0][c]", "1"), ("a[b][1]", "x"), ("d", "true")]


# -- webhook security ------------------------------------------------------------------------
def test_webhooks_must_be_signed_fresh_and_unique(env):
    assert env.hook("invoice.paid", {"subscription": "sub_x"}, secret="whsec_wrong")[0] == 400
    assert env.hook("invoice.paid", {"subscription": "sub_x"}, t=int(NOW.timestamp()) - 3600)[0] == 400
    assert env.svc.billing_webhook(b"{}", None)[0] == 400
    assert env.hook("invoice.paid", {"subscription": "sub_x"}, event_id="evt_same")[0] == 200
    status, out = env.hook("invoice.paid", {"subscription": "sub_x"}, event_id="evt_same")
    assert status == 200 and out["duplicate"] is True


# -- auto-onboarding ----------------------------------------------------------------------------
def test_payment_issues_and_emails_an_invite(env):
    status, out = env.paid("sub_1", "governor", email="dee@example.com")
    assert status == 200 and "emailed (open)" in out["outcome"]
    mail = env.mail()[-1]
    assert mail["to"] == "dee@example.com" and "https://hub.example/initiate" in mail["body"]
    tok = env.token_from_last_mail()
    assert env.svc.identity_inspect({"invite_token": tok})[1]["level"] == 2
    assert tok not in json.dumps(env.svc.billing.store.read())  # the token is never stored by billing
    dee = Person("Dee Marsh")
    assert dee.register(env.svc, tok)[0] == 201
    dee.login(env.svc)
    env.sub("sub_1", "price_governor")
    me = env.svc.billing_me(dee.session)[1]
    assert (me["plan"]["name"], me["subscription"]["status"], me["level"]) == ("Governor", "active", 2)
    assert me["subscription"]["current_period_end"].startswith("2027-01-06") and [u["name"] for u in me["upgrades"]] == ["Sovereign"]


def test_sovereign_purchase_waits_for_the_quorum(env):
    _, out = env.paid("sub_9", "sovereign", email="eve@example.com")
    assert "pending_quorum" in out["outcome"]
    tok = env.token_from_last_mail()
    assert "opens when the existing signers approve" in env.mail()[-1]["body"]
    assert env.svc.identity_inspect({"invite_token": tok})[0] == 404
    pid = out["record"]["proposal_id"]
    assert env.approve_all(pid)[0] == 201
    eve = Person("Eve Ruiz")
    assert eve.register(env.svc, tok)[0] == 201
    assert env.svc.members.state().members[eve.id].level == 4


# -- level changes follow the plan ---------------------------------------------------------------
def test_plan_changes_within_l1_l2_apply_at_once(env):
    dee = subscribe(env, "sentry")
    assert env.svc.members.state().members[dee.id].level == 1
    env.sub("sub_1", "price_governor")
    assert env.svc.members.state().members[dee.id].level == 2
    env.sub("sub_1", "price_sentry")
    assert env.svc.members.state().members[dee.id].level == 1


def test_upgrade_to_sovereign_is_proposed_not_granted(env):
    dee = subscribe(env, "governor")
    assert env.svc.billing_upgrade(dee.session, {"plan_id": "sentry"})[0] == 422   # not an upgrade
    status, out = env.svc.billing_upgrade(dee.session, {"plan_id": "sovereign"})
    assert status == 202 and "quorum" in out["note"]
    assert any(c[0] == "POST" and "/subscriptions/sub_1" in c[1] and "items[0][price]=price_sovereign" in c[3]
               for c in env.stripe.calls)
    _, res = env.sub("sub_1", "price_sovereign")
    assert "proposed to the quorum" in res["outcome"]
    assert env.svc.members.state().members[dee.id].level == 2               # paid, not yet granted
    assert "awaiting_quorum" in env.svc.billing_me(dee.session)[1]["subscription"]["flags"]
    env.sub("sub_1", "price_sovereign")                                     # repeated webhooks: one proposal
    assert len([p for p in env.svc.proposals.all() if p["kind"] == "identity.level"]) == 1
    assert env.approve_all(res["record"]["proposal_id"])[0] == 201
    assert env.svc.members.state().members[dee.id].level == 4


# -- the Payment-Purge -------------------------------------------------------------------------
def test_payment_failure_purges_instantly_without_touching_the_vault(env):
    dee = subscribe(env, "governor")
    head = env.svc.vault.head()
    _, out = env.invoice("sub_1", paid=False)
    assert "Payment-Purge" in out["outcome"]
    assert env.svc.identity_whoami(dee.session)[0] == 401
    with pytest.raises(VetoException) as e:
        env.svc.executor.execute(action(), state(), None, None, actor=dee.id)
    assert codes(e) == {"MEMBER_REVOKED"}
    assert env.svc.vault.head() == head and env.svc.vault.verify() and env.svc.members.verify()
    assert env.svc.audit.verify()


@pytest.mark.parametrize("status", ["past_due", "unpaid", "canceled"])
def test_lapsed_subscriptions_purge(env, status):
    dee = subscribe(env, "sentry")
    env.sub("sub_1", "price_sentry", status=status)
    assert not env.svc.members.state().members[dee.id].active


def test_cancelled_subscription_purges(env):
    dee = subscribe(env, "sentry")
    env.sub("sub_1", "price_sentry", etype="customer.subscription.deleted")
    assert not env.svc.members.state().members[dee.id].active


def test_paying_again_restores_l1_l2_but_never_a_security_purge(env):
    dee = subscribe(env, "governor")
    env.invoice("sub_1", paid=False)
    _, out = env.invoice("sub_1", paid=True)
    assert "restored" in out["outcome"] and dee.login(env.svc)[0] == 200
    env.svc.identity_revoke(env.founders[0].session, {"member_id": dee.id, "reason": "leaked key"})
    _, out = env.invoice("sub_1", paid=True)
    assert "security purge" in out["outcome"]
    assert not env.svc.members.state().members[dee.id].active


def test_lapse_before_registration_withdraws_the_invite(env):
    env.paid("sub_2", "governor", email="late@example.com")
    tok = env.token_from_last_mail()
    _, out = env.invoice("sub_2", paid=False)
    assert "invite cancelled" in out["outcome"]
    assert Person("Late").register(env.svc, tok)[0] == 422


def test_l4_payment_purge_cannot_strand_the_quorum(env):
    ada, bo, cy = env.founders
    for i, p in enumerate((bo, cy)):  # founders subscribe while signed in: billing links their Sovereign IDs
        env.paid(f"sub_f{i}", "sovereign", member_id=p.id)
    _, out = env.invoice("sub_f0", paid=False)
    assert "Payment-Purge" in out["outcome"]                               # Bo out: Ada and Cy still make 2 of 3
    _, out = env.invoice("sub_f1", paid=False)
    assert "BLOCKED" in out["outcome"]                                     # Cy out would leave 1
    assert env.svc.members.state().members[cy.id].active
    status, ov = env.svc.billing_overview(ada.session)
    assert status == 200 and ov["purge_blocked"] == ["sub_f1"]
    assert any(e.kind == "billing.purge_blocked" for e in env.svc.audit.entries())
    _, out = env.invoice("sub_f0", paid=True)
    assert "reinstatement proposed" in out["outcome"]                      # L4 comes back only by quorum


def test_every_webhook_is_on_the_audit_chain(env):
    subscribe(env, "sentry")
    env.invoice("sub_1", paid=False)
    rows = [e.payload for e in env.svc.audit.entries() if e.kind == "billing.event"]
    assert [r["type"] for r in rows] == ["checkout.session.completed", "customer.subscription.updated",
                                         "invoice.payment_failed"]
    assert env.svc.billing_overview(env.founders[0].session)[0] == 200
