"""Minimal Stripe client and webhook verification (no SDK dependency).

Webhook signatures follow Stripe's documented scheme: the Stripe-Signature
header carries t=<unix time> and one or more v1=<hex>, where v1 is
HMAC-SHA256(webhook secret, "<t>.<raw body>"). Events older than the
tolerance are refused, so a captured webhook cannot be replayed later.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import quote

API = "https://api.stripe.com/v1"
TOLERANCE_S = 300


class StripeError(Exception):
    pass


class SignatureError(Exception):
    pass


def verify_webhook(payload: bytes, header: str | None, secret: str, now: float, tolerance: int = TOLERANCE_S) -> dict:
    if not secret:
        raise SignatureError("webhook secret not configured")
    if not header:
        raise SignatureError("Stripe-Signature header missing")
    parts: dict[str, list[str]] = {}
    for item in header.split(","):
        k, _, v = item.strip().partition("=")
        parts.setdefault(k, []).append(v)
    try:
        t = int(parts["t"][0])
    except (KeyError, ValueError) as exc:
        raise SignatureError("timestamp missing") from exc
    expected = hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, v) for v in parts.get("v1", [])):
        raise SignatureError("signature does not match")
    if abs(now - t) > tolerance:
        raise SignatureError("timestamp outside tolerance")
    try:
        event = json.loads(payload)
    except ValueError as exc:
        raise SignatureError("payload is not JSON") from exc
    if not isinstance(event, dict) or not isinstance(event.get("id"), str) or not isinstance(event.get("type"), str):
        raise SignatureError("not a Stripe event")
    return event


def sign_webhook(payload: bytes, secret: str, t: int) -> str:
    """What Stripe sends; used by tests and local tooling."""
    return f"t={t},v1=" + hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()


def form_encode(params: Mapping[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Stripe's nested form encoding: a[b][0][c]=v."""
    out: list[tuple[str, str]] = []
    for k, v in params.items():
        key = f"{prefix}[{k}]" if prefix else str(k)
        if isinstance(v, Mapping):
            out += form_encode(v, key)
        elif isinstance(v, (list, tuple)):
            for i, item in enumerate(v):
                out += form_encode(item, f"{key}[{i}]") if isinstance(item, Mapping) else [(f"{key}[{i}]", str(item))]
        elif isinstance(v, bool):
            out.append((key, "true" if v else "false"))
        elif v is not None:
            out.append((key, str(v)))
    return out


class Transport(Protocol):
    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]: ...


def urllib_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(1_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(100_000)


class StripeClient:
    def __init__(self, secret_key: str, transport: Callable[..., tuple[int, bytes]] = urllib_transport):
        self._key = secret_key
        self._t = transport

    def _call(self, method: str, path: str, params: Mapping[str, Any] | None = None,
              idempotency_key: str | None = None) -> dict:
        if not self._key:
            raise StripeError("STRIPE secret key not configured")
        headers = {"Authorization": f"Bearer {self._key}", "Stripe-Version": "2024-06-20"}
        body = None
        if params is not None:
            body = "&".join(f"{quote(k, safe='[]')}={quote(v, safe='')}" for k, v in form_encode(params)).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        status, raw = self._t(method, API + path, headers, body)
        try:
            data = json.loads(raw or b"{}")
        except ValueError as exc:
            raise StripeError(f"Stripe returned non-JSON (HTTP {status})") from exc
        if status >= 400:
            raise StripeError((data.get("error") or {}).get("message", f"HTTP {status}"))
        return data

    def create_checkout_session(self, *, price_id: str, success_url: str, cancel_url: str, email: str | None,
                                customer: str | None, metadata: Mapping[str, str], idempotency_key: str) -> dict:
        params: dict[str, Any] = {"mode": "subscription", "line_items": [{"price": price_id, "quantity": 1}],
                                  "success_url": success_url, "cancel_url": cancel_url, "metadata": dict(metadata),
                                  "subscription_data": {"metadata": dict(metadata)}}
        if customer:
            params["customer"] = customer
        elif email:
            params["customer_email"] = email
        return self._call("POST", "/checkout/sessions", params, idempotency_key)

    def change_subscription_price(self, subscription_id: str, price_id: str, metadata: Mapping[str, str]) -> dict:
        sub = self._call("GET", f"/subscriptions/{quote(subscription_id, safe='')}")
        items = ((sub.get("items") or {}).get("data") or [])
        if not items:
            raise StripeError("subscription has no items")
        return self._call("POST", f"/subscriptions/{quote(subscription_id, safe='')}", {
            "items": [{"id": items[0]["id"], "price": price_id}], "proration_behavior": "create_prorations",
            "metadata": dict(metadata)})
