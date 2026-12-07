"""Zero-dependency local server: the same handlers as backend/api/app.py, on the
standard library. For demos and browser tests on a machine without FastAPI.
Not for production (single process, no TLS).

    SOVEREIGN_DATA_DIR=./var/dev python -m scripts.dev_server --port 8700
"""
from __future__ import annotations

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from backend.api.service import Config, SovereignService

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"
PAGES = {"/command-center": "command-center.html", "/registry": "registry.html", "/initiate": "initiation.html",
         "/id-core.js": "id-core.js", "/sovereignClient.js": "sovereignClient.js"}


def make_handler(svc: SovereignService):
    T = lambda h: h[7:].strip() if h and h.lower().startswith("bearer ") else None  # noqa: E731
    POST = {
        "/api/governance/propose": lambda t, b: svc.propose(t, b), "/api/governance/approve": lambda t, b: svc.approve(t, b),
        "/api/vault/validate": lambda t, b: svc.vault_validate(t, b), "/api/vault/commit": lambda t, b: svc.vault_commit(t, b),
        "/api/vault/revoke": lambda t, b: svc.vault_revoke(t, b), "/api/system/halt": lambda t, b: svc.system_halt(t, b),
        "/api/analyst/evidence": lambda t, b: svc.evidence(t, b), "/api/analyst/conviction": lambda t, b: svc.conviction(t, b),
        "/api/executor/preflight": lambda t, b: svc.preflight(t, b), "/api/executor/execute": lambda t, b: svc.execute(t, b),
        "/api/truth/check": lambda t, b: svc.truth_check(t, b), "/api/mesh/event": lambda t, b: svc.mesh_event(b),
        "/api/identity/invites": lambda t, b: svc.identity_invite(t, b), "/api/identity/inspect": lambda t, b: svc.identity_inspect(b),
        "/api/identity/register": lambda t, b: svc.identity_register(b), "/api/identity/challenge": lambda t, b: svc.identity_challenge(b),
        "/api/identity/login": lambda t, b: svc.identity_login(b), "/api/identity/logout": lambda t, b: svc.identity_logout(t),
        "/api/identity/level": lambda t, b: svc.identity_level(t, b), "/api/identity/revoke": lambda t, b: svc.identity_revoke(t, b),
        "/api/billing/checkout": lambda t, b: svc.billing_checkout(t, b), "/api/billing/upgrade": lambda t, b: svc.billing_upgrade(t, b),
    }
    GET = {
        "/api/schema": svc.schema, "/api/vault": svc.vault_state, "/api/system/status": svc.system_status,
        "/api/governance/proposals": svc.list_proposals, "/api/mesh": svc.mesh_status, "/api/truth/log": svc.truth_log,
        "/api/identity/whoami": svc.identity_whoami, "/api/identity/members": svc.identity_members,
        "/api/billing/me": svc.billing_me, "/api/billing/overview": svc.billing_overview,
    }

    class H(BaseHTTPRequestHandler):
        def _send(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            u = urlsplit(self.path)
            tok = T(self.headers.get("Authorization"))
            if u.path in PAGES:
                f = FRONTEND / PAGES[u.path]
                return self._send(200, f.read_bytes(), "text/javascript" if f.suffix == ".js" else "text/html")
            if u.path == "/api/billing/plans":
                return self._send(*svc.billing_plans())
            if u.path in GET:
                return self._send(*GET[u.path](tok))
            if u.path == "/api/truth/facts":
                return self._send(*svc.truth_facts(tok, parse_qs(u.query).get("subject", [None])[0]))
            m = re.fullmatch(r"/api/identity/members/([^/]+)/audit", u.path)
            if m:
                return self._send(*svc.identity_member_audit(tok, m.group(1)))
            self._send(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            u = urlsplit(self.path)
            if u.path == "/api/billing/webhook":
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                return self._send(*svc.billing_webhook(raw, self.headers.get("Stripe-Signature")))
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            except ValueError:
                return self._send(400, {"error": "body must be JSON"})
            if u.path not in POST or not isinstance(body, dict):
                return self._send(404, {"error": "not found"})
            self._send(*POST[u.path](T(self.headers.get("Authorization")), body))

        def log_message(self, *a):  # quiet
            pass

    return H


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8700)
    args = ap.parse_args()
    svc = SovereignService(Config.from_env())
    print(f"Sovereign Hub dev server on http://127.0.0.1:{args.port}/registry")
    ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(svc)).serve_forever()


if __name__ == "__main__":
    main()
