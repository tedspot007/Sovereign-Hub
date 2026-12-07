"""FastAPI bindings for the Sovereign Hub.

Run:  uvicorn backend.api.app:app --host 127.0.0.1 --port 8700
Auth: Authorization: Bearer <operator token>

HTTP 409 from /api/executor/execute is a VETO.
/api/executor/preflight runs the same checklist without recording or acting. The HUD treats any 409 with
{"veto": true} as the trigger for the red-alert Veto Sequence.
"""
from __future__ import annotations

from typing import Any

from pathlib import Path

from fastapi import Body, FastAPI, Header, Request
from fastapi.responses import FileResponse, JSONResponse

from .service import Config, SovereignService

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def _token(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def create_app(service: SovereignService | None = None) -> FastAPI:
    svc = service or SovereignService(Config.from_env())
    app = FastAPI(title="Sovereign Hub · General Governance Engine", version="2.0.0")

    def reply(result: tuple[int, dict[str, Any]]) -> JSONResponse:
        status, body = result
        return JSONResponse(status_code=status, content=body)

    @app.get("/api/schema")
    def schema(authorization: str | None = Header(None)):
        return reply(svc.schema(_token(authorization)))

    @app.post("/api/vault/validate")
    def vault_validate(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.vault_validate(_token(authorization), body))

    @app.post("/api/governance/propose")
    def propose(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.propose(_token(authorization), body))

    @app.post("/api/governance/approve")
    def approve(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.approve(_token(authorization), body))

    @app.get("/api/governance/proposals")
    def proposals(authorization: str | None = Header(None)):
        return reply(svc.list_proposals(_token(authorization)))

    @app.post("/api/mesh/event")  # authenticated by the project's signature, not a token
    def mesh_event(body: dict = Body(...)):
        return reply(svc.mesh_event(body))

    @app.post("/api/truth/check")
    def truth_check(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.truth_check(_token(authorization), body))

    @app.get("/api/truth/facts")
    def truth_facts(subject: str | None = None, authorization: str | None = Header(None)):
        return reply(svc.truth_facts(_token(authorization), subject))

    @app.get("/api/truth/log")
    def truth_log(limit: int = 100, authorization: str | None = Header(None)):
        return reply(svc.truth_log(_token(authorization), limit))

    # -- Identity Suite --------------------------------------------------------------
    @app.post("/api/identity/invites")
    def identity_invite(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.identity_invite(_token(authorization), body))

    @app.post("/api/identity/inspect")  # the invite token is the credential
    def identity_inspect(body: dict = Body(...)):
        return reply(svc.identity_inspect(body))

    @app.post("/api/identity/register")  # invite token + proof of key possession
    def identity_register(body: dict = Body(...)):
        return reply(svc.identity_register(body))

    @app.post("/api/identity/challenge")
    def identity_challenge(body: dict = Body(...)):
        return reply(svc.identity_challenge(body))

    @app.post("/api/identity/login")
    def identity_login(body: dict = Body(...)):
        return reply(svc.identity_login(body))

    @app.post("/api/identity/logout")
    def identity_logout(authorization: str | None = Header(None)):
        return reply(svc.identity_logout(_token(authorization)))

    @app.get("/api/identity/whoami")
    def identity_whoami(authorization: str | None = Header(None)):
        return reply(svc.identity_whoami(_token(authorization)))

    @app.get("/api/identity/members")
    def identity_members(authorization: str | None = Header(None)):
        return reply(svc.identity_members(_token(authorization)))

    @app.post("/api/identity/level")
    def identity_level(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.identity_level(_token(authorization), body))

    @app.post("/api/identity/revoke")
    def identity_revoke(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.identity_revoke(_token(authorization), body))

    @app.get("/api/identity/members/{member_id}/audit")
    def identity_member_audit(member_id: str, authorization: str | None = Header(None)):
        return reply(svc.identity_member_audit(_token(authorization), member_id))

    # -- Commercialization Layer ---------------------------------------------------
    @app.get("/api/billing/plans")
    def billing_plans():
        return reply(svc.billing_plans())

    @app.post("/api/billing/checkout")
    def billing_checkout(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.billing_checkout(_token(authorization), body))

    @app.post("/api/billing/webhook")  # authenticated by the Stripe-Signature header over the raw body
    async def billing_webhook(request: Request):
        return reply(svc.billing_webhook(await request.body(), request.headers.get("stripe-signature")))

    @app.get("/api/billing/me")
    def billing_me(authorization: str | None = Header(None)):
        return reply(svc.billing_me(_token(authorization)))

    @app.post("/api/billing/upgrade")
    def billing_upgrade(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.billing_upgrade(_token(authorization), body))

    @app.get("/api/billing/overview")
    def billing_overview(authorization: str | None = Header(None)):
        return reply(svc.billing_overview(_token(authorization)))

    @app.get("/id-core.js")
    def id_core():
        return FileResponse(FRONTEND / "id-core.js", media_type="text/javascript")

    @app.get("/initiate")
    def initiate_page():
        return FileResponse(FRONTEND / "initiation.html", media_type="text/html")

    @app.get("/registry")
    def registry_page():
        return FileResponse(FRONTEND / "registry.html", media_type="text/html")

    @app.get("/api/mesh")
    def mesh_status(authorization: str | None = Header(None)):
        return reply(svc.mesh_status(_token(authorization)))

    @app.post("/api/vault/commit")  # single-operator; refused (409) once a quorum policy exists
    def vault_commit(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.vault_commit(_token(authorization), body))

    @app.post("/api/vault/revoke")
    def vault_revoke(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.vault_revoke(_token(authorization), body))

    @app.get("/api/vault")
    def vault_state(authorization: str | None = Header(None)):
        return reply(svc.vault_state(_token(authorization)))

    @app.get("/api/system/status")
    def system_status(authorization: str | None = Header(None)):
        return reply(svc.system_status(_token(authorization)))

    @app.post("/api/system/halt")
    def system_halt(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.system_halt(_token(authorization), body))

    @app.get("/command-center")
    def command_center():
        # Served from the same origin so the HUD needs no CORS and runs in a
        # secure context on localhost (required for in-browser hash checks).
        return FileResponse(FRONTEND / "command-center.html", media_type="text/html")

    @app.get("/sovereignClient.js")
    def client_js():
        return FileResponse(FRONTEND / "sovereignClient.js", media_type="text/javascript")

    @app.post("/api/analyst/evidence")
    def evidence(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.evidence(_token(authorization), body))

    @app.post("/api/analyst/conviction")  # finance shortcut, kept for existing clients
    def conviction(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.conviction(_token(authorization), body))

    @app.post("/api/executor/preflight")
    def preflight(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.preflight(_token(authorization), body))

    @app.post("/api/executor/execute")
    def execute(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.execute(_token(authorization), body))

    return app


app = create_app()
