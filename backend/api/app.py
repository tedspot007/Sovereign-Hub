"""FastAPI bindings for the Sovereign Hub.

Run:  uvicorn backend.api.app:app --host 127.0.0.1 --port 8700
Auth: Authorization: Bearer <operator token>

HTTP 409 from /api/executor/execute is a VETO. The HUD treats any 409 with
{"veto": true} as the trigger for the red-alert Veto Sequence.
"""
from __future__ import annotations

from typing import Any

from fastapi import Body, FastAPI, Header
from fastapi.responses import JSONResponse

from .service import Config, SovereignService


def _token(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def create_app(service: SovereignService | None = None) -> FastAPI:
    svc = service or SovereignService(Config.from_env())
    app = FastAPI(title="Sovereign Hub", version="1.0.0")

    def reply(result: tuple[int, dict[str, Any]]) -> JSONResponse:
        status, body = result
        return JSONResponse(status_code=status, content=body)

    @app.post("/api/vault/commit")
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

    @app.post("/api/analyst/conviction")
    def conviction(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.conviction(_token(authorization), body))

    @app.post("/api/executor/execute")
    def execute(body: dict = Body(...), authorization: str | None = Header(None)):
        return reply(svc.execute(_token(authorization), body))

    return app


app = create_app()
