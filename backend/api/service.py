"""Framework-free request handlers. Each returns (http_status, json_body).

app.py binds these to FastAPI routes; keeping them here means the full API
behaviour is testable without a web server.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable

from ..analyst.conviction import ConvictionInputs, SignalError, score_conviction
from ..executor.sober_executor import (AuditUnavailable, Broker, MarketSnapshot, OrderIntent,
                                       SoberExecutor, VetoException)
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault
from ..vault.hash_chain import ChainIntegrityError, HashChain
from ..vault.mandates import MandateError
from .auth import L1_OBSERVE, L3_EXECUTE, L4_SOVEREIGN, Operator, OperatorRegistry

Response = tuple[int, dict[str, Any]]


@dataclass
class Config:
    data_dir: Path
    min_conviction: Decimal = Decimal(60)
    max_snapshot_age_s: float = 5.0

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            data_dir=Path(os.environ.get("SOVEREIGN_DATA_DIR", "./var/sovereign")),
            min_conviction=Decimal(os.environ.get("SOVEREIGN_MIN_CONVICTION", "60")),
            max_snapshot_age_s=float(os.environ.get("SOVEREIGN_MAX_SNAPSHOT_AGE_S", "5")),
        )


class SovereignService:
    def __init__(self, config: Config, broker: Broker | None = None, clock: Callable | None = None):
        kw = {"clock": clock} if clock else {}
        d = config.data_dir
        self.audit = HashChain(d / "audit.jsonl", **kw)
        self.vault = ColdVault(d / "vault.jsonl", **kw)
        self.halt = HaltSwitch(d / "halt.json", audit=self.audit, **kw)
        self.operators = OperatorRegistry(d / "operators.json")
        self.executor = SoberExecutor(
            self.vault, self.halt, self.audit, broker,
            min_conviction=config.min_conviction,
            max_snapshot_age=timedelta(seconds=config.max_snapshot_age_s), **kw,
        )

    # -- auth ---------------------------------------------------------------
    def _auth(self, token: str | None, level: int) -> Operator | Response:
        op = self.operators.authenticate(token)
        if op is None:
            return 401, {"error": "unauthenticated"}
        if op.level < level:
            return 403, {"error": f"requires L{level}", "operator_level": op.level}
        return op

    # -- vault --------------------------------------------------------------
    def vault_commit(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        try:
            entry = self.vault.commit(body.get("mandate", {}), op.operator_id)
        except MandateError as exc:
            return 422, {"error": "mandate rejected", "detail": str(exc)}
        except ChainIntegrityError as exc:
            return 503, {"error": "vault integrity failure; commits refused", "detail": str(exc)}
        return 201, {"committed": True, "mandate_id": entry.payload["mandate_id"], "seq": entry.seq,
                     "vault_hash": entry.hash, "prev_hash": entry.prev_hash, "committed_at": entry.committed_at,
                     "operator_id": entry.operator_id}

    def vault_revoke(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        try:
            entry = self.vault.revoke(str(body.get("mandate_id", "")), str(body.get("reason", "")), op.operator_id)
        except MandateError as exc:
            return 422, {"error": str(exc)}
        except ChainIntegrityError as exc:
            return 503, {"error": "vault integrity failure", "detail": str(exc)}
        return 201, {"revoked": True, "seq": entry.seq, "vault_hash": entry.hash, "prev_hash": entry.prev_hash}

    def vault_state(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            mandates = self.vault.active_mandates()
            return 200, {"verified": True, "head": self.vault.head(),
                         "mandates": [m.to_payload() for m in mandates.values()]}
        except ChainIntegrityError as exc:
            return 503, {"verified": False, "error": str(exc)}

    # -- system -------------------------------------------------------------
    def system_status(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        vault_ok, audit_ok = self.vault.verify(), self.audit.verify()
        head = self.vault.head() if vault_ok else None
        return 200, {"system_halt": self.halt.state(), "vault_verified": vault_ok,
                     "audit_verified": audit_ok, "vault_head": head}

    def system_halt(self, token: str | None, body: dict[str, Any]) -> Response:
        halted = body.get("halted")
        if not isinstance(halted, bool):
            return 422, {"error": "halted must be true or false"}
        # Stopping is cheap; restarting is sovereign.
        op = self._auth(token, L1_OBSERVE if halted else L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        if not halted and not self.vault.verify():
            return 409, {"error": "cannot disengage kill switch while the vault fails verification"}
        try:
            state = self.halt.set(halted, str(body.get("reason", "")), op.operator_id)
        except Exception as exc:  # noqa: BLE001
            return 503, {"error": f"halt state not changed: {type(exc).__name__}"}
        return 200, {"system_halt": state}

    # -- analyst ------------------------------------------------------------
    def conviction(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            result = score_conviction(ConvictionInputs.from_dict(body))
        except SignalError as exc:
            return 422, {"error": "signals rejected", "detail": str(exc)}
        out = result.to_dict()
        out["min_conviction"] = format(self.executor._min_conviction, "f")
        out["passes_floor"] = result.score >= self.executor._min_conviction
        return 200, out

    # -- executor -----------------------------------------------------------
    def execute(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L3_EXECUTE)
        if not isinstance(op, Operator):
            return op
        try:
            order = OrderIntent.from_dict(body.get("order", {}))
            snapshot = MarketSnapshot.from_dict(body.get("snapshot", {}))
        except (KeyError, ValueError, TypeError) as exc:
            return 422, {"error": "order or snapshot malformed", "detail": str(exc)}
        try:
            receipt = self.executor.execute(order, snapshot, body.get("signals", {}))
        except VetoException as veto:
            return 409, veto.to_dict()
        except AuditUnavailable as exc:
            return 503, {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - broker failure after approval
            return 502, {"error": f"broker submission failed: {type(exc).__name__}"}
        return 200, receipt.to_dict()
