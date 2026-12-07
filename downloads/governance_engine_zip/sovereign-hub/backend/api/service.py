"""Framework-free request handlers. Each returns (http_status, json_body).

app.py binds these to FastAPI routes; keeping them here means the full API
behaviour is testable without a web server.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

from ..analyst.conviction import MODEL_VERSION as CONVICTION_MODEL
from ..analyst.evidence import EvidenceError, evaluate_evidence, list_models
from ..executor.sober_executor import (GATES, Actuator, ActionIntent, AuditUnavailable, SoberExecutor,
                                       StateSnapshot, VetoException)
from ..schema.state import schema_document
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault
from ..vault.hash_chain import ChainIntegrityError, HashChain
from ..vault.mandates import SCHEMA_V2, MandateError, parse_mandate, pattern_matches
from .auth import L1_OBSERVE, L3_EXECUTE, L4_SOVEREIGN, Operator, OperatorRegistry

Response = tuple[int, dict[str, Any]]


@dataclass
class Config:
    data_dir: Path
    max_state_age_s: float = 5.0
    require_evidence_ref: bool = True
    # Verbs allowed through an engaged kill switch (the exit valve), e.g.
    # ("trade.sell", "deploy.rollback"). Empty = the halt stops everything.
    halt_exempt_verbs: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_env(cls) -> "Config":
        exempt = tuple(v.strip() for v in os.environ.get("SOVEREIGN_HALT_EXEMPT_VERBS", "").split(",") if v.strip())
        return cls(
            data_dir=Path(os.environ.get("SOVEREIGN_DATA_DIR", "./var/sovereign")),
            max_state_age_s=float(os.environ.get("SOVEREIGN_MAX_STATE_AGE_S", "5")),
            # Only a test harness should ever set this to 0.
            require_evidence_ref=os.environ.get("SOVEREIGN_REQUIRE_EVIDENCE_REF", "1") != "0",
            halt_exempt_verbs=exempt,
        )


class SovereignService:
    def __init__(self, config: Config, actuator: Actuator | None = None, clock: Callable | None = None):
        kw = {"clock": clock} if clock else {}
        d = config.data_dir
        self.audit = HashChain(d / "audit.jsonl", **kw)
        self.vault = ColdVault(d / "vault.jsonl", **kw)
        self.halt = HaltSwitch(d / "halt.json", audit=self.audit, **kw)
        self.operators = OperatorRegistry(d / "operators.json")
        self.executor = SoberExecutor(
            self.vault, self.halt, self.audit, actuator,
            max_state_age=timedelta(seconds=config.max_state_age_s),
            require_evidence_ref=config.require_evidence_ref,
            halt_exempt_verbs=config.halt_exempt_verbs, **kw,
        )

    # -- auth ---------------------------------------------------------------
    def _auth(self, token: str | None, level: int) -> Operator | Response:
        op = self.operators.authenticate(token)
        if op is None:
            return 401, {"error": "unauthenticated"}
        if op.level < level:
            return 403, {"error": f"requires L{level}", "operator_level": op.level}
        return op

    # -- schema -------------------------------------------------------------
    def schema(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        return 200, {**schema_document(), "mandate_schema": SCHEMA_V2, "gates": list(GATES),
                     "evidence_models": list_models(),
                     "halt_exempt_verbs": list(self.executor.halt_exempt_verbs)}

    # -- vault --------------------------------------------------------------
    def vault_validate(self, token: str | None, body: dict[str, Any]) -> Response:
        """Parse a draft mandate exactly as commit would, without writing it."""
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            m = parse_mandate(body.get("mandate", {}))
        except MandateError as exc:
            return 422, {"valid": False, "detail": str(exc)}
        return 200, {"valid": True, "normalized": m.to_payload(), "rules": [r.describe() for r in m.rules]}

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
                         "mandates": [{**m.to_payload(), "legacy": m.legacy, "rules_text": [r.describe() for r in m.rules]}
                                      for m in mandates.values()]}
        except ChainIntegrityError as exc:
            return 503, {"verified": False, "error": str(exc)}

    # -- system -------------------------------------------------------------
    def system_status(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        vault_ok, audit_ok = self.vault.verify(), self.audit.verify()
        head = self.vault.head() if vault_ok else None
        return 200, {"system_halt": self.halt.state(), "vault_verified": vault_ok, "audit_verified": audit_ok,
                     "vault_head": head, "halt_exempt_verbs": list(self.executor.halt_exempt_verbs)}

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
    def evidence(self, token: str | None, body: dict[str, Any]) -> Response:
        """Score evidence for a subject (entity). Body: {model, subject, inputs}."""
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            result = evaluate_evidence(body.get("model"), body.get("subject"), body.get("inputs"))
        except EvidenceError as exc:
            return 422, {"error": "evidence rejected", "detail": str(exc)}
        return 200, {
            # Everything inside "scorecard" is covered by scorecard_hash.
            "scorecard": result.scorecard,
            "floors": self._floors(str(body.get("subject")), result.score),
            # Send this back with the action; the executor vetoes if it does not match.
            "executor_ref": result.ref(),
        }

    def conviction(self, token: str | None, body: dict[str, Any]) -> Response:
        """Finance shortcut kept for existing clients: signals + ticker -> conviction model."""
        inputs = {k: v for k, v in body.items() if k != "ticker"}
        return self.evidence(token, {"model": CONVICTION_MODEL, "subject": body.get("ticker"), "inputs": inputs})

    def _floors(self, subject: str, score: Any) -> list[dict[str, Any]]:
        """Vault rules on logic.evidence_score that could apply to this subject."""
        try:
            mandates = self.vault.active_mandates()
        except ChainIntegrityError:
            return []
        out = []
        for m in sorted(mandates.values(), key=lambda x: x.mandate_id):
            if not any(pattern_matches(p, subject) for p in m.scope):
                continue
            for r in m.rules:
                if r.field == "logic.evidence_score":
                    out.append({"mandate_id": m.mandate_id, "verbs": list(m.verbs), "rule": r.describe(),
                                "op": r.op, "value": r.limit_repr(), "passes": r.evaluate(score)})
        return out

    # -- executor -----------------------------------------------------------
    def _parse_exec(self, body: dict[str, Any]):
        return (ActionIntent.from_dict(body.get("action")), StateSnapshot.from_dict(body.get("state")),
                body.get("evidence"), body.get("evidence_ref"))

    def preflight(self, token: str | None, body: dict[str, Any]) -> Response:
        """Run the full checklist without recording or actuating. Always 200."""
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        return 200, self.executor.evaluate(*self._parse_exec(body)).to_dict()

    def execute(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L3_EXECUTE)
        if not isinstance(op, Operator):
            return op
        try:
            receipt = self.executor.execute(*self._parse_exec(body))
        except VetoException as veto:
            return 409, veto.to_dict()
        except AuditUnavailable as exc:
            return 503, {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - actuator failure after approval
            return 502, {"error": f"actuation failed: {type(exc).__name__}"}
        return 200, receipt.to_dict()
