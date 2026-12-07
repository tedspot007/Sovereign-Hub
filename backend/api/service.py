"""Framework-free request handlers. Each returns (http_status, json_body).

app.py binds these to FastAPI routes; keeping them here means the full API
behaviour is testable without a web server.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Mapping

from ..analyst.conviction import MODEL_VERSION as CONVICTION_MODEL
from ..analyst.evidence import EvidenceError, evaluate_evidence, list_models
from ..executor.sober_executor import (GATES, Actuator, ActionIntent, AuditUnavailable, SoberExecutor,
                                       StateSnapshot, VetoException)
from ..common import signing
from ..common.canonical import parse_utc, sha256_hex, to_utc_iso, utc_now
from ..mesh.certificates import CertificateIssuer
from ..mesh.halts import ProjectHaltStore
from ..mesh.registry import EVENT_TYPE_RE, SEVERITIES, resolve_project
from ..oracle.engine import OracleEngine
from ..oracle.sources import Fetchers, HttpTransport, Transport, sqlite_readonly
from ..schema.state import schema_document
from ..truth.engine import CONSISTENT, CONTRADICTED, HALLUCINATION, TruthEngine, parse_fact_claim
from ..truth.facts import FactStore
from ..truth.model import TruthError
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault, QuorumRequired
from ..vault.governance import (ARM, CLEAR, KINDS, GovernanceError, QuorumError, count_valid_approvals,
                                normalize_change, proposal_hash)
from ..vault.hash_chain import StaleHead
from ..vault.proposals import ProposalStore
from ..vault.hash_chain import ChainIntegrityError, HashChain
from ..vault.mandates import SCHEMA_V2, MandateError, parse_mandate, pattern_matches
from .auth import L1_OBSERVE, L2_ADVISE, L3_EXECUTE, L4_SOVEREIGN, Operator, OperatorRegistry

Response = tuple[int, dict[str, Any]]


@dataclass
class Config:
    data_dir: Path
    max_state_age_s: float = 5.0
    require_evidence_ref: bool = True
    # Verbs allowed through an engaged kill switch (the exit valve), e.g.
    # ("trade.sell", "deploy.rollback"). Empty = the halt stops everything.
    halt_exempt_verbs: tuple[str, ...] = field(default_factory=tuple)
    # Hash of the genesis quorum.policy entry, distributed out of band.
    genesis_anchor: str | None = None
    # Oracle network policy: hosts must be named here AND in the vault definition.
    oracle_allowed_hosts: tuple[str, ...] = field(default_factory=tuple)
    oracle_allow_private: bool = False
    sql_connections: Mapping[str, Callable[[], Any]] = field(default_factory=dict)
    # Mesh: sign approval certificates for remote project actuators instead of acting locally.
    issue_certificates: bool = False
    max_proposal_ttl_s: int = 7 * 24 * 3600
    max_event_skew_s: int = 300

    @classmethod
    def from_env(cls) -> "Config":
        exempt = tuple(v.strip() for v in os.environ.get("SOVEREIGN_HALT_EXEMPT_VERBS", "").split(",") if v.strip())
        return cls(
            data_dir=Path(os.environ.get("SOVEREIGN_DATA_DIR", "./var/sovereign")),
            max_state_age_s=float(os.environ.get("SOVEREIGN_MAX_STATE_AGE_S", "5")),
            # Only a test harness should ever set this to 0.
            require_evidence_ref=os.environ.get("SOVEREIGN_REQUIRE_EVIDENCE_REF", "1") != "0",
            halt_exempt_verbs=exempt,
            genesis_anchor=os.environ.get("SOVEREIGN_GENESIS_ANCHOR") or None,
            oracle_allowed_hosts=tuple(h.strip().lower() for h in
                                       os.environ.get("SOVEREIGN_ORACLE_ALLOWED_HOSTS", "").split(",") if h.strip()),
            oracle_allow_private=os.environ.get("SOVEREIGN_ORACLE_ALLOW_PRIVATE", "0") == "1",
            # SOVEREIGN_ORACLE_SQLITE_<NAME>=/path/to/db  ->  connection "<name>", opened read-only
            sql_connections={k[len("SOVEREIGN_ORACLE_SQLITE_"):].lower(): sqlite_readonly(v)
                             for k, v in os.environ.items() if k.startswith("SOVEREIGN_ORACLE_SQLITE_")},
            issue_certificates=os.environ.get("SOVEREIGN_ISSUE_CERTIFICATES", "0") == "1",
        )


class SovereignService:
    def __init__(self, config: Config, actuator: Actuator | None = None, clock: Callable | None = None,
                 oracle_transport: Transport | None = None):
        kw = {"clock": clock} if clock else {}
        self.config = config
        self._clock = clock or utc_now
        d = config.data_dir
        self.audit = HashChain(d / "audit.jsonl", **kw)
        self.vault = ColdVault(d / "vault.jsonl", genesis_anchor=config.genesis_anchor, **kw)
        self.halt = HaltSwitch(d / "halt.json", audit=self.audit, **kw)
        self.operators = OperatorRegistry(d / "operators.json")
        self.proposals = ProposalStore(d / "proposals.json")
        self.project_halts = ProjectHaltStore(d / "project_halts.json")
        transport = oracle_transport or HttpTransport(set(config.oracle_allowed_hosts),
                                                      allow_private=config.oracle_allow_private)
        self.oracles = OracleEngine(Fetchers(transport, config.sql_connections))
        key_path = d / "hub_key.pem"  # signs verified facts and, in a mesh, approval certificates
        if not key_path.exists():
            signing.save_private(signing.generate(), key_path)
        hub_key = signing.load_private(key_path)
        self.facts = FactStore(d / "facts.jsonl", hub_key, **kw)
        self.truth = TruthEngine(self.facts, self.oracles)
        self.certifier = CertificateIssuer(hub_key, **kw) if config.issue_certificates else None
        self.executor = SoberExecutor(
            self.vault, self.halt, self.audit, actuator,
            max_state_age=timedelta(seconds=config.max_state_age_s),
            require_evidence_ref=config.require_evidence_ref,
            halt_exempt_verbs=config.halt_exempt_verbs,
            oracles=self.oracles, project_halts=self.project_halts, certifier=self.certifier, truth=self.truth, **kw,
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
        except QuorumRequired as exc:
            return 409, {"error": "quorum required", "detail": str(exc)}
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
        except QuorumRequired as exc:
            return 409, {"error": "quorum required", "detail": str(exc)}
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
            st = self.vault.state()
            return 200, {"verified": True, "head": self.vault.head(),
                         "policy": st.policy.to_payload() if st.policy else None,
                         "mandates": [{**m.to_payload(), "legacy": m.legacy, "rules_text": [r.describe() for r in m.rules]}
                                      for m in st.mandates.values()],
                         "oracles": [o.to_payload() for o in st.oracles.values()],
                         "projects": [p.to_payload() for p in st.projects.values()],
                         "cross_rules": [r.to_payload() for r in st.rules.values()]}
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
        if not halted:
            try:
                st = self.vault.state()
            except ChainIntegrityError:
                return 409, {"error": "cannot disengage kill switch while the vault fails verification"}
            if st.policy is not None:
                return 409, {"error": "quorum required", "detail": "propose a system.arm change and collect signatures"}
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

    def _project_scope(self, op: Operator, body: dict[str, Any]) -> Response | None:
        if "*" in op.projects:
            return None
        scope = str((body.get("action") or {}).get("scope", "")) if isinstance(body.get("action"), Mapping) else ""
        try:
            pid, _ = resolve_project(self.vault.state().projects, scope)
        except ChainIntegrityError:
            pid = None
        if not op.may_act_on(pid):
            return 403, {"error": "this token may not act on that project", "project_id": pid}
        return None

    def preflight(self, token: str | None, body: dict[str, Any]) -> Response:
        """Run the full checklist without recording or actuating. Always 200.
        Oracle sources are queried (that is how claims get checked)."""
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        denied = self._project_scope(op, body)
        if denied:
            return denied
        return 200, self.executor.evaluate(*self._parse_exec(body)).to_dict()

    def execute(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L3_EXECUTE)
        if not isinstance(op, Operator):
            return op
        denied = self._project_scope(op, body)
        if denied:
            return denied
        try:
            receipt = self.executor.execute(*self._parse_exec(body))
        except VetoException as veto:
            ev = veto.evaluation
            if ev is not None:
                false = [v for v in ev.verdicts if v["verdict"] in (HALLUCINATION, CONTRADICTED)]
                false += [{"claim": {"oracle": v.rule, "asserted": v.limit}, "verdict": CONTRADICTED, "detail": v.detail}
                          for v in veto.violations if v.code == "CLAIM_CONTRADICTED" and str(v.rule).startswith("ORC-")]
                self._log_false_claims(false, ev.project_id, ev.action.scope, ev.action.action_id, veto.decision_hash)
            return 409, veto.to_dict()
        except AuditUnavailable as exc:
            return 503, {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - actuator failure after approval
            return 502, {"error": f"actuation failed: {type(exc).__name__}"}
        return 200, receipt.to_dict()

    # -- Multi-Sig Sovereign ---------------------------------------------------
    def propose(self, token: str | None, body: dict[str, Any]) -> Response:
        """Body: {kind, payload, ttl_s?}. Any L4 may propose; nothing changes until M sign."""
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        kind = body.get("kind")
        try:
            st = self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": "vault integrity failure", "detail": str(exc)}
        if st.policy is None:
            return 409, {"error": "no quorum policy yet; establish one with `cli quorum-init`"}
        try:
            payload = normalize_change(str(kind), body.get("payload"), st)
        except GovernanceError as exc:
            return 422, {"error": "change rejected", "detail": str(exc)}
        ttl = body.get("ttl_s", 24 * 3600)
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 60 <= ttl <= self.config.max_proposal_ttl_s:
            return 422, {"error": f"ttl_s must be 60..{self.config.max_proposal_ttl_s}"}
        head = self.vault.head()["hash"]
        expires_at = to_utc_iso(self._clock() + timedelta(seconds=ttl))
        phash = proposal_hash(kind, payload, head, expires_at)
        rec = self.proposals.create({"proposal_id": phash, "kind": kind, "payload": payload, "base_head": head,
                                     "expires_at": expires_at, "proposed_by": op.operator_id,
                                     "created_at": to_utc_iso(self._clock())})
        self.audit.append("governance.proposed", {"proposal_id": phash, "kind": kind, "base_head": head}, op.operator_id)
        return 201, {**self._proposal_view(rec, st.policy), "sign": self._sign_instructions(phash)}

    @staticmethod
    def _sign_instructions(phash: str) -> dict[str, str]:
        return {"message": signing.PROPOSAL.decode() + phash,
                "cli": f"python -m backend.cli sign --key <your-key.pem> --proposal {phash}"}

    def _proposal_view(self, rec: dict[str, Any], policy) -> dict[str, Any]:
        n, valid = count_valid_approvals(policy, rec["proposal_id"], rec.get("approvals", [])) if policy else (0, [])
        head = self.vault.head()["hash"]
        return {"proposal_id": rec["proposal_id"], "kind": rec["kind"], "payload": rec["payload"],
                "base_head": rec["base_head"], "expires_at": rec["expires_at"], "proposed_by": rec.get("proposed_by"),
                "approvals": [a["operator_id"] for a in valid], "threshold": policy.required(rec["kind"]) if policy else None,
                "stale": rec["base_head"] != head,
                "expired": parse_utc(rec["expires_at"]) < self._clock()}

    def list_proposals(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            policy = self.vault.state().policy
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        return 200, {"proposals": [self._proposal_view(r, policy) for r in self.proposals.all()],
                     "policy": policy.to_payload() if policy else None}

    def approve(self, token: str | None, body: dict[str, Any]) -> Response:
        """Body: {proposal_id, signature}. The token identifies the operator; the
        signature must verify against that operator's key in the vault policy."""
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        pid, sig = str(body.get("proposal_id", "")), body.get("signature")
        rec = self.proposals.get(pid)
        if rec is None:
            return 404, {"error": "no such proposal"}
        try:
            st = self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": "vault integrity failure", "detail": str(exc)}
        policy = st.policy
        if policy is None or op.operator_id not in policy.signers:
            return 403, {"error": "you are not a signer in the current quorum policy"}
        if not isinstance(sig, str) or not signing.verify(policy.signers[op.operator_id], signing.PROPOSAL, pid, sig):
            return 422, {"error": "signature does not verify against your registered key"}
        view = self._proposal_view(rec, policy)
        if view["expired"]:
            self.proposals.remove(pid)
            return 410, {"error": "proposal expired; propose again"}
        if view["stale"]:
            self.proposals.remove(pid)
            return 409, {"error": "the vault changed since this proposal; propose again"}
        rec = self.proposals.add_approval(pid, {"operator_id": op.operator_id, "signature": sig})
        self.audit.append("governance.approved", {"proposal_id": pid}, op.operator_id)
        n, _ = count_valid_approvals(policy, pid, rec["approvals"])
        if n < policy.required(rec["kind"]):
            return 202, {**self._proposal_view(rec, policy), "applied": False}
        try:
            entry = self.vault.apply_proposal(rec["kind"], rec["payload"], rec["base_head"], rec["expires_at"],
                                              rec["approvals"], op.operator_id)
        except StaleHead:
            self.proposals.remove(pid)
            return 409, {"error": "the vault changed since this proposal; propose again"}
        except (QuorumError, GovernanceError) as exc:
            return 422, {"error": "change no longer valid", "detail": str(exc)}
        self.proposals.remove(pid)
        effects = self._apply_effects(rec["kind"], rec["payload"], entry.seq)
        return 201, {"applied": True, "kind": rec["kind"], "seq": entry.seq, "vault_hash": entry.hash,
                     "prev_hash": entry.prev_hash, "effects": effects}

    def _apply_effects(self, kind: str, payload: Mapping[str, Any], seq: int) -> dict[str, Any]:
        if kind == CLEAR:
            removed = self.project_halts.clear(payload["project_id"], list(payload["halt_ids"]))
            self.audit.append("mesh.cleared", {"project_id": payload["project_id"], "halt_ids": removed,
                                               "vault_seq": seq}, "quorum")
            return {"cleared": removed}
        if kind == ARM:
            state = self.halt.set(False, f"quorum arm (vault seq {seq}): {payload.get('reason', '')}", "quorum")
            return {"system_halt": state}
        return {}

    # -- Sovereign Mesh ------------------------------------------------------------
    def mesh_event(self, body: dict[str, Any]) -> Response:
        """A project reports an event, signed with its key. Matching cross-project
        rules halt their target projects immediately."""
        ev, sig = body.get("event"), body.get("signature")
        if not isinstance(ev, Mapping):
            return 422, {"error": "event must be an object"}
        try:
            st = self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": "vault integrity failure", "detail": str(exc)}
        pid = ev.get("project_id")
        project = st.projects.get(pid) if isinstance(pid, str) else None
        if project is None:
            return 403, {"error": "unknown project"}
        event = {k: ev.get(k) for k in ("project_id", "event_id", "type", "severity", "occurred_at", "detail")}
        digest = sha256_hex(event)
        if not isinstance(sig, str) or not signing.verify(project.public_key, signing.EVENT, digest, sig):
            return 401, {"error": "event signature does not verify against the project key"}
        if not isinstance(event["event_id"], str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", event["event_id"]):
            return 422, {"error": "event_id malformed"}
        if not isinstance(event["type"], str) or not EVENT_TYPE_RE.match(event["type"]):
            return 422, {"error": "type must look like security.breach"}
        if event["severity"] not in SEVERITIES:
            return 422, {"error": f"severity must be one of {list(SEVERITIES)}"}
        if event["detail"] is not None and (not isinstance(event["detail"], str) or len(event["detail"]) > 1000):
            return 422, {"error": "detail must be text up to 1000 characters"}
        try:
            skew = abs((self._clock() - parse_utc(str(event["occurred_at"]))).total_seconds())
        except ValueError:
            return 422, {"error": "occurred_at must be a timezone-aware timestamp"}
        if skew > self.config.max_event_skew_s:
            return 422, {"error": "occurred_at too far from the Hub clock"}
        if not self.project_halts.record_event(f"{pid}:{event['event_id']}"):
            return 409, {"error": "event already processed"}
        self.audit.append("mesh.event", {"event": event, "digest": digest}, f"project:{pid}")
        halts = self._raise_halts(st, pid, event, digest)
        if halts is None:
            return 503, {"error": "halt store failure; global kill switch engaged"}
        return 202, {"accepted": True, "digest": digest, "halts": halts}

    def _raise_halts(self, st, pid: str, event: Mapping[str, Any], digest: str) -> list[dict[str, Any]] | None:
        """Apply cross-project rules to an event. None = could not record (global halt engaged)."""
        halts = []
        try:
            for rule in sorted(st.rules.values(), key=lambda r: r.rule_id):
                if not rule.matches(pid, event["type"], event["severity"]):
                    continue
                for target in rule.targets(list(st.projects), pid):
                    rec = {"halt_id": sha256_hex([digest, rule.rule_id, target])[:16], "rule_id": rule.rule_id,
                           "source_project": pid, "event_id": event["event_id"], "event_type": event["type"],
                           "severity": event["severity"], "at": to_utc_iso(self._clock())}
                    self.project_halts.add(target, rec)
                    self.audit.append("mesh.halt", {"project_id": target, **rec}, "mesh")
                    halts.append({"project_id": target, **rec})
        except Exception as exc:  # noqa: BLE001
            # We could not record the halts this event demands: stop everything instead.
            self.halt.set(True, f"mesh halt could not be recorded ({type(exc).__name__}); global halt", "mesh")
            return None
        return halts

    def mesh_status(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            st = self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        halts = self.project_halts.all()
        return 200, {"projects": [{**p.to_payload(), "halted": halts is None or bool(halts.get(p.project_id)),
                                   "halts": [] if halts is None else halts.get(p.project_id, [])}
                                  for p in st.projects.values()],
                     "cross_rules": [r.to_payload() for r in st.rules.values()],
                     "halt_store_readable": halts is not None,
                     "hub_public_key": self.certifier.public_key if self.certifier else None}

    # -- Truth Engine ---------------------------------------------------------------
    def _log_false_claims(self, false: list[dict[str, Any]], project_id: str | None, scope: str | None,
                          action_id: str | None, ref: str) -> list[dict[str, Any]]:
        """Every false claim goes on the audit chain. A hallucination in a mesh project also
        becomes a Hub-generated event, so cross-project rules can halt the agent's project."""
        halts: list[dict[str, Any]] = []
        for i, v in enumerate(false):
            self.audit.append("truth.false_claim", {"verdict": v["verdict"], "claim": v.get("claim"),
                                                    "fact": v.get("fact"), "detail": v.get("detail"),
                                                    "project_id": project_id, "scope": scope, "action_id": action_id,
                                                    "ref": ref}, "sovereign-truth")
            if project_id is None:
                continue
            event = {"project_id": project_id, "event_id": f"truth:{ref[:16]}:{i}",
                     "type": "truth.hallucination" if v["verdict"] == HALLUCINATION else "truth.contradiction",
                     "severity": "high" if v["verdict"] == HALLUCINATION else "medium",
                     "occurred_at": to_utc_iso(self._clock()), "detail": str(v.get("detail", ""))[:1000]}
            if not self.project_halts.record_event(f"{project_id}:{event['event_id']}"):
                continue
            digest = sha256_hex(event)
            self.audit.append("mesh.event", {"event": event, "digest": digest}, "sovereign-truth")
            try:
                raised = self._raise_halts(self.vault.state(), project_id, event, digest)
            except ChainIntegrityError:
                raised = []
            halts += raised or []
        return halts

    def truth_check(self, token: str | None, body: dict[str, Any]) -> Response:
        """Vet an AI answer before anyone acts on it.
        Body: {"scope": "<entity, optional>", "claims": [{fact: {subject, predicate}, asserted}, ...]}"""
        op = self._auth(token, L2_ADVISE)
        if not isinstance(op, Operator):
            return op
        raw = body.get("claims")
        if not isinstance(raw, list) or not 1 <= len(raw) <= 64:
            return 422, {"error": "claims must be a list of 1 to 64"}
        try:
            claims = [parse_fact_claim(c) for c in raw]
        except TruthError as exc:
            return 422, {"error": "claim malformed", "detail": str(exc)}
        try:
            st = self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": "vault integrity failure", "detail": str(exc)}
        scope = body.get("scope")
        project_id = None
        if isinstance(scope, str) and scope:
            project_id, err = resolve_project(st.projects, scope)
            if err:
                return 422, {"error": err}
        if not op.may_act_on(project_id):
            return 403, {"error": "this token may not act on that project"}
        try:
            verdicts = [self.truth.judge(st, c, record=True).to_dict() for c in claims]
        except ChainIntegrityError as exc:
            return 503, {"error": "Fact Store fails verification", "detail": str(exc)}
        ref = sha256_hex({"claims": claims, "verdicts": [v["verdict"] for v in verdicts], "at": to_utc_iso(self._clock())})
        false = [v for v in verdicts if v["verdict"] in (HALLUCINATION, CONTRADICTED)]
        halts = self._log_false_claims(false, project_id, scope if isinstance(scope, str) else None, None, ref)
        overall = "false" if false else "unverified" if any(v["verdict"] != CONSISTENT for v in verdicts) else "true"
        return 200, {"verdict": overall, "claims": verdicts, "ref": ref, "halts": halts}

    def truth_facts(self, token: str | None, subject: str | None = None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            st = self.vault.state()
            facts = self.facts.current_all(st)
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        rows = [f.to_dict() for (s, _), f in sorted(facts.items()) if subject is None or s == subject]
        return 200, {"facts": rows, "bindings": [b.to_payload() for b in st.bindings.values()],
                     "hub_public_key": self.facts.public_key}

    def truth_log(self, token: str | None, limit: int = 100) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        rows = [{"seq": e.seq, "at": e.committed_at, **e.payload} for e in self.audit.entries()
                if e.kind == "truth.false_claim"]
        return 200, {"false_claims": rows[-max(1, min(limit, 1000)):][::-1], "total": len(rows)}
