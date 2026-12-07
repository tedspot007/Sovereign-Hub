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
from ..billing.mailer import Mailer, mailer_from_env
from ..billing.manager import ACTIVE as BILLING_ACTIVE, BillingManager
from ..billing.plans import Plan, default_plans
from ..billing.stripe import SignatureError, StripeClient, StripeError, urllib_transport, verify_webhook
from ..identity.manager import IdentityError, MembershipManager
from ..identity.model import LEVEL_NAMES, MEMBER_ID_RE, needs_quorum
from ..identity.sessions import SessionStore, login_digest
from ..schema.state import schema_document
from ..truth.engine import CONSISTENT, CONTRADICTED, HALLUCINATION, TruthEngine, parse_fact_claim
from ..truth.facts import FactStore
from ..truth.model import TruthError
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault, QuorumRequired
from ..vault.governance import (ARM, CLEAR, ID_INVITE, ID_LEVEL, ID_REINSTATE, IDENTITY_KINDS, KINDS, POLICY,
                                GovernanceError, QuorumError, count_valid_approvals, normalize_change, proposal_hash)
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
    # Identity: static operator tokens (bootstrap). Turn off once members exist.
    legacy_tokens: bool = True
    # Refuse executor calls that do not come from a registered member.
    require_member_actor: bool = False
    # Billing (Stripe). Plans map Stripe price ids to authority levels (billing/plans.py).
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    public_url: str = "http://127.0.0.1:8700"
    plans: Mapping[str, Plan] | None = None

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
            legacy_tokens=os.environ.get("SOVEREIGN_LEGACY_TOKENS", "1") != "0",
            require_member_actor=os.environ.get("SOVEREIGN_REQUIRE_MEMBER_ACTOR", "0") == "1",
            stripe_secret_key=os.environ.get("SOVEREIGN_STRIPE_SECRET_KEY", ""),
            stripe_webhook_secret=os.environ.get("SOVEREIGN_STRIPE_WEBHOOK_SECRET", ""),
            public_url=os.environ.get("SOVEREIGN_PUBLIC_URL", "http://127.0.0.1:8700"),
        )


class SovereignService:
    def __init__(self, config: Config, actuator: Actuator | None = None, clock: Callable | None = None,
                 oracle_transport: Transport | None = None, stripe_transport: Callable | None = None,
                 mailer: Mailer | None = None):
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
        self.hub_key_id = signing.key_id(signing.public_b64(hub_key))
        self.members = MembershipManager(d / "identity.jsonl", self.vault, hub_key, **kw)
        self.sessions = SessionStore(d / "sessions.json", **kw)
        self.plans = dict(config.plans) if config.plans is not None else default_plans()
        self.stripe = StripeClient(config.stripe_secret_key, stripe_transport or urllib_transport)
        self.billing = BillingManager(self, self.plans, mailer or mailer_from_env(d), config.public_url)
        self.executor = SoberExecutor(
            self.vault, self.halt, self.audit, actuator,
            max_state_age=timedelta(seconds=config.max_state_age_s),
            require_evidence_ref=config.require_evidence_ref,
            halt_exempt_verbs=config.halt_exempt_verbs,
            oracles=self.oracles, project_halts=self.project_halts, certifier=self.certifier, truth=self.truth,
            identity=self.members.actor_status, require_actor=config.require_member_actor, **kw,
        )

    # -- auth ---------------------------------------------------------------
    def _auth(self, token: str | None, level: int) -> Operator | Response:
        op: Operator | None = None
        member_id = self.sessions.resolve(token)
        if member_id is not None:
            # Level and revocation are re-read on every request: a Purge or demotion applies immediately.
            try:
                m = self.members.state().members.get(member_id)
            except ChainIntegrityError:
                return 503, {"error": "identity ledger fails verification; sign-in refused"}
            if m is None or not m.active:
                return 401, {"error": "membership revoked" if m else "unknown member"}
            op = Operator(m.member_id, m.level, tuple(m.projects), "member")
        elif self.config.legacy_tokens:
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

    @staticmethod
    def _actor(op: Operator) -> str:
        return op.operator_id if op.kind == "member" else f"legacy:{op.operator_id}"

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
        return 200, self.executor.evaluate(*self._parse_exec(body), actor=self._actor(op)).to_dict()

    def execute(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L3_EXECUTE)
        if not isinstance(op, Operator):
            return op
        denied = self._project_scope(op, body)
        if denied:
            return denied
        try:
            receipt = self.executor.execute(*self._parse_exec(body), actor=self._actor(op))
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
            if kind in IDENTITY_KINDS:
                self._identity_precheck(kind, payload, op)
        except (GovernanceError, IdentityError) as exc:
            return 422, {"error": "change rejected", "detail": str(exc)}
        return self._create_proposal(op, str(kind), payload, body.get("ttl_s", 24 * 3600), st)

    def _create_proposal(self, op: Operator, kind: str, payload: dict[str, Any], ttl: Any, st) -> Response:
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

    def _identity_precheck(self, kind: str, payload: Mapping[str, Any], op: Operator) -> None:
        if kind == ID_INVITE:
            return
        ms = self.members.state()
        m = ms.members.get(payload["member_id"])
        if m is None:
            raise IdentityError("member not found")
        if kind == ID_LEVEL:
            if not m.active:
                raise IdentityError("member is revoked; reinstate first")
            if m.level == payload["level"]:
                raise IdentityError(f"member is already L{m.level}")
            if not needs_quorum(m.level, payload["level"]):
                raise IdentityError("L1/L2 changes do not need a quorum; use /api/identity/level")
        if kind == ID_REINSTATE and m.active:
            raise IdentityError("member is not revoked")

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

    # -- Identity Suite -----------------------------------------------------------------
    def identity_invite(self, token: str | None, body: dict[str, Any]) -> Response:
        """L4 creates an invite. L1/L2: usable at once. L3/L4: usable when the quorum approves.
        The token is returned once; only its hash is stored."""
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        level, ttl = body.get("level"), body.get("ttl_s", 72 * 3600)
        try:
            if level in (3, 4):
                st = self.vault.state()
                if st.policy is None:
                    return 409, {"error": "L3/L4 invites need a quorum policy (cli quorum-init)"}
                tok, payload = self.members.invite_for_quorum(level, body.get("projects"), body.get("note", ""), ttl,
                                                              op.operator_id)
                status, prop = self._create_proposal(op, ID_INVITE, normalize_change(ID_INVITE, payload, st),
                                                     body.get("proposal_ttl_s", 24 * 3600), st)
                if status != 201:
                    return status, prop
                return 201, {"invite_token": tok, "invite_id": payload["invite_id"], "level": level,
                             "status": "pending_quorum", "expires_at": payload["expires_at"], "proposal": prop}
            tok, payload = self.members.create_invite(level, body.get("projects"), body.get("note", ""), ttl, op.operator_id)
        except (IdentityError, GovernanceError) as exc:
            return 422, {"error": str(exc)}
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        self.audit.append("identity.invited", {"invite_id": payload["invite_id"], "level": level}, op.operator_id)
        return 201, {"invite_token": tok, "invite_id": payload["invite_id"], "level": level, "status": "open",
                     "expires_at": payload["expires_at"]}

    def identity_inspect(self, body: dict[str, Any]) -> Response:
        """Onboarding step 2: what level does this invite grant? (No auth: the token is the secret.)"""
        try:
            inv = self.members.inspect(str(body.get("invite_token", "")))
        except IdentityError as exc:
            return 404, {"error": str(exc)}
        except ChainIntegrityError:
            return 503, {"error": "identity ledger fails verification"}
        return 200, {**inv.public(), "hub_key_id": self.hub_key_id}

    def identity_register(self, body: dict[str, Any]) -> Response:
        """Onboarding step 3: register a public key generated in the browser."""
        try:
            m = self.members.register(str(body.get("invite_token", "")), body.get("display_name", ""),
                                      body.get("public_key"), body.get("signature"))
        except IdentityError as exc:
            return 422, {"error": str(exc)}
        except ChainIntegrityError:
            return 503, {"error": "identity ledger fails verification"}
        self.audit.append("identity.registered", {"member_id": m.member_id, "level": m.level, "invite_id": m.invite_id},
                          m.member_id)
        return 201, m.to_dict()

    def identity_challenge(self, body: dict[str, Any]) -> Response:
        mid = body.get("member_id")
        if not isinstance(mid, str) or not MEMBER_ID_RE.match(mid):
            return 422, {"error": "member_id must look like SOV-XXXX-XXXX-XXXX"}
        nonce, exp = self.sessions.challenge(mid)
        return 200, {"member_id": mid, "nonce": nonce, "expires_at": exp, "hub_key_id": self.hub_key_id,
                     "digest": login_digest(mid, nonce, self.hub_key_id)}

    def identity_login(self, body: dict[str, Any]) -> Response:
        mid, nonce, sig = body.get("member_id"), body.get("nonce"), body.get("signature")
        if not isinstance(mid, str) or not isinstance(nonce, str) or not self.sessions.take_challenge(mid, nonce):
            return 401, {"error": "challenge unknown, used or expired"}
        try:
            m = self.members.state().members.get(mid)
        except ChainIntegrityError:
            return 503, {"error": "identity ledger fails verification"}
        if m is None or not m.active:
            return 401, {"error": "membership revoked" if m else "unknown member"}
        if not signing.verify(m.public_key, signing.LOGIN, login_digest(mid, nonce, self.hub_key_id), str(sig)):
            return 401, {"error": "signature does not verify against the registered key"}
        tok, exp = self.sessions.create(mid)
        self.audit.append("identity.login", {"member_id": mid}, mid)
        return 200, {"session_token": tok, "expires_at": exp, "member": m.to_dict()}

    def identity_logout(self, token: str | None) -> Response:
        if token:
            self.sessions.end(token)
        return 200, {"signed_out": True}

    def identity_whoami(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        return 200, {"operator_id": op.operator_id, "level": op.level, "level_name": LEVEL_NAMES[op.level],
                     "kind": op.kind, "projects": list(op.projects)}

    def identity_members(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            ms, st = self.members.state(), self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        signers = set(st.policy.signers) if st.policy else set()
        members = [{**m.to_dict(), "quorum_signer": m.member_id in signers} for m in ms.members.values()]
        ladder = {str(lvl): sorted((x for x in members if x["level"] == lvl), key=lambda x: x["display_name"].lower())
                  for lvl in (4, 3, 2, 1)}
        out = {"ladder": ladder, "levels": {str(k): v for k, v in LEVEL_NAMES.items()},
               "revocation_list": sorted(ms.revoked()),
               "policy": st.policy.to_payload() if st.policy else None,
               "pending": [self._proposal_view(r, st.policy) for r in self.proposals.all() if r["kind"] in IDENTITY_KINDS]}
        if op.level >= L4_SOVEREIGN:
            out["invites"] = [i.public() for i in sorted(ms.invites.values(), key=lambda i: i.expires_at)]
        return 200, out

    def identity_level(self, token: str | None, body: dict[str, Any]) -> Response:
        """L1<->L2: applied at once by one L4. Into or out of L3/L4: becomes a quorum proposal."""
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        mid, level, reason = body.get("member_id"), body.get("level"), str(body.get("reason", ""))
        if mid == op.operator_id:
            return 403, {"error": "you cannot change your own level"}
        try:
            m = self.members.state().members.get(mid) if isinstance(mid, str) else None
            if m is None:
                return 404, {"error": "member not found"}
            if level not in (1, 2, 3, 4) or isinstance(level, bool):
                return 422, {"error": "level must be 1-4"}
            if needs_quorum(m.level, level):
                st = self.vault.state()
                if st.policy is None:
                    return 409, {"error": "L3/L4 changes need a quorum policy (cli quorum-init)"}
                payload = normalize_change(ID_LEVEL, {"member_id": mid, "level": level, "reason": reason}, st)
                self._identity_precheck(ID_LEVEL, payload, op)
                status, prop = self._create_proposal(op, ID_LEVEL, payload, body.get("ttl_s", 24 * 3600), st)
                return (202 if status == 201 else status), {"status": "pending_quorum", "proposal": prop}
            self.members.change_level(mid, level, op.operator_id, reason)
        except (IdentityError, GovernanceError) as exc:
            return 422, {"error": str(exc)}
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        self.audit.append("identity.level_changed", {"member_id": mid, "from": m.level, "to": level}, op.operator_id)
        return 200, {"status": "applied", "member_id": mid, "level": level}

    def identity_revoke(self, token: str | None, body: dict[str, Any]) -> Response:
        """The Purge: one L4, instant. Sessions end; the executor refuses the member's actions.
        Refused only if it would leave the quorum unable to change its own signer list."""
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        mid = body.get("member_id")
        try:
            st = self.vault.state()
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}

        def guard(ms) -> None:
            if st.policy is None or mid not in st.policy.signers:
                return
            alive = [s for s in st.policy.signers if s != mid and (s not in ms.members or ms.members[s].active)]
            need = st.policy.required(POLICY)
            if len(alive) < need:
                raise IdentityError(f"purging {mid} would leave {len(alive)} active signers; changing the signer list "
                                    f"needs {need}. Replace the signer list by quorum first")
        try:
            self.members.revoke(str(mid), op.operator_id, str(body.get("reason", "")), guard)
        except IdentityError as exc:
            return 409 if "signers" in str(exc) else 422, {"error": str(exc)}
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        ended = self.sessions.end_member(str(mid))
        self.audit.append("identity.revoked", {"member_id": mid, "reason": str(body.get("reason", ""))[:280],
                                               "sessions_ended": ended}, op.operator_id)
        return 200, {"revoked": True, "member_id": mid, "sessions_ended": ended}

    def identity_member_audit(self, token: str | None, member_id: str, limit: int = 200) -> Response:
        """Everything on the audit chain this member did, or that was done to them."""
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        try:
            m = self.members.state().members.get(member_id)
        except ChainIntegrityError as exc:
            return 503, {"error": str(exc)}
        if m is None:
            return 404, {"error": "member not found"}

        def involves(e) -> bool:
            p = e.payload if isinstance(e.payload, dict) else {}
            return e.operator_id == member_id or p.get("actor") == member_id or p.get("member_id") == member_id
        rows = [{"seq": e.seq, "at": e.committed_at, "kind": e.kind, "by": e.operator_id, "hash": e.hash,
                 "summary": _summary(e.kind, e.payload)} for e in self.audit.entries() if involves(e)]
        return 200, {"member": m.to_dict(), "entries": rows[::-1][:max(1, min(limit, 1000))], "total": len(rows)}


    # -- Commercialization Layer -------------------------------------------------------
    def billing_plans(self) -> Response:
        return 200, {"plans": [p.public() for p in self.plans.values()], "currency": "usd"}

    def billing_checkout(self, token: str | None, body: dict[str, Any]) -> Response:
        """Visitors: {plan_id, email} -> Stripe Checkout URL. Signed-in members: {plan_id} links
        the subscription to their Sovereign ID, so the webhook changes their level instead of inviting."""
        plan = self.plans.get(str(body.get("plan_id", "")))
        if plan is None or not plan.price_id:
            return 422, {"error": "unknown or unavailable plan"}
        op = self._auth(token, L1_OBSERVE) if token else None
        member = op if isinstance(op, Operator) and op.kind == "member" else None
        if member is not None:
            rec = self.billing.record_for_member(member.operator_id)
            if rec and rec.get("status") in BILLING_ACTIVE:
                return 409, {"error": "you already have an active plan; use upgrade"}
        email = body.get("email")
        if member is None and (not isinstance(email, str) or not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}", email)):
            return 422, {"error": "a valid email is required: the invite is sent there"}
        md = {"plan_id": plan.plan_id, **({"member_id": member.operator_id} if member else {})}
        try:
            sess = self.stripe.create_checkout_session(
                price_id=plan.price_id, email=None if member else email, customer=None, metadata=md,
                success_url=f"{self.config.public_url}/command-center?checkout=success",
                cancel_url=f"{self.config.public_url}/command-center?checkout=cancelled",
                idempotency_key=sha256_hex([plan.plan_id, email or member.operator_id, to_utc_iso(self._clock())[:16]]))
        except StripeError as exc:
            return 502, {"error": f"payment provider: {exc}"}
        return 201, {"checkout_url": sess.get("url"), "session_id": sess.get("id"), "plan": plan.public()}

    def billing_webhook(self, raw: bytes, signature: str | None) -> Response:
        try:
            event = verify_webhook(raw, signature, self.config.stripe_webhook_secret, self._clock().timestamp())
        except SignatureError as exc:
            return 400, {"error": f"webhook rejected: {exc}"}
        try:
            return 200, self.billing.handle(event)
        except ChainIntegrityError as exc:
            # identity or vault broken: nothing can be granted; tell Stripe to retry later
            return 503, {"error": f"integrity failure: {exc}"}

    def billing_me(self, token: str | None) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        rec = self.billing.record_for_member(op.operator_id) if op.kind == "member" else None
        plan = self.plans.get(rec.get("plan_id")) if rec else None
        return 200, {"member_id": op.operator_id, "level": op.level, "subscription": rec and {
            k: rec.get(k) for k in ("subscription_id", "status", "plan_id", "current_period_end", "flags", "proposal_id")},
            "plan": plan.public() if plan else None,
            "upgrades": [p.public() for p in self.plans.values() if plan and p.level > plan.level and p.price_id]}

    def billing_upgrade(self, token: str | None, body: dict[str, Any]) -> Response:
        op = self._auth(token, L1_OBSERVE)
        if not isinstance(op, Operator):
            return op
        if op.kind != "member":
            return 403, {"error": "sign in with your key to manage a plan"}
        rec = self.billing.record_for_member(op.operator_id)
        cur = self.plans.get(rec.get("plan_id")) if rec else None
        new = self.plans.get(str(body.get("plan_id", "")))
        if rec is None or cur is None or rec.get("status") not in BILLING_ACTIVE:
            return 409, {"error": "no active subscription; start one from the pricing table"}
        if new is None or not new.price_id or new.level <= cur.level:
            return 422, {"error": "choose a higher plan (downgrades: billing portal)"}
        try:
            self.stripe.change_subscription_price(rec["subscription_id"], new.price_id,
                                                  {"plan_id": new.plan_id, "member_id": op.operator_id})
        except StripeError as exc:
            return 502, {"error": f"payment provider: {exc}"}
        self.audit.append("billing.upgrade_requested", {"member_id": op.operator_id, "from": cur.plan_id,
                                                        "to": new.plan_id}, op.operator_id)
        return 202, {"status": "pending_payment", "to": new.public(),
                     "note": ("your level changes when Stripe confirms the payment"
                              + ("; L4 also needs the quorum's signatures" if new.needs_quorum else ""))}

    def billing_overview(self, token: str | None) -> Response:
        op = self._auth(token, L4_SOVEREIGN)
        if not isinstance(op, Operator):
            return op
        recs = self.billing.all_records()
        return 200, {"subscriptions": [{k: r.get(k) for k in ("subscription_id", "status", "plan_id", "member_id", "email",
                                                               "current_period_end", "flags", "invite_status")} for r in recs],
                     "purge_blocked": [r["subscription_id"] for r in recs if "purge_blocked_quorum" in r.get("flags", [])]}


def _summary(kind: str, p: Any) -> str:
    if not isinstance(p, dict):
        return kind
    if kind.startswith("executor."):
        a = p.get("action") or {}
        v = p.get("violations") or []
        return f"{a.get('verb', '')} on {a.get('scope', '')}" + (f" · {', '.join(sorted({x.get('code', '') for x in v}))}" if v else "")
    if kind.startswith("governance."):
        return f"proposal {str(p.get('proposal_id', ''))[:16]}… {p.get('kind', '')}"
    if kind.startswith("identity."):
        return ", ".join(f"{k} {v}" for k, v in p.items() if k in ("member_id", "level", "from", "to", "reason", "invite_id") and v != "")
    return kind
