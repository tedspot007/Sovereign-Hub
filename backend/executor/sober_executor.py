"""Sober Executor: the single, deterministic brake between an AI-proposed action
and the system that would carry it out.

It never asks a model whether an action is safe. It runs a fixed checklist, in
a fixed order, against the Cold Vault and the inputs it is handed:

  0. identity    the actor is re-checked against the revocation list on every
                 action, independent of how they signed in
  1. halt        kill switch engaged -> veto (except verbs explicitly exempted
                 at startup, e.g. rollbacks or position exits)
  2. vault       hash chain must verify
  3. action      action_id, scope, verb and params well-formed
  4. state       snapshot present, for this scope, fresh, every value inside
                 its Universal State Variable contract
  5. evidence    if supplied: recomputed here from raw inputs, both hashes must
                 match the scorecard the operator reviewed
  6. truth       the Hub fetches, itself, every oracle value an applicable
                 mandate reads; every claim the action makes is judged against
                 the Fact Store, and unknown facts are verified through their
                 truth binding. A claim that contradicts a verified fact is a
                 HALLUCINATION; any claim not proven true is a veto
  7. mandates    every active mandate whose scope and verbs match; an action no
                 mandate governs is refused

In a mesh, gate 1 also checks the project that owns the action's scope: a
project halted by a cross-project rule refuses everything except exempt
verbs, and a scope owned by no project (or by two) is refused.

Every gate runs and every breach is reported. Any breach raises
VetoException, whatever the evidence score: a failed Logic, Security or
Resource rule cannot be outvoted. Missing data is a breach, never a pass.
Every decision is appended to the audit chain before the function returns;
if the audit write fails, nothing is actuated.

Guarantee boundary: the checklist cannot be bypassed only if this object is
the sole holder of the credentials that carry actions out (deploy keys,
broker keys, admin tokens), or, in a mesh, if every project's actuator
refuses actions without a valid Hub approval certificate (EdgeVerifier).
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Callable, Mapping, Protocol

from ..analyst.evidence import EvidenceError, EvidenceResult, evaluate_evidence
from ..mesh.certificates import CertificateIssuer
from ..mesh.halts import ProjectHaltStore
from ..mesh.registry import resolve_project
from ..oracle.definitions import ORACLE_ID_RE
from ..oracle.engine import AGREED, DISAGREEMENT, OracleEngine, coerce as oracle_coerce
from ..oracle.sources import FetchError
from ..truth.engine import CONSISTENT, CONTRADICTED, HALLUCINATION, TruthEngine, parse_fact_claim
from ..truth.model import TruthError
from ..common.canonical import canonical_json, parse_utc, sha256_hex, utc_now
from ..schema.state import parse_state
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault
from ..vault.governance import VaultState
from ..vault.hash_chain import ChainIntegrityError, HashChain
from ..vault.mandates import Mandate, pattern_matches

ACTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
ENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
VERB_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
MAX_VERB = 64
MAX_PARAMS_BYTES = 16_384
MAX_CLAIMS = 16


# -- errors -----------------------------------------------------------------
@dataclass(frozen=True)
class Violation:
    code: str
    detail: str
    mandate_id: str | None = None
    rule: str | None = None
    observed: str | None = None
    limit: str | None = None
    gate: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


class VetoException(Exception):
    """Raised for every blocked action. The API maps it to HTTP 409, which the
    HUD treats as the red-alert Veto Sequence."""

    def __init__(self, action_id: str, violations: list[Violation], decision_hash: str, audit_seq: int | None,
                 evaluation: "Evaluation | None" = None):
        self.action_id = action_id
        self.evaluation = evaluation
        self.violations = violations
        self.decision_hash = decision_hash
        self.audit_seq = audit_seq
        super().__init__(f"VETO {action_id}: " + "; ".join(v.code for v in violations))

    def to_dict(self) -> dict[str, Any]:
        return {"veto": True, "action_id": self.action_id, "violations": [v.to_dict() for v in self.violations],
                "decision_hash": self.decision_hash, "audit_seq": self.audit_seq}


class AuditUnavailable(Exception):
    """The audit ledger could not record the decision. Nothing was actuated."""


# -- inputs -----------------------------------------------------------------
@dataclass(frozen=True)
class ActionIntent:
    action_id: str
    scope: str
    verb: str
    params: Mapping[str, Any]
    params_error: str | None = None
    claims: tuple[dict[str, Any], ...] = ()
    claims_error: str | None = None

    @classmethod
    def from_dict(cls, raw: Any) -> "ActionIntent":
        raw = raw if isinstance(raw, Mapping) else {}
        claims, cerr = _parse_claims(raw.get("claims", []))
        params, err = raw.get("params", {}), None
        if not isinstance(params, Mapping):
            params, err = {}, "params must be an object"
        else:
            try:
                if len(canonical_json(params).encode("utf-8")) > MAX_PARAMS_BYTES:
                    params, err = {}, f"params larger than {MAX_PARAMS_BYTES} bytes"
            except (TypeError, ValueError):
                params, err = {}, "params must be plain JSON (no floats NaN/inf)"
        return cls(str(raw.get("action_id", ""))[:80], str(raw.get("scope", ""))[:160],
                   str(raw.get("verb", ""))[:80], dict(params), err, claims, cerr)

    @property
    def params_hash(self) -> str:
        return sha256_hex(self.params)

    def to_dict(self) -> dict[str, Any]:
        return {"action_id": self.action_id, "scope": self.scope, "verb": self.verb,
                "params": dict(self.params), "params_hash": self.params_hash, "claims": [dict(c) for c in self.claims]}


def _parse_claims(raw: Any) -> tuple[tuple[dict[str, Any], ...], str | None]:
    """Claims the AI makes about the world:
    [{"oracle": "ORC-0001", "asserted": "success"},                                   checked live
     {"fact": {"subject": "build:4f2a9c1", "predicate": "ci.status"}, "asserted": "success"}]   Fact Store"""
    if not isinstance(raw, list) or len(raw) > MAX_CLAIMS:
        return (), f"claims must be a list of up to {MAX_CLAIMS}"
    out = []
    for c in raw:
        if isinstance(c, Mapping) and "fact" in c:
            try:
                out.append(parse_fact_claim(c))
            except TruthError as exc:
                return (), str(exc)
            continue
        if not isinstance(c, Mapping) or not isinstance(c.get("oracle"), str) or not ORACLE_ID_RE.match(c["oracle"]):
            return (), "each claim needs {oracle: ORC-0001, asserted} or {fact: {subject, predicate}, asserted}"
        a = c.get("asserted")
        if isinstance(a, float) or not isinstance(a, (str, int, bool)) or (isinstance(a, str) and len(a) > 256):
            return (), "asserted must be text, an integer or a boolean (decimals as text)"
        out.append({"oracle": c["oracle"], "asserted": a})
    return tuple(out), None


@dataclass(frozen=True)
class StateSnapshot:
    scope: str
    as_of: datetime | None
    state: Mapping[str, Any]
    source: str = "unspecified"

    @classmethod
    def from_dict(cls, raw: Any) -> "StateSnapshot":
        raw = raw if isinstance(raw, Mapping) else {}
        try:
            as_of = parse_utc(raw["as_of"])
        except (KeyError, ValueError, TypeError):
            as_of = None
        state = raw.get("state", {})
        return cls(str(raw.get("scope", ""))[:160], as_of, state if isinstance(state, Mapping) else {"_": state},
                   str(raw.get("source", "unspecified"))[:64])

    def to_dict(self) -> dict[str, Any]:
        try:
            state = {str(k): v for k, v in self.state.items()}
            canonical_json(state)
        except (TypeError, ValueError):
            state = {"_unserializable": True}
        return {"scope": self.scope, "as_of": self.as_of, "state": state, "source": self.source}


@dataclass(frozen=True)
class Receipt:
    action_id: str
    execution_id: str
    decision_hash: str
    audit_seq: int
    evidence: dict[str, Any] | None
    mandates_checked: list[str] = field(default_factory=list)
    project_id: str | None = None
    certificate: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"approved": True, **self.__dict__}


@dataclass(frozen=True)
class Evaluation:
    """The full outcome of the checklist, before anything is recorded or run."""
    action: ActionIntent
    violations: list[Violation]
    decision: dict[str, Any]
    decision_hash: str
    evidence: EvidenceResult | None
    mandates_checked: list[str]
    gates: list[dict[str, Any]]
    project_id: str | None = None
    observations: list[dict[str, Any]] = field(default_factory=list)
    verdicts: list[dict[str, Any]] = field(default_factory=list)

    @property
    def approved(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict[str, Any]:
        return {"approved": self.approved, "action_id": self.action.action_id, "project_id": self.project_id,
                "gates": self.gates, "oracle_observations": self.observations, "truth_verdicts": self.verdicts,
                "violations": [v.to_dict() for v in self.violations], "mandates_checked": self.mandates_checked,
                "evidence": self.evidence.scorecard if self.evidence else None, "decision_hash": self.decision_hash}


class Actuator(Protocol):
    """Carries out an approved action (deploy, migrate, publish, place an order...)."""
    def execute(self, action: ActionIntent) -> str: ...


class RefusingActuator:
    """Default actuator: refuses everything. Wire a real one deliberately."""

    def execute(self, action: ActionIntent) -> str:
        raise RuntimeError("no actuator configured")


GATES = ("identity", "halt", "vault", "action", "state", "evidence", "truth", "mandates")


# -- executor ---------------------------------------------------------------
class SoberExecutor:
    def __init__(
        self,
        vault: ColdVault,
        halt: HaltSwitch,
        audit: HashChain,
        actuator: Actuator | None = None,
        *,
        max_state_age: timedelta = timedelta(seconds=5),
        require_evidence_ref: bool = True,
        halt_exempt_verbs: tuple[str, ...] = (),
        oracles: OracleEngine | None = None,
        project_halts: ProjectHaltStore | None = None,
        certifier: CertificateIssuer | None = None,
        truth: TruthEngine | None = None,
        identity: Callable[[str], str | None] | None = None,
        require_actor: bool = False,
        clock: Callable[[], datetime] = utc_now,
    ):
        self._vault = vault
        self._halt = halt
        self._audit = audit
        self._actuator: Actuator = actuator or RefusingActuator()
        self._max_age = max_state_age
        self._require_ref = require_evidence_ref
        self._exempt = tuple(halt_exempt_verbs)
        self._oracles = oracles
        self._project_halts = project_halts
        self._certifier = certifier
        self._truth = truth
        self._identity = identity
        self._require_actor = require_actor
        self._clock = clock
        self._lock = threading.Lock()  # one decision at a time: check and actuate are atomic

    @property
    def halt_exempt_verbs(self) -> tuple[str, ...]:
        return self._exempt

    # -- public -------------------------------------------------------------
    def evaluate(self, action: ActionIntent, snapshot: StateSnapshot, evidence: Mapping[str, Any] | None = None,
                 evidence_ref: Mapping[str, Any] | None = None, *, record_facts: bool = False,
                 actor: str | None = None) -> Evaluation:
        """Run the checklist without actuating anything. With record_facts=False (preflight)
        nothing is written; execute() records facts the truth gate verifies."""
        V: list[Violation] = []
        gates: list[dict[str, Any]] = []

        def gate(name: str, found: list[Violation], ok_detail: str, skipped: bool = False) -> None:
            found = [Violation(**{**v.__dict__, "gate": name}) for v in found]
            V.extend(found)
            gates.append({"gate": name, "status": "fail" if found else "skip" if skipped else "pass",
                          "detail": "; ".join(v.detail for v in found) if found else ok_detail})

        # 0. Identity: who is asking, checked against the revocation list on every action.
        iv: list[Violation] = []
        if actor is None:
            if self._require_actor:
                iv.append(Violation("ACTOR_UNIDENTIFIED", "actions must be submitted by a registered member"))
            id_detail = "no actor (direct call)"
        elif actor.startswith("legacy:"):
            id_detail = f"legacy token {actor[7:]}"
        else:
            code = self._identity(actor) if self._identity else "MEMBER_UNKNOWN"
            if code:
                iv.append(Violation(code, {"MEMBER_REVOKED": f"{actor} is on the revocation list",
                                           "MEMBER_UNKNOWN": f"{actor} is not a registered member",
                                           "IDENTITY_INTEGRITY": "identity ledger fails verification"}.get(code, code),
                                    observed=actor))
            id_detail = f"{actor} active"
        gate("identity", iv, id_detail)

        # Read governance once. A broken vault is reported at gate 2.
        try:
            vstate: VaultState | None = self._vault.state()
            vault_err = None
        except ChainIntegrityError as exc:
            vstate, vault_err = None, str(exc)

        # 1. Kill switches: global, then the action's project (mesh), with explicit exemptions only.
        halt_state = self._halt.state()
        exempt_verb = self._is_exempt(action.verb)
        hv: list[Violation] = []
        if halt_state["halted"] and not exempt_verb:
            hv.append(Violation("SYSTEM_HALT", f"kill switch engaged: {halt_state['reason']}"))
        project_id, mesh_err = resolve_project(vstate.projects, action.scope) if vstate else (None, None)
        if mesh_err == "MESH_UNREGISTERED":
            hv.append(Violation("MESH_UNREGISTERED", f"no mesh project owns scope {action.scope!r}"))
        elif mesh_err == "MESH_AMBIGUOUS":
            hv.append(Violation("MESH_AMBIGUOUS", f"more than one mesh project owns scope {action.scope!r}"))
        project_halted = False
        if project_id is not None:
            halts = self._project_halts.halts_for(project_id) if self._project_halts else []
            if halts is None or halts:
                project_halted = True
                if not exempt_verb:
                    why = "project halt store unreadable (fail-closed)" if halts is None else \
                        "halted by " + ", ".join(f"{h.get('rule_id')} after {h.get('source_project')}:{h.get('event_type')}"
                                                 for h in halts[:3])
                    hv.append(Violation("PROJECT_HALT", f"project {project_id} {why}"))
        exempt = exempt_verb and (halt_state["halted"] or project_halted)
        gate("halt", hv, "engaged, but this verb is exempt (exit valve)" if exempt
             else f"armed, not engaged{' · project ' + project_id if project_id else ''}")

        # 2. Vault integrity.
        mandates = vstate.mandates if vstate else {}
        gate("vault", [Violation("VAULT_INTEGRITY", vault_err)] if vault_err else [],
             f"{len(mandates)} active mandates, chain verified")

        # 3. Action sanity.
        gate("action", self._check_action(action), f"{action.verb} on {action.scope}")
        early_failure = any(v.gate in ("identity", "halt", "vault", "action") for v in V)

        # 4. State.
        values, state_v, invalid = self._check_state(action, snapshot)
        gate("state", state_v, f"{len(values)} variables within contract")

        # 5. Evidence (optional unless a mandate reads logic.evidence_score).
        result: EvidenceResult | None = None
        ev: list[Violation] = []
        if evidence is not None:
            try:
                if not isinstance(evidence, Mapping):
                    raise EvidenceError("evidence must be an object")
                result = evaluate_evidence(evidence.get("model"), action.scope, evidence.get("inputs"))
                ev = self._check_drift(result, evidence_ref)
            except EvidenceError as exc:
                ev = [Violation("EVIDENCE_INVALID", str(exc))]
        gate("evidence", ev, f"{result.model_version} score {result.score}, hashes match" if result
             else "none supplied", skipped=evidence is None)

        # 6. Oracles: the Hub finds the values itself. Never queried after a halt, vault
        #    or action failure, so a refused action leaks nothing to outside sources.
        applicable = [mandates[k] for k in sorted(mandates) if mandates[k].applies_to(action.scope, action.verb)]
        oracle_claims = [c for c in action.claims if "oracle" in c]
        fact_claims = [c for c in action.claims if "fact" in c]
        needed = sorted({r.oracle_id for m in applicable for r in m.rules if r.oracle_id}
                        | {c["oracle"] for c in oracle_claims})
        context: dict[str, Any] = {**values, "action.scope": action.scope, "action.verb": action.verb}
        observations: list[dict[str, Any]] = []
        ov: list[Violation] = []
        verdicts: list[dict[str, Any]] = []
        if (needed or fact_claims) and early_failure:
            gate("truth", [], "not queried: an earlier gate failed", skipped=True)
            invalid |= {f"oracle.{o}" for o in needed}
        elif needed or fact_claims:
            ctx = {"scope": action.scope, "verb": action.verb, "params": action.params}
            for oid in needed:
                defn = vstate.oracles.get(oid) if vstate else None
                if defn is None:
                    ov.append(Violation("ORACLE_UNKNOWN", f"{oid} is not registered in the vault", rule=oid))
                    invalid.add(f"oracle.{oid}")
                    continue
                if self._oracles is None:
                    ov.append(Violation("ORACLE_UNAVAILABLE", "no oracle engine configured on this Hub", rule=oid))
                    invalid.add(f"oracle.{oid}")
                    continue
                obs = self._oracles.observe(defn, ctx)
                observations.append(obs.to_dict())
                if obs.status == AGREED:
                    context[f"oracle.{oid}"] = obs.value
                else:
                    code = "ORACLE_DISAGREEMENT" if obs.status == DISAGREEMENT else "ORACLE_UNAVAILABLE"
                    ov.append(Violation(code, f"{oid}: {obs.agreeing} of {len(defn.sources)} sources agree; "
                                              f"{obs.quorum} required", rule=oid))
                    invalid.add(f"oracle.{oid}")
            for c in oracle_claims:
                oid, key = c["oracle"], f"oracle.{c['oracle']}"
                if key not in context:
                    ov.append(Violation("CLAIM_UNVERIFIED", f"claim on {oid} could not be checked", rule=oid,
                                        observed=_fmt(c["asserted"])))
                    continue
                kind = vstate.oracles[oid].value_kind
                try:
                    asserted = oracle_coerce(kind, c["asserted"])
                    tol = vstate.oracles[oid].tolerance
                    same = abs(asserted - context[key]) <= tol if kind == "decimal" else asserted == context[key]
                except (FetchError, TypeError):
                    same = False
                if not same:
                    ov.append(Violation("CLAIM_CONTRADICTED", f"the action claims {oid} is {_fmt(c['asserted'])}; "
                                                              f"the sources say {_fmt(context[key])}",
                                        rule=oid, observed=_fmt(context[key]), limit=_fmt(c["asserted"])))
            for c in fact_claims:
                key = f"{c['fact']['subject']} {c['fact']['predicate']}"
                if self._truth is None or vstate is None:
                    ov.append(Violation("CLAIM_UNVERIFIED", "no truth engine on this Hub", rule=key))
                    continue
                try:
                    v = self._truth.judge(vstate, c, record=record_facts)
                except ChainIntegrityError as exc:
                    ov.append(Violation("FACTS_INTEGRITY", f"Fact Store fails verification: {exc}", rule=key))
                    continue
                verdicts.append(v.to_dict())
                if v.verdict == CONSISTENT:
                    continue
                fact_val = str(v.fact["value"]) if v.fact else None
                code = {HALLUCINATION: "HALLUCINATION", CONTRADICTED: "CLAIM_CONTRADICTED"}.get(v.verdict, "CLAIM_UNVERIFIED")
                ov.append(Violation(code, v.detail, rule=key, observed=fact_val, limit=_fmt(c["asserted"])))
            gate("truth", ov, f"{len(needed)} oracle(s) agreed, {len(action.claims)} claim(s) proven true")
        else:
            gate("truth", [], "no claims to verify", skipped=True)

        # 7. Mandates.
        if result is not None and not ev:
            context["logic.evidence_score"] = result.score
        checked: list[str] = []
        mv: list[Violation] = []
        if vstate is not None:
            if not applicable:
                mv.append(Violation("UNGOVERNED", f"no active mandate governs {action.verb!r} on {action.scope!r}; "
                                                  "ungoverned actions are refused"))
            for m in applicable:
                checked.append(m.mandate_id)
                mv += self._check_mandate(m, context, invalid, evidence_supplied=evidence is not None)
        gate("mandates", mv, f"{len(checked)} mandates pass" if vstate else "not evaluated: vault unverified",
             skipped=vstate is None)

        decision = {
            "actor": actor,
            "action": action.to_dict(),
            "state": snapshot.to_dict(),
            "evidence": result.scorecard if result else None,
            "evidence_ref": _ref_dict(evidence_ref),
            "halt": {"halted": halt_state["halted"], "exempt": exempt, "exempt_verbs": list(self._exempt),
                     "project_halted": project_halted},
            "project_id": project_id,
            "oracle_observations": observations,
            "truth_verdicts": verdicts,
            "vault_head": self._safe_head(),
            "mandates_checked": checked,
            "violations": [v.to_dict() for v in V],
        }
        return Evaluation(action, V, decision, sha256_hex(decision), result, checked, gates, project_id, observations,
                          verdicts)

    def execute(self, action: ActionIntent, snapshot: StateSnapshot, evidence: Mapping[str, Any] | None = None,
                evidence_ref: Mapping[str, Any] | None = None, *, actor: str | None = None) -> Receipt:
        with self._lock:
            e = self.evaluate(action, snapshot, evidence, evidence_ref, record_facts=True, actor=actor)
            record = {**e.decision, "decision_hash": e.decision_hash}
            if e.violations:
                seq = self._record("executor.veto", record, best_effort=True)
                raise VetoException(action.action_id, e.violations, e.decision_hash, seq, e)

            # Final gates: re-read the revocation list and the kill switches immediately before actuation.
            if actor and not actor.startswith("legacy:") and self._identity and self._identity(actor):
                v = [Violation("MEMBER_REVOKED", f"{actor} was revoked during evaluation", gate="identity")]
                seq = self._record("executor.veto", {**record, "violations": [x.to_dict() for x in v]}, best_effort=True)
                raise VetoException(action.action_id, v, e.decision_hash, seq, e)
            project_halts = self._project_halts.halts_for(e.project_id) if (self._project_halts and e.project_id) else []
            if ((self._halt.is_halted() or project_halts is None or project_halts)
                    and not self._is_exempt(action.verb)):
                v = [Violation("SYSTEM_HALT", "kill switch engaged during evaluation", gate="halt")]
                seq = self._record("executor.veto", {**record, "violations": [x.to_dict() for x in v]}, best_effort=True)
                raise VetoException(action.action_id, v, e.decision_hash, seq)

            # Record approval BEFORE actuating. No audit, no action.
            seq = self._record("executor.approve", record, best_effort=False)
            if self._certifier is not None:
                # Mesh: the project's own server acts, after verifying this certificate.
                cert = self._certifier.issue(action.to_dict(), e.decision_hash, e.project_id)
                self._record("executor.certified", {"action_id": action.action_id, "project_id": e.project_id,
                                                    "certificate": cert}, best_effort=False)
                return Receipt(action.action_id, "cert:" + cert["cert_id"], e.decision_hash, seq,
                               e.evidence.scorecard if e.evidence else None, e.mandates_checked, e.project_id, cert)
            try:
                execution_id = self._actuator.execute(action)
            except Exception as exc:
                self._record("executor.actuation_failed", {"action_id": action.action_id, "error": type(exc).__name__,
                                                           "decision_hash": e.decision_hash}, best_effort=True)
                raise
            self._record("executor.actuated", {"action_id": action.action_id, "execution_id": execution_id,
                                               "decision_hash": e.decision_hash}, best_effort=True)
            return Receipt(action.action_id, execution_id, e.decision_hash, seq,
                           e.evidence.scorecard if e.evidence else None, e.mandates_checked, e.project_id)

    # -- gates ----------------------------------------------------------------
    def _is_exempt(self, verb: str) -> bool:
        return bool(VERB_RE.match(verb)) and any(pattern_matches(p, verb) for p in self._exempt)

    @staticmethod
    def _check_action(a: ActionIntent) -> list[Violation]:
        out = []
        if not ACTION_ID_RE.match(a.action_id):
            out.append(Violation("ACTION_INVALID", "action_id missing or malformed", observed=a.action_id[:32]))
        if not ENTITY_RE.match(a.scope):
            out.append(Violation("ACTION_INVALID", "scope (entity id) missing or malformed", observed=a.scope[:32]))
        if len(a.verb) > MAX_VERB or not VERB_RE.match(a.verb):
            out.append(Violation("ACTION_INVALID", "verb must look like deploy or db.migrate", observed=a.verb[:32]))
        if a.params_error:
            out.append(Violation("ACTION_INVALID", a.params_error))
        if a.claims_error:
            out.append(Violation("ACTION_INVALID", a.claims_error))
        return out

    def _check_state(self, a: ActionIntent, s: StateSnapshot) -> tuple[dict[str, Any], list[Violation], set[str]]:
        out = []
        if s.scope != a.scope:
            out.append(Violation("STATE_MISMATCH", "state snapshot is for a different scope",
                                 observed=s.scope[:64], limit=a.scope[:64]))
        if s.as_of is None:
            out.append(Violation("STATE_INVALID", "as_of missing or not a timezone-aware timestamp"))
        else:
            age = self._clock() - s.as_of
            if age > self._max_age:
                out.append(Violation("STATE_STALE", "state snapshot too old", observed=f"{age.total_seconds():.3f}s",
                                     limit=f"<= {self._max_age.total_seconds():.3f}s"))
            if age < -timedelta(seconds=1):
                out.append(Violation("STATE_FUTURE", "state timestamp is in the future (clock skew)"))
        values, errors = parse_state(s.state)
        for path, msg in errors:
            out.append(Violation("STATE_INVALID", msg, rule=path))
        return values, out, {p for p, _ in errors}

    def _check_drift(self, r: EvidenceResult, ref: Mapping[str, Any] | None) -> list[Violation]:
        if not isinstance(ref, Mapping) or not ref:
            if self._require_ref:
                return [Violation("EVIDENCE_UNREFERENCED",
                                  "no scorecard reference; the operator must review the evidence first")]
            return []
        out = []
        version = ref.get("model_version")
        if version is not None and version != r.model_version:
            out.append(Violation("EVIDENCE_DRIFT", "evidence model changed since the scorecard was issued",
                                 observed=str(version)[:64], limit=r.model_version))
        for key, actual in (("inputs_hash", r.inputs_hash), ("scorecard_hash", r.scorecard_hash)):
            claimed = ref.get(key)
            if claimed is None and not self._require_ref:
                continue
            if not isinstance(claimed, str) or claimed.lower() != actual:
                what = "evidence inputs" if key == "inputs_hash" else "scorecard (weights, steps or score)"
                out.append(Violation("EVIDENCE_DRIFT", f"{what} differ from what the analyst issued",
                                     rule=key, observed=str(claimed)[:64], limit=actual))
        return out

    @staticmethod
    def _check_mandate(m: Mandate, ctx: Mapping[str, Any], invalid: set[str], *, evidence_supplied: bool) -> list[Violation]:
        out = []
        for rule in m.rules:
            if rule.field in invalid:
                continue  # already reported as STATE_INVALID
            if rule.field not in ctx:
                detail = f"{rule.field} not provided"
                if rule.field == "logic.evidence_score":
                    detail = "evidence required but invalid or drifted" if evidence_supplied else \
                        "evidence required: supply a scorecard for this action"
                out.append(Violation("MISSING_DATA", detail, mandate_id=m.mandate_id, rule=rule.describe()))
                continue
            try:
                ok = rule.evaluate(ctx[rule.field])
            except (ValueError, ArithmeticError):
                out.append(Violation("MALFORMED_DATA", f"{rule.field} is not usable as {rule.kind}",
                                     mandate_id=m.mandate_id, rule=rule.describe(), observed=_fmt(ctx[rule.field])))
                continue
            if not ok:
                out.append(Violation("MANDATE_BREACH", m.description or rule.describe(), mandate_id=m.mandate_id,
                                     rule=rule.describe(), observed=_fmt(ctx[rule.field]), limit=rule.limit_repr()))
        return out

    # -- helpers ------------------------------------------------------------
    def _safe_head(self) -> dict[str, Any] | None:
        try:
            return self._vault.head()
        except ChainIntegrityError:
            return None

    def _record(self, kind: str, payload: dict[str, Any], *, best_effort: bool) -> int | None:
        try:
            return self._audit.append(kind, payload, "sober-executor").seq
        except Exception as exc:  # noqa: BLE001
            if best_effort:
                return None
            raise AuditUnavailable(f"audit write failed ({type(exc).__name__}); action not carried out") from exc


def _ref_dict(ref: Any) -> dict[str, str] | None:
    if not isinstance(ref, Mapping):
        return None
    return {k: str(ref[k])[:64] for k in ("model_version", "inputs_hash", "scorecard_hash", "score") if k in ref}


def _fmt(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, Decimal):
        return format(v, "f")
    return str(v)[:64]


__all__ = ["SoberExecutor", "VetoException", "Violation", "ActionIntent", "StateSnapshot", "Receipt",
           "Evaluation", "Actuator", "RefusingActuator", "AuditUnavailable", "GATES"]
