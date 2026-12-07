"""Sober Executor: the single, deterministic brake between an AI-proposed action
and the system that would carry it out.

It never asks a model whether an action is safe. It runs a fixed checklist, in
a fixed order, against the Cold Vault and the inputs it is handed:

  1. halt        kill switch engaged -> veto (except verbs explicitly exempted
                 at startup, e.g. rollbacks or position exits)
  2. vault       hash chain must verify
  3. action      action_id, scope, verb and params well-formed
  4. state       snapshot present, for this scope, fresh, every value inside
                 its Universal State Variable contract
  5. evidence    if supplied: recomputed here from raw inputs, both hashes must
                 match the scorecard the operator reviewed
  6. mandates    every active mandate whose scope and verbs match; an action no
                 mandate governs is refused

Every gate runs and every breach is reported. Any breach raises
VetoException, whatever the evidence score: a failed Logic, Security or
Resource rule cannot be outvoted. Missing data is a breach, never a pass.
Every decision is appended to the audit chain before the function returns;
if the audit write fails, nothing is actuated.

Guarantee boundary: the checklist cannot be bypassed only if this object is
the sole holder of the credentials that carry actions out (deploy keys,
broker keys, admin tokens). Build the Actuator inside this process and give
no other component access to it.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Callable, Mapping, Protocol

from ..analyst.evidence import EvidenceError, EvidenceResult, evaluate_evidence
from ..common.canonical import canonical_json, parse_utc, sha256_hex, utc_now
from ..schema.state import parse_state
from ..system.halt import HaltSwitch
from ..vault.cold_vault import ColdVault
from ..vault.hash_chain import ChainIntegrityError, HashChain
from ..vault.mandates import Mandate, pattern_matches

ACTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
ENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
VERB_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
MAX_VERB = 64
MAX_PARAMS_BYTES = 16_384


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

    def __init__(self, action_id: str, violations: list[Violation], decision_hash: str, audit_seq: int | None):
        self.action_id = action_id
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

    @classmethod
    def from_dict(cls, raw: Any) -> "ActionIntent":
        raw = raw if isinstance(raw, Mapping) else {}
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
                   str(raw.get("verb", ""))[:80], dict(params), err)

    @property
    def params_hash(self) -> str:
        return sha256_hex(self.params)

    def to_dict(self) -> dict[str, Any]:
        return {"action_id": self.action_id, "scope": self.scope, "verb": self.verb,
                "params": dict(self.params), "params_hash": self.params_hash}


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

    @property
    def approved(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict[str, Any]:
        return {"approved": self.approved, "action_id": self.action.action_id, "gates": self.gates,
                "violations": [v.to_dict() for v in self.violations], "mandates_checked": self.mandates_checked,
                "evidence": self.evidence.scorecard if self.evidence else None, "decision_hash": self.decision_hash}


class Actuator(Protocol):
    """Carries out an approved action (deploy, migrate, publish, place an order...)."""
    def execute(self, action: ActionIntent) -> str: ...


class RefusingActuator:
    """Default actuator: refuses everything. Wire a real one deliberately."""

    def execute(self, action: ActionIntent) -> str:
        raise RuntimeError("no actuator configured")


GATES = ("halt", "vault", "action", "state", "evidence", "mandates")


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
        clock: Callable[[], datetime] = utc_now,
    ):
        self._vault = vault
        self._halt = halt
        self._audit = audit
        self._actuator: Actuator = actuator or RefusingActuator()
        self._max_age = max_state_age
        self._require_ref = require_evidence_ref
        self._exempt = tuple(halt_exempt_verbs)
        self._clock = clock
        self._lock = threading.Lock()  # one decision at a time: check and actuate are atomic

    @property
    def halt_exempt_verbs(self) -> tuple[str, ...]:
        return self._exempt

    # -- public -------------------------------------------------------------
    def evaluate(self, action: ActionIntent, snapshot: StateSnapshot, evidence: Mapping[str, Any] | None = None,
                 evidence_ref: Mapping[str, Any] | None = None) -> Evaluation:
        """Run the checklist without recording or actuating anything (preflight)."""
        V: list[Violation] = []
        gates: list[dict[str, Any]] = []

        def gate(name: str, found: list[Violation], ok_detail: str, skipped: bool = False) -> None:
            found = [Violation(**{**v.__dict__, "gate": name}) for v in found]
            V.extend(found)
            gates.append({"gate": name, "status": "fail" if found else "skip" if skipped else "pass",
                          "detail": "; ".join(v.detail for v in found) if found else ok_detail})

        # 1. Kill switch, with explicit exemptions only.
        halt_state = self._halt.state()
        exempt = halt_state["halted"] and self._is_exempt(action.verb)
        gate("halt", [Violation("SYSTEM_HALT", f"kill switch engaged: {halt_state['reason']}")]
             if halt_state["halted"] and not exempt else [],
             "engaged, but this verb is exempt (exit valve)" if exempt else "armed, not engaged")

        # 2. Vault integrity.
        mandates: dict[str, Mandate] = {}
        vault_ok = True
        try:
            mandates = self._vault.active_mandates()
        except ChainIntegrityError as exc:
            vault_ok = False
            gate("vault", [Violation("VAULT_INTEGRITY", str(exc))], "")
        if vault_ok:
            gate("vault", [], f"{len(mandates)} active mandates, chain verified")

        # 3. Action sanity.
        gate("action", self._check_action(action), f"{action.verb} on {action.scope}")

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

        # 6. Mandates.
        context: dict[str, Any] = {**values, "action.scope": action.scope, "action.verb": action.verb}
        if result is not None and not ev:
            context["logic.evidence_score"] = result.score
        checked: list[str] = []
        mv: list[Violation] = []
        if vault_ok:
            applicable = [mandates[k] for k in sorted(mandates) if mandates[k].applies_to(action.scope, action.verb)]
            if not applicable:
                mv.append(Violation("UNGOVERNED", f"no active mandate governs {action.verb!r} on {action.scope!r}; "
                                                  "ungoverned actions are refused"))
            for m in applicable:
                checked.append(m.mandate_id)
                mv += self._check_mandate(m, context, invalid, evidence_supplied=evidence is not None)
        gate("mandates", mv, f"{len(checked)} mandates pass" if vault_ok else "not evaluated: vault unverified",
             skipped=not vault_ok)

        decision = {
            "action": action.to_dict(),
            "state": snapshot.to_dict(),
            "evidence": result.scorecard if result else None,
            "evidence_ref": _ref_dict(evidence_ref),
            "halt": {"halted": halt_state["halted"], "exempt": exempt, "exempt_verbs": list(self._exempt)},
            "vault_head": self._safe_head(),
            "mandates_checked": checked,
            "violations": [v.to_dict() for v in V],
        }
        return Evaluation(action, V, decision, sha256_hex(decision), result, checked, gates)

    def execute(self, action: ActionIntent, snapshot: StateSnapshot, evidence: Mapping[str, Any] | None = None,
                evidence_ref: Mapping[str, Any] | None = None) -> Receipt:
        with self._lock:
            e = self.evaluate(action, snapshot, evidence, evidence_ref)
            record = {**e.decision, "decision_hash": e.decision_hash}
            if e.violations:
                seq = self._record("executor.veto", record, best_effort=True)
                raise VetoException(action.action_id, e.violations, e.decision_hash, seq)

            # Final gate: re-read the kill switch immediately before actuation.
            if self._halt.is_halted() and not self._is_exempt(action.verb):
                v = [Violation("SYSTEM_HALT", "kill switch engaged during evaluation", gate="halt")]
                seq = self._record("executor.veto", {**record, "violations": [x.to_dict() for x in v]}, best_effort=True)
                raise VetoException(action.action_id, v, e.decision_hash, seq)

            # Record approval BEFORE actuating. No audit, no action.
            seq = self._record("executor.approve", record, best_effort=False)
            try:
                execution_id = self._actuator.execute(action)
            except Exception as exc:
                self._record("executor.actuation_failed", {"action_id": action.action_id, "error": type(exc).__name__,
                                                           "decision_hash": e.decision_hash}, best_effort=True)
                raise
            self._record("executor.actuated", {"action_id": action.action_id, "execution_id": execution_id,
                                               "decision_hash": e.decision_hash}, best_effort=True)
            return Receipt(action.action_id, execution_id, e.decision_hash, seq,
                           e.evidence.scorecard if e.evidence else None, e.mandates_checked)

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
