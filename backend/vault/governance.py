"""Multi-Sig Sovereign: every change to the Cold Vault needs M-of-N signatures.

Trust model
-----------
A quorum.policy entry names the signers (operator id + Ed25519 public key)
and the threshold M (at least 2). From that entry on, every vault entry must
carry a proposal and at least M valid signatures from the current policy's
signers over that proposal. The signatures live inside the entry, and replay
re-verifies them, so rewriting the vault file is no longer enough to change
the rules: a forger would also need M private keys.

A proposal is bound to the vault head it was made against (base_head) and to
an expiry. It can only be applied while the vault head is still base_head,
so signatures cannot be replayed onto a different vault state.

Entries written before the first policy (single-operator era, including v1
trading mandates) stay valid: they are part of the chain. After the first
policy, an unsigned entry is a ChainIntegrityError.

Change kinds
------------
quorum.policy        replace the signer set and threshold
mandate.commit       add a mandate (mandate/v2)
mandate.revoke       {"mandate_id", "reason"}
oracle.register      add an oracle definition
oracle.retire        {"oracle_id", "reason"}
mesh.project         add a project
mesh.project.retire  {"project_id", "reason"}
mesh.rule            add a cross-project rule
mesh.rule.retire     {"rule_id", "reason"}
mesh.clear           {"project_id", "halt_ids": [...], "reason"}: lift project halts
system.arm           {"reason"}: disengage the global kill switch
truth.binding        which oracle may establish which predicate (backend/truth/model.py)
truth.binding.retire {"binding_id", "reason"}
fact.assert          a fact the quorum vouches for
fact.retract         {"subject", "predicate", "reason"}: forget a fact; the next claim re-verifies it
identity.invite      an L3/L4 invite: {"invite_id", "token_sha256", "level", "projects", "note", "expires_at"}
identity.level       {"member_id", "level", "reason"}: any change into or out of L3/L4
identity.reinstate   {"member_id", "reason"}: undo a Purge

Truth kinds (oracles, bindings, facts and the policy itself) need a strict
majority of all signers, even if the general threshold is lower.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..common import signing
from ..common.canonical import parse_utc, sha256_hex
from ..mesh.registry import CrossRule, MeshError, Project, parse_project, parse_rule as parse_xrule
from ..oracle.definitions import OracleDef, OracleError, parse_oracle
from ..truth.model import Binding, TruthError, check_key, parse_asserted_fact, parse_binding
from .mandates import Mandate, MandateError, parse_mandate

POLICY, COMMIT, REVOKE = "quorum.policy", "mandate.commit", "mandate.revoke"
ORACLE, ORACLE_RETIRE = "oracle.register", "oracle.retire"
PROJECT, PROJECT_RETIRE = "mesh.project", "mesh.project.retire"
XRULE, XRULE_RETIRE, CLEAR = "mesh.rule", "mesh.rule.retire", "mesh.clear"
ARM = "system.arm"
BINDING, BINDING_RETIRE, FACT_ASSERT, FACT_RETRACT = "truth.binding", "truth.binding.retire", "fact.assert", "fact.retract"
ID_INVITE, ID_LEVEL, ID_REINSTATE = "identity.invite", "identity.level", "identity.reinstate"
KINDS = (POLICY, COMMIT, REVOKE, ORACLE, ORACLE_RETIRE, PROJECT, PROJECT_RETIRE, XRULE, XRULE_RETIRE, CLEAR, ARM,
         BINDING, BINDING_RETIRE, FACT_ASSERT, FACT_RETRACT, ID_INVITE, ID_LEVEL, ID_REINSTATE)
IDENTITY_KINDS = (ID_INVITE, ID_LEVEL, ID_REINSTATE)
TRUTH_KINDS = (POLICY, ORACLE, ORACLE_RETIRE, BINDING, BINDING_RETIRE, FACT_ASSERT, FACT_RETRACT)

OPERATOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MIN_THRESHOLD = 2
MAX_SIGNERS = 32
PROPOSAL_VERSION = "sovereign-proposal/1"


class GovernanceError(ValueError):
    """A proposed change is invalid against the current vault state."""


class QuorumError(ValueError):
    """Signatures missing, invalid, or fewer than the threshold."""


@dataclass(frozen=True)
class QuorumPolicy:
    threshold: int
    signers: Mapping[str, str]  # operator_id -> public key (b64)

    @property
    def majority(self) -> int:
        return len(self.signers) // 2 + 1

    def required(self, kind: str) -> int:
        """Signatures a change of this kind needs."""
        return max(self.threshold, self.majority) if kind in TRUTH_KINDS else self.threshold

    def to_payload(self) -> dict[str, Any]:
        return {"threshold": self.threshold, "truth_threshold": max(self.threshold, self.majority),
                "signers": [{"operator_id": k, "public_key": v, "key_id": signing.key_id(v)}
                            for k, v in sorted(self.signers.items())]}


def parse_policy(raw: Any) -> QuorumPolicy:
    if not isinstance(raw, Mapping):
        raise GovernanceError("policy must be an object")
    signers = raw.get("signers")
    if not isinstance(signers, list) or not signers or len(signers) > MAX_SIGNERS:
        raise GovernanceError(f"policy needs 1 to {MAX_SIGNERS} signers")
    out: dict[str, str] = {}
    keys = set()
    for s in signers:
        if not isinstance(s, Mapping):
            raise GovernanceError("each signer must be an object")
        oid, pk = s.get("operator_id"), s.get("public_key")
        if not isinstance(oid, str) or not OPERATOR_ID_RE.match(oid) or oid in out:
            raise GovernanceError(f"bad or duplicate operator_id {str(oid)[:40]!r}")
        if not isinstance(pk, str) or not signing.valid_public_key(pk) or pk in keys:
            raise GovernanceError(f"{oid}: public_key must be a distinct base64 Ed25519 key")
        out[oid] = pk
        keys.add(pk)
    t = raw.get("threshold")
    if isinstance(t, bool) or not isinstance(t, int) or not MIN_THRESHOLD <= t <= len(out):
        raise GovernanceError(f"threshold must be an integer from {MIN_THRESHOLD} to {len(out)} (no single key may "
                              "change the rules)")
    return QuorumPolicy(t, out)


@dataclass
class VaultState:
    policy: QuorumPolicy | None = None
    mandates: dict[str, Mandate] = field(default_factory=dict)
    oracles: dict[str, OracleDef] = field(default_factory=dict)
    projects: dict[str, Project] = field(default_factory=dict)
    rules: dict[str, CrossRule] = field(default_factory=dict)
    clears: list[dict[str, Any]] = field(default_factory=list)   # applied mesh.clear entries
    arms: list[dict[str, Any]] = field(default_factory=list)     # applied system.arm entries
    bindings: dict[str, Binding] = field(default_factory=dict)
    asserted_facts: list[dict[str, Any]] = field(default_factory=list)  # with seq and committed_at
    retractions: list[dict[str, Any]] = field(default_factory=list)
    identity_events: list[dict[str, Any]] = field(default_factory=list)  # {kind, payload, seq, committed_at}


def _reason(raw: Mapping[str, Any]) -> str:
    return str(raw.get("reason", ""))[:280]


def normalize_change(kind: str, payload: Any, state: VaultState) -> dict[str, Any]:
    """Validate a change against the current state. Returns the canonical payload."""
    if kind not in KINDS:
        raise GovernanceError(f"unknown change kind {str(kind)[:40]!r}; allowed {list(KINDS)}")
    if not isinstance(payload, Mapping):
        raise GovernanceError("payload must be an object")
    try:
        if kind == POLICY:
            return parse_policy(payload).to_payload()
        if kind == COMMIT:
            m = parse_mandate(payload)
            if m.mandate_id in state.mandates:
                raise GovernanceError(f"{m.mandate_id} is already active; revoke it first")
            return m.to_payload()
        if kind == REVOKE:
            mid = str(payload.get("mandate_id", ""))
            if mid not in state.mandates:
                raise GovernanceError(f"{mid} is not active")
            return {"mandate_id": mid, "reason": _reason(payload)}
        if kind == ORACLE:
            o = parse_oracle(payload)
            if o.oracle_id in state.oracles:
                raise GovernanceError(f"{o.oracle_id} is already registered; retire it first")
            return o.to_payload()
        if kind == ORACLE_RETIRE:
            oid = str(payload.get("oracle_id", ""))
            if oid not in state.oracles:
                raise GovernanceError(f"{oid} is not registered")
            return {"oracle_id": oid, "reason": _reason(payload)}
        if kind == PROJECT:
            p = parse_project(payload)
            if p.project_id in state.projects:
                raise GovernanceError(f"project {p.project_id} already exists")
            return p.to_payload()
        if kind == PROJECT_RETIRE:
            pid = str(payload.get("project_id", ""))
            if pid not in state.projects:
                raise GovernanceError(f"project {pid} does not exist")
            return {"project_id": pid, "reason": _reason(payload)}
        if kind == XRULE:
            r = parse_xrule(payload)
            if r.rule_id in state.rules:
                raise GovernanceError(f"{r.rule_id} already exists")
            for pid in (*r.when_projects, *r.halt_projects):
                if pid not in ("*", "$source") and pid not in state.projects:
                    raise GovernanceError(f"rule names unknown project {pid!r}")
            return r.to_payload()
        if kind == XRULE_RETIRE:
            rid = str(payload.get("rule_id", ""))
            if rid not in state.rules:
                raise GovernanceError(f"{rid} does not exist")
            return {"rule_id": rid, "reason": _reason(payload)}
        if kind == BINDING:
            b = parse_binding(payload)
            if b.binding_id in state.bindings:
                raise GovernanceError(f"{b.binding_id} already exists")
            if b.oracle_id not in state.oracles:
                raise GovernanceError(f"binding names unregistered oracle {b.oracle_id}")
            for other in state.bindings.values():
                if other.predicate == b.predicate:  # one source of truth per predicate
                    raise GovernanceError(f"{other.binding_id} already binds {b.predicate}; retire it first")
            return b.to_payload()
        if kind == BINDING_RETIRE:
            bid = str(payload.get("binding_id", ""))
            if bid not in state.bindings:
                raise GovernanceError(f"{bid} does not exist")
            return {"binding_id": bid, "reason": _reason(payload)}
        if kind == FACT_ASSERT:
            return parse_asserted_fact(payload)
        if kind == FACT_RETRACT:
            subject, predicate = check_key(payload.get("subject"), payload.get("predicate"))
            return {"subject": subject, "predicate": predicate, "reason": _reason(payload)}
        if kind in IDENTITY_KINDS:
            from ..identity.model import normalize_identity_change  # local import: identity imports governance
            return normalize_identity_change(kind, payload)
        if kind == CLEAR:
            pid, ids = str(payload.get("project_id", "")), payload.get("halt_ids")
            if pid not in state.projects:
                raise GovernanceError(f"project {pid} does not exist")
            if not isinstance(ids, list) or not ids or len(ids) > 256 or not all(isinstance(i, str) and len(i) <= 64 for i in ids):
                raise GovernanceError("halt_ids must be a non-empty list of halt ids")
            return {"project_id": pid, "halt_ids": sorted(set(ids)), "reason": _reason(payload)}
        return {"reason": _reason(payload)}  # ARM
    except (MandateError, OracleError, MeshError, TruthError) as exc:
        raise GovernanceError(str(exc)) from exc


def apply_change(state: VaultState, kind: str, payload: Mapping[str, Any], seq: int, committed_at: str = "") -> None:
    if kind == POLICY:
        state.policy = parse_policy(payload)
    elif kind == COMMIT:
        m = parse_mandate(payload, allow_legacy=True)
        state.mandates[m.mandate_id] = m
    elif kind == REVOKE:
        state.mandates.pop(payload["mandate_id"], None)
    elif kind == ORACLE:
        o = parse_oracle(payload)
        state.oracles[o.oracle_id] = o
    elif kind == ORACLE_RETIRE:
        state.oracles.pop(payload["oracle_id"], None)
    elif kind == PROJECT:
        p = parse_project(payload)
        state.projects[p.project_id] = p
    elif kind == PROJECT_RETIRE:
        state.projects.pop(payload["project_id"], None)
    elif kind == XRULE:
        r = parse_xrule(payload)
        state.rules[r.rule_id] = r
    elif kind == XRULE_RETIRE:
        state.rules.pop(payload["rule_id"], None)
    elif kind == CLEAR:
        state.clears.append({**payload, "seq": seq})
    elif kind == ARM:
        state.arms.append({**payload, "seq": seq})
    elif kind == BINDING:
        b = parse_binding(payload)
        state.bindings[b.binding_id] = b
    elif kind == BINDING_RETIRE:
        state.bindings.pop(payload["binding_id"], None)
    elif kind == FACT_ASSERT:
        state.asserted_facts.append({**payload, "seq": seq, "committed_at": committed_at})
    elif kind == FACT_RETRACT:
        state.retractions.append({**payload, "seq": seq, "committed_at": committed_at})
    elif kind in IDENTITY_KINDS:
        state.identity_events.append({"kind": kind, "payload": dict(payload), "seq": seq, "committed_at": committed_at})


# -- proposals and signatures ----------------------------------------------------------
def proposal_hash(kind: str, payload: Mapping[str, Any], base_head: str, expires_at: str) -> str:
    return sha256_hex({"v": PROPOSAL_VERSION, "change": {"kind": kind, "payload": payload},
                       "base_head": base_head, "expires_at": expires_at})


def count_valid_approvals(policy: QuorumPolicy, phash: str, approvals: Any) -> tuple[int, list[dict[str, str]]]:
    """Distinct policy signers with a valid signature over phash.
    Returns (count, the first valid approval per signer, sorted by operator_id)."""
    if not isinstance(approvals, list):
        return 0, []
    ok: dict[str, str] = {}
    for a in approvals:
        if not isinstance(a, Mapping):
            continue
        oid, sig = a.get("operator_id"), a.get("signature")
        pk = policy.signers.get(oid) if isinstance(oid, str) else None
        if pk and oid not in ok and isinstance(sig, str) and signing.verify(pk, signing.PROPOSAL, phash, sig):
            ok[oid] = sig
    return len(ok), [{"operator_id": k, "signature": ok[k]} for k in sorted(ok)]


def verify_signed_entry(policy: QuorumPolicy, entry_prev_hash: str, committed_at: str,
                        payload: Mapping[str, Any], kind: str) -> None:
    """Raise QuorumError unless this vault entry carries a valid, current, M-of-N approval."""
    prop = payload.get("proposal")
    change = payload.get("change")
    if not isinstance(prop, Mapping) or not isinstance(change, Mapping) or change.get("kind") != kind:
        raise QuorumError("entry is not a signed proposal")
    phash = proposal_hash(kind, change.get("payload", {}), str(prop.get("base_head")), str(prop.get("expires_at")))
    if phash != prop.get("proposal_hash"):
        raise QuorumError("proposal hash does not match its contents")
    if prop.get("base_head") != entry_prev_hash:
        raise QuorumError("proposal was signed against a different vault head")
    try:
        if parse_utc(committed_at) > parse_utc(str(prop.get("expires_at"))):
            raise QuorumError("proposal had expired when it was applied")
    except ValueError as exc:
        raise QuorumError("bad timestamps") from exc
    n, _ = count_valid_approvals(policy, phash, payload.get("approvals"))
    if n < policy.required(kind):
        raise QuorumError(f"{n} valid signatures; {kind} requires {policy.required(kind)}")
