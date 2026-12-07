"""Evidence models: deterministic scorers the executor can recompute.

An evidence model turns raw inputs about a subject into a 0-100 score with a
full, hashed breakdown. The executor never trusts a score it is handed: it
recomputes the model from the raw inputs and compares both hashes with the
reference the operator reviewed. The recomputed score becomes the derived
state variable logic.evidence_score, which mandates can gate on.

Evidence is advisory to the mandates, never a substitute for them: a high
evidence score cannot outvote a failed Logic, Security or Resource rule.

Register a new model by adding a function to MODELS. It must be a pure
function of (subject, inputs): no clock, no randomness, no model calls.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Callable, Mapping

from .conviction import MODEL_VERSION as CONVICTION_V2, ConvictionInputs, SignalError, score_conviction


class EvidenceError(ValueError):
    """Inputs are missing or malformed, or the model is unknown. No score."""


@dataclass(frozen=True)
class EvidenceResult:
    model_version: str
    subject: str
    score: Decimal
    inputs_hash: str
    scorecard_hash: str
    scorecard: dict[str, Any]

    def ref(self) -> dict[str, str]:
        """What the operator approves and the executor must match."""
        return {"model_version": self.model_version, "inputs_hash": self.inputs_hash,
                "scorecard_hash": self.scorecard_hash, "score": format(self.score, "f")}


def _conviction(subject: str, inputs: Mapping[str, Any]) -> EvidenceResult:
    """Market-signal model (finance profile): insider, politician, sentiment, volume, macro."""
    try:
        r = score_conviction(ConvictionInputs.from_dict({**inputs, "ticker": subject}))
    except SignalError as exc:
        raise EvidenceError(str(exc)) from exc
    return EvidenceResult(r.model_version, r.ticker, r.score, r.inputs_hash, r.scorecard_hash, r.to_dict())


MODELS: dict[str, tuple[str, Callable[[str, Mapping[str, Any]], EvidenceResult]]] = {
    CONVICTION_V2: ("Market signals: insider, politician, sentiment, volume, macro (finance)", _conviction),
}


def evaluate_evidence(model: Any, subject: Any, inputs: Any) -> EvidenceResult:
    if not isinstance(model, str) or model not in MODELS:
        raise EvidenceError(f"unknown evidence model {str(model)[:64]!r}; known: {sorted(MODELS)}")
    if not isinstance(subject, str) or not subject.strip():
        raise EvidenceError("evidence subject missing")
    if not isinstance(inputs, Mapping):
        raise EvidenceError("evidence inputs must be an object")
    return MODELS[model][1](subject.strip(), inputs)


def list_models() -> list[dict[str, str]]:
    return [{"model_version": k, "description": v[0]} for k, v in MODELS.items()]
