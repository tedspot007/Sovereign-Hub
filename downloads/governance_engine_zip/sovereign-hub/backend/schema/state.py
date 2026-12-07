"""Universal State Variables: the fixed vocabulary every governed action is judged in.

A state snapshot describes the world at the moment an action is requested,
in three dimensions that apply to any project, plus one open namespace:

  resource.*   what the action consumes          (cost, quota, time, blast radius)
  security.*   who is acting and where data goes (clearance, auth, destination)
  logic.*      how sure the system is            (verification, contradictions)
  domain.*     anything project-specific         (price, build number, player count)

Every core variable has a kind, bounds and, for enums, a closed list of
values. A value outside that contract is STATE_INVALID, never coerced.
Derived variables (action.*, logic.evidence_score) are computed by the
executor and may not be supplied by the caller.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..common.canonical import to_decimal

DECIMAL, INTEGER, ENUM, TEXT, BOOLEAN = "decimal", "integer", "enum", "text", "boolean"

DIMENSIONS = ("resource", "security", "logic")
DOMAIN = "domain"
ACTION = "action"

DOMAIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
MAX_TEXT = 256


class StateError(ValueError):
    """A state value breaks the variable's contract."""


@dataclass(frozen=True)
class StateVar:
    path: str
    kind: str
    description: str
    unit: str = ""
    lo: Decimal | None = None
    hi: Decimal | None = None
    choices: tuple[str, ...] = ()
    derived: bool = False

    @property
    def dimension(self) -> str:
        return self.path.split(".", 1)[0]

    def coerce(self, value: Any) -> Any:
        """Validate and normalise an observed value. Raises StateError."""
        return coerce(self.kind, value, self.path, self.lo, self.hi, self.choices)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.path, "dimension": self.dimension, "kind": self.kind,
                             "description": self.description, "derived": self.derived}
        if self.unit:
            d["unit"] = self.unit
        if self.lo is not None:
            d["min"] = format(self.lo, "f")
        if self.hi is not None:
            d["max"] = format(self.hi, "f")
        if self.choices:
            d["choices"] = list(self.choices)
        return d


def _v(path, kind, description, unit="", lo=None, hi=None, choices=(), derived=False) -> StateVar:
    return StateVar(path, kind, description, unit,
                    None if lo is None else Decimal(lo), None if hi is None else Decimal(hi),
                    tuple(choices), derived)


REGISTRY: dict[str, StateVar] = {v.path: v for v in (
    # -- Resource dimension ---------------------------------------------------------
    _v("resource.resource_cost", DECIMAL, "Cost of this action", "USD", lo=0),
    _v("resource.quota_remaining", DECIMAL, "Quota left before this action runs", "units"),
    _v("resource.execution_time_ms", INTEGER, "Expected or budgeted run time", "ms", lo=0),
    _v("resource.blast_radius", INTEGER, "Entities, users or records the action can touch", "count", lo=0),
    # -- Security dimension ---------------------------------------------------------
    _v("security.clearance_level", INTEGER, "Clearance of the principal requesting the action", "level", lo=0, hi=5),
    _v("security.auth_status", ENUM, "Authentication state of the principal",
       choices=("verified", "mfa_verified", "unverified", "expired", "revoked")),
    _v("security.data_destination", ENUM, "Where data produced or moved by the action ends up",
       choices=("internal", "restricted_partner", "public", "unknown")),
    _v("security.data_classification", ENUM, "Most sensitive data the action touches",
       choices=("public", "internal", "confidential", "restricted")),
    # -- Logic / Truth dimension ----------------------------------------------------------
    _v("logic.verification_score", DECIMAL, "Share of the action's claims independently verified", "%", lo=0, hi=100),
    _v("logic.contradiction_count", INTEGER, "Unresolved contradictions in the action's justification", "count", lo=0),
    _v("logic.confidence_delta", DECIMAL, "Change in model confidence since the plan was reviewed", "points",
       lo=-100, hi=100),
    _v("logic.evidence_score", DECIMAL, "Score recomputed by the executor from a deterministic evidence model",
       "points", lo=0, hi=100, derived=True),
    # -- Action (derived from the intent) ------------------------------------------------------
    _v("action.scope", TEXT, "Entity the action targets", derived=True),
    _v("action.verb", TEXT, "What the action does", derived=True),
)}

KIND_OPS: dict[str, tuple[str, ...]] = {
    DECIMAL: (">=", "<=", ">", "<", "==", "!=", "between"),
    INTEGER: (">=", "<=", ">", "<", "==", "!=", "between"),
    ENUM: ("==", "!=", "in", "not_in"),
    TEXT: ("==", "!=", "in", "not_in"),
    BOOLEAN: ("==", "!="),
}
DOMAIN_KINDS = (DECIMAL, TEXT, BOOLEAN)


def coerce(kind: str, value: Any, path: str, lo: Decimal | None = None, hi: Decimal | None = None,
           choices: tuple[str, ...] = ()) -> Any:
    if value is None or value == "":
        raise StateError(f"{path}: empty")
    if kind in (DECIMAL, INTEGER):
        try:
            d = to_decimal(value, path)
        except ValueError as exc:
            raise StateError(str(exc)) from exc
        if kind == INTEGER and d != d.to_integral_value():
            raise StateError(f"{path}: must be a whole number")
        if lo is not None and d < lo:
            raise StateError(f"{path}: {d} below minimum {lo}")
        if hi is not None and d > hi:
            raise StateError(f"{path}: {d} above maximum {hi}")
        return d
    if kind == BOOLEAN:
        if not isinstance(value, bool):
            raise StateError(f"{path}: must be true or false")
        return value
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        raise StateError(f"{path}: must be text up to {MAX_TEXT} characters")
    if kind == ENUM:
        v = value.strip().lower()
        if v not in choices:
            raise StateError(f"{path}: {value!r} not one of {list(choices)}")
        return v
    return value


def lookup(path: str) -> StateVar | None:
    return REGISTRY.get(path)


def is_domain_path(path: str) -> bool:
    head, _, name = path.partition(".")
    return head == DOMAIN and bool(DOMAIN_NAME_RE.match(name))


def parse_state(raw: Mapping[str, Any]) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """Flatten {"resource": {...}, ...} into {"resource.x": value}.

    Returns (valid values, errors). Every error names its path. Unknown core
    variables, derived variables and out-of-contract values are errors; they
    are never silently dropped or coerced.
    """
    values: dict[str, Any] = {}
    errors: list[tuple[str, str]] = []
    if not isinstance(raw, Mapping):
        return values, [("state", "state must be an object")]
    for dim, block in raw.items():
        if dim not in DIMENSIONS and dim != DOMAIN:
            errors.append((str(dim)[:32], f"unknown dimension {str(dim)[:32]!r}"))
            continue
        if not isinstance(block, Mapping):
            errors.append((dim, f"{dim} must be an object"))
            continue
        for name, value in block.items():
            path = f"{dim}.{name}"
            if dim == DOMAIN:
                if not is_domain_path(path):
                    errors.append((path[:64], "domain names are lowercase letters, digits and _"))
                    continue
                if isinstance(value, bool):
                    values[path] = value
                elif isinstance(value, (str, int)) and not isinstance(value, bool):
                    if isinstance(value, str) and len(value) > MAX_TEXT:
                        errors.append((path, f"text longer than {MAX_TEXT}"))
                        continue
                    values[path] = value  # typed when a rule reads it
                else:
                    errors.append((path, "domain values are text, integers or booleans (no floats)"))
                continue
            var = REGISTRY.get(path)
            if var is None:
                errors.append((path[:64], f"unknown variable {path[:64]!r}"))
                continue
            if var.derived:
                errors.append((path, f"{path} is computed by the executor and cannot be supplied"))
                continue
            try:
                values[path] = var.coerce(value)
            except StateError as exc:
                errors.append((path, str(exc)))
    return values, errors


def schema_document() -> dict[str, Any]:
    """What /api/schema serves. The HUD builds its Rule Builder from this alone."""
    return {
        "schema_version": "state/v1",
        "dimensions": {
            "resource": "What the action consumes",
            "security": "Who is acting and where data goes",
            "logic": "How sure the system is that the action is justified",
            "domain": "Project-specific variables (rules must declare a type)",
            "action": "Derived from the action intent",
        },
        "variables": [v.to_dict() for v in REGISTRY.values()],
        "ops": {k: list(v) for k, v in KIND_OPS.items()},
        "domain": {"name_pattern": DOMAIN_NAME_RE.pattern, "kinds": list(DOMAIN_KINDS)},
    }
