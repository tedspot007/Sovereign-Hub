"""Sovereign Mesh registry: projects and cross-project rules (both live in the vault).

A project is a separately deployed system the Hub governs. It owns a set of
scope patterns (every action's scope must fall in exactly one project) and an
Ed25519 public key that signs the events it reports.

A cross-project rule turns an event in one project into a halt in others:

    {"rule_id": "XPR-0001", "description": "A breach anywhere halts checkout",
     "when": {"projects": ["*"], "event_types": ["security.breach*"], "min_severity": "high"},
     "then": {"halt_projects": ["checkout"]}}
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from ..common.signing import valid_public_key
from ..vault.mandates import SCOPE_PATTERN_RE, pattern_matches

PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
RULE_ID_RE = re.compile(r"^XPR-[0-9]{4,8}$")
EVENT_TYPE_RE = re.compile(r"^[a-z][a-z0-9_.]{0,63}$")
EVENT_PATTERN_RE = re.compile(r"^(\*|[a-z][a-z0-9_.]{0,63}\*?)$")
SEVERITIES = ("low", "medium", "high", "critical")


class MeshError(ValueError):
    """A project or rule failed validation and must not enter the vault."""


@dataclass(frozen=True)
class Project:
    project_id: str
    description: str
    scopes: tuple[str, ...]
    public_key: str

    def owns(self, scope: str) -> bool:
        return any(pattern_matches(p, scope) for p in self.scopes)

    def to_payload(self) -> dict[str, Any]:
        return {"project_id": self.project_id, "description": self.description, "scopes": list(self.scopes),
                "public_key": self.public_key}


@dataclass(frozen=True)
class CrossRule:
    rule_id: str
    description: str
    when_projects: tuple[str, ...]
    when_types: tuple[str, ...]
    min_severity: str
    halt_projects: tuple[str, ...]

    def matches(self, project_id: str, event_type: str, severity: str) -> bool:
        return (("*" in self.when_projects or project_id in self.when_projects)
                and any(pattern_matches(p, event_type) for p in self.when_types)
                and SEVERITIES.index(severity) >= SEVERITIES.index(self.min_severity))

    def targets(self, all_projects: list[str], source: str | None = None) -> list[str]:
        """'*' = every project; '$source' = the project the event came from."""
        if "*" in self.halt_projects:
            return sorted(all_projects)
        return sorted({source if p == "$source" else p for p in self.halt_projects if p != "$source" or source})

    def to_payload(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "description": self.description,
                "when": {"projects": list(self.when_projects), "event_types": list(self.when_types),
                         "min_severity": self.min_severity},
                "then": {"halt_projects": list(self.halt_projects)}}


def _ids(raw: Any, name: str, regex: re.Pattern, *, star: bool) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw or len(raw) > 64:
        raise MeshError(f"{name} must be a non-empty list")
    out = set()
    for x in raw:
        if not isinstance(x, str) or not ((star and x == "*") or regex.match(x)):
            raise MeshError(f"bad entry in {name}: {str(x)[:40]!r}")
        out.add(x)
    return ("*",) if "*" in out else tuple(sorted(out))


def parse_project(raw: Any) -> Project:
    if not isinstance(raw, Mapping):
        raise MeshError("project must be an object")
    pid = raw.get("project_id")
    if not isinstance(pid, str) or not PROJECT_ID_RE.match(pid):
        raise MeshError("project_id must be 2-32 lowercase letters, digits or -")
    scopes = _ids(raw.get("scopes"), "scopes", SCOPE_PATTERN_RE, star=False)
    pk = raw.get("public_key")
    if not isinstance(pk, str) or not valid_public_key(pk):
        raise MeshError("public_key must be a base64 Ed25519 public key")
    return Project(pid, str(raw.get("description", ""))[:280], scopes, pk)


def parse_rule(raw: Any) -> CrossRule:
    if not isinstance(raw, Mapping):
        raise MeshError("rule must be an object")
    rid = raw.get("rule_id")
    if not isinstance(rid, str) or not RULE_ID_RE.match(rid):
        raise MeshError("rule_id must look like XPR-0001")
    when, then = raw.get("when"), raw.get("then")
    if not isinstance(when, Mapping) or not isinstance(then, Mapping):
        raise MeshError("rule needs 'when' and 'then' objects")
    sev = when.get("min_severity", "high")
    if sev not in SEVERITIES:
        raise MeshError(f"min_severity must be one of {list(SEVERITIES)}")
    return CrossRule(rid, str(raw.get("description", ""))[:280],
                     _ids(when.get("projects"), "when.projects", PROJECT_ID_RE, star=True),
                     _ids(when.get("event_types"), "when.event_types", EVENT_PATTERN_RE, star=False),
                     sev, _ids(then.get("halt_projects"), "then.halt_projects", re.compile(r"^(\$source|[a-z][a-z0-9-]{1,31})$"),
                               star=True))


def resolve_project(projects: Mapping[str, Project], scope: str) -> tuple[str | None, str | None]:
    """(project_id, error_code). With no projects registered, the Hub runs single-project."""
    if not projects:
        return None, None
    owners = sorted(pid for pid, p in projects.items() if p.owns(scope))
    if not owners:
        return None, "MESH_UNREGISTERED"
    if len(owners) > 1:
        return None, "MESH_AMBIGUOUS"
    return owners[0], None
