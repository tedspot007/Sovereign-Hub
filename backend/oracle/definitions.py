"""Oracle definitions: which external sources may answer which question.

Definitions live in the Cold Vault and change only by quorum, so the AI being
governed can never pick where its own claims are checked. A definition names
1-7 independent sources and how many must agree (k-of-n).

    {"oracle_id": "ORC-0001", "description": "CI status of the build being deployed",
     "value_kind": "text", "quorum": 2, "tolerance": "0",
     "sources": [
       {"source_id": "github", "type": "http_json",
        "url": "https://api.github.com/repos/acme/payments/commits/{param.build}/status",
        "json_pointer": "/state", "secret_env": {"Authorization": "GITHUB_TOKEN_HEADER"}},
       {"source_id": "ci", "type": "http_json",
        "url": "https://ci.acme.internal/api/builds/{param.build}", "json_pointer": "/result"}]}

Placeholders: {scope}, {verb}, {param.<name>} (string or integer params only).
Secrets never enter the vault: secret_env names an environment variable on
the Hub that holds the header value.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Mapping
from urllib.parse import urlsplit

from ..common.canonical import to_decimal

ORACLE_ID_RE = re.compile(r"^ORC-[0-9]{4,8}$")
SOURCE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
CONNECTION_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
PARAM_PH = r"\{param\.[a-z][a-z0-9_]{0,47}\}"
TARGET_RE = re.compile(r"^(0x[0-9a-fA-F]{40}|%s)$" % PARAM_PH)
CALLDATA_RE = re.compile(r"^0x[0-9a-fA-F]*(%s[0-9a-fA-F]*)*$" % PARAM_PH)
PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")
PLACEHOLDER_OK = re.compile(r"^(scope|verb|param\.[a-z][a-z0-9_]{0,47})$")
SQL_BIND_RE = re.compile(r":([A-Za-z_][A-Za-z0-9_]*)")
SQL_BIND_OK = re.compile(r"^(scope|verb|param_[a-z][a-z0-9_]{0,47})$")
SQL_FORBIDDEN = re.compile(r"\b(insert|update|delete|drop|alter|create|attach|detach|pragma|replace|vacuum|grant|"
                           r"truncate|copy|call|exec|execute|merge|into|load_extension)\b", re.I)

VALUE_KINDS = ("decimal", "text", "boolean")
SOURCE_TYPES = ("http_json", "evm_rpc", "sql")
EVM_METHODS = ("eth_getBalance", "eth_call")
EVM_BLOCKS = ("finalized", "safe")   # never "latest": it can be reorganised away
MAX_SOURCES = 7


class OracleError(ValueError):
    """An oracle definition failed validation and must not enter the vault."""


@dataclass(frozen=True)
class OracleSource:
    source_id: str
    type: str
    spec: Mapping[str, Any]

    def to_payload(self) -> dict[str, Any]:
        return {"source_id": self.source_id, "type": self.type, **self.spec}


@dataclass(frozen=True)
class OracleDef:
    oracle_id: str
    description: str
    value_kind: str
    quorum: int
    tolerance: Decimal
    sources: tuple[OracleSource, ...] = field(default_factory=tuple)

    def hosts(self) -> set[str]:
        return {urlsplit(s.spec["url"]).hostname or "" for s in self.sources if "url" in s.spec}

    def to_payload(self) -> dict[str, Any]:
        return {"oracle_id": self.oracle_id, "description": self.description, "value_kind": self.value_kind,
                "quorum": self.quorum, "tolerance": format(self.tolerance, "f"),
                "sources": [s.to_payload() for s in self.sources]}


def _placeholders_ok(text: str, where: str) -> None:
    for ph in PLACEHOLDER_RE.findall(text):
        if not PLACEHOLDER_OK.match(ph):
            raise OracleError(f"{where}: placeholder {{{ph}}} not allowed; use {{scope}}, {{verb}} or {{param.name}}")


def _https_url(url: Any, where: str) -> str:
    if not isinstance(url, str) or len(url) > 1024:
        raise OracleError(f"{where}: url must be text")
    parts = urlsplit(url.replace("{", "x").replace("}", "x"))
    if parts.scheme != "https" or not parts.hostname:
        raise OracleError(f"{where}: url must be https:// with a host")
    if parts.username or parts.password:
        raise OracleError(f"{where}: credentials in the url are not allowed; use secret_env")
    if "{" in urlsplit(url).netloc:
        raise OracleError(f"{where}: placeholders are not allowed in the host")
    _placeholders_ok(url, where)
    return url


def _headers(raw: Any, where: str, *, secret: bool) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping) or len(raw) > 8:
        raise OracleError(f"{where}: must be an object of up to 8 headers")
    out = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not HEADER_RE.match(k) or not isinstance(v, str) or len(v) > 256:
            raise OracleError(f"{where}: bad header {str(k)[:40]!r}")
        if secret and not ENV_RE.match(v):
            raise OracleError(f"{where}: {k} must name an environment variable (A-Z, 0-9, _)")
        out[k] = v
    return out


def _parse_source(raw: Any, value_kind: str) -> OracleSource:
    if not isinstance(raw, Mapping):
        raise OracleError("each source must be an object")
    sid, typ = raw.get("source_id"), raw.get("type")
    if not isinstance(sid, str) or not SOURCE_ID_RE.match(sid):
        raise OracleError("source_id must be lowercase letters, digits, _ or -")
    where = f"source {sid}"
    if typ == "http_json":
        ptr = raw.get("json_pointer", "")
        if not isinstance(ptr, str) or (ptr and not ptr.startswith("/")) or len(ptr) > 256:
            raise OracleError(f"{where}: json_pointer must be '' or start with '/'")
        spec = {"url": _https_url(raw.get("url"), where), "json_pointer": ptr,
                "headers": _headers(raw.get("headers"), f"{where} headers", secret=False),
                "secret_env": _headers(raw.get("secret_env"), f"{where} secret_env", secret=True)}
    elif typ == "evm_rpc":
        if value_kind != "decimal":
            raise OracleError(f"{where}: evm_rpc sources return numbers; value_kind must be decimal")
        method, block, decimals = raw.get("method"), raw.get("block"), raw.get("decimals", 0)
        if method not in EVM_METHODS:
            raise OracleError(f"{where}: method must be one of {list(EVM_METHODS)}")
        if block not in EVM_BLOCKS:
            raise OracleError(f"{where}: block must be one of {list(EVM_BLOCKS)} (never 'latest')")
        if isinstance(decimals, bool) or not isinstance(decimals, int) or not 0 <= decimals <= 36:
            raise OracleError(f"{where}: decimals must be an integer 0-36")
        target = raw.get("address" if method == "eth_getBalance" else "to")
        if not isinstance(target, str) or not TARGET_RE.match(target):
            raise OracleError(f"{where}: address/to must be a 0x address or a {{param.name}} placeholder")
        spec = {"url": _https_url(raw.get("url"), where), "method": method, "block": block, "decimals": decimals,
                "target": target, "secret_env": _headers(raw.get("secret_env"), f"{where} secret_env", secret=True)}
        if method == "eth_call":
            data = raw.get("data")
            if not isinstance(data, str) or len(data) > 4096 or not CALLDATA_RE.match(data):
                raise OracleError(f"{where}: data must be 0x hex, with {{param.name}} placeholders for hex arguments")
            spec["data"] = data
    elif typ == "sql":
        conn, query = raw.get("connection"), raw.get("query")
        if not isinstance(conn, str) or not CONNECTION_RE.match(conn):
            raise OracleError(f"{where}: connection must name a connection configured on the Hub")
        if not isinstance(query, str) or len(query) > 2000 or not query.lstrip().lower().startswith("select"):
            raise OracleError(f"{where}: query must be a single SELECT")
        if ";" in query or "--" in query or "/*" in query or SQL_FORBIDDEN.search(query):
            raise OracleError(f"{where}: query may not contain ';', comments or write keywords")
        for b in SQL_BIND_RE.findall(query):
            if not SQL_BIND_OK.match(b):
                raise OracleError(f"{where}: bind :{b} not allowed; use :scope, :verb or :param_<name>")
        spec = {"connection": conn, "query": query}
    else:
        raise OracleError(f"{where}: type must be one of {list(SOURCE_TYPES)}")
    return OracleSource(sid, typ, spec)


def parse_oracle(raw: Any) -> OracleDef:
    if not isinstance(raw, Mapping):
        raise OracleError("oracle must be an object")
    oid = raw.get("oracle_id")
    if not isinstance(oid, str) or not ORACLE_ID_RE.match(oid):
        raise OracleError("oracle_id must look like ORC-0001")
    kind = raw.get("value_kind")
    if kind not in VALUE_KINDS:
        raise OracleError(f"value_kind must be one of {list(VALUE_KINDS)}")
    srcs = raw.get("sources")
    if not isinstance(srcs, list) or not 1 <= len(srcs) <= MAX_SOURCES:
        raise OracleError(f"oracle needs 1 to {MAX_SOURCES} sources")
    sources = tuple(_parse_source(s, kind) for s in srcs)
    if len({s.source_id for s in sources}) != len(sources):
        raise OracleError("source_id values must be unique")
    q = raw.get("quorum")
    if isinstance(q, bool) or not isinstance(q, int) or not 1 <= q <= len(sources):
        raise OracleError(f"quorum must be an integer from 1 to {len(sources)}")
    try:
        tol = to_decimal(raw.get("tolerance", "0"), "tolerance")
    except ValueError as exc:
        raise OracleError(str(exc)) from exc
    if tol < 0 or (kind != "decimal" and tol != 0):
        raise OracleError("tolerance must be >= 0, and 0 unless value_kind is decimal")
    return OracleDef(oid, str(raw.get("description", ""))[:280], kind, q, tol, sources)
