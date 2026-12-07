"""Fetchers for oracle sources: HTTPS JSON, EVM JSON-RPC and read-only SQL.

Network guard rails (HttpTransport):
  - https only; no redirects; response capped at 256 KB; 3 s timeout
  - host must be named in the oracle definition AND in the Hub's own
    allowlist (SOVEREIGN_ORACLE_ALLOWED_HOSTS), so neither a vault entry nor
    a config change alone can point the Hub somewhere new
  - every address the host resolves to must be public (no loopback, private,
    link-local or reserved ranges), unless allow_private is set for an
    on-premises deployment

Every response is hashed (sha256 of the raw bytes) into the observation, so
an audit can show exactly what each source said.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import urllib.error
import urllib.request
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import quote, urlsplit

from .definitions import PLACEHOLDER_RE, SQL_BIND_RE, OracleSource

MAX_BYTES = 256 * 1024
TIMEOUT_S = 3.0


class FetchError(Exception):
    """A source could not produce a value. The observation records why."""


@dataclass(frozen=True)
class Fetched:
    raw: Any
    response_sha256: str


class Transport(Protocol):
    def request(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> bytes: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        raise FetchError("redirects are not followed")


class HttpTransport:
    def __init__(self, allowed_hosts: set[str], *, allow_private: bool = False, timeout: float = TIMEOUT_S,
                 resolver: Callable[[str], list[str]] | None = None):
        self.allowed = {h.lower() for h in allowed_hosts}
        self.allow_private = allow_private
        self.timeout = timeout
        self._resolve = resolver or (lambda host: [ai[4][0] for ai in socket.getaddrinfo(host, 443)])
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _check(self, url: str) -> None:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or not host:
            raise FetchError("only https URLs are fetched")
        if host not in self.allowed:
            raise FetchError(f"host {host} is not on the Hub's oracle allowlist")
        if not self.allow_private:
            try:
                addrs = self._resolve(host)
            except OSError as exc:
                raise FetchError(f"cannot resolve {host}") from exc
            for a in addrs:
                ip = ipaddress.ip_address(a.split("%")[0])
                if not ip.is_global:
                    raise FetchError(f"{host} resolves to non-public address {ip}")

    def request(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> bytes:
        self._check(url)
        req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "sovereign-oracle/1", **headers})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                if resp.status != 200:
                    raise FetchError(f"HTTP {resp.status}")
                data = resp.read(MAX_BYTES + 1)
        except FetchError:
            raise
        except urllib.error.HTTPError as exc:
            raise FetchError(f"HTTP {exc.code}") from exc
        except Exception as exc:  # noqa: BLE001 - any network failure is "unavailable"
            raise FetchError(type(exc).__name__) from exc
        if len(data) > MAX_BYTES:
            raise FetchError("response larger than 256 KB")
        return data


def json_pointer(doc: Any, pointer: str) -> Any:
    """RFC 6901."""
    if pointer == "":
        return doc
    cur = doc
    for raw in pointer.split("/")[1:]:
        tok = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, list):
            if not tok.isdigit() or int(tok) >= len(cur):
                raise FetchError(f"pointer {pointer}: no index {tok}")
            cur = cur[int(tok)]
        elif isinstance(cur, dict):
            if tok not in cur:
                raise FetchError(f"pointer {pointer}: no key {tok}")
            cur = cur[tok]
        else:
            raise FetchError(f"pointer {pointer}: cannot descend into a scalar")
    return cur


def _ctx_value(name: str, ctx: Mapping[str, Any]) -> str:
    if name in ("scope", "verb"):
        return str(ctx[name])
    key = name.split(".", 1)[1] if name.startswith("param.") else name[len("param_"):]
    v = ctx.get("params", {}).get(key)
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        raise FetchError(f"action param {key!r} is missing or not text/integer")
    return str(v)


def render(template: str, ctx: Mapping[str, Any], *, url: bool) -> str:
    def sub(m: re.Match) -> str:
        v = _ctx_value(m.group(1), ctx)
        return quote(v, safe="") if url else v
    return PLACEHOLDER_RE.sub(sub, template)


class Fetchers:
    """Runs one source. sql_connections maps a connection name to a factory that
    returns a DB-API connection opened read-only (credentials stay on the Hub)."""

    def __init__(self, transport: Transport, sql_connections: Mapping[str, Callable[[], Any]] | None = None,
                 env: Mapping[str, str] | None = None):
        self.transport = transport
        self.sql = dict(sql_connections or {})
        self.env = env if env is not None else os.environ

    def _secrets(self, spec: Mapping[str, Any]) -> dict[str, str]:
        out = {}
        for header, var in spec.get("secret_env", {}).items():
            if var not in self.env:
                raise FetchError(f"secret {var} is not set on the Hub")
            out[header] = self.env[var]
        return out

    def fetch(self, src: OracleSource, ctx: Mapping[str, Any]) -> Fetched:
        spec = src.spec
        if src.type == "http_json":
            url = render(spec["url"], ctx, url=True)
            body = self.transport.request("GET", url, {**spec.get("headers", {}), **self._secrets(spec)}, None)
            try:
                doc = json.loads(body, parse_float=Decimal)
            except ValueError as exc:
                raise FetchError("response is not JSON") from exc
            return Fetched(json_pointer(doc, spec["json_pointer"]), hashlib.sha256(body).hexdigest())
        if src.type == "evm_rpc":
            target = render(spec["target"], ctx, url=False).lower()
            if not re.fullmatch(r"0x[0-9a-f]{40}", target):
                raise FetchError("target is not a 0x address")
            if spec["method"] == "eth_getBalance":
                params: list[Any] = [target, spec["block"]]
            else:
                data = render(spec["data"], ctx, url=False)
                if not re.fullmatch(r"0x[0-9a-fA-F]*", data) or len(data) % 2:
                    raise FetchError("call data is not even-length hex")
                params = [{"to": target, "data": data}, spec["block"]]
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": spec["method"], "params": params}).encode()
            body = self.transport.request("POST", render(spec["url"], ctx, url=True),
                                          {"Content-Type": "application/json", **self._secrets(spec)}, req)
            try:
                result = json.loads(body).get("result")
            except (ValueError, AttributeError) as exc:
                raise FetchError("RPC response is not JSON-RPC") from exc
            if not isinstance(result, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", result) or len(result) > 66:
                raise FetchError("RPC result is not a single hex word")
            value = Decimal(int(result, 16)).scaleb(-spec["decimals"])
            return Fetched(value, hashlib.sha256(body).hexdigest())
        if src.type == "sql":
            factory = self.sql.get(spec["connection"])
            if factory is None:
                raise FetchError(f"connection {spec['connection']} is not configured on the Hub")
            binds = {b: _ctx_value(b, ctx) for b in SQL_BIND_RE.findall(spec["query"])}
            try:
                conn = factory()
                try:
                    rows = conn.execute(spec["query"], binds).fetchmany(2)
                finally:
                    conn.close()
            except Exception as exc:  # noqa: BLE001
                raise FetchError(f"query failed: {type(exc).__name__}") from exc
            if len(rows) != 1 or len(rows[0]) != 1:
                raise FetchError("query must return exactly one row with one column")
            v = rows[0][0]
            digest = hashlib.sha256(json.dumps([str(v), type(v).__name__]).encode()).hexdigest()
            return Fetched(Decimal(str(v)) if isinstance(v, float) else v, digest)
        raise FetchError(f"unknown source type {src.type}")


def sqlite_readonly(path: str) -> Callable[[], sqlite3.Connection]:
    """Reference SQL connection: SQLite opened read-only at the file level."""
    return lambda: sqlite3.connect(f"file:{path}?mode=ro", uri=True)
