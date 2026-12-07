# Sovereign Hub: General Governance Engine

A deterministic brake between an AI-proposed action and the system that would carry it out: a deploy,
a schema migration, a data export, a game-economy change, an order. No model is consulted at
execution time. Every action is checked against hash-chained rules over a fixed vocabulary of state.

## Layout

```
backend/
  schema/state.py              Universal State Variables: resource / security / logic / domain registry
  vault/mandates.py            mandate/v2: scopes, verbs, typed rules; v1 (trading) adapter; profiles
  vault/hash_chain.py          append-only, hash-chained JSONL ledger
  vault/cold_vault.py          commit / revoke / active_mandates (replayed from a verified chain)
  executor/sober_executor.py   SoberExecutor: six gates, preflight, the only path to the Actuator
  analyst/evidence.py          evidence-model registry (deterministic, recomputed by the executor)
  analyst/conviction.py        conviction-v2.0.0: the finance evidence model
  system/halt.py               kill switch, fail-closed
  api/service.py, api/app.py   handlers (fully tested) and FastAPI routes
  api/auth.py                  operator tokens (hashed) and L1-L4 levels
  cli.py                       init [--profile], add-operator, verify, status
frontend/command-center.html   HUD: Rule Builder, Cold Vault mirror, Preflight, Evidence Signal Map
frontend/sovereignClient.js    HUD wiring
frontend/product-hub.html      public landing page (still demonstrates the trading engine; see below)
scripts/build_hud_fixtures.py  embeds real backend responses as the HUD's demo fixtures
tests/                         pytest (111) + JS cross-checks under tests/js
```

## Quick start

```bash
pip install fastapi uvicorn pytest
export SOVEREIGN_DATA_DIR=/srv/sovereign
python -m backend.cli init --profile software    # universal mandates + a domain profile; starts HALTED
python -m backend.cli add-operator OPR-0007 4    # prints the token once
uvicorn backend.api.app:app --host 127.0.0.1 --port 8700
pytest -q
```

Open `http://127.0.0.1:8700/command-center` (live mode). Opened as a file, it runs on demo fixtures.

## Actions and state

An **action** is what an AI wants to do:

```json
{"action_id": "ACT-0101", "scope": "repo:payments-api", "verb": "deploy.production",
 "params": {"build": "4f2a9c1", "region": "us-east-1"}}
```

`scope` is any entity id (`repo:payments-api`, `game:main-eu`, `warehouse:crm`, `SOFI`). `verb` is
dotted lowercase. `params` are opaque to the engine, hashed into the decision and passed to the Actuator.

A **state snapshot** describes the world at that moment, for that scope, at most 5 seconds old:

| Dimension | Variables | Kind and contract |
| --- | --- | --- |
| Resource | `resource_cost`, `quota_remaining`, `execution_time_ms`, `blast_radius` | decimal ≥ 0 (quota may go negative); integers |
| Security | `clearance_level` | integer 0–5 |
| | `auth_status` | `verified`, `mfa_verified`, `unverified`, `expired`, `revoked` |
| | `data_destination` | `internal`, `restricted_partner`, `public`, `unknown` |
| | `data_classification` | `public`, `internal`, `confidential`, `restricted` |
| Logic / Truth | `verification_score` | decimal 0–100 |
| | `contradiction_count` | integer ≥ 0 |
| | `confidence_delta` | decimal −100 to 100 |
| | `evidence_score` | derived: recomputed by the executor from evidence; cannot be supplied |
| Domain | anything (`domain.coins_minted_per_hour`, `domain.price`) | text, integers or booleans; rules declare the type |
| Action | `action.scope`, `action.verb` | derived from the intent |

A value outside its contract, an unknown variable (a typo included) or a supplied derived variable is
`STATE_INVALID`: never coerced, never ignored. `GET /api/schema` serves this registry; the HUD builds
its Rule Builder from it.

## Mandates (mandate/v2)

```json
{"schema": "mandate/v2", "mandate_id": "MND-0001", "description": "Logic floor: verification score at least 90",
 "scope": ["*"], "verbs": ["*"],
 "rules": [{"field": "logic.verification_score", "op": ">=", "value": "90"}]}
```

Patterns: `*` matches everything, `repo:*` matches by prefix, anything else is exact. A mandate applies
when one scope pattern and one verb pattern match; all of its rules must hold. Ops depend on kind
(ordering and `between` for numbers; `==`, `!=`, `in`, `not_in` for enums and text; `==`/`!=` for
booleans). Enum values are checked at commit, so a typo like `verifed` can never enter the vault.

| Profile | Mandates |
| --- | --- |
| universal (always) | verification ≥ 90 · contradictions = 0 · auth verified or mfa_verified · quota > 0 |
| software | deploy.*: blast radius ≤ 10,000 · db.*: clearance ≥ 3 · data.export*: destination internal or restricted partner |
| game | economy.*: ≤ 1,000,000 coins minted per hour · liveops.*: build verified |
| finance | trade.buy: price $3–$25 · market cap ≥ $500M · evidence score ≥ 60 |

These are starting values; replace them with your own through the Rule Builder (L4).

**Older vault entries.** Vaults written by the trading engine keep working: their hashes are part of
the chain and cannot be rewritten, so `parse_mandate(..., allow_legacy=True)` translates them on replay
(`price` → `domain.price`, `conviction_score` → `logic.evidence_score`, `BUY` → `trade.buy`). The HUD
marks them LEGACY v1. New commits must be v2.

## Executor checklist (fixed order, every breach reported)

1. **halt** `SYSTEM_HALT`: kill switch engaged; re-checked immediately before actuation. Verbs listed in
   `SOVEREIGN_HALT_EXEMPT_VERBS` (the exit valve, e.g. `trade.sell,deploy.rollback`) pass this gate
   only. They still face every other gate, and the exemption is written into each decision.
2. **vault** `VAULT_INTEGRITY`: chain must verify.
3. **action** `ACTION_INVALID`: action_id, scope, verb, params (≤ 16 KB plain JSON).
4. **state** `STATE_MISMATCH` / `STATE_STALE` / `STATE_FUTURE` / `STATE_INVALID`.
5. **evidence** `EVIDENCE_INVALID` / `EVIDENCE_UNREFERENCED` / `EVIDENCE_DRIFT`: optional; if supplied,
   recomputed from raw inputs and both hashes must match the scorecard the operator reviewed.
6. **mandates** `MANDATE_BREACH` / `MISSING_DATA` / `MALFORMED_DATA` / `UNGOVERNED`: every applicable
   rule; an action that no mandate governs is refused.

A high evidence score never outvotes a failed Logic, Security or Resource rule: every gate runs and any
breach vetoes. Every decision is appended to `audit.jsonl` before the function returns; an approval
that cannot be audited is not actuated.

## Endpoints

| Method | Path | Level | Result |
| --- | --- | --- | --- |
| GET | /api/schema | L1 | state registry, ops per kind, gates, evidence models, exempt verbs |
| POST | /api/vault/validate | L1 | parse a draft mandate exactly as commit would; nothing written |
| POST | /api/vault/commit | L4 | 201 with `vault_hash`, `prev_hash`, `seq` |
| POST | /api/vault/revoke | L4 | 201 with new `vault_hash` |
| GET | /api/vault | L1 | active mandates (with `legacy` flag and rule text), head |
| GET | /api/system/status | L1 | halt state, vault and audit verification |
| POST | /api/system/halt | L1 to engage, L4 to disengage | new halt state |
| POST | /api/analyst/evidence | L1 | `{model, subject, inputs}` → `scorecard`, vault `floors`, `executor_ref` |
| POST | /api/analyst/conviction | L1 | finance shortcut kept for existing clients |
| POST | /api/executor/preflight | L1 | full checklist; records and runs nothing |
| POST | /api/executor/execute | L3 | 200 receipt, or 409 VETO. Body: `action`, `state`, `evidence`, `evidence_ref` |

The Actuator (`execute(action) -> execution_id`) replaces the broker. The default refuses everything.

## Evidence models

`analyst/evidence.py` registers deterministic scorers. Today there is one: `conviction-v2.0.0`
(insider, politician, sentiment, volume, macro; see `analyst/conviction.py`). Each returns an itemised
scorecard with `inputs_hash` and `scorecard_hash`; the HUD re-checks both in the browser with exact
integer math. New models must be pure functions of `(subject, inputs)`.

## What the guarantee depends on

- **The executor is the only holder of actuation credentials** (deploy keys, admin tokens, broker keys).
  Anything else holding them can act around it.
- **State is honest.** Rules are checked against the snapshot you pass in. The hash proves which value
  was used, not that it was true. `verification_score` is only as good as whatever computes it.
- **The ledger is anchored.** Publish vault head hashes where operators cannot write (WORM storage, a
  signed log, a second host); otherwise a full, consistent rewrite of the file is undetectable.
- **The world can change between check and action.** Keep `max_state_age` tight and make actuators
  re-check what they can (a limit price, a deploy lock).

## Landing page (product-hub.html)

Not yet converted: it still presents the trading engine, and its in-browser core (`sh-core`) ports the
old order checklist. Its vault blocks are v1 entries, which the v2 engine replays through the legacy
adapter. `tests/js/landing_core.mjs` keeps its conviction scorer byte-identical to Python.
