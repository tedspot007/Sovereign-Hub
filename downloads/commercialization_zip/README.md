# Sovereign Hub: General Governance Engine

A deterministic brake between an AI-proposed action and the system that would carry it out: a deploy,
a schema migration, a data export, a game-economy change, an order. No model is consulted at
execution time. Every action is checked against hash-chained rules over a fixed vocabulary of state.

Around the engine:

- **Multi-Sig Sovereign**: rules change only with M-of-N Ed25519 signatures, stored in the vault
  and re-verified on every replay.
- **Oracle Layer**: the Hub fetches facts itself (HTTPS JSON, EVM JSON-RPC, read-only SQL) from
  quorum-approved sources and kills actions whose claims the sources contradict.
- **Truth Engine**: claims an AI makes are checked against a long-term Fact Store; unknown facts are
  verified autonomously; anything contradicting a verified fact is vetoed as a HALLUCINATION.
- **Identity Suite**: members are Ed25519 keys made in their own browser; L3/L4 membership changes by
  quorum; a Purge is instant and the executor checks the revocation list on every action.
- **Sovereign Mesh**: one Hub governs many projects on many servers; signed events in one project
  halt others through cross-project rules; remote actuators act only on Hub-signed certificates.

## Layout

```
backend/
  schema/state.py              Universal State Variables: resource / security / logic / domain registry
  vault/mandates.py            mandate/v2: scopes, verbs, typed rules; v1 (trading) adapter; profiles
  vault/hash_chain.py          append-only, hash-chained JSONL ledger
  vault/cold_vault.py          state(): replays and re-verifies every entry and signature
  vault/governance.py          quorum policy, change kinds, proposal hashing, signature checks
  vault/proposals.py           pending proposals (untrusted convenience store)
  oracle/definitions.py        oracle definitions: sources, quorum, tolerance (validated, no secrets)
  oracle/sources.py            HTTPS / EVM / SQL fetchers; allowlist, SSRF guard, size and time caps
  oracle/engine.py             k-of-n consensus
  truth/model.py               facts, truth bindings, claims
  truth/facts.py               Fact Store: hub-signed, hash-chained facts.jsonl merged with vault assertions
  truth/engine.py              Contradiction Engine: consistent / hallucination / contradicted / unverified
  identity/model.py            Sovereign IDs, members, invites
  identity/manager.py          Membership Manager: hub-signed identity.jsonl merged causally with the vault
  identity/sessions.py         challenge-response sign-in, short sessions re-checked on every request
  mesh/registry.py             projects and cross-project rules
  mesh/halts.py                per-project halts (fail-closed)
  mesh/certificates.py         Hub-signed approval certificates + EdgeVerifier for project servers
  common/signing.py            Ed25519 helpers with per-purpose domain separation
  executor/sober_executor.py   SoberExecutor: six gates, preflight, the only path to the Actuator
  analyst/evidence.py          evidence-model registry (deterministic, recomputed by the executor)
  analyst/conviction.py        conviction-v2.0.0: the finance evidence model
  system/halt.py               kill switch, fail-closed
  api/service.py, api/app.py   handlers (fully tested) and FastAPI routes
  api/auth.py                  operator tokens (hashed) and L1-L4 levels
  cli.py                       init, add-operator, keygen, quorum-init, sign, sign-event, verify, status
frontend/command-center.html   HUD: Rule Builder, vault mirror, quorum, mesh, truth, preflight, Evidence Map
frontend/initiation.html       onboarding: invite -> level confirmation -> key forged in the browser (/initiate)
frontend/registry.html         members: Authority Ladder, invites, level changes, Purge, audit trails (/registry)
frontend/id-core.js            the only code that touches keys (WebCrypto Ed25519), shared by both pages
scripts/dev_server.py          the same API on the standard library, for local demos without FastAPI
frontend/sovereignClient.js    HUD wiring
frontend/product-hub.html      public landing page (still demonstrates the trading engine; see below)
scripts/build_hud_fixtures.py  embeds real backend responses as the HUD's demo fixtures
tests/                         pytest (192) + JS cross-checks (tests/js) + a browser flow (tests/e2e)
```

## Quick start

```bash
pip install fastapi uvicorn pytest
export SOVEREIGN_DATA_DIR=/srv/sovereign
python -m backend.cli init --profile software    # universal mandates + a domain profile; starts HALTED
python -m backend.cli add-operator OPR-0007 4    # prints the token once (repeat per operator)

# founding members: one invite each, opened at https://<hub>/initiate (keys are made in their browsers)
python -m backend.cli invite --level 4 --note "founder"

# on the Hub, once: from here on, no single key can change the rules or grant L3/L4
python -m backend.cli quorum-init --threshold 2 --signer SOV-…=<pub> --signer SOV-…=<pub> --signer SOV-…=<pub>
export SOVEREIGN_GENESIS_ANCHOR=<genesis_anchor printed above>
export SOVEREIGN_LEGACY_TOKENS=0          # static tokens off: sign in with keys only
export SOVEREIGN_REQUIRE_MEMBER_ACTOR=1   # every action must come from a registered member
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

## Multi-Sig Sovereign

1. An L4 operator proposes a change: `POST /api/governance/propose {kind, payload}`. The Hub validates
   it and binds it to the current vault head and an expiry (default 24 h).
2. Each signer signs the proposal id on their own machine (`cli sign`) and submits it with their own
   token (`POST /api/governance/approve`). The signature must verify against that operator's key in the
   vault policy.
3. At M valid signatures the change is appended, with the signatures inside the entry.

Change kinds: `mandate.commit`, `mandate.revoke`, `oracle.register`, `oracle.retire`, `mesh.project`,
`mesh.project.retire`, `mesh.rule`, `mesh.rule.retire`, `mesh.clear` (lift project halts), `system.arm`
(restart after a halt), `truth.binding`, `truth.binding.retire`, `fact.assert`, `fact.retract` and
`quorum.policy` (rotate signers or change M). The threshold is at least 2; truth kinds need a majority.

Every replay re-checks each entry's signatures against the policy in force at that point, the proposal
hash, the head it was bound to and its expiry. An entry that fails makes the whole vault fail, which
vetoes every action. Engaging the kill switch still takes one L1 token; restarting takes a quorum.

## Oracle Layer

An oracle definition (a quorum-approved vault entry) names 1–7 sources and how many must agree:

```json
{"oracle_id": "ORC-0001", "description": "CI status of the build", "value_kind": "text", "quorum": 2,
 "sources": [
   {"source_id": "github", "type": "http_json", "json_pointer": "/state",
    "url": "https://api.github.com/repos/acme/payments/commits/{param.build}/status",
    "secret_env": {"Authorization": "GITHUB_AUTH_HEADER"}},
   {"source_id": "ci", "type": "http_json", "url": "https://ci.acme.example/api/builds/{param.build}",
    "json_pointer": "/result/status"}]}
```

Source types: `http_json` (GET, RFC 6901 pointer), `evm_rpc` (`eth_getBalance` / `eth_call` at
`finalized` or `safe`, never `latest`), `sql` (one SELECT, named binds only, read-only connection
configured on the Hub). Placeholders: `{scope}`, `{verb}`, `{param.<name>}`, URL-encoded.

Mandates read oracle values like any other field:
`{"field": "oracle.ORC-0001", "type": "text", "op": "==", "value": "success"}`. Actions can carry
claims: `"claims": [{"oracle": "ORC-0001", "asserted": "success"}]`. A claim the sources contradict is
`CLAIM_CONTRADICTED`, and one they cannot settle is `CLAIM_UNVERIFIED`. Both are absolute vetoes. Every
source's answer and the SHA-256 of its raw response go into the decision record.

Guard rails: HTTPS only; the host must appear in the definition **and** in
`SOVEREIGN_ORACLE_ALLOWED_HOSTS`; resolved addresses must be public (unless
`SOVEREIGN_ORACLE_ALLOW_PRIVATE=1`); no redirects; 3 s timeout; 256 KB cap; secrets come from Hub
environment variables named in `secret_env`, never from the vault. Oracles are not queried when the
halt, vault or action gate has already failed. SQL: `SOVEREIGN_ORACLE_SQLITE_<NAME>=/path` opens SQLite
read-only; other databases are passed in `Config.sql_connections` as read-only connection factories.

## Truth Engine

**What it catches.** Structured claims, in two forms:

```json
{"oracle": "ORC-0001", "asserted": "success"}                                       checked live
{"fact": {"subject": "build:4f2a9c1", "predicate": "ci.status"}, "asserted": "success"}   Fact Store
```

They can be attached to an action (`action.claims`), or sent alone to `POST /api/truth/check` (L2) to
vet an AI's answer before anyone acts on it.

**How a fact claim is judged.**
1. If the Fact Store holds a current fact for (subject, predicate), compare. A mismatch is a
   `HALLUCINATION`: the AI contradicted something already proven.
2. Otherwise find the **truth binding** for that predicate (vault, `truth.binding`). It names the oracle
   that may establish it, the subjects it covers and whether the answer is permanent or expires.
   The Hub runs that oracle itself. If k-of-n sources agree, the answer is recorded as a fact (signed by
   the Hub key, with every source's response hash) and compared: a mismatch is `CLAIM_CONTRADICTED`.
3. No binding, or sources that do not agree: `CLAIM_UNVERIFIED`.

All three are absolute vetoes. Preflight verifies but never records. Every false claim goes on the
audit chain as `truth.false_claim`, readable at `GET /api/truth/log`. In a mesh, a hallucination also
becomes an event of type `truth.hallucination` (severity high) from the agent's project, so a
cross-project rule such as `{"then": {"halt_projects": ["$source"]}}` stops the project whose agent
hallucinated.

**Facts by quorum.** `fact.assert` writes a fact the signers vouch for (for things no API can answer);
`fact.retract` removes one, and the next claim re-verifies it. Facts can only ever cause vetoes, so a
forged fact can block actions but cannot let a false claim through. A Fact Store whose chain or Hub
signatures fail verification vetoes every fact claim (`FACTS_INTEGRITY`).

**Majority for the rules of truth.** Oracles, truth bindings, asserted and retracted facts, and the
signer policy itself need a strict majority of all signers (`truth_threshold`), even when the general
threshold is lower: with 5 signers and threshold 2, a mandate needs 2 signatures and an oracle needs 3.

**What it cannot do.** It does not read minds or prose. It checks claims that arrive in structured
form, against sources someone chose. So:
- A statement buried in free text is invisible to it until something extracts it into a claim. If a
  model does the extracting, that step can itself miss or garble a claim. Make your agents emit
  claims for anything an action depends on, and refuse actions without them (a mandate on
  `action.verb` plus required claims is the pattern).
- A fact is only as true as its sources at the moment they were asked. Use independent sources and
  short TTLs for anything that changes.
- The rule is "every claim the system acts on is proven true, or the action does not happen". That
  closes the hallucination gap for actions. It does not make the model itself truthful.

## Identity Suite

**Identity is a key.** The Initiation page (`/initiate`) takes an invite token, shows the level it grants,
then forges an Ed25519 key with the browser's WebCrypto. The private key is downloaded as a `.pem` and
never sent; the Hub receives the public key and a signature over the invite proving possession. The
Sovereign ID (`SOV-XXXX-XXXX-XXXX`) is derived from the key's SHA-256 thumbprint.

**Sign-in** (`/registry`): the browser imports the `.pem` as a non-extractable key, signs a one-time
challenge bound to this Hub's key id, and receives a 12-hour session. Level and revocation are re-read
on every request, so demotions and Purges apply to open sessions immediately. A signed-in L4 can sign
quorum proposals in the page with the same key.

**Lifecycle.**

| Step | Who | Where |
| --- | --- | --- |
| Invite L1/L2 | one L4 | identity ledger, at once |
| Invite L3/L4 | M-of-N | vault `identity.invite` (the invite opens when the quorum signs; only the token's hash is stored) |
| Register | the invitee, with their key | identity ledger |
| Change L1 ↔ L2 | one L4 (not their own) | identity ledger |
| Into or out of L3/L4 | M-of-N | vault `identity.level` |
| Purge | one L4, instant | identity ledger; sessions end; executor vetoes `MEMBER_REVOKED` |
| Reinstate | M-of-N | vault `identity.reinstate` |

The identity ledger (`identity.jsonl`) is hash-chained, every entry is signed by the Hub key, and each
registration carries the member's own signature. Replay merges it with the vault in causal order (each
ledger entry records the vault position it was written at) and re-checks every signature; a failure
refuses all sign-ins and vetoes every member action (`IDENTITY_INTEGRITY`). Founding L3/L4 invites
(`cli invite`) are valid only if they pin a vault head with no quorum policy yet.

**Guard against lockout.** A Purge is refused if it would leave fewer active quorum signers than a
signer-list change needs; otherwise one rogue L4 could purge the others and freeze governance. To
remove a signer in that situation, replace the signer list by quorum first.

**Executor gate 0 (identity).** `ACTOR_UNIDENTIFIED` (with `SOVEREIGN_REQUIRE_MEMBER_ACTOR=1`),
`MEMBER_UNKNOWN`, `MEMBER_REVOKED`, `IDENTITY_INTEGRITY`. The actor is re-checked immediately before
actuation, and every decision records it; `GET /api/identity/members/{id}/audit` lists a member's trail.

## Sovereign Mesh

- **Projects** (`mesh.project`): id, scope patterns, and the Ed25519 key that signs the project's events.
  Once any project exists, every action's scope must belong to exactly one project
  (`MESH_UNREGISTERED`, `MESH_AMBIGUOUS`).
- **Events**: `POST /api/mesh/event {event, signature}`, signed by the project key (`cli sign-event`),
  within 5 minutes of the Hub clock, each event id once.
- **Cross-project rules** (`mesh.rule`): when an event type at or above a severity occurs in some
  projects, halt other projects. A halted project refuses everything but exempt verbs
  (`PROJECT_HALT`) until a quorum-signed `mesh.clear` lifts that halt. If the halt store is
  unreadable, every project is halted; if a halt cannot be recorded, the global kill switch engages.
- **Project-scoped tokens**: `cli add-operator OPR-0042 3 --projects payments` can act only on payments.
- **Remote actuation**: with `SOVEREIGN_ISSUE_CERTIFICATES=1`, an approval returns a certificate
  signed by the Hub key (`hub_key.pem`): bound to the action's canonical hash, the project and the
  decision hash, valid 30 seconds and usable once. Each project server runs
  `mesh.certificates.EdgeVerifier` in front of its own actuator and refuses anything it rejects.

## Commercialization Layer (billing → identity)

| Plan | Price | Grants | How |
|---|---|---|---|
| Sentry | $10/mo | L1 | invite emailed on payment |
| Governor | $25/mo | L2 | invite emailed on payment |
| Sovereign | $50/mo | L4 | an `identity.invite` **proposal**; the emailed token works once the quorum signs |

Payment buys an invitation, never a bypass: L3/L4 changes always go through M-of-N signatures.

**Webhook** `POST /api/billing/webhook` checks the `Stripe-Signature` HMAC over the raw body (5-minute tolerance), ignores replayed event ids, and writes every event and its outcome to the audit chain.

| Event | Effect |
|---|---|
| `checkout.session.completed` | visitor → invite + email; signed-in member → level sync |
| `customer.subscription.updated` (active) | L1↔L2 applied at once; into/out of L3/L4 → `identity.level` proposal (one per change, not one per webhook) |
| `invoice.payment_failed`, status `past_due`/`unpaid`/`canceled`/`paused`, `subscription.deleted` | **Payment-Purge**: revoked with cause `billing`, sessions ended, executor vetoes `MEMBER_REVOKED`; an unused invite is cancelled |
| `invoice.paid` | L1/L2 restored automatically; L3/L4 → `identity.reinstate` proposal; a security purge is never lifted by payment |

**Institutional safety**
- Billing writes to the identity ledger and the audit chain only. The Cold Vault changes only through quorum proposals, so its hash chain is untouched (tested: same head, `verify()` passes).
- An L4 Payment-Purge is refused if the remaining active signers could not meet the quorum. The refusal is flagged (`purge_blocked_quorum`), audited (`billing.purge_blocked`), and shown in `GET /api/billing/overview` and the Plan panel.

**Endpoints:** `GET /api/billing/plans` (public), `POST /api/billing/checkout` (visitor with email, or signed-in member), `GET /api/billing/me`, `POST /api/billing/upgrade` (higher tier only), `GET /api/billing/overview` (L4).

**Configuration:** `SOVEREIGN_STRIPE_SECRET_KEY`, `SOVEREIGN_STRIPE_WEBHOOK_SECRET`, `SOVEREIGN_STRIPE_PRICE_SENTRY|GOVERNOR|SOVEREIGN`, `SOVEREIGN_PUBLIC_URL`, and `SOVEREIGN_SMTP_HOST/PORT/USER/PASSWORD/FROM`. Without SMTP, mail goes to `data/outbox/` (0600 files) so nothing is lost.

Subscribe the Stripe webhook to: `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.paid`, `invoice.payment_failed`.

**Limits, plainly**
- Tested against a simulated Stripe and an outbox mailer; no live Stripe account or mail server was used. Run a Stripe test-mode checkout (`stripe listen --forward-to …/api/billing/webhook`) before going live.
- "Instant" means instant on the first failed-payment event. Stripe retries cards for days (Smart Retries); if you'd rather give a grace period, purge on `customer.subscription.updated` → `unpaid`/`canceled` only and drop `invoice.payment_failed` from the webhook.
- Downgrades go through the Stripe billing portal; they take effect on the webhook like any other change.
- Purging relies on Stripe delivering the event. If the webhook endpoint is down, Stripe retries for up to 3 days; a periodic reconcile against the Stripe API is a sensible next step.

## Executor checklist (fixed order, every breach reported)

1. **halt** `SYSTEM_HALT` / `PROJECT_HALT` / `MESH_UNREGISTERED` / `MESH_AMBIGUOUS`: global and
   project kill switches; re-checked immediately before actuation. Verbs listed in
   `SOVEREIGN_HALT_EXEMPT_VERBS` (the exit valve, e.g. `trade.sell,deploy.rollback`) pass this gate
   only. They still face every other gate, and the exemption is written into each decision.
2. **vault** `VAULT_INTEGRITY`: chain must verify.
3. **action** `ACTION_INVALID`: action_id, scope, verb, params (≤ 16 KB plain JSON).
4. **state** `STATE_MISMATCH` / `STATE_STALE` / `STATE_FUTURE` / `STATE_INVALID`.
5. **evidence** `EVIDENCE_INVALID` / `EVIDENCE_UNREFERENCED` / `EVIDENCE_DRIFT`: optional; if supplied,
   recomputed from raw inputs and both hashes must match the scorecard the operator reviewed.
6. **truth** `ORACLE_UNKNOWN` / `ORACLE_UNAVAILABLE` / `ORACLE_DISAGREEMENT` / `HALLUCINATION` /
   `CLAIM_CONTRADICTED` / `CLAIM_UNVERIFIED` / `FACTS_INTEGRITY`: oracle values the applicable mandates
   read, and every claim the action makes.
7. **mandates** `MANDATE_BREACH` / `MISSING_DATA` / `MALFORMED_DATA` / `UNGOVERNED`: every applicable
   rule; an action that no mandate governs is refused.

A high evidence score never outvotes a failed Logic, Security or Resource rule: every gate runs and any
breach vetoes. Every decision is appended to `audit.jsonl` before the function returns; an approval
that cannot be audited is not actuated.

## Endpoints

| Method | Path | Level | Result |
| --- | --- | --- | --- |
| GET | /api/schema | L1 | state registry, ops per kind, gates, evidence models, exempt verbs |
| POST | /api/vault/validate | L1 | parse a draft mandate exactly as commit would; nothing written |
| POST | /api/governance/propose | L4 | 201 proposal id to sign |
| POST | /api/governance/approve | L4 + signature | 202 waiting, 201 applied, 409 stale, 410 expired |
| GET | /api/governance/proposals | L1 | pending proposals and the policy |
| POST | /api/mesh/event | project signature | 202 with any halts raised |
| GET | /api/mesh | L1 | projects, halts, cross-project rules, Hub public key |
| POST | /api/truth/check | L2 | verdict on each claim; records new facts and false claims |
| POST | /api/identity/invites | L4 | invite token (shown once); L3/L4 return a proposal to sign |
| POST | /api/identity/inspect | invite token | the level and projects an invite grants |
| POST | /api/identity/register | invite token + key signature | the new member |
| POST | /api/identity/challenge, /login | key signature | 12-hour session |
| GET | /api/identity/members | L1 | the Authority Ladder, revocation list, pending identity proposals (invites for L4) |
| POST | /api/identity/level | L4 | L1/L2 applied; L3/L4 becomes a proposal |
| POST | /api/identity/revoke | L4 | the Purge |
| GET | /api/identity/members/{id}/audit | L1 | the member's audit trail |
| GET | /api/truth/facts | L1 | current facts and truth bindings |
| GET | /api/truth/log | L1 | false claims (hallucinations and contradictions), newest first |
| POST | /api/vault/commit, /revoke | L4 | only before a quorum policy; then 409 |
| GET | /api/vault | L1 | active mandates (with `legacy` flag and rule text), head |
| GET | /api/system/status | L1 | halt state, vault and audit verification |
| POST | /api/system/halt | L1 to engage; disengage = L4 before a quorum, `system.arm` proposal after | new halt state |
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

Nothing here is unbreakable. Each guarantee holds under stated conditions:

- **The executor is the only holder of actuation credentials** (deploy keys, admin tokens, broker keys),
  or, in a mesh, every project's actuator really runs `EdgeVerifier` and holds those credentials alone.
  Anything else holding them can act around it.
- **Members keep their key files.** A `.pem` on a shared or synced folder is a copied identity. The
  Hub cannot recover a lost key; the member is re-invited and the old ID purged. Sessions live in the
  page's `sessionStorage` for 12 hours, so a script injected into a Hub page could use one; serve the
  pages only from the Hub, with a strict Content-Security-Policy.
- **Signers keep their keys.** M stolen private keys can change the rules. Keep keys on separate
  machines, ideally in hardware; rotate them with a `quorum.policy` proposal if one is lost.
- **The genesis anchor is configured.** Without `SOVEREIGN_GENESIS_ANCHOR`, someone able to replace the
  whole vault file can start a new chain with their own signers. Signed entries pin history after
  them, but only the anchor pins the first policy.
- **Oracle sources are independent and honest.** Agreement among k sources is only as strong as their
  independence; two mirrors of one feed count as one. A DNS answer can change between the address
  check and the connection (rebinding); keep the allowlist to hosts you trust.
- **The Hub key is protected.** Whoever holds `hub_key.pem` can mint approval certificates and sign
  facts. Treat it like a production deploy key.
- **State is honest.** Rules are checked against the snapshot you pass in. The hash proves which value
  was used, not that it was true. `verification_score` is only as good as whatever computes it.
- **The ledger is anchored.** Publish vault head hashes where operators cannot write (WORM storage, a
  signed log, a second host); otherwise a full, consistent rewrite of the file is undetectable.
- **The world can change between check and action.** Keep `max_state_age` tight and make actuators
  re-check what they can (a limit price, a deploy lock).

## Landing page (product-hub.html)

Not yet converted: it still presents the trading engine, with no quorum, oracle or mesh features, and its in-browser core (`sh-core`) ports the
old order checklist. Its vault blocks are v1 entries, which the v2 engine replays through the legacy
adapter. `tests/js/landing_core.mjs` keeps its conviction scorer byte-identical to Python.
