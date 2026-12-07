// HUD <-> backend wiring for the Sovereign Hub General Governance Engine.
//
//   const api = sovereignClient('https://hub.internal', () => session.token);
//   api.onVeto = (veto) => hud.runVetoSequence(veto);   // red alert
//   api.onHalt = (state) => hud.setKillSwitch(state);
//
// Rules the HUD must follow:
//  - Any 409 with {veto: true} triggers the Veto Sequence. Never retry it.
//  - Show the vault_hash the SERVER returns; never compute or display a local one as authoritative.
//  - Build the Rule Builder from api.schema(); never hard-code the field list.
//  - Never handle private keys in the browser: operators sign proposals on their own machine.
//  - If /api/system/status cannot be reached, render the kill switch as ENGAGED.

export function sovereignClient(baseUrl, getToken) {
  const api = { onVeto: () => {}, onHalt: () => {} };

  async function call(method, path, body) {
    const res = await fetch(baseUrl + path, {
      method,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 409 && data.veto) api.onVeto(data);
    return { status: res.status, data };
  }

  api.schema = () => call('GET', '/api/schema');
  // -> {variables[{path, dimension, kind, unit, min, max, choices, derived}], ops{kind: [...]}, domain, gates, evidence_models}

  api.vault = () => call('GET', '/api/vault');
  api.validateMandate = (mandate) => call('POST', '/api/vault/validate', { mandate });
  // -> 200 {valid, normalized, rules} | 422 {valid: false, detail}
  api.commitMandate = (mandate) => call('POST', '/api/vault/commit', { mandate });
  // -> only before a quorum policy exists; afterwards 409 "quorum required"

  // Multi-Sig Sovereign: every vault change is a proposal that M of N signers must sign.
  // kind: mandate.commit | mandate.revoke | oracle.register | oracle.retire | mesh.project |
  //       mesh.project.retire | mesh.rule | mesh.rule.retire | mesh.clear | system.arm | quorum.policy
  api.propose = (kind, payload, ttlS) => call('POST', '/api/governance/propose', { kind, payload, ttl_s: ttlS });
  // -> 201 {proposal_id, threshold, sign: {message, cli}}
  api.approve = (proposalId, signature) => call('POST', '/api/governance/approve', { proposal_id: proposalId, signature });
  // -> 202 signed, waiting | 201 applied {seq, vault_hash, effects} | 409 stale | 410 expired
  api.proposals = () => call('GET', '/api/governance/proposals');

  // Truth Engine
  // claims: [{fact: {subject, predicate}, asserted}]; scope optional (attributes the answer to a mesh project)
  api.truthCheck = (claims, scope) => call('POST', '/api/truth/check', { claims, scope });
  // -> 200 {verdict: "true" | "false" | "unverified", claims[{verdict, detail, fact}], halts}   (L2)
  api.facts = (subject) => call('GET', '/api/truth/facts' + (subject ? '?subject=' + encodeURIComponent(subject) : ''));
  api.truthLog = () => call('GET', '/api/truth/log');

  // Sovereign Mesh
  api.mesh = () => call('GET', '/api/mesh');   // projects, halts, cross-project rules, hub public key

  // action  = {action_id, scope, verb, params}
  // state   = {scope, as_of, source, state: {resource: {...}, security: {...}, logic: {...}, domain: {...}}}
  // evidence (optional) = {model, inputs};  evidenceRef = executor_ref from api.evidence()
  api.preflight = (action, state, evidence, evidenceRef) =>
    call('POST', '/api/executor/preflight', { action, state, evidence, evidence_ref: evidenceRef });
  // -> 200 {approved, gates[], violations[], decision_hash}   (nothing recorded, nothing run)
  api.execute = (action, state, evidence, evidenceRef) =>
    call('POST', '/api/executor/execute', { action, state, evidence, evidence_ref: evidenceRef });
  // -> 200 receipt (in a mesh: receipt.certificate, which the project's EdgeVerifier checks) | 409 veto

  api.evidence = (model, subject, inputs) => call('POST', '/api/analyst/evidence', { model, subject, inputs });
  // -> 200 {scorecard: {..., signals[], score, inputs_hash, scorecard_hash}, floors[], executor_ref}

  api.setHalt = async (halted, reason) => {
    const r = await call('POST', '/api/system/halt', { halted, reason });
    if (r.status === 200) api.onHalt(r.data.system_halt);
    return r;
  };

  api.pollStatus = async () => {
    try {
      const r = await call('GET', '/api/system/status');
      if (r.status !== 200) throw new Error(String(r.status));
      api.onHalt(r.data.system_halt);
      return r.data;
    } catch {
      const failClosed = { halted: true, reason: 'status unreachable (fail-closed)' };
      api.onHalt(failClosed);
      return { system_halt: failClosed };
    }
  };

  return api;
}
