// HUD <-> backend wiring. Drop into the Command Center frontend.
//
//   const api = sovereignClient('https://hub.internal', () => session.token);
//   api.onVeto = (veto) => hud.runVetoSequence(veto);   // red alert
//   api.onHalt = (state) => hud.setKillSwitch(state);
//
// Rules the HUD must follow:
//  - Any 409 with {veto: true} triggers the Veto Sequence. Never retry it.
//  - Show the vault_hash the SERVER returns; never compute or display a local one.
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

  api.commitMandate = (mandate) => call('POST', '/api/vault/commit', { mandate });
  // -> 201 {vault_hash, prev_hash, seq, mandate_id}; 403 if not L4; 422 if the mandate is invalid

  api.execute = (order, snapshot, signals) => call('POST', '/api/executor/execute', { order, snapshot, signals });
  // -> 200 receipt | 409 veto (onVeto already fired)

  api.conviction = (payload) => call('POST', '/api/analyst/conviction', payload);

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
