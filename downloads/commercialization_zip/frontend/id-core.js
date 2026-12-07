// Sovereign identity core: the only code that touches keys. Shared by
// initiation.html and registry.html (inlined into both by scripts/build_identity_pages.py).
//
// Private keys: generated with WebCrypto, exported ONCE as PKCS#8 PEM for the
// member to save, then never sent anywhere. Sign-in re-imports the PEM as a
// non-extractable key that lives only in this tab's memory.
(function (root) {
  'use strict';
  const subtle = root.crypto && root.crypto.subtle;
  const enc = new TextEncoder();

  function cmpCP(a, b) { const A = Array.from(a), B = Array.from(b);
    for (let i = 0; i < Math.min(A.length, B.length); i++) { const d = A[i].codePointAt(0) - B[i].codePointAt(0); if (d) return d; }
    return A.length - B.length; }
  function canonical(v) {   // = backend/common/canonical.py
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
    if (typeof v === 'number') { if (!Number.isSafeInteger(v)) throw new Error('non-integer number'); return String(v); }
    if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
    return '{' + Object.keys(v).sort(cmpCP).map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  }
  const hex = (buf) => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  const sha256Hex = async (text) => hex(await subtle.digest('SHA-256', typeof text === 'string' ? enc.encode(text) : text));
  function b64url(buf) { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64url(s) { const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));
    return Uint8Array.from(b, c => c.charCodeAt(0)); }
  function pem(der) { const b = btoa(String.fromCharCode(...new Uint8Array(der)));
    return '-----BEGIN PRIVATE KEY-----\n' + b.match(/.{1,64}/g).join('\n') + '\n-----END PRIVATE KEY-----\n'; }
  function unpem(text) {
    const m = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/.exec(text);
    if (!m) throw new Error('not a PKCS#8 private key file (.pem)');
    return Uint8Array.from(atob(m[1].replace(/\s+/g, '')), c => c.charCodeAt(0));
  }

  async function supported() {
    if (!subtle) return 'Web Crypto is unavailable: open this page over HTTPS or on localhost.';
    try { await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']); return null; }
    catch { return 'This browser cannot create Ed25519 keys. Use a current Chrome, Edge, Firefox or Safari.'; }
  }

  // -> {publicKey: b64url raw 32 bytes, pem: string, key: CryptoKey (sign)}
  async function generate() {
    const kp = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const raw = await subtle.exportKey('raw', kp.publicKey);
    const der = await subtle.exportKey('pkcs8', kp.privateKey);
    // re-import as non-extractable so nothing in this tab can read it back out
    const key = await subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']);
    return { publicKey: b64url(raw), pem: pem(der), key };
  }
  async function importPem(text) {
    return subtle.importKey('pkcs8', unpem(text), { name: 'Ed25519' }, false, ['sign']);
  }

  async function thumbprint(publicKey) { return sha256Hex(unb64url(publicKey)); }
  async function sovereignId(publicKey) {
    const t = (await thumbprint(publicKey)).slice(0, 12).toUpperCase();
    return 'SOV-' + t.slice(0, 4) + '-' + t.slice(4, 8) + '-' + t.slice(8, 12);
  }
  async function keyId(publicKey) { return (await thumbprint(publicKey)).slice(0, 16); }

  const PURPOSE = { REGISTER: 'SOVEREIGN-REGISTER-V1:', LOGIN: 'SOVEREIGN-LOGIN-V1:', PROPOSAL: 'SOVEREIGN-PROPOSAL-V1:' };
  async function sign(key, purpose, digestHex) {
    return b64url(await subtle.sign({ name: 'Ed25519' }, key, enc.encode(purpose + digestHex)));
  }
  async function registrationDigest(token, publicKey, displayName) {   // = identity/manager.py
    return sha256Hex(canonical({ v: 'sovereign-register/1', invite_token_sha256: await sha256Hex(token),
      public_key: publicKey, display_name: displayName }));
  }
  async function loginDigest(memberId, nonce, hubKeyId) {               // = identity/sessions.py
    return sha256Hex(canonical({ v: 'sovereign-login/1', member_id: memberId, nonce, hub: hubKeyId }));
  }
  const cleanName = (s) => String(s || '').split(/\s+/).filter(Boolean).join(' ').slice(0, 64);

  root.SovereignId = { supported, generate, importPem, thumbprint, sovereignId, keyId, sign, PURPOSE,
    registrationDigest, loginDigest, cleanName, canonical, sha256Hex };
})(typeof window !== 'undefined' ? window : globalThis);
