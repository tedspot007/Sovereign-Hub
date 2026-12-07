// Browser identity core vs. Python: generate keys with WebCrypto exactly as the
// Initiation page does, then check the registration and login signatures and the
// Sovereign ID with the backend (tests/js/check_id_core.py).
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
const src = readFileSync(new URL('../../frontend/id-core.js', import.meta.url), 'utf8');
const ctx = { crypto: globalThis.crypto, TextEncoder, Uint8Array, Array, Object, JSON, String, Number, Error,
  btoa: globalThis.btoa, atob: globalThis.atob };
ctx.globalThis = ctx;
vm.runInNewContext(src, ctx);
const I = ctx.SovereignId;
if (await I.supported()) throw new Error('Ed25519 unsupported in this runtime');
const out = [];
for (let i = 0; i < 40; i++) {
  const k = await I.generate();
  const token = 'sov_inv_' + 'x'.repeat(i + 10);
  const name = I.cleanName(['  Ada   Okafor ', 'Bo Lindqvist', 'Ünïcødé Näme ✓', 'x'.repeat(80)][i % 4]);
  const rd = await I.registrationDigest(token, k.publicKey, name);
  const ld = await I.loginDigest(await I.sovereignId(k.publicKey), 'n'.repeat(48), 'abcdef0123456789');
  // the PEM the member downloads must import back and sign the same way
  const again = await I.importPem(k.pem);
  out.push({ token, name, public_key: k.publicKey, sovereign_id: await I.sovereignId(k.publicKey),
    key_id: await I.keyId(k.publicKey), reg_digest: rd, reg_sig: await I.sign(k.key, I.PURPOSE.REGISTER, rd),
    login_digest: ld, login_sig: await I.sign(again, I.PURPOSE.LOGIN, ld), pem: k.pem });
}
console.log(JSON.stringify(out));
