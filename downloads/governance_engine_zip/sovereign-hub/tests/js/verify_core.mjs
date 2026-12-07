// Cross-language check: the HUD's in-browser verifier must accept every
// scorecard the Python backend produces, and reject any altered one.
//   python -m tests.js.dump_cards > /tmp/cards.json && node tests/js/verify_core.mjs /tmp/cards.json
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const html = readFileSync(new URL('../../frontend/command-center.html', import.meta.url), 'utf8');
const core = html.match(/<script id="cm-core">([\s\S]*?)<\/script>/)[1];
const ctx = { crypto: globalThis.crypto, TextEncoder, BigInt, Array, Object, Number, JSON, String, Uint8Array, Error };
ctx.globalThis = ctx;
vm.runInNewContext(core, ctx);
const { verify } = ctx.ConvictionCore;

const cards = JSON.parse(readFileSync(process.argv[2], 'utf8'));
let ok = 0, caught = 0;
for (const c of cards) {
  const r = await verify(c);
  if (!r.ok) { console.error('REJECTED a genuine card', c.ticker, JSON.stringify(r.checks)); process.exit(1); }
  ok++;
  const bad = JSON.parse(JSON.stringify(c));
  const i = ok % bad.signals.length;
  bad.signals[i].steps = [...bad.signals[i].steps, 'x'];
  if ((await verify(bad)).ok) { console.error('ACCEPTED a tampered card'); process.exit(1); }
  const bad2 = JSON.parse(JSON.stringify(c));
  bad2.signals[i].raw = { ...bad2.signals[i].raw, injected: 1 };
  if ((await verify(bad2)).ok) { console.error('ACCEPTED tampered raw'); process.exit(1); }
  caught += 2;
}
const fx = JSON.parse(html.match(/id="cm-fixtures">([\s\S]*?)<\/script>/)[1]);
for (const [t, f] of Object.entries(fx)) {
  if (!(await verify(f.response.scorecard)).ok) { console.error('fixture failed', t); process.exit(1); }
}
console.log(`js verifier: ${ok} genuine cards accepted, ${caught} tampered cards rejected, ${Object.keys(fx).length} fixtures verified`);
