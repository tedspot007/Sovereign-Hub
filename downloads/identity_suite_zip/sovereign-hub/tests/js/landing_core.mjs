// Runs the landing page's own core script in Node and dumps what it computes,
// so tests/js/check_landing.py can compare it with the Python backend.
//   node tests/js/landing_core.mjs > /tmp/landing.json && python -m tests.js.check_landing /tmp/landing.json
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const html = readFileSync(new URL('../../frontend/product-hub.html', import.meta.url), 'utf8');
const core = html.match(/<script id="sh-core">([\s\S]*?)<\/script>/)[1];
const vault = JSON.parse(html.match(/id="vault-data">([\s\S]*?)<\/script>/)[1]);
const ctx = { crypto: globalThis.crypto, TextEncoder, BigInt, Array, Object, Number, JSON, String, Uint8Array, Error, Math, Map };
ctx.globalThis = ctx;
vm.runInNewContext(core, ctx);
const C = ctx.SovereignCore;

const tickers = ['SOFI', 'PLTR', 'RKLB', 'F', 'NVDA', 'HOOD', 'T', 'BRK.B', 'X', 'TSLA', 'AAL', 'GRAB'];
const cases = [];
let approved = 0;
for (let i = 0; i < 3000; i++) {
  const t = tickers[i % tickers.length], salt = 'feed-' + i;
  const syn = await C.synth(t, salt);
  const card = await C.score(syn.signals);
  cases.push({ signals: syn.signals, card });
  const r = await C.audit({ ticker: t, salt, vault });
  if (r.verdict === 'APPROVED') approved++;
}
const chain = await C.verifyChain(vault);
const tampered = JSON.parse(JSON.stringify(vault)); tampered[0].payload.rules[0].value = ['3', '250'];
const broken = await C.verifyChain(tampered);
const anchor = vault[vault.length - 1].hash;
const r1 = await C.audit({ ticker: 'SOFI', salt: 'demo', vault: tampered, anchor });
tampered[0].hash = await C.hashEntry(tampered[0]);
const s2 = await C.verifyChain(tampered, anchor);
for (let i = 1; i < tampered.length; i++) { tampered[i].prev_hash = tampered[i - 1].hash; tampered[i].hash = await C.hashEntry(tampered[i]); }
const s3 = await C.verifyChain(tampered, anchor);
const stages = { resealed_one: [s2.ok, s2.blocks.map(b => [b.contentOk, b.linkOk])], resealed_all: [s3.ok, s3.consistent, s3.headOk] };
const r2 = await C.audit({ ticker: 'SOFI', salt: 'demo', vault, drift: true });
const r3 = await C.audit({ ticker: 'SOFI', salt: 'demo', vault, halted: true });
console.log(JSON.stringify({ cases, approved, total: 3000, chain_ok: chain.ok, head: chain.head,
  stages, tamper: { ok: broken.ok, blocks: broken.blocks.map(b => [b.contentOk, b.linkOk]) },
  codes: { tampered: r1.violations.map(v => v.code), drift: r2.violations.map(v => v.code), halt: r3.violations.map(v => v.code) } }));
