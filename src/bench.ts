import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize, generateIdentity, signMessage, type Alg } from './sign.ts';

// Size and latency of signing a typical MCP tools/call message.
// Native = Node Web Crypto (OpenSSL). noble = pure-JS @noble/post-quantum, for comparison.

const N = Number(process.env.BENCH_N ?? 300);
const msg = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'send_payment', arguments: { to: 'bob@acme.test', amount_cents: 1500 } } };
const unsigned = JSON.stringify(msg).length;
const bytes = new TextEncoder().encode(canonicalize(msg)); // what actually gets signed (minus the sig header)

async function time(fn: () => unknown, n = N) {
  const xs: number[] = [];
  for (let i = 0; i < 5; i++) await fn(); // warm-up
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    await fn();
    xs.push(performance.now() - t);
  }
  xs.sort((p, q) => p - q);
  return { median: xs[Math.floor(n / 2)]!, p95: xs[Math.floor(n * 0.95)]! };
}
const ms = (x: { median: number; p95: number }) => `${x.median.toFixed(3)} / ${x.p95.toFixed(3)}`;

const rows: string[] = [];
for (const alg of ['Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as Alg[]) {
  const id = await generateIdentity(alg);
  const signed = await signMessage(msg, id, 1);
  const raw = await crypto.subtle.exportKey('raw-public' as 'raw', id.publicKey);
  const sig = await crypto.subtle.sign(alg, id.privateKey, bytes);
  const keygen = await time(() => crypto.subtle.generateKey({ name: alg }, false, ['sign', 'verify']), Math.min(N, 100));
  const sign = await time(() => crypto.subtle.sign(alg, id.privateKey, bytes));
  const verify = await time(() => crypto.subtle.verify(alg, id.publicKey, sig, bytes));
  const sigBytes = sig.byteLength;
  rows.push(`| ${alg} (Node Web Crypto) | ${raw.byteLength} | ${sigBytes} | ${JSON.stringify(signed).length} | ${ms(keygen)} | ${ms(sign)} | ${ms(verify)} |`);
}

// Pure-JS ML-DSA-65 on the same bytes.
const k = ml_dsa65.keygen();
const s = ml_dsa65.sign(bytes, k.secretKey);
const nobleN = Math.min(N, 100);
rows.push(
  `| ML-DSA-65 (@noble/post-quantum, pure JS) | ${k.publicKey.length} | ${s.length} | — | ${ms(await time(() => ml_dsa65.keygen(), nobleN))} | ${ms(await time(() => ml_dsa65.sign(bytes, k.secretKey), nobleN))} | ${ms(await time(() => ml_dsa65.verify(s, bytes, k.publicKey), nobleN))} |`,
);

console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${process.platform}/${process.arch}, N=${N}. Unsigned message: ${unsigned} bytes.\n`);
console.log('| Algorithm | Public key (B) | Signature (B) | Signed JSON message (B) | Keygen ms (median / p95) | Sign ms (median / p95) | Verify ms (median / p95) |');
console.log('|---|---|---|---|---|---|---|');
console.log(rows.join('\n'));
