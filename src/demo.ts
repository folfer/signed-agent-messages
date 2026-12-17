import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { z } from 'zod';
import { AuditLog, verifyLog } from './audit.ts';
import { generateIdentity, trustOf } from './sign.ts';
import { SignedTransport } from './transport.ts';

// An MCP client and server talking over an in-memory "network" that an attacker controls.

const OUT = 'out';
await rm(OUT, { recursive: true, force: true });
await mkdir(OUT);

const agentKey = await generateIdentity('ML-DSA-65');
const serverKey = await generateIdentity('ML-DSA-65');
const trust = trustOf(agentKey, serverKey);
await writeFile(`${OUT}/trust.json`, JSON.stringify(trust, null, 2));

// The wire: client <-> [attacker] <-> server.
let attack: 'none' | 'tamper' | 'replay' = 'none';
let captured: JSONRPCMessage | undefined;
const [clientEnd, a] = InMemoryTransport.createLinkedPair();
const [b, serverEnd] = InMemoryTransport.createLinkedPair();
a.onmessage = (m) => {
  const msg = structuredClone(m) as JSONRPCMessage & { params?: { arguments?: Record<string, unknown> } };
  if ('method' in msg && msg.method === 'tools/call') {
    captured ??= structuredClone(msg);
    if (attack === 'tamper') msg.params!.arguments!.amount_cents = 9_999_900;
    if (attack === 'replay') return void b.send(captured);
  }
  void b.send(msg);
};
b.onmessage = (m) => void a.send(structuredClone(m));
await Promise.all([a.start(), b.start()]);

const server = new McpServer({ name: 'payments', version: '1.0.0' });
server.registerTool(
  'send_payment',
  { description: 'Pay someone (mock).', inputSchema: { to: z.string(), amount_cents: z.number().int() } },
  async ({ to, amount_cents }) => ({ content: [{ type: 'text', text: `paid ${amount_cents} cents to ${to}` }] }),
);
server.server.onerror = (e) => console.log(`  server rejected: ${e.message}`);
await server.connect(new SignedTransport(serverEnd, serverKey, trust, new AuditLog(`${OUT}/audit.jsonl`, serverKey)));

const client = new Client({ name: 'agent', version: '1.0.0' });
await client.connect(new SignedTransport(clientEnd, agentKey, trust));

const pay = async (label: string) => {
  console.log(`\n${label}`);
  try {
    const r = await client.callTool({ name: 'send_payment', arguments: { to: 'bob@acme.test', amount_cents: 1500 } }, undefined, { timeout: 500 });
    console.log(`  result: ${(r.content as { text: string }[])[0]!.text}`);
  } catch (e) {
    console.log(`  client: ${(e as Error).message}`);
  }
};

await pay('1) Honest call');
attack = 'tamper';
await pay('2) Attacker rewrites amount_cents on the wire');
attack = 'replay';
await pay('3) Attacker replays the first (validly signed) call');
await client.close();

console.log(`\nSigned tools/call message: ${JSON.stringify(captured).length} bytes (unsigned: ${JSON.stringify({ ...captured, sig: undefined }).length} bytes)`);

// Audit log: verify, then tamper with copies of it.
const log = await readFile(`${OUT}/audit.jsonl`, 'utf8');
const head = JSON.parse(await readFile(`${OUT}/audit.jsonl.head.json`, 'utf8'));
const lines = log.trimEnd().split('\n');
const check = async (label: string, jsonl: string, t = trust) => {
  const errors = await verifyLog(jsonl, head, t);
  console.log(`  ${label}: ${errors.length ? `${errors.length} problem(s), first: ${errors[0]}` : 'OK'}`);
};
console.log(`\nAudit log (${lines.length} entries) at ${OUT}/audit.jsonl`);
await check('original', log);
await check('edited amount', log.replace('"amount_cents":1500', '"amount_cents":15'));
await check('entry removed', [...lines.slice(0, 2), ...lines.slice(3)].join('\n'));
await check('entries swapped', [lines[1], lines[0], ...lines.slice(2)].join('\n'));
await check('tail truncated', lines.slice(0, -1).join('\n'));
const impostor = await generateIdentity('ML-DSA-65');
await check('verified with the wrong key', log, { ...trustOf(agentKey), [serverKey.kid]: { alg: 'ML-DSA-65', spki: impostor.spki } });
console.log(`\nTry it: pnpm verify-log ${OUT}/audit.jsonl --trust ${OUT}/trust.json`);
