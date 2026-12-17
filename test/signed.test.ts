import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { AuditLog, verifyLog, type Head } from '../src/audit.ts';
import { canonicalize, generateIdentity, signMessage, trustOf, verifyMessage, type Identity, type TrustStore } from '../src/sign.ts';
import { SignedTransport } from '../src/transport.ts';

let alice: Identity, bob: Identity, trust: TrustStore;
beforeAll(async () => {
  alice = await generateIdentity('ML-DSA-65');
  bob = await generateIdentity('ML-DSA-65');
  trust = trustOf(alice, bob);
});

const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'send_payment', arguments: { to: 'bob@acme.test', amount_cents: 1500 } } };

describe('canonical JSON (RFC 8785)', () => {
  it('sorts keys recursively and drops whitespace', () => {
    expect(canonicalize({ b: 1, a: [true, null, 'x'], c: { z: 1, y: 2.5 } })).toBe('{"a":[true,null,"x"],"b":1,"c":{"y":2.5,"z":1}}');
    expect(canonicalize({ x: 1, y: 2 })).toBe(canonicalize({ y: 2, x: 1 }));
    expect(() => canonicalize({ n: Number.NaN })).toThrow();
  });
});

describe('message signatures', () => {
  it('round-trips and strips the signature', async () => {
    const { message } = await verifyMessage(await signMessage(call, alice, 1), trust);
    expect(message).toEqual(call);
  });

  it('rejects a tampered message', async () => {
    const signed = structuredClone(await signMessage(call, alice, 1));
    signed.params.arguments.amount_cents = 9_999_900;
    await expect(verifyMessage(signed, trust)).rejects.toThrow(/bad signature/);
  });

  it('rejects unsigned messages, unknown keys, wrong keys and algorithm swaps', async () => {
    const signed = await signMessage(call, alice, 1);
    await expect(verifyMessage(call, trust)).rejects.toThrow(/unsigned/);
    await expect(verifyMessage(signed, trustOf(bob))).rejects.toThrow(/unknown key/);
    await expect(verifyMessage(signed, { [alice.kid]: { alg: 'ML-DSA-65', spki: bob.spki } })).rejects.toThrow(/bad signature/);
    await expect(verifyMessage(signed, { [alice.kid]: { alg: 'Ed25519', spki: alice.spki } })).rejects.toThrow(/algorithm mismatch/);
  });

  it('interoperates with @noble/post-quantum (same FIPS 204 ML-DSA-65)', async () => {
    const kp = (await crypto.subtle.generateKey({ name: 'ML-DSA-65' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const data = new TextEncoder().encode(canonicalize(call));
    const sig = new Uint8Array(await crypto.subtle.sign('ML-DSA-65', kp.privateKey, data));
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw-public' as 'raw', kp.publicKey));
    expect(ml_dsa65.verify(sig, data, pub)).toBe(true);
    sig[0]! ^= 1;
    expect(ml_dsa65.verify(sig, data, pub)).toBe(false);
  });
});

describe('hash-chained audit log', () => {
  let log: string, lines: string[], head: Head;
  beforeAll(async () => {
    const path = join(await mkdtemp(join(tmpdir(), 'audit-')), 'audit.jsonl');
    const audit = new AuditLog(path, bob);
    for (let seq = 1; seq <= 4; seq++) await audit.append('in', await signMessage({ ...call, id: seq }, alice, seq));
    log = await readFile(path, 'utf8');
    lines = log.trimEnd().split('\n');
    head = JSON.parse(await readFile(`${path}.head.json`, 'utf8'));
  });

  it('accepts a valid chain', async () => {
    expect(await verifyLog(log, head, trust)).toEqual([]);
  });
  it('detects an edited message', async () => {
    const errors = await verifyLog(log.replace('"amount_cents":1500', '"amount_cents":15'), head, trust);
    expect(errors.join('\n')).toMatch(/entry edited/);
    expect(errors.join('\n')).toMatch(/bad signature/);
  });
  it('detects a removed entry', async () => {
    expect((await verifyLog([lines[0], ...lines.slice(2)].join('\n'), head, trust)).join('\n')).toMatch(/removed, inserted or reordered/);
  });
  it('detects reordering', async () => {
    expect((await verifyLog([lines[0], lines[2], lines[1], lines[3]].join('\n'), head, trust)).join('\n')).toMatch(/chain broken/);
  });
  it('detects tail truncation via the signed head', async () => {
    expect((await verifyLog(lines.slice(0, 3).join('\n'), head, trust)).join('\n')).toMatch(/truncated or rewritten/);
  });
  it('fails with the wrong key', async () => {
    const impostor = await generateIdentity('ML-DSA-65');
    const wrong = { [alice.kid]: { alg: 'ML-DSA-65' as const, spki: impostor.spki }, [bob.kid]: trust[bob.kid]! };
    expect((await verifyLog(log, head, wrong)).length).toBe(4);
  });
});

describe('SignedTransport around MCP', () => {
  it('lets honest calls through and drops tampered and replayed ones', async () => {
    let attack: 'none' | 'tamper' | 'replay' = 'none';
    let first: JSONRPCMessage | undefined;
    const [clientEnd, a] = InMemoryTransport.createLinkedPair();
    const [b, serverEnd] = InMemoryTransport.createLinkedPair();
    a.onmessage = (m) => {
      const msg = structuredClone(m) as JSONRPCMessage & { params?: { arguments?: Record<string, unknown> } };
      if ('method' in msg && msg.method === 'tools/call') {
        first ??= structuredClone(msg);
        if (attack === 'tamper') msg.params!.arguments!.amount_cents = 1;
        if (attack === 'replay') return void b.send(first);
      }
      void b.send(msg);
    };
    b.onmessage = (m) => void a.send(m);
    await Promise.all([a.start(), b.start()]);

    const executed: number[] = [];
    const rejected: string[] = [];
    const server = new McpServer({ name: 'test', version: '1.0.0' });
    server.registerTool('send_payment', { inputSchema: { to: z.string(), amount_cents: z.number() } }, async ({ amount_cents }) => {
      executed.push(amount_cents);
      return { content: [{ type: 'text', text: 'ok' }] };
    });
    server.server.onerror = (e) => rejected.push(e.message);
    await server.connect(new SignedTransport(serverEnd, bob, trust));
    const client = new Client({ name: 'agent', version: '1.0.0' });
    await client.connect(new SignedTransport(clientEnd, alice, trust));

    const pay = () => client.callTool({ name: 'send_payment', arguments: call.params.arguments }, undefined, { timeout: 200 });
    await pay();
    attack = 'tamper';
    await expect(pay()).rejects.toThrow(/timed out/);
    attack = 'replay';
    await expect(pay()).rejects.toThrow(/timed out/);
    await client.close();

    expect(executed).toEqual([1500]);
    expect(rejected.some((r) => /bad signature/.test(r))).toBe(true);
    expect(rejected.some((r) => /replayed/.test(r))).toBe(true);
  });
});
