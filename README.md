# signed-agent-messages
> Tamper-evident MCP / JSON-RPC messages for AI agents: post-quantum ML-DSA-65 signatures, replay protection and a hash-chained audit log you can verify offline.

[![CI](https://github.com/folfer/signed-agent-messages/actions/workflows/ci.yml/badge.svg)](https://github.com/folfer/signed-agent-messages/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![TypeScript](https://img.shields.io/badge/TypeScript-3178C6) ![Node 24](https://img.shields.io/badge/Node-24-339933)

When an agent calls a tool that moves money, deletes data or deploys code, "which agent asked for this, and was the request changed on the way?" should have a cryptographic answer. This project wraps an MCP transport so that every JSON-RPC message is signed by its sender and verified by its receiver, and every accepted message lands in an append-only, hash-chained log that a small CLI can audit later.

Signatures use **ML-DSA-65** (FIPS 204), the NIST post-quantum signature standard, through Node's built-in Web Crypto. No crypto dependency is needed at runtime.

## What this demonstrates

- **Post-quantum signatures in plain Node**: ML-DSA-44/65/87 via `crypto.subtle` (Node ≥ 24.7, OpenSSL 3.5), cross-checked against the pure-JS [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) implementation in the tests.
- **Signing JSON correctly**: RFC 8785 canonical JSON, domain separation, key IDs bound to the public key, and no algorithm downgrade through the signature header.
- **Agent/MCP security plumbing**: a drop-in `Transport` wrapper for the official MCP TypeScript SDK that rejects unsigned, forged, tampered and replayed messages before the client or server sees them.
- **Tamper-evident audit logs**: hash chain plus a signed head checkpoint, which catches edits, deletions, reordering and truncation.
- **Measured trade-offs**: size and latency against Ed25519, with real numbers below.

## Architecture

```mermaid
flowchart LR
  subgraph Agent
    C[MCP Client] --> SC[SignedTransport<br/>sign + seq]
  end
  SC -- "JSON-RPC + sig (ML-DSA-65)" --> W((network /<br/>attacker))
  W --> SS
  subgraph Tool server
    SS[SignedTransport<br/>verify: trusted kid, signature, seq] -->|accepted| S[MCP Server<br/>send_payment]
    SS -->|append| L[(audit.jsonl<br/>hash chain)]
    L --> H[audit.jsonl.head.json<br/>signed checkpoint]
  end
  SS -.->|rejected| E[onerror: bad signature / replay / unknown key]
  L --> V[verify-log CLI]
  H --> V
```

## Quick start

```bash
pnpm install
pnpm demo          # honest call, tampered call, replayed call, then audit-log tamper checks
pnpm verify-log out/audit.jsonl --trust out/trust.json
pnpm bench         # size/latency: Ed25519 vs ML-DSA-44/65/87 (+ noble pure-JS ML-DSA-65)
pnpm test          # offline tests
pnpm typecheck
```

Requires Node 24.7 or newer. Node prints an `ExperimentalWarning` for ML-DSA in Web Crypto; the scripts silence it.

Using it in your own code:

```ts
import { generateIdentity, trustOf } from './src/sign.ts';
import { SignedTransport } from './src/transport.ts';
import { AuditLog } from './src/audit.ts';

const me = await generateIdentity('ML-DSA-65');        // { kid, privateKey, publicKey, spki }
const trust = trustOf(me, peerPublicIdentity);          // kid -> { alg, spki }
await server.connect(new SignedTransport(innerTransport, me, trust, new AuditLog('audit.jsonl', me)));
```

## Configuration

| Variable | Default | Used by | Meaning |
|---|---|---|---|
| `BENCH_N` | `300` | `pnpm bench` | Iterations per measurement (keygen is capped at 100) |

There are no secrets. Keys are generated per run by the demo; `out/trust.json` holds only public keys.

## How it works

- **`src/sign.ts`**: the core, in about 70 lines.
  - `canonicalize()` implements RFC 8785 (JCS) so signer and verifier hash the same bytes whatever the key order.
  - `signMessage()` adds `sig = { alg, kid, seq, ts, value }`. The signature covers a domain tag, the message and the `sig` metadata, so `seq`/`ts`/`kid` cannot be swapped.
  - `verifyMessage()` checks that the key is trusted, that the algorithm matches the trust store (not the header), and that the signature is valid.
  - `kid` is the first 16 hex characters of the SHA-256 of the SPKI public key.
- **`src/transport.ts`**: `SignedTransport` implements the MCP SDK `Transport` interface around any inner transport.
  - Outgoing messages are signed with a per-sender counter. Incoming messages must carry a strictly increasing `seq` for their key, which blocks replay.
  - Both directions are serialized, because Web Crypto is async and the `seq` checks would otherwise race.
  - Rejected messages go to `onerror` and never reach the protocol layer.
- **`src/audit.ts`**: every accepted message (in and out) is appended as `{ i, ts, dir, prev, msg, hash }`, where `hash = SHA-256(JCS(entry without hash))` and `prev` links to the previous entry.
  - After each append the logger signs a head `{ count, hash }`.
  - `verifyLog()` recomputes the chain, re-verifies every embedded message signature and per-sender `seq`, and checks the signed head. It returns every problem it finds rather than stopping at the first.
- **`src/demo.ts`**: an MCP client and server (official SDK, in-memory transport) with an attacker in the middle who rewrites `amount_cents` and then replays an earlier signed call.
- **`src/bench.ts`**: raw keygen/sign/verify on the canonical bytes of a typical `tools/call` message.

## Results

Measured 2026-12-17 on an Apple M3 Pro, Node v24.13.0, OpenSSL 3.5.4, N=300 (`pnpm bench`). The message is a 134-byte `tools/call` request. Times are in milliseconds, given as median / p95.

| Algorithm | Public key (B) | Signature (B) | Signed JSON message (B) | Keygen ms | Sign ms | Verify ms |
|---|---|---|---|---|---|---|
| Ed25519 (Node Web Crypto) | 32 | 64 | 320 | 0.056 / 0.080 | 0.048 / 0.057 | 0.111 / 0.120 |
| ML-DSA-44 (Node Web Crypto) | 1312 | 2420 | 3463 | 0.096 / 0.104 | 0.330 / 0.988 | 0.094 / 0.099 |
| **ML-DSA-65 (Node Web Crypto)** | 1952 | 3309 | 4648 | 0.159 / 0.171 | 0.549 / 1.680 | 0.135 / 0.504 |
| ML-DSA-87 (Node Web Crypto) | 2592 | 4627 | 6406 | 0.209 / 1.583 | 0.649 / 1.840 | 0.204 / 0.213 |
| ML-DSA-65 (@noble/post-quantum 0.8.0, pure JS) | 1952 | 3309 | — | 0.225 / 0.548 | 0.529 / 1.374 | 0.217 / 0.346 |

What the numbers say:

- **Size is the real cost, not speed.** An ML-DSA-65 signature is 52× larger than Ed25519. The signed message grows from 320 B to 4.6 KB (base64url in JSON adds about 33% on top of the raw 3,309 B). For chatty agent traffic that is bandwidth and log storage, and it matters wherever headers or cookies have size limits.
- **Latency is a non-issue for tool calls.** Signing takes about 0.5 ms and verifying about 0.14 ms, small next to an LLM step measured in seconds.
  - Verification is about as fast as Ed25519.
  - Signing is about 11× slower and has a long p95 tail. ML-DSA signing uses rejection sampling, so its run time varies.
- **Pure JS is competitive.** noble's ML-DSA-65 lands in the same range as OpenSSL here, which makes it a reasonable choice for browsers and edge runtimes without native ML-DSA.

Demo output (`pnpm demo`, abridged):

```
1) Honest call                                   result: paid 1500 cents to bob@acme.test
2) Attacker rewrites amount_cents on the wire    server rejected: bad signature from 6b494e3ba7fbeb61
3) Attacker replays the first signed call        server rejected: replayed message (seq 3) from 6b494e3ba7fbeb61

Audit log (6 entries)
  original: OK
  edited amount: line 4: content does not match its hash (entry edited)
  entry removed: line 3: index 3, expected 2 (entry removed, inserted or reordered)
  entries swapped: line 1: index 1, expected 0 (entry removed, inserted or reordered)
  tail truncated: head: signed head covers 6 entries ..., log has 5 (truncated or rewritten)
  verified with the wrong key: line 2: message signature: bad signature from 44e6a44e6b8b94ce
```

## Where this breaks

- **The signature rides as a top-level `sig` member.** That works with the in-memory transport, which passes objects through. The stdio and Streamable HTTP transports re-validate JSON-RPC with a schema that drops unknown top-level keys, so for those the signature should move into `params._meta` / `result._meta` (MCP's extension point), with errors needing their own convention. The demo uses the in-memory transport for this reason.
- **Rejected messages are dropped, not answered.** The caller sees a timeout, not a JSON-RPC error. Rejections are also not written to the audit log; for forensics you would log them in a separate, unchained stream.
- **Key distribution is out of scope.** `trust.json` is a static file. Real deployments need key provisioning, rotation and revocation, for example short-lived keys certified by a KMS.
- **Replay state is in memory.** After a restart a receiver would accept old `seq` values. Persist the last `seq` per key, or bind messages to a session or nonce.
- **The audit log proves integrity, not completeness.**
  - A compromised logger can refuse to log, and can rewrite the whole log and re-sign the head with its own key.
  - Mitigations: ship head checkpoints to an external witness, such as a transparency log or WORM storage.
  - The head is re-signed on every append, which is fine for a demo and wasteful at volume.
- **Signatures without hybrid.** This uses ML-DSA alone. Many migration guides recommend composite or hybrid (Ed25519 + ML-DSA) signatures during the transition, so that a flaw in either scheme alone is not fatal.
- **Node's ML-DSA Web Crypto support is experimental** (Stability 1.1 in the Node docs). The API may still change.

## Project structure

```
src/
  sign.ts         canonical JSON, identities, sign/verify
  transport.ts    SignedTransport (MCP SDK Transport wrapper)
  audit.ts        hash-chained audit log + verifier
  verify-cli.ts   `pnpm verify-log`
  demo.ts         MCP client/server with a man-in-the-middle
  bench.ts        Ed25519 vs ML-DSA size and latency
test/signed.test.ts
```

## 🇧🇷 Resumo em português

**O que é:** um wrapper para o transporte do MCP (Model Context Protocol). Cada mensagem JSON-RPC trocada entre um agente de IA e um servidor de ferramentas é assinada com **ML-DSA-65** (FIPS 204, assinatura pós-quântica do NIST) e verificada na chegada.

- Mensagens sem assinatura, adulteradas, reenviadas (replay) ou de chaves desconhecidas são descartadas antes de chegar ao cliente ou ao servidor.
- Toda mensagem aceita vai para um log de auditoria encadeado por hash, com um "head" assinado.
- Um CLI verifica o log offline e detecta edição, remoção, reordenação e truncamento de entradas.

**Como rodar:** `pnpm install`, depois:

- `pnpm demo`: chamada honesta, ataque man-in-the-middle e replay;
- `pnpm verify-log out/audit.jsonl --trust out/trust.json`;
- `pnpm bench`: comparação com Ed25519;
- `pnpm test`.

Requer Node 24.7 ou superior. O ML-DSA vem nativo no Web Crypto do Node, sem dependência de criptografia em runtime.

**O que demonstra:** uso prático de criptografia pós-quântica em Node/TypeScript, JSON canônico (RFC 8785), proteção contra replay e logs à prova de adulteração para agentes de IA. Mostra também o trade-off real medido: a assinatura ML-DSA-65 tem 3.309 bytes, contra 64 bytes do Ed25519, mas assinar leva cerca de 0,5 ms e verificar cerca de 0,14 ms. O custo está no tamanho, não na latência.

## License

MIT, see [LICENSE](LICENSE).
