import type { Transport, TransportSendOptions } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { JSONRPCMessage, MessageExtraInfo } from '@modelcontextprotocol/sdk/types.js';
import type { AuditLog } from './audit.ts';
import { signMessage, verifyMessage, VerifyError, type Identity, type TrustStore } from './sign.ts';

/**
 * Wraps any MCP transport: signs every outgoing JSON-RPC message and verifies every
 * incoming one (trusted key, valid signature, strictly increasing per-sender seq).
 * Rejected messages never reach the MCP client/server; they surface via `onerror`.
 *
 * The signature travels as an extra top-level `sig` member. That works for transports
 * that pass objects through (in-memory); stdio/HTTP re-validate the JSON-RPC shape and
 * would drop it, so there it belongs in `params._meta` / `result._meta` instead.
 */
export class SignedTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: <T extends JSONRPCMessage>(message: T, extra?: MessageExtraInfo) => void;
  private seq = 0;
  private lastSeen = new Map<string, number>();
  // Sign/verify are async; both directions are serialized so seq order survives.
  private inbox = Promise.resolve();
  private outbox = Promise.resolve();

  constructor(
    private inner: Transport,
    private me: Identity,
    private trust: TrustStore,
    private audit?: AuditLog,
  ) {}

  async start() {
    this.inner.onclose = () => this.onclose?.();
    this.inner.onerror = (e) => this.onerror?.(e);
    this.inner.onmessage = (raw, extra) => {
      this.inbox = this.inbox.then(() => this.receive(raw, extra));
    };
    await this.inner.start();
  }

  private async receive(raw: JSONRPCMessage, extra?: MessageExtraInfo) {
    try {
      const { message, sig } = await verifyMessage(raw, this.trust);
      if (sig.seq <= (this.lastSeen.get(sig.kid) ?? 0)) throw new VerifyError(`replayed message (seq ${sig.seq}) from ${sig.kid}`);
      this.lastSeen.set(sig.kid, sig.seq);
      await this.audit?.append('in', raw);
      this.onmessage?.(message as JSONRPCMessage, extra);
    } catch (e) {
      this.onerror?.(e as Error);
    }
  }

  send(message: JSONRPCMessage, options?: TransportSendOptions) {
    const p = this.outbox.then(async () => {
      const signed = await signMessage(message, this.me, ++this.seq);
      await this.audit?.append('out', signed);
      await this.inner.send(signed as JSONRPCMessage, options);
    });
    this.outbox = p.catch(() => {});
    return p;
  }

  close() {
    return this.inner.close();
  }
}
