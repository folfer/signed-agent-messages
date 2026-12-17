import { appendFile, writeFile } from 'node:fs/promises';
import { canonicalize, sha256hex, signMessage, verifyMessage, type Identity, type Sig, type TrustStore } from './sign.ts';

// Append-only, hash-chained audit log (JSON Lines) plus a signed head checkpoint.
// Each entry commits to the previous one, so edits, deletions and reordering break
// the chain; the signed head catches truncation and wholesale rewrites.

export type Entry = { i: number; ts: string; dir: 'in' | 'out'; prev: string; msg: Record<string, unknown>; hash: string };
export type Head = { count: number; hash: string; sig: Sig };
export const GENESIS = '0'.repeat(64);

const entryHash = (e: Omit<Entry, 'hash'>) => sha256hex(canonicalize(e));

export class AuditLog {
  private prev = GENESIS;
  private i = 0;
  private queue = Promise.resolve();
  private headSeq = 0;

  constructor(
    readonly path: string,
    private signer: Identity,
  ) {}

  append(dir: Entry['dir'], msg: object): Promise<void> {
    // Serialized: entries must land in the same order their hashes were chained.
    const p = this.queue.then(async () => {
      const body = { i: this.i++, ts: new Date().toISOString(), dir, prev: this.prev, msg: msg as Record<string, unknown> };
      const hash = entryHash(body);
      await appendFile(this.path, JSON.stringify({ ...body, hash }) + '\n');
      this.prev = hash;
      // Trade-off: re-signs the head on every append; checkpoint every N entries if throughput matters.
      const { sig } = await signMessage({ count: this.i, hash }, this.signer, ++this.headSeq);
      await writeFile(`${this.path}.head.json`, JSON.stringify({ count: this.i, hash, sig } satisfies Head, null, 2));
    });
    this.queue = p.catch(() => {});
    return p;
  }
}

/** Checks the whole log. Returns every problem found (empty = intact). */
export async function verifyLog(jsonl: string, head: Head | undefined, trust: TrustStore): Promise<string[]> {
  const errors: string[] = [];
  const lines = jsonl.split('\n').filter(Boolean);
  let prev = GENESIS;
  const lastSeq = new Map<string, number>();

  for (const [n, line] of lines.entries()) {
    const at = `line ${n + 1}`;
    let e: Entry;
    try {
      e = JSON.parse(line);
    } catch {
      errors.push(`${at}: not valid JSON`);
      continue;
    }
    const { hash, ...body } = e;
    if (e.i !== n) errors.push(`${at}: index ${e.i}, expected ${n} (entry removed, inserted or reordered)`);
    if (e.prev !== prev) errors.push(`${at}: prev hash does not match the previous entry (chain broken)`);
    if (entryHash(body) !== hash) errors.push(`${at}: content does not match its hash (entry edited)`);
    try {
      const { sig } = await verifyMessage(e.msg, trust);
      if (sig.seq <= (lastSeq.get(sig.kid) ?? 0)) errors.push(`${at}: sender seq ${sig.seq} not increasing (replayed or reordered message)`);
      lastSeq.set(sig.kid, sig.seq);
    } catch (err) {
      errors.push(`${at}: message signature: ${(err as Error).message}`);
    }
    prev = hash;
  }

  if (!head) errors.push('head: missing (cannot detect truncation)');
  else {
    try {
      const { message } = await verifyMessage(head as unknown as Record<string, unknown>, trust);
      if (message.count !== lines.length || message.hash !== prev)
        errors.push(`head: signed head covers ${message.count} entries ending in ${String(message.hash).slice(0, 12)}…, log has ${lines.length} ending in ${prev.slice(0, 12)}… (truncated or rewritten)`);
    } catch (err) {
      errors.push(`head: ${(err as Error).message}`);
    }
  }
  return errors;
}
