import { createHash } from 'node:crypto';

// Message signatures with Node's built-in Web Crypto (ML-DSA needs Node >= 24.7 / OpenSSL 3.5).

export type Alg = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' | 'Ed25519';
export type Identity = { alg: Alg; kid: string; privateKey: CryptoKey; publicKey: CryptoKey; spki: string };
export type TrustStore = Record<string, { alg: Alg; spki: string }>; // kid -> public key
export type Sig = { alg: Alg; kid: string; seq: number; ts: string; value: string };
export type Signed<T> = T & { sig: Sig };

const subtle = globalThis.crypto.subtle;
const DOMAIN = 'signed-agent-messages/v1\n'; // domain separation: these bytes can't be replayed as another protocol's
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString('base64url');
export const sha256hex = (s: string) => createHash('sha256').update(s).digest('hex');

/**
 * RFC 8785 (JCS) canonical JSON: sorted keys, no whitespace, ES number/string
 * serialization. Signer and verifier must produce identical bytes.
 */
export function canonicalize(v: unknown): string {
  if (typeof v === 'number' && !Number.isFinite(v)) throw new Error('JCS: non-finite number');
  if (v === null || v === undefined || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(',')}]`;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort(); // UTF-16 code unit order, as JCS requires
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(o[k])}`).join(',')}}`;
}

export async function generateIdentity(alg: Alg = 'ML-DSA-65'): Promise<Identity> {
  const kp = (await subtle.generateKey({ name: alg }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const spki = b64u(await subtle.exportKey('spki', kp.publicKey));
  return { alg, kid: sha256hex(spki).slice(0, 16), privateKey: kp.privateKey, publicKey: kp.publicKey, spki };
}

export const trustOf = (...ids: Identity[]): TrustStore => Object.fromEntries(ids.map((i) => [i.kid, { alg: i.alg, spki: i.spki }]));

const bytesToSign = (msg: object, meta: Omit<Sig, 'value'>) => new TextEncoder().encode(DOMAIN + canonicalize({ ...msg, sig: meta }));

export async function signMessage<T extends object>(msg: T, me: Identity, seq: number): Promise<Signed<T>> {
  const meta = { alg: me.alg, kid: me.kid, seq, ts: new Date().toISOString() };
  const value = b64u(await subtle.sign({ name: me.alg }, me.privateKey, bytesToSign(msg, meta)));
  return { ...msg, sig: { ...meta, value } };
}

const keyCache = new Map<string, Promise<CryptoKey>>();
const importKey = (alg: Alg, spki: string) => {
  const k = `${alg}:${spki}`;
  if (!keyCache.has(k)) keyCache.set(k, subtle.importKey('spki', Buffer.from(spki, 'base64url'), { name: alg }, false, ['verify']));
  return keyCache.get(k)!;
};

export class VerifyError extends Error {}

/** Verifies a signed message against the trust store and returns it without `sig`. Throws VerifyError. */
export async function verifyMessage<T extends object>(msg: T, trust: TrustStore): Promise<{ message: Omit<T, 'sig'>; sig: Sig }> {
  const { sig, ...rest } = msg as T & { sig?: Sig };
  if (!sig?.value) throw new VerifyError('unsigned message');
  const key = trust[sig.kid];
  if (!key) throw new VerifyError(`unknown key ${sig.kid}`);
  if (key.alg !== sig.alg) throw new VerifyError(`algorithm mismatch for ${sig.kid}`); // no algorithm downgrade via the header
  const { value, ...meta } = sig;
  const ok = await subtle.verify({ name: key.alg }, await importKey(key.alg, key.spki), Buffer.from(value, 'base64url'), bytesToSign(rest, meta));
  if (!ok) throw new VerifyError(`bad signature from ${sig.kid}`);
  return { message: rest, sig };
}
