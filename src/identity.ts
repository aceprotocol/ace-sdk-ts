import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ACEError } from './errors.js';
import { bytesEqual, canonicalStateBytes, decodeB64, isObj, nowOf, toBase64, wireInt } from './encoding.js';
import { type KelEvent, type KelState, type OperationalSignature, atLogTail, createDelegation, createInception, createRotation, isUsable, reconcileKel, revealedDigest, verifyKel } from './kel.js';
import { SoftwareKey, generateSoftwareKey, keyDigest, keyDigestHex } from './keys.js';
import { MAX_PUBLISHED_AGENT_BYTES, TIMESTAMP_WINDOW_SECONDS } from './limits.js';
import { signingMessage } from './signing.js';
import { readState, withLock, type ACEStore } from './store.js';

/**
 * What the SDK needs from an identity (software, Secure Enclave, HSM, ...). Identities only sign: decryption keys are
 * prekeys held by a `PrekeyVault`.
 */
export interface ACEIdentity {
  getACEId(): string;
  getSigningPublicKey(): Uint8Array;
  /** The `seq` of the `dlg` event that delegated the signing key. */
  getSigningSeq(): number;
  getKel(): KelEvent[];
  /** Sign the full message `M` with the signing key, ML-DSA context UTF-8(action). */
  sign(message: Uint8Array, action: string): Promise<Uint8Array>;
}

/** Seeds in Base64, unencrypted. `nextRootSeed` is absent when the next root is held elsewhere. */
export interface SoftwareIdentityExport { rootSeed: string; nextRootSeed?: string; signingSeed: string; kel: KelEvent[] }

function nowArg(now: unknown): number {
  if (now === undefined || now === null) return nowOf();
  const n = wireInt(now);
  if (n === null) throw new ACEError('invalid_argument', 'now must be an integer in [0, 2^53-1]');
  return n;
}

function checkNextDigest(nextRootDigest: Uint8Array | null | undefined): Uint8Array | undefined {
  const digest = nextRootDigest ?? undefined;
  if (digest !== undefined && !(digest instanceof Uint8Array && digest.length === 32)) throw new ACEError('invalid_argument', 'nextRootDigest must be 32 bytes');
  return digest;
}

/** Every key a verified log reveals: each is possibly exposed. */
const revealedDigests = (events: readonly KelEvent[]): Set<string> => new Set(events.map(revealedDigest));

/**
 * The next root to commit (generated, or none held when `nextRootDigest` is given) and its digest. `current` is the
 * root after the event and `events` the verified log before it. A key the log has revealed is possibly exposed:
 * committed as the next root it could rotate the identity away, and no verifier detects that.
 */
function newNextRoot(nextRootDigest: Uint8Array | undefined, current: SoftwareKey, events: readonly KelEvent[]): { key: SoftwareKey | null; digest: Uint8Array } {
  const key = nextRootDigest === undefined ? generateSoftwareKey() : null;
  const digest = key === null ? Uint8Array.from(nextRootDigest!) : keyDigest(key.scheme, key.publicKey());
  if (revealedDigests(events).add(keyDigestHex(current.scheme, current.publicKey())).has(bytesToHex(digest))) {
    throw new ACEError('invalid_argument', 'the next root must differ from every key the log has revealed');
  }
  return { key, digest };
}

/**
 * The fallback root `state` commits: a `rot` revealing the next root drops it unless it commits it again. Not one its
 * owner makes the `next` root, nor one already revealed.
 */
function keptFallback(state: KelState, events: readonly KelEvent[], next: Uint8Array): Uint8Array | null {
  const kept = state.fallback;
  return kept === null || kept === bytesToHex(next) || revealedDigests(events).has(kept) ? null : hexToBytes(kept);
}

function checkCommitted(key: SoftwareKey, state: KelState): void {
  if (keyDigestHex(key.scheme, key.publicKey()) !== state.next) throw new ACEError('invalid_argument', 'nextRoot does not match the committed next root');
}

/**
 * The identity's verified log state, or `identity_unavailable` when it must not sign now: the log is verified at
 * `max(now, ts of its last event)`, and the identity's signing key and `seq` must be the live ones the log delegates.
 * An exception of the key provider is `identity_unavailable` too.
 */
export function checkUsable(identity: ACEIdentity, now: number): KelState {
  if (wireInt(now) === null) throw new ACEError('invalid_argument', 'now must be an integer in [0, 2^53-1]');
  let state: KelState, t = now, pk: Uint8Array, seq: number;
  try {
    const kel: unknown = identity.getKel();
    t = atLogTail(kel, now);
    state = verifyKel(kel, t);
    pk = identity.getSigningPublicKey(); seq = identity.getSigningSeq();
  } catch (e) {
    const detail = e instanceof ACEError ? `identity kel does not verify: ${e.message}` : `identity unavailable: ${e instanceof Error ? e.name : typeof e}`;
    throw new ACEError('identity_unavailable', detail, { cause: e });
  }
  if (!isUsable(state, t)) throw new ACEError('identity_unavailable', 'signing delegation missing or expired');
  const s = state.signing;
  if (s === null || !(pk instanceof Uint8Array) || !bytesEqual(s.publicKey, pk) || s.seq !== seq) {
    throw new ACEError('identity_unavailable', 'identity signing key or seq does not match its kel');
  }
  return state;
}

/** Signs `M(aceId, signedAt, seq, payload)`, after `checkUsable` at `signedAt`. */
export async function signOperational(identity: ACEIdentity, signedAt: number, payload: Uint8Array, action: string): Promise<OperationalSignature> {
  const seq = checkUsable(identity, signedAt).signing!.seq;
  const value = toBase64(await identity.sign(signingMessage(identity.getACEId(), signedAt, seq, payload), action));
  return { scheme: 'ml-dsa-65', seq, value };
}

/** Signed over `canonicalStateBytes(claims)` at `issuedAt`. */
export async function signClaims<T extends { issuedAt: number }>(identity: ACEIdentity, action: string, claims: T): Promise<T & { signature: OperationalSignature }> {
  return { ...claims, signature: await signOperational(identity, claims.issuedAt, canonicalStateBytes(claims), action) };
}

/** What a signature and a digest cover. */
export function claimsOf<T extends { signature?: unknown }>(doc: T): Omit<T, 'signature'> {
  const { signature: _s, ...claims } = doc;
  return claims;
}

/**
 * `invalid_authorization` unless `issuedAt <= now + 300`, `issuedAt < expiresAt <= issuedAt + max` and, unless
 * `o.requireLive` is false, `now < expiresAt`.
 */
export function checkLifetime(d: Record<string, unknown>, now: number, max: number, what: string, o: { requireLive?: boolean } = {}): void {
  const i = wireInt(d.issuedAt), e = wireInt(d.expiresAt);
  if (i === null || e === null || i > now + TIMESTAMP_WINDOW_SECONDS || i >= e || (o.requireLive !== false && e <= now) || e - i > max) {
    throw new ACEError('invalid_authorization', `invalid ${what} lifetime`);
  }
}

/**
 * `issuedAt` (`o.now` or the clock, moved up to the ts of the last event of `kel`) and `expiresAt = issuedAt + ttl`
 * (`o.ttl` or `fallback`), ttl in 1..max.
 */
export function docWindow(kel: unknown, o: { now?: number; ttl?: number }, max: number, fallback = max): { issuedAt: number; expiresAt: number } {
  const issuedAt = atLogTail(kel, o.now ?? nowOf());
  const ttl = o.ttl ?? fallback;
  if (wireInt(ttl) === null || ttl < 1 || ttl > max) throw new ACEError('invalid_argument', `ttl must be 1..${max}`);
  return { issuedAt, expiresAt: issuedAt + ttl };
}

const IDENTITY_KEY = 'identity.json';
/** Whether a peer that pinned the log `old` would end on `state`. */
function supersedes(state: KelState, old: KelState): boolean {
  try { return reconcileKel(old, state).state.lastHash === state.lastHash; } catch { return false; }
}
/** What a key log leaves of a PublishedAgent for its descriptor. */
const DESCRIPTOR_ROOM = 65_536;
const clone = (k: readonly KelEvent[]): KelEvent[] => JSON.parse(JSON.stringify(k)) as KelEvent[];

export class SoftwareIdentity implements ACEIdentity {
  #root: SoftwareKey; #nextRoot: SoftwareKey | null; #signing: SoftwareKey;
  #kel: KelEvent[]; #state: KelState;

  private constructor(root: SoftwareKey, nextRoot: SoftwareKey | null, signing: SoftwareKey, kel: KelEvent[], now: number) {
    const state = verifyKel(kel, now);
    if (state.signing === null) throw new ACEError('invalid_kel', 'kel has no signing delegation');
    if (!bytesEqual(state.rootPublicKey, root.publicKey())) throw new ACEError('invalid_argument', 'root seed does not match the kel');
    if (nextRoot !== null && keyDigestHex(nextRoot.scheme, nextRoot.publicKey()) !== state.next) throw new ACEError('invalid_argument', 'next root seed does not match the commitment');
    if (!bytesEqual(state.signing.publicKey, signing.publicKey())) throw new ACEError('invalid_argument', 'signing seed does not match the kel');
    this.#root = root; this.#nextRoot = nextRoot; this.#signing = signing;
    this.#kel = clone(kel); this.#state = state;
  }

  static async generate(opts: { nextRootDigest?: Uint8Array | null; now?: number | null } = {}): Promise<SoftwareIdentity> {
    if (!isObj(opts)) throw new ACEError('invalid_argument', 'options must be an object');
    const next = checkNextDigest(opts.nextRootDigest);
    const ts = nowArg(opts.now);
    const root = generateSoftwareKey(), signing = generateSoftwareKey();
    const { key: nextRoot, digest } = newNextRoot(next, root, []);
    const icp = await createInception(root, digest, ts);
    const d1 = await createDelegation(verifyKel([icp], ts), root, signing.publicKey(), ts);
    return new SoftwareIdentity(root, nextRoot, signing, [icp, d1], ts);
  }

  static fromExport(data: unknown, now?: number | null): SoftwareIdentity {
    if (!isObj(data)) throw new ACEError('invalid_argument', 'export must be an object');
    if (!Array.isArray(data.kel) || data.kel.length === 0) throw new ACEError('invalid_kel', 'export.kel must be a non-empty array');
    const ts = atLogTail(data.kel, nowArg(now)); // our own log: a clock behind it (a device just booted) is no reason to refuse it
    const seed = (k: string) => new SoftwareKey(decodeB64(data[k], 'invalid_argument', k));
    const root = seed('rootSeed'), nextRoot = Object.hasOwn(data, 'nextRootSeed') ? seed('nextRootSeed') : null, signing = seed('signingSeed');
    return new SoftwareIdentity(root, nextRoot, signing, data.kel as KelEvent[], ts);
  }

  /**
   * Recover an identity whose keys are lost or stolen from its log and the committed next root held outside the lost
   * device. Forks the log at the start of the current root epoch (later events are dropped) and appends a `rot` signed
   * by `nextRoot` alone, keeping the fallback root, and a `dlg` with a fresh signing key, dated `max(now, ts of the
   * epoch start)`.
   */
  static async recover(kel: unknown, nextRoot: SoftwareKey, opts: { now?: number | null; nextRootDigest?: Uint8Array | null } = {}): Promise<SoftwareIdentity> {
    if (!isObj(opts)) throw new ACEError('invalid_argument', 'options must be an object');
    if (!(nextRoot instanceof SoftwareKey)) throw new ACEError('invalid_argument', 'nextRoot must be a SoftwareKey');
    const next = checkNextDigest(opts.nextRootDigest);
    const nowTs = nowArg(opts.now);
    const full = verifyKel(kel, nowTs);
    let start = full.events.length - 1;
    while (full.events[start].t !== 'icp' && full.events[start].t !== 'rot') start--;
    const events = clone(full.events.slice(0, start + 1));
    const ts = atLogTail(events, nowTs);
    const state = verifyKel(events, ts);
    checkCommitted(nextRoot, state);
    const { key: newNext, digest } = newNextRoot(next, nextRoot, full.events);
    const signing = generateSoftwareKey();
    events.push(await createRotation(state, nextRoot, digest, ts, keptFallback(state, full.events, digest)));
    events.push(await createDelegation(verifyKel(events, ts), nextRoot, signing.publicKey(), ts));
    return new SoftwareIdentity(nextRoot, newNext, signing, events, ts);
  }

  /**
   * The identity kept in `store` as `identity.json`, generated and saved on first use. Its seeds are stored unencrypted, so
   * the store must be this user's alone; `exportPrivateKey` and `fromExport` serve any stronger keystore.
   */
  static open(store: ACEStore): Promise<SoftwareIdentity> {
    return withLock(store, 'identity', async () => {
      const kept = await readState(store, IDENTITY_KEY, (v) => SoftwareIdentity.fromExport(v));
      const identity = kept ?? await SoftwareIdentity.generate();
      if (kept === null) await store.write(IDENTITY_KEY, canonicalStateBytes(identity.exportPrivateKey()));
      return identity;
    });
  }

  /**
   * Keep this identity in `store` for `open`. After `rotate` or `delegate`, save it before the new log is published. Its log
   * must continue or recover the one the store keeps (`invalid_argument`): another identity's, or a copy opened before a key
   * change elsewhere, would overwrite keys that a published log commits to.
   */
  save(store: ACEStore): Promise<void> {
    return withLock(store, 'identity', async () => {
      const kept = await readState(store, IDENTITY_KEY, (v) => SoftwareIdentity.fromExport(v));
      if (kept !== null && !supersedes(this.#state, kept.#state)) {
        throw new ACEError('invalid_argument', `the store keeps ${kept.getACEId()} with key changes this copy does not have; open it again`);
      }
      await store.write(IDENTITY_KEY, canonicalStateBytes(this.exportPrivateKey()));
    });
  }

  exportPrivateKey(): SoftwareIdentityExport {
    const out: SoftwareIdentityExport = { rootSeed: toBase64(this.#root.seed), signingSeed: toBase64(this.#signing.seed), kel: clone(this.#kel) };
    if (this.#nextRoot !== null) out.nextRootSeed = toBase64(this.#nextRoot.seed);
    return out;
  }

  getACEId(): string { return this.#state.aceId; }
  getSigningPublicKey(): Uint8Array { return this.#signing.publicKey(); }
  getSigningSeq(): number { return this.#state.signing!.seq; }
  getKel(): KelEvent[] { return clone(this.#kel); }
  sign(message: Uint8Array, action: string): Promise<Uint8Array> { return this.#signing.sign(message, action); }

  #commit(evs: KelEvent[], now: number): void {
    const kel = [...this.#kel, ...evs];
    if (canonicalStateBytes(kel).length > MAX_PUBLISHED_AGENT_BYTES - DESCRIPTOR_ROOM) {
      throw new ACEError('limit_exceeded', 'the key log is full: with this change the identity could never be published again');
    }
    const state = verifyKel(kel, now);
    this.#kel.push(...evs);
    this.#state = state;
  }

  /**
   * Reveal the committed next root (held, or `nextRoot` when it is held outside this identity) and commit a new one
   * (generated, or `nextRootDigest`); re-delegates the signing key. The log's fallback root stays committed unless
   * `dropFallback`. Dated `max(now, ts of the log tail)`: a clock behind the log never produces an event older than its
   * predecessor.
   */
  async rotate(opts: { now?: number | null; nextRootDigest?: Uint8Array | null; nextRoot?: SoftwareKey | null; dropFallback?: boolean } = {}): Promise<void> {
    if (!isObj(opts)) throw new ACEError('invalid_argument', 'options must be an object');
    let revealed: SoftwareKey;
    if (opts.nextRoot !== undefined && opts.nextRoot !== null) {
      if (this.#nextRoot !== null) throw new ACEError('invalid_argument', 'the next root key is held by this identity');
      if (!(opts.nextRoot instanceof SoftwareKey)) throw new ACEError('invalid_argument', 'nextRoot must be a SoftwareKey');
      checkCommitted(opts.nextRoot, this.#state);
      revealed = opts.nextRoot;
    } else if (this.#nextRoot === null) {
      throw new ACEError('invalid_argument', 'the next root key is not held by this identity');
    } else {
      revealed = this.#nextRoot;
    }
    const next = checkNextDigest(opts.nextRootDigest);
    const ts = atLogTail(this.#kel, nowArg(opts.now));
    const { key: newNext, digest } = newNextRoot(next, revealed, this.#state.events);
    const rot = await createRotation(this.#state, revealed, digest, ts, opts.dropFallback === true ? null : keptFallback(this.#state, this.#state.events, digest));
    const d1 = await createDelegation(verifyKel([...this.#kel, rot], ts), revealed, this.#signing.publicKey(), ts);
    this.#commit([rot, d1], ts);
    this.#root = revealed; this.#nextRoot = newNext;
  }

  /** Delegate a fresh signing key (optionally with `notAfter`), dated `max(now, ts of the log tail)` like `rotate`. */
  async delegate(opts: { now?: number | null; notAfter?: number } = {}): Promise<void> {
    if (!isObj(opts)) throw new ACEError('invalid_argument', 'options must be an object');
    const ts = atLogTail(this.#kel, nowArg(opts.now));
    const key = generateSoftwareKey();
    this.#commit([await createDelegation(this.#state, this.#root, key.publicKey(), ts, opts.notAfter)], ts);
    this.#signing = key;
  }
}
