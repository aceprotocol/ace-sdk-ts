import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ACEError, type ACEErrorCode } from './errors.js';
import { canonicalStateBytes, closedKeys, decodeB64, isACEId, isHex64, isObj, nowOf, parseStateBytes, sha256Hex, toBase64, wireInt } from './encoding.js';
import { KEM_CIPHERTEXT_SIZE, KEM_PUBLIC_KEY_SIZE, KEM_SEED_SIZE, MAX_RETAINED_PREKEYS, OFFLINE_WINDOW_SECONDS } from './limits.js';
import { withLock, type ACEStore } from './store.js';

/** `id` = lowercase hex SHA-256 of the 1216-byte public key. */
export interface Prekey { id: string; publicKey: string }
export interface PrekeyInfo extends Prekey { createdAt: number }

/** An opened prekey: decapsulation only; the seed never leaves the vault. */
export interface PrekeySecret {
  readonly id: string;
  decapsulate(kemCiphertext: Uint8Array): Uint8Array;
}

/**
 * Where the only decryption keys live. Seeds are secrets with the same protection level as identity seeds.
 *
 * Besides the published prekeys the vault keeps, per peer, at most an *offered* seed (the key every packet to that peer
 * offers it), an *in-use* seed (the offered key the peer has encrypted to), each deleted OFFLINE_WINDOW_SECONDS after
 * it was last offered, and one *held* public key the peer offered us, bound to the pin it was authenticated under.
 */
export interface PrekeyVault {
  /** The current prekey, or null before the first `rotate`. */
  current(): Promise<PrekeyInfo | null>;
  /** Make a fresh prekey current. The previous one is retained, at most MAX_RETAINED_PREKEYS of them. */
  rotate(now: number): Promise<PrekeyInfo>;
  /**
   * The current or a retained prekey, else the peer prekey offered to `sender` or in use by it. Null when unknown,
   * deleted or past its window, which ends OFFLINE_WINDOW_SECONDS after supersession or the last offer even before
   * `prune` deletes the seed.
   */
  open(prekeyId: string, sender: string): Promise<PrekeySecret | null>;
  /**
   * Delete retained prekeys superseded at or before `now - OFFLINE_WINDOW_SECONDS` (returns how many), and peer seeds
   * and held keys whose window ended.
   */
  prune(now: number): Promise<number>;
  /**
   * The prekey offered to `peer` in a packet built at `now`: the offered key while its window lasts (it restarts at
   * `now`), else a fresh one.
   */
  offer(peer: string, now: number): Promise<Prekey>;
  /**
   * `peer` encrypted to `prekeyId`: when that is the offered key it becomes the in-use key, replacing the previous one,
   * and the next `offer` is fresh. Any other ID changes nothing.
   */
  used(peer: string, prekeyId: string): Promise<void>;
  /**
   * Record the prekey `peer` offered in a packet dated `timestamp`, authenticated under `pin` (the last pinned KEL
   * event digest), unless the held key came from a packet at least as new.
   */
  hold(peer: string, prekey: Prekey, timestamp: number, pin: string): Promise<void>;
  /**
   * The key held for `peer` while `pin` matches and `now < timestamp + OFFLINE_WINDOW_SECONDS`; otherwise it is
   * deleted.
   */
  held(peer: string, pin: string, now: number): Promise<Prekey | null>;
  dropHeld(peer: string): Promise<void>;
}

/** At-rest protection for the vault document (e.g. with a keychain-held key). */
export interface SecretProtector {
  seal(plain: Uint8Array): Promise<Uint8Array>;
  open(sealed: Uint8Array): Promise<Uint8Array>;
}

export function prekeyId(publicKey: Uint8Array): string {
  return sha256Hex(publicKey);
}

export function prekeyPublicKey(seed: Uint8Array): Uint8Array {
  if (!(seed instanceof Uint8Array) || seed.length !== KEM_SEED_SIZE) throw new ACEError('invalid_argument', `X-Wing seed must be ${KEM_SEED_SIZE} bytes`);
  return ml_kem768_x25519.getPublicKey(seed);
}

/** The raw public key of a descriptor prekey; `code` on failure. */
export function decodePrekey(value: unknown, code: 'invalid_authorization' | 'invalid_argument' = 'invalid_authorization'): Uint8Array {
  if (!closedKeys(value, ['id', 'publicKey']) || !isHex64(value.id)) throw new ACEError(code, 'prekey must be {id, publicKey}');
  const pk = decodePrekeyPublicKey(value.publicKey, code);
  if (prekeyId(pk) !== value.id) throw new ACEError(code, 'prekey.id is not SHA-256(publicKey)');
  return pk;
}

export function decodePrekeyPublicKey(b64: unknown, code: ACEErrorCode): Uint8Array {
  const pk = decodeB64(b64, code, 'prekey', KEM_PUBLIC_KEY_SIZE);
  if (pk.length !== KEM_PUBLIC_KEY_SIZE) throw new ACEError(code, `prekey must be ${KEM_PUBLIC_KEY_SIZE} bytes`);
  return pk;
}

interface Entry { id: string; seed: Uint8Array; createdAt: number; supersededAt?: number }
interface PeerSeed { seed: Uint8Array; offeredAt: number }
interface Held { publicKey: Uint8Array; timestamp: number; pin: string }
interface PeerState { offered: PeerSeed | null; inUse: PeerSeed | null; held: Held | null }
interface VaultState { current: Entry | null; retained: Entry[]; peers: Record<string, PeerState> }

const VERSION = 1;
const DERIVED_CACHE = 64;

const retained = (r: Entry, now: number): boolean => r.supersededAt! + OFFLINE_WINDOW_SECONDS > now;
const keepRetained = (list: Entry[], now: number): Entry[] => list.filter((r) => retained(r, now)).slice(-MAX_RETAINED_PREKEYS);
const seedLive = (e: PeerSeed | null, now: number): e is PeerSeed => e !== null && now < e.offeredAt + OFFLINE_WINDOW_SECONDS;
const heldLive = (h: Held | null, now: number): h is Held => h !== null && now < h.timestamp + OFFLINE_WINDOW_SECONDS;
const isEmptyPeer = (p: PeerState): boolean => p.offered === null && p.inUse === null && p.held === null;
/** Null when nothing is left. */
function prunedPeer(p: PeerState, now: number): PeerState | null {
  const q = { offered: seedLive(p.offered, now) ? p.offered : null, inUse: seedLive(p.inUse, now) ? p.inUse : null, held: heldLive(p.held, now) ? p.held : null };
  return isEmptyPeer(q) ? null : q;
}
function withPeer(s: VaultState, peer: string, p: PeerState): VaultState {
  const peers = { ...s.peers };
  if (isEmptyPeer(p)) delete peers[peer];
  else peers[peer] = p;
  return { ...s, peers };
}
const NO_PEER: PeerState = { offered: null, inUse: null, held: null };

const checkPeer = (peer: unknown): void => {
  if (!isACEId(peer)) throw new ACEError('invalid_argument', 'peer must be an ACE ID');
};
const checkInt = (v: unknown, name: string): void => {
  if (wireInt(v) === null) throw new ACEError('invalid_argument', `${name} must be a wire integer`);
};

function secretOf(e: { id: string; seed: Uint8Array }): PrekeySecret {
  const seed = e.seed.slice();
  return {
    id: e.id,
    decapsulate(ct: Uint8Array): Uint8Array {
      if (!(ct instanceof Uint8Array) || ct.length !== KEM_CIPHERTEXT_SIZE) throw new ACEError('decryption_failed', `X-Wing ciphertext must be ${KEM_CIPHERTEXT_SIZE} bytes`);
      try {
        return ml_kem768_x25519.decapsulate(ct, seed);
      } catch {
        throw new ACEError('decryption_failed', 'X-Wing decapsulation failed');
      }
    },
  };
}

/**
 * A `PrekeyVault` persisted in an `ACEStore` under one key (default `prekeys.json`), every change under the lock
 * `prekeys`. The document holds the seeds as they are unless `protect` seals it: never point it at a store other
 * parties can read.
 */
export class StorePrekeyVault implements PrekeyVault {
  readonly #store: ACEStore;
  readonly #key: string;
  readonly #protect?: SecretProtector;
  readonly #clock?: () => number;
  readonly #derived = new Map<string, Prekey>();

  /** `clock`: Unix seconds for `open`'s window checks. */
  constructor(store: ACEStore, opts: { key?: string; protect?: SecretProtector; clock?: () => number } = {}) {
    this.#store = store;
    this.#key = opts.key ?? 'prekeys.json';
    this.#protect = opts.protect;
    this.#clock = opts.clock;
  }

  async #load(): Promise<VaultState> {
    let raw = await this.#store.read(this.#key);
    if (raw === null) return { current: null, retained: [], peers: {} };
    if (this.#protect) raw = await this.#protect.open(raw);
    const d = parseStateBytes(raw, this.#key);
    const bad = () => new ACEError('storage_failed', `${this.#key} is invalid`);
    const seedOf = (text: unknown): Uint8Array => {
      const seed = decodeB64(text, 'storage_failed', 'prekey seed', KEM_SEED_SIZE);
      if (seed.length !== KEM_SEED_SIZE) throw bad();
      return seed;
    };
    const entry = (v: unknown, superseded: boolean): Entry => {
      if (!isObj(v) || !isHex64(v.id) || wireInt(v.createdAt) === null || (superseded && wireInt(v.supersededAt) === null)) throw bad();
      return { id: v.id, seed: seedOf(v.seed), createdAt: v.createdAt as number, ...(superseded ? { supersededAt: v.supersededAt as number } : {}) };
    };
    const peerSeed = (v: unknown): PeerSeed | null => {
      if (v === null) return null;
      if (!closedKeys(v, ['seed', 'offeredAt']) || wireInt(v.offeredAt) === null) throw bad();
      return { seed: seedOf(v.seed), offeredAt: v.offeredAt as number };
    };
    const held = (v: unknown): Held | null => {
      if (v === null) return null;
      if (!closedKeys(v, ['publicKey', 'timestamp', 'pin']) || wireInt(v.timestamp) === null || !isHex64(v.pin)) throw bad();
      return { publicKey: decodePrekeyPublicKey(v.publicKey, 'storage_failed'), timestamp: v.timestamp as number, pin: v.pin };
    };
    if (!closedKeys(d, ['version', 'current', 'retained', 'peers']) || d.version !== VERSION || !Array.isArray(d.retained) || !isObj(d.peers)) throw bad();
    const peers: Record<string, PeerState> = {};
    for (const [aceId, v] of Object.entries(d.peers)) {
      if (!isACEId(aceId) || !closedKeys(v, ['offered', 'inUse', 'held'])) throw bad();
      peers[aceId] = { offered: peerSeed(v.offered), inUse: peerSeed(v.inUse), held: held(v.held) };
    }
    return { current: d.current === null ? null : entry(d.current, false), retained: d.retained.map((r) => entry(r, true)), peers };
  }

  async #save(s: VaultState): Promise<void> {
    const enc = (e: Entry) => ({ id: e.id, seed: toBase64(e.seed), createdAt: e.createdAt, ...(e.supersededAt !== undefined ? { supersededAt: e.supersededAt } : {}) });
    const encSeed = (e: PeerSeed | null) => (e === null ? null : { seed: toBase64(e.seed), offeredAt: e.offeredAt });
    const peers = Object.fromEntries(Object.entries(s.peers).map(([aceId, p]) => [aceId, {
      offered: encSeed(p.offered), inUse: encSeed(p.inUse),
      held: p.held === null ? null : { publicKey: toBase64(p.held.publicKey), timestamp: p.held.timestamp, pin: p.held.pin },
    }]));
    let raw = canonicalStateBytes({ version: VERSION, current: s.current === null ? null : enc(s.current), retained: s.retained.map(enc), peers });
    if (this.#protect) raw = await this.#protect.seal(raw);
    await this.#store.write(this.#key, raw);
  }

  /**
   * Never derived for a whole document: key generation takes about a millisecond, times every peer. One packet asks for
   * the same few several times, so the recent ones are kept.
   */
  #prekeyOf(seed: Uint8Array): Prekey {
    const key = sha256Hex(seed);
    let prekey = this.#derived.get(key);
    if (prekey === undefined) {
      const publicKey = prekeyPublicKey(seed);
      prekey = { id: prekeyId(publicKey), publicKey: toBase64(publicKey) };
      if (this.#derived.size >= DERIVED_CACHE) this.#derived.clear();
      this.#derived.set(key, prekey);
    }
    return { ...prekey };
  }

  /** A stored entry's `id` must be its seed's. */
  #entryPrekey(e: Entry): Prekey {
    const prekey = this.#prekeyOf(e.seed);
    if (prekey.id !== e.id) throw new ACEError('storage_failed', `${this.#key} is invalid`);
    return prekey;
  }

  /** Saves only when `change` returns a new state. */
  async #update<T>(change: (s: VaultState) => { state?: VaultState; result: T }): Promise<T> {
    return withLock(this.#store, 'prekeys', async () => {
      const { state, result } = change(await this.#load());
      if (state !== undefined) await this.#save(state);
      return result;
    });
  }

  async current(): Promise<PrekeyInfo | null> {
    const { current } = await this.#load();
    return current === null ? null : { ...this.#entryPrekey(current), createdAt: current.createdAt };
  }

  async rotate(now: number): Promise<PrekeyInfo> {
    checkInt(now, 'now');
    const seed = crypto.getRandomValues(new Uint8Array(KEM_SEED_SIZE));
    const prekey = this.#prekeyOf(seed);
    const fresh: Entry = { id: prekey.id, seed, createdAt: now };
    return this.#update((s) => {
      const superseded = s.current === null ? s.retained : [...s.retained, { ...s.current, supersededAt: now }];
      return { state: { ...s, current: fresh, retained: keepRetained(superseded, now) }, result: { ...prekey, createdAt: now } };
    });
  }

  async open(id: string, sender: string): Promise<PrekeySecret | null> {
    if (!isHex64(id)) return null;
    const now = nowOf(this.#clock);
    const s = await this.#load();
    // An expired seed must not outlive the next packet, whether or not the host calls `prune`.
    if (s.retained.some((r) => !retained(r, now))) await this.prune(now);
    const e = s.current?.id === id ? s.current : s.retained.find((r) => r.id === id && retained(r, now));
    if (e !== undefined) return secretOf({ ...this.#entryPrekey(e), seed: e.seed });
    const p = Object.hasOwn(s.peers, sender) ? s.peers[sender] : NO_PEER;
    const peer = [p.offered, p.inUse].find((x) => x !== null && this.#prekeyOf(x.seed).id === id);
    if (!peer) return null;
    if (seedLive(peer, now)) return secretOf({ id, seed: peer.seed });
    await this.prune(now);
    return null;
  }

  async prune(now: number): Promise<number> {
    checkInt(now, 'now');
    return this.#update((s) => {
      const keep = keepRetained(s.retained, now);
      const peers: Record<string, PeerState> = {};
      let changed = keep.length !== s.retained.length;
      for (const [aceId, p] of Object.entries(s.peers)) {
        const q = prunedPeer(p, now);
        if (q !== null) peers[aceId] = q;
        if (q === null || q.offered !== p.offered || q.inUse !== p.inUse || q.held !== p.held) changed = true;
      }
      return { ...(changed ? { state: { current: s.current, retained: keep, peers } } : {}), result: s.retained.length - keep.length };
    });
  }

  async offer(peer: string, now: number): Promise<Prekey> {
    checkPeer(peer);
    checkInt(now, 'now');
    return this.#update((s) => {
      const p = s.peers[peer] ?? NO_PEER;
      const seed = seedLive(p.offered, now) ? p.offered.seed : crypto.getRandomValues(new Uint8Array(KEM_SEED_SIZE));
      const changed = p.offered?.offeredAt !== now;
      return { ...(changed ? { state: withPeer(s, peer, { ...p, offered: { seed, offeredAt: now } }) } : {}), result: this.#prekeyOf(seed) };
    });
  }

  async used(peer: string, prekeyId: string): Promise<void> {
    checkPeer(peer);
    // The in-use key keeps its `offeredAt`: a seed's window runs from the last packet that offered it.
    return this.#update((s) => {
      const p = s.peers[peer];
      if (p === undefined || p.offered === null || this.#prekeyOf(p.offered.seed).id !== prekeyId) return { result: undefined };
      return { state: withPeer(s, peer, { ...p, offered: null, inUse: p.offered }), result: undefined };
    });
  }

  async hold(peer: string, prekey: Prekey, timestamp: number, pin: string): Promise<void> {
    checkPeer(peer);
    checkInt(timestamp, 'timestamp');
    if (!isHex64(pin)) throw new ACEError('invalid_argument', 'pin must be 64 lowercase hex');
    const publicKey = decodePrekey(prekey, 'invalid_argument');
    return this.#update((s) => {
      const p = s.peers[peer] ?? NO_PEER;
      if (p.held !== null && timestamp <= p.held.timestamp) return { result: undefined };
      return { state: withPeer(s, peer, { ...p, held: { publicKey, timestamp, pin } }), result: undefined };
    });
  }

  async held(peer: string, pin: string, now: number): Promise<Prekey | null> {
    checkPeer(peer);
    checkInt(now, 'now');
    return this.#update((s) => {
      const p = s.peers[peer];
      if (p === undefined || p.held === null) return { result: null };
      if (p.held.pin === pin && heldLive(p.held, now)) return { result: { id: prekeyId(p.held.publicKey), publicKey: toBase64(p.held.publicKey) } };
      return { state: withPeer(s, peer, { ...p, held: null }), result: null };
    });
  }

  async dropHeld(peer: string): Promise<void> {
    checkPeer(peer);
    return this.#update((s) => {
      const p = s.peers[peer];
      return p === undefined || p.held === null ? { result: undefined } : { state: withPeer(s, peer, { ...p, held: null }), result: undefined };
    });
  }
}
