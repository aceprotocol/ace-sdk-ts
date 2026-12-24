import { AdmissionBook } from './admission.js';
import { checkContactBody, checkReceiptBody, type ContactBody, type ReceiptBody } from './core-messages.js';
import { checkStrangerSource, verifyPermit, verifyPublishedAgent, type DeliveryPermit, type VerifiedAgent } from './descriptor.js';
import type { Contact } from './card-record.js';
import { ACEError, asACEError } from './errors.js';
import { canonicalStateBytes, conversationKey, fromBase64, isACEId, isMessageId, isObj, nowOf, pairKey, parseJSONBytes, parseStateBytes, sha256Hex, wireInt } from './encoding.js';
import { checkUsable, type ACEIdentity } from './identity.js';
import type { KelState, Signer } from './kel.js';
import { DEFAULT_REPLAY_CAPACITY, MAX_FETCH_ATTEMPTS, OFFLINE_WINDOW_SECONDS, PIN_REFRESH_INTERVAL_SECONDS } from './limits.js';
import { CONTACT_TYPE, RECEIPT_TYPE, type ProfileSet } from './manifest.js';
import {
  checkPacketTime, decodePacket, decodePrivateContent, decryptPacket, parsePacket, verifyPacketSignature, type Packet,
} from './packet.js';
import { PeerStore } from './peer-store.js';
import { prekeyId, type PrekeyVault } from './prekey.js';
import type { RelayClient } from './relay.js';
import { ReplayDetector, SEEN_FLOOR_SECONDS, type ReplayState } from './replay.js';
import { checkRules, commitRules, ruleEvent, rulesFor, type ProfileRules, type RuleEvent } from './rules.js';
import { readState, SerialQueue, type ACEStore } from './store.js';
import type { Admission, ParsedMessage, PrivateContent } from './types.js';

export interface ContactEvent {
  from: string;
  messageId: string;
  timestamp: number;
  body: ContactBody;
  /** The verified source descriptor. */
  source: VerifiedAgent;
  /** The verified reply permit; absent for `rejected`. */
  permit?: DeliveryPermit;
  /** The sender was not in the admission table. */
  stranger: boolean;
}

export type ReceiveOutcome =
  | { kind: 'delivered'; message: ParsedMessage }
  | { kind: 'duplicate'; from: string; messageId: string }
  | { kind: 'rejected'; from: string; messageId: string; error: ACEError }
  | { kind: 'receipt'; from: string; body: ReceiptBody }
  | { kind: 'contact'; event: ContactEvent }
  | { kind: 'dropped'; error: ACEError }
  | { kind: 'deferred'; error: ACEError };

export interface InboxOptions {
  identity: ACEIdentity;
  store: ACEStore;
  vault: PrekeyVault;
  profiles: ProfileSet;
  peers?: PeerStore;
  admission?: AdmissionBook;
  rules?: ProfileRules[];
  /**
   * This identity's published card record `contact` (default `closed`): strangers' contact requests are processed only
   * when `open`.
   */
  contact?: () => Contact | Promise<Contact>;
  /** Persist the message durably and idempotently keyed by (from, messageId). Throwing defers the packet. */
  onMessage: (m: ParsedMessage) => void | Promise<void>;
  /** Effect-free capacity check; throw `receiver_capacity` to leave the packet on the relay. */
  checkCapacity?: (m: ParsedMessage) => void | Promise<void>;
  onReceipt?: (from: string, body: ReceiptBody) => void | Promise<void>;
  onContact?: (event: ContactEvent) => void | Promise<void>;
  /**
   * Encrypt and send a receipt to `to`, in one attempt: a transient failure defers the packet. Adding a permit renewal
   * is this function's.
   */
  sendReceipt?: (to: string, body: ReceiptBody) => Promise<void>;
  /**
   * True while a rule-governed message of ours to `peer` on `threadId` awaits its receipt (`Outbox.busy`): the peer's
   * own on that thread are then rejected with `thread_busy`.
   */
  threadBusy?: (peer: string, threadId: string) => Promise<boolean>;
  /** Fetch an admitted peer's current descriptor and adopt its KEL into `peers`. */
  refreshPeer?: (aceId: string) => Promise<void>;
  /**
   * Internal (NetworkClient): pin a recovery candidate's verified `source` and cache its descriptor, so a reply can
   * reach a sender homed at another relay. Default: adopt its KEL only.
   */
  importSource?: (source: VerifiedAgent) => Promise<void>;
  capacity?: number;
  clock?: () => number;
  /** Development only: accept loopback `http://` relays in contact sources. */
  allowLoopbackRelays?: boolean;
}

/**
 * A delivery record. `pending` carries the message, the only copy crash recovery can hand over. `done` keeps just the
 * seen entry until the next snapshot, never the delivered plaintext.
 */
type Journal = { from: string; messageId: string; timestamp: number } & ({ status: 'pending'; message: ParsedMessage } | { status: 'done' });

/**
 * Held by an open Inbox for its lifetime: one receiver per store. A host that must exclude a receiver, e.g. while
 * replacing the identity, takes it with `timeoutMs: 0`.
 */
export const RECEIVE_LOCK = 'receive';
const REPLAY_KEY = 'inbox/replay.json';
const SNAPSHOT_EVERY = 256;
const journalKey = (from: string, id: string) => `inbox/journal/${pairKey(from, id)}.json`;
const attemptsKey = (fp: string) => `inbox/attempts/${fp}.json`;
const QUARANTINE_PREFIX = 'inbox/quarantine/';
/** Past the cap the oldest are pruned down to QUARANTINE_KEEP. */
const QUARANTINE_CAP = 1000;
const QUARANTINE_KEEP = 900;

/** The scalar header fields of a possibly malformed packet, cut short; never the ciphertext. */
function quarantineSummary(value: unknown): Record<string, string | number> | null {
  if (!isObj(value)) return null;
  const fields: Record<string, unknown> = { ...value, prekey: isObj(value.encryption) ? value.encryption.prekey : undefined };
  const out: Record<string, string | number> = {};
  for (const k of ['ace', 'from', 'to', 'messageId', 'timestamp', 'prekey']) {
    const v = fields[k];
    if (typeof v === 'string') out[k] = v.slice(0, 256);
    else if (wireInt(v) !== null) out[k] = v as number;
  }
  return out;
}

const drop = (error: ACEError): ReceiveOutcome => ({ kind: 'dropped', error });
const defer = (error: ACEError): ReceiveOutcome => ({ kind: 'deferred', error });
const settle = (error: ACEError): ReceiveOutcome => error.isTransient ? defer(error) : drop(error);
/**
 * Receipts and contacts are never answered, also when their content is invalid. Bytes the strict parser refuses are not
 * core content.
 */
function isCoreContent(plaintext: Uint8Array): boolean {
  let c: unknown;
  try { c = parseJSONBytes(plaintext, 'invalid_body', 'plaintext'); } catch { return false; }
  return isObj(c) && (c.type === RECEIPT_TYPE || c.type === CONTACT_TYPE);
}
/**
 * What `#open` made of a packet: its content without the `prekey` it `offered`, or why there is none; `answer`: an
 * authenticated sender is told so.
 */
type Opened =
  | { decrypted: true; content: PrivateContent; offered: string; error?: undefined }
  | { decrypted: boolean; content?: undefined; error: ACEError; answer: boolean };
/** Strips the carried `prekey`, which is neither part of the body nor handed over. */
function takeOffer(content: PrivateContent): string {
  const offered = content.prekey!; // present: decodePrivateContent checked it
  delete content.prekey;
  return offered;
}
/**
 * Deferrals of a processed packet whose `delivered` receipt failed to send, with the outcome it had: past the fetch
 * budget it is acknowledged as that, not quarantined.
 */
const RECEIPT_ONLY = new WeakMap<ReceiveOutcome, ReceiveOutcome>();

/** A malformed entry is `storage_failed`, never read as done. */
function checkJournal(v: unknown, key: string): Journal {
  const m = isObj(v) ? v.message : undefined;
  const ok = isObj(v) && isACEId(v.from) && isMessageId(v.messageId) && journalKey(v.from, v.messageId) === key && wireInt(v.timestamp) !== null
    && (v.status === 'done' ? m === undefined : v.status === 'pending' && isObj(m) && m.from === v.from && m.messageId === v.messageId
      && m.timestamp === v.timestamp && typeof m.type === 'string' && isObj(m.body));
  if (!ok) throw new ACEError('storage_failed', `${key} is not a valid journal entry`);
  return v as unknown as Journal;
}

/**
 * The receive pipeline (lock `receive`, held until `close`).
 *
 * Dispositions: signature, decryption and admission failures are dropped silently, so an unauthenticated sender learns
 * nothing. An authenticated one is answered `rejected:<code>` for an unknown prekey, a schema or a rule failure, and
 * `delivered` for a duplicate. A message beyond the replay horizon is dropped without a receipt. Storage failures and
 * capacity back-pressure are `deferred`: not acknowledged, so the relay serves the packet again. After
 * MAX_FETCH_ATTEMPTS deferrals, back-pressure not counted, a packet is quarantined and acknowledged.
 */
export class Inbox {
  readonly #o: InboxOptions;
  readonly #me: string;
  readonly #peers: PeerStore;
  readonly #admission: AdmissionBook;
  readonly #rules: ProfileRules[];
  readonly #queue = new SerialQueue();
  readonly #release: () => Promise<void>;
  readonly #lastRefresh = new Map<string, number>();
  #replay: ReplayDetector;
  #dirty = 0;
  #closed = false;

  private constructor(o: InboxOptions, release: () => Promise<void>, replay: ReplayDetector) {
    this.#o = o;
    this.#me = o.identity.getACEId();
    this.#peers = o.peers ?? new PeerStore({ store: o.store, clock: o.clock });
    this.#admission = o.admission ?? new AdmissionBook(o.store, { clock: o.clock });
    this.#rules = o.rules ?? [];
    this.#release = release;
    this.#replay = replay;
  }

  static async open(o: InboxOptions): Promise<Inbox> {
    if (typeof o?.onMessage !== 'function' || !o.store || !o.vault || !o.profiles) throw new ACEError('invalid_argument', 'identity, store, vault, profiles and onMessage are required');
    const release = await o.store.lock(RECEIVE_LOCK, { timeoutMs: 0 });
    try {
      const capacity = o.capacity ?? DEFAULT_REPLAY_CAPACITY;
      const raw = await o.store.read(REPLAY_KEY);
      // Beside existing delivery history a missing seen store is a failure, not a new store: starting over would accept
      // replays.
      if (raw === null && (await o.store.list('inbox/journal/')).length > 0) throw new ACEError('storage_failed', `${REPLAY_KEY} is missing beside the inbox journal`);
      const replay = raw === null
        ? new ReplayDetector({ capacity, clock: o.clock })
        : ReplayDetector.fromState(parseStateBytes(raw, REPLAY_KEY) as ReplayState, { capacity, clock: o.clock });
      const inbox = new Inbox(o, release, replay);
      await inbox.#recover();
      return inbox;
    } catch (e) {
      await release().catch(() => {});
      throw e instanceof ACEError ? e : new ACEError('storage_failed', 'inbox state is invalid', { cause: e });
    }
  }

  #now(): number { return nowOf(this.#o.clock); }
  #floor(): number { return Math.max(0, this.#now() - SEEN_FLOOR_SECONDS); }

  /**
   * Restore the seen entries of finished journal entries and finish interrupted ones. A failing entry stays pending and
   * never blocks opening the Inbox: its packet was not acknowledged, so the redelivered duplicate retries it.
   */
  async #recover(): Promise<void> {
    for await (const [key, j] of this.#journals()) {
      if (j.status === 'done') this.#see(j);
      else await this.#finish(key, j).catch(() => undefined);
    }
    await this.#snapshot();
  }

  #see(j: Journal): void {
    if (this.#replay.accepts(j.messageId, j.from, j.timestamp)) this.#replay.commit(j.messageId, j.from, j.timestamp, this.#floor());
  }

  /**
   * Complete a `pending` journal entry: the rules commit, seen store, hand-over, then `done`. Live delivery, recovery
   * and a deduplicated redelivery all take this one path. A permanent failure of the rules commit aborts it: the entry
   * is deleted, nothing is handed over or seen, and the error is returned for a `rejected:<code>` answer. As `commit`
   * is idempotent, one that already applied never fails on a re-run. Any other failure is thrown and leaves the entry
   * pending.
   */
  async #finish(key: string, j: Journal & { status: 'pending' }): Promise<ACEError | undefined> {
    const m = j.message;
    try {
      await commitRules(this.#rules, ruleEvent('receive', m), m.body);
    } catch (e) {
      const err = asACEError(e);
      if (err.isTransient) throw err;
      await this.#o.store.delete(key);
      return err;
    }
    this.#see(j);
    await this.#o.onMessage(m);
    await this.#o.store.write(key, canonicalStateBytes({ from: j.from, messageId: j.messageId, timestamp: j.timestamp, status: 'done' }));
    return undefined;
  }

  /**
   * Write the seen store, then drop the journal entries it now holds and the counters of packets the relay no longer
   * holds.
   */
  async #snapshot(): Promise<void> {
    await this.#o.store.write(REPLAY_KEY, canonicalStateBytes(this.#replay.exportState()));
    this.#dirty = 0;
    for await (const [key, j] of this.#journals()) if (j.status === 'done') await this.#o.store.delete(key);
    const now = this.#now();
    for (const key of await this.#o.store.list('inbox/attempts/')) {
      const raw = await this.#o.store.read(key);
      const at = raw === null ? null : wireInt((parseStateBytes(raw, key) as { at?: unknown }).at);
      if (at === null || now - at >= OFFLINE_WINDOW_SECONDS) await this.#o.store.delete(key);
    }
  }

  async *#journals(): AsyncGenerator<[string, Journal]> {
    for (const key of await this.#o.store.list('inbox/journal/')) {
      const raw = await this.#o.store.read(key);
      if (raw !== null) yield [key, checkJournal(parseStateBytes(raw, key), key)];
    }
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.#queue.run(async () => undefined);
    try {
      if (this.#dirty > 0) await this.#snapshot().catch(() => {});
    } finally {
      await this.#release();
    }
  }

  /** Process one packet (a decoded JSON value or its UTF-8 bytes). Calls are serialized. */
  receive(packet: unknown): Promise<ReceiveOutcome> {
    if (this.#closed) throw new ACEError('invalid_argument', 'inbox is closed');
    return this.#queue.run(() => this.#receive(packet).catch((e) => defer(asACEError(e, 'storage_failed'))));
  }

  async #receive(value: unknown): Promise<ReceiveOutcome> {
    let packet: Packet;
    try {
      packet = value instanceof Uint8Array ? parsePacket(value) : decodePacket(value);
    } catch (e) {
      return drop(asACEError(e, 'invalid_packet'));
    }
    if (packet.to !== this.#me) return drop(new ACEError('wrong_recipient', 'packet is not addressed to this identity'));
    // Admission comes before any lookup.
    const record = await this.#admission.get(packet.from);
    if (record?.status === 'blocked') return drop(new ACEError('not_permitted', 'sender is blocked'));
    const opened = await this.#open(packet);
    if (opened.content?.type === CONTACT_TYPE) return this.#contact(packet, opened.content, record === null);
    let state = record === null ? null : await this.#peers.get(packet.from);
    if (state === null) {
      if (opened.error) return settle(opened.error);
      if (opened.content.admission !== undefined) return this.#restore(packet, opened.content, opened.content.admission, opened.offered);
      return drop(new ACEError('not_permitted', record === null ? 'sender is not admitted' : 'an unpinned sender may only send contact packets'));
    }
    if (state.signing === null || packet.signature.seq > state.signing.seq) {
      try {
        state = await this.#refresh(packet.from) ?? state;
      } catch (e) {
        const err = asACEError(e, 'relay_unavailable');
        if (err.isTransient) return defer(err);
        // A permanent failure leaves the pin behind the packet's delegation: the signature check refuses it.
      }
    }
    // The sender is authenticated before it learns anything about its packet.
    try {
      await this.#authenticate(packet, state, this.#now(), opened.decrypted);
    } catch (e) {
      return settle(asACEError(e, 'storage_failed'));
    }
    if (opened.error) {
      if (opened.error.code === 'unknown_prekey') return this.#reject(packet, opened.error, packet.encryption.prekey);
      return opened.answer ? this.#reject(packet, opened.error) : settle(opened.error);
    }
    const { content, offered } = opened;
    // Held whatever becomes of the message, duplicates and rejections included.
    try {
      await this.#holdOffer(packet, offered, state);
    } catch (e) {
      return settle(asACEError(e, 'storage_failed'));
    }
    try {
      this.#o.profiles.validate(content.type, content.schemaDigest, content.body);
    } catch (e) {
      return content.type === RECEIPT_TYPE ? drop(asACEError(e, 'invalid_body')) : this.#reject(packet, asACEError(e, 'invalid_body'));
    }
    if (content.type === RECEIPT_TYPE) return this.#receipt(packet, content, state);
    // An admitted sender's `proof` is ignored; its reply permit is held when it verifies, and an invalid one is
    // ignored.
    if (content.admission !== undefined) {
      await this.#admission.holdPermit(content.admission.permit, state, this.#me, this.#now(), { when: (r) => r !== null && r.status !== 'blocked' })
        .catch((e) => { if (asACEError(e).isTransient) throw e; });
    }
    return this.#application(packet, content);
  }

  /**
   * The time window, decryption and the content's shape. The sender is not authenticated yet, so a failure is returned
   * for later.
   */
  async #open(packet: Packet): Promise<Opened> {
    let plaintext: Uint8Array;
    try {
      checkPacketTime(packet, this.#now());
      plaintext = await decryptPacket(packet, this.#o.vault);
    } catch (e) {
      return { decrypted: false, answer: false, error: asACEError(e, 'decryption_failed') };
    }
    try {
      const content = decodePrivateContent(plaintext);
      return { decrypted: true, content, offered: takeOffer(content) };
    } catch (e) {
      return { decrypted: true, answer: !isCoreContent(plaintext), error: asACEError(e, 'invalid_body') };
    }
  }

  /**
   * The only path to `vault.used`: authenticate the sender by the packet signature under `signer` (the pin, or the
   * `source` that a contact or recovery candidate carries), then mark the prekey the packet opened under used. A packet
   * that does not authenticate or open never changes the vault.
   */
  async #authenticate(packet: Packet, signer: Signer, now: number, decrypted: boolean): Promise<void> {
    verifyPacketSignature(packet, signer, now);
    if (decrypted) await this.#o.vault.used(packet.from, packet.encryption.prekey);
  }

  /** Hold the key a pinned sender offered, bound to its pin `state`. */
  async #holdOffer(packet: Packet, offered: string, state: KelState): Promise<void> {
    const id = prekeyId(fromBase64(offered));
    await this.#o.vault.hold(packet.from, { id, publicKey: offered }, packet.timestamp, state.lastHash);
  }

  /** At most once per PIN_REFRESH_INTERVAL_SECONDS and sender, a failed attempt included. */
  async #refresh(aceId: string): Promise<KelState | null> {
    if (this.#o.refreshPeer === undefined) return null;
    const now = this.#now();
    for (const [id, t] of this.#lastRefresh) if (now - t >= PIN_REFRESH_INTERVAL_SECONDS) this.#lastRefresh.delete(id);
    // A suppressed refresh is a retry, never a drop.
    if (this.#lastRefresh.has(aceId)) throw new ACEError('relay_unavailable', 'sender refresh suppressed; retry later');
    this.#lastRefresh.set(aceId, now);
    await this.#o.refreshPeer(aceId);
    return this.#peers.get(aceId);
  }

  /**
   * Admission recovery: a sender without a record or pin presents a permit this identity issued it (`proof`), its
   * PublishedAgent (`source`) and a reply permit. Everything is checked locally, without a network lookup, before the
   * sender is recorded `admitted` and only then pinned. Until it is recorded, every failure is a drop and nothing is
   * pinned.
   */
  async #restore(packet: Packet, content: PrivateContent, admission: Admission, offered: string): Promise<ReceiveOutcome> {
    const from = packet.from;
    // A body schema failure is answered only once the sender is admitted.
    if (this.#o.profiles.digestOf(content.type) !== content.schemaDigest) return drop(new ACEError('unsupported_schema', 'message type is not installed'));
    let proof: DeliveryPermit;
    try {
      const now = this.#now();
      proof = verifyPermit(admission.proof, checkUsable(this.#o.identity, now), from, now);
    } catch {
      return drop(new ACEError('not_permitted', 'sender is not admitted'));
    }
    // No stranger bounds on `source`: the proof shows that we admitted the sender.
    let source: VerifiedAgent, permit: DeliveryPermit;
    try {
      ({ source, permit } = await this.#verifySource(packet, admission.source, admission.permit, this.#now()) as { source: VerifiedAgent; permit: DeliveryPermit });
    } catch (e) {
      return settle(asACEError(e, 'invalid_authorization'));
    }
    try {
      // Recorded under lock `admission`, where a block decided meanwhile wins; only then is the source pinned, so a
      // blocked sender changes no pin.
      await this.#admission.update(from, (old) => {
        if (old?.status === 'blocked') throw new ACEError('not_permitted', 'sender is blocked');
        const base = old?.status === 'admitted' ? old : { ...(old ?? { aceId: from }), status: 'admitted' as const, updatedAt: this.#now() };
        // The proof is the newest permit issued to the sender unless a newer one is recorded.
        return old?.issued !== undefined && old.issued.issuedAt >= proof.issuedAt ? base : { ...base, issued: proof };
      });
      if (this.#o.importSource !== undefined) await this.#o.importSource(source);
      else await this.#peers.adopt(structuredClone(source.state.events));
      await this.#admission.holdPermit(permit, source.state, this.#me, this.#now(), { when: (r) => r?.status === 'admitted' });
      await this.#holdOffer(packet, offered, source.state);
    } catch (e) {
      return settle(asACEError(e, 'storage_failed'));
    }
    try {
      this.#o.profiles.validate(content.type, content.schemaDigest, content.body);
    } catch (e) {
      return this.#reject(packet, asACEError(e, 'invalid_body'));
    }
    return this.#application(packet, content);
  }

  /**
   * Authenticate an embedded `source`: a PublishedAgent naming the sender and never older than a log already pinned (a
   * stranger may still have a pin, e.g. from an imported descriptor), the packet signature under it, and the `permit`
   * issued to us under it, when given. Pins nothing.
   */
  async #verifySource(packet: Packet, raw: unknown, permit: unknown, now: number): Promise<{ source: VerifiedAgent; permit?: DeliveryPermit }> {
    if (!isObj(raw) || !isObj(raw.descriptor) || raw.descriptor.aceId !== packet.from) throw new ACEError('invalid_authorization', 'source is not the sender');
    const pinned = await this.#peers.get(packet.from);
    const source = verifyPublishedAgent(raw, now, { allowLoopbackRelays: this.#o.allowLoopbackRelays, pinned });
    await this.#authenticate(packet, source.state, now, true);
    return { source, ...(permit !== undefined ? { permit: verifyPermit(permit, source.state, this.#me, now) } : {}) };
  }

  /**
   * A contact packet carries its sender's KEL, so `source` authenticates it, and neither the pin nor a lookup does:
   * both can be the work of whoever stole the sender's key, and would keep the log that revokes that key from us. A
   * stranger's continues only as a request to an `open` identity. Every failure is a drop.
   */
  async #contact(packet: Packet, content: PrivateContent, stranger: boolean): Promise<ReceiveOutcome> {
    try {
      if (stranger && ((await this.#o.contact?.()) ?? 'closed') !== 'open') throw new ACEError('not_permitted', 'sender is not admitted');
      this.#o.profiles.validate(content.type, content.schemaDigest, content.body);
      const body = checkContactBody(content.body);
      if (stranger) {
        if (body.kind !== 'request') throw new ACEError('not_permitted', 'a stranger may only send a contact request');
        checkStrangerSource(body.source);
      }
      const { source, permit } = await this.#verifySource(packet, body.source, body.kind === 'rejected' ? undefined : body.permit, this.#now());
      if (this.#replay.hasSeen(packet.messageId, packet.from)) throw new ACEError('invalid_packet', 'contact packet already processed');
      if (this.#replay.covers(packet.from, packet.timestamp)) throw new ACEError('replay_horizon', 'contact packet is beyond the replay horizon');
      await checkRules(this.#rules, this.#event(packet, content), content.body);
      // An admitted peer's newer KEL may be pinned here; a stranger's never is.
      if (!stranger) await this.#peers.adopt(structuredClone(source.state.events));
      const event: ContactEvent = { from: packet.from, messageId: packet.messageId, timestamp: packet.timestamp, body, source, stranger, ...(permit ? { permit } : {}) };
      await this.#o.onContact?.(event);
      await this.#commitSeen(packet);
      return { kind: 'contact', event };
    } catch (e) {
      return settle(asACEError(e, 'invalid_body'));
    }
  }

  async #receipt(packet: Packet, content: PrivateContent, state: KelState): Promise<ReceiveOutcome> {
    if (this.#replay.hasSeen(packet.messageId, packet.from)) return { kind: 'duplicate', from: packet.from, messageId: packet.messageId };
    if (this.#replay.covers(packet.from, packet.timestamp)) return drop(new ACEError('replay_horizon', 'receipt is beyond the replay horizon'));
    let body: ReceiptBody;
    try {
      body = checkReceiptBody(content.body);
      if (body.permit !== undefined) body = { ...body, permit: verifyPermit(body.permit, state, this.#me, this.#now()) };
    } catch (e) {
      return drop(asACEError(e, 'invalid_body'));
    }
    try {
      await this.#o.onReceipt?.(packet.from, body);
      await this.#commitSeen(packet);
    } catch (e) {
      return defer(asACEError(e, 'storage_failed'));
    }
    return { kind: 'receipt', from: packet.from, body };
  }

  #event(p: Packet, c: PrivateContent): RuleEvent {
    return ruleEvent('receive', { messageId: p.messageId, from: p.from, to: p.to, timestamp: p.timestamp, type: c.type, threadId: c.threadId });
  }

  async #application(packet: Packet, content: PrivateContent): Promise<ReceiveOutcome> {
    const { from, messageId, timestamp } = packet;
    const jkey = journalKey(from, messageId);
    // Dedupe before the rules: a duplicate must not re-run state transitions.
    const j = await readState(this.#o.store, jkey, (v) => checkJournal(v, jkey));
    if (j?.status === 'pending') {
      const aborted = await this.#finish(jkey, j);
      if (aborted) return this.#reject(packet, aborted);
      await this.#bump();
      return this.#duplicate(packet);
    }
    if (this.#replay.hasSeen(messageId, from)) return this.#duplicate(packet);
    if (this.#replay.covers(from, timestamp)) return drop(new ACEError('replay_horizon', 'message is beyond the replay horizon'));
    const event = this.#event(packet, content);
    if (content.threadId !== undefined && rulesFor(this.#rules, content.type).length > 0 && await this.#o.threadBusy?.(from, content.threadId)) {
      return this.#reject(packet, new ACEError('thread_busy', 'a message of ours on this thread awaits its receipt'));
    }
    try {
      await checkRules(this.#rules, event, content.body);
    } catch (e) {
      const err = asACEError(e, 'invalid_body');
      return err.isTransient ? defer(err) : this.#reject(packet, err);
    }
    // Without `admission`: it reaches neither the host nor the journal.
    const message: ParsedMessage = {
      messageId, from, to: packet.to, timestamp, conversation: conversationKey(from, packet.to),
      type: content.type, schemaDigest: content.schemaDigest, threadId: content.threadId ?? null, body: content.body,
    };
    try {
      await this.#o.checkCapacity?.(message);
    } catch (e) {
      return defer(asACEError(e, 'receiver_capacity'));
    }
    // The journal entry is the commit point.
    const journal = { from, messageId, timestamp, status: 'pending', message } as const;
    await this.#o.store.write(jkey, canonicalStateBytes(journal));
    const aborted = await this.#finish(jkey, journal);
    if (aborted) return this.#reject(packet, aborted);
    await this.#bump();
    // A receipt that fails for now is retried: the packet comes again as a duplicate, which is answered.
    const delivered: ReceiveOutcome = { kind: 'delivered', message };
    return this.#delivered(await this.#sendReceipt(from, { messageId, outcome: 'delivered' }), delivered);
  }

  /**
   * The seen entry of a handed-over receipt or contact, as durable as an application message's: a `done` journal entry
   * first, which `#recover` restores after a crash before the next snapshot.
   */
  async #commitSeen(packet: Packet): Promise<void> {
    const { from, messageId, timestamp } = packet;
    await this.#o.store.write(journalKey(from, messageId), canonicalStateBytes({ from, messageId, timestamp, status: 'done' }));
    this.#replay.commit(messageId, from, timestamp, this.#floor());
    await this.#bump();
  }

  async #bump(): Promise<void> {
    if (++this.#dirty >= SNAPSHOT_EVERY) await this.#snapshot();
  }

  async #duplicate(packet: Packet): Promise<ReceiveOutcome> {
    const duplicate: ReceiveOutcome = { kind: 'duplicate', from: packet.from, messageId: packet.messageId };
    return this.#delivered(await this.#sendReceipt(packet.from, { messageId: packet.messageId, outcome: 'delivered' }), duplicate);
  }

  /** A deferral of the receipt alone remembers that the message was processed. */
  #delivered(failed: ReceiveOutcome | undefined, outcome: ReceiveOutcome): ReceiveOutcome {
    if (failed === undefined) return outcome;
    RECEIPT_ONLY.set(failed, outcome);
    return failed;
  }

  /** A rejected message is not added to the seen store. */
  async #reject(packet: Packet, error: ACEError, prekey?: string): Promise<ReceiveOutcome> {
    return await this.#sendReceipt(packet.from, { messageId: packet.messageId, outcome: 'rejected', code: error.code, ...(prekey !== undefined ? { prekey } : {}) })
      ?? { kind: 'rejected', from: packet.from, messageId: packet.messageId, error };
  }

  /** A transient failure defers the packet; a permanent one (no route to the sender) sends nothing. */
  async #sendReceipt(to: string, body: ReceiptBody): Promise<ReceiveOutcome | undefined> {
    if (this.#o.sendReceipt === undefined) return undefined;
    try {
      await this.#o.sendReceipt(to, body);
    } catch (e) {
      const err = asACEError(e, 'relay_unavailable');
      if (err.isTransient) return defer(err);
    }
    return undefined;
  }

  /**
   * Process one relay inbox page in order and acknowledge through the last consumed packet. Stops at a deferral; the
   * third for one packet quarantines it, except capacity back-pressure, which counts none.
   */
  async pull(relay: RelayClient, o: { limit?: number } = {}): Promise<ReceiveOutcome[]> {
    const page = await relay.fetchInbox(this.#o.identity, { limit: o.limit });
    const outcomes: ReceiveOutcome[] = [];
    let through: string | null = null;
    for (const m of page.messages) {
      const out = await this.#consume(m.packet);
      outcomes.push(out);
      if (out.kind === 'deferred') break;
      through = m.streamId;
    }
    if (through !== null) await relay.ackInbox(this.#o.identity, through);
    return outcomes;
  }

  /** Follow the relay's stream; each consumed packet is acknowledged. Ends at a deferral. */
  async *follow(relay: RelayClient, o: { signal?: AbortSignal } = {}): AsyncGenerator<ReceiveOutcome, void, undefined> {
    for await (const ev of relay.listen(this.#o.identity, { signal: o.signal })) {
      let value: unknown;
      try { value = (JSON.parse(ev.data) as { packet?: unknown }).packet ?? null; } catch { value = null; }
      const out = await this.#consume(value);
      yield out;
      if (out.kind === 'deferred') return;
      await relay.ackInbox(this.#o.identity, ev.streamId);
    }
  }

  /** Keeps a poison packet's fingerprint, header and failure, never its ciphertext. */
  async #quarantine(fp: string, value: unknown, error: ACEError): Promise<void> {
    const store = this.#o.store;
    await store.write(`${QUARANTINE_PREFIX}${fp}.json`, canonicalStateBytes({
      fingerprint: fp, code: error.code, reason: error.message.slice(0, 1000), quarantinedAt: this.#now(), packet: quarantineSummary(value),
    }));
    const keys = await store.list(QUARANTINE_PREFIX);
    if (keys.length <= QUARANTINE_CAP) return;
    const aged: Array<[number, string]> = [];
    for (const k of keys) {
      let at = 0;
      try { const raw = await store.read(k); at = wireInt((raw && parseStateBytes(raw, k) as { quarantinedAt?: unknown })?.quarantinedAt) ?? 0; } catch { /* unreadable: oldest */ }
      aged.push([at, k]);
    }
    aged.sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : 1));
    for (const [, k] of aged.slice(0, keys.length - QUARANTINE_KEEP)) await store.delete(k);
  }

  /** `receive` plus the count of deferrals; a quarantined packet is reported as `dropped`. */
  async #consume(value: unknown): Promise<ReceiveOutcome> {
    const out = await this.receive(value);
    if (out.kind !== 'deferred' || out.error.code === 'receiver_capacity') return out;
    const fp = sha256Hex(isObj(value) ? canonicalStateBytes(value) : String(value));
    try {
      const key = attemptsKey(fp), raw = await this.#o.store.read(key);
      const prior = raw === null ? null : parseStateBytes(raw, key) as { attempts?: unknown; at?: unknown };
      const attempts = (wireInt(prior?.attempts) ?? 0) + 1;
      if (attempts < MAX_FETCH_ATTEMPTS) {
        await this.#o.store.write(key, canonicalStateBytes({ attempts, at: wireInt(prior?.at) ?? this.#now() }));
        return out;
      }
      const processed = RECEIPT_ONLY.get(out);
      if (processed !== undefined) {
        await this.#o.store.delete(key);
        return processed;
      }
      await this.#quarantine(fp, value, out.error);
      await this.#o.store.delete(key);
      return drop(out.error);
    } catch {
      return out;
    }
  }
}
