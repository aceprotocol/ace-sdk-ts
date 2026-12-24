import { AdmissionBook, peerName, type ContactRequest, type Invite, type PeerRecord } from './admission.js';
import { createCardRecord, verifyCardBundle, type CardBundle, type CardRecord, type Contact, type Erc8004Binding, type VerifiedCard } from './card-record.js';
import { commerceRules, ThreadStore } from './commerce.js';
import { CONTACT_SCHEMA_DIGEST, contactContent, receiptContent, type ContactBody, type ReceiptBody } from './core-messages.js';
import { checkCredential, DELEGATION_PROFILE_ID, DELEGATION_TYPE, delegationRules, verifyDelegationCredential, type DelegationCredential } from './delegation.js';
import {
  createDescriptor, createPermit, documentDigest, isBoundTo, isCachedUsable, isCurrentPermit, validPermit, verifyPublishedAgent,
  type AgentCard, type DeliveryPermit, type PublishedAgent, type VerifiedAgent,
} from './descriptor.js';
import { ACEError, isUnknownPeer } from './errors.js';
import { canonicalStateBytes, closedKeys, conversationKey, isACEId, isHandle, isHex64, isObj, nowOf, RELAY_HOST, sha256Hex, utf8, wireInt } from './encoding.js';
import { atLogTail, type KelEvent } from './kel.js';
import { checkUsable, type ACEIdentity } from './identity.js';
import { Inbox, type ContactEvent, type ReceiveOutcome } from './inbox.js';
import { verifyInvitation, type Invitation } from './invitation.js';
import { formatInviteLink, inviteCodeOf, inviteNote, noteText, parseInviteLink } from './invite-link.js';
import { CONTACT_REQUEST_TTL_SECONDS, MAX_NOTE_BYTES, MAX_PERMIT_LIFETIME, MAX_STRANGER_KEL_EVENTS, OFFLINE_WINDOW_SECONDS, PERMIT_RENEWAL_SECONDS, PREKEY_ROTATION_SECONDS, TIMESTAMP_WINDOW_SECONDS } from './limits.js';
import { CONTACT_TYPE, ProfileSet, type ProfileManifest } from './manifest.js';
import { MessageLog } from './message-log.js';
import { FileStore, publicRelay } from './node.js';
import { Outbox, type OutboxEntry } from './outbox.js';
import { createPacket, encodePrivateContent, type Packet } from './packet.js';
import { PeerStore, type Adopted } from './peer-store.js';
import { StorePrekeyVault, type Prekey, type PrekeyVault } from './prekey.js';
import { RelayClient } from './relay.js';
import { isCanonicalRelayUrl } from './relay-url.js';
import type { ProfileRules } from './rules.js';
import { readState, withLock, type ACEStore } from './store.js';
import type { JSONObject, ParsedMessage, PrivateContent } from './types.js';

export interface NetworkClientOptions {
  identity: ACEIdentity;
  /** An ACEStore, or a directory for a `FileStore`. */
  store: ACEStore | string;
  /** The home relay URL: registration, inbox, publication. Its RelayClient gets `fetch`, `clock`, `allowLoopbackRelays` and the store. */
  relayUrl?: string;
  /** Or a ready home RelayClient (e.g. one routing through a proxy); takes precedence over `relayUrl`. */
  relay?: RelayClient;
  /**
   * Installed profiles: bundled names or manifests (default `['text']`). `'commerce'` also installs `commerceRules` and
   * `threads`; `'delegation'` installs `delegationRules`.
   */
  profiles?: Array<'text' | 'commerce' | 'delegation' | ProfileManifest>;
  /** Further profile rules (third-party profiles). */
  rules?: ProfileRules[];
  /** Prekey vault (default: a StorePrekeyVault in `store`). */
  vault?: PrekeyVault;
  /** Client for a relay a peer advertises; must enforce the host's outbound policy (default `publicRelay`). */
  foreignRelay?: (url: string) => RelayClient;
  /** `fetch` of the home RelayClient built from `relayUrl`. */
  fetch?: typeof fetch;
  /** The card record's handle at the home relay: once set, it can never change or be dropped. */
  handle?: string;
  card?: AgentCard;
  /** The card record's payment accounts: 1..MAX_PAY_ACCOUNTS distinct CAIP-10 accounts. */
  pay?: string[];
  /** Whether strangers' contact requests are processed (default `closed`). */
  contact?: Contact;
  /** Whether the home relay's directory lists this identity (default false). */
  listed?: boolean;
  /** The descriptor's `ext`, keyed by installed profile ID. */
  ext?: Record<string, JSONObject>;
  /** The card record's ERC-8004 registrations: 1..MAX_CARD_ERC8004 distinct entries (claimed, not proven). */
  erc8004?: Erc8004Binding[];
  /** Profiles whose contact requests are accepted without an explicit `accept` (equal digest required). */
  acceptProfiles?: string[];
  /**
   * Log delivered messages in the store (default on): the client's `messages`. With `contacts` (default off) also what came of
   * contacts, as `ace:contact:1` entries to read and acknowledge like messages: a peer that got in, or that accepted or
   * rejected our request.
   */
  messageLog?: false | { maxUnread?: number; retentionSeconds?: number; contacts?: boolean };
  /** Called with each delivered message, after it is logged. Throwing defers the packet. */
  onMessage?: (m: ParsedMessage) => void | Promise<void>;
  /** An effect-free capacity check besides the message log's; throw `receiver_capacity` to leave the packet on the relay. */
  checkCapacity?: (m: ParsedMessage) => void | Promise<void>;
  /** Observes contact events after the client handled them. */
  onContact?: (e: ContactEvent) => void | Promise<void>;
  /** Observes each receipt after the Outbox applied it: `entry` is the settled Outbox entry, or null when none matched. */
  onReceipt?: (from: string, body: ReceiptBody, entry: OutboxEntry | null) => void | Promise<void>;
  /** Development only: accept loopback `http://` relays in descriptors and as foreign relays. */
  allowLoopbackRelays?: boolean;
  /**
   * Pending incoming contact requests held (default 16): one per sender, each expiring after 24 h, the oldest evicted
   * when full.
   */
  maxPendingRequests?: number;
  /**
   * Open the receive role (default true). `false` gives a send-only client: it never takes the exclusive `receive`
   * lock, so it can run beside a receiving process on the same store. `pull`, `follow` and `inbox` are unavailable.
   */
  receive?: boolean;
  clock?: () => number;
}

/**
 * The newest of one of our two published documents. `params`: the digest of what it was made from, once the relay took it. Empty
 * until then, and after the relay lost it: what the relay holds is unknown, and the next `publish` signs a newer one.
 */
interface Own<T> { doc: T; params: string }
const SELF_KEY = 'network/descriptor.json';
const SELF_CARD_KEY = 'network/card.json';
const agentKey = (id: string) => `network/agents/${sha256Hex(id)}.json`;
/** A peer's card pin: its newest `issuedAt` and claims digest, and its permanent handle per home. */
interface CardPin { issuedAt: number; digest: string; handles: Record<string, string> }
const handlePinKey = (id: string) => `network/handles/${sha256Hex(id)}.json`;
/** The reverse handle pin: the ACE ID `@handle@home` first resolved to. A binding is permanent, so a later other one is misbehavior. */
interface HandleOwnerPin { home: string; handle: string; aceId: string }
const handleOwnerKey = (home: string, handle: string) => `network/handle-owners/${sha256Hex(`${home} ${handle}`)}.json`;
const isStr = (v: unknown): v is string => typeof v === 'string';
const isHandleHome = (home: string): boolean => isCanonicalRelayUrl(home, { allowLoopback: true }) && new URL(home).pathname === '/';
const isCardPin = (v: Record<string, unknown>): boolean => closedKeys(v, ['issuedAt', 'digest', 'handles']) && wireInt(v.issuedAt) !== null
  && isHex64(v.digest) && isObj(v.handles)
  && Object.entries(v.handles).every(([home, handle]) => isHandleHome(home) && isHandle(handle));
const isHandleOwnerPin = (v: Record<string, unknown>): boolean => isStr(v.aceId) && isStr(v.home) && isStr(v.handle);
const ADDRESS_RE = new RegExp(`^@?([^@]+)@(${RELAY_HOST})$`);
/** ASCII-only lowercasing: `toLowerCase` folds some non-ASCII characters (U+212A KELVIN SIGN) to ASCII letters. */
const asciiLower = (s: string) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

/**
 * The result of `get` at the first of `routes` that serves it. `unknown_peer` only when every route answered it;
 * otherwise the first other failure (a transient one included), so an unreachable route never reads as "not there".
 */
async function firstServed<T>(routes: readonly string[], get: (route: string) => Promise<T>): Promise<T> {
  let unknown: unknown = new ACEError('unknown_peer', 'no route to the peer');
  let other: unknown;
  for (const route of routes) {
    try {
      return await get(route);
    } catch (e) {
      if (isUnknownPeer(e)) unknown = e; else other ??= e;
    }
  }
  throw other ?? unknown;
}

/** Run `step` for every item, also when an earlier one fails; the first failure is thrown at the end. */
async function forAll<T>(items: Iterable<T>, step: (item: T) => Promise<unknown>): Promise<void> {
  const failures: unknown[] = [];
  for (const item of items) {
    try { await step(item); } catch (e) { failures.push(e); }
  }
  if (failures.length > 0) throw failures[0];
}

const blockedPeer = () => new ACEError('not_permitted', 'the peer is blocked; unblock it first');
/** The one refusal of a message, whether no permit verifies here or the relay answers `not_permitted`. */
const noValidPermit = () => new ACEError('not_permitted', 'no valid permit from this peer');
/**
 * The one refusal of a contact request with `note`, whether the card record is closed or the relay answers
 * `not_permitted`. It names no cause, so that no block is revealed. An inviter's card record is open while its link
 * awaits its peer, so with a code in the note the link is spent.
 */
const requestRefused = (note: string) => new ACEError('not_permitted', inviteCodeOf(note) !== undefined
  ? 'this invite link no longer works: it was used, withdrawn or has expired. If you used it, receive first, its answer may be waiting; otherwise ask for a new one'
  : 'the peer does not accept contact requests from this identity');
const isNotPermitted = (e: unknown): boolean => e instanceof ACEError && e.code === 'not_permitted';
/** The home relay holds no registration of this identity, or an older log of it. */
const isUnregistered = (e: unknown): boolean => e instanceof ACEError && (e.code === 'not_registered' || e.relayCode === 'kel_conflict' || e.relayCode === 'future_seq');

/**
 * `content` with the `admission` of an Outbox retry: `proof`, the permit presented to the relay; `permit`, our reply
 * permit; `source`, our current PublishedAgent (relays do not federate, so the receiver cannot look us up). Left out
 * when the content with it would exceed MAX_PLAINTEXT_BYTES.
 */
function withAdmission(content: PrivateContent, proof: DeliveryPermit, permit: DeliveryPermit, source: PublishedAgent): PrivateContent {
  const next = { ...content, admission: { proof, permit, source } } as unknown as PrivateContent;
  try {
    encodePrivateContent(next);
    return next;
  } catch (e) {
    if (e instanceof ACEError && e.code === 'limit_exceeded') return content;
    throw e;
  }
}

/** What an explicit admission keeps of the old record: all but its block sync state. */
function unblocked(old: PeerRecord | null, aceId: string): Omit<PeerRecord, 'status' | 'updatedAt'> {
  if (old === null) return { aceId };
  const { unsyncedRevision: _, status: _s, updatedAt: _u, ...rest } = old;
  return rest;
}

/**
 * The networked agent: publication, lookup, contacts, admission and delivery. Local configuration and calls control
 * admission, never a remote message.
 */
export class NetworkClient {
  readonly identity: ACEIdentity;
  readonly store: ACEStore;
  readonly relay: RelayClient;
  readonly profiles: ProfileSet;
  readonly vault: PrekeyVault;
  readonly peers: PeerStore;
  readonly admission: AdmissionBook;
  readonly outbox: Outbox;
  /** The delivered-message log (null with `messageLog: false`). */
  readonly messages: MessageLog | null;
  /** Commerce threads (null unless the commerce profile is installed). */
  readonly threads: ThreadStore | null;
  readonly options: Readonly<NetworkClientOptions>;
  #inbox: Inbox | null = null;

  private constructor(o: NetworkClientOptions, store: ACEStore) {
    if (o.relay === undefined && o.relayUrl === undefined) throw new ACEError('invalid_argument', 'relayUrl or relay is required');
    this.options = o;
    this.identity = o.identity;
    this.store = store;
    this.relay = o.relay ?? new RelayClient(o.relayUrl!, { fetch: o.fetch, clock: o.clock, allowLoopbackRelays: o.allowLoopbackRelays, store });
    const names = o.profiles ?? ['text'];
    this.profiles = new ProfileSet(names);
    this.threads = names.includes('commerce') ? new ThreadStore(store, o.identity.getACEId()) : null;
    this.messages = o.messageLog === false ? null : new MessageLog(store, { ...(o.messageLog ?? {}), clock: o.clock });
    this.vault = o.vault ?? new StorePrekeyVault(store, { clock: o.clock });
    this.peers = new PeerStore({ store, clock: o.clock });
    this.admission = new AdmissionBook(store, { clock: o.clock, maxRequests: o.maxPendingRequests });
    for (const p of o.acceptProfiles ?? []) if (!this.profiles.has(p)) throw new ACEError('invalid_argument', `acceptProfiles entry ${p} is not installed`);
    this.outbox = new Outbox({
      identity: o.identity, store, profiles: this.profiles, rules: this.#rules(), clock: o.clock,
      transport: ({ to, content, messageId, refresh, avoidPrekey, retry }) => this.#post(to, content, { messageId, refresh, avoidPrekey, needPermit: true, recover: retry }),
      // A cached descriptor (even a stale one: attempts refresh it) suffices; otherwise one must resolve now.
      resolvePeer: async (to) => { if (await this.#read<PublishedAgent>(agentKey(to)) === null) await this.agent(to); },
    });
  }

  #rules(): ProfileRules[] {
    const own = this.options.rules ?? [];
    // The host's own rule for the delegation message replaces the bundled one.
    const delegation = this.profiles.has(DELEGATION_PROFILE_ID) && !own.some((r) => r.types.includes(DELEGATION_TYPE));
    return [
      ...(this.threads ? [commerceRules(this.threads)] : []),
      ...(delegation ? [delegationRules(this.peers)] : []),
      ...own,
    ];
  }

  /**
   * Build the client from configuration and open its Inbox (one receiver per store) unless `receive: false`. A store in
   * which another identity published is `invalid_argument`: a program that generates its identity instead of keeping it
   * would otherwise go on under a new one, with the lost one's peers and its permanently bound handle.
   */
  static async open(o: NetworkClientOptions): Promise<NetworkClient> {
    const c = new NetworkClient(o, typeof o.store === 'string' ? new FileStore(o.store) : o.store);
    await c.#importSelf();
    const owner = (await c.#read<Own<PublishedAgent>>(SELF_KEY))?.doc?.descriptor.aceId;
    if (owner !== undefined && owner !== c.identity.getACEId()) {
      throw new ACEError('invalid_argument', `this store belongs to ${owner}: open it with that identity (SoftwareIdentity.open keeps one in the store), or use another store`);
    }
    if (o.receive === false) return c;
    const messages = c.messages;
    c.#inbox = await Inbox.open({
      identity: o.identity, store: c.store, vault: c.vault, profiles: c.profiles, peers: c.peers, admission: c.admission,
      rules: c.#rules(), clock: o.clock, allowLoopbackRelays: o.allowLoopbackRelays,
      onMessage: async (m) => { if (messages) await messages.save(m); await o.onMessage?.(m); },
      checkCapacity: async (m) => { await messages?.checkCapacity(m); await o.checkCapacity?.(m); },
      // `open` only once the published card record says so too, and only while it should.
      contact: async () => (await c.#contact() === 'open' && (await c.#read<Own<CardBundle>>(SELF_CARD_KEY))?.doc.card.contact === 'open' ? 'open' : 'closed'),
      onReceipt: (from, body) => c.#onReceipt(from, body),
      onContact: (e) => c.#onContact(e),
      sendReceipt: (to, body) => c.#sendReceipt(to, body),
      refreshPeer: async (id) => { await c.agent(id, { refresh: true }); },
      importSource: async (source) => { await c.#adoptVerified(source, false, nowOf(o.clock)); },
      threadBusy: async (peer, threadId) => (await c.outbox.busy(peer, threadId)) !== null,
    });
    return c;
  }

  /**
   * Compatibility: a release before 1.2 kept both published documents in `network/self.json`. Until they are published
   * again, its `contact` is what strangers meet and its dates are what new ones must follow. It is only read: such a
   * release may still run on this store, or be gone back to. Remove with 2.0, whose upgrade path starts at 1.2.
   */
  async #importSelf(): Promise<void> {
    if (await this.store.read(SELF_KEY) !== null) return;
    const old = await this.#read<{ agent: PublishedAgent; card?: CardBundle }>('network/self.json');
    if (old === null) return;
    await withLock(this.store, 'network-self', async () => {
      if (await this.store.read(SELF_KEY) !== null) return;
      if (old.card !== undefined) await this.#save(SELF_CARD_KEY, { doc: old.card, params: '' });
      await this.#save(SELF_KEY, { doc: old.agent, params: '' });
    });
  }

  /** The receive pipeline (unavailable on a send-only client). */
  get inbox(): Inbox {
    if (this.#inbox === null) throw new ACEError('invalid_argument', 'this client was opened without the receive role');
    return this.#inbox;
  }

  #now(): number { return nowOf(this.options.clock); }
  #verifyOpts(): { allowLoopbackRelays?: boolean } { return { allowLoopbackRelays: this.options.allowLoopbackRelays }; }
  #relayFor(url: string): RelayClient {
    if (url === this.relay.baseUrl) return this.relay;
    const { foreignRelay, clock, allowLoopbackRelays } = this.options;
    return foreignRelay ? foreignRelay(url) : publicRelay(url, { clock, allowLoopbackRelays });
  }
  #read<T>(key: string): Promise<T | null> {
    return readState(this.store, key, (v) => v as T);
  }

  /** What the card record says: `open` when configured so, or while an invite link awaits its peer. */
  async #contact(): Promise<Contact> {
    return (await this.admission.invites()).length > 0 || this.options.contact === 'open' ? 'open' : 'closed';
  }

  /**
   * Publish this identity's card record, then its descriptor. The card record goes first because it is the one a relay
   * may refuse (handle rules), which then leaves the published descriptor unchanged. Each is signed again only when it
   * no longer holds: its settings or our log changed, or the descriptor expires within the hour; `force` posts it in
   * any case. Rotates the prekey every 24 hours. Registers at the home relay when it does not know our KEL.
   */
  async publish(o: { force?: boolean } = {}): Promise<PublishedAgent> {
    return withLock(this.store, 'network-self', async () => {
      await this.#publishCard(o);
      const agent = await this.#publishDescriptor(o);
      await this.#publishCard({}); // changes nothing, unless the relay turned out to have lost the card record too
      return agent;
    });
  }

  /**
   * The descriptor alone: all a contact packet needs. It never waits for a card record, which a relay may refuse for
   * now: an answer would be late by as long as the relay limits publications.
   */
  #source(): Promise<PublishedAgent> { return withLock(this.store, 'network-self', () => this.#publishDescriptor({})); }

  /** `post`; when the relay does not know our KEL, register it and post again. */
  async #registered(post: () => Promise<void>): Promise<void> {
    try {
      return await post();
    } catch (e) {
      if (!isUnregistered(e)) throw e;
      if ((e as ACEError).code === 'not_registered') await this.#forgetPublished();
    }
    await this.relay.register(this.identity);
    await post();
  }

  /**
   * The relay has no registration of ours, and so none of our documents and blocks. Noted before registering again: from then
   * on it no longer says so, and whatever interrupts the rest is still sent at the next upkeep.
   */
  async #forgetPublished(): Promise<void> {
    for (const key of [SELF_KEY, SELF_CARD_KEY]) {
      const own = await this.#read<Own<unknown>>(key);
      if (own) await this.#save(key, { ...own, params: '' });
    }
    await this.admission.unsyncBlocks();
  }

  async #save(key: string, own: Own<unknown>): Promise<void> {
    await this.store.write(key, canonicalStateBytes(own));
  }

  /**
   * Keep a document at the home relay: the saved one while the relay has it, it is made from `claims` under our current log and is
   * still `usable` (posted again with `force`), else one that `make` signs, dated after it. It is saved as not known to be at the
   * relay before it is posted: whatever interrupts or refuses it, the next is dated after it and says what is wanted by then.
   */
  async #keep<T>(key: string, claims: object, o: { force?: boolean }, d: { usable?: (doc: T) => boolean; make: (old?: T) => Promise<T>; post: (doc: T) => Promise<void> }): Promise<T> {
    const params = sha256Hex(canonicalStateBytes({ claims, lastHash: checkUsable(this.identity, this.#now()).lastHash }));
    const own = await this.#read<Own<T>>(key);
    const current = own?.params === params && d.usable?.(own.doc) !== false;
    if (current && !o.force) return own.doc;
    const doc = current ? own.doc : await d.make(own?.doc);
    await this.#save(key, { doc, params: '' });
    await this.#registered(() => d.post(doc));
    await this.#save(key, { doc, params });
    return doc;
  }

  /** The date of a document that follows one of `last`: later, unless a clock that ran ahead gave that date; no relay took it then. */
  #dateAfter(last: number | undefined): number {
    const now = this.#now();
    return last === undefined || last > now + TIMESTAMP_WINDOW_SECONDS ? now : Math.max(now, last + 1);
  }

  async #publishCard(o: { force?: boolean }): Promise<void> {
    const opts = this.options;
    const claims = {
      home: this.relay.baseUrl, card: opts.card ?? {}, contact: await this.#contact(), listed: opts.listed ?? false,
      ...(opts.handle !== undefined ? { handle: opts.handle } : {}), ...(opts.pay !== undefined ? { pay: opts.pay } : {}),
      ...(opts.erc8004 !== undefined ? { erc8004: opts.erc8004 } : {}),
    } as const;
    await this.#keep<CardBundle>(SELF_CARD_KEY, claims, o, {
      make: (old) => createCardRecord(this.identity, { ...claims, now: this.#dateAfter(old?.card.issuedAt), ...this.#verifyOpts() }),
      post: (card) => this.relay.publishCard(card),
    });
  }

  async #publishDescriptor(o: { force?: boolean }): Promise<PublishedAgent> {
    const now = this.#now();
    await this.vault.prune(now);
    let prekey = await this.vault.current();
    // Older than a rotation period, or dated further ahead than one by a clock that ran ahead.
    if (prekey === null || Math.abs(now - prekey.createdAt) >= PREKEY_ROTATION_SECONDS) prekey = await this.vault.rotate(now);
    const claims = {
      relays: [this.relay.baseUrl], prekey: { id: prekey.id, publicKey: prekey.publicKey }, profiles: this.profiles.descriptors(),
      ...(this.options.ext ? { ext: this.options.ext } : {}),
    };
    return this.#keep<PublishedAgent>(SELF_KEY, claims, o, {
      usable: (agent) => agent.descriptor.expiresAt > now + 3600,
      make: (old) => createDescriptor(this.identity, { ...claims, now: this.#dateAfter(old?.descriptor.issuedAt), ...this.#verifyOpts() }),
      post: (agent) => this.relay.publishDescriptor(agent),
    });
  }

  /**
   * A copy of the `ace:delegation:1` credential `value` once it verifies under our pin of its issuer, whose descriptor
   * is looked up unless a usable one is cached. A lookup or pin failure propagates as itself, never as "not delegated".
   */
  async verifyDelegation(value: unknown): Promise<DelegationCredential> {
    const { issuer } = checkCredential(value, this.#now());
    await this.agent(issuer);
    const pinned = await this.peers.get(issuer);
    if (pinned === null) throw new ACEError('unknown_peer', 'the issuer is not pinned');
    return verifyDelegationCredential(value, pinned, this.#now());
  }

  /** The public directory of the home relay: listed card records, verified, not pinned (`RelayClient.directory`). */
  discover(o: { tag?: string; profile?: string; cursor?: string; limit?: number } = {}): Promise<{ cards: VerifiedCard[]; cursor: string | null }> {
    return this.relay.directory(o);
  }

  /**
   * Verify and cache a PublishedAgent and pin its KEL. Grants no admission. Under an unchanged KEL an older revision
   * never replaces a newer one, even an expired one; one signed under a superseded KEL is replaced.
   */
  async importAgent(value: unknown): Promise<PublishedAgent> {
    return this.#importAgent(value, false);
  }

  /** `live`: a relay served it, so it confirms the KEL it was signed under (`AdoptOptions.live`). */
  async #importAgent(value: unknown, live: boolean): Promise<PublishedAgent> {
    const d = isObj(value) ? value.descriptor : undefined;
    if (!isObj(d) || !isACEId(d.aceId)) throw new ACEError('invalid_authorization', 'published agent must be {kel, descriptor}');
    const id = d.aceId;
    // The descriptor must verify under the KEL state that ends up pinned, never under an older prefix.
    const now = this.#now();
    const pinned = await this.peers.get(id);
    return this.#adoptVerified(verifyPublishedAgent(value, now, { ...this.#verifyOpts(), pinned }), live, now);
  }

  /** Pin and cache a PublishedAgent already verified at `now` against the pins. */
  async #adoptVerified({ agent, state }: Pick<VerifiedAgent, 'agent' | 'state'>, live: boolean, now: number): Promise<PublishedAgent> {
    const id = agent.descriptor.aceId;
    // The pin and the cached descriptor change together, under the `peers` lock.
    return this.peers.adopt(structuredClone(state.events), { live: live && isBoundTo(agent, state), then: async ({ state: pin }: Adopted) => {
      // Another path advanced the pin past the state the descriptor verified under (it was read before the lock).
      if (pin.lastHash !== state.lastHash) throw new ACEError('stale_peer_binding', 'the pin advanced past the descriptor');
      const old = await this.#read<PublishedAgent>(agentKey(id));
      // Under the same KEL, only a newer issuedAt (or an equal one with identical claims) replaces the entry. The kept
      // entry is returned only while usable: an older candidate never stands in for it, and a stale one is never returned.
      if (old && isBoundTo(old, pin) && (old.descriptor.issuedAt > agent.descriptor.issuedAt
        || (old.descriptor.issuedAt === agent.descriptor.issuedAt && documentDigest(old.descriptor) !== documentDigest(agent.descriptor)))) {
        if (isCachedUsable(old, now, pin)) return old;
        throw new ACEError('stale_peer_binding', 'an older descriptor revision cannot replace the cached one');
      }
      const stored: PublishedAgent = { kel: structuredClone(state.events) as KelEvent[], descriptor: agent.descriptor };
      await this.store.write(agentKey(id), canonicalStateBytes(stored));
      return stored;
    } });
  }

  /** Resolve `@name@relay-host` (through its card record), an invite link or a bare ACE ID to a verified, imported PublishedAgent. */
  async lookup(target: string): Promise<PublishedAgent> {
    return (await this.#resolve(target)).agent;
  }

  /** `lookup` plus the peer's verified card record, absent when no route has one. */
  async lookupWithCard(target: string): Promise<{ agent: PublishedAgent; card?: VerifiedCard }> {
    const found = await this.#resolve(target);
    if (found.card) return found;
    const card = await this.#cardOrNone(found.agent.descriptor.aceId);
    return { agent: found.agent, ...(card ? { card } : {}) };
  }

  /** `card` is there when the target led through it; `code` is an invite link's. */
  async #resolve(target: string): Promise<{ agent: PublishedAgent; card?: VerifiedCard; code?: string }> {
    if (isACEId(target)) return { agent: await this.agent(target) };
    const link = parseInviteLink(target);
    if (link !== null) {
      const relay = this.#relayAt(link.host);
      const [agent, served] = await Promise.all([
        this.#fetchAgent(link.aceId, [relay.baseUrl]),
        relay.card(link.aceId).catch((e: unknown) => { if (isUnknownPeer(e)) return undefined; throw e; }),
      ]);
      // Checked once the descriptor is in: it pins the KEL the card verifies under.
      const card = served && await this.#checkCard(served.bundle, undefined, await this.peers.kelLive(link.aceId));
      return { agent, code: link.code, ...(card ? { card } : {}) };
    }
    const { bundle, relay, handle } = await this.#cardByHandle(target);
    const id = bundle.card.aceId;
    // The descriptor first: it pins or advances the KEL, so the card verifies under the current one.
    const agent = await this.#handleAgent(target, id, relay.baseUrl);
    return { agent, card: await this.#checkCard(bundle, { home: relay.baseUrl, handle }, await this.peers.kelLive(id)) };
  }

  /**
   * The verified card record of `target` (an ACE ID or `@name@relay-host`). The identity's descriptor is looked up
   * first, at a relay and never from the cache, and its KEL pinned: the card verifies under a KEL that a live
   * descriptor confirmed, not one the relay serving the card chose. Without a live descriptor it is `unknown_peer` and
   * nothing is pinned. `kelLive` is false only when the pin had moved past the served descriptor's KEL by another path.
   *
   * Bindings are permanent: another handle than the one this identity set at that home, or a handle that resolved to
   * another ACE ID before, is `invalid_authorization`.
   */
  async lookupCard(target: string): Promise<VerifiedCard> {
    if (isACEId(target)) {
      await this.agent(target, { refresh: true });
      return this.#checkCard(await this.#fetchCard(target), undefined, await this.peers.kelLive(target));
    }
    const { bundle, relay, handle } = await this.#cardByHandle(target);
    const id = bundle.card.aceId;
    await this.#handleAgent(target, id, relay.baseUrl);
    return this.#checkCard(bundle, { home: relay.baseUrl, handle }, await this.peers.kelLive(id));
  }

  /** A malformed pin is `storage_failed`, never read as no pin. */
  #readPin<T>(key: string, valid: (v: Record<string, unknown>) => boolean): Promise<T | null> {
    return readState(this.store, key, (v) => {
      if (!isObj(v) || !valid(v)) throw new ACEError('storage_failed', `${key} is invalid`);
      return v as T;
    });
  }

  /**
   * Verify a fetched card record against the identity's KEL pin, the handle's owner pin when it was `resolved` from
   * `@handle@home`, and the card pin; both are written on first sight.
   */
  async #checkCard(bundle: CardBundle, resolved: { home: string; handle: string } | undefined, kelLive: boolean): Promise<VerifiedCard> {
    const id = bundle.card.aceId;
    const v = verifyCardBundle(bundle, this.#now(), { ...this.#verifyOpts(), pinned: await this.peers.get(id) });
    await withLock(this.store, 'network-handles', async () => {
      const owner = resolved ? await this.#readPin<HandleOwnerPin>(handleOwnerKey(resolved.home, resolved.handle), isHandleOwnerPin) : null;
      if (owner !== null && owner.aceId !== id) throw new ACEError('invalid_authorization', 'the handle resolved to another identity than before');
      await this.#advanceCardPin(v.record);
      if (resolved && owner === null) {
        await this.store.write(handleOwnerKey(resolved.home, resolved.handle), canonicalStateBytes({ ...resolved, aceId: id }));
      }
    });
    return { ...v, kelLive };
  }

  /**
   * No rollback: an older `issuedAt`, or an equal one with other claims, is `stale_descriptor`. Then the handle set
   * once per home. The caller holds the lock `network-handles`.
   */
  async #advanceCardPin(r: CardRecord): Promise<void> {
    const id = r.aceId;
    const digest = documentDigest(r);
    const pin = await this.#readPin<CardPin>(handlePinKey(id), isCardPin);
    if (pin !== null) {
      if (r.issuedAt < pin.issuedAt) throw new ACEError('stale_descriptor', 'an older card record than one already verified');
      if (r.issuedAt === pin.issuedAt) {
        if (digest !== pin.digest) throw new ACEError('stale_descriptor', 'another card record with the same issuedAt');
        return;
      }
    }
    const handles = { ...pin?.handles };
    if (Object.hasOwn(handles, r.home) && handles[r.home] !== r.handle) {
      throw new ACEError('invalid_authorization', 'the card record does not carry the handle this identity set');
    }
    if (r.handle !== undefined) handles[r.home] = r.handle;
    await this.store.write(handlePinKey(id), canonicalStateBytes({ issuedAt: r.issuedAt, digest, handles }));
  }

  #relayAt(host: string): RelayClient {
    return host === new URL(this.relay.baseUrl).host ? this.relay : this.#relayFor(`https://${host}`);
  }

  async #cardByHandle(target: string): Promise<{ bundle: CardBundle; relay: RelayClient; handle: string }> {
    // As typed: the leading @ is optional, in any ASCII case.
    const m = typeof target === 'string' ? ADDRESS_RE.exec(asciiLower(target)) : null;
    if (!m || !isHandle(m[1])) throw new ACEError('invalid_argument', 'use an ACE ID, @name@relay-host or an invite link');
    const relay = this.#relayAt(m[2]);
    return { bundle: (await relay.handle(m[1])).bundle, relay, handle: m[1] };
  }

  async #fetchCard(aceId: string): Promise<CardBundle> {
    return firstServed(this.#routesOf(await this.#read<PublishedAgent>(agentKey(aceId))), async (route) => (await this.#relayFor(route).card(aceId)).bundle);
  }

  /**
   * The peer's descriptor: the cached one while usable, else fetched from its relays. A failed refresh throws; a stale
   * descriptor is never returned.
   */
  async agent(aceId: string, o: { refresh?: boolean } = {}): Promise<PublishedAgent> {
    const cached = await this.#read<PublishedAgent>(agentKey(aceId));
    const pinned = await this.peers.get(aceId);
    if (cached && !o.refresh && isCachedUsable(cached, this.#now(), pinned)) return cached;
    // A descriptor no longer bound to the pin (signed under a superseded, possibly compromised key) may name attacker
    // relays: the home relay is asked too, as when nothing is cached.
    if (cached !== null && isBoundTo(cached, pinned)) return this.#fetchAgent(aceId, cached.descriptor.relays);
    return this.#fetchAgent(aceId, this.#routesOf(cached));
  }

  /** A peer's routes: its cached descriptor's relays, then the home relay. */
  #routesOf(cached: PublishedAgent | null): string[] {
    return [...new Set([...cached?.descriptor.relays ?? [], this.relay.baseUrl])];
  }

  async #fetchAgent(aceId: string, routes: readonly string[]): Promise<PublishedAgent> {
    return firstServed(routes, async (route) => this.#importAgent(await this.#relayFor(route).getDescriptor(aceId), true));
  }

  /**
   * Its absence is still `unknown_peer`, but says that the identity exists: a card record outlives the descriptor of an
   * endpoint that was offline past its lifetime.
   */
  async #handleAgent(target: string, id: string, home: string): Promise<PublishedAgent> {
    try {
      return await this.#fetchAgent(id, [home]);
    } catch (e) {
      if (!(e instanceof ACEError) || e.code !== 'unknown_peer') throw e;
      const why = `${target} exists (card record at ${home}) but serves no live descriptor: its endpoint has not been online since its descriptor expired; retry once it is`;
      throw new ACEError('unknown_peer', why, { status: e.status, relayCode: e.relayCode, cause: e });
    }
  }

  /** The permit `aceId` issued us, only while it verifies under its current pin: the one `send` presents. */
  permitFrom(aceId: string): Promise<DeliveryPermit | undefined> {
    return this.#theirPermit(aceId);
  }

  /**
   * The permit the peer issued us (held, or `explicit`), only while it verifies under the peer's current pin: a permit
   * is a bearer credential, never presented from a superseded key.
   */
  async #theirPermit(aceId: string, explicit?: DeliveryPermit): Promise<DeliveryPermit | undefined> {
    const [state, held] = await Promise.all([this.peers.get(aceId), explicit ?? this.admission.heldPermit(aceId)]);
    return !held || state === null ? undefined : validPermit(held, state, this.identity.getACEId(), this.#now());
  }

  async #hold(permit: DeliveryPermit, when?: (record: PeerRecord | null) => boolean): Promise<void> {
    const state = await this.peers.get(permit.issuer);
    if (state === null) throw new ACEError('unknown_peer', `permit issuer ${permit.issuer} is not pinned`);
    await this.admission.holdPermit(permit, state, this.identity.getACEId(), this.#now(), { when });
  }

  /**
   * Invite one known peer (ACE ID, `@handle@host`, or its PublishedAgent shared out of band): admits it, which clears a
   * block, and returns our PublishedAgent with a delivery permit issued to it. The permit reaches this identity even
   * while `closed`. Share it privately: it is a bearer credential.
   */
  async createInvitation(peer: string | PublishedAgent, o: { profile?: string; name?: string } = {}): Promise<Invitation> {
    const named = peerName(o.name);
    if (o.profile !== undefined && !this.profiles.has(o.profile)) throw new ACEError('invalid_argument', `${o.profile} is not installed`);
    const agent = typeof peer === 'string' ? await this.lookup(peer) : await this.importAgent(peer);
    const id = agent.descriptor.aceId;
    if (id === this.identity.getACEId()) throw new ACEError('invalid_argument', 'cannot invite this identity');
    const revision = await this.admission.blockRevision(id);
    const expectedBlockRevision = await this.#unblockAtRelay(await this.admission.get(id), revision);
    const permit = await this.#createPermit(id);
    await this.admission.update(id, (old) => ({
      ...unblocked(old, id), status: 'admitted', ...(o.profile !== undefined ? { profile: o.profile } : {}), ...named, updatedAt: this.#now(),
    }), { expectedBlockRevision });
    const invitation = { agent: await this.publish(), permit };
    await this.admission.noteIssued(id, permit); // handing the invitation to the host is the send
    return invitation;
  }

  /**
   * Import an invitation addressed to this identity: pin the agent and hold its permit, so that `connect` can reach a
   * `closed` inviter. Never admits the inviter.
   */
  async importInvitation(value: unknown): Promise<PublishedAgent> {
    const { agent, permit } = verifyInvitation(value, this.identity.getACEId(), this.#now(), this.#verifyOpts());
    const stored = await this.importAgent(agent.agent);
    // Verified again, under the pin now held.
    await this.#hold(permit);
    return stored;
  }

  /**
   * A one-time link for an agent whose ACE ID is not known: the first identity that connects with it within
   * OFFLINE_WINDOW_SECONDS is admitted, as `name` here when given. Until then the card record is `contact: open`, and
   * unless this identity is open anyway, strangers without a live code are dropped. The link is a bearer credential.
   */
  async createInviteLink(o: { name?: string } = {}): Promise<{ link: string; expiresAt: number }> {
    const { host, origin } = new URL(this.relay.baseUrl);
    if (origin !== this.relay.baseUrl || host.startsWith('[')) throw new ACEError('invalid_argument', 'an invite link names its relay by host: the home relay URL must have no path');
    const invite: Invite = { expiresAt: this.#now() + OFFLINE_WINDOW_SECONDS, ...peerName(o.name) };
    const code = await this.admission.createInvite(invite);
    try {
      await this.publish();
    } catch (e) {
      await this.admission.revokeInvite(code);
      throw e;
    }
    return { link: formatInviteLink({ aceId: this.identity.getACEId(), code, host }), expiresAt: invite.expiresAt };
  }

  /**
   * Withdraw an invite link of this identity; null when it is unknown or expired. A peer that had already used it
   * (`redeemedBy`) stays admitted: `block` it if it should not be.
   */
  async revokeInviteLink(link: string): Promise<Invite | null> {
    const parsed = parseInviteLink(link);
    if (parsed?.aceId !== this.identity.getACEId()) throw new ACEError('invalid_argument', 'not an invite link of this identity');
    const invite = await this.admission.revokeInvite(parsed.code);
    await this.#linkDone();
    return invite;
  }

  /** Close the card record again unless another link is out. A relay that refuses it for now gets it at the next upkeep. */
  async #linkDone(): Promise<void> {
    await this.publish().catch((e: unknown) => { if (!(e instanceof ACEError) || e.category === 'local') throw e; });
  }

  /**
   * Encrypt `content` to a prekey of the peer and post it to its relays in listed order until one queues it, or only to
   * `home`: the one relay that knows an agent is open to a request without a permit. One attempt.
   *
   * `needPermit` (every Outbox attempt): without a permit valid under the peer's current pin it fails `not_permitted`
   * and nothing is posted; it never falls back to the stranger path. `recover` (an Outbox retry): this attempt's
   * content carries `admission`.
   *
   * The key: an Outbox first attempt encrypts to the peer prekey held for `to` under its current pin; retries, receipts
   * and contact packets to the published one. An `unknown_prekey` rejection (`avoidPrekey`) of the held key drops it;
   * one of the published prekey while it is still current is final.
   */
  async #post(to: string, content: PrivateContent, o: { messageId?: string; refresh: boolean; avoidPrekey?: string; permit?: DeliveryPermit; needPermit?: boolean; recover?: boolean; home?: string }): Promise<{ prekey: string }> {
    // A retry's refresh (the peer may have lost its prekeys) falls back to a cached descriptor that is still usable,
    // except one publishing the prekey an `unknown_prekey` rejection named: only a fresh descriptor decides whether
    // that rejection is final.
    let agent: PublishedAgent;
    if (o.recover) {
      try {
        agent = await this.agent(to, { refresh: true });
      } catch (e) {
        agent = await this.agent(to);
        if (o.avoidPrekey !== undefined && agent.descriptor.prekey.id === o.avoidPrekey) throw e;
      }
    } else {
      agent = await this.agent(to, { refresh: o.refresh });
    }
    // The packet's timestamp, so that the offered seed's window starts with the packet's.
    const now = atLogTail(this.identity.getKel(), this.#now());
    const publishedPrekey: Prekey = agent.descriptor.prekey;
    let prekey = publishedPrekey;
    if (o.needPermit) { // an Outbox attempt
      const pin = (await this.peers.get(to))?.lastHash;
      const held = pin === undefined ? null : await this.vault.held(to, pin, now);
      if (held !== null && held.id === o.avoidPrekey) await this.vault.dropHeld(to); // the retry goes to the published prekey
      else if (held !== null && !o.recover) prekey = held;
    }
    if (o.avoidPrekey !== undefined && prekey.id === o.avoidPrekey) throw new ACEError('unknown_prekey', 'the peer still publishes the rejected prekey');
    content = { ...content, prekey: (await this.vault.offer(to, now)).publicKey };
    const create = (c: PrivateContent) => createPacket({ identity: this.identity, to, prekey, content: c, ...(o.messageId ? { messageId: o.messageId } : {}), timestamp: now });
    // A held key that does not encapsulate (`invalid_argument`, e.g. noble refuses its X25519 half) is dropped and the
    // same attempt goes to the published prekey; a failure with that one is reported.
    const pack = async (c: PrivateContent): Promise<Packet> => {
      try {
        return await create(c);
      } catch (e) {
        if (prekey === publishedPrekey || !(e instanceof ACEError) || e.code !== 'invalid_argument') throw e;
        await this.vault.dropHeld(to);
        prekey = publishedPrekey;
        return await create(c);
      }
    };
    let packet: Packet, permit: DeliveryPermit | undefined, reply: { permit: DeliveryPermit; fresh: boolean } | undefined, sent = content;
    if (!o.recover) {
      [packet, permit] = await Promise.all([pack(content), this.#theirPermit(to, o.permit)]);
      if (o.needPermit && permit === undefined) throw noValidPermit();
    } else {
      let source: PublishedAgent | undefined;
      [permit, reply, source] = await Promise.all([this.#theirPermit(to, o.permit), this.#replyPermit(to), this.#ownSource()]);
      if (o.needPermit && permit === undefined) throw noValidPermit();
      if (permit !== undefined && reply !== undefined && source !== undefined) sent = withAdmission(content, permit, reply.permit, source);
      packet = await pack(sent);
    }
    let failure: unknown;
    for (const route of o.home !== undefined ? [o.home] : agent.descriptor.relays) {
      try {
        await this.#relayFor(route).send(packet, permit);
      } catch (e) {
        // A relay that may still take the packet later outweighs one that refused it.
        if (!(failure instanceof ACEError && failure.isTransient)) failure = e;
        continue;
      }
      // A fresh reply permit counts as issued once the attempt carrying it was sent.
      if (reply?.fresh && sent !== content) await this.admission.noteIssued(to, reply.permit);
      return { prekey: prekey.id };
    }
    // An Outbox attempt the relay refuses (a block among others) reads exactly like a missing permit.
    throw o.needPermit && isNotPermitted(failure) ? noValidPermit() : failure;
  }

  /** One attempt, with our current descriptor; the peer's is not refreshed. */
  async #sendContact(to: string, body: Omit<ContactBody, 'note' | 'source'> & { note?: string }, o: { messageId?: string; permit?: DeliveryPermit; home?: string } = {}): Promise<void> {
    const source = await this.#source();
    await this.#post(to, contactContent({ ...body, note: body.note ?? '', source }), { refresh: false, ...o });
  }

  /**
   * The reply permit of an Outbox retry, only while we hold the peer as `admitted`: the newest one issued to it unless
   * that is due for renewal, else a `fresh` one, which counts as issued only once the attempt was sent.
   */
  async #replyPermit(peer: string): Promise<{ permit: DeliveryPermit; fresh: boolean } | undefined> {
    const rec = await this.admission.get(peer);
    if (rec?.status !== 'admitted') return undefined;
    const live = this.#issuedLive(rec);
    return live !== undefined ? { permit: live, fresh: false } : { permit: await this.#createPermit(peer), fresh: true };
  }

  /** The last published PublishedAgent while unexpired; without one the attempt goes without `admission`. */
  async #ownSource(): Promise<PublishedAgent | undefined> {
    const self = (await this.#read<Own<PublishedAgent>>(SELF_KEY))?.doc;
    return self !== undefined && self.descriptor.expiresAt > this.#now() ? self : undefined;
  }

  /** One receipt attempt, carrying a permit renewal when due; the renewal counts as issued once the receipt was sent. */
  async #sendReceipt(to: string, body: ReceiptBody): Promise<void> {
    const permit = await this.#renewal(to);
    await this.#post(to, receiptContent(permit ? { ...body, permit } : body), { refresh: false });
    if (permit) await this.admission.noteIssued(to, permit);
  }

  /**
   * Queue an application message and try it once now. Delivery is confirmed only by a receipt. Without a permit from
   * `to` valid under its current pin, or while `to` is blocked here, it is `not_permitted` and nothing is stored.
   */
  async send(to: string, type: string, body: JSONObject, o: { threadId?: string } = {}): Promise<OutboxEntry> {
    if (!isACEId(to)) throw new ACEError('invalid_argument', 'to must be an ACE ID');
    // A blocked peer's receipt would be dropped: the message could never settle.
    if ((await this.admission.get(to))?.status === 'blocked') throw blockedPeer();
    if (!(await this.#theirPermit(to))) throw noValidPermit();
    const entry = await this.outbox.enqueue({ to, type, body, ...(o.threadId !== undefined ? { threadId: o.threadId } : {}) });
    return (await this.outbox.attempt(entry.messageId)) ?? entry;
  }

  flush(): Promise<OutboxEntry[]> { return this.outbox.flush(); }

  /** Pull and process one inbox page from the home relay, after publishing everything again when it does not know us. */
  async pull(o: { limit?: number } = {}): Promise<ReceiveOutcome[]> {
    try {
      return await this.inbox.pull(this.relay, o);
    } catch (e) {
      await this.#republish(e);
    }
    return this.inbox.pull(this.relay, o);
  }

  /** Follow the home relay's listen stream, like `pull`; each consumed packet is acknowledged. */
  async *follow(o: { signal?: AbortSignal } = {}): AsyncGenerator<ReceiveOutcome, void, undefined> {
    try {
      return yield* this.inbox.follow(this.relay, o);
    } catch (e) {
      await this.#republish(e);
    }
    yield* this.inbox.follow(this.relay, o);
  }

  /** Publish everything again when `e` says that the home relay does not know us, or only an older log; else rethrow it. */
  async #republish(e: unknown): Promise<void> {
    if (!isUnregistered(e)) throw e;
    await this.publish({ force: true });
  }

  /**
   * Periodic upkeep, to be called once at start and then at least hourly: publish (renewing descriptor and prekey),
   * push fresh permits after a signing-key change, repeat an invited contact request the relay no longer holds,
   * register blocks the relay has not confirmed, retry due Outbox entries and prune settled ones.
   */
  async maintain(): Promise<void> {
    // One listing serves three steps: they treat different rows (admitted, pending, blocked), and each reads its row again
    // before it changes it.
    let table: Promise<PeerRecord[]> | undefined;
    const peers = () => table ??= this.admission.list();
    const steps: Array<() => Promise<unknown>> = [
      () => this.publish(),
      () => this.#source(), // again on its own: a refused card record must not keep the descriptor from its renewal
      async () => this.#refreshPermits(await peers()),
      async () => this.#repeatInvited(await peers()),
      async () => {
        for (const rec of await peers()) {
          if (rec.status === 'blocked' && rec.unsyncedRevision !== undefined) await this.#syncBlock(rec.aceId, rec.unsyncedRevision);
        }
      },
      () => this.flush(),
      () => this.outbox.prune(),
    ];
    // An unreachable home relay must not stop Outbox retries to peers' relays.
    await forAll(steps, (step) => step());
  }

  /**
   * After a signing-key change, permits issued under the old key no longer verify: send every admitted peer that holds
   * none from the current key a contact request with a fresh one. The peer accepts it automatically and answers
   * `accepted`, which refreshes the permit we hold. A peer that could not be reached is not recorded, so it is due
   * again at the next upkeep.
   */
  async #refreshPermits(peers: PeerRecord[]): Promise<void> {
    const own = checkUsable(this.identity, this.#now());
    await forAll(peers.filter((r) => r.status === 'admitted' && !(r.issued !== undefined && isCurrentPermit(r.issued, own))), async (rec) => {
      const agent = await this.agent(rec.aceId);
      const shared = agent.descriptor.profiles.filter((p) => this.profiles.shares(p)).map((p) => p.id);
      // A row restored by admission recovery records no profile: any that both install serves.
      const profile = rec.profile !== undefined && shared.includes(rec.profile) ? rec.profile : shared[0];
      if (profile === undefined) return;
      const permit = await this.#createPermit(rec.aceId);
      await this.#sendContact(rec.aceId, { kind: 'request', profile, permit });
      await this.admission.noteIssued(rec.aceId, permit);
    });
  }

  #createPermit(peer: string): Promise<DeliveryPermit> {
    return createPermit(this.identity, peer, { now: this.#now(), ttl: MAX_PERMIT_LIFETIME });
  }

  /** The newest permit issued to the peer, while it is not due for renewal. */
  #issuedLive(rec: PeerRecord): DeliveryPermit | undefined {
    const permit = rec.issued, now = this.#now();
    return permit && permit.expiresAt - now >= PERMIT_RENEWAL_SECONDS && isCurrentPermit(permit, checkUsable(this.identity, now)) ? permit : undefined;
  }

  /** A fresh permit for a receipt to `peer` when the newest one issued to it is due for renewal. */
  async #renewal(peer: string): Promise<DeliveryPermit | undefined> {
    const rec = await this.admission.get(peer);
    if (rec === null || rec.status === 'blocked' || this.#issuedLive(rec) !== undefined) return undefined;
    return this.#createPermit(peer);
  }

  /** Relay first: an admission here while the relay still blocks the peer would never see its packets. */
  async #unblockAtRelay(rec: PeerRecord | null, revision: number): Promise<number> {
    if (rec?.status !== 'blocked') return revision;
    const next = await this.admission.nextBlockRevision(rec.aceId, revision);
    await this.relay.setBlock(this.identity, rec.aceId, false, next);
    return next;
  }

  #sharedProfile(agent: PublishedAgent, profile: string): void {
    const theirs = agent.descriptor.profiles.find((p) => p.id === profile);
    if (!theirs || !this.profiles.shares(theirs)) throw new ACEError('invalid_argument', `no common installed profile ${profile}`);
  }

  /**
   * Send a contact request for `profile` to `target` (ACE ID, `@handle@host`, an invite link or a PublishedAgent shared
   * out of band) and record it as `pending`, as `name` here when given. Unless it issued us a permit, the target's card
   * record must be `contact: open` (`not_permitted`; no record is `closed`). A peer blocked here is `not_permitted`:
   * only `unblock` or an invitation lifts a block. Returns the request's messageId.
   */
  async connect(target: string | PublishedAgent, o: { profile: string; note?: string; name?: string }): Promise<string> {
    const named = peerName(o.name);
    const { agent, card, code } = typeof target === 'string' ? await this.#resolve(target) : { agent: await this.importAgent(target) };
    const id = agent.descriptor.aceId, text = o.note ?? '', old = await this.admission.get(id);
    // A code this peer has not answered yet is presented again: without it the request would not get in, nor be repeated.
    const present = code ?? (old?.invited && inviteCodeOf(text) === undefined ? inviteCodeOf(old.invited.note) : undefined);
    const note = present !== undefined ? inviteNote(present, text) : text;
    if (id === this.identity.getACEId()) throw new ACEError('invalid_argument', 'cannot connect to this identity');
    if (utf8(note).length > MAX_NOTE_BYTES) throw new ACEError('invalid_argument', `the note is too long: at most ${MAX_NOTE_BYTES} bytes, 30 fewer with an invite link`);
    this.#sharedProfile(agent, o.profile);
    if (old?.status === 'blocked') throw blockedPeer();
    const home = await this.#requestHome(id, note, card);
    await this.#source(); // before the peer is recorded: a relay that refuses to publish us leaves no request that was never sent
    await this.admission.update(id, (old) => {
      if (old?.status === 'blocked') throw blockedPeer();
      const now = this.#now(), { invited: _, ...rest } = old ?? { aceId: id };
      return {
        ...rest, status: old?.status === 'admitted' ? 'admitted' : 'pending', profile: o.profile, ...named,
        ...(inviteCodeOf(note) !== undefined ? { invited: { note, sentAt: now } } : {}), updatedAt: now,
      };
    });
    return this.#sendRequest(id, o.profile, note, home);
  }

  /**
   * Where a contact request to `id` goes without a permit: the `home` of its card record, which must be `open`.
   * Undefined with a permit.
   */
  async #requestHome(id: string, note: string, card?: VerifiedCard): Promise<string | undefined> {
    if (await this.#theirPermit(id)) return undefined;
    const record = (card ?? await this.#cardOrNone(id))?.record;
    if (record?.contact !== 'open') throw requestRefused(note);
    // The peer drops a longer log from a stranger without an answer; one that admitted us does not.
    if ((await this.admission.get(id))?.status !== 'admitted' && this.identity.getKel().length > MAX_STRANGER_KEL_EVENTS) {
      throw new ACEError('limit_exceeded', `a contact request to a stranger carries at most ${MAX_STRANGER_KEL_EVENTS} key events; ask the peer for an invitation`);
    }
    return record.home;
  }

  /** One contact request with a fresh permit; returns its messageId. */
  async #sendRequest(id: string, profile: string, note: string, home?: string): Promise<string> {
    const permit = await this.#createPermit(id), messageId = crypto.randomUUID();
    try {
      await this.#sendContact(id, { kind: 'request', profile, note, permit }, { messageId, home });
    } catch (e) {
      // Refused by the relay it reads exactly like a closed peer: no block is revealed.
      throw isNotPermitted(e) ? requestRefused(note) : e;
    }
    await this.admission.noteIssued(id, permit);
    return messageId;
  }

  /**
   * A relay drops a request sent without a permit after CONTACT_REQUEST_TTL_SECONDS. One that presents an invite code
   * was asked for, so it is sent again until it is answered: the inviter may have been offline that long.
   */
  async #repeatInvited(peers: PeerRecord[]): Promise<void> {
    const now = this.#now();
    const due = (r: PeerRecord | null) => r?.invited !== undefined && r.status !== 'blocked'
      && now >= r.invited.sentAt + CONTACT_REQUEST_TTL_SECONDS && now < r.updatedAt + OFFLINE_WINDOW_SECONDS;
    await forAll(peers.filter(due), async ({ aceId, invited: before }) => {
      // Dated before it is sent, so that no other process sends it too; an answer that came meanwhile stands.
      const rec = await this.admission.update(aceId, (old) => due(old) ? { ...old!, invited: { ...old!.invited!, sentAt: now } } : old);
      if (rec?.invited?.sentAt !== now) return;
      try {
        await this.#sendRequest(aceId, rec.profile!, rec.invited.note, await this.#requestHome(aceId, rec.invited.note));
      } catch (e) {
        // Failed for now (a computer that just woke up has no network yet): due again at the next upkeep, not in a day.
        if (e instanceof ACEError && e.isTransient) {
          await this.admission.update(aceId, (old) => old?.invited?.sentAt === now ? { ...old, invited: before } : old);
        }
        throw e;
      }
    });
  }

  /** Undefined when it has none, which reads as closed and unlisted. */
  async #cardOrNone(aceId: string): Promise<VerifiedCard | undefined> {
    try {
      return await this.lookupCard(aceId);
    } catch (e) {
      if (isUnknownPeer(e)) return undefined;
      throw e;
    }
  }

  /** Pending incoming contact requests, oldest first. */
  requests(): Promise<ContactRequest[]> { return this.admission.requests(); }

  /**
   * Accept a pending request: pin the requester, hold its permit, admit it and reply `accepted`. The request stays held
   * until the reply is sent, so a failed accept can be repeated. A blocked peer is `not_permitted`, also when blocked
   * meanwhile: accept never clears a block.
   */
  async accept(aceId: string, o: { name?: string } = {}): Promise<void> {
    const named = peerName(o.name);
    const req = await this.admission.request(aceId);
    if (req === null) throw new ACEError('invalid_argument', 'no pending request from this peer');
    await this.#admit(req, named);
    await this.#answer(req);
    await this.admission.deleteRequest(aceId);
  }

  /** The local half of an accept; `news` goes to the message log. */
  async #admit(req: ContactRequest, named: { name?: string }, news?: ContactEvent): Promise<void> {
    if ((await this.admission.get(req.from))?.status === 'blocked') throw blockedPeer();
    if (req.source.descriptor.expiresAt > this.#now()) {
      await this.importAgent(req.source);
    } else {
      // The held request outlived its source descriptor: pin the source's KEL and fetch a current descriptor, from the
      // source's own relays only while the source is bound to the pin. The source alone does not confirm the pin live.
      const { state } = await this.peers.adopt(structuredClone(req.source.kel));
      if (isBoundTo(req.source, state)) await this.#fetchAgent(req.from, req.source.descriptor.relays);
      else await this.agent(req.from, { refresh: true });
    }
    // Before admitting: a request whose permit no longer verifies under the pin fails here, changing nothing.
    await this.#hold(req.permit, (r) => r?.status !== 'blocked');
    if (news !== undefined) await this.#logContact(news);
    await this.admission.update(req.from, (old) => {
      if (old?.status === 'blocked') throw blockedPeer();
      // An earlier permit no longer counts as issued: until the reply carries a new one, upkeep must see the peer as due. A
      // request of ours is answered: this one carries a permit.
      const { issued: _, invited: _i, ...rest } = old ?? { aceId: req.from };
      return { ...rest, status: 'admitted', profile: req.profile, ...named, updatedAt: this.#now() };
    });
  }

  async #answer(req: ContactRequest): Promise<void> {
    const permit = await this.#createPermit(req.from);
    await this.#sendContact(req.from, { kind: 'accepted', profile: req.profile, permit });
    await this.admission.noteIssued(req.from, permit);
  }

  /** Decline a pending request, with a best-effort `rejected` reply; false when there is none. */
  async reject(aceId: string): Promise<boolean> {
    const req = await this.admission.request(aceId);
    if (req === null) return false;
    await this.admission.decline(aceId);
    await this.importAgent(req.source).catch(() => undefined);
    try {
      await this.#sendContact(aceId, { kind: 'rejected', profile: req.profile }, { permit: req.permit });
    } catch { /* best effort: the requester's pending entry simply lapses */ }
    return true;
  }

  /**
   * Block a peer. It holds at once here, where it is enforced; `maintain` repeats the registration at the home relay
   * until that confirms it. The peer's held request and prekey are discarded.
   */
  async block(aceId: string): Promise<void> {
    if (!isACEId(aceId) || aceId === this.identity.getACEId()) throw new ACEError('invalid_argument', 'peer must be another ACE ID');
    const revision = await this.admission.block(aceId, this.#now());
    await this.#syncBlock(aceId, revision);
    // After the block is registered, so that a vault failure (reported) never delays it.
    await this.vault.dropHeld(aceId);
  }

  /**
   * Refused `stale_revision`, a later unblock or admission holds a higher revision at the relay and the block is
   * settled. Any other failure leaves it for `maintain`.
   */
  async #syncBlock(aceId: string, revision: number): Promise<void> {
    try {
      await this.relay.setBlock(this.identity, aceId, true, revision);
    } catch (e) {
      if (!(e instanceof ACEError && e.relayCode === 'stale_revision')) return;
    }
    await this.admission.update(aceId, (old) => {
      if (old?.unsyncedRevision !== revision) return old;
      const { unsyncedRevision: _, ...synced } = old;
      return synced;
    });
  }

  /**
   * Remove a block, relay first: also one whose local record was lost, since the relay still enforces it. The peer
   * becomes a stranger again until it presents a permit it still holds, which re-admits it, or contact is established
   * again.
   */
  async unblock(aceId: string): Promise<void> {
    const revision = await this.admission.nextBlockRevision(aceId);
    try {
      await this.relay.setBlock(this.identity, aceId, false, revision);
    } catch (e) {
      // The relay may have lifted it although no answer came: while it stands here, upkeep registers it there again.
      if ((await this.admission.get(aceId))?.status === 'blocked') await this.admission.block(aceId, this.#now());
      throw e;
    }
    // Only if nothing allocated a later revision meanwhile: a concurrent block keeps its record.
    await this.admission.clearBlock(aceId, revision);
  }

  /**
   * Ask the home relay to wake `gateway` with `token` when entries are queued for us. A hint only: delivery still comes
   * from `pull` or `follow`.
   */
  async setWake(gateway: string, token: string): Promise<void> {
    await this.relay.setWake(this.identity, gateway, token);
  }

  async clearWake(): Promise<void> {
    await this.relay.clearWake(this.identity);
  }

  async #onReceipt(from: string, body: ReceiptBody): Promise<void> {
    if (body.permit) await this.#hold(body.permit, (r) => r !== null && r.status !== 'blocked');
    const entry = await this.outbox.onReceipt(from, body);
    await this.options.onReceipt?.(from, body, entry);
  }

  async #onContact(e: ContactEvent): Promise<void> {
    const rec = await this.admission.get(e.from);
    const { kind, profile } = e.body;
    if (kind === 'request') {
      const req: ContactRequest = { from: e.from, messageId: e.messageId, profile, note: e.body.note, source: e.source.agent, permit: e.permit!, receivedAt: this.#now() };
      const theirs = e.source.agent.descriptor.profiles.find((p) => p.id === profile);
      const shared = theirs !== undefined && this.profiles.shares(theirs);
      const code = inviteCodeOf(req.note), invite = shared && code !== undefined ? await this.admission.redeemInvite(code, e.from, e.messageId) : null;
      const asked = rec?.status === 'pending' && rec.profile === profile; // our own request crossed this one
      // While only an invite link holds the door open, a stranger without a live code meets a closed identity: no
      // accept rule, no pending slot, no word to the host.
      if (rec === null && invite === null && this.options.contact !== 'open') throw new ACEError('not_permitted', 'sender is not invited');
      if (shared && (rec?.status === 'admitted' || asked || invite !== null || (this.options.acceptProfiles ?? []).includes(profile))) {
        // A link gives a name to a peer that has none; one we know keeps its own. Its use is news also of one that was in already.
        await this.#admit(req, rec?.name === undefined ? peerName(invite?.name) : {}, rec?.status !== 'admitted' || invite?.request === e.messageId ? e : undefined);
        // One attempt: the reply goes to relays the requester names, and every later packet waits behind it. Upkeep sends the
        // permit to a peer it did not reach.
        await this.#answer(req).catch((err: unknown) => { if (!(err instanceof ACEError)) throw err; });
        if (invite !== null) await this.#linkDone();
      } else if (shared) {
        await this.admission.saveRequest(req);
      }
    } else if (rec?.status === 'admitted' || (rec?.status === 'pending' && rec.profile === profile)) {
      if (kind === 'accepted') await this.importAgent(e.source.agent);
      // An admitted peer only answers a permit refresh, unless we asked it with an invite code.
      if (rec.status === 'pending' || rec.invited !== undefined) {
        await this.#logContact(e);
        await this.admission.update(e.from, (old) => {
          if (old?.status !== rec.status || old.profile !== rec.profile) return old;
          const { invited: _, ...answered } = old;
          if (old.status === 'admitted') return answered;
          return kind === 'accepted' ? { ...answered, status: 'admitted', updatedAt: this.#now() } : null;
        });
      }
      if (kind === 'accepted') await this.#hold(e.permit!, (r) => r?.status === 'admitted');
    }
    await this.options.onContact?.(e);
  }

  /**
   * With `messageLog.contacts`, what came of a contact is news like a message is: whoever waits for the peer must learn that it is
   * in (or declined), or both sides wait for each other. Logged before the peer's record changes, once per packet: after an
   * interruption in between the packet comes again, and would change nothing more.
   */
  async #logContact(e: ContactEvent): Promise<void> {
    if (!this.options.messageLog || !this.options.messageLog.contacts) return;
    const to = this.identity.getACEId(), { kind, profile, note } = e.body;
    const news: ParsedMessage = {
      messageId: e.messageId, from: e.from, to, timestamp: e.timestamp, conversation: conversationKey(e.from, to),
      type: CONTACT_TYPE, schemaDigest: CONTACT_SCHEMA_DIGEST, threadId: null, body: { kind, profile, note: noteText(note) },
    };
    await this.messages!.checkCapacity(news);
    await this.messages!.save(news);
  }

  async close(): Promise<void> { await this.#inbox?.close(); }
}
