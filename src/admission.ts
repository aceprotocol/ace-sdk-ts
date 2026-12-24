import { canonicalStateBytes, isACEId, isMessageId, isObj, isPlainText, nowOf, sha256Hex, wireInt } from './encoding.js';
import { CONTACT_REQUEST_TTL_SECONDS, MAX_PENDING_CONTACT_REQUESTS, OFFLINE_WINDOW_SECONDS } from './limits.js';
import { validPermit, verifyPermit, type DeliveryPermit, type PublishedAgent } from './descriptor.js';
import { ACEError } from './errors.js';
import { newInviteCode } from './invite-link.js';
import type { Signer } from './kel.js';
import { readAll, readState, withLock, type ACEStore } from './store.js';

/** `pending`: we sent a contact request; `admitted`: contact accepted in either direction; `blocked`: refused. */
export type PeerStatus = 'pending' | 'admitted' | 'blocked';

export interface PeerRecord {
  aceId: string;
  status: PeerStatus;
  /** This identity's own name for the peer: never sent, and nothing the peer says changes it. */
  name?: string;
  /** The profile the relationship was opened for; absent on a row restored by admission recovery. */
  profile?: string;
  /** Until the peer answers it: the note of our request that presents an invite code, and when it was last sent. */
  invited?: { note: string; sentAt: number };
  /**
   * The newest permit we issued to the peer, recorded once the packet carrying it was sent. An Outbox retry presents it
   * again as its reply permit while it is valid.
   */
  issued?: DeliveryPermit;
  /**
   * While a local block is not yet registered at the relay: the revision allocated for it, which every retry sends
   * unchanged.
   */
  unsyncedRevision?: number;
  /** When the status last changed; a `pending` entry lapses OFFLINE_WINDOW_SECONDS after it. */
  updatedAt: number;
}

/** An invite link that awaits its peer, or the one that redeemed it, until `expiresAt`. Its code is kept as a digest only. */
export interface Invite { expiresAt: number; name?: string; redeemedBy?: string }
/**
 * `request`: the messageId of the request that redeemed it. `over`: the peer that did was sent a permit of ours,
 * declined or blocked. That is an end, never derived from the peer's record: what becomes of the peer later opens no
 * door again.
 */
type KeptInvite = Invite & { request?: string; over?: true };

export interface ContactRequest {
  from: string;
  messageId: string;
  profile: string;
  note: string;
  source: PublishedAgent;
  permit: DeliveryPermit;
  receivedAt: number;
}

const peerKey = (id: string) => `admission/peers/${sha256Hex(id)}.json`;
const requestKey = (id: string) => `admission/requests/${sha256Hex(id)}.json`;
const heldKey = (id: string) => `admission/permits/${sha256Hex(id)}.json`;
const revisionKey = (id: string) => `admission/block-revisions/${sha256Hex(id)}.json`;
const inviteKey = (code: string) => `admission/invites/${sha256Hex(code)}.json`;
const STATUSES: ReadonlySet<unknown> = new Set(['pending', 'admitted', 'blocked']);

/** A malformed record is `storage_failed`, never treated as absent or admitted. */
function checkRecord(v: unknown, aceId: string): PeerRecord {
  const ok = isObj(v) && v.aceId === aceId && STATUSES.has(v.status) && wireInt(v.updatedAt) !== null
    && (v.profile === undefined || typeof v.profile === 'string') && (v.name === undefined || typeof v.name === 'string')
    && (v.issued === undefined || (isObj(v.issued) && v.issued.subject === aceId && wireInt(v.issued.expiresAt) !== null
      && isObj(v.issued.signature) && wireInt(v.issued.signature.seq) !== null))
    && (v.invited === undefined || (isObj(v.invited) && typeof v.invited.note === 'string' && wireInt(v.invited.sentAt) !== null))
    && (v.unsyncedRevision === undefined || (v.status === 'blocked' && wireInt(v.unsyncedRevision) !== null));
  if (!ok) throw new ACEError('storage_failed', 'admission record is invalid');
  return v as unknown as PeerRecord;
}

function checkRequest(v: unknown, key: string): ContactRequest {
  const ok = isObj(v) && isACEId(v.from) && requestKey(v.from) === key && isMessageId(v.messageId)
    && typeof v.profile === 'string' && typeof v.note === 'string' && isObj(v.source) && isObj(v.source.descriptor)
    && isObj(v.permit) && wireInt(v.receivedAt) !== null;
  if (!ok) throw new ACEError('storage_failed', `${key} is not a valid contact request`);
  return v as unknown as ContactRequest;
}

function checkInvite(v: unknown, key: string): KeptInvite {
  const ok = isObj(v) && wireInt(v.expiresAt) !== null && (v.name === undefined || typeof v.name === 'string')
    && (v.redeemedBy === undefined ? v.request === undefined && v.over === undefined : isACEId(v.redeemedBy) && isMessageId(v.request))
    && (v.over === undefined || v.over === true);
  if (!ok) throw new ACEError('storage_failed', `${key} is not a valid invite`);
  return v as unknown as KeptInvite;
}

export const MAX_PEER_NAME_LENGTH = 64;

/**
 * The part of a record that holds a local name for a peer (`invalid_argument`); empty without one, so that a name
 * already there stays.
 */
export function peerName(name?: string): { name?: string } {
  if (name === undefined) return {};
  if (!isPlainText(name, 1, MAX_PEER_NAME_LENGTH)) throw new ACEError('invalid_argument', `a name is 1-${MAX_PEER_NAME_LENGTH} characters without control characters`);
  return { name };
}

/**
 * The local admission table: which peers may deliver to this identity, the permits exchanged with them, blocks and
 * pending incoming requests (lock `admission`). Only local decisions change it: a remote packet never does, except the
 * `accepted` answer to a request this identity sent, a request presenting an invite code it issued, and a packet
 * presenting a permit it issued.
 */
export class AdmissionBook {
  readonly #store: ACEStore;
  readonly #clock?: () => number;
  readonly #maxRequests: number;
  /** `maxRequests`: held incoming contact requests. */
  constructor(store: ACEStore, o: { clock?: () => number; maxRequests?: number } = {}) {
    this.#store = store;
    this.#clock = o.clock;
    this.#maxRequests = o.maxRequests ?? MAX_PENDING_CONTACT_REQUESTS;
  }

  /** The peer's record; null for a stranger, and for a `pending` entry that has lapsed. */
  async get(aceId: string): Promise<PeerRecord | null> {
    if (!isACEId(aceId)) throw new ACEError('invalid_argument', 'aceId must be an ACE ID');
    const r = await readState(this.#store, peerKey(aceId), (v) => checkRecord(v, aceId));
    return r === null || this.#lapsed(r) ? null : r;
  }

  #lapsed(r: PeerRecord): boolean {
    return r.status === 'pending' && nowOf(this.#clock) >= r.updatedAt + OFFLINE_WINDOW_SECONDS;
  }

  /** Read-modify-write; `expectedBlockRevision` refuses a decision that a block change overtook (`not_permitted`). */
  async update(aceId: string, fn: (old: PeerRecord | null) => PeerRecord | null, o: { expectedBlockRevision?: number } = {}): Promise<PeerRecord | null> {
    return withLock(this.#store, 'admission', async () => {
      if (o.expectedBlockRevision !== undefined && await this.blockRevision(aceId) !== o.expectedBlockRevision) {
        throw new ACEError('not_permitted', 'the peer block changed during this admission');
      }
      const next = fn(await this.get(aceId));
      if (next === null) await this.#store.delete(peerKey(aceId));
      else await this.#store.write(peerKey(aceId), canonicalStateBytes(next));
      return next;
    });
  }

  async list(): Promise<PeerRecord[]> {
    const out: PeerRecord[] = [];
    for (const [key, d] of await readAll(this.#store, 'admission/peers/')) {
      if (!isObj(d) || !isACEId(d.aceId) || peerKey(d.aceId) !== key) throw new ACEError('storage_failed', `${key} is invalid`);
      const r = checkRecord(d, d.aceId);
      if (!this.#lapsed(r)) out.push(r);
    }
    return out;
  }

  /**
   * Verify `value` as a permit `issuer` (its current pin) issued to `subject` (us) and hold it, in the one slot per
   * issuer. The held permit is kept instead only while it is newer by `issuedAt` and still verifies, so a permit from a
   * superseded key never shadows a valid one. Holding a permit lets us reach the issuer and never admits it. `when`
   * makes it conditional on the issuer's record, checked under the same lock. Returns the verified permit.
   */
  async holdPermit(value: unknown, issuer: Signer, subject: string, now: number, o: { when?: (record: PeerRecord | null) => boolean } = {}): Promise<DeliveryPermit> {
    const permit = verifyPermit(value, issuer, subject, now);
    await withLock(this.#store, 'admission', async () => {
      if (o.when !== undefined && !o.when(await this.get(permit.issuer))) return;
      const old = await this.heldPermit(permit.issuer);
      if (old === null || !(old.issuedAt > permit.issuedAt && validPermit(old, issuer, subject, now))) {
        await this.#store.write(heldKey(permit.issuer), canonicalStateBytes(permit));
      }
    });
    return permit;
  }

  /** The permit held from `aceId`, not verified: do so under the issuer's current pin. */
  async heldPermit(aceId: string): Promise<DeliveryPermit | null> {
    if (!isACEId(aceId)) throw new ACEError('invalid_argument', 'aceId must be an ACE ID');
    return readState(this.#store, heldKey(aceId), (p) => {
      if (!isObj(p) || p.issuer !== aceId || wireInt(p.issuedAt) === null || wireInt(p.expiresAt) === null) throw new ACEError('storage_failed', 'held permit is invalid');
      return p as unknown as DeliveryPermit;
    });
  }

  /** Hold an incoming contact request: one per sender (a newer one replaces it), the oldest evicted when full. */
  async saveRequest(r: ContactRequest): Promise<void> {
    await withLock(this.#store, 'admission', async () => {
      // A block deletes the held request under this same lock: a receive that started earlier must not recreate it.
      if ((await this.get(r.from))?.status === 'blocked') return;
      for (const [key, v] of await readAll(this.#store, 'admission/requests/')) if (this.#expired(checkRequest(v, key))) await this.#store.delete(key);
      const held = (await this.requests()).filter((x) => x.from !== r.from);
      while (held.length >= this.#maxRequests) await this.deleteRequest(held.shift()!.from);
      await this.#store.write(requestKey(r.from), canonicalStateBytes(r));
    });
  }

  #expired(r: ContactRequest): boolean {
    return nowOf(this.#clock) >= r.receivedAt + CONTACT_REQUEST_TTL_SECONDS;
  }

  /**
   * Whether `r` still needs a decision: a peer admitted with a permit issued to it has its answer, however it got it.
   */
  async #open(r: ContactRequest): Promise<boolean> {
    const rec = await this.get(r.from);
    return !this.#expired(r) && !(rec?.status === 'admitted' && rec.issued !== undefined);
  }

  async request(aceId: string): Promise<ContactRequest | null> {
    const key = requestKey(aceId);
    const r = await readState(this.#store, key, (v) => checkRequest(v, key));
    return r !== null && await this.#open(r) ? r : null;
  }

  /** The held requests that still need a decision, oldest first. */
  async requests(): Promise<ContactRequest[]> {
    const held = (await readAll(this.#store, 'admission/requests/')).map(([key, v]) => checkRequest(v, key));
    const open = await Promise.all(held.map((r) => this.#open(r)));
    return held.filter((_, i) => open[i]).sort((a, b) => a.receivedAt - b.receivedAt || (a.from < b.from ? -1 : 1));
  }

  async deleteRequest(aceId: string): Promise<void> {
    await this.#store.delete(requestKey(aceId));
  }

  /** Issue a one-time invite code. */
  async createInvite(invite: Invite): Promise<string> {
    const code = newInviteCode();
    await this.#store.write(inviteKey(code), canonicalStateBytes(invite));
    return code;
  }

  /** The invites that still await their peer, next to expire first. */
  async invites(): Promise<Invite[]> {
    const out: Invite[] = [];
    for (const [key, v] of await readAll(this.#store, 'admission/invites/')) {
      const invite = checkInvite(v, key);
      if (nowOf(this.#clock) >= invite.expiresAt) await this.#store.delete(key);
      else if (!invite.over) out.push(invite);
    }
    return out.sort((a, b) => a.expiresAt - b.expiresAt);
  }

  /** Null when it is unknown or expired. */
  async #invite(key: string): Promise<KeptInvite | null> {
    const invite = await readState(this.#store, key, (v) => checkInvite(v, key));
    return invite !== null && nowOf(this.#clock) < invite.expiresAt ? invite : null;
  }

  /**
   * Bind the invite of `code` to `from`, whose `request` presents it: the first identity to do so, and again only that
   * one while the invite awaits it. Null when it is not live, or `from` is blocked.
   */
  async redeemInvite(code: string, from: string, request: string): Promise<KeptInvite | null> {
    const key = inviteKey(code);
    return withLock(this.#store, 'admission', async () => {
      const invite = await this.#invite(key);
      if (invite === null || invite.over || (invite.redeemedBy ?? from) !== from || (await this.get(from))?.status === 'blocked') return null;
      if (invite.redeemedBy !== undefined) return invite;
      const redeemed = { ...invite, redeemedBy: from, request };
      await this.#store.write(key, canonicalStateBytes(redeemed));
      return redeemed;
    });
  }

  /**
   * The caller holds the `admission` lock and writes what ends them after this: interrupted in between, no link stays
   * open for good.
   */
  async #endInvites(aceId: string): Promise<void> {
    for (const [key, v] of await readAll(this.#store, 'admission/invites/')) {
      const invite = checkInvite(v, key);
      if (invite.redeemedBy === aceId && !invite.over) await this.#store.write(key, canonicalStateBytes({ ...invite, over: true }));
    }
  }

  /** Record `permit` as the newest one issued to `aceId`, once the packet (or invitation) carrying it was sent. */
  async noteIssued(aceId: string, permit: DeliveryPermit): Promise<void> {
    await withLock(this.#store, 'admission', async () => {
      await this.#endInvites(aceId);
      const old = await this.get(aceId);
      if (old !== null) await this.#store.write(peerKey(aceId), canonicalStateBytes({ ...old, issued: permit }));
    });
  }

  /**
   * Forget the held request of `aceId` and its invites. An `accept` whose reply was never sent admitted the peer
   * already; without a permit issued to it, it becomes a stranger again.
   */
  async decline(aceId: string): Promise<void> {
    await withLock(this.#store, 'admission', async () => {
      await this.#endInvites(aceId);
      const old = await this.get(aceId);
      if (old?.status === 'admitted' && old.issued === undefined) await this.#store.delete(peerKey(aceId));
      await this.deleteRequest(aceId);
    });
  }

  /** Withdraw the invite of `code`; returns what it was (null when it is unknown or expired). */
  async revokeInvite(code: string): Promise<Invite | null> {
    const key = inviteKey(code);
    return withLock(this.#store, 'admission', async () => {
      const invite = await this.#invite(key);
      await this.#store.delete(key);
      return invite;
    });
  }

  /**
   * The next relay block revision for `aceId`, strictly increasing and never reused: persisted before it is used and
   * kept after an unblock. At least the current time, so a decision made after the records were lost still outranks the
   * earlier ones.
   */
  async nextBlockRevision(aceId: string, expectedRevision?: number): Promise<number> {
    if (!isACEId(aceId)) throw new ACEError('invalid_argument', 'aceId must be an ACE ID');
    return withLock(this.#store, 'admission', async () => {
      if (expectedRevision !== undefined && await this.blockRevision(aceId) !== expectedRevision) {
        throw new ACEError('not_permitted', 'the peer block changed during this admission');
      }
      return this.#allocate(aceId);
    });
  }

  /** The last revision allocated for `aceId`; it stays after an unblock. */
  async blockRevision(aceId: string): Promise<number> {
    if (!isACEId(aceId)) throw new ACEError('invalid_argument', 'aceId must be an ACE ID');
    const revision = await readState(this.#store, revisionKey(aceId), (v) => {
      const r = isObj(v) ? wireInt(v.revision) : null;
      if (r === null) throw new ACEError('storage_failed', 'block revision is invalid');
      return r;
    });
    return revision ?? 0;
  }

  /**
   * Block `aceId` locally: its record, held request, invites and relay revision change in one step under the lock an
   * accept takes too, so no accept lands between them. Any later revision (an unblock, an explicit admission) is
   * higher, so the relay refuses a late retry of this block (`stale_revision`).
   */
  async block(aceId: string, now: number): Promise<number> {
    if (!isACEId(aceId)) throw new ACEError('invalid_argument', 'aceId must be an ACE ID');
    return withLock(this.#store, 'admission', async () => {
      await this.#endInvites(aceId);
      const revision = await this.#allocate(aceId);
      const old = await this.get(aceId);
      const next: PeerRecord = { ...(old ?? {}), aceId, status: 'blocked', unsyncedRevision: revision, updatedAt: now };
      await this.#store.write(peerKey(aceId), canonicalStateBytes(next));
      await this.deleteRequest(aceId);
      return revision;
    });
  }

  /** Have upkeep register every block again: the relay lost them with our registration. */
  async unsyncBlocks(): Promise<void> {
    for (const { aceId } of (await this.list()).filter((r) => r.status === 'blocked')) {
      const unsyncedRevision = await this.blockRevision(aceId);
      await this.update(aceId, (old) => old?.status === 'blocked' ? { ...old, unsyncedRevision } : old);
    }
  }

  /**
   * Delete the blocked record after an unblock registered with `revision`, unless a later revision was allocated since:
   * a concurrent block or admission owns the record then.
   */
  async clearBlock(aceId: string, revision: number): Promise<void> {
    await withLock(this.#store, 'admission', async () => {
      if (await this.blockRevision(aceId) === revision && (await this.get(aceId))?.status === 'blocked') await this.#store.delete(peerKey(aceId));
    });
  }

  async #allocate(aceId: string): Promise<number> {
    const next = Math.max(await this.blockRevision(aceId) + 1, nowOf(this.#clock));
    await this.#store.write(revisionKey(aceId), canonicalStateBytes({ revision: next }));
    return next;
  }
}
