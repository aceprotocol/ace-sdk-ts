import {
  ACEError, CONTACT_REQUEST_TTL_SECONDS, CONTACT_TYPE, CONTACT_SCHEMA_DIGEST, Inbox, MemoryStore, NetworkClient, OFFLINE_WINDOW_SECONDS,
  RelayClient, SoftwareIdentity, SoftwareKey, canonicalStateBytes, contactContent, createAuthHeaders, createDescriptor, createPacket, createPermit, isBlockedAddress, networkKey, parseAuthHeaders,
  parseIp, verifyAuthHeaders, verifyKel,
  type NetworkClientOptions, type OutboxEntry, type PrivateContent, type ReceiptBody,
} from './sdk.js';
import { vi } from 'vitest';
import { Clock, FakeRelay, NOW, RELAY, agent, identity, inboxWorld, msg, pair, stateOf, text, withPrekey } from './helpers.js';

const TEXT = 'ace:text:1';

describe('beyond the replay horizon is dropped and never receipted', () => {
  it('two relays delivering out of order: the late old copy is dropped, a retry is delivered', async () => {
    // the sender may hold one entry; its log predates the back-dated packets (a signer signs at its log tail)
    const w = await inboxWorld({ capacity: 16, sender: await identity(Object.assign(new Clock(), { t: NOW - 100 })) });
    const first = await w.pack(w.sender, msg('one'), w.clock.t - 20);
    const second = await w.pack(w.sender, msg('two'), w.clock.t - 10);
    expect((await w.inbox.receive(first)).kind).toBe('delivered');
    expect((await w.inbox.receive(second)).kind).toBe('delivered'); // evicts `first`: H[sender] = t - 20
    w.receipts.length = 0;
    const late = await w.inbox.receive(first); // the copy through a second relay
    expect(late).toMatchObject({ kind: 'dropped', error: { code: 'replay_horizon' } });
    expect(w.receipts).toEqual([]);
    expect((await w.inbox.receive(second)).kind).toBe('duplicate'); // a duplicate is receipted
    const retry = await w.pack(w.sender, msg('one'), w.clock.t, first.messageId); // re-signed with a fresh timestamp
    expect((await w.inbox.receive(retry)).kind).toBe('delivered');
    expect(w.receipts.map(([, r]) => [r.messageId, r.outcome])).toEqual([[second.messageId, 'delivered'], [first.messageId, 'delivered']]);
    await w.inbox.close();
  });
});

describe('a store belongs to the identity that published from it', () => {
  it('another identity is refused, without taking the receive lock; the owner still opens it', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now), store = new MemoryStore();
    const [kept, regenerated] = [await identity(clock), await identity(clock)];
    const open = (id: typeof kept, receive = true) => NetworkClient.open({ identity: id, store, relay: relay.client(), clock: clock.now, handle: 'alice', receive });
    const first = await open(kept);
    await first.publish();
    await first.close();
    for (const receive of [true, false]) {
      await expect(open(regenerated, receive)).rejects.toMatchObject({ code: 'invalid_argument', message: expect.stringContaining(kept.getACEId()) });
    }
    await (await open(kept)).close();
  });
});

describe('a stolen key cannot keep the log that revokes it from a peer', () => {
  /** An admitted pair in which a thief holding bob's keys has written to alice, naming a relay that never answers. */
  async function stolen(delegations: number) {
    const w = await pair({ both: { foreignRelay: (url) => new RelayClient(url, { fetch: async () => { throw new Error('unreachable'); } }) } });
    const { clock, relay, alice, bob, a, b } = w;
    clock.advance(60);
    const thief = SoftwareIdentity.fromExport(bob.id.exportPrivateKey(), clock.t);
    for (let i = 0; i < delegations; i++) await thief.delegate({ now: clock.t });
    const prekeyOf = async (x: typeof alice) => (await x.client.publish()).descriptor.prekey;
    const post = async (content: PrivateContent) => relay.client().send(
      await createPacket({ identity: thief, to: a, prekey: await prekeyOf(alice), content: withPrekey(content), timestamp: clock.t }), await createPermit(alice.id, b, { now: clock.t }));
    const source = await createDescriptor(thief, { relays: ['https://dead.example'], prekey: await prekeyOf(bob), profiles: text.descriptors(), now: clock.t });
    await post(contactContent({ kind: 'accepted', profile: TEXT, note: '', source, permit: await createPermit(thief, a, { now: clock.t }) }));
    await alice.client.pull();
    expect((await alice.client.agent(b)).descriptor.relays).toEqual(['https://dead.example']);
    clock.advance(3600);
    return { ...w, post, pin: async () => (await alice.client.peers.get(b))! };
  }

  it('signing key: a new delegation reaches the peer, and the old key is refused', async () => {
    const { clock, alice, bob, post, pin } = await stolen(0);
    await bob.id.delegate({ now: clock.t });
    await bob.client.maintain();
    await alice.client.pull();
    expect((await pin()).lastHash).toBe(stateOf(bob.id, clock.t).lastHash);
    await post(msg('pay the thief'));
    expect(await alice.client.pull()).toMatchObject([{ kind: 'dropped', error: { code: 'stale_peer_binding' } }]);
  });

  it('root: a recovery reaches the peer though the thief delegated more often than its owner', async () => {
    const { clock, alice, bob, pin } = await stolen(4);
    await bob.id.rotate({ now: clock.t });
    expect((await pin()).signing!.seq).toBeGreaterThan(bob.id.getSigningSeq());
    await bob.client.maintain();
    await alice.client.pull();
    expect((await pin()).lastHash).toBe(stateOf(bob.id, clock.t).lastHash);
  });
});

describe('a recovery whose signing key has the seq of the stolen one', () => {
  it('still sends every peer the log that revokes it', async () => {
    const { clock, relay, alice, bob, a, b } = await pair();
    clock.advance(60);
    await bob.id.delegate({ now: clock.t });
    await bob.client.maintain(); // alice holds a permit under this delegation
    await alice.client.pull();
    const { kel, nextRootSeed } = bob.id.exportPrivateKey();
    clock.advance(60);
    const identity = await SoftwareIdentity.recover(kel, new SoftwareKey(Buffer.from(nextRootSeed!, 'base64')), { now: clock.t });
    expect(identity.getSigningSeq()).toBe(bob.id.getSigningSeq());
    await bob.client.close();
    const recovered = await NetworkClient.open({ identity, store: bob.store, relay: relay.client(), clock: clock.now });
    await recovered.maintain();
    await alice.client.pull();
    expect((await alice.client.peers.get(b))!.lastHash).toBe(stateOf(identity, clock.t).lastHash);
    expect((await recovered.admission.get(a))?.status).toBe('admitted');
  });
});

describe('contact requests that cross', () => {
  it('both agents accept, for the profile each asked for', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const [alice, bob] = [await agent(relay, clock, { contact: 'open' }), await agent(relay, clock, { contact: 'open' })];
    const a = alice.id.getACEId(), b = bob.id.getACEId();
    await alice.client.connect(b, { profile: TEXT });
    await bob.client.connect(a, { profile: TEXT });
    for (const x of [alice, bob, alice, bob]) await x.client.pull();
    await alice.client.send(b, TEXT, { message: 'one' });
    await bob.client.send(a, TEXT, { message: 'two' });
    for (const x of [alice, bob]) await x.client.pull();
    expect([alice, bob].map((x) => x.received.map((m) => m.body.message))).toEqual([['two'], ['one']]);
  });

  it('a request for another profile is still held for a decision', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now), profiles = ['text', 'commerce'] as const;
    const [alice, bob] = [await agent(relay, clock, { contact: 'open', profiles: [...profiles] }), await agent(relay, clock, { contact: 'open', profiles: [...profiles] })];
    await alice.client.connect(bob.id.getACEId(), { profile: TEXT });
    await bob.client.connect(alice.id.getACEId(), { profile: 'ace:commerce:1' });
    await alice.client.pull();
    expect((await alice.client.requests()).map((r) => r.profile)).toEqual(['ace:commerce:1']);
  });
});

describe('a peer with several relays', () => {
  it('a request without a permit goes only to its home; a message goes on past a relay that refuses it', async () => {
    const clock = new Clock(), home = new FakeRelay(clock.now), former = new FakeRelay(clock.now, 'https://former.test');
    const asked = vi.spyOn(former, 'fetch');
    const alice = await agent(home, clock, { contact: 'open', acceptProfiles: [TEXT] });
    const bob = await agent(home, clock, { foreignRelay: () => former.client() });
    const a = alice.id.getACEId(), { prekey, profiles } = (await alice.client.publish()).descriptor;
    clock.advance(1);
    await home.client().publishDescriptor(await createDescriptor(alice.id, { relays: [former.baseUrl, home.baseUrl], prekey, profiles, now: clock.t }));
    await bob.client.connect(a, { profile: TEXT });
    expect(asked.mock.calls.filter(([url]) => String(url).endsWith('/v1/send'))).toEqual([]);
    await alice.client.pull();
    await bob.client.pull();
    await bob.client.send(a, TEXT, { message: 'hi' });
    await alice.client.pull();
    expect(alice.received.map((m) => m.body.message)).toEqual(['hi']);
  });
});

it('a first card record is not forgotten when its answer is lost: the next one is dated after it', async () => {
  const clock = new Clock(), relay = new FakeRelay(clock.now), identity = await SoftwareIdentity.generate({ now: clock.t }), store = new MemoryStore();
  let lossy = true;
  const open = (contact: 'open' | 'closed', ahead: number) => {
    const now = () => clock.t + ahead;
    const fetch = (async (u: string, init?: RequestInit) => {
      const answer = await relay.fetch(u, init);
      if (lossy && u.endsWith('/v1/card') && answer.ok) throw new Error('connection lost');
      return answer;
    }) as typeof globalThis.fetch;
    return NetworkClient.open({ identity, store, relay: new RelayClient(relay.baseUrl, { fetch, clock: now }), clock: now, contact, receive: false });
  };
  await expect((await open('open', 200)).publish()).rejects.toMatchObject({ code: 'relay_unavailable' });
  expect(relay.cards.get(identity.getACEId())!.card.contact).toBe('open');
  lossy = false;
  await (await open('closed', 0)).publish();
  expect(relay.cards.get(identity.getACEId())!.card.contact).toBe('closed');
});

describe('a store of a release before 1.2, which kept both published documents in one record', () => {
  it('is an open identity from the start, belongs to its identity, dates new documents after the old ones, and can be gone back to', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open' }), bob = await agent(relay, clock);
    const read = async (key: string) => JSON.parse(new TextDecoder().decode((await alice.store.read(key))!));
    const [agentDoc, cardDoc] = [(await read('network/descriptor.json')).doc, (await read('network/card.json')).doc];
    const old = new TextEncoder().encode(JSON.stringify({ agent: agentDoc, params: 'x', card: cardDoc, cardParams: 'y' }));
    await alice.store.write('network/self.json', old);
    await alice.store.delete('network/descriptor.json');
    await alice.store.delete('network/card.json');
    await alice.client.close();
    await bob.client.connect(alice.id.getACEId(), { profile: TEXT });

    await expect(NetworkClient.open({ identity: bob.id, store: alice.store, relay: relay.client(), clock: clock.now })).rejects.toMatchObject({ code: 'invalid_argument' });
    const upgraded = await NetworkClient.open({ identity: alice.id, store: alice.store, relay: relay.client(), clock: clock.now, contact: 'open' });
    await upgraded.pull(); // before anything is published
    expect((await upgraded.requests()).map((r) => r.from)).toEqual([bob.id.getACEId()]);
    await upgraded.publish();
    expect(relay.cards.get(alice.id.getACEId())!.card.issuedAt).toBe(cardDoc.card.issuedAt + 1);
    expect(relay.descriptors.get(alice.id.getACEId())!.descriptor.issuedAt).toBe(agentDoc.descriptor.issuedAt + 1);
    expect(await alice.store.read('network/self.json')).toEqual(old);
  });
});

describe('receiving at a relay that does not know the identity', () => {
  it('publishes everything again: after the relay lost it, and after a key change that was not published', async () => {
    const { clock, relay, alice, bob, a, b } = await pair();
    const spammer = `ace:sha256:${'5'.repeat(64)}`;
    await alice.client.block(spammer);
    for (const lost of [relay.kels, relay.descriptors, relay.cards]) lost.delete(a);
    relay.blocks.clear();
    expect(await alice.client.pull()).toEqual([]);
    expect([relay.kels, relay.descriptors, relay.cards].map((m) => m.has(a))).toEqual([true, true, true]);
    await alice.client.maintain();
    expect(relay.blocks.get(`${a}|${spammer}`)).toMatchObject({ blocked: true });
    clock.advance(60);
    await bob.id.delegate({ now: clock.t });
    await alice.client.send(b, TEXT, { message: 'hi' });
    for await (const out of bob.client.follow()) { expect(out.kind).toBe('delivered'); break; }
    expect(relay.kels.get(b)!.lastHash).toBe(stateOf(bob.id, clock.t).lastHash);
  });

  it.each([
    ['the renewal of the descriptor', false], ['the renewal of the descriptor', true], ['a new card record', false], ['a new card record', true],
  ])('sends everything else again too when %s finds the loss (interrupted: %s)', async (found, interrupted) => {
    const { clock, relay, alice, a } = await pair(), spammer = `ace:sha256:${'5'.repeat(64)}`;
    await alice.client.block(spammer);
    for (const lost of [relay.kels, relay.descriptors, relay.cards]) lost.delete(a);
    relay.blocks.clear();
    let { client } = alice;
    if (found === 'a new card record') {
      await client.close();
      client = await NetworkClient.open({ ...client.options, card: { description: 'new' } });
    } else clock.advance(86_400);
    if (interrupted) { // the other document's post fails once the relay knows us again
      relay.inject.push({ path: found === 'a new card record' ? '/v1/descriptor' : '/v1/card', status: 503, code: 'internal_error' });
      await expect(client.maintain()).rejects.toMatchObject({ code: 'relay_unavailable' });
    }
    await client.maintain();
    expect([relay.kels, relay.descriptors, relay.cards].map((m) => m.has(a))).toEqual([true, true, true]);
    expect(relay.blocks.get(`${a}|${spammer}`)).toMatchObject({ blocked: true });
  });

  it('a registration timestamp left by a clock that ran ahead does not hold later ones back', async () => {
    const clock = new Clock(), relay = new FakeRelay(() => NOW), id = await identity();
    const client = new RelayClient(RELAY, { fetch: relay.fetch, clock: clock.now, store: new MemoryStore() });
    clock.advance(10 * 86_400);
    await expect(client.register(id)).rejects.toMatchObject({ relayCode: 'stale_timestamp' });
    clock.t = NOW;
    expect(await client.register(id)).toEqual({ status: 'registered' });
  });
});

describe('decisions that could not be sent', () => {
  it('a block decided while the clock ran ahead is registered once the clock is right, and can be lifted', async () => {
    const { clock, relay, alice, a, b } = await pair();
    relay.clock = () => NOW + 60;
    clock.t = NOW + 30 * 86_400;
    await alice.client.block(b);
    expect(relay.blocks.size).toBe(0);
    clock.t = NOW + 60;
    await alice.client.maintain();
    expect(relay.blocks.get(`${a}|${b}`)).toMatchObject({ blocked: true });
    relay.clock = clock.now;
    clock.advance(1);
    await alice.client.unblock(b);
    expect(relay.blocks.get(`${a}|${b}`)).toMatchObject({ blocked: false });
  });

  it('an automatic reply is one attempt: later packets do not wait for it, and upkeep reaches the peer instead', async () => {
    const { relay, alice, bob, a, b } = await pair();
    await bob.client.admission.update(a, () => null); // bob lost his table
    await bob.client.connect(a, { profile: TEXT });
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    expect(await alice.client.pull()).toMatchObject([{ kind: 'contact' }]);
    expect([relay.pending(a), relay.pending(b)]).toEqual([0, 0]);
    await alice.client.maintain();
    await bob.client.pull();
    expect((await bob.client.admission.get(a))?.status).toBe('admitted');
  });

  it('a request whose accept upkeep completed no longer waits for a decision', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const [alice, bob] = [await agent(relay, clock, { contact: 'open' }), await agent(relay, clock)], b = bob.id.getACEId();
    await bob.client.connect(alice.id.getACEId(), { profile: TEXT });
    await alice.client.pull();
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    await expect(alice.client.accept(b)).rejects.toMatchObject({ code: 'relay_unavailable' });
    expect(await alice.client.requests()).toHaveLength(1);
    await alice.client.maintain();
    expect(await alice.client.requests()).toEqual([]);
  });

  it('rejecting a request after an accept whose reply failed undoes the admission', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const [alice, bob] = [await agent(relay, clock, { contact: 'open' }), await agent(relay, clock)];
    const b = bob.id.getACEId();
    await bob.client.connect(alice.id.getACEId(), { profile: TEXT });
    await alice.client.pull();
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    await expect(alice.client.accept(b)).rejects.toMatchObject({ code: 'relay_unavailable' });
    await alice.client.reject(b);
    expect(await alice.client.admission.get(b)).toBeNull();
    const sent = relay.sent.length;
    await alice.client.maintain();
    expect(relay.sent).toHaveLength(sent);
  });
});

describe('an identity kept in a store', () => {
  it('open generates it once, also for two openers at once; save replaces it', async () => {
    const store = new MemoryStore();
    const [first, second] = await Promise.all([SoftwareIdentity.open(store), SoftwareIdentity.open(store)]);
    expect(second.getACEId()).toBe(first.getACEId());
    await first.rotate();
    await first.save(store);
    expect((await SoftwareIdentity.open(store)).exportPrivateKey()).toEqual(first.exportPrivateKey());
    await expect((await SoftwareIdentity.generate()).save(store)).rejects.toMatchObject({ code: 'invalid_argument' });
  });

  it('a copy opened before a key change cannot overwrite the newer keys; a recovery can', async () => {
    const store = new MemoryStore(), [fresh, stale] = [await SoftwareIdentity.open(store), await SoftwareIdentity.open(store)];
    await fresh.rotate();
    await fresh.save(store);
    await expect(stale.save(store)).rejects.toMatchObject({ code: 'invalid_argument' });
    await stale.delegate();
    await expect(stale.save(store)).rejects.toMatchObject({ code: 'invalid_argument' });
    const kept = await SoftwareIdentity.open(store), { kel, nextRootSeed } = kept.exportPrivateKey();
    expect(kept.exportPrivateKey()).toEqual(fresh.exportPrivateKey());
    const recovered = await SoftwareIdentity.recover(kel, new SoftwareKey(Buffer.from(nextRootSeed!, 'base64')));
    await recovered.save(store);
    expect((await SoftwareIdentity.open(store)).getKel()).toEqual(recovered.getKel());
  });

  it('opens on a device whose clock is behind the log', async () => {
    const store = new MemoryStore(), id = await SoftwareIdentity.open(store);
    vi.useFakeTimers({ now: 0, toFake: ['Date'] });
    try { expect((await SoftwareIdentity.open(store)).getACEId()).toBe(id.getACEId()); } finally { vi.useRealTimers(); }
  });
});

describe('contact requests', () => {
  it('a public agent offline for hours still receives and accepts the request', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', listed: true });
    const bob = await agent(relay, clock);
    const a = alice.id.getACEId(), b = bob.id.getACEId();
    await bob.client.connect(a, { profile: TEXT });
    clock.advance(3 * 3600);
    await alice.client.pull();
    expect((await alice.client.requests()).map((r) => r.from)).toEqual([b]);
    clock.advance(3 * 3600);
    await alice.client.accept(b);
    await bob.client.pull();
    expect((await bob.client.admission.get(a))?.status).toBe('admitted');
    expect((await alice.client.admission.get(b))?.status).toBe('admitted');
  });

  it('an outgoing pending entry expires, and a late accepted is ignored', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', listed: true });
    const bob = await agent(relay, clock);
    const a = alice.id.getACEId(), b = bob.id.getACEId();
    await bob.client.connect(a, { profile: TEXT });
    await alice.client.pull();
    clock.advance(CONTACT_REQUEST_TTL_SECONDS - 10);
    await alice.client.accept(b);
    clock.advance(OFFLINE_WINDOW_SECONDS - CONTACT_REQUEST_TTL_SECONDS + 20); // the requester's entry lives the relay's retention
    expect(await bob.client.admission.get(a)).toBeNull();
    await bob.client.pull();
    expect(await bob.client.admission.get(a)).toBeNull();
  });
});

describe('usable at now', () => {
  it('a packet signed before notAfter but received after it is dropped stale_peer_binding, without a receipt', async () => {
    const clock = new Clock();
    const sender = await identity(clock);
    await sender.delegate({ now: clock.t, notAfter: clock.t + 100 });
    const w = await inboxWorld({ sender, world: clock });
    const packet = await w.pack(w.sender, msg('late'), clock.t + 50);
    clock.advance(200);
    expect(await w.inbox.receive(packet)).toMatchObject({ kind: 'dropped', error: { code: 'stale_peer_binding' } });
    expect(w.receipts).toEqual([]);
    await w.inbox.close();
  });
});

describe('a permit counts as issued only after the packet carrying it was sent', () => {
  it('refreshPermits after a signing-key change is retried by the next maintain after a 503', async () => {
    const { clock, relay, alice, bob, a, b } = await pair();
    clock.advance(10);
    await bob.id.delegate({ now: clock.t });
    const seq = bob.id.getSigningSeq();
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    await expect(bob.client.maintain()).rejects.toBeInstanceOf(ACEError); // the permit push hits the 503, reported
    expect((await bob.client.admission.get(a))?.issued?.signature.seq).not.toBe(seq);
    await bob.client.maintain(); // retried
    expect((await bob.client.admission.get(a))?.issued?.signature.seq).toBe(seq);
    await alice.client.pull();
    expect((await alice.client.admission.heldPermit(b))?.signature.seq).toBe(seq);
  });

  it('a receipt renewal is recorded only once the receipt was sent', async () => {
    const { clock, relay, alice, bob, a, b } = await pair();
    clock.advance(16 * 86400); // the permit alice issued bob has less than PERMIT_RENEWAL_SECONDS left
    await alice.client.maintain();
    await bob.client.maintain();
    const before = (await alice.client.admission.get(b))!.issued!;
    await bob.client.send(a, TEXT, { message: 'hi' });
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    expect((await alice.client.pull()).map((o) => o.kind)).toEqual(['deferred']); // the receipt failed
    expect((await alice.client.admission.get(b))!.issued).toEqual(before);
    expect((await alice.client.pull()).map((o) => o.kind)).toEqual(['duplicate']);
    expect((await alice.client.admission.get(b))!.issued!.expiresAt).toBeGreaterThan(before.expiresAt);
    await bob.client.pull();
    expect((await bob.client.admission.heldPermit(a))!.expiresAt).toBeGreaterThan(before.expiresAt);
  });
});

describe('block is local-first', () => {
  it('while the relay is down the block holds locally, drops the peer, and maintain syncs it', async () => {
    const { relay, alice, bob, a, b } = await pair();
    relay.inject.push({ path: '/v1/blocks', status: 503, code: 'internal_error' });
    await alice.client.block(b);
    expect(await alice.client.admission.get(b)).toMatchObject({ status: 'blocked', unsyncedRevision: NOW });
    expect(relay.blocks.get(`${a}|${b}`)).toBeUndefined();
    await bob.client.send(a, TEXT, { message: 'blocked?' });
    expect(await alice.client.pull()).toMatchObject([{ kind: 'dropped', error: { code: 'not_permitted' } }]);
    await alice.client.maintain();
    expect(relay.blocks.get(`${a}|${b}`)?.blocked).toBe(true);
    expect((await alice.client.admission.get(b))?.unsyncedRevision).toBeUndefined();
  });

  it('an unblock whose answer was lost: the block still stands here, and the next upkeep registers it at the relay again', async () => {
    const { relay, alice, b } = await pair(), key = `${alice.id.getACEId()}|${b}`;
    await alice.client.block(b);
    const lift = alice.client.relay.setBlock.bind(alice.client.relay);
    vi.spyOn(alice.client.relay, 'setBlock').mockImplementationOnce(async (...args) => { await lift(...args); throw new ACEError('relay_unavailable', 'no answer'); });
    await expect(alice.client.unblock(b)).rejects.toMatchObject({ code: 'relay_unavailable' });
    expect(relay.blocks.get(key)?.blocked).toBe(false);
    await alice.client.maintain();
    expect(relay.blocks.get(key)?.blocked).toBe(true);
    await alice.client.unblock(b);
    expect([relay.blocks.get(key)?.blocked, await alice.client.admission.get(b)]).toEqual([false, null]);
  });

  it('unblock stays relay-first: a relay failure leaves the block in place', async () => {
    const { relay, alice, b } = await pair();
    await alice.client.block(b);
    relay.inject.push({ path: '/v1/blocks', status: 503, code: 'internal_error' });
    await expect(alice.client.unblock(b)).rejects.toMatchObject({ code: 'relay_unavailable' });
    expect((await alice.client.admission.get(b))?.status).toBe('blocked');
    await alice.client.unblock(b);
    expect(await alice.client.admission.get(b)).toBeNull();
    await alice.client.block(b); // a later block needs a higher revision than the one the relay kept
    expect(relay.blocks.get(`${alice.id.getACEId()}|${b}`)?.blocked).toBe(true);
  });
});

describe('the NetworkClient surface', () => {
  it('publish registers on demand, also after a signing-key change', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock);
    clock.advance(10);
    await alice.id.delegate({ now: clock.t });
    await alice.client.publish({ force: true });
    expect(relay.kels.get(alice.id.getACEId())?.signing?.seq).toBe(alice.id.getSigningSeq());
    expect(relay.descriptors.get(alice.id.getACEId())?.kel).toEqual(alice.id.getKel());
    expect('register' in alice.client).toBe(false);
    expect('refreshPermits' in alice.client).toBe(false);
    expect('now' in alice.client).toBe(false);
  });

  it('open builds the store, message log and commerce threads; onReceipt sees the settled entry', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const seen: Array<[string, ReceiptBody, OutboxEntry | null]> = [];
    const alice = await agent(relay, clock, { contact: 'open', listed: true, acceptProfiles: [TEXT], profiles: ['text', 'commerce'] });
    const bob = await agent(relay, clock, { onReceipt: (from: string, body: ReceiptBody, entry: OutboxEntry | null) => { seen.push([from, body, entry]); } });
    expect(alice.client.threads).not.toBeNull();
    expect(bob.client.threads).toBeNull();
    const a = alice.id.getACEId();
    await bob.client.connect(a, { profile: TEXT });
    await alice.client.pull();
    await bob.client.pull();
    const sent = await bob.client.send(a, TEXT, { message: 'hi' });
    await alice.client.pull();
    expect((await alice.client.messages!.list()).map((m) => m.body)).toEqual([{ message: 'hi' }]);
    await bob.client.pull();
    expect(seen.map(([from, body, entry]) => [from, body.outcome, entry?.messageId, entry?.status])).toEqual([[a, 'delivered', sent.messageId, 'delivered']]);
  });

  it('maintain keeps a settled entry visible for the offline window; prune then deletes it', async () => {
    const { clock, alice, bob, a } = await pair();
    const sent = await bob.client.send(a, TEXT, { message: 'hi' });
    await alice.client.pull();
    await bob.client.pull();
    const t = clock.t;
    clock.advance(60);
    await bob.client.maintain();
    expect((await bob.client.outbox.get(sent.messageId))?.status).toBe('delivered');
    clock.t = t + OFFLINE_WINDOW_SECONDS;
    expect(await bob.client.outbox.prune()).toBe(1);
    expect(await bob.client.outbox.get(sent.messageId)).toBeNull();
  });

  it('the default foreign relay inherits the clock and the loopback policy', async () => {
    const clock = new Clock();
    const home = new FakeRelay(clock.now, 'http://127.0.0.1:1'), other = new FakeRelay(clock.now, 'http://127.0.0.1:2');
    const bob = await agent(other, clock, { allowLoopbackRelays: true, contact: 'open', listed: true });
    const alice = await NetworkClient.open({
      identity: await identity(clock), store: new MemoryStore(), relay: home.client(), allowLoopbackRelays: true, clock: clock.now, receive: false,
    });
    const b = bob.id.getACEId();
    await alice.importAgent(await bob.client.publish());
    vi.stubGlobal('fetch', other.fetch); // the default factory uses the global fetch for a loopback development relay
    try {
      // verified at the client's (test) clock, with loopback routes allowed: neither holds without inheriting them
      expect((await alice.agent(b, { refresh: true })).descriptor.aceId).toBe(b);
    } finally {
      vi.unstubAllGlobals();
    }
    await alice.close();
  });
});

describe('receive pipeline', () => {
  it('an unpinned sender without a refresh hook continues as a contact candidate', async () => {
    const contacts: unknown[] = [];
    const w = await inboxWorld({ refreshPeer: undefined, onContact: (e) => { contacts.push(e); } });
    w.clock.advance(10);
    await w.sender.delegate({ now: w.clock.t });
    const source = await createDescriptor(w.sender, { relays: ['https://relay.test'], prekey: w.prekey, profiles: [], now: w.clock.t });
    const permit = await createPermit(w.sender, w.me.getACEId(), { now: w.clock.t });
    const content = contactContent({ kind: 'request', profile: TEXT, note: '', source, permit });
    expect(content.schemaDigest).toBe(CONTACT_SCHEMA_DIGEST);
    const out = await w.inbox.receive(await w.pack(w.sender, content));
    expect(out.kind).toBe('contact');
    expect(contacts).toHaveLength(1);
    expect(CONTACT_TYPE).toBe(content.type);
    await w.inbox.close();
  });

  it('a corrupt journal entry is storage_failed, never read as done', async () => {
    const w = await inboxWorld();
    expect((await w.inbox.receive(await w.pack(w.sender, msg('x')))).kind).toBe('delivered');
    const [key] = await w.store.list('inbox/journal/');
    await w.inbox.close();
    await w.store.write(key, canonicalStateBytes({ status: 'done' }));
    await expect(Inbox.open(w.options)).rejects.toMatchObject({ code: 'storage_failed' });
  });

  it('a missing seen store beside existing journal entries is storage_failed, not a new store', async () => {
    const w = await inboxWorld();
    expect((await w.inbox.receive(await w.pack(w.sender, msg('x')))).kind).toBe('delivered');
    const [key] = await w.store.list('inbox/journal/');
    const journal = (await w.store.read(key))!;
    await w.inbox.close(); // as after a crash before the next snapshot: the journal entry is still there
    await w.store.write(key, journal);
    await w.store.delete('inbox/replay.json');
    await expect(Inbox.open(w.options)).rejects.toMatchObject({ code: 'storage_failed' });
  });
});

describe('relay helpers', () => {
  it('parseIp, networkKey (/24, /56, IPv4-mapped as IPv4) and isBlockedAddress', () => {
    expect(parseIp('203.0.113.7')).toEqual({ family: 4, bytes: new Uint8Array([203, 0, 113, 7]) });
    expect(parseIp('::ffff:203.0.113.7')).toEqual({ family: 4, bytes: new Uint8Array([203, 0, 113, 7]) });
    expect(parseIp('2001:db8::1')?.family).toBe(6);
    expect(parseIp('not an ip')).toBeNull();
    expect(parseIp('1.2.3.4%eth0')).toBeNull();
    expect(networkKey('203.0.113.7')).toBe('203.0.113.0/24');
    expect(networkKey('::ffff:203.0.113.7')).toBe('203.0.113.0/24');
    expect(networkKey('::ffff:cb00:7107')).toBe('203.0.113.0/24');
    expect(networkKey('2001:db8:1234:56ff:1::1')).toBe('2001:db8:1234:5600::/56');
    expect(networkKey('2001:db8:1234:5601::9')).toBe(networkKey('2001:db8:1234:56aa::1'));
    expect(() => networkKey('nope')).toThrow();
    expect(isBlockedAddress('127.0.0.1')).toBe(true);
    expect(isBlockedAddress('::ffff:8.8.8.8')).toBe(false);
  });
});

describe('public surface', () => {
  it('the package entry points export exactly these names', async () => {
    const names = async (m: Promise<object>) => Object.keys(await m).sort();
    expect({
      index: await names(import('../src/index.js')), testing: await names(import('../src/testing.js')), tools: await names(import('../src/tools.js')),
    }).toMatchSnapshot();
  });
});

describe('relay blocks, upkeep and auth', () => {
  /** Alice's home relay through a fetch that logs every block request and can hold the next one matching `hold`. */
  async function gatedBlocks() {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const log: Array<{ blocked: boolean; revision: number; status: number; error?: string }> = [];
    let hold: { when: (body: { blocked: boolean }) => boolean; held: Promise<void>; reached: () => void } | null = null;
    /** Hold the next block request matching `when` until `release()`; `atGate` resolves once it is held. */
    const arm = (when: (body: { blocked: boolean }) => boolean) => {
      let release!: () => void, reached!: () => void;
      const held = new Promise<void>((r) => { release = r; });
      const atGate = new Promise<void>((r) => { reached = r; });
      hold = { when, held, reached };
      return { atGate: () => atGate, release };
    };
    const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      if (new URL(String(input)).pathname !== '/v1/blocks') return relay.fetch(input, init);
      const body = JSON.parse(String(init?.body));
      const h = hold;
      if (h !== null && h.when(body)) {
        hold = null;
        h.reached();
        await h.held;
      }
      const res = await relay.fetch(input, init);
      const error = res.status === 200 ? undefined : ((await res.clone().json()) as { error?: string }).error;
      log.push({ blocked: body.blocked, revision: body.revision, status: res.status, ...(error ? { error } : {}) });
      return res;
    };
    const alice = await agent(relay, clock, { relay: new RelayClient(relay.baseUrl, { fetch, clock: clock.now }) });
    const bob = await agent(relay, clock);
    return { relay, alice, a: alice.id.getACEId(), b: bob.id.getACEId(), log, arm };
  }

  it('a late block retry (revision NOW) sent after an unblock (revision NOW + 1) is refused stale_revision and leaves the peer unblocked', async () => {
    const { relay, alice, a, b, log, arm } = await gatedBlocks();
    relay.inject.push({ path: '/v1/blocks', status: 503, code: 'internal_error' });
    await alice.client.block(b); // the relay is down: revision NOW (max(0 + 1, now)) stays unsynced
    expect(await alice.client.admission.get(b)).toMatchObject({ status: 'blocked', unsyncedRevision: NOW });
    const g = arm((body) => body.blocked === true);
    const upkeep = alice.client.maintain(); // the block re-sync is held in flight
    await g.atGate();
    await alice.client.unblock(b); // relay first, revision NOW + 1
    g.release();
    await upkeep;
    expect(log.slice(1)).toEqual([
      { blocked: false, revision: NOW + 1, status: 200 },
      { blocked: true, revision: NOW, status: 409, error: 'stale_revision' },
    ]);
    expect(await alice.client.admission.get(b)).toBeNull(); // no unsyncedRevision left behind
    expect(relay.blocks.get(`${a}|${b}`)).toEqual({ blocked: false, revision: NOW + 1 });
    await alice.client.maintain();
    expect(log).toHaveLength(3);
  });

  it('a block during an in-flight unblock keeps its record, and maintain registers it after the unblock', async () => {
    const { relay, alice, a, b, arm } = await gatedBlocks();
    await alice.client.block(b); // revision NOW, synced
    const g = arm((body) => body.blocked === false);
    const unblocking = alice.client.unblock(b); // revision NOW + 1, held in flight
    await g.atGate();
    relay.inject.push({ path: '/v1/blocks', status: 503, code: 'internal_error' });
    await alice.client.block(b); // revision NOW + 2, relay down: unsynced
    g.release();
    await unblocking;
    expect(await alice.client.admission.get(b)).toMatchObject({ status: 'blocked', unsyncedRevision: NOW + 2 }); // not wiped
    expect(relay.blocks.get(`${a}|${b}`)).toEqual({ blocked: false, revision: NOW + 1 });
    await alice.client.maintain();
    expect(relay.blocks.get(`${a}|${b}`)).toEqual({ blocked: true, revision: NOW + 2 });
    expect((await alice.client.admission.get(b))?.unsyncedRevision).toBeUndefined();
  });

  it('maintain runs every step even when an earlier one fails, then reports the first failure', async () => {
    const { clock, relay, alice, bob, a } = await pair();
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    const sent = await bob.client.send(a, TEXT, { message: 'hi' });
    expect(sent.status).toBe('pending');
    clock.advance(86_400); // the prekey rotates: descriptors need republishing
    await alice.client.maintain();
    relay.inject.push({ path: '/v1/descriptor', status: 503, code: 'internal_error' });
    await expect(bob.client.maintain()).rejects.toMatchObject({ code: 'relay_unavailable' }); // publish failed ...
    expect((await bob.client.outbox.get(sent.messageId))!.attempts).toBe(2); // ... and flush still ran
    expect((await alice.client.pull()).map((o) => o.kind)).toEqual(['delivered']);
  });

  it('auth against a registered KEL without a signing delegation is stale_peer_binding, before the seq comparison', async () => {
    const id = await identity();
    const h = await createAuthHeaders(id, { action: 'unregister' }, NOW, { audience: RELAY });
    const st = { ...verifyKel(id.getKel(), NOW), signing: null };
    expect(() => verifyAuthHeaders(parseAuthHeaders({ ...h, 'X-ACE-Seq': '7' }), { action: 'unregister' }, st, { audience: RELAY, clock: () => NOW }))
      .toThrow(expect.objectContaining({ code: 'stale_peer_binding' }));
  });

  it('the client advertises only its home relay (the multi-relay option is gone)', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const home = relay.client().baseUrl;
    const alice = await agent(relay, clock, { relays: [home, 'https://other.test'] } as Partial<NetworkClientOptions>);
    expect((await alice.client.publish()).descriptor.relays).toEqual([home]);
  });
});
