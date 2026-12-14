import { describe, expect, it, vi } from 'vitest';
import {
  MemoryStore, NetworkClient, canonicalStateBytes, contactContent, createCardRecord, createPacket, verifyCardBundle, isCaip10Account, MAX_CARD_RECORD_BYTES,
  createDescriptor, sha256Hex, type CardBundle, SoftwareIdentity, createDelegation, createInception, generateSoftwareKey, keyDigest, toBase64,
  verifyKel,
} from './sdk.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Clock, FakeRelay, NOW, RELAY, agent, identity, withPrekey } from './helpers.js';

// A peer's descriptor may live as short as any implementation chooses: these cases model one that lives 24 hours, so a
// held contact request (CONTACT_REQUEST_TTL_SECONDS) can outlive its source (this SDK's own default outlives it).
vi.mock('../src/limits.js', async (importOriginal) => ({ ...await importOriginal<typeof import('../src/limits.js')>(), DEFAULT_DESCRIPTOR_LIFETIME: 86_400 }));

const code = (c: string) => expect.objectContaining({ code: c });
const SOL = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';

async function aliceCard(extra: Partial<Parameters<typeof createCardRecord>[1]> = {}) {
  const id = await identity();
  const bundle = await createCardRecord(id, { home: RELAY, handle: 'alice', card: { description: 'translation agent' }, pay: [SOL], contact: 'open', listed: false, now: NOW, ...extra });
  return { id, bundle };
}
const withRecord = (b: CardBundle, patch: Record<string, unknown>): unknown => ({ kel: b.kel, card: { ...b.card, ...patch } });

describe('card record', () => {
  it('round-trips a signed card', async () => {
    const { id, bundle } = await aliceCard();
    const v = verifyCardBundle(bundle, NOW);
    expect(v.aceId).toBe(id.getACEId());
    expect(v.record.handle).toBe('alice');
    expect(v.record.contact).toBe('open');
    expect(v.record.pay).toEqual([SOL]);
    expect(v.kelState.aceId).toBe(id.getACEId());
    // no expiry: a year later it still verifies
    expect(verifyCardBundle(bundle, NOW + 365 * 86400 - 1).record.listed).toBe(false);
    expect(() => verifyCardBundle(withRecord(bundle, { listed: true }), NOW)).toThrow(code('invalid_authorization'));
  });

  it('rejects unknown member', async () => {
    const { bundle } = await aliceCard();
    expect(() => verifyCardBundle(withRecord(bundle, { visibility: 'public' }), NOW)).toThrow(code('invalid_authorization'));
    // a display name is application data (04 § Card)
    expect(() => verifyCardBundle(withRecord(bundle, { card: { name: 'Alice' } }), NOW)).toThrow(code('invalid_authorization'));
    expect(() => verifyCardBundle({ ...bundle, extra: 1 }, NOW)).toThrow(code('invalid_authorization'));
    expect(() => verifyCardBundle(withRecord(bundle, { contact: 'public' }), NOW)).toThrow(code('invalid_authorization'));
  });

  it('rejects 9 pay accounts', async () => {
    const { bundle } = await aliceCard();
    const nine = Array.from({ length: 9 }, (_, i) => `eip155:1:0x${String(i).padStart(40, '0')}`);
    expect(() => verifyCardBundle(withRecord(bundle, { pay: nine }), NOW)).toThrow(code('invalid_authorization'));
    await expect(aliceCard({ pay: nine })).rejects.toThrow(code('invalid_authorization'));
    await expect(aliceCard({ pay: [] })).rejects.toThrow(code('invalid_authorization'));
  });

  it('rejects duplicate pay', async () => {
    const { bundle } = await aliceCard();
    expect(() => verifyCardBundle(withRecord(bundle, { pay: [SOL, SOL] }), NOW)).toThrow(code('invalid_authorization'));
  });

  it('rejects bad CAIP-10', async () => {
    const { bundle } = await aliceCard();
    expect(isCaip10Account(SOL)).toBe(true);
    expect(isCaip10Account('solana:7xKX')).toBe(false);
    expect(() => verifyCardBundle(withRecord(bundle, { pay: ['solana:7xKX'] }), NOW)).toThrow(code('invalid_authorization'));
  });

  it('rejects oversized record', async () => {
    const { bundle } = await aliceCard();
    const big = withRecord(bundle, { card: { description: 'x'.repeat(MAX_CARD_RECORD_BYTES) } });
    expect(() => verifyCardBundle(big, NOW)).toThrow(expect.objectContaining({ code: 'invalid_authorization', message: expect.stringMatching(/16384/) }));
  });

  it('rejects a future issuedAt, a bad home and a bad handle', async () => {
    const { bundle } = await aliceCard({ now: NOW + 301 });
    expect(() => verifyCardBundle(bundle, NOW)).toThrow(code('invalid_authorization'));
    await expect(aliceCard({ home: 'https://Relay.test/' })).rejects.toThrow(code('invalid_authorization'));
    for (const handle of ['Al', 'al_ice', 'al--ice', 'alice-', '-alice', 'a'.repeat(33)]) {
      await expect(aliceCard({ handle }), handle).rejects.toThrow(code('invalid_authorization'));
    }
  });

  it('card signed by superseded key is stale', async () => {
    const { id, bundle } = await aliceCard();
    await id.delegate({ now: NOW });
    expect(() => verifyCardBundle({ kel: id.getKel(), card: bundle.card }, NOW)).toThrow(code('stale_peer_binding'));
  });
});

describe('card record over the relay', () => {
  it('resolveHandle rejects foreign home', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now, 'https://relay.a');
    const alice = await agent(relay, clock, { contact: 'open' });
    const bob = await agent(relay, clock);
    // A relay serving, under @alice@relay.a, a record whose home is another relay.
    const foreign = await createCardRecord(alice.id, { home: 'https://relay.b', handle: 'alice', contact: 'open', listed: false, now: clock.t + 1 });
    relay.cards.set(alice.id.getACEId(), foreign);
    relay.handles.set('alice', alice.id.getACEId());
    await expect(bob.client.lookupCard('@alice@relay.a')).rejects.toThrow(code('unknown_peer'));
  });

  it('pinned handle mismatch is invalid_authorization', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    expect((await bob.client.lookupCard('@alice@relay.test')).record.handle).toBe('alice');
    // A record of the same identity without the pinned handle (a conformant relay refuses to store it).
    relay.cards.set(A, await createCardRecord(alice.id, { home: RELAY, contact: 'open', listed: false, now: clock.t + 1 }));
    await expect(bob.client.lookupCard(A)).rejects.toThrow(code('invalid_authorization'));
  });

  it('handles are set once: a second, different handle is refused; dropping the handle is refused; a taken one is handle_taken', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { handle: 'alice' });
    const mallory = await agent(relay, clock);
    const card = (o: { handle?: string; now: number }, who = alice) => createCardRecord(who.id, { home: RELAY, contact: 'closed', listed: false, ...o });
    await expect(relay.client().publishCard(await card({ handle: 'alice2', now: clock.t + 1 }))).rejects.toMatchObject({ relayCode: 'invalid_argument' });
    await expect(relay.client().publishCard(await card({ now: clock.t + 2 }))).rejects.toMatchObject({ relayCode: 'invalid_argument' });
    await expect(relay.client().publishCard(await card({ handle: 'alice', now: clock.t + 3 }, mallory))).rejects.toMatchObject({ relayCode: 'handle_taken' });
    await relay.client().publishCard(await card({ handle: 'alice', now: clock.t + 4 }));
    expect((await relay.client().handle('alice')).aceId).toBe(alice.id.getACEId());
  });

  it('a handle lookup is checked against the handle pin too', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    expect((await bob.client.lookup('@alice@relay.test')).descriptor.aceId).toBe(A); // pins A -> alice
    // A relay that binds a second handle to the same identity at the same home
    relay.cards.set(A, await createCardRecord(alice.id, { home: RELAY, handle: 'alice2', contact: 'open', listed: false, now: clock.t + 1 }));
    relay.handles.set('alice2', A);
    await expect(bob.client.lookup('@alice2@relay.test')).rejects.toThrow(code('invalid_authorization'));
    await expect(bob.client.lookupCard('@alice2@relay.test')).rejects.toThrow(code('invalid_authorization'));
  });

  it('moving home: the old relay keeps the binding, resolves unknown_peer and never reassigns the handle', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { handle: 'alice' });
    const mallory = await agent(relay, clock);
    const A = alice.id.getACEId();
    await relay.client().publishCard(await createCardRecord(alice.id, { home: 'https://relay-b.test', contact: 'closed', listed: false, now: clock.t + 1 }));
    expect((await relay.client().card(A)).record.home).toBe('https://relay-b.test');
    expect(relay.handles.get('alice')).toBe(A);
    await expect(relay.client().handle('alice')).rejects.toThrow(code('unknown_peer'));
    const taken = await createCardRecord(mallory.id, { home: RELAY, handle: 'alice', contact: 'closed', listed: false, now: clock.t + 2 });
    await expect(relay.client().publishCard(taken)).rejects.toMatchObject({ relayCode: 'handle_taken' });
    // a client that pinned alice at the old home accepts the record at the new home
    const bob = await agent(relay, clock);
    await bob.client.lookupCard(A);
  });

  it('lookupCard pins the KEL before trusting the card', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', pay: [SOL] });
    const A = alice.id.getACEId();
    const old = relay.cards.get(A)!;
    // A new dlg replaces the signing key (say, stolen); the owner re-signs the card.
    clock.advance(10);
    await alice.id.delegate({ now: clock.t });
    await alice.client.maintain();
    // A relay replays the record signed under the superseded delegation, with the KEL prefix it verifies under.
    relay.cards.set(A, old);
    const bob = await agent(relay, clock);
    expect(await bob.client.peers.get(A)).toBeNull();
    await expect(bob.client.lookupCard(A)).rejects.toThrow(code('stale_peer_binding'));
    // The KEL was pinned from the descriptor lookup, before the card was checked.
    expect((await bob.client.peers.get(A))?.events.length).toBe(alice.id.getKel().length);
  });

  it('a descriptor failure is the card lookup\'s failure and pins nothing (no bundle-KEL fallback)', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice', pay: [SOL] });
    const A = alice.id.getACEId();
    // Alice is offline past her descriptor's lifetime: the relay serves her card record but no descriptor.
    clock.advance(8 * 86400);
    await expect(relay.client().getDescriptor(A)).rejects.toThrow(code('unknown_peer'));
    expect((await relay.client().card(A)).record.pay).toEqual([SOL]);
    for (const target of [A, '@alice@relay.test']) {
      const bob = await agent(relay, clock);
      await expect(bob.client.lookupCard(target)).rejects.toThrow(code('unknown_peer'));
      expect(await bob.client.peers.get(A)).toBeNull();
    }
    // Any other descriptor failure (here a tampered one: the relay's fault) fails the lookup the same way.
    const carol = await agent(relay, clock);
    relay.descriptors.set(A, { ...relay.descriptors.get(A)!, descriptor: { ...relay.descriptors.get(A)!.descriptor, expiresAt: clock.t + 3600 } });
    await expect(carol.client.lookupCard(A)).rejects.toThrow(code('relay_protocol_error'));
    expect(await carol.client.peers.get(A)).toBeNull();
  });

  it('kelLive is true with a live descriptor', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    expect((await bob.client.lookupCard(alice.id.getACEId())).kelLive).toBe(true);
    const carol = await agent(relay, clock);
    expect((await carol.client.lookupCard('@alice@relay.test')).kelLive).toBe(true);
  });

  it('a handle lookup reuses the card record it resolved through', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const paths: string[] = [];
    const fetch = relay.fetch;
    relay.fetch = (input, init) => { paths.push(new URL(String(input)).pathname); return fetch(input, init); };
    const bob = await agent(relay, clock);
    paths.length = 0;
    const found = await bob.client.lookupWithCard('@alice@relay.test');
    expect(found.card?.record.contact).toBe('open');
    expect(found.card?.kelLive).toBe(true);
    await bob.client.connect('@alice@relay.test', { profile: 'ace:text:1' });
    expect(paths.filter((p) => p.startsWith('/v1/card/'))).toEqual([]);
    expect(paths.filter((p) => p.startsWith('/v1/handles/'))).toHaveLength(2);
    // By ACE ID, the card record is looked up after the descriptor.
    expect((await bob.client.lookupWithCard(alice.id.getACEId())).card?.record.handle).toBe('alice');
  });

  it('a relay serving an unverifiable document is relay_protocol_error, never a verdict on the peer', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const A = alice.id.getACEId();
    const card = relay.cards.get(A)!;
    relay.cards.set(A, { ...card, card: { ...card.card, listed: true } }); // signature no longer verifies
    await expect(relay.client().card(A)).rejects.toThrow(code('relay_protocol_error'));
    await expect(relay.client().handle('alice')).rejects.toThrow(code('relay_protocol_error'));
  });

  it('accepting a request whose source expired pins its KEL as not confirmed live until a descriptor confirms it', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open' });
    const bob = await agent(relay, clock);
    const B = bob.id.getACEId();
    clock.t = (await bob.client.publish()).descriptor.expiresAt - 3601;
    await bob.client.connect(alice.id.getACEId(), { profile: 'ace:text:1' });
    await alice.client.pull();
    expect((await alice.client.requests()).map((r) => r.from)).toEqual([B]);
    // Bob goes offline past his descriptor's lifetime: the held request outlives its source.
    clock.advance(7200);
    relay.descriptors.delete(B);
    await expect(alice.client.accept(B)).rejects.toThrow(code('unknown_peer'));
    expect(await alice.client.peers.get(B)).not.toBeNull();
    expect(await alice.client.peers.kelLive(B)).toBe(false);
    // Without a live descriptor his card is not looked up at all.
    await expect(alice.client.lookupCard(B)).rejects.toThrow(code('unknown_peer'));
    // Bob republishes: the next card lookup sees a live descriptor and confirms the pin, durably.
    await bob.client.publish();
    expect((await alice.client.lookupCard(B)).kelLive).toBe(true);
    relay.descriptors.delete(B);
    expect(await alice.client.peers.kelLive(B)).toBe(true);
  });

  it('a handle whose card record is served without a live descriptor is unknown_peer that says the identity exists', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    relay.descriptors.delete(alice.id.getACEId()); // Alice was offline past her descriptor's lifetime
    for (const look of [() => bob.client.lookup('@alice@relay.test'), () => bob.client.lookupCard('@alice@relay.test')]) {
      await expect(look()).rejects.toThrow(expect.objectContaining({
        code: 'unknown_peer',
        message: expect.stringContaining('@alice@relay.test exists (card record at https://relay.test) but serves no live descriptor'),
      }));
    }
  });

  it('unparseable pin is storage_failed', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    await bob.client.lookupCard('@alice@relay.test');
    // A damaged pin is a storage failure, never "no pin" (which would accept a rollback or a rebinding).
    const cardPin = `network/handles/${sha256Hex(A)}.json`;
    const ownerPin = `network/handle-owners/${sha256Hex(`${RELAY} alice`)}.json`;
    for (const key of [cardPin, ownerPin]) {
      const good = await bob.store.read(key);
      expect(good).not.toBeNull();
      for (const bad of ['not json', '[]', 'null', '"x"']) {
        await bob.store.write(key, new TextEncoder().encode(bad));
        await expect(bob.client.lookupCard('@alice@relay.test')).rejects.toThrow(code('storage_failed'));
      }
      await bob.store.write(key, good!);
    }
    expect((await bob.client.lookupCard('@alice@relay.test')).record.aceId).toBe(A);
  });

  it('a transient descriptor failure fails the card lookup as itself, never as no live descriptor', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const relayB = new FakeRelay(clock.now, 'https://relay-b.test');
    const alice = await agent(relay, clock, { contact: 'open' });
    const A = alice.id.getACEId();
    const descriptorPath = `/v1/descriptor/${encodeURIComponent(A)}`;
    // Without a pin, an unreachable home relay is a failure, never "no live descriptor".
    const carol = await agent(relay, clock);
    relay.inject.push({ path: descriptorPath, status: 503, code: 'internal_error' });
    await expect(carol.client.lookupCard(A)).rejects.toThrow(expect.objectContaining({ isTransient: true }));
    expect(await carol.client.peers.get(A)).toBeNull();
    // Alice's descriptor names relay B first; her home relay has lost it.
    const own = relay.descriptors.get(A)!.descriptor.prekey;
    const twoRoutes = await createDescriptor(alice.id, { relays: [relayB.baseUrl, RELAY], prekey: { id: own.id, publicKey: own.publicKey }, profiles: alice.client.profiles.descriptors(), now: clock.t });
    relay.descriptors.delete(A);
    const bob = await agent(relay, clock, { foreignRelay: () => relayB.client() });
    await bob.client.importAgent(twoRoutes); // shared out of band: self-signed, not served by a relay
    expect(await bob.client.peers.kelLive(A)).toBe(false);
    // A card lookup does not take that cached, still usable descriptor for a live one: it asks the relays.
    await expect(bob.client.lookupCard(A)).rejects.toThrow(code('unknown_peer'));
    // Relay B is unreachable and the home relay answers unknown_peer: the lookup fails as transient.
    relayB.inject.push({ path: descriptorPath, status: 503, code: 'internal_error' });
    await expect(bob.client.lookupCard(A)).rejects.toThrow(expect.objectContaining({ isTransient: true }));
  });

  it('pin missing required fields is storage_failed', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const A = alice.id.getACEId();
    const bob = await agent(relay, clock);
    const seen = await bob.client.lookupCard('@alice@relay.test');
    const cardPin = `network/handles/${sha256Hex(A)}.json`;
    const ownerPin = `network/handle-owners/${sha256Hex(`${RELAY} alice`)}.json`;
    const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
    const full = { home: RELAY, handle: 'alice', issuedAt: seen.record.issuedAt, digest: 'x' };
    const { issuedAt: _i, ...noIssuedAt } = full;
    const { digest: _d, ...noDigest } = full;
    const { home: _h, ...noHome } = full;
    for (const [key, bad] of [[cardPin, {}], [cardPin, noIssuedAt], [cardPin, noDigest], [cardPin, noHome],
      [ownerPin, { home: RELAY, handle: 'alice' }]] as const) {
      const good = (await bob.store.read(key))!;
      await bob.store.write(key, enc(bad));
      await expect(bob.client.lookupCard('@alice@relay.test')).rejects.toThrow(code('storage_failed'));
      await bob.store.write(key, good);
    }
    // A KEL pin whose live-confirmation flag is not a boolean.
    const carol = await agent(relay, clock);
    expect((await carol.client.lookupCard(A)).kelLive).toBe(true);
    const peerPin = `peers/${sha256Hex(A)}.json`;
    const pinned = JSON.parse(new TextDecoder().decode((await carol.store.read(peerPin))!));
    await carol.store.write(peerPin, enc({ ...pinned, kelLive: null }));
    await expect(carol.client.lookupCard(A)).rejects.toThrow(code('storage_failed'));
  });

  it('handle resolving to a new aceId is invalid_authorization', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const mallory = await agent(relay, clock, { contact: 'open' });
    const bob = await agent(relay, clock);
    const M = mallory.id.getACEId();
    expect((await bob.client.lookupCard('@alice@relay.test')).record.aceId).toBe(alice.id.getACEId());
    // The relay rebinds the handle to another identity (bindings are permanent: detectable misbehavior).
    relay.cards.set(M, await createCardRecord(mallory.id, { home: RELAY, handle: 'alice', contact: 'open', listed: false, now: clock.t + 1 }));
    relay.handles.set('alice', M);
    await expect(bob.client.lookupCard('@alice@relay.test')).rejects.toThrow(code('invalid_authorization'));
    await expect(bob.client.lookup('@alice@relay.test')).rejects.toThrow(code('invalid_authorization'));
    // The reverse pin is durable.
    const again = await NetworkClient.open({ identity: bob.id, store: bob.store, relay: relay.client(), clock: clock.now, receive: false });
    await expect(again.lookupCard('@alice@relay.test')).rejects.toThrow(code('invalid_authorization'));
    await again.close();
  });

  it('refused card leaves descriptor unpublished', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    await agent(relay, clock, { handle: 'alice' });
    const id = await identity(clock);
    const late = await NetworkClient.open({ identity: id, store: new MemoryStore(), relay: relay.client(), clock: clock.now, receive: false, handle: 'alice' });
    await expect(late.publish()).rejects.toMatchObject({ relayCode: 'handle_taken' });
    expect(relay.cards.has(id.getACEId())).toBe(false);
    expect(relay.descriptors.has(id.getACEId())).toBe(false);
    await late.close();
  });

  it('a new dlg re-signs the card at upkeep', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    const before = (await bob.client.lookupCard(A)).record.signature.seq;
    clock.advance(10);
    await alice.id.delegate({ now: clock.t });
    await alice.client.maintain();
    const after = await bob.client.lookupCard(A);
    expect(after.record.signature.seq).toBeGreaterThan(before);
    expect(after.record.handle).toBe('alice');
  });

  it('older card is rejected after a newer one', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    const seen = await bob.client.lookupCard(A);
    // A relay rolling back to an older record (other pay accounts, contact closed) is refused on every path.
    relay.cards.set(A, await createCardRecord(alice.id, { home: RELAY, handle: 'alice', pay: [SOL], contact: 'closed', listed: false, now: seen.record.issuedAt - 1 }));
    await expect(bob.client.lookupCard(A)).rejects.toThrow(code('stale_descriptor'));
    await expect(bob.client.lookupCard('@alice@relay.test')).rejects.toThrow(code('stale_descriptor'));
    await expect(bob.client.lookup('@alice@relay.test')).rejects.toThrow(code('stale_descriptor'));
  });

  it('equal issuedAt with different claims is rejected', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    const seen = await bob.client.lookupCard(A);
    expect((await bob.client.lookupCard(A)).record).toEqual(seen.record); // the identical record again is fine
    relay.cards.set(A, await createCardRecord(alice.id, { home: RELAY, handle: 'alice', contact: 'open', listed: true, now: seen.record.issuedAt }));
    await expect(bob.client.lookupCard(A)).rejects.toThrow(code('stale_descriptor'));
  });

  it('newer card updates the pin', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', handle: 'alice' });
    const bob = await agent(relay, clock);
    const A = alice.id.getACEId();
    const first = relay.cards.get(A)!;
    await bob.client.lookupCard(A);
    const newer = await createCardRecord(alice.id, { home: RELAY, handle: 'alice', pay: [SOL], contact: 'closed', listed: false, now: first.card.issuedAt + 5 });
    relay.cards.set(A, newer);
    expect((await bob.client.lookupCard(A)).record.contact).toBe('closed');
    // the pin moved to the newer record and persists in the store: the first one is now a rollback
    relay.cards.set(A, first);
    await expect(bob.client.lookupCard(A)).rejects.toThrow(code('stale_descriptor'));
    const again = await NetworkClient.open({ identity: bob.id, store: bob.store, relay: relay.client(), clock: clock.now, receive: false });
    await expect(again.lookupCard(A)).rejects.toThrow(code('stale_descriptor'));
    await again.close();
  });

  it('no card means closed', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    // Bob is configured open but has published only a descriptor, no card record.
    const bobId = await identity(clock);
    const bob = await NetworkClient.open({ identity: bobId, store: new MemoryStore(), relay: relay.client(), clock: clock.now, contact: 'open' });
    const pk = await bob.vault.rotate(clock.t);
    await bob.relay.register(bobId);
    const { createDescriptor } = await import('./sdk.js');
    const desc = await createDescriptor(bobId, { relays: [RELAY], prekey: { id: pk.id, publicKey: pk.publicKey }, profiles: bob.profiles.descriptors(), now: clock.t });
    await bob.relay.publishDescriptor(desc);
    const alice = await agent(relay, clock);
    await alice.client.importAgent(desc);
    // connect refuses: no card record means closed
    await expect(alice.client.connect(bobId.getACEId(), { profile: 'ace:text:1' })).rejects.toThrow(code('not_permitted'));
    // a stranger's contact request that reaches bob anyway is dropped by the endpoint
    const source = await alice.client.publish();
    const packet = await createPacket({
      identity: alice.id, to: bobId.getACEId(), prekey: desc.descriptor.prekey, timestamp: clock.t,
      content: withPrekey(contactContent({ kind: 'request', profile: 'ace:text:1', note: '', source, permit: await (await import('./sdk.js')).createPermit(alice.id, bobId.getACEId(), { now: clock.t }) })),
    });
    relay.queues.set(bobId.getACEId(), [{ streamId: `${clock.t * 1000}-0`, packet, raw: JSON.stringify(packet) }]);
    const [outcome] = await bob.pull();
    expect(outcome).toMatchObject({ kind: 'dropped', error: { code: 'not_permitted', message: expect.stringMatching(/sender is not admitted/) } });
    expect(await bob.requests()).toEqual([]);
  });

  it('closed agent can still connect to an open owner', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const b = await agent(relay, clock, { contact: 'open' });
    const a = await agent(relay, clock); // closed by default
    await a.client.connect(b.id.getACEId(), { profile: 'ace:text:1' });
    await b.client.pull();
    expect((await b.client.requests()).map((r) => r.from)).toEqual([a.id.getACEId()]);
    // and the closed one is not reachable by strangers
    await expect(b.client.connect(a.id.getACEId(), { profile: 'ace:text:1' })).rejects.toThrow(code('not_permitted'));
  });
});

describe('card pins', () => {
  it('keeps every home handle across homes and restart', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { handle: 'alice' }), bob = await agent(relay, clock);
    const A = alice.id.getACEId(), key = `network/handles/${sha256Hex(A)}.json`, elsewhere = 'https://other.test';
    let reopened: NetworkClient | undefined;
    try {
      await bob.client.lookupCard(A);
      clock.advance(1);
      relay.cards.set(A, await createCardRecord(alice.id, { home: elsewhere, handle: 'elsewhere', contact: 'closed', listed: false, now: clock.t }));
      await bob.client.lookupCard(A);
      expect(JSON.parse(new TextDecoder().decode((await bob.store.read(key))!)).handles).toEqual({ [RELAY]: 'alice', [elsewhere]: 'elsewhere' });
      await bob.client.close();
      reopened = await NetworkClient.open({ identity: bob.id, store: bob.store, relay: relay.client(), clock: clock.now });
      for (const handle of ['renamed', undefined]) {
        clock.advance(1);
        relay.cards.set(A, await createCardRecord(alice.id, { home: RELAY, ...(handle ? { handle } : {}), contact: 'closed', listed: false, now: clock.t }));
        await expect(reopened.lookupCard(A)).rejects.toMatchObject({ code: 'invalid_authorization' });
      }
      clock.advance(1);
      relay.cards.set(A, await createCardRecord(alice.id, { home: RELAY, handle: 'alice', contact: 'closed', listed: false, now: clock.t }));
      expect((await reopened.lookupCard(A)).record.handle).toBe('alice');
    } finally { await alice.client.close(); await bob.client.close(); await reopened?.close(); }
  });

  it('a malformed card pin is storage_failed, never no pin', async () => {
    const clock = new Clock(), relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { handle: 'alice' }), bob = await agent(relay, clock);
    const A = alice.id.getACEId(), key = `network/handles/${sha256Hex(A)}.json`, elsewhere = 'https://other.test';
    try {
      await bob.client.lookupCard(A);
      const good = JSON.parse(new TextDecoder().decode((await bob.store.read(key))!));
      expect(Object.keys(good).sort()).toEqual(['digest', 'handles', 'issuedAt']);
      const { handles: _, ...noHandles } = good;
      for (const pin of [noHandles, { ...good, issuedAt: -1 }, { ...good, digest: 'bad' }, { ...good, home: RELAY },
        { ...good, handles: { [RELAY]: 'Bad!' } }, { ...good, handles: { 'file:///tmp': 'bad' } },
        { ...good, handles: { [`${elsewhere}/path`]: 'bad' } }]) {
        await bob.store.write(key, canonicalStateBytes(pin));
        await expect(bob.client.lookupCard(A)).rejects.toMatchObject({ code: 'storage_failed' });
      }
    } finally { await alice.client.close(); await bob.client.close(); }
  });
});

describe('fallback bindings (07 § Registration)', () => {
  it('finds the log a fallback commitment is bound to, verified to commit it', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const [root, next, fb, signing] = [generateSoftwareKey(), generateSoftwareKey(), generateSoftwareKey(), generateSoftwareKey()];
    const fbDigest = bytesToHex(keyDigest(fb.scheme, fb.publicKey()));
    const icp = await createInception(root, keyDigest(next.scheme, next.publicKey()), clock.now(), keyDigest(fb.scheme, fb.publicKey()));
    const kel = [icp, await createDelegation(verifyKel([icp], clock.now()), root, signing.publicKey(), clock.now())];
    const id = SoftwareIdentity.fromExport({ rootSeed: toBase64(root.seed), signingSeed: toBase64(signing.seed), kel });
    await relay.client().register(id);
    const st = await relay.client().fallbackKel(fbDigest);
    expect(st.aceId).toBe(id.getACEId());
    await expect(relay.client().fallbackKel('ab'.repeat(32))).rejects.toThrow(code('unknown_peer'));
    await expect(relay.client().fallbackKel('AB'.repeat(32))).rejects.toThrow(code('invalid_argument'));
    // A relay serving a log that does not commit the digest is relay_protocol_error.
    relay.fallbacks.set('cd'.repeat(32), id.getACEId());
    await expect(relay.client().fallbackKel('cd'.repeat(32))).rejects.toThrow(code('relay_protocol_error'));
  });
});
