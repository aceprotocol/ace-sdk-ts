// Random histories of two agents, checked against what must hold after any order of events. A failure prints its steps;
// HISTORIES=<n> runs more of them.
import { describe, expect, it, vi } from 'vitest';
import {
  AdmissionBook, MemoryStore, MessageLog, NetworkClient, RelayClient, SoftwareIdentity, SoftwareKey, contactContent, createDescriptor, createPacket, createPermit,
  parseInviteLink, type ACEStore, type NetworkClientOptions, type ParsedMessage, type PrivateContent,
} from './sdk.js';
import { inviteCodeOf } from '../src/invite-link.js';
import { PREKEY_ROTATION_SECONDS, TIMESTAMP_WINDOW_SECONDS } from '../src/limits.js';
import { Clock, FakeRelay, agent, msg, stateOf, withPrekey, type TestAgent } from './helpers.js';

/** Stand-ins of the same sizes, bound to their keys: with the real ones only a few histories fit into a test run. */
const { sized, random32 } = await vi.hoisted(async () => {
  const { createHash, randomBytes } = await import('node:crypto');
  const sized = (outputLength: number, ...parts: Uint8Array[]) => new Uint8Array(parts.reduce((h, p) => h.update(p), createHash('shake256', { outputLength })).digest());
  return { sized, random32: () => new Uint8Array(randomBytes(32)) };
});
vi.mock('@noble/post-quantum/ml-dsa.js', () => {
  const sign = (m: Uint8Array, key: Uint8Array, { context }: { context: Uint8Array }) => sized(3309, key, context, m);
  return { ml_dsa65: {
    keygen: (seed: Uint8Array) => { const key = sized(1952, seed); return { publicKey: key, secretKey: key }; }, sign,
    verify: (sig: Uint8Array, m: Uint8Array, key: Uint8Array, o: { context: Uint8Array }) => Buffer.compare(sig, sign(m, key, o)) === 0,
  } };
});
vi.mock('@noble/post-quantum/hybrid.js', () => ({ ml_kem768_x25519: {
  getPublicKey: (seed: Uint8Array) => sized(1216, seed),
  encapsulate: (key: Uint8Array) => { const r = random32(), cipherText = new Uint8Array(1120); cipherText.set(r); return { cipherText, sharedSecret: sized(32, key, r) }; },
  decapsulate: (ct: Uint8Array, seed: Uint8Array) => sized(32, sized(1216, seed), ct.subarray(0, 32)),
} }));

const TEXT = 'ace:text:1';
const seeds = (n: number) => Array.from({ length: Number(process.env.HISTORIES ?? n) }, (_, i) => i * 7919 + 1);
/** The same histories on every run (Park-Miller). */
function random(seed: number) {
  const next = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  next();
  return { next, pick: <T>(from: readonly T[]): T => from[Math.floor(next() * from.length)] };
}

describe('admission ends where both owners decided, whatever was lost on the way', () => {
  const STEPS = ['connect', 'connect', 'connect', 'connect', 'accept', 'accept', 'reject', 'block', 'unblock', 'lose state', 'lose state', 'relay forgets', 'sends fail', 'sends fail', 'posts fail', 'pull', 'pull', 'pull', 'pull', 'upkeep'] as const;

  it.each(seeds(150))('history %i', async (seed) => {
    const { next, pick } = random(seed), clock = new Clock(), relay = new FakeRelay(clock.now), steps: string[] = [];
    const sides = [await agent(relay, clock, { contact: 'open' }), await agent(relay, clock, { contact: 'open' })];
    const id = sides.map((s) => s.id.getACEId()), book = (i: number) => sides[i].client.admission;
    const record = (i: number) => book(i).get(id[1 - i]);
    /** What each owner last decided about the other; undefined after a request that may or may not have been sent. */
    const wants: Array<boolean | undefined> = [false, false];
    const pull = async (i: number) => {
      const asked = (await record(i))?.status === 'pending';
      for (let n = 0; n < 4 && (n === 0 || relay.pending(id[i]) > 0); n++) { await sides[i].client.pull().catch(() => {}); clock.advance(31); }
      if (asked && await record(i) === null) wants[i] = false; // declined by the other
    };
    const check = async () => {
      for (const i of [0, 1]) if (wants[i] === false) expect((await record(i))?.status, `${steps.join(', ')}: admitted without a decision`).not.toBe('admitted');
    };
    if (next() < 0.5) { // from an established contact
      steps.push('admitted');
      await sides[0].client.connect(id[1], { profile: TEXT });
      await pull(1);
      await sides[1].client.accept(id[0]);
      await pull(0);
      wants.fill(true);
    }
    for (let n = 3 + Math.floor(next() * 7); n > 0; n--) {
      const i = pick([0, 1]), peer = id[1 - i], step = pick(STEPS), { client } = sides[i], old = await record(i);
      const held = await book(i).request(peer) !== null;
      if ((step === 'connect' && old?.status === 'blocked') || (step === 'unblock' && old?.status !== 'blocked')) continue;
      if ((step === 'accept' && !held) || (step === 'reject' && (!held || old?.status === 'admitted' && old.issued !== undefined))) continue;
      steps.push(`${i} ${step}`);
      clock.advance(pick([1, 45]));
      if (step === 'connect') {
        wants[i] = await client.connect(peer, { profile: TEXT }).then(() => true, () => old?.status === 'admitted' ? wants[i] : undefined);
      } else if (step === 'accept') {
        wants[i] = true;
        await client.accept(peer).catch(() => {});
      } else if (step === 'reject') {
        await client.reject(peer);
        if (old?.status !== 'pending') wants[i] = false;
      } else if (step === 'block' || step === 'lose state') {
        if (step === 'block') await client.block(peer);
        else { await book(i).update(peer, () => null); await book(i).deleteRequest(peer); }
        wants[i] = false;
      } else if (step === 'unblock') await client.unblock(peer).catch(() => {});
      else if (step === 'sends fail') for (let k = pick([1, 3, 6]); k > 0; k--) relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
      else if (step === 'posts fail') relay.inject.push({ path: pick(['/v1/register', '/v1/card', '/v1/descriptor', '/v1/blocks']), status: 503, code: 'internal_error' });
      else if (step === 'relay forgets') {
        for (const of of [relay.kels, relay.descriptors, relay.cards]) of.delete(id[i]);
        relay.blocks.delete(`${id[i]}|${peer}`);
      } else if (step === 'pull') await pull(i);
      else await client.maintain().catch(() => {});
      await check();
    }
    relay.inject.length = 0;
    // A block outlives the loss of its record at the relay, until its owner lifts it.
    for (const i of [0, 1]) if (wants[i] === true && relay.blocks.get(`${id[i]}|${id[1 - i]}`)?.blocked) await sides[i].client.unblock(id[1 - i]);
    for (const i of [0, 1, 0, 1, 0, 1]) { await sides[i].client.maintain().catch(() => {}); await pull(i); clock.advance(60); }
    await check();
    for (const i of [0, 1]) {
      expect([relay.kels, relay.descriptors, relay.cards].map((m) => m.has(id[i])), steps.join(', ')).toEqual([true, true, true]);
      if ((await record(i))?.status === 'blocked') expect(relay.blocks.get(`${id[i]}|${id[1 - i]}`)?.blocked, steps.join(', ')).toBe(true);
    }
    if (wants[0] !== true || wants[1] !== true) return;
    for (const i of [0, 1]) { await sides[i].client.send(id[1 - i], TEXT, { message: `from ${i}` }); await pull(1 - i); }
    expect(sides.map((s) => s.received.map((m) => m.body.message)), steps.join(', ')).toEqual([['from 1'], ['from 0']]);
  });
});

/** An agent whose process can die: after `fuse` more store accesses and requests nothing it does takes effect, until it is started again. */
async function mortal(relay: FakeRelay, clock: Clock, o: Partial<NetworkClientOptions> = {}) {
  const store = new MemoryStore(), id = await SoftwareIdentity.generate({ now: clock.t }), received: ParsedMessage[] = [];
  const x = { id, store, received, fuse: Infinity, client: undefined as unknown as NetworkClient, open, restart };
  const live = async <T>(act: () => Promise<T>, sent = false): Promise<T> => {
    if (x.fuse-- <= 0) { if (sent && x.fuse === -1) await act().catch(() => {}); throw new Error('the process is dead'); } // its last request was still sent
    return act();
  };
  const held: ACEStore = {
    read: (k) => live(() => store.read(k)), write: (k, v) => live(() => store.write(k, v)), delete: (k) => live(() => store.delete(k)), list: (k) => live(() => store.list(k)),
    lock: (n, t) => live(() => store.lock(n, t)),
  };
  async function open() {
    const fetch = ((u: string, init?: RequestInit) => live(() => relay.fetch(u, init), true)) as typeof globalThis.fetch;
    x.client = await NetworkClient.open({
      identity: id, store: held, relay: new RelayClient(relay.baseUrl, { fetch, clock: clock.now }), clock: clock.now, onMessage: (m) => { received.push(m); }, ...o,
    });
  }
  async function restart() {
    const dead = x.fuse <= 0;
    if (dead) await x.client.close();
    x.fuse = Infinity;
    if (dead) await open();
  }
  await open();
  await x.client.publish();
  return x;
}

describe('an invite link admits the first identity that presents it, and nobody else', () => {
  const STEPS = ['link', 'link', 'connect', 'connect', 'connect', 'connect', 'plain', 'plain', 'accept', 'reject', 'withdraw', 'block', 'unblock', 'sends fail', 'posts fail', 'lose replies', 'new key', 'week', 'pull', 'pull', 'pull', 'upkeep'] as const;

  it.each(seeds(200))('history %i', async (seed) => {
    const { next, pick } = random(seed), clock = new Clock(), relay = new FakeRelay(clock.now), steps: string[] = [];
    // The accept rule is for an open identity: it must let nobody in while a link alone holds the door open.
    const open = next() < 0.3, alice = await mortal(relay, clock, { ...(open ? { contact: 'open' } : { acceptProfiles: [TEXT] }), messageLog: { contacts: true } }), a = alice.id.getACEId();
    const admission = new AdmissionBook(alice.store, { clock: clock.now }), log = new MessageLog(alice.store, { clock: clock.now });
    const guests = [await mortal(relay, clock), await mortal(relay, clock), await mortal(relay, clock)], ids = guests.map((g) => g.id.getACEId()), everyone = [alice, ...guests];
    const links: Array<{ link: string; expiresAt: number; name: string; withdrawn?: boolean; shown: Set<string> }> = [], blocked = new Set<string>();
    const accepted = new Set<string>(), declined = new Set<string>(), over = new Set<string>();
    let lost = false; // a link of a process that died before it told anyone
    const pull = async (x: typeof alice) => { for (let n = 0; n < 4 && (n === 0 || relay.pending(x.id.getACEId()) > 0); n++) { await x.client.pull().catch(() => {}); clock.advance(31); } };
    const admitted = async () => (await admission.list()).filter((r) => r.status === 'admitted');
    const check = async () => {
      const why = steps.join(', '), inside = await admitted(), names = inside.flatMap((r) => r.name ?? []);
      expect(new Set(names).size, `${why}: one link let two in`).toBe(names.length); // every link has its own name
      for (const r of inside) {
        if (accepted.has(r.aceId)) continue; // alice decided, whatever its name
        expect(links.find((l) => l.name === r.name)?.shown.has(r.aceId), `${why}: let in without its link`).toBe(true);
        expect(await log.list({ from: r.aceId, type: 'ace:contact:1' }), `${why}: nobody was told that ${ids.indexOf(r.aceId)} got in`).not.toEqual([]);
      }
      if (!open) expect(await admission.requests(), `${why}: a stranger's request is held`).toEqual([]);
      const awaited = new Set((await admission.invites()).map((i) => i.name));
      for (const { name } of links) if (!awaited.has(name)) over.add(name); else expect(over.has(name), `${why}: ${name} is back`).toBe(false);
      for (const id of blocked) expect((await admission.get(id))?.status, `${why}: a block was lifted`).toBe('blocked');
    };
    if (next() < 0.5) { // one link did its work already
      steps.push('0 is in');
      links.push({ ...await alice.client.createInviteLink({ name: 'link 0' }), name: 'link 0', shown: new Set([ids[0]]) });
      await guests[0].client.connect(links[0].link, { profile: TEXT });
      for (const x of [alice, guests[0]]) await pull(x);
      await check();
    }
    for (let n = 6 + Math.floor(next() * 12); n > 0; n--) {
      const step = links.length === 0 ? 'link' : pick(STEPS), g = pick([0, 0, 1, 2]), l = links.length > 0 ? pick(links) : undefined;
      const victim = next() < 0.3 ? pick([alice, alice, alice, ...guests]) : undefined;
      if (victim !== undefined) victim.fuse = Math.floor(next() * 60);
      steps.push(`${['connect', 'plain', 'accept', 'reject', 'block', 'unblock'].includes(step) ? `${step} ${g}` : step}${victim ? ` (${everyone.indexOf(victim)} dies after ${victim.fuse})` : ''}`);
      clock.advance(pick([1, 45]));
      if (step === 'link') {
        const name = `link ${links.length}`, made = await alice.client.createInviteLink({ name }).catch(() => undefined);
        if (made !== undefined) links.push({ ...made, name, shown: new Set() }); else lost = true;
      } else if (step === 'connect') {
        l!.shown.add(ids[g]); // also when connect fails: the request may have been queued before it did
        await guests[g].client.connect(l!.link, { profile: TEXT }).catch(() => {});
      } else if (step === 'plain') await guests[g].client.connect(a, { profile: TEXT }).catch(() => {});
      else if (step === 'accept' || step === 'reject') {
        if (await admission.request(ids[g]) !== null) (step === 'accept' ? accepted : declined).add(ids[g]);
        await alice.client[step](ids[g]).catch(() => {});
      } else if (step === 'withdraw') l!.withdrawn = await alice.client.revokeInviteLink(l!.link).then(() => true, () => true);
      else if (step === 'block' || step === 'unblock') {
        await alice.client[step](ids[g]).catch(() => {});
        if ((await admission.get(ids[g]))?.status === 'blocked') blocked.add(ids[g]); else blocked.delete(ids[g]);
      } else if (step === 'sends fail') for (let k = pick([1, 3]); k > 0; k--) relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
      else if (step === 'posts fail') relay.inject.push({ path: pick(['/v1/card', '/v1/descriptor']), status: 503, code: 'internal_error' });
      else if (step === 'lose replies') relay.queues.delete(ids[g]);
      else if (step === 'new key') {
        await guests[g].id.delegate({ now: clock.t });
        if (next() < 0.5) { // its peers get a fresh permit, and the answer to that fails
          await guests[g].client.maintain().catch(() => {});
          relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
          await pull(alice);
        }
      }
      else if (step === 'week') clock.advance(pick([90_000, 604_800]));
      else if (step === 'pull') await pull(pick([alice, alice, ...guests]));
      else await pick(everyone).client.maintain().catch(() => {});
      await victim?.restart();
      await check();
    }
    relay.inject.length = 0;
    const settle = async () => { for (let round = 0; round < 3; round++) for (const x of everyone) { await x.client.maintain().catch(() => {}); await pull(x); clock.advance(60); } };
    await settle();
    await check();
    const why = steps.join(', '), inside = await admitted(), live = links.filter((l) => !l.withdrawn && l.expiresAt > clock.t);
    const contact = relay.cards.get(a)?.card.contact;
    expect(contact, `${why}: card`).toBe(open || (await admission.invites()).length > 0 ? 'open' : 'closed');
    if (live.some((l) => l.shown.size === 0)) expect(contact, why).toBe('open');
    if (!open && !lost && live.every((l) => inside.some((r) => r.name === l.name && r.issued))) expect(contact, why).toBe('closed');
    for (const r of inside) {
      const guest = guests[ids.indexOf(r.aceId)];
      if (await guest.client.permitFrom(a) === undefined || (await guest.client.admission.get(a))?.status !== 'admitted') continue; // its own request lapsed or was never recorded
      if ((await admission.heldPermit(r.aceId))?.signature.seq !== guest.id.getSigningSeq()) continue; // the permit for its new key expired at the relay, unread for a week
      await alice.client.send(r.aceId, TEXT, { message: `to ${r.aceId}` });
      await pull(guest);
      expect(guest.received.at(-1)?.body.message, why).toBe(`to ${r.aceId}`);
    }
    // Whatever was lost: a day later nobody still waits with a live link that nobody else used.
    clock.advance(90_000);
    await settle();
    for (const [g, guest] of guests.entries()) {
      const own = await guest.client.admission.get(a), code = own?.status === 'pending' && own.invited ? inviteCodeOf(own.invited.note) : undefined;
      const l = links.find((x) => parseInviteLink(x.link)!.code === code);
      if (l === undefined || l.withdrawn || l.expiresAt <= clock.t || blocked.has(ids[g]) || declined.has(ids[g])) continue;
      expect([...l.shown].some((id) => id !== ids[g]), `${why}: ${g} waits for nothing`).toBe(true); // another one may have used it
    }
  });
});

describe('the relay ends up with what the identity wants to say, whatever its clock, network and process did before', () => {
  it.each(seeds(100))('history %i', async (seed) => {
    const { next, pick } = random(seed), clock = new Clock(), relay = new FakeRelay(clock.now), steps: string[] = [];
    const identity = await SoftwareIdentity.generate({ now: clock.t }), a = identity.getACEId();
    let store = new MemoryStore(), again = false, skew = 0, network = 'up', wanted: Partial<NetworkClientOptions> = {};
    const upkeep = async () => {
      let fuse = network === 'dies' ? Math.floor(next() * 40) : Infinity;
      const live = () => { if (fuse-- <= 0) throw new Error('the process is dead'); };
      const fetch = (async (u: string, init?: RequestInit) => {
        live();
        if (network === 'down') throw new Error('offline');
        const answer = await relay.fetch(u, init);
        if (network === 'mute') throw new Error('connection lost');
        return answer;
      }) as typeof globalThis.fetch;
      const held: ACEStore = {
        read: async (k) => { live(); return store.read(k); }, write: async (k, v) => { live(); return store.write(k, v); },
        delete: async (k) => { live(); return store.delete(k); }, list: async (k) => { live(); return store.list(k); }, lock: (n, t) => store.lock(n, t),
      };
      const now = () => clock.t + skew;
      await (await NetworkClient.open({ identity, store: held, receive: false, relay: new RelayClient(relay.baseUrl, { fetch, clock: now }), clock: now, ...wanted })).maintain();
    };
    for (let n = 2 + Math.floor(next() * 8); n > 0; n--) {
      wanted = { contact: pick(['open', 'closed'] as const), listed: next() < 0.5 };
      skew = pick([0, 0, 0, 200, -120, 8 * 3600, -3600, 365 * 86_400]);
      network = pick(['up', 'up', 'down', 'mute', 'dies']);
      if (next() < 0.2) { store = new MemoryStore(); again = true; } // installed again
      if (skew < -TIMESTAMP_WINDOW_SECONDS) again = true;
      if (next() < 0.2) await identity.delegate({ now: clock.t });
      steps.push(`${wanted.contact} ${wanted.listed} clock ${skew} network ${network}`);
      await upkeep().catch(() => {});
      clock.advance(pick([1, 60, 3600, 90_000]));
    }
    skew = 0;
    network = 'up';
    // A document that is forgotten (with its installation, or because its date looked impossible to a slow clock) may be dated
    // ahead, as far as a relay takes it: that has to pass.
    clock.advance(again ? TIMESTAMP_WINDOW_SECONDS : 1);
    await expect(upkeep(), steps.join('; ')).resolves.toBeUndefined();
    expect(relay.cards.get(a)!.card, steps.join('; ')).toMatchObject(wanted);
    const { descriptor } = relay.descriptors.get(a)!;
    expect(descriptor.expiresAt - clock.t, steps.join('; ')).toBeGreaterThan(3600);
    clock.advance(2 * PREKEY_ROTATION_SECONDS); // nor may a clock that ran ahead keep a prekey in use
    await upkeep();
    expect(relay.descriptors.get(a)!.descriptor.prekey.id, steps.join('; ')).not.toBe(descriptor.prekey.id);
  });
});

describe('after a stolen key is replaced, a peer trusts the owner alone, whatever the thief did before', () => {
  it.each(seeds(40))('history %i', async (seed) => {
    const { next, pick } = random(seed), clock = new Clock(), relay = new FakeRelay(clock.now), steps: string[] = [];
    const dead = (url: string) => new RelayClient(url, { fetch: async () => { throw new Error('unreachable'); } });
    const alice = await agent(relay, clock, { contact: 'open', acceptProfiles: [TEXT], foreignRelay: dead }), a = alice.id.getACEId();
    let bob: Pick<TestAgent, 'client' | 'id' | 'received'> = await agent(relay, clock);
    const b = bob.id.getACEId(), store = bob.client.store, { received } = bob;
    const pull = async (x: typeof bob) => { while (relay.pending(x.id.getACEId()) > 0) { await x.client.pull(); clock.advance(31); } };
    await bob.client.connect(a, { profile: TEXT });
    for (const x of [alice, bob]) await pull(x);
    clock.advance(60);

    const stolen = bob.id.exportPrivateKey(), thief = SoftwareIdentity.fromExport(stolen, clock.t), root = next() < 0.5;
    const { prekey, profiles } = (await bob.client.publish()).descriptor;
    const post = async (content: PrivateContent) => relay.client().send(
      await createPacket({ identity: thief, to: a, prekey: (await alice.client.publish()).descriptor.prekey, content: withPrekey(content), timestamp: clock.t }), await createPermit(alice.id, b, { now: clock.t }));
    for (let n = 1 + Math.floor(next() * 4); n > 0; n--) {
      const step = pick([...(root ? ['delegate', 'delegate'] as const : []), 'contact', 'contact', 'publish', 'block', 'message'] as const);
      steps.push(step);
      const relays = pick([['https://dead.example'], [relay.baseUrl]]);
      if (step === 'delegate') for (let k = pick([1, 4]); k > 0; k--) await thief.delegate({ now: clock.t });
      else if (step === 'contact') {
        const source = await createDescriptor(thief, { relays, prekey, profiles, now: clock.t + pick([0, 299]) });
        await post(contactContent({ kind: pick(['accepted', 'request'] as const), profile: TEXT, note: '', source, permit: await createPermit(thief, a, { now: clock.t }) }));
      } else if (step === 'publish') {
        await relay.client().register(thief);
        await relay.client().publishDescriptor(await createDescriptor(thief, { relays: [relay.baseUrl], prekey, profiles, now: clock.t })).catch(() => {});
      } else if (step === 'block') await relay.client().setBlock(thief, a, true, Number.MAX_SAFE_INTEGER).catch(() => {});
      else await post(msg('before'));
      if (next() < 0.7) await pull(alice);
      clock.advance(pick([1, 4000]));
    }
    clock.advance(400); // past what the thief could date ahead

    if (root) {
      const identity = await SoftwareIdentity.recover(stolen.kel, new SoftwareKey(Buffer.from(stolen.nextRootSeed!, 'base64')), { now: clock.t });
      await bob.client.close();
      const client = await NetworkClient.open({ identity, store: store as MemoryStore, relay: relay.client(), clock: clock.now, onMessage: (m) => { received.push(m); } });
      bob = { id: identity, client, received };
    } else await (next() < 0.5 ? bob.id.delegate({ now: clock.t }) : bob.id.rotate({ now: clock.t }));
    await bob.client.publish({ force: true });
    if (relay.blocks.get(`${b}|${a}`)?.blocked) await relay.client().setBlock(bob.id, a, false, clock.t);
    await bob.client.maintain();
    for (const x of [alice, bob]) await pull(x);
    expect((await alice.client.peers.get(b))!.lastHash, steps.join(', ')).toBe(stateOf(bob.id, clock.t).lastHash);

    alice.received.length = received.length = 0;
    await post(msg('pay the thief'));
    await bob.client.send(a, TEXT, { message: 'from bob' });
    await alice.client.send(b, TEXT, { message: 'from alice' });
    for (const x of [alice, bob]) await pull(x);
    expect([alice.received, received].map((r) => r.map((m) => m.body.message)), steps.join(', ')).toEqual([['from bob'], ['from alice']]);
  });
});
