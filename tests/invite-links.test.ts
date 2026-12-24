// One link lets one agent in, and nobody else while it is out.
import { describe, expect, it, vi } from 'vitest';
import { ACEError, parseInviteLink, type NetworkClientOptions } from './sdk.js';
import { formatInviteLink, inviteCodeOf, inviteNote } from '../src/invite-link.js';
import { CONTACT_REQUEST_TTL_SECONDS, OFFLINE_WINDOW_SECONDS } from '../src/limits.js';
import { Clock, FakeRelay, agent, type TestAgent } from './helpers.js';

const TEXT = 'ace:text:1';
const profile = { profile: TEXT };
const world = async (n: number, o: Partial<NetworkClientOptions> = {}) => {
  const clock = new Clock(), relay = new FakeRelay(clock.now);
  return { clock, relay, all: await Promise.all(Array.from({ length: n }, () => agent(relay, clock, o))) };
};
/** The hosts of these want to hear what came of a contact. */
const told = { messageLog: { contacts: true } };
const status = async (of: TestAgent, peer: TestAgent) => (await of.client.admission.get(peer.id.getACEId()))?.status;
const contactAt = (relay: FakeRelay, a: TestAgent) => relay.cards.get(a.id.getACEId())!.card.contact;

describe('the link', () => {
  const id = `ace:sha256:${'0a'.repeat(32)}`, code = 'AZaz09-_AZaz09-_AZaz09';

  it('names the inviter, the code and the relay in its fragment', () => {
    const link = formatInviteLink({ aceId: id, code, host: 'relay.test:8443' });
    expect(link).toBe(`https://aceprotocol.org/join#${'0a'.repeat(32)}.${code}.relay.test:8443`);
    expect(parseInviteLink(link)).toEqual({ aceId: id, code, host: 'relay.test:8443' });
    expect(parseInviteLink(`https://other.example/x?y=1#${link.split('#')[1]}`)).toEqual({ aceId: id, code, host: 'relay.test:8443' }); // any page
  });

  it('is nothing else: an address is no link, and a URL without all parts is refused', () => {
    for (const v of [id, '@alice@relay.test', 'alice@relay.test', '']) expect(parseInviteLink(v)).toBeNull();
    const hex = '0a'.repeat(32);
    for (const f of ['', `#${hex}`, `#${hex}.${code}`, `#${hex}.${code}.`, `#${hex.toUpperCase()}.${code}.relay.test`, `#${hex}.${code}x.relay.test`,
      `#${hex}.${code}.relay.test/x`, `#${hex}.${code}.relay.test and more`, `#${hex}.${code}.user@relay.test`, `#${hex}.${code}.-`]) {
      expect(() => parseInviteLink(`https://aceprotocol.org/join${f}`), f).toThrow(ACEError);
    }
  });

  it('is found without the punctuation of the text it was copied from', () => {
    const link = formatInviteLink({ aceId: id, code, host: 'relay.test' });
    for (const end of ['.', ',', ').', '"', '>', ' ', '\n', '`']) expect(parseInviteLink(link + end), JSON.stringify(end)).toEqual({ aceId: id, code, host: 'relay.test' });
  });

  it('is presented at the start of the note', () => {
    expect(inviteNote(code)).toBe(`invite:${code}`);
    expect(inviteCodeOf(inviteNote(code, 'hi there'))).toBe(code);
    for (const n of ['', 'hi', `x invite:${code}`, `invite:${code}x`, `invite:${code.slice(1)}`, `Invite:${code}`]) expect(inviteCodeOf(n), n).toBeUndefined();
  });
});

describe('invite links', () => {
  it('let one agent reach a closed identity, which is closed again at once', async () => {
    const { relay, all: [alice, bob, carol] } = await world(3);
    const { link } = await alice.client.createInviteLink({ name: 'Bob' });
    expect(contactAt(relay, alice)).toBe('open');
    await bob.client.connect(link, { ...profile, note: 'Bob here', name: 'Alice' });
    await alice.client.pull();
    expect(contactAt(relay, alice)).toBe('closed');
    await bob.client.pull();
    expect(await alice.client.admission.get(bob.id.getACEId())).toMatchObject({ status: 'admitted', name: 'Bob' });
    expect(await bob.client.admission.get(alice.id.getACEId())).toMatchObject({ status: 'admitted', name: 'Alice' });
    for (const [from, to] of [[alice, bob], [bob, alice]]) {
      await from.client.send(to.id.getACEId(), TEXT, { message: 'hi' });
      await to.client.pull();
      expect(to.received).toHaveLength(1);
    }
    await expect(carol.client.connect(link, profile)).rejects.toThrow(/no longer works/);
    expect(await status(alice, carol)).toBeUndefined();
  });

  it('end the wait of both sides also when the inviter was offline: what came of the contact is news', async () => {
    const { all: [alice, bob] } = await world(2, told);
    await bob.client.connect((await alice.client.createInviteLink({ name: 'Bob' })).link, { ...profile, note: 'Bob here' });
    const news = async (x: TestAgent) => (await x.client.messages!.list()).map((m) => [m.type, m.body]);
    expect(await news(bob)).toEqual([]);
    await alice.client.pull();
    await bob.client.pull();
    expect(await news(alice)).toEqual([['ace:contact:1', { kind: 'request', profile: TEXT, note: 'Bob here' }]]);
    expect(await news(bob)).toEqual([['ace:contact:1', { kind: 'accepted', profile: TEXT, note: '' }]]);
    // a contact that changes nothing (a permit refresh) is none
    await bob.client.connect(alice.id.getACEId(), profile);
    await alice.client.pull();
    await bob.client.pull();
    expect([await news(alice), await news(bob)].map((n) => n.length)).toEqual([1, 1]);
  });

  it('answer at once and are withdrawn at once, also while the relay takes no card record', async () => {
    const { relay, all: [alice, bob] } = await world(2);
    const refuseCard = () => relay.inject.push({ path: '/v1/card', status: 429, code: 'rate_limited' });
    const closesAtUpkeep = async () => {
      expect(contactAt(relay, alice)).toBe('open');
      await alice.client.maintain();
      expect(contactAt(relay, alice)).toBe('closed');
    };
    await bob.client.connect((await alice.client.createInviteLink()).link, profile);
    refuseCard();
    await alice.client.pull();
    await bob.client.pull();
    expect([await status(alice, bob), await status(bob, alice)]).toEqual(['admitted', 'admitted']);
    expect(await bob.client.permitFrom(alice.id.getACEId())).toBeDefined();
    await closesAtUpkeep();

    const { link } = await alice.client.createInviteLink();
    refuseCard();
    expect(await alice.client.revokeInviteLink(link)).not.toBeNull();
    await closesAtUpkeep();
  });

  it('open the door only to who holds a live code: any other stranger is dropped and never held', async () => {
    const { all: [alice, bob, carol, dave] } = await world(4);
    const A = alice.id.getACEId(), first = await alice.client.createInviteLink(), second = await alice.client.createInviteLink();
    await bob.client.connect(first.link, profile);
    await carol.client.connect(first.link, profile); // the same link, after bob
    await dave.client.connect(A, { ...profile, note: `invite:${'x'.repeat(22)} let me in` });
    await alice.client.pull();
    expect([await status(alice, bob), await status(alice, carol), await status(alice, dave)]).toEqual(['admitted', undefined, undefined]);
    expect(await alice.client.requests()).toEqual([]);
    await carol.client.connect(second.link, profile);
    await alice.client.pull();
    expect(await status(alice, carol)).toBe('admitted');
  });

  it('do not wake the accept rule of a closed identity: without a live code it lets nobody in', async () => {
    const { clock, relay } = await world(0);
    const alice = await agent(relay, clock, { acceptProfiles: [TEXT] }), bob = await agent(relay, clock), carol = await agent(relay, clock);
    const { link } = await alice.client.createInviteLink();
    await carol.client.connect(alice.id.getACEId(), profile);
    expect(await alice.client.pull()).toMatchObject([{ kind: 'dropped', error: { code: 'not_permitted' } }]); // as at any closed identity
    expect(await status(alice, carol)).toBeUndefined();
    await bob.client.connect(link, profile);
    await alice.client.pull();
    expect(await status(alice, bob)).toBe('admitted');
  });

  it('take one round of lookups: the descriptor and the card record together, each once', async () => {
    const { relay, all: [alice, bob] } = await world(2);
    const { link } = await alice.client.createInviteLink(), asked = vi.spyOn(relay, 'route');
    await bob.client.connect(link, profile);
    expect(asked.mock.calls.map(([method, url]) => `${method} ${url.pathname.split('/')[2]}`)).toEqual(['GET descriptor', 'GET card', 'POST send']);
  });

  it('need no support at the other end: the ACE ID and the code in the note are enough', async () => {
    const { all: [alice, bob] } = await world(2);
    const { aceId, code } = parseInviteLink((await alice.client.createInviteLink()).link)!;
    await bob.client.connect(aceId, { ...profile, note: `invite:${code}` });
    await alice.client.pull();
    expect(await status(alice, bob)).toBe('admitted');
  });

  it('end after seven days or when withdrawn, and the identity is closed again at the next upkeep', async () => {
    const { clock, relay, all: [alice, bob] } = await world(2);
    const { link, expiresAt } = await alice.client.createInviteLink();
    expect(expiresAt).toBe(clock.t + OFFLINE_WINDOW_SECONDS);
    await bob.client.connect(link, profile);
    clock.advance(OFFLINE_WINDOW_SECONDS);
    await alice.client.maintain();
    expect(contactAt(relay, alice)).toBe('closed');
    await alice.client.pull();
    expect(await status(alice, bob)).toBeUndefined();

    const other = (await alice.client.createInviteLink()).link;
    await bob.client.maintain();
    await bob.client.connect(other, profile);
    expect(await alice.client.revokeInviteLink(other)).toEqual({ expiresAt: clock.t + OFFLINE_WINDOW_SECONDS });
    expect(contactAt(relay, alice)).toBe('closed');
    await alice.client.pull();
    expect(await status(alice, bob)).toBeUndefined();
    expect(await alice.client.revokeInviteLink(other)).toBeNull();
  });

  it('never lift a block', async () => {
    const { all: [alice, bob] } = await world(2);
    const { link } = await alice.client.createInviteLink();
    await alice.client.block(bob.id.getACEId());
    await expect(bob.client.connect(link, profile)).rejects.toThrow(/no longer works/);
    expect(await status(alice, bob)).toBe('blocked');
  });

  it('of an identity that is open anyway: a dead code waits for a decision like any request', async () => {
    const { clock, relay } = await world(0);
    const alice = await agent(relay, clock, { contact: 'open' }), bob = await agent(relay, clock);
    const { link } = await alice.client.createInviteLink();
    await alice.client.revokeInviteLink(link);
    expect(contactAt(relay, alice)).toBe('open');
    await bob.client.connect(link, profile);
    await alice.client.pull();
    expect(await status(alice, bob)).toBeUndefined();
    expect((await alice.client.requests()).map((r) => r.from)).toEqual([bob.id.getACEId()]);
  });

  it('a link the relay did not publish is not handed out', async () => {
    const { relay, all: [alice] } = await world(1);
    relay.inject.push({ path: '/v1/card', status: 503, code: 'internal_error' });
    await expect(alice.client.createInviteLink()).rejects.toMatchObject({ code: 'relay_unavailable' });
    expect(await alice.client.admission.invites()).toEqual([]);
  });

  it('work across relays: the link names the inviter\'s', async () => {
    const clock = new Clock(), here = new FakeRelay(clock.now), there = new FakeRelay(clock.now, 'https://other.test');
    const foreignRelay = (url: string) => (url === there.baseUrl ? there : here).client();
    const alice = await agent(here, clock, { foreignRelay }), bob = await agent(there, clock, { foreignRelay });
    await bob.client.connect((await alice.client.createInviteLink()).link, profile);
    await alice.client.pull();
    await bob.client.pull();
    expect([await status(alice, bob), await status(bob, alice)]).toEqual(['admitted', 'admitted']);
  });

  it('a request the relay dropped while the inviter was offline is sent again, one a day, for as long as it is pending', async () => {
    const { clock, relay, all: [alice, bob] } = await world(2);
    const A = alice.id.getACEId();
    await bob.client.connect((await alice.client.createInviteLink()).link, profile);
    const sent = () => relay.sent.length, first = sent();
    await bob.client.maintain();
    expect(sent()).toBe(first);
    for (let day = 1; day <= 3; day++) {
      clock.advance(CONTACT_REQUEST_TTL_SECONDS);
      relay.queues.delete(A); // a stranger's entry is retained CONTACT_REQUEST_TTL_SECONDS
      await bob.client.maintain();
      await bob.client.maintain();
      expect(sent()).toBe(first + day);
    }
    await alice.client.maintain();
    await alice.client.pull();
    await bob.client.pull();
    expect([await status(alice, bob), await status(bob, alice)]).toEqual(['admitted', 'admitted']);

    // without an answer the pending entry still lapses seven days after the first request
    const { all: [carol, dave], ...w } = await world(2);
    await dave.client.connect((await carol.client.createInviteLink()).link, profile);
    for (let day = 0; day < 7; day++) { w.clock.advance(CONTACT_REQUEST_TTL_SECONDS); await dave.client.maintain().catch(() => {}); }
    expect(await status(dave, carol)).toBeUndefined();
  });

  it('a repeat keeps no other waiting: neither a dead link nor a relay that takes nothing for now', async () => {
    const { clock, relay, all: [alice, bob, carol] } = await world(3);
    const dead = (await alice.client.createInviteLink()).link;
    await carol.client.connect(dead, profile);
    await carol.client.connect((await bob.client.createInviteLink()).link, profile);
    await alice.client.revokeInviteLink(dead);
    clock.advance(CONTACT_REQUEST_TTL_SECONDS);
    relay.queues.clear();
    relay.inject.push({ path: '/v1/send', status: 429, code: 'rate_limited' });
    await expect(carol.client.maintain()).rejects.toThrow();
    clock.advance(60); // due again at the next upkeep, not in a day
    await carol.client.maintain().catch(() => {});
    await bob.client.pull();
    expect(await status(bob, carol)).toBe('admitted');
  });

  it('nothing is recorded of a request that could not be made: to itself, or with a note that is too long', async () => {
    const { all: [alice, bob] } = await world(2);
    const { link } = await alice.client.createInviteLink();
    await expect(alice.client.connect(link, profile)).rejects.toMatchObject({ code: 'invalid_argument' });
    await expect(bob.client.connect(link, { ...profile, note: 'x'.repeat(483) })).rejects.toMatchObject({ code: 'invalid_argument' });
    expect([await alice.client.admission.list(), await bob.client.admission.list()]).toEqual([[], []]);
    await bob.client.connect(link, { ...profile, note: 'x'.repeat(482) });
    await alice.client.pull();
    expect(await status(alice, bob)).toBe('admitted');
  });

  it('stay out until the peer has its answer: a request whose permit became void is repeated with a new one', async () => {
    const { clock, relay, all: [alice, bob] } = await world(2);
    await bob.client.connect((await alice.client.createInviteLink()).link, profile);
    clock.advance(60);
    await bob.id.delegate({ now: clock.t }); // the permit in the waiting request is void now
    await bob.client.maintain();
    await alice.client.pull();
    expect([await status(alice, bob), contactAt(relay, alice)]).toEqual(['admitted', 'open']);
    clock.advance(CONTACT_REQUEST_TTL_SECONDS);
    await bob.client.maintain();
    await alice.client.pull();
    await bob.client.pull();
    expect([await status(bob, alice), contactAt(relay, alice)]).toEqual(['admitted', 'closed']);
  });

  it('pair again with a peer still held as admitted: both are told, and the request is repeated until it is answered', async () => {
    const { clock, relay, all: [alice, bob] } = await world(2, told);
    const A = alice.id.getACEId(), B = bob.id.getACEId();
    const news = async (x: TestAgent) => (await x.client.messages!.list({ type: 'ace:contact:1' })).map((m) => m.body.kind);
    await bob.client.connect((await alice.client.createInviteLink({ name: 'Bob' })).link, profile);
    await alice.client.pull();
    await bob.client.pull();
    await alice.client.block(B); // which ends the permit bob holds
    clock.advance(1);
    await alice.client.unblock(B);
    await alice.id.delegate({ now: clock.t });
    await alice.client.maintain();

    await bob.client.connect((await alice.client.createInviteLink({ name: 'Bob again' })).link, profile);
    clock.advance(CONTACT_REQUEST_TTL_SECONDS);
    relay.queues.delete(A);
    await bob.client.maintain();
    await alice.client.pull();
    await bob.client.pull();
    expect(await bob.client.permitFrom(A)).toBeDefined();
    expect([await news(alice), await news(bob)]).toEqual([['request', 'request'], ['accepted', 'accepted']]);
    const sent = relay.sent.length;
    clock.advance(CONTACT_REQUEST_TTL_SECONDS);
    await bob.client.maintain();
    expect(relay.sent.length).toBe(sent);
  });

  it('are over once their peer has its answer: nothing that happens to it later opens the door again, or is told as news', async () => {
    const { clock, relay, all: [alice, bob] } = await world(2, { messageLog: { contacts: true, maxUnread: 3 } });
    const A = alice.id.getACEId(), B = bob.id.getACEId(), { link } = await alice.client.createInviteLink({ name: 'Bob' });
    await bob.client.connect(link, profile);
    await alice.client.pull();
    await bob.client.pull();
    for (let n = 0; n < 5; n++) { await bob.client.connect(link, profile); await alice.client.pull(); }
    expect(await alice.client.messages!.unreadCount()).toBe(1);

    clock.advance(60);
    await bob.id.delegate({ now: clock.t });
    await bob.client.maintain(); // sends alice a fresh permit
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    await alice.client.pull(); // her answer fails
    expect((await alice.client.admission.get(B))?.issued).toBeUndefined();
    expect(await alice.client.admission.invites()).toEqual([]);
    await alice.client.maintain();
    expect(contactAt(relay, alice)).toBe('closed');
    await bob.client.pull();
    expect(await bob.client.permitFrom(A)).toBeDefined();
  });

  it('are over once their peer was declined: it is let in by no code any more', async () => {
    const { clock, relay } = await world(0);
    const alice = await agent(relay, clock, { contact: 'open' }), bob = await agent(relay, clock), B = bob.id.getACEId();
    await bob.client.connect(alice.id.getACEId(), profile);
    await alice.client.pull();
    const { link } = await alice.client.createInviteLink();
    await bob.client.connect(link, profile);
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    await alice.client.pull(); // let in by the code, but the answer failed: the plain request is still there to decide on
    expect((await alice.client.requests()).map((r) => r.from)).toEqual([B]);
    await alice.client.reject(B);
    await bob.client.pull();
    clock.advance(1);
    await bob.client.connect(link, profile);
    await alice.client.pull();
    expect(await status(alice, bob)).toBeUndefined();
    expect((await alice.client.requests()).map((r) => r.from)).toEqual([B]); // like any request, for a decision
  });

  it('are presented again by a plain connect to the same peer until it answers, which goes on repeating them', async () => {
    const { clock, relay, all: [alice, bob] } = await world(2);
    const A = alice.id.getACEId();
    await bob.client.connect((await alice.client.createInviteLink()).link, { ...profile, note: 'Bob here' });
    await bob.client.connect(A, { ...profile, note: 'still there?' });
    clock.advance(CONTACT_REQUEST_TTL_SECONDS);
    relay.queues.delete(A);
    await bob.client.maintain();
    await alice.client.pull();
    await bob.client.pull();
    expect([await status(alice, bob), await status(bob, alice)]).toEqual(['admitted', 'admitted']);
    // answered: from now on a request is a plain one
    await bob.client.connect(A, profile);
    expect((await bob.client.admission.get(A))?.invited).toBeUndefined();
  });

  it('give no new name to a peer that has one', async () => {
    const { clock, all: [alice, mallory] } = await world(2);
    for (const name of ['Mallory', 'Carol']) {
      await mallory.client.connect((await alice.client.createInviteLink({ name })).link, profile);
      await alice.client.pull();
      clock.advance(1);
    }
    expect((await alice.client.admission.get(mallory.id.getACEId()))?.name).toBe('Mallory');
  });

  it('are over once their peer was blocked, also after it is unblocked, and are not used up by a blocked one', async () => {
    const { clock, relay, all: [alice, bob, carol] } = await world(3);
    const B = bob.id.getACEId(), book = alice.client.admission;
    const { link } = await alice.client.createInviteLink();
    await bob.client.connect(link, profile);
    relay.inject.push({ path: '/v1/send', status: 503, code: 'internal_error' });
    await alice.client.pull(); // her answer fails, so the link still awaits bob
    await alice.client.block(B);
    const { code } = parseInviteLink((await alice.client.createInviteLink()).link)!;
    expect(await book.redeemInvite(code, B, crypto.randomUUID())).toBeNull(); // blocked while its request was processed
    expect(await book.redeemInvite(code, carol.id.getACEId(), crypto.randomUUID())).not.toBeNull();
    await book.revokeInvite(code);
    clock.advance(1);
    await alice.client.unblock(B);
    await alice.client.maintain();
    expect(contactAt(relay, alice)).toBe('closed');
    await expect(bob.client.connect(link, profile)).rejects.toThrow(/no longer works/);
  });

  it('do not pile up at an open identity: expired ones are deleted', async () => {
    const { clock, relay } = await world(0);
    const alice = await agent(relay, clock, { contact: 'open' });
    await alice.client.createInviteLink();
    clock.advance(OFFLINE_WINDOW_SECONDS);
    await alice.client.maintain();
    expect(await alice.store.list('admission/invites/')).toEqual([]);
  });

  it.each([['a stranger', undefined], ['a peer still held as admitted', 'admitted']] as const)('a request to %s that was declined meanwhile is not sent again', async (_, held) => {
    const { clock, relay } = await world(0);
    const alice = await agent(relay, clock, { contact: 'open' }), bob = await agent(relay, clock), A = alice.id.getACEId();
    if (held !== undefined) await bob.client.admission.update(A, () => ({ aceId: A, status: held, updatedAt: clock.t }));
    const { link } = await alice.client.createInviteLink();
    await alice.client.revokeInviteLink(link); // so that the request waits for a decision
    await bob.client.connect(link, profile);
    await alice.client.pull();
    await alice.client.reject(bob.id.getACEId());
    clock.advance(CONTACT_REQUEST_TTL_SECONDS);
    const list = bob.client.admission.list.bind(bob.client.admission);
    vi.spyOn(bob.client.admission, 'list').mockImplementation(async () => { const peers = await list(); await bob.client.pull(); return peers; }); // the answer arrives now
    const sent = relay.sent.length;
    await bob.client.maintain();
    expect([await status(bob, alice), relay.sent.length]).toEqual([held, sent]);
  });

  it('a name is 1-64 characters without control characters', async () => {
    const { all: [alice, bob] } = await world(2);
    for (const name of ['', 'a'.repeat(65), 'a\nb']) {
      await expect(alice.client.createInviteLink({ name })).rejects.toMatchObject({ code: 'invalid_argument' });
      await expect(alice.client.connect(bob.id.getACEId(), { ...profile, name })).rejects.toMatchObject({ code: 'invalid_argument' });
    }
    expect(await alice.client.admission.invites()).toEqual([]);
  });
});
