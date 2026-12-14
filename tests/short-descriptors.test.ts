import { describe, expect, it, vi } from 'vitest';
import { Clock, FakeRelay, agent } from './helpers.js';

// A peer's descriptor may live as short as its implementation chooses. These cases model peers that publish 24-hour
// descriptors, so a held contact request (24 h) can outlive its source; this SDK's own default outlives it.
vi.mock('../src/limits.js', async (importOriginal) => ({ ...await importOriginal<typeof import('../src/limits.js')>(), DEFAULT_DESCRIPTOR_LIFETIME: 86_400 }));

const code = (c: string) => expect.objectContaining({ code: c });

describe('05 § Flow step 3: a held request outlives its source descriptor', () => {
  it('after its source descriptor expired, accept pins the source and refreshes it with the requester permit', async () => {
    const clock = new Clock();
    const relay = new FakeRelay(clock.now);
    const alice = await agent(relay, clock, { contact: 'open', listed: true });
    const bob = await agent(relay, clock); // private
    const A = alice.id.getACEId(), B = bob.id.getACEId();
    const first = await bob.client.publish();
    clock.t = first.descriptor.expiresAt - 3601; // publish still reuses it (more than an hour left)
    await bob.client.connect(A, { profile: 'ace:text:1' });
    await alice.client.pull();
    expect((await alice.client.requests())[0].source.descriptor.expiresAt).toBe(first.descriptor.expiresAt);
    clock.advance(7200); // the held request (24 h) outlived its source descriptor
    await bob.client.publish();
    await alice.client.accept(B);
    await bob.client.pull();
    expect((await bob.client.admission.get(A))!.status).toBe('admitted');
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
});
