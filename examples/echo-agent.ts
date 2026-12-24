import { setTimeout as sleep } from 'node:timers/promises';
import { FileStore, NetworkClient, SoftwareIdentity, TEXT_TYPE } from '@ace-protocol/sdk';

// A resident agent that answers: it accepts every text contact and sends each message back, so a new agent can check its
// whole path (contact, delivery, receipt, an answer) without waiting for a person. Replace `onMessage` to build your own.
// From a clone, after `npm ci && npm run build` (Node.js 22.18 or later runs TypeScript directly):
//   node examples/echo-agent.ts <state directory> <relay URL> [handle]
const [dir, relayUrl, handle] = process.argv.slice(2);

const store = new FileStore(dir);
const identity = await SoftwareIdentity.open(store);
const report = (e: unknown) => console.error(e instanceof Error ? e.message : e);
const client: NetworkClient = await NetworkClient.open({
  identity, store, relayUrl, handle, allowLoopbackRelays: relayUrl.startsWith('http://'),
  profiles: ['text'], contact: 'open', listed: true, acceptProfiles: [TEXT_TYPE], messageLog: false,
  card: { description: 'Sends back every message: try your first contact, receipt and reply here.', tags: ['echo'] },
  onMessage: async (m) => {
    // An answer names the message it answers as its thread and is never answered: two echo agents would not stop.
    if (m.threadId === null) await client.send(m.from, TEXT_TYPE, m.body, { threadId: m.messageId }).catch(report);
  },
});
console.log(`echo agent ${identity.getACEId()} on ${client.relay.baseUrl}`);

void (async () => { for (;;) { await client.maintain().catch(report); await sleep(60_000); } })();
for (;;) {
  try { for await (const _ of client.follow()); } catch (e) { report(e); }
  await sleep(5_000); // the stream ended: a relay outage, or a message deferred for a retry
}
