import { createPermit, verifyPermit, verifyPublishedAgent, type DeliveryPermit, type PublishedAgent, type VerifiedAgent, type VerifyOptions } from './descriptor.js';
import { ACEError } from './errors.js';
import { closedKeys, nowOf } from './encoding.js';
import type { ACEIdentity } from './identity.js';
import { MAX_PERMIT_LIFETIME } from './limits.js';

/**
 * Out-of-band pairing (e.g. with a `closed` agent): the inviter's own PublishedAgent and a delivery permit issued to
 * one peer. Creating one explicitly admits the peer; importing one holds the permit and never admits the inviter.
 */
export interface Invitation { agent: PublishedAgent; permit: DeliveryPermit }

/** `agent` must be the issuer's own PublishedAgent. */
export async function createInvitation(identity: ACEIdentity, agent: PublishedAgent, peer: string, o: { now?: number; ttl?: number } = {}): Promise<Invitation> {
  if (agent?.descriptor?.aceId !== identity.getACEId()) throw new ACEError('invalid_argument', 'agent must be the inviter\'s own PublishedAgent');
  const permit = await createPermit(identity, peer, { now: o.now ?? nowOf(), ttl: o.ttl ?? MAX_PERMIT_LIFETIME });
  return { agent, permit };
}

/**
 * Verify an invitation addressed to `subject`: a valid PublishedAgent, and a permit valid under its KEL
 * (`invalid_authorization`).
 */
export function verifyInvitation(value: unknown, subject: string, now: number = nowOf(), o: VerifyOptions = {}): { agent: VerifiedAgent; permit: DeliveryPermit } {
  if (!closedKeys(value, ['agent', 'permit'])) throw new ACEError('invalid_authorization', 'invitation must be {agent, permit}');
  const agent = verifyPublishedAgent(value.agent, now, o);
  if (agent.agent.descriptor.aceId === subject) throw new ACEError('invalid_authorization', 'an invitation from this identity to itself');
  return { agent, permit: verifyPermit(value.permit, agent.state, subject, now) };
}
