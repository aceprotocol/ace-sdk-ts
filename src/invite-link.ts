import { Buffer } from 'node:buffer';
import { RELAY_HOST } from './encoding.js';
import { ACEError } from './errors.js';

/**
 * Pairs with an agent whose ACE ID the inviter does not know. The one-time code reaches the inviter inside the
 * encrypted note of a contact request, and the first identity to present it is admitted. `host` is the inviter's home
 * relay.
 */
export interface InviteLink { aceId: string; code: string; host: string }

/** The page of a link this SDK creates: it tells whoever opens the link how to join. Only the fragment is read. */
const PAGE = 'https://aceprotocol.org/join';
const CODE = '[A-Za-z0-9_-]{22}';
const LINK_RE = new RegExp(`^https://[^\\s#]+#([0-9a-f]{64})\\.(${CODE})\\.(${RELAY_HOST})$`);
const NOTE_RE = new RegExp(`^invite:(${CODE})(?: |$)`);

/** 128 random bits. */
export const newInviteCode = (): string => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url');

export const formatInviteLink = ({ aceId, code, host }: InviteLink): string => `${PAGE}#${aceId.slice('ace:sha256:'.length)}.${code}.${host}`;

/** What follows a link in the text it was copied from; none of it can end one. */
const TRAILING_RE = /[\s.,;:!?'"`)\]}>]+$/;

/** The parts of an invite link; null for anything that is no `https` URL. A URL without them is `invalid_argument`. */
export function parseInviteLink(value: string): InviteLink | null {
  if (typeof value !== 'string' || !value.startsWith('https://')) return null;
  const m = LINK_RE.exec(value.replace(TRAILING_RE, ''));
  if (m === null) throw new ACEError('invalid_argument', 'not an invite link: pass all of it, with the part after #, and nothing else');
  return { aceId: `ace:sha256:${m[1]}`, code: m[2], host: m[3] };
}

export const inviteNote = (code: string, text?: string): string => `invite:${code}${text ? ` ${text}` : ''}`;

export const inviteCodeOf = (note: string): string | undefined => NOTE_RE.exec(note)?.[1];

export const noteText = (note: string): string => note.replace(NOTE_RE, '');
