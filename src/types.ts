import { MAX_TYPE_BYTES } from './limits.js';

/** The only signing scheme; `scheme` members leave room for another one. */
export type SigningScheme = 'ml-dsa-65';

export type JSONValue = null | boolean | number | string | JSONValue[] | { [key: string]: JSONValue };
export type JSONObject = { [key: string]: JSONValue };

/** Message types and profile ids. */
const NAMESPACED_ID_RE = /^[a-z][a-z0-9+.-]*:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$/;

export function isMessageType(t: unknown): t is string {
  return typeof t === 'string' && t.length <= MAX_TYPE_BYTES && NAMESPACED_ID_RE.test(t);
}

/**
 * What an Outbox retry carries: `proof`, the permit the receiver issued the sender; `permit`, a reply permit for the
 * receiver; `source`, the sender's current PublishedAgent. Decoding checks only that all three are JSON objects; the
 * receiver verifies them and never hands them to the application.
 */
export interface Admission {
  proof: JSONObject;
  permit: JSONObject;
  source: JSONObject;
}

/** The encrypted private content of a packet: its canonical JSON is the plaintext. */
export interface PrivateContent {
  type: string;
  /** The message digest of the locally installed manifest entry. */
  schemaDigest: string;
  threadId?: string;
  body: JSONObject;
  /**
   * The peer prekey offered to the receiver for its replies: canonical Base64 of a 1216-byte X-Wing public key.
   * Required on the wire; absent from content stored before sending (the transport adds it per packet) and stripped by
   * the receiver before hand-over.
   */
  prekey?: string;
  /** Only on an application message's Outbox retry; never on receipts or contact packets. */
  admission?: Admission;
}

/** A verified, decrypted and schema-checked inbound message. */
export interface ParsedMessage {
  messageId: string;
  from: string;
  to: string;
  timestamp: number;
  /** Local conversation key (`conversationKey(from, to)`); not on the wire. */
  conversation: string;
  type: string;
  schemaDigest: string;
  threadId: string | null;
  body: JSONObject;
}
