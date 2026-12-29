import { createHash, createHmac, randomInt } from 'node:crypto';
import { API_KEY_PREFIX, API_KEY_MIN_SECRET_LEN } from './config.js';

/**
 * MCProxy API key handling (§4.2).
 * Format: mcp_live_<base62 random, secretLength >= 32 chars>. Keys are HIGH-entropy random
 * secrets, stored ONLY as a salted hash + prefix/last4. We use HMAC-SHA256 with a server-side
 * pepper as the constant salt: this both authenticates the key and is a fast B-tree lookup key.
 * (Per-key random salts are unnecessary here — the secret is high-entropy, so precomputation is
 * not feasible; a constant server pepper prevents raw-SHA256 rainbow tables. See DECISIONS.md.)
 */
export const KEY_HASH_SALT_VERSION = 'v1';

export function generateApiKey(secretLength = 32): string {
  return API_KEY_PREFIX + randomBase62(secretLength);
}

function randomBase62(bytes: number): string {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  let out = '';
  for (let i = 0; i < bytes; i++) out += alphabet[randomInt(0, alphabet.length)];
  return out;
}

/** The single salted hash used for both storage and lookup. */
export function computeKeyHash(secret: string, pepper: string): string {
  return createHmac('sha256', pepper).update(secret).digest('hex');
}

export function keyPrefix(secret: string): string {
  return secret.slice(0, API_KEY_PREFIX.length + 4);
}

export function keyLast4(secret: string): string {
  return secret.slice(-4);
}

export interface ApiKeyIdentity {
  hash: string;
  salt: string; // records the pepper/version; not used for verification (shared pepper)
  prefix: string;
  last4: string;
}

/** Persisted identity fields for a freshly minted key. */
export function deriveKeyIdentity(secret: string, pepper: string): ApiKeyIdentity {
  return {
    salt: KEY_HASH_SALT_VERSION,
    hash: computeKeyHash(secret, pepper),
    prefix: keyPrefix(secret),
    last4: keyLast4(secret),
  };
}

/** Constant-time verify a presented secret against the stored hash (shared pepper). */
export function verifyApiKey(secret: string, pepper: string, expectedHash: string): boolean {
  const actual = computeKeyHash(secret, pepper);
  const a = Buffer.from(actual, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

// kept for tooling/tests that want a raw digest; not used for key storage outside pepper mode
export const sha256Hex = (s: string) => createHash('sha256').update(s).digest('hex');

export function looksLikeApiKey(s: string): boolean {
  return s.startsWith(API_KEY_PREFIX) && s.length >= API_KEY_PREFIX.length + API_KEY_MIN_SECRET_LEN;
}