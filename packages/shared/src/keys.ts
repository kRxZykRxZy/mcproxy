import { createHash, createHmac, randomBytes, randomInt } from 'node:crypto';
import { API_KEY_PREFIX, API_KEY_MIN_SECRET_LEN } from './config.js';

/**
 * MCProxy API key handling (§4.2).
 * Format: mcp_live_<base62 random, secretLength >= 32 chars>. Keys are HIGH-entropy random
 * secrets. We store only a salted SHA-256 hash + prefix + last4 for display/lookup. SHA-256 with
 * a per-key salt is acceptable for high-entropy keys (fast key-verify on the hot proxy path);
 * Argon2id would be defensible but slower here. See DECISIONS.md.
 */

export function generateApiKey(secretLength = 32): string {
  return API_KEY_PREFIX + randomBase62(secretLength);
}

function randomBase62(bytes: number): string {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  let out = '';
  for (let i = 0; i < bytes; i++) {
    out += alphabet[randomInt(0, alphabet.length)];
  }
  return out;
}

export function genKeySalt(): string {
  return randomBytes(16).toString('hex');
}

/** SHA-256 over salt + secret (hex). */
export function hashApiKey(secret: string, salt: string): string {
  return createHmac('sha256', salt).update(secret).digest('hex');
}

/** Derive a stable lookup hash independent of per-key salt: SHA-256(prefix + secret). */
export function keyLookupHash(secret: string): string {
  return createHash('sha256').update(secret).digest('hex');
}

export function keyPrefix(secret: string): string {
  // e.g. mcp_live_ + first 4 of the random part
  return secret.slice(0, API_KEY_PREFIX.length + 4);
}

export function keyLast4(secret: string): string {
  return secret.slice(-4);
}

export interface ApiKeyIdentity {
  hash: string;
  salt: string;
  prefix: string;
  last4: string;
}

/** Generate the persisted identity fields for a freshly minted key. */
export function deriveKeyIdentity(secret: string): ApiKeyIdentity {
  const salt = genKeySalt();
  return {
    salt,
    hash: hashApiKey(secret, salt),
    prefix: keyPrefix(secret),
    last4: keyLast4(secret),
  };
}

/** Constant-time-ish verify a presented secret against stored salt+hash. */
export function verifyApiKey(secret: string, salt: string, expectedHash: string): boolean {
  const actual = hashApiKey(secret, salt);
  const a = Buffer.from(actual, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function looksLikeApiKey(s: string): boolean {
  return s.startsWith(API_KEY_PREFIX) && s.length >= API_KEY_PREFIX.length + API_KEY_MIN_SECRET_LEN;
}