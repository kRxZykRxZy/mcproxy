import { describe, it, expect } from 'vitest';
import {
  generateApiKey,
  deriveKeyIdentity,
  hashApiKey,
  verifyApiKey,
  keyPrefix,
  keyLast4,
  keyLookupHash,
  looksLikeApiKey,
} from '../src/keys.js';
import { API_KEY_PREFIX, API_KEY_MIN_SECRET_LEN } from '../src/config.js';

describe('api keys', () => {
  it('generates a key with the correct prefix and length', () => {
    const k = generateApiKey();
    expect(k.startsWith(API_KEY_PREFIX)).toBe(true);
    expect(k.length).toBeGreaterThanOrEqual(API_KEY_PREFIX.length + API_KEY_MIN_SECRET_LEN);
    expect(looksLikeApiKey(k)).toBe(true);
    expect(looksLikeApiKey('not-a-key')).toBe(false);
  });

  it('derives identity without storing the secret', () => {
    const k = generateApiKey();
    const id = deriveKeyIdentity(k);
    expect(keyPrefix(k)).toBe(id.prefix);
    expect(keyLast4(k)).toBe(id.last4);
    // prefix/last4 are only partial
    expect(id.prefix.length).toBeLessThan(k.length);
    expect(Object.values(id)).not.toContain(k);
  });

  it('salt+hash round-trips and rejects wrong secrets', () => {
    const k = generateApiKey();
    const salt = '0123456789abcdef';
    const h = hashApiKey(k, salt);
    expect(verifyApiKey(k, salt, h)).toBe(true);
    expect(verifyApiKey(k, salt, '0'.repeat(64))).toBe(false);
    expect(verifyApiKey('wrong', salt, h)).toBe(false);
  });

  it('lookup hash is stable across salts (used as a fast index)', () => {
    const k = generateApiKey();
    expect(keyLookupHash(k)).toBe(keyLookupHash(k));
    expect(keyLookupHash(k)).not.toBe(hashApiKey(k, 'salt'));
  });
});