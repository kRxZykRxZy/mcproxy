import { describe, it, expect } from 'vitest';
import {
  generateApiKey,
  deriveKeyIdentity,
  computeKeyHash,
  verifyApiKey,
  keyPrefix,
  keyLast4,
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
    const id = deriveKeyIdentity(k, 'pepper-a');
    expect(keyPrefix(k)).toBe(id.prefix);
    expect(keyLast4(k)).toBe(id.last4);
    // prefix/last4 are only partial
    expect(id.prefix.length).toBeLessThan(k.length);
    expect(Object.values(id)).not.toContain(k);
  });

  it('peppered hash round-trips and rejects wrong secrets', () => {
    const k = generateApiKey();
    const h = computeKeyHash(k, 'pepper-a');
    expect(verifyApiKey(k, 'pepper-a', h)).toBe(true);
    expect(verifyApiKey(k, 'pepper-a', '0'.repeat(64))).toBe(false);
    expect(verifyApiKey('wrong', 'pepper-a', h)).toBe(false);
  });

  it('different pepper yields a different hash (per-deployment salt)', () => {
    const k = generateApiKey();
    expect(computeKeyHash(k, 'pepper-a')).not.toBe(computeKeyHash(k, 'pepper-b'));
  });
});