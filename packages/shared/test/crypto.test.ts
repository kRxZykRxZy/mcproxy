import { describe, it, expect } from 'vitest';
import { encryptSecret, decryptSecret, CryptoError } from '../src/crypto.js';
describe('secret encryption (AES-256-GCM)', () => {
  it('round-trips a secret', () => {
    const blob = encryptSecret('Bearer sekrit-token', 'k0');
    expect(blob).not.toContain('sekrit');
    expect(decryptSecret(blob, 'k0')).toBe('Bearer sekrit-token');
  });
  it('produces a distinct nonce each time', () => {
    expect(encryptSecret('x', 'k')).not.toBe(encryptSecret('x', 'k'));
  });
  it('rejects a wrong key', () => {
    const blob = encryptSecret('s', 'k0');
    expect(() => decryptSecret(blob, 'k1')).toThrow(CryptoError);
  });
});
