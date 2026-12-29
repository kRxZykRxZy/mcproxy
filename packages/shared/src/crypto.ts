import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

/**
 * §6.2 encryption at rest for upstream credentials / OAuth tokens.
 * AES-256-GCM, key from env/KMS, per-record 12-byte nonce, key-version tag.
 * Stored blob (base64): <1b version><12b nonce><16b authTag><ciphertext>.
 * version 1 => AES key = SHA-256("1:<ENCRYPTION_KEY>"); future versions can rotate.
 */

export class CryptoError extends Error {}

export function deriveKey(keyMaterial: string, version: number): Buffer {
  const digest = createHash('sha256').update(`${version}:${keyMaterial}`).digest();
  return digest;
}

export function encryptSecret(plain: string, keyMaterial: string, version = 1): string {
  const key = deriveKey(keyMaterial, version);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from([version]), nonce, tag, ct]).toString('base64');
}

export function decryptSecret(blob: string, keyMaterial: string): string {
  const buf = Buffer.from(blob, 'base64');
  if (buf.length < 1 + 12 + 16) throw new CryptoError('malformed encrypted blob');
  const version = buf.readUInt8(0);
  const nonce = buf.subarray(1, 13);
  const tag = buf.subarray(13, 29);
  const ct = buf.subarray(29);
  const key = deriveKey(keyMaterial, version);
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } catch {
    throw new CryptoError('decryption failed (wrong key or corrupted data)');
  }
}