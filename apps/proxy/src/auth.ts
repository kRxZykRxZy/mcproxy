import { findActiveKeyByHash, touchKeyUsage, type ApiKeyRow, type Db } from '@mcproxy/db';
import { computeKeyHash, looksLikeApiKey } from '@mcproxy/shared';

/**
 * §4.2/§10.1 key auth. Salting is a server-side pepper; the computed hash IS the fast B-tree
 * lookup key. Results are cached with a short TTL so revocation takes effect within ≤30s
 * (documented). The cache never holds the secret, only the key id + expiry.
 */
const REVOCATION_CACHE_TTL_MS = 30_000;

interface CacheEntry {
  expires: number;
  row: ApiKeyRow | null; // null = negative cache (unknown key)
}

export function createKeyAuthenticator(db: Db, opts: { pepper: string; revocationCacheTtlMs?: number }) {
  const ttl = opts.revocationCacheTtlMs ?? REVOCATION_CACHE_TTL_MS;
  const cache = new Map<string, CacheEntry>();

  const authenticate = async (secret: string): Promise<ApiKeyRow | null> => {
    if (!looksLikeApiKey(secret)) return null;
    const lookup = computeKeyHash(secret, opts.pepper);
    const hit = cache.get(lookup);
    if (hit && Date.now() < hit.expires) {
      if (hit.row) touchKeyUsage(db, hit.row.id);
      return hit.row;
    }
    if (hit) cache.delete(lookup);
    const row: ApiKeyRow | null = (await findActiveKeyByHash(db, lookup)) ?? null;
    cache.set(lookup, { expires: Date.now() + ttl, row });
    if (row) touchKeyUsage(db, row.id);
    return row;
  };

  return { authenticate, _size: () => cache.size };
}

export type KeyAuthenticator = ReturnType<typeof createKeyAuthenticator>;