import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDb } from '../src/client.js';
import {
  countToolCalls,
  findActiveKeyByHash,
  getNewestToolCalls,
  getOrCreateUser,
  insertToolCall,
  retainLatestToolCalls,
  upsertUserPolicy,
  getUserPolicy,
  capJson,
} from '../src/repo.js';
import { apiKeys } from '../src/schema.js';
import { deriveKeyIdentity, generateApiKey } from '@mcproxy/shared';

const DATABASE_URL = process.env.DATABASE_URL ?? 'postgres://mcproxy:mcproxy_dev@127.0.0.1:5432/mcproxy';

describe('db package (real Postgres)', () => {
  let ctx: ReturnType<typeof createDb>;
  const userId = randomUUID();
  let keyId: string;
  let storedHash: string;

  beforeAll(async () => {
    ctx = createDb(DATABASE_URL);
    await getOrCreateUser(ctx.db, userId, 'db-test@example.com');

    const secret = generateApiKey();
    const id = deriveKeyIdentity(secret, 'test-pepper');
    storedHash = id.hash;
    const inserted = await ctx.db
      .insert(apiKeys)
      .values({
        userId,
        name: 'db-test-key',
        keyHash: id.hash,
        keySalt: id.salt,
        prefix: id.prefix,
        last4: id.last4,
      })
      .returning({ id: apiKeys.id });
    keyId = inserted[0]!.id;
  });

  afterAll(async () => {
    if (ctx) await ctx.close();
  });

  it('looks up an active key by its stored (salted) hash', async () => {
    const row = await findActiveKeyByHash(ctx.db, storedHash);
    if (!row) throw new Error('expected a key row');
    expect(row.userId).toBe(userId);
    // no plaintext secret present
    expect(generateApiKey()).not.toContain(row.keySalt);
  });

  it('fails lookup for an unknown hash', async () => {
    const row = await findActiveKeyByHash(ctx.db, 'nonexistent-hash');
    expect(row).toBeUndefined();
  });

  it('inserts tool_calls and retention trims to the newest per-user limit', async () => {
    const N = 1001;
    for (let i = 0; i < N; i++) {
      await insertToolCall(ctx.db, {
        userId, apiKeyId: keyId, method: 'tools/call', toolName: `tool_${i}`,
        status: 'ok', requestId: `r-${i}`,
      });
    }
    const before = (await countToolCalls(ctx.db, userId))[0]!.n;
    expect(before).toBeGreaterThanOrEqual(N);

    const trimmed = await retainLatestToolCalls(ctx.db, 1000);
    expect(trimmed).toBe(before - 1000);

    const after = (await countToolCalls(ctx.db, userId))[0]!.n;
    expect(after).toBe(1000);

    const newest = await getNewestToolCalls(ctx.db, userId, 3);
    expect(newest[0]!.toolName).toBe('tool_1000');
  });

  it('stores global policy per user and returns it', async () => {
    await upsertUserPolicy(ctx.db, userId, { toolBlocklist: ['echo'], mode: 'blocklist' });
    const p = await getUserPolicy(ctx.db, userId);
    expect(p.toolBlocklist).toEqual(['echo']);
  });

  it('caps oversized payloads and flags truncation', () => {
    const big = { data: 'x'.repeat(1000) };
    const { value, truncated } = capJson(big, 200);
    expect(truncated).toBe(true);
    expect(JSON.stringify(value).length).toBeLessThanOrEqual(200);
  });
});