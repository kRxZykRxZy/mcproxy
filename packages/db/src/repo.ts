import { and, desc, eq, isNull, sql, type SQL } from 'drizzle-orm';
import { apiKeys, endpoints, toolCalls, users, userPolicies, type ApiKeyRow } from './schema.js';
import { type Db } from './client.js';

/**
 * §4.2 key lookup by hash. A revoked or expired key returns undefined. `lastUsedAt` is touched
 * opportunistically (best-effort, never blocks the proxy path).
 */
export async function findActiveKeyByHash(db: Db, lookupHash: string): Promise<ApiKeyRow | undefined> {
  const rows = await db
    .select()
    .from(apiKeys)
    .where(and(eq(apiKeys.keyHash, lookupHash), isNull(apiKeys.revokedAt)));
  const row = rows[0];
  if (!row) return undefined;
  if (row.expiresAt && row.expiresAt.getTime() <= Date.now()) return undefined;
  return row;
}

/** Best-effort last-used update (swallow errors). */
export function touchKeyUsage(db: Db, keyId: string): void {
  void db.update(apiKeys).set({ lastUsedAt: new Date() }).where(eq(apiKeys.id, keyId)).catch(() => undefined);
}

export interface EndpointSummary {
  id: string;
  userId: string;
  name: string;
  upstreamUrl: string;
  upstreamAuthType: string;
  upstreamAuthEncrypted: string | null;
  policy: Record<string, unknown>;
  timeoutS: number;
}

/** Look up a saved endpoint owned by the given user. */
export async function getEndpoint(db: Db, userId: string, endpointId: string): Promise<EndpointSummary | null> {
  const rows = await db
    .select()
    .from(endpoints)
    .where(and(eq(endpoints.id, endpointId), eq(endpoints.userId, userId)));
  const r = rows[0];
  if (!r) return null;
  return {
    id: r.id,
    userId: r.userId,
    name: r.name,
    upstreamUrl: r.upstreamUrl,
    upstreamAuthType: r.upstreamAuthType,
    upstreamAuthEncrypted: r.upstreamAuthEncrypted,
    policy: (r.policy ?? {}) as Record<string, unknown>,
    timeoutS: r.timeoutS,
  };
}

export async function getOrCreateUser(db: Db, userId: string, email: string): Promise<void> {
  await db.insert(users).values({ id: userId, email }).onConflictDoNothing({ target: users.id });
}

/** Global per-user policy; returns {} if none. */
export async function getUserPolicy(db: Db, userId: string): Promise<Record<string, unknown>> {
  const rows = await db.select({ policy: userPolicies.policy }).from(userPolicies).where(eq(userPolicies.userId, userId));
  return (rows[0]?.policy ?? {}) as Record<string, unknown>;
}

export async function upsertUserPolicy(db: Db, userId: string, policy: Record<string, unknown>): Promise<void> {
  await db
    .insert(userPolicies)
    .values({ userId, policy, updatedAt: new Date() })
    .onConflictDoUpdate({ target: userPolicies.userId, set: { policy, updatedAt: new Date() } });
}

export interface InsertToolCallInput {
  userId: string;
  apiKeyId: string;
  endpointId?: string | null;
  upstreamHost?: string | null;
  method: string;
  toolName?: string | null;
  status: string;
  arguments?: unknown;
  result?: unknown;
  error?: unknown;
  redacted?: boolean;
  truncated?: boolean;
  requestBytes?: number;
  responseBytes?: number;
  overheadMs?: number;
  upstreamMs?: number;
  totalMs?: number;
  clientName?: string | null;
  clientVersion?: string | null;
  protocolVersion?: string | null;
  requestId: string;
}

export async function insertToolCall(db: Db, input: InsertToolCallInput): Promise<void> {
  await db.insert(toolCalls).values({ ...input });
}

/**
 * Retention (§6.3): keep the newest `maxPerUser` tool_calls per user, delete the rest.
 * Uses a CTE so the DELETE does not reference the target table in an inner subquery.
 */
export const retainLatestToolCalls = async (db: Db, maxPerUser: number): Promise<number> => {
  const res = await db.execute<{ id: string }>(sql`
    with ranked as (
      select id,
             row_number() over (partition by user_id order by created_at desc, id desc) as rn
      from tool_calls
    ),
    doomed as (select id from ranked where rn > ${maxPerUser})
    delete from tool_calls where id in (select id from doomed) returning id
  `);
  const rows = Array.isArray(res) ? res : (res as { rows: { id: string }[] }).rows;
  return rows.length;
};

/** Truncate a value's JSON serialisation to maxBytes. Returns the value + truncated flag. */
export function capJson<T>(value: T, maxBytes: number): { value: T | null; truncated: boolean } {
  if (value === undefined || value === null) return { value: null, truncated: false };
  const str = JSON.stringify(value);
  if (str.length <= maxBytes) return { value, truncated: false };
  try {
    const cut = JSON.parse(str.slice(0, maxBytes)) as T;
    return { value: cut, truncated: true };
  } catch {
    return { value: null, truncated: true };
  }
}

export const getNewestToolCalls = (db: Db, userId: string, limit: number) =>
  db
    .select()
    .from(toolCalls)
    .where(eq(toolCalls.userId, userId))
    .orderBy(desc(toolCalls.createdAt), desc(toolCalls.id))
    .limit(limit);

export const countToolCalls = (db: Db, userId: string) =>
  db.select({ n: sql<number>`count(*)::int` }).from(toolCalls).where(eq(toolCalls.userId, userId));

// keep the SQL import referenced (used by countToolCalls/retainLatestToolCalls)
export type { SQL };