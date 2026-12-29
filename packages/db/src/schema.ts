import {
  pgTable,
  uuid,
  text,
  timestamp,
  jsonb,
  boolean,
  bigint,
  integer,
  index,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

/**
 * §6.1 data model. All tables enforce RLS (see migrations); the proxy core uses a restricted
 * DB role in production. owner_id stays users.id so orgs can be added via the same column.
 */

export const users = pgTable('users', {
  id: uuid('id').primaryKey(),
  email: text('email').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  settings: jsonb('settings').$type<Record<string, unknown>>().notNull().default({}),
});

export const apiKeys = pgTable(
  'api_keys',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    keyHash: text('key_hash').notNull(),
    keySalt: text('key_salt').notNull(),
    prefix: text('prefix').notNull(),
    last4: text('last4').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (t) => [uniqueIndex('api_keys_key_hash_idx').on(t.keyHash)],
);

export const endpoints = pgTable(
  'endpoints',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    upstreamUrl: text('upstream_url').notNull(),
    upstreamAuthType: text('upstream_auth_type').notNull().default('none'),
    upstreamAuthEncrypted: text('upstream_auth_encrypted'),
    policy: jsonb('policy').$type<Record<string, unknown>>().notNull().default({}),
    timeoutS: integer('timeout_s').notNull().default(120),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    lastHealthAt: timestamp('last_health_at', { withTimezone: true }),
    lastHealthStatus: text('last_health_status'),
  },
  (t) => [index('endpoints_user_id_idx').on(t.userId)],
);

export const toolCalls = pgTable(
  'tool_calls',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    apiKeyId: uuid('api_key_id')
      .notNull()
      .references(() => apiKeys.id, { onDelete: 'cascade' }),
    endpointId: uuid('endpoint_id'),
    upstreamHost: text('upstream_host'),
    method: text('method').notNull(),
    toolName: text('tool_name'),
    status: text('status').notNull(),
    arguments: jsonb('arguments'),
    result: jsonb('result'),
    error: jsonb('error'),
    redacted: boolean('redacted').notNull().default(false),
    truncated: boolean('truncated').notNull().default(false),
    requestBytes: integer('request_bytes').notNull().default(0),
    responseBytes: integer('response_bytes').notNull().default(0),
    overheadMs: bigint('overhead_ms', { mode: 'number' }).notNull().default(0),
    upstreamMs: bigint('upstream_ms', { mode: 'number' }).notNull().default(0),
    totalMs: bigint('total_ms', { mode: 'number' }).notNull().default(0),
    clientName: text('client_name'),
    clientVersion: text('client_version'),
    protocolVersion: text('protocol_version'),
    requestId: text('request_id').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('tool_calls_user_created_idx').on(t.userId, t.createdAt),
    index('tool_calls_user_tool_idx').on(t.userId, t.toolName),
    index('tool_calls_endpoint_created_idx').on(t.endpointId, t.createdAt),
  ],
);

// Global per-user policy (blocklist/allowlist modes + argument rules) — §6 "policy jsonb".
export const userPolicies = pgTable('user_policies', {
  userId: uuid('user_id').primaryKey().references(() => users.id, { onDelete: 'cascade' }),
  policy: jsonb('policy').$type<Record<string, unknown>>().notNull().default({}),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export type ApiKeyRow = typeof apiKeys.$inferSelect;
export type ToolCallRow = typeof toolCalls.$inferSelect;