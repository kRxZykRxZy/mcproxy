import { z } from 'zod';

/** Hard constraint constants from the spec. */

/** Retain the newest N tool_calls per user. A storage bound, never a usage cap. */
export const RETENTION_TOOL_CALLS_PER_USER = 1000;
/** Audit log retention in days. */
export const AUDIT_LOG_RETENTION_DAYS = 90;
/** Default max stored argument/result payload per field before truncation. */
export const STORE_PAYLOAD_CAP_BYTES = 64 * 1024;
/** Default max request body cap. */
export const MAX_BODY_BYTES = 10 * 1024 * 1024;
/** Default max response body cap. */
export const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
/** Connect timeout to upstream. */
export const CONNECT_TIMEOUT_MS = 5000;
/** Default upstream response timeout. */
export const UPSTREAM_TIMEOUT_MS = 120_000;
// Range 5..600 s -> 5000..600000 ms (per-endpoint configurable).
export const UPSTREAM_TIMEOUT_MS_MIN = 5000;
export const UPSTREAM_TIMEOUT_MS_MAX = 600_000;
/** Idle time between SSE events before upstream considered stalled. */
export const IDLE_STREAM_TIMEOUT_MS = 60_000;
/** SSRF: max redirects, each fully re-validated. */
export const SSRF_MAX_REDIRECTS = 3;
/** Approval defaults. */
export const APPROVAL_TIMEOUT_MS_DEFAULT = 120_000;
export const APPROVAL_TIMEOUT_MS_MIN = 15_000;
export const APPROVAL_TIMEOUT_MS_MAX = 600_000;
export const MAX_PENDING_APPROVALS_PER_USER = 20;
/** Abuse/safety limits (not quotas) — generous defaults. */
export const RATE_LIMIT_PER_MIN = 600;
export const RATE_LIMIT_PER_IP_MIN = 600;
export const CONCURRENCY_PER_KEY = 50;
export const MAX_WS_SOCKETS_PER_USER = 10;
export const DASHBOARD_RATE_LIMIT_PER_MIN = 300;
/** API key format. */
export const API_KEY_PREFIX = 'mcp_live_';
export const API_KEY_MIN_SECRET_LEN = 32;

/**
 * Env var override schema per app exposing configurable bounds.
 * Feeds zod validation at boot (fail fast) — see env.ts.
 */
export const OverridableConfigSchema = z.object({
  rateLimitPerMin: z.number().int().positive().default(RATE_LIMIT_PER_MIN),
  rateLimitPerIpMin: z.number().int().positive().default(RATE_LIMIT_PER_IP_MIN),
  concurrencyPerKey: z.number().int().positive().default(CONCURRENCY_PER_KEY),
  maxPendingApprovalsPerUser: z.number().int().positive().default(MAX_PENDING_APPROVALS_PER_USER),
  maxWsSocketsPerUser: z.number().int().positive().default(MAX_WS_SOCKETS_PER_USER),
  storePayloadCapBytes: z.number().int().positive().default(STORE_PAYLOAD_CAP_BYTES),
  retentionToolCallsPerUser: z.number().int().positive().default(RETENTION_TOOL_CALLS_PER_USER),
  auditLogRetentionDays: z.number().int().positive().default(AUDIT_LOG_RETENTION_DAYS),
  connectTimeoutMs: z.number().int().positive().default(CONNECT_TIMEOUT_MS),
  upstreamTimeoutMs: z
    .number()
    .int()
    .min(UPSTREAM_TIMEOUT_MS_MIN)
    .max(UPSTREAM_TIMEOUT_MS_MAX)
    .default(UPSTREAM_TIMEOUT_MS),
  idleStreamTimeoutMs: z.number().int().positive().default(IDLE_STREAM_TIMEOUT_MS),
  maxBodyBytes: z.number().int().positive().default(MAX_BODY_BYTES),
  maxResponseBytes: z.number().int().positive().default(MAX_RESPONSE_BYTES),
  ssrfMaxRedirects: z.number().int().min(0).max(5).default(SSRF_MAX_REDIRECTS),
  allowHttpUpstreams: z.boolean().default(false),
  allowLocalhostUpstreams: z.boolean().default(false),
});

export type OverridableConfig = z.infer<typeof OverridableConfigSchema>;