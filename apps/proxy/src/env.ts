import {
  buildEnvSchema,
  strEnv,
  optStrEnv,
  intFromEnv,
  boolFromEnv,
  validate,
  type OverridableConfig,
} from '@mcproxy/shared';

export interface ProxyConfig extends OverridableConfig {
  proxyPort: number;
  wsPort: number;
  appUrl: string;
  publicProxyBaseUrl: string;
  /** When true, key auth is enforced (checks against allowedKeys). Prod requires a real backend. */
  requireKeyAuth: boolean;
  /** Dev-only allowed keys (comma-separated). Must be empty in production. */
  allowedKeys: string[];
  logLevel: string;
  databaseUrl: string;
  keyHashPepper: string;
  encryptionKey: string;
}

const ProxyEnvSchema = buildEnvSchema({
  required: { DATABASE_URL: strEnv('DATABASE_URL') },
  optional: {
    PROXY_PORT: intFromEnv('PROXY_PORT', 8787, 1, 65535),
    WS_PORT: intFromEnv('WS_PORT', 8788, 1, 65535),
    APP_URL: optStrEnv('APP_URL', 'http://localhost:8787'),
    PUBLIC_PROXY_BASE_URL: optStrEnv('PUBLIC_PROXY_BASE_URL', 'http://localhost:8787'),
    RATE_LIMIT_PER_MIN: intFromEnv('RATE_LIMIT_PER_MIN', 600, 1),
    RATE_LIMIT_PER_IP_MIN: intFromEnv('RATE_LIMIT_PER_IP_MIN', 600, 1),
    CONCURRENCY_PER_KEY: intFromEnv('CONCURRENCY_PER_KEY', 50, 1),
    MAX_PENDING_APPROVALS_PER_USER: intFromEnv('MAX_PENDING_APPROVALS_PER_USER', 20, 1),
    MAX_WS_SOCKETS_PER_USER: intFromEnv('MAX_WS_SOCKETS_PER_USER', 10, 1),
    STORE_PAYLOAD_CAP_BYTES: intFromEnv('STORE_PAYLOAD_CAP_BYTES', 65536, 1),
    RETENTION_TOOL_CALLS_PER_USER: intFromEnv('RETENTION_TOOL_CALLS_PER_USER', 1000, 1),
    AUDIT_LOG_RETENTION_DAYS: intFromEnv('AUDIT_LOG_RETENTION_DAYS', 90, 1),
    PROXY_CONNECT_TIMEOUT_MS: intFromEnv('PROXY_CONNECT_TIMEOUT_MS', 5000, 1),
    PROXY_UPSTREAM_TIMEOUT_MS: intFromEnv('PROXY_UPSTREAM_TIMEOUT_MS', 120000, 5000, 600000),
    PROXY_IDLE_STREAM_TIMEOUT_MS: intFromEnv('PROXY_IDLE_STREAM_TIMEOUT_MS', 60000, 1),
    PROXY_MAX_BODY_BYTES: intFromEnv('PROXY_MAX_BODY_BYTES', 10485760, 1),
    PROXY_MAX_RESPONSE_BYTES: intFromEnv('PROXY_MAX_RESPONSE_BYTES', 10485760, 1),
    SSRF_MAX_REDIRECTS: intFromEnv('SSRF_MAX_REDIRECTS', 3, 0, 5),
    ALLOW_HTTP_UPSTREAMS: boolFromEnv('ALLOW_HTTP_UPSTREAMS', false),
    ALLOW_LOCALHOST_UPSTREAMS: boolFromEnv('ALLOW_LOCALHOST_UPSTREAMS', false),
    PROXY_AUTH_REQUIRED: boolFromEnv('PROXY_AUTH_REQUIRED', false),
    PROXY_ALLOWED_KEYS: optStrEnv('PROXY_ALLOWED_KEYS', ''),
    LOG_LEVEL: optStrEnv('LOG_LEVEL', 'info'),
    KEY_HASH_PEPPER: optStrEnv('KEY_HASH_PEPPER', 'mcproxy-dev-pepper'),
    ENCRYPTION_KEY: optStrEnv('ENCRYPTION_KEY', 'mcproxy-dev-encryption-key'),
  },
});

type EnvOut = ReturnType<typeof ProxyEnvSchema.parse>;

export function loadProxyConfig(env: Record<string, unknown> = process.env): ProxyConfig {
  const out = validate(ProxyEnvSchema as never, env) as unknown as EnvOut;
  return {
    proxyPort: out.PROXY_PORT,
    wsPort: out.WS_PORT,
    appUrl: out.APP_URL,
    publicProxyBaseUrl: out.PUBLIC_PROXY_BASE_URL,
    rateLimitPerMin: out.RATE_LIMIT_PER_MIN,
    rateLimitPerIpMin: out.RATE_LIMIT_PER_IP_MIN,
    concurrencyPerKey: out.CONCURRENCY_PER_KEY,
    maxPendingApprovalsPerUser: out.MAX_PENDING_APPROVALS_PER_USER,
    maxWsSocketsPerUser: out.MAX_WS_SOCKETS_PER_USER,
    storePayloadCapBytes: out.STORE_PAYLOAD_CAP_BYTES,
    retentionToolCallsPerUser: out.RETENTION_TOOL_CALLS_PER_USER,
    auditLogRetentionDays: out.AUDIT_LOG_RETENTION_DAYS,
    connectTimeoutMs: out.PROXY_CONNECT_TIMEOUT_MS,
    upstreamTimeoutMs: out.PROXY_UPSTREAM_TIMEOUT_MS,
    idleStreamTimeoutMs: out.PROXY_IDLE_STREAM_TIMEOUT_MS,
    maxBodyBytes: out.PROXY_MAX_BODY_BYTES,
    maxResponseBytes: out.PROXY_MAX_RESPONSE_BYTES,
    ssrfMaxRedirects: out.SSRF_MAX_REDIRECTS,
    allowHttpUpstreams: out.ALLOW_HTTP_UPSTREAMS,
    allowLocalhostUpstreams: out.ALLOW_LOCALHOST_UPSTREAMS,
    requireKeyAuth: out.PROXY_AUTH_REQUIRED,
    allowedKeys: (out.PROXY_ALLOWED_KEYS ?? '')
      .split(',')
      .map((s: string) => s.trim())
      .filter(Boolean),
    logLevel: out.LOG_LEVEL,
    databaseUrl: out.DATABASE_URL,
    keyHashPepper: out.KEY_HASH_PEPPER,
    encryptionKey: out.ENCRYPTION_KEY,
  };
}