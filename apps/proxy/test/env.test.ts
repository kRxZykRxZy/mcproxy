import { describe, it, expect } from 'vitest';
import { loadProxyConfig } from '../src/env.js';

const baseEnv: Record<string, unknown> = {
  DATABASE_URL: 'postgres://mcproxy:mcproxy_dev@127.0.0.1:5432/mcproxy',
  PROXY_PORT: '8787',
  WS_PORT: '8788',
  APP_URL: 'https://mcproxy.io',
  PUBLIC_PROXY_BASE_URL: 'https://mcproxy.io',
};

describe('proxy env', () => {
  it('loads defaults when optional vars are absent', () => {
    const c = loadProxyConfig({ ...baseEnv });
    expect(c.proxyPort).toBe(8787);
    expect(c.rateLimitPerMin).toBe(600);
    expect(c.retentionToolCallsPerUser).toBe(1000);
    expect(c.allowHttpUpstreams).toBe(false);
    expect(c.requireKeyAuth).toBe(false);
  });

  it('parses dev flags and allowed keys', () => {
    const c = loadProxyConfig({
      ...baseEnv,
      ALLOW_HTTP_UPSTREAMS: 'true',
      ALLOW_LOCALHOST_UPSTREAMS: 'true',
      PROXY_AUTH_REQUIRED: 'true',
      PROXY_ALLOWED_KEYS: ' key-1, key-2 ,',
    });
    expect(c.allowHttpUpstreams).toBe(true);
    expect(c.allowLocalhostUpstreams).toBe(true);
    expect(c.requireKeyAuth).toBe(true);
    expect(c.allowedKeys).toEqual(['key-1', 'key-2']);
  });

  it('rejects upstream timeouts outside the allowed range (fail fast)', () => {
    expect(() => loadProxyConfig({ ...baseEnv, PROXY_UPSTREAM_TIMEOUT_MS: '1000' })).toThrow();
    expect(() => loadProxyConfig({ ...baseEnv, PROXY_UPSTREAM_TIMEOUT_MS: '999999' })).toThrow();
    const ok = loadProxyConfig({ ...baseEnv, PROXY_UPSTREAM_TIMEOUT_MS: '120000' });
    expect(ok.upstreamTimeoutMs).toBe(120000);
  });
});