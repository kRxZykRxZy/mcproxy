import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import { createFixtureServer } from '@mcproxy/fixtures';
import { createProxyServer, extractApiKey, authenticateKey } from '../src/server.js';
import type { ProxyConfig } from '../src/env.js';

function testConfig(overrides: Partial<ProxyConfig> = {}): ProxyConfig {
  return {
    proxyPort: 0,
    wsPort: 0,
    appUrl: 'http://localhost',
    publicProxyBaseUrl: 'http://localhost',
    rateLimitPerMin: 600,
    rateLimitPerIpMin: 600,
    concurrencyPerKey: 50,
    maxPendingApprovalsPerUser: 20,
    maxWsSocketsPerUser: 10,
    storePayloadCapBytes: 65536,
    retentionToolCallsPerUser: 1000,
    auditLogRetentionDays: 90,
    connectTimeoutMs: 5000,
    upstreamTimeoutMs: 120000,
    idleStreamTimeoutMs: 60000,
    maxBodyBytes: 10485760,
    maxResponseBytes: 10485760,
    ssrfMaxRedirects: 3,
    allowHttpUpstreams: false,
    allowLocalhostUpstreams: false,
    requireKeyAuth: false,
    allowedKeys: [],
    logLevel: 'silent',
    ...overrides,
  };
}

async function startFixture() {
  const fixture = createFixtureServer({ mode: 'sessionful' });
  const { port } = await fixture.listen();
  return { fixture, host: `http://127.0.0.1:${port}` };
}

function proxyPost(proxyUrl: string, body: unknown, headers?: Record<string, string>) {
  return fetch(proxyUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body: JSON.stringify(body),
  });
}

describe('proxy server', () => {
  let fixture: Awaited<ReturnType<typeof startFixture>> | undefined;
  let proxy: ReturnType<typeof createProxyServer> | undefined;
  let proxyBase = '';

  beforeAll(async () => {
    fixture = await startFixture();
    const cfg = testConfig({ allowHttpUpstreams: true, allowLocalhostUpstreams: true });
    proxy = createProxyServer(cfg);
    await new Promise<void>((resolve) => proxy!.server.listen(0, '127.0.0.1', resolve));
    const addr = proxy!.server.address();
    proxyBase = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  });

  afterAll(async () => {
    await proxy?.close();
    await fixture?.fixture.close();
  });

  it('exposes health endpoints', async () => {
    const h = await fetch(`${proxyBase}/healthz`);
    expect(h.status).toBe(200);
    const ready = await fetch(`${proxyBase}/readyz`);
    expect(ready.status).toBe(200);
  });

  it('forwards a tools/list call through to the upstream (transparent)', async () => {
    const upstream = `${fixture!.host}/mcp`;
    const target = `${proxyBase}/mcp?url=${encodeURIComponent(upstream)}&apiKey=dev-key`;
    const res = await proxyPost(target, {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('x-mcproxy-request-id')).toBeTruthy();
    const body = await res.text();
    expect(body).toContain('mcproxy-fixture');
  });

  it('forwards a tools/call echo through the proxy', async () => {
    // open a fresh session via the proxy
    const cfg = testConfig({ allowHttpUpstreams: true, allowLocalhostUpstreams: true });
    const px = createProxyServer(cfg);
    await new Promise<void>((r) => px.server.listen(0, '127.0.0.1', r));
    const addr = px.server.address();
    const base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    const upstream = `${fixture!.host}/mcp`;
    const target = `${base}/mcp?url=${encodeURIComponent(upstream)}&apiKey=dev-key`;
    try {
      const init = await proxyPost(target, {
        jsonrpc: '2.0', id: 1, method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      });
      const sid = init.headers.get('mcp-session-id');
      const h: Record<string, string> = sid ? { 'mcp-session-id': sid } : {};
      await proxyPost(target, { jsonrpc: '2.0', method: 'notifications/initialized' }, h);
      const call = await proxyPost(target, {
        jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'echo', arguments: { text: 'hi-through-proxy' } },
      }, h);
      expect(call.status).toBe(200);
      expect(await call.text()).toContain('hi-through-proxy');
    } finally {
      await px.close();
    }
  });

  it('blocks SSRF-prone upstream URLs with 403', async () => {
    const target = `${proxyBase}/mcp?url=${encodeURIComponent('https://169.254.169.254/latest/meta-data/')}&apiKey=dev-key`;
    const res = await proxyPost(target, { jsonrpc: '2.0', id: 1, method: 'ping' });
    expect(res.status).toBe(403);
  });
});

describe('key extraction + auth', () => {
  it('reads apiKey from query', () => {
    const req = {} as never;
    expect(extractApiKey(req, new URL('http://x/mcp?apiKey=abc'))).toBe('abc');
  });
  it('reads Bearer and X-Api-Key', () => {
    const reqA = { headers: { authorization: 'Bearer sek' } } as never;
    const reqB = { headers: { 'x-api-key': 'sek2' } } as never;
    expect(extractApiKey(reqA, new URL('http://x/mcp'))).toBe('sek');
    expect(extractApiKey(reqB, new URL('http://x/mcp'))).toBe('sek2');
  });
  it('authenticateKey enforces requireKeyAuth + allowlist', () => {
    const open = testConfig({ requireKeyAuth: false });
    expect(authenticateKey(open, 'anything')).toBe(true);
    expect(authenticateKey(open, null)).toBe(false);
    const locked = testConfig({ requireKeyAuth: true, allowedKeys: ['k1'] });
    expect(authenticateKey(locked, 'k1')).toBe(true);
    expect(authenticateKey(locked, 'k2')).toBe(false);
    const noBackend = testConfig({ requireKeyAuth: true, allowedKeys: [] });
    expect(authenticateKey(noBackend, 'k1')).toBe(false); // deny all, no backend configured
  });
});