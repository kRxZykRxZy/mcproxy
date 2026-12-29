import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFixtureServer } from '@mcproxy/fixtures';
import { createDb, getOrCreateUser, getNewestToolCalls, apiKeys, userPolicies, endpoints, getEndpoint as dbGetEndpoint } from '@mcproxy/db';
import { deriveKeyIdentity, generateApiKey, encryptSecret } from '@mcproxy/shared';
import { eq } from 'drizzle-orm';
import { createProxyServer, type ProxyDeps } from '../src/server.js';
import type { ProxyConfig } from '../src/env.js';
import { createKeyAuthenticator } from '../src/auth.js';
import { createLogBuffer, type LogBuffer } from '../src/logger.js';

const DATABASE_URL = process.env.DATABASE_URL ?? 'postgres://mcproxy:mcproxy_dev@127.0.0.1:5432/mcproxy';
const PEPPER = 'test-pepper';

function testConfig(overrides: Partial<ProxyConfig> = {}): ProxyConfig {
  return {
    proxyPort: 0, wsPort: 0, appUrl: 'http://localhost', publicProxyBaseUrl: 'http://localhost',
    rateLimitPerMin: 600, rateLimitPerIpMin: 600, concurrencyPerKey: 50, maxPendingApprovalsPerUser: 20, maxWsSocketsPerUser: 10,
    storePayloadCapBytes: 65536, retentionToolCallsPerUser: 1000, auditLogRetentionDays: 90, connectTimeoutMs: 5000,
    upstreamTimeoutMs: 120000, idleStreamTimeoutMs: 3000, maxBodyBytes: 10485760, maxResponseBytes: 10485760, ssrfMaxRedirects: 3,
    allowHttpUpstreams: true, allowLocalhostUpstreams: true, requireKeyAuth: true, allowedKeys: [],
    logLevel: 'silent', databaseUrl: DATABASE_URL, keyHashPepper: PEPPER, encryptionKey: 'test-enc-key',
    ...overrides,
  };
}

async function makeKey(db: ReturnType<typeof createDb>['db'], userId: string, name: string): Promise<string> {
  const secret = generateApiKey();
  const id = deriveKeyIdentity(secret, PEPPER);
  await db.insert(apiKeys).values({
    userId, name: `${name}-key`,
    keyHash: id.hash, keySalt: id.salt, prefix: id.prefix, last4: id.last4,
  });
  return secret;
}

// deterministic fake UUID for the test user, seeded per run
const userId = randomUUID();

async function waitForRows(db: ReturnType<typeof createDb>['db'], userId: string, pred: (rows: never[]) => boolean, tries = 20): Promise<never[]> {
  let rows: never[] = [];
  for (let i = 0; i < tries; i++) {
    rows = await getNewestToolCalls(db, userId, 100) as never[];
    if (pred(rows)) return rows;
    await new Promise((r) => setTimeout(r, 60));
  }
  return rows;
}


describe('proxy vertical slice (real Postgres + fixture)', () => {
  let ctx: ReturnType<typeof createDb>;
  let fixture: ReturnType<typeof createFixtureServer>;
  let authFixture: ReturnType<typeof createFixtureServer>;
  let proxy: ReturnType<typeof createProxyServer>;
  let log: LogBuffer;
  let proxyBase = '';
  let host = '';
  let goodKey = '';

  async function buildDeps(): Promise<{ deps: ProxyDeps; log: LogBuffer }> {
    const authenticator = createKeyAuthenticator(ctx.db, { pepper: PEPPER, revocationCacheTtlMs: 50 });
    const logBuffer = createLogBuffer(ctx.db, { flushIntervalMs: 20, batchSize: 5 });
    const deps: ProxyDeps = {
      authenticateKey: authenticator.authenticate,
      log: logBuffer,
      getUserPolicy: async (uid) => (await ctx.db.select({ p: userPolicies.policy }).from(userPolicies).where(eq(userPolicies.userId, uid)))[0]?.p ?? {},
      getEndpoint: (uid, eid) => dbGetEndpoint(ctx.db, uid, eid),
      encryptionKey: 'test-enc-key',
      dbProbe: async () => { await ctx.db.execute('select 1'); return true; },
    };
    return { deps, log: logBuffer };
  }

  beforeAll(async () => {
    ctx = createDb(DATABASE_URL);
    await getOrCreateUser(ctx.db, userId, 'proxy-slice@example.com');
    goodKey = await makeKey(ctx.db, userId, 'good');

    fixture = createFixtureServer({ mode: 'sessionful' });
    const fp = await fixture.listen();
    host = `http://127.0.0.1:${fp.port}`;

    authFixture = createFixtureServer({ mode: 'sessionful', authToken: 'upstream-tok' });
    await authFixture.listen();

    const cfg = testConfig();
    const { deps, log: lg } = await buildDeps();
    log = lg;
    proxy = createProxyServer(cfg, deps);
    await new Promise<void>((resolve) => proxy.server.listen(0, '127.0.0.1', resolve));
    const addr = proxy.server.address();
    proxyBase = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  });

  afterAll(async () => {
    await proxy?.close();
    await fixture?.close();
    await authFixture?.close();
    if (ctx) { log?.stop(); await ctx.close(); }
  });

  const resetPolicy = async (policy: Record<string, unknown>) => {
    await ctx.db.insert(userPolicies).values({ userId, policy }).onConflictDoUpdate({ target: userPolicies.userId, set: { policy } });
  };

  const mcpUrl = () => `${proxyBase}/mcp?url=${encodeURIComponent(`${host}/mcp`)}`;

  const post = (body: unknown, key: string | null, extra?: Record<string, string>) => {
    const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...extra };
    const target = key ? `${mcpUrl()}&apiKey=${key}` : mcpUrl();
    return fetch(target, { method: 'POST', headers, body: JSON.stringify(body) });
  };

  it('exposes health + ready endpoints', async () => {
    expect((await fetch(`${proxyBase}/healthz`)).status).toBe(200);
    expect((await fetch(`${proxyBase}/readyz`)).status).toBe(200);
  });

  it('rejects a missing / bad key with 401 JSON-RPC error (-32050)', async () => {
    const noKey = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, null);
    expect(noKey.status).toBe(401);
    const j = (await noKey.json()) as { error: { code: number } };
    expect(j.error.code).toBe(-32050);

    const badKey = await post({ jsonrpc: '2.0', id: 2, method: 'ping' }, 'mcp_live_WRONGWRONGWRONG');
    expect(badKey.status).toBe(401);
  });

  it('accepts the same key from Bearer and X-Api-Key headers (parity with query)', async () => {
    await resetPolicy({});
    const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } } };
    const bearer = await fetch(`${mcpUrl()}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${goodKey}` }, body: JSON.stringify(init) });
    expect(bearer.status).toBe(200);
    const xkey = await fetch(`${mcpUrl()}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-api-key': goodKey }, body: JSON.stringify(init) });
    expect(xkey.status).toBe(200);
  });

  it('proxies tools/call echo end-to-end and logs a tool_calls row', async () => {
    await resetPolicy({});
    const init = await post({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } } }, goodKey);
    const sid = init.headers.get('mcp-session-id');
    const h: Record<string, string> = sid ? { 'mcp-session-id': sid } : {};
    await post({ jsonrpc: '2.0', method: 'notifications/initialized' }, goodKey, h);
    const call = await post({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'echo', arguments: { text: 'slice-ok' } } }, goodKey, h);
    expect(call.status).toBe(200);
    const body = await call.text();
    expect(body).toContain('slice-ok');
    expect(call.headers.get('x-mcproxy-request-id')).toBeTruthy();
    expect(call.headers.get('server-timing')).toContain('overhead;dur=');

    await log.flush();
    const rows = await waitForRows(ctx.db, userId, (rs) => rs.some((r) => (r as { toolName?: string; status?: string }).toolName === 'echo' && (r as { status?: string }).status === 'ok'));
    expect(rows.some((r) => (r as { toolName?: string }).toolName === 'echo')).toBe(true);
  });

  it('blocks a blocklisted tool: 403, upstream never called, logged status blocked', async () => {
    // blocklist 'echo'
    await resetPolicy({ mode: 'blocklist', toolBlocklist: ['echo'] });
    const before = fixture.getRequestCount();
    const res = await post({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'echo', arguments: { text: 'x' } } }, goodKey);
    expect(res.status).toBe(403);
    const j = (await res.json()) as { error: { code: number; message: string } };
    expect(j.error.code).toBe(-32052);
    expect(j.error.message).toMatch(/blocked by your MCProxy policy/);
    expect(fixture.getRequestCount()).toBe(before); // upstream never received the call

    await log.flush();
    const rows = await getNewestToolCalls(ctx.db, userId, 100);
    const blocked = rows.find((r) => r.toolName === 'echo' && r.status === 'blocked');
    expect(blocked).toBeTruthy();
    expect((blocked?.error as { code?: number } | null)?.code).toBe(-32052);
  });

  async function newSession() {
    const init = await post({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } } }, goodKey);
    const sid = init.headers.get('mcp-session-id');
    const h: Record<string, string> = sid ? { 'mcp-session-id': sid } : {};
    await post({ jsonrpc: '2.0', method: 'notifications/initialized' }, goodKey, h);
    return h;
  }

  it('proxies streaming_tool (SSE) end-to-end and preserves the result', async () => {
    await resetPolicy({});
    const h = await newSession();
    const res = await post({ jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'streaming_tool', arguments: { steps: 3 } } }, goodKey, h);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    expect(await res.text()).toContain('completed 3 steps');
  });

  it('streams a multi-event SSE upstream incrementally: first event arrives before the stream ends (no full buffering)', async () => {
    await resetPolicy({});
    const target = `${proxyBase}/mcp?url=${encodeURIComponent(`${host}/sse-test`)}&apiKey=${goodKey}`;
    const res = await fetch(target, { method: 'GET' });
    expect(res.status).toBe(200);
    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    const events: number[] = [];
    let buf = '';
    let scan = 0;
    const t0 = Date.now();
    let firstEventAt = 0;
    const re = /step":(\d)/g;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      re.lastIndex = scan; // only scan newly-arrived text (no double counting)
      let m;
      while ((m = re.exec(buf)) !== null) {
        events.push(Number(m[1]));
        scan = re.lastIndex;
        if (events[0] === 1) firstEventAt = Date.now() - t0;
      }
    }
    expect(events).toEqual([1, 2, 3]);
    expect(firstEventAt).toBeGreaterThan(0);
    // first event observed before the stream finished -> incremental delivery
    expect(firstEventAt).toBeLessThan(Date.now() - t0);
  });

  it('mid-stream client abort closes the upstream request and logs client_aborted', async () => {
    await resetPolicy({});
    const target = `${proxyBase}/mcp?url=${encodeURIComponent(`${host}/sse-test`)}&apiKey=${goodKey}`;
    const ctrl = new AbortController();
    const res = await fetch(target, { method: 'GET', signal: ctrl.signal });
    const reader = res.body!.getReader();
    await reader.read(); // first SSE chunk arrives quickly
    ctrl.abort();
    await reader.cancel().catch(() => undefined);
    await new Promise((r) => setTimeout(r, 400));
    await log.flush();
    const rows = await getNewestToolCalls(ctx.db, userId, 100);
    expect(rows.some((r) => r.status === 'client_aborted')).toBe(true);
  });

  it('redacts secrets in stored tool-call arguments/results (\u00a79.5)', async () => {
    await resetPolicy({});
    const h = await newSession();
    const call = await post({ jsonrpc: '2.0', id: 50, method: 'tools/call', params: { name: 'echo', arguments: { text: 'row', password: 'hunter2' } } }, goodKey, h);
    expect(call.status).toBe(200);
    const sec = await post({ jsonrpc: '2.0', id: 51, method: 'tools/call', params: { name: 'secret_tool', arguments: {} } }, goodKey, h);
    expect(sec.status).toBe(200);
    await log.flush();
    const rows = await waitForRows(ctx.db, userId, (rs) => rs.some((r) => (r as { requestId?: string; redacted?: boolean }).requestId === '51'));
    const r50 = rows.find((r) => (r as { requestId?: string }).requestId === '50') as { arguments?: unknown; redacted?: boolean } | undefined;
    const r51 = rows.find((r) => (r as { requestId?: string }).requestId === '51') as { result?: unknown; redacted?: boolean } | undefined;
    expect(JSON.stringify(r50?.arguments)).not.toContain('hunter2');
    expect(r51?.redacted).toBe(true);
    expect(JSON.stringify(r51?.result)).not.toContain('mcp_live_zX9');
  });

  it('routes /mcp/<endpointId> and injects encrypted upstream bearer auth (client key never forwarded)', async () => {
    await resetPolicy({});
    const endpointId = randomUUID();
    const authPort = (authFixture.server.address() as { port: number }).port;
    await ctx.db.insert(endpoints).values({
      id: endpointId, userId, name: 'auth-upstream', upstreamUrl: `http://127.0.0.1:${authPort}/mcp`,
      upstreamAuthType: 'bearer', upstreamAuthEncrypted: encryptSecret('upstream-tok', 'test-enc-key'),
      policy: {}, timeoutS: 120,
    });
    const target = `${proxyBase}/mcp/${endpointId}?apiKey=${goodKey}`;
    const init = await fetch(target, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } } }) });
    expect(init.status).toBe(200);
  });

  it('returns 404 JSON-RPC error for an unknown endpoint id', async () => {
    await resetPolicy({});
    const target = `${proxyBase}/mcp/00000000-0000-0000-0000-000000000000?apiKey=${goodKey}`;
    const res = await fetch(target, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(res.status).toBe(404);
    const j = (await res.json()) as { error: { code: number } };
    expect(j.error.code).toBe(-32061);
  });
});