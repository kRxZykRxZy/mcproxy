import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFixtureServer } from '@mcproxy/fixtures';
import { probeEndpoint } from '../src/probe.js';

describe('probeEndpoint (test connection, §4.3)', () => {
  let fx: ReturnType<typeof createFixtureServer>;
  let host = '';
  let authFx: ReturnType<typeof createFixtureServer>;

  beforeAll(async () => {
    fx = createFixtureServer({ mode: 'sessionful' });
    const p = await fx.listen();
    host = `http://127.0.0.1:${p.port}`;
    authFx = createFixtureServer({ mode: 'stateless', authToken: 'upstream-tok' });
    await authFx.listen();
  });
  afterAll(async () => {
    await fx.close();
    await authFx.close();
  });

  it('probes a public endpoint: initialize + tools/list, reports tools + latency', async () => {
    const r = await probeEndpoint({ url: `${host}/mcp`, auth: { type: 'none' }, allowHttp: true, allowLocalhost: true });
    expect(r.ok).toBe(true);
    expect(r.serverInfo?.name).toBe('mcproxy-fixture');
    expect(r.toolCount).toBeGreaterThanOrEqual(9);
    expect(r.tools).toContain('echo');
    expect(r.tools).toContain('big_result_tool');
    expect(r.latencyMs).toBeGreaterThanOrEqual(0);
  });

  it('reports auth failure when a bearer upstream is probed without credentials', async () => {
    const authHost = `http://127.0.0.1:${(authFx.server.address() as { port: number }).port}`;
    const r = await probeEndpoint({ url: `${authHost}/mcp`, auth: { type: 'none' }, allowHttp: true, allowLocalhost: true });
    expect(r.ok).toBe(false);
  });

  it('succeeds when the correct bearer credential is probed', async () => {
    const authHost = `http://127.0.0.1:${(authFx.server.address() as { port: number }).port}`;
    const r = await probeEndpoint({ url: `${authHost}/mcp`, auth: { type: 'bearer', token: 'upstream-tok' }, allowHttp: true, allowLocalhost: true });
    expect(r.ok).toBe(true);
  });

  it('rejects an SSRF-prone target without calling it', async () => {
    const r = await probeEndpoint({ url: 'https://169.254.169.254/latest/meta-data/', auth: { type: 'none' } });
    expect(r.ok).toBe(false);
    expect(r.error?.code).toBe(-32056);
  });

  it('rejects localhost when not allowed', async () => {
    const r = await probeEndpoint({ url: `${host}/mcp`, auth: { type: 'none' }, allowHttp: true, allowLocalhost: false });
    expect(r.ok).toBe(false);
    expect(r.error?.message).toMatch(/disabled/);
  });
});