import { afterAll, describe, expect, it } from 'vitest';
import { createFixtureServer, type FixtureMode } from '../src/server.js';

interface Fixture {
  server: ReturnType<typeof createFixtureServer>;
  port: number;
  base: string;
  sessionId?: string;
}

function post(base: string, body: unknown, extra?: Record<string, string>) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...extra,
    },
    body: JSON.stringify(body),
  });
}

function validInit() {
  return {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'mcproxy-test', version: '0.0.0' },
    },
  };
}

async function readJson(res: Response): Promise<unknown> {
  const text = await res.text();
  expect(text.length).toBeGreaterThan(0);
  // may be a single JSON object
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) return JSON.parse(trimmed);
  // SSE: collect data lines
  const events = trimmed
    .split('\n\n')
    .filter(Boolean)
    .map((evt) => {
      const dataLine = evt.split('\n').find((l) => l.startsWith('data:'));
      return dataLine ? JSON.parse(dataLine.slice(5)) : null;
    })
    .filter(Boolean);
  return events[events.length - 1];
}

async function initFixture(mode: FixtureMode, authToken?: string): Promise<Fixture> {
  const server = createFixtureServer({ mode, authToken });
  const { port } = await server.listen();
  const f: Fixture = { server, port, base: `http://127.0.0.1:${port}` };
  return f;
}

async function handshake(f: Fixture) {
  const init = await post(
    f.base,
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'mcproxy-test', version: '0.0.0' },
      },
    },
  );
  expect(init.status).toBe(200);
  const sid = init.headers.get('mcp-session-id');
  if (sid) f.sessionId = sid;
  await readJson(init);
  // notifications/initialized notification (no id)
  await post(f.base, { jsonrpc: '2.0', method: 'notifications/initialized' }, f.sessionId ? { 'mcp-session-id': f.sessionId } : {});
}

describe('fake MCP upstream fixture', () => {
  for (const mode of ['sessionful', 'stateless'] as const) {
    describe(`mode=${mode}`, () => {
      const fixtures: Fixture[] = [];
      afterAll(async () => {
        await Promise.all(fixtures.map((f) => f.server.close()));
      });

      it('lists tools', async () => {
        const f = await initFixture(mode);
        fixtures.push(f);
        await handshake(f);
        const extra = f.sessionId ? { 'mcp-session-id': f.sessionId } : {};
        const res = await post(f.base, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, extra);
        const body = await readJson(res) as { result?: { tools: Array<{ name: string }> } };
        expect(body.result?.tools.map((t) => t.name)).toEqual(
          expect.arrayContaining(['echo', 'add', 'slow_tool', 'failing_tool', 'crashing_tool', 'streaming_tool', 'secret_tool', 'big_result_tool', 'destructive_tool']),
        );
      });

      it('calls echo and add tools', async () => {
        const f = await initFixture(mode);
        fixtures.push(f);
        await handshake(f);
        const extra = f.sessionId ? { 'mcp-session-id': f.sessionId } : {};
        const echo = await readJson(
          await post(f.base, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'echo', arguments: { text: 'hi' } } }, extra),
        ) as { result: { content: Array<{ text: string }> } };
        expect(echo.result.content[0].text).toBe('hi');

        const add = await readJson(
          await post(f.base, { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'add', arguments: { a: 2, b: 3 } } }, extra),
        ) as { result: { structuredContent: { sum: number }; content: Array<{ text: string }> } };
        expect(add.result.structuredContent.sum).toBe(5);
        expect(add.result.content[0].text).toBe('5');
      });

      it('returns isError tool errors for failing_tool', async () => {
        const f = await initFixture(mode);
        fixtures.push(f);
        await handshake(f);
        const extra = f.sessionId ? { 'mcp-session-id': f.sessionId } : {};
        const res = await readJson(
          await post(f.base, { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'failing_tool', arguments: {} } }, extra),
        ) as { result: { isError: boolean; content: Array<{ text: string }> } };
        expect(res.result.isError).toBe(true);
      });

      it('returns a tool-level error result for crashing_tool', async () => {
        const f = await initFixture(mode);
        fixtures.push(f);
        await handshake(f);
        const extra = f.sessionId ? { 'mcp-session-id': f.sessionId } : {};
        const res = await readJson(
          await post(f.base, { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'crashing_tool', arguments: {} } }, extra),
        ) as { result: { isError: boolean } };
        expect(res.result.isError).toBe(true);
      });

      it('rejects requests when static token auth is required but missing', async () => {
        const f = await initFixture(mode, 'sekrit-token');
        fixtures.push(f);
        const res = await post(f.base, validInit());
        expect(res.status).toBe(401);
      });

      it('accepts requests with the correct static token', async () => {
        const f = await initFixture(mode, 'sekrit-token');
        fixtures.push(f);
        const res = await post(
          f.base,
          validInit(),
          { authorization: 'Bearer sekrit-token' },
        );
        expect(res.status).toBe(200);
      });
    });
  }
});