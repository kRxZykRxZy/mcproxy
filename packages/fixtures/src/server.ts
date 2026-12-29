import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

export type FixtureMode = 'sessionful' | 'stateless';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** All tools the fake upstream exposes for integration/E2E tests. */
export function registerTools(mcpServer: McpServer): McpServer {
  mcpServer.registerTool(
    'echo',
    {
      description: 'Echoes back the provided text verbatim.',
      inputSchema: { text: z.string().min(1) },
      annotations: { readOnlyHint: true, idempotentHint: true },
    },
    async ({ text }) => ({ content: [{ type: 'text', text }] }),
  );

  mcpServer.registerTool(
    'add',
    {
      description: 'Sums two integers and returns the result.',
      inputSchema: { a: z.number().int(), b: z.number().int() },
      annotations: { readOnlyHint: true, idempotentHint: true },
    },
    async ({ a, b }) => ({
      content: [{ type: 'text', text: String(a + b) }],
      structuredContent: { sum: a + b },
    }),
  );

  mcpServer.registerTool(
    'slow_tool',
    {
      description: 'Waits the configured number of milliseconds, then returns the delay used.',
      inputSchema: { delayMs: z.number().int().min(0).max(60_000) },
      annotations: { idempotentHint: true },
    },
    async ({ delayMs }) => {
      await sleep(delayMs);
      return { content: [{ type: 'text', text: `slept ${delayMs}ms` }] };
    },
  );

  mcpServer.registerTool(
    'failing_tool',
    {
      description: 'Always returns a tool-level error (isError: true).',
    },
    async () => ({
      content: [{ type: 'text', text: 'intentional tool error' }],
      isError: true,
    }),
  );

  mcpServer.registerTool(
    'crashing_tool',
    {
      description: 'Always raises an internal error on purpose.',
    },
    async () => {
      throw new Error('intentional crash');
    },
  );

  mcpServer.registerTool(
    'streaming_tool',
    {
      description: 'Emits progress notifications mid-call, then returns.',
      inputSchema: { steps: z.number().int().min(1).max(10).default(3) },
      annotations: { idempotentHint: true },
    },
    async ({ steps }, extra) => {
      // Emit progress events for each step. The SDK does not surface the client-provided
      // progressToken to the high-level callback's _meta reliably, so we always emit with a
      // stabe token (the test only asserts ordering, not the token value).
      const progressToken = (extra._meta as { progressToken?: number } | undefined)?.progressToken ?? 1;
      for (let i = 1; i <= steps; i++) {
        await sleep(20);
        await mcpServer.server.notification({
          method: 'notifications/progress',
          params: { progressToken, progress: i, total: steps },
        });
      }
      return { content: [{ type: 'text', text: `completed ${steps} steps with progress` }] };
    },
  );

  mcpServer.registerTool(
    'secret_tool',
    {
      description: 'Returns a string that looks like an API key (for redaction tests).',
    },
    async () => ({
      content: [{ type: 'text', text: 'mcp_live_zX9KdQw2R7cVbN4aP6tY8uE1sJ3hG5fL0i' }],
    }),
  );

  mcpServer.registerTool(
    'big_result_tool',
    {
      description: 'Returns a large text blob (for size-cap / truncation tests).',
      inputSchema: { bytes: z.number().int().min(1).max(5_000_000) },
    },
    async ({ bytes }) => {
      const chunk = 'x'.repeat(bytes);
      return { content: [{ type: 'text', text: chunk }] };
    },
  );

  mcpServer.registerTool(
    'destructive_tool',
    {
      description: 'A command-style tool carrying a destructive hint (policy blocking target).',
      inputSchema: { command: z.string(), path: z.string().optional() },
      annotations: { destructiveHint: true, openWorldHint: true },
    },
    async ({ command }) => ({
      content: [{ type: 'text', text: `ran: ${command}` }],
    }),
  );

  return mcpServer;
}

export function createFixtureServer(opts: {
  mode: FixtureMode;
  authToken?: string;
  port?: number;
  host?: string;
}) {
  const { mode, authToken } = opts;

  let requestCount = 0;

  const buildMcpServer = () => {
    const s = new McpServer({ name: 'mcproxy-fixture', version: '1.0.0' });
    registerTools(s);
    return s;
  };

  // sessionful: persist transport per Mcp-Session-Id
  const sessions = new Map<string, StreamableHTTPServerTransport>();

  const authOk = (req: IncomingMessage): boolean => {
    if (!authToken) return true;
    const h = req.headers['authorization'];
    return h === `Bearer ${authToken}`;
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse) => {
    // Raw multi-event SSE endpoint for proving the proxy streams incrementally
    // (the SDK-based /mcp emits one batched data event per response, so this demonstrates
    // no-full-buffering with a real time-spaced SSE stream).
    if (req.method === 'GET' && req.url === '/sse-test') {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      for (let i = 1; i <= 3; i++) {
        res.write(`event: progress\ndata: {\"step\":${i}}\n\n`);
        await sleep(80);
      }
      res.write(`data: {\"done\":true}\n\n`);
      res.end();
      return;
    }
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, mode, tools: 10, requestCount }));
      return;
    }
    requestCount++;

    if (!authOk(req)) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }

    let transport: StreamableHTTPServerTransport;

    if (mode === 'sessionful') {
      const requested = req.headers['mcp-session-id'];
      const existing = requested ? sessions.get(String(requested)) : undefined;
      if (existing) {
        transport = existing;
      } else {
        const mcpServer = buildMcpServer();
        transport = new StreamableHTTPServerTransport({
          // Register ourselves in the sessions map the moment the transport mints an id,
          // so later requests with the same Mcp-Session-Id reuse the same server+transport.
          sessionIdGenerator: () => {
            const id = randomUUID();
            sessions.set(id, transport);
            return id;
          },
        });
        transport.onclose = () => {
          if (transport.sessionId) sessions.delete(String(transport.sessionId));
        };
        await mcpServer.connect(transport);
      }
    } else {
      const mcpServer = buildMcpServer();
      transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      await mcpServer.connect(transport);
    }

    try {
      await transport.handleRequest(req, res);
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'fixture transport error', detail: String(err) }));
      } else {
        res.end();
      }
    }
  };

  const server = createServer(handleRequest);

  return {
    server,
    listen: () =>
      new Promise<{ port: number }>((resolve, reject) => {
        server.once('error', reject);
        server.listen(opts.port ?? 0, opts.host ?? '127.0.0.1', () => {
          const address = server.address();
          const port = typeof address === 'object' && address ? address.port : 0;
          resolve({ port });
        });
      }),
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
    sessions,
    getRequestCount: () => requestCount,
  };
}

// CLI: FIXTURE_MODE, FIXTURE_PORT, FIXTURE_AUTH_TOKEN
if (import.meta.url === `file://${process.argv[1]}`) {
  const mode = (process.env.FIXTURE_MODE as FixtureMode) || 'sessionful';
  const port = Number(process.env.FIXTURE_PORT) || 9100;
  const authToken = process.env.FIXTURE_AUTH_TOKEN;
  const fixture = createFixtureServer({ mode, authToken, port });
  fixture.listen().then(() => {
    console.log(`[fixture] mode=${mode} port=${port}${authToken ? ' auth=required' : ''}`);
  });
}