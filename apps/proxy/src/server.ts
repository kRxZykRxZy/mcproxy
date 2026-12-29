import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import {
  buildMcProxyError,
  MCProxyErrorCode,
  MCProxyHttpStatus,
  evaluateToolCallPolicy,
  JsonRpcRequest,
  type Policy,
} from '@mcproxy/shared';
import type { ProxyConfig } from './env.js';
import type { KeyAuthenticator } from './auth.js';
import type { LogBuffer } from './logger.js';
import { validateUpstreamUrl, SsrfError } from './ssrf.js';
import { openUpstream, UpstreamError, type ForwardTarget } from './upstream.js';

export interface ProxyDeps {
  authenticateKey: KeyAuthenticator['authenticate'];
  log: LogBuffer;
  getUserPolicy: (userId: string) => Promise<Policy>;
  dbProbe: () => Promise<boolean>;
}

export interface ProxyContext {
  config: ProxyConfig;
  deps: ProxyDeps;
}

type AnyRecord = Record<string, string | undefined>;

function isSse(ct: string | string[] | undefined): boolean {
  const v = Array.isArray(ct) ? ct[0] : ct;
  return typeof v === 'string' && v.includes('text/event-stream');
}

function pick(h: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const v = h[name] ?? h[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

function json(res: ServerResponse, status: number, body: unknown) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload), 'x-content-type-options': 'nosniff' });
  res.end(payload);
}

class BodyTooLargeError extends Error {}

async function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    total += (chunk as Buffer).length;
    if (total > maxBytes) throw new BodyTooLargeError();
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

function forwardedHeaders(req: IncomingMessage): Record<string, string> {
  const drop = new Set([
    'host', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'cookie',
    'content-length', 'content-md5', 'expect', 'x-forwarded-for', 'x-forwarded-proto', 'accept-encoding',
  ]);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (drop.has(k.toLowerCase())) continue;
    if (typeof v === 'string') out[k] = v;
    else if (Array.isArray(v)) out[k] = v.join(', ');
  }
  return out;
}

function extractApiKey(req: IncomingMessage, url: URL): string | null {
  const q = url.searchParams.get('apiKey');
  if (q) return q;
  const auth = req.headers['authorization'];
  if (typeof auth === 'string') {
    const m = /^Bearer\s+(.+)$/i.exec(auth);
    if (m) return m[1]!.trim();
  }
  const xKey = req.headers['x-api-key'];
  if (typeof xKey === 'string') return xKey.trim();
  return null;
}

interface Envelope {
  id: string | number | null | undefined;
  method: string;
  toolName?: string;
  arguments?: Record<string, unknown>;
  version?: string;
}

function parseEnvelope(body: Buffer | null): Envelope | null {
  if (!body || body.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString('utf8'));
  } catch {
    return null;
  }
  // tolerate a batch (forwarded raw); pick the first request for policy/metadata
  const msg = Array.isArray(parsed) ? (parsed[0] as unknown) : parsed;
  if (!msg || typeof msg !== 'object') return null;
  const obj = msg as Record<string, unknown>;
  if (obj.jsonrpc !== '2.0' || typeof obj.method !== 'string') return null;
  const r = JsonRpcRequest.safeParse(obj);
  const id = r.success ? (r.data.id ?? undefined) : (obj.id as string | number | null | undefined);
  const method = obj.method;
  const params = (obj.params ?? {}) as Record<string, unknown>;
  const toolName = method === 'tools/call' ? (params.name as string | undefined) : undefined;
  const args = method === 'tools/call' ? ((params.arguments ?? {}) as Record<string, unknown>) : undefined;
  const _meta = (obj._meta ?? {}) as Record<string, unknown>;
  const version = typeof _meta['io.modelcontextprotocol/protocolVersion'] === 'string' ? (_meta['io.modelcontextprotocol/protocolVersion'] as string) : undefined;
  return { id, method, toolName, arguments: args, version };
}

export function createProxyServer(config: ProxyConfig, deps: ProxyDeps) {
  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', config.publicProxyBaseUrl || 'http://localhost');
    const requestId = randomUUID();
    try {
      switch (url.pathname) {
        case '/healthz':
          return json(res, 200, { status: 'ok', service: 'mcproxy-proxy', uptime: process.uptime() });
        case '/readyz': {
          // real per-endpoint probe against the DB: can we issue a trivial query?
          const dbOk = await deps.dbProbe().catch(() => false);
          return json(res, dbOk ? 200 : 503, { status: dbOk ? 'ready' : 'not_ready', dependencies: { database: dbOk ? 'ok' : 'down', redis: 'not_wired_phase4' } });
        }
        case '/mcp':
          return await handleMcp(req, res, { config, deps }, url, requestId);
        default:
          return json(res, 404, { error: 'not_found' });
      }
    } catch (err) {
      if (!res.headersSent) json(res, 500, { error: 'internal_error', detail: err instanceof Error ? err.message : String(err) });
      else res.end();
    }
  };
  const server = createServer(handler);
  return {
    server,
    listen: () => new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(config.proxyPort, () => resolve()); }),
    close: () => new Promise<void>((resolve) => { server.closeAllConnections?.(); server.close(() => resolve()); }),
  };
}

async function handleMcp(req: IncomingMessage, res: ServerResponse, ctx: ProxyContext, url: URL, requestId: string): Promise<void> {
  const { config, deps } = ctx;
  const tStart = Date.now();

  const upstreamParam = url.searchParams.get('url');
  if (!upstreamParam) {
    return json(res, MCProxyHttpStatus.badRequest, buildMcProxyError(MCProxyErrorCode.malformedRequest, 'Missing ?url= upstream parameter', null));
  }

  const key = extractApiKey(req, url);
  const keyRow = key ? await deps.authenticateKey(key) : null;
  if (!key) {
    const e = buildMcProxyError(MCProxyErrorCode.badApiKey, 'Invalid or missing API key.', readId(req));
    return json(res, MCProxyHttpStatus.badKey, e);
  }
  if (!keyRow) {
    const e = buildMcProxyError(MCProxyErrorCode.badApiKey, 'Invalid API key.', readId(req));
    return json(res, MCProxyHttpStatus.badKey, e);
  }

  // Read body (POST/GET/DELETE)
  let body: Buffer | null = null;
  if (req.method === 'POST' || req.method === 'PUT') {
    try {
      body = await readBody(req, config.maxBodyBytes);
    } catch {
      const e = buildMcProxyError(MCProxyErrorCode.oversizeBody, undefined, readId(req));
      return json(res, MCProxyHttpStatus.oversize, e);
    }
  }

  const env = parseEnvelope(body);
  const method = env?.method ?? 'unknown';
  const toolName = env?.toolName;
  const requestIdForLogs = env?.id !== undefined ? `${env.id}` : requestId;

  // Policy (blocklist/allowlist) — evaluated BEFORE any upstream fetch.
  if (method === 'tools/call' && toolName) {
    const policy = await deps.getUserPolicy(keyRow.userId);
    const decision = evaluateToolCallPolicy(policy, toolName, env!.arguments ?? {});
    if (decision.action !== 'allow') {
      const blocked = decision.action === 'block';
      deps.log.log({
        userId: keyRow.userId, apiKeyId: keyRow.id, upstreamHost: hostOnly(upstreamParam), method,
        toolName, status: blocked ? 'blocked' : 'blocked', arguments: env!.arguments, redacted: false,
        requestBytes: body?.length ?? 0, error: { code: MCProxyErrorCode.blockedByPolicy, ruleId: decision.ruleId, reason: decision.reason },
        requestId: requestIdForLogs, overheadMs: Date.now() - tStart, upstreamMs: 0, totalMs: Date.now() - tStart,
      });
      const e = buildMcProxyError(MCProxyErrorCode.blockedByPolicy,
        `Tool "${toolName}" is blocked by your MCProxy policy (rule: ${decision.ruleId} — ${decision.reason}). This is a policy decision, not a transient failure.`,
        env?.id);
      return json(res, MCProxyHttpStatus.blocked, e);
    }
  }

  // SSRF guard — mandatory before any upstream fetch.
  let target: ForwardTarget;
  try {
    const pinned = await validateUpstreamUrl(upstreamParam, { allowHttp: config.allowHttpUpstreams, allowLocalhost: config.allowLocalhostUpstreams });
    const u = new URL(upstreamParam);
    target = { ...pinned, requestPath: u.pathname + u.search };
  } catch (err) {
    if (err instanceof SsrfError) {
      const e = buildMcProxyError(MCProxyErrorCode.ssrfBlocked, err.reason, env?.id);
      return json(res, MCProxyHttpStatus.blocked, e);
    }
    return json(res, MCProxyHttpStatus.badRequest, buildMcProxyError(MCProxyErrorCode.malformedRequest, 'Invalid upstream URL', env?.id));
  }

  const tUpstream = Date.now();
  let stream;
  try {
    stream = await openUpstream({
      method: (req.method as 'GET' | 'POST' | 'DELETE') ?? 'GET',
      target,
      headers: forwardedHeaders(req),
      body: body ?? undefined,
      maxRedirects: config.ssrfMaxRedirects,
    });
  } catch (err) {
    const status = err instanceof UpstreamError ? MCProxyHttpStatus.upstreamUnreachable : MCProxyHttpStatus.badRequest;
    const code = err instanceof UpstreamError ? MCProxyErrorCode.upstreamUnreachable : MCProxyErrorCode.malformedRequest;
    deps.log.log(logRow(keyRow, method, toolName, upstreamParam, env, body, 'upstream_error', undefined, { code, message: err instanceof Error ? err.message : 'upstream failed' }, requestIdForLogs, tStart, 0));
    if (!res.headersSent) json(res, status, buildMcProxyError(code, err instanceof Error ? err.message : 'forward failed', env?.id));
    else res.end();
    return;
  }

  const ct = pick(stream.headers, 'content-type') ?? 'application/json';
  const sse = isSse(ct);
  const total = stream.status;

  // Response headers
  const respHeaders: AnyRecord = {
    'content-type': ct,
    'x-mcproxy-request-id': requestId,
    'server-timing': `overhead;dur=${Date.now() - tStart}, upstream;dur=0;desc=running`,
  };
  const sid = pick(stream.headers, 'mcp-session-id');
  if (sid) respHeaders['mcp-session-id'] = sid;
  const proto = pick(stream.headers, 'mcp-protocol-version');
  if (proto) respHeaders['mcp-protocol-version'] = proto;

  if (!res.headersSent) res.writeHead(total, respHeaders);

  if (!sse) {
    // buffered path (JSON)
    let out: Buffer;
    try {
      out = await bufferUpstream(stream, config.maxResponseBytes);
    } catch (err) {
      const e = buildMcProxyError(MCProxyErrorCode.upstreamProtocolError, err instanceof Error ? err.message : 'upstream error', env?.id);
      if (!res.headersSent) json(res, MCProxyHttpStatus.badRequest, e);
      else res.end();
      deps.log.log(logRow(keyRow, method, toolName, upstreamParam, env, body, 'upstream_error', undefined, { code: MCProxyErrorCode.upstreamProtocolError, message: (err as Error).message }, requestIdForLogs, tStart, Date.now() - tUpstream));
      return;
    }
    const tEnd = Date.now();
    const result = parseJsonResult(out);
    deps.log.log(logRow(keyRow, method, toolName, upstreamParam, env, body, 'ok', result, undefined, requestIdForLogs, tStart, tEnd - tUpstream, out.length));
    updateServerTiming(res, tStart, tUpstream, tEnd);
    if (!res.headersSent) res.writeHead(total, respHeaders);
    res.end(out);
    return;
  }

  // Streaming SSE path: emit incrementally, tee events for logging, honor client abort + idle stall.
  let finished = false;
  let clientGone = false;
  let sseLog: unknown;
  const onClientClose = () => {
    clientGone = true;
    if (!finished) stream.destroy();
  };
  res.on('close', onClientClose);

  let idleTimer: NodeJS.Timeout | undefined;
  const armIdle = () => {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      if (!finished) {
        stream.destroy();
        if (!res.writableEnded) res.end();
      }
    }, config.idleStreamTimeoutMs);
    idleTimer.unref?.();
  };

  try {
    armIdle();
    let first = true;
    for await (const chunk of stream.body) {
      if (idleTimer) { clearTimeout(idleTimer); idleTimer = undefined; }
      sseLog = sseLog ?? teeSse(chunk);
      res.write(Buffer.from(chunk));
      if (first) { first = false; }
      armIdle();
    }
    finished = true;
    if (idleTimer) clearTimeout(idleTimer);
    const tEnd = Date.now();
    const status = clientGone ? 'client_aborted' : 'ok';
    deps.log.log(logRow(keyRow, method, toolName, upstreamParam, env, body, status, clientGone ? undefined : sseResult(sseLog), undefined, requestIdForLogs, tStart, tEnd - tUpstream));
    if (!clientGone && !res.writableEnded) {
      updateServerTiming(res, tStart, tUpstream, tEnd);
      res.end();
    }
  } catch (err) {
    finished = true;
    stream.destroy();
    deps.log.log(logRow(keyRow, method, toolName, upstreamParam, env, body, 'client_aborted', undefined, { code: 'stream_error', message: (err as Error).message }, requestIdForLogs, tStart, Date.now() - tUpstream));
    if (!res.writableEnded) res.end();
  }
}

// --- helpers ---

function updateServerTiming(res: ServerResponse, tStart: number, tUpstream: number, tEnd: number) {
  const overhead = Math.max(0, tUpstream - tStart);
  const upstream = Math.max(0, tEnd - tUpstream);
  if (!res.headersSent) {
    res.setHeader('server-timing', `overhead;dur=${overhead}, upstream;dur=${upstream}`);
  } else {
    // already streaming headers; set-only if still possible
    try { res.setHeader('server-timing', `overhead;dur=${overhead}, upstream;dur=${upstream}`); } catch { /* ignore */ }
  }
}

function readId(_req: IncomingMessage): string | number | null | undefined {
  return undefined; // 401 paths are pre-body; no id available
}

async function bufferUpstream(stream: Awaited<ReturnType<typeof openUpstream>>, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream.body) {
    total += chunk.length;
    if (total > maxBytes) { stream.destroy(); throw new Error('upstream response exceeds size cap'); }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

function hostOnly(u: string): string | null { try { return new URL(u).host; } catch { return null; } }

function parseJsonResult(buf: Buffer): unknown {
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    if (parsed && typeof parsed === 'object' && 'result' in parsed) return (parsed as { result: unknown }).result;
    return parsed;
  } catch { return undefined; }
}

/** Best-effort SSE tee: capture the last data line containing a result for the log. */
function teeSse(chunk: Uint8Array): unknown {
  const text = Buffer.from(chunk).toString('utf8');
  const data = text.match(/^data:(.*)$/m)?.[1];
  if (!data) return undefined;
  try { return JSON.parse(data.trim()); } catch { return undefined; }
}

function sseResult(last: unknown): unknown {
  if (last && typeof last === 'object' && 'result' in last) return (last as { result: unknown }).result;
  return last;
}

function logRow(
  keyRow: { id: string; userId: string }, method: string, toolName: string | undefined, upstreamParam: string,
  env: Envelope | null, body: Buffer | null, status: string, result: unknown, error: unknown,
  requestId: string, tStart: number, upstreamMs: number, responseBytes = 0,
): Parameters<LogBuffer['log']>[0] {
  return {
    userId: keyRow.userId, apiKeyId: keyRow.id, upstreamHost: hostOnly(upstreamParam), method,
    toolName, status, arguments: method === 'tools/call' ? env?.arguments : undefined,
    result, error, redacted: false, truncated: false,
    requestBytes: body?.length ?? 0, responseBytes,
    overheadMs: Date.now() - tStart - upstreamMs, upstreamMs, totalMs: Date.now() - tStart,
    clientName: undefined, clientVersion: undefined, protocolVersion: env?.version,
    requestId,
  };
}