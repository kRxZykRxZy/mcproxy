import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { buildMcProxyError, MCProxyErrorCode, MCProxyHttpStatus } from '@mcproxy/shared';
import type { ProxyConfig } from './env.js';
import { validateUpstreamUrl, SsrfError } from './ssrf.js';
import { forwardToUpstream, UpstreamError, type ForwardTarget } from './upstream.js';

/** Extract the MCProxy API key from query/apiKey, Authorization Bearer, or X-Api-Key. */
export function extractApiKey(req: IncomingMessage, url: URL): string | null {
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

/**
 * Phase 1 key auth: explicit dev gate. Real key verification against the DB arrives in Phase 2/3
 * (salted-hash lookup). When requireKeyAuth is on but no allowed keys are configured, we refuse —
 * this proxy never acts as an unauthenticated public open relay.
 */
export function authenticateKey(config: ProxyConfig, key: string | null): boolean {
  if (!config.requireKeyAuth) return key !== null && key.length > 0;
  if (config.allowedKeys.length === 0) return false; // auth backend not configured -> deny all
  return key !== null && config.allowedKeys.includes(key);
}

function json(res: ServerResponse, status: number, body: unknown) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(payload),
    'x-content-type-options': 'nosniff',
  });
  res.end(payload);
}

async function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    total += (chunk as Buffer).length;
    if (total > maxBytes) {
      throw new BodyTooLargeError();
    }
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

class BodyTooLargeError extends Error {}

function forwardedHeaders(req: IncomingMessage): Record<string, string> {
  // forward only safe, transport-relevant headers; strip hop-by-hop + cookies + internal
  const drop = new Set([
    'host', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'cookie',
    'content-length', 'content-md5', 'expect', 'x-forwarded-for', 'x-forwarded-proto',
  ]);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const lk = k.toLowerCase();
    if (drop.has(lk)) continue;
    if (typeof v === 'string') out[lk] = v;
    else if (Array.isArray(v)) out[lk] = v.join(', ');
  }
  return out;
}

async function handleMcp(
  req: IncomingMessage,
  res: ServerResponse,
  config: ProxyConfig,
  url: URL,
): Promise<void> {
  const upstreamUrl = url.searchParams.get('url');
  if (!upstreamUrl) {
    json(res, MCProxyHttpStatus.badRequest, buildMcProxyError(MCProxyErrorCode.malformedRequest, 'Missing ?url= upstream parameter', 'url'));
    return;
  }

  const key = extractApiKey(req, url);
  if (!authenticateKey(config, key)) {
    const e = buildMcProxyError(MCProxyErrorCode.badApiKey, 'Invalid or missing API key.', null);
    json(res, MCProxyHttpStatus.badKey, e);
    return;
  }

  // SSRF guard — mandatory before any user-supplied URL is fetched.
  let target: ForwardTarget;
  try {
    const pinned = await validateUpstreamUrl(upstreamUrl, {
      allowHttp: config.allowHttpUpstreams,
      allowLocalhost: config.allowLocalhostUpstreams,
    });
    let u: URL;
    try {
      u = new URL(upstreamUrl);
    } catch {
      json(res, MCProxyHttpStatus.badRequest, buildMcProxyError(MCProxyErrorCode.malformedRequest, 'Invalid upstream URL', null));
      return;
    }
    target = { ...pinned, requestPath: u.pathname + u.search };
  } catch (err) {
    if (err instanceof SsrfError) {
      const e = buildMcProxyError(MCProxyErrorCode.ssrfBlocked, err.reason, null);
      json(res, MCProxyHttpStatus.blocked, e);
      return;
    }
    json(res, MCProxyHttpStatus.badRequest, buildMcProxyError(MCProxyErrorCode.malformedRequest, 'Invalid upstream URL', null));
    return;
  }

  // Read request body (POST JSON-RPC) with size cap.
  let body: Buffer | null = null;
  if (req.method === 'POST') {
    try {
      body = await readBody(req, config.maxBodyBytes);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        const e = buildMcProxyError(MCProxyErrorCode.oversizeBody, undefined, null);
        json(res, MCProxyHttpStatus.oversize, e);
        return;
      }
      throw err;
    }
  }

  // Forward to upstream (transparent; streaming passthrough lands in Phase 3 proxy core).
  try {
    const requestId = randomUUID();
    const fwd = await forwardToUpstream({
      method: (req.method as 'GET' | 'POST' | 'DELETE') ?? 'GET',
      target,
      headers: forwardedHeaders(req),
      body: body ?? undefined,
      maxRedirects: config.ssrfMaxRedirects,
    });
    // copy status + selected response headers
    const respHeaders: Record<string, string | string[] | undefined> = {
      'content-type': pickHeader(fwd.headers, 'content-type') ?? 'application/json',
      'x-mcproxy-request-id': requestId,
    };
    const session = pickHeader(fwd.headers, 'mcp-session-id');
    if (session) respHeaders['mcp-session-id'] = session;
    const proto = pickHeader(fwd.headers, 'mcp-protocol-version');
    if (proto) respHeaders['mcp-protocol-version'] = proto;
    if (!res.headersSent) {
      res.writeHead(fwd.status, respHeaders);
    }
    res.end(fwd.body);
  } catch (err) {
    const status = err instanceof UpstreamError ? MCProxyHttpStatus.upstreamUnreachable : MCProxyHttpStatus.badRequest;
    const code = err instanceof UpstreamError ? MCProxyErrorCode.upstreamUnreachable : MCProxyErrorCode.malformedRequest;
    if (!res.headersSent) {
      json(res, status, buildMcProxyError(code, err instanceof Error ? err.message : 'forward failed', null));
    } else {
      res.end();
    }
  }
}

function pickHeader(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

export function createProxyServer(config: ProxyConfig) {
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', config.publicProxyBaseUrl || 'http://localhost');
    try {
      if (url.pathname === '/healthz') {
        json(res, 200, { status: 'ok', service: 'mcproxy-proxy', uptime: process.uptime() });
        return;
      }
      if (url.pathname === '/readyz') {
        // Phase 1: no DB/Redis wired yet. Reports ok; Phase 3 adds dependency probes.
        json(res, 200, { status: 'ready', dependencies: { database: 'not_wired_phase1', redis: 'not_wired_phase1' } });
        return;
      }
      if (url.pathname === '/mcp') {
        await handleMcp(req, res, config, url);
        return;
      }
      json(res, 404, { error: 'not_found' });
    } catch (err) {
      if (!res.headersSent) {
        json(res, 500, { error: 'internal_error', detail: err instanceof Error ? err.message : String(err) });
      } else {
        res.end();
      }
    }
  });

  return {
    server,
    listen: () =>
      new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(config.proxyPort, () => resolve());
      }),
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}