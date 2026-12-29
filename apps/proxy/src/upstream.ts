import { Client, type Dispatcher } from 'undici';
import { validateUpstreamUrl, SsrfError, type PinnedTarget } from './ssrf.js';

/**
 * Forward a request to an upstream MCP server. The connection is pinned to the SSRF-validated
 * IP (no further DNS), with the original hostname preserved via `Host` header (HTTP) and
 * `servername` (TLS SNI) so virtual hosting / cert name checks still apply.
 *
 * Redirects (max 3) are followed manually, each target re-validated through the SSRF guard.
 */

export interface ForwardResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
  finalUrl: string;
}

export interface ForwardTarget extends PinnedTarget {
  /** original request path + query (e.g. /mcp?x=1) */
  requestPath: string;
}

function buildOrigin(target: ForwardTarget): string {
  return `${target.protocol}//${target.ip}:${target.port}`;
}

function sanitizeHeaders(headers: Record<string, string>): Record<string, string> {
  // Never forward hop-by-hop, cookies, or our internal headers.
  const hopByHop = new Set([
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer',
    'transfer-encoding', 'upgrade', 'host', 'content-length', 'cookie', 'set-cookie',
  ]);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (hopByHop.has(k.toLowerCase())) continue;
    out[k] = v;
  }
  return out;
}

export interface ForwardOptions {
  method: 'GET' | 'POST' | 'DELETE';
  target: ForwardTarget;
  headers: Record<string, string>;
  body?: Uint8Array | null;
  maxRedirects?: number;
}

export async function forwardToUpstream(opts: ForwardOptions): Promise<ForwardResult> {
  return doForward(opts, opts.maxRedirects ?? 3);
}

async function doForward(opts: ForwardOptions, redirectsLeft: number): Promise<ForwardResult> {
  const { target, method, body } = opts;
  const client = new Client(buildOrigin(target), {
    connect: {
      // SNI = original hostname for TLS name checks; connection IP is already pinned (no DNS).
      servername: target.protocol === 'https:' ? target.hostname : undefined,
    },
    pipelining: 1,
  });

  const headers = sanitizeHeaders({
    ...opts.headers,
    host:
      target.hostname +
      (target.port !== (target.protocol === 'https:' ? 443 : 80) ? `:${target.port}` : ''),
  });

  try {
    const res: Dispatcher.ResponseData = await client.request({
      path: target.requestPath,
      method,
      headers: headers as Record<string, string | string[] | undefined>,
      body: body ?? undefined,
    });

    // 3xx manual redirect: re-validate SSRF and retry against the new location.
    if (res.statusCode >= 300 && res.statusCode < 400 && redirectsLeft > 0) {
      await res.body.dump();
      const location = res.headers['location'];
      if (typeof location === 'string') {
        const next = await validateUpstreamUrl(location, {
          allowHttp: target.protocol === 'http:',
          allowLocalhost: false,
        });
        const parsed = new URL(location);
        return doForward({ ...opts, target: { ...next, requestPath: parsed.pathname + parsed.search } }, redirectsLeft - 1);
      }
    }

    return {
      status: res.statusCode,
      headers: res.headers,
      body: await asBuffer(res.body),
      finalUrl: target.requestPath,
    };
  } catch (err) {
    if (err instanceof SsrfError) throw err;
    const e = err as Error;
    throw new UpstreamError(`upstream connection failed: ${e.message}`, e);
  } finally {
    await client.close().catch(() => undefined);
  }
}

async function asBuffer(body: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of body) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

/** Upstream transport/connection failure — maps to 502/504 §5.3. */
export class UpstreamError extends Error {
  readonly original: Error | undefined;
  constructor(message: string, original?: Error) {
    super(message);
    this.name = 'UpstreamError';
    this.original = original;
  }
}