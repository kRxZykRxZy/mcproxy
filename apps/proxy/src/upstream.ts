import { Client, type Dispatcher } from 'undici';
import { validateUpstreamUrl, SsrfError, type PinnedTarget } from './ssrf.js';

/**
 * Streaming-aware upstream forwarding. Pinned to the SSRF-validated IP with the original
 * hostname preserved via `Host` header + TLS `servername`. Redirects (max 3) are followed
 * manually with re-validation; the FINAL response body is returned as an async iterable so the
 * proxy can stream SSE incrementally (no full buffering) and can abort on client disconnect.
 */

export interface ForwardTarget extends PinnedTarget {
  requestPath: string;
}

export interface UpstreamStream {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: AsyncIterable<Uint8Array>;
  /** abort the upstream request/body (used for client disconnect / stall) */
  destroy: () => void;
  finalUrl: string;
}

export interface ForwardOptions {
  method: 'GET' | 'POST' | 'DELETE';
  target: ForwardTarget;
  headers: Record<string, string>;
  body?: Uint8Array | null;
  maxRedirects?: number;
  signal?: AbortSignal;
}

function buildOrigin(target: ForwardTarget): string {
  return `${target.protocol}//${target.ip}:${target.port}`;
}

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'host', 'content-length', 'cookie', 'set-cookie', 'accept-encoding',
]);

export function sanitizeHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue;
    out[k] = v;
  }
  return out;
}

export class UpstreamError extends Error {
  readonly original: Error | undefined;
  constructor(message: string, original?: Error) {
    super(message);
    this.name = 'UpstreamError';
    this.original = original;
  }
}

export async function openUpstream(opts: ForwardOptions): Promise<UpstreamStream> {
  return doOpen(opts, opts.maxRedirects ?? 3);
}

async function doOpen(opts: ForwardOptions, redirectsLeft: number): Promise<UpstreamStream> {
  const { target, method, body, signal } = opts;
  const client = new Client(buildOrigin(target), {
    connect: {
      servername: target.protocol === 'https:' ? target.hostname : undefined,
      signal,
    },
    pipelining: 1,
  });

  const headers: Record<string, string | undefined> = {
    ...sanitizeHeaders(opts.headers),
    host: target.hostname + (target.port !== (target.protocol === 'https:' ? 443 : 80) ? `:${target.port}` : ''),
  };

  const destroy = () => {
    void client.close().catch(() => undefined);
  };

  try {
    const res: Dispatcher.ResponseData = await client.request({
      path: target.requestPath,
      method,
      headers: headers as Record<string, string | string[] | undefined>,
      body: body ?? undefined,
      signal,
    });

    // Redirect: re-validate SSRF, dump body, re-open.
    if (res.statusCode >= 300 && res.statusCode < 400 && redirectsLeft > 0) {
      const location = res.headers['location'];
      await res.body.dump();
      void client.close().catch(() => undefined);
      if (typeof location === 'string') {
        const next = await validateUpstreamUrl(location, {
          allowHttp: target.protocol === 'http:',
          allowLocalhost: false,
        });
        const parsed = new URL(location);
        return doOpen({ ...opts, target: { ...next, requestPath: parsed.pathname + parsed.search } }, redirectsLeft - 1);
      }
    }

    const streamBody: AsyncIterable<Uint8Array> = {
      [Symbol.asyncIterator]: () => (res.body as unknown as AsyncIterable<Uint8Array>)[Symbol.asyncIterator](),
    };

    return {
      status: res.statusCode,
      headers: res.headers,
      body: streamBody,
      destroy,
      finalUrl: target.requestPath,
    };
  } catch (err) {
    void client.close().catch(() => undefined);
    if (err instanceof SsrfError) throw err;
    const e = err as Error;
    throw new UpstreamError(`upstream connection failed: ${e.message}`, e);
  }
}

/** Convenience: buffer an UpstreamStream body (bounded) into a Buffer. */
export async function bufferStream(stream: UpstreamStream, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream.body) {
    total += chunk.length;
    if (total > maxBytes) {
      stream.destroy();
      throw new UpstreamError('upstream response exceeds size cap');
    }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}