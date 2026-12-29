import { openUpstream, bufferStream, UpstreamError, type ForwardTarget } from './upstream.js';
import { validateUpstreamUrl, SsrfError } from './ssrf.js';
import { decryptSecret, buildMcProxyError, MCProxyErrorCode } from '@mcproxy/shared';

/**
 * §4.3 endpoint "test connection": performs a real initialize + tools/list against an upstream
 * (through the SAME SSRF guard as proxying) and reports tool count, protocol, latency and auth
 * status. Used by the dashboard "Test connection" button and during endpoint verification.
 */

export interface ProbeAuth {
  type: 'none' | 'bearer';
  /** plaintext token for bearer (already decrypted by caller); never persisted here */
  token?: string;
}

export interface ProbeOptions {
  url: string;
  auth?: ProbeAuth;
  allowHttp?: boolean;
  allowLocalhost?: boolean;
  encryptionKey?: string;
}

interface RpcMsg {
  result?: unknown;
  error?: { code?: number; message: string };
}

export interface ProbeResult {
  ok: boolean;
  status: number;
  protocolVersion?: string;
  serverInfo?: { name?: string; version?: string };
  toolCount?: number;
  tools?: string[];
  latencyMs?: number;
  authStatus: 'none' | 'bearer' | 'error';
  error?: { code?: number; message: string };
}

async function post(target: ForwardTarget, headers: Record<string, string>, body: unknown): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; bodyText: string }> {
  const stream = await openUpstream({
    method: 'POST',
    target,
    headers,
    body: Buffer.from(JSON.stringify(body)),
    maxRedirects: 3,
  });
  const data = await bufferStream(stream, 4 * 1024 * 1024);
  return { status: stream.status, headers: stream.headers, bodyText: data.toString('utf8') };
}

function parseSingleJson(text: string): unknown {
  // SSE ("data: {...}") or plain JSON
  const line = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.startsWith('data:'));
  if (line) return JSON.parse(line.slice(5));
  return JSON.parse(text);
}

export async function probeEndpoint(opts: ProbeOptions): Promise<ProbeResult> {
  const t0 = Date.now();
  let target: ForwardTarget;
  try {
    const pinned = await validateUpstreamUrl(opts.url, { allowHttp: opts.allowHttp, allowLocalhost: opts.allowLocalhost });
    const u = new URL(opts.url);
    target = { ...pinned, requestPath: u.pathname + u.search };
  } catch (err) {
    const reason = err instanceof SsrfError ? err.reason : 'invalid URL';
    return { ok: false, status: 0, authStatus: opts.auth?.type === 'bearer' ? 'bearer' : 'none', error: { code: MCProxyErrorCode.ssrfBlocked, message: reason }, latencyMs: Date.now() - t0 };
  }

  const baseHeaders: Record<string, string> = {
    accept: 'application/json, text/event-stream',
    'content-type': 'application/json',
  };
  if (opts.auth?.type === 'bearer' && opts.auth.token) baseHeaders.authorization = `Bearer ${opts.auth.token}`;

  try {
    const init = await post(target, baseHeaders, {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'mcproxy-probe', version: '1.0.0' } },
    });
    if (init.status >= 400) {
      return { ok: false, status: init.status, authStatus: init.status === 401 ? 'error' : 'none', error: { message: `initialize failed with HTTP ${init.status}` }, latencyMs: Date.now() - t0 };
    }
    let parsed: RpcMsg;
    try {
      parsed = parseSingleJson(init.bodyText) as RpcMsg;
    } catch {
      return { ok: false, status: init.status, authStatus: 'error', error: { code: MCProxyErrorCode.upstreamProtocolError, message: 'unparseable initialize response' }, latencyMs: Date.now() - t0 };
    }
    const perr = 'error' in parsed ? parsed.error : undefined;
    if (perr) {
      return { ok: false, status: init.status, authStatus: perr.code === -32001 ? 'error' : 'none', error: { code: perr.code, message: perr.message }, latencyMs: Date.now() - t0 };
    }
    const initResult = parsed.result as { protocolVersion?: string; serverInfo?: { name?: string; version?: string } };
    const sidHeader = init.headers['mcp-session-id'] ?? init.headers['mcp-session-id'];
    const sid = Array.isArray(sidHeader) ? sidHeader[0] : sidHeader;

    const h = { ...baseHeaders, ...(sid ? { 'mcp-session-id': sid } : {}) };
    await post(target, h, { jsonrpc: '2.0', method: 'notifications/initialized' });

    const list = await post(target, h, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
    let tools: string[] = [];
    try {
      const l = parseSingleJson(list.bodyText) as RpcMsg;
      if (!('error' in l)) tools = ((l.result as { tools?: { name?: string }[] }).tools ?? []).map((t) => t.name ?? '');
    } catch { /* tools list unparseable; report 0 */ }

    return {
      ok: true,
      status: init.status,
      protocolVersion: initResult.protocolVersion,
      serverInfo: initResult.serverInfo,
      toolCount: tools.length,
      tools,
      authStatus: opts.auth?.type === 'bearer' ? 'bearer' : 'none',
      latencyMs: Date.now() - t0,
    };
  } catch (err) {
    if (err instanceof UpstreamError) {
      return { ok: false, status: 0, authStatus: 'none', error: { code: MCProxyErrorCode.upstreamUnreachable, message: err.message }, latencyMs: Date.now() - t0 };
    }
    return { ok: false, status: 0, authStatus: 'none', error: { message: err instanceof Error ? err.message : String(err) }, latencyMs: Date.now() - t0 };
  }
}

/** Convenience for the dashboard: decrypt stored endpoint credential then probe. */
export async function probeSavedEndpoint(
  encryptionKey: string,
  ep: { upstreamUrl: string; upstreamAuthType: string; upstreamAuthEncrypted: string | null },
  allowHttp: boolean,
  allowLocalhost: boolean,
): Promise<ProbeResult> {
  let auth: ProbeAuth = { type: 'none' };
  if (ep.upstreamAuthType === 'bearer' && ep.upstreamAuthEncrypted) {
    try {
      auth = { type: 'bearer', token: decryptSecret(ep.upstreamAuthEncrypted, encryptionKey) };
    } catch {
      return { ok: false, status: 0, authStatus: 'error', error: { message: buildMcProxyError(MCProxyErrorCode.upstreamUnreachable, 'undecryptable credential', null).error.message }, latencyMs: 0 };
    }
  }
  return probeEndpoint({ url: ep.upstreamUrl, auth, allowHttp, allowLocalhost });
}