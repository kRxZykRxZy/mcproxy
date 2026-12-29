import { z } from 'zod';

/** JSON-RPC id: string | number | null. */
export const JsonRpcId = z.union([z.string(), z.number(), z.null()]);

export const JsonRpcRequest = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcId.optional(),
  method: z.string().min(1),
  params: z.unknown().optional(),
  _meta: z.record(z.string(), z.unknown()).optional(),
});

export const JsonRpcErrorObj = z.object({
  code: z.number(),
  message: z.string(),
  data: z.unknown().optional(),
});

export const JsonRpcSuccess = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcId.optional(),
  result: z.unknown(),
});

export const JsonRpcFailure = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcId.optional(),
  error: JsonRpcErrorObj,
});

export const JsonRpcResponse = z.union([JsonRpcSuccess, JsonRpcFailure]);

/** A parsed CT_JSON-RPC-Envelope: either one message or a tolerated batch. */
export type ParsedEnvelope =
  | { kind: 'request'; id: string | number | null | undefined; method: string; params: unknown }
  | { kind: 'notification'; method: string; params: unknown }
  | { kind: 'batch'; length: number };

export const SERVER_INFO_KEY = 'io.modelcontextprotocol/serverInfo';
export const PROTOCOL_VERSION_KEY = 'io.modelcontextprotocol/protocolVersion';
export const CLIENT_CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';

/** Client info key inside initialize params._meta (per current specs). */
export const CLIENT_INFO_KEY = 'io.modelcontextprotocol/clientInfo';

export type MCPContentBlock =
  | { type: 'text'; text: string }
  | { type: 'image'; data: string; mimeType: string }
  | { type: 'audio'; data: string; mimeType: string }
  | { type: 'resource_link'; uri: string; mimeType?: string }
  | { type: 'embedded_resource'; resource: unknown };

export interface ToolCallParams {
  name: string;
  arguments?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

export interface ToolCallResult {
  content?: MCPContentBlock[];
  structuredContent?: unknown;
  isError?: boolean;
}

/** HTTP status codes the proxy returns for MCProxy-generated errors. */
export const MCProxyHttpStatus = {
  badKey: 401,
  blocked: 403,
  abuse: 429,
  upstreamUnreachable: 502,
  upstreamTimeout: 504,
  notFound: 404,
  badRequest: 400,
  oversize: 413,
} as const;