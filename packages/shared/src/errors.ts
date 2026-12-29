/**
 * MCProxy error codes. Spec §5.3: reserved range -32050…-32099 for MCProxy-generated
 * (client-facing) errors. Protocol/transport errors use standard codes where applicable.
 */
export const MCProxyErrorCode = {
  badApiKey: -32050,
  keyRevoked: -32051,
  blockedByPolicy: -32052,
  approvalDenied: -32053,
  approvalTimeout: -32054,
  approvalPendingCap: -32055,
  ssrfBlocked: -32056,
  oversizeBody: -32057,
  rewardOversize: -32057, // reserved alias (kept for symmetry); not emitted yet
  upstreamUnreachable: -32058,
  upstreamTimeout: -32059,
  upstreamProtocolError: -32060,
  endpointNotFound: -32061,
  malformedRequest: -32062,
  abuseLimit: -32063,
  endpointDisabled: -32064,
  methodNotAllowed: -32065,
} as const;

export type MCProxyErrorCodeValue = (typeof MCProxyErrorCode)[keyof typeof MCProxyErrorCode];

export const MCProxyErrorMessage: Record<number, string> = {
  [MCProxyErrorCode.badApiKey]: 'Invalid or missing API key.',
  [MCProxyErrorCode.keyRevoked]: 'This API key has been revoked.',
  [MCProxyErrorCode.blockedByPolicy]: 'Blocked by your MCProxy policy.',
  [MCProxyErrorCode.approvalDenied]: 'Approval denied by the user.',
  [MCProxyErrorCode.approvalTimeout]: 'Approval timed out; the call was not executed.',
  [MCProxyErrorCode.approvalPendingCap]: 'Too many pending approvals; the call was denied.',
  [MCProxyErrorCode.ssrfBlocked]: 'Refused to connect to that upstream address.',
  [MCProxyErrorCode.oversizeBody]: 'Request or response body exceeds the size limit.',
  [MCProxyErrorCode.upstreamUnreachable]: 'Upstream MCP server is unreachable.',
  [MCProxyErrorCode.upstreamTimeout]: 'Upstream MCP server timed out.',
  [MCProxyErrorCode.upstreamProtocolError]: 'Upstream returned a malformed response.',
  [MCProxyErrorCode.endpointNotFound]: 'Unknown endpoint.',
  [MCProxyErrorCode.malformedRequest]: 'Malformed JSON-RPC request.',
  [MCProxyErrorCode.abuseLimit]: 'Rate or concurrency safety limit reached.',
  [MCProxyErrorCode.endpointDisabled]: 'This endpoint is disabled.',
  [MCProxyErrorCode.methodNotAllowed]: 'Method not allowed by policy.',
};

/** Build a well-formed JSON-RPC error body for a given MCProxy error code + request id. */
export function buildMcProxyError(
  code: MCProxyErrorCodeValue,
  message: string | undefined,
  requestId: string | number | null | undefined,
  extra?: Record<string, unknown>,
) {
  return {
    jsonrpc: '2.0' as const,
    id: requestId ?? null,
    error: {
      code,
      message: message ?? MCProxyErrorMessage[code] ?? 'MCProxy error',
      data: {
        mcproxy: true,
        ...(extra ?? {}),
      },
    },
  };
}