import { describe, it, expect } from 'vitest';
import { JsonRpcRequest, JsonRpcResponse, PROTOCOL_VERSION_KEY } from '../src/jsonrpc.js';

describe('JSON-RPC schemas', () => {
  it('accepts a valid tools/call request with _meta', () => {
    const body = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'hi' } },
      _meta: { [PROTOCOL_VERSION_KEY]: '2026-07-28' },
    };
    expect(JsonRpcRequest.safeParse(body).success).toBe(true);
  });

  it('accepts string and null ids', () => {
    for (const id of ['abc', null]) {
      const r = JsonRpcRequest.safeParse({ jsonrpc: '2.0', id, method: 'ping' });
      expect(r.success).toBe(true);
    }
  });

  it('rejects malformed requests', () => {
    expect(JsonRpcRequest.safeParse({ jsonrpc: '1.0', method: 'ping' }).success).toBe(false);
    expect(JsonRpcRequest.safeParse({ jsonrpc: '2.0' }).success).toBe(false);
    expect(JsonRpcRequest.safeParse({ jsonrpc: '2.0', method: '' }).success).toBe(false);
  });

  it('accepts success and failure responses', () => {
    expect(JsonRpcResponse.safeParse({ jsonrpc: '2.0', id: 1, result: { x: 1 } }).success).toBe(true);
    expect(
      JsonRpcResponse.safeParse({
        jsonrpc: '2.0',
        id: 1,
        error: { code: -32000, message: 'x' },
      }).success,
    ).toBe(true);
  });
});