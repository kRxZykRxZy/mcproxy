import { describe, it, expect } from 'vitest';
import {
  MCProxyErrorCode,
  buildMcProxyError,
} from '../src/errors.js';

describe('buildMcProxyError', () => {
  it('produces a well-formed JSON-RPC error with mcproxy flag', () => {
    const e = buildMcProxyError(MCProxyErrorCode.blockedByPolicy, undefined, 'r-1');
    expect(e.jsonrpc).toBe('2.0');
    expect(e.id).toBe('r-1');
    expect(e.error.code).toBe(-32052);
    expect(e.error.message).toContain('policy');
    expect(e.error.data.mcproxy).toBe(true);
  });

  it('uses default message when none supplied and null id', () => {
    const e = buildMcProxyError(MCProxyErrorCode.endpointNotFound, undefined, null);
    expect(e.id).toBeNull();
    expect(e.error.message).toContain('Unknown endpoint');
  });
});