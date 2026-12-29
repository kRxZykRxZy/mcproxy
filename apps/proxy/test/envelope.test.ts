import { describe, it, expect } from 'vitest';
import { parseEnvelope } from '../src/server.js';

const buf = (s: string) => Buffer.from(s, 'utf8');

describe('parseEnvelope (proxy JSON-RPC classification)', () => {
  it('parses a tools/call with name + arguments + protocol version', () => {
    const e = parseEnvelope(buf(JSON.stringify({
      jsonrpc: '2.0', id: 42, method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'hi' } },
      _meta: { 'io.modelcontextprotocol/protocolVersion': '2025-11-25' },
    })));
    expect(e).not.toBeNull();
    expect(e!.method).toBe('tools/call');
    expect(e!.toolName).toBe('echo');
    expect(e!.id).toBe(42);
    expect(e!.version).toBe('2025-11-25');
  });

  it('parses a notification (no id)', () => {
    const e = parseEnvelope(buf(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })));
    expect(e!.method).toBe('notifications/initialized');
    expect(e!.id).toBeUndefined();
    expect(e!.toolName).toBeUndefined();
  });

  it('classifies non-tools methods without a toolName', () => {
    const e = parseEnvelope(buf(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })));
    expect(e!.method).toBe('tools/list');
    expect(e!.toolName).toBeUndefined();
  });

  it('tolerates a batch by inspecting the first request', () => {
    const e = parseEnvelope(buf(JSON.stringify([
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'add', arguments: {} } },
      { jsonrpc: '2.0', id: 2, method: 'ping' },
    ])));
    expect(e!.method).toBe('tools/call');
    expect(e!.toolName).toBe('add');
  });

  it('returns null for malformed / empty / non-JSON inputs without throwing', () => {
    expect(parseEnvelope(null)).toBeNull();
    expect(parseEnvelope(buf(''))).toBeNull();
    expect(parseEnvelope(buf('not json{{{'))).toBeNull();
    expect(parseEnvelope(buf('42'))).toBeNull();
    expect(parseEnvelope(buf('"string"'))).toBeNull();
    expect(parseEnvelope(buf('[]'))).toBeNull(); // empty batch
    expect(parseEnvelope(buf(JSON.stringify({ jsonrpc: '1.0', method: 'ping' })))).toBeNull();
    expect(parseEnvelope(buf(JSON.stringify({ jsonrpc: '2.0' })))).toBeNull();
    // empty method passes JSON-RPC string check and is tolerated (forwarded raw)
    expect(parseEnvelope(buf(JSON.stringify({ jsonrpc: '2.0', method: '' })))).not.toBeNull();
  });

  it('keeps id when envelope is valid JSON-RPC but un-parseable params', () => {
    const e = parseEnvelope(buf(JSON.stringify({ jsonrpc: '2.0', id: 'abc', method: 'weird', params: { x: 1 } })));
    expect(e!.id).toBe('abc');
    expect(e!.method).toBe('weird');
  });
});