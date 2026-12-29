import { describe, it, expect } from 'vitest';
import { redactValue, redactLogLine, REDACT_MARKER } from '../src/redact.js';

describe('redactValue', () => {
  it('redacts MCProxy-style key shapes anywhere in a value', () => {
    const r = redactValue('use mcp_live_Ab3DeFgHiJkLmNoPqRsTuVwXyZ0123456789 for calls');
    expect(r.redacted).toBe(true);
    expect(r.value).toContain(REDACT_MARKER);
    expect(r.matched).toContain('api-key');
  });

  it('redacts Bearer tokens and provider keys', () => {
    expect(redactValue('Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.rest').redacted).toBe(true);
    expect(redactValue('sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890').redacted).toBe(true);
    expect(redactValue('AKIAIOSFODNN7EXAMPLE').redacted).toBe(true);
  });

  it('redacts values under secret-typed keys in nested arguments', () => {
    const args = { config: { password: 'hunter2' }, path: '/tmp/x' };
    const r = redactValue(args);
    expect(r.redacted).toBe(true);
    expect(r.value.path).toBe('/tmp/x');
    expect(JSON.stringify(r.value)).not.toContain('hunter2');
    expect(r.matched).toContain('key:password');
  });

  it('does not treat a benign object as redacted', () => {
    const r = redactValue({ text: 'hello', n: 5 });
    expect(r.redacted).toBe(false);
    expect(r.value.text).toBe('hello');
  });

  it('handles arrays and falsy values without throwing', () => {
    expect(redactValue([1, 'mcp_live_AAAA2222CCCC3333DDDD4444EEEE5555FFFF6666', null]).redacted).toBe(true);
    expect(redactValue(0).redacted).toBe(false);
    expect(redactValue('').redacted).toBe(false);
  });

  it('drops repeated matches to distinct labels', () => {
    const r = redactValue({ a: 'mcp_live_ZzZzZzZzZzZzZzZzZzZzZzZzZzZzZzZz', b: 'mcp_live_YyYyYyYyYyYyYyYyYyYyYyYyYyYyYyYy' });
    expect(r.matched.filter((x) => x === 'api-key').length).toBe(1);
  });
});

describe('redactLogLine', () => {
  it('scrubs apiKey= and Authorization from a log line', () => {
    const line = 'GET /mcp?url=http://x&apiKey=mcp_live_ABC get Authorization: Bearer tok';
    const out = redactLogLine(line);
    expect(out).not.toContain('mcp_live_ABC');
    expect(out).not.toContain('Bearer tok');
  });
});
