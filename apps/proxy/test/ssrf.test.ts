import { describe, it, expect } from 'vitest';
import {
  ipv4ToInt,
  isPrivateIpv4,
  isPrivateIpv6,
  isUnsafeIp,
  isForbiddenPort,
  validateUpstreamUrl,
  SsrfError,
} from '../src/ssrf.js';

describe('ipv4 helpers', () => {
  it('parses octets', () => {
    expect(ipv4ToInt('192.168.0.1')).toBe(0xc0a80001);
    expect(ipv4ToInt('10.0.0.1')).toBe(0x0a000001);
    expect(ipv4ToInt('999.1.1.1')).toBeNull();
    expect(ipv4ToInt('nope')).toBeNull();
  });

  it('flags RFC1918, loopback, link-local, CGNAT, multicast, reserved', () => {
    for (const ip of ['10.0.0.1', '172.16.5.5', '192.168.1.1', '127.0.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '240.0.0.1', '255.255.255.255']) {
      expect(isPrivateIpv4(ip), ip).toBe(true);
    }
    for (const ip of ['8.8.8.8', '1.1.1.1', '93.184.216.34']) {
      expect(isPrivateIpv4(ip), ip).toBe(false);
    }
  });
});

describe('ipv6 helpers', () => {
  it('flags loopback, link-local, ULA, multicast', () => {
    for (const ip of ['::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1']) {
      expect(isPrivateIpv6(ip), ip).toBe(true);
    }
    for (const ip of ['2606:4700::1111', '2001:4860:4860::8888', 'fe0f::1']) {
      // fe0f is above fe8..feb so not link-local
      expect(isPrivateIpv6(ip), ip).toBe(false);
    }
  });

  it('rejects IPv4-mapped unsafe addresses', () => {
    expect(isUnsafeIp('::ffff:127.0.0.1')).toBe(true);
    expect(isUnsafeIp('::ffff:8.8.8.8')).toBe(false);
  });
});

describe('port policy', () => {
  it('allows 80/443 and high ports', () => {
    expect(isForbiddenPort(80)).toBe(false);
    expect(isForbiddenPort(443)).toBe(false);
    expect(isForbiddenPort(8443)).toBe(false);
    expect(isForbiddenPort(null)).toBe(false);
  });
  it('rejects privileged non-web ports', () => {
    expect(isForbiddenPort(22)).toBe(true);
    expect(isForbiddenPort(3306)).toBe(false); // >=1024 allowed by spec
    expect(isForbiddenPort(6379)).toBe(false);
  });
});

describe('validateUpstreamUrl', () => {
  it('rejects non-http schemes', async () => {
    await expect(validateUpstreamUrl('file:///etc/passwd')).rejects.toBeInstanceOf(SsrfError);
    await expect(validateUpstreamUrl('ftp://example.com/x')).rejects.toBeInstanceOf(SsrfError);
  });

  it('rejects embedded credentials', async () => {
    await expect(validateUpstreamUrl('https://user:pass@example.com/mcp')).rejects.toBeInstanceOf(SsrfError);
  });

  it('rejects forbidden ports', async () => {
    await expect(validateUpstreamUrl('https://example.com:22/mcp')).rejects.toBeInstanceOf(SsrfError);
  });

  it('rejects localhost unless allowLocalhost', async () => {
    await expect(validateUpstreamUrl('http://127.0.0.1:9100/mcp', { allowHttp: true })).rejects.toBeInstanceOf(SsrfError);
    const allowed = await validateUpstreamUrl('http://127.0.0.1:9100/mcp', { allowHttp: true, allowLocalhost: true });
    expect(allowed.hostname).toBe('127.0.0.1');
  });

  it('rejects private/reserved DNS results', async () => {
    await expect(validateUpstreamUrl('https://10.0.0.1/mcp')).rejects.toBeInstanceOf(SsrfError);
    await expect(validateUpstreamUrl('http://192.168.1.9/mcp', { allowHttp: true })).rejects.toBeInstanceOf(SsrfError);
  });

  it('accepts a public upstream and pins an IP', async () => {
    const target = await validateUpstreamUrl('https://example.com/mcp');
    expect(target.hostname).toBe('example.com');
    expect(target.ip).toMatch(/^\d+\.\d+\.\d+\.\d+$|:/);
    expect(isUnsafeIp(target.ip)).toBe(false);
  });
});