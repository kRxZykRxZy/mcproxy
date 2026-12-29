import { lookup as dnsLookup } from 'node:dns/promises';
import net from 'node:net';

/**
 * SSRF guard (spec §11.1). Mandatory defense before ANY user-supplied URL is fetched.
 * Pure, unit-testable functions; the validation result is used to pin the connection.
 */

export class SsrfError extends Error {
  constructor(public reason: string) {
    super(`SSRF guard: ${reason}`);
  }
}

export interface SsrfOptions {
  allowHttp?: boolean;
  allowLocalhost?: boolean;
}

/** Convert an IPv4 string to a 32-bit integer. Returns null if not a valid IPv4. */
export function ipv4ToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255)) return null;
  return (
    ((octets[0]! << 24) >>> 0) + ((octets[1]! << 16) >>> 0) + ((octets[2]! << 8) >>> 0) + octets[3]!
  );
}

/** Tests whether an IPv4 address is private / loopback / link-local / CGNAT / multicast / reserved. */
export function isPrivateIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return false; // not a normal IPv4; caller handles IPv6/unparseable
  const inRange = (a: number, b: number) => n >= a && n <= b;
  return (
    // 0.0.0.0/8 "this network"
    inRange(0x00000000, 0x00ffffff) ||
    // 10.0.0.0/8
    inRange(0x0a000000, 0x0affffff) ||
    // 100.64.0.0/10 CGNAT
    inRange(0x64400000, 0x647fffff) ||
    // 127.0.0.0/8 loopback
    inRange(0x7f000000, 0x7fffffff) ||
    // 169.254.0.0/16 link-local (incl. cloud metadata gateway)
    inRange(0xa9fe0000, 0xa9feffff) ||
    // 172.16.0.0/12
    inRange(0xac100000, 0xac1fffff) ||
    // 192.0.0.0/24 IETF protocol assignments (optionally include 192.0.2.0/24 TEST-NET-1)
    inRange(0xc0000000, 0xc00000ff) ||
    // 192.168.0.0/16
    inRange(0xc0a80000, 0xc0a8ffff) ||
    // 198.18.0.0/15 benchmarking
    inRange(0xc6120000, 0xc613ffff) ||
    // 224.0.0.0/4 multicast
    inRange(0xe0000000, 0xefffffff) ||
    // 240.0.0.0/4 reserved
    inRange(0xf0000000, 0xffffffff)
  );
}

/** Tests whether an IPv6 address is loopback / link-local / ULA / multicast / IPv4-mapped private. */
export function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  // strip zone id (fe80::1%eth0)
  const noZone = lower.split('%')[0] ?? lower;
  // IPv4-mapped ::ffff:a.b.c.d
  const v4mapped = /^::ffff:([0-9a-f:.]+)$/.exec(noZone);
  if (v4mapped) {
    // IPv4-mapped-IPv4 address may be hex (::ffff:7f00:1) or dotted
    const v4 = v4mapped[1]!.includes('.') ? v4mapped[1]! : expandV4Mapped(v4mapped[1]!);
    return isPrivateIpv4(v4);
  }
  // shorthand for loopback ::1
  if (noZone === '::1' || noZone === '::') return true;
  if (noZone.startsWith('fe8') || noZone.startsWith('fe9') || noZone.startsWith('fea') || noZone.startsWith('feb')) return true; // fe80::/10
  if (noZone.startsWith('fc') || noZone.startsWith('fd')) return true; // fc00::/7
  if (noZone.startsWith('ff')) return true; // multicast ff00::/8
  // 2001:db8::/32 documentation range (unreachable/reserved)
  if (noZone === '2001:db8::' || noZone.startsWith('2001:db8:')) return true;
  // 64:ff9b::/96 NAT64 well-known prefix
  if (noZone.startsWith('64:ff9b::')) return true;
  return false;
}

function expandV4Mapped(hex: string): string {
  // hex form like 7f00:0001
  const groups = hex.split(':');
  let ip = '';
  for (const g of groups) {
    const h = g.padStart(4, '0');
    ip += `${parseInt(h.slice(0, 2), 16)}.${parseInt(h.slice(2), 16)}.`;
  }
  return ip.slice(0, -1);
}

/** True if the address is private/unsafe per our SSRF policy. Accepts v4/v6. */
export function isUnsafeIp(ip: string): boolean {
  if (net.isIPv6(ip)) return isPrivateIpv6(ip);
  if (net.isIPv4(ip)) return isPrivateIpv4(ip);
  return true; // non-IP string (shouldn't happen) — treat as unsafe
}

/** Port policy: only 80/443 and ports >= 1024 are allowed (else clearly documented). */
export function isForbiddenPort(port: number | null): boolean {
  if (port !== null && port > 0 && port < 1024 && port !== 80 && port !== 443) return true;
  return false;
}

export interface PinnedTarget {
  hostname: string;
  ip: string;
  port: number;
  protocol: string;
}

/**
 * Validate a user-supplied upstream URL. Resolves the hostname and rejects if ANY resolved
 * address is unsafe. Returns a pinned target (validated IP + host) for connection pinning.
 */
export async function validateUpstreamUrl(
  rawUrl: string,
  opts: SsrfOptions = {},
): Promise<PinnedTarget> {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new SsrfError('malformed URL');
  }
  const scheme = u.protocol;
  if (scheme !== 'https:' && scheme !== 'http:') throw new SsrfError('only http(s) URLs are allowed');
  if (scheme === 'http:' && !opts.allowHttp) {
    throw new SsrfError('http upstreams are disabled (set ALLOW_HTTP_UPSTREAMS to enable)');
  }
  if (u.username || u.password) throw new SsrfError('URLs with embedded credentials are rejected');
  if (isForbiddenPort(Number(u.port) || null)) {
    throw new SsrfError(`port ${u.port} is not allowed`);
  }

  const hostname = u.hostname;

  // localhost shortcut handling
  const isLocalhostName =
    hostname === 'localhost' || hostname === 'localhost.localdomain' || /^127\./.test(hostname) || hostname === '::1';
  if (isLocalhostName && !opts.allowLocalhost) {
    throw new SsrfError('localhost upstreams are disabled (set ALLOW_LOCALHOST_UPSTREAMS to enable)');
  }

  // Resolve all addresses (v4+v6). Reject if ANY is unsafe.
  let addresses: string[];
  try {
    const res = await dnsLookup(hostname, { all: true, verbatim: true });
    addresses = res.map((a) => a.address);
  } catch {
    throw new SsrfError(`could not resolve ${hostname}`);
  }
  if (addresses.length === 0) throw new SsrfError(`no addresses for ${hostname}`);

  for (const addr of addresses) {
    const loopbackAllowed = opts.allowLocalhost && (isLoopbackV4(addr) || addr === '::1');
    if (isUnsafeIp(addr) && !loopbackAllowed) {
      throw new SsrfError(`resolved to unsafe address ${addr}`);
    }
  }

  // prefer an IPv4 to keep client implementations simple, but keep the resolved list
  const preferred = addresses.find((a) => net.isIPv4(a)) ?? addresses[0]!;
  const port = u.port ? Number(u.port) : scheme === 'https:' ? 443 : 80;

  return { hostname, ip: preferred, port, protocol: scheme };
}

function isLoopbackV4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  return n !== null && n >= 0x7f000000 && n <= 0x7fffffff;
}
