/**
 * The one address list ("One shared guard").
 *
 * `classifyAddress(ip)` says whether an IP address is `public` or which
 * refused class it belongs to. The outbound destination guard
 * (`@swayantra/policy/destination`) and the egress proxy's literal check
 * (`./egress`) both use it, so the package keeps a single list.
 *
 * Plain code: no `node:` imports. The main entry of this package is also used
 * by the compiled hook and, through `@swayantra/policy/web`, by the browser.
 *
 * Fail closed. Both lists are based on the IANA special-purpose address
 * registries, read on 14 October 2026 (both registries show "Last Updated
 * 2025-10-09"):
 *   - IPv4: https://www.iana.org/assignments/iana-ipv4-special-registry/
 *   - IPv6: https://www.iana.org/assignments/iana-ipv6-special-registry/
 * Every registry entry is refused, including the ones the registry marks
 * globally reachable (AS112, AMT, PCP and TURN anycast, ORCHIDv2, DETs): no
 * SIEM, ticketing or GRC endpoint lives there. The only exceptions are the
 * translation prefixes (IPv4-mapped and NAT64), which are classified by the
 * IPv4 address they embed. Anything this module cannot parse as an address is
 * `reserved`, never `public`.
 *
 * Accepted input: dotted IPv4, the legacy numeric IPv4 forms a resolver or URL
 * parser also accepts (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`), which
 * are classified by the address they denote, and IPv6 in any textual form
 * (compressed, embedded dotted IPv4, `[...]` brackets, a `%zone`).
 */

export type AddressClass = 'public' | 'unspecified' | 'private' | 'loopback' | 'link-local' | 'cgnat' | 'metadata' | 'multicast' | 'documentation' | 'reserved';

export const REFUSED_ADDRESS_CLASSES: readonly Exclude<AddressClass, 'public'>[] = ['unspecified', 'private', 'loopback', 'link-local', 'cgnat', 'metadata', 'multicast', 'documentation', 'reserved'];

interface ParsedIp {
  family: 4 | 6;
  bytes: Uint8Array;
  zone: string | null;
}

interface Range {
  family: 4 | 6;
  bytes: Uint8Array;
  len: number;
  cls: AddressClass;
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/** One part of a legacy IPv4 literal: decimal, 0-prefixed octal, or 0x hex (WHATWG URL / inet_aton rules). */
function ipv4Part(p: string): number | null {
  if (/^0x[0-9a-f]*$/i.test(p)) return p.length === 2 ? 0 : parseInt(p.slice(2), 16);
  if (/^0[0-7]+$/.test(p)) return parseInt(p, 8);
  if (/^(0|[1-9][0-9]*)$/.test(p)) return parseInt(p, 10);
  return null;
}

/** IPv4 in dotted or legacy numeric form (1–4 parts; the last part fills the remaining bytes). */
function parseIpv4(s: string): Uint8Array | null {
  const parts = s.split('.');
  if (parts.length < 1 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (p === '' || p.length > 34) return null;
    const n = ipv4Part(p);
    if (n === null || !Number.isFinite(n)) return null;
    nums.push(n);
  }
  const last = nums.pop() as number;
  for (const n of nums) if (n > 255) return null;
  if (last >= 256 ** (4 - nums.length)) return null;
  const out = new Uint8Array(4);
  nums.forEach((n, i) => { out[i] = n; });
  let rest = last;
  for (let i = 3; i >= nums.length; i--) {
    out[i] = rest % 256;
    rest = Math.floor(rest / 256);
  }
  return out;
}

/** Strict dotted-decimal IPv4 (no legacy forms, no leading zeros), as allowed inside IPv6 text. */
function parseDottedQuad(s: string): Uint8Array | null {
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = m[i + 1] as string;
    if (p.length > 1 && p.startsWith('0')) return null;
    const n = Number(p);
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
}

function parseIpv6(input: string): { bytes: Uint8Array; zone: string | null } | null {
  let s = input;
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  let zone: string | null = null;
  const pct = s.indexOf('%');
  if (pct >= 0) {
    zone = s.slice(pct + 1);
    s = s.slice(0, pct);
    if (!zone) return null;
  }
  if (!s.includes(':')) return null;
  // An embedded dotted IPv4 tail becomes two hex groups.
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseDottedQuad(tail);
    if (!v4) return null;
    s = `${s.slice(0, lastColon + 1)}${((v4[0]! << 8) | v4[1]!).toString(16)}:${((v4[2]! << 8) | v4[3]!).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rear = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && head.length !== 8) return null;
  if (halves.length === 2 && head.length + rear.length > 7) return null;
  const groups = [...head, ...Array<string>(8 - head.length - rear.length).fill('0'), ...rear];
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const g = groups[i] as string;
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    const n = parseInt(g, 16);
    out[i * 2] = n >> 8;
    out[i * 2 + 1] = n & 0xff;
  }
  return { bytes: out, zone };
}

function parseIp(input: string): ParsedIp | null {
  if (typeof input !== 'string') return null;
  const s = input.trim().toLowerCase();
  if (!s) return null;
  if (s.includes(':')) {
    const v6 = parseIpv6(s);
    return v6 ? { family: 6, bytes: v6.bytes, zone: v6.zone } : null;
  }
  const v4 = parseIpv4(s);
  return v4 ? { family: 4, bytes: v4, zone: null } : null;
}

/** 4 or 6 when `ip` is an IP address in a form `classifyAddress` accepts, else 0. */
export function ipFamily(ip: string): 0 | 4 | 6 {
  return parseIp(ip)?.family ?? 0;
}

// ---------------------------------------------------------------------------
// Prefix matching
// ---------------------------------------------------------------------------

function prefixMatch(bytes: Uint8Array, base: Uint8Array, len: number): boolean {
  if (bytes.length !== base.length) return false;
  const full = Math.floor(len / 8);
  for (let i = 0; i < full; i++) if (bytes[i] !== base[i]) return false;
  const bits = len % 8;
  if (bits === 0) return true;
  const mask = (0xff << (8 - bits)) & 0xff;
  return ((bytes[full] as number) & mask) === ((base[full] as number) & mask);
}

function range(cidr: string, cls: AddressClass): Range {
  const parsed = parseCidr(cidr);
  if (!parsed) throw new Error(`address.ts: bad built-in range ${cidr}`);
  return { ...parsed, cls };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function exact(ip: string): Uint8Array {
  const p = parseIp(ip);
  if (!p) throw new Error(`address.ts: bad built-in address ${ip}`);
  return p.bytes;
}

// ---------------------------------------------------------------------------
// The lists
// ---------------------------------------------------------------------------

/**
 * Cloud metadata and platform addresses, reported as `metadata` before any
 * range check. Never liftable by an operator allowlist.
 */
const METADATA: readonly Uint8Array[] = [
  // AWS EC2 IMDS, also GCP, Azure IMDS, OpenStack, Oracle Cloud, DigitalOcean
  // (AWS EC2 User Guide, "Access instance metadata"; GCP "About VM metadata").
  exact('169.254.169.254'),
  // AWS ECS task metadata and credentials endpoint (AWS ECS Developer Guide,
  // "Task IAM role" / AWS_CONTAINER_CREDENTIALS_RELATIVE_URI).
  exact('169.254.170.2'),
  // Alibaba Cloud ECS metadata (Alibaba Cloud ECS docs, "Instance metadata").
  // Sits inside 100.64.0.0/10.
  exact('100.100.100.200'),
  // Azure WireServer / platform virtual IP (Microsoft Learn, "What is IP
  // address 168.63.129.16?"). Sits in a public range.
  exact('168.63.129.16'),
  // AWS IMDS over IPv6 on Nitro instances (AWS EC2 User Guide, "IMDS IPv6
  // endpoint"). Sits inside fc00::/7.
  exact('fd00:ec2::254'),
  // Google Compute Engine metadata server for IPv6-only instances (GCP
  // "Query VM metadata", read 14 October 2026). Sits inside fc00::/7. Added
  // beyond the spec's list so an fc00::/7 allowlist entry can never lift it.
  exact('fd20:ce::254'),
];

/** IPv4, first match wins. Ranges are disjoint except where noted; nested entries share their parent's class. */
const IPV4_RANGES: readonly Range[] = [
  // "This network" / "this host on this network" (RFC 791 §3.2; RFC 1122 §3.2.1.3).
  range('0.0.0.0/8', 'unspecified'),
  // Private-Use (RFC 1918).
  range('10.0.0.0/8', 'private'),
  // Shared Address Space, carrier-grade NAT (RFC 6598).
  range('100.64.0.0/10', 'cgnat'),
  // Loopback (RFC 1122 §3.2.1.3).
  range('127.0.0.0/8', 'loopback'),
  // Link Local (RFC 3927); metadata addresses inside it are matched above.
  range('169.254.0.0/16', 'link-local'),
  // Private-Use (RFC 1918).
  range('172.16.0.0/12', 'private'),
  // IETF Protocol Assignments (RFC 6890 §2.1), including the IPv4 Service
  // Continuity Prefix 192.0.0.0/29 (RFC 7335), the dummy address 192.0.0.8
  // (RFC 7600), PCP anycast 192.0.0.9 (RFC 7723), TURN anycast 192.0.0.10
  // (RFC 8155) and NAT64/DNS64 discovery 192.0.0.170-171 (RFC 8880, RFC 7050).
  range('192.0.0.0/24', 'reserved'),
  // Documentation, TEST-NET-1 (RFC 5737).
  range('192.0.2.0/24', 'documentation'),
  // AS112-v4 (RFC 7535); registry says globally reachable, refused anyway.
  range('192.31.196.0/24', 'reserved'),
  // AMT (RFC 7450); registry says globally reachable, refused anyway.
  range('192.52.193.0/24', 'reserved'),
  // Deprecated 6to4 Relay Anycast (RFC 7526), including the 6a44 relay
  // anycast address 192.88.99.2 (RFC 6751).
  range('192.88.99.0/24', 'reserved'),
  // Private-Use (RFC 1918).
  range('192.168.0.0/16', 'private'),
  // Direct Delegation AS112 Service (RFC 7534); refused anyway.
  range('192.175.48.0/24', 'reserved'),
  // Benchmarking (RFC 2544).
  range('198.18.0.0/15', 'reserved'),
  // Documentation, TEST-NET-2 and TEST-NET-3 (RFC 5737).
  range('198.51.100.0/24', 'documentation'),
  range('203.0.113.0/24', 'documentation'),
  // Multicast (RFC 5771; IANA IPv4 Multicast Address Space registry). Not in
  // the special-purpose registry, refused as its own class.
  range('224.0.0.0/4', 'multicast'),
  // Limited Broadcast (RFC 8190; RFC 919 §7), inside 240.0.0.0/4.
  range('255.255.255.255/32', 'reserved'),
  // Reserved for future use (RFC 1112 §4).
  range('240.0.0.0/4', 'reserved'),
];

/**
 * IPv6, first match wins, checked after the translation prefixes. An address
 * outside 2000::/3 (global unicast, RFC 4291 §2.4; IANA IPv6 Address Space
 * registry) is never public.
 */
const IPV6_RANGES: readonly Range[] = [
  // Unspecified and loopback (RFC 4291 §2.5.2, §2.5.3).
  range('::/128', 'unspecified'),
  range('::1/128', 'loopback'),
  // Deprecated IPv4-compatible addresses (RFC 4291 §2.5.5.1).
  range('::/96', 'reserved'),
  // Discard-Only (RFC 6666) and the Dummy IPv6 Prefix (RFC 9780); both
  // outside 2000::/3, listed for reviewers.
  range('100::/64', 'reserved'),
  range('100:0:0:1::/64', 'reserved'),
  // Link-Local Unicast (RFC 4291 §2.5.6).
  range('fe80::/10', 'link-local'),
  // Deprecated site-local (RFC 3879). Refused as reserved, so an operator
  // allowlist can never lift it.
  range('fec0::/10', 'reserved'),
  // Unique-Local (RFC 4193, RFC 8190); metadata addresses inside it are
  // matched above.
  range('fc00::/7', 'private'),
  // Multicast (RFC 4291 §2.7).
  range('ff00::/8', 'multicast'),
  // Segment Routing SIDs (RFC 9602); outside 2000::/3, listed for reviewers.
  range('5f00::/16', 'reserved'),
  // Documentation (RFC 3849, RFC 9637).
  range('2001:db8::/32', 'documentation'),
  range('3fff::/20', 'documentation'),
  // IETF Protocol Assignments (RFC 2928), which includes TEREDO 2001::/32
  // (RFC 4380, RFC 8190), PCP / TURN / DNS-SD SRP anycast 2001:1::1-3
  // (RFC 7723, RFC 8155, RFC 9665), Benchmarking 2001:2::/48 (RFC 5180),
  // AMT 2001:3::/32 (RFC 7450), AS112-v6 2001:4:112::/48 (RFC 7535), the
  // deprecated ORCHID 2001:10::/28 (RFC 4843), ORCHIDv2 2001:20::/28
  // (RFC 7343) and DETs 2001:30::/28 (RFC 9374). Refused as a whole,
  // globally reachable entries included.
  range('2001::/23', 'reserved'),
  // 6to4 (RFC 3056), deprecated (RFC 7526). Refused outright: it embeds an
  // IPv4 address and relays to it.
  range('2002::/16', 'reserved'),
  // Direct Delegation AS112 Service (RFC 7534); refused anyway.
  range('2620:4f:8000::/48', 'reserved'),
];

const GLOBAL_UNICAST = range('2000::/3', 'public');
const IPV4_MAPPED = range('::ffff:0:0/96', 'public');
// IPv4-IPv6 translation, well-known prefix (RFC 6052 §2.1): always the /96
// format, so the IPv4 address is the last 32 bits.
const NAT64_WKP = range('64:ff9b::/96', 'public');
// IPv4-IPv6 translation, local-use prefix (RFC 8215). The operator picks the
// prefix length inside it (RFC 6052 §2.2 allows /48, /56, /64 and /96 here),
// so every embedding is decoded and the address is refused if any of them is.
const NAT64_LOCAL = range('64:ff9b:1::/48', 'public');

/** Higher is more severe; used only to pick one class when several readings of an address disagree. */
const CLASS_SEVERITY: Record<AddressClass, number> = { public: 0, reserved: 1, documentation: 2, multicast: 3, unspecified: 4, cgnat: 5, private: 6, 'link-local': 7, loopback: 8, metadata: 9 };

function classifyV4(bytes: Uint8Array): AddressClass {
  for (const m of METADATA) if (sameBytes(m, bytes)) return 'metadata';
  for (const r of IPV4_RANGES) if (prefixMatch(bytes, r.bytes, r.len)) return r.cls;
  return 'public';
}

/** The IPv4 address embedded in an IPv6 address under RFC 6052 §2.2 for a given prefix length (bits 64-71 are skipped). */
function rfc6052Embedded(bytes: Uint8Array, prefixLen: 48 | 56 | 64 | 96): Uint8Array {
  const octets: number[] = [];
  let pos = prefixLen / 8;
  while (octets.length < 4) {
    if (pos === 8) pos += 1; // the u octet
    octets.push(bytes[pos] as number);
    pos += 1;
  }
  return Uint8Array.from(octets);
}

function classifyV6(bytes: Uint8Array): AddressClass {
  for (const m of METADATA) if (sameBytes(m, bytes)) return 'metadata';
  if (prefixMatch(bytes, IPV4_MAPPED.bytes, IPV4_MAPPED.len)) return classifyV4(bytes.subarray(12));
  if (prefixMatch(bytes, NAT64_WKP.bytes, NAT64_WKP.len)) return classifyV4(bytes.subarray(12));
  if (prefixMatch(bytes, NAT64_LOCAL.bytes, NAT64_LOCAL.len)) {
    // Every reading counts (fail closed); report the most severe one. In
    // practice most addresses here are refused, because some reading lands
    // in 0.0.0.0/8: the local-use prefix only appears inside an operator's
    // own network, never in front of a SaaS SIEM, ticketing or GRC host.
    let worst: AddressClass = 'public';
    for (const len of [48, 56, 64, 96] as const) {
      const cls = classifyV4(rfc6052Embedded(bytes, len));
      if (CLASS_SEVERITY[cls] > CLASS_SEVERITY[worst]) worst = cls;
    }
    return worst;
  }
  for (const r of IPV6_RANGES) if (prefixMatch(bytes, r.bytes, r.len)) return r.cls;
  if (!prefixMatch(bytes, GLOBAL_UNICAST.bytes, GLOBAL_UNICAST.len)) return 'reserved';
  return 'public';
}

/**
 * `public`, or the refused class of `ip`. Input that is not an IP address is
 * `reserved`. A zone (`%eth0`) on an address that would otherwise be public is
 * `reserved` too: only link-local addresses carry one.
 */
export function classifyAddress(ip: string): AddressClass {
  const p = parseIp(ip);
  if (!p) return 'reserved';
  const cls = p.family === 4 ? classifyV4(p.bytes) : classifyV6(p.bytes);
  if (p.zone !== null && cls === 'public') return 'reserved';
  return cls;
}

// ---------------------------------------------------------------------------
// CIDRs (used for the operator-only allowlist in dedicated and air-gapped
// installs; see `@swayantra/policy/destination`)
// ---------------------------------------------------------------------------

export interface ParsedCidr {
  family: 4 | 6;
  bytes: Uint8Array;
  len: number;
}

/** `10.0.0.0/8`, `fd00::/8`, or a bare address (a /32 or /128). Null when malformed. IPv4 must be dotted-decimal here. */
export function parseCidr(cidr: string): ParsedCidr | null {
  if (typeof cidr !== 'string') return null;
  const s = cidr.trim().toLowerCase();
  const slash = s.indexOf('/');
  const addr = slash >= 0 ? s.slice(0, slash) : s;
  const lenText = slash >= 0 ? s.slice(slash + 1) : null;
  let family: 4 | 6;
  let bytes: Uint8Array;
  if (addr.includes(':')) {
    const v6 = parseIpv6(addr);
    if (!v6 || v6.zone !== null) return null;
    family = 6;
    bytes = v6.bytes;
  } else {
    const v4 = parseDottedQuad(addr);
    if (!v4) return null;
    family = 4;
    bytes = v4;
  }
  const max = family === 4 ? 32 : 128;
  if (lenText !== null && !/^\d{1,3}$/.test(lenText)) return null;
  const len = lenText === null ? max : Number(lenText);
  if (len > max) return null;
  return { family, bytes, len };
}

/**
 * Whether `ip` lies inside `cidr`. An IPv4-mapped IPv6 address is compared as
 * its IPv4 address. A malformed CIDR or address contains nothing.
 */
export function cidrContains(cidr: string | ParsedCidr, ip: string): boolean {
  const c = typeof cidr === 'string' ? parseCidr(cidr) : cidr;
  const p = parseIp(ip);
  if (!c || !p) return false;
  let bytes = p.bytes;
  if (p.family === 6 && prefixMatch(bytes, IPV4_MAPPED.bytes, IPV4_MAPPED.len)) bytes = bytes.subarray(12);
  return prefixMatch(bytes, c.bytes, c.len);
}
