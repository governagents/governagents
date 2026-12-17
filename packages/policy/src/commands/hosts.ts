/**
 * One host normaliser for the network rules: the cloud-metadata refusal
 * (`metadataRule`), `isInternalHost` and the MCP URL arguments read a host the way a client resolves it, so a
 * different spelling of the same address is the same address.
 *
 *   - userinfo (`user@`), brackets, a zone id (`%eth0`) and trailing dots are dropped; names are lower-cased;
 *   - IPv4 in every form `inet_aton` accepts: dotted with one to four parts, each decimal, `0x` hex or `0`-prefixed
 *     octal (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `169.254.43518`);
 *   - IPv6 expanded or compressed, with an embedded IPv4 tail, and the IPv4-mapped, -compatible and NAT64 forms
 *     (`::ffff:169.254.169.254`, `::ffff:a9fe:a9fe`, `64:ff9b::a9fe:a9fe`) read as their IPv4 address;
 *   - curl's URL globs (`{a,b}`, `[1-3]`) expand to every host they name (capped).
 *
 * Pure: no imports.
 */

export interface NormalHost {
  /** Lower-cased, without userinfo, brackets, zone or trailing dots; an IP in canonical form. */
  host: string;
  /** The IPv4 address as a 32-bit number (also for an IPv4-mapped, -compatible or NAT64 IPv6 address). */
  v4?: number;
  /** The IPv6 address as eight 16-bit groups (when it is not an IPv4 address in disguise). */
  v6?: number[];
}

function ipv4Part(s: string): number | undefined {
  if (!s) return undefined;
  if (/^0x[0-9a-f]*$/i.test(s)) return s.length === 2 ? 0 : parseInt(s.slice(2), 16);
  if (/^0[0-7]+$/.test(s)) return parseInt(s, 8);
  if (/^(?:0|[1-9]\d*)$/.test(s)) return Number(s);
  return undefined;
}

/** An IPv4 address in any form `inet_aton` reads, as a 32-bit number. */
export function parseIPv4(raw: string): number | undefined {
  const parts = raw.split('.');
  if (parts.length < 1 || parts.length > 4) return undefined;
  const nums = parts.map(ipv4Part);
  if (nums.some((n) => n === undefined || !Number.isFinite(n))) return undefined;
  const n = nums as number[];
  const last = n[n.length - 1]!;
  const maxLast = 2 ** (8 * (5 - n.length)) - 1;
  if (n.slice(0, -1).some((x) => x > 255) || last > maxLast) return undefined;
  let value = 0;
  for (let i = 0; i < n.length - 1; i++) value = value * 256 + n[i]!;
  value = value * 2 ** (8 * (5 - n.length)) + last;
  return value >>> 0;
}

export const ipv4Text = (v: number): string => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');

/** An IPv6 address as eight groups, or undefined. An IPv4 tail (`::ffff:1.2.3.4`) becomes the last two groups. */
export function parseIPv6(raw: string): number[] | undefined {
  let s = raw.toLowerCase();
  if (!s.includes(':')) return undefined;
  const tail = /:(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) {
    const n = parseIPv4(tail[1]!);
    if (n === undefined) return undefined;
    s = `${s.slice(0, -tail[1]!.length)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return undefined;
  const groups = (h: string): number[] => (h === '' ? [] : h.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : Number.NaN)));
  const a = groups(halves[0]!);
  const b = halves.length === 2 ? groups(halves[1]!) : [];
  if ([...a, ...b].some(Number.isNaN)) return undefined;
  if (halves.length === 1) return a.length === 8 ? a : undefined;
  const fill = 8 - a.length - b.length;
  return fill >= 1 ? [...a, ...new Array<number>(fill).fill(0), ...b] : undefined;
}

/** The IPv4 address an IPv6 address carries (mapped `::ffff:`, compatible `::`, NAT64 `64:ff9b::`), or undefined. */
function embeddedV4(g: number[]): number | undefined {
  const zeros = (n: number) => g.slice(0, n).every((x) => x === 0);
  const v4 = ((g[6]! << 16) >>> 0) + g[7]!;
  if (zeros(5) && g[5] === 0xffff) return v4 >>> 0;
  if (zeros(6) && (g[6]! !== 0 || g[7]! > 1)) return v4 >>> 0;
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4 >>> 0;
  return undefined;
}

/** The host as a client resolves it (see the file comment); empty for an empty input. */
export function normaliseHost(raw: string): NormalHost {
  let h = raw.trim().toLowerCase();
  const at = h.lastIndexOf('@');
  if (at >= 0) h = h.slice(at + 1);
  h = h.replace(/^\[|\]$/g, '');
  if (h.includes(':')) h = h.replace(/%[^%]*$/, '');
  h = h.replace(/\.+$/, '');
  const v6 = h.includes(':') ? parseIPv6(h) : undefined;
  if (v6) {
    const v4 = embeddedV4(v6);
    if (v4 !== undefined) return { host: ipv4Text(v4), v4 };
    return { host: v6.map((g) => g.toString(16)).join(':'), v6 };
  }
  const v4 = /^[0-9a-fx.]+$/i.test(h) && /\d/.test(h) ? parseIPv4(h) : undefined;
  if (v4 !== undefined) return { host: ipv4Text(v4), v4 };
  return { host: h };
}

const METADATA_V4 = new Set(['169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200'].map((a) => parseIPv4(a)!));
const METADATA_V6 = new Set(['fd00:ec2::254', 'fd00:ec2::23'].map((a) => parseIPv6(a)!.join(':')));
const METADATA_NAMES = /^(?:metadata\.google\.internal|metadata\.goog|metadata|instance-data|instance-data(?:\.[a-z0-9-]+)*\.internal)$/;

/** A cloud instance-metadata endpoint (AWS, ECS, GCP, Azure, Alibaba and the short names), in any spelling. */
export function isMetadataHost(raw: string): boolean {
  if (!raw) return false;
  const n = normaliseHost(raw);
  if (n.v4 !== undefined) return METADATA_V4.has(n.v4);
  if (n.v6) return METADATA_V6.has(n.v6.join(':'));
  return METADATA_NAMES.test(n.host);
}

/** Loopback or the Docker host aliases: the developer's own machine. */
export function isLoopbackHost(raw: string): boolean {
  const n = normaliseHost(raw);
  if (n.v4 !== undefined) return n.v4 >>> 24 === 127 || n.v4 === 0;
  if (n.v6) return n.v6.slice(0, 7).every((g) => g === 0) && (n.v6[7] === 1 || n.v6[7] === 0);
  return /^(?:localhost|localhost\.localdomain|ip6-localhost|host\.docker\.internal|gateway\.docker\.internal|host\.containers\.internal)$/.test(n.host);
}

/**
 * The URLs curl's globbing makes of one URL (`{a,b}` lists and `[1-3]`/`[a-c]` ranges), at most `cap`; the URL itself
 * when it has none. A pattern too large to expand returns the URL with its first alternative only.
 */
export function expandUrlGlobs(url: string, cap = 64): string[] {
  const m = /\{([^{}]*)\}|\[(\d+)-(\d+)(?::\d+)?\]|\[([a-z])-([a-z])\]/i.exec(url);
  if (!m) return [url];
  let alternatives: string[];
  if (m[1] !== undefined) alternatives = m[1].split(',');
  else if (m[2] !== undefined) {
    const lo = Number(m[2]);
    const hi = Number(m[3]);
    alternatives = [];
    for (let i = lo; i <= hi && alternatives.length < cap; i++) alternatives.push(String(i));
  } else {
    alternatives = [];
    for (let c = m[4]!.charCodeAt(0); c <= m[5]!.charCodeAt(0) && alternatives.length < cap; c++) alternatives.push(String.fromCharCode(c));
  }
  const out: string[] = [];
  for (const a of alternatives) {
    for (const u of expandUrlGlobs(url.slice(0, m.index) + a + url.slice(m.index + m[0].length), cap)) {
      out.push(u);
      if (out.length >= cap) return out;
    }
  }
  return out;
}
