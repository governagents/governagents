/**
 * The slice of DER needed for RFC 3161: encode a TimeStampReq, walk a
 * TimeStampResp down to TSTInfo. Not a general ASN.1 library.
 */

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8: 0x0c,
  SEQUENCE: 0x30,
  SET: 0x31,
  GENERALIZED_TIME: 0x18,
} as const;

export function encodeLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export function tlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeLength(value.length), value]);
}

export function derSequence(...children: Buffer[]): Buffer {
  return tlv(TAG.SEQUENCE, Buffer.concat(children));
}

export function derInteger(value: bigint | number): Buffer {
  let v = BigInt(value);
  if (v < 0n) throw new RangeError('negative integers are not needed here');
  const bytes: number[] = [];
  if (v === 0n) bytes.push(0);
  while (v > 0n) { bytes.unshift(Number(v & 0xffn)); v >>= 8n; }
  if (bytes[0]! & 0x80) bytes.unshift(0); // keep it positive
  return tlv(TAG.INTEGER, Buffer.from(bytes));
}

export function derOctetString(value: Buffer): Buffer {
  return tlv(TAG.OCTET_STRING, value);
}

export function derBoolean(value: boolean): Buffer {
  return tlv(TAG.BOOLEAN, Buffer.from([value ? 0xff : 0x00]));
}

export function derNull(): Buffer {
  return Buffer.from([TAG.NULL, 0x00]);
}

export function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number(p));
  if (parts.length < 2) throw new Error(`bad OID ${oid}`);
  const bytes: number[] = [parts[0]! * 40 + parts[1]!];
  for (const p of parts.slice(2)) {
    const chunk: number[] = [p & 0x7f];
    let v = Math.floor(p / 128);
    while (v > 0) { chunk.unshift((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
    bytes.push(...chunk);
  }
  return tlv(TAG.OID, Buffer.from(bytes));
}

export interface Tlv {
  tag: number;
  /** Full length including header. */
  totalLength: number;
  value: Buffer;
  /** True for constructed types (bit 6). */
  constructed: boolean;
}

export function readTlv(buf: Buffer, offset = 0): Tlv {
  if (offset + 2 > buf.length) throw new Error('DER: truncated header');
  const tag = buf[offset]!;
  let len = buf[offset + 1]!;
  let headerLength = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('DER: unsupported length form');
    len = 0;
    for (let i = 0; i < n; i += 1) len = len * 256 + buf[offset + 2 + i]!;
    headerLength = 2 + n;
  }
  const start = offset + headerLength;
  if (start + len > buf.length) throw new Error('DER: truncated value');
  return { tag, totalLength: headerLength + len, value: buf.subarray(start, start + len), constructed: (tag & 0x20) !== 0 };
}

/** Every child TLV of a constructed value, in order. */
export function children(value: Buffer): Tlv[] {
  const out: Tlv[] = [];
  let offset = 0;
  while (offset < value.length) {
    const t = readTlv(value, offset);
    out.push(t);
    offset += t.totalLength;
  }
  return out;
}

export function decodeOid(value: Buffer): string {
  const first = value[0]!;
  const parts = [Math.floor(first / 40), first % 40];
  let acc = 0;
  for (const b of value.subarray(1)) {
    acc = acc * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) { parts.push(acc); acc = 0; }
  }
  return parts.join('.');
}

export function decodeInteger(value: Buffer): bigint {
  let v = 0n;
  for (const b of value) v = (v << 8n) | BigInt(b);
  return v;
}

/** `YYYYMMDDHHMMSS[.fff]Z` → ISO string. */
export function decodeGeneralizedTime(value: Buffer): string {
  const s = value.toString('ascii');
  const m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,3}))?Z$/);
  if (!m) throw new Error(`DER: unsupported GeneralizedTime ${s}`);
  const ms = m[7] ? m[7].padEnd(3, '0') : '000';
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.${ms}Z`;
}
