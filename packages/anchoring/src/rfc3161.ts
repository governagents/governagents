/**
 * RFC 3161 time-stamping: build a TimeStampReq over a hash, submit it to a
 * TSA, and read the TSTInfo (generation time, imprint, serial) back out of
 * the TimeStampResp. The CMS signature over the token is verified by the
 * TSA's certificate chain, which the offline CLI hands to `openssl ts -verify`;
 * what this module checks is that the token commits to *our* digest.
 */
import * as crypto from 'node:crypto';
import { TAG, children, decodeGeneralizedTime, decodeInteger, decodeOid, derBoolean, derInteger, derNull, derOctetString, derOid, derSequence, readTlv } from './der';

export const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
export const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
export const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';

export function buildTimeStampReq(hashHex: string, nonce: bigint = BigInt('0x' + crypto.randomBytes(8).toString('hex'))): Buffer {
  const messageImprint = derSequence(derSequence(derOid(OID_SHA256), derNull()), derOctetString(Buffer.from(hashHex, 'hex')));
  return derSequence(derInteger(1), messageImprint, derInteger(nonce), derBoolean(true));
}

export interface TstInfo {
  version: number;
  policyOid: string;
  hashAlgorithmOid: string;
  messageImprintHex: string;
  serialNumber: string;
  genTime: string;
  nonce: string | null;
}

export interface TimeStampResponse {
  status: number;
  statusText: string;
  failInfo: string | null;
  token: Buffer | null;
  tstInfo: TstInfo | null;
}

const PKI_STATUS: Record<number, string> = { 0: 'granted', 1: 'grantedWithMods', 2: 'rejection', 3: 'waiting', 4: 'revocationWarning', 5: 'revocationNotification' };

/** TSTInfo from a bare TimeStampToken (ContentInfo). */
export function parseTimeStampToken(token: Buffer): TstInfo {
  const contentInfo = children(readTlv(token).value);
  if (contentInfo.length < 2 || decodeOid(contentInfo[0]!.value) !== OID_SIGNED_DATA) throw new Error('RFC 3161: token is not CMS SignedData');
  const signedData = children(readTlv(contentInfo[1]!.value).value); // [0] EXPLICIT → SEQUENCE
  // SignedData: version, digestAlgorithms, encapContentInfo, ...
  const encap = children(signedData[2]!.value);
  if (decodeOid(encap[0]!.value) !== OID_TST_INFO) throw new Error('RFC 3161: encapsulated content is not TSTInfo');
  const eContent = readTlv(encap[1]!.value); // [0] EXPLICIT → OCTET STRING
  const tst = children(readTlv(eContent.value).value);
  const version = Number(decodeInteger(tst[0]!.value));
  const policyOid = decodeOid(tst[1]!.value);
  const imprint = children(tst[2]!.value);
  const hashAlgorithmOid = decodeOid(children(imprint[0]!.value)[0]!.value);
  const messageImprintHex = imprint[1]!.value.toString('hex');
  const serialNumber = decodeInteger(tst[3]!.value).toString();
  const genTime = decodeGeneralizedTime(tst[4]!.value);
  let nonce: string | null = null;
  for (const t of tst.slice(5)) if (t.tag === TAG.INTEGER) nonce = decodeInteger(t.value).toString();
  return { version, policyOid, hashAlgorithmOid, messageImprintHex, serialNumber, genTime, nonce };
}

export function parseTimeStampResp(der: Buffer): TimeStampResponse {
  const resp = children(readTlv(der).value);
  const statusInfo = children(resp[0]!.value);
  const status = Number(decodeInteger(statusInfo[0]!.value));
  let failInfo: string | null = null;
  for (const t of statusInfo.slice(1)) if (t.tag === 0x03) failInfo = t.value.toString('hex');
  const tokenTlv = resp[1];
  if (!tokenTlv) return { status, statusText: PKI_STATUS[status] ?? String(status), failInfo, token: null, tstInfo: null };
  const outer = readTlv(der);
  const headerLength = outer.totalLength - outer.value.length;
  const tokenStart = headerLength + resp[0]!.totalLength;
  const token = Buffer.from(der.subarray(tokenStart, tokenStart + tokenTlv.totalLength));
  return { status, statusText: PKI_STATUS[status] ?? String(status), failInfo, token, tstInfo: parseTimeStampToken(token) };
}

export interface RequestTimestampInput {
  tsaUrl: string;
  hashHex: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export interface Rfc3161Receipt {
  method: 'rfc3161';
  tsaUrl: string;
  /** Base64 DER TimeStampToken (ContentInfo), what `openssl ts -verify -in` reads. */
  tokenBase64: string;
  genTime: string;
  serialNumber: string;
  policyOid: string;
  messageImprintHex: string;
}

/** Submit the digest and return a receipt whose token commits to exactly that digest. */
export async function requestTimestamp(input: RequestTimestampInput): Promise<Rfc3161Receipt> {
  const nonce = BigInt('0x' + crypto.randomBytes(8).toString('hex'));
  const req = buildTimeStampReq(input.hashHex, nonce);
  const res = await (input.fetchImpl ?? fetch)(input.tsaUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply' },
    body: new Uint8Array(req),
    signal: AbortSignal.timeout(input.timeoutMs ?? 15_000),
  });
  if (!res.ok) throw new Error(`TSA ${input.tsaUrl} answered HTTP ${res.status}`);
  const der = Buffer.from(await res.arrayBuffer());
  const parsed = parseTimeStampResp(der);
  if (parsed.status > 1 || !parsed.token || !parsed.tstInfo) throw new Error(`TSA refused: ${parsed.statusText}${parsed.failInfo ? ` (failInfo ${parsed.failInfo})` : ''}`);
  if (parsed.tstInfo.messageImprintHex !== input.hashHex.toLowerCase()) throw new Error('TSA token imprint does not match the submitted digest');
  if (parsed.tstInfo.nonce !== null && parsed.tstInfo.nonce !== nonce.toString()) throw new Error('TSA token nonce does not match the request');
  return {
    method: 'rfc3161',
    tsaUrl: input.tsaUrl,
    tokenBase64: parsed.token.toString('base64'),
    genTime: parsed.tstInfo.genTime,
    serialNumber: parsed.tstInfo.serialNumber,
    policyOid: parsed.tstInfo.policyOid,
    messageImprintHex: parsed.tstInfo.messageImprintHex,
  };
}

/** Offline check: the stored token commits to `expectedHashHex`. Signature/chain checks are `openssl ts -verify`'s job. */
export function verifyRfc3161Receipt(receipt: Rfc3161Receipt, expectedHashHex: string): { ok: boolean; reason?: string; genTime?: string } {
  let info: TstInfo;
  try {
    info = parseTimeStampToken(Buffer.from(receipt.tokenBase64, 'base64'));
  } catch (err) {
    return { ok: false, reason: `token unparseable: ${(err as Error).message}` };
  }
  if (info.hashAlgorithmOid !== OID_SHA256) return { ok: false, reason: `unexpected hash algorithm ${info.hashAlgorithmOid}` };
  if (info.messageImprintHex !== expectedHashHex.toLowerCase()) return { ok: false, reason: 'token imprint does not match the Merkle root' };
  if (info.genTime !== receipt.genTime) return { ok: false, reason: 'receipt genTime differs from the token' };
  return { ok: true, genTime: info.genTime };
}

/**
 * Test helper: a syntactically valid TimeStampResp for a digest, unsigned
 * (empty signerInfos). Lets the parser and the worker be exercised without
 * a TSA; a real deployment points ANCHOR_TSA_URL at one.
 */
export function buildUnsignedTimeStampResp(hashHex: string, opts: { genTime?: Date; serial?: bigint; nonce?: bigint; status?: number } = {}): Buffer {
  const genTime = (opts.genTime ?? new Date()).toISOString().replace(/[-:T]/g, '').replace(/\.\d{3}Z$/, 'Z');
  const tstInfo = derSequence(
    derInteger(1),
    derOid('1.3.6.1.4.1.99999.1'),
    derSequence(derSequence(derOid(OID_SHA256), derNull()), derOctetString(Buffer.from(hashHex, 'hex'))),
    derInteger(opts.serial ?? 1n),
    Buffer.concat([Buffer.from([TAG.GENERALIZED_TIME]), Buffer.from([genTime.length]), Buffer.from(genTime, 'ascii')]),
    ...(opts.nonce !== undefined ? [derInteger(opts.nonce)] : []),
  );
  const encap = derSequence(derOid(OID_TST_INFO), Buffer.concat([Buffer.from([0xa0]), lengthOf(derOctetString(tstInfo)), derOctetString(tstInfo)]));
  const signedData = derSequence(derInteger(3), Buffer.from([TAG.SET, 0x00]), encap, Buffer.from([TAG.SET, 0x00]));
  const contentInfo = derSequence(derOid(OID_SIGNED_DATA), Buffer.concat([Buffer.from([0xa0]), lengthOf(signedData), signedData]));
  const status = opts.status ?? 0;
  const statusInfo = derSequence(derInteger(status));
  // A TSA omits the token on rejection.
  return status > 1 ? derSequence(statusInfo) : derSequence(statusInfo, contentInfo);
}

function lengthOf(b: Buffer): Buffer {
  // re-export of encodeLength without importing the name twice
  const n = b.length;
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
