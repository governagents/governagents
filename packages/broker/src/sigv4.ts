/** AWS Signature Version 4: STS and IAM calls, presigned URLs, and the proxy's verify and re-sign. */
import * as crypto from 'node:crypto';

const hex = (b: Buffer) => b.toString('hex');
const sha256 = (s: string | Buffer) => hex(crypto.createHash('sha256').update(s).digest());
const hmac = (key: Buffer | string, data: string) => crypto.createHmac('sha256', key).update(data, 'utf8').digest();

export interface SigV4Input {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | Uint8Array;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  region: string;
  service: string;
  /** ISO basic, e.g. 20150830T123600Z. Defaults to now. */
  amzDate?: string;
  /** The hashed payload, sent as signed; sha256 of the body by default. */
  payloadHash?: string;
}

export function amzDateNow(d: Date = new Date()): string {
  return d.toISOString().replace(/[:-]|\.\d{3}/g, '');
}

export function signingKey(secretAccessKey: string, date: string, region: string, service: string): Buffer {
  const kDate = hmac(`AWS4${secretAccessKey}`, date);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

/** RFC 3986 encoding, as SigV4 canonicalizes query names and values (unreserved: A–Z a–z 0–9 - _ . ~). */
export function awsUriEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

export interface PresignV4Input {
  method: string;
  url: string;
  /** Headers the request will carry, all signed (host is added). */
  headers?: Record<string, string>;
  accessKeyId: string;
  secretAccessKey: string;
  /** Added to the query before signing (`X-Amz-Security-Token`). */
  sessionToken?: string;
  region: string;
  service: string;
  /** `X-Amz-Expires`, in seconds. */
  expiresSeconds: number;
  amzDate?: string;
  /** The hashed payload; the empty body's hash by default (S3 presigns use `UNSIGNED-PAYLOAD`). */
  payloadHash?: string;
}

/**
 * SigV4 with the signature in the query string (IAM User Guide, "Create a signed AWS API request": the
 * `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders`, `X-Amz-Security-Token`
 * and `X-Amz-Signature` parameters). Returns the presigned URL.
 */
export function presignV4(input: PresignV4Input): string {
  const url = new URL(input.url);
  const amzDate = input.amzDate ?? amzDateNow();
  const date = amzDate.slice(0, 8);
  const scope = `${date}/${input.region}/${input.service}/aws4_request`;
  const headers: Record<string, string> = { ...Object.fromEntries(Object.entries(input.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v.trim()])), host: url.host };
  const signedHeaders = Object.keys(headers).sort().join(';');
  url.searchParams.set('X-Amz-Algorithm', 'AWS4-HMAC-SHA256');
  url.searchParams.set('X-Amz-Credential', `${input.accessKeyId}/${scope}`);
  url.searchParams.set('X-Amz-Date', amzDate);
  url.searchParams.set('X-Amz-Expires', String(input.expiresSeconds));
  url.searchParams.set('X-Amz-SignedHeaders', signedHeaders);
  if (input.sessionToken) url.searchParams.set('X-Amz-Security-Token', input.sessionToken);
  const query = [...url.searchParams.entries()].map(([k, v]) => [awsUriEncode(k), awsUriEncode(v)] as const)
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0)).map(([k, v]) => `${k}=${v}`).join('&');
  const canonicalHeaders = signedHeaders.split(';').map((k) => `${k}:${headers[k]!.replace(/\s+/g, ' ')}\n`).join('');
  const canonicalRequest = [input.method.toUpperCase(), url.pathname || '/', query, canonicalHeaders, signedHeaders, input.payloadHash ?? sha256('')].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n');
  const signature = hex(hmac(signingKey(input.secretAccessKey, date, input.region, input.service), stringToSign));
  return `${url.origin}${url.pathname}?${query}&X-Amz-Signature=${signature}`;
}

/** The canonical query string: every name and value URI-encoded, sorted by encoded name and then value. */
export function canonicalAwsQuery(search: string): string {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (!raw) return '';
  return raw.split('&').filter(Boolean).map((pair) => {
    const at = pair.indexOf('=');
    const [k, v] = at < 0 ? [pair, ''] : [pair.slice(0, at), pair.slice(at + 1)];
    return [awsUriEncode(decodeURIComponent(k)), awsUriEncode(decodeURIComponent(v))] as const;
  }).sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0)).map(([k, v]) => `${k}=${v}`).join('&');
}

/** A canonical header value: leading and trailing spaces removed, sequential spaces collapsed to one. */
export function canonicalHeaderValue(value: string): string {
  return value.trim().replace(/\s+/g, ' ');
}

export interface CanonicalRequestParts {
  method: string;
  /** Already encoded as the service expects (S3 once, other services twice). */
  canonicalUri: string;
  canonicalQuery: string;
  /** Lower-case names to the values to sign. */
  headers: Readonly<Record<string, string>>;
  signedHeaders: readonly string[];
  payloadHash: string;
}

/** Signature Version 4 over one canonical request (IAM User Guide, "Create a signed AWS API request"). */
export function sigV4Sign(parts: CanonicalRequestParts, secretAccessKey: string, amzDate: string, region: string, service: string) {
  const date = amzDate.slice(0, 8);
  const canonicalHeaders = parts.signedHeaders.map((k) => `${k}:${canonicalHeaderValue(parts.headers[k] ?? '')}\n`).join('');
  const canonicalRequest = [parts.method.toUpperCase(), parts.canonicalUri, parts.canonicalQuery, canonicalHeaders, parts.signedHeaders.join(';'), parts.payloadHash].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n');
  const signature = hex(hmac(signingKey(secretAccessKey, date, region, service), stringToSign));
  return { canonicalRequest, stringToSign, signature, scope };
}

export function payloadSha256(body: string | Uint8Array): string {
  return sha256(typeof body === 'string' ? body : Buffer.from(body.buffer, body.byteOffset, body.byteLength));
}

/** Returns the headers to send (input headers plus host, x-amz-date, x-amz-security-token, authorization). */
export function signV4(input: SigV4Input): { headers: Record<string, string>; canonicalRequest: string; stringToSign: string; signature: string } {
  const url = new URL(input.url);
  const amzDate = input.amzDate ?? amzDateNow();
  const headers: Record<string, string> = { ...Object.fromEntries(Object.entries(input.headers).map(([k, v]) => [k.toLowerCase(), v.trim()])), host: url.host, 'x-amz-date': amzDate };
  if (input.sessionToken) headers['x-amz-security-token'] = input.sessionToken;
  const signedHeaderNames = Object.keys(headers).sort();
  const { canonicalRequest, stringToSign, signature, scope } = sigV4Sign({
    method: input.method, canonicalUri: url.pathname || '/', canonicalQuery: canonicalAwsQuery(url.search), headers, signedHeaders: signedHeaderNames,
    payloadHash: input.payloadHash ?? payloadSha256(input.body),
  }, input.secretAccessKey, amzDate, input.region, input.service);
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, SignedHeaders=${signedHeaderNames.join(';')}, Signature=${signature}`;
  return { headers, canonicalRequest, stringToSign, signature };
}
