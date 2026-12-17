/**
 * Egress request validation and resource shaping (moved here from
 * @swayantra/mcp-gateway so the open-source proxy shares it).
 *
 * The guard is about the URL, not the network: private, link-local and every
 * other non-public IPv4 literal is refused (the one address list in
 * ./address, shared with the outbound destination guard), local and metadata
 * names are refused with or without a trailing dot, credentials in the
 * URL are refused, only http(s) is forwarded. It resolves no DNS: a name that
 * resolves to a private address is not refused here. A deployment that must
 * stop DNS rebinding pins egress at the network layer as well. Outbound
 * integrations use `@swayantra/policy/destination` instead, which resolves,
 * pins and re-checks redirects.
 *
 * The resource's
 * `actionClass` still comes from the method alone: the classify step
 * moves it to `deriveActionClass`, with the behaviour-snapshot window for
 * existing tenants.
 */
import { classifyAddress, ipFamily } from './address';
import { CLASSIFIER_VERSION } from './commands';
import { emptyClassifierOutput, type ClassifierOutput } from './contract';
import { HTTP_CLASSIFY_MAX_BODY, classifyHttpMethod, classifyHttpRequest } from './verbs';

export const EGRESS_MAX_BODY_BYTES = 5 * 1024 * 1024;
export const EGRESS_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
export const EGRESS_TIMEOUT_MS = 30_000;
export const EGRESS_HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length']);
export const EGRESS_RESPONSE_HEADERS = ['content-type', 'content-length', 'etag', 'last-modified', 'cache-control', 'x-request-id', 'x-ratelimit-remaining', 'retry-after', 'location'];

export interface EgressRequest {
  method: string;
  url: string;
  headers?: Record<string, string>;
  /** UTF-8 body text, or base64 when `bodyEncoding` is `base64`. */
  body?: string | null;
  bodyEncoding?: 'utf8' | 'base64';
  /** 7.3.4: a hook-opened injection lease; never forwarded or included in evidence. */
  leaseNonce?: string;
  leaseArgv?: string[];
}

/** `limit` is set when the body passed the limit in force (in bytes), so the caller can name its own setting. */
export type EgressValidation = { ok: true; url: URL; method: string } | { ok: false; reason: string; limit?: number };

/** An IPv4 literal host (the URL parser has already normalised decimal, octal and hex forms) that is not public. */
function isRefusedIpv4Literal(host: string): boolean {
  return ipFamily(host) === 4 && classifyAddress(host) !== 'public';
}

/**
 * `maxBodyBytes`: the largest body allowed (the hosted gateway passes the operator's `egressMaxBodyBytes`); the built-in
 * `EGRESS_MAX_BODY_BYTES` when left out.
 */
export function validateEgressRequest(req: EgressRequest, opts: { maxBodyBytes?: number } = {}): EgressValidation {
  const method = (req.method ?? 'GET').toUpperCase();
  if (!/^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(method)) return { ok: false, reason: `unsupported method ${method}` };
  let url: URL;
  try {
    url = new URL(req.url);
  } catch {
    return { ok: false, reason: 'url is not absolute' };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { ok: false, reason: `unsupported scheme ${url.protocol}` };
  if (url.username || url.password) return { ok: false, reason: 'credentials in the URL are not allowed' };
  // The URL parser keeps a trailing dot on a name (`localhost.`, `metadata.google.internal.`) and
  // the resolver ignores it, so the name checks run without it.
  const host = url.hostname.toLowerCase().replace(/\.+$/, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || host === '0.0.0.0') return { ok: false, reason: 'local targets are not allowed' };
  if (host.startsWith('[') || host.includes(':')) return { ok: false, reason: 'IPv6 literals are not allowed' };
  if (isRefusedIpv4Literal(host)) return { ok: false, reason: 'private network targets are not allowed' };
  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === 'metadata.goog') return { ok: false, reason: 'cloud metadata endpoints are not allowed' };
  const maxBodyBytes = opts.maxBodyBytes ?? EGRESS_MAX_BODY_BYTES;
  if (req.body && new TextEncoder().encode(req.body).length > maxBodyBytes) return { ok: false, reason: 'request body too large', limit: maxBodyBytes };
  return { ok: true, url, method };
}

/**
 * The request body as text for classification: a UTF-8 body as given, a
 * base64 body decoded when it is valid UTF-8 (cut at `HTTP_CLASSIFY_MAX_BODY`),
 * otherwise `null`. Never throws.
 */
export function egressBodyText(req: Pick<EgressRequest, 'body' | 'bodyEncoding'>): string | null {
  if (req.body == null || req.body === '') return null;
  if (req.bodyEncoding !== 'base64') return req.body;
  try {
    const b64 = req.body.replace(/\s+/g, '');
    const cut = b64.slice(0, Math.ceil((HTTP_CLASSIFY_MAX_BODY * 4) / 3 / 4) * 4);
    const bin = atob(cut);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder('utf-8', { fatal: cut.length === b64.length }).decode(bytes);
  } catch {
    return null;
  }
}

/** The classifier contract attributes of an egress request (`op`, `command`, `file`, `classifierVersion`), every field set. */
export function egressContractAttributes(url: URL, method: string, body?: string | null): ClassifierOutput {
  const http = classifyHttpRequest({ method, url, body });
  const out = emptyClassifierOutput();
  out.op = 'http.request';
  out.command.riskIds = http.riskIds;
  out.command.http = { method: http.method, host: http.host, path: http.path, graphqlOperations: http.graphqlOperations };
  out.classifierVersion = CLASSIFIER_VERSION;
  return out;
}

/** The egress resource. Pass the body (`egressBodyText`) so GraphQL operations and body-dependent vendor rules are seen. */
export function egressResourceFor(url: URL, method: string, body?: string | null) {
  const host = url.hostname.toLowerCase();
  const cls = classifyHttpMethod(method);
  return {
    toolId: `egress:${host}`,
    serverName: 'egress',
    toolName: `${method} ${host}`,
    actionClass: cls.actionClass,
    riskStatus: 'classified',
    kind: 'egress' as const,
    attributes: {
      host,
      method,
      path: url.pathname,
      scheme: url.protocol.replace(':', ''),
      port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
      ...egressContractAttributes(url, method, body),
    },
  };
}
