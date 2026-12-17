/**
 * `@governagents/incidents/source-check`: the incident library's source-link check.
 *
 * Each link is tried with HEAD and, when HEAD does not answer 2xx, with GET (many sites refuse HEAD or answer it
 * differently). Redirects are followed by hand, up to a limit, so a loop or an over-long chain is reported rather
 * than followed for ever; every request has a timeout. `fetch` is injected, so the tests never reach the network.
 *
 * A link is `ok` (2xx), `blocked` (401, 403 or 429: the site refuses automated clients, so a person must open it)
 * or `broken` (any other status, a timeout, a redirect loop or limit, a network error). A broken **primary** source
 * of a **documented** incident fails the scheduled run, and a pull request fails on any broken source it adds: the fix is an archived copy as the source, or a relabel
 * when no primary source remains. The check says nothing about what a page says: `checkedAt` stays the
 * day a person last read the source and found it describes the incident, and this check never writes it.
 *
 * No Node or Bun API: only `fetch`, `AbortController` and timers.
 */
import type { Incident, IncidentSource, Provenance, SourceKind } from './types';

export type LinkStatus = 'ok' | 'blocked' | 'broken';

export interface LinkCheck {
  url: string;
  status: LinkStatus;
  /** The last HTTP status seen, when there was one. */
  httpStatus?: number;
  /** Where the redirects ended, when the link redirected. */
  finalUrl?: string;
  /** The method of the attempt the result comes from. */
  method: 'HEAD' | 'GET';
  redirects: number;
  /** Why the link is not `ok`. */
  reason?: string;
}

export type FetchLike = (url: string, init: { method: 'HEAD' | 'GET'; redirect: 'manual'; signal: AbortSignal; headers: Record<string, string> }) => Promise<Response>;

export interface LinkCheckOptions {
  fetch?: FetchLike;
  /** Per request, in milliseconds (default 15 s). */
  timeoutMs?: number;
  /** Redirects followed before the link is called broken (default 5). */
  maxRedirects?: number;
  userAgent?: string;
}

export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_USER_AGENT = 'swayantra-incident-source-check/1 (+https://governagents.io)';
const BLOCKED = new Set([401, 403, 429]);

const isRedirect = (s: number) => s === 301 || s === 302 || s === 303 || s === 307 || s === 308;

class Timeout extends Error {}

async function attempt(url: string, method: 'HEAD' | 'GET', o: Required<LinkCheckOptions>): Promise<LinkCheck> {
  const seen = new Set<string>([url]);
  let current = url;
  let redirects = 0;
  for (;;) {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let expired = false;
    const timedOut = new Promise<never>((_, reject) => {
      timer = setTimeout(() => { expired = true; reject(new Timeout()); controller.abort(); }, o.timeoutMs);
    });
    let res: Response;
    try {
      res = await Promise.race([o.fetch(current, { method, redirect: 'manual', signal: controller.signal, headers: { 'user-agent': o.userAgent, accept: '*/*' } }), timedOut]);
    } catch (e) {
      const reason = expired || e instanceof Timeout ? `timeout after ${o.timeoutMs} ms` : `network error: ${e instanceof Error ? e.message : String(e)}`;
      return { url, status: 'broken', method, redirects, reason, ...(redirects ? { finalUrl: current } : {}) };
    } finally {
      clearTimeout(timer);
    }
    // the body is never read: a GET only needs the status
    void res.body?.cancel().catch(() => {});
    if (isRedirect(res.status)) {
      const location = res.headers.get('location');
      if (!location) return { url, status: 'broken', httpStatus: res.status, method, redirects, reason: `HTTP ${res.status} with no Location` };
      const next = new URL(location, current).toString();
      if (seen.has(next)) return { url, status: 'broken', httpStatus: res.status, method, redirects: redirects + 1, finalUrl: next, reason: 'redirect loop' };
      if (redirects >= o.maxRedirects) return { url, status: 'broken', httpStatus: res.status, method, redirects, finalUrl: current, reason: `more than ${o.maxRedirects} redirects` };
      seen.add(next);
      current = next;
      redirects += 1;
      continue;
    }
    const base = { url, httpStatus: res.status, method, redirects, ...(redirects ? { finalUrl: current } : {}) };
    if (res.status >= 200 && res.status < 300) return { ...base, status: 'ok' };
    if (BLOCKED.has(res.status)) return { ...base, status: 'blocked', reason: `HTTP ${res.status}: the site refuses automated clients; open it in a browser` };
    return { ...base, status: 'broken', reason: `HTTP ${res.status}` };
  }
}

/** HEAD, then GET when HEAD does not answer 2xx; the GET's result stands. */
export async function checkLink(url: string, options: LinkCheckOptions = {}): Promise<LinkCheck> {
  const o: Required<LinkCheckOptions> = {
    fetch: options.fetch ?? ((u, init) => fetch(u, init)),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    maxRedirects: options.maxRedirects ?? DEFAULT_MAX_REDIRECTS,
    userAgent: options.userAgent ?? DEFAULT_USER_AGENT,
  };
  const head = await attempt(url, 'HEAD', o);
  if (head.status === 'ok') return head;
  return attempt(url, 'GET', o);
}

// ---------------------------------------------------------------------------------------------
// The library
// ---------------------------------------------------------------------------------------------

export interface SourceCheckResult extends LinkCheck {
  incident: string;
  provenance: Provenance;
  kind: SourceKind;
  /** The day a person last read the source, unchanged by this check. */
  checkedAt?: string;
  /** Fails the run: on the schedule, a broken primary source of a documented incident; on a pull request, any broken source it adds. */
  failing: boolean;
}

export interface SourceCheckReport {
  format: 1;
  kind: 'incident-source-check';
  at: string;
  /** `all` on the schedule; `changed` on a pull request (only its new or changed sources). */
  scope: 'all' | 'changed';
  results: SourceCheckResult[];
  counts: Record<LinkStatus, number>;
  /** The results with `failing` set. */
  failures: SourceCheckResult[];
}

type SourceLink = Pick<IncidentSource, 'url' | 'kind' | 'checkedAt'>;
type SourceRecord = Pick<Incident, 'id' | 'provenance'> & { sources?: readonly SourceLink[] };

export interface SourceRef { incident: string; provenance: Provenance; source: SourceLink }

export function librarySources(incidents: readonly SourceRecord[]): SourceRef[] {
  return incidents.flatMap((i) => (i.sources ?? []).map((source) => ({ incident: i.id, provenance: i.provenance, source })));
}

/** The sources `head` cites that `base` did not cite for the same incident, or cited with another kind (a pull request's changes). */
export function changedSources(base: readonly SourceRecord[], head: readonly SourceRecord[]): SourceRef[] {
  const before = new Set(librarySources(base).map((r) => `${r.incident}\n${r.source.url}\n${r.source.kind}`));
  return librarySources(head).filter((r) => !before.has(`${r.incident}\n${r.source.url}\n${r.source.kind}`));
}

export interface CheckSourcesOptions extends LinkCheckOptions {
  scope?: 'all' | 'changed';
  /** Links checked at once (default 4). */
  concurrency?: number;
  now?: () => Date;
}

export async function checkSources(refs: readonly SourceRef[], options: CheckSourcesOptions = {}): Promise<SourceCheckReport> {
  // each URL once, however many incidents cite it
  const urls = [...new Set(refs.map((r) => r.source.url))];
  const byUrl = new Map<string, LinkCheck>();
  let next = 0;
  const worker = async () => {
    while (next < urls.length) {
      const url = urls[next++]!;
      byUrl.set(url, await checkLink(url, options));
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(options.concurrency ?? 4, urls.length)) }, worker));
  const scope = options.scope ?? 'all';
  const results: SourceCheckResult[] = refs.map((r) => {
    const link = byUrl.get(r.source.url)!;
    return {
      ...link, incident: r.incident, provenance: r.provenance, kind: r.source.kind,
      ...(r.source.checkedAt ? { checkedAt: r.source.checkedAt } : {}),
      failing: link.status === 'broken' && (scope === 'changed' || (r.provenance === 'documented' && r.source.kind === 'primary')),
    };
  });
  const counts: Record<LinkStatus, number> = { ok: 0, blocked: 0, broken: 0 };
  for (const r of results) counts[r.status] += 1;
  return { format: 1, kind: 'incident-source-check', at: (options.now?.() ?? new Date()).toISOString(), scope, results, counts, failures: results.filter((r) => r.failing) };
}

/** One line per source that is not `ok`, failures first. */
export function sourceCheckText(report: SourceCheckReport): string[] {
  const c = report.counts;
  const lines = [`incident sources (${report.scope}): ${c.ok} ok, ${c.blocked} blocked, ${c.broken} broken; ${report.failures.length} failing`];
  const order = (r: SourceCheckResult) => (r.failing ? 0 : r.status === 'broken' ? 1 : 2);
  for (const r of [...report.results].filter((x) => x.status !== 'ok').sort((a, b) => order(a) - order(b))) {
    lines.push(`  ${r.failing ? 'FAIL' : r.status === 'broken' ? 'broken' : 'blocked'} ${r.incident} (${r.provenance}, ${r.kind}) ${r.url}: ${r.reason ?? r.status}${r.checkedAt ? `; last read ${r.checkedAt}` : ''}`);
  }
  return lines;
}
