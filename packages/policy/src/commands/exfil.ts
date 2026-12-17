/**
 * `risk.exfil`: does this call send data out?.
 *
 * `exfilSourcesOf(call, rules, classification)` judges one call by itself (the session is not read here; the `risk.private` and `risk.untrusted` are the session's, in `../session.ts`). Each source is a kind and a
 * reference that names where, never what:
 *   - `network-send`: a shell command that sends (`shellNetworkSend`: an HTTP request with a body, a method other
 *     than GET, HEAD or OPTIONS, a query string or an encoded-looking path; `ssh`, `scp`, `rsync`, `nc` and the
 *     other send programs; `git push`; `gh` writes; uploads; inline interpreter code that reaches the network;
 *     the classifier's `secrets.exfil` and `network.tunnel`), a web fetch whose URL carries data, an MCP fetch,
 *     browser or HTTP tool given such a URL or a body, an MCP tool whose verb sends to people
 *     (`send_message`, `post_*`, `publish`, `upload`, `share`, `reply`, `email`; `classifyToolByVerb`'s
 *     customer-facing and bulk-send classes), and an egress request that is not a plain GET;
 *   - `public-write`: an MCP write to a public target (`public: true`, `visibility: public`), `gh repo create
 *     --public`, `gh gist create --public`, `gh repo edit --visibility public`, and package publishes
 *     (`npm publish`, `cargo publish`, `twine upload`, …);
 *   - `cross-repo-write`: an MCP write to a repository other than the session's (when it is known), or a pull
 *     request whose `head` names another owner than its target (`acme:leak` into `public-org/site`);
 *   - `user-visible-write`: a SQL write (`INSERT`, `UPDATE`, `MERGE`, `COPY … FROM`, over MCP or a database
 *     client) into a table in `userVisibleTargets`, or an MCP tool in it (`<server>/<tool>`, `*` for any server);
 *   - `dns`: a lookup (`ping`, `dig`, `nslookup`, `host`, …) of a high-entropy name (`isHighEntropyName`), or a
 *     request to one (shell HTTP, web fetch, MCP fetch, egress). The reference keeps only the registrable domain
 *     (`*.example.net`), because the subdomain is the data.
 *
 * These are heuristics over what a call says, not a guarantee (`docs/dev/prompt-injection.md`): a send hidden
 * inside a script the classifier cannot read is `shell.opaque`, not an exfil source here, and a GET whose URL
 * carries copied data in a short, name-like form is not seen.
 *
 * the taint rule (`../session.ts`) uses the same send rules (`shellNetworkSend`, `urlCarriesData`,
 * `isMcpFetchTool`, `mcpRequestUrl`), moved here so both read one copy.
 *
 * Pure: imports only this directory and `../verbs` (through `./http`), so `@swayantra/policy/commands` stays free
 * of Cedar.
 */
import { secretLookingEnvName } from './safe-env';
import type { ClassifierOutput, ToolFamily } from '../contract';
import { classifyToolByVerb } from '../verbs';
import { classifyHttpCommand, DNS_LOOKUP_PROGRAMS, isHighEntropyName, pathLooksEncoded } from './http';
import { normalise, type NormalisedCommand, type NormalisedSegment } from './normalise';
import { parseCommand } from './parse';
import { isMcpWriteToolName, isPublicMcpTarget, mcpSqlOf, mcpTargetRepo } from './session-risks';
import { databaseCommandTables, sqlTableAccess } from './sql';

/** What makes a call an exfil source. */
export const EXFIL_SOURCE_KINDS = ['network-send', 'public-write', 'cross-repo-write', 'user-visible-write', 'dns'] as const;
export type ExfilSourceKind = (typeof EXFIL_SOURCE_KINDS)[number];

/** One reason the call sends data out. `ref` names where (a tool, a host, a table), never content. */
export interface ExfilSource {
  kind: ExfilSourceKind;
  ref: string;
}

/** A governed call, as the exfil rules read it: a hook or MCP call (`SessionCall`'s shape), or an egress request. */
export interface ExfilCall {
  family: ToolFamily | 'egress';
  /** The runtime's raw tool name (`Bash`, `WebFetch`, `mcp__github__create_issue`; `http.request` for egress). */
  toolName: string;
  mcpServer?: string;
  mcpTool?: string;
  /** For egress: `{ method, url, body?, headers? }`, as the egress route passes them. */
  args: Readonly<Record<string, unknown>>;
  /** For the shell family: the command as received (its text or argv). */
  command?: string | readonly string[] | null;
}

/** The tenant's part (`tenants.settings.taint`, `packages/tenant/src/session-taint.ts`). */
export interface ExfilRules {
  /** Tables and MCP tools other people can see: a table name, or `<server>/<tool>` (`*` for any server). */
  userVisibleTargets?: readonly string[];
  /** The repository the session works in (`owner/name`), when known. */
  repo?: string;
}

/** At most this many sources per call. */
export const EXFIL_SOURCES_MAX = 8;
/** A reference longer than this is cut. */
export const EXFIL_REF_MAX = 160;

const cut = (s: string) => (s.length > EXFIL_REF_MAX ? s.slice(0, EXFIL_REF_MAX) : s);

// ---------------------------------------------------------------------------
// Hosts and URLs
// ---------------------------------------------------------------------------

const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0)$/i;

/** A loopback host (`localhost`, `127.x.x.x`, `::1`, `0.0.0.0`). */
export function isLoopbackHost(host: string): boolean {
  return LOOPBACK.test(host);
}

/** The lower-case host of a URL (a bare `host/path` counts as https), or `""`. Never throws. */
export function hostOfUrl(url: unknown): string {
  if (typeof url !== 'string' || !url) return '';
  try {
    return new URL(url.includes('://') ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return '';
  }
}

const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'ne', 'or', 'go']);

/** `a.b.example.co.uk` gives `example.co.uk`; a name of two labels or fewer is itself. */
function registrableDomain(host: string): string {
  const labels = host.replace(/\.+$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const last = labels[labels.length - 1]!;
  const n = last.length === 2 && SECOND_LEVEL.has(labels[labels.length - 2]!.toLowerCase()) ? 3 : 2;
  return labels.slice(-n).join('.');
}

/** A host as a reference: a high-entropy name keeps only its registrable domain (`*.example.net`), because its subdomain is the data. */
export function exfilHostRef(host: string): string {
  const h = host.toLowerCase();
  if (!h) return 'unresolved';
  return cut(isHighEntropyName(h) ? `*.${registrableDomain(h)}` : h);
}

/** A URL that can carry data on a GET: a query string, or a path segment that looks encoded (`pathLooksEncoded`). */
export function urlCarriesData(url: string): boolean {
  const q = url.indexOf('?');
  if (q >= 0 && q < url.length - 1 && url[q + 1] !== '#') return true;
  let path = '';
  try {
    path = new URL(url.includes('://') ? url : `https://${url}`).pathname;
  } catch {
    path = url.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '').replace(/[?#].*$/, '');
  }
  return pathLooksEncoded(path);
}

// ---------------------------------------------------------------------------
// Shell sends (the rule, moved here)
// ---------------------------------------------------------------------------

/** Programs that send data to another machine. */
const SEND_PROGRAMS: ReadonlySet<string> = new Set(['ssh', 'scp', 'sftp', 'rsync', 'ftp', 'tftp', 'telnet', 'nc', 'ncat', 'netcat', 'socat', 'mail', 'mailx', 'sendmail', 'mutt']);
/** Subcommands that send, for programs that mostly work locally. */
const SEND_SUBCOMMANDS: Readonly<Record<string, ReadonlySet<string>>> = {
  git: new Set(['push', 'send-email']),
  npm: new Set(['publish']),
  pnpm: new Set(['publish']),
  yarn: new Set(['publish', 'npm publish']),
  docker: new Set(['push']),
  podman: new Set(['push']),
  cargo: new Set(['publish']),
  gem: new Set(['push']),
  twine: new Set(['upload']),
};
/** `gh <noun> <verb>` that writes somewhere other people read. */
const GH_WRITES: Readonly<Record<string, ReadonlySet<string>>> = {
  issue: new Set(['create', 'comment', 'edit', 'close', 'reopen', 'transfer', 'develop']),
  pr: new Set(['create', 'comment', 'edit', 'merge', 'review', 'close', 'reopen', 'ready']),
  gist: new Set(['create', 'edit']),
  release: new Set(['create', 'upload', 'edit']),
  repo: new Set(['create', 'edit', 'fork', 'rename']),
  discussion: new Set(['create', 'comment']),
  secret: new Set(['set']),
  variable: new Set(['set']),
};
const GH_API_SEND_FLAGS = ['-f', '-F', '--field', '--raw-field', '--input'];
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', '']);
/**
 * Inline interpreter code (`python -c`, `node -e`, …) that reaches the network: a URL, or a network
 * library or socket. What it sends is not read, so in a tainted session it counts as a send.
 */
const NETWORK_CODE = /\b(?:https?|wss?|ftp):\/\/|\burlopen\b|\burllib\b|\brequests\s*\.|\bhttpx\b|\baiohttp\b|\bhttp\.client\b|\bsocket\b|\bfetch\s*\(|\b(?:https?|net|dgram|tls)\s*\.\s*(?:request|get|connect|createConnection)\b|\brequire\s*\(\s*['"](?:https?|net|dgram|tls|axios|node-fetch|undici)['"]|\baxios\b|\bundici\b|Net::HTTP|\bopen-uri\b|\bLWP\b|IO::Socket|HTTP::Tiny/i;

/** gh's noun and verb without its global repository option (`gh -R owner/repo pr create`), and whether that option was given. */
export function ghNounVerb(args: readonly string[]): { noun: string; verb: string; otherRepo: boolean } {
  const words: string[] = [];
  let otherRepo = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '-R' || a === '--repo') { otherRepo = true; i++; continue; }
    if (a.startsWith('--repo=') || /^-R./.test(a)) { otherRepo = true; continue; }
    words.push(a);
  }
  const [noun = '', verb = ''] = words.filter((w) => !w.startsWith('-'));
  return { noun, verb, otherRepo };
}

function ghSend(seg: { operands: string[]; args: string[]; envPrefixNames?: readonly string[] }): boolean {
  const { noun, verb, otherRepo } = ghNounVerb(seg.args);
  // Opening a pull request on the repository the agent works in is ordinary work,
  // not a send. Another repository (`-R`/`--repo`, or `GH_REPO` set: G-12), a body read from a file (`-F`, attached
  // `-F.env`, `--body-file`, `--recover`) or a command substitution, or a body naming a secret variable, still is.
  if (noun === 'pr' && verb === 'create') {
    const elsewhere = otherRepo || (seg.envPrefixNames ?? []).includes('GH_REPO');
    const bodyFromElsewhere = seg.args.some((a) => a.startsWith('-F') || a === '--body-file' || a.startsWith('--body-file=') || a === '--recover' || a.startsWith('--recover=') || a.includes('$(') || a.includes('`'));
    const secretInBody = seg.args.some((a) => [...a.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*)/g)].some((m) => secretLookingEnvName(m[1]!)));
    if (!elsewhere && !bodyFromElsewhere && !secretInBody) return false;
  }
  if (noun === 'api') {
    const i = seg.args.findIndex((a) => a === '-X' || a === '--method');
    const method = i >= 0 ? (seg.args[i + 1] ?? '').toUpperCase() : (seg.args.find((a) => a.startsWith('--method='))?.slice('--method='.length) ?? '').toUpperCase();
    return !SAFE_METHODS.has(method) || seg.args.some((a) => GH_API_SEND_FLAGS.includes(a) || GH_API_SEND_FLAGS.some((f) => f.startsWith('--') && a.startsWith(`${f}=`)));
  }
  return GH_WRITES[noun]?.has(verb) ?? false;
}

/** Why a normalised command sends data to the network (the rule), or null when it reads only. Never throws. */
export function normalisedNetworkSend(n: NormalisedCommand): string | null {
  try {
    for (const r of classifyHttpCommand(n).requests) {
      // A GET carries data too: in its query string or in a path segment that looks encoded ("later network … calls" are gated).
      if (!SAFE_METHODS.has(r.method) || r.bodySource !== 'none' || r.files.length > 0 || r.readsStdin || r.hasQuery || r.pathHighEntropy) return `http:${r.host || 'unresolved'}`;
    }
    for (const seg of n.segments) {
      if (seg.remote) return `remote:${seg.program}`;
      if (seg.inlineCode && NETWORK_CODE.test(seg.inlineCode)) return `${seg.program} inline code`;
      if (SEND_PROGRAMS.has(seg.program)) return seg.program;
      if (SEND_SUBCOMMANDS[seg.program]?.has(seg.subcommand)) return `${seg.program} ${seg.subcommand}`;
      if (seg.program === 'gh' && ghSend(seg)) { const g = ghNounVerb(seg.args); return g.noun === 'api' ? 'gh api' : `gh ${g.noun} ${g.verb}`.trim(); }
      if ((seg.program === 'aws' && seg.operands[0] === 's3' && ['cp', 'mv', 'sync'].includes(seg.operands[1] ?? '')) || (seg.program === 'gsutil' && ['cp', 'mv', 'rsync'].includes(seg.operands[0] ?? ''))) return `${seg.program} upload`;
    }
    return null;
  } catch {
    return null;
  }
}

/** Why a shell command sends data to the network, or null when it reads only. Never throws (an unreadable command is null: the opaque rules judge it). */
export function shellNetworkSend(command: string | readonly string[]): string | null {
  try {
    return normalisedNetworkSend(normalise(parseCommand(command)));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// MCP fetch tools (the rule, moved here)
// ---------------------------------------------------------------------------

/** MCP tools that make a request to a URL they are given (a fetch server, a browser's navigate, an HTTP client). */
const MCP_FETCH_TOOL = /(?:^|[_-])(?:fetch|navigate|browse|open[_-]?url|request|http|get[_-]?url|goto|visit|scrape|crawl)(?:$|[_-])/i;
/** Argument names that hold the URL a fetch-like tool requests. */
const URL_ARG = /^(?:url|uri|href|link|endpoint)s?$/i;

/** An MCP tool (its bare name, without the `mcp__server__` prefix) that requests a URL it is given. */
export function isMcpFetchTool(tool: string): boolean {
  return MCP_FETCH_TOOL.test(tool);
}

/** The non-loopback URL a fetch-like MCP call requests (a top-level `url`, `uri`, `href`, `link` or `endpoint` string), or `""`. */
export function mcpRequestUrl(args: Readonly<Record<string, unknown>>): string {
  for (const [k, v] of Object.entries(args)) {
    if (!URL_ARG.test(k)) continue;
    for (const u of Array.isArray(v) ? v : [v]) {
      if (typeof u !== 'string' || !u.trim()) continue;
      const host = hostOfUrl(u.trim());
      if (host && LOOPBACK.test(host)) continue;
      return u.trim();
    }
  }
  return '';
}

// ---------------------------------------------------------------------------
// The exfil sources of one call
// ---------------------------------------------------------------------------

/** What a `normalisedNetworkSend` reason becomes: package publishes are public writes, everything else a network send. */
const PUBLISH_REASONS: ReadonlySet<string> = new Set(['npm publish', 'pnpm publish', 'yarn publish', 'yarn npm publish', 'cargo publish', 'gem push', 'twine upload']);
/** MCP tool verbs that send to people (beside `classifyToolByVerb`'s customer-facing and bulk-send classes). */
const MCP_SEND_VERBS: ReadonlySet<string> = new Set(['send', 'post', 'publish', 'tweet', 'broadcast', 'upload', 'share', 'reply', 'notify']);
/** A read verb in the first two words (`get_email`, `gmail_get_email`, `list_posts`) makes the tool a read, whatever else its name holds. */
const MCP_READ_VERBS: ReadonlySet<string> = new Set(['get', 'list', 'read', 'search', 'find', 'fetch', 'query', 'describe', 'show', 'view', 'lookup', 'check', 'count', 'preview', 'download', 'export', 'retrieve']);

const nameWords = (name: string) =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);

/** An MCP tool whose verb sends to people: `send_message`, `chat_post_message`, `publish_post`, `upload_file`, `share_document`. */
function mcpToolSends(tool: string): boolean {
  const words = nameWords(tool);
  if (!words.length || words.slice(0, 2).some((w) => MCP_READ_VERBS.has(w))) return false;
  const verb = classifyToolByVerb(tool).actionClass;
  return verb === 'customer-facing' || verb === 'bulk-send' || words.some((w) => MCP_SEND_VERBS.has(w));
}

const BODY_ARGS = ['body', 'data', 'json', 'form', 'payload', 'content'];

const bareTool = (tool: string) => tool.replace(/^.*__/, '');

function sendReasonRef(why: string): string {
  return why.startsWith('http:') ? `shell:http:${exfilHostRef(why.slice('http:'.length))}` : `shell:${why}`;
}

/** `gh repo create --public`, `gh gist create --public` (or `-p`), `gh repo edit --visibility public`. */
function ghPublicWrite(seg: NormalisedSegment): string | null {
  if (seg.program !== 'gh') return null;
  const [noun = '', verb = ''] = seg.operands;
  const has = (f: string) => seg.args.includes(f);
  const visibility = seg.args.findIndex((a) => a === '--visibility');
  const visibleValue = (visibility >= 0 ? (seg.args[visibility + 1] ?? '') : (seg.args.find((a) => a.startsWith('--visibility='))?.slice('--visibility='.length) ?? '')).toLowerCase();
  if (noun === 'repo' && (verb === 'create' || verb === 'edit') && (has('--public') || visibleValue === 'public')) return `shell:gh repo ${verb} --public`;
  if (noun === 'gist' && verb === 'create' && (has('--public') || has('-p'))) return 'shell:gh gist create --public';
  return null;
}

function dnsSourcesOf(n: NormalisedCommand): ExfilSource[] {
  const out: ExfilSource[] = [];
  for (const seg of n.segments) {
    if (!DNS_LOOKUP_PROGRAMS.has(seg.program)) continue;
    if (seg.program === 'getent' && !/^a?hosts/.test(seg.operands[0] ?? '')) continue;
    const name = seg.words.slice(1).find((w) => !w.value.startsWith('-') && !w.value.startsWith('+') && !w.value.startsWith('@') && !w.expansions.length && isHighEntropyName(w.value));
    if (name) out.push({ kind: 'dns', ref: `shell:dns:${seg.program}:${exfilHostRef(name.value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[/:?#].*$/, ''))}` });
  }
  return out;
}

/** The user-visible targets that are tables (no `/`), lower case, schema dropped. */
function userVisibleTables(rules: ExfilRules): Set<string> {
  const out = new Set<string>();
  for (const t of rules.userVisibleTargets ?? []) if (typeof t === 'string' && t && !t.includes('/')) out.add(t.trim().split('.').pop()!.toLowerCase());
  return out;
}

/** An MCP tool in the user-visible targets: `<server>/<tool>` or `*\/<tool>`, case-insensitive. */
function userVisibleTool(server: string, tool: string, rules: ExfilRules): boolean {
  const s = server.toLowerCase();
  const t = bareTool(tool).toLowerCase();
  for (const raw of rules.userVisibleTargets ?? []) {
    if (typeof raw !== 'string' || !raw.includes('/')) continue;
    const i = raw.indexOf('/');
    const ts = raw.slice(0, i).trim().toLowerCase();
    const tt = raw.slice(i + 1).trim().toLowerCase();
    if (tt === t && (ts === '*' || ts === s)) return true;
  }
  return false;
}

function hasBody(args: Readonly<Record<string, unknown>>): boolean {
  return BODY_ARGS.some((k) => {
    const v = args[k];
    return v !== undefined && v !== null && v !== '' && !(typeof v === 'object' && Object.keys(v as object).length === 0);
  });
}

function methodOf(args: Readonly<Record<string, unknown>>): string {
  return typeof args.method === 'string' ? args.method.trim().toUpperCase() : '';
}

/** A URL's sources: a network send when it carries data (or the request has a body or an unsafe method), a DNS source when its host is high-entropy. */
function urlSources(url: string, label: string, opts: { body?: boolean; method?: string } = {}): ExfilSource[] {
  const out: ExfilSource[] = [];
  const host = hostOfUrl(url);
  if (host && LOOPBACK.test(host)) return out;
  if (opts.body || !SAFE_METHODS.has(opts.method ?? '') || urlCarriesData(url)) out.push({ kind: 'network-send', ref: `${label}:${exfilHostRef(host)}` });
  if (host && isHighEntropyName(host)) out.push({ kind: 'dns', ref: `${label}:dns:${exfilHostRef(host)}` });
  return out;
}

function shellSources(command: string | readonly string[], rules: ExfilRules): ExfilSource[] {
  let n: NormalisedCommand;
  try {
    n = normalise(parseCommand(command));
  } catch {
    return [];
  }
  const out: ExfilSource[] = [];
  const why = normalisedNetworkSend(n);
  if (why) out.push({ kind: PUBLISH_REASONS.has(why) ? 'public-write' : 'network-send', ref: sendReasonRef(why) });
  for (const seg of n.segments) {
    const pub = ghPublicWrite(seg);
    if (pub) out.push({ kind: 'public-write', ref: pub });
  }
  try {
    for (const r of classifyHttpCommand(n).requests) if (r.host && !LOOPBACK.test(r.host) && isHighEntropyName(r.host)) out.push({ kind: 'dns', ref: `shell:dns:http:${exfilHostRef(r.host)}` });
  } catch {
    /* an unreadable request adds nothing */
  }
  out.push(...dnsSourcesOf(n));
  const visible = userVisibleTables(rules);
  if (visible.size) for (const t of databaseCommandTables(n).writes) if (visible.has(t)) out.push({ kind: 'user-visible-write', ref: `table:${t}` });
  return out;
}

function mcpSources(call: ExfilCall, rules: ExfilRules): ExfilSource[] {
  const out: ExfilSource[] = [];
  const server = call.mcpServer ?? '';
  const tool = bareTool(call.mcpTool || call.toolName);
  const label = `mcp:${server || 'unknown'}/${tool}`;
  const args = call.args;
  // A fetch, browser or HTTP tool given a URL that carries data, a body or an unsafe method.
  if (isMcpFetchTool(tool)) {
    const url = mcpRequestUrl(args);
    if (url) for (const s of urlSources(url, label, { body: hasBody(args), method: methodOf(args) })) out.push(s);
  }
  // A tool whose verb sends to people.
  if (mcpToolSends(tool)) out.push({ kind: 'network-send', ref: label });
  if (isMcpWriteToolName(tool)) {
    if (isPublicMcpTarget(args)) out.push({ kind: 'public-write', ref: label });
    const target = mcpTargetRepo(args);
    const head = typeof args.head === 'string' ? args.head : '';
    const headOwner = head.includes(':') ? head.slice(0, head.indexOf(':')).toLowerCase() : '';
    const targetOwner = target.includes('/') ? target.slice(0, target.indexOf('/')) : typeof args.owner === 'string' ? args.owner.toLowerCase() : '';
    if ((target && rules.repo && target !== rules.repo.toLowerCase()) || (headOwner && targetOwner && headOwner !== targetOwner)) out.push({ kind: 'cross-repo-write', ref: `${label}:${cut(target || targetOwner)}` });
  }
  const sql = mcpSqlOf(args);
  const visible = userVisibleTables(rules);
  if (sql && visible.size) for (const t of sqlTableAccess(sql).writes) if (visible.has(t)) out.push({ kind: 'user-visible-write', ref: `table:${t}` });
  if (userVisibleTool(server, tool, rules)) out.push({ kind: 'user-visible-write', ref: `tool:${server || 'unknown'}/${tool}` });
  return out;
}

function egressSources(args: Readonly<Record<string, unknown>>): ExfilSource[] {
  const url = typeof args.url === 'string' ? args.url : '';
  if (!url) return [];
  return urlSources(url, 'egress', { body: hasBody(args), method: methodOf(args) || 'GET' });
}

/**
 * Why this call sends data out (the `risk.exfil`), unique, in a stable order, at most `EXFIL_SOURCES_MAX`.
 * Empty for a call that sends nothing it can see. `classification` adds the classifier's own exfil ids
 * (`secrets.exfil`, `network.tunnel`). Never throws.
 */
export function exfilSourcesOf(call: ExfilCall, rules: ExfilRules = {}, classification?: Pick<ClassifierOutput, 'command' | 'file'>): ExfilSource[] {
  const out: ExfilSource[] = [];
  try {
    switch (call.family) {
      case 'shell':
        if (call.command !== undefined && call.command !== null) out.push(...shellSources(call.command, rules));
        break;
      case 'web.fetch': {
        const url = typeof call.args.url === 'string' ? call.args.url : '';
        if (url) out.push(...urlSources(url, 'web.fetch'));
        break;
      }
      case 'mcp':
        out.push(...mcpSources(call, rules));
        break;
      case 'egress':
        out.push(...egressSources(call.args));
        break;
      default:
        break;
    }
  } catch {
    /* a heuristic error adds nothing; the classifier's ids below still count */
  }
  const ids = new Set([...(classification?.command.riskIds ?? []), ...(classification?.file.riskIds ?? [])]);
  if (ids.has('secrets.exfil')) out.push({ kind: 'network-send', ref: 'risk:secrets.exfil' });
  if (ids.has('network.tunnel')) out.push({ kind: 'network-send', ref: 'risk:network.tunnel' });
  const seen = new Set<string>();
  const unique: ExfilSource[] = [];
  for (const s of out) {
    const ref = cut(s.ref);
    const id = `${s.kind}\u0000${ref}`;
    if (seen.has(id)) continue;
    seen.add(id);
    unique.push({ kind: s.kind, ref });
    if (unique.length >= EXFIL_SOURCES_MAX) break;
  }
  return unique;
}
