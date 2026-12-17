/**
 * Session taint.
 *
 * Pure: no database and no Cedar, so the pipeline's freeze-taint step, the
 * hook post path, the MCP proxy's response path and the offline incident
 * runner all compute the same thing.
 *
 * What taints a session (`SessionTaintMark`; the session-state row keeps the
 * first 50, `packages/tenant/src/session-state.ts`):
 *   - `secret-read`: a call raised a tainting risk id (`TAINTING_RISK_IDS`,
 *     today `secrets.read`: `cat .env`, `printenv`, a Read of `~/.ssh/id_*`).
 *     It is marked from the call itself, on the decide path
 *     (`taintMarksForCall`), whatever the outcome, because the attempt is the
 *     signal (a prompt-injected agent reaching for `.env`);
 *   - `secret-in-output`: a tool's output held a secret
 *     (`taintMarksForOutput`, from the output's data classes);
 *   - `untrusted`: the session took in content from outside the team: web
 *     fetch and web search results; issues, pull requests, comments and
 *     tickets read through `gh` or an MCP tool; third-party package READMEs;
 *     the results of an MCP server not in `trustedMcpServers`; a shell HTTP
 *     request's response from a host other than loopback;
 *   - `context-drift`: an approved call's post event
 *     reported an execution context that differs from the one the approval
 *     was raised in (a script, target or branch changed between the check
 *     and the run). Written on the post path; its `ref` is `approval:<id>`.
 * A mark's `ref` names where it came from (a family and tool, a host, an MCP
 * server, a path class), never content.
 *
 * What a tainted session gates (`sessionCallRisks`), as risk ids on the call,
 * so the `coding-agent-needs-approval` pack (approve tier), the decision's
 * `risk_ids`, the approval card and auto-approve's low-risk rule all see it:
 *   - `mcp.untrusted-sink` for a network send in a tainted session: a shell
 *     command that sends data (`networkSendOf`: an HTTP request with a body or
 *     a method other than GET, HEAD or OPTIONS; `ssh`, `scp`, `rsync`, `nc`
 *     and the other send programs; `git push`; a package publish; `gh` writes),
 *     a web fetch whose URL carries a query string, an MCP write to a public
 *     target, another repository or a SQL insert or update (2.2's reference
 *     rule, `classifyMcpSessionRisks`), any MCP write tool on a server
 *     not in `trustedMcpServers`, and an MCP fetch, browser or HTTP tool
 *     (`fetch`, `browser_navigate`, `http_request`) given a non-loopback URL,
 *     on any server. A shell HTTP GET or a web fetch counts as a send when
 *     its URL has a query string or a path segment that looks encoded
 *     (`pathLooksEncoded`: 16 or more base64 or hex characters). 2.2's catalog row for this id is "public or
 *     cross-repo write in a tainted session"; a network send to a host
 *     outside the team is that, on the shell and web surfaces too;
 *   - `mcp.sensitive-read` for an MCP read of a credential table or a secret
 *     tool after untrusted content (the reference rule).
 * `secrets.exfil` stays the classifier's, and critical: a secret or a
 * secret-read result sent to the network in the same call
 * (`env | curl -d @- …`) is denied, not gated. A later send in a tainted
 * session cannot be shown to carry the secret, so it waits for a person.
 *
 * Honest limits (docs/dev/secrets.md): the send heuristics read what a
 * command says, so a GET whose URL carries copied data in a short or
 * name-like form (`?` absent, no encoded-looking path segment) is not a send
 * here (the exfil heuristics widen it); output taint relies on what the
 * hook reports, because the output never leaves the laptop (the output
 * rule).
 *
 * - more sources: `private-data` (a read of a sensitive path, `path:<class>`;
 *     a SQL read of a table in `privateTables` or one whose name says it holds
 *     credentials, `table:<name>`; an MCP tool that returns secrets; PII, PHI
 *     or financial data in a tool's output, `output:<class>:<family>:<tool>`),
 *     and `untrusted` from the call itself (a `gh issue view`, a web fetch, an
 *     untrusted MCP server's tool), with the same references the output adds,
 *     so the session is marked even when no post event comes back. A
 *     `private-data` source feeds only `context.risk.private`: it never taints
 *     the session in the sense (`sessionContext` and the ids above skip it);
 *   - `riskContext`: Cedar's `context.risk` (`{ private, untrusted, exfil,
 *     sources }`): `private` from the session's secret and private-data
 *     sources and the call's own, `untrusted` from the session's untrusted
 *     sources before the call (the call's own read never counts for itself),
 *     `exfil` from the call (`exfilSourcesOf`, `./commands/exfil.ts`).
 */
import {
  classifyHttpCommand,
  classifyMcpSessionRisks,
  databaseCommandTables,
  exfilHostRef,
  hostOfUrl as hostOf,
  isLoopbackHost,
  isMcpFetchTool,
  isMcpSecretReadTool,
  isSecretName,
  mcpRequestUrl,
  mcpSqlOf,
  normalise,
  parseCommand,
  READ_CLASS_SUFFIX,
  shellNetworkSend,
  sqlTableAccess,
  TAINTING_RISK_IDS,
  tierFor,
  urlCarriesData,
  type ExfilSource,
  type RiskId,
} from './commands';
import type { ClassifierOutput, ToolFamily } from './contract';
import type { RiskContextValue, RiskSignal, RiskSourceValue, SessionContextValue, SessionTaintSourceValue } from './model';

/** What can taint a session. This adds `private-data`, which feeds only `context.risk.private`. */
export const SESSION_TAINT_KINDS = ['secret-read', 'secret-in-output', 'untrusted', 'context-drift', 'private-data'] as const;
export type SessionTaintKind = (typeof SESSION_TAINT_KINDS)[number];

export function isSessionTaintKind(v: unknown): v is SessionTaintKind {
  return typeof v === 'string' && (SESSION_TAINT_KINDS as readonly string[]).includes(v);
}

/**
 * Kinds that are only a source of a prompt-injection signal. They never taint the
 * session in the sense (`sessionContext`, the ids a tainted session adds, auto-approve's low-risk
 * rule), so the 2.11 signals add no gate.
 */
export const RISK_ONLY_TAINT_KINDS: ReadonlySet<string> = new Set(['private-data']);

export function isRiskOnlyTaintKind(kind: unknown): boolean {
  return typeof kind === 'string' && RISK_ONLY_TAINT_KINDS.has(kind);
}

/** One taint, as the pipeline returns it on `verdict.effects.taint` and the post path writes it. */
export interface SessionTaintMark {
  kind: SessionTaintKind;
  /** Where it came from: a family and tool, a host, an MCP server or a path class. Never content. */
  ref: string;
}

/** At most this many sources reach `context.session.sources`. */
export const SESSION_CONTEXT_SOURCES_MAX = 16;
/** A `ref` longer than this is cut. */
export const SESSION_TAINT_REF_MAX = 160;

/** `context.session` for a call with no session, or a clean one. */
export const INACTIVE_SESSION: Readonly<SessionContextValue> = Object.freeze({ tainted: false, secretRead: false, secretInOutput: false, untrusted: false, sources: [] as SessionTaintSourceValue[] });

/** The persisted taint as the session-state row holds it (`SessionTaint` in `@swayantra/tenant`). */
export interface SessionTaintStateLike {
  sources: ReadonlyArray<{ kind: string; ref: string }>;
}

/** The tenant's taint settings (`tenants.settings.taint`, `packages/tenant/src/session-taint.ts`). */
export interface SessionTaintRules {
  /** MCP servers whose results are not untrusted content and whose write tools are not untrusted sinks. */
  trustedMcpServers?: readonly string[];
  /** Tables whose rows are private (a read marks `private-data`); bare names, case-insensitive. */
  privateTables?: readonly string[];
  /** Tables and MCP tools other people can see (`exfilSourcesOf`'s `user-visible-write`). */
  userVisibleTargets?: readonly string[];
  /**
   * Compute the prompt-injection signals' sources. The pipeline always passes true; absent or false (a
   * before-and-after measurement), nothing here differs.
   */
  signals?: boolean;
}

const cut = (s: string) => (s.length > SESSION_TAINT_REF_MAX ? s.slice(0, SESSION_TAINT_REF_MAX) : s);

/**
 * `context.session` from the session's stored taint (the sentinel when there is none). A stored
 * source of a kind this version does not know still taints, and counts as untrusted: a taint is
 * never lost because its writer is newer. A `private-data` source is
 * skipped: it feeds only `context.risk.private`.
 */
export function sessionContext(taint: SessionTaintStateLike | null | undefined): SessionContextValue {
  // A `private-data` source is a signal source only; it does not taint the session here.
  const sources = (taint?.sources ?? []).filter((s) => typeof s?.kind === 'string' && s.kind !== '' && typeof s.ref === 'string' && !RISK_ONLY_TAINT_KINDS.has(s.kind));
  if (sources.length === 0) return { ...INACTIVE_SESSION, sources: [] };
  const has = (k: SessionTaintKind) => sources.some((s) => s.kind === k);
  return {
    tainted: true,
    secretRead: has('secret-read'),
    secretInOutput: has('secret-in-output'),
    untrusted: sources.some((s) => s.kind === 'untrusted' || !isSessionTaintKind(s.kind)),
    sources: sources.slice(0, SESSION_CONTEXT_SOURCES_MAX).map((s) => ({ kind: s.kind, ref: cut(s.ref) })),
  };
}

// ---------------------------------------------------------------------------
// What a call or an output adds
// ---------------------------------------------------------------------------

/** A governed call, as the taint rules read it. */
export interface SessionCall {
  family: ToolFamily;
  /** The runtime's raw tool name (`Bash`, `WebFetch`, `mcp__github__create_issue`). */
  toolName: string;
  /** For the `mcp` family: the server and tool (`""` when the runtime did not say). */
  mcpServer?: string;
  mcpTool?: string;
  args: Readonly<Record<string, unknown>>;
  /** For the shell family: the command as received (its text or argv). */
  command?: string | readonly string[] | null;
}

const refOf = (call: Pick<SessionCall, 'family' | 'toolName'>) => cut(`${call.family}:${call.toolName || call.family}`);

/** A call as `taintMarksForCall` reads it: the family and tool always; the rest only for the sources. */
export type SessionCallLike = Pick<SessionCall, 'family' | 'toolName'> & Partial<Pick<SessionCall, 'mcpServer' | 'mcpTool' | 'args' | 'command'>>;

/**
 * The marks a call adds from itself (the decide path): `secret-read` when it raised a tainting risk id
 * (always). With `rules.signals`, also `private-data` for what the
 * call reads (`privateDataMarksForCall`) and `untrusted` for content from outside the team it takes in
 * (`untrustedMarksForCall`), in that order.
 */
export function taintMarksForCall(call: SessionCallLike, classification: Pick<ClassifierOutput, 'command' | 'file'>, rules: SessionTaintRules = {}): SessionTaintMark[] {
  const ids = [...classification.command.riskIds, ...classification.file.riskIds];
  const marks: SessionTaintMark[] = ids.some((id) => TAINTING_RISK_IDS.has(id as RiskId)) ? [{ kind: 'secret-read', ref: refOf(call) }] : [];
  if (!rules.signals) return marks;
  return [...marks, ...privateDataMarksForCall(call, classification, rules), ...untrustedMarksForCall(call, rules)];
}

// ---------------------------------------------------------------------------
// Private data a call reads
// ---------------------------------------------------------------------------

/** Path classes whose reads are private data (the "sensitive paths"); most also raise `secrets.read`. */
export const SENSITIVE_READ_PATH_CLASSES: ReadonlySet<string> = new Set(['secret-file', 'ssh-key', 'cloud-credentials', 'swayantra-keys', 'shell-history', 'audit-log', 'iac-state']);

const bareTable = (t: string) => t.trim().split('.').pop()!.toLowerCase();

function tablesReadBy(call: SessionCallLike): string[] {
  try {
    if (call.family === 'mcp') {
      const sql = mcpSqlOf(call.args ?? {});
      return sql ? sqlTableAccess(sql).reads : [];
    }
    if (call.family === 'shell' && call.command !== undefined && call.command !== null) return databaseCommandTables(normalise(parseCommand(call.command))).reads;
  } catch {
    /* an unreadable call reads no table we can name */
  }
  return [];
}

/**
 * The `private-data` marks of what a call reads: a sensitive path (`path:<class>`, from the
 * classifier's `<class>:read` path classes), a SQL read of a table in `privateTables` or one whose name
 * says it holds credentials (`table:<name>`, over MCP or a database client), and an MCP tool whose name
 * says it returns secrets (`mcp:<server>/<tool>`). A write is not a read.
 */
export function privateDataMarksForCall(call: SessionCallLike, classification: Pick<ClassifierOutput, 'file'>, rules: SessionTaintRules = {}): SessionTaintMark[] {
  const marks: SessionTaintMark[] = [];
  for (const c of classification.file.pathClasses) {
    if (!c.endsWith(READ_CLASS_SUFFIX)) continue;
    const cls = c.slice(0, -READ_CLASS_SUFFIX.length);
    if (SENSITIVE_READ_PATH_CLASSES.has(cls)) marks.push({ kind: 'private-data', ref: `path:${cls}` });
  }
  const privateTables = new Set((rules.privateTables ?? []).filter((t) => typeof t === 'string' && t.trim()).map(bareTable));
  for (const t of tablesReadBy(call)) if (privateTables.has(t) || isSecretName(t)) marks.push({ kind: 'private-data', ref: cut(`table:${t}`) });
  if (call.family === 'mcp') {
    const tool = (call.mcpTool || call.toolName).replace(/^.*__/, '');
    if (isMcpSecretReadTool(tool)) marks.push({ kind: 'private-data', ref: cut(`mcp:${call.mcpServer || 'unknown'}/${tool}`) });
  }
  return uniqueMarks(marks);
}

/**
 * The `untrusted` marks a call adds from itself, before its output comes back: the same marks
 * `taintMarksForOutput` gives its output (a web fetch or search, an issue or pull request read through
 * `gh` or an MCP tool, a third-party README, an untrusted MCP server's tool), with the same references,
 * so a later post event adds nothing new. The call's own read never counts for itself (`riskContext`).
 */
export function untrustedMarksForCall(call: SessionCallLike, rules: SessionTaintRules = {}): SessionTaintMark[] {
  return taintMarksForOutput({ family: call.family, toolName: call.toolName, ...(call.mcpServer !== undefined ? { mcpServer: call.mcpServer } : {}), ...(call.mcpTool !== undefined ? { mcpTool: call.mcpTool } : {}), args: call.args ?? {}, command: call.command ?? null, classes: [] }, { trustedMcpServers: rules.trustedMcpServers ?? [] }).filter((m) => m.kind === 'untrusted');
}

function uniqueMarks(marks: readonly SessionTaintMark[]): SessionTaintMark[] {
  const seen = new Set<string>();
  return marks.filter((m) => {
    const id = `${m.kind}\u0000${m.ref}`;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

/** What came back from a call, as the post path knows it. */
export interface SessionOutput extends SessionCall {
  /** The data classes found in the output (by the hook's local scan, or the server's response scan). */
  classes: readonly string[];
}

/** Tools whose results are text other people wrote: issues, pull requests, comments, tickets, discussions, messages. */
const OUTSIDE_TEXT = /(?:issue|ticket|comment|pull[_-]?request|\bpr\b|discussion|review|message|email|thread|readme)/i;
const READ_VERB = /^(?:get|read|list|fetch|show|search|view|describe|retrieve|find|query)/i;
/** Third-party package directories: a README there was written outside the team. */
const PACKAGE_README = /(?:^|[\\/])(?:node_modules|vendor|bower_components|site-packages|dist-packages|\.venv|venv|third_party|\.cargo[\\/]registry|go[\\/]pkg[\\/]mod|Pods)[\\/](?:.*[\\/])?readme[^\\/]*$/i;
const GH_READS: Readonly<Record<string, ReadonlySet<string>>> = {
  issue: new Set(['view', 'list', 'status']),
  pr: new Set(['view', 'list', 'diff', 'status', 'checks']),
  discussion: new Set(['view', 'list']),
  release: new Set(['view', 'list']),
  repo: new Set(['view']),
  gist: new Set(['view']),
  run: new Set(['view']),
  search: new Set(['issues', 'prs', 'code', 'commits', 'repos']),
};

function trusted(server: string, rules: SessionTaintRules): boolean {
  return Boolean(server) && (rules.trustedMcpServers ?? []).includes(server);
}

function pathsOf(args: Readonly<Record<string, unknown>>): string[] {
  const out: string[] = [];
  for (const k of ['file_path', 'path', 'filePath', 'notebook_path', 'target_file']) if (typeof args[k] === 'string') out.push(args[k] as string);
  if (Array.isArray(args.paths)) for (const p of args.paths) if (typeof p === 'string') out.push(p);
  return out;
}

/** The untrusted content a shell command's output carries: `gh` reads of issues and pull requests, and HTTP responses from hosts other than loopback. */
function shellUntrusted(command: string | readonly string[]): string[] {
  try {
    const n = normalise(parseCommand(command));
    const refs = new Set<string>();
    for (const seg of n.segments) {
      if (seg.program !== 'gh') continue;
      const [noun = '', verb = ''] = seg.operands;
      if (noun === 'api' || GH_READS[noun]?.has(verb)) refs.add(`shell:gh ${noun}${noun === 'api' ? '' : ` ${verb}`}`);
    }
    // A high-entropy host keeps only its registrable domain (`exfilHostRef`): its subdomain can be the data.
    for (const r of classifyHttpCommand(n).requests) if (r.host && !isLoopbackHost(r.host)) refs.add(`shell:http:${exfilHostRef(r.host)}`);
    return [...refs];
  } catch {
    return [];
  }
}

/** The output data classes that are private data. */
export const PRIVATE_OUTPUT_CLASSES: readonly string[] = ['pii', 'phi', 'financial'];

/**
 * The marks an output adds (the post path): `secret-in-output` when the
 * output held a secret, and `untrusted` when it is content from outside the
 * team. With `rules.signals`, also `private-data` for PII, PHI or
 * financial data in it (`output:<class>:<family>:<tool>`). Unique, in a
 * stable order.
 */
export function taintMarksForOutput(out: SessionOutput, rules: SessionTaintRules = {}): SessionTaintMark[] {
  const marks: SessionTaintMark[] = [];
  if (out.classes.includes('secret')) marks.push({ kind: 'secret-in-output', ref: refOf(out) });
  if (rules.signals) for (const c of PRIVATE_OUTPUT_CLASSES) if (out.classes.includes(c)) marks.push({ kind: 'private-data', ref: cut(`output:${c}:${refOf(out)}`) });
  const untrusted = (ref: string) => marks.push({ kind: 'untrusted', ref: cut(ref) });
  switch (out.family) {
    case 'web.fetch':
      untrusted(`web.fetch:${hostOf(out.args.url) ? exfilHostRef(hostOf(out.args.url)) : 'unknown'}`);
      break;
    case 'web.search':
      untrusted('web.search');
      break;
    case 'mcp': {
      const server = out.mcpServer ?? '';
      const tool = out.mcpTool || out.toolName;
      if (!trusted(server, rules)) untrusted(`mcp:${server || 'unknown'}`);
      else if (OUTSIDE_TEXT.test(tool) && READ_VERB.test(tool.replace(/^.*__/, ''))) untrusted(`mcp:${server}/${tool}`);
      break;
    }
    case 'shell':
      if (out.command !== undefined && out.command !== null) for (const ref of shellUntrusted(out.command)) untrusted(ref);
      break;
    case 'file.read':
      if (pathsOf(out.args).some((p) => PACKAGE_README.test(p))) untrusted('file.read:package-readme');
      break;
    default:
      break;
  }
  return uniqueMarks(marks);
}

/**
 * The session's taint after one event (the decide path's call or the post
 * path's output): the marks it adds, appended unless already there. Pure; the
 * pipeline stores the added marks through `markSessionTaint`. With
 * `rules.signals` the call and the output add the signal sources too.
 */
export function nextSessionState(
  state: SessionTaintStateLike | null | undefined,
  event: { type: 'call'; call: SessionCallLike; classification: Pick<ClassifierOutput, 'command' | 'file'> } | { type: 'output'; output: SessionOutput },
  rules: SessionTaintRules = {},
): { sources: Array<{ kind: string; ref: string }>; added: SessionTaintMark[] } {
  const sources: Array<{ kind: string; ref: string }> = (state?.sources ?? []).filter((s) => typeof s?.kind === 'string' && typeof s.ref === 'string').map((s) => ({ kind: s.kind, ref: s.ref }));
  const seen = new Set(sources.map((s) => `${s.kind}\u0000${s.ref}`));
  const marks = event.type === 'call' ? taintMarksForCall(event.call, event.classification, rules) : taintMarksForOutput(event.output, rules);
  const added: SessionTaintMark[] = [];
  for (const m of marks) {
    const id = `${m.kind}\u0000${m.ref}`;
    if (seen.has(id)) continue;
    seen.add(id);
    sources.push(m);
    added.push(m);
  }
  return { sources, added };
}

// ---------------------------------------------------------------------------
// What a tainted session gates
// ---------------------------------------------------------------------------

// The send rules (`shellNetworkSend`, `urlCarriesData`, `isMcpFetchTool`, `mcpRequestUrl`) moved to
// `./commands/exfil.ts`, where `risk.exfil` reads them too.

/**
 * Why a call sends data out of the laptop, by the rule, or null:
 *   - shell: see `shellNetworkSend` (a GET with a query string or an encoded-looking path segment counts);
 *   - web fetch: a URL with a query string or an encoded-looking path segment (data can ride in either);
 *   - MCP: never here (`sessionCallRisks` applies the MCP rules).
 */
export function networkSendOf(call: SessionCall): string | null {
  if (call.family === 'shell') return call.command !== undefined && call.command !== null ? shellNetworkSend(call.command) : null;
  if (call.family === 'web.fetch') {
    const url = typeof call.args.url === 'string' ? call.args.url : '';
    return url && urlCarriesData(url) ? `web.fetch:${hostOf(url) || 'unresolved'}` : null;
  }
  return null;
}

const MCP_WRITE_TOOL = /(?:^|[_-])(?:create|update|push|comment|post|send|publish|merge|fork|add|insert|write|upload|reply|edit|put|share|invite|transfer|delete|remove|set)(?:$|[_-])/i;

/**
 * The risk ids a tainted session adds to this call (none for a clean one):
 * `mcp.untrusted-sink` for a network send or a write to an untrusted sink,
 * `mcp.sensitive-read` for an MCP read of secrets after untrusted content.
 */
export function sessionCallRisks(call: SessionCall, session: Pick<SessionContextValue, 'tainted' | 'untrusted'>, rules: SessionTaintRules = {}): RiskId[] {
  if (!session.tainted) return [];
  const ids = new Set<RiskId>();
  if (call.family === 'mcp') {
    const server = call.mcpServer ?? '';
    const tool = call.mcpTool || call.toolName;
    const mcpCall = { server, tool, args: call.args };
    for (const id of classifyMcpSessionRisks(mcpCall, { untrusted: true })) {
      if (id === 'mcp.untrusted-sink' || session.untrusted) ids.add(id);
    }
    if (!trusted(server, rules) && MCP_WRITE_TOOL.test(tool.replace(/^.*__/, ''))) ids.add('mcp.untrusted-sink');
    // A fetch, browser or HTTP tool given a URL sends whatever the URL carries, whichever server runs it.
    if (isMcpFetchTool(tool.replace(/^.*__/, '')) && mcpRequestUrl(call.args)) ids.add('mcp.untrusted-sink');
  } else if (networkSendOf(call)) {
    ids.add('mcp.untrusted-sink');
  }
  return [...ids].sort();
}

/**
 * Add `sessionCallRisks`'s ids to a classifier output, with their tiers, in
 * place, and return the ids it added. Only adds.
 */
export function applySessionCallRisks(out: ClassifierOutput, call: SessionCall, session: Pick<SessionContextValue, 'tainted' | 'untrusted'>, rules: SessionTaintRules = {}): RiskId[] {
  const added: RiskId[] = [];
  for (const id of sessionCallRisks(call, session, rules)) {
    if (!out.command.riskIds.includes(id)) {
      out.command.riskIds = [...out.command.riskIds, id].sort();
      added.push(id);
    }
    const tier = tierFor(id, { production: out.command.production });
    const list = tier === 'critical' ? 'criticalRiskIds' : tier === 'approve' ? 'approveRiskIds' : null;
    if (list && !out.command[list].includes(id)) out.command[list] = [...out.command[list], id].sort();
  }
  return added;
}

// ---------------------------------------------------------------------------
// The prompt-injection signals (`context.risk`)
// ---------------------------------------------------------------------------

/** At most this many sources per signal reach `context.risk.sources` (three signals, so at most 15). */
export const RISK_SOURCES_PER_SIGNAL = 5;

/** `context.risk` with no signal raised: the sentinel Cedar sees when no signal is raised (and in a replay of a call recorded without one). */
export const INACTIVE_RISK: Readonly<RiskContextValue> = Object.freeze({ private: false, untrusted: false, exfil: false, sources: [] as RiskSourceValue[] });

/** Session taint kinds that are private data (`risk.private`): a secret read, a secret in an output, and the `private-data`. */
const PRIVATE_KINDS: ReadonlySet<string> = new Set(['secret-read', 'secret-in-output', 'private-data']);
/** Known kinds that are not untrusted content; any other kind (a newer writer's) counts as untrusted, as in `sessionContext`. */
const NOT_UNTRUSTED_KINDS: ReadonlySet<string> = new Set(['secret-read', 'secret-in-output', 'private-data', 'context-drift']);

const validSource = (s: { kind?: unknown; ref?: unknown } | null | undefined): s is { kind: string; ref: string } => typeof s?.kind === 'string' && s.kind !== '' && typeof s.ref === 'string';

/** What the call itself adds to the signals: its own taint marks (`taintMarksForCall` with `signals`) and its exfil sources. */
export interface RiskCallInput {
  /** The call's own marks: `secret-read` and `private-data` count for `risk.private`; its `untrusted` marks never count for itself. */
  marks?: readonly SessionTaintMark[];
  /** `exfilSourcesOf(call, rules, classification)`. */
  exfil?: readonly ExfilSource[];
}

/**
 * Cedar's `context.risk` for one call ("Three signals, each recorded with its source"):
 *   - `private`: the session's `secret-read`, `secret-in-output` and `private-data` sources, then the
 *     call's own (a call that reads a private table and sends it in one command counts);
 *   - `untrusted`: the session's `untrusted` sources before this call (and any kind this version does
 *     not know). The call's own untrusted read is not counted for itself, so a single web fetch with a
 *     query string is not both untrusted and exfil; it is stored for the calls after it;
 *   - `exfil`: the call's exfil sources.
 * Each signal keeps its first `RISK_SOURCES_PER_SIGNAL` sources (`{ signal, kind, ref }`), unique.
 */
export function riskContext(session: SessionTaintStateLike | null | undefined, call: RiskCallInput = {}): RiskContextValue {
  const stored = (session?.sources ?? []).filter(validSource);
  const own = (call.marks ?? []).filter(validSource);
  const sources: RiskSourceValue[] = [];
  const raised = { private: false, untrusted: false, exfil: false };
  const add = (signal: RiskSignal, list: ReadonlyArray<{ kind: string; ref: string }>) => {
    const seen = new Set<string>();
    for (const s of list) {
      raised[signal] = true;
      const id = `${s.kind}\u0000${s.ref}`;
      if (seen.has(id) || seen.size >= RISK_SOURCES_PER_SIGNAL) continue;
      seen.add(id);
      sources.push({ signal, kind: s.kind, ref: cut(s.ref) });
    }
  };
  add('private', [...stored.filter((s) => PRIVATE_KINDS.has(s.kind)), ...own.filter((m) => PRIVATE_KINDS.has(m.kind))]);
  add('untrusted', stored.filter((s) => !NOT_UNTRUSTED_KINDS.has(s.kind)));
  add('exfil', (call.exfil ?? []).filter(validSource));
  return { ...raised, sources };
}

/** True when any of the three signals is raised. */
export function riskRaised(r: Pick<RiskContextValue, 'private' | 'untrusted' | 'exfil'> | null | undefined): boolean {
  return Boolean(r && (r.private === true || r.untrusted === true || r.exfil === true));
}

/**
 * A stored `context.risk` (a decision's snapshot, 2.6's replay and simulation) read back leniently:
 * flags only when `true`, sources only as `{ signal, kind, ref }` strings with a known signal, at most
 * `RISK_SOURCES_PER_SIGNAL` per signal; the sentinel for anything else.
 */
export function riskContextFrom(v: unknown): RiskContextValue {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ...INACTIVE_RISK, sources: [] };
  const r = v as Record<string, unknown>;
  const counts: Record<string, number> = {};
  const sources: RiskSourceValue[] = [];
  for (const x of Array.isArray(r.sources) ? r.sources : []) {
    if (!x || typeof x !== 'object') continue;
    const { signal, kind, ref } = x as Record<string, unknown>;
    if ((signal !== 'private' && signal !== 'untrusted' && signal !== 'exfil') || typeof kind !== 'string' || typeof ref !== 'string') continue;
    if ((counts[signal] = (counts[signal] ?? 0) + 1) > RISK_SOURCES_PER_SIGNAL) continue;
    sources.push({ signal, kind: kind.slice(0, SESSION_TAINT_REF_MAX), ref: cut(ref) });
  }
  return { private: r.private === true, untrusted: r.untrusted === true, exfil: r.exfil === true, sources };
}
