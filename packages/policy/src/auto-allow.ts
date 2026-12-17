/**
 * Approvals that shrink over time: the Cedar side.
 *
 * An action people keep approving ("`terraform plan` in staging, approved 20 times") is named by its signature. - the exact command text that was approved (`args.command` as the approval recorded it); a call matches only when
 *     its own `context.arguments.command` is that same string, so `rm -rf src/generated` never covers `rm -rf *`,
 *     `git push origin main` never covers a push to another remote, `npm publish` never covers another registry;
 *   - what the classifier saw of it: the programs, the wrappers (`sudo`), the approve-tier risk ids on the command and
 *     the file side, the file path classes and locations (outside the workspace, home, root, a symlink escape), the
 *     HTTP method and host, and whether it targets production;
 *   - and, when the suggestion is accepted, the agents whose approvals it came from (`AutoAllowScope.agentIds`): the
 *     exception names them as principals, so another agent's identical command is still held.
 * Accepting a suggestion (`packages/tenant/src/auto-allow.ts`) writes a new version of the policy that held it, in
 * which the forbids that held it are lifted for exactly that signature too. The version goes through the impact
 * preview and a reviewed canary like any other: nothing changes on its own.
 *
 * Never touched: a forbid that no approval lifts (the critical floor), a call the classifier did not fully
 * understand, a call that runs remotely, a call that raised any critical-tier risk, a command whose text was not
 * recorded whole (redacted, withheld or cut), and a call whose risk can read secrets or send data out
 * (`NEVER_SUGGESTED_RISKS`): those stay a person's decision every time.
 *
 * Pure.
 */
import type { ClassifierOutput } from './contract';

export interface AutoAllowSignature {
  /** The command's programs, unique and sorted. */
  programs: string[];
  /** The approve-tier risk ids on the command side, unique and sorted. */
  commandRiskIds: string[];
  /** The approve-tier risk ids on the file side, unique and sorted. */
  fileRiskIds: string[];
  /** Whether the call targets production. */
  production: boolean;
  /** The exact command text that was approved. */
  command: string;
  /** The wrappers that were unwrapped (`sudo`, `env`, …), unique and sorted. */
  wrappers: string[];
  /** The file targets' sensitivity classes, unique and sorted. */
  pathClasses: string[];
  outsideWorkspace: boolean;
  targetsHome: boolean;
  targetsRoot: boolean;
  symlinkEscape: boolean;
  /** The HTTP request the command makes (`""` when none). */
  httpMethod: string;
  httpHost: string;
}

/** Who an accepted exception covers (AA-1): the agents whose approvals the suggestion came from. Never empty when used. */
export interface AutoAllowScope {
  agentIds: string[];
  /**
   * The text of each Cedar statement that held the approved calls (the decisions' determining
   * statements). Only a live forbid that is one of these, unchanged apart from earlier auto-allow clauses, is lifted.
   */
  heldStatements?: string[];
}

export type AutoAllowIneligible = 'not-parsed' | 'remote' | 'critical' | 'no-programs' | 'no-approve-risk' | 'no-exact-command' | 'never-suggested';

export const AUTO_ALLOW_INELIGIBLE_TEXT: Readonly<Record<AutoAllowIneligible, string>> = Object.freeze({
  'not-parsed': 'the command was not understood in full',
  remote: 'the command runs on another machine',
  critical: 'the command raised a critical risk, which no approval lifts',
  'no-programs': 'the command names no program',
  'no-approve-risk': 'nothing in the command needs approval',
  'no-exact-command': 'the approved command text was not recorded whole (redacted, withheld or cut)',
  'never-suggested': 'the command can read secrets, send data out or change the agent itself, so a person decides it every time',
});

/**
 * Risk ids an auto-allow is never suggested for (AA-1): reading or writing secrets, sending data out, network tricks,
 * changes to the agent's own configuration or guardrails, and anything opaque. The approvals stay; only the suggestion
 * to stop asking is never made.
 */
export const NEVER_SUGGESTED_RISKS: readonly string[] = Object.freeze(['mcp.untrusted-sink', 'mcp.sensitive-read', 'db.export', 'repo.exposure', 'safety.disarm-flags', 'shell.opaque', 'persistence.write', 'permissions.broad', 'exec.session-authored']);
const NEVER_SUGGESTED_PREFIXES: readonly string[] = Object.freeze(['secrets.', 'network.', 'agent.']);

export function neverSuggested(riskId: string): boolean {
  return NEVER_SUGGESTED_RISKS.includes(riskId) || NEVER_SUGGESTED_PREFIXES.some((p) => riskId.startsWith(p));
}

/** Risk ids that mean production by themselves, such as a package script named `deploy`, whose target is not in the command. */
export const PRODUCTION_RISKS: readonly string[] = Object.freeze(['deploy.production', 'exec.production-target']);

/** Whether a signature is a production action: its target is production, or one of its risks says so. */
export function isProductionSignature(s: Pick<AutoAllowSignature, 'production' | 'commandRiskIds' | 'fileRiskIds'>): boolean {
  return s.production || [...s.commandRiskIds, ...s.fileRiskIds].some((id) => PRODUCTION_RISKS.includes(id));
}

/** The exact command text an approval recorded, or null when it is not a whole plain string (redacted, withheld, cut). */
export function approvedCommandText(args: unknown): string | null {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return null;
  const a = args as Record<string, unknown>;
  if (a.truncated === true || typeof a.command !== 'string') return null;
  const command = a.command;
  if (!command.trim() || command.length > 2_000) return null;
  if (/\[(?:REDACTED|withheld)\b/i.test(command)) return null;
  return command;
}

const sortedUnique = (xs: readonly unknown[] | undefined): string[] => [...new Set((xs ?? []).filter((x): x is string => typeof x === 'string' && x.length > 0))].sort();

/**
 * The signature of a classified call, or why it cannot have one. `args` is the call's arguments as the approval
 * recorded them (their `command` is the exact text the exception will name).
 */
export function autoAllowSignatureOf(c: Pick<ClassifierOutput, 'command' | 'file'> | null | undefined, args?: unknown): { signature: AutoAllowSignature } | { ineligible: AutoAllowIneligible } {
  const cmd = c?.command;
  const file = c?.file;
  if (!cmd || cmd.parsed !== true) return { ineligible: 'not-parsed' };
  if (typeof cmd.remote === 'string' && cmd.remote !== '') return { ineligible: 'remote' };
  if ((cmd.criticalRiskIds?.length ?? 0) > 0 || (file?.criticalRiskIds?.length ?? 0) > 0) return { ineligible: 'critical' };
  const programs = sortedUnique(cmd.programs);
  if (!programs.length) return { ineligible: 'no-programs' };
  const commandRiskIds = sortedUnique(cmd.approveRiskIds);
  const fileRiskIds = sortedUnique(file?.approveRiskIds);
  if (!commandRiskIds.length && !fileRiskIds.length) return { ineligible: 'no-approve-risk' };
  if ([...commandRiskIds, ...fileRiskIds, ...sortedUnique(cmd.riskIds), ...sortedUnique(file?.riskIds)].some(neverSuggested)) return { ineligible: 'never-suggested' };
  const command = approvedCommandText(args);
  if (command === null) return { ineligible: 'no-exact-command' };
  return {
    signature: {
      programs, commandRiskIds, fileRiskIds, production: cmd.production === true, command,
      wrappers: sortedUnique(cmd.wrappers), pathClasses: sortedUnique(file?.pathClasses),
      outsideWorkspace: file?.outsideWorkspace === true, targetsHome: file?.targetsHome === true, targetsRoot: file?.targetsRoot === true, symlinkEscape: file?.symlinkEscape === true,
      httpMethod: typeof cmd.http?.method === 'string' ? cmd.http.method : '', httpHost: typeof cmd.http?.host === 'string' ? cmd.http.host : '',
    },
  };
}

/** A stable key for a signature (its canonical JSON; the scope is not part of it). */
export function autoAllowSignatureKey(s: AutoAllowSignature): string {
  return JSON.stringify([s.programs, s.commandRiskIds, s.fileRiskIds, s.production, s.command, s.wrappers, s.pathClasses, s.outsideWorkspace, s.targetsHome, s.targetsRoot, s.symlinkEscape, s.httpMethod, s.httpHost]);
}

/** A short human name: "`npm publish` (pkg.publish), non-production". */
export function autoAllowSignatureLabel(s: AutoAllowSignature): string {
  const risks = [...s.commandRiskIds, ...s.fileRiskIds.filter((r) => !s.commandRiskIds.includes(r))];
  const cmd = s.command.length > 120 ? `${s.command.slice(0, 117)}...` : s.command;
  return `\`${cmd}\` (${risks.join(', ')}), ${isProductionSignature(s) ? 'production' : 'non-production'}`;
}

/** One line of plain text for a Cedar `//` comment: control and line-separator characters become spaces (AA-8). */
export function commentSafe(text: string, max = 200): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').slice(0, max);
}

const cedarSet = (xs: readonly string[], raw = false) => `[${xs.map((x) => (raw ? x : JSON.stringify(x))).join(', ')}]`;

const bool = (attr: string, value: boolean) => (value ? attr : `!${attr}`);
const cedarString = (v: string) => JSON.stringify(v);
const agentEntity = (id: string) => `SwaYantra::Agent::${cedarString(id)}`;

/**
 * The Cedar condition that holds for exactly this signature (and only for fully parsed, local, non-critical calls):
 * the same command text, classified the same way, by one of the scope's agents.
 */
export function autoAllowCondition(s: AutoAllowSignature, scope?: AutoAllowScope | null): string {
  return [
    ...(scope ? [`${cedarSet(scope.agentIds.map(agentEntity), true)}.contains(principal)`] : []),
    'context.arguments has command',
    `context.arguments.command == ${cedarString(s.command)}`,
    'resource.command.parsed',
    'resource.command.remote == ""',
    s.production ? 'resource.command.production' : '!resource.command.production',
    'resource.command.criticalRiskIds == []',
    'resource.file.criticalRiskIds == []',
    `resource.command.programs == ${cedarSet(s.programs)}`,
    `resource.command.wrappers == ${cedarSet(s.wrappers)}`,
    `resource.command.approveRiskIds == ${cedarSet(s.commandRiskIds)}`,
    `resource.file.approveRiskIds == ${cedarSet(s.fileRiskIds)}`,
    `resource.file.pathClasses == ${cedarSet(s.pathClasses)}`,
    bool('resource.file.outsideWorkspace', s.outsideWorkspace),
    bool('resource.file.targetsHome', s.targetsHome),
    bool('resource.file.targetsRoot', s.targetsRoot),
    bool('resource.file.symlinkEscape', s.symlinkEscape),
    `resource.command.http.method == ${cedarString(s.httpMethod)}`,
    `resource.command.http.host == ${cedarString(s.httpHost)}`,
  ].join(' && ');
}

/** One Cedar statement's span in the text: [start, end) where `end` is the index of its terminating `;`. */
interface StatementSpan {
  start: number;
  end: number;
}

/** The top-level statements of a Cedar policy set, skipping strings and comments. */
export function cedarStatements(text: string): StatementSpan[] {
  const out: StatementSpan[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i);
      i = nl < 0 ? text.length : nl;
      continue;
    }
    if (ch === '"') {
      for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === '\\') i++;
      continue;
    }
    if (ch === '{' || ch === '(' || ch === '[') depth++;
    else if (ch === '}' || ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    else if (ch === ';' && depth === 0) {
      out.push({ start, end: i });
      start = i + 1;
    }
  }
  return out;
}

/** The statement's text without comments and string contents, for keyword checks. */
function codeOf(stmt: string): string {
  return stmt.replace(/\/\/[^\n]*/g, '').replace(/"(?:[^"\\]|\\.)*"/g, '""');
}

/** A forbid that an approval lifts: its effect is `forbid` and one of its `unless` clauses reads `context.approved`. */
export function isApprovableForbid(stmt: string): boolean {
  const code = codeOf(stmt).replace(/@[A-Za-z_][A-Za-z0-9_]*\s*\(\s*""\s*\)/g, '').trim();
  return /^forbid\s*\(/.test(code) && /unless\s*\{[^}]*context\.approved/.test(code);
}

/** A statement without comments (outside strings), whitespace collapsed and without its `;`: for comparing texts. */
export function normalizeCedarStatement(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i);
      i = nl < 0 ? text.length : nl - 1;
      out += ' ';
      continue;
    }
    if (ch === '"') {
      let j = i + 1;
      for (; j < text.length && text[j] !== '"'; j++) if (text[j] === '\\') j++;
      out += text.slice(i, j + 1);
      i = j;
      continue;
    }
    out += ch;
  }
  return out.replace(/\s+/g, ' ').trim().replace(/;$/, '').trim();
}

/**
 * A forbid that reads what happened in the session rather than what the call is (AA-2): the prompt-injection gate
 * (`context.risk`), session taint, the task, a freeze window, delegation. An auto-allow never touches one: it would
 * lift that guard for the command whatever the session did.
 */
export function readsSessionContext(stmt: string): boolean {
  return /context\.(risk|session|task|freeze|delegation)\b/.test(codeOf(stmt));
}

export type AutoAllowEditResult = { ok: true; cedar: string; forbids: number } | { ok: false; reason: 'no-approvable-forbid' | 'already-allowed' | 'needs-refresh' };

/**
 * The policy text with the forbids that held the approved calls also lifted for `signature`, for the scope's agents
 * only: an `unless` clause, marked with a comment naming `marker` (the suggestion), added before the forbid's `;`.
 * Lifted: an approvable forbid (`unless { context.approved }`) whose text is one of `scope.heldStatements` (earlier
 * auto-allow clauses aside) and that reads no session context. Every other statement is left exactly as it is, a
 * forbid added after the approvals were counted included. A forbid that already carries the same condition is not
 * changed again. A scope with no agent or no held statement (stored before the fix) changes nothing: `needs-refresh`.
 */
export function withAutoAllowException(cedar: string, signature: AutoAllowSignature, marker: string, scope: AutoAllowScope): AutoAllowEditResult {
  if (!scope?.agentIds?.length || typeof signature?.command !== 'string') return { ok: false, reason: 'needs-refresh' };
  // Only the statements that held the approved calls, never every approvable forbid in the policy.
  const held = (scope.heldStatements ?? []).map(normalizeCedarStatement).filter((h) => h.length > 0);
  if (!held.length) return { ok: false, reason: 'needs-refresh' };
  const wasHeld = (stmt: string) => {
    const n = normalizeCedarStatement(stmt);
    return held.some((h) => n === h || n.startsWith(`${h} unless {`));
  };
  const condition = autoAllowCondition(signature, scope);
  // The marker and the label (program names and, since AA-1, the command) are flattened to one line,
  // so nothing in them can end the comment and become Cedar.
  const clause = `\n// SwaYantra auto-allow ${commentSafe(marker)}: ${commentSafe(autoAllowSignatureLabel(signature), 400)}\nunless { ${condition} }`;
  const spans = cedarStatements(cedar);
  let out = '';
  let last = 0;
  let forbids = 0;
  let already = 0;
  for (const span of spans) {
    const stmt = cedar.slice(span.start, span.end);
    if (!isApprovableForbid(stmt) || readsSessionContext(stmt) || !wasHeld(stmt)) continue;
    if (stmt.includes(condition)) {
      already++;
      continue;
    }
    out += cedar.slice(last, span.end) + clause;
    last = span.end;
    forbids++;
  }
  if (!forbids) return { ok: false, reason: already ? 'already-allowed' : 'no-approvable-forbid' };
  return { ok: true, cedar: out + cedar.slice(last), forbids };
}
