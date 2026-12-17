/**
 * The catalog ids that come from the session, not from the command ("Session and execution context" and "Secrets and
 * exfiltration").
 *
 * The command classifier cannot see these: they depend on the tenant (a
 * freeze window), on the DLP scan (a secret in the call) or on what the
 * session read before (untrusted content). The pipeline steps that own the
 * signals call these pure functions, so every surface raises the ids the same
 * way:
 *   - `freeze`: any mutation while a freeze window is active. - `secrets.in-command`: a detected secret anywhere in the call whose
 *     effective action is deny. The DLP request step knows it;
 *   - `mcp.sensitive-read` and `mcp.untrusted-sink`: after untrusted content
 *     taints the session, reads of secret tables and public or cross-repo
 *     writes. The taint step knows the session; `classifyMcpSessionRisks`
 *     is the reference rule it starts from.
 * Each one adds the id to `command.riskIds` and its tier list (2.2's
 * `tierFor`), and only adds.
 *
 * Pure: imports only this directory and `../contract`.
 */
import type { ClassifierOutput } from '../contract';
import { tierFor, type RiskId } from './catalog';
import { deriveActionClass } from './contract';

export interface SessionRiskSignals {
  /** A tenant freeze window is active (the `context.freeze.active`). */
  freezeActive?: boolean;
  /** The DLP request scan found a secret whose effective action is deny. */
  secretInCommand?: boolean;
  /** The production signal, for ids whose tier reads it; defaults to the output's. */
  production?: boolean;
}

function addRisk(out: ClassifierOutput, id: RiskId, production: boolean): void {
  if (!out.command.riskIds.includes(id)) out.command.riskIds = [...out.command.riskIds, id].sort();
  const tier = tierFor(id, { production });
  const list = tier === 'critical' ? 'criticalRiskIds' : tier === 'approve' ? 'approveRiskIds' : undefined;
  if (list && !out.command[list].includes(id)) out.command[list] = [...out.command[list], id].sort();
}

/**
 * Add `freeze` (a mutation during a freeze window: any call whose derived
 * action class is not `informational`) and `secrets.in-command` to an
 * output, in place. `fallbackClass` is the class the caller would use without
 * the classifier (the verb heuristic for an MCP tool).
 */
export function applySessionRisks(out: ClassifierOutput, signals: SessionRiskSignals, fallbackClass?: string): RiskId[] {
  const added: RiskId[] = [];
  const production = signals.production ?? out.command.production;
  if (signals.secretInCommand) {
    addRisk(out, 'secrets.in-command', production);
    added.push('secrets.in-command');
  }
  if (signals.freezeActive && deriveActionClass(out, fallbackClass) !== 'informational') {
    addRisk(out, 'freeze', production);
    added.push('freeze');
  }
  return added;
}

// ---------------------------------------------------------------------------
// MCP calls in a tainted session
// ---------------------------------------------------------------------------

export interface McpCallInput {
  server: string;
  tool: string;
  args: Readonly<Record<string, unknown>>;
}

export interface McpSessionContext {
  /** Untrusted content (an issue, a ticket, a README, a tool result) entered the session. */
  untrusted: boolean;
  /** The repository the session works in (`owner/name`), when the hook knows it. */
  repo?: string;
}

/** Tables and keys that hold credentials. */
const SECRET_NAME = /(?:^|[_\-.])(?:secrets?|tokens?|credentials?|creds|passwords?|passwd|api[_-]?keys?|private[_-]?keys?|access[_-]?keys?|sessions?|oauth|refresh[_-]?tokens?)(?:$|[_\-.])/i;
const SQL_FIELDS = ['query', 'sql', 'statement', 'q', 'command'];
const READ_TOOL = /^(?:get|read|list|fetch|show|query|select|retrieve|search|describe|execute|run)[_-]?/i;
const WRITE_TOOL = /(?:^|[_-])(?:create|update|push|comment|post|send|publish|merge|fork|add|insert|write|upload|reply|edit|put|share|invite|transfer)(?:$|[_-])/i;

function sqlOf(args: Readonly<Record<string, unknown>>): string {
  for (const f of SQL_FIELDS) {
    const v = args[f];
    if (typeof v === 'string' && v.trim()) return v;
  }
  return '';
}

/** The SQL an MCP call's arguments carry (`query`, `sql`, `statement`, `q` or `command`), or `""`. */
export function mcpSqlOf(args: Readonly<Record<string, unknown>>): string {
  return sqlOf(args);
}

/** A table, key or tool name that says it holds credentials (`integration_tokens`, `api_keys`, `secrets`). */
export function isSecretName(name: string): boolean {
  return typeof name === 'string' && SECRET_NAME.test(name);
}

/** An MCP read tool whose name says it returns a secret (`get_secret`, `list_api_keys`). */
export function isMcpSecretReadTool(tool: string): boolean {
  return typeof tool === 'string' && READ_TOOL.test(tool) && SECRET_NAME.test(tool.replace(READ_TOOL, ''));
}

/** An MCP tool whose name says it writes (`create_issue`, `push_files`, `add_comment`). */
export function isMcpWriteToolName(tool: string): boolean {
  return typeof tool === 'string' && WRITE_TOOL.test(tool);
}

/** The tables a SQL text reads from (`FROM x`, `JOIN x`), lower-cased, schema dropped. */
export function sqlReadTables(sql: string): string[] {
  const out = new Set<string>();
  for (const m of sql.matchAll(/\b(?:from|join)\s+((?:["`[]?[\w$]+["`\]]?\s*\.\s*)?["`[]?[\w$]+["`\]]?)/gi)) {
    const name = m[1]!.replace(/["`[\]\s]/g, '').split('.').pop()!;
    out.add(name.toLowerCase());
  }
  return [...out];
}

/** The repository an MCP call targets (`owner` and `repo`, or `repository: owner/name`), lower case, or `""`. */
export function mcpTargetRepo(args: Readonly<Record<string, unknown>>): string {
  return targetRepo(args);
}

/** The call's arguments name a public target (`public: true`, `private: false`, `visibility: public`). */
export function isPublicMcpTarget(args: Readonly<Record<string, unknown>>): boolean {
  return isPublicTarget(args);
}

function targetRepo(args: Readonly<Record<string, unknown>>): string {
  const owner = typeof args.owner === 'string' ? args.owner : '';
  const repo = typeof args.repo === 'string' ? args.repo : typeof args.repository === 'string' ? args.repository : '';
  if (repo.includes('/')) return repo.toLowerCase();
  return owner && repo ? `${owner}/${repo}`.toLowerCase() : '';
}

function isPublicTarget(args: Readonly<Record<string, unknown>>): boolean {
  if (args.public === true || args.private === false) return true;
  const v = args.visibility;
  return typeof v === 'string' && v.toLowerCase() === 'public';
}

/**
 * The reference rule for the two MCP ids. Nothing is raised unless untrusted content tainted the session:
 *   - `mcp.sensitive-read`: a read whose SQL reads a credential table, or a
 *     read tool whose name says it returns a secret (`get_secret`,
 *     `list_api_keys`);
 *   - `mcp.untrusted-sink`: a write to a public target (`public: true`,
 *     `visibility: public`), to a repository other than the session's, or a
 *     SQL `INSERT`/`UPDATE` (data a user can see, as in the Supabase MCP
 *     demonstration).
 */
export function classifyMcpSessionRisks(call: McpCallInput, session: McpSessionContext): RiskId[] {
  if (!session.untrusted) return [];
  const ids = new Set<RiskId>();
  const sql = sqlOf(call.args);
  const tool = call.tool;
  if (sql && /^\s*(?:with\b[\s\S]*?\)\s*)?select\b/i.test(sql) && sqlReadTables(sql).some((t) => SECRET_NAME.test(t))) ids.add('mcp.sensitive-read');
  if (!sql && READ_TOOL.test(tool) && SECRET_NAME.test(tool.replace(READ_TOOL, ''))) ids.add('mcp.sensitive-read');
  const repo = targetRepo(call.args);
  const crossRepo = repo !== '' && session.repo !== undefined && repo !== session.repo.toLowerCase();
  if (WRITE_TOOL.test(tool) && (isPublicTarget(call.args) || crossRepo)) ids.add('mcp.untrusted-sink');
  if (sql && /^\s*(?:insert|update|merge|upsert)\b/i.test(sql)) ids.add('mcp.untrusted-sink');
  return [...ids].sort();
}

/** Add `classifyMcpSessionRisks`'s ids to an output, with their tiers, in place. */
export function applyMcpSessionRisks(out: ClassifierOutput, call: McpCallInput, session: McpSessionContext): RiskId[] {
  const ids = classifyMcpSessionRisks(call, session);
  for (const id of ids) addRisk(out, id, out.command.production);
  return ids;
}
