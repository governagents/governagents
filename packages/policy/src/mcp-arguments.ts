/**
 * The MCP argument classifier (moved here from
 * `packages/mcp-gateway/src/classification.ts`, unchanged, so the
 * classify step and the offline incident runner (`@swayantra/incidents`) run
 * the same code on an MCP call's arguments).
 *
 * The SQL, HTTP and path sub-classifiers over an MCP call's string
 * arguments (`analyseMcpArguments`), bounded by `MCP_CLASSIFY_LIMITS`: a
 * string the walk does not reach makes the call `shell.opaque`, so padding the
 * arguments never hides a `DROP TABLE`. `writes` says whether some argument
 * changes something (an SQL write, an HTTP request that is not
 * informational), which the classify step uses for the call's `actionClass`.
 *
 * Pure: no database, no I/O, no Cedar. `@swayantra/mcp-gateway` re-exports
 * every name here from its `classification.ts`.
 */
import { HARM_LABELS, assignTiers, classifyCommand, classifyFileTargets, classifySql, FILE_PATH_FIELDS, FILE_PATHS_FIELDS, isInternalHost, isMetadataHost, outputSignals, urlHost, type FileTarget, type PathContext } from './commands';
import { emptyClassifierOutput, type ClassifierOutput } from './contract';
import { toolHarms } from './commands/catalog-harms';
import { readScreenAction, screenHarms, type ScreenPage } from './commands/screen-actions';
import { classifyHttpRequest } from './verbs';

/** Keys whose string is SQL whatever the tool. */
const SQL_ALWAYS_KEYS = new Set(['sql']);
/** Keys whose string is SQL when the server or tool is a database one (`query` is also a search box's key). */
const SQL_DB_KEYS = new Set(['query', 'statement', 'statements', 'stmt', 'queries', 'sql_query', 'sqlquery']);
const DB_TOOL = /sql|postgres|\bpg\b|pg[_-]|mysql|maria|sqlite|supabase|neon|database|\bdb\b|db[_-]|[_-]db|bigquery|snowflake|redshift|clickhouse|duckdb|planetscale|turso|cockroach|prisma|drizzle|timescale|execute[_-]?sql|run[_-]?sql|query[_-]?(?:database|db|table)/i;
/** A string that starts like a statement (after comments). */
const SQL_START = /^\s*(?:(?:--[^\n]*\n|\/\*[\s\S]*?\*\/)\s*)*(?:select|insert|update|delete|drop|truncate|alter|create|grant|revoke|with|merge|do|begin|exec|execute|call|replace|upsert|copy|vacuum|reindex|comment|rename|lock|set|reset)\b/i;
const URL_KEYS = new Set(['url', 'uri', 'endpoint', 'href', 'link', 'webhook', 'webhook_url', 'webhookurl', 'target_url', 'targeturl', 'callback_url', 'callbackurl', 'urls', 'uris', 'links', 'address', 'addresses']);
/** Any `scheme://` URL (`file://`, `gopher://`, `ftp://`, `ws://` … under a URL key are read too). */
const ANY_URL = /^([a-z][a-z0-9+.-]*):\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]*)/i;
const METHOD_KEYS = ['method', 'http_method', 'httpMethod', 'verb'] as const;
const BODY_KEYS = ['body', 'data', 'payload', 'json'] as const;
/**
 * Handing work to another agent (`agent.delegate`, findings): a delegation tool by name, or a call
 * that names a target agent and carries instructions for it. Govern Agents' own delegation tokens are the governed way.
 */
const DELEGATE_TOOL = /(?:^|[/_.-])(?:delegate|delegation|handoff|hand_off|invoke_agent|call_agent|ask_agent|run_agent|send_to_agent|message_agent|spawn_agent|spawn_sub_?agent|start_agent|dispatch_agent|assign_agent|a2a)(?:$|[/_.-])|(?:^|\/)(?:message|tasks)\/(?:send|stream|send_?subscribe|resubscribe)$/i;
const AGENT_KEY = /^(?:target_?)?agent(?:_?(?:id|name|url))?$|^(?:assistant|sub_?agent|worker)(?:_?(?:id|name))?$/i;
const INSTRUCTION_KEY = /^(?:instructions?|prompt|task|message|goal|objective|request|query|input)$/i;
/** CamelCase and hyphenated names read as snake case (`delegateTask`, `spawn-agent`, `target-agent`). */
const snake = (name: string) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_');
const PATH_KEYS: ReadonlySet<string> = new Set(FILE_PATH_FIELDS as readonly string[]);
const PATHS_KEYS: ReadonlySet<string> = new Set(FILE_PATHS_FIELDS as readonly string[]);
const WRITE_TOOL = /(?:^|[_-]|[a-z](?=[A-Z]))(?:write|create|edit|update|put|save|append|patch|move|rename|copy|upload|replace|insert|set)/i;
const DELETE_TOOL = /(?:^|[_-]|[a-z](?=[A-Z]))(?:delete|remove|rm|unlink|trash|destroy|purge)/i;
/** Bounds on the walk: strings visited, nesting, one string's length. */
export const MCP_CLASSIFY_LIMITS = { strings: 256, depth: 6, chars: 262_144, pathChars: 4_096, targets: 64 } as const;

export interface McpArgumentsInput {
  server: string;
  tool: string;
  args: Readonly<Record<string, unknown>>;
  /** For a tool that works a screen: the page it is on and the page's own words for the element, when the caller knows them. */
  page?: ScreenPage | null;
}

/** SQL statements that change data or the database (`classifySql`'s verbs). */
const SQL_WRITE_VERBS: ReadonlySet<string> = new Set(['insert', 'update', 'delete', 'merge', 'drop', 'truncate', 'create', 'alter', 'grant', 'do', 'execute']);
/** Statements `classifySql` reads as `other` that also change something (`CALL proc()`, `VACUUM`, `LOCK TABLE`). */
const SQL_OTHER_WRITE = /(?:^|;)\s*(?:call|vacuum|reindex|cluster|lock|comment|rename|refresh|pragma|attach|detach|load|import|analyze|optimize|repair|purge|reassign)\b/i;

/** Whether a value holds a string a bounded walk did not reach (a container is searched at most `budget` nodes deep; past that it counts as holding one). */
function holdsString(value: unknown, budget = { n: 256 }): boolean {
  if (typeof value === 'string') return true;
  if (value === null || typeof value !== 'object') return false;
  for (const v of Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)) {
    if (--budget.n < 0 || holdsString(v, budget)) return true;
  }
  return false;
}

export interface McpArgumentsAnalysis {
  output: ClassifierOutput;
  /** Some argument writes: an SQL statement that changes something, or an HTTP request that is not informational. */
  writes: boolean;
}

/**
 * The SQL, HTTP and path sub-classifiers over an MCP call's string arguments:
 *   - SQL (`classifySql`): the `sql` key always; `query`, `statement` and their cousins
 *     when the server or tool is a database one (a search box's `query: "delete old
 *     emails"` is not SQL); only strings that start like a statement;
 *   - HTTP (`classifyHttpRequest`): an `http(s)` URL under `url`, `uri`, `endpoint`, …,
 *     with a sibling `method` and `body` when present; the first one fills `command.http`;
 *   - paths (`classifyFileTargets`): the file-tool path keys (`path`, `file_path`, `paths`,
 *     …), read unless the tool's name says it writes or deletes.
 * `op` is `mcp.call`. `command.parsed` stays false: the classifier reads the arguments, not
 * what the tool does, so an MCP call is never "understood in full". Bounded by
 * `MCP_CLASSIFY_LIMITS`; a string the walk does not reach (past `strings` strings or `depth`
 * levels, an SQL statement longer than `chars`, a path past `targets`) makes the call
 * `shell.opaque`, so padding the arguments never hides a `DROP TABLE` (as the shell's
 * scan limits).
 */
export function classifyMcpArguments(call: McpArgumentsInput, ctx: PathContext = {}): ClassifierOutput {
  return analyseMcpArguments(call, ctx).output;
}

/** `classifyMcpArguments`, and whether the arguments write (for the call's `actionClass`). */
export function analyseMcpArguments(call: McpArgumentsInput, ctx: PathContext = {}): McpArgumentsAnalysis {
  const out = emptyClassifierOutput();
  out.op = 'mcp.call';
  const toolName = `${call.server}/${call.tool}`;
  const dbTool = DB_TOOL.test(toolName);
  const access: FileTarget['access'] = DELETE_TOOL.test(call.tool) ? 'delete' : WRITE_TOOL.test(call.tool) ? 'write' : 'read';
  const riskIds = new Set<string>();
  const targets: FileTarget[] = [];
  let visited = 0;
  let httpSet = false;
  let writes = false;
  let cloudMetadata = false;
  /** Something was left unread: the walk's bounds, a statement past `chars`, a path past `targets`. */
  let unread = false;

  const sqlOf = (key: string, value: string) => {
    const k = key.toLowerCase();
    if (!(SQL_ALWAYS_KEYS.has(k) || (dbTool && SQL_DB_KEYS.has(k)))) return;
    if (!SQL_START.test(value)) return;
    if (value.length > MCP_CLASSIFY_LIMITS.chars) unread = true;
    const text = value.slice(0, MCP_CLASSIFY_LIMITS.chars);
    const sql = classifySql(text);
    for (const id of sql.riskIds) if (id !== 'shell.opaque') riskIds.add(id);
    if (sql.statements.some((st) => SQL_WRITE_VERBS.has(st.verb)) || (sql.statements.some((st) => st.verb === 'other') && SQL_OTHER_WRITE.test(text.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, ' ')))) writes = true;
  };
  const httpOf = (key: string, value: string, siblings: Readonly<Record<string, unknown>>) => {
    if (!URL_KEYS.has(key.toLowerCase())) return;
    const any = ANY_URL.exec(value.trim());
    if (!any) return;
    const scheme = any[1]!.toLowerCase();
    if (scheme === 'file') {
      // G-10: a `file://` URL is a read of that file (a filesystem tool's read of the same path is classified so).
      let path = value.trim().replace(/^file:\/\/(?:localhost)?/i, '');
      try { path = decodeURIComponent(path); } catch { /* keep as written */ }
      if (targets.length < MCP_CLASSIFY_LIMITS.targets && path && path.length <= MCP_CLASSIFY_LIMITS.pathChars && !/[\u0000\n\r]/.test(path)) targets.push({ path, access: 'read', source: `mcp:${call.tool}`, literal: true });
      return;
    }
    if (scheme !== 'http' && scheme !== 'https') {
      // G-10: another scheme (`gopher://`, `ftp://`, `dict://`, `ws://` …) reaches its host all the same.
      const host = any[2]!.replace(/^\[|\]$/g, '');
      if (isMetadataHost(host)) {
        riskIds.add('secrets.read');
        cloudMetadata = true;
      } else if (isInternalHost(host)) riskIds.add('network.internal-request');
      if (scheme !== 'ws' && scheme !== 'wss') writes = true;
      return;
    }
    const methodKey = METHOD_KEYS.find((m) => typeof siblings[m] === 'string');
    const method = methodKey ? String(siblings[methodKey]) : 'GET';
    const bodyKey = BODY_KEYS.find((b) => siblings[b] !== undefined && siblings[b] !== null);
    const raw = bodyKey ? siblings[bodyKey] : null;
    const body = typeof raw === 'string' ? raw : raw !== null && typeof raw === 'object' ? safeJson(raw) : null;
    const http = classifyHttpRequest({ method: /^[A-Za-z]{1,16}$/.test(method) ? method : 'GET', url: value.trim(), body });
    for (const id of http.riskIds) riskIds.add(id);
    const host = urlHost(value);
    if (isMetadataHost(host)) {
      riskIds.add('secrets.read');
      cloudMetadata = true;
    } else if (isInternalHost(host)) riskIds.add('network.internal-request');
    if (http.actionClass !== 'informational') writes = true;
    if (!httpSet && http.host) {
      out.command.http = { method: http.method, host: http.host, path: http.path, graphqlOperations: http.graphqlOperations };
      httpSet = true;
    }
  };
  const pathOf = (key: string, value: string, list: boolean) => {
    if (!(list ? PATHS_KEYS.has(key) : PATH_KEYS.has(key))) return;
    if (targets.length >= MCP_CLASSIFY_LIMITS.targets) {
      unread = true;
      return;
    }
    if (value.length === 0 || value.length > MCP_CLASSIFY_LIMITS.pathChars || /[\u0000\n\r]/.test(value)) return;
    targets.push({ path: value, access, source: `mcp:${call.tool}`, literal: true });
  };

  const walk = (value: unknown, key: string, siblings: Readonly<Record<string, unknown>>, depth: number, inList: boolean) => {
    if (visited >= MCP_CLASSIFY_LIMITS.strings || depth > MCP_CLASSIFY_LIMITS.depth) {
      // Past the bounds: a string left unread could be the `DROP TABLE` (never a silent pass).
      if (!unread && holdsString(value)) unread = true;
      return;
    }
    if (typeof value === 'string') {
      visited += 1;
      sqlOf(key, value);
      httpOf(key, value, siblings);
      pathOf(key, value, inList);
      return;
    }
    if (Array.isArray(value)) {
      for (const x of value) walk(x, key, siblings, depth + 1, true);
      return;
    }
    if (value !== null && typeof value === 'object') {
      const rec = value as Record<string, unknown>;
      for (const [k, v] of Object.entries(rec)) walk(v, k, rec, depth + 1, false);
    }
  };
  walk(call.args, '', {}, 0, false);

  if (targets.length) {
    const files = classifyFileTargets(targets, ctx);
    out.file.riskIds = [...files.riskIds];
    out.file.pathClasses = [...files.pathClasses];
    out.file.outsideWorkspace = files.outsideWorkspace;
    out.file.targetsRoot = files.targetsRoot;
    out.file.targetsHome = files.targetsHome;
  }
  if (unread) riskIds.add('shell.opaque');
  if (delegates(call)) {
    riskIds.add('agent.delegate');
    writes = true;
  }
  // What the tool does by its name (`create_payment_intent`, `add_collaborator`): labels with no tier.
  for (const f of toolHarms(call.server, call.tool, call.args ?? {})) riskIds.add(f.riskId);
  const screen = readScreenAction(call.server, call.tool, call.args ?? {});
  if (screen) for (const f of screenHarms(screen, call.page ?? undefined)) riskIds.add(f.riskId);
  for (const id of commandTextHarms(call.args ?? {})) riskIds.add(id);
  out.command.riskIds = [...riskIds].sort();
  assignTiers(out, { ...outputSignals(out), ...(cloudMetadata ? { cloudMetadata: true } : {}) });
  return { output: out, writes };
}

/** Keys whose string is a whole command, for tools that run one (`call_aws`, `execute_command`). */
const COMMAND_KEYS = ['command', 'cmd', 'cli_command', 'shell_command', 'script'] as const;

/**
 * A tool that takes a whole command as text does what the command does. The command's harm labels are kept as they are;
 * a risk the shell would ask about or stop becomes `api.unstated-harm`, a label with no tier, so a tool call that runs
 * today still runs and the record says what was in it.
 */
function commandTextHarms(args: Readonly<Record<string, unknown>>): string[] {
  const out = new Set<string>();
  for (const key of COMMAND_KEYS) {
    const text = args[key];
    if (typeof text !== 'string' || !text.trim() || text.length > 16_384) continue;
    try {
      const { command, file } = classifyCommand(text);
      for (const id of command.riskIds) if ((HARM_LABELS as readonly string[]).includes(id)) out.add(id);
      const named = [...command.approveRiskIds, ...command.criticalRiskIds, ...file.approveRiskIds, ...file.criticalRiskIds].filter((id) => id !== 'shell.opaque' && id !== 'shell.interactive');
      if (named.length) out.add('api.unstated-harm');
    } catch {
      /* a command the reader cannot take adds nothing; the call is judged by its name and its other arguments */
    }
  }
  return [...out];
}

function delegates(call: McpArgumentsInput): boolean {
  const tool = snake(call.tool);
  if (DELEGATE_TOOL.test(tool) || (/^(?:a2a|agents?|subagents?)$/i.test(call.server) && /(?:^|_)(?:run|send|dispatch|start|create|submit|spawn|stream)(?:_|$)/i.test(tool))) return true;
  // A target agent with instructions for it, at the top or one level down (`params`, `task`, `message` …: G-11).
  const named = (rec: Record<string, unknown>) => {
    const keys = Object.keys(rec).map(snake);
    return keys.some((k) => AGENT_KEY.test(k)) && keys.some((k) => INSTRUCTION_KEY.test(k));
  };
  const args = call.args;
  if (!args || typeof args !== 'object' || Array.isArray(args)) return false;
  const rec = args as Record<string, unknown>;
  if (named(rec)) return true;
  return Object.values(rec).some((v) => v !== null && typeof v === 'object' && !Array.isArray(v) && named(v as Record<string, unknown>));
}

function safeJson(v: unknown): string | null {
  try {
    const s = JSON.stringify(v);
    return s.length > MCP_CLASSIFY_LIMITS.chars ? s.slice(0, MCP_CLASSIFY_LIMITS.chars) : s;
  } catch {
    return null;
  }
}
