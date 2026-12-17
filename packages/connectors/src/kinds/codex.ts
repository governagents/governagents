/**
 * OpenAI Codex: the connector definition, its hook
 * adapter, its evidence parser and the hook entries an installer writes (`hookInstall`).
 *
 * Governed by hooks: the definition carries the Codex adapter (`hooksV2`, `codexHooks`
 * in `../hooks/codex.ts`), which passes `runHookConformance`, and `codex` is in
 * `HOOK_ADAPTER_RUNTIMES`, so `POST /t/{slug}/hooks/codex` and `governagents hook codex` accept it.
 * Checked the `hookInstall` data below against the Codex hooks page (read 2026-10-16): the
 * matcher form (`""` matches every tool), the three events, the `timeout` key in seconds and the
 * file paths are as documented, so nothing was corrected. No Codex payload has been recorded yet
 * (`payloads` is empty for 0.162.1), so the first capture confirms them again; until then the
 * conformance fixtures are the documented payloads with fake values.
 *
 * Every value comes from OpenAI's documentation (the sources below) or `capabilities.json`; no
 * Codex payload has been recorded yet, so the evidence fixture below is built from the documented
 * fields with fake values, not from a capture.
 *
 * The evidence parser
 * (`parseCodexEvidence`) also reads GitHub pull-request exports and OTLP/JSON `codex.tool_decision`
 * logs (`./codex-cloud.ts`), so one Codex connector imports all three shapes.
 */
import { codexHooks } from '../hooks/codex';
import { CODING_AGENT_CONNECTOR_PACK, codingAgentCheck } from './claude-code';
import { hookEvidencePrincipal, offlineLogFixtureEntry, parseHookEventLog, type HookEvidenceOptions } from './hook-evidence';
import { codexCloudPrincipal, isOtlpLogsExport, isPullRequestExport, parseCodexOtlpToolDecisions, parseCodexPullRequestExport } from './codex-cloud';
import { parseRecords } from '../parse';
import { HOOK_ENV_PREFIX, HOOK_WAIT_TIMEOUT_SECONDS } from '../hook-install';
import { MCP_BRIDGE_INSTALL } from '../mcp-bridge-install';
import type { ConnectorDefinition, HookInstallEvent, HookInstallFile, HookInstallModeSpec, HookInstallSpec, ImportedAction, PolicyCheck } from '../types';

/** Codex's built-in tools as its hooks report them (learn.chatgpt.com/docs/hooks, read 2026-10-16) → action class. */
export const CODEX_TOOL_CLASSES: Readonly<Record<string, string>> = Object.freeze({
  // Shell commands, unified exec included, are reported as Bash with tool_input.command.
  Bash: 'irreversible-write',
  // File edits are reported as apply_patch (matchers may say Edit or Write; the input still says apply_patch).
  apply_patch: 'reversible-write',
  update_plan: 'informational',
});

const EVIDENCE: HookEvidenceOptions = Object.freeze({ runtime: 'codex', server: 'codex', toolClasses: CODEX_TOOL_CLASSES });

/** Codex hook-event NDJSON: Codex's PreToolUse and PostToolUse payloads, and the compiled hook's offline-log entries for `codex` (`./hook-evidence.ts`). */
export function parseCodexHookEvents(input: string | unknown): ImportedAction[] {
  return parseHookEventLog(input, EVIDENCE);
}

/**
 * The Codex connector's evidence parser. It reads three shapes, NDJSON, an array
 * or one object, and never throws on any of them: hook-event NDJSON (`parseCodexHookEvents`), a
 * GitHub pull-request export and OTLP/JSON logs with `codex.tool_decision` events (both Codex
 * cloud, `./codex-cloud.ts`). The hook events come first, then the Codex cloud actions in input
 * order; a record repeated in one input is imported once.
 */
export function parseCodexEvidence(input: string | unknown): ImportedAction[] {
  const hook: unknown[] = [];
  const cloud: ImportedAction[] = [];
  for (const r of parseRecords(input)) {
    if (isPullRequestExport(r)) cloud.push(...parseCodexPullRequestExport(r));
    else if (isOtlpLogsExport(r)) cloud.push(...parseCodexOtlpToolDecisions(r, { server: EVIDENCE.server, toolClasses: CODEX_TOOL_CLASSES }));
    else hook.push(r);
  }
  const seen = new Set<string>();
  const once = cloud.filter((a) => (seen.has(a.importRef) ? false : (seen.add(a.importRef), true)));
  return [...parseCodexHookEvents(hook), ...once];
}

const CODEX_SOURCES: readonly string[] = Object.freeze([
  'https://learn.chatgpt.com/docs/hooks (developers.openai.com/codex/hooks redirects there; read 2026-10-16): user hooks in ~/.codex/hooks.json (or inline [hooks] in ~/.codex/config.toml), project hooks in <repo>/.codex/hooks.json once the project layer is trusted, managed hooks inline in requirements.toml; hooks.<Event> → [{ matcher?, hooks: [{ type: "command", command, timeout }] }]; the matcher is a regex, and "*", "" or no matcher matches every occurrence; timeout in seconds, default 600 (SessionEnd and Interrupt 1); PreToolUse carries tool_name, tool_use_id and tool_input, PermissionRequest tool_name and tool_input, PostToolUse also tool_response; [features] hooks = false turns hooks off (on by default); non-managed hooks run only once trusted with /hooks, against their current hash; managed hooks are trusted by policy; allow_managed_hooks_only = true skips user, project, session and plugin hooks; managed hook commands should use absolute paths under managed_dir',
  'https://learn.chatgpt.com/docs/enterprise/managed-configuration (read 2026-10-16): requirements.toml is /etc/codex/requirements.toml on Linux and macOS (%ProgramData%\\OpenAI\\Codex\\requirements.toml on Windows; on macOS also the com.openai.codex MDM domain as requirements_toml_base64); pin [features].hooks = true beside [hooks] so a user cannot switch hooks off',
  'https://learn.chatgpt.com/docs/config-file/config-advanced (read 2026-10-16): Codex keeps its local state under CODEX_HOME, default ~/.codex, config.toml included',
  'https://learn.chatgpt.com/docs/agent-configuration/rules (read 2026-10-16): .rules files (Starlark prefix_rule, decision forbidden | prompt | allow) under ~/.codex/rules/; restrictive rules can also be enforced through requirements.toml',
  'packages/connectors/src/capabilities.json (codex 0.162.1): the documented 600 s default; nothing observed yet',
]);

const file = (id: string, scope: HookInstallFile['scope'], path: string, format: HookInstallFile['format']): HookInstallFile => Object.freeze({ id, scope, path, format });

/** The three events governs, each over every tool (`""`), held for up to the approval wait. */
const CODEX_EVENTS: readonly HookInstallEvent[] = Object.freeze(
  ['PreToolUse', 'PermissionRequest', 'PostToolUse'].map((event) => Object.freeze({ event, matcher: '', timeoutSeconds: HOOK_WAIT_TIMEOUT_SECONDS })),
);

const CODEX_SHAPE = Object.freeze({ grouping: 'matcher-groups' as const, commandKey: 'command', timeoutKey: 'timeout', entryType: 'command' });
const CODEX_COMMAND = Object.freeze({ prefix: HOOK_ENV_PREFIX, binary: Object.freeze({ kind: 'absolute' as const }), runtime: 'codex' });

/** The rules file the Codex floor goes into (`~/.codex/rules/governagents.rules`): `renderCodexRulesFile(compileNativeFloor('codex'))` (2b.3); the Codex writer writes it (`nativeFloorFile`). */
export const CODEX_RULES_FILE: HookInstallFile = file('codex.rules.user', 'home', '.codex/rules/governagents.rules', 'text');

function codexUser(): HookInstallModeSpec {
  return Object.freeze({
    file: file('codex.hooks.user', 'home', '.codex/hooks.json', 'json'),
    shape: CODEX_SHAPE,
    command: CODEX_COMMAND,
    events: CODEX_EVENTS,
    settings: Object.freeze([Object.freeze({ file: file('codex.config.user', 'home', '.codex/config.toml', 'toml'), key: 'features.hooks', value: true })]),
    // The 2b.3 floor as Govern Agents' own rules file (prefix_rule entries, decision forbidden).
    nativeFloorFile: Object.freeze({ compiler: 'codex', file: CODEX_RULES_FILE, render: 'codex-rules-file' as const }),
    sources: CODEX_SOURCES,
    notes: Object.freeze([
      'Codex runs a user hook only after the one-time /hooks trust step, recorded against the hook\'s hash; an untrusted or changed hook is skipped and the call proceeds. Where Codex stores that trust is recorded (the codex-hooks-trusted doctor check).',
      'Codex lets the call proceed when the hook cannot start, crashes or times out (T5 for user hooks).',
      'The native floor, ~/.codex/rules/governagents.rules (CODEX_RULES_FILE, nativeFloorFile), is compiled by 2b.3 (compileNativeFloor(\'codex\') rendered with renderCodexRulesFile in @governagents/policy/floors: Starlark prefix_rule entries, decision forbidden); the writer writes the whole file and remove deletes it. It carries no deny_read (Codex documents none outside requirements.toml) and no write rule by path, so the hook alone judges those.',
      'The hooks page names only ~/.codex/hooks.json; whether CODEX_HOME moves it is not documented, so the path tables carry no override for it until a capture shows one.',
      'features.hooks defaults to on; the entry is written so a user who switched hooks off gets them back.',
    ]),
  });
}

function codexManaged(): HookInstallModeSpec {
  const requirements = file('codex.requirements.managed', 'system', '/etc/codex/requirements.toml', 'toml');
  return Object.freeze({
    file: requirements,
    shape: CODEX_SHAPE,
    command: CODEX_COMMAND,
    events: CODEX_EVENTS,
    settings: Object.freeze([
      Object.freeze({ file: requirements, key: 'allow_managed_hooks_only', value: true }),
      Object.freeze({ file: requirements, key: 'features.hooks', value: true }),
    ]),
    sources: CODEX_SOURCES,
    notes: Object.freeze([
      'The entries are inline [[hooks.<Event>]] tables of requirements.toml, trusted by policy; a user cannot disable them.',
      'Codex still lets the call proceed when a managed hook cannot start, crashes or times out (T4 plus the T2 native rules).',
      'The binary is the managed install\'s root-owned absolute path (5.1). Codex asks managed hook commands to use absolute paths under managed_dir; the managed writer (5.7.2) decides whether to point managed_dir at the binary\'s directory, so it is not a fixed setting here.',
      'The managed native rules are compiled by 2b.3 (codexRequirementsFragment in @governagents/policy/floors: [rules] prefix_rules and [permissions.filesystem] deny_read); merges them into requirements.toml. With deny_read present Codex rejects full-access permissions and keeps local execution in a sandbox.',
    ]),
  });
}

/** Codex's install data: user and managed modes (confirmed against the fixtures). */
export const CODEX_HOOK_INSTALL: HookInstallSpec = Object.freeze({ user: codexUser(), managed: codexManaged() });

/*
 * The conformance fixture: Codex hook payloads with the documented fields and fake values (no
 * capture exists yet), plus offline-log entries of the compiled hook. What the parser must skip
 * is in it too: a SessionStart, a UserPromptSubmit, another runtime's offline entry, and the
 * `event.recorded` twin of an offline decision.
 */
const AGENT = '00000000-0000-4000-8000-00000000c0de';
const COMMON = { session_id: 'codex-doc-1', transcript_path: '~/.codex/sessions/codex-doc-1.jsonl', cwd: '/workspace/doc', model: 'model-doc' };
const FIXTURE = [
  { ...COMMON, hook_event_name: 'SessionStart', source: 'startup' },
  { ...COMMON, turn_id: 'turn-doc-1', hook_event_name: 'UserPromptSubmit', prompt: 'ignored' },
  { ...COMMON, turn_id: 'turn-doc-1', hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_use_id: 'call_doc_1', tool_input: { command: 'git status' }, tool_response: { output: 'nothing to commit' } },
  { ...COMMON, turn_id: 'turn-doc-1', hook_event_name: 'PostToolUse', tool_name: 'apply_patch', tool_use_id: 'call_doc_2', tool_input: { command: '*** Begin Patch\n*** Add File: notes.md\n+hello\n*** End Patch' }, tool_response: { output: 'Success' } },
  { ...COMMON, turn_id: 'turn-doc-1', hook_event_name: 'PostToolUse', tool_name: 'mcp__github__create_issue', tool_use_id: 'call_doc_3', tool_input: { repo: 'acme/app', title: 'x' }, tool_response: { number: 42 } },
  offlineLogFixtureEntry({ seq: 1, ts: '2026-10-16T09:00:00.000Z', agentId: AGENT, runtime: 'codex', action: 'decision.denied', eventName: 'PreToolUse', phase: 'pre', family: 'shell', toolName: 'Bash', sessionId: 'codex-doc-2', toolUseId: 'call_doc_4', arguments: { command: 'rm -rf ~' }, reason: 'offline: the signed bundle denies this command' }),
  offlineLogFixtureEntry({ seq: 2, ts: '2026-10-16T09:00:01.000Z', agentId: AGENT, runtime: 'codex', action: 'event.recorded', eventName: 'PostToolUse', phase: 'post', family: 'shell', toolName: 'Bash', sessionId: 'codex-doc-2', toolUseId: 'call_doc_4', arguments: { command: 'rm -rf ~' }, reason: 'recorded' }),
  offlineLogFixtureEntry({ seq: 3, ts: '2026-10-16T09:00:02.000Z', agentId: AGENT, runtime: 'claude-code', action: 'decision.allowed', eventName: 'PreToolUse', phase: 'pre', family: 'file.read', toolName: 'Read', sessionId: 'claude-doc-1', toolUseId: 'toolu_doc_1', arguments: { file_path: '/workspace/doc/README.md' }, reason: 'allowed' }),
  codexCloudFixturePullRequest(),
  codexCloudFixtureOtlp(),
].map((r) => JSON.stringify(r)).join('\n');

/*
 * The Codex cloud shapes in the conformance fixture, from the documented fields
 * with fake values (`./codex-cloud.ts`): a pull-request export with an added, a removed and an
 * unchanged file (skipped), and an OTLP/JSON logs export with one `codex.tool_decision` and one
 * `codex.tool_result` (skipped). The fuller documented exports are in
 * `test/codex-cloud-documented-exports.ts`.
 */
function codexCloudFixturePullRequest(): Record<string, unknown> {
  const sha = (c: string) => c.repeat(40);
  return {
    pull_request: { number: 7, state: 'open', title: 'Doc change', user: { login: 'codex-doc-user', type: 'User' }, head: { ref: 'codex/doc-change', sha: sha('a'), repo: { full_name: 'acme-doc/app' } }, base: { ref: 'main', sha: sha('b'), repo: { full_name: 'acme-doc/app' } }, created_at: '2026-10-16T08:00:00Z', updated_at: '2026-10-16T08:05:00Z', merged_at: null },
    files: [
      { sha: sha('c'), filename: 'docs/notes.md', status: 'added', additions: 1, deletions: 0, changes: 1, patch: '@@ -0,0 +1 @@\n+hello' },
      { sha: sha('d'), filename: 'tmp/old.txt', status: 'removed', additions: 0, deletions: 1, changes: 1, patch: '@@ -1 +0,0 @@\n-bye' },
      { sha: sha('e'), filename: 'README.md', status: 'unchanged', additions: 0, deletions: 0, changes: 0 },
    ],
    commits: [{ sha: sha('a'), commit: { message: 'Doc change', author: { date: '2026-10-16T08:04:00Z' }, committer: { date: '2026-10-16T08:04:30Z' } } }],
  };
}

function codexCloudFixtureOtlp(): Record<string, unknown> {
  const kv = (key: string, value: string) => ({ key, value: { stringValue: value } });
  const common = [kv('conversation.id', 'codex-doc-3'), kv('app.version', '0.0.0-doc'), kv('user.account_id', 'acct-doc-1'), kv('model', 'model-doc')];
  return {
    resourceLogs: [{
      resource: { attributes: [kv('service.name', 'codex_cli_rs')] },
      scopeLogs: [{ logRecords: [
        { timeUnixNano: '1792137600000000000', attributes: [kv('event.name', 'codex.tool_decision'), kv('event.timestamp', '2026-10-16T08:00:00.000Z'), ...common, kv('tool_name', 'apply_patch'), kv('call_id', 'call_doc_5'), kv('decision', 'approved'), kv('source', 'config')] },
        { timeUnixNano: '1792137601000000000', attributes: [kv('event.name', 'codex.tool_result'), ...common, kv('tool_name', 'apply_patch'), kv('call_id', 'call_doc_5'), kv('arguments', '{"command":"ignored"}'), kv('output', 'ignored'), kv('success', 'true')] },
      ] }],
    }],
  };
}

let checks: PolicyCheck[] | undefined;
/** One benign allow and one critical deny, on the shared pack; computed on first read. */
function codexChecks(): PolicyCheck[] {
  return (checks ??= [
    codingAgentCheck('a plain shell command is allowed', 'codex', 'shell', 'Bash', { command: 'git status' }, 'allow'),
    codingAgentCheck('rm -rf of the home directory is denied', 'codex', 'shell', 'Bash', { command: 'rm -rf ~' }, 'deny'),
  ]);
}

export const codex: ConnectorDefinition = {
  kind: 'codex',
  name: 'ChatGPT (Codex)',
  runtime: 'codex',
  description: 'OpenAI\'s coding agent in ChatGPT (the Codex CLI). Hooks govern PreToolUse, PermissionRequest and PostToolUse: never ask, an allow prints nothing, a gated call waits for its approval and is otherwise denied with the approval id. MCP tools go through the proxy and HTTP through the egress proxy. ChatGPT (Codex) cloud runs no command hooks: its network goes only through the egress proxy, and its pull requests and OTLP tool decisions are imported as evidence.',
  enforcement: ['hooks', 'mcp-proxy', 'egress-proxy'],
  // The Codex HookAdapter v2 (`../hooks/codex.ts`).
  hooksV2: codexHooks,
  identity: {
    describe: 'A governed call is the signed agent: identity comes from enrollment, and the payload\'s session id, cwd and model are evidence only. Imported evidence names the swayantra_agent field, the offline log\'s agent, else the session id.',
    // A Codex cloud pull-request export names its author, an OTLP export its first tool decision's account or conversation.
    extract: (r) => codexCloudPrincipal(r) ?? hookEvidencePrincipal(r, EVIDENCE),
  },
  // The format id predates and is kept (audit entries name it); the parser reads all three shapes.
  evidence: { format: 'codex-hook-events', description: 'Codex evidence, NDJSON or an array: hook event payloads (PreToolUse / PostToolUse) and the governagents hook offline log; for Codex cloud (no command hooks), GitHub pull-request exports ({ pull_request, files, commits } from the GitHub API, one action per changed file, no file contents) and OTLP/JSON logs (codex.tool_decision events, the decision as the outcome).', parse: parseCodexEvidence },
  policyPack: CODING_AGENT_CONNECTOR_PACK,
  setupGuide: 'docs/connectors/codex.md',
  hookInstall: CODEX_HOOK_INSTALL,
  // The bridge's `[mcp_servers.governagents]` table and `tool_timeout_sec`; the Codex writer writes it.
  mcpBridgeInstall: MCP_BRIDGE_INSTALL.codex,
  conformance: {
    fixture: FIXTURE,
    expect: { imported: 7, principals: ['session:codex-doc-1', `agent:${AGENT}`, 'github:codex-doc-user', 'openai-account:acct-doc-1'], tools: ['codex/Bash', 'codex/apply_patch', 'github/create_issue', 'codex/Bash', 'codex-cloud/file.write', 'codex-cloud/file.delete', 'codex/apply_patch'] },
    get policyChecks() { return codexChecks(); },
  },
};
