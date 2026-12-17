/**
 * Agent definition files.
 *
 * A coding agent's write to an agent definition file follows a tenant setting the customer's admin chooses
 * (`AGENT_DEFINITION_WRITE_SETTINGS`), with a fixed guardrail the setting never loosens
 * (`AGENT_DEFINITION_ESCALATION_FLOOR`). This file holds what the sub-steps share: the location rule that
 * `paths.ts` uses to carve the `agent-definition` path class out of `agent-config`, and the constants. This adds
 * the risk ids, the inspector, the override and the stored setting.
 *
 * **The locations** (the vendors' pages, read 17 October 2026). An agent definition is a Markdown file in the
 * `agents` folder of one of `AGENT_DEFINITION_FOLDERS`, at project or user level, or a TOML file in `.codex/agents`:
 *   - Claude Code reads `.claude/agents/` and `~/.claude/agents/`, "Markdown files with YAML frontmatter", and
 *     "scans `.claude/agents/` and `~/.claude/agents/` recursively, so you can organize definitions into subfolders"
 *     (code.claude.com/docs/en/sub-agents). So a definition may sit below the folder (`<rest>` below).
 *   - VS Code reads `.github/agents` ("any `.md` files in the `.github/agents` folder"), `.claude/agents` ("plain
 *     `.md` files"), `~/.copilot/agents` and `~/.claude/agents` (code.visualstudio.com/docs/copilot/customization/
 *     custom-agents). Copilot CLI reads `~/.copilot/agents/` and the repository's `.github/agents/`
 *     (docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference and cli-hooks-reference,
 *     "Agent-scoped hooks"; `paths.ts` cites both at its rules for those folders).
 *   - Cursor reads `.cursor/agents/`, `.claude/agents/` and `.codex/agents/`, project and user, each "a markdown file
 *     with YAML frontmatter" (cursor.com/docs/agent/subagents).
 *   - Codex reads "standalone TOML files under `~/.codex/agents/` … or `.codex/agents/`"
 *     (learn.chatgpt.com/docs/agent-configuration/subagents; developers.openai.com/codex/subagents redirects there).
 *
 * It also covers the agent folders of the coding tools Govern Agents
 * now writes agent definitions for, so a hooked agent's write there follows the same setting (vendor pages read
 * 8 December 2026; the table with links is `BUILT_IN_AGENT_DEFINITION_TARGETS` in @governagents/connectors):
 *   - Gemini CLI reads `.gemini/agents/*.md` and `~/.gemini/agents/`;
 *   - Google Antigravity reads `.agents/agents/<name>.md` or `<name>/agent.md`, and `~/.gemini/config/agents/` (the one
 *     two-segment host, `AGENT_DEFINITION_NESTED_HOSTS`);
 *   - Qwen Code reads `.qwen/agents/` and `~/.qwen/agents/`;
 *   - Kimi Code reads `.kimi-code/agents/` and `.agents/agents/`, and `~/.kimi-code/agents/` and `~/.agents/agents/`;
 *   - Qoder reads `.qoder/agents/` and `~/.qoder/agents/` (docs.qoder.com/en/cli/subagent);
 *   - CodeBuddy reads `.codebuddy/agents/` and `~/.codebuddy/agents/` (codebuddy.ai/docs/cli/sub-agents);
 *   - Trae reads `.trae/agents/`, and its page gives `~/.trae-cn/agents/` for the user folder (docs.trae.ai/ide/subagents;
 *     both are covered, since the page may carry the China edition's folder);
 *   - Grok Build (formerly Cursor) also reads `.grok/agents/` and `~/.grok/agents/`, in its Agents Window when third-party
 *     configs are on and in its Terminal UI (docs.grok.com/build/agents-window/subagents, /build/features/subagents).
 * Apart from Grok Build, these tools run no Govern Agents hook themselves: the setting applies to writes made by agents
 * that do.
 *
 * Not covered here (2.14's gaps): `*.agent.md` files outside these folders, `.github-private` organization agents,
 * VS Code profile storage and `chat.agentFilesLocations`, a moved `$COPILOT_HOME` or `$KIMI_CODE_HOME`, Grok Build's
 * `.grok/personas/*.toml`, and the folders of a workspace's own tools (Agent rules, Your own tools). They stay as they
 * are classified today.
 *
 * Pure: imports only `windows-paths.ts` (itself import-free), so `@swayantra/policy/commands` stays free of Cedar
 * and the hook bundle can carry it (`scripts/lint-hook-imports.mjs`).
 */
import { isShortName } from './windows-paths';

/** The folders whose `agents` subfolder holds agent definitions (lower-cased, as `paths.ts` matches segments). */
export const AGENT_DEFINITION_FOLDERS: readonly string[] = Object.freeze([
  '.claude', '.github', '.copilot', '.cursor', '.codex',
  // Gemini CLI, Qwen Code, Kimi Code, and Antigravity and Kimi Code's shared `.agents`.
  '.gemini', '.qwen', '.kimi-code', '.agents',
  // Qoder, CodeBuddy, Trae (both folder names its page gives) and Grok Build.
  '.qoder', '.codebuddy', '.trae', '.trae-cn', '.grok',
]);

/** Hosts of two segments whose `agents` subfolder holds agent definitions: Antigravity's global `~/.gemini/config/agents`. */
export const AGENT_DEFINITION_NESTED_HOSTS: ReadonlyArray<readonly [string, string]> = Object.freeze([Object.freeze(['.gemini', 'config'] as const)]);

/**
 * Where the agent folder that `segs[i]`, `segs[i + 1]` = `<host>/agents` belongs to starts: `i` for a folder of
 * `AGENT_DEFINITION_FOLDERS`, `i - 1` for a nested host (`.gemini/config`), or -1 when `segs[i + 1]` is not `agents` or
 * `segs[i]` is not a host. `segs` are lower-cased. Every reader of agent folders (this file, the hook, the server and
 * the approval card) asks this, so they agree.
 */
export function agentDefinitionHostAt(segs: readonly string[], i: number): number {
  if (segs[i + 1] !== 'agents') return -1;
  const s = segs[i]!;
  if (AGENT_DEFINITION_FOLDERS.includes(s)) return i;
  for (const [outer, inner] of AGENT_DEFINITION_NESTED_HOSTS) if (s === inner && i > 0 && segs[i - 1] === outer) return i - 1;
  return -1;
}

/**
 * The folders that must be directly followed by `agents` wherever they appear in an agent definition's path. These
 * three are agent config anywhere (`paths.ts`'s generic `.claude`, `.cursor` and `.codex` rules), so a path that
 * passes through one of them elsewhere (`.claude/plugins/p/agents/x.md`, `.claude/x/.cursor/agents/y.md`) keeps
 * `agent-config`. `.github` and `.copilot` are agent config only in named subfolders, which `paths.ts` matches as
 * rules of their own (`.github/hooks`, `.copilot/installed-plugins`, …): those keep `agent-config` there.
 */
const FOLLOWED_BY_AGENTS: ReadonlySet<string> = new Set(['.claude', '.cursor', '.codex']);

/**
 * A coding agent's write to an agent definition file, as the tenant's admin chooses it:
 *   - `allow`: allowed and recorded (Claude Code's own prompt still decides; never auto-approved);
 *   - `require-approval` (the default): gated for a person;
 *   - `block`: denied, reason `agent-definition` (the behaviour before this feature).
 * A guardrail hit is gated under `allow` and `require-approval`, and denied under `block` (2.14, "How it works").
 */
export const AGENT_DEFINITION_WRITE_SETTINGS = Object.freeze(['allow', 'require-approval', 'block'] as const);
export type AgentDefinitionWriteSetting = (typeof AGENT_DEFINITION_WRITE_SETTINGS)[number];

/** The setting a tenant has until its admin chooses one. A missing, unknown or malformed stored value reads as this. */
export const DEFAULT_AGENT_DEFINITION_WRITES: AgentDefinitionWriteSetting = 'require-approval';

/** Is `v` exactly one of the settings? Only the exact string counts: `'Allow'`, `' allow'` and `['allow']` do not. */
export function isAgentDefinitionWriteSetting(v: unknown): v is AgentDefinitionWriteSetting {
  return typeof v === 'string' && (AGENT_DEFINITION_WRITE_SETTINGS as readonly string[]).includes(v);
}

/** What a guardrail hit gets at least, whatever the setting. */
export type AgentDefinitionEscalationFloor = 'approve' | 'deny';

/**
 * The fixed guardrail: an agent file that declares hooks or changes permissions, or a write whose full
 * resulting content Govern Agents cannot see, needs at least approval, even under `allow`. Confirmed
 * approval rather than a floor deny for a hooks-declaring file. `'deny'` turns every guardrail hit into a deny, if
 * this is ever read literally; writes whose content is unseen would then be denied too.
 */
export const AGENT_DEFINITION_ESCALATION_FLOOR: AgentDefinitionEscalationFloor = 'approve';

/** Characters that make a segment a glob (`paths.ts`'s `globRegex`). */
const GLOB = /[*?[]/;

/**
 * Is a path, as its lower-cased segments after `..` normalisation, in an agent definition location? Every
 * one of these holds:
 *   - the segments hold `M/agents/<rest>`, with M one of `AGENT_DEFINITION_FOLDERS` (or a nested host,
 *     `.gemini/config`) and `<rest>` not empty;
 *   - every `.claude`, `.cursor` or `.codex` segment is directly followed by `agents`;
 *   - the basename is `*.md`, or `*.toml` when the innermost `M/agents` is `.codex/agents`;
 *   - no segment of `<rest>` holds a `:` (an NTFS stream such as `settings.json:x.md`);
 *   - no segment ends in a period or a space (Windows trims them, so `x.md.` and `.claude./agents` name other
 *     files than they spell), is an 8.3 short name (`CLAUDE~1`, `notes~1.md`), or holds a glob character.
 *
 * This is the location half of the carve-out. `paths.ts` applies it to every spelling of the path (Windows segment
 * forms, root aliases) and also requires that only the generic agent-config rules matched, that the path resolved,
 * and that the target is not recursive or spelled as a directory.
 */
export function agentDefinitionLocation(segs: readonly string[]): boolean {
  const n = segs.length;
  let host = -1;
  for (let i = 0; i < n; i++) {
    const s = segs[i]!;
    // A relative path's climb out of a working directory nobody knows (`paths.ts`'s `normaliseSegs` keeps it).
    if (s === '..') continue;
    if (s.endsWith('.') || s.endsWith(' ') || GLOB.test(s) || isShortName(s)) return false;
    if (FOLLOWED_BY_AGENTS.has(s) && segs[i + 1] !== 'agents') return false;
    if (i + 2 < n && agentDefinitionHostAt(segs, i) >= 0) host = i;
  }
  if (host < 0) return false;
  for (let i = host + 2; i < n; i++) if (segs[i]!.includes(':')) return false;
  const base = segs[n - 1]!;
  if (base.length > 3 && base.endsWith('.md')) return true;
  return base.length > 5 && base.endsWith('.toml') && segs[host] === '.codex';
}

// ---------------------------------------------------------------------------
// Whole-file tools
// ---------------------------------------------------------------------------

/**
 * A (runtime, tool) pair whose call carries an agent definition's full resulting content, so the server can inspect
 * it ("`allow` applies in full only to Claude Code `Write` and Codex `apply_patch` Add File and Delete
 * File, the writes whose content the vendors document"). Each row is pinned to its documented payload fixture
 * (`test/agent-definition-whole-file-tools.test.ts`). Copilot CLI's and the cloud agent's `create` (PascalCase `Write`)
 * and Cursor's `Write` are not rows: their documented fixtures have empty inputs. A new row is a cited update, after a
 * live capture documents the tool's write content.
 */
export interface WholeFileTool {
  /** The hook runtime (`HOOK_EVENT_RUNTIMES` in `@swayantra/connectors`). */
  runtime: 'claude-code' | 'codex';
  /** The runtime's tool name, exactly. */
  toolName: string;
  /**
   * `write`: the tool's `contentField` is the file's whole new text and `pathField` its path.
   * `apply_patch`: `patchField` holds an `apply_patch` envelope; an Add File body is the whole new text and a Delete
   * File removes the file (`patchOps`). An Update or a Move carries a diff, never the whole text.
   */
  kind: 'write' | 'apply_patch';
  pathField?: 'file_path';
  contentField?: 'content';
  patchField?: 'command';
  patchOps: readonly ('add' | 'delete')[];
  /** The documented payload the row rests on. */
  documented: string;
}

export const WHOLE_FILE_TOOLS: readonly WholeFileTool[] = Object.freeze([
  Object.freeze({
    runtime: 'claude-code',
    toolName: 'Write',
    kind: 'write',
    pathField: 'file_path',
    contentField: 'content',
    patchOps: Object.freeze([]),
    documented: 'packages/connectors/test/claude-code-documented-payloads.ts: PreToolUse Write { file_path, content } (code.claude.com/docs/en/hooks)',
  }),
  Object.freeze({
    runtime: 'codex',
    toolName: 'apply_patch',
    kind: 'apply_patch',
    patchField: 'command',
    patchOps: Object.freeze(['add', 'delete'] as const),
    documented: 'packages/connectors/test/codex-documented-payloads.ts: PreToolUse apply_patch { command: CODEX_PATCH } and CODEX_DELETE_PATCH (learn.chatgpt.com/docs/hooks)',
  }),
] satisfies WholeFileTool[]);

/** The row for a runtime's tool, or `undefined`: every other write is unseen. */
export function wholeFileToolFor(runtime: string, toolName: string): WholeFileTool | undefined {
  return WHOLE_FILE_TOOLS.find((t) => t.runtime === runtime && t.toolName === toolName);
}

// ---------------------------------------------------------------------------
// The inspector
// ---------------------------------------------------------------------------

/** The largest agent definition the inspector reads (64 KiB of UTF-8); a larger one is a finding (`too-large`). */
export const AGENT_DEFINITION_MAX_BYTES = 65_536;

/**
 * What the inspector can find. Every one of them makes the write need a person, whatever the setting:
 *   - `hooks`: the file declares hooks (Claude Code, Copilot CLI and VS Code frontmatter `hooks`, Codex `[hooks]`);
 *   - `mcp-servers`: Copilot's `mcp-servers`, Codex's `mcp_servers`, or a `mcpServers` entry that is an inline
 *     definition rather than a name;
 *   - `permission-mode`: a `permissionMode` other than `default`, `manual` or `plan`, a Qwen Code `approvalMode` other
 *     than `default` or `plan`, or an Antigravity `commandExecutionPolicy` other than `off` or `sandbox`;
 *   - `unknown-field`: a field off the allowlist, case variants included;
 *   - `bad-value`: an allowed field whose value has a shape the inspector does not accept;
 *   - `unparsed`: content the inspector cannot read with certainty (no frontmatter, a YAML feature it does not accept,
 *     a duplicate field, invalid UTF-8, NUL, a fingerprint token);
 *   - `too-large`: more than `AGENT_DEFINITION_MAX_BYTES`;
 *   - `tripwire`: an escalating key name somewhere a different reader could see it (the body, a JSON or TOML form);
 *   - `permission-change`: a permission field differs from the file it replaces;
 *   - `previous-unparsed`: the file it replaces cannot be read, so no permission field can be compared;
 *   - `deletes-permissions`: a delete of a file that declares a permission or escalating field.
 */
export const AGENT_DEFINITION_FINDING_KINDS = Object.freeze([
  'hooks',
  'mcp-servers',
  'permission-mode',
  'unknown-field',
  'bad-value',
  'unparsed',
  'too-large',
  'tripwire',
  'permission-change',
  'previous-unparsed',
  'deletes-permissions',
] as const);
export type AgentDefinitionFindingKind = (typeof AGENT_DEFINITION_FINDING_KINDS)[number];

/** One finding: its kind, the field it is about (a key name, never a value), and a fixed reason. */
export interface AgentDefinitionFinding {
  kind: AgentDefinitionFindingKind;
  field?: string;
  reason?: string;
}

export type AgentDefinitionFormat = 'markdown' | 'codex-toml';

/** What `inspectAgentDefinition` says: plain, or the findings. It never returns a value from the file. */
export interface AgentDefinitionInspection {
  plain: boolean;
  format: AgentDefinitionFormat;
  findings: AgentDefinitionFinding[];
}

/** The file it replaces: none (`exists: false`), or its text. The server escalates an unreadable one before asking. */
export type AgentDefinitionPrevious = { exists: false } | { exists: true; text: string | Uint8Array };

/** The format an agent definition path is read in: Codex TOML for `*.toml` (only `.codex/agents` holds them), Markdown otherwise. */
export function agentDefinitionFormat(path: string): AgentDefinitionFormat {
  return /\.toml$/i.test(path) ? 'codex-toml' : 'markdown';
}

/**
 * The fields the inspector accepts, exact case: the union of every runtime that reads these folders (the locations). Vendor pages read on 17 October 2026, and no field from anywhere else:
 *   - code.claude.com/docs/en/sub-agents ("Supported frontmatter fields"): `name`, `description`, `tools`,
 *     `disallowedTools`, `model`, `permissionMode`, `maxTurns`, `autoCompactWindow`, `skills`, `mcpServers`, `hooks`,
 *     `memory`, `background`, `omitClaudeMd`, `effort`, `isolation`, `color`, `initialPrompt`, `experimental`
 *     ("Set its `cacheTtl` key"); only `name` and `description` are required, and "Claude Code ignores a field it
 *     doesn't recognize". `hooks` are "Lifecycle hooks scoped to this subagent", so they escalate.
 *   - docs.github.com/en/copilot/reference/custom-agents-configuration: `name`, `description` (required), `target`,
 *     `tools`, `model`, `disable-model-invocation`, `user-invocable`, `infer` (retired), `mcp-servers` (an object, the
 *     repository's MCP format; escalates) and `metadata` ("object of name and value string pairs").
 *   - code.visualstudio.com/docs/copilot/customization/custom-agents: `description`, `name`, `argument-hint`, `tools`,
 *     `agents`, `model` ("string or list"), `user-invocable`, `disable-model-invocation`, `infer`, `target`,
 *     `mcp-servers`, `handoffs` (`label`, `agent`, `prompt`, `send`, `model`) and `hooks` (Preview; escalates).
 *   - cursor.com/docs/agent/subagents: `name`, `description`, `model`, `readonly` (boolean, default `false`) and
 *     `is_background`.
 * Follow-up, vendor pages read 8 December 2026, for the tools whose agent folders the hook
 * now covers:
 *   - geminicli.com/docs/core/subagents: `name`, `description` (required), `kind` (`local` or `remote`), `tools`,
 *     `mcpServers` (inline, so it escalates), `model`, `temperature`, `max_turns`, `timeout_mins`. A remote agent's
 *     `agent_card_url`, `agent_card_json` and `auth` stay off the list (it sends work elsewhere; `auth` holds secrets).
 *   - qwenlm.github.io/qwen-code-docs (sub-agents): `name`, `description`, `model`, `approvalMode` (`default`, `plan`,
 *     `auto-edit`, `yolo`, `bubble`), `tools`, `disallowedTools`, `permissionMode`, `maxTurns`, `color`, `mcpServers`,
 *     `hooks`, `background`. `executor` (launches an outside process) and `runConfig` (legacy) stay off the list.
 *   - kimi.com/code/docs (agents): `description` (required), `name`, `whenToUse`, `tools`, `disallowedTools`,
 *     `subagents` (the agents it may call). `override` (replaces the main agent's prompt) stays off the list.
 *   - antigravity.google/docs/subagents: `name`, `description`, `tools`, `mainAgent` and `subagent` (booleans, both
 *     `true` when unset), `model`, `commandExecutionPolicy` (`off`, `auto`, `eager`, `sandbox`; `sandbox` when unset),
 *     `mcpServers` (objects, so it escalates), `skills`, `plugins`. `plugins` stays off the list (a plugin can bring its
 *     own hooks and servers).
 *   - docs.qoder.com/en/cli/subagent: the Claude Code fields, plus `timeoutMins`, `temperature` and `kind`.
 *   - codebuddy.ai/docs/cli/sub-agents and docs.trae.ai/ide/subagents: Claude Code fields only.
 * A new vendor field needs approval until a cited update of this table lands (fail closed).
 */
type FieldShape = 'scalar' | 'scalar-or-list' | 'boolean' | 'permission-mode' | 'mode' | 'mcp-server-names' | 'experimental' | 'string-pairs' | 'handoffs';
const MARKDOWN_FIELDS: Readonly<Record<string, FieldShape>> = Object.freeze({
  // Claude Code.
  name: 'scalar',
  description: 'scalar',
  tools: 'scalar-or-list',
  disallowedTools: 'scalar-or-list',
  model: 'scalar-or-list',
  maxTurns: 'scalar',
  autoCompactWindow: 'scalar',
  skills: 'scalar-or-list',
  memory: 'scalar',
  background: 'scalar',
  omitClaudeMd: 'scalar',
  effort: 'scalar',
  isolation: 'scalar',
  color: 'scalar',
  // A prompt, like the body.
  initialPrompt: 'scalar',
  experimental: 'experimental',
  permissionMode: 'permission-mode',
  mcpServers: 'mcp-server-names',
  // Copilot and VS Code.
  target: 'scalar',
  'disable-model-invocation': 'scalar',
  'user-invocable': 'scalar',
  infer: 'scalar',
  metadata: 'string-pairs',
  'argument-hint': 'scalar',
  handoffs: 'handoffs',
  agents: 'scalar-or-list',
  // Cursor. `readonly: false` is the default; only a change on an existing file counts.
  readonly: 'boolean',
  is_background: 'scalar',
  // Gemini CLI, and Qoder (`kind`, `temperature`, `timeoutMins`).
  kind: 'scalar',
  temperature: 'scalar',
  max_turns: 'scalar',
  timeout_mins: 'scalar',
  timeoutMins: 'scalar',
  // Qwen Code.
  approvalMode: 'mode',
  // Kimi Code.
  whenToUse: 'scalar',
  subagents: 'scalar-or-list',
  // Google Antigravity.
  mainAgent: 'scalar',
  subagent: 'scalar',
  commandExecutionPolicy: 'mode',
});

/**
 * The other tools' mode fields (`permissionMode` has its own list): the values that loosen nothing. Every other value is
 * a `permission-mode` finding. Qwen Code's `auto-edit`, `yolo` and `bubble` approve on the agent's behalf; Antigravity's
 * `auto` and `eager` run commands without the sandbox it uses when the field is unset.
 */
const PLAIN_MODE_VALUES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  approvalMode: Object.freeze(['default', 'plan']),
  commandExecutionPolicy: Object.freeze(['off', 'sandbox']),
});

/** Fields that always escalate, whatever their value (compared case-insensitively, so a case variant is named too). */
const ESCALATING_FIELDS: Readonly<Record<string, AgentDefinitionFindingKind>> = Object.freeze({ hooks: 'hooks', 'mcp-servers': 'mcp-servers', mcp_servers: 'mcp-servers' });

/** The `permissionMode` values that loosen nothing (`manual` is an alias of `default`); every other one escalates. */
export const PLAIN_PERMISSION_MODES: readonly string[] = Object.freeze(['default', 'manual', 'plan']);

/** `experimental`'s only accepted key (code.claude.com: "Set its `cacheTtl` key to `5m` or `1h`"). */
const EXPERIMENTAL_KEYS: ReadonlySet<string> = new Set(['cacheTtl']);
/** A handoff's keys (code.visualstudio.com). */
const HANDOFF_KEYS: ReadonlySet<string> = new Set(['label', 'agent', 'prompt', 'send', 'model']);

/**
 * The permission fields compared between the file a write replaces and the new one: what the agent may use (`tools`,
 * `disallowedTools`, `permissionMode`, `readonly`, `agents`, `mcpServers`), and who may start it and where it runs, the
 * invocability fields (a change to one is a permission change; the 2.14 review's low finding).
 * The invocability fields as the vendors document them (pages read 18 October 2026):
 *   - docs.github.com/en/copilot/reference/custom-agents-configuration: `target` (`vscode` or `github-copilot`; both
 *     when unset), `disable-model-invocation` (a boolean, `false` when unset; `true` means the agent must be picked by
 *     hand), `user-invocable` (a boolean, `true` when unset; `false` means only a program can reach it) and `infer` (retired,
 *     `true` when unset; `disable-model-invocation` wins when both are set);
 *   - code.visualstudio.com/docs/copilot/customization/custom-agents: the same four, `infer` deprecated.
 * Claude Code documents `disable-model-invocation` and `user-invocable` for skills and commands
 * (code.claude.com/docs/en/skills), not for agent files: code.claude.com/docs/en/sub-agents lists neither. Cursor
 * (cursor.com/docs/agent/subagents) and Codex (learn.chatgpt.com/docs/agent-configuration/subagents) document no
 * invocability field. The inspector does not know which runtime reads a file (`.claude/agents` is VS Code's too), so
 * the comparison covers every Markdown agent definition; in Codex TOML or `claude --agents` these keys are
 * `unknown-field` already.
 */
const MARKDOWN_PERMISSION_FIELDS: readonly string[] = [
  'tools',
  'disallowedTools',
  'permissionMode',
  'readonly',
  'agents',
  'mcpServers',
  'target',
  'disable-model-invocation',
  'user-invocable',
  'infer',
  // Qwen Code's and Antigravity's mode fields, Kimi Code's callable agents, and
  // Antigravity's invocability booleans (both `true` when unset).
  'approvalMode',
  'commandExecutionPolicy',
  'subagents',
  'mainAgent',
  'subagent',
];

/**
 * The permission fields compared by the value exactly as it is written, not as a set of entries: the booleans and
 * `target`. A YAML parser reads `'true'` as a string, not the boolean (a runtime that tests for `true` reads it as
 * unset), `vscode,` is not `vscode`, and an empty value (null) is not an absent field, so none of these is normalised
 * away. Fail closed: a different spelling of the same value is a change too (`True` against `true`).
 */
const EXACT_PERMISSION_FIELDS: ReadonlySet<string> = new Set(['readonly', 'target', 'disable-model-invocation', 'user-invocable', 'infer', 'mainAgent', 'subagent']);

/** The engine's fingerprint-token prefix (`FINGERPRINT_TOKEN_PREFIX` in `../secrets/fingerprint.ts`; a test keeps them equal): a text the hook masked is never clean. */
const FINGERPRINT_TOKEN_PREFIX = '\u27e6secret:';

/** Characters no accepted frontmatter holds: C0 controls (a tab included), DEL, C1 (NEL included), the line and paragraph separators, a BOM. */
const BAD_CHARS = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029\ufeff]/;

/** A key name safe to repeat in a finding (it is not a value, but it is capped). */
function fieldName(name: string): string | undefined {
  return /^[A-Za-z0-9_.-]{1,64}$/.test(name) ? name : undefined;
}

class Findings {
  readonly list: AgentDefinitionFinding[] = [];
  add(kind: AgentDefinitionFindingKind, field?: string, reason?: string): void {
    const f = field === undefined ? undefined : fieldName(field);
    if (this.list.length >= 32) return;
    if (this.list.some((x) => x.kind === kind && x.field === f && x.reason === reason)) return;
    this.list.push({ kind, ...(f !== undefined ? { field: f } : {}), ...(reason !== undefined ? { reason } : {}) });
  }
}

function utf8Length(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** The text, normalised (one BOM removed, CRLF to LF), or the finding that stops the read. */
function decode(input: string | Uint8Array, f: Findings): string | undefined {
  let text: string;
  if (typeof input === 'string') {
    if (utf8Length(input) > AGENT_DEFINITION_MAX_BYTES) return void f.add('too-large');
    if (LONE_SURROGATE.test(input)) return void f.add('unparsed', undefined, 'invalid UTF-8');
    text = input;
  } else {
    if (input.byteLength > AGENT_DEFINITION_MAX_BYTES) return void f.add('too-large');
    try {
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input);
    } catch {
      return void f.add('unparsed', undefined, 'invalid UTF-8');
    }
  }
  if (text.includes('\u0000')) return void f.add('unparsed', undefined, 'a NUL character');
  if (text.startsWith('\ufeff')) text = text.slice(1);
  text = text.replace(/\r\n/g, '\n');
  if (text.includes('\r')) return void f.add('unparsed', undefined, 'a carriage return that ends no line');
  return text;
}

// --- the tripwire -----------------------------------------------------------

/** Escalating key names a reader could take as keys anywhere in the file (YAML, JSON or TOML forms). */
const TRIP_ALWAYS = /(?:^|[{,])[ \t]*(?:-[ \t]+)?["']?(?:hooks|mcp-servers|mcp_servers)["']?[ \t]*:/im;
/** The same, for the fields that escalate only by value, outside the frontmatter the inspector parsed. */
const TRIP_OUTSIDE = /(?:^|[{,])[ \t]*(?:-[ \t]+)?["']?(?:mcpservers|permissionmode)["']?[ \t]*:/im;
/** A quoted key holding a backslash (an escape that may spell an escalating name) at the start of a line. */
const TRIP_ESCAPED_KEY = /^[ \t]*(?:-[ \t]+)?["'][^\n"']*\\[^\n]*["'][ \t]*:/m;
/** A TOML table or assignment for hooks or MCP servers. */
const TRIP_TOML = /^[ \t]*(?:\[\[?[ \t]*["']?(?:hooks|mcp_servers|mcp-servers)\b|["']?(?:hooks|mcp_servers)["']?[ \t]*[.=])/im;

function tripwire(whole: string, outside: string, f: Findings): void {
  if (TRIP_ALWAYS.test(whole) || TRIP_ESCAPED_KEY.test(whole) || TRIP_TOML.test(whole) || TRIP_OUTSIDE.test(outside)) f.add('tripwire');
}

// --- Markdown frontmatter ---------------------------------------------------

/** A scalar's `quoted` is set when the value written on the key's line was quoted (a string, whatever it spells). */
type YamlNode = { kind: 'scalar'; text: string; quoted?: true } | { kind: 'list'; items: YamlNode[] } | { kind: 'map'; entries: Map<string, YamlNode> } | { kind: 'null' } | { kind: 'skipped' };

class Unparsed extends Error {}
const fail = (reason: string): never => {
  throw new Unparsed(reason);
};

const blank = (l: string): boolean => /^ *$/.test(l);
const comment = (l: string): boolean => /^ *#/.test(l);
// YAML's white space is the space and the tab (tabs are refused above), so only spaces indent or pad; a no-break space
// or another Unicode space is content, as a YAML parser reads it.
const indentOf = (l: string): number => l.length - l.replace(/^ +/, '').length;
const trimSpaces = (s: string): string => s.replace(/^ +/, '').replace(/ +$/, '');

/** A single-line YAML scalar, as the inspector accepts it: plain, single-quoted, or double-quoted with no backslash. */
function inlineScalar(raw: string): string {
  const v = trimSpaces(raw);
  if (v === '') fail('an empty value where a value was expected');
  const q = v[0];
  if (q === "'") {
    let out = '';
    let i = 1;
    for (; i < v.length; i++) {
      if (v[i] === "'") {
        if (v[i + 1] === "'") {
          out += "'";
          i++;
          continue;
        }
        break;
      }
      out += v[i];
    }
    if (i >= v.length) fail('a single-quoted value that does not close on its line');
    if (trimSpaces(v.slice(i + 1)) !== '') fail('text after a quoted value');
    return out;
  }
  if (q === '"') {
    const end = v.indexOf('"', 1);
    if (end < 0) fail('a double-quoted value that does not close on its line');
    const body = v.slice(1, end);
    if (body.includes('\\')) fail('a backslash in a double-quoted value');
    if (trimSpaces(v.slice(end + 1)) !== '') fail('text after a quoted value');
    return body;
  }
  // A plain scalar. No YAML indicator may start it, and nothing in it may start a comment or a mapping.
  if (/^[-?:,[\]{}#&*!|>'"%@`]/.test(v)) fail('a value that starts with a YAML indicator');
  if (/\s#/.test(v)) fail('a comment after a value');
  if (/:(?:\s|$)/.test(v)) fail('a colon and a space inside a plain value');
  return v;
}

/** A flat flow list (`[a, b]`) of scalars. */
function flowList(raw: string): YamlNode {
  const v = trimSpaces(raw);
  if (!v.startsWith('[') || !v.endsWith(']')) fail('a flow collection');
  const inner = v.slice(1, -1);
  if (trimSpaces(inner) === '') return { kind: 'list', items: [] };
  if (/[[\]{}]/.test(inner)) fail('a nested flow collection');
  const parts = inner.split(',');
  const items: YamlNode[] = [];
  for (const p of parts) {
    const t = trimSpaces(p);
    if (t === '') fail('an empty item in a flow list');
    if (/^["']/.test(t) && !(t.length >= 2 && t.endsWith(t[0]!) && !t.slice(1, -1).includes(t[0]!))) fail('a quoted item in a flow list that holds its quote or a comma');
    items.push({ kind: 'scalar', text: inlineScalar(t) });
  }
  return { kind: 'list', items };
}

/** The value written on the key's own line. */
function inlineValue(raw: string): YamlNode {
  const v = trimSpaces(raw);
  if (v.startsWith('[')) return flowList(v);
  const text = inlineScalar(v);
  return v.startsWith("'") || v.startsWith('"') ? { kind: 'scalar', text, quoted: true } : { kind: 'scalar', text };
}

const KEY_LINE = /^([A-Za-z][A-Za-z0-9_-]*):(?: +(.*))?$/;

/** A key's block value: the lines below it, which the caller has cut out (blank and comment lines included). */
function blockValue(lines: readonly string[]): YamlNode {
  const content = lines.filter((l) => !blank(l) && !comment(l));
  if (!content.length) return { kind: 'null' };
  const first = content[0]!;
  const n = indentOf(first);
  if (/^ *-(?: |$)/.test(first)) return blockList(content, n);
  if (n === 0) fail('a block that does not indent');
  return blockMap(content, n);
}

function blockList(content: readonly string[], n: number): YamlNode {
  const items: YamlNode[] = [];
  let i = 0;
  const item = new RegExp(`^ {${n}}-(?: +(.*))?$`);
  while (i < content.length) {
    const m = item.exec(content[i]!);
    if (!m) fail('a list item out of line');
    const rest = (m![1] ?? '').replace(/ +$/, '');
    if (rest === '') fail('a list item with a nested block');
    const key = KEY_LINE.exec(rest);
    if (key) {
      // A list item that is a map (`- label: x`, then its other keys indented to line up with the first).
      const entries = new Map<string, YamlNode>();
      const put = (k: string, v: string | undefined): void => {
        if ([...entries.keys()].some((e) => e.toLowerCase() === k.toLowerCase())) fail('a duplicate key in a list item');
        if (v === undefined || trimSpaces(v) === '') fail('a list item key with a nested block');
        entries.set(k, inlineValue(v!));
      };
      put(key[1]!, key[2]);
      // The column of the item's first key: the item's indent, the dash, then the spaces before the key.
      const col = content[i]!.indexOf(rest, n + 1);
      i++;
      while (i < content.length && indentOf(content[i]!) > n) {
        const l = content[i]!;
        if (indentOf(l) !== col) fail('a list item key out of line');
        const k = KEY_LINE.exec(l.slice(col));
        if (!k) fail('a line in a list item that is not a key');
        put(k![1]!, k![2]);
        i++;
      }
      items.push({ kind: 'map', entries });
      continue;
    }
    items.push(inlineValue(rest));
    i++;
  }
  return { kind: 'list', items };
}

function blockMap(content: readonly string[], n: number): YamlNode {
  const entries = new Map<string, YamlNode>();
  for (const l of content) {
    if (indentOf(l) !== n) fail('a nested map deeper than one level');
    const k = KEY_LINE.exec(l.slice(n));
    if (!k) fail('a line in a map that is not a key');
    if ([...entries.keys()].some((e) => e.toLowerCase() === k![1]!.toLowerCase())) fail('a duplicate key in a map');
    if (k![2] === undefined || trimSpaces(k![2]) === '') fail('a map key with a nested block');
    entries.set(k![1]!, inlineValue(k![2]!));
  }
  return { kind: 'map', entries };
}

/** The frontmatter's top-level fields, or `Unparsed`. Escalating fields are recorded and their blocks not read. */
function parseFrontmatter(lines: readonly string[], f: Findings): Map<string, YamlNode> {
  const fields = new Map<string, YamlNode>();
  const seen = new Set<string>();
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    if (blank(line) || comment(line)) {
      i++;
      continue;
    }
    if (line.startsWith(' ')) fail('an indented line outside a block');
    const m = KEY_LINE.exec(line);
    if (!m) fail('a line that is not a key (quoted, complex, merge or directive keys are not accepted)');
    const key = m![1]!;
    const lower = key.toLowerCase();
    if (seen.has(lower)) fail('a duplicate field');
    seen.add(lower);
    const inline = trimSpaces(m![2] ?? '');
    // The block below the key: until the next line at column 0 that is neither a comment nor a list item.
    let j = i + 1;
    while (j < lines.length) {
      const l = lines[j]!;
      if (blank(l) || comment(l) || l.startsWith(' ') || /^-(?: |$)/.test(l)) j++;
      else break;
    }
    const block = lines.slice(i + 1, j);
    const escalates = ESCALATING_FIELDS[lower];
    if (escalates) {
      f.add(escalates, key);
      fields.set(key, { kind: 'skipped' });
    } else if (key === 'mcpServers' && (inline.startsWith('{') || (inline === '' && block.some((l) => !blank(l) && !comment(l) && !/^ *- +[^ :#][^:#]*$/.test(l))))) {
      // Anything but a list of names is an inline server definition (code.claude.com: "either a server name ... or an
      // inline definition"), whatever its shape: it is recorded, and its block is not read.
      f.add('mcp-servers', key, 'an inline server definition');
      fields.set(key, { kind: 'skipped' });
    } else if (inline !== '') {
      if (block.some((l) => !blank(l) && !comment(l))) fail('a value that continues on the next line');
      fields.set(key, inlineValue(inline));
    } else fields.set(key, blockValue(block));
    i = j;
  }
  return fields;
}

function checkMarkdownField(key: string, node: YamlNode, f: Findings): void {
  if (node.kind === 'skipped') return;
  const shape = MARKDOWN_FIELDS[key];
  if (!shape) {
    f.add(ESCALATING_FIELDS[key.toLowerCase()] ?? 'unknown-field', key);
    return;
  }
  const scalars = (n: YamlNode): boolean => n.kind === 'list' && n.items.every((x) => x.kind === 'scalar');
  switch (shape) {
    case 'scalar':
      if (node.kind !== 'scalar' && node.kind !== 'null') f.add('bad-value', key, 'not a single value');
      return;
    case 'scalar-or-list':
      if (node.kind !== 'scalar' && node.kind !== 'null' && !scalars(node)) f.add('bad-value', key, 'not a value or a list of values');
      return;
    case 'boolean':
      if (node.kind !== 'scalar' || (node.text !== 'true' && node.text !== 'false')) f.add('bad-value', key, 'not true or false');
      return;
    case 'permission-mode':
      if (node.kind !== 'scalar') f.add('bad-value', key, 'not a single value');
      else if (!PLAIN_PERMISSION_MODES.includes(node.text)) f.add('permission-mode', key);
      return;
    case 'mode':
      if (node.kind !== 'scalar') f.add('bad-value', key, 'not a single value');
      else if (!(PLAIN_MODE_VALUES[key] ?? []).includes(node.text)) f.add('permission-mode', key);
      return;
    case 'mcp-server-names':
      // A list of names references servers the session already has; a map or a map item is an inline definition.
      if (node.kind === 'map' || (node.kind === 'list' && node.items.some((x) => x.kind !== 'scalar'))) f.add('mcp-servers', key, 'an inline server definition');
      else if (node.kind !== 'list' && node.kind !== 'null') f.add('bad-value', key, 'not a list of server names');
      return;
    case 'experimental':
      if (node.kind !== 'map') f.add('bad-value', key, 'not a map');
      else for (const k of node.entries.keys()) if (!EXPERIMENTAL_KEYS.has(k)) f.add('unknown-field', `${key}.${k}`);
      return;
    case 'string-pairs':
      if (node.kind !== 'map') f.add('bad-value', key, 'not a map of name and value pairs');
      return;
    case 'handoffs':
      if (node.kind !== 'list' || node.items.some((x) => x.kind !== 'map')) {
        f.add('bad-value', key, 'not a list of handoffs');
        return;
      }
      for (const item of node.items) if (item.kind === 'map') for (const k of item.entries.keys()) if (!HANDOFF_KEYS.has(k)) f.add('unknown-field', `${key}.${k}`);
      return;
  }
}

/** A permission field's comparable form: a list (or a comma-separated string) as its sorted entries, a value as it is. */
function permissionForm(node: YamlNode | undefined): string | undefined {
  if (!node || node.kind === 'null') return undefined;
  if (node.kind === 'scalar') return JSON.stringify(node.text.split(',').map((s) => s.trim()).filter((s) => s !== '').sort());
  if (node.kind === 'list') return JSON.stringify(node.items.map((x) => (x.kind === 'scalar' ? x.text.trim() : JSON.stringify(x))).sort());
  return JSON.stringify(node);
}

/** An `EXACT_PERMISSION_FIELDS` field's comparable form: null as null, a value with its quoting, anything else whole. */
function exactPermissionForm(node: YamlNode): string {
  if (node.kind === 'null') return 'null';
  if (node.kind === 'scalar') return JSON.stringify([node.quoted ? 'quoted' : 'plain', node.text]);
  // A list or a map is a `bad-value` for these fields already; it is compared whole, map entries included.
  return JSON.stringify(node, (_k, v: unknown) => (v instanceof Map ? [...v.entries()] : v));
}

interface Parsed {
  format: AgentDefinitionFormat;
  /** Permission field name to its comparable form (absent fields left out; an empty value too, but for `EXACT_PERMISSION_FIELDS`). */
  permissions: Map<string, string>;
}

function inspectMarkdown(text: string, f: Findings): Parsed | undefined {
  const lines = text.split('\n');
  let outside = text;
  let parsed: Parsed | undefined;
  try {
    if (lines[0] !== '---') fail('no frontmatter at the start of the file');
    let close = -1;
    for (let i = 1; i < lines.length; i++) {
      if (lines[i] === '---') {
        close = i;
        break;
      }
      if (/^(?:-{3,}|\.{3})/.test(lines[i]!)) fail('a document marker inside the frontmatter');
    }
    if (close < 0) fail('a frontmatter that does not close');
    const fm = lines.slice(1, close);
    const fmText = fm.join('\n');
    outside = lines.slice(close + 1).join('\n');
    if (BAD_CHARS.test(fmText)) fail('a tab or control character in the frontmatter');
    if (fmText.includes(FINGERPRINT_TOKEN_PREFIX)) fail('a fingerprint token in the frontmatter');
    const fields = parseFrontmatter(fm, f);
    const permissions = new Map<string, string>();
    for (const [key, node] of fields) {
      checkMarkdownField(key, node, f);
      if (MARKDOWN_PERMISSION_FIELDS.includes(key)) {
        const form = node.kind === 'skipped' ? 'skipped' : EXACT_PERMISSION_FIELDS.has(key) ? exactPermissionForm(node) : permissionForm(node);
        if (form !== undefined) permissions.set(key, form);
      }
    }
    // Escalating fields are permission fields too: a delete of a file that declares one removes them.
    for (const [key, node] of fields) if (node.kind === 'skipped') permissions.set(key, 'skipped');
    parsed = { format: 'markdown', permissions };
  } catch (err) {
    if (!(err instanceof Unparsed)) throw err;
    f.add('unparsed', undefined, err.message);
  }
  tripwire(text, outside, f);
  return parsed;
}

// --- Codex TOML -------------------------------------------------------------

/**
 * Codex's standalone agent file (learn.chatgpt.com/docs/agent-configuration/subagents, read 17 October 2026): `name`,
 * `description` and `developer_instructions` are required; `model`, `model_reasoning_effort`, `model_reasoning_summary`
 * and `model_verbosity` customise the model; "set supported feature keys to `false`: `features.shell_tool`,
 * `features.apps`, `features.plugins`, `features.memories`, or `features.request_permissions_tool`"; "bundled skills
 * with `skills.bundled.enabled = false`" and "`skills.include_instructions = false`". `skills.config` escalates (its
 * effect on permissions is undocumented). `sandbox_mode`, `approval_policy`, `model_provider` and `mcp_servers` "don't
 * override the parent configuration", and still escalate (fail closed). The booleans are accepted as `false` only, the
 * value the page documents (a stricter reading than "booleans": `true` is a `bad-value`).
 */
const TOML_STRING_KEYS: ReadonlySet<string> = new Set(['name', 'description', 'developer_instructions', 'model', 'model_reasoning_effort', 'model_reasoning_summary', 'model_verbosity']);
const TOML_FALSE_KEYS: ReadonlySet<string> = new Set([
  'features.shell_tool',
  'features.apps',
  'features.plugins',
  'features.memories',
  'features.request_permissions_tool',
  'skills.bundled.enabled',
  'skills.include_instructions',
]);
const TOML_TABLES: ReadonlySet<string> = new Set(['features', 'skills', 'skills.bundled']);
const TOML_KEY = /^([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)[ ]*=[ ]*/;
const TOML_HEADER = /^\[([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)\][ ]*(?:#.*)?$/;

/** A TOML value at `text[i]`: its kind and the index after it (a multi-line string may span lines). */
function tomlValue(text: string, i: number): { kind: 'string' | 'true' | 'false'; end: number } {
  const basicEscapes = (s: number, close: string, multi: boolean): number => {
    let k = s;
    while (k < text.length) {
      if (text.startsWith(close, k)) {
        if (multi && text[k + close.length] === '"') fail('a multi-line string that ends in quotes');
        return k + close.length;
      }
      const c = text[k]!;
      if (c === '\n' && !multi) fail('a string that does not close on its line');
      if (c === '\\') {
        const e = text[k + 1];
        if (e === undefined) fail('an escape at the end of the file');
        if ('btnfr"\\'.includes(e!)) k += 2;
        else if (e === 'u' && /^[0-9A-Fa-f]{4}$/.test(text.slice(k + 2, k + 6))) k += 6;
        else if (e === 'U' && /^[0-9A-Fa-f]{8}$/.test(text.slice(k + 2, k + 10))) k += 10;
        else if (multi && /^[ ]*\n/.test(text.slice(k + 1))) k += 1 + /^[ ]*\n/.exec(text.slice(k + 1))![0].length;
        else fail('an escape the inspector does not accept');
        continue;
      }
      if (BAD_CHARS.test(c) && c !== '\n') fail('a control character in a string');
      k++;
    }
    return fail('a string that does not close');
  };
  const literal = (s: number, close: string, multi: boolean): number => {
    const end = text.indexOf(close, s);
    if (end < 0) fail('a literal string that does not close');
    const body = text.slice(s, end);
    if (!multi && body.includes('\n')) fail('a literal string that does not close on its line');
    if (BAD_CHARS.test(body.replace(/\n/g, ''))) fail('a control character in a string');
    if (multi && text[end + close.length] === "'") fail('a multi-line string that ends in quotes');
    return end + close.length;
  };
  if (text.startsWith('"""', i)) return { kind: 'string', end: basicEscapes(i + 3, '"""', true) };
  if (text.startsWith("'''", i)) return { kind: 'string', end: literal(i + 3, "'''", true) };
  if (text[i] === '"') return { kind: 'string', end: basicEscapes(i + 1, '"', false) };
  if (text[i] === "'") return { kind: 'string', end: literal(i + 1, "'", false) };
  if (/^true(?![A-Za-z0-9_-])/.test(text.slice(i, i + 5))) return { kind: 'true', end: i + 4 };
  if (/^false(?![A-Za-z0-9_-])/.test(text.slice(i, i + 6))) return { kind: 'false', end: i + 5 };
  if (text[i] === '{') fail('an inline table');
  if (text[i] === '[') fail('an array');
  return fail('a value that is not a string or a boolean');
}

function inspectCodexToml(text: string, f: Findings): Parsed | undefined {
  let parsed: Parsed | undefined;
  try {
    if (text.includes(FINGERPRINT_TOKEN_PREFIX)) fail('a fingerprint token');
    const defined = new Set<string>();
    const tables = new Set<string>();
    // Tables a dotted key created (`features.apps = false` creates `features`): TOML lets no header define them again.
    const dottedTables = new Set<string>();
    const permissions = new Map<string, string>();
    let table = '';
    let i = 0;
    while (i < text.length) {
      const eol = text.indexOf('\n', i);
      const lineEnd = eol < 0 ? text.length : eol;
      const line = text.slice(i, lineEnd);
      const trimmed = line.replace(/^[ ]+/, '');
      if (/\t/.test(line) && !/^[ \t]*#/.test(line)) fail('a tab');
      if (trimmed === '' || trimmed.startsWith('#')) {
        if (BAD_CHARS.test(trimmed.replace(/\t/g, ''))) fail('a control character');
        i = lineEnd + 1;
        continue;
      }
      if (trimmed.startsWith('[[')) fail('an array of tables');
      if (trimmed.startsWith('[')) {
        const h = TOML_HEADER.exec(trimmed);
        if (!h) fail('a table header the inspector does not accept (quoted or spaced keys)');
        const name = h![1]!;
        if (tables.has(name) || defined.has(name) || [...defined].some((d) => name.startsWith(`${d}.`))) fail('a table defined twice');
        if (dottedTables.has(name)) fail('a table a dotted key already defined');
        tables.add(name);
        table = name;
        const root = name.split('.')[0]!.toLowerCase();
        if (!TOML_TABLES.has(name)) f.add(ESCALATING_FIELDS[root] ?? 'unknown-field', name);
        i = lineEnd + 1;
        continue;
      }
      const k = TOML_KEY.exec(trimmed);
      if (!k) fail('a key the inspector does not accept (quoted, spaced or empty keys)');
      const full = table ? `${table}.${k![1]!}` : k![1]!;
      if (defined.has(full) || tables.has(full) || [...defined].some((d) => full.startsWith(`${d}.`) || d.startsWith(`${full}.`))) fail('a key defined twice');
      defined.add(full);
      const parts = k![1]!.split('.');
      for (let d = 1; d < parts.length; d++) dottedTables.add([...(table ? [table] : []), ...parts.slice(0, d)].join('.'));
      const start = i + (line.length - trimmed.length) + k![0].length;
      const v = tomlValue(text, start);
      // After the value: spaces and a comment only, to the end of its line.
      const restEnd = text.indexOf('\n', v.end);
      const rest = text.slice(v.end, restEnd < 0 ? text.length : restEnd);
      if (!/^[ ]*(?:#[^\n]*)?$/.test(rest)) fail('text after a value');
      if (/#/.test(rest) && BAD_CHARS.test(rest.replace(/\t/g, ''))) fail('a control character');
      const root = full.split('.')[0]!.toLowerCase();
      if (ESCALATING_FIELDS[root]) f.add(ESCALATING_FIELDS[root]!, full);
      else if (TOML_STRING_KEYS.has(full)) {
        if (v.kind !== 'string') f.add('bad-value', full, 'not a string');
      } else if (TOML_FALSE_KEYS.has(full)) {
        if (v.kind !== 'false') f.add('bad-value', full, 'not false, the only value the page documents');
      } else f.add('unknown-field', full);
      if (root === 'features' || root === 'skills') permissions.set(full, v.kind === 'string' ? 'string' : v.kind);
      if (ESCALATING_FIELDS[root]) permissions.set(full, 'escalating');
      i = (restEnd < 0 ? text.length : restEnd) + 1;
    }
    parsed = { format: 'codex-toml', permissions };
  } catch (err) {
    if (!(err instanceof Unparsed)) throw err;
    f.add('unparsed', undefined, err.message);
  }
  tripwire(text, text, f);
  return parsed;
}

function parseAny(input: string | Uint8Array, format: AgentDefinitionFormat, f: Findings): Parsed | undefined {
  const text = decode(input, f);
  if (text === undefined) return undefined;
  return format === 'codex-toml' ? inspectCodexToml(text, f) : inspectMarkdown(text, f);
}

const result = (format: AgentDefinitionFormat, f: Findings): AgentDefinitionInspection => ({ plain: f.list.length === 0, format, findings: f.list });

/**
 * Inspect an agent definition's full new text (pure, Cedar-free, shared by the server and the hook). Plain
 * means: it parses with certainty, every field is on the allowlist with an accepted value, nothing declares hooks or
 * inline MCP servers or loosens `permissionMode`, the tripwire is silent, and, when it replaces a file, the permission
 * fields (`tools`, `disallowedTools`, `permissionMode`, `readonly`, `agents`, `mcpServers`, and the invocability fields
 * `target`, `disable-model-invocation`, `user-invocable` and `infer`; for TOML every `features.*` and `skills.*` key)
 * are what they were. Anything else is a finding, and every finding needs a person.
 * It never returns a value from the file: findings name kinds, keys and fixed reasons only.
 */
export function inspectAgentDefinition(text: string | Uint8Array, opts: { format: AgentDefinitionFormat; previous?: AgentDefinitionPrevious }): AgentDefinitionInspection {
  const f = new Findings();
  const next = parseAny(text, opts.format, f);
  const prev = opts.previous;
  if (prev?.exists === true) {
    const pf = new Findings();
    const before = parseAny(prev.text, opts.format, pf);
    if (!before) f.add('previous-unparsed');
    else if (next) {
      const names = new Set([...before.permissions.keys(), ...next.permissions.keys()]);
      for (const name of [...names].sort()) if (before.permissions.get(name) !== next.permissions.get(name)) f.add('permission-change', name);
    }
  }
  return result(opts.format, f);
}

/**
 * Inspect a delete (Codex `apply_patch` Delete File): clean only when the file it removes parses, is plain, and
 * declares no permission or escalating field, so a delete followed by a re-create cannot drop a restriction.
 */
export function inspectAgentDefinitionDelete(previous: string | Uint8Array, format: AgentDefinitionFormat): AgentDefinitionInspection {
  const f = new Findings();
  const pf = new Findings();
  const before = parseAny(previous, format, pf);
  if (!before || pf.list.length) f.add('previous-unparsed', undefined, pf.list.length && before ? 'the file it removes is not plain' : undefined);
  else for (const name of [...before.permissions.keys()].sort()) f.add('deletes-permissions', name);
  return result(format, f);
}

// --- `claude --agents '<json>'` ---------------------------------------------

/**
 * The fields of one `claude --agents` definition (code.claude.com/docs/en/sub-agents, read 17 October 2026): "`prompt`:
 * the agent's system prompt, equivalent to the markdown body", the frontmatter fields `description`, `tools`,
 * `disallowedTools`, `model`, `permissionMode`, `mcpServers`, `hooks`, `maxTurns`, `autoCompactWindow`, `skills`,
 * `initialPrompt`, `memory`, `effort`, `background`, `omitClaudeMd` and `isolation`; "`color` and `experimental` aren't
 * accepted here and are ignored rather than rejected". Each top-level key is an agent's name ("Don't start a name with
 * `-`"). Hooks passed with `--agents` "run without" the workspace trust dialog.
 */
const AGENTS_FLAG_FIELDS: ReadonlySet<string> = new Set(['prompt', 'description', 'tools', 'disallowedTools', 'model', 'maxTurns', 'autoCompactWindow', 'skills', 'initialPrompt', 'memory', 'effort', 'background', 'omitClaudeMd', 'isolation']);
const AGENTS_FLAG_IGNORED: ReadonlySet<string> = new Set(['color', 'experimental']);

/** Inspect the literal JSON value of `claude --agents` (`catalog-rules.ts` raises `agent.definition-escalation` when it is not plain). */
export function inspectAgentsFlag(value: string): AgentDefinitionInspection {
  const f = new Findings();
  const format: AgentDefinitionFormat = 'markdown';
  if (utf8Length(value) > AGENT_DEFINITION_MAX_BYTES) {
    f.add('too-large');
    return result(format, f);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    f.add('unparsed', undefined, 'not JSON');
    return result(format, f);
  }
  // The raw text too, as for a file: an escalating key name anywhere in it (a prompt that holds JSON, say) trips.
  // JSON.parse decodes escaped keys, so an escape cannot hide a field from the check below.
  if (TRIP_ALWAYS.test(value)) f.add('tripwire');
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    f.add('unparsed', undefined, 'not an object of agent definitions');
    return result(format, f);
  }
  const plainValue = (v: unknown): boolean => ['string', 'number', 'boolean'].includes(typeof v) || (Array.isArray(v) && v.every((x) => typeof x === 'string'));
  for (const [name, def] of Object.entries(parsed as Record<string, unknown>)) {
    if (name.startsWith('-')) f.add('bad-value', undefined, 'an agent name that starts with -');
    if (def === null || typeof def !== 'object' || Array.isArray(def)) {
      f.add('unparsed', undefined, 'an agent definition that is not an object');
      continue;
    }
    for (const [key, v] of Object.entries(def as Record<string, unknown>)) {
      const esc = ESCALATING_FIELDS[key.toLowerCase()];
      if (esc) f.add(esc, key);
      else if (key === 'permissionMode') {
        if (typeof v !== 'string' || !PLAIN_PERMISSION_MODES.includes(v)) f.add('permission-mode', key);
      } else if (key === 'mcpServers') {
        if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) f.add('mcp-servers', key, 'an inline server definition');
      } else if (AGENTS_FLAG_IGNORED.has(key)) continue;
      else if (!AGENTS_FLAG_FIELDS.has(key)) f.add('unknown-field', key);
      else if (!plainValue(v)) f.add('bad-value', key, 'not a value or a list of values');
    }
  }
  return result(format, f);
}
