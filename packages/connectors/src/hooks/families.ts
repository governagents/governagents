/**
 * Tool name → tool family, per runtime naming scheme (the family enum).
 *
 * Three outcomes for a raw tool name:
 *   - a named family (`shell`, `file.read`, …, `mcp`) with `known: true`;
 *   - `other` with `known: true`: a tool the runtime ships that fits none of
 *     the families (`KNOWN_OTHER_TOOLS`); Cedar decides it on
 *     `coding-agent/other`;
 *   - A runtime that adds a tool therefore fails
 *     closed on it until it is listed here.
 *
 * Names are matched exactly, case included (`Bash`, never `bash`).
 *
 * Claude Code. Source: the Claude Code tools reference
 * (code.claude.com/docs/en/tools-reference, read 2026-10-15) and the hooks
 * reference for `mcp__<server>__<tool>`; extend from the 0.4 captures
 * (`test/fixtures/claude-code/<version>/`), not from memory. Beyond the
 * phase file's list, from that reference:
 *   - `PowerShell` and `Monitor` are `shell`: PowerShell "receive[s] the
 *     tool's command string in `tool_input.command`, with the same fields as
 *     the Bash tool", and Monitor runs commands under "the same permission
 *     rules as Bash". Leaving them in `other` would let a shell command past a
 *     `coding-agent/shell` rule.
 *   - `LSP` is `file.read` (Claude Code applies `Read(...)` rules to it).
 *   - `Agent` is `agent` (the reference's name for the subagent tool; `Task`
 *     is its earlier name, kept).
 *   - `LS` and `MultiEdit` are not in today's reference; they are kept from
 *     the phase file's list for older versions.
 * The phase file's `KNOWN_OTHER_TOOLS` examples `BashOutput`, `KillShell`,
 * `NotebookRead` and `SlashCommand` are not in today's reference, so they
 * are not listed: an older Claude Code that sends them fails closed until a
 * capture shows them.
 *
 * Cursor. Source: the Cursor hooks reference
 * (cursor.com/docs/agent/hooks, read 2026-10-15) and its third-party hooks
 * page (cursor.com/docs/reference/third-party-hooks, read 2026-10-15); extend
 * from the 0.4 captures (`test/fixtures/cursor/<version>/`), not from memory.
 *   - `preToolUse`, `postToolUse` and `postToolUseFailure` carry Cursor's own
 *     tool names. The hooks reference's matcher list "includes" `Shell`,
 *     `Read`, `Write`, `Grep`, `Delete`, `Task` and `MCP:<tool_name>` (the
 *     MCP form names the tool, not the server). The third-party page maps
 *     Claude Code's `Read`, `Write`, `Grep`, `Task`, `WebFetch` and
 *     `WebSearch` onto Cursor tools of the same name, `Bash` onto `Shell` and
 *     `Edit` onto `Write`, and says `Glob` has no Cursor tool; so `WebFetch`
 *     and `WebSearch` are Cursor names too, and `Glob`, `Edit` and `Bash` are
 *     not.
 *   - The per-tool events have no tool name; their family comes from the
 *     event (`CURSOR_EVENT_TOOLS`): `beforeShellExecution` and
 *     `afterShellExecution` are `shell` (tool `Shell`), `beforeMCPExecution`
 *     and `afterMCPExecution` `mcp` (the tool in `tool_name`, the server in
 *     `mcp_server_name`), `beforeReadFile` `file.read` (tool `Read`),
 *     `afterFileEdit` `file.write` (tool `Write`) and `beforeSubmitPrompt`
 *     `prompt`.
 *   - `KNOWN_OTHER_TOOLS.cursor` is empty: neither reference names a Cursor
 *     tool outside the families, and no capture exists yet. A Cursor tool not
 *     listed here fails closed until a capture shows it.
 * A Claude Code hook that Cursor imported (`hookSource: 'claude-import'`) may
 * carry either runtime's names, because Cursor does not document which tool
 * name it puts on that payload: `classifyImportedTool` tries the Claude Code
 * names first, then Cursor's.
 *
 * Codex. Source: the Codex hooks page
 * (learn.chatgpt.com/docs/hooks, which developers.openai.com/codex/hooks
 * redirects to, read 2026-10-16); extend from the captures
 * (`test/fixtures/codex/<version>/`), not from memory.
 *   - `Bash` is the canonical name of every shell command, and `exec_command`
 *     (unified exec) "also matches as `Bash`": both are `shell`.
 *   - `apply_patch` is every file edit ("Matchers may also use `Edit` or
 *     `Write`. Input still reports `apply_patch`"): `file.write`; the adapter
 *     makes a patch that only deletes files `file.delete` (`./codex.ts`).
 *     `Edit` and `Write` are listed as `file.write` for a payload that names
 *     the matcher alias.
 *   - `spawn_agent` "matches as `Agent`": both are `agent`.
 *   - `mcp__<server>__<tool>` is `mcp`, parsed as Claude Code's.
 *   - `update_plan` ("an example of another local function tool") is `other`
 *     with `known: true` (`KNOWN_OTHER_TOOLS.codex`).
 *   - `write_stdin` ("transport for an existing unified-exec session", which
 *     does not re-run PreToolUse) is not listed: if it ever reaches a hook it
 *     fails closed as unknown. Hosted tools such as `WebSearch` are not covered
 *     by Codex hooks, so no web family is listed.
 *
 * GitHub Copilot CLI. Source: GitHub's hooks reference
 * (docs.github.com/en/copilot/reference/hooks-reference and
 * .../copilot-cli-reference/cli-hooks-reference, both read 2026-10-16): its
 * tool-name table and its Claude-format mapping table; extend from the captures (`test/fixtures/copilot-cli/<version>/`), not from memory.
 *   - The camelCase payloads carry the runtime names in `toolName`: `bash`,
 *     `powershell` (`shell`), `view`, `grep`, `rg`, `glob` (`file.read`),
 *     `create`, `edit`, `str_replace_editor`, `apply_patch` (`file.write`),
 *     `web_fetch`, `web_search`, `task` (`agent`); `ask_user` and
 *     `update_todo` are `other` with `known: true`.
 *   - "Payloads for PascalCase PreToolUse report tool_name as the Claude tool
 *     name": `bash` and `powershell` → `Bash`, `view` → `Read`, `create` →
 *     `Write`, `edit`, `str_replace_editor` and `apply_patch` → `Edit`, `grep`
 *     and `rg` → `Grep`, `glob` → `Glob`, `web_fetch` → `WebFetch`,
 *     `web_search` → `WebSearch`, `task` → `Agent` (`Task` accepted too),
 *     `ask_user` → `AskUserQuestion`, `update_todo` → `TodoWrite`; "tools with
 *     no Claude equivalent keep their runtime names". The reference does not
 *     say which names PostToolUse carries, so one map holds both spellings,
 *     each to the same family.
 *   - MCP tools: no page documents the name an MCP tool carries in a hook
 *     payload, so no MCP form is parsed (`parseCopilotMcpToolName` is always
 *     null) and an MCP call through a Copilot CLI hook fails closed as an
 *     unknown tool until a capture records the form.
 * VS Code agent mode (the `copilot-vscode` entry; the adapter reads it).
 * Source: only the captures (`test/fixtures/copilot-vscode/<VS Code version>-<Copilot
 * Chat version>/`). VS Code documents no tool name for hook payloads: its Local hooks
 * reference shows `"tool_name": "<local-tool-name>"` and says tool names and input schemas
 * differ between harnesses, to be read from the agent debug logs; the hooks page says to
 * "Replace `<tool-name>` with the exact Local tool name"; the tools reference lists chat
 * references such as `#execute/runInTerminal` and `#edit/editFiles`, which it does not tie
 * to hook payloads (code.visualstudio.com/docs/agents/reference/hooks-reference,
 * .../docs/copilot/customization/hooks and .../docs/agents/reference/tools-reference, all
 * read 2026-10-16). So the map holds exactly the names a capture recorded, mapped by what
 * the captured call did (`test/copilot-vscode-fixtures.test.ts` fails on a recorded name
 * the map lacks, and on a name in the map no capture recorded). Until the first VS Code
 * leg run it is empty, and every VS Code tool fails closed as unknown. No MCP form is
 * documented either, so none is parsed. The Agent Host runs the Copilot SDK, whose policy
 * hooks get Copilot's payloads: the adapter (`./copilot.ts`, `createCopilotVscodeHooks`)
 * reads a VS Code Agent Host payload with the `copilot-cli` map and a Local harness payload
 * with this one. Pure: no I/O.
 */
import type { ToolFamily } from './event';

/** The naming schemes this file maps: the Claude Code names, Cursor's own, Codex's, Copilot CLI's and VS Code's (recorded names only). */
export const TOOL_NAME_MAPS = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'] as const;
export type ToolNameMap = (typeof TOOL_NAME_MAPS)[number];

/** Claude Code's built-in tools that belong to a named family. MCP tools are matched by their `mcp__<server>__<tool>` name instead. */
export const CLAUDE_CODE_TOOL_FAMILIES: Readonly<Record<string, Exclude<ToolFamily, 'mcp' | 'other'>>> = Object.freeze({
  Bash: 'shell',
  PowerShell: 'shell',
  Monitor: 'shell',
  Read: 'file.read',
  Glob: 'file.read',
  Grep: 'file.read',
  LS: 'file.read',
  LSP: 'file.read',
  Write: 'file.write',
  Edit: 'file.write',
  MultiEdit: 'file.write',
  NotebookEdit: 'file.write',
  WebFetch: 'web.fetch',
  WebSearch: 'web.search',
  Agent: 'agent',
  Task: 'agent',
});

/**
 * The tools each runtime ships that fit no named family: `other` with
 * `known: true`. Claude Code's are every other tool in its tools reference
 * (read 2026-10-15). `TaskOutput` was removed in v2.1.277 and is kept for
 * older versions, as the reference still lists it.
 */
export const KNOWN_OTHER_TOOLS: Readonly<Record<ToolNameMap, readonly string[]>> = Object.freeze({
  'claude-code': Object.freeze([
    'Artifact',
    'AskUserQuestion',
    'CronCreate',
    'CronDelete',
    'CronList',
    'EndConversation',
    'EnterPlanMode',
    'EnterWorktree',
    'ExitPlanMode',
    'ExitWorktree',
    'ListAgents',
    'ListMcpResourcesTool',
    'PushNotification',
    'ReadMcpResourceTool',
    'RemoteTrigger',
    'ReportFindings',
    'ScheduleWakeup',
    'SendFeedback',
    'SendMessage',
    'SendUserFile',
    'ShareOnboardingGuide',
    'Skill',
    'SubagentHandback',
    'TaskCreate',
    'TaskGet',
    'TaskList',
    'TaskOutput',
    'TaskStop',
    'TaskUpdate',
    'TodoWrite',
    'ToolSearch',
    'WaitForMcpServers',
    'Workflow',
  ]),
  cursor: Object.freeze([]),
  // The Codex hooks page names `update_plan` as its example of another local function tool.
  codex: Object.freeze(['update_plan']),
  // Copilot CLI's two tools outside the families, in both spellings (the Claude-format mapping table).
  'copilot-cli': Object.freeze(['ask_user', 'update_todo', 'AskUserQuestion', 'TodoWrite']),
  // None until a VS Code capture records one (see the file comment).
  'copilot-vscode': Object.freeze([]),
});

/**
 * Copilot CLI's tool names that belong to a named family (see the file comment): the
 * runtime names the camelCase payloads carry and the Claude-format names the PascalCase ones carry.
 */
export const COPILOT_CLI_TOOL_FAMILIES: Readonly<Record<string, Exclude<ToolFamily, 'mcp' | 'other'>>> = Object.freeze({
  bash: 'shell',
  powershell: 'shell',
  view: 'file.read',
  grep: 'file.read',
  rg: 'file.read',
  glob: 'file.read',
  create: 'file.write',
  edit: 'file.write',
  str_replace_editor: 'file.write',
  apply_patch: 'file.write',
  web_fetch: 'web.fetch',
  web_search: 'web.search',
  task: 'agent',
  Bash: 'shell',
  Read: 'file.read',
  Grep: 'file.read',
  Glob: 'file.read',
  Write: 'file.write',
  Edit: 'file.write',
  WebFetch: 'web.fetch',
  WebSearch: 'web.search',
  Agent: 'agent',
  Task: 'agent',
});

/** Copilot CLI's MCP tool-name form is not documented: nothing is parsed as an MCP tool, so one fails closed as unknown. */
export function parseCopilotMcpToolName(_name: string): null {
  return null;
}

/**
 * VS Code agent mode's tool names that belong to a named family (see the file comment):
 * only names a VS Code leg capture recorded, each mapped by the call it made. Empty until the
 * first run: every VS Code tool fails closed as unknown until then.
 */
export const COPILOT_VSCODE_TOOL_FAMILIES: Readonly<Record<string, Exclude<ToolFamily, 'mcp' | 'other'>>> = Object.freeze({});

/** VS Code's MCP tool-name form in a hook payload is not documented: nothing is parsed as an MCP tool until a capture records the form. */
export function parseCopilotVscodeMcpToolName(_name: string): null {
  return null;
}

/** Codex's built-in tool names that belong to a named family (see the file comment). MCP tools are matched by `mcp__<server>__<tool>`. */
export const CODEX_TOOL_FAMILIES: Readonly<Record<string, Exclude<ToolFamily, 'mcp' | 'other'>>> = Object.freeze({
  Bash: 'shell',
  exec_command: 'shell',
  apply_patch: 'file.write',
  Edit: 'file.write',
  Write: 'file.write',
  Agent: 'agent',
  spawn_agent: 'agent',
});

/** Cursor's tool names (`preToolUse`, `postToolUse`, `postToolUseFailure`) that belong to a named family. MCP tools are matched by `MCP:<tool>` instead. */
export const CURSOR_TOOL_FAMILIES: Readonly<Record<string, Exclude<ToolFamily, 'mcp' | 'other'>>> = Object.freeze({
  Shell: 'shell',
  Read: 'file.read',
  Grep: 'file.read',
  Write: 'file.write',
  Delete: 'file.delete',
  Task: 'agent',
  WebFetch: 'web.fetch',
  WebSearch: 'web.search',
});

/**
 * Cursor's per-tool events, which carry no tool name: the family and the tool
 * name the adapter gives the event (Cursor's own name for that tool, so a
 * `beforeShellExecution` and a `preToolUse` for `Shell` read the same). For
 * the MCP events the tool name is the payload's `tool_name` instead
 * (`toolName: null`). `post` marks the events that report a call that already
 * ran.
 */
export const CURSOR_EVENT_TOOLS: Readonly<Record<string, { family: ToolFamily; toolName: string | null; post: boolean }>> = Object.freeze({
  beforeShellExecution: { family: 'shell', toolName: 'Shell', post: false },
  afterShellExecution: { family: 'shell', toolName: 'Shell', post: true },
  beforeMCPExecution: { family: 'mcp', toolName: null, post: false },
  afterMCPExecution: { family: 'mcp', toolName: null, post: true },
  beforeReadFile: { family: 'file.read', toolName: 'Read', post: false },
  afterFileEdit: { family: 'file.write', toolName: 'Write', post: true },
  beforeSubmitPrompt: { family: 'prompt', toolName: '', post: false },
});

const FAMILY_MAPS: Readonly<Record<ToolNameMap, Readonly<Record<string, ToolFamily>>>> = Object.freeze({ 'claude-code': CLAUDE_CODE_TOOL_FAMILIES, cursor: CURSOR_TOOL_FAMILIES, codex: CODEX_TOOL_FAMILIES, 'copilot-cli': COPILOT_CLI_TOOL_FAMILIES, 'copilot-vscode': COPILOT_VSCODE_TOOL_FAMILIES });

/**
 * `MCP:<tool_name>` (Cursor's hooks reference, the preToolUse matchers): the
 * tool is everything after the prefix, and Cursor names no server there.
 * Null for any other name, including a bare `MCP:`.
 */
export function parseCursorMcpToolName(name: string): { server: ''; tool: string } | null {
  const m = /^MCP:(.+)$/.exec(name);
  return m ? { server: '', tool: m[1]! } : null;
}

const MCP_PARSERS: Readonly<Record<ToolNameMap, (name: string) => { server: string; tool: string } | null>> = Object.freeze({ 'claude-code': parseMcpToolName, cursor: parseCursorMcpToolName, codex: parseMcpToolName, 'copilot-cli': parseCopilotMcpToolName, 'copilot-vscode': parseCopilotVscodeMcpToolName });

/**
 * `mcp__<server>__<tool>` (Claude Code's hooks reference, "Match MCP tools";
 * a plugin-bundled server's segment is `plugin_<plugin>_<server>`). The
 * server is everything between `mcp__` and the next `__` (single `_` allowed
 * inside it); the tool is the rest. Null for any other name, including a
 * bare `mcp__x` or an empty segment.
 */
export function parseMcpToolName(name: string): { server: string; tool: string } | null {
  const m = /^mcp__([^_]+(?:_[^_]+)*)__(.+)$/.exec(name);
  return m ? { server: m[1]!, tool: m[2]! } : null;
}

export interface ToolClassification {
  family: ToolFamily;
  known: boolean;
  /** The MCP server and tool for the `mcp` family (the `mcpServer` and `mcpTool` attributes); `""` otherwise. */
  mcpServer: string;
  mcpTool: string;
}

/** The family of one raw tool name under a naming scheme. Total: an unknown scheme or a non-string name is `other`, `known: false`. */
export function classifyTool(map: ToolNameMap, toolName: unknown): ToolClassification {
  const none = { mcpServer: '', mcpTool: '' };
  const families = (FAMILY_MAPS as Record<string, Readonly<Record<string, ToolFamily>>>)[map];
  if (!families || typeof toolName !== 'string' || toolName === '') return { family: 'other', known: false, ...none };
  if (Object.prototype.hasOwnProperty.call(families, toolName)) return { family: families[toolName]!, known: true, ...none };
  const mcp = MCP_PARSERS[map](toolName);
  if (mcp) return { family: 'mcp', known: true, mcpServer: mcp.server, mcpTool: mcp.tool };
  if (KNOWN_OTHER_TOOLS[map].includes(toolName)) return { family: 'other', known: true, ...none };
  return { family: 'other', known: false, ...none };
}

/**
 * The family of a tool name on a Claude Code hook Cursor imported: the Claude
 * Code name when it is one, else Cursor's (Cursor maps `Bash` onto `Shell`
 * and may send either). Unknown in both is `other` with `known: false`.
 */
export function classifyImportedTool(toolName: unknown): ToolClassification {
  const claude = classifyTool('claude-code', toolName);
  return claude.known ? claude : classifyTool('cursor', toolName);
}
