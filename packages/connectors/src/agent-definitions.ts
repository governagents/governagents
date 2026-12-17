/**
 * Agent definition files for any coding tool.
 *
 * An admin writes one agent definition in Agent rules (kind `agent-definition`): a name (the rule set's slug), a
 * description, the instructions (the version's content), the tools it may use and, optionally, a model per tool.
 * Govern Agents writes it into each coding tool's own folder and format. There is no shared standard for these files
 * (AGENTS.md covers instructions only), so each tool gets its own copy, rendered from the table below.
 *
 *   - The built-in tools (`BUILT_IN_AGENT_DEFINITION_TARGETS`) are rows of data: folder, file name, format, which
 *     frontmatter or TOML keys the tool reads, and how the abstract tool list maps to its own tool names. Each row
 *     cites the vendor page it was checked against. A new tool is a new row, not new code.
 *   - "Add your own tool": an admin adds a tool by folder and format (Markdown or TOML) in the workspace's settings
 *     (`CustomAgentToolSchema`); the bundle carries those rows to the device, which writes them like any other.
 *   - Honesty: files reach every tool, but live enforcement exists only where the Govern Agents hook is installed
 *     (`hook` names that runtime). Every other tool gets the files only; its model calls can still go through the
 *     LLM gateway when it is pointed there.
 *   - A tool list a tool cannot express (a custom tool, or a tool with no tools field) is written without one, and
 *     the plan says so: the agent then has every tool there. Nothing is refused.
 *
 * Pure (no I/O): the server previews the same files the CLI writes.
 */
import type { AgentRuleRuntime } from './agent-rules';

/** The abstract tools an agent definition may allow; each tool's row maps them to its own names. */
export const AGENT_TOOL_CAPABILITIES = ['read', 'search', 'edit', 'shell', 'web'] as const;
export type AgentToolCapability = (typeof AGENT_TOOL_CAPABILITIES)[number];

/** What a person reads for each capability in the console. */
export const AGENT_TOOL_CAPABILITY_LABELS: Readonly<Record<AgentToolCapability, string>> = Object.freeze({
  read: 'Read files',
  search: 'Search files',
  edit: 'Edit and create files',
  shell: 'Run shell commands',
  web: 'Fetch web pages and search the web',
});

/**
 * An agent definition's fields beside its description and instructions, kept per version
 * (`agent_rule_versions.definition`): `tools` null = every tool (no tools field is written); `models` maps a tool id
 * to the model name that tool should use (left out = the tool's default).
 */
export interface AgentDefinitionFields {
  tools: AgentToolCapability[] | null;
  models: Record<string, string>;
}

export const EMPTY_AGENT_DEFINITION_FIELDS: Readonly<AgentDefinitionFields> = Object.freeze({ tools: null, models: {} });

export type AgentDefinitionFileFormat = 'markdown' | 'toml';

/** How a tool's file is laid out: frontmatter keys (Markdown) or TOML keys, and where the instructions go. */
export type AgentDefinitionDialect =
  | 'claude'
  | 'codex'
  | 'copilot'
  | 'cursor'
  | 'gemini'
  | 'antigravity'
  | 'qwen'
  | 'kimi'
  | 'generic-markdown'
  | 'generic-toml';

export interface AgentDefinitionTarget {
  /** Stable id: a built-in tool's (`claude-code`, `gemini-cli`, …) or `custom-<slug>` for an admin's own tool. */
  id: string;
  label: string;
  format: AgentDefinitionFileFormat;
  dialect: AgentDefinitionDialect;
  /** Folder relative to the repository root; null = the tool reads no project-level agent files. */
  repoDir: string | null;
  /** Folder relative to the home directory; null = no user-level folder. */
  userDir: string | null;
  /** `file`: `<dir>/<name><extension>`; `folder`: `<dir>/<name>/agent<extension>`. */
  layout: 'file' | 'folder';
  extension: '.md' | '.agent.md' | '.toml';
  /** The Govern Agents hook runtime that covers this tool (live enforcement), or null: files only. */
  hook: AgentRuleRuntime | null;
  builtIn: boolean;
  /** The vendor page the row was checked against, and when. Null for an admin's own tool. */
  source: string | null;
  checked: string | null;
  /** Facts a person should know (another tool that also reads this folder, a field the tool lacks). */
  notes: readonly string[];
  /**
   * A name rule the tool documents beyond the rule set's slug format (a regular expression's source, and what it asks
   * for). A slug that breaks it is still written, with a note: the tool may not load that agent.
   */
  nameRule?: { pattern: string; says: string };
}

// ---------------------------------------------------------------------------
// The admin's own tools ("add your own tool")
// ---------------------------------------------------------------------------

/** A folder for an admin's own tool: relative, plain segments, no `..`, not inside `.git` or Govern Agents' own state. */
const DIR_SEGMENT = /^[A-Za-z0-9._-]{1,64}$/;
const RESERVED_FIRST_SEGMENTS = new Set(['.git', '.swayantra', '.governagents']);

/** Why a folder cannot be used for agent files, or null. Exported for the console's and the API's messages. */
export function agentToolDirProblem(dir: string): string | null {
  if (typeof dir !== 'string' || !dir.trim()) return 'the folder is empty';
  if (dir.length > 200) return 'the folder is longer than 200 characters';
  if (dir.startsWith('/') || dir.startsWith('~') || /^[A-Za-z]:/.test(dir) || dir.includes('\\')) return 'use a folder relative to the repository or the home directory, with forward slashes';
  const segs = dir.replace(/\/+$/, '').split('/');
  if (segs.length > 8) return 'the folder is more than 8 levels deep';
  for (const s of segs) {
    if (s === '.' || s === '..' || !DIR_SEGMENT.test(s)) return `"${s.slice(0, 40)}" is not a plain folder name (letters, digits, dot, dash, underscore)`;
  }
  if (RESERVED_FIRST_SEGMENTS.has(segs[0]!.toLowerCase())) return `${segs[0]} is not a folder Govern Agents writes agent files into`;
  return null;
}

export const CUSTOM_AGENT_TOOL_ID_RE = /^custom-[a-z0-9][a-z0-9-]{0,40}$/;
export const CUSTOM_AGENT_TOOLS_MAX = 50;

/** An admin's own tool as stored in the workspace settings and carried in the bundle. */
export interface CustomAgentTool {
  id: string;
  label: string;
  format: AgentDefinitionFileFormat;
  repoDir: string | null;
  userDir: string | null;
  extension: '.md' | '.agent.md' | '.toml';
}

/** Why a custom tool row cannot be used, or null. */
export function customAgentToolProblem(t: CustomAgentTool): string | null {
  if (!CUSTOM_AGENT_TOOL_ID_RE.test(t.id)) return 'the id must be custom- followed by lowercase letters, digits and hyphens';
  if (!t.label?.trim() || t.label.length > 80) return 'the name must be 1 to 80 characters';
  if (t.format !== 'markdown' && t.format !== 'toml') return 'the format must be markdown or toml';
  if (!['.md', '.agent.md', '.toml'].includes(t.extension)) return 'the file ending must be .md, .agent.md or .toml';
  if (t.format === 'toml' && t.extension !== '.toml') return 'a TOML tool uses the .toml extension';
  if (t.format === 'markdown' && t.extension === '.toml') return 'a Markdown tool uses .md or .agent.md';
  if (!t.repoDir && !t.userDir) return 'give a project folder, a user folder, or both';
  for (const d of [t.repoDir, t.userDir]) {
    if (d === null) continue;
    const p = agentToolDirProblem(d);
    if (p) return p;
  }
  return null;
}

/** A custom tool as a target row (files only: no Govern Agents hook covers it). */
export function customAgentTarget(t: CustomAgentTool): AgentDefinitionTarget {
  return {
    id: t.id,
    label: t.label,
    format: t.format,
    dialect: t.format === 'toml' ? 'generic-toml' : 'generic-markdown',
    repoDir: t.repoDir ? t.repoDir.replace(/\/+$/, '') : null,
    userDir: t.userDir ? t.userDir.replace(/\/+$/, '') : null,
    layout: 'file',
    extension: t.extension,
    hook: null,
    builtIn: false,
    source: null,
    checked: null,
    notes: ['Added by your admin. The tool list cannot be limited here: the file has no tools field, so the agent gets every tool this tool offers.'],
  };
}

// ---------------------------------------------------------------------------
// The built-in tools (vendor pages read 8 December 2026)
// ---------------------------------------------------------------------------

const CHECKED = '2026-12-08';

/**
 * Where each built-in tool reads agent definitions and in which format. The hook runtimes (Claude Code, ChatGPT (Codex),
 * Copilot, Cursor) have live enforcement; the other seven get files only. Ids equal the rule runtime where there is one,
 * so a rule set's `runtimes` list names both. Qoder, CodeBuddy and Trae read Claude Code's frontmatter and tool names,
 * so they use its dialect. MiniMax Code documents no agent files (its agents are made in the app), so it has no row.
 */
export const BUILT_IN_AGENT_DEFINITION_TARGETS: readonly AgentDefinitionTarget[] = Object.freeze([
  {
    id: 'claude-code', label: 'Claude Code', format: 'markdown', dialect: 'claude', repoDir: '.claude/agents', userDir: '.claude/agents', layout: 'file', extension: '.md',
    hook: 'claude-code', builtIn: true, source: 'https://code.claude.com/docs/en/sub-agents', checked: CHECKED,
    notes: ['VS Code agent mode (Copilot) and Grok Build (Cursor) also read .claude/agents/. Grok Build (Cursor) prefers its own .cursor/agents/ copy; VS Code may list both copies when Copilot is chosen too.'],
  },
  {
    id: 'codex', label: 'ChatGPT (Codex)', format: 'toml', dialect: 'codex', repoDir: '.codex/agents', userDir: '.codex/agents', layout: 'file', extension: '.toml',
    hook: 'codex', builtIn: true, source: 'https://learn.chatgpt.com/docs/agent-configuration/subagents', checked: CHECKED,
    notes: ['Codex has no tools list. A tool list without shell commands turns the shell tool off (features.shell_tool = false); reading, editing and the web cannot be limited.', 'Codex may load project files only in a project it trusts.'],
  },
  {
    id: 'copilot', label: 'GitHub Copilot', format: 'markdown', dialect: 'copilot', repoDir: '.github/agents', userDir: '.copilot/agents', layout: 'file', extension: '.agent.md',
    hook: 'copilot', builtIn: true, source: 'https://docs.github.com/en/copilot/reference/custom-agents-configuration', checked: CHECKED,
    notes: ['Read by Copilot CLI, VS Code agent mode and the Copilot cloud agent. A personal agent with the same file name wins over the project\'s.'],
  },
  {
    id: 'cursor', label: 'Grok Build (Cursor)', format: 'markdown', dialect: 'cursor', repoDir: '.cursor/agents', userDir: '.cursor/agents', layout: 'file', extension: '.md',
    hook: 'cursor', builtIn: true, source: 'https://docs.grok.com/build/agents-window/subagents', checked: CHECKED,
    notes: ['Cursor was renamed Grok Build on 30 November 2026; its docs are now at docs.grok.com, and the .cursor/agents/ folders are unchanged.', 'Grok Build (Cursor) has no tools list: a tool list that allows neither editing nor shell commands becomes readonly: true; any other list cannot be limited.', 'Grok Build (Cursor) also reads .grok/agents/ (in its Agents Window when third-party configs are on, and in its Terminal UI); the .cursor/agents/ copy wins in the Agents Window.'],
  },
  {
    id: 'gemini-cli', label: 'Gemini CLI', format: 'markdown', dialect: 'gemini', repoDir: '.gemini/agents', userDir: '.gemini/agents', layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://geminicli.com/docs/core/subagents/', checked: CHECKED,
    notes: ['Tool names: read_file, grep_search and run_shell_command are on the subagents page; the others follow Gemini CLI\'s built-in tools.', 'Google replaced Gemini CLI with Antigravity CLI for unpaid and Google One users on 18 June 2026; choose Google Antigravity too for those people.'],
  },
  {
    id: 'antigravity', label: 'Google Antigravity', format: 'markdown', dialect: 'antigravity', repoDir: '.agents/agents', userDir: '.gemini/config/agents', layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://antigravity.google/docs/subagents.md', checked: CHECKED,
    notes: ['Antigravity names no search or web tool, so those are left out of its tool list; an unknown tool name can make a subagent hang, so only documented names are written.', 'Kimi Code also reads .agents/agents/: with both chosen, Kimi Code sees two copies.'],
  },
  {
    id: 'qwen-code', label: 'Qwen Code', format: 'markdown', dialect: 'qwen', repoDir: '.qwen/agents', userDir: '.qwen/agents', layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://qwenlm.github.io/qwen-code-docs/en/users/features/sub-agents/', checked: CHECKED,
    notes: ['Qwen Code reads only .qwen/agents/, not .claude/agents/, and uses its own tool names.'],
  },
  {
    id: 'kimi-code', label: 'Kimi Code', format: 'markdown', dialect: 'kimi', repoDir: '.kimi-code/agents', userDir: '.kimi-code/agents', layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://www.kimi.com/code/docs/en/kimi-code-cli/customization/agents.html', checked: CHECKED,
    notes: ['Kimi Code has no model field: a model set for it is left out.', 'Kimi Code also reads .agents/agents/ (Antigravity\'s folder).', 'Kimi\'s docs warn that project agent files may come from repositories you do not trust yet.'],
  },
  {
    id: 'qoder', label: 'Qoder', format: 'markdown', dialect: 'claude', repoDir: '.qoder/agents', userDir: '.qoder/agents', layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://docs.qoder.com/en/cli/subagent', checked: CHECKED,
    notes: ['Qoder loads project agents only in a folder it trusts, and reads only .qoder/agents/, not .claude/agents/.'],
  },
  {
    id: 'codebuddy', label: 'CodeBuddy', format: 'markdown', dialect: 'claude', repoDir: '.codebuddy/agents', userDir: '.codebuddy/agents', layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://www.codebuddy.ai/docs/cli/sub-agents', checked: CHECKED,
    notes: ['Some of CodeBuddy\'s CLI pages call it WorkBuddy Code.'],
    nameRule: { pattern: '^[a-z][a-z-]*$', says: 'its docs ask for a name of lowercase letters and hyphens' },
  },
  {
    id: 'trae', label: 'Trae', format: 'markdown', dialect: 'claude', repoDir: '.trae/agents', userDir: null, layout: 'file', extension: '.md',
    hook: null, builtIn: true, source: 'https://docs.trae.ai/ide/subagents', checked: CHECKED,
    notes: [
      'Trae reads agent files only when Settings > Beta > Enable Subagents Directory is on.',
      'Trae accepts only its own built-in models; a model it does not offer may be ignored.',
      'Project folder only: Trae\'s page gives ~/.trae-cn/agents/ for personal agents, which may be the China edition\'s folder, so no user-level copy is written.',
    ],
    nameRule: { pattern: '^[A-Za-z][A-Za-z0-9-]{0,49}$', says: 'it needs a name that starts with a letter and is at most 50 characters' },
  },
] satisfies AgentDefinitionTarget[]);

export const BUILT_IN_AGENT_DEFINITION_TARGET_IDS: readonly string[] = Object.freeze(BUILT_IN_AGENT_DEFINITION_TARGETS.map((t) => t.id));

/** Every tool a definition can go to: the built-in rows, then the admin's own (an id clash keeps the built-in). */
export function agentDefinitionTargets(custom: readonly CustomAgentTool[] = []): AgentDefinitionTarget[] {
  const out = [...BUILT_IN_AGENT_DEFINITION_TARGETS];
  for (const c of custom) if (!out.some((t) => t.id === c.id)) out.push(customAgentTarget(c));
  return out;
}

/** Whether an id names a built-in tool or could name an admin's own tool. */
export const isAgentDefinitionTargetId = (id: string): boolean => BUILT_IN_AGENT_DEFINITION_TARGET_IDS.includes(id) || CUSTOM_AGENT_TOOL_ID_RE.test(id);

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/** Each dialect's names for the capabilities; a capability missing from a map cannot be expressed in that tool. */
const TOOL_NAMES: Readonly<Partial<Record<AgentDefinitionDialect, Partial<Record<AgentToolCapability, readonly string[]>>>>> = Object.freeze({
  claude: { read: ['Read'], search: ['Grep', 'Glob'], edit: ['Edit', 'Write'], shell: ['Bash'], web: ['WebFetch', 'WebSearch'] },
  copilot: { read: ['read'], search: ['search'], edit: ['edit'], shell: ['execute'], web: ['web'] },
  gemini: { read: ['read_file', 'read_many_files'], search: ['grep_search', 'glob'], edit: ['write_file', 'replace'], shell: ['run_shell_command'], web: ['web_fetch', 'google_web_search'] },
  antigravity: { read: ['read_file'], edit: ['edit_file', 'write_file'], shell: ['run_command'] },
  qwen: { read: ['read_file', 'read_many_files'], search: ['grep_search', 'glob'], edit: ['write_file', 'edit'], shell: ['run_shell_command'], web: ['web_fetch'] },
  // Kimi Code calls its page fetcher FetchURL (kimi.com/code/docs, agents).
  kimi: { read: ['Read'], search: ['Grep', 'Glob'], edit: ['Edit', 'Write'], shell: ['Bash'], web: ['FetchURL', 'WebSearch'] },
});

/** How each dialect writes its tool list: a comma string, a YAML flow list, or not at all. */
const TOOLS_STYLE: Readonly<Record<AgentDefinitionDialect, 'comma' | 'list' | null>> = Object.freeze({
  claude: 'comma', copilot: 'list', gemini: 'list', antigravity: 'list', qwen: 'list', kimi: 'list',
  codex: null, cursor: null, 'generic-markdown': null, 'generic-toml': null,
});

/** Dialects with no model field. */
const NO_MODEL: ReadonlySet<AgentDefinitionDialect> = new Set(['kimi', 'generic-markdown', 'generic-toml']);

export const AGENT_MODEL_RE = /^[A-Za-z0-9._:/@=[\] -]{1,100}$/;

/** The parts of a bundle entry rendering needs. */
export interface AgentDefinitionSource {
  slug: string;
  version: number;
  name: string;
  description: string | null;
  content: string;
  definition?: AgentDefinitionFields | null;
}

const yaml = (s: string) => JSON.stringify(s);
const oneLine = (s: string, max: number) => s.replace(/\s+/g, ' ').trim().slice(0, max);
const MARKER = '<!-- swayantra:rules:file';
const MARKER_TOKEN = /swayantra:rules:/gi;
const inert = (text: string) => text.replace(MARKER_TOKEN, 'swayantra-rules:');

/** A TOML basic string (escapes per the TOML spec; no raw control characters, no lone surrogates). */
export function tomlString(s: string): string {
  const clean = s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '�');
  let out = '"';
  for (const ch of clean) {
    const c = ch.codePointAt(0)!;
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\t') out += '\\t';
    else if (ch === '\r') out += '\\r';
    else if (c < 0x20 || c === 0x7f) out += `\\u${c.toString(16).toUpperCase().padStart(4, '0')}`;
    else out += ch;
  }
  return `${out}"`;
}

/** Multi-line instructions as TOML: a literal block when it can hold the text unchanged, else a basic string. */
function tomlText(s: string): string {
  const text = s.replace(/\r\n?/g, '\n').trimEnd();
  // eslint-disable-next-line no-control-regex
  if (!text.includes("'''") && !/[\u0000-\u0008\u000B-\u001F\u007F]/.test(text) && !text.endsWith("'")) return `'''\n${text}\n'''`;
  return tomlString(text);
}

export interface RenderedAgentDefinition {
  content: string;
  /** What the person should know about this tool's copy (a tool list it cannot express, a model it has no field for). */
  notes: string[];
}

/** One agent definition in one tool's format. Pure and deterministic. */
export function renderAgentDefinition(e: AgentDefinitionSource, t: AgentDefinitionTarget): RenderedAgentDefinition {
  const notes: string[] = [];
  const fields = e.definition ?? EMPTY_AGENT_DEFINITION_FIELDS;
  const caps = fields.tools === null ? null : AGENT_TOOL_CAPABILITIES.filter((c) => fields.tools!.includes(c));
  const description = oneLine(e.description ?? e.name, 1024);
  const marker = `${MARKER} ${e.slug} v${e.version} (managed by Govern Agents; changes here are replaced on the next sync) -->`;
  const body = inert(e.content).replace(/\r\n?/g, '\n').trimEnd();
  const rawModel = fields.models?.[t.id];
  const model = typeof rawModel === 'string' && AGENT_MODEL_RE.test(rawModel) ? rawModel : null;
  if (model && NO_MODEL.has(t.dialect)) notes.push(`${t.label} has no model field; the model is left out.`);
  if (t.nameRule && !new RegExp(t.nameRule.pattern).test(e.slug)) notes.push(`${t.label} may not load this agent: ${t.nameRule.says}. Rename the rule set to fix it.`);

  // The tool list in this tool's names; null = no tools field (every tool).
  let toolNames: string[] | null = null;
  const style = TOOLS_STYLE[t.dialect];
  if (caps !== null) {
    if (style === null) {
      if (t.dialect !== 'codex' && t.dialect !== 'cursor') notes.push(`${t.label} has no tools field here, so the agent gets every tool it offers.`);
    } else {
      const map = TOOL_NAMES[t.dialect] ?? {};
      const missing = caps.filter((c) => !map[c]);
      toolNames = caps.flatMap((c) => [...(map[c] ?? [])]);
      if (missing.length) notes.push(`${t.label} names no tool for: ${missing.map((c) => AGENT_TOOL_CAPABILITY_LABELS[c].toLowerCase()).join(', ')}; left out of its tool list.`);
      if (toolNames.length === 0) {
        toolNames = null;
        notes.push(`None of the chosen tools exist in ${t.label}, so no tools field is written and the agent gets every tool there.`);
      }
    }
  }

  if (t.format === 'toml') {
    const lines = [`# ${marker}`, `name = ${tomlString(e.slug)}`, `description = ${tomlString(description)}`];
    if (model && !NO_MODEL.has(t.dialect)) lines.push(`model = ${tomlString(model)}`);
    lines.push(`developer_instructions = ${tomlText(body)}`);
    if (t.dialect === 'codex' && caps !== null) {
      if (!caps.includes('shell')) lines.push('', '[features]', 'shell_tool = false');
      const unlimited = caps.length < AGENT_TOOL_CAPABILITIES.length ? AGENT_TOOL_CAPABILITIES.filter((c) => c !== 'shell' && !caps.includes(c)) : [];
      if (unlimited.length) notes.push(`${t.label} cannot limit ${unlimited.map((c) => AGENT_TOOL_CAPABILITY_LABELS[c].toLowerCase()).join(', ')}; only shell commands can be turned off.`);
    }
    return { content: `${lines.join('\n')}\n`, notes };
  }

  const front = ['---', `name: ${e.slug}`, `description: ${yaml(description)}`];
  if (toolNames !== null) front.push(style === 'comma' ? `tools: ${toolNames.join(', ')}` : `tools: ${JSON.stringify(toolNames)}`);
  if (model && !NO_MODEL.has(t.dialect)) front.push(`model: ${yaml(model)}`);
  if (t.dialect === 'cursor' && caps !== null) {
    if (!caps.includes('edit') && !caps.includes('shell')) front.push('readonly: true');
    else if (caps.length < AGENT_TOOL_CAPABILITIES.length) notes.push(`${t.label} can only be made read-only; this tool list cannot be limited there.`);
  }
  front.push('---');
  return { content: `${front.join('\n')}\n${marker}\n\n${body}\n`, notes };
}

/** Where one definition goes for one tool at one scope, or the reason it does not. */
export function agentDefinitionPath(slug: string, t: AgentDefinitionTarget, scope: 'repo' | 'user'): { path: string } | { skip: string } {
  const dir = scope === 'repo' ? t.repoDir : t.userDir;
  if (!dir) return { skip: `${t.label} reads no ${scope === 'repo' ? 'project' : 'user'}-level agent files` };
  if (!t.builtIn) {
    const problem = agentToolDirProblem(dir);
    if (problem) return { skip: `${t.label}: ${problem}` };
  }
  return { path: t.layout === 'folder' ? `${dir}/${slug}/agent${t.extension}` : `${dir}/${slug}${t.extension}` };
}
