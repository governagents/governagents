/**
 * Rules and skills for every agent: the bundle a tenant publishes and where each
 * runtime reads it. Pure: the CLI (`governagents rules sync`) writes what `planRuleFiles` returns, the server builds the
 * bundle and previews the same plan in the console, and the MDM payloads are this plan for the managed scope.
 *
 * Kinds and where they land (repo scope is relative to the repository root, user scope to the home directory):
 *   instructions  Claude Code CLAUDE.md, Codex AGENTS.md, Copilot .github/copilot-instructions.md (repo), each as a
 *                 managed block between markers so the rest of the file stays the team's; Cursor .cursor/rules/<slug>.mdc
 *                 (repo, always applied). User scope: ~/.claude/CLAUDE.md and ~/.codex/AGENTS.md. Managed scope:
 *                 Claude Code's managed CLAUDE.md (the per-OS path below).
 *   cursor-rule   .cursor/rules/<slug>.mdc with its description, globs and alwaysApply (repo scope only; Cursor's user
 *                 rules are settings, not files).
 *   skill         <skills dir>/<slug>/SKILL.md for each runtime's own skills directory (repo and user scope).
 *   agent-definition  one agent definition written into each chosen coding tool's own
 *                 folder and format (`./agent-definitions.ts`: eight built-in tools and the workspace's own), repo and
 *                 user scope. The rule set's `runtimes` names the tools (empty = every built-in tool).
 * A target a runtime has no file for is reported as skipped with the reason, never invented.
 */
import { createHash } from 'node:crypto';
import {
  agentDefinitionPath,
  agentDefinitionTargets,
  BUILT_IN_AGENT_DEFINITION_TARGET_IDS,
  customAgentToolProblem,
  renderAgentDefinition,
  type AgentDefinitionFields,
  type CustomAgentTool,
} from './agent-definitions';

export * from './agent-definitions';

export const AGENT_RULE_KINDS = ['instructions', 'cursor-rule', 'skill', 'agent-definition'] as const;
export type AgentRuleKind = (typeof AGENT_RULE_KINDS)[number];
export const AGENT_RULE_SCOPES = ['repo', 'user', 'managed'] as const;
export type AgentRuleScope = (typeof AGENT_RULE_SCOPES)[number];
export const AGENT_RULE_RUNTIMES = ['claude-code', 'codex', 'cursor', 'copilot'] as const;
export type AgentRuleRuntime = (typeof AGENT_RULE_RUNTIMES)[number];

/** An agent's runtime kind (`agents.runtime_kind`) as the rule runtime it reads files for; null for none. */
export function ruleRuntimeOf(runtimeKind: string): AgentRuleRuntime | null {
  if (runtimeKind === 'claude-code' || runtimeKind === 'codex' || runtimeKind === 'cursor') return runtimeKind;
  if (runtimeKind.startsWith('copilot')) return 'copilot';
  return null;
}

/** One published rule set version as delivered. */
export interface AgentRulesBundleEntry {
  ruleSetId: string;
  slug: string;
  name: string;
  kind: AgentRuleKind;
  scope: AgentRuleScope;
  /** Empty = every runtime. */
  runtimes: string[];
  /** `owner/repo` globs (`*` matches within a segment); empty = every repository. Repo scope only. */
  repoPatterns: string[];
  versionId: string;
  version: number;
  content: string;
  contentHash: string;
  description: string | null;
  globs: string[];
  alwaysApply: boolean;
  /** An agent definition's tools and per-tool models (its content hash covers them). */
  definition?: AgentDefinitionFields | null;
}

export interface AgentRulesBundle {
  v: 1;
  /** sha256 over the entries' ids, versions and content hashes: what a device compares to know it is current. */
  digest: string;
  entries: AgentRulesBundleEntry[];
  /** The workspace's own coding tools for agent definitions (absent when there are none). */
  tools?: CustomAgentTool[];
}

export function agentRulesDigest(entries: readonly Pick<AgentRulesBundleEntry, 'ruleSetId' | 'versionId' | 'contentHash' | 'scope' | 'runtimes' | 'repoPatterns'>[], tools: readonly CustomAgentTool[] = []): string {
  const canon: unknown[] = [...entries]
    .sort((a, b) => a.ruleSetId.localeCompare(b.ruleSetId))
    .map((e) => [e.ruleSetId, e.versionId, e.contentHash, e.scope, [...e.runtimes].sort(), [...e.repoPatterns].sort()]);
  // The workspace's own tools change where files go, so they are part of what a device compares (none: as before).
  if (tools.length) canon.push(['tools', [...tools].sort((a, b) => a.id.localeCompare(b.id)).map((t) => [t.id, t.label, t.format, t.repoDir, t.userDir, t.extension])]);
  return createHash('sha256').update(JSON.stringify(canon)).digest('hex');
}

/**
 * The content hash of an agent definition version: its instructions and its fields together, so a change to the tools
 * or a model reaches devices like a change to the text.
 */
export function agentDefinitionContentHash(content: string, fields: AgentDefinitionFields): string {
  const models = Object.keys(fields.models ?? {}).sort().map((k) => [k, fields.models[k]]);
  return ruleContentHash(`${content}\n\u0000${JSON.stringify({ tools: fields.tools, models })}`);
}

export const ruleContentHash = (content: string): string => createHash('sha256').update(content, 'utf8').digest('hex');

/** The block markers in CLAUDE.md / AGENTS.md / copilot-instructions.md. Everything outside them is left alone. */
export const RULES_BLOCK_BEGIN = '<!-- swayantra:rules:begin (managed by Govern Agents; edits inside this block are replaced on the next sync) -->';
export const RULES_BLOCK_END = '<!-- swayantra:rules:end -->';
/** The marker line in a file Govern Agents owns whole (skills, Cursor rules). A file without it is never overwritten. */
export const RULES_FILE_MARKER_PREFIX = '<!-- swayantra:rules:file';

/** Glob match for `owner/repo` (case-insensitive; `*` within a segment, `**` across). */
export function repoMatches(pattern: string, repo: string): boolean {
  const esc = pattern.toLowerCase().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\u0000/g, '.*');
  return new RegExp(`^${esc}$`).test(repo.toLowerCase());
}

const REPO_INSTRUCTION_FILES: Readonly<Record<AgentRuleRuntime, string | null>> = Object.freeze({
  'claude-code': 'CLAUDE.md',
  codex: 'AGENTS.md',
  copilot: '.github/copilot-instructions.md',
  cursor: null, // instructions reach Cursor as an always-applied .cursor/rules/<slug>.mdc
});
const USER_INSTRUCTION_FILES: Readonly<Record<AgentRuleRuntime, string | null>> = Object.freeze({
  'claude-code': '.claude/CLAUDE.md',
  codex: '.codex/AGENTS.md',
  copilot: null,
  cursor: null,
});
/** Claude Code's managed (machine-wide) memory file per OS. */
export const MANAGED_CLAUDE_MD: Readonly<Record<'darwin' | 'linux' | 'win32', string>> = Object.freeze({
  darwin: '/Library/Application Support/ClaudeCode/CLAUDE.md',
  linux: '/etc/claude-code/CLAUDE.md',
  win32: 'C:\\Program Files\\ClaudeCode\\CLAUDE.md',
});
/**
 * Each runtime's own skills directory (the first entry of `governagents docs agents`' table for that runtime),
 * relative to the repository root (repo) or the home directory (user). Exported for the CLI's skill inventory, which looks in the same folders for skills Govern Agents did not write.
 */
export const AGENT_SKILL_DIRS: Readonly<Record<AgentRuleRuntime, { repo: string; user: string }>> = Object.freeze({
  'claude-code': { repo: '.claude/skills', user: '.claude/skills' },
  codex: { repo: '.agents/skills', user: '.agents/skills' },
  cursor: { repo: '.cursor/skills', user: '.cursor/skills' },
  copilot: { repo: '.github/skills', user: '.copilot/skills' },
});

export interface PlannedRuleFile {
  /** Relative to the repository root (repo), the home directory (user), or absolute (managed). */
  path: string;
  /** `block`: a managed block inside a file others also edit; `file`: Govern Agents owns the whole file. */
  mode: 'block' | 'file';
  content: string;
  ruleSetIds: string[];
  /** The rule runtimes, or for an agent definition the tool ids (`gemini-cli`, `custom-…`), the file is for. */
  runtimes: string[];
}

export interface RulePlan {
  files: PlannedRuleFile[];
  skipped: Array<{ ruleSetId: string; runtime: string; reason: string }>;
  /** What a person should know about a written file (a tool list a tool cannot express). */
  notes?: Array<{ ruleSetId: string; runtime: string; note: string }>;
}

const yamlString = (s: string) => JSON.stringify(s);

/** The text every Govern Agents marker starts with (`<!-- swayantra:rules:begin`, `:end`, `:file`). */
const MARKER_TOKEN = /swayantra:rules:/gi;

/**
 * Rule text with every Govern Agents marker token made inert: content holding `<!-- swayantra:rules:end
 * -->` would otherwise close the managed block early, and an update or removal would leave its tail in the developer's
 * file as their own text. The server stores content this way too (`createAgentRuleVersion`); this holds for content
 * from an older server. The words stay readable (`swayantra-rules:`).
 */
export function neutraliseRuleMarkers(text: string): string {
  return text.replace(MARKER_TOKEN, 'swayantra-rules:');
}

function fileMarker(e: AgentRulesBundleEntry): string {
  return `${RULES_FILE_MARKER_PREFIX} ${e.slug} v${e.version} (managed by Govern Agents; changes here are replaced on the next sync) -->`;
}

/** A Cursor rule file: frontmatter, the marker, the content. */
export function cursorRuleText(e: AgentRulesBundleEntry, alwaysApply = e.alwaysApply): string {
  const front = ['---', `description: ${yamlString(e.description ?? e.name)}`, ...(e.globs.length ? [`globs: ${e.globs.join(',')}`] : []), `alwaysApply: ${alwaysApply || e.kind === 'instructions'}`, '---'];
  return `${front.join('\n')}\n${fileMarker(e)}\n\n${neutraliseRuleMarkers(e.content).trimEnd()}\n`;
}

/** A skill file: name and description frontmatter, the marker, the content. */
export function skillText(e: AgentRulesBundleEntry): string {
  return `---\nname: ${e.slug}\ndescription: ${yamlString((e.description ?? e.name).replace(/\s+/g, ' ').slice(0, 1024))}\n---\n${fileMarker(e)}\n\n${neutraliseRuleMarkers(e.content).trimEnd()}\n`;
}

/** The text inside a managed block for the given entries (sorted by slug, each under its name). */
export function blockText(entries: readonly AgentRulesBundleEntry[]): string {
  return [...entries]
    .sort((a, b) => a.slug.localeCompare(b.slug))
    .map((e) => `<!-- ${e.slug} v${e.version} -->\n${neutraliseRuleMarkers(e.content).trimEnd()}`)
    .join('\n\n');
}

/**
 * Put `inner` between the markers in `existing` (replacing a previous block), or remove the block when `inner` is
 * null. Returns null when the result would be an empty file that held only our block.
 */
export function mergeManagedBlock(existing: string | null, inner: string | null): string | null {
  const text = existing ?? '';
  const start = text.indexOf(RULES_BLOCK_BEGIN);
  const end = start >= 0 ? text.indexOf(RULES_BLOCK_END, start) : -1;
  const outside = start >= 0 && end >= 0 ? `${text.slice(0, start).trimEnd()}${text.slice(end + RULES_BLOCK_END.length).replace(/^\s*\n/, '\n')}` : text;
  const base = outside.trimEnd();
  if (inner === null) return base ? `${base}\n` : existing === null ? null : base ? `${base}\n` : null;
  const block = `${RULES_BLOCK_BEGIN}\n${inner.trimEnd()}\n${RULES_BLOCK_END}`;
  if (start >= 0 && end >= 0) {
    const before = text.slice(0, start);
    const after = text.slice(end + RULES_BLOCK_END.length);
    return `${before}${block}${after.startsWith('\n') ? after : `\n${after}`}`.replace(/\n*$/, '\n');
  }
  return base ? `${base}\n\n${block}\n` : `${block}\n`;
}

/** Whether a file Govern Agents owns whole carries our marker (only then may a sync replace or remove it). */
export const isManagedRuleFile = (text: string): boolean => text.includes(RULES_FILE_MARKER_PREFIX);

export interface PlanOptions {
  scope: AgentRuleScope;
  /** `owner/name` of the repository (repo scope); null when unknown, which matches only pattern-free rule sets. */
  repo?: string | null;
  /** The runtimes on this machine to write for; default all. */
  runtimes?: readonly AgentRuleRuntime[];
  /** Managed scope: which OS's managed path. */
  platform?: 'darwin' | 'linux' | 'win32';
  /**
   * Also write agent definitions for tools no Govern Agents hook covers (Gemini CLI,
   * Antigravity, Qwen Code, Kimi Code, the workspace's own). One signer per machine does (the CLI passes it for the
   * first); default: when no runtimes are given (the console's preview), else not.
   */
  extraTargets?: boolean;
}

/** A rule set's slug as the server issues it (packages/tenant `SLUG_RE`); it becomes a file or directory name. */
export const AGENT_RULE_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

/**
 * Why a bundle entry cannot be written as files, or null: its slug becomes a path part and its globs
 * go into Cursor frontmatter, so a slug the server would never issue (`../../x`), an unknown kind, or a glob with a
 * line break is skipped rather than trusted. The server already validates these; this holds against a tampered one.
 */
export function unsafeRuleEntryReason(e: Pick<AgentRulesBundleEntry, 'slug' | 'kind' | 'globs'>): string | null {
  if (typeof e.slug !== 'string' || !AGENT_RULE_SLUG_RE.test(e.slug)) return 'the rule set\'s slug is not one the server issues';
  if (!(AGENT_RULE_KINDS as readonly string[]).includes(e.kind)) return `unknown rule kind ${String(e.kind).slice(0, 40)}`;
  if (!Array.isArray(e.globs) || e.globs.some((g) => typeof g !== 'string' || /[\r\n\0]/.test(g))) return 'a glob holds a line break';
  return null;
}

/** What to write for one scope, from a bundle. Deterministic. */
export function planRuleFiles(bundle: AgentRulesBundle, opts: PlanOptions): RulePlan {
  const wanted = AGENT_RULE_RUNTIMES.filter((r) => !opts.runtimes || opts.runtimes.includes(r));
  const blocks = new Map<string, { entries: AgentRulesBundleEntry[]; runtimes: Set<AgentRuleRuntime> }>();
  const files = new Map<string, PlannedRuleFile>();
  const skipped: RulePlan['skipped'] = [];
  const addBlock = (path: string, e: AgentRulesBundleEntry, r: AgentRuleRuntime) => {
    const b = blocks.get(path) ?? { entries: [], runtimes: new Set<AgentRuleRuntime>() };
    if (!b.entries.includes(e)) b.entries.push(e);
    b.runtimes.add(r);
    blocks.set(path, b);
  };
  const addFile = (path: string, content: string, e: AgentRulesBundleEntry, r: string) => {
    const f = files.get(path);
    if (f) {
      if (!f.runtimes.includes(r)) f.runtimes.push(r);
      return;
    }
    files.set(path, { path, mode: 'file', content, ruleSetIds: [e.ruleSetId], runtimes: [r] });
  };

  const notes: NonNullable<RulePlan['notes']> = [];
  const extraTargets = opts.extraTargets ?? !opts.runtimes;
  // The device does not trust the bundle's tools as paths either: a tool whose id, folder or file ending does not read is left out.
  const targets = agentDefinitionTargets((Array.isArray(bundle.tools) ? bundle.tools : []).filter((t) => t && typeof t === 'object' && customAgentToolProblem(t) === null));

  for (const e of bundle.entries) {
    if (e.scope !== opts.scope) continue;
    const unsafe = unsafeRuleEntryReason(e);
    if (unsafe) {
      for (const r of wanted) skipped.push({ ruleSetId: e.ruleSetId, runtime: r, reason: unsafe });
      continue;
    }
    if (opts.scope === 'repo' && e.repoPatterns.length && !(opts.repo && e.repoPatterns.some((p) => repoMatches(p, opts.repo!)))) continue;
    if (e.kind === 'agent-definition') {
      // One copy per chosen tool, in that tool's folder and format.
      for (const id of e.runtimes.length ? e.runtimes : BUILT_IN_AGENT_DEFINITION_TARGET_IDS) {
        const t = targets.find((x) => x.id === id);
        if (t ? (t.hook !== null ? !wanted.includes(t.hook) : !extraTargets) : !extraTargets) continue;
        const skip = (reason: string) => skipped.push({ ruleSetId: e.ruleSetId, runtime: id, reason });
        if (!t) { skip('this tool is no longer in the workspace\'s list of tools (Agents, Instruction files, Your own tools)'); continue; }
        if (opts.scope === 'managed') { skip('agent definitions have no machine-wide folder Govern Agents writes'); continue; }
        const where = agentDefinitionPath(e.slug, t, opts.scope);
        if ('skip' in where) { skip(where.skip); continue; }
        const rendered = renderAgentDefinition(e, t);
        addFile(where.path, rendered.content, e, t.id);
        for (const note of rendered.notes) notes.push({ ruleSetId: e.ruleSetId, runtime: t.id, note });
      }
      continue;
    }
    for (const r of wanted) {
      if (e.runtimes.length && !e.runtimes.includes(r)) continue;
      const skip = (reason: string) => skipped.push({ ruleSetId: e.ruleSetId, runtime: r, reason });
      if (e.kind === 'instructions') {
        if (opts.scope === 'managed') {
          if (r !== 'claude-code') { skip(`${r} has no machine-wide instructions file`); continue; }
          addBlock(MANAGED_CLAUDE_MD[opts.platform ?? 'linux'], e, r);
        } else if (r === 'cursor') {
          if (opts.scope !== 'repo') { skip('Cursor user rules are settings, not files'); continue; }
          addFile(`.cursor/rules/${e.slug}.mdc`, cursorRuleText(e, true), e, r);
        } else {
          const path = (opts.scope === 'repo' ? REPO_INSTRUCTION_FILES : USER_INSTRUCTION_FILES)[r];
          if (!path) { skip(`${r} has no ${opts.scope}-level instructions file`); continue; }
          addBlock(path, e, r);
        }
      } else if (e.kind === 'cursor-rule') {
        if (r !== 'cursor') continue;
        if (opts.scope !== 'repo') { skip('Cursor rules are files only in a repository'); continue; }
        addFile(`.cursor/rules/${e.slug}.mdc`, cursorRuleText(e), e, r);
      } else if (e.kind === 'skill') {
        if (opts.scope === 'managed') { skip(`${r} has no machine-wide skills directory Govern Agents writes`); continue; }
        addFile(`${AGENT_SKILL_DIRS[r][opts.scope]}/${e.slug}/SKILL.md`, skillText(e), e, r);
      }
    }
  }
  for (const [path, b] of blocks) files.set(path, { path, mode: 'block', content: blockText(b.entries), ruleSetIds: b.entries.map((e) => e.ruleSetId), runtimes: [...b.runtimes] });
  return { files: [...files.values()].sort((a, b) => a.path.localeCompare(b.path)), skipped, ...(notes.length ? { notes } : {}) };
}

/** One file a device reports after a sync (bounded; the server keeps at most 16 KB of these). */
export interface RuleFileReport {
  path: string;
  state: 'created' | 'updated' | 'unchanged' | 'removed' | 'skipped';
  reason?: string;
}

/** The managed-scope files as MDM payloads (Jamf / Intune file deployment), one per OS. */
export function agentRulesMdmPayloads(bundle: AgentRulesBundle): Array<{ id: string; os: 'macos' | 'linux' | 'windows'; filename: string; mediaType: string; target: { path: string }; content: string; description: string }> {
  const out: ReturnType<typeof agentRulesMdmPayloads> = [];
  for (const [platform, os] of [['darwin', 'macos'], ['linux', 'linux'], ['win32', 'windows']] as const) {
    const plan = planRuleFiles(bundle, { scope: 'managed', platform });
    for (const f of plan.files) {
      out.push({
        id: `agent-rules.${os}.claude-md`,
        os,
        filename: 'CLAUDE.md',
        mediaType: 'text/markdown',
        target: { path: f.path },
        content: mergeManagedBlock(null, f.content) ?? '',
        description: `Claude Code managed instructions (${f.ruleSetIds.length} rule set(s)); deploy to ${f.path}.`,
      });
    }
  }
  return out;
}
