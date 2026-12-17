/**
 * The skill inventory's device side: the skills in a runtime's skills folder that
 * Govern Agents did not write. `governagents rules sync` sends them with its report (`foundSkills`), so the console
 * can show which skills are on which machines, including ones Govern Agents does not manage.
 *
 * What is sent, per skill: the runtime, the file's path relative to the repository or home, the skill's name (its
 * frontmatter `name`, else its folder) and the sha256 of its text. Never the text, and never an absolute path.
 * Read-only: nothing here writes, moves or deletes a file. A folder that cannot be read is skipped.
 *
 * The same for agent definition files (`findUnmanagedAgents`), in every coding tool's
 * agents folder (`agentDefinitionTargets`: the eleven built-in tools and the workspace's own), sent in the same list
 * with `kind: 'agent'` and the tool's id as `runtime`.
 */
import { createHash } from 'node:crypto';
import * as path from 'node:path';
import { AGENT_SKILL_DIRS, agentToolDirProblem, isManagedRuleFile, type AgentDefinitionTarget, type AgentRuleRuntime } from '@governagents/connectors/agent-rules';

/** One skill (or, with `kind: 'agent'`, one agent definition) found, as the report carries it. */
export interface FoundSkill {
  /** Absent for a skill (what devices send); `agent` for an agent definition file. */
  kind?: 'agent';
  /** The rule runtime of a skill, or the tool id of an agent definition (`gemini-cli`, `custom-…`). */
  runtime: string;
  /** Relative to the target's root (repository or home), with forward slashes. */
  path: string;
  name: string;
  sha256: string;
}

/** The file access the scan needs: read a file (null when absent) and list a folder's entries (empty when absent). */
export interface FoundSkillsFs {
  read(file: string): string | null;
  list(dir: string): string[];
}

/** Bounds on work and on the report, not plan values: entries looked at per folder and skills reported per target. */
export const FOUND_SKILLS_MAX = 100;
const MAX_ENTRIES_PER_DIR = 500;
const MAX_NAME_CHARS = 120;

/** The `name:` in a SKILL.md's frontmatter, or null. Only the first frontmatter block is read. */
export function skillNameOf(text: string): string | null {
  const m = text.match(/^﻿?---\r?\n([\s\S]{0,4000}?)\r?\n---/);
  if (!m) return null;
  const line = m[1]!.split(/\r?\n/).find((l) => /^name\s*:/.test(l));
  if (!line) return null;
  const value = line.replace(/^name\s*:\s*/, '').trim().replace(/^(['"])(.*)\1$/, '$2').trim();
  return value ? clean(value) : null;
}

/** A name safe to send and show: no control characters, at most 120 characters. */
function clean(name: string): string {
  return name.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_NAME_CHARS);
}

/**
 * The skills under `root` that Govern Agents did not write, for the given runtimes at a scope: each runtime's skills
 * folder (`AGENT_SKILL_DIRS`), one level of skill folders, each with a SKILL.md. A file holding Govern Agents' marker
 * is managed and left out. Sorted by path; at most `FOUND_SKILLS_MAX`. Never throws.
 */
export function findUnmanagedSkills(fs: FoundSkillsFs, root: string, scope: 'repo' | 'user', runtimes: readonly AgentRuleRuntime[]): FoundSkill[] {
  const found = new Map<string, FoundSkill>();
  for (const runtime of runtimes) {
    const dir = AGENT_SKILL_DIRS[runtime]?.[scope];
    if (!dir) continue;
    let names: string[] = [];
    try {
      names = fs.list(path.join(root, dir)).slice(0, MAX_ENTRIES_PER_DIR);
    } catch {
      continue;
    }
    for (const entry of names) {
      if (!entry || entry.startsWith('.') || entry.includes('/') || entry.includes('\\')) continue;
      const rel = `${dir}/${entry}/SKILL.md`;
      if (found.has(rel)) continue;
      let text: string | null = null;
      try {
        text = fs.read(path.join(root, dir, entry, 'SKILL.md'));
      } catch {
        text = null;
      }
      if (text === null || isManagedRuleFile(text)) continue;
      found.set(rel, { runtime, path: rel, name: skillNameOf(text) ?? clean(entry), sha256: createHash('sha256').update(text, 'utf8').digest('hex') });
    }
  }
  return [...found.values()].filter((f) => f.name).sort((a, b) => a.path.localeCompare(b.path)).slice(0, FOUND_SKILLS_MAX);
}

/** The `name` of an agent definition: frontmatter `name:` (Markdown) or a top-level `name = "…"` (TOML), or null. */
export function agentNameOf(text: string, format: 'markdown' | 'toml'): string | null {
  if (format === 'markdown') return skillNameOf(text);
  for (const line of text.split(/\r?\n/).slice(0, 200)) {
    if (/^\s*\[/.test(line)) break; // a table starts: the top-level keys are over
    const m = line.match(/^\s*name\s*=\s*(["'])(.*?)\1\s*(#.*)?$/);
    if (m) return m[2] ? clean(m[2]) : null;
  }
  return null;
}

/**
 * The agent definition files under `root` that Govern Agents did not write, in each tool's agents folder at a scope:
 * files with the tool's extension (`.md` for every Markdown tool, `.toml` for TOML), and for a folder-per-agent tool
 * `<name>/agent.md`. A file holding Govern Agents' marker is managed and left out; a folder shared by two tools is
 * listed once, under the first. Sorted by path; at most `FOUND_SKILLS_MAX`. Never throws.
 */
export function findUnmanagedAgents(fs: FoundSkillsFs, root: string, scope: 'repo' | 'user', targets: readonly AgentDefinitionTarget[]): FoundSkill[] {
  const found = new Map<string, FoundSkill>();
  const seenDirs = new Set<string>();
  for (const t of targets) {
    const dir = scope === 'repo' ? t.repoDir : t.userDir;
    if (!dir || seenDirs.has(dir) || (!t.builtIn && agentToolDirProblem(dir))) continue;
    seenDirs.add(dir);
    const ext = t.format === 'toml' ? '.toml' : '.md';
    let names: string[] = [];
    try {
      names = fs.list(path.join(root, dir)).slice(0, MAX_ENTRIES_PER_DIR);
    } catch {
      continue;
    }
    for (const entry of names) {
      if (!entry || entry.startsWith('.') || entry.includes('/') || entry.includes('\\')) continue;
      const asFile = entry.toLowerCase().endsWith(ext);
      const rel = asFile ? `${dir}/${entry}` : `${dir}/${entry}/agent.md`;
      if (!asFile && t.dialect !== 'antigravity') continue;
      if (found.has(rel)) continue;
      let text: string | null = null;
      try {
        text = fs.read(path.join(root, rel));
      } catch {
        text = null;
      }
      if (text === null || isManagedRuleFile(text)) continue;
      const base = asFile ? entry.replace(/\.agent\.md$/i, '').replace(/\.(md|toml)$/i, '') : entry;
      found.set(rel, { kind: 'agent', runtime: t.id, path: rel, name: agentNameOf(text, t.format) ?? clean(base), sha256: createHash('sha256').update(text, 'utf8').digest('hex') });
    }
  }
  return [...found.values()].filter((f) => f.name).sort((a, b) => a.path.localeCompare(b.path)).slice(0, FOUND_SKILLS_MAX);
}

/** A stable fingerprint of a found list: a device resends its report when this changes, even if the bundle did not. */
export function foundSkillsHash(found: readonly FoundSkill[]): string {
  return createHash('sha256').update(JSON.stringify(found.map((f) => (f.kind ? [f.kind, f.runtime, f.path, f.name, f.sha256] : [f.runtime, f.path, f.name, f.sha256]))), 'utf8').digest('hex');
}
