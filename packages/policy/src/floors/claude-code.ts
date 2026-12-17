/**
 * The offline floor in Claude Code's permission-rule syntax ("Claude Code `permissions.deny`").
 *
 * What the syntax is, from Claude Code's permissions reference
 * (https://code.claude.com/docs/en/permissions, read 2026-10-16;
 * `packages/connectors/src/capabilities.json` records hook behaviour only,
 * not rule syntax, so the docs are the source):
 *   - rules are strings in `permissions.deny` of a settings file, `Tool` or
 *     `Tool(specifier)`; parentheses inside the specifier are literal;
 *   - deny is evaluated first, and a PreToolUse hook's allow does not bypass
 *     a matching deny rule ("Extend permissions with hooks"), which is why
 *     only critical-tier rules compile;
 *   - `Bash(spec)` matches the command text Claude writes, after Claude Code
 *     splits compound commands (`&&`, `||`, `;`, `|`, `|&`, `&`, newlines;
 *     a deny applies when any subcommand matches, including one inside a
 *     subshell, a command substitution or a loop body), strips a fixed
 *     wrapper list (`timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command`,
 *     `builtin`, `noglob`, bare `xargs`) and, for deny rules, any leading
 *     variable assignment. `*` stands for any text, spaces included; a rule
 *     with no `*` is an exact match; a trailing ` *` that is the only `*`
 *     also matches the bare command; `:*` at the end is the same as ` *`;
 *   - `Read(path)` and `Edit(path)` use gitignore patterns: `//` is the
 *     file-system root, `~/` the home directory, `/` the settings file's own
 *     directory (`~/.claude/` for user settings) and anything else the current
 *     directory; `*` stays within a segment and `**` crosses them. A `Read`
 *     deny also blocks Edit and Write on the same path; `Edit` covers every
 *     built-in edit tool. Both also apply to the files Bash's `cat`, `head`,
 *     `tail`, `sed` and `tee` name and to redirect targets. A path rule
 *     written for `Write` is accepted but never consulted, so writes are
 *     denied with `Edit`;
 *   - `Tool(param:value)` matches one input parameter, so a Bash specifier
 *     must never start with a bare identifier and a colon
 *     (`claudeCodeRuleProblems` checks it).
 * `packages/policy/src/floors/match.ts` emulates this matching for the
 * tests; the guarantee-matrix runs confirm it on the real runtime.
 *
 * Pure: imports only this directory's types.
 */
import type { FloorSpec } from './specs';

export const CLAUDE_CODE_FLOOR_SYNTAX = Object.freeze({
  runtime: 'claude-code' as const,
  /** The settings key the rules go in (an array of strings). */
  settingsKey: 'permissions.deny',
  /** The settings files a writer may put them in. */
  settingsFiles: Object.freeze({ user: '~/.claude/settings.json', project: '.claude/settings.json' }),
  source: 'https://code.claude.com/docs/en/permissions',
  read: '2026-10-16',
});

/** The rule text of one spec, or null when the spec does not compile for Claude Code. */
export function claudeCodeRule(spec: FloorSpec): string | null {
  if (spec.kind === 'command') {
    if (spec.runtimes && !spec.runtimes.includes('claude-code')) return null;
    return `Bash(${spec.program} ${spec.args ?? '*'})`;
  }
  const at = spec.anchor === 'home' ? `~/${spec.glob}` : spec.anchor === 'root' ? `//${spec.glob}` : `**/${spec.glob}`;
  return `${spec.access === 'read' ? 'Read' : 'Edit'}(${at})`;
}

/**
 * What would make a compiled rule mean something other than intended:
 *   - a Bash specifier that starts with an identifier and a colon reads as a
 *     parameter rule (`Bash(param:value)`);
 *   - a `:*` anywhere but the end is a literal colon;
 *   - a path rule for `Write` is never consulted;
 *   - a `!` path is a negation, which carves paths out of other rules.
 */
export function claudeCodeRuleProblems(rule: string): string[] {
  const m = /^([A-Za-z]+)\(([\s\S]*)\)$/.exec(rule);
  if (!m) return [`${rule}: not Tool(specifier)`];
  const [, tool, spec] = m as unknown as [string, string, string];
  const out: string[] = [];
  if (!['Bash', 'Read', 'Edit'].includes(tool)) out.push(`${rule}: the floor writes Bash, Read and Edit rules only`);
  if (tool === 'Bash') {
    if (/^[A-Za-z_][A-Za-z0-9_]*\s*:/.test(spec)) out.push(`${rule}: reads as a parameter rule`);
    if (spec.slice(0, -2).includes(':*')) out.push(`${rule}: ':*' is only a wildcard at the end`);
    if (spec.trim() === '' || spec.trim() === '*') out.push(`${rule}: denies every Bash command`);
  } else {
    if (spec.startsWith('!')) out.push(`${rule}: a negation`);
    if (!/^(?:\/\/|~\/|\*\*\/)/.test(spec)) out.push(`${rule}: a path rule must be anchored with //, ~/ or **/`);
  }
  return out;
}
