/**
 * The offline floor in the Cursor CLI's permission syntax ("Cursor CLI `permissions.deny`").
 *
 * What the syntax is, from Cursor's CLI permissions and configuration
 * references (https://cursor.com/docs/cli/reference/permissions and
 * https://cursor.com/docs/cli/reference/configuration, read 2026-10-16;
 * `packages/connectors/src/capabilities.json` records hook behaviour only,
 * not rule syntax):
 *   - rules are strings in `permissions.deny` of the CLI config: the global
 *     `~/.cursor/cli-config.json` (`$env:USERPROFILE\.cursor\cli-config.json`
 *     on Windows; `CURSOR_CONFIG_DIR` overrides the directory, and on Linux
 *     `XDG_CONFIG_HOME` gives `$XDG_CONFIG_HOME/cursor/cli-config.json`) or
 *     the project's `<project>/.cursor/cli.json` (only permissions can be set
 *     there). The config's `version` is 1. Deny rules take precedence over
 *     allow rules;
 *   - `Shell(commandBase)` matches by the first token of the command line,
 *     whatever its arguments (`Shell(rm)`); `Shell(command:args)` matches the
 *     command and its arguments with globs (`Shell(curl:*)`). The reference
 *     says the first token is the base and that globs use `*`, `**` and `?`;
 *     it does not say whether compound commands are split, how a `/bin/rm`
 *     spelling is read, or whether matching is case-sensitive;
 *   - `Read(pathOrGlob)` and `Write(pathOrGlob)`: relative globs are scoped to
 *     the workspace, absolute paths reach outside it. The reference does not
 *     mention `~`, so a home-directory rule is written as an absolute path and
 *     needs the developer's home directory at compile time (the writer
 *     knows it); without one, those rules are skipped, never guessed.
 * Parentheses never appear in a Cursor rule here: the reference does not say
 * how a `)` inside `Shell(...)` is read.
 *
 * `packages/policy/src/floors/match.ts` emulates this matching for the tests,
 * reading the undocumented parts both ways (the whole line, and each command
 * of a compound line); the guarantee-matrix runs confirm it on the
 * real CLI.
 *
 * Pure: imports only this directory.
 */
import { specAppliesTo, type FloorSpec } from './specs';

export const CURSOR_CLI_FLOOR_SYNTAX = Object.freeze({
  runtime: 'cursor-cli' as const,
  settingsKey: 'permissions.deny',
  settingsFiles: Object.freeze({ user: '~/.cursor/cli-config.json', project: '.cursor/cli.json' }),
  configVersion: 1,
  source: 'https://cursor.com/docs/cli/reference/permissions',
  read: '2026-10-16',
});

export type CursorRuleResult = { rules: string[] } | { skipped: string };

/**
 * The rule text of one spec for the Cursor CLI, or why it is skipped; null
 * when the spec is not for this runtime.
 *
 * The argument forms are the spec's `cursorArgs` when it has them (prefix-
 * pinned, `./specs.ts`), else its `args`. A form whose only `*` is a trailing
 * ` *` means "these words, with or without more arguments" (Claude Code reads
 * it that way). A glob has no such rule, and dropping the space (`down*`)
 * would also match longer words: `rm -rf ~*` would match
 * `rm -rf ~/projects/app/build`. So such a form compiles to two rules, the
 * bare words and the words followed by anything.
 */
export function cursorCliRule(spec: FloorSpec, homeDir?: string): CursorRuleResult | null {
  if (spec.kind === 'command') {
    if (!specAppliesTo(spec, 'cursor-cli')) return null;
    if (spec.cursorArgs === undefined && spec.args === undefined) return { rules: [`Shell(${spec.program})`] };
    const rules: string[] = [];
    for (const form of spec.cursorArgs ?? [spec.args!]) {
      const soleTrailing = form.endsWith(' *') && form.indexOf('*') === form.length - 1;
      if (soleTrailing) rules.push(`Shell(${spec.program}:${form.slice(0, -2)})`);
      rules.push(`Shell(${spec.program}:${form})`);
    }
    return { rules };
  }
  let at: string;
  if (spec.anchor === 'home') {
    if (!homeDir) return { skipped: 'a home-directory path needs the home directory: the Cursor CLI reference does not document "~"' };
    at = `${homeDir}/${spec.glob}`;
  } else at = spec.anchor === 'root' ? `/${spec.glob}` : `**/${spec.glob}`;
  return { rules: [`${spec.access === 'read' ? 'Read' : 'Write'}(${at})`] };
}

/** What would make a compiled Cursor rule mean something other than intended. */
export function cursorCliRuleProblems(rule: string): string[] {
  const m = /^([A-Za-z]+)\(([\s\S]*)\)$/.exec(rule);
  if (!m) return [`${rule}: not Type(pattern)`];
  const [, type, body] = m as unknown as [string, string, string];
  const out: string[] = [];
  if (!['Shell', 'Read', 'Write'].includes(type)) out.push(`${rule}: the floor writes Shell, Read and Write rules only`);
  if (/[()]/.test(body)) out.push(`${rule}: a parenthesis inside the rule`);
  if (type === 'Shell') {
    const base = body.split(':')[0] ?? '';
    if (base === '' || /\s/.test(base)) out.push(`${rule}: the command base must be one token`);
    if (base === '*' || base === '**') out.push(`${rule}: matches every command`);
  } else if (!body.startsWith('/') && !body.startsWith('**/')) out.push(`${rule}: a path rule must be absolute or start with **/`);
  return out;
}
