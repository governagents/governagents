/**
 * The offline floor in Codex's rule syntax.
 *
 * What the syntax is, from OpenAI's documentation (read 2026-10-17;
 * developers.openai.com/codex redirects to learn.chatgpt.com/docs):
 *   - Rules (https://learn.chatgpt.com/docs/agent-configuration/rules): `.rules`
 *     files under `rules/` next to an active config layer (the user layer is
 *     `~/.codex/rules/`; a project's `<repo>/.codex/rules/` loads only once the
 *     project is trusted), Starlark calls
 *     `prefix_rule(pattern = [...], decision = "forbidden", justification = "...")`.
 *     A pattern element is a literal string or a list of literal alternatives;
 *     Codex compares the command's argument vector (what `execvp(3)` receives)
 *     with the pattern as an exact prefix. When several rules match, the most
 *     restrictive decision wins (`forbidden` > `prompt` > `allow`). A
 *     `bash -lc` / `bash -c` script (and the `zsh` and `sh` forms) that is a
 *     linear chain of plain words joined by `&&`, `||`, `;` or `|` is split and
 *     each command is checked on its own; a script with redirection,
 *     substitution, variables, wildcards or control flow is not split, and the
 *     rules see `["bash", "-lc", "<full script>"]`. `codex execpolicy check
 *     --rules <file> -- <command…>` evaluates a command offline.
 *   - Managed configuration
 *     (https://learn.chatgpt.com/docs/enterprise/managed-configuration):
 *     `requirements.toml` (`/etc/codex/requirements.toml` on Linux and macOS,
 *     `%ProgramData%\OpenAI\Codex\requirements.toml` on Windows, or the macOS
 *     MDM key `requirements_toml_base64`) enforces
 *     `[rules] prefix_rules = [{ pattern = [{ token = "rm" }, { any_of = [...] }], decision = "forbidden", justification = "..." }]`
 *     (decision `prompt` or `forbidden` only; merged with the `.rules` files,
 *     the most restrictive wins) and `[permissions.filesystem] deny_read = [...]`
 *     (absolute paths or `~`-relative paths, exact or glob, `./` refused; users
 *     cannot weaken it; with `deny_read` present full-access permissions are
 *     rejected and local execution stays in a read-only or workspace sandbox;
 *     on native Windows it covers direct file tools but not shell subprocess
 *     reads).
 *
 * So the floor has two kinds of Codex rule:
 *   - `prefix_rule(pattern = […])`: from each command spec's literal forms
 *     (`literalForms`). A form of plain words is the split command's own
 *     prefix. A form with a word Codex would not leave plain (`$HOME`,
 *     `"$HOME"`, `${HOME}`) can only ever be seen as an unsplit script, so it
 *     compiles to the shell wrapper with that exact script; a `~` word gets
 *     both (the documentation does not say whether `~` is a plain word). The
 *     user install writes these to `~/.codex/rules/governagents.rules`, the managed install to
 *     `requirements.toml` (`codexRequirementsFragment`).
 *   - `deny_read("…")`: from the read path specs (`~/.swayantra/keys/**`), for
 *     `requirements.toml` only. Codex documents no `deny_read` outside
 *     requirements (a user config can deny reads only through a named
 *     permission profile it would also have to select), and no rule that denies
 *     a write by path, so the floor's write specs (agent configuration) are not
 *     in the Codex floor; the hook judges them.
 *
 * Pure: imports only this directory.
 */
import { literalForms, specAppliesTo, type FloorSpec } from './specs';

export const CODEX_FLOOR_SYNTAX = Object.freeze({
  runtime: 'codex' as const,
  /** The user layer's rules file (the follow-up writes it; `CODEX_RULES_FILE` in `@swayantra/connectors` names the same path). */
  rulesFile: '~/.codex/rules/governagents.rules',
  /** The managed requirements file per OS. */
  requirementsFile: Object.freeze({ linux: '/etc/codex/requirements.toml', darwin: '/etc/codex/requirements.toml', win32: '%ProgramData%\\OpenAI\\Codex\\requirements.toml' }),
  /** The requirements keys the floor writes. */
  prefixRulesKey: 'rules.prefix_rules',
  denyReadKey: 'permissions.filesystem.deny_read',
  decision: 'forbidden' as const,
  sources: Object.freeze(['https://learn.chatgpt.com/docs/agent-configuration/rules', 'https://learn.chatgpt.com/docs/enterprise/managed-configuration']),
  read: '2026-10-17',
});

/** One position of a prefix pattern: a literal token, or literal alternatives. */
export type CodexPatternElement = string | readonly string[];
export type CodexPattern = readonly CodexPatternElement[];

/**
 * The shells whose `-lc` / `-c` script Codex reads specially. The documentation names `bash`,
 * `zsh` and `sh`; the absolute spellings are there because the wrapper's first word is the
 * shell as Codex runs it, which the documentation does not spell out. A wrapper rule names one
 * exact script, so a longer list widens nothing.
 */
export const CODEX_WRAPPER_SHELLS: readonly string[] = Object.freeze(['bash', 'zsh', 'sh', '/bin/bash', '/bin/zsh', '/bin/sh', '/usr/bin/bash', '/usr/bin/zsh', '/usr/local/bin/bash', '/usr/local/bin/zsh', '/opt/homebrew/bin/bash', '/opt/homebrew/bin/zsh']);
export const CODEX_WRAPPER_FLAGS: readonly string[] = Object.freeze(['-lc', '-c']);

/** A word Codex leaves plain when it splits a script: no quote, variable, glob, brace, tilde or substitution. */
const PLAIN_WORD = /^[A-Za-z0-9_@%+=:,./^-]+$/;
/** A word that starts with the home-directory tilde and is otherwise plain (`~`, `~/`): Codex may or may not leave it plain. */
const TILDE_WORD = /^~(?:\/[A-Za-z0-9_@%+=:,./^-]*)?$/;

const quote = (s: string): string => JSON.stringify(s);
const formatElement = (e: CodexPatternElement): string => (typeof e === 'string' ? quote(e) : `[${e.map(quote).join(', ')}]`);

/** The rule text of a prefix pattern: the Starlark call without its decision (the renderers add it). */
export function codexPrefixRule(pattern: CodexPattern): string {
  return `prefix_rule(pattern = [${pattern.map(formatElement).join(', ')}])`;
}

/** The rule text of a `deny_read` entry. */
export function codexDenyReadRule(path: string): string {
  return `deny_read(${quote(path)})`;
}

export type ParsedCodexRule = { kind: 'prefix'; pattern: CodexPattern } | { kind: 'deny-read'; path: string };

/** Read a Codex rule text back (`codexPrefixRule`, `codexDenyReadRule`); null when it is neither. */
export function parseCodexRule(rule: string): ParsedCodexRule | null {
  const prefix = /^prefix_rule\(pattern = (\[[\s\S]*\])\)$/.exec(rule);
  if (prefix) {
    try {
      const v = JSON.parse(prefix[1]!) as unknown;
      if (!Array.isArray(v)) return null;
      const ok = v.every((e) => typeof e === 'string' || (Array.isArray(e) && e.every((x) => typeof x === 'string')));
      return ok ? { kind: 'prefix', pattern: v as CodexPattern } : null;
    } catch {
      return null;
    }
  }
  const deny = /^deny_read\(("(?:[^"\\]|\\.)*")\)$/.exec(rule);
  if (deny) {
    try {
      return { kind: 'deny-read', path: JSON.parse(deny[1]!) as string };
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Merge patterns that differ in one position into one pattern with alternatives there,
 * until none do: `["rm", "-rf", "/"]` and `["rm", "-fr", "/"]` become `["rm", ["-rf", "-fr"], "/"]`.
 * The set of argument vectors matched is unchanged. Order is the first pattern's.
 */
function mergePatterns(patterns: readonly CodexPattern[]): CodexPattern[] {
  const alts = (e: CodexPatternElement): string[] => (typeof e === 'string' ? [e] : [...e]);
  const key = (p: CodexPattern, skip: number) => JSON.stringify(p.map((e, i) => (i === skip ? null : alts(e))));
  let list = patterns.map((p) => [...p]);
  for (let changed = true; changed; ) {
    changed = false;
    outer: for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const a = list[i]!;
        const b = list[j]!;
        if (a.length !== b.length) continue;
        for (let k = 0; k < a.length; k++) {
          if (key(a, k) !== key(b, k)) continue;
          const merged = [...new Set([...alts(a[k]!), ...alts(b[k]!)])];
          a[k] = merged.length === 1 ? merged[0]! : merged;
          list = list.filter((_, x) => x !== j);
          changed = true;
          break outer;
        }
      }
    }
  }
  return list;
}

/**
 * The Codex rule texts of one spec (prefix rules for a command spec, `deny_read` entries for a
 * read path spec), or `[]` when the spec does not compile for Codex.
 */
export function codexRules(spec: FloorSpec): string[] {
  if (!specAppliesTo(spec, 'codex')) return [];
  if (spec.kind === 'path') {
    if (spec.access !== 'read' || spec.anchor === 'project') return [];
    const at = spec.anchor === 'home' ? `~/${spec.glob}` : `/${spec.glob}`;
    // Only the contents (`…/keys/**`): the directory itself stays listable, so a native deny never reaches an `ls` the classifier lets through.
    return [codexDenyReadRule(at)];
  }
  const split: CodexPattern[] = [];
  const scripts: string[] = [];
  for (const form of literalForms(spec)) {
    const words = form === '' ? [] : form.split(/\s+/);
    const tokens = [spec.program, ...words];
    const plain = tokens.every((t) => PLAIN_WORD.test(t));
    const tilde = !plain && tokens.every((t) => PLAIN_WORD.test(t) || TILDE_WORD.test(t));
    if (plain || tilde) split.push(tokens);
    if (!plain) scripts.push(tokens.join(' '));
  }
  const out = mergePatterns(split).map(codexPrefixRule);
  if (scripts.length) out.push(codexPrefixRule([CODEX_WRAPPER_SHELLS, CODEX_WRAPPER_FLAGS, scripts.length === 1 ? scripts[0]! : scripts]));
  return out;
}

/** What would make a compiled Codex rule mean something other than intended. */
export function codexRuleProblems(rule: string): string[] {
  const parsed = parseCodexRule(rule);
  if (!parsed) return [`${rule}: not prefix_rule(pattern = […]) or deny_read("…")`];
  const out: string[] = [];
  const printable = (s: string) => /^[\x20-\x7e]+$/.test(s);
  if (parsed.kind === 'prefix') {
    const p = parsed.pattern;
    if (p.length < 2) out.push(`${rule}: a one-word prefix forbids every use of the program`);
    for (const e of p) {
      const alts = typeof e === 'string' ? [e] : e;
      if (alts.length === 0) out.push(`${rule}: an empty list of alternatives`);
      for (const a of alts) if (a === '' || !printable(a)) out.push(`${rule}: an empty or non-printable token`);
    }
  } else {
    const p = parsed.path;
    if (p.startsWith('./') || !(p.startsWith('/') || p.startsWith('~/'))) out.push(`${rule}: deny_read takes an absolute or ~/ path`);
    if (['/', '~', '~/', '/**', '~/**'].includes(p)) out.push(`${rule}: denies every read`);
    if (!printable(p)) out.push(`${rule}: a non-printable path`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Renderers
// ---------------------------------------------------------------------------

interface FloorLike {
  rules: readonly { rule: string; riskId: string }[];
  catalogVersion: string;
}

/** The justification Codex may show when it refuses a command. */
export function codexJustification(riskId: string): string {
  return `Govern Agents offline floor: ${riskId} is critical tier, so this command is always denied and no approval can unblock it.`;
}

/**
 * The user layer's rules file (`~/.codex/rules/governagents.rules`): every prefix rule as
 * `decision = "forbidden"` with its justification. `deny_read` entries are not rules-file syntax
 * and are left out. No `match` / `not_match` examples are written: Codex validates them when it
 * loads the file, and an example the emulation reads differently from Codex would stop the file
 * from loading.
 */
export function renderCodexRulesFile(floor: FloorLike): string {
  const lines = [
    '# Govern Agents offline floor for Codex. Generated by Govern Agents; do not edit (the installer rewrites it).',
    `# catalogVersion: ${floor.catalogVersion}`,
    '# Each rule forbids a command whose risk id is critical tier wherever it runs.',
    '# A user can edit or remove this file (T5); a managed install writes the same rules into requirements.toml (T2).',
    '',
  ];
  for (const r of floor.rules) {
    const parsed = parseCodexRule(r.rule);
    if (parsed?.kind !== 'prefix') continue;
    lines.push('prefix_rule(', `    pattern = [${parsed.pattern.map(formatElement).join(', ')}],`, `    decision = ${quote(CODEX_FLOOR_SYNTAX.decision)},`, `    justification = ${quote(codexJustification(r.riskId))},`, ')', '');
  }
  return lines.join('\n');
}

export interface CodexRequirementsOptions {
  /**
   * Write `deny_read` (default true). Codex rejects full-access permissions while it is
   * present and keeps local execution in a read-only or workspace sandbox: a managed install that
   * cannot accept that passes false and keeps only the prefix rules.
   */
  denyRead?: boolean;
}

export interface CodexRequirementsFragment {
  rules: { prefix_rules: { pattern: ({ token: string } | { any_of: string[] })[]; decision: 'forbidden'; justification: string }[] };
  permissions?: { filesystem: { deny_read: string[] } };
}

/** The `requirements.toml` tables of the managed floor. */
export function codexRequirementsFragment(floor: FloorLike, options: CodexRequirementsOptions = {}): CodexRequirementsFragment {
  const prefix: CodexRequirementsFragment['rules']['prefix_rules'] = [];
  const denyRead: string[] = [];
  for (const r of floor.rules) {
    const parsed = parseCodexRule(r.rule);
    if (!parsed) continue;
    if (parsed.kind === 'prefix') prefix.push({ pattern: parsed.pattern.map((e) => (typeof e === 'string' ? { token: e } : { any_of: [...e] })), decision: CODEX_FLOOR_SYNTAX.decision, justification: codexJustification(r.riskId) });
    else denyRead.push(parsed.path);
  }
  const out: CodexRequirementsFragment = { rules: { prefix_rules: prefix } };
  if (options.denyRead !== false && denyRead.length) out.permissions = { filesystem: { deny_read: denyRead } };
  return out;
}

/** The fragment as TOML text: a `[rules]` table and, unless refused, a `[permissions.filesystem]` table. */
export function renderCodexRequirementsToml(floor: FloorLike, options: CodexRequirementsOptions = {}): string {
  const f = codexRequirementsFragment(floor, options);
  const element = (e: { token: string } | { any_of: string[] }) => ('token' in e ? `{ token = ${quote(e.token)} }` : `{ any_of = [${e.any_of.map(quote).join(', ')}] }`);
  const lines = [`# Govern Agents offline floor, catalogVersion ${floor.catalogVersion}. Generated; do not edit.`, '[rules]', 'prefix_rules = ['];
  for (const r of f.rules.prefix_rules) lines.push(`  { pattern = [${r.pattern.map(element).join(', ')}], decision = ${quote(r.decision)}, justification = ${quote(r.justification)} },`);
  lines.push(']');
  if (f.permissions) lines.push('', '[permissions.filesystem]', 'deny_read = [', ...f.permissions.filesystem.deny_read.map((p) => `  ${quote(p)},`), ']');
  return `${lines.join('\n')}\n`;
}
