/**
 * The offline floor in Copilot's managed permission syntax.
 *
 * What the syntax is, from GitHub's enterprise-managed settings reference
 * (https://docs.github.com/en/copilot/reference/enterprise-managed-settings-reference,
 * read 2026-10-17) and its deployment page
 * (https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/deploy-managed-settings,
 * read 2026-10-16, through `capabilities.json` copilot-cli
 * `findings.offline-floor-location`):
 *   - `permissions.deny` is a list of rule strings in the Copilot managed-settings
 *     file (`/etc/github-copilot/managed-settings.json` on Linux,
 *     `/Library/Application Support/GitHubCopilot/managed-settings.json` on
 *     macOS, `%ProgramFiles%\GitHubCopilot\managed-settings.json` on Windows),
 *     read by Copilot CLI, VS Code (for sessions on the Copilot harness), the
 *     GitHub Copilot app and, for `deny`, the Copilot cloud agent. Deny beats
 *     ask beats allow, and a deny from any managed source blocks the operation
 *     for every user;
 *   - `Shell(<command> *)` matches a command prefix; without the trailing `*`
 *     the rule matches exact text (`Bash(...)` is an alias). The reference
 *     shows no other wildcard and does not say whether compound commands are
 *     split, whether wrappers or leading assignments are stripped, or whether
 *     `Shell` is case-sensitive (`PowerShell(...)` is case-insensitive);
 *   - `Read(...)` (file reads and views) and `Edit(...)` (writes and edits;
 *     `Write(...)` is an alias) take glob paths rooted at `//` (the file-system
 *     root), `/` (the workspace root), `~/` (home) or `./` (the current
 *     directory); the reference does not define `*` and `**` or say whether the
 *     rules also cover shell commands;
 *   - `permissions.disableBypassPermissionsMode` is `"disable"`: users cannot
 *     turn on allow-all (Copilot CLI's allow-all options, `/yolo` and
 *     `/allow-all`; VS Code's `chat.tools.global.autoApprove`).
 * Any key in that file also changes VS Code (it hides VS Code's built-in Claude
 * and Codex agent sessions, and on VS Code 1.142 a permissions key moves Local
 * chats to the Copilot harness), so the managed writer writes it only
 * with the tenant's Copilot coverage opt-in (`copilotCli.hookInstall.managed.managedSettings`
 * in `@swayantra/connectors`). Copilot documents no user-level deny list, so
 * there is no user-install Copilot floor.
 *
 * Rules here: `Shell(<program> <words>)` and `Shell(<program> <words> *)` from
 * each command spec's literal forms (`literalForms`: the reference shows a
 * wildcard only as the trailing ` *`, and the bare words are written too
 * because it does not say whether ` *` also matches nothing); `Read(…)` and
 * `Edit(…)` from the path specs, rooted at `~/`, `//` or `/**` (any depth below
 * the workspace root). No rule holds a parenthesis: the reference does not say
 * how a `)` inside a rule is read.
 *
 * Pure: imports only this directory.
 */
import { literalForms, specAppliesTo, type FloorSpec } from './specs';

export const COPILOT_FLOOR_SYNTAX = Object.freeze({
  runtime: 'copilot' as const,
  /** The managed-settings file per OS (machine-wide, root-owned; this writes it only with the opt-in). */
  settingsFiles: Object.freeze({ linux: '/etc/github-copilot/managed-settings.json', darwin: '/Library/Application Support/GitHubCopilot/managed-settings.json', win32: '%ProgramFiles%\\GitHubCopilot\\managed-settings.json' }),
  settingsKey: 'permissions.deny',
  /** The key and value that keep users from turning on allow-all. */
  disableBypassKey: 'permissions.disableBypassPermissionsMode',
  disableBypassValue: 'disable' as const,
  source: 'https://docs.github.com/en/copilot/reference/enterprise-managed-settings-reference',
  read: '2026-10-17',
});

/** The Copilot rule texts of one spec, or `[]` when it does not compile for Copilot. */
export function copilotRules(spec: FloorSpec): string[] {
  if (!specAppliesTo(spec, 'copilot')) return [];
  if (spec.kind === 'path') {
    const at = spec.anchor === 'home' ? `~/${spec.glob}` : spec.anchor === 'root' ? `//${spec.glob}` : `/**/${spec.glob}`;
    return [`${spec.access === 'read' ? 'Read' : 'Edit'}(${at})`];
  }
  const out: string[] = [];
  for (const form of literalForms(spec)) {
    const words = form === '' ? spec.program : `${spec.program} ${form}`;
    out.push(`Shell(${words})`, `Shell(${words} *)`);
  }
  return out;
}

/** What would make a compiled Copilot rule mean something other than intended. */
export function copilotRuleProblems(rule: string): string[] {
  const m = /^([A-Za-z]+)\(([\s\S]*)\)$/.exec(rule);
  if (!m) return [`${rule}: not Selector(pattern)`];
  const [, selector, body] = m as unknown as [string, string, string];
  const out: string[] = [];
  if (!['Shell', 'Read', 'Edit'].includes(selector)) out.push(`${rule}: the floor writes Shell, Read and Edit rules only`);
  if (/[()]/.test(body)) out.push(`${rule}: a parenthesis inside the rule`);
  if (selector === 'Shell') {
    const stars = (body.match(/\*/g) ?? []).length;
    if (stars > 1 || (stars === 1 && !body.endsWith(' *'))) out.push(`${rule}: the only documented wildcard is a trailing " *"`);
    const words = body.replace(/ \*$/, '').trim();
    if (words === '' || !words.includes(' ')) out.push(`${rule}: names a program and no arguments, so it denies every use of it`);
  } else if (selector === 'Read' || selector === 'Edit') {
    if (!(body.startsWith('//') || body.startsWith('/') || body.startsWith('~/'))) out.push(`${rule}: a path rule must be rooted at //, / or ~/`);
    if (['/', '//', '~/', '/**', '//**', '~/**'].includes(body)) out.push(`${rule}: covers a whole root`);
    if (body.startsWith('!')) out.push(`${rule}: a negation`);
  }
  return out;
}

/** The managed-settings keys of the floor: the deny rules and the bypass switch. */
export function copilotManagedSettingsFragment(floor: { rules: readonly { rule: string }[] }): { permissions: { deny: string[]; disableBypassPermissionsMode: 'disable' } } {
  return { permissions: { deny: floor.rules.map((r) => r.rule), disableBypassPermissionsMode: COPILOT_FLOOR_SYNTAX.disableBypassValue } };
}
