/**
 * Hook install data helpers.
 *
 * The data itself is `ConnectorDefinition.hookInstall` (`HookInstallSpec` in
 * `./types.ts`), filled per runtime in `./kinds/`. This file renders and
 * checks it, so the writers (`packages/cli/src/writers/`), `doctor`, `scan`
 * and the conformance tests agree on one spelling:
 *
 *   - `renderHookCommand`: `/usr/bin/env -i <binary> hook <runtime> --timeout <s>`.
 *     The `env -i` prefix is the review fix to and 1.4: the Bun
 *     runtime inside the binary reads `BUN_BE_BUN`, `BUN_OPTIONS` and
 *     `BUN_INSPECT` before the hook's code runs, and a project's settings
 *     `env` (Claude Code) or a `sessionStart` hook's `env` (Cursor) reaches
 *     every hook, so the binary starts with an empty environment and by an
 *     absolute path (`hookCommand` in `packages/cli/src/hook/main.ts`, which
 *     `packages/cli/test/writers/` checks this against).
 *   - `ownedCommandPrefixes`: which commands an installer may replace or
 *     remove: ours with the prefix, and the hand-written form without
 *     it. Nothing else in a user's file is ever touched.
 *   - `cursorHookTimeoutSeconds`: Cursor's entry timeout from the capabilities
 *     record: 600 s, the hook's approval wait, unless the record has
 *     observed a lower maximum for the newest Cursor version.
 *   - `hookInstallProblems`: what would make a mode's data unsafe to write.
 *
 * Pure: no I/O beyond the capabilities JSON import (`pnpm lint:oss`).
 */
import { CAPABILITIES, capabilitiesFor, compareRuntimeVersions, type CapabilitiesFile } from './capabilities';
import { HOOK_INSTALL_MODES, type HookCommandForm, type HookInstallMode, type HookInstallModeSpec, type HookInstallScope, type HookInstallSpec } from './types';

/** The words every hook command starts with: an empty environment (`HOOK_COMMAND_PREFIX` in the CLI is the same text). */
export const HOOK_ENV_PREFIX: readonly string[] = Object.freeze(['/usr/bin/env', '-i']);

/** The entry timeout for events the hook may hold for an approval (Claude Code's documented default for command hooks). */
export const HOOK_WAIT_TIMEOUT_SECONDS = 600;

/** The range `governagents hook --timeout` accepts (`MIN_TIMEOUT_SECONDS`, `MAX_TIMEOUT_SECONDS` in the CLI). */
export const HOOK_TIMEOUT_RANGE = Object.freeze({ min: 1, max: 86_400 });

/**
 * The standard user install path (the `install.sh` installs to
 * `~/.governagents/bin/governagents`) in the form a runtime's shell expands per
 * machine: what a committed project file names (repo mode).
 */
export const PER_MACHINE_BINARY = '$HOME/.governagents/bin/governagents';

/**
 * The same path before the rename (`~/.swayantra/bin/swayantra`), which project
 * files committed earlier name. Still ours: an installer replaces such an entry
 * (`ownedCommandPrefixes`), and `install.sh`, `init` and `update` leave
 * `~/.swayantra` as a link to `~/.governagents` with both command names in
 * `bin/`, so it keeps resolving on a machine that moved over.
 */
export const LEGACY_PER_MACHINE_BINARY = '$HOME/.swayantra/bin/swayantra';

/** The user install's binary path: `<home>/.<state>/bin/<name>`, the state folder and the name either before or after the rename. */
const USER_INSTALL_BINARY = /^(.*\/)\.(?:governagents|swayantra)\/bin\/(?:governagents|swayantra)$/;

/**
 * Every spelling of the user install's binary that names the same install: the
 * state folder `~/.governagents` or `~/.swayantra` (a link to it once moved),
 * and the command `governagents` or `swayantra` (both kept in `bin/`). Any
 * other path is only itself.
 */
export function equivalentInstallBinaries(binary: string): string[] {
  const m = USER_INSTALL_BINARY.exec(binary);
  if (!m) return [binary];
  const all = ['.governagents', '.swayantra'].flatMap((dir) => ['governagents', 'swayantra'].map((name) => `${m[1]}${dir}/bin/${name}`));
  return [binary, ...all.filter((b) => b !== binary)];
}

/**
 * The managed install's root-owned binary path (5.7.2:
 * `governagents install --managed` installs to `/usr/local/lib/governagents/governagents`,
 * root-owned, 0755), which the Copilot cloud agent's repository file names
 * (a `fixed` binary form) and its setup steps install
 * the binary at on the runner.
 */
export const MANAGED_BINARY = '/usr/local/lib/governagents/governagents';

/**
 * Where the managed install lays down the Govern Agents VS Code agent plugin's `file:///` marketplace
 * (`/usr/local/lib/governagents/vscode-marketplace/`, root-owned, directories 0755 and files 0644), beside the
 * managed binary. `copilotVscode.hookInstall.managed` names the plugin's hooks file under it.
 */
export const VSCODE_MARKETPLACE_DIR = '/usr/local/lib/governagents/vscode-marketplace';

/** Claude Code honours `onFailure: "block"` from this version (code.claude.com/docs/en/hooks, read 2026-10-16). */
export const CLAUDE_CODE_ON_FAILURE_MIN_VERSION = '2.1.295';

/** The labels a command may carry after `--timeout`; nothing else follows it. */
export const INSTALLED_BY_LABELS: readonly string[] = Object.freeze(['vscode-plugin', 'copilot-policy-d']);

const SAFE_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/;

/** One word for a POSIX shell: as is when plain, else single-quoted. */
export function shellWord(word: string): string {
  if (word === '') return "''";
  return SAFE_WORD.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`;
}

function checkAbsoluteBinary(binary: string | undefined): string {
  if (!binary) throw new Error('an absolute-path hook command needs the binary path (realpath of the installed binary)');
  if (!binary.startsWith('/')) throw new Error(`the hook binary must be an absolute path, not ${JSON.stringify(binary)}`);
  if (/[\0\n\r]/.test(binary)) throw new Error('the hook binary path has a control character');
  return binary;
}

function perMachineWord(path: string): string {
  // `"$HOME/…"`: the shell expands $HOME on each machine; the quotes keep a home with spaces one word.
  if (!/^\$HOME\/[A-Za-z0-9_@%+=:,./-]+$/.test(path)) throw new Error(`a per-machine binary path must be "$HOME/" followed by a plain path, not ${JSON.stringify(path)}`);
  return `"${path}"`;
}

/** The binary as it appears in the command: the shell-quoted absolute path (given, or the `fixed` form's own), or the double-quoted per-machine form. */
export function hookBinaryWord(form: HookCommandForm, binary?: string): string {
  if (form.binary.kind === 'absolute') return shellWord(checkAbsoluteBinary(binary));
  if (form.binary.kind === 'fixed') return shellWord(checkAbsoluteBinary(form.binary.path));
  return perMachineWord(form.binary.path);
}

/**
 * The command one entry runs. `binary` is the absolute path for an `absolute`
 * form and ignored for a `per-machine` one. Throws on a timeout outside what
 * `governagents hook --timeout` accepts, or on a binary path it cannot write
 * safely.
 */
export function renderHookCommand(form: HookCommandForm, timeoutSeconds: number, binary?: string): string {
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < HOOK_TIMEOUT_RANGE.min || timeoutSeconds > HOOK_TIMEOUT_RANGE.max) {
    throw new Error(`a hook timeout must be a whole number of seconds from ${HOOK_TIMEOUT_RANGE.min} to ${HOOK_TIMEOUT_RANGE.max}, not ${timeoutSeconds}`);
  }
  const words = [...form.prefix.map(shellWord), hookBinaryWord(form, binary), 'hook', shellWord(form.runtime), '--timeout', String(timeoutSeconds), ...(form.suffix ?? []).map(shellWord)];
  return words.join(' ');
}

/**
 * The command prefixes that mark an entry as ours, for this binary: with the
 * `env -i` prefix (what the writers write), and the hand-written form
 * without it (`<binary> hook …`), which a writer replaces. A user install's
 * binary counts under every spelling it had before or after the rename
 * (`equivalentInstallBinaries`), so an entry written before it is replaced, not
 * kept beside the new one.
 */
export function ownedCommandPrefixes(form: HookCommandForm, binary?: string): string[] {
  const prefix = form.prefix.map(shellWord).join(' ');
  const words = (bin: string) => prefix ? [`${prefix} ${bin} hook `, `${bin} hook `] : [`${bin} hook `];
  const own = words(hookBinaryWord(form, binary));
  let others: string[] = [];
  if (form.binary.kind === 'per-machine') others = equivalentInstallBinaries(form.binary.path).slice(1).map(perMachineWord);
  else if (form.binary.kind === 'absolute' && binary) others = equivalentInstallBinaries(checkAbsoluteBinary(binary)).slice(1).map(shellWord);
  return [...own, ...others.flatMap(words)];
}

/**
 * The hook, `swayantra-hook` (configured by `SWAYANTRA_*` variables):
 * the bare name or a path ending in it, alone or with arguments. The release ships it as an alias of the compiled hook that reads no
 * variable, so such an entry denies every call; a writer replaces it. The
 * alias's new name, `governagents-hook`, is the same.
 */
export function isLegacyHookCommand(command: unknown): command is string {
  return typeof command === 'string' && /^(?:\S*\/)?(?:swayantra|governagents)-hook(?:\s|$)/.test(command);
}

/** Whether a command is ours: it starts with one of `prefixes`, or it is one a writer recorded writing (`known`). */
export function isOwnedHookCommand(command: unknown, prefixes: readonly string[], known: ReadonlySet<string> = new Set()): command is string {
  return typeof command === 'string' && (known.has(command) || prefixes.some((p) => command.startsWith(p)));
}

/**
 * Cursor's entry timeout ("an explicit timeout", from the
 * capabilities record). The hook holds a gated call for up to its
 * `--timeout` less 10 s, so it asks for 600 s; when the record has observed a
 * lower maximum for the newest Cursor version, that maximum. Cursor's
 * reference gives no number (cursor.com/docs/agent/hooks: "platform
 * default", read 2026-10-16), so until a run records one this is 600.
 */
export function cursorHookTimeoutSeconds(record: CapabilitiesFile = CAPABILITIES): number {
  const max = capabilitiesFor('cursor', undefined, record)?.hookTimeout.maximumSeconds.value;
  return typeof max === 'number' && max >= HOOK_TIMEOUT_RANGE.min ? Math.min(HOOK_WAIT_TIMEOUT_SECONDS, Math.floor(max)) : HOOK_WAIT_TIMEOUT_SECONDS;
}

/** True when `version` is older than the mode's `minimumVersion` (the entries then do not fail closed as written); null when either is unknown. */
export function belowMinimumVersion(spec: Pick<HookInstallModeSpec, 'minimumVersion'>, version: string | null): boolean | null {
  if (!spec.minimumVersion) return false;
  if (!version) return null;
  return compareRuntimeVersions(version, spec.minimumVersion.version) < 0;
}

const MODE_SCOPE: Readonly<Record<HookInstallMode, HookInstallScope>> = Object.freeze({ user: 'home', repo: 'project', managed: 'system' });

/** The scope a mode's files live in: user → home, repo → project, managed → system. */
export function scopeForMode(mode: HookInstallMode): HookInstallScope {
  return MODE_SCOPE[mode];
}

/**
 * What would make the data unsafe or impossible to write, as messages;
 * empty when it is sound. Checked per mode: files in the mode's scope; the
 * `env -i` prefix; an absolute binary for user and managed installs and the
 * per-machine form for repo; events present once each with a timeout
 * `governagents hook` accepts; entry fields that never shadow the command,
 * timeout or type keys; at most an `--installed-by <label>` suffix; home
 * rules never compiled into a committed file; sources named.
 */
export function hookInstallProblems(spec: HookInstallSpec): string[] {
  const out: string[] = [];
  for (const mode of HOOK_INSTALL_MODES) {
    const m = spec[mode];
    if (!m) continue;
    const at = `hookInstall.${mode}`;
    const scope = scopeForMode(mode);
    if (m.file.scope !== scope) out.push(`${at}.file: a ${mode} install writes ${scope} files, not ${m.file.scope}`);
    if (scope !== 'system' && (m.file.path.startsWith('/') || m.file.path.startsWith('~') || m.file.path.split('/').includes('..'))) out.push(`${at}.file.path must be relative to the ${scope} root: ${m.file.path}`);
    if (m.command.prefix.join(' ') !== HOOK_ENV_PREFIX.join(' ')) out.push(`${at}.command.prefix must be ${HOOK_ENV_PREFIX.join(' ')}`);
    // A repo file may also name one fixed absolute path (the Copilot cloud agent's), never the installer's own.
    const binaryOk = mode === 'repo' ? m.command.binary.kind === 'per-machine' || m.command.binary.kind === 'fixed' : m.command.binary.kind === 'absolute';
    if (!binaryOk) out.push(`${at}.command.binary: a ${mode} install names the binary ${mode === 'repo' ? 'in the per-machine form or at one fixed absolute path' : 'by its absolute path'}`);
    if (m.command.binary.kind === 'per-machine') {
      try { perMachineWord(m.command.binary.path); } catch (e) { out.push(`${at}.command.binary: ${(e as Error).message}`); }
    }
    if (m.command.binary.kind === 'fixed') {
      try { checkAbsoluteBinary(m.command.binary.path); } catch (e) { out.push(`${at}.command.binary: ${(e as Error).message}`); }
      if (!m.command.binary.note.trim()) out.push(`${at}.command.binary: a fixed path says where it is installed (note)`);
    }
    if (!/^[a-z][a-z0-9-]*$/.test(m.command.runtime)) out.push(`${at}.command.runtime is not a runtime word: ${m.command.runtime}`);
    const suffix = m.command.suffix ?? [];
    if (suffix.length > 0 && !(suffix.length === 2 && suffix[0] === '--installed-by' && INSTALLED_BY_LABELS.includes(suffix[1]!))) {
      out.push(`${at}.command.suffix may only be --installed-by ${INSTALLED_BY_LABELS.join(' | ')}`);
    }
    if (m.events.length === 0) out.push(`${at}.events is empty`);
    const seen = new Set<string>();
    const reserved = new Set([m.shape.commandKey, m.shape.timeoutKey, 'type', 'matcher', 'hooks']);
    for (const e of m.events) {
      if (seen.has(e.event)) out.push(`${at}: ${e.event} appears twice`);
      seen.add(e.event);
      if (!Number.isInteger(e.timeoutSeconds) || e.timeoutSeconds < HOOK_TIMEOUT_RANGE.min || e.timeoutSeconds > HOOK_TIMEOUT_RANGE.max) out.push(`${at}.${e.event}: timeout ${e.timeoutSeconds} is outside ${HOOK_TIMEOUT_RANGE.min}..${HOOK_TIMEOUT_RANGE.max}`);
      for (const k of Object.keys(e.fields ?? {})) if (reserved.has(k)) out.push(`${at}.${e.event}: field ${k} would shadow the entry's own key`);
    }
    for (const s of m.settings) if (s.file.scope !== scope) out.push(`${at}.settings.${s.key}: file outside the ${scope} scope`);
    if (m.nativeFloor) {
      if (m.nativeFloor.file.scope !== scope) out.push(`${at}.nativeFloor.file: outside the ${scope} scope`);
      if (mode === 'repo' && m.nativeFloor.homeRules === 'absolute') out.push(`${at}.nativeFloor: a committed project file must not carry one machine's home directory`);
    }
    // A floor that is a whole file of ours (Codex's rules file): in scope, plain text, beside no nativeFloor.
    if (m.nativeFloorFile) {
      const nf = m.nativeFloorFile;
      if (nf.file.scope !== scope) out.push(`${at}.nativeFloorFile.file: outside the ${scope} scope`);
      if (nf.file.format !== 'text') out.push(`${at}.nativeFloorFile.file: a whole-file floor is plain text, not ${nf.file.format}`);
      if (m.nativeFloor) out.push(`${at}: a mode carries nativeFloor or nativeFloorFile, not both`);
      if ([m.file.id, ...m.settings.map((s) => s.file.id)].includes(nf.file.id)) out.push(`${at}.nativeFloorFile.file: the floor file is Govern Agents' alone, never the hook or settings file`);
    }
    // A floor in a shared managed-settings file is a managed install's, machine-wide, and always behind an opt-in.
    if (m.managedSettings) {
      const ms = m.managedSettings;
      if (mode !== 'managed' || ms.file.scope !== 'system') out.push(`${at}.managedSettings: only a managed install writes a machine-wide managed-settings file`);
      if (!ms.optIn.option.trim() || !ms.optIn.why.trim()) out.push(`${at}.managedSettings.optIn: name the install option that gates the write, and why`);
      if (ms.sources.length === 0) out.push(`${at}.managedSettings.sources: name the documentation the location comes from`);
    }
    // Entries inside a force-enabled agent plugin are a managed install's, in the plugin's own hooks file, labelled
    // `--installed-by vscode-plugin`, and their default policies never include an opt-in (ChatAllowManagedHooksOnly).
    if (m.plugin) out.push(...pluginProblems(m, at, mode));
    if (m.sources.length === 0) out.push(`${at}.sources: name the documentation the values come from`);
  }
  return out;
}

function pluginProblems(m: HookInstallModeSpec, at: string, mode: HookInstallMode): string[] {
  const p = m.plugin!;
  const out: string[] = [];
  if (mode !== 'managed') out.push(`${at}.plugin: only a managed install lays down a force-enabled plugin`);
  if (!/^[A-Za-z0-9._-]+$/.test(p.name) || !/^[A-Za-z0-9._-]+$/.test(p.marketplace)) out.push(`${at}.plugin: the plugin and marketplace names are letters, digits, dots, dashes or underscores`);
  if (!p.marketplaceDir.startsWith('/') || p.marketplaceDir.split('/').includes('..')) out.push(`${at}.plugin.marketplaceDir must be absolute`);
  for (const f of [p.manifest, p.hooksFile]) if (f.startsWith('/') || f.split('/').includes('..')) out.push(`${at}.plugin: ${f} must be relative to the plugin directory`);
  if (m.file.path !== `${p.marketplaceDir}/${p.name}/${p.hooksFile}`) out.push(`${at}.file.path must be the plugin's hooks file (${p.marketplaceDir}/${p.name}/${p.hooksFile})`);
  const suffix = m.command.suffix ?? [];
  if (!(suffix[0] === '--installed-by' && suffix[1] === 'vscode-plugin')) out.push(`${at}.command.suffix: a plugin's entries are labelled --installed-by vscode-plugin`);
  for (const x of p.policies.policies) {
    if (x.role === 'managed-hooks-only' && x.use !== 'opt-in') out.push(`${at}.plugin.policies: ${x.name} is a tenant opt-in only, never a default`);
    if (x.use === 'opt-in' && !x.optIn) out.push(`${at}.plugin.policies: ${x.name} is an opt-in without its tenant option`);
  }
  if (!p.policies.policies.some((x) => x.use === 'default' && x.role === 'enabled-plugins')) out.push(`${at}.plugin.policies: no default policy force-enables the plugin`);
  if (p.policies.copilotManagedSettings.optIn !== 'copilotCoverage') out.push(`${at}.plugin.policies.copilotManagedSettings: the Copilot managed-settings file is written only with copilotCoverage`);
  return out;
}
