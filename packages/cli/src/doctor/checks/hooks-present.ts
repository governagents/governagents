/**
 * `hooks-present`: each runtime's Govern Agents hook
 * entries are in its config file as `governagents init` writes them, and the binary they name exists.
 * It runs each writer's `verify()` (`../../writers/`) against the binary the entries actually name,
 * so it checks what is configured, not what this binary would write:
 *
 *   - **a missing binary** at the path the entries name: `fail` (every call is blocked where the
 *     entries fail closed, and runs unchecked where they do not);
 *   - **a disabled hook**: entries the writer recorded applying (`~/.swayantra/backups/<runtime>/
 *     index.json`) that are gone, an event without our entry, or an entry changed from what the
 *     writer writes (a dropped `onFailure` or `failClosed`, another timeout): `fail`. For Claude Code
 *     also a user-level `disableAllHooks: true` (`~/.claude/settings.json`), and managed settings with
 *     `allowManagedHooksOnly: true` (user hooks off, unless the managed settings run Govern Agents') or
 *     `disableAllHooks: true` (every hook off, managed ones included) (code.claude.com/docs/en/hooks,
 *     read 2026-10-17): `fail`;
 *   - **a re-pointed hook** (review fix): the entries name a binary that is not the release. Every
 *     binary the entries name is hashed against the signed manifest `install.sh` saved
 *     (`../release-check.ts`): another hash is a `fail`; with no saved manifest (a Homebrew or npm
 *     install) the hash is not checked, which is a `warn`, never `ok`. When the writer's record names
 *     the commands it wrote, an entry that names a binary neither recorded nor the user install path
 *     is a `fail` as well, manifest or not;
 *   - the native floor (`permissions.deny`) incomplete, or ignored because managed settings set
 *     `allowManagedPermissionRulesOnly: true` without the floor rules: `warn` (the hook still runs;
 *     init restores the floor, the managed install carries it);
 *   - a runtime that is installed with no Govern Agents entry and nothing recorded: `fail` on a machine
 *     enrolled with a hook config (review fix: the record lives in the agent's own account, so
 *     deleting it with the entries is the same tampering), `warn` otherwise (an ungoverned agent); a
 *     runtime that is neither installed nor configured: no finding.
 *
 * Claude Code's managed sources that doctor cannot interpret are reported once (`warn`): a managed
 * document that cannot be parsed, a `policyHelper`, and cached server-managed settings
 * (`~/.claude/remote-settings.json`), which rank above every other managed source.
 *
 * The Govern Agents Claude Code plugin (`../../claude-code-plugin/`). When it is installed, enabled and
 * carries our hooks, it is checked like a hook file: its hooks file against the shipped entries (an older or edited
 * plugin is a `fail`), the binary it runs (`~/.swayantra/bin/swayantra`: missing is a `fail`, and it is hashed against
 * the release like any other), and the switches that turn plugin hooks off (`disableAllHooks`, managed
 * `allowManagedHooksOnly`). `~/.claude/settings.json` with no Govern Agents entry is then not a finding: `init` leaves it so.
 * A plugin that is installed but switched off, or gone after `init` left the settings to it, is a disabled hook (`fail`).
 *
 * A repo install (`init --repo`) is checked the same way when the current repository's files carry
 * Govern Agents entries. Two entries in one file, or entries of two binaries, are `double-registration`'s;
 * project files that disable hooks are `project-hooks-disabled`'s; "live" (the heartbeat) is the `hooks-live`, and the Codex trust step is the `codex-hooks-trusted`.
 */
import { compileNativeFloor, isNativeFloorRuntime } from '@governagents/policy/floors';
import type { HookInstallModeSpec } from '@governagents/connectors';
import { activeClaudeCodePlugin, pluginBinary, scanClaudeCodePlugins, type ClaudeCodePluginInstall } from '../../claude-code-plugin/detect';
import { CLAUDE_CODE_PLUGIN_ID, claudeCodePluginSpec } from '../../claude-code-plugin/files';
import { userInstallPath } from '../../platform/index';
import { WRITER_LABELS, type VerifyCheck } from '../../writers/index';
import { allCommands, claudeHookSwitches, hookCommandBinary, hookFileState, readJsonFile, type ClaudeHookSwitches, type HookFileState } from '../hook-files';
import type { DoctorContext } from '../context';
import { checkAgainstRelease } from '../release-check';
import type { DoctorCheck, DoctorFinding } from '../types';

const LABEL = WRITER_LABELS;

const binariesOf = (commands: readonly string[], home: string): string[] => [...new Set(commands.map((c) => hookCommandBinary(c, home)).filter((b): b is string => b !== null))];

/** The binary the entries run: the first in the file that the writer recorded writing, else the file's first, else the recorded one (entries since removed). */
function configuredBinary(s: HookFileState, home: string): string | null {
  const inFile = binariesOf(allCommands(s), home);
  const recorded = binariesOf(s.applied?.owned.commands ?? [], home);
  return inFile.find((b) => recorded.includes(b)) ?? inFile[0] ?? recorded[0] ?? null;
}

/** The floor rules `governagents init` writes for this mode (the same compile the writer runs). */
function floorRules(ctx: DoctorContext, spec: HookInstallModeSpec): string[] {
  const nf = spec.nativeFloor;
  if (!nf || !isNativeFloorRuntime(nf.compiler)) return [];
  const home = ctx.paths.home.replace(/\/+$/, '');
  // The floor compilers write POSIX paths; on Windows the writer leaves the home-directory rules out, and so does this.
  return compileNativeFloor(nf.compiler, nf.homeRules === 'absolute' && ctx.platform.os !== 'win32' ? { homeDir: home } : {}).rules.map((r) => r.rule);
}

/** Every binary the entries name, hashed against the saved release manifest (a missing one is `verify`'s finding). */
async function releaseFindings(ctx: DoctorContext, s: HookFileState, label: string, binaries: readonly string[], fix: string): Promise<DoctorFinding[]> {
  const out: DoctorFinding[] = [];
  const file = s.file.path;
  for (const b of binaries) {
    try { ctx.fs.stat(b); } catch { continue; }
    const v = await checkAgainstRelease(ctx, b);
    const base = { runtime: s.runtime, path: b };
    switch (v.state) {
      case 'released':
        break;
      case 'unreadable':
        out.push({ status: 'fail', ...base, message: `${label}: cannot read ${b}, which the Govern Agents entries in ${file} run (${v.detail})`, fix: 'reinstall with the install line (docs/oss/quickstart.md), then run governagents init' });
        break;
      case 'not-released':
        out.push({ status: 'fail', ...base, message: `${label}: ${b}, which the Govern Agents entries in ${file} run, is not the released ${v.manifest.version} binary (${v.reason}: ${v.detail}): the hooks run something Govern Agents did not sign (a re-pointed or replaced hook binary)`, fix: `reinstall with the install line, then ${fix}; if it happens again, report it` });
        break;
      case 'manifest-refused':
        out.push({ status: 'fail', ...base, path: v.manifestPath, message: `${label}: the saved release manifest is refused (${v.reason}: ${v.detail}), so ${b}, which the hooks in ${file} run, cannot be shown to be a Govern Agents release`, fix: 'reinstall with the install line, which downloads and verifies a fresh manifest' });
        break;
      case 'no-manifest':
        out.push({ status: 'warn', ...base, message: `${label}: the hooks in ${file} run ${b}, whose hash (${v.file?.sha256.slice(0, 16) ?? 'unknown'}…) doctor did not check: there is no signed release manifest in ~/.governagents/release (a Homebrew or npm install keeps none), so a re-pointed or replaced hook binary would not show here`, fix: 'install with the install line (it saves the manifest), then run governagents init' });
        break;
    }
  }
  return out;
}

/** The Govern Agents Claude Code plugin's state for the user install's check: the active one, or one installed but switched off. */
interface PluginContext { active: ClaudeCodePluginInstall | null; disabled: ClaudeCodePluginInstall | null }

async function checkFile(ctx: DoctorContext, s: HookFileState, sw: ClaudeHookSwitches | null, plugin: PluginContext | null = null): Promise<DoctorFinding[]> {
  const label = `${LABEL[s.runtime]}${s.mode === 'repo' ? ' (repo install)' : ''}`;
  const file = s.file.path;
  const base = { runtime: s.runtime, path: file };
  const fix = s.mode === 'repo' ? 'run governagents init --repo in the repository, and commit the result' : 'run governagents init';
  if (s.file.state === 'error') return [{ status: 'fail', ...base, message: `${label}: ${s.file.reason}; the runtime may not load any hook from it`, fix: `fix the JSON in ${file}, then ${fix}` }];
  const commands = allCommands(s);
  if (commands.length === 0) {
    // The plugin carries the hooks (checked on its own), is switched off, or is gone after init left the settings to it.
    if (plugin?.active) return [];
    if (plugin?.disabled) {
      const d = plugin.disabled;
      return [{ status: 'fail', ...base, path: d.enabledFrom ?? d.hooksFile ?? file, message: `${label}: the Govern Agents plugin (${d.id}) is installed but switched off${d.enabledFrom ? ` ("enabledPlugins" in ${d.enabledFrom})` : ''}, and ${file} has no Govern Agents hook of its own: Claude Code's calls are not checked (disabled hook)`, fix: `claude plugin enable ${d.id}, or run governagents init to write the hook entries` }];
    }
    if (plugin && s.applied && s.applied.owned.commands.length === 0) return [{ status: 'fail', ...base, message: `${label}: governagents init left ${file} without hook entries on ${s.applied.applied.at.slice(0, 10)} because the Govern Agents plugin carried them, and no enabled Govern Agents plugin is installed now: Claude Code's calls are not checked (disabled hook)`, fix: `install the plugin again (claude plugin install ${CLAUDE_CODE_PLUGIN_ID}), or run governagents init to write the hook entries` }];
    if (s.applied) return [{ status: 'fail', ...base, message: `${label}: the Govern Agents hook entries governagents init wrote to ${file} on ${s.applied.applied.at.slice(0, 10)} are gone, so the hook does not run (disabled hook)`, fix }];
    if (s.mode === 'repo') return [];
    const d = await ctx.detect(s.runtime);
    if (!d.installed) return [];
    const config = ctx.hookConfig();
    if (config.result.ok) return [{ status: 'fail', ...base, message: `${label} is installed and this machine is enrolled (${config.result.config.path}), but ${file} has no Govern Agents hook: its calls are not checked (disabled hook: the entries are gone, and so is the record of writing them)`, fix }];
    return [{ status: 'warn', ...base, message: `${label} is installed but ${file} has no Govern Agents hook: its calls are not checked`, fix }];
  }
  const binary = configuredBinary(s, ctx.paths.home);
  if (!binary) return [{ status: 'fail', ...base, message: `${label}: the Govern Agents entries in ${file} name no binary doctor can read (${commands[0]})`, fix }];
  let checks: VerifyCheck[];
  try {
    const writerBinary = s.spec.command.binary.kind === 'absolute' ? binary : undefined;
    checks = (await ctx.writer(s.runtime, s.mode).verify(writerBinary ? { binary: writerBinary } : {})).checks;
  } catch (e) {
    return [{ status: 'fail', ...base, message: `${label}: cannot check ${file}: ${(e as Error).message}`, fix }];
  }
  const out: DoctorFinding[] = [];
  const bin = checks.find((c) => c.id === 'binary');
  if (bin && !bin.ok) out.push({ status: 'fail', runtime: s.runtime, path: bin.path ?? binary, message: `${label}: the hook binary ${bin.path ?? binary} is missing or not executable (missing binary)${s.spec.events.some((e) => e.fields && ('onFailure' in e.fields || 'failClosed' in e.fields)) ? ': every call is blocked where the entries fail closed' : ''}`, fix: 'reinstall with the install line (docs/oss/quickstart.md), then run governagents init' });
  // A re-pointed hook: the writer recorded what it wrote, and the file names another binary that is not the user install either.
  const inFile = binariesOf(commands, ctx.paths.home);
  const recorded = binariesOf(s.applied?.owned.commands ?? [], ctx.paths.home);
  const userBin = userInstallPath(ctx.platform, ctx.paths);
  const same = (a: string, b: string) => (ctx.platform.os === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
  const strangers = inFile.filter((b) => !recorded.some((r) => same(r, b)) && !same(b, userBin));
  if (recorded.length > 0 && strangers.length > 0) out.push({ status: 'fail', ...base, message: `${label}: the Govern Agents entries in ${file} run ${strangers.join(', ')}, which governagents init did not write there (it wrote ${recorded.join(', ')}): a re-pointed hook runs whatever that file is`, fix });
  out.push(...(await releaseFindings(ctx, s, label, inFile, fix)));
  for (const c of checks) if (c.id.startsWith('file:')) out.push({ status: 'fail', ...base, path: c.path ?? file, message: `${label}: ${c.detail}`, fix });
  const hooks = checks.filter((c) => c.id.startsWith('hook:'));
  const missing = hooks.filter((c) => !c.ok);
  const eventsOf = (list: VerifyCheck[]) => list.map((c) => c.id.slice('hook:'.length));
  // `verify` says "differs" for an entry of ours that is not the one init writes, and "no Govern Agents entry" for none.
  const changed = eventsOf(missing.filter((c) => c.detail.includes('differs')));
  const absent = eventsOf(missing.filter((c) => !c.detail.includes('differs')));
  if (absent.length > 0) out.push({ status: 'fail', ...base, message: `${label}: ${absent.join(', ')} ha${absent.length === 1 ? 's' : 've'} no Govern Agents entry in ${file}, so those calls are not checked (disabled hook)`, fix });
  if (changed.length > 0) out.push({ status: 'fail', ...base, message: `${label}: the Govern Agents ${changed.join(', ')} entr${changed.length === 1 ? 'y' : 'ies'} in ${file} differ${changed.length === 1 ? 's' : ''} from what governagents init writes (a changed timeout, matcher or fail-closed setting)`, fix });
  // A settings key the hooks need (Codex `[features] hooks = true`): another value switches them all off.
  for (const c of checks.filter((x) => x.id.startsWith('setting:') && !x.ok)) {
    out.push(c.fault === 'disabled'
      ? { status: 'fail', ...base, path: c.path ?? file, message: `${label}: ${c.detail}, so no hook runs, Govern Agents' included (disabled hook)`, fix: `${fix} (it sets the key again)` }
      : { status: 'warn', ...base, path: c.path ?? file, message: `${label}: ${c.detail}`, fix });
  }
  const floor = checks.find((c) => c.id === 'floor');
  let floorWorks = floor?.ok === true;
  if (floor && !floor.ok) out.push({ status: 'warn', runtime: s.runtime, path: floor.path ?? file, message: `${label}: the native floor is incomplete: ${floor.detail}`, fix });
  if (sw) {
    if (s.mode === 'user' && sw.user.value === true) {
      const override = [sw.local, sw.project].find((x) => x && x.value === false);
      out.push({ status: 'fail', ...base, path: sw.user.path, message: `Claude Code: ${sw.user.path} sets "disableAllHooks": true, so no user hook runs, Govern Agents' included (disabled hook)${override ? `; only ${override.path} turns them back on, in this repository` : ''}`, fix: `remove "disableAllHooks" from ${sw.user.path}` });
    }
    const m = sw.managed;
    if (m?.disableAllHooks === true) {
      out.push({ status: 'fail', ...base, path: m.path, message: `Claude Code: managed settings (${m.path}) set "disableAllHooks": true, so no hook runs, managed hooks included, and this ${s.mode === 'repo' ? 'repo' : 'user'} install checks nothing`, fix: 'ask your administrator to remove "disableAllHooks" from the managed settings' });
    } else if (m?.allowManagedHooksOnly === true && !m.ourHooks) {
      out.push({ status: 'fail', ...base, path: m.path, message: `Claude Code: managed settings (${m.path}) set "allowManagedHooksOnly": true, so user and project hooks do not run and this ${s.mode === 'repo' ? 'repo' : 'user'} install checks nothing`, fix: 'ask your administrator for the managed Govern Agents install (governagents install --managed), which managed settings run' });
    }
    if (m?.allowManagedPermissionRulesOnly === true && floor) {
      const rules = floorRules(ctx, s.spec);
      const notManaged = rules.filter((r) => !m.denyRules.includes(r));
      if (notManaged.length > 0) {
        floorWorks = false;
        out.push({ status: 'warn', runtime: s.runtime, path: m.path, message: `Claude Code: managed settings (${m.path}) set "allowManagedPermissionRulesOnly": true, so Claude Code ignores the permission rules in ${floor.path ?? file}: the native floor governagents init wrote there has no effect (${notManaged.length} of ${rules.length} floor rules are not in the managed settings)`, fix: 'ask your administrator to put the floor rules in the managed settings (the managed Govern Agents install, governagents install --managed, writes them)' });
      }
    }
  }
  if (out.length === 0) out.push({ status: 'ok', ...base, message: `${label}: ${hooks.length} event${hooks.length === 1 ? '' : 's'} in ${file} run ${binary} hook ${s.spec.command.runtime}${floor && floorWorks ? ', with the native floor' : ''}` });
  return out;
}

/** The Govern Agents Claude Code plugin's hooks, as `checkFile` checks a hook file. */
async function pluginFindings(ctx: DoctorContext, p: ClaudeCodePluginInstall, sw: ClaudeHookSwitches): Promise<DoctorFinding[]> {
  const label = `Claude Code (plugin ${p.id})`;
  const file = p.hooksFile ?? p.installPath ?? 'the plugin';
  const base = { runtime: 'claude-code' as const, path: file };
  const out: DoctorFinding[] = [];
  if (!p.complete) out.push({ status: 'fail', ...base, message: `${label}: ${p.missing.join(', ')} ${p.missing.length === 1 ? 'is' : 'are'} missing from the plugin's hooks file or differ${p.missing.length === 1 ? 's' : ''} from the shipped plugin (an older or edited plugin), so those calls are not checked as the plugin should (disabled hook)`, fix: `claude plugin update ${p.id}, then open a new Claude Code session` });
  const bin = pluginBinary(ctx.paths.home);
  let executable = false;
  try { const st = ctx.fs.stat(bin); executable = st.isFile && (st.mode & 0o111) !== 0; } catch { executable = false; }
  if (!executable) out.push({ status: 'fail', runtime: 'claude-code', path: bin, message: `${label}: the plugin runs ${bin}, which is missing or not executable (missing binary): once this machine is set up, Claude Code v2.1.295+ blocks every call; before setup, and on older versions, every call runs unchecked`, fix: 'run governagents init (or governagents init --local), which puts the binary there; the plugin needs the standard install location, so a Homebrew or npm install alone does not serve it' });
  const pseudo: HookFileState = { runtime: 'claude-code', mode: 'user', spec: claudeCodePluginSpec(), file: { state: 'ok', path: file, doc: {} }, commands: p.commands, applied: null };
  if (executable) out.push(...(await releaseFindings(ctx, pseudo, label, [bin], 'open a new Claude Code session')));
  // The plugin carries no floor: init writes permissions.deny into the user settings beside it.
  const userSpec = ctx.hookInstall('claude-code', 'user');
  const rules = userSpec ? floorRules(ctx, userSpec) : [];
  if (rules.length > 0) {
    const settings = readJsonFile(ctx, sw.user.path);
    const perms = settings.state === 'ok' ? settings.doc.permissions : undefined;
    const have = new Set(perms && typeof perms === 'object' && !Array.isArray(perms) && Array.isArray((perms as { deny?: unknown }).deny) ? ((perms as { deny: unknown[] }).deny.filter((r): r is string => typeof r === 'string')) : []);
    const missing = rules.filter((r) => !have.has(r));
    if (missing.length > 0) out.push({ status: 'warn', runtime: 'claude-code', path: sw.user.path, message: `${label}: the native floor is incomplete: ${missing.length} of ${rules.length} floor rules are missing from permissions.deny in ${sw.user.path} (first: ${missing[0]}); the plugin carries none of its own`, fix: 'run governagents init (it writes the floor beside the plugin)' });
  }
  if (sw.user.value === true) out.push({ status: 'fail', ...base, path: sw.user.path, message: `Claude Code: ${sw.user.path} sets "disableAllHooks": true, so no hook runs, the Govern Agents plugin's included (disabled hook)`, fix: `remove "disableAllHooks" from ${sw.user.path}` });
  const m = sw.managed;
  if (m?.disableAllHooks === true) out.push({ status: 'fail', ...base, path: m.path, message: `Claude Code: managed settings (${m.path}) set "disableAllHooks": true, so no hook runs and the Govern Agents plugin checks nothing`, fix: 'ask your administrator to remove "disableAllHooks" from the managed settings' });
  else if (m?.allowManagedHooksOnly === true && !m.ourHooks) out.push({ status: 'fail', ...base, path: m.path, message: `Claude Code: managed settings (${m.path}) set "allowManagedHooksOnly": true, so plugin hooks do not run and the Govern Agents plugin checks nothing`, fix: 'ask your administrator for the managed Govern Agents install (governagents install --managed), which managed settings run' });
  if (out.length === 0) out.push({ status: 'ok', ...base, message: `${label}: ${p.commands.size} event${p.commands.size === 1 ? '' : 's'} in ${file} run ${bin} hook claude-code, as the shipped plugin does; a user install: you can disable or uninstall the plugin` });
  return out;
}

/** What doctor cannot see in Claude Code's managed tier, said once (only when a Claude Code Govern Agents hook is registered). */
function managedVisibility(sw: ClaudeHookSwitches, os: string, registryRead = false): DoctorFinding[] {
  const out: DoctorFinding[] = [];
  const m = sw.managed;
  // On Windows Claude Code also reads a policy from the registry (HKLM, and the user-writable HKCU, under
  // SOFTWARE\\Policies\\ClaudeCode, value Settings; code.claude.com/docs/en/managed-settings, read 2026-10-20), which can
  // switch the hooks off (disableAllHooks, allowManagedHooksOnly). This doctor does not read the registry yet.
  // With the registry loaded, the HKLM value is read as Claude Code's MDM source and the HKCU one as its lowest
  // source (`claudeManagedPolicy`); a user-writable HKCU policy is reported.
  if (os === 'win32' && !registryRead) out.push({ status: 'warn', runtime: 'claude-code', message: 'Claude Code: on Windows a policy in the registry (HKLM or HKCU\\SOFTWARE\\Policies\\ClaudeCode, value Settings) can switch the hooks off (disableAllHooks, allowManagedHooksOnly), and this doctor could not read the registry; the HKCU value is writable by your account', fix: 'run `claude doctor` and /status in Claude Code to see the policy in force' });
  const userPolicy = m?.sources.find((x) => x.kind === 'user-policy');
  if (os === 'win32' && userPolicy) out.push({ status: 'warn', runtime: 'claude-code', path: userPolicy.path, message: `Claude Code: ${userPolicy.path} holds a policy your account can write; Claude Code applies it only when no administrator source delivers one, and then it can switch the hooks off (disableAllHooks, allowManagedHooksOnly)`, fix: `remove the Settings value under HKCU\\SOFTWARE\\Policies\\ClaudeCode unless your administrator put it there` });
  for (const e of m?.errors ?? []) out.push({ status: 'warn', runtime: 'claude-code', message: `Claude Code: ${e}; Claude Code refuses to start with a managed settings document it cannot parse, and doctor cannot tell what it sets`, fix: 'ask your administrator to fix the managed settings' });
  if (m?.policyHelper) out.push({ status: 'warn', runtime: 'claude-code', path: m.path, message: `Claude Code: the managed settings (${m.path}) name a policyHelper, whose output replaces them; doctor does not run it, so it cannot tell whether it switches the hooks off`, fix: 'run `claude doctor` and /status in Claude Code to see the policy in force' });
  if (sw.remoteCache) out.push({ status: 'warn', runtime: 'claude-code', path: sw.remoteCache, message: `Claude Code: server-managed settings are cached on this machine (${sw.remoteCache}); they rank above every other managed source and can switch user hooks off (allowManagedHooksOnly, disableAllHooks), and doctor cannot read them`, fix: 'run `claude doctor` and read its "Managed settings (remote)" line, or ask your administrator whether the server-managed settings set allowManagedHooksOnly or disableAllHooks' });
  return out;
}

export const hooksPresent: DoctorCheck = {
  id: 'hooks-present',
  title: 'each runtime\'s hook entries are present as init writes them, and the binary they name exists',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    const out: DoctorFinding[] = [];
    let claudeSwitches: ClaudeHookSwitches | null = null;
    let claudeRegistered = false;
    // The Govern Agents Claude Code plugin, active (enabled, our hooks) or installed and switched off.
    const io = { readFile: (f: string) => ctx.fs.readFile(f) };
    const active = activeClaudeCodePlugin(io, ctx.paths, ctx.platform);
    const disabled = active ? null : scanClaudeCodePlugins(io, ctx.paths, ctx.platform).installs.find((i) => i.ours && !i.enabled) ?? null;
    for (const runtime of ctx.writerRuntimes) {
      for (const mode of ['user', 'repo'] as const) {
        const s = hookFileState(ctx, runtime, mode);
        if (!s) continue;
        let sw: ClaudeHookSwitches | null = null;
        if (runtime === 'claude-code') {
          claudeSwitches ??= claudeHookSwitches(ctx);
          sw = claudeSwitches;
          if (allCommands(s).length > 0) claudeRegistered = true;
        }
        out.push(...(await checkFile(ctx, s, sw, runtime === 'claude-code' && mode === 'user' ? { active, disabled } : null)));
      }
    }
    if (active) {
      claudeSwitches ??= claudeHookSwitches(ctx);
      claudeRegistered = true;
      out.push(...(await pluginFindings(ctx, active, claudeSwitches)));
    }
    if (claudeSwitches && claudeRegistered) out.push(...managedVisibility(claudeSwitches, ctx.platform.os, ctx.registry !== undefined));
    if (out.length === 0) out.push({ status: 'warn', message: `no runtime Govern Agents governs was found here (${ctx.writerRuntimes.map((r) => LABEL[r]).join(', ')}), and no hook is registered`, fix: 'install a coding agent, then run governagents init' });
    return out;
  },
};
