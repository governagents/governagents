/**
 * Whether each coding tool on this computer runs its commands in its own sandbox, read from the tools' settings files.
 * Used by `governagents sandbox`, `doctor` and the scan. Read only, no request, never throws.
 *
 *   on            turned on in the settings this computer applies
 *   off           not turned on, or turned off, or the tool's sandbox does not run on this system
 *   cannot-start  turned on, but something it needs is missing, so commands run without it or not at all
 *   unknown       the tool keeps this choice where no file shows it, or the file does not read
 *   openshell     the whole tool runs inside OpenShell (`insideOpenShell`)
 *
 * A session can still be started with other settings, and these files do not show that.
 */
import { AGENT_SANDBOX_STATES, OPENSHELL_SIGNS, type AgentSandboxState } from '@governagents/connectors';
import type { DoctorContext } from '../doctor/context';
import { claudeHookSwitches, readJsonFile } from '../doctor/hook-files';
import { configFileCandidates, runtimeConfigDir } from '../platform/index';
import { type JsonObject } from '../writers/common';
import { appliedSources } from '../writers/managed/claude-sandbox';
import { jsonGet } from '../writers/managed/common';
import { parseToml, tomlGet } from '../writers/toml-edit';
import { runtimeLocations, type ScanRuntime } from '../scan/runtimes';

export { AGENT_SANDBOX_STATES, type AgentSandboxState };

export interface SandboxReading {
  state: AgentSandboxState;
  /** Why, in a few plain words. */
  why: string;
  /** The file that decided it, when one did. */
  file: string | null;
  /** For one that cannot start on Linux: the programs it lacks, and APPARMOR_PROFILE when Ubuntu's rule stops it. */
  missing?: readonly string[];
}

const reading = (state: AgentSandboxState, why: string, file: string | null = null): SandboxReading => ({ state, why, file });

/** A config file by its id in the path table, or null where this system has none. */
export function sandboxConfigPath(ctx: Pick<DoctorContext, 'platform' | 'paths'>, id: string): string | null {
  const loc = ctx.platform.configFiles[id];
  if (!loc) return null;
  try { return loc.scope === 'system' ? loc.path : configFileCandidates(loc, ctx.paths)[0] ?? null; } catch { return null; }
}

const BIN_DIRS = ['/usr/bin', '/bin', '/usr/local/bin', '/usr/sbin', '/sbin'];

/** What missingOnLinux names when Ubuntu's rule stops bubblewrap. */
export const APPARMOR_PROFILE = 'an AppArmor profile for bubblewrap';

/** What a sandbox on Linux needs and this computer lacks: its programs, and on Ubuntu a rule that lets bubblewrap start. */
export function missingOnLinux(ctx: Pick<DoctorContext, 'platform' | 'fs' | 'systemPath' | 'paths'>, programs: readonly string[]): string[] {
  if (ctx.platform.os !== 'linux') return [];
  const dirs = [...new Set([...BIN_DIRS, ...(ctx.paths.env.PATH ?? '').split(':').filter((d) => d.startsWith('/'))])];
  const there = (p: string) => { try { return ctx.fs.stat(ctx.systemPath(p)).isFile; } catch { return false; } };
  const out = programs.filter((name) => !dirs.some((d) => there(`${d}/${name}`)));
  try {
    const restricted = ctx.fs.readFile(ctx.systemPath('/proc/sys/kernel/apparmor_restrict_unprivileged_userns')).trim() === '1';
    const profile = (() => { try { return ctx.fs.readdir(ctx.systemPath('/etc/apparmor.d')).some((f) => /bwrap|bubblewrap/.test(f)); } catch { return false; } })();
    if (restricted && !profile) out.push(APPARMOR_PROFILE);
  } catch { /* not a system with that rule */ }
  return out;
}

const orMissing = (ctx: DoctorContext, programs: readonly string[], on: SandboxReading): SandboxReading => {
  const missing = missingOnLinux(ctx, programs);
  return missing.length ? { ...reading('cannot-start', `turned on, but this computer lacks ${missing.join(' and ')}`, on.file), missing } : on;
};

function claudeCode(ctx: DoctorContext): SandboxReading {
  if (ctx.platform.os === 'win32') return reading('off', 'it does not run on Windows itself');
  const s = claudeHookSwitches(ctx);
  for (const src of s.managed ? appliedSources(s.managed) : []) {
    const v = src.doc ? jsonGet(src.doc, 'sandbox.enabled') : undefined;
    if (typeof v === 'boolean') return v ? orMissing(ctx, ['bwrap', 'socat'], reading('on', 'turned on by the company', src.path)) : reading('off', 'turned off by the company', src.path);
  }
  const f = readJsonFile(ctx, s.user.path);
  if (f.state === 'error') return reading('unknown', 'its settings file does not read', f.path);
  if (f.state === 'ok' && jsonGet(f.doc, 'sandbox.enabled') === true) return orMissing(ctx, ['bwrap', 'socat'], reading('on', 'turned on', f.path));
  return reading('off', 'not turned on', f.state === 'ok' ? f.path : null);
}

function codex(ctx: DoctorContext): SandboxReading {
  const file = sandboxConfigPath(ctx, 'codex.config.user');
  if (!file) return reading('unknown', 'where it keeps its settings is not known here');
  let text: string;
  try { text = ctx.fs.readFile(file); } catch (e) {
    return (e as { code?: string }).code === 'ENOENT' || (e as { code?: string }).code === 'ENOTDIR' ? reading('on', 'on by default') : reading('unknown', 'its settings file does not read', file);
  }
  try {
    const doc = parseToml(text.replace(/^\uFEFF/, ''));
    const mode = tomlGet(doc, ['sandbox_mode']);
    const profile = tomlGet(doc, ['default_permissions']);
    // Codex uses `sandbox_mode` and ignores the profile when both are there.
    if (mode !== undefined ? mode === 'danger-full-access' : profile === ':danger-full-access') return reading('off', 'set to full access', file);
    return reading('on', mode === undefined && profile === undefined ? 'on by default' : 'turned on', file);
  } catch { return reading('unknown', 'its settings file does not read', file); }
}

function cursor(ctx: DoctorContext): SandboxReading {
  const file = ctx.path.join(ctx.paths.home, '.cursor', 'sandbox.json');
  const f = readJsonFile(ctx, file);
  if (f.state === 'ok' && f.doc.type === 'insecure_none') return reading('off', 'turned off', file);
  return reading('unknown', 'it is chosen in the app, and no file shows it', f.state === 'absent' ? null : file);
}

function copilotCli(ctx: DoctorContext): SandboxReading {
  const managed = sandboxConfigPath(ctx, 'copilot.managed-settings.managed');
  const on = (doc: JsonObject) => jsonGet(doc, 'sandbox.enabled') === true;
  if (managed) {
    const m = readJsonFile(ctx, ctx.systemPath(managed));
    if (m.state === 'ok' && on(m.doc)) return orMissing(ctx, ['bwrap', 'slirp4netns'], reading('on', 'turned on by the company', managed));
  }
  const file = sandboxConfigPath(ctx, 'copilot-cli.settings.user');
  if (!file) return reading('unknown', 'where it keeps its settings is not known here');
  const f = readJsonFile(ctx, file);
  if (f.state === 'error') return reading('unknown', 'its settings file does not read', file);
  if (f.state === 'ok' && on(f.doc)) return orMissing(ctx, ['bwrap', 'slirp4netns'], reading('on', 'turned on', file));
  return reading('off', 'not turned on', f.state === 'ok' ? file : null);
}

function vscode(ctx: DoctorContext): SandboxReading {
  const dir = runtimeLocations(ctx.platform, 'copilot-vscode')?.configDirs[0];
  if (!dir) return reading('unknown', 'where it keeps its settings is not known here');
  const file = ctx.path.join(runtimeConfigDir(dir, ctx.paths), 'User', 'settings.json');
  const f = readJsonFile(ctx, file);
  // VS Code allows comments in this file; one that does not read as plain JSON says nothing either way.
  if (f.state === 'error') return reading('unknown', 'its settings file does not read', file);
  return f.state === 'ok' && f.doc['chat.agent.sandbox.enabled'] === 'on' ? reading('on', 'turned on', file) : reading('off', 'not turned on', f.state === 'ok' ? file : null);
}

const READERS: Readonly<Record<ScanRuntime, (ctx: DoctorContext) => SandboxReading>> = { 'claude-code': claudeCode, cursor, codex, 'copilot-cli': copilotCli, 'copilot-vscode': vscode };

/**
 * Whether this computer is the inside of an OpenShell sandbox: its own folder is there, and either the first program is
 * OpenShell's or its variable is set. One sign alone is not enough. It is for people to read, not proof: a program inside
 * could make the same signs.
 */
export function insideOpenShell(ctx: Pick<DoctorContext, 'platform' | 'fs' | 'systemPath' | 'paths'>): boolean {
  if (ctx.platform.os !== 'linux') return false;
  try { if (!ctx.fs.stat(ctx.systemPath(OPENSHELL_SIGNS.folder)).isDirectory) return false; } catch { return false; }
  if (ctx.paths.env.OPENSHELL_SANDBOX === '1') return true;
  try { return ctx.fs.readFile(ctx.systemPath('/proc/1/cmdline')).startsWith(OPENSHELL_SIGNS.firstProgram); } catch { return false; }
}

export function readSandbox(ctx: DoctorContext, runtime: ScanRuntime): SandboxReading {
  if (insideOpenShell(ctx)) return reading('openshell', 'the whole tool runs inside it');
  try { return READERS[runtime](ctx); } catch { return reading('unknown', 'its settings could not be read'); }
}
