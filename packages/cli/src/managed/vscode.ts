/**
 * VS Code on a managed machine: whether it is installed, and the workspace's VS Code
 * coverage options the installer last received.
 *
 *   - **Detection** reads the runtime table (`runtimeLocations(platform, 'copilot-vscode')` in `../scan/runtimes.ts`:
 *     the `code` launcher, the app bundle, each account's VS Code settings directory) the way `governagents scan` decides
 *     it (a binary, an app or a config directory), but machine-wide and as root: every path is read under the
 *     installer's root (`sysPath`, so tests run on a temporary machine), each account's `~` is that account's home, and
 *     `code --version` is run only for a launcher that resolves to a root-owned file in root-owned directories nobody
 *     else can write. A launcher a user could replace (a drag-installed app on macOS is owned by whoever copied it) is
 *     never run as root; its version is then unknown, and the summary says why.
 *   - **The coverage options** (`POST /fleet/enroll`'s `vscode` block) are kept in
 *     `/etc/governagents/vscode-coverage.json` (root, 0644; nothing secret) with the workspace and the time they arrived,
 *     because a repeat run whose accounts are all enrolled sends nothing (5.7.2) and so receives nothing: it uses the
 *     options of the last run that enrolled. This reads the same file for the device policies it writes. This keeps
 *     `copilotCoverage` there too, and the installer reads it whether or not VS Code is on the machine, because the
 *     Copilot managed-settings file it gates also carries Copilot CLI's native floor.
 *
 * Open source (`packages/cli`): no network, no tenant or database code.
 */
import * as path from 'node:path';
import { expandHome, runtimeConfigDir, type PathContext } from '../platform/index';
import { runtimeLocations } from '../scan/runtimes';
import { readVersion } from '../writers/common';
import { MANAGED_STATE_DIR, readSystemFile, rootOwnedChain, sysPath, writeSystemFile, type ManagedAccountRef, type ManagedWriterEnv, type VscodeCoverageOptions, type VscodePresence } from '../writers/managed/common';

/** Where a root process looks for `code` when the MDM gives it no PATH. */
export const DEFAULT_ROOT_PATH = '/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin';
export const VSCODE_COVERAGE_STATE_PATH = path.posix.join(MANAGED_STATE_DIR, 'vscode-coverage.json');

type Env = Pick<ManagedWriterEnv, 'root' | 'fs' | 'platform' | 'exec'>;

const exists = (env: Env, p: string) => { try { env.fs.stat(sysPath(env, p)); return true; } catch { return false; } };
const executable = (env: Env, p: string) => { try { const f = env.fs.stat(sysPath(env, p)); return f.isFile && (f.mode & 0o111) !== 0; } catch { return false; } };

/** The machine path a path resolves to (the test root taken off again), or null. */
function resolved(env: Env, p: string): string | null {
  try {
    const real = env.fs.realpath(sysPath(env, p));
    if (!env.root) return real;
    const rel = path.relative(env.root, real);
    return rel.startsWith('..') || path.isAbsolute(rel) ? null : `/${rel.split(path.sep).join('/')}`;
  } catch {
    return null;
  }
}

/** Whether VS Code is on this machine (the table), and its version where reading it is safe as root. */
export function detectManagedVscode(env: Env, accounts: readonly ManagedAccountRef[], opts: { pathVar?: string | null } = {}): VscodePresence {
  const loc = runtimeLocations(env.platform, 'copilot-vscode');
  if (!loc) return { installed: false, version: null, found: [], notes: [`The runtime table has no VS Code entry for ${env.platform.os}`] };
  const ctxs: PathContext[] = accounts.map((a) => ({ home: a.home, env: {} }));
  const pathDirs = (opts.pathVar || DEFAULT_ROOT_PATH).split(':').filter((d) => d && path.posix.isAbsolute(d));
  const expand = (p: string): string[] => (p.startsWith('~') ? ctxs.flatMap((c) => { try { return [expandHome(p, c)]; } catch { return []; } }) : [p]);
  const dirs = [...new Set([...pathDirs, ...loc.searchDirs.flatMap(expand)])];
  const binaries = loc.binaries.flatMap((name) => dirs.map((d) => path.posix.join(d, name))).filter((p) => executable(env, p));
  const apps = [...new Set(loc.apps.flatMap(expand))].filter((p) => exists(env, p));
  const configDirs = [...new Set(loc.configDirs.flatMap((d) => ctxs.flatMap((c) => { try { return [runtimeConfigDir(d, c)]; } catch { return []; } })))].filter((p) => exists(env, p));
  const found = [...new Set([...binaries, ...apps, ...configDirs])];
  const notes: string[] = [];
  let version: string | null = null;
  for (const b of binaries) {
    const real = resolved(env, b);
    const chain = real ? rootOwnedChain(env, real) : null;
    if (!real || !chain || chain.missing || chain.problems.length) {
      notes.push(`${b}${real && real !== b ? ` (${real})` : ''} is not a root-owned file in root-owned directories, so the installer does not run it as root and VS Code's version is not read from it`);
      continue;
    }
    version = readVersion(env.exec, sysPath(env, real), loc.versionArgs, { PATH: pathDirs.join(':'), HOME: '/' }).version;
    if (version) break;
    notes.push(`${b} --version printed no version`);
  }
  if (found.length && !version && binaries.length === 0) notes.push('no code launcher was found, so VS Code\'s version is not known');
  return { installed: found.length > 0, version, found, notes };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The `vscode` block of a `POST /fleet/enroll` answer, or null when it has none. Only a `true` is on. */
export function parseVscodeBlock(v: unknown, receivedAt: string): VscodeCoverageOptions | null {
  if (!isObject(v)) return null;
  let mcpUrl: string | null = null;
  if (typeof v.mcpUrl === 'string') {
    try {
      const u = new URL(v.mcpUrl);
      mcpUrl = (u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))) && !u.username && !u.password ? u.href : null;
    } catch { mcpUrl = null; }
  }
  return { managedHooksOnly: v.managedHooksOnly === true, controlledMcp: v.controlledMcp === true, copilotCoverage: v.copilotCoverage === true, mcpUrl, receivedAt };
}

/** The options an earlier run kept for this workspace and host, or null. */
export function readVscodeCoverageState(env: Pick<ManagedWriterEnv, 'root'>, workspace: { tenant: string; pinnedHost: string }): VscodeCoverageOptions | null {
  try {
    const f = readSystemFile(env, VSCODE_COVERAGE_STATE_PATH);
    if (f.text === null) return null;
    const doc = JSON.parse(f.text) as Record<string, unknown>;
    if (doc.version !== 1 || doc.tenant !== workspace.tenant || doc.pinnedHost !== workspace.pinnedHost) return null;
    return parseVscodeBlock(doc, typeof doc.receivedAt === 'string' ? doc.receivedAt : '');
  } catch {
    return null;
  }
}

/** Keeps the options for the next run (root-owned, 0644); unchanged options leave the file alone. */
export function storeVscodeCoverageState(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'beforeRename'>, workspace: { tenant: string; pinnedHost: string }, options: VscodeCoverageOptions): void {
  const text = `${JSON.stringify({ version: 1, tenant: workspace.tenant, pinnedHost: workspace.pinnedHost, receivedAt: options.receivedAt, managedHooksOnly: options.managedHooksOnly, controlledMcp: options.controlledMcp, copilotCoverage: options.copilotCoverage, mcpUrl: options.mcpUrl }, null, 2)}\n`;
  const cur = readSystemFile(env, VSCODE_COVERAGE_STATE_PATH);
  if (cur.text !== null) {
    try {
      const was = JSON.parse(cur.text) as Record<string, unknown>;
      if (was.tenant === workspace.tenant && was.pinnedHost === workspace.pinnedHost && was.managedHooksOnly === options.managedHooksOnly && was.controlledMcp === options.controlledMcp && (was.copilotCoverage === true) === options.copilotCoverage && was.mcpUrl === options.mcpUrl) return;
    } catch { /* rewritten below */ }
  }
  writeSystemFile(env, VSCODE_COVERAGE_STATE_PATH, text);
}
