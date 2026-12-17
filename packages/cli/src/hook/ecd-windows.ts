/**
 * The execution-context digest on Windows ("`ecd1` on Windows"): the hook's glue around
 * `computeEcd1` (`./ecd.ts`, `EcdOptions.windows`). - **Paths.** The digest reads Windows paths in the Git Bash form
 *     (`/c/Users/ada/x`), the form `@governagents/policy/commands` uses
 *     (`windowsPathForm`, 2b.1); `gitBashFormFs` maps it to `C:\Users\ada\x`
 *     at the file system and maps real paths back.
 *   - **The real path** is `fs.realpathSync.native`, which follows symlinks
 *     and junctions. **File identity** is the volume serial number and the
 *     file index: `stat`'s `dev` and `ino` when the runtime fills them, else
 *     the platform's `GetFileInformationByHandle`.
 *   - **The shell** a call's command runs in is taken from the runtime and its
 *     documentation (`WINDOWS_TOOL_SHELLS`), on the laptop only: nothing new
 *     is sent. A runtime or tool with no documented Windows
 *     shell is `unknown`, and every program is then `program.shell` under
 *     `unresolved`, which 2.1 treats as production. The Windows capture
 *     (live, Q1's Windows checks) confirms each entry; until it is recorded
 *     the entries cite the vendors' pages.
 *   - **The environment** is the hook process's, with Windows's names that
 *     ignore case (`windowsEnvView`); the keyed fingerprints are unchanged.
 *   - **Default config locations** for resolved targets, used only when the
 *     tool's own variable is unset: `<profile>\.kube\config`,
 *     `<profile>\.aws\config`, `<profile>\.docker\config.json` (the profile
 *     from `FOLDERID_Profile`) and `<APPDATA>\gcloud` (`FOLDERID_RoamingAppData`).
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`):
 * Node built-ins, `@governagents/connectors/hooks`, the platform's pure modules
 * and types, and the hook's own modules.
 */
import { readdirSync, realpathSync, statSync } from 'node:fs';
import * as nodePath from 'node:path';
import { isPairedPermissionRequest, type ExecutionContextDigest, type HookEventV2 } from '@governagents/connectors/hooks';
import type { FileIdentity, PrivateFiles } from '../platform/host';
import { fromGitBashForm, toGitBashPath, type WindowsShell } from '../platform/windows-resolve';
import { computeEcd1, ECD_FAMILIES, nodeEcdFs, processEphemeralKey, type EcdFs, type EcdStat } from './ecd';
import { ensureFingerprintKey } from './fingerprint-key';

const P = nodePath.posix;

// ---------------------------------------------------------------------------
// The shell a runtime runs a call's command in
// ---------------------------------------------------------------------------

export interface WindowsToolShell {
  runtime: string;
  /** The runtime's tool names (`HookEventV2.toolName`) the entry covers. */
  tools: readonly string[];
  shell: Exclude<WindowsShell, 'unknown'>;
  /** Where it is documented, and when it was read. */
  source: string;
}

/**
 * The shells the runtimes document on native Windows. Anything not listed is `unknown`. The Windows capture
 * (live) confirms each; a capture that shows otherwise changes this table, never the digest's rules.
 */
export const WINDOWS_TOOL_SHELLS: readonly WindowsToolShell[] = Object.freeze([
  {
    runtime: 'claude-code',
    tools: ['Bash'],
    shell: 'bash',
    source: 'code.claude.com/docs/en/setup (read 2026-10-20): with Git for Windows, Claude Code uses Git Bash for the Bash tool',
  },
  {
    runtime: 'claude-code',
    tools: ['PowerShell'],
    shell: 'powershell',
    source: 'code.claude.com/docs/en/tools-reference (read 2026-10-20): the PowerShell tool runs pwsh.exe, or powershell.exe 5.1, without profiles',
  },
  {
    runtime: 'copilot-cli',
    tools: ['powershell'],
    shell: 'powershell',
    source: 'docs.github.com/en/copilot/reference/hooks-configuration (read 2026-10-16): the powershell tool executes shell commands on Windows',
  },
]);

/** The shell `event`'s command runs in on Windows, and where that comes from. */
export function windowsShellFor(event: Pick<HookEventV2, 'runtime' | 'toolName'>): { shell: WindowsShell; source: string } {
  const hit = WINDOWS_TOOL_SHELLS.find((e) => e.runtime === event.runtime && e.tools.includes(event.toolName ?? ''));
  if (hit) return { shell: hit.shell, source: hit.source };
  return { shell: 'unknown', source: `${event.runtime} documents no Windows shell for ${event.toolName || 'this tool'}; the Windows capture records it` };
}

// ---------------------------------------------------------------------------
// The environment
// ---------------------------------------------------------------------------

/**
 * The environment with Windows's names (`Path` is `PATH`): every name in upper case; of two spellings in one object
 * (which a Windows environment block cannot hold), the one that sorts first wins, as `windowsEnvGet` reads it.
 */
export function windowsEnvView(env: Readonly<Record<string, string | undefined>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of Object.keys(env).sort()) {
    const v = env[k];
    const name = k.toUpperCase();
    if (typeof v === 'string' && !(name in out)) out[name] = v;
  }
  return out;
}

// ---------------------------------------------------------------------------
// The file system
// ---------------------------------------------------------------------------

/**
 * The real file system for Windows paths (`C:\x`): only `node:fs` reads, `realpathSync.native` for the real path,
 * and `identity` (the platform's `GetFileInformationByHandle`) when `stat` carries no device or inode.
 */
export function nodeWindowsFs(opts: { identity?: (windowsPath: string) => FileIdentity | null } = {}): EcdFs {
  const stat = (p: string): EcdStat | null => {
    try {
      const s = statSync(p, { bigint: true });
      let dev = s.dev;
      let ino = s.ino;
      if (dev === 0n && ino === 0n && opts.identity) {
        const id = opts.identity(p);
        if (id) { dev = id.dev; ino = id.ino; }
      }
      return { kind: s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other', dev: dev.toString(), ino: ino.toString(), size: Number(s.size), mtimeMs: Number(s.mtimeNs) / 1_000_000, mode: Number(s.mode), ctimeNs: s.ctimeNs.toString() };
    } catch {
      return null;
    }
  };
  return {
    ...nodeEcdFs(),
    realpath(p) {
      try { return realpathSync.native(p); } catch { return null; }
    },
    stat,
    listDir(p) {
      try { return readdirSync(p).slice(0, 1_024); } catch { return null; }
    },
  };
}

/**
 * The digest's file system for a Windows call: paths in the Git Bash form in (`/c/x`, or `//server/share/x`), `base`
 * asked with `C:\x`, real paths given back in the Git Bash form. A path in any other form (`/usr/bin`, a relative
 * path) is not on a Windows drive the hook can read: every call on it is `null`.
 */
export function gitBashFormFs(base: EcdFs): EcdFs {
  const win = (p: string): string | null => (typeof p === 'string' ? fromGitBashForm(p) : null);
  return {
    readFile: (p, max) => { const w = win(p); return w ? base.readFile(w, max) : null; },
    readBytes: (p, max) => { const w = win(p); return w ? base.readBytes(w, max) : null; },
    readHead: (p, n) => { const w = win(p); return w ? base.readHead(w, n) : null; },
    realpath: (p) => { const w = win(p); const r = w ? base.realpath(w) : null; return r ? toGitBashPath(r) : null; },
    stat: (p) => { const w = win(p); return w ? base.stat(w) : null; },
    listDir: (p) => { const w = win(p); return w ? base.listDir(w) : null; },
  };
}

/** Walk up from `cwd` (Git Bash form) to the first `.git` folder, or `.git` file naming one (`gitdir: C:/…` or relative). */
export function windowsWorkspaceRoot(fs: EcdFs, cwd: string): { root: string; gitDir: string | null } {
  let dir = cwd;
  for (let i = 0; i < 64; i += 1) {
    const dotGit = P.join(dir, '.git');
    const s = fs.stat(dotGit);
    if (s?.kind === 'dir') return { root: dir, gitDir: dotGit };
    if (s?.kind === 'file') {
      const v = /^gitdir:\s*(.+?)\s*$/m.exec(fs.readFile(dotGit, 4_096) ?? '')?.[1];
      return { root: dir, gitDir: v ? toGitBashPath(v) ?? toGitBashPath(P.join(dir, v.replace(/\\/g, '/'))) : null };
    }
    const up = P.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return { root: cwd, gitDir: null };
}

// ---------------------------------------------------------------------------
// The hook's glue
// ---------------------------------------------------------------------------

export interface WindowsEcdHost {
  /** `FOLDERID_RoamingAppData` (`C:\Users\ada\AppData\Roaming`); null when unknown. */
  appData?: string | null;
  /** The platform's file identity, for a `stat` that carries no device or inode. */
  fileIdentity?: (windowsPath: string) => FileIdentity | null;
  /** The file system for Windows paths (tests pass a fake); `nodeWindowsFs` by default. */
  fs?: EcdFs;
}

export interface WindowsHookEcdOptions {
  /** `<profile>\.swayantra`; null: no key can be kept. */
  stateDir: string | null;
  agentId: string;
  /** The profile directory (`FOLDERID_Profile`), never `%USERPROFILE%`. */
  home: string | null;
  env: Readonly<Record<string, string | undefined>>;
  /** The platform's state-file primitives for the fingerprint key. */
  files?: PrivateFiles;
  windows: WindowsEcdHost;
}

/** The digest's own file system for a Windows call (the one the hook and `governagents exec` both read). */
export function windowsDigestFs(host: WindowsEcdHost): EcdFs {
  return gitBashFormFs(host.fs ?? nodeWindowsFs(host.fileIdentity ? { identity: host.fileIdentity } : {}));
}

/**
 * The digest the hook sends for one event on Windows (`./ecd.ts`'s `executionContextFor`, the Windows way): the
 * fingerprint key through the platform's primitives, the workspace root and git folder, the shell from the runtime,
 * then `computeEcd1` with paths in the Git Bash form. A key that cannot be kept is replaced by one kept only for this
 * process, and `unresolved` says so. Never throws.
 */
export function executionContextForWindows(event: HookEventV2, opts: WindowsHookEcdOptions): ExecutionContextDigest | null {
  if (!ECD_FAMILIES.has(event.family) || (event.phase !== 'pre' && event.phase !== 'post' && !isPairedPermissionRequest(event))) return null;
  const unresolved: string[] = [];
  let key: Uint8Array;
  let fp: ReturnType<typeof ensureFingerprintKey> | { ok: false; reason: string };
  try {
    fp = opts.stateDir ? ensureFingerprintKey(opts.stateDir, opts.agentId, { ...(opts.files ? { files: opts.files } : {}) }) : { ok: false, reason: 'no state directory' };
  } catch {
    fp = { ok: false, reason: 'the key could not be read' };
  }
  if (fp.ok) key = fp.key;
  else {
    key = processEphemeralKey();
    unresolved.push(`fingerprint key: ${fp.reason}; this digest used a key kept only by this hook process`);
  }
  const fs = windowsDigestFs(opts.windows);
  const cwd = event.cwd ? toGitBashPath(event.cwd) : null;
  let found: { root: string; gitDir: string | null } | null = null;
  try { found = cwd ? windowsWorkspaceRoot(fs, cwd) : null; } catch { found = null; }
  const { shell, source } = windowsShellFor(event);
  return computeEcd1(event, windowsEnvView(opts.env), fs, {
    key,
    home: opts.home ? toGitBashPath(opts.home) : null,
    workspaceRoot: found?.root ?? null,
    gitDir: found?.gitDir ?? null,
    unresolved,
    windows: { shell, shellSource: source, appData: opts.windows.appData ? toGitBashPath(opts.windows.appData) : null },
  });
}

/**
 * The files a program entry of the digest binds (`EcdOptions.onPrograms`): each candidate's real path, a shim's
 * targets, a Bun shim's `.bunx` file and the interpreter beside it, in the Git Bash form. `governagents exec` holds them open while it starts the
 * command (`../exec/windows.ts`).
 */
export function boundProgramFiles(programs: ReadonlyArray<Readonly<Record<string, unknown>>>): string[] {
  const out = new Set<string>();
  const visit = (e: unknown, depth: number): void => {
    if (!e || typeof e !== 'object' || depth > 4) return;
    const r = e as Record<string, unknown>;
    if (typeof r.real === 'string') out.add(r.real);
    for (const k of ['also', 'files', 'targets']) if (Array.isArray(r[k])) for (const x of r[k] as unknown[]) visit(x, depth + 1);
    if (r.shim) visit(r.shim, depth + 1);
    const bunx = r.bunx as { path?: unknown } | undefined;
    if (bunx && typeof bunx.path === 'string') out.add(bunx.path);
    if (r.interpreter) visit(r.interpreter, depth + 1);
  };
  for (const p of programs) visit(p, 0);
  return [...out];
}
