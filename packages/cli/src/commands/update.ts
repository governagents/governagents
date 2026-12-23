/**
 * `governagents update [--check] [--json]` (and 5.1 "`update` rejects lower versions and expired manifests").
 * Loaded with `import()` from the dispatcher's command table.
 *
 * It replaces the user install (`~/.swayantra/bin/swayantra`) with the newest release of the channel
 * it came from, once the channel's manifest verifies with the keys compiled into this build and is
 * neither expired nor lower than what is installed, and once the downloaded binary hashes to the
 * manifest's sha256 for this target. The steps and every refusal are `src/release/update.ts`
 * (`runUpdate`).
 *
 *   --check   say what update would do; download no binary and change nothing
 *   --json    print the outcome as JSON: `{ update: 1, ok, action | reason, … }`
 *
 * A managed install (a root-owned binary, 5.7.2) refuses: MDM updates it. A Homebrew install refuses
 * with `brew upgrade governagents`. Run from a governed session it is denied by the hook
 * (`agent.self-tamper`, 2.2).
 *
 * On Windows it replaces `<LOCALAPPDATA>\Programs\SwaYantra\swayantra.exe` by renaming the running
 * file aside (`swayantra.exe.old-<version>`) and moving the checked download into place, after the Authenticode
 * check (`src/release/update-windows.ts`, `runWindowsUpdate`; the host is `src/release/update-windows-host.ts`,
 * loaded only on Windows). The managed install (`<ProgramFiles>\GovernAgents\`) refuses: the deployment
 * updates it.
 *
 * Exit 0 when the install is current, was updated or repaired, or (`--check`) an update is
 * available; 1 when update refuses; `'usage'` for words it does not know.
 */
import { homedir } from 'node:os';
import { existsSync } from 'node:fs';
import { currentAccount, loadHookConfig, MANAGED_CONFIG_PATH, userConfigFile } from '../hook/config';
import type { HookFetch } from '../hook/http-client';
import { daemonApi } from '../daemon/control-plane';
import { syncNativeCredentialConfigs } from '../writers/native-credentials';
import { platformFor } from '../platform/index';
import { migrateStateDir, type StateMigrationOutcome } from '../platform/state-dir';
import { RELEASE_MANIFEST_KEYS } from '../release/keys';
import { defaultUpdateFetch, runUpdate, type UpdateDeps, type UpdateOutcome } from '../release/update';
import { runWindowsUpdate, type WindowsUpdateDeps } from '../release/update-windows';
import { buildInfo } from '../version';

export interface UpdateCommandDeps {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The update's seams (tests); the defaults are this machine's. */
  update?: Partial<UpdateDeps>;
  brokerFetch?: HookFetch;
  /** The Windows update's seams (tests); on a Windows host the defaults are `windowsHostUpdateDeps()`. */
  windows?: WindowsUpdateDeps;
  /** How the Windows host is loaded (tests replace it): `windowsHostUpdateDeps()`, by dynamic import. */
  loadWindows?: () => Promise<WindowsUpdateDeps>;
  /** The state folder's move to `~/.governagents` (`migrateStateDir`), before an update that is not `--check`. Test seam. */
  migrateState?: (home: string) => StateMigrationOutcome;
}

/** Move the state folder over (rename and link); every failure is a warning on stderr, and the update carries on. */
function migrateStateFolder(home: string, migrate: (home: string) => StateMigrationOutcome, err: (text: string) => void): void {
  let outcome: StateMigrationOutcome;
  try { outcome = migrate(home); } catch (e) {
    err(`governagents update: warning: the state folder was not checked for a move (${e instanceof Error ? e.message : String(e)}); the update carries on`);
    return;
  }
  if (outcome.kind === 'migrated') err(`governagents update: moved ${outcome.from} to ${outcome.to}; ${outcome.from} is left as a link to it, so paths written earlier still work`);
  for (const w of outcome.warnings) err(`governagents update: warning: ${w}`);
}

const loadWindowsHost = async (): Promise<WindowsUpdateDeps> => (await import('../release/update-windows-host')).windowsHostUpdateDeps();

export function parseUpdateArgs(args: readonly string[]): { check: boolean; json: boolean } | null {
  let check = false;
  let json = false;
  for (const a of args) {
    if (a === '--check' && !check) { check = true; continue; }
    if (a === '--json' && !json) { json = true; continue; }
    return null;
  }
  return { check, json };
}

function line(o: UpdateOutcome): string {
  if (!o.ok) return `governagents update: refused: ${o.reason}: ${o.detail}${o.fix ? `\n  fix: ${o.fix}` : ''}`;
  switch (o.action) {
    case 'current': return `governagents update: ${o.binary} is the current ${o.channel} release, ${o.version}`;
    case 'available': return o.repair
      ? `governagents update: ${o.binary} does not match the released ${o.to} binary; governagents update reinstalls it`
      : `governagents update: ${o.to} is available on the ${o.channel} channel (installed: ${o.from}); run governagents update to install it`;
    case 'updated':
    case 'repaired': return `governagents update: ${o.action === 'repaired' ? `reinstalled the released ${o.to} binary over one that did not match it` : `updated from ${o.from} to ${o.to}`} (${o.channel}), ${o.binary}, sha256 ${o.sha256}${o.alias ? `, with ${o.alias}` : ''}. The hooks run it from their next call; run governagents doctor to check the install.${asideNote(o.aside ?? null, o.kept ?? [])}`;
  }
}

/** Where the previous Windows binary went, and whether it is still there. */
function asideNote(aside: string | null, kept: readonly string[]): string {
  if (!aside) return '';
  const left = kept.filter((k) => k.toLowerCase() === aside.toLowerCase()).length > 0;
  const others = kept.length - (left ? 1 : 0);
  const rest = others > 0 ? ` ${others} older .old-* file${others === 1 ? ' is' : 's are'} still in use too.` : '';
  // Said every time, because update cannot see the hooks that tried to start: the §3 rows decide what they met.
  const gap = ' A hook that started in the instant between the two renames found no file: Claude Code v2.1.295+, Grok Build (Cursor) and Copilot CLI blocked that call; ChatGPT (Codex), the VS Code Local harness and older Claude Code let it run unchecked.';
  return left
    ? ` The previous binary is ${aside} until nothing runs from it; a later governagents command deletes it.${rest}${gap}`
    : ` The previous binary (${aside}) was deleted.${rest}${gap}`;
}

export async function updateMain(args: readonly string[], deps: Partial<UpdateCommandDeps> = {}): Promise<number | 'usage'> {
  const out = deps.out ?? ((t: string) => process.stdout.write(`${t}\n`));
  const err = deps.err ?? ((t: string) => process.stderr.write(`${t}\n`));
  const flags = parseUpdateArgs(args);
  if (!flags) return 'usage';
  let platform;
  try { platform = deps.update?.platform ?? platformFor(); } catch (e) {
    err(`governagents update: refused: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
  // On Windows the running .exe is renamed aside, never overwritten (`runWindowsUpdate`). Its host (the bun:ffi layer, Windows PowerShell for the Authenticode check) loads only on a Windows host.
  const windowsHost = !!deps.windows || platform.os === 'win32';
  if (!flags.check && !(typeof process.geteuid === 'function' && process.geteuid() === 0 && !deps.update?.home)) {
    // `~/.swayantra` moves to `~/.governagents` (left as a link) before anything is read from it.
    const home = deps.update?.home ?? deps.windows?.home ?? (windowsHost && !deps.migrateState ? null : homedir());
    if (home) migrateStateFolder(home, deps.migrateState ?? migrateStateDir, err);
  }
  if (windowsHost) {
    let windows = deps.windows;
    if (!windows) {
      try {
        windows = await (deps.loadWindows ?? loadWindowsHost)();
      } catch (e) {
        const outcome: UpdateOutcome = { ok: false, reason: 'platform', detail: `the Windows platform layer did not load (${e instanceof Error ? e.message.slice(0, 200) : 'error'})` };
        if (flags.json) out(JSON.stringify({ update: 1, ...outcome }));
        else err(line(outcome));
        return 1;
      }
    }
    if (!flags.check && !deps.windows && !deps.migrateState) migrateStateFolder(windows.home, migrateStateDir, err);
    const outcome = await runWindowsUpdate(windows, { check: flags.check });
    if (outcome.ok && 'warnings' in outcome) for (const w of outcome.warnings ?? []) err(`governagents update: warning: ${w}`);
    if (flags.json) out(JSON.stringify({ update: 1, ...outcome }));
    else if (outcome.ok) out(line(outcome));
    else err(line(outcome));
    return outcome.ok ? 0 : 1;
  }
  const u: UpdateDeps = {
    home: homedir(),
    build: buildInfo(),
    execPath: process.execPath,
    keys: RELEASE_MANIFEST_KEYS,
    now: () => Date.now(),
    fetch: defaultUpdateFetch,
    euid: typeof process.geteuid === 'function' ? process.geteuid() : null,
    uid: typeof process.getuid === 'function' ? process.getuid() : null,
    ...deps.update,
    platform,
  };
  const outcome = await runUpdate(u, { check: flags.check });
  if (outcome.ok && 'warnings' in outcome) for (const w of outcome.warnings ?? []) err(`governagents update: warning: ${w}`);
  if (outcome.ok && !flags.check && outcome.action !== 'available') {
    if (existsSync(userConfigFile(u.home)) || existsSync(MANAGED_CONFIG_PATH)) {
      try {
        const current = currentAccount();
        const account = { name: current.ok ? current.account.name : 'local', uid: u.uid ?? process.getuid!(), home: u.home };
        const loaded = loadHookConfig(account);
        // Local mode has no workspace, so there are no provider profiles to refresh.
        if (loaded.ok || !loaded.local) {
          if (!loaded.ok) throw new Error(loaded.reason);
          const runtimes = Object.keys(loaded.config.runtimeAgents ?? {});
          await syncNativeCredentialConfigs({ mode: 'user', paths: { home: u.home, env: {} }, platform }, outcome.binary,
            runtimes.length ? runtimes : ['claude-code'], daemonApi({ loadConfig: () => loaded, fetch: deps.brokerFetch }));
        }
      } catch (e) {
        const detail = `binary update completed, but native provider configuration failed: ${e instanceof Error ? e.message : 'unknown error'}`;
        if (flags.json) out(JSON.stringify({ update: 1, ok: false, reason: 'client-config-refresh', detail, binary: outcome.binary }));
        else err(`governagents update: ${detail}`);
        return 1;
      }
    } else err('governagents update: native provider profiles not refreshed: this account has no hook configuration; run governagents init');
  }
  if (flags.json) out(JSON.stringify({ update: 1, ...outcome }));
  else if (outcome.ok) out(line(outcome));
  else err(line(outcome));
  return outcome.ok ? 0 : 1;
}
