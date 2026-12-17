/**
 * `governagentsd` keeps the command-line tool current
 * (`docs/dev/cli-self-update.md`). The desktop agent's auto-update pattern, reused for the CLI and its daemon:
 *
 *   - The user daemon checks a few minutes after it starts (2 to 5, spread so a fleet does not check at once), then
 *     every `checkEveryHours` (each machine adds up to 10% either way).
 *   - Each pass asks the workspace how it wants updates (`GET /t/:tenant/agent/cli-updates`, signed by the agent key):
 *     `auto` (the default), `notify` or `off`, and how often. When the control plane cannot be asked (offline, not
 *     enrolled, an older server), the last answer kept in `~/.governagents/auto-update.json` holds, else the default.
 *   - `auto`: `governagents update --check`; when a newer signed release of the machine's channel is out it runs
 *     `governagents update` in this process (the same checks: signed manifest, no lower version, the binary's signed
 *     hash, the lock). A binary that is the current version but does not match its release is not overwritten here:
 *     `governagents doctor` reports it and `governagents update` reinstalls it by hand. `notify`: only the check, kept
 *     for `doctor`. `off`: nothing.
 *   - Where another tool owns the binary (device management's managed install, Homebrew, a run from source) update
 *     refuses before it fetches anything; that is said once in the daemon's log and the machine keeps its version.
 *   - Every failure is logged (once per distinct reason) and the next pass tries again. Nothing here blocks an agent,
 *     a hook or a credential lease.
 *
 * `startRestartWhenReplaced` is the other half: when the daemon's own binary is replaced (by this updater, by
 * `governagents update`, or by device management), the daemon exits with `DAEMON_REPLACED_EXIT` once it holds no
 * lease and no client is connected, and launchd (`KeepAlive`) or systemd (`Restart=on-failure`) starts it again on
 * the new binary. A binary that is missing is never a reason to exit: the service could not start again.
 *
 * Open source (`packages/cli`): local files, the install site and the account's own control plane.
 */
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import type { ConfigResult, HookConfig } from '../hook/config';

export const CLI_UPDATE_MODES = ['auto', 'notify', 'off'] as const;
export type CliUpdateMode = (typeof CLI_UPDATE_MODES)[number];
export interface CliUpdatePolicy { mode: CliUpdateMode; checkEveryHours: number }
/** The server's default (`packages/tenant/src/cli-updates.ts`), used until a workspace answer is known. */
export const CLI_UPDATE_POLICY_DEFAULT: Readonly<CliUpdatePolicy> = Object.freeze({ mode: 'auto', checkEveryHours: 6 });
export const CHECK_EVERY_HOURS_BOUNDS = Object.freeze({ min: 1, max: 168 });
/** The state file beside the account's other state (`stateFile(home, AUTO_UPDATE_STATE_FILE)`). */
export const AUTO_UPDATE_STATE_FILE = 'auto-update.json';
/** The daemon's exit code when it restarts on a replaced binary (EX_TEMPFAIL: the service manager starts it again). */
export const DAEMON_REPLACED_EXIT = 75;
/** How often the daemon looks at its own binary. */
export const REPLACED_CHECK_MS = 60_000;
/** Refusals that mean another tool owns the binary: said once, never a problem. */
export const OWNED_ELSEWHERE_REASONS: readonly string[] = Object.freeze(['managed', 'homebrew', 'not-compiled']);

/** The policy in a reply or a saved file, or null when it is not one. */
export function parseCliUpdatePolicy(raw: unknown): CliUpdatePolicy | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  const mode = CLI_UPDATE_MODES.find((m) => m === r.mode);
  const hours = r.checkEveryHours;
  if (!mode || typeof hours !== 'number' || !Number.isInteger(hours) || hours < CHECK_EVERY_HOURS_BOUNDS.min || hours > CHECK_EVERY_HOURS_BOUNDS.max) return null;
  return { mode, checkEveryHours: hours };
}

export type PassResult = 'current' | 'available' | 'updated' | 'repair-needed' | 'refused' | 'failed' | 'off';

export interface AutoUpdateState {
  v: 1;
  /** The policy the last pass used, and where it came from. */
  policy: CliUpdatePolicy & { source: 'server' | 'saved' | 'default'; at: string };
  /** What the last pass found. */
  last: { at: string; result: PassResult; version?: string; channel?: string; from?: string; to?: string; reason?: string; detail?: string; fix?: string } | null;
}

/** The saved state, or null when there is none or it does not parse. */
export function parseAutoUpdateState(text: string | null): AutoUpdateState | null {
  if (!text) return null;
  try {
    const v = JSON.parse(text) as AutoUpdateState;
    if (!v || v.v !== 1 || !v.policy || !parseCliUpdatePolicy(v.policy)) return null;
    return v;
  } catch {
    return null;
  }
}

/** `governagents update [--check] --json` run in this process: its JSON line (null when it printed none). */
export type UpdateRunner = (args: string[], cfg: HookConfig | null) => Promise<Record<string, unknown> | null>;

export interface AutoUpdateDeps {
  /** The account's state file (`stateFile(home, AUTO_UPDATE_STATE_FILE)`). */
  stateFile: string;
  loadConfig: () => ConfigResult;
  /** The signed `GET /agent/cli-updates` (`signedCall`). */
  fetchPolicy: (cfg: HookConfig) => Promise<{ status: number; text: string }>;
  update: UpdateRunner;
  readFile: (p: string) => string | null;
  writeFile: (p: string, content: string) => void;
  now: () => number;
  log: (line: string) => void;
}

/** Remembers what was logged, so a reason that does not change is said once per daemon run. */
export class OnceLog {
  private readonly said = new Set<string>();
  constructor(private readonly log: (line: string) => void) {}
  say(key: string, line: string): void {
    if (this.said.has(key)) return;
    this.said.add(key);
    this.log(line);
  }
  /** A reason has cleared: the next time it comes back it is said again. */
  forget(prefix: string): void {
    for (const k of [...this.said]) if (k.startsWith(prefix)) this.said.delete(k);
  }
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v.slice(0, 500) : undefined);

/** The workspace's policy: the control plane's answer, else the saved one, else the default. Never throws. */
export async function resolvePolicy(deps: AutoUpdateDeps, saved: AutoUpdateState | null, once: OnceLog): Promise<{ policy: CliUpdatePolicy; source: 'server' | 'saved' | 'default'; cfg: HookConfig | null }> {
  const fallback = (why: string, cfg: HookConfig | null) => {
    once.say(`policy:${why}`, `automatic updates: could not ask the workspace how to update (${why}); using ${saved ? 'the last answer' : 'the default'}`);
    return saved ? { policy: { mode: saved.policy.mode, checkEveryHours: saved.policy.checkEveryHours }, source: 'saved' as const, cfg } : { policy: { ...CLI_UPDATE_POLICY_DEFAULT }, source: 'default' as const, cfg };
  };
  let cfg: HookConfig | null = null;
  try {
    const loaded = deps.loadConfig();
    if (!loaded.ok) return fallback('not enrolled on this account', null);
    cfg = loaded.config;
  } catch (e) {
    return fallback(e instanceof Error ? e.message.slice(0, 200) : 'the configuration did not load', null);
  }
  try {
    const r = await deps.fetchPolicy(cfg);
    if (r.status !== 200) return fallback(`the control plane answered ${r.status}`, cfg);
    const policy = parseCliUpdatePolicy(JSON.parse(r.text));
    if (!policy) return fallback('the answer was not a policy', cfg);
    once.forget('policy:');
    return { policy, source: 'server', cfg };
  } catch (e) {
    return fallback(e instanceof Error ? e.message.slice(0, 200) : 'the request failed', cfg);
  }
}

/** One pass. Never throws; the state file is written when it can be. */
export async function runAutoUpdatePass(deps: AutoUpdateDeps, once: OnceLog = new OnceLog(deps.log)): Promise<AutoUpdateState> {
  const saved = parseAutoUpdateState(safe(() => deps.readFile(deps.stateFile), null));
  const at = new Date(deps.now()).toISOString();
  const { policy, source, cfg } = await resolvePolicy(deps, saved, once);
  const state: AutoUpdateState = { v: 1, policy: { ...policy, source, at }, last: null };
  const record = (last: NonNullable<AutoUpdateState['last']>) => { state.last = last; };
  try {
    if (policy.mode === 'off') {
      once.say('off', 'automatic updates are off for this workspace; governagents update installs a newer release by hand');
      record({ at, result: 'off' });
    } else {
      once.forget('off');
      const check = await deps.update(['--check', '--json'], cfg);
      const outcome = interpret(check);
      if (outcome.result === 'available' && policy.mode === 'auto') {
        const done = interpret(await deps.update(['--json'], cfg));
        if (done.result === 'updated') deps.log(`automatic updates: updated from ${done.from} to ${done.to} (${done.channel}); the daemon restarts on it once idle`);
        else note(once, done);
        record({ at, ...done });
      } else {
        if (outcome.result === 'available') once.say(`available:${outcome.to}`, `automatic updates: ${outcome.to} is available on the ${outcome.channel} channel (installed: ${outcome.from}); this workspace only notifies, so run governagents update to install it`);
        else note(once, outcome);
        record({ at, ...outcome });
      }
    }
  } catch (e) {
    record({ at, result: 'failed', detail: e instanceof Error ? e.message.slice(0, 300) : 'unknown error' });
    once.say(`failed:${state.last!.detail}`, `automatic updates: the check failed (${state.last!.detail}); the next pass tries again`);
  }
  try { deps.writeFile(deps.stateFile, `${JSON.stringify(state, null, 2)}\n`); }
  catch (e) { once.say('state-write', `automatic updates: could not save ${deps.stateFile} (${e instanceof Error ? e.message.slice(0, 200) : 'error'}); doctor will not see the last check`); }
  return state;
}

function safe<T>(f: () => T, fallback: T): T {
  try { return f(); } catch { return fallback; }
}

type Interpreted = Omit<NonNullable<AutoUpdateState['last']>, 'at'>;

/** What `update --json` printed, as a pass result. */
function interpret(json: Record<string, unknown> | null): Interpreted {
  if (!json || json.update !== 1) return { result: 'failed', detail: 'governagents update printed no result' };
  if (json.ok !== true) {
    const reason = str(json.reason) ?? 'unknown';
    return { result: 'refused', reason, ...(str(json.detail) ? { detail: str(json.detail) } : {}), ...(str(json.fix) ? { fix: str(json.fix) } : {}) };
  }
  const channel = str(json.channel);
  switch (json.action) {
    case 'current': return { result: 'current', ...(str(json.version) ? { version: str(json.version) } : {}), ...(channel ? { channel } : {}) };
    case 'available': return json.repair === true
      ? { result: 'repair-needed', ...(str(json.to) ? { version: str(json.to) } : {}), ...(channel ? { channel } : {}) }
      : { result: 'available', from: str(json.from), to: str(json.to), ...(channel ? { channel } : {}) };
    case 'updated':
    case 'repaired': return { result: 'updated', from: str(json.from), to: str(json.to), ...(channel ? { channel } : {}) };
    default: return { result: 'failed', detail: `governagents update printed an action this daemon does not know (${String(json.action).slice(0, 40)})` };
  }
}

function note(once: OnceLog, o: Interpreted): void {
  if (o.result === 'current') { once.forget('refused:'); once.forget('failed:'); return; }
  if (o.result === 'repair-needed') { once.say(`repair:${o.version}`, `automatic updates: the installed binary does not match the released ${o.version}, so it is left as it is; governagents doctor says why, and governagents update reinstalls it`); return; }
  if (o.result === 'refused') {
    const why = OWNED_ELSEWHERE_REASONS.includes(o.reason ?? '') ? 'another tool keeps this binary current, so the daemon leaves it' : 'the next pass tries again';
    once.say(`refused:${o.reason}`, `automatic updates: governagents update refused (${o.reason}${o.detail ? `: ${o.detail}` : ''}); ${why}`);
    return;
  }
  if (o.result === 'failed') once.say(`failed:${o.detail}`, `automatic updates: ${o.detail}; the next pass tries again`);
}

/** Milliseconds to the next pass: the interval, spread by up to 10% either way. */
export function nextDelayMs(policy: CliUpdatePolicy, random: () => number = Math.random): number {
  return Math.round(policy.checkEveryHours * 3_600_000 * (0.9 + 0.2 * random()));
}

/** Milliseconds to the first pass after the daemon starts: 2 to 5 minutes. */
export function firstDelayMs(random: () => number = Math.random): number {
  return Math.round(120_000 + 180_000 * random());
}

/**
 * Start the loop. Returns its stop function. Each pass schedules the next from the policy it used, so a workspace's
 * new interval applies from the following pass.
 */
export function startAutoUpdate(deps: AutoUpdateDeps, opts: { random?: () => number; firstDelayMs?: number } = {}): () => void {
  const random = opts.random ?? Math.random;
  const once = new OnceLog(deps.log);
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  const schedule = (ms: number) => {
    if (stopped) return;
    timer = setTimeout(() => void tick(), ms);
    (timer as { unref?: () => void }).unref?.();
  };
  const tick = async () => {
    let policy: CliUpdatePolicy = { ...CLI_UPDATE_POLICY_DEFAULT };
    try {
      const state = await runAutoUpdatePass(deps, once);
      policy = state.policy;
    } catch (e) {
      once.say('pass', `automatic updates: the pass failed (${e instanceof Error ? e.message.slice(0, 200) : 'error'}); the next one tries again`);
    } finally {
      schedule(nextDelayMs(policy, random));
    }
  };
  schedule(opts.firstDelayMs ?? firstDelayMs(random));
  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
  };
}

/** A file's identity: a replaced file (a rename into place) has a new inode, size or time. */
export interface BinaryIdentity { dev: number; ino: number; size: number; mtimeMs: number }

export function binaryIdentity(p: string, stat: (p: string) => { dev: number; ino: number; size: number; mtimeMs: number } = statSync): BinaryIdentity | null {
  try {
    const s = stat(p);
    return { dev: s.dev, ino: s.ino, size: s.size, mtimeMs: s.mtimeMs };
  } catch {
    return null;
  }
}

const sameIdentity = (a: BinaryIdentity, b: BinaryIdentity) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs;

/**
 * Watch the daemon's binary. When the file at `execPath` is a different file than the one this process started from,
 * and the daemon is idle, call `exit(DAEMON_REPLACED_EXIT)`. Returns `check` (the timer runs it; tests too) and `stop`.
 */
export function startRestartWhenReplaced(opts: {
  execPath: string;
  idle: () => boolean;
  exit: (code: number) => void;
  log: (line: string) => void;
  everyMs?: number;
  stat?: (p: string) => { dev: number; ino: number; size: number; mtimeMs: number };
}): { check: () => boolean; stop: () => void } {
  const started = binaryIdentity(opts.execPath, opts.stat);
  const once = new OnceLog(opts.log);
  let done = false;
  const check = (): boolean => {
    if (done || !started) return false;
    const now = binaryIdentity(opts.execPath, opts.stat);
    if (!now) { once.say('missing', `${opts.execPath} is missing; the daemon keeps running on the binary it started from`); return false; }
    if (sameIdentity(now, started)) return false;
    let idle = false;
    try { idle = opts.idle(); } catch { idle = false; }
    if (!idle) { once.say('busy', `${opts.execPath} was replaced; the daemon restarts on it once it holds no lease and no client is connected`); return false; }
    done = true;
    opts.log(`${opts.execPath} was replaced; restarting on the new binary`);
    opts.exit(DAEMON_REPLACED_EXIT);
    return true;
  };
  const every = opts.everyMs ?? REPLACED_CHECK_MS;
  const timer = every > 0 ? setInterval(check, every) : null;
  (timer as { unref?: () => void } | null)?.unref?.();
  return { check, stop: () => { done = true; if (timer) clearInterval(timer); } };
}

/** The state file's reads and writes: the file is the account's (0600), replaced by rename. */
export const realAutoUpdateFiles = {
  readFile: (p: string): string | null => {
    try { return readFileSync(p, 'utf8'); } catch { return null; }
  },
  writeFile: (p: string, content: string): void => {
    mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
    const tmp = path.join(path.dirname(p), `.${path.basename(p)}.${process.pid}.${Date.now()}.tmp`);
    try {
      const fd = openSync(tmp, 'wx', 0o600);
      try { writeSync(fd, content); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, p);
    } finally {
      rmSync(tmp, { force: true });
    }
  },
};

/**
 * The real seams: the account's state file, the signed policy request and `updateMain` in this process, through the
 * hook configuration's proxy. Loaded with `import()` so this module stays light for its tests.
 */
export function realAutoUpdateDeps(o: { stateFile: string; loadConfig: () => ConfigResult; log: (line: string) => void }): AutoUpdateDeps {
  return {
    stateFile: o.stateFile,
    loadConfig: o.loadConfig,
    fetchPolicy: async (cfg) => {
      const { signedCall, defaultRulesDeps } = await import('../rules/sync');
      const d = defaultRulesDeps();
      return signedCall({ readKey: d.readKey, fs: d.fs }, cfg, 'GET', 'cli-updates', null);
    },
    update: async (args, cfg) => {
      const [{ updateMain }, { updateFetchVia }] = await Promise.all([import('../commands/update'), import('../release/update')]);
      const fetch = updateFetchVia(cfg?.proxy ?? null);
      const lines: string[] = [];
      await updateMain(args, {
        out: (t) => lines.push(t),
        err: (t) => o.log(`automatic updates: ${t.replace(/^governagents update: /, '')}`),
        update: { fetch },
        loadWindows: async () => (await import('../release/update-windows-host')).windowsHostUpdateDeps({ fetch }),
      });
      const json = [...lines].reverse().find((l) => l.startsWith('{'));
      return json ? (JSON.parse(json) as Record<string, unknown>) : null;
    },
    ...realAutoUpdateFiles,
    now: () => Date.now(),
    log: o.log,
  };
}
