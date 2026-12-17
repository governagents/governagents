/**
 * The daemon's automatic update (`src/daemon/auto-update.ts`), its restart on a replaced
 * binary, the proxy-aware update fetch (`src/release/update.ts` `updateFetchVia`) and the `auto-update` doctor check.
 * Fakes only: no network, no daemon, no binary is replaced.
 */
import { describe, expect, it } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import {
  AUTO_UPDATE_STATE_FILE,
  CLI_UPDATE_POLICY_DEFAULT,
  DAEMON_REPLACED_EXIT,
  firstDelayMs,
  nextDelayMs,
  parseAutoUpdateState,
  parseCliUpdatePolicy,
  realAutoUpdateFiles,
  runAutoUpdatePass,
  startAutoUpdate,
  startRestartWhenReplaced,
  type AutoUpdateDeps,
  type AutoUpdateState,
} from '../src/daemon/auto-update';
import { autoUpdate } from '../src/doctor/checks/auto-update';
import type { DoctorContext } from '../src/doctor/context';
import type { HookConfig } from '../src/hook/config';
import { defaultUpdateFetch, updateFetchVia } from '../src/release/update';

const CFG = { tenant: 'acme', origin: 'https://cp.example', agentId: 'a1', keyPath: '/k', proxy: 'http://proxy.corp:3128' } as unknown as HookConfig;
const NOW = Date.parse('2026-12-08T10:00:00Z');

const CURRENT = { update: 1, ok: true, action: 'current', version: '1.4.0', channel: 'stable', binary: '/b' };
const AVAILABLE = { update: 1, ok: true, action: 'available', from: '1.4.0', to: '1.5.0', channel: 'stable', binary: '/b', repair: false };
const REPAIR = { update: 1, ok: true, action: 'available', from: '1.4.0', to: '1.4.0', channel: 'stable', binary: '/b', repair: true };
const UPDATED = { update: 1, ok: true, action: 'updated', from: '1.4.0', to: '1.5.0', channel: 'stable', binary: '/b', sha256: 'f'.repeat(64), alias: null };
const MANAGED = { update: 1, ok: false, reason: 'managed', detail: 'device management updates it' };
const UNREACHABLE = { update: 1, ok: false, reason: 'unreachable', detail: 'the install site did not answer', fix: 'check the network' };

interface Fake extends AutoUpdateDeps { calls: Array<{ args: string[]; cfg: HookConfig | null }>; logs: string[]; files: Map<string, string> }

function fake(o: {
  policy?: { status: number; text: string } | Error;
  config?: boolean;
  replies?: Array<Record<string, unknown> | null | Error>;
  saved?: AutoUpdateState;
  writeFails?: boolean;
} = {}): Fake {
  const files = new Map<string, string>();
  if (o.saved) files.set('/h/.governagents/auto-update.json', JSON.stringify(o.saved));
  const replies = [...(o.replies ?? [CURRENT])];
  const calls: Fake['calls'] = [];
  const logs: string[] = [];
  return {
    stateFile: '/h/.governagents/auto-update.json',
    loadConfig: () => (o.config === false ? { ok: false, reason: 'no hook configuration' } : { ok: true, config: CFG }),
    fetchPolicy: async () => {
      const p = o.policy ?? { status: 200, text: JSON.stringify({ mode: 'auto', checkEveryHours: 6 }) };
      if (p instanceof Error) throw p;
      return p;
    },
    update: async (args, cfg) => {
      calls.push({ args, cfg });
      const r = replies.length > 1 ? replies.shift()! : replies[0]!;
      if (r instanceof Error) throw r;
      return r;
    },
    readFile: (p) => files.get(p) ?? null,
    writeFile: (p, c) => { if (o.writeFails) throw new Error('read-only'); files.set(p, c); },
    now: () => NOW,
    log: (l) => logs.push(l),
    calls,
    logs,
    files,
  };
}

const saved = (d: Fake) => parseAutoUpdateState(d.files.get(d.stateFile) ?? null);

describe('the workspace policy', () => {
  it('parses a mode and an interval within bounds, and nothing else', () => {
    expect(parseCliUpdatePolicy({ mode: 'auto', checkEveryHours: 6 })).toEqual({ mode: 'auto', checkEveryHours: 6 });
    expect(parseCliUpdatePolicy({ mode: 'notify', checkEveryHours: 1 })).toEqual({ mode: 'notify', checkEveryHours: 1 });
    expect(parseCliUpdatePolicy({ mode: 'off', checkEveryHours: 168 })).toEqual({ mode: 'off', checkEveryHours: 168 });
    for (const bad of [null, 'auto', {}, { mode: 'always', checkEveryHours: 6 }, { mode: 'auto', checkEveryHours: 0 }, { mode: 'auto', checkEveryHours: 169 }, { mode: 'auto', checkEveryHours: 1.5 }, { mode: 'auto', checkEveryHours: '6' }]) {
      expect(parseCliUpdatePolicy(bad)).toBeNull();
    }
  });

  it('defaults to auto every 6 hours, as the server does', () => {
    expect(CLI_UPDATE_POLICY_DEFAULT).toEqual({ mode: 'auto', checkEveryHours: 6 });
  });

  it('spreads the first pass over 2 to 5 minutes and the next by 10% either way', () => {
    expect(firstDelayMs(() => 0)).toBe(120_000);
    expect(firstDelayMs(() => 1)).toBe(300_000);
    expect(nextDelayMs({ mode: 'auto', checkEveryHours: 6 }, () => 0)).toBe(Math.round(6 * 3_600_000 * 0.9));
    expect(nextDelayMs({ mode: 'auto', checkEveryHours: 6 }, () => 1)).toBe(Math.round(6 * 3_600_000 * 1.1));
  });
});

describe('one automatic update pass', () => {
  it('auto, current: checks only, records the version, and saves the policy the workspace sent', async () => {
    const d = fake();
    const s = await runAutoUpdatePass(d);
    expect(d.calls.map((c) => c.args)).toEqual([['--check', '--json']]);
    expect(d.calls[0]!.cfg).toBe(CFG);
    expect(s.policy).toMatchObject({ mode: 'auto', checkEveryHours: 6, source: 'server', at: '2026-12-08T10:00:00.000Z' });
    expect(s.last).toEqual({ at: '2026-12-08T10:00:00.000Z', result: 'current', version: '1.4.0', channel: 'stable' });
    expect(saved(d)).toEqual(s);
    expect(d.logs).toEqual([]);
  });

  it('auto, available: installs it with the same checks and says the daemon restarts once idle', async () => {
    const d = fake({ replies: [AVAILABLE, UPDATED] });
    const s = await runAutoUpdatePass(d);
    expect(d.calls.map((c) => c.args)).toEqual([['--check', '--json'], ['--json']]);
    expect(s.last).toMatchObject({ result: 'updated', from: '1.4.0', to: '1.5.0', channel: 'stable' });
    expect(d.logs.join('\n')).toContain('updated from 1.4.0 to 1.5.0 (stable); the daemon restarts on it once idle');
  });

  it('auto, available but the install is refused: recorded with the reason and its fix, said once', async () => {
    const d = fake({ replies: [AVAILABLE, UNREACHABLE, AVAILABLE, UNREACHABLE] });
    const once = new (await import('../src/daemon/auto-update')).OnceLog(d.log);
    const s = await runAutoUpdatePass(d, once);
    await runAutoUpdatePass(d, once);
    expect(s.last).toMatchObject({ result: 'refused', reason: 'unreachable', detail: 'the install site did not answer', fix: 'check the network' });
    expect(d.logs.filter((l) => l.includes('refused (unreachable'))).toHaveLength(1);
  });

  it('notify: only checks, records what is available and says so once per version', async () => {
    const d = fake({ policy: { status: 200, text: JSON.stringify({ mode: 'notify', checkEveryHours: 12 }) }, replies: [AVAILABLE] });
    const once = new (await import('../src/daemon/auto-update')).OnceLog(d.log);
    const s = await runAutoUpdatePass(d, once);
    await runAutoUpdatePass(d, once);
    expect(d.calls.map((c) => c.args)).toEqual([['--check', '--json'], ['--check', '--json']]);
    expect(s.policy).toMatchObject({ mode: 'notify', checkEveryHours: 12 });
    expect(s.last).toMatchObject({ result: 'available', from: '1.4.0', to: '1.5.0' });
    expect(d.logs.filter((l) => l.includes('1.5.0 is available'))).toHaveLength(1);
  });

  it('off: runs nothing and records that', async () => {
    const d = fake({ policy: { status: 200, text: JSON.stringify({ mode: 'off', checkEveryHours: 6 }) } });
    const s = await runAutoUpdatePass(d);
    expect(d.calls).toEqual([]);
    expect(s.last).toMatchObject({ result: 'off' });
    expect(d.logs.join('\n')).toContain('automatic updates are off for this workspace');
  });

  it('a binary that does not match its release is reported, never overwritten', async () => {
    const d = fake({ replies: [REPAIR] });
    const s = await runAutoUpdatePass(d);
    expect(d.calls.map((c) => c.args)).toEqual([['--check', '--json']]);
    expect(s.last).toMatchObject({ result: 'repair-needed', version: '1.4.0' });
    expect(d.logs.join('\n')).toContain('does not match the released 1.4.0, so it is left as it is');
  });

  it('a managed install: refused before anything is fetched, said once, the machine keeps its version', async () => {
    const d = fake({ replies: [MANAGED] });
    const once = new (await import('../src/daemon/auto-update')).OnceLog(d.log);
    const s = await runAutoUpdatePass(d, once);
    await runAutoUpdatePass(d, once);
    expect(s.last).toMatchObject({ result: 'refused', reason: 'managed' });
    expect(d.logs).toHaveLength(1);
    expect(d.logs[0]).toContain('another tool keeps this binary current');
  });

  it('the workspace cannot be asked: the last answer holds, else the default', async () => {
    const before: AutoUpdateState = { v: 1, policy: { mode: 'notify', checkEveryHours: 24, source: 'server', at: '2026-12-01T00:00:00Z' }, last: null };
    const kept = fake({ policy: new Error('connect ECONNREFUSED'), saved: before, replies: [CURRENT] });
    const a = await runAutoUpdatePass(kept);
    expect(a.policy).toMatchObject({ mode: 'notify', checkEveryHours: 24, source: 'saved' });
    expect(kept.logs.join('\n')).toContain('ECONNREFUSED');

    const fresh = fake({ policy: { status: 404, text: '{"error":"not-found"}' } });
    const b = await runAutoUpdatePass(fresh);
    expect(b.policy).toMatchObject({ mode: 'auto', checkEveryHours: 6, source: 'default' });
    expect(fresh.logs.join('\n')).toContain('answered 404');

    const garbled = fake({ policy: { status: 200, text: '{"mode":"sometimes"}' } });
    expect((await runAutoUpdatePass(garbled)).policy.source).toBe('default');
  });

  it('not enrolled on this account: the default, and update runs without a proxy', async () => {
    const d = fake({ config: false });
    const s = await runAutoUpdatePass(d);
    expect(s.policy.source).toBe('default');
    expect(d.calls[0]!.cfg).toBeNull();
  });

  it('never throws: an update that throws or prints nothing, and a state file that cannot be written', async () => {
    const thrown = fake({ replies: [new Error('kaput')] });
    expect((await runAutoUpdatePass(thrown)).last).toMatchObject({ result: 'failed', detail: 'kaput' });
    const silent = fake({ replies: [null] });
    expect((await runAutoUpdatePass(silent)).last).toMatchObject({ result: 'failed', detail: 'governagents update printed no result' });
    const readOnly = fake({ writeFails: true });
    expect((await runAutoUpdatePass(readOnly)).last).toMatchObject({ result: 'current' });
    expect(readOnly.logs.join('\n')).toContain('could not save');
  });

  it('the loop runs a pass, schedules the next from the policy, and stops', async () => {
    const d = fake();
    const stop = startAutoUpdate(d, { firstDelayMs: 1, random: () => 0.5 });
    for (let i = 0; i < 50 && d.calls.length === 0; i++) await new Promise((r) => setTimeout(r, 5));
    stop();
    expect(d.calls.length).toBe(1);
    expect(saved(d)?.last?.result).toBe('current');
  });
});

describe('the state file', () => {
  it('is written 0600 by rename and read back', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'ga-auto-update-'));
    try {
      const f = path.join(dir, 'state', AUTO_UPDATE_STATE_FILE);
      realAutoUpdateFiles.writeFile(f, '{"v":1}\n');
      expect(realAutoUpdateFiles.readFile(f)).toBe('{"v":1}\n');
      if (process.platform !== 'win32') expect(statSync(f).mode & 0o777).toBe(0o600);
      expect(readFileSync(f, 'utf8')).toBe('{"v":1}\n');
      expect(realAutoUpdateFiles.readFile(path.join(dir, 'none.json'))).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a state that does not parse is no state', () => {
    expect(parseAutoUpdateState(null)).toBeNull();
    expect(parseAutoUpdateState('not json')).toBeNull();
    expect(parseAutoUpdateState('{"v":2}')).toBeNull();
    expect(parseAutoUpdateState(JSON.stringify({ v: 1, policy: { mode: 'auto', checkEveryHours: 0 }, last: null }))).toBeNull();
  });
});

describe('the restart on a replaced binary', () => {
  const id = (ino: number) => ({ dev: 1, ino, size: 100, mtimeMs: 5 });

  it('waits while the binary is the one it started from', () => {
    const exits: number[] = [];
    const w = startRestartWhenReplaced({ execPath: '/b', idle: () => true, exit: (c) => exits.push(c), log: () => {}, everyMs: 0, stat: () => id(1) });
    expect(w.check()).toBe(false);
    expect(exits).toEqual([]);
  });

  it('a replaced binary: waits while busy (said once), then exits 75 once idle, and only once', () => {
    let ino = 1;
    let idle = false;
    const exits: number[] = [];
    const logs: string[] = [];
    const w = startRestartWhenReplaced({ execPath: '/b', idle: () => idle, exit: (c) => exits.push(c), log: (l) => logs.push(l), everyMs: 0, stat: () => id(ino) });
    ino = 2;
    expect(w.check()).toBe(false);
    expect(w.check()).toBe(false);
    expect(logs.filter((l) => l.includes('once it holds no lease'))).toHaveLength(1);
    idle = true;
    expect(w.check()).toBe(true);
    expect(exits).toEqual([DAEMON_REPLACED_EXIT]);
    expect(w.check()).toBe(false);
    expect(exits).toHaveLength(1);
  });

  it('a missing binary is never a reason to exit (the service could not start again)', () => {
    let gone = false;
    const exits: number[] = [];
    const w = startRestartWhenReplaced({ execPath: '/b', idle: () => true, exit: (c) => exits.push(c), log: () => {}, everyMs: 0, stat: () => { if (gone) throw new Error('ENOENT'); return id(1); } });
    gone = true;
    expect(w.check()).toBe(false);
    expect(exits).toEqual([]);
  });

  it('an idle check that throws counts as busy', () => {
    let ino = 1;
    const exits: number[] = [];
    const w = startRestartWhenReplaced({ execPath: '/b', idle: () => { throw new Error('x'); }, exit: (c) => exits.push(c), log: () => {}, everyMs: 0, stat: () => id(ino) });
    ino = 3;
    expect(w.check()).toBe(false);
    expect(exits).toEqual([]);
  });
});

describe('the update fetch through the hook configuration proxy', () => {
  it('no proxy is the default fetch; a proxy is passed to Bun fetch, https only', async () => {
    expect(updateFetchVia(null)).toBe(defaultUpdateFetch);
    expect(updateFetchVia(undefined)).toBe(defaultUpdateFetch);
    const via = updateFetchVia('http://proxy.corp:3128');
    await expect(via('http://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).rejects.toThrow(/not an https url/);
    const real = globalThis.fetch;
    let seen: Record<string, unknown> | null = null;
    try {
      globalThis.fetch = (async (_u: string, init: Record<string, unknown>) => { seen = init; return new Response('ok'); }) as unknown as typeof fetch;
      expect((await via('https://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 })).body.toString()).toBe('ok');
      expect(seen!.proxy).toBe('http://proxy.corp:3128');
      await defaultUpdateFetch('https://get.example.invalid/x', { maxBytes: 10, timeoutMs: 1000 });
      expect(seen!.proxy).toBeUndefined();
    } finally {
      globalThis.fetch = real;
    }
  });
});

describe('doctor: auto-update', () => {
  const HOME = '/nonexistent-ga-home';
  const FILE = path.posix.join(HOME, '.governagents', AUTO_UPDATE_STATE_FILE);
  const ctx = (text: string | null, now = NOW) => ({
    paths: { home: HOME, env: {} },
    fs: { readFile: (p: string) => { if (p === FILE && text !== null) return text; throw new Error('ENOENT'); } },
    now: () => now,
  }) as unknown as DoctorContext;
  const state = (last: AutoUpdateState['last'], policy: Partial<AutoUpdateState['policy']> = {}) => JSON.stringify({ v: 1, policy: { mode: 'auto', checkEveryHours: 6, source: 'server', at: '2026-12-08T09:00:00Z', ...policy }, last });
  const at = '2026-12-08T09:00:00.000Z';

  it('sends nothing and is never a fail', () => {
    expect(autoUpdate.network).toBe('none');
  });

  it('no check yet is ok', async () => {
    const [f] = await autoUpdate.run(ctx(null));
    expect(f).toMatchObject({ status: 'ok' });
    expect(f!.message).toContain('no automatic update check has run');
  });

  it('current, updated, off and a managed install are ok', async () => {
    expect((await autoUpdate.run(ctx(state({ at, result: 'current', version: '1.4.0', channel: 'stable' }))))[0]).toMatchObject({ status: 'ok' });
    const updated = (await autoUpdate.run(ctx(state({ at, result: 'updated', from: '1.4.0', to: '1.5.0' }))))[0]!;
    expect(updated.status).toBe('ok');
    expect(updated.message).toContain('updated from 1.4.0 to 1.5.0');
    const off = (await autoUpdate.run(ctx(state({ at, result: 'off' }, { mode: 'off' }))))[0]!;
    expect(off.status).toBe('ok');
    expect(off.message).toContain('automatic updates: off');
    const managed = (await autoUpdate.run(ctx(state({ at, result: 'refused', reason: 'managed' }))))[0]!;
    expect(managed.status).toBe('ok');
    expect(managed.message).toContain('device management keeps');
  });

  it('available under notify, a binary that needs a repair, another refusal and a failure warn, with a fix', async () => {
    for (const last of [
      { at, result: 'available' as const, from: '1.4.0', to: '1.5.0' },
      { at, result: 'repair-needed' as const, version: '1.4.0' },
      { at, result: 'refused' as const, reason: 'unreachable', detail: 'no answer', fix: 'check the network' },
      { at, result: 'failed' as const, detail: 'kaput' },
    ]) {
      const [f] = await autoUpdate.run(ctx(state(last, { mode: 'notify' })));
      expect(f!.status).toBe('warn');
      expect(f!.fix).toBeTruthy();
    }
  });

  it('a last check much older than the interval warns that the daemon may not be running', async () => {
    const findings = await autoUpdate.run(ctx(state({ at, result: 'current', version: '1.4.0', channel: 'stable' }), NOW + 3 * 24 * 3_600_000));
    expect(findings[0]).toMatchObject({ status: 'warn' });
    expect(findings[0]!.message).toContain('may not be running');
    expect(findings[1]).toMatchObject({ status: 'ok' });
  });

  it('says where the policy came from', async () => {
    const [f] = await autoUpdate.run(ctx(state({ at, result: 'current', version: '1.4.0', channel: 'stable' }, { source: 'default' })));
    expect(f!.message).toContain('the workspace could not be asked');
  });
});
