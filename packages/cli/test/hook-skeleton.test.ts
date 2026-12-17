/**
 * `governagents hook <runtime> --timeout <s>`, the skeleton
 * and its refusals since 1.4.
 *
 * Every refusal prints the §3 deny recipe: exactly one JSON object on stdout
 * (the runtime's deny, no extra keys, a non-empty reason), the reason on
 * stderr, exit 2. Since 1.4 a payload the adapter cannot read is refused as
 * such, and a readable one without a configuration is "not configured". The
 * spawn tests run the dispatcher from source (`bun bin/governagents.ts`, with
 * the test overrides pointing the configuration at files that do not exist,
 * so this machine's own config never matters); `build-bin.test.ts` runs the
 * same cases on the compiled binary, and `hook-spawn.test.ts` the configured
 * paths. The in-process tests drive `runHook` with fake I/O for the deadline
 * and the argument rules.
 */
import { describe, expect, it } from 'bun:test';
import { denyRecipe as connectorsDenyRecipe } from '../../connectors/src/deny-recipe';
import type { HookConfig } from '../src/hook/config';
import { DENY_RUNTIMES, FALLBACK_DENY_REASON, denyJson, denyRecipe } from '../src/hook/deny';
import {
  DEADLINE_REASON,
  HOOK_RUNTIMES,
  INVALID_ARGS_READ_MS,
  NOT_CONFIGURED_REASON,
  READ_ERROR_REASON,
  INTERNAL_ERROR_REASON,
  UNREADABLE_PAYLOAD_REASON,
  answerDeadlineMs,
  hookMain,
  parseHookArgs,
  runHook,
  type HookIo,
  type HookProcess,
} from '../src/hook/main';
import { BIN, CURSOR_SHELL, HOSTILE_ENV, PRE_TOOL_USE, expectDeny, sourceHook, spawnHook } from './helpers/hook';

/** The hook from source, its configuration files pointed at paths that do not exist. */
const HOOK = sourceHook();
const notConfigured = { loadConfig: () => ({ ok: false as const, reason: NOT_CONFIGURED_REASON }) };

describe('the deny recipe', () => {
  it('is byte for byte the recipe in packages/connectors for every runtime', () => {
    for (const runtime of DENY_RUNTIMES) {
      for (const reason of ['denied by policy: claude-code-safe-defaults', NOT_CONFIGURED_REASON, 'quote " and newline \n']) {
        expect(denyRecipe(runtime, reason)).toEqual(connectorsDenyRecipe(runtime, reason));
      }
    }
  });

  it('has only the runtime\'s keys and a non-empty reason, and never throws', () => {
    expect(denyJson('claude-code', 'r')).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'r' } });
    expect(denyJson('cursor', 'r')).toEqual({ permission: 'deny', user_message: 'r', agent_message: 'r' });
    // An unknown runtime gets Claude Code's form: exit 2 is what blocks everywhere. Codex's own deny and VS Code's
    // Local harness deny are the same bytes.
    expect(denyJson('windsurf', 'r')).toEqual(denyJson('claude-code', 'r'));
    expect(denyJson('copilot-vscode', 'r')).toEqual(denyJson('claude-code', 'r'));
    expect(denyJson('codex', 'r')).toEqual(denyJson('claude-code', 'r'));
    expect(denyJson(null, 'r')).toEqual(denyJson('claude-code', 'r'));
    expect(denyRecipe('cursor', '  ')).toEqual({ stdout: JSON.stringify(denyJson('cursor', FALLBACK_DENY_REASON)), stderr: FALLBACK_DENY_REASON, exitCode: 2 });
  });

  it('answers for the runtimes whose deny JSON exists today', () => {
    expect(HOOK_RUNTIMES.slice(0, 3)).toEqual(['claude-code', 'cursor', 'codex']);
  });
});

describe('spawning bun bin/governagents.ts hook', () => {
  it('claude-code --timeout 5 with a PreToolUse fixture prints the deny recipe with "not configured"', async () => {
    const r = await spawnHook([...HOOK, 'hook', 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE));
    expectDeny(r, 'claude-code', NOT_CONFIGURED_REASON);
  });

  it('cursor --timeout=5 prints Cursor\'s snake_case deny', async () => {
    const r = await spawnHook([...HOOK, 'hook', 'cursor', '--timeout=5'], JSON.stringify(CURSOR_SHELL));
    expectDeny(r, 'cursor', NOT_CONFIGURED_REASON);
    expect(Object.keys(JSON.parse(r.stdout))).toEqual(['permission', 'user_message', 'agent_message']);
  });

  it('an unknown runtime denies in Claude Code\'s form', async () => {
    const r = await spawnHook(['bun', BIN, 'hook', 'windsurf', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE));
    expectDeny(r, null, `governagents hook: unknown runtime "windsurf" (${HOOK_RUNTIMES.join(' or ')})`);
  });

  it('a missing --timeout denies, in the named runtime\'s form', async () => {
    expectDeny(await spawnHook(['bun', BIN, 'hook', 'claude-code'], JSON.stringify(PRE_TOOL_USE)), 'claude-code', 'governagents hook: --timeout <seconds> is required');
    expectDeny(await spawnHook(['bun', BIN, 'hook', 'cursor'], JSON.stringify(CURSOR_SHELL)), 'cursor', 'governagents hook: --timeout <seconds> is required');
  });

  it('a missing runtime, an empty payload, a non-JSON payload and a payload in another dialect all deny', async () => {
    expectDeny(await spawnHook([...HOOK, 'hook'], ''), null, /^governagents hook: missing <runtime>/);
    expectDeny(await spawnHook([...HOOK, 'hook', 'claude-code', '--timeout', '5'], ''), 'claude-code', UNREADABLE_PAYLOAD_REASON);
    expectDeny(await spawnHook([...HOOK, 'hook', 'claude-code', '--timeout', '5'], 'not json {'), 'claude-code', UNREADABLE_PAYLOAD_REASON);
    expectDeny(await spawnHook([...HOOK, 'hook', 'claude-code', '--timeout', '5'], JSON.stringify(CURSOR_SHELL)), 'claude-code', UNREADABLE_PAYLOAD_REASON);
    expectDeny(await spawnHook([...HOOK, 'hook', 'cursor', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE)), 'cursor', UNREADABLE_PAYLOAD_REASON);
  });

  it('the old SWAYANTRA_* environment changes nothing', async () => {
    const r = await spawnHook([...HOOK, 'hook', 'claude-code', '--timeout', '5'], JSON.stringify(PRE_TOOL_USE), { env: HOSTILE_ENV });
    expectDeny(r, 'claude-code', NOT_CONFIGURED_REASON);
  });

  it('a payload that never ends denies at the hook\'s own deadline, inside --timeout', async () => {
    const proc = Bun.spawn(['bun', BIN, 'hook', 'claude-code', '--timeout', '2'], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe', env: { PATH: process.env.PATH ?? '' } });
    proc.stdin.write('{"hook_event_name":"PreToolUse"'); // and never closed
    const started = performance.now();
    const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    const ms = performance.now() - started;
    expectDeny({ code, stdout, stderr, ms }, 'claude-code', DEADLINE_REASON);
    expect(ms).toBeLessThan(2_000);
    expect(ms).toBeGreaterThan(1_000);
  });

  it('the other groups still work through the lazy import', async () => {
    const packs = await spawnHook(['bun', BIN, 'policy', 'packs'], '');
    expect(packs.code).toBe(0);
    expect(packs.stdout).toContain('allow-all-baseline');
    const help = await spawnHook(['bun', BIN], '');
    expect(help.code).toBe(0);
    expect(help.stdout).toContain('hook <runtime> --timeout <s>');
  });
});

/** Fake process I/O: stdin resolves when `end` is called (or never), the clock is manual. */
function fakeIo(opts: { stdin?: 'never' | 'error' | string; now?: number } = {}) {
  const writes: Array<{ stdout: string; stderr: string }> = [];
  const timers: Array<{ ms: number; fn: () => void; cancelled: boolean }> = [];
  const io: HookIo = {
    readStdin: () => (opts.stdin === 'never' ? new Promise<string>(() => {}) : opts.stdin === 'error' ? Promise.reject(new Error('EIO')) : Promise.resolve(opts.stdin ?? '{}')),
    write: async (stdout, stderr) => { writes.push({ stdout, stderr }); },
    now: () => opts.now ?? 0,
    setTimer: (fn, ms) => { const t = { ms, fn, cancelled: false }; timers.push(t); return () => { t.cancelled = true; }; },
  };
  return { io, writes, timers, fire: () => { for (const t of timers) if (!t.cancelled) t.fn(); } };
}

describe('runHook in process', () => {
  it('reads stdin, cancels its deadline and answers exactly once', async () => {
    const f = fakeIo({ stdin: JSON.stringify(PRE_TOOL_USE), now: 30 });
    const r = await runHook(['claude-code', '--timeout', '60'], f.io, notConfigured);
    expect(r).toEqual({ exitCode: 2, stdout: JSON.stringify(denyJson('claude-code', NOT_CONFIGURED_REASON)), stderr: `${NOT_CONFIGURED_REASON}\n`, reason: NOT_CONFIGURED_REASON });
    expect(f.writes).toEqual([{ stdout: r.stdout, stderr: r.stderr }]);
    // The deadline counts from process start: 59 s for a 60 s timeout, less the 30 ms already gone.
    expect(f.timers.map((t) => [t.ms, t.cancelled])).toEqual([[58_970, true]]);
  });

  it('a payload that never ends is a deny at the deadline', async () => {
    const f = fakeIo({ stdin: 'never' });
    const pending = runHook(['cursor', '--timeout', '5'], f.io);
    await Promise.resolve();
    expect(f.timers[0]!.ms).toBe(4_000);
    f.fire();
    const r = await pending;
    expect(r.reason).toBe(DEADLINE_REASON);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('cursor', DEADLINE_REASON));
    expect(f.writes).toHaveLength(1);
  });

  it('a stdin error is a deny', async () => {
    const r = await runHook(['claude-code', '--timeout', '5'], fakeIo({ stdin: 'error' }).io);
    expect(r.reason).toBe(READ_ERROR_REASON);
  });

  it('invalid arguments still read stdin first, for at most INVALID_ARGS_READ_MS from process start', async () => {
    const f = fakeIo({ stdin: 'never', now: 1_500 });
    const pending = runHook(['claude-code'], f.io);
    await Promise.resolve();
    expect(INVALID_ARGS_READ_MS).toBe(1_000);
    expect(f.timers[0]!.ms).toBe(0); // already past the window: deny now
    f.fire();
    expect((await pending).reason).toBe('governagents hook: --timeout <seconds> is required');
  });
});

/**
 * A fake `process`: stdin is fed by hand, writes and exits are recorded, handlers can be fired. `holdFlush` keeps every
 * write's callback until `flush()` is called (a pipe that has not drained yet).
 */
function fakeProcess(opts: { writeCallsBack?: boolean; writeThrows?: boolean; holdFlush?: boolean } = {}) {
  const stdin: Record<string, Array<(arg?: unknown) => void>> = {};
  const handlers: Record<string, (err: unknown) => void> = {};
  const out: string[] = [];
  const err: string[] = [];
  const exits: number[] = [];
  const held: Array<() => void> = [];
  const stream = (sink: string[]) => ({
    write(text: string, cb: (e?: Error | null) => void) {
      if (opts.writeThrows) throw new Error('EPIPE');
      sink.push(text);
      if (opts.holdFlush) held.push(() => cb());
      else if (opts.writeCallsBack !== false) queueMicrotask(() => cb());
      return true;
    },
  });
  const flush = () => { for (const cb of held.splice(0)) cb(); };
  const proc: HookProcess = {
    stdin: {
      on: (event, fn) => { (stdin[event] ??= []).push(fn as (arg?: unknown) => void); },
      once: (event, fn) => { (stdin[event] ??= []).push(fn); },
    },
    stdout: stream(out),
    stderr: stream(err),
    on: (event, fn) => { handlers[event] = fn; },
    exit: (code) => { exits.push(code); },
  };
  const emit = (event: string, arg?: unknown) => { for (const fn of stdin[event] ?? []) fn(arg); };
  return { proc, out, err, exits, handlers, emit, flush };
}

/** A SessionStart payload, which the hook answers with exit 0 without asking the server, and a configuration for it. */
const SESSION_START = { session_id: 'sess-fixture', transcript_path: '/t.jsonl', cwd: '/w', permission_mode: 'default', hook_event_name: 'SessionStart', source: 'startup' };
const configured = { loadConfig: () => ({ ok: true as const, config: {} as HookConfig }) };

describe('hookMain on a fake process', () => {
  it('reads every chunk to the end, writes the recipe once and exits 2', async () => {
    const f = fakeProcess();
    const done = hookMain(['claude-code', '--timeout', '5'], f.proc, { deps: notConfigured });
    await Promise.resolve();
    const text = JSON.stringify(PRE_TOOL_USE);
    f.emit('data', text.slice(0, 20));
    f.emit('data', Buffer.from(text.slice(20)));
    f.emit('end');
    await done;
    expect(f.out).toEqual([JSON.stringify(denyJson('claude-code', NOT_CONFIGURED_REASON))]);
    expect(f.err).toEqual([`${NOT_CONFIGURED_REASON}\n`]);
    expect(f.exits).toEqual([2]);
  });

  it('a stdin error is a deny', async () => {
    const f = fakeProcess();
    const done = hookMain(['cursor', '--timeout', '5'], f.proc);
    await Promise.resolve();
    f.emit('error', new Error('EIO'));
    await done;
    expect(f.out).toEqual([JSON.stringify(denyJson('cursor', READ_ERROR_REASON))]);
    expect(f.exits).toEqual([2]);
  });

  it('an uncaught exception or rejection prints the internal-error deny once and exits 2, and the normal answer is then suppressed', async () => {
    for (const event of ['uncaughtException', 'unhandledRejection']) {
      const f = fakeProcess();
      // The deadline counts from process start (`processIo`), so once the run is 4 s old this 5 s timeout has already
      // passed and the deadline's own deny races the crash; a younger run answers on 'end' instead. Either way the
      // normal answer neither writes nor exits a second time.
      const done = hookMain(['--timeout', '5', 'cursor'], f.proc);
      await Promise.resolve();
      f.handlers[event]!(new Error('boom'));
      await new Promise((r) => setTimeout(r, 5));
      expect(f.out).toEqual([JSON.stringify(denyJson('cursor', INTERNAL_ERROR_REASON))]);
      expect(f.err).toEqual([`${INTERNAL_ERROR_REASON}\n`]);
      expect(f.exits).toEqual([2]);
      f.emit('end');
      await done;
      expect(f.out).toHaveLength(1);
      expect(f.exits).toEqual([2]);
    }
  });

  it('exits exactly once: a crash while its deny is still flushing exits 2 after the flush, never the normal answer\'s 0', async () => {
    // The control: without a crash this SessionStart exits 0, and a crash after the exit changes nothing.
    const control = fakeProcess();
    const answered = hookMain(['claude-code', '--timeout', '600'], control.proc, { deps: configured });
    await Promise.resolve();
    control.emit('data', JSON.stringify(SESSION_START));
    control.emit('end');
    await answered;
    expect(control.exits).toEqual([0]);
    control.handlers.uncaughtException!(new Error('late'));
    await new Promise((r) => setTimeout(r, 0));
    expect([control.out.length, control.exits]).toEqual([1, [0]]);

    for (const event of ['uncaughtException', 'unhandledRejection']) {
      const f = fakeProcess({ holdFlush: true });
      const done = hookMain(['claude-code', '--timeout', '600'], f.proc, { flushMs: 60_000, deps: configured });
      await Promise.resolve();
      f.handlers[event]!(new Error('boom'));
      f.emit('data', JSON.stringify(SESSION_START));
      f.emit('end');
      // The SessionStart answer needs only microtasks, so it is ready here; it must not exit while the deny is unflushed.
      await new Promise((r) => setTimeout(r, 0));
      expect(f.exits).toEqual([]);
      f.flush();
      await done;
      expect(f.out).toEqual([JSON.stringify(denyJson('claude-code', INTERNAL_ERROR_REASON))]);
      expect(f.err).toEqual([`${INTERNAL_ERROR_REASON}\n`]);
      expect(f.exits).toEqual([2]);
      // A second crash, of either kind, adds no write and no exit.
      f.handlers.uncaughtException!(new Error('again'));
      f.handlers.unhandledRejection!(new Error('again'));
      await new Promise((r) => setTimeout(r, 0));
      expect([f.out.length, f.exits]).toEqual([1, [2]]);
    }
  });

  it('does not hang on a pipe that never flushes, or one that throws', async () => {
    for (const opts of [{ writeCallsBack: false }, { writeThrows: true }]) {
      const f = fakeProcess(opts);
      const done = hookMain(['claude-code', '--timeout', '5'], f.proc, { flushMs: 10 });
      await Promise.resolve();
      f.emit('end');
      await done;
      expect(f.exits).toEqual([2]);
    }
  });
});

describe('parseHookArgs', () => {
  it('accepts <runtime> --timeout <s> in either order and either form', () => {
    expect(parseHookArgs(['claude-code', '--timeout', '5'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 5 });
    expect(parseHookArgs(['--timeout=600', 'cursor'])).toEqual({ ok: true, runtime: 'cursor', timeoutSeconds: 600 });
    expect(parseHookArgs(['cursor', '--timeout', '1.5'])).toEqual({ ok: true, runtime: 'cursor', timeoutSeconds: 1.5 });
  });

  const refused: Array<[string[], string | RegExp]> = [
    [[], `governagents hook: missing <runtime> (${HOOK_RUNTIMES.join(' or ')})`],
    [['Claude-Code', '--timeout', '5'], `governagents hook: unknown runtime "Claude-Code" (${HOOK_RUNTIMES.join(' or ')})`],
    [['claude-code', 'extra', '--timeout', '5'], 'governagents hook: unexpected argument "extra"'],
    [['claude-code', '--timeout', '5', '--verbose'], 'governagents hook: unknown option "--verbose"'],
    [['claude-code', '-h', '--timeout', '5'], 'governagents hook: unknown option "-h"'],
    [['claude-code', '--timeout', '5', '--timeout', '6'], 'governagents hook: --timeout is given more than once'],
    [['claude-code', '--timeout'], 'governagents hook: --timeout <seconds> is required'],
    [['claude-code', '--timeout', '--verbose'], 'governagents hook: unknown option "--verbose"'],
    [['claude-code', '--timeout='], /--timeout must be a number of seconds from 1 to 86400, not ""$/],
    [['claude-code', '--timeout', '0'], /from 1 to 86400, not "0"$/],
    [['claude-code', '--timeout', '0.5'], /not "0.5"$/],
    [['claude-code', '--timeout', '-5'], /not "-5"$/],
    [['claude-code', '--timeout', '86401'], /not "86401"$/],
    [['claude-code', '--timeout', '5s'], /not "5s"$/],
    [['claude-code', '--timeout', '1e3'], /not "1e3"$/],
    [['claude-code', '--timeout', 'Infinity'], /not "Infinity"$/],
    [[`${'x'.repeat(100)}\n`, '--timeout', '5'], /unknown runtime "x{64}…" /],
  ];
  for (const [args, reason] of refused) {
    it(`refuses ${JSON.stringify(args).slice(0, 60)}`, () => {
      const r = parseHookArgs(args);
      expect(r.ok).toBe(false);
      if (r.ok) return;
      if (typeof reason === 'string') expect(r.reason).toBe(reason);
      else expect(r.reason).toMatch(reason);
      expect(r.reason).not.toContain('\n');
    });
  }

  it('keeps the runtime it recognised for the deny form', () => {
    expect(parseHookArgs(['cursor'])).toMatchObject({ ok: false, runtime: 'cursor' });
    expect(parseHookArgs(['windsurf', '--timeout', '5'])).toMatchObject({ ok: false, runtime: null });
    // Copilot-vscode is a hook runtime (the 5.10 plugin's entries name it).
    expect(parseHookArgs(['copilot-vscode', '--timeout', '600'])).toEqual({ ok: true, runtime: 'copilot-vscode', timeoutSeconds: 600 });
    // Codex is a hook runtime.
    expect(parseHookArgs(['codex', '--timeout', '5'])).toEqual({ ok: true, runtime: 'codex', timeoutSeconds: 5 });
  });
});

describe('answerDeadlineMs', () => {
  it('leaves a fifth of the timeout, at most 1 s', () => {
    expect(answerDeadlineMs(1)).toBe(800);
    expect(answerDeadlineMs(2)).toBe(1_600);
    expect(answerDeadlineMs(5)).toBe(4_000);
    expect(answerDeadlineMs(60)).toBe(59_000);
    expect(answerDeadlineMs(600)).toBe(599_000);
  });
});
