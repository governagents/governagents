/**
 * `governagents sandbox`: the coding tools' own sandbox, seen and set in one place.
 *
 *   sandbox [--json]                       whether each tool on this computer runs its commands in a sandbox
 *   sandbox on [--runtime <list>] …        write the suggested settings into the tools' own settings files
 *   sandbox off [--runtime <list>]         take them out again
 *
 * Nothing turns this on by itself. `on` says first what it writes and asks. `off` puts each file back as it was
 * (`../sandbox/apply.ts`). Everything is on this computer: no account, no network.
 */
import { AGENT_SANDBOX_MEASURED, AGENT_SANDBOX_RUNTIMES, type AgentSandboxRuntime } from '@governagents/connectors';
import { createDoctorContext, type DoctorContext, type DoctorOptions } from '../doctor/context';
import { terminalPrompt } from '../init/prompt';
import { applySandbox, macTempDir, planSandbox, prepareCaches, readSandboxRecord, removeSandbox, sandboxFile, type SandboxChoices, type SandboxPlan } from '../sandbox/apply';
import { APPARMOR_PROFILE, readSandbox, type AgentSandboxState, type SandboxReading } from '../sandbox/state';
import { detectScanRuntime, SCAN_RUNTIMES, scanRuntimeEntry, type ScanRuntime } from '../scan/runtimes';
import type { WriterEnv } from '../writers/types';

export interface SandboxDeps {
  doctor?: DoctorOptions;
  /** The writers' environment; default built from the doctor context. */
  env?: Partial<WriterEnv>;
  installed?: (runtime: ScanRuntime) => boolean;
  write: (line: string) => void;
  warn: (line: string) => void;
  /** Asks the person; null when nobody can answer. */
  confirm: ((question: string, defaultYes: boolean) => Promise<boolean>) | null;
}

const COMMAND = 'governagents sandbox';
export const SANDBOX_STATE_WORDS: Readonly<Record<AgentSandboxState, string>> = Object.freeze({ on: 'on', off: 'off', 'cannot-start': 'cannot start', unknown: 'not known', openshell: 'OpenShell' });
const nameOf = (runtime: ScanRuntime): string => scanRuntimeEntry(runtime).label;
const HOST = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

interface Args { verb: 'show' | 'on' | 'off'; json: boolean; yes: boolean; dryRun: boolean; runtimes: AgentSandboxRuntime[] | null; hosts: string[]; keepLogins: boolean; certificateChecks: boolean }
function parse(argv: readonly string[]): Args | string {
  const a: Args = { verb: 'show', json: false, yes: false, dryRun: false, runtimes: null, hosts: [], keepLogins: false, certificateChecks: false };
  const used: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i]!;
    const eq = word.indexOf('=');
    const flag = word.startsWith('--') && eq > 0 ? word.slice(0, eq) : word;
    if (flag === '--runtime' || flag === '--allow-host') {
      const value = flag === word ? argv[++i] : word.slice(eq + 1);
      const list = (value ?? '').split(',').map((x) => x.trim()).filter(Boolean);
      if (list.length === 0) return `${flag} needs a value`;
      used.push(flag);
      if (flag === '--runtime') {
        const bad = list.find((r) => !(AGENT_SANDBOX_RUNTIMES as readonly string[]).includes(r));
        if (bad) return `${bad} is not one of ${AGENT_SANDBOX_RUNTIMES.join(', ')}`;
        a.runtimes = [...new Set([...(a.runtimes ?? []), ...(list as AgentSandboxRuntime[])])];
      } else {
        const hosts = list.map((h) => h.toLowerCase());
        const bad = hosts.find((h) => !HOST.test(h));
        if (bad) return `${bad} is not a website name such as registry.example.com`;
        a.hosts.push(...hosts);
      }
    } else if (flag === '--json') a.json = true;
    else if (flag === '--yes') a.yes = true;
    else if (flag === '--dry-run') { a.dryRun = true; used.push(flag); }
    else if (flag === '--keep-logins') { a.keepLogins = true; used.push(flag); }
    else if (flag === '--certificate-checks') { a.certificateChecks = true; used.push(flag); }
    else if (word === 'on' || word === 'off') { if (a.verb !== 'show') return 'use on or off, once'; a.verb = word; }
    else return `unknown option ${word}`;
  }
  const only = a.verb === 'show' ? [] : a.verb === 'off' ? ['--runtime', '--dry-run'] : ['--runtime', '--allow-host', '--dry-run', '--keep-logins', '--certificate-checks'];
  const stray = used.find((u) => !only.includes(u));
  return stray ? `${stray} goes with ${COMMAND} on` : a;
}

const installedBy = (ctx: DoctorContext) => (runtime: ScanRuntime): boolean => detectScanRuntime(runtime, { paths: ctx.paths, platform: ctx.platform, exec: ctx.exec }).installed;

function show(args: Args, ctx: DoctorContext, env: WriterEnv, deps: SandboxDeps): number {
  const installed = deps.installed ?? installedBy(ctx);
  const record = readSandboxRecord(env);
  const rows = SCAN_RUNTIMES.filter(installed).map((runtime) => ({ runtime, ...readSandbox(ctx, runtime), ours: runtime in record.tools }));
  if (args.json) { deps.write(JSON.stringify({ tools: rows })); return 0; }
  if (rows.length === 0) { deps.write('No coding tool was found on this computer.'); return 0; }
  for (const r of rows) deps.write(`${nameOf(r.runtime)}: ${line(r)}${r.ours ? ', with the settings from this command' : ''}`);
  for (const f of startFixes(rows)) deps.write(f);
  const canTurnOn = rows.some((r) => (AGENT_SANDBOX_RUNTIMES as readonly string[]).includes(r.runtime) && (r.state === 'off' || (r.state === 'unknown' && !r.ours)));
  if (canTurnOn && ctx.platform.os !== 'win32') deps.write(`Turn it on with: ${COMMAND} on`);
  return 0;
}
/** Debian and Ubuntu package names for the programs a sandbox needs. */
const PACKAGE_OF: Readonly<Record<string, string>> = Object.freeze({ bwrap: 'bubblewrap', socat: 'socat', slirp4netns: 'slirp4netns' });

/** How to let the sandboxes that cannot start do so: once for every tool. */
export function startFixes(readings: readonly SandboxReading[]): string[] {
  const missing = [...new Set(readings.flatMap((r) => (r.state === 'cannot-start' ? r.missing ?? [] : [])))];
  const packages = missing.filter((m) => m !== APPARMOR_PROFILE).map((m) => PACKAGE_OF[m] ?? m);
  const out: string[] = [];
  if (packages.length) out.push(`To let it start, install what is missing. On Debian or Ubuntu: sudo apt-get install ${packages.join(' ')}`);
  if (missing.includes(APPARMOR_PROFILE)) out.push('Ubuntu\'s AppArmor stops bubblewrap until it has a profile. The steps: https://governagents.io/docs/cli/sandbox#linux');
  return out;
}
const line = (r: SandboxReading): string => (r.why === 'turned on' || r.why === 'not turned on' ? SANDBOX_STATE_WORDS[r.state] : `${SANDBOX_STATE_WORDS[r.state]} (${r.why})`);

/** What a person should know about a tool after its settings are written. */
function notes(runtime: AgentSandboxRuntime, choices: SandboxChoices, os: string): string[] {
  const out: string[] = [];
  if (runtime === 'cursor') out.push('Choose Auto-review, or sandboxing with the Allowlist, in its Settings, Agents, Approvals & Execution: that choice is kept in the app.', 'Saved logins stay readable: it has no setting that hides a file.');
  if (runtime === 'codex') out.push('It keeps protecting a project\'s .git folder, so a commit needs your approval.');
  if (runtime === 'claude-code' && os === 'darwin' && !choices.certificateChecks) out.push(`Go and recent versions of pip ask macOS to check certificates, which the sandbox stops. If you use them: ${COMMAND} on --certificate-checks`);
  if (!AGENT_SANDBOX_MEASURED[runtime]) out.push('These settings follow the maker\'s documentation. We have not measured them.');
  return out;
}

async function on(args: Args, ctx: DoctorContext, env: WriterEnv, deps: SandboxDeps): Promise<number> {
  const installed = deps.installed ?? installedBy(ctx);
  const runtimes = args.runtimes ?? AGENT_SANDBOX_RUNTIMES.filter(installed);
  if (runtimes.length === 0) { deps.warn('No coding tool with a sandbox was found on this computer. Name one with --runtime.'); return 1; }
  const before = readSandboxRecord(env).choices;
  const choices: SandboxChoices = { hosts: [...new Set([...before.hosts, ...args.hosts])], keepLogins: before.keepLogins || args.keepLogins, certificateChecks: before.certificateChecks || args.certificateChecks };
  const tempDir = macTempDir(env);
  const plans: SandboxPlan[] = [];
  const after: SandboxReading[] = [];
  let failed = 0;
  const planAll = () => {
    plans.length = 0; failed = 0;
    for (const runtime of runtimes) {
      try { plans.push(planSandbox(env, runtime, choices, tempDir)); } catch (e) { failed += 1; deps.warn(`${nameOf(runtime)}: left as it is. ${e instanceof Error ? e.message : String(e)}`); }
    }
  };
  planAll();
  const todo = plans.filter((p) => p.changed);
  const say = args.json ? () => {} : deps.write;
  if (todo.length) {
    say('This writes sandbox settings into:');
    for (const p of todo) say(`  ${p.file} (${nameOf(p.runtime)})`);
    say('Commands can then write in the project, the package caches and the temporary folder, and reach the package registries and GitHub.');
    if (todo.some((p) => p.runtime !== 'cursor')) say(choices.keepLogins ? 'Saved logins stay readable, as you chose.' : 'Saved logins for npm, GitHub, Docker, Kubernetes and the web are hidden from them, so publishing a package from inside the sandbox stops working.');
    if (choices.hosts.length) say(`Also reachable: ${choices.hosts.join(', ')}`);
    say(`Undo it at any time with: ${COMMAND} off`);
  }
  if (args.dryRun) { if (args.json) deps.write(JSON.stringify({ wouldWrite: todo.map((p) => ({ runtime: p.runtime, file: p.file })) })); else say(todo.length ? 'Nothing was changed.' : 'There is nothing to change.'); return failed ? 1 : 0; }
  if (todo.length && !args.yes) {
    if (!deps.confirm) { deps.warn('Nothing was changed. Add --yes to write them without a question.'); return 1; }
    if (!(await deps.confirm('Write these settings?', true))) { deps.write('Nothing was changed.'); return 0; }
  }
  const done: Array<{ runtime: AgentSandboxRuntime; file: string; state: AgentSandboxState; kept: string[]; notes: string[] }> = [];
  if (plans.length) {
    // The folders first: a setting may name only those that exist.
    try { if (prepareCaches(env).length) planAll(); } catch (e) { deps.warn(`A cache folder could not be made (${e instanceof Error ? e.message : String(e)}). Installs may need it.`); }
    for (const p of plans) {
      try { await applySandbox(env, p, choices); } catch (e) { failed += 1; deps.warn(`${nameOf(p.runtime)}: not written. ${e instanceof Error ? e.message : String(e)}`); continue; }
      const r = readSandbox(ctx, p.runtime);
      after.push(r);
      done.push({ runtime: p.runtime, file: p.file, state: r.state, kept: p.kept, notes: notes(p.runtime, choices, ctx.platform.os) });
      say(`${nameOf(p.runtime)}: ${p.runtime === 'cursor' ? 'settings written' : line(r)}`);
      for (const k of p.kept) say(`  Your own setting is kept: ${k}`);
      for (const n of done.at(-1)!.notes) say(`  ${n}`);
    }
  }
  if (args.json) deps.write(JSON.stringify({ written: done }));
  else if (done.length) { for (const f of startFixes(after)) say(f); say('Start a new session in each tool to use it.'); }
  return failed ? 1 : 0;
}

async function off(args: Args, env: WriterEnv, deps: SandboxDeps): Promise<number> {
  const mine = (Object.keys(readSandboxRecord(env).tools) as AgentSandboxRuntime[]).filter((r) => !args.runtimes || args.runtimes.includes(r));
  if (mine.length === 0) { if (args.json) deps.write(JSON.stringify({ removed: [] })); else deps.write('There are no sandbox settings from this command to take out.'); return 0; }
  const say = args.json ? () => {} : deps.write;
  say('This takes our sandbox settings out of:');
  for (const r of mine) say(`  ${sandboxFile(env, r)} (${nameOf(r)})`);
  if (args.dryRun) { if (args.json) deps.write(JSON.stringify({ wouldRemove: mine })); else say('Nothing was changed.'); return 0; }
  if (!args.yes) {
    if (!deps.confirm) { deps.warn('Nothing was changed. Add --yes to take them out without a question.'); return 1; }
    if (!(await deps.confirm('Take them out?', true))) { deps.write('Nothing was changed.'); return 0; }
  }
  const out = await removeSandbox(env, mine);
  for (const r of out) {
    if (r.outcome === 'failed') deps.warn(`${nameOf(r.runtime)}: not taken out. ${r.reason}`);
    else say(`${nameOf(r.runtime)}: ${{ restored: 'the file is back as it was', deleted: 'the file was made by this command and is removed', edited: 'our settings are out, your later changes stay', unchanged: 'our settings were already gone' }[r.outcome]}`);
  }
  if (args.json) deps.write(JSON.stringify({ removed: out }));
  return out.some((r) => r.outcome === 'failed') ? 1 : 0;
}

export async function sandbox(argv: readonly string[], deps: SandboxDeps): Promise<number> {
  const args = parse(argv);
  if (typeof args === 'string') { deps.warn(`${COMMAND}: ${args}. See: governagents help`); return 2; }
  const ctx = createDoctorContext({ projectDir: null, ...deps.doctor });
  const env: WriterEnv = { mode: 'user', paths: ctx.paths, platform: ctx.platform, ...(deps.doctor?.exec ? { exec: deps.doctor.exec } : {}), ...deps.env };
  if (args.verb === 'show') return show(args, ctx, env, deps);
  if (ctx.platform.os === 'win32') { deps.warn('This is for macOS and Linux for now. On Windows, the tools\' own settings decide.'); return 1; }
  try { return await (args.verb === 'on' ? on(args, ctx, env, deps) : off(args, env, deps)); } catch (e) {
    deps.warn(`${COMMAND}: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
}

export async function sandboxMain(argv: readonly string[]): Promise<number> {
  const prompt = process.stdin.isTTY ? terminalPrompt() : null;
  try {
    return await sandbox(argv, {
      write: (l) => process.stdout.write(`${l}\n`),
      warn: (l) => process.stderr.write(`${l}\n`),
      confirm: prompt ? (q, d) => prompt.confirm(q, d) : null,
    });
  } finally { prompt?.close(); }
}
