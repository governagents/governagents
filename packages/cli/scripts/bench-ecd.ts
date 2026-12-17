#!/usr/bin/env bun
/**
 * bench-ecd — the execution-context digest (`ecd1`) timed in a compiled Bun
 * binary.
 *
 *   bun packages/cli/scripts/bench-ecd.ts [--runs 200] [--report-ms 5] [--gate] [--in-process] [--out <file>]
 *
 * It compiles itself for this machine's target (`bun build --compile`, the
 * same runtime the release binary embeds) and runs the compiled copy with
 * `--inner`, which builds a fixture workspace in a temporary folder and
 * computes the digest the hook sends (`executionContextFor`, or on Windows
 * `executionContextForWindows`, with paths in the Git Bash form, PowerShell
 * and Git Bash shells, `PATHEXT`, a `.cmd` program and npm's committed
 * `cmd-shim` shims) `--runs` times over a fixed set of commands, files only.
 * It reports p50, p95, p99 and max in milliseconds. A p99 over `--report-ms`
 * is printed as a GitHub Actions warning ("raise it", as says), and
 * fails the run only with `--gate`. `--in-process` measures without
 * compiling (local runs).
 */
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import { executionContextFor } from '../src/hook/ecd';
import { executionContextForWindows } from '../src/hook/ecd-windows';
import { removeTemp } from './remove-temp';

interface Args { runs: number; reportMs: number; gate: boolean; inProcess: boolean; inner: boolean; out: string | null; shims: string | null }

export function parseArgs(argv: readonly string[]): Args {
  const a: Args = { runs: 200, reportMs: 5, gate: false, inProcess: false, inner: false, out: null, shims: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i]!;
    if (k === '--runs') a.runs = Math.max(10, Number(argv[++i]));
    else if (k === '--report-ms') a.reportMs = Number(argv[++i]);
    else if (k === '--gate') a.gate = true;
    else if (k === '--in-process') a.inProcess = true;
    else if (k === '--inner') a.inner = true;
    else if (k === '--out') a.out = argv[++i] ?? null;
    else if (k === '--shims') a.shims = argv[++i] ?? null;
    else throw new Error(`bench-ecd: unknown argument ${k}`);
  }
  return a;
}

const pct = (sorted: number[], p: number) => sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!;
const r3 = (n: number) => Math.round(n * 1000) / 1000;

/** The fixture workspace and the timed loop; prints one JSON line. */
export function measure(runs: number, shimDir?: string): { platform: string; runs: number; commands: number; p50: number; p95: number; p99: number; max: number } {
  const top = mkdtempSync(path.join(tmpdir(), 'sy-bench-ecd-'));
  try {
    const win = process.platform === 'win32';
    const home = path.join(top, 'home');
    const repo = path.join(home, 'repo');
    const bins = [0, 1, 2, 3, 4, 5].map((i) => path.join(top, `bin${i}`));
    const w = (p: string, text: string) => { mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, text); };
    w(path.join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    w(path.join(repo, '.git', 'refs', 'heads', 'main'), `${'a'.repeat(40)}\n`);
    w(path.join(repo, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/acme/app.git\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n');
    w(path.join(repo, 'package.json'), JSON.stringify({ name: 'app', scripts: { build: 'tsc -p .', deploy: 'kubectl apply -f k8s' } }));
    w(path.join(repo, '.env'), 'NODE_ENV=production\n');
    w(path.join(home, '.kube', 'config'), 'apiVersion: v1\ncurrent-context: dev\ncontexts:\n- name: dev\n  context:\n    cluster: dev\nclusters:\n- name: dev\n  cluster:\n    server: https://dev.example.test\n');
    for (const b of bins) mkdirSync(b, { recursive: true });
    const last = bins[bins.length - 1]!;
    if (win) {
      for (const p of ['kubectl.exe', 'git.exe', 'npm.cmd', 'node.exe']) w(path.join(last, p), p.endsWith('.cmd') ? '@echo off\r\nnode "%~dp0\\npm-cli.js" %*\r\n' : 'MZ');
      w(path.join(last, 'deploy.cmd'), '@echo off\r\nkubectl apply -f k8s\r\n');
      const shims = shimDir ?? path.join(import.meta.dir, '..', 'test', 'fixtures', 'windows-shims', 'npm', 'node_modules', '.bin');
      const dotBin = path.join(repo, 'node_modules', '.bin');
      mkdirSync(dotBin, { recursive: true });
      for (const n of readdirSync(shims).filter((f) => f.startsWith('tsc'))) copyFileSync(path.join(shims, n), path.join(dotBin, n));
      w(path.join(repo, 'node_modules', 'typescript', 'bin', 'tsc'), "#!/usr/bin/env node\nrequire('../lib/tsc.js')\n");
    } else {
      for (const p of ['kubectl', 'git', 'npm', 'node', 'tsc', 'deploy']) { w(path.join(last, p), '#!/bin/sh\n'); }
    }
    const sys = win ? path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32') : '/usr/bin';
    const env: Record<string, string> = win
      ? { Path: [sys, ...bins, path.join(repo, 'node_modules', '.bin')].join(';'), PATHEXT: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC', SystemRoot: process.env.SystemRoot ?? 'C:\\Windows' }
      : { PATH: [...bins, sys].join(':') };
    const commands = ['tsc --version', 'deploy', 'kubectl get pods', 'npm run build', 'git push origin main'];
    const tools = win ? ['PowerShell', 'Bash'] : ['Bash'];
    const ev = (command: string, toolName: string): HookEventV2 => ({ runtime: 'claude-code', dialect: 'claude', hookSource: 'native', eventName: 'PreToolUse', phase: 'pre', toolUseId: null, generationId: null, sessionId: 'bench', cwd: repo, permissionMode: null, transcriptPath: null, runtimeVersion: null, family: 'shell', toolName, known: true, rawInput: command, args: { command } } as HookEventV2);
    const once = (e: HookEventV2) => (win
      ? executionContextForWindows(e, { stateDir: null, agentId: 'agt_bench', home, env, windows: { appData: path.join(home, 'AppData', 'Roaming') } })
      : executionContextFor(e, { stateDir: null, agentId: 'agt_bench', home, env }));
    const events = tools.flatMap((t) => commands.map((c) => ev(c, t)));
    for (let i = 0; i < 3; i++) for (const e of events) once(e);
    const times: number[] = [];
    for (let i = 0; i < runs; i++) {
      const e = events[i % events.length]!;
      const t0 = performance.now();
      const d = once(e);
      times.push(performance.now() - t0);
      if (!d) throw new Error('bench-ecd: no digest');
    }
    times.sort((x, y) => x - y);
    return { platform: `${process.platform}-${process.arch}`, runs, commands: events.length, p50: r3(pct(times, 50)), p95: r3(pct(times, 95)), p99: r3(pct(times, 99)), max: r3(times[times.length - 1]!) };
  } finally {
    removeTemp(top);
  }
}

async function compiledMeasure(runs: number): Promise<ReturnType<typeof measure> & { binary: string }> {
  const dir = mkdtempSync(path.join(tmpdir(), 'sy-bench-ecd-bin-'));
  try {
    const target = `bun-${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch}`;
    const outfile = path.join(dir, `bench-ecd${process.platform === 'win32' ? '.exe' : ''}`);
    // A bundled module's import.meta.main is false in Bun 1.4's compiled output.
    // An explicit entry calls main; the parent supplies the committed shim fixtures.
    const entry = path.join(dir, 'entry.ts');
    writeFileSync(entry, `import { main } from ${JSON.stringify(import.meta.path)};\nawait main();\n`);
    const built = await Bun.build({ entrypoints: [entry], compile: { target: target as never, outfile } } as never);
    if (!(built as { success: boolean }).success) throw new Error(`bench-ecd: compile failed for ${target}`);
    const shims = path.join(import.meta.dir, '..', 'test', 'fixtures', 'windows-shims', 'npm', 'node_modules', '.bin');
    const proc = Bun.spawn([outfile, '--inner', '--runs', String(runs), '--shims', shims], { stdout: 'pipe', stderr: 'pipe', env: { ...process.env } });
    const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    if (code !== 0) throw new Error(`bench-ecd: the compiled run exited ${code}: ${err.trim().slice(0, 400)}`);
    return { ...(JSON.parse(out.trim().split('\n').pop()!) as ReturnType<typeof measure>), binary: `compiled ${target}` };
  } finally {
    removeTemp(dir);
  }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const args = parseArgs(argv);
  if (args.inner) {
    process.stdout.write(`${JSON.stringify(measure(args.runs, args.shims ?? undefined))}\n`);
  } else {
    const result = args.inProcess ? { ...measure(args.runs, args.shims ?? undefined), binary: 'in-process' } : await compiledMeasure(args.runs);
    const within = result.p99 <= args.reportMs;
    const report = { ...result, budgetMs: args.reportMs, withinBudget: within };
    if (args.out) { mkdirSync(path.dirname(args.out), { recursive: true }); writeFileSync(args.out, `${JSON.stringify(report, null, 2)}\n`); }
    process.stdout.write(`${JSON.stringify(report)}\n`);
    if (!within) process.stdout.write(`::warning title=ecd1 benchmark::p99 ${result.p99} ms on ${result.platform} (${result.binary}) is over the about ${args.reportMs} ms budget of 1.2b; raise it (track-w-windows.md)\n`);
    if (!within && args.gate) process.exit(1);
  }
}

if (import.meta.main) await main();
