#!/usr/bin/env bun
/**
 * bench-local-scan — the hook's local secret scan on a 1 MB input, timed in
 * the compiled binary ("The local scan on a
 * 1 MB input stays under 10 ms p99 on the compiled binary").
 *
 *   bun packages/cli/scripts/bench-local-scan.ts [--runs 50] [--warmup 3] [--bytes 1000000]
 *     [--p99-ms 10] [--binary <test build with scanTimings>] [--text representative|ascii] [--json] [--out <file>]
 *
 * It compiles this machine's target as a test build (`buildTarget(…, {
 * testOverrides })` in `./build-bin.ts`) whose configuration lives in a
 * temporary home and whose `scanTimings` override makes the hook print the
 * local scan's own timings on stderr (`governagents hook: local-scan
 * prepare-ms=… scan-ms=… replaced=…`, `src/hook/main.ts`). A release build
 * never prints them. It then runs the real hook (`governagents hook claude-code
 * --timeout 30`) `--runs` times, one process each, on a Claude Code
 * PreToolUse `Write` whose `content` is `--bytes` of source-and-log text with
 * five fake secrets in it (built at run time; the text `bench-classify.ts`
 * reads, representative of real source by default: `@` and one non-ASCII
 * character per few lines, review fix of 17 Oct 2026), against a local stub
 * control plane that serves the local profile and allows the call.
 *
 * Each run is a fresh process, so every number is a cold scan:
 *   - `scan-ms`: the scan of the whole event and the replacement of its
 *     secrets (`redactValue` with the fingerprint mask);
 *   - `prepare-ms`: compiling the tenant's detectors and building the
 *     detector plan (the keyword automaton), a fixed cost per process that
 *     does not grow with the input. Every hook call is a fresh process, so
 *     every call pays it;
 *   - `total-ms`: their sum, the local scan as a call experiences it, which
 *     the gate reads (`--p99-ms`, 10 by default; review: the gate
 *     read `scan-ms` alone before);
 *   - `wire-ms` (reported, not gated): the whole wire
 *     build. A file's content is scanned while it is turned into
 *     its summary (SHA-256, size, fingerprints, excerpts), before the rest of
 *     the event is scanned; `scan-ms` and `prepare-ms` include that pass, and
 *     `wire-ms` adds the hashing and the summary's assembly.
 * It fails (exit 1) when p99 of `total-ms` is at or above `--p99-ms`, when a
 * run is not an allow, or when a run did not replace the five secrets.
 * Windows CI temporarily passes `--report-latency-only`: latency misses remain in the report and
 * emit a warning, while functional failures and missing timings still exit nonzero. Other hosts reject this flag.
 *
 * CI runs it in the x64 `local-scan-quality-gate` job, blocking and independently of `bench-classify.ts`, and keeps the
 * report `--out` writes as an artifact: the result above plus `failures` and
 * `ok`, written before the exit status, pass or fail (and `ok: false` with the
 * error when the bench could not run).
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { buildTarget, hostTarget } from './build-bin';
import { benchInput, benchReport, parseBenchArgs, scanBenchVerdict, type BenchArgs } from './bench-local-scan-input';
import { loadHostPlatform } from '../src/platform/host';

const TENANT = 'bench';
const AGENT_ID = 'agt_bench_scan';

export { benchInput, benchReport, parseBenchArgs, type BenchArgs } from './bench-local-scan-input';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return Number.NaN;
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!;
}

function summarize(values: number[]): { min: number; p50: number; p95: number; p99: number; max: number } {
  const s = [...values].sort((a, b) => a - b);
  const r = (n: number) => Math.round(n * 1000) / 1000;
  return { min: r(s[0]!), p50: r(percentile(s, 50)), p95: r(percentile(s, 95)), p99: r(percentile(s, 99)), max: r(s[s.length - 1]!) };
}

const TIMING = /(?:governagents|swayantra) hook: local-scan prepare-ms=([\d.]+) scan-ms=([\d.]+) replaced=(\d+)/;
/** The wire build's own total, after the local-scan figures on the same line. */
const WIRE = /replaced=\d+ wire-ms=([\d.]+)/;

export async function benchLocalScan(args: BenchArgs) {
  const home = mkdtempSync(path.join(tmpdir(), 'sy-bench-scan-'));
  if (process.platform === 'win32') {
    const host = await loadHostPlatform();
    if (!host.ok || !host.platform) throw new Error('bench-local-scan: Windows fixture platform did not load');
    host.platform.restrictToCurrentUser(home);
  }
  const stateDir = path.join(home, '.governagents');
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const overrides = { managedConfigPath: path.join(home, 'etc', 'swayantra', 'config.json'), userConfigPath: path.join(stateDir, 'config.json'), desktopNotifications: false, scanTimings: true };
  const target = hostTarget();
  if (!args.binary && !target) throw new Error(`bench-local-scan: no compile target for ${process.platform}-${process.arch}`);
  const binary = args.binary ?? (await buildTarget(target!, path.join(home, 'bin'), { testOverrides: overrides })).file;
  const fingerprintKey = randomBytes(32).toString('base64url');
  const profile = JSON.stringify({
    v: 1, tenant: TENANT, agentId: AGENT_ID, issuedAt: new Date().toISOString(), refreshAfterSeconds: 3_600,
    fingerprintKey: { kid: 'dfk1-bench', key: fingerprintKey }, detectors: [], actions: {}, fixtureContexts: [], promptExcerptOnBlock: false,
    dlpProfileHash: '0'.repeat(64), detectorCatalogVersion: 0,
  });
  let posts = 0;
  const server = Bun.serve({
    port: 0,
    hostname: '127.0.0.1',
    async fetch(req) {
      const u = new URL(req.url);
      await req.arrayBuffer();
      if (req.method === 'GET' && u.pathname === `/t/${TENANT}/agent/local-profile`) return new Response(profile, { headers: { 'content-type': 'application/json' } });
      if (req.method === 'POST' && u.pathname === `/t/${TENANT}/hooks/claude-code`) {
        posts += 1;
        return Response.json({ outcome: 'allow', reason: 'allowed by the bench stub', decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null });
      }
      return new Response('', { status: 404 });
    },
  });
  const url = `http://127.0.0.1:${server.port}`;
  const keyPath = path.join(stateDir, 'agent.pem');
  writeFileSync(keyPath, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(overrides.userConfigPath, JSON.stringify({ version: 1, url, tenant: TENANT, agentId: AGENT_ID, keyPath, pinnedHost: `127.0.0.1:${server.port}` }), { mode: 0o600 });
  chmodSync(overrides.userConfigPath, 0o600);
  const { text, secrets } = benchInput(args.bytes, args.text);
  const payload = JSON.stringify({
    session_id: 'sess-bench', transcript_path: '~/.claude/projects/bench/t.jsonl', cwd: '/workspace/bench', permission_mode: 'default',
    hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: '/workspace/bench/src/generated.ts', content: text }, tool_use_id: 'toolu_bench',
  });
  const scan: number[] = [];
  const prepare: number[] = [];
  const wire: number[] = [];
  const problems: string[] = [];
  try {
    for (let i = 0; i < args.warmup + args.runs; i++) {
      const proc = Bun.spawn([binary, 'hook', 'claude-code', '--timeout', '30'], { stdin: new Blob([payload]), stdout: 'pipe', stderr: 'pipe', env: { PATH: process.env.PATH ?? '', ...(process.platform === 'win32' && process.env.SYSTEMROOT ? { SYSTEMROOT: process.env.SYSTEMROOT } : {}) }, cwd: home });
      const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
      if (i < args.warmup) continue;
      const m = TIMING.exec(stderr);
      if (code !== 0 || stdout !== '' || !m) { problems.push(`run ${i - args.warmup + 1}: exit ${code}, stdout ${JSON.stringify(stdout.slice(0, 120))}, stderr ${JSON.stringify(stderr.trim().slice(0, 200))}`); continue; }
      if (Number(m[3]) < secrets.length) problems.push(`run ${i - args.warmup + 1}: replaced ${m[3]} of the ${secrets.length} secrets`);
      prepare.push(Number(m[1]));
      scan.push(Number(m[2]));
      const w = WIRE.exec(stderr);
      if (w) wire.push(Number(w[1]));
    }
  } finally {
    server.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
  const total = scan.map((v, i) => v + prepare[i]!);
  const result = {
    binary: args.binary ? binary : `test build of ${target} (scanTimings)`,
    platform: `${process.platform}-${process.arch}`,
    inputBytes: text.length,
    text: args.text,
    secrets: secrets.length,
    runs: scan.length,
    warmup: args.warmup,
    posts,
    scanMs: scan.length ? summarize(scan) : null,
    prepareMs: prepare.length ? summarize(prepare) : null,
    totalMs: total.length ? summarize(total) : null,
    wireMs: wire.length ? summarize(wire) : null,
    p99Limit: args.p99Ms,
    problems,
  };
  return { result, ...scanBenchVerdict(problems, result.totalMs, args.p99Ms, args.reportLatencyOnly) };
}

if (import.meta.main) {
  let out: string | null = null;
  try {
    const args = parseBenchArgs(process.argv.slice(2));
    out = args.out;
    if (args.reportLatencyOnly && process.platform !== 'win32') throw new Error('--report-latency-only is restricted to Windows');
    const { result, failures, blockingFailures } = await benchLocalScan(args);
    const report = benchReport({ ...result, ...(args.reportLatencyOnly ? { latencyReportOnly: true } : {}) }, failures);
    if (args.out) writeFileSync(args.out, JSON.stringify(report, null, 2) + '\n');
    if (args.json) console.log(JSON.stringify(report, null, 2));
    else {
      console.log(`bench-local-scan: governagents hook claude-code on a ${result.inputBytes}-byte Write (${result.text} text) with ${result.secrets} secrets, ${result.runs} runs (after ${result.warmup} warm-up) on ${result.platform}, ${result.binary}`);
      for (const [name, s] of [['scan-ms', result.scanMs], ['prepare-ms', result.prepareMs], ['total-ms', result.totalMs], ['wire-ms', result.wireMs]] as const) {
        if (s) console.log(`  ${name.padEnd(11)} min ${s.min}  p50 ${s.p50}  p95 ${s.p95}  p99 ${s.p99}  max ${s.max}`);
      }
      console.log(`  gate: p99 total-ms < ${result.p99Limit} ms`);
    }
    if (failures.length > blockingFailures.length) console.warn('::warning::Windows scan latency budget temporarily report-only; measured failures remain in the JSON report.');
    if (blockingFailures.length) { for (const f of blockingFailures) console.error(`bench-local-scan: ${f}`); process.exit(1); }
    if (failures.length) process.exit(0);
    if (!args.json) console.log('bench-local-scan: ok');
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(message);
    if (out) {
      try { writeFileSync(out, JSON.stringify({ ok: false, failures: [message] }, null, 2) + '\n'); } catch { /* the error above is what matters */ }
    }
    process.exit(1);
  }
}
