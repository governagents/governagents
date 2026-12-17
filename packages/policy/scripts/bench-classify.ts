#!/usr/bin/env bun
/**
 * bench-classify — the classifier plus the full detector set on a 1 MB input,
 * in Bun ("classifier plus the full
 * detector set on a 1 MB input stays under 5 ms p99 in Bun").
 *
 *   bun packages/policy/scripts/bench-classify.ts [--runs 200] [--warmup 20] [--bytes 1000000] [--p99-ms 5]
 *     [--shapes file.write,mcp,shell] [--text representative|ascii] [--json] [--out <file>]
 *
 * Each shape is one governed call the size of `--bytes`, run through what the
 * pipeline's classify and DLP request steps run on it (the server's work per
 * call, `packages/mcp-gateway/src/classification.ts` and
 * `steps/dlp-request.ts`), in this process:
 *   - `file.write`: a `Write` of `--bytes` of source-and-log text:
 *     `classifyFileTool`, then the built-in detectors over the arguments
 *     (`scanValueFindings` with `BUILTIN_DETECTORS`, every catalog rule) and
 *     `evaluateDlpRequest` with a new tenant's rules;
 *   - `mcp`: an MCP call whose arguments hold the same text in a nested
 *     object: `analyseMcpArguments`, the scan, `evaluateDlpRequest`;
 *   - `shell`: a heredoc command of the same size: `classifyCommand`, the
 *     secret word split (`splitSecretWords`), the scan, `evaluateDlpRequest`
 *     (a shell command this large reaches the scan limit, which denies; the
 *     bench times the work all the same).
 * The text (`./bench-text.ts`, shared with the hook's `bench-local-scan.ts`)
 * carries five fake credentials built at run time, so the detectors' match
 * paths run too. Review fix (17 Oct 2026): by default it is representative of
 * real source (`@` in imports, JSDoc and an e-mail, one non-ASCII character per
 * few lines, keyword-like words); the old pure-ASCII, `@`-free text, which is
 * the engine's best case, is `--text ascii`. Timings are wall clock per call (`performance.now()`),
 * warm-up excluded. When several shapes run, their warm-ups and measured calls
 * are interleaved so shared scanner JIT and runtime GC are distributed fairly
 * instead of one shape inheriting a whole-process pause cluster.
 * It fails (exit 1) when any shape's p99 is at or above
 * `--p99-ms`, or when a shape did not find the five secrets.
 *
 * CI runs it in the `corpus-quality-gates` job (`.github/workflows/ci.yml`) and
 * keeps the JSON as an artifact.
 */
import { writeFileSync } from 'node:fs';
import { analyseMcpArguments, classifyCommand, classifyFileTool, splitSecretWords } from '../src/index';
import { BUILTIN_DETECTORS, evaluateDlpRequest, scanValueFindings, type DlpFinding, type SecretActionSurface } from '../src/classify';
import { benchText as sharedBenchText, parseBenchTextVariant, type BenchTextVariant } from './bench-text';

export const SHAPES = ['file.write', 'mcp', 'shell'] as const;
export type Shape = (typeof SHAPES)[number];

export interface BenchArgs {
  runs: number;
  warmup: number;
  bytes: number;
  p99Ms: number;
  shapes: Shape[];
  /** The text (`./bench-text.ts`): `representative` (the default, what the gate reads) or the old `ascii` one. */
  text: BenchTextVariant;
  json: boolean;
  out: string | null;
}

export function parseBenchArgs(argv: readonly string[]): BenchArgs {
  const out: BenchArgs = { runs: 200, warmup: 20, bytes: 1_000_000, p99Ms: 5, shapes: [...SHAPES], text: 'representative', json: false, out: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const num = () => {
      const v = Number(argv[++i]);
      if (!Number.isFinite(v) || v < 0) throw new Error(`bench-classify: ${a} needs a number`);
      return v;
    };
    if (a === '--runs') out.runs = Math.max(1, Math.floor(num()));
    else if (a === '--warmup') out.warmup = Math.floor(num());
    else if (a === '--bytes') out.bytes = Math.max(1_000, Math.floor(num()));
    else if (a === '--p99-ms') out.p99Ms = num();
    else if (a === '--json') out.json = true;
    else if (a === '--text') out.text = parseBenchTextVariant(argv[++i], 'bench-classify');
    else if (a === '--out') {
      const v = argv[++i];
      if (!v) throw new Error('bench-classify: --out needs a path');
      out.out = v;
    } else if (a === '--shapes') {
      const list = (argv[++i] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      const bad = list.filter((s) => !(SHAPES as readonly string[]).includes(s));
      if (!list.length || bad.length) throw new Error(`bench-classify: --shapes takes ${SHAPES.join(', ')}`);
      out.shapes = list as Shape[];
    } else throw new Error(`bench-classify: unknown argument ${JSON.stringify(a)}`);
  }
  return out;
}

/** The shared bench text (`./bench-text.ts`): representative by default (`@`, a non-ASCII character), `--text ascii` for the old one. */
export function benchText(bytes: number, variant: BenchTextVariant = 'representative'): { text: string; secrets: string[] } {
  const { text, secrets } = sharedBenchText(bytes, variant);
  return { text, secrets };
}

const CTX = { cwd: '/workspace/app', workspaceRoot: '/workspace/app', home: '/home/dev' };
const RULE = (cls: string) => (cls === 'secret' ? ('deny' as const) : ('flag' as const));

/** The DLP request step over one call's arguments: the scan and the verdict. Returns the secret findings. */
function dlp(surface: SecretActionSurface, value: unknown): { secrets: number; action: string } {
  const scan = scanValueFindings(value, BUILTIN_DETECTORS);
  const findings: DlpFinding[] = [];
  for (const f of scan.findings) if (f.cls === 'secret') findings.push({ detector: f.detector, cls: f.cls, ...(f.secret ? { secret: f.secret } : {}) });
  const ev = evaluateDlpRequest(findings, { surface, ruleFor: RULE, destinations: surface === 'shell' ? { hosts: [], unresolved: true } : null, mcpProvider: null, fileContext: surface === 'file.write' ? { tracking: 'tracked', envFile: false } : null, limitExceeded: scan.limitExceeded });
  return { secrets: findings.length, action: ev.limitDenied ? 'deny (scan limit)' : ev.action };
}

/** One call of a shape: the classify step, then the DLP request step. */
export function callFor(shape: Shape, text: string): () => { secrets: number; action: string } {
  if (shape === 'file.write') {
    const args = { file_path: '/workspace/app/src/generated.ts', content: text };
    return () => {
      classifyFileTool({ family: 'file.write', toolName: 'Write', args }, CTX);
      return dlp('file.write', args);
    };
  }
  if (shape === 'mcp') {
    const args = { owner: 'acme', repo: 'app', body: { title: 'notes', sections: [{ heading: 'log', text }] } };
    return () => {
      analyseMcpArguments({ server: 'github', tool: 'create_issue', args }, CTX);
      return dlp('mcp', args);
    };
  }
  const command = `cat > notes.txt <<'EOF'\n${text.slice(0, Math.max(0, text.length - 32))}\nEOF`;
  return () => {
    classifyCommand(command, CTX);
    const words = splitSecretWords(command, { detectors: BUILTIN_DETECTORS });
    return dlp('shell', { command, ...(words.length ? { __swayantraShellWords: words } : {}) });
  };
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return Number.NaN;
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!;
}

const r3 = (n: number) => Math.round(n * 1000) / 1000;

export interface ShapeResult {
  shape: Shape;
  inputBytes: number;
  runs: number;
  secretsFound: number;
  action: string;
  ms: { min: number; p50: number; p95: number; p99: number; max: number };
  /** Ordered measured calls, so CI tails can be distinguished from initial JIT work. No calls are excluded. */
  samplesMs: number[];
}

interface PreparedShape {
  shape: Shape;
  inputBytes: number;
  call: () => { secrets: number; action: string };
}

function prepareShape(shape: Shape, args: Pick<BenchArgs, 'bytes'> & Partial<Pick<BenchArgs, 'text'>>): PreparedShape {
  const { text } = benchText(args.bytes, args.text ?? 'representative');
  return { shape, inputBytes: text.length, call: callFor(shape, text) };
}

function measureShape(prepared: PreparedShape, runs: number): ShapeResult {
  let last = { secrets: 0, action: '' };
  const times: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t = performance.now();
    last = prepared.call();
    times.push(performance.now() - t);
  }
  return shapeResult(prepared, times, last);
}

function shapeResult(prepared: PreparedShape, times: number[], last: { secrets: number; action: string }): ShapeResult {
  const samplesMs = times.map(r3);
  times.sort((a, b) => a - b);
  return { shape: prepared.shape, inputBytes: prepared.inputBytes, runs: times.length, secretsFound: last.secrets, action: last.action, ms: { min: r3(times[0]!), p50: r3(percentile(times, 50)), p95: r3(percentile(times, 95)), p99: r3(percentile(times, 99)), max: r3(times[times.length - 1]!) }, samplesMs };
}

function measureShapes(prepared: PreparedShape[], runs: number): ShapeResult[] {
  const times = prepared.map(() => [] as number[]);
  const last = prepared.map(() => ({ secrets: 0, action: '' }));
  for (let i = 0; i < runs; i++) for (let s = 0; s < prepared.length; s++) {
    const t = performance.now();
    last[s] = prepared[s]!.call();
    times[s]!.push(performance.now() - t);
  }
  return prepared.map((shape, i) => shapeResult(shape, times[i]!, last[i]!));
}

export function benchShape(shape: Shape, args: Pick<BenchArgs, 'runs' | 'warmup' | 'bytes'> & Partial<Pick<BenchArgs, 'text'>>): ShapeResult {
  const prepared = prepareShape(shape, args);
  for (let i = 0; i < args.warmup; i++) prepared.call();
  return measureShape(prepared, args.runs);
}

export function judge(results: readonly ShapeResult[], p99Ms: number): string[] {
  const problems: string[] = [];
  for (const r of results) {
    if (r.ms.p99 >= p99Ms) problems.push(`${r.shape}: p99 ${r.ms.p99} ms is at or above ${p99Ms} ms`);
    if (r.secretsFound < 5 && r.action !== 'deny (scan limit)') problems.push(`${r.shape}: found ${r.secretsFound} of the 5 secrets`);
  }
  return problems;
}

export function run(argv: readonly string[], log: (s: string) => void = console.log, err: (s: string) => void = console.error): number {
  let args: BenchArgs;
  try {
    args = parseBenchArgs(argv);
  } catch (e) {
    err((e as Error).message);
    return 2;
  }
  const prepared = args.shapes.map((shape) => prepareShape(shape, args));
  // Warm every shape before measuring any of them. All three exercise the same
  // scanner, so measuring the first shape while that shared code is still
  // tiering up made its p99 depend on shape order on fresh CI processes.
  for (let i = 0; i < args.warmup; i++) for (const shape of prepared) shape.call();
  const results = measureShapes(prepared, args.runs);
  const problems = judge(results, args.p99Ms);
  const report = { bun: Bun.version, platform: `${process.platform}-${process.arch}`, detectors: BUILTIN_DETECTORS.length, text: args.text, p99Limit: args.p99Ms, results, problems, ok: problems.length === 0 };
  if (args.out) writeFileSync(args.out, JSON.stringify(report, null, 2) + '\n');
  if (args.json) log(JSON.stringify(report, null, 2));
  else {
    log(`bench-classify: Bun ${Bun.version} ${report.platform}, ${BUILTIN_DETECTORS.length} detectors, ${args.text} text, ${args.runs} runs after ${args.warmup} warm-up per shape`);
    for (const r of results) log(`  ${r.shape.padEnd(10)} ${r.inputBytes} bytes: p50 ${r.ms.p50} ms, p95 ${r.ms.p95} ms, p99 ${r.ms.p99} ms, max ${r.ms.max} ms; ${r.secretsFound} secrets, ${r.action}`);
    log(problems.length ? `bench-classify: FAILED: ${problems.join('; ')}` : `bench-classify: every shape under ${args.p99Ms} ms p99`);
  }
  return problems.length ? 1 : 0;
}

if (import.meta.main) process.exit(run(process.argv.slice(2)));
