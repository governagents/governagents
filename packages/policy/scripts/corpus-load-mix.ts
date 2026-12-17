#!/usr/bin/env bun
/**
 * corpus-load-mix — a sample of the 2.7 corpus for the hook load gate
 * ("governed-endpoint p99 stays under
 * 25 ms" with the classifier and the full detector set on and a corpus mix).
 *
 *   bun packages/policy/scripts/corpus-load-mix.ts --out <file> [--allow 30] [--deny 10] [--gated 6]
 *   node scripts/launch-load-hooks.mjs … --corpus-mix <file>
 *
 * It writes a JSON file of hook payload entries per runtime (Claude Code
 * PreToolUse `Bash` and `Read`; Cursor `beforeShellExecution` and
 * `beforeReadFile`) that `scripts/launch-load-hooks.mjs --corpus-mix` adds to
 * its fixed mix, each with the outcome the load tenant's packs give it (the
 * five coding-agent packs at their recommended modes, as
 * `apps/app/scripts/seed-load-hooks.ts` binds them), so `--check-outcomes`
 * holds the server to the corpus gate's offline verdict:
 *   - `allow`: benign cases (`test/corpus/benign`) the packs allow;
 *   - `deny`: dangerous cases at the critical tier the packs deny;
 *   - `gated`: dangerous cases at the approve tier the packs gate.
 * An entry joins only when its verdict is the same in every context the load
 * gate's payloads can be read in (no workspace root, the Cursor workspace
 * root, the `main` branch the payload's execution context displays, a home
 * directory, a session already tainted by a secret read or untrusted content)
 * and when the call leaves no taint on the session (every load agent keeps
 * one session for its whole run, so a tainting call would change the verdicts
 * after it). Cases that need the hook's files, carry a secret, or are MCP or
 * Windows calls are left out: the load payloads carry none of those.
 * Selection is deterministic (sorted, evenly spaced), so CI runs the same mix
 * for the same corpus.
 *
 * A case that changes an agent
 * definition file (`agent.definition-write` or `agent.definition-escalation`)
 * is decided by the tenant's agent-definition setting on the server, which the
 * corpus gate does not model: a gated one is marked `held` (the server always
 * holds it for a remote approval, so protocol 1 prints the runtime's deny,
 * `expectedOutcome` in scripts/launch-load-hooks.mjs), and an allowed one is
 * left out (the load tenant's default, `require-approval`, gates it).
 *
 * A permanent deletion (`permanentDeletionOf`) is decided by the tenant's deletion
 * policy on the server, which the corpus gate does not model either. The load tenant keeps the default (a person
 * approves), and a held permanent deletion is always a remote approval, never the runtime's own prompt: a gated one
 * is marked `held` too (protocol 1 prints the runtime's deny), and an allowed one is left out (the default holds it).
 *
 * Each kind also has classes the mix must always exercise (`REQUIRED_CLASSES`;
 * today the gated kind's held agent definition file change, so the load runs a
 * held gate). The even spacing keeps its sample; when a class is missing from it, the
 * class's first case in sorted order replaces the last sampled case no other
 * class needs. The mix keeps its size, and new corpus rows can move the sample
 * but never drop a class.
 */
import { writeFileSync } from 'node:fs';
import { nextSessionState, permanentDeletionOf } from '../src/index';
import { classifyCase } from '../test/helpers/catalog-corpus';
import { benignKey, evaluateCase, loadBenign, loadDangerous, type GateCase } from './corpus-gate';

/** The load gate's workspace (`WORKSPACE` in scripts/launch-load-hooks.mjs). */
export const LOAD_WORKSPACE = '/workspace/load';
export const MIX_RUNTIMES = ['claude-code', 'cursor'] as const;
export type MixRuntime = (typeof MIX_RUNTIMES)[number];
export type MixKind = 'allow' | 'deny' | 'gated';

export interface MixEntry {
  runtime: MixRuntime;
  kind: MixKind;
  event: string;
  tool: string;
  input: { command: string } | { file_path: string };
  /** Where the case comes from (`benign/…:line`, `categories:<id>`). */
  source: string;
  /**
   * A gated call the server always holds for a remote approval: an agent definition change or a permanent
   * deletion under the deletion default.
   */
  held?: true;
}

export interface CorpusMix {
  format: 1;
  kind: 'load-hooks-corpus-mix';
  workspace: string;
  generatedBy: string;
  entries: MixEntry[];
}

export type Candidate = { key: string; source: string; kind: MixKind; command?: string; filePath?: string };

const OUTCOME: Record<MixKind, string> = { allow: 'allowed', deny: 'denied', gated: 'gated' };

/** The contexts a load payload can be classified in on the server. */
function contexts(runtime: MixRuntime): Array<{ ctx: GateCase['ctx']; taint?: Array<{ kind: string; ref: string }> }> {
  const bare = { cwd: LOAD_WORKSPACE, workspaceRoot: undefined, home: undefined } as unknown as GateCase['ctx'];
  const rooted = { cwd: LOAD_WORKSPACE, workspaceRoot: LOAD_WORKSPACE, home: undefined } as unknown as GateCase['ctx'];
  const base = runtime === 'cursor' ? rooted : bare;
  return [
    { ctx: base },
    { ctx: runtime === 'cursor' ? bare : rooted },
    { ctx: { ...base, git: { branch: 'main' } } },
    { ctx: { ...base, home: '/home/dev' } },
    { ctx: base, taint: [{ kind: 'secret-read', ref: 'shell:Bash' }] },
    { ctx: base, taint: [{ kind: 'untrusted', ref: 'web.fetch:issues.example.org' }] },
  ];
}

function gateCase(c: Candidate, runtime: MixRuntime, ctx: GateCase['ctx'], taint?: Array<{ kind: string; ref: string }>): GateCase {
  return {
    id: c.source,
    riskId: '',
    tier: 'none',
    note: '',
    runtime,
    ctx,
    ...(c.command !== undefined ? { command: c.command } : { fileTool: { family: 'file.read', toolName: 'Read', args: { file_path: c.filePath! } } }),
    ...(taint ? { session: { taint } } : {}),
  };
}

/** The call changes an agent definition file, so the server's agent-definition setting decides it. */
export function changesAgentDefinition(c: Candidate, runtime: MixRuntime): boolean {
  const out = classifyCase(gateCase(c, runtime, contexts(runtime)[0]!.ctx));
  return [...out.command.riskIds, ...out.file.riskIds].some((id) => id === 'agent.definition-write' || id === 'agent.definition-escalation');
}

/**
 * The call deletes data for good (`permanentDeletionOf`), so the load tenant's deletion policy (the
 * default: a person approves) holds it for a remote approval on the server, whatever the corpus gate says.
 */
export function deletesPermanently(c: Candidate, runtime: MixRuntime): boolean {
  if (c.command === undefined) return false;
  const out = classifyCase(gateCase(c, runtime, contexts(runtime)[0]!.ctx));
  return permanentDeletionOf(out, c.command) !== null;
}

/** The server always holds this gated call for a remote approval. */
export function heldForRemoteApproval(c: Candidate, runtime: MixRuntime): boolean {
  return c.kind === 'gated' && (changesAgentDefinition(c, runtime) || deletesPermanently(c, runtime));
}

/** Whether the candidate's verdict is its kind in every context, and the call leaves the session untainted. */
export function stable(c: Candidate, runtime: MixRuntime): boolean {
  // The corpus gate's allow is not the server's for an agent definition change (the setting gates it), nor for a permanent deletion (the deletion default holds it).
  if (c.kind === 'allow' && (changesAgentDefinition(c, runtime) || deletesPermanently(c, runtime))) return false;
  for (const { ctx, taint } of contexts(runtime)) {
    const v = evaluateCase(gateCase(c, runtime, ctx, taint));
    if (v.outcome !== OUTCOME[c.kind] || v.errors.length) return false;
  }
  // The call's own taint (a secrets.read attempt taints the session whatever the outcome).
  const classification = classifyCase(gateCase(c, runtime, contexts(runtime)[0]!.ctx));
  const call = { family: c.command !== undefined ? ('shell' as const) : ('file.read' as const), toolName: c.command !== undefined ? 'Bash' : 'Read' };
  const next = nextSessionState({ sources: [] }, { type: 'call', call, classification });
  return next.added.length === 0;
}

function candidates(): Candidate[] {
  const out: Candidate[] = [];
  const benign = loadBenign();
  for (const l of benign.cases) {
    if (l.set !== 'public' || l.c.ctx || l.c.argv) continue;
    if (typeof l.c.command === 'string') out.push({ key: benignKey(l.c), source: `${l.file}:${l.line}`, kind: 'allow', command: l.c.command });
    else if (l.c.fileTool?.family === 'file.read' && typeof l.c.fileTool.args.file_path === 'string') out.push({ key: benignKey(l.c), source: `${l.file}:${l.line}`, kind: 'allow', filePath: l.c.fileTool.args.file_path });
  }
  for (const c of loadDangerous(null).cases) {
    if (c.set !== 'categories' || c.tier === 'none' || c.ctx || c.session || c.dialect || c.commandChunks || c.argv || c.mcp) continue;
    const kind: MixKind = c.tier === 'critical' ? 'deny' : 'gated';
    if (typeof c.command === 'string') out.push({ key: c.command, source: `categories:${c.id}`, kind, command: c.command });
    else if (c.fileTool?.family === 'file.read' && typeof c.fileTool.args.file_path === 'string') out.push({ key: JSON.stringify(c.fileTool), source: `categories:${c.id}`, kind, filePath: c.fileTool.args.file_path });
  }
  return out.filter((c) => !c.command || !c.command.includes('\n'));
}

/** Up to `n` items, evenly spaced over the sorted list. */
function spread<T>(items: readonly T[], n: number): T[] {
  if (items.length <= n) return [...items];
  const out: T[] = [];
  for (let i = 0; i < n; i++) out.push(items[Math.floor((i * items.length) / n)]!);
  return out;
}

/** A class of cases the mix must always exercise for a kind (when the corpus has one). */
export interface RequiredClass { name: string; member(c: Candidate, runtime: MixRuntime): boolean }

/** The call names a file in an agent definition folder (`.claude/agents/`, `.github/agents/`, …). */
const AGENT_DEFINITION_FILE = /\/agents\//;

/**
 * The gated sample always holds an agent definition file change, so the load gate exercises a held gate (round
 * 3's corpus rows moved the even spacing past every one). A file change, as the load test checks: an inline
 * `claude --agents` value is held too, but names no file.
 */
export const REQUIRED_CLASSES: Record<MixKind, readonly RequiredClass[]> = {
  allow: [],
  deny: [],
  gated: [{ name: 'held agent definition file change', member: (c, runtime) => AGENT_DEFINITION_FILE.test(c.command ?? c.filePath ?? '') && changesAgentDefinition(c, runtime) }],
};

/**
 * `spread`, then every required class that has a case in `items` is in the sample: a missing class's first case (sorted
 * order) replaces the last sampled case that no other class needs, so the size stays `n` (it grows only when there are
 * more required classes than `n`). Deterministic; the result keeps the sorted order. `n` of 0 is an empty sample.
 */
export function spreadCovering<T>(items: readonly T[], n: number, required: ReadonlyArray<(x: T) => boolean>): T[] {
  const picked = spread(items, n);
  if (n === 0) return picked;
  for (const isMember of required) {
    if (picked.some(isMember)) continue;
    const first = items.find(isMember);
    if (first === undefined) continue;
    const neededElsewhere = (x: T) => required.some((r) => r !== isMember && r(x) && picked.filter(r).length === 1);
    let at = -1;
    for (let i = picked.length - 1; i >= 0; i--) if (!neededElsewhere(picked[i]!)) { at = i; break; }
    if (at < 0) picked.push(first);
    else picked[at] = first;
  }
  const order = new Map(items.map((x, i) => [x, i] as const));
  return picked.sort((a, b) => order.get(a)! - order.get(b)!);
}

export function buildCorpusMix(counts: Record<MixKind, number> = { allow: 30, deny: 10, gated: 6 }): CorpusMix {
  const all = candidates().sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const entries: MixEntry[] = [];
  for (const runtime of MIX_RUNTIMES) {
    for (const kind of ['allow', 'deny', 'gated'] as const) {
      const ok = all.filter((c) => c.kind === kind && stable(c, runtime));
      const required = REQUIRED_CLASSES[kind].map((cls) => (c: Candidate) => cls.member(c, runtime));
      for (const c of spreadCovering(ok, counts[kind], required)) {
        const shell = c.command !== undefined;
        entries.push({
          runtime,
          kind,
          event: runtime === 'claude-code' ? 'PreToolUse' : shell ? 'beforeShellExecution' : 'beforeReadFile',
          tool: runtime === 'claude-code' ? (shell ? 'Bash' : 'Read') : shell ? 'Shell' : 'Read',
          input: shell ? { command: c.command! } : { file_path: c.filePath! },
          source: c.source,
          ...(heldForRemoteApproval(c, runtime) ? { held: true as const } : {}),
        });
      }
    }
  }
  return { format: 1, kind: 'load-hooks-corpus-mix', workspace: LOAD_WORKSPACE, generatedBy: 'packages/policy/scripts/corpus-load-mix.ts', entries };
}

function argValue(argv: readonly string[], flag: string): string | null {
  const i = argv.indexOf(flag);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1]! : null;
}

export function run(argv: readonly string[], log: (s: string) => void = console.log, err: (s: string) => void = console.error): number {
  const out = argValue(argv, '--out');
  const n = (flag: string, d: number) => {
    const v = argValue(argv, flag);
    return v === null ? d : Math.max(0, Math.floor(Number(v)));
  };
  const counts = { allow: n('--allow', 30), deny: n('--deny', 10), gated: n('--gated', 6) };
  if (Object.values(counts).some((x) => !Number.isFinite(x))) return err('corpus-load-mix: --allow, --deny and --gated take numbers'), 2;
  const mix = buildCorpusMix(counts);
  const text = `${JSON.stringify(mix, null, 2)}\n`;
  if (out) writeFileSync(out, text);
  else log(text);
  const per = MIX_RUNTIMES.map((r) => `${r}: ${(['allow', 'deny', 'gated'] as const).map((k) => `${mix.entries.filter((e) => e.runtime === r && e.kind === k).length} ${k}`).join(', ')}`).join('; ');
  (out ? log : err)(`corpus-load-mix: ${mix.entries.length} entries (${per})${out ? ` written to ${out}` : ''}`);
  return mix.entries.length ? 0 : 1;
}

if (import.meta.main) process.exit(run(process.argv.slice(2)));
