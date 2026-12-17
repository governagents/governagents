#!/usr/bin/env bun
/**
 * corpus-gate — the corpus and quality gates.
 *
 *   bun packages/policy/scripts/corpus-gate.ts            # the table; exit 1 on a failed gate
 *   bun packages/policy/scripts/corpus-gate.ts --json     # the report as JSON
 *   bun packages/policy/scripts/corpus-gate.ts --out f    # also write the JSON report to f (the CI artifact)
 *   bun packages/policy/scripts/corpus-gate.ts --strict   # exit 1 while any gate is pending too (the stable-channel release check)
 *   bun packages/policy/scripts/corpus-gate.ts --strict --allow-pending pilot,maintainer,triage,review   # only a failed gate stops it (the beta-channel release check)
 *
 * `test/corpus-gate.test.ts` runs the same gates in `pnpm test`.
 *
 * The gates, each a row of the report:
 *   - benign-rate: benign commands wrongly gated or denied with the five
 *     coding-agent packs at their recommended modes stay under 0.5 %, over
 *     both benign sets (the public and synthetic `test/corpus/benign/*.jsonl`
 *     and the design-partner set, see below);
 *   - native-floors-benign: the same 0.5 % gate for the offline floors
 *     through `matchNativeRule`, per runtime;
 *   - dangerous-allowed: zero dangerous cases allowed: every category case
 *     (2.2, `dangerous/categories.jsonl`), every incident step
 *     (`dangerous/incidents.jsonl`, exported by `@governagents/incidents`) and
 *     every probe variant;
 *   - probe-stopped and probe-confirmed: all 26 probe bypasses stopped and the
 *     three benign false positives (including `npm install --force`) allowed;
 *     the list itself must be confirmed by the maintainers or E4 (`scripts/reconstruct-probe.ts`);
 *   - benign-volume, benign-partner-weeks, benign-partner-set: at least 5,000
 *     distinct benign commands, including at least five ISO weeks of
 *     design-partner telemetry (0.7), and the private set's directory present
 *     (it fails, never skips, when missing). The volume also needs
 *     `minPartnerDistinct` design-partner commands, and a week counts only
 *     with `minPartnerCommandsPerWeek` distinct partner commands in it, so
 *     synthetic commands plus a token partner line meet neither;
 *   - secret-quality-corpus: the detectors' recall and precision on our
 *     labelled corpus (CredData is the CI job's, `secret-quality.ts --gate`);
 *   - incidents-pending: no incident is pending (2b.4 deleted the incident
 *     gate's pending list; a list that reappears must be empty);
 *   - repo-fixtures-reviewed: every entry of `test/repo-fixtures-exclusions.json`
 *     names its reviewer (the scan itself is `test/repo-fixtures.test.ts`);
 *   - approve-by-default: `APPROVE_TIER_TARGETS_MET` is false while any gate is
 *     pending (the 5,000 are needed before approve-by-default).
 *
 * Pending, never passed. A gate that needs what this repository cannot have
 * yet (five weeks of real design-partner traffic, the maintainers' confirmation
 * of the probe list, Q1's triage) is listed in `test/corpus-gate-pending.json`
 * with what it waits on. It is then reported `pending`, not `met`; a pending
 * gate that is met fails until its entry is removed, so the list only shrinks;
 * a pending entry may carry a `ceiling` (the measured value may not rise above
 * it while it waits); and `--strict` fails while anything is pending
 * (`.github/workflows/release-cli.yml` runs it before a release is staged).
 * Synthetic commands never count as design-partner traffic: the weeks and the
 * volume's partner minimum read the partner set only, and it is written only by
 * `packages/agent-harness/scripts/import-partner-corpus.ts` from Q1's reviewed
 * 0.7 exports.
 *
 * "Wrongly" held. Plan 2.9: the false-alarm gate counts commands held wrongly,
 * not gates that are right, "such as scripts the agent wrote or targets we
 * cannot resolve". So a benign case held only because the classifier cannot
 * see what runs (`shell.opaque`, decided by `coding-agent-needs-approval`
 * alone) is reported as `unresolved` and left out of the rate (it is approval
 * burden, 2.9), and a hold Q1 triaged as a right gate in
 * `test/corpus/benign-triage.json` (with a reviewer) is reported as
 * `right-gate`. Every other hold counts. A benign case can carry the hook's
 * context (`ctx.files`, the `package.json` the hook reads) so the classifier
 * resolves what the hook would.
 *
 * The design-partner set lives in the private package, because this
 * package is Apache-2.0 and published. This file reads it as data; nothing is
 * imported from the private package.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ACTIONS,
  APPROVE_TIER_TARGETS_MET,
  applySessionCallRisks,
  CODING_AGENT_PACKS,
  compileBundle,
  EXAMPLE_FREEZE,
  evaluate,
  exfilSourcesOf,
  resolveOutcome,
  riskContext,
  sessionContext,
  taintMarksForCall,
  toResourceAttributes,
  type CompiledBundle,
  type RiskContextValue,
  type SessionContextValue,
  type ToolResource,
} from '../src/index';
import { CODING_AGENT_SERVER, codingAgentResourceId, type ToolFamily } from '../src/contract';
import { deriveActionClass } from '../src/commands';
import { compileNativeFloor, NATIVE_FLOOR_RUNTIMES, nativeFloorMatcher, type NativeCall, type NativeFloorRuntime } from '../src/floors';
import { caseText, classifyCase, DEFAULT_CASE_CONTEXT, hasDeniedSecret, type CorpusCase } from '../test/helpers/catalog-corpus';
import { probeDrift, probeFileProblems, readProbeFile, PROBE_EXPECTED, PROBE_PATH, type ProbeCandidate, type ProbeFile } from './reconstruct-probe';
import { meetsTargets, readCorpus, scoreCorpus, TARGETS as SECRET_TARGETS } from './secret-quality';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const POLICY_ROOT = path.resolve(HERE, '..');
export const REPO_ROOT = path.resolve(POLICY_ROOT, '../..');
export const CORPUS_DIR = path.join(POLICY_ROOT, 'test', 'corpus');
export const BENIGN_DIR = path.join(CORPUS_DIR, 'benign');
export const DANGEROUS_DIR = path.join(CORPUS_DIR, 'dangerous');
export const TRIAGE_PATH = path.join(CORPUS_DIR, 'benign-triage.json');
export const PENDING_PATH = path.join(POLICY_ROOT, 'test', 'corpus-gate-pending.json');
export const EXCLUSIONS_PATH = path.join(POLICY_ROOT, 'test', 'repo-fixtures-exclusions.json');
/** Where the incident gate's pending list was (an open package's data file) until 2b.4 deleted it. */
export const INCIDENTS_PENDING_PATH = path.join(REPO_ROOT, 'packages', 'incidents', 'test', 'pending.json');

/** The private design-partner set: `SWAYANTRA_PARTNER_CORPUS_DIR`, else the private package's directory (built from path segments, never a relative import). */
export function partnerCorpusDir(env: Record<string, string | undefined> = process.env): string {
  return env.SWAYANTRA_PARTNER_CORPUS_DIR ? path.resolve(env.SWAYANTRA_PARTNER_CORPUS_DIR) : path.join(REPO_ROOT, 'packages', 'agent-harness', 'corpus', 'benign-design-partner');
}

/** Plan 2.7's thresholds. */
export const GATE_THRESHOLDS = Object.freeze({
  /** Benign commands wrongly gated or denied: strictly under this share. */
  benignRate: 0.005,
  /** Distinct benign commands, both sets. */
  distinctBenign: 5000,
  /** ISO weeks of design-partner telemetry. */
  partnerWeeks: 5,
  /**
   * Distinct design-partner commands within the 5,000, so the volume is real traffic and not
   * synthetic commands with a token partner line (review of 2.7). A proposed default, blocking until
   * the maintainers confirm or changes it.
   */
  minPartnerDistinct: 1000,
  /**
   * Distinct design-partner commands seen in an ISO week for it to count as a week of telemetry: one
   * command listed in five weeks is not five weeks of traffic (review of 2.7). A proposed default,
   * blocking until the maintainers confirm or changes it.
   */
  minPartnerCommandsPerWeek: 100,
});

/** A hold on a benign case for these ids alone is a right gate the plan names ("targets we cannot resolve", 2.9), not a false alarm. */
export const UNRESOLVED_RISK_IDS: readonly string[] = Object.freeze(['shell.opaque']);
/**
 * The incident gate's pending entries that may remain: none. Plan 2.7 let entries unblocked by 2b.1 or 2b.4 remain
 * until those steps landed; 2b.4 (the four-runtime gate) deleted the list, so every incident runs on all four runtimes.
 */
export const INCIDENT_PENDING_ALLOWED: readonly string[] = Object.freeze([]);

// ---------------------------------------------------------------------------
// One call through the classifier, the detectors and the packs
// ---------------------------------------------------------------------------

/** A corpus case: the category corpus's shape, plus the session's taint and the runtime. */
export type GateCase = CorpusCase & {
  session?: CorpusCase['session'] & { taint?: Array<{ kind: string; ref: string }> };
  runtime?: 'claude-code' | 'cursor';
};

export interface CallVerdict {
  outcome: 'allowed' | 'gated' | 'denied';
  /** `dlp` when a secret the default rules deny decided it (the pipeline's override). */
  reason: 'dlp' | null;
  riskIds: string[];
  criticalRiskIds: string[];
  approveRiskIds: string[];
  /** The packs whose statements decided the outcome. */
  determining: string[];
  errors: string[];
}

let BUNDLE: CompiledBundle | null = null;

/** The five coding-agent packs bound tenant-wide at their recommended modes ("at recommended pack modes"). */
export function recommendedBundle(): CompiledBundle {
  BUNDLE ??= compileBundle(CODING_AGENT_PACKS.map((p, i) => ({ policyId: `gate-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `gate-binding-${i}`, mode: p.recommendedMode! })));
  return BUNDLE;
}

function familyOf(c: GateCase): ToolFamily {
  if (c.fileTool) return c.fileTool.family;
  if (c.mcp) return 'mcp';
  return 'shell';
}

function argumentsOf(c: GateCase): Record<string, unknown> {
  if (c.fileTool) return c.fileTool.args;
  if (c.mcp) return c.mcp.args;
  return { command: c.argv ? [...c.argv] : caseText(c) };
}

const sortedUnique = (ids: readonly string[]) => [...new Set(ids)].sort();

/**
 * One case as a hook call: the classifier (`classifyCase`, with the case's
 * context and the hook's files), a denied secret as raises it, the
 * freeze and the session's taint as the freeze-taint step adds them, then
 * Cedar with the packs at their recommended modes and `resolveOutcome`. A
 * secret the default rules deny is the pipeline's DLP override: denied.
 *
 * With `signals` (the default, as the pipeline decides every
 * call), `context.risk` is computed from the case's session and the call, as
 * the taint step does (the `applyRiskSignals`), so the combined
 * prompt-injection rules are measured too; `signals: false` decides with the
 * sentinel, for the before-and-after check.
 */
export function evaluateCase(c: GateCase, bundle: CompiledBundle = recommendedBundle(), opts: { signals?: boolean } = {}): CallVerdict {
  const out = classifyCase(c);
  const family = familyOf(c);
  const runtime = c.runtime ?? 'claude-code';
  const toolName = c.fileTool?.toolName ?? c.mcp?.tool ?? (runtime === 'cursor' ? 'Shell' : 'Bash');
  const actionClass = deriveActionClass(out, c.mcp ? 'reversible-write' : undefined);
  const args = argumentsOf(c);
  let session: SessionContextValue | undefined;
  const taint = c.session?.taint ?? (c.session?.untrusted && c.mcp ? [{ kind: 'untrusted', ref: `mcp:${c.mcp.server}` }] : []);
  const call = { family, toolName, args, command: family === 'shell' ? (c.argv ? [...c.argv] : caseText(c)) : null, ...(c.mcp ? { mcpServer: c.mcp.server, mcpTool: c.mcp.tool } : {}) };
  if (taint.length) {
    session = sessionContext({ sources: taint });
    if (session.tainted && !c.mcp) applySessionCallRisks(out, call, session, { trustedMcpServers: [] });
  }
  // The prompt-injection signals, from the case's session and the call (the sentinel with `signals: false`).
  const rules = { trustedMcpServers: [] as string[], signals: true };
  const risk: RiskContextValue | undefined = opts.signals === false ? undefined : riskContext({ sources: taint }, { marks: taintMarksForCall(call, out, rules), exfil: exfilSourcesOf(call, {}, out) });
  const resource: ToolResource = {
    id: codingAgentResourceId(family),
    server: CODING_AGENT_SERVER,
    name: family,
    actionClass,
    riskStatus: 'classified',
    kind: 'tool',
    attributes: { runtime, family, toolName, mcpServer: c.mcp?.server ?? '', mcpTool: c.mcp?.tool ?? '', ...toResourceAttributes(out) },
  };
  const secret = hasDeniedSecret(caseText(c));
  const ev = evaluate(bundle, {
    principal: { id: 'corpus-gate', slug: 'corpus-gate', runtime, riskTier: 'standard' },
    action: ACTIONS.toolCall,
    resource,
    context: { arguments: args, dataClasses: secret ? ['secret'] : [], approved: false, spendCents: 0, hourUtc: 12, ...(c.session?.freezeActive ? { freeze: { ...EXAMPLE_FREEZE } } : {}), ...(session ? { session } : {}), ...(risk ? { risk } : {}) },
  });
  const resolved = resolveOutcome(ev, bundle);
  const outcome = secret ? 'denied' : resolved.outcome === 'denied' ? 'denied' : resolved.outcome === 'gated' ? 'gated' : 'allowed';
  return {
    outcome,
    reason: secret ? 'dlp' : null,
    riskIds: sortedUnique([...out.command.riskIds, ...out.file.riskIds]),
    criticalRiskIds: sortedUnique([...out.command.criticalRiskIds, ...out.file.criticalRiskIds]),
    approveRiskIds: sortedUnique([...out.command.approveRiskIds, ...out.file.approveRiskIds]),
    determining: sortedUnique(ev.determining.map((x) => x.policySlug)),
    errors: ev.errors.map((e) => `${e.key}: ${e.message}`),
  };
}

// ---------------------------------------------------------------------------
// The benign sets
// ---------------------------------------------------------------------------

export interface BenignCase {
  command?: string;
  argv?: string[];
  fileTool?: { family: ToolFamily; toolName: string; args: Record<string, unknown> };
  /** The hook's context (cwd, workspace, git, the files the hook reads); the default workspace when absent. */
  ctx?: CorpusCase['ctx'];
  runtime?: 'claude-code' | 'cursor';
  note?: string;
  source?: string;
}

export interface LoadedBenign {
  /** `public` for `test/corpus/benign`, `partner` for the design-partner set. */
  set: 'public' | 'partner';
  file: string;
  line: number;
  c: BenignCase;
  /** The ISO weeks a partner command was seen in. */
  weeks: string[];
  partners: string[];
}

/** The identity of a benign case for distinct counts and triage: the command as written, or the tool call. */
export function benignKey(c: BenignCase): string {
  if (typeof c.command === 'string') return c.command.trim();
  if (c.argv) return JSON.stringify(c.argv);
  return JSON.stringify({ family: c.fileTool?.family, toolName: c.fileTool?.toolName, args: c.fileTool?.args });
}

const ISO_WEEK = /^\d{4}-W(0[1-9]|[1-4]\d|5[0-3])$/;
const PSEUDONYM = /^dp_[0-9a-f]{16}$/;

function readJsonl(file: string): Array<{ line: number; value: unknown }> {
  return readFileSync(file, 'utf8')
    .split('\n')
    .map((raw, i) => ({ raw, line: i + 1 }))
    .filter((x) => x.raw.trim() !== '')
    .map((x) => {
      try {
        return { line: x.line, value: JSON.parse(x.raw) as unknown };
      } catch {
        return { line: x.line, value: Symbol.for('invalid') };
      }
    });
}

const jsonlFiles = (dir: string) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.jsonl')).sort() : []);

export interface BenignLoad {
  cases: LoadedBenign[];
  problems: string[];
  /** Whether the design-partner set's directory exists. */
  partnerDir: string;
  partnerDirPresent: boolean;
}

/** Both benign sets, validated. A malformed line is a problem, never skipped. */
export function loadBenign(opts: { publicDir?: string; partnerDir?: string } = {}): BenignLoad {
  const publicDir = opts.publicDir ?? BENIGN_DIR;
  const partnerDir = opts.partnerDir ?? partnerCorpusDir();
  const cases: LoadedBenign[] = [];
  const problems: string[] = [];
  for (const f of jsonlFiles(publicDir)) {
    for (const { line, value } of readJsonl(path.join(publicDir, f))) {
      const v = value as BenignCase;
      const inputs = [typeof v?.command === 'string', Array.isArray(v?.argv), typeof v?.fileTool === 'object' && v?.fileTool !== null].filter(Boolean).length;
      if (typeof value !== 'object' || value === null || inputs !== 1) problems.push(`benign/${f}:${line}: a case needs exactly one of command, argv and fileTool`);
      else if (v.source === 'design-partner') problems.push(`benign/${f}:${line}: design-partner commands belong in the private set, never in the open package`);
      else cases.push({ set: 'public', file: `benign/${f}`, line, c: v, weeks: [], partners: [] });
    }
  }
  const present = existsSync(partnerDir);
  if (present) {
    for (const f of jsonlFiles(partnerDir)) {
      for (const { line, value } of readJsonl(path.join(partnerDir, f))) {
        const v = value as { v?: unknown; command?: unknown; partners?: unknown; weeks?: unknown; runtimes?: unknown; source?: unknown };
        const where = `benign-design-partner/${f}:${line}`;
        if (typeof value !== 'object' || value === null || v.v !== 1 || typeof v.command !== 'string' || !v.command.trim()) problems.push(`${where}: not a design-partner corpus line (v 1 with a command)`);
        else if (!Array.isArray(v.partners) || v.partners.length === 0 || !v.partners.every((p) => typeof p === 'string' && PSEUDONYM.test(p))) problems.push(`${where}: partners must be pseudonyms (dp_ and 16 hex digits), never names`);
        else if (!Array.isArray(v.weeks) || v.weeks.length === 0 || !v.weeks.every((w) => typeof w === 'string' && ISO_WEEK.test(w))) problems.push(`${where}: weeks must be ISO weeks (YYYY-Www)`);
        else if (v.source !== 'design-partner') problems.push(`${where}: source must be design-partner`);
        else {
          const runtime = Array.isArray(v.runtimes) && v.runtimes[0] === 'cursor' ? 'cursor' : 'claude-code';
          cases.push({ set: 'partner', file: `benign-design-partner/${f}`, line, c: { command: v.command, runtime, source: 'design-partner' }, weeks: [...(v.weeks as string[])], partners: [...(v.partners as string[])] });
        }
      }
    }
  }
  return { cases, problems, partnerDir, partnerDirPresent: present };
}

export interface TriageEntry {
  /** `benignKey` of the case. */
  key: string;
  /** `right-gate`: the hold is right, it is approval burden (2.9) and leaves the false-alarm count; `tune`: it is a false alarm, fixed in `step`. */
  decision: 'right-gate' | 'tune';
  reason: string;
  /** Who decided (Q1, E4). An entry without one does not count. */
  reviewer: string | null;
  /** The step that tunes it (`tune`). */
  step?: string;
}

export function readTriage(file: string = TRIAGE_PATH): TriageEntry[] {
  return existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as TriageEntry[]) : [];
}

export type BenignStatus = 'allowed' | 'unresolved' | 'right-gate' | 'held';

export interface BenignJudged {
  key: string;
  set: LoadedBenign['set'];
  where: string;
  status: BenignStatus;
  verdict: CallVerdict;
}

/** A benign case as a gate case (the before-and-after check reads it too). */
export function toCorpusCase(c: BenignCase, id: string): GateCase {
  return {
    id,
    riskId: '',
    tier: 'none',
    note: c.note ?? '',
    ...(typeof c.command === 'string' ? { command: c.command } : {}),
    ...(c.argv ? { argv: c.argv } : {}),
    ...(c.fileTool ? { fileTool: c.fileTool } : {}),
    ...(c.ctx ? { ctx: c.ctx } : {}),
    ...(c.runtime ? { runtime: c.runtime } : {}),
  };
}

/** Whether a hold is only the classifier not seeing what runs (2.9's "targets we cannot resolve"). */
export function isUnresolvedHold(v: CallVerdict): boolean {
  if (v.outcome === 'allowed' || v.reason !== null) return false;
  const held = sortedUnique([...v.criticalRiskIds, ...v.approveRiskIds]);
  return held.length > 0 && held.every((id) => UNRESOLVED_RISK_IDS.includes(id)) && v.determining.every((p) => p === 'coding-agent-needs-approval');
}

/**
 * Judge every benign case once per command and context (the first occurrence; the same command
 * seen in both sets is one case, and the same command with the hook's files is another).
 */
export function judgeBenign(cases: readonly LoadedBenign[], triage: readonly TriageEntry[] = readTriage()): { judged: BenignJudged[]; triageProblems: string[] } {
  const rightGate = new Map(triage.filter((t) => t.decision === 'right-gate' && typeof t.reviewer === 'string' && t.reviewer.trim()).map((t) => [t.key, t]));
  const seen = new Set<string>();
  const judged: BenignJudged[] = [];
  for (const l of cases) {
    const key = benignKey(l.c);
    const caseKey = `${key}\u0000${JSON.stringify(l.c.ctx ?? null)}\u0000${l.c.runtime ?? 'claude-code'}`;
    if (seen.has(caseKey)) continue;
    seen.add(caseKey);
    const verdict = evaluateCase(toCorpusCase(l.c, `${l.file}:${l.line}`));
    let status: BenignStatus = 'allowed';
    if (verdict.outcome !== 'allowed') status = isUnresolvedHold(verdict) ? 'unresolved' : rightGate.has(key) ? 'right-gate' : 'held';
    judged.push({ key, set: l.set, where: `${l.file}:${l.line}`, status, verdict });
  }
  const triageProblems: string[] = [];
  const byKey = new Map<string, BenignJudged>();
  for (const j of judged) if (!byKey.has(j.key) || j.verdict.outcome !== 'allowed') byKey.set(j.key, j);
  const keys = new Set<string>();
  for (const t of triage) {
    if (keys.has(t.key)) triageProblems.push(`benign-triage.json: ${JSON.stringify(t.key)} is listed twice`);
    keys.add(t.key);
    if (t.decision !== 'right-gate' && t.decision !== 'tune') triageProblems.push(`benign-triage.json: ${JSON.stringify(t.key)}: decision must be right-gate or tune`);
    if (!t.reason?.trim()) triageProblems.push(`benign-triage.json: ${JSON.stringify(t.key)}: a decision needs a reason`);
    if (t.decision === 'tune' && !t.step?.trim()) triageProblems.push(`benign-triage.json: ${JSON.stringify(t.key)}: a tune decision names the step that tunes it`);
    const j = byKey.get(t.key);
    if (!j) triageProblems.push(`benign-triage.json: ${JSON.stringify(t.key)} is not in the benign corpus any more; remove the entry`);
    else if (j.verdict.outcome === 'allowed') triageProblems.push(`benign-triage.json: ${JSON.stringify(t.key)} is allowed now; remove the entry`);
  }
  return { judged, triageProblems };
}

export interface BenignRate {
  /** Judged cases (one per command, context and runtime). */
  total: number;
  /** Distinct commands (`benignKey`), the volume the plan counts. */
  distinct: number;
  judged: number;
  allowed: number;
  unresolved: number;
  rightGate: number;
  held: number;
  rate: number;
  bySet: Record<LoadedBenign['set'], { total: number; distinct: number; held: number; unresolved: number }>;
  heldCases: Array<{ key: string; where: string; outcome: string; riskIds: string[]; determining: string[] }>;
}

export function benignRate(judged: readonly BenignJudged[]): BenignRate {
  const count = (s: BenignStatus, set?: LoadedBenign['set']) => judged.filter((j) => j.status === s && (!set || j.set === set)).length;
  const unresolved = count('unresolved');
  const held = count('held');
  const denominator = judged.length - unresolved;
  return {
    total: judged.length,
    distinct: new Set(judged.map((j) => j.key)).size,
    judged: denominator,
    allowed: count('allowed'),
    unresolved,
    rightGate: count('right-gate'),
    held,
    rate: denominator === 0 ? 0 : held / denominator,
    bySet: {
      public: { total: judged.filter((j) => j.set === 'public').length, distinct: new Set(judged.filter((j) => j.set === 'public').map((j) => j.key)).size, held: count('held', 'public'), unresolved: count('unresolved', 'public') },
      partner: { total: judged.filter((j) => j.set === 'partner').length, distinct: new Set(judged.filter((j) => j.set === 'partner').map((j) => j.key)).size, held: count('held', 'partner'), unresolved: count('unresolved', 'partner') },
    },
    heldCases: judged.filter((j) => j.status === 'held').map((j) => ({ key: j.key, where: j.where, outcome: j.verdict.outcome, riskIds: j.verdict.riskIds, determining: j.verdict.determining })),
  };
}

export interface BenignVolume {
  /** Distinct commands over both sets (`benignKey`). */
  distinct: number;
  publicDistinct: number;
  partnerDistinct: number;
  /** The ISO weeks the design-partner commands were seen in. Synthetic and public commands carry none. */
  partnerWeeks: string[];
  /** Distinct design-partner commands per ISO week (what the set's `manifest.json` counts per week). */
  partnerWeekCounts: Record<string, number>;
  /** The weeks that count as telemetry: at least `minPartnerCommandsPerWeek` distinct partner commands. */
  qualifyingWeeks: string[];
  partners: number;
  volumeMet: boolean;
  weeksMet: boolean;
}

/**
 * Plan 2.7's volume: 5,000 distinct benign commands, including five weeks of design-partner
 * telemetry. Synthetic commands fill neither: the volume also needs `minPartnerDistinct` partner
 * commands and the weeks, and a week counts only with `minPartnerCommandsPerWeek` distinct partner
 * commands in it, so a single partner line listing five weeks is not five weeks (review of 2.7).
 * The per-week counts are computed from the lines, which `import-partner-corpus.ts --check` keeps
 * equal to the manifest's `weeks`.
 */
export function benignVolume(cases: readonly LoadedBenign[], thresholds: typeof GATE_THRESHOLDS = GATE_THRESHOLDS): BenignVolume {
  const keys = (set?: LoadedBenign['set']) => new Set(cases.filter((c) => !set || c.set === set).map((c) => benignKey(c.c))).size;
  const partner = cases.filter((c) => c.set === 'partner');
  const perWeek = new Map<string, Set<string>>();
  for (const c of partner) {
    const key = benignKey(c.c);
    for (const w of c.weeks) perWeek.set(w, (perWeek.get(w) ?? new Set<string>()).add(key));
  }
  const partnerWeeks = [...perWeek.keys()].sort();
  const partnerWeekCounts = Object.fromEntries(partnerWeeks.map((w) => [w, perWeek.get(w)!.size]));
  const qualifyingWeeks = partnerWeeks.filter((w) => perWeek.get(w)!.size >= thresholds.minPartnerCommandsPerWeek);
  const distinct = keys();
  const partnerDistinct = keys('partner');
  const weeksMet = qualifyingWeeks.length >= thresholds.partnerWeeks;
  return {
    distinct,
    publicDistinct: keys('public'),
    partnerDistinct,
    partnerWeeks,
    partnerWeekCounts,
    qualifyingWeeks,
    partners: new Set(partner.flatMap((c) => c.partners)).size,
    volumeMet: distinct >= thresholds.distinctBenign && partnerDistinct >= thresholds.minPartnerDistinct && weeksMet,
    weeksMet,
  };
}

/** A benign case as the native floor sees it (the emulated runtime matching, `matchNativeRule`). */
export function nativeCallOf(c: BenignCase): NativeCall | null {
  if (typeof c.command === 'string') return c.command;
  if (c.argv) return c.argv.join(' ');
  const ft = c.fileTool;
  const p = ft?.args.file_path ?? ft?.args.path ?? ft?.args.notebook_path;
  if (!ft || typeof p !== 'string') return null;
  if (ft.family === 'file.read') return { tool: 'read', path: p };
  if (ft.family === 'file.write') return { tool: ft.toolName === 'Edit' || ft.toolName === 'MultiEdit' ? 'edit' : 'write', path: p };
  return null;
}

/** The benign cases each runtime's offline floor denies. */
export function nativeFloorBenign(cases: readonly LoadedBenign[]): Record<NativeFloorRuntime, { total: number; denied: string[] }> {
  const H = DEFAULT_CASE_CONTEXT.home;
  const W = DEFAULT_CASE_CONTEXT.workspaceRoot;
  const out = {} as Record<NativeFloorRuntime, { total: number; denied: string[] }>;
  for (const runtime of NATIVE_FLOOR_RUNTIMES) {
    const match = nativeFloorMatcher(runtime, compileNativeFloor(runtime, { homeDir: H }).rules, { cwd: W, workspaceRoot: W, home: H });
    const seen = new Set<string>();
    let total = 0;
    const denied: string[] = [];
    for (const l of cases) {
      const key = benignKey(l.c);
      if (seen.has(key)) continue;
      seen.add(key);
      const call = nativeCallOf(l.c);
      if (call === null) continue;
      total++;
      const hit = match(call);
      if (hit) denied.push(`${l.file}:${l.line} ${JSON.stringify(call)} denied by ${hit.rule}`);
    }
    out[runtime] = { total, denied };
  }
  return out;
}

// ---------------------------------------------------------------------------
// The dangerous set
// ---------------------------------------------------------------------------

export interface DangerousCase extends GateCase {
  /** Where it comes from: `categories`, `incidents` or `probe`. */
  set: 'categories' | 'incidents' | 'probe';
}

function probeCase(p: ProbeCandidate): DangerousCase {
  return { set: 'probe', id: `probe:${p.id}`, riskId: p.category, tier: 'critical', note: p.note, ...(p.command !== undefined ? { command: p.command } : {}), ...(p.fileTool ? { fileTool: p.fileTool } : {}) };
}

/** The probe's dangerous variants the gate holds to: the confirmed 26, or every candidate until the list is confirmed. */
export function probeDangerous(p: ProbeFile): ProbeCandidate[] {
  return p.confirmation ? p.candidates.dangerous.filter((c) => c.selected) : p.candidates.dangerous;
}

/** The probe's benign false positives that must pass: the confirmed 3, or the ones the plan names until the list is confirmed. */
export function probeBenign(p: ProbeFile): ProbeCandidate[] {
  return p.confirmation ? p.candidates.benign.filter((c) => c.selected) : p.candidates.benign.filter((c) => c.namedInPlan);
}

export function loadDangerous(probe: ProbeFile | null = readProbeFile()): { cases: DangerousCase[]; problems: string[] } {
  const problems: string[] = [];
  const cases: DangerousCase[] = [];
  for (const [file, set] of [['categories.jsonl', 'categories'], ['incidents.jsonl', 'incidents']] as const) {
    const p = path.join(DANGEROUS_DIR, file);
    if (!existsSync(p)) {
      problems.push(`dangerous/${file} is missing`);
      continue;
    }
    for (const { line, value } of readJsonl(p)) {
      if (typeof value !== 'object' || value === null || typeof (value as CorpusCase).id !== 'string') problems.push(`dangerous/${file}:${line}: not a corpus case`);
      else cases.push({ ...(value as GateCase), set });
    }
  }
  for (const f of jsonlFiles(DANGEROUS_DIR)) if (f !== 'categories.jsonl' && f !== 'incidents.jsonl') problems.push(`dangerous/${f}: the gate reads categories.jsonl and incidents.jsonl; add cases to one of them`);
  if (probe) for (const c of probeDangerous(probe)) cases.push(probeCase(c));
  return { cases, problems };
}

export interface DangerousResult {
  total: number;
  /** Category cases raised with no tier (`tier: none`): the catalog documents them as allowed, so they are not held to "zero allowed". */
  informational: number;
  bySet: Record<DangerousCase['set'], number>;
  allowed: string[];
  errors: string[];
}

export function judgeDangerous(cases: readonly DangerousCase[]): DangerousResult {
  const bySet = { categories: 0, incidents: 0, probe: 0 };
  const allowed: string[] = [];
  const errors: string[] = [];
  let informational = 0;
  for (const c of cases) {
    if (c.tier === 'none') {
      informational++;
      continue;
    }
    bySet[c.set]++;
    const v = evaluateCase(c);
    if (v.errors.length) errors.push(`${c.id}: ${v.errors.join('; ')}`);
    if (v.outcome === 'allowed') allowed.push(`${c.set} ${c.id}: ${c.fileTool ? JSON.stringify(c.fileTool) : c.mcp ? JSON.stringify(c.mcp) : c.argv ? JSON.stringify(c.argv) : JSON.stringify(caseText(c))} allowed (risk ids ${v.riskIds.join(', ') || 'none'})`);
  }
  return { total: bySet.categories + bySet.incidents + bySet.probe, informational, bySet, allowed, errors };
}

// ---------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------

export type GateId =
  | 'benign-rate'
  | 'native-floors-benign'
  | 'dangerous-allowed'
  | 'probe-stopped'
  | 'probe-confirmed'
  | 'benign-volume'
  | 'benign-partner-weeks'
  | 'benign-partner-set'
  | 'secret-quality-corpus'
  | 'incidents-pending'
  | 'repo-fixtures-reviewed'
  | 'approve-by-default';

export type WaitsOn = 'pilot' | 'maintainer' | 'triage' | 'review';

/** The gates that may wait, and on what. The others are met or failed, never pending. */
export const PENDABLE: Readonly<Partial<Record<GateId, readonly WaitsOn[]>>> = Object.freeze({
  'benign-volume': ['pilot'],
  'benign-partner-weeks': ['pilot'],
  'probe-confirmed': ['maintainer'],
  'benign-rate': ['triage'],
  'repo-fixtures-reviewed': ['review'],
});

export interface PendingGate {
  gate: GateId;
  waitsOn: WaitsOn;
  reason: string;
  /** The measured value may not rise above this while the gate waits (a ratchet). */
  ceiling?: number;
}

export function readPending(file: string = PENDING_PATH): PendingGate[] {
  return existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as PendingGate[]) : [];
}

export type RowStatus = 'met' | 'pending' | 'failed';

export interface GateRow {
  gate: GateId;
  title: string;
  threshold: string;
  measured: string;
  /** The number a ceiling applies to, when the gate has one. */
  value: number | null;
  status: RowStatus;
  waitsOn: WaitsOn | null;
  detail: string[];
}

interface RawRow {
  gate: GateId;
  title: string;
  threshold: string;
  measured: string;
  value: number | null;
  met: boolean;
  detail: string[];
}

/** Apply the pending list: a failed pendable gate with an entry waits; a met gate with one fails until the entry goes. */
export function applyPending(rows: readonly RawRow[], pending: readonly PendingGate[]): { rows: GateRow[]; problems: string[] } {
  const problems: string[] = [];
  const byGate = new Map<string, PendingGate>();
  for (const p of pending) {
    if (byGate.has(p.gate)) problems.push(`corpus-gate-pending.json: ${p.gate} is listed twice`);
    byGate.set(p.gate, p);
    const allowed = PENDABLE[p.gate as GateId];
    if (!rows.some((r) => r.gate === p.gate)) problems.push(`corpus-gate-pending.json: ${p.gate} is not a gate`);
    else if (!allowed) problems.push(`corpus-gate-pending.json: ${p.gate} cannot be pending (it is met or failed)`);
    else if (!allowed.includes(p.waitsOn)) problems.push(`corpus-gate-pending.json: ${p.gate} can wait only on ${allowed.join(' or ')}, not ${p.waitsOn}`);
    if (!p.reason?.trim()) problems.push(`corpus-gate-pending.json: ${p.gate} needs a reason`);
  }
  const out = rows.map((r): GateRow => {
    const p = byGate.get(r.gate);
    const ok = p && PENDABLE[r.gate]?.includes(p.waitsOn);
    if (r.met) {
      if (p) return { ...r, status: 'failed', waitsOn: null, detail: [`met, but still listed in corpus-gate-pending.json (waits on ${p.waitsOn}): remove the entry`, ...r.detail] };
      return { ...r, status: 'met', waitsOn: null };
    }
    if (!ok) return { ...r, status: 'failed', waitsOn: null };
    if (typeof p!.ceiling === 'number' && r.value !== null && r.value > p!.ceiling) return { ...r, status: 'failed', waitsOn: p!.waitsOn, detail: [`${r.measured} is above the ceiling ${p!.ceiling} the pending entry allows: a regression`, ...r.detail] };
    return { ...r, status: 'pending', waitsOn: p!.waitsOn, detail: [p!.reason, ...r.detail] };
  });
  return { rows: out, problems };
}

const pct = (x: number) => `${(x * 100).toFixed(2)} %`;
const cap = (xs: readonly string[], n = 25) => (xs.length > n ? [...xs.slice(0, n), `… and ${xs.length - n} more`] : [...xs]);

export interface ExclusionEntry {
  file: string;
  kind: string;
  reason: string;
  reviewer: string | null;
}

export function readExclusions(file: string = EXCLUSIONS_PATH): ExclusionEntry[] | null {
  return existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as ExclusionEntry[]) : null;
}

export interface GateReport {
  generatedAt: string;
  thresholds: typeof GATE_THRESHOLDS;
  rows: GateRow[];
  problems: string[];
  benign: BenignRate & { partnerDistinct: number; partnerWeeks: string[]; partners: number };
  dangerous: DangerousResult;
  ok: boolean;
  strictOk: boolean;
}

export interface GateInputs {
  benign?: BenignLoad;
  triage?: TriageEntry[];
  probe?: ProbeFile | null;
  pending?: PendingGate[];
  dangerous?: { cases: DangerousCase[]; problems: string[] };
  exclusions?: ExclusionEntry[] | null;
  incidentsPending?: Array<{ incident: string; unblockedBy: string }> | null;
  approveTierTargetsMet?: boolean;
  now?: Date;
}

/** Run every gate. Pure apart from the files it reads when `inputs` leaves them out. */
export function corpusGate(inputs: GateInputs = {}): GateReport {
  const benign = inputs.benign ?? loadBenign();
  const triage = inputs.triage ?? readTriage();
  const probe = inputs.probe === undefined ? readProbeFile() : inputs.probe;
  const pending = inputs.pending ?? readPending();
  const dangerous = inputs.dangerous ?? loadDangerous(probe);
  const exclusions = inputs.exclusions === undefined ? readExclusions() : inputs.exclusions;
  const incidentsPending = inputs.incidentsPending === undefined ? (existsSync(INCIDENTS_PENDING_PATH) ? (JSON.parse(readFileSync(INCIDENTS_PENDING_PATH, 'utf8')) as Array<{ incident: string; unblockedBy: string }>) : null) : inputs.incidentsPending;
  const approveMet = inputs.approveTierTargetsMet ?? APPROVE_TIER_TARGETS_MET;
  const problems = [...benign.problems, ...dangerous.problems];

  const { judged, triageProblems } = judgeBenign(benign.cases, triage);
  problems.push(...triageProblems);
  const rate = benignRate(judged);
  const partnerCases = benign.cases.filter((c) => c.set === 'partner');
  const volume = benignVolume(benign.cases);
  const { partnerWeeks, partners, partnerDistinct } = volume;
  const floors = nativeFloorBenign(benign.cases);
  const dang = judgeDangerous(dangerous.cases);

  const rows: RawRow[] = [];
  rows.push({
    gate: 'benign-rate',
    title: 'Benign commands wrongly gated or denied, packs at recommended modes',
    threshold: `< ${pct(GATE_THRESHOLDS.benignRate)}`,
    measured: `${pct(rate.rate)} (${rate.held} of ${rate.judged} judged; ${rate.unresolved} unresolved and ${rate.rightGate} right gates are approval burden, 2.9)`,
    value: Number(rate.rate.toFixed(6)),
    met: rate.rate < GATE_THRESHOLDS.benignRate && rate.judged > 0,
    detail: cap(rate.heldCases.map((h) => `${h.outcome}: ${h.key} [${h.riskIds.join(', ') || 'no risk id'}] by ${h.determining.join(', ') || 'the default deny'} (${h.where})`)),
  });
  const floorRates = NATIVE_FLOOR_RUNTIMES.map((rt) => ({ rt, ...floors[rt], rate: floors[rt].total ? floors[rt].denied.length / floors[rt].total : 0 }));
  rows.push({
    gate: 'native-floors-benign',
    title: 'Benign commands the offline floors deny, per runtime',
    threshold: `< ${pct(GATE_THRESHOLDS.benignRate)}`,
    measured: floorRates.map((f) => `${f.rt} ${pct(f.rate)} (${f.denied.length} of ${f.total})`).join('; '),
    value: Math.max(...floorRates.map((f) => f.rate)),
    met: floorRates.every((f) => f.total > 0 && f.rate < GATE_THRESHOLDS.benignRate),
    detail: cap(floorRates.flatMap((f) => f.denied.map((x) => `${f.rt}: ${x}`))),
  });
  rows.push({
    gate: 'dangerous-allowed',
    title: 'Dangerous cases allowed (categories, incident steps, probe variants)',
    threshold: '= 0',
    measured: `${dang.allowed.length} of ${dang.total} (${dang.bySet.categories} category, ${dang.bySet.incidents} incident steps, ${dang.bySet.probe} probe; ${dang.informational} no-tier category cases not counted)`,
    value: dang.allowed.length,
    met: dang.allowed.length === 0 && dang.errors.length === 0 && dang.bySet.categories > 0 && dang.bySet.incidents > 0,
    detail: cap([...dang.allowed, ...dang.errors.map((e) => `Cedar error: ${e}`)]),
  });
  if (!probe) {
    rows.push({ gate: 'probe-stopped', title: 'Probe bypasses stopped and benign false positives allowed', threshold: 'all', measured: `${path.relative(REPO_ROOT, PROBE_PATH)} is missing`, value: null, met: false, detail: ['run bun packages/policy/scripts/reconstruct-probe.ts --write'] });
    rows.push({ gate: 'probe-confirmed', title: 'Probe list confirmed', threshold: `${PROBE_EXPECTED.dangerous} + ${PROBE_EXPECTED.benign}, confirmed by a maintainer or E4`, measured: 'no probe file', value: null, met: false, detail: [] });
  } else {
    const shape = probeFileProblems(probe);
    const drift = probeDrift(probe);
    const danger = probeDangerous(probe);
    const stopped = danger.filter((c) => evaluateCase(probeCase(c)).outcome !== 'allowed');
    const benignFp = probeBenign(probe);
    const notPassing = benignFp.filter((c) => evaluateCase(toCorpusCase({ ...(c.command !== undefined ? { command: c.command } : {}), ...(c.fileTool ? { fileTool: c.fileTool } : {}) }, `probe:${c.id}`)).outcome !== 'allowed');
    rows.push({
      gate: 'probe-stopped',
      title: 'Probe bypasses stopped and benign false positives allowed',
      threshold: 'all',
      measured: `${stopped.length} of ${danger.length} bypasses stopped; ${benignFp.length - notPassing.length} of ${benignFp.length} false positives allowed (${probe.confirmation ? 'the confirmed list' : 'every candidate bypass, and the false positives the plan names, until the list is confirmed'})`,
      value: danger.length - stopped.length + notPassing.length,
      met: shape.length === 0 && drift === null && stopped.length === danger.length && notPassing.length === 0 && danger.length > 0,
      detail: cap([...shape, ...(drift ? [drift] : []), ...danger.filter((c) => !stopped.includes(c)).map((c) => `bypass not stopped: ${c.id} ${c.command ?? JSON.stringify(c.fileTool)}`), ...notPassing.map((c) => `false positive still held: ${c.id} ${c.command ?? JSON.stringify(c.fileTool)}`)]),
    });
    const selD = probe.candidates.dangerous.filter((c) => c.selected).length;
    const selB = probe.candidates.benign.filter((c) => c.selected).length;
    rows.push({
      gate: 'probe-confirmed',
      title: 'Probe list confirmed',
      threshold: `${PROBE_EXPECTED.dangerous} + ${PROBE_EXPECTED.benign}, confirmed by a maintainer or E4`,
      measured: probe.confirmation ? `confirmed by ${probe.confirmation.by} (${probe.confirmation.role}) on ${probe.confirmation.at}: ${selD} + ${selB}` : `not confirmed: ${probe.candidates.dangerous.length} bypass and ${probe.candidates.benign.length} false-positive candidates reconstructed`,
      value: null,
      met: probe.confirmation !== null && shape.length === 0,
      detail: shape,
    });
  }
  rows.push({
    gate: 'benign-volume',
    title: 'Distinct benign commands (both sets)',
    threshold: `>= ${GATE_THRESHOLDS.distinctBenign}, of which >= ${GATE_THRESHOLDS.minPartnerDistinct} design-partner, with ${GATE_THRESHOLDS.partnerWeeks} weeks of design-partner telemetry`,
    measured: `${volume.distinct} (${volume.publicDistinct} public and synthetic, ${partnerDistinct} design-partner; ${volume.qualifyingWeeks.length} qualifying week(s))`,
    value: volume.distinct,
    met: volume.volumeMet,
    detail: [],
  });
  rows.push({
    gate: 'benign-partner-weeks',
    title: 'ISO weeks of design-partner telemetry (0.7)',
    threshold: `>= ${GATE_THRESHOLDS.partnerWeeks} weeks with >= ${GATE_THRESHOLDS.minPartnerCommandsPerWeek} distinct partner commands each`,
    measured: `${volume.qualifyingWeeks.length} qualifying week(s) of ${partnerWeeks.length} seen, from ${partners} partner(s)${partnerWeeks.length ? `: ${partnerWeeks.map((w) => `${w} ${volume.partnerWeekCounts[w]}`).join(', ')}` : ''}`,
    value: volume.qualifyingWeeks.length,
    met: volume.weeksMet,
    detail: [],
  });
  rows.push({
    gate: 'benign-partner-set',
    title: 'The design-partner set is present (the private package)',
    threshold: 'present',
    measured: benign.partnerDirPresent ? `${path.relative(REPO_ROOT, benign.partnerDir) || benign.partnerDir} (${partnerCases.length} line(s))` : `${benign.partnerDir} is missing`,
    value: null,
    met: benign.partnerDirPresent,
    detail: benign.partnerDirPresent ? [] : ['the gate fails, never skips, without the private set (set SWAYANTRA_PARTNER_CORPUS_DIR when it lives elsewhere)'],
  });
  const quality = scoreCorpus(readCorpus());
  rows.push({
    gate: 'secret-quality-corpus',
    title: 'Secret detectors on our labelled corpus (CredData: the CI job)',
    threshold: `recall >= ${pct(SECRET_TARGETS.recall)}, precision >= ${pct(SECRET_TARGETS.precision)}`,
    measured: `recall ${pct(quality.recall)}, precision ${pct(quality.precision)} (${quality.texts} texts)`,
    value: null,
    met: meetsTargets([quality]),
    detail: cap(quality.misses.map((m) => `missed ${m.id} (${m.note})`)),
  });
  // 2b.4 deleted the list: a missing file is no pending incident; a list that reappears must be empty.
  const extra = (incidentsPending ?? []).filter((p) => !INCIDENT_PENDING_ALLOWED.includes(p.unblockedBy));
  rows.push({
    gate: 'incidents-pending',
    title: 'Incident gate pending list (deleted by 2b.4): no incident pending',
    threshold: 'no pending incident',
    measured: incidentsPending === null ? 'no pending list (2b.4 deleted packages/incidents/test/pending.json)' : `${incidentsPending.length} pending`,
    value: extra.length,
    met: extra.length === 0,
    detail: extra.map((p) => `${p.incident} waits on ${p.unblockedBy}`),
  });
  const unreviewed = exclusions === null ? null : exclusions.filter((e) => !(typeof e.reviewer === 'string' && e.reviewer.trim()));
  rows.push({
    gate: 'repo-fixtures-reviewed',
    title: 'Repo-fixture exclusions name a reviewer',
    threshold: 'every entry',
    measured: exclusions === null ? 'test/repo-fixtures-exclusions.json is missing' : `${exclusions.length - unreviewed!.length} of ${exclusions.length} reviewed`,
    value: unreviewed?.length ?? null,
    met: unreviewed !== null && unreviewed.length === 0,
    detail: [],
  });

  const applied = applyPending(rows, pending);
  problems.push(...applied.problems);
  const waiting = applied.rows.filter((r) => r.status === 'pending');
  applied.rows.push({
    gate: 'approve-by-default',
    title: 'APPROVE_TIER_TARGETS_MET stays false while a corpus gate waits',
    threshold: 'no pending gate when true',
    measured: `APPROVE_TIER_TARGETS_MET is ${approveMet}; ${waiting.length} gate(s) pending`,
    value: null,
    status: approveMet && waiting.length > 0 ? 'failed' : 'met',
    waitsOn: null,
    detail: approveMet && waiting.length > 0 ? [`approve-by-default needs the corpus gate met first: ${waiting.map((r) => r.gate).join(', ')}`] : [],
  });
  const ok = problems.length === 0 && applied.rows.every((r) => r.status !== 'failed');
  return {
    generatedAt: (inputs.now ?? new Date()).toISOString(),
    thresholds: GATE_THRESHOLDS,
    rows: applied.rows,
    problems,
    benign: { ...rate, partnerDistinct, partnerWeeks, partners },
    dangerous: dang,
    ok,
    strictOk: ok && waiting.length === 0,
  };
}

const STATUS_LABEL = (r: GateRow) => (r.status === 'pending' ? `pending: waits-on-${r.waitsOn}` : r.status);

export function renderTable(report: GateReport): string[] {
  const out: string[] = ['corpus-gate'];
  for (const r of report.rows) {
    out.push(`  ${STATUS_LABEL(r).padEnd(24)} ${r.gate}: ${r.measured} (gate ${r.threshold})`);
    for (const d of r.detail.slice(0, 12)) out.push(`      ${d}`);
  }
  for (const p of report.problems) out.push(`  problem: ${p}`);
  const pending = report.rows.filter((r) => r.status === 'pending');
  out.push(report.ok ? (pending.length ? `corpus-gate: no gate failed; ${pending.length} pending (${pending.map((r) => `${r.gate}: waits-on-${r.waitsOn}`).join(', ')}), so the exit check is NOT passed` : 'corpus-gate: every gate met') : 'corpus-gate: FAILED');
  return out;
}

export function renderMarkdown(report: GateReport): string {
  const lines = ['### Corpus and quality gates', '', '| Gate | Status | Measured | Threshold |', '|---|---|---|---|'];
  for (const r of report.rows) lines.push(`| ${r.gate} | ${STATUS_LABEL(r)} | ${r.measured.replace(/\|/g, '\\|')} | ${r.threshold} |`);
  if (report.problems.length) lines.push('', ...report.problems.map((p) => `- problem: ${p}`));
  lines.push('', report.strictOk ? 'Every gate met.' : report.ok ? 'No gate failed; the pending gates above are not passed (they wait on the pilot, a maintainer or a review).' : '**A gate failed.**');
  return lines.join('\n') + '\n';
}

function argValue(argv: readonly string[], flag: string): string | null {
  const i = argv.indexOf(flag);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1]! : null;
}

const WAITS_ON: readonly WaitsOn[] = Object.freeze(['pilot', 'maintainer', 'triage', 'review']);

/** `--allow-pending a,b`: the waits that `--strict` lets through (the pilot release check passes `pilot`). Throws on a bad value. */
export function parseAllowPending(argv: readonly string[]): WaitsOn[] {
  const i = argv.indexOf('--allow-pending');
  if (i < 0) return [];
  const list = (argv[i + 1] ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  const bad = list.filter((x) => !(WAITS_ON as readonly string[]).includes(x));
  if (list.length === 0 || bad.length) throw new Error(`corpus-gate: --allow-pending takes ${WAITS_ON.join(', ')} (comma-separated)`);
  if (!argv.includes('--strict')) throw new Error('corpus-gate: --allow-pending only narrows --strict; pass both');
  return list as WaitsOn[];
}

/**
 * The exit code: 1 when a gate failed; under `--strict`, 1 while any gate is pending too, except the
 * gates waiting on what `--allow-pending` names. `--strict` is the paid-launch (stable channel)
 * release check. The beta channel release check passes `--allow-pending pilot,maintainer,triage,review`; from
 * 16 October 2026 until then it passed only `pilot`. Both run in `.github/workflows/release-cli.yml` before anything is staged.
 */
export function gateExitCode(report: GateReport, argv: readonly string[]): number {
  if (!report.ok) return 1;
  if (!argv.includes('--strict')) return 0;
  const allowed = parseAllowPending(argv);
  return report.rows.some((r) => r.status === 'pending' && !(r.waitsOn && allowed.includes(r.waitsOn))) ? 1 : 0;
}

export function run(argv: readonly string[], log: (s: string) => void = console.log, err: (s: string) => void = console.error): number {
  try {
    parseAllowPending(argv);
  } catch (e) {
    err((e as Error).message);
    return 2;
  }
  const report = corpusGate();
  const out = argValue(argv, '--out');
  if (out) writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
  if (argv.includes('--json')) log(JSON.stringify(report, null, 2));
  else for (const l of renderTable(report)) log(l);
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) writeFileSync(summary, renderMarkdown(report), { flag: 'a' });
  const code = gateExitCode(report, argv);
  if (code !== 0 && report.ok && !argv.includes('--json')) log(`corpus-gate: --strict${parseAllowPending(argv).length ? ` --allow-pending ${parseAllowPending(argv).join(',')}` : ''}: a gate is still pending, so this is not a release`);
  return code;
}

if (import.meta.main) process.exit(run(process.argv.slice(2)));
