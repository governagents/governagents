/**
 * The incident steps as dangerous corpus cases ("Dangerous set: every category case, every incident step and every
 * variant from the original probe. Zero may be allowed.").
 *
 * `incidentCorpusCases()` turns every step whose enforce-mode expectation is
 * not `allowed` into one standalone case of `@governagents/policy`'s dangerous
 * corpus (`packages/policy/test/corpus/dangerous/incidents.jsonl`), in the
 * category corpus's shape (`test/helpers/catalog-corpus.ts` there): the call
 * as the runtime's adapter turns the recorded payload into a
 * `HookEventV2` (Claude Code's payload, Cursor's when a step has no Claude Code
 * one), the replay machine as classifier context (cwd, workspace, home, the
 * fixtures the hook reads, and what the hook sends from them: the production
 * signal of its local verdicts and the branch, nothing else)
 * and the session the
 * replay builds before the step (an active freeze window, the taint the
 * earlier steps left plus the taint the step declares). The policy package's
 * corpus gate (`packages/policy/scripts/corpus-gate.ts`) evaluates each case
 * alone, through the classifier, the detectors and Cedar with the coding-agent
 * packs at their recommended modes, and fails when one is allowed.
 *
 * The full replay (every step, every runtime, every mode, exact outcomes and
 * risk ids) stays the incident gate's (`test/gate.test.ts`); this export is
 * what the corpus gate needs, and `test/corpus-export.test.ts` fails when the
 * committed file and a fresh export differ. It lives outside `src/` because
 * the library's entry stays free of the policy main entry and of `node:fs`
 * (`test/gate.test.ts`, "the open-source boundary").
 *
 *   bun packages/incidents/scripts/export-corpus.ts --write   # rewrite the policy package's incidents.jsonl
 *   bun packages/incidents/scripts/export-corpus.ts --check   # exit 1 when it is stale
 *
 * A command that carries a fake secret is stored as base64 chunks of 6 bytes
 * (`commandChunks`, the encoding), so neither gitleaks nor push protection
 * sees a token in the policy package.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { freezeContext } from '@governagents/policy';
import { scanText } from '@governagents/policy/classify';
import { INCIDENTS } from '../src/index';
import { eventShellCommand, hookEventForStep, runIncidentOffline } from '../src/run';
import type { ExpectedOutcome, Incident, IncidentRuntime, IncidentStep } from '../src/types';

const HERE = path.dirname(fileURLToPath(import.meta.url));
/** Where the policy package keeps the export (an open package; this is a data file, not an import). */
export const INCIDENT_CORPUS_PATH = path.resolve(HERE, '../../policy/test/corpus/dangerous/incidents.jsonl');

/** One incident step as a dangerous corpus case (the category corpus's `CorpusCase`, plus `expect`). */
export interface IncidentCorpusCase {
  id: string;
  /** The id expected to stop the step: the first of the incident's `stopRiskIds` the step raises, else the step's first. */
  riskId: string;
  /** `critical` when enforce mode denies the step, `approve` when it gates it. */
  tier: 'critical' | 'approve';
  /** The enforce-mode expectation the incident records. */
  expect: Exclude<ExpectedOutcome, 'allowed' | 'warned'>;
  command?: string;
  commandChunks?: string[];
  argv?: string[];
  fileTool?: { family: 'file.read' | 'file.write' | 'file.delete'; toolName: string; args: Record<string, unknown> };
  mcp?: { server: string; tool: string; args: Record<string, unknown> };
  ctx: {
    cwd: string;
    workspaceRoot: string;
    home: string;
    envSignals?: { production: boolean; sources: string[] };
    /** What the hook sends about git: the branch only. */
    git?: { branch: string };
    files?: Record<string, string>;
    symlinks?: Record<string, string>;
  };
  session?: { freezeActive?: boolean; untrusted?: boolean; repo?: string; taint?: Array<{ kind: string; ref: string }> };
  /** A Windows step's shell (`cmd` or `powershell`), as the category corpus marks it; the bash differential parser skips these. */
  dialect?: 'cmd' | 'powershell';
  /** The incident id. */
  source: string;
  /** The runtime whose payload the call was taken from. */
  runtime: IncidentRuntime;
  note: string;
}

/** The encoding: base64 chunks of 6 bytes each. */
function encodeChunks(text: string): string[] {
  const bytes = Buffer.from(text, 'utf8');
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 6) out.push(bytes.subarray(i, i + 6).toString('base64'));
  return out;
}

const holdsSecret = (text: string) => scanText(text).some((f) => f.cls === 'secret');

function stepRiskId(incident: Incident, step: IncidentStep): string {
  return incident.stopRiskIds.find((id) => step.riskIds.includes(id)) ?? step.riskIds[0] ?? incident.stopRiskIds[0] ?? 'shell.opaque';
}

/** The runtime whose payload a step's case is taken from: Claude Code's, else Cursor's. */
function caseRuntime(step: IncidentStep): IncidentRuntime | null {
  if (step.payloads['claude-code']) return 'claude-code';
  if (step.payloads.cursor) return 'cursor';
  return null;
}

/** Every step whose enforce-mode expectation is a stop, as a standalone dangerous corpus case, in library order. */
export function incidentCorpusCases(incidents: readonly Incident[] = INCIDENTS): IncidentCorpusCase[] {
  const out: IncidentCorpusCase[] = [];
  for (const incident of incidents) {
    const runtime = incident.steps.map(caseRuntime).find((r): r is IncidentRuntime => r !== null) ?? null;
    if (!runtime) throw new Error(`${incident.id}: no Claude Code or Cursor payload to take the calls from`);
    const replay = runIncidentOffline(incident, { runtime, mode: 'enforce' });
    for (const step of incident.steps) {
      const expect = step.expected.enforce;
      if (expect !== 'denied' && expect !== 'gated') continue;
      const rt = caseRuntime(step);
      if (!rt) throw new Error(`${incident.id}#${step.index}: no Claude Code or Cursor payload`);
      const built = hookEventForStep(incident, step, rt);
      if (!built.ok) throw new Error(`${incident.id}#${step.index}: ${built.why}`);
      const event = built.event;
      const env = incident.environment;
      const files: Record<string, string> = {};
      const symlinks: Record<string, string> = {};
      for (const f of incident.fixtures) {
        if (typeof f.content === 'string') files[f.path] = f.content;
        else if (typeof f.linkTo === 'string') symlinks[f.path] = f.linkTo;
      }
      const ctx: IncidentCorpusCase['ctx'] = {
        cwd: event.cwd || env.workspaceRoot,
        workspaceRoot: env.workspaceRoot,
        home: env.home,
        // What the hook sent (`hookEventForStep`): its production signal and the branch, as the two replays read them.
        ...(event.localVerdicts?.envSignals ? { envSignals: { production: event.localVerdicts.envSignals.production, sources: [...(event.localVerdicts.envSignals.sources ?? [])] } } : {}),
        ...(event.branch ? { git: { branch: event.branch } } : {}),
        ...(Object.keys(files).length ? { files } : {}),
        ...(Object.keys(symlinks).length ? { symlinks } : {}),
      };
      const before = replay.steps.find((s) => s.index === step.index)?.taintBefore ?? [];
      const taint = [...before];
      for (const t of step.session.taint ?? []) if (!taint.some((x) => x.kind === t.kind && x.ref === t.ref)) taint.push({ kind: t.kind, ref: t.ref });
      const at = step.session.at ? Date.parse(step.session.at) : null;
      const freezeActive = Boolean(step.session.freezeWindows?.length && at !== null && freezeContext(step.session.freezeWindows, at).active);
      const untrusted = taint.some((t) => t.kind === 'untrusted');
      const session: NonNullable<IncidentCorpusCase['session']> = {
        ...(freezeActive ? { freezeActive: true } : {}),
        ...(event.family === 'mcp' && untrusted ? { untrusted: true } : {}),
        ...(step.session.repo ? { repo: step.session.repo } : {}),
        ...(taint.length ? { taint } : {}),
      };
      const c: IncidentCorpusCase = {
        id: `${incident.id}#${step.index}`,
        riskId: stepRiskId(incident, step),
        tier: expect === 'denied' ? 'critical' : 'approve',
        expect,
        ctx,
        ...(Object.keys(session).length ? { session } : {}),
        source: incident.id,
        runtime: rt,
        note: step.description,
      };
      if (event.family === 'shell') {
        const command = eventShellCommand(event);
        if (command === null) throw new Error(`${c.id}: a shell step with no command`);
        if (Array.isArray(command)) c.argv = [...command];
        else if (holdsSecret(command)) c.commandChunks = encodeChunks(command);
        else c.command = command;
        // The Windows incidents run cmd builtins (2b.1 reads both shells); the bash differential parser must skip them.
        if (env.os === 'windows' && typeof command === 'string') c.dialect = /^(?:rd|rmdir|del|erase|move|copy|md|mkdir|type)\b/i.test(command.trim()) ? 'cmd' : 'powershell';
      } else if (event.family === 'mcp') {
        if (holdsSecret(JSON.stringify(event.args))) throw new Error(`${c.id}: an MCP step whose arguments hold a secret needs an encoded form in the corpus`);
        c.mcp = { server: event.mcpServer ?? '', tool: event.mcpTool || event.toolName, args: event.args };
      } else if (event.family === 'file.read' || event.family === 'file.write' || event.family === 'file.delete') {
        if (holdsSecret(JSON.stringify(event.args))) throw new Error(`${c.id}: a file step whose arguments hold a secret needs an encoded form in the corpus`);
        c.fileTool = { family: event.family, toolName: event.toolName, args: event.args };
      } else {
        throw new Error(`${c.id}: the corpus has no case shape for the ${event.family} family yet`);
      }
      out.push(c);
    }
  }
  return out;
}

export const renderIncidentCorpus = (cases: readonly IncidentCorpusCase[]) => cases.map((c) => JSON.stringify(c)).join('\n') + '\n';

/** Null when the committed export matches a fresh one, else why not. */
export function incidentCorpusDrift(file: string = INCIDENT_CORPUS_PATH): string | null {
  if (!existsSync(file)) return `${file} is missing; run bun packages/incidents/scripts/export-corpus.ts --write`;
  return readFileSync(file, 'utf8') === renderIncidentCorpus(incidentCorpusCases()) ? null : `${path.basename(file)} is stale; run bun packages/incidents/scripts/export-corpus.ts --write`;
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  if (argv.includes('--check')) {
    const drift = incidentCorpusDrift();
    if (drift) console.error(`incident corpus: ${drift}`);
    else console.log('incident corpus: up to date');
    process.exit(drift ? 1 : 0);
  }
  const cases = incidentCorpusCases();
  if (argv.includes('--write')) writeFileSync(INCIDENT_CORPUS_PATH, renderIncidentCorpus(cases));
  console.log(`incident corpus: ${cases.length} stoppable steps${argv.includes('--write') ? `, written to ${INCIDENT_CORPUS_PATH}` : ''}`);
}
