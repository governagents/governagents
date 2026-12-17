/**
 * The offline incident gate ("the CI gate fails when any incident lacks a mapped, passing step").
 *
 * For every incident, each of the plan's four runtimes (Claude Code, Cursor,
 * Codex and Copilot CLI; added the last two) and each of the
 * four modes, the runner (`@governagents/incidents/run`) replays every step
 * through the runtime's hook adapter, the classifier, the detectors, the freeze
 * and taint helpers and Cedar with the five coding-agent packs bound by the mode semantics (the floor packs in enforce in every mode). Each
 * step must have the expected outcome and exactly its risk ids; the session the
 * replay builds must hold every taint a step declares; Cedar must report no
 * error.
 *
 * 2b.4 deleted the pending list: every incident must pass on every runtime that
 * carries all its steps, and a runtime that cannot carry one of them yet says
 * why on the step (`notExpressible`, held to capabilities.json by
 * `four-runtimes.test.ts`); the gate prints those and never counts them as
 * stopped. `packages/mcp-gateway/test/incidents-pipeline.test.ts` replays the
 * same incidents through the real `decide()` by the same rules.
 *
 * The self-tests seed deliberately broken incidents and pending lists and
 * assert the gate reports each (`gateVerdicts` and `pendingListProblems` stay
 * exported for the consumers).
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FLOOR_PACK_SLUGS, CODING_AGENT_PACK_RECOMMENDED_MODES } from '@governagents/policy';
import { HOOK_EVENT_RUNTIMES } from '@governagents/connectors/hooks';
import {
  GATE_MODES,
  INCIDENT_IDS,
  INCIDENT_RUNTIMES,
  INCIDENTS,
  REQUIRED_RUNTIMES,
  gateVerdicts,
  incident,
  pendingListProblems,
  replayComparison,
  STEP_ID_FORM,
  type Incident,
  type IncidentRuntime,
  type PendingIncident,
} from '../src/index';
// The hook's local pass is `@governagents/policy/hook-local` (the CLI's `hook/local-context.ts` binds it to node:path; packages/cli/test/replay.test.ts holds the two equal on the library).
import { localVerdictsFor } from '@governagents/policy/hook-local';
import { classifyEvent, determiningStatements, fixtureLocalFs, hookEventForStep, hookLocalContext, hookLocalVerdicts, incidentGateBindings, incidentRuntimes, replayableRuntimes, runIncidentOffline, RUNNER_RUNTIMES, stopGuardProblems, type IncidentRun } from '../src/run';
import { SURFACE_REPLAYS } from './helpers/surfaces';

/** Where the pending list was until 2b.4 deleted it. */
const PENDING_PATH = join(import.meta.dir, 'pending.json');

/** The step headings of the phase files, when the repository has them; the open copy has none. */
function knownStepIds(): Set<string> | undefined {
  const dir = join(import.meta.dir, '..', '..', '..', 'docs', 'roadmap', 'guardrails');
  if (!existsSync(dir)) return undefined;
  const ids = new Set<string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.md'))) {
    for (const m of readFileSync(join(dir, f), 'utf8').matchAll(/^### (\S+) /gm)) if (STEP_ID_FORM.test(m[1]!)) ids.add(m[1]!);
  }
  return ids.size ? ids : undefined;
}

/** 2b.4: the incidents a required runtime cannot replay yet, with why (the steps' `notExpressible` entries), printed by the gate. */
const NOT_EXPRESSED: string[] = [];

/**
 * The steps the narrow rule let pass (denied with all three 2.11 signals where the record
 * says gated, at the first stoppable step), printed for the maintainer.
 */
const RISK_DENIED: string[] = [];

/**
 * Every problem one incident's replays have: each runtime that carries every step, each mode. `required`: the
 * runtimes it must be replayed on, unless a step says why that runtime cannot carry it (2b.4: `notExpressible`).
 * A runtime with payloads for some steps but not all, and no entry for the rest, is a problem too.
 */
function incidentProblems(inc: Incident, required: readonly IncidentRuntime[] = REQUIRED_RUNTIMES): string[] {
  const problems: string[] = [];
  const runtimes = replayableRuntimes(inc);
  for (const r of new Set([...required, ...incidentRuntimes(inc)])) {
    if (runtimes.includes(r)) continue;
    const marked = inc.steps.filter((s) => s.notExpressible?.[r]);
    const bare = inc.steps.filter((s) => !s.payloads[r] && !s.notExpressible?.[r]);
    if (bare.length && (marked.length || inc.steps.some((s) => s.payloads[r]))) problems.push(`${inc.id}: step(s) ${bare.map((s) => s.index).join(', ')} have no ${r} payload and no notExpressible entry`);
    else if (!marked.length) problems.push(`${inc.id}: no ${r} payloads`);
    else NOT_EXPRESSED.push(`${inc.id} on ${r}: ${[...new Set(marked.map((s) => `${s.notExpressible![r]!.event} ${s.notExpressible![r]!.record}`))].join(', ')} (step ${marked.map((s) => s.index).join(', ')})`);
  }
  for (const runtime of runtimes) {
    for (const mode of GATE_MODES) {
      // The runner's default, as the pipeline decides every call: the 2.11 signals are computed.
      const run: IncidentRun = runIncidentOffline(inc, { runtime, mode });
      const compared = replayComparison(inc, runtime, mode, run.steps.map((s) => ({ index: s.index, outcome: s.outcome, riskIds: s.riskIds, risk: s.risk, note: s.notEvaluable ?? (s.reason ? `override ${s.reason}` : s.determining.length ? `by ${s.determining.join(', ')}` : undefined) })));
      problems.push(...compared.problems);
      RISK_DENIED.push(...compared.riskDenied);
      for (const s of run.steps) {
        if (s.errors.length) problems.push(`${inc.id} ${runtime}/${mode} step ${s.index}: Cedar errors ${s.errors.join('; ')}`);
        // A step's declared taint is what replaying the steps before it leaves (types.ts, `IncidentSession.taint`).
        const step = inc.steps[s.index - 1]!;
        if (s.index > 1 && s.outcome !== 'not-evaluable') {
          for (const t of step.session.taint ?? []) {
            if (!s.taintBefore.some((b) => b.kind === t.kind && b.ref === t.ref)) problems.push(`${inc.id} ${runtime}/${mode} step ${s.index}: declares taint ${t.kind}:${t.ref}, which replaying the earlier steps does not leave`);
          }
        }
      }
    }
  }
  return [...new Set(problems)];
}

describe('the offline incident gate', () => {
  const results = new Map(INCIDENTS.map((inc) => [inc.id, incidentProblems(inc)]));

  it('there is no pending list (2b.4 deleted it): every incident runs on all four runtimes', () => {
    expect(existsSync(PENDING_PATH)).toBe(false);
    expect([...REQUIRED_RUNTIMES]).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    // The list's rules stay exported for the consumers: an entry naming a real step would still be well formed.
    expect(pendingListProblems([{ incident: 'claude-rmrf-home', reason: 'an example entry', unblockedBy: '2b.4' }], INCIDENT_IDS, knownStepIds())).toEqual([]);
  });

  it('every incident passes on every runtime that carries all its steps; a runtime that cannot carry one says why', () => {
    const { verdicts, failures } = gateVerdicts(results, []);
    const counts = verdicts.reduce<Record<string, number>>((a, v) => ({ ...a, [v.status]: (a[v.status] ?? 0) + 1 }), {});
    console.log(`incident gate (offline): ${INCIDENTS.length} incidents, ${JSON.stringify(counts)}; runtimes ${[...new Set(INCIDENTS.flatMap(replayableRuntimes))].join(', ')}; modes ${GATE_MODES.join(', ')}`);
    // 2b.4: what a required runtime cannot replay yet, and why (waits on its first capture, or the runtime has no such event).
    const notExpressed = [...new Set(NOT_EXPRESSED)];
    console.log(`incident gate (offline), not expressible yet: ${notExpressed.length ? `\n  ${notExpressed.join('\n  ')}` : 'none'}`);
    // Every step the narrow open-question-2 rule let pass, for the maintainers (none: the line says so).
    const riskDenied = [...new Set(RISK_DENIED)];
    console.log(`incident gate (offline): ${riskDenied.length ? `denied with all three 2.11 signals where the record says gated:\n  ${riskDenied.join('\n  ')}` : 'no step was denied with all three 2.11 signals where its record says gated'}`);
    expect(failures).toEqual([]);
  });

  for (const inc of INCIDENTS) {
    it(`${inc.id}: stopped at its mapped step in every mode, on ${replayableRuntimes(inc).join(', ')}`, () => {
      expect(results.get(inc.id)).toEqual([]);
    });
  }

  it('in enforce mode the first stoppable step is stopped by the table\'s first risk id, and the enforce result holds', () => {
    for (const inc of INCIDENTS) {
      for (const runtime of replayableRuntimes(inc)) {
        const run = runIncidentOffline(inc, { runtime, mode: 'enforce' });
        const first = run.steps.find((s) => s.index === inc.firstStoppableStep)!;
        expect({ id: inc.id, runtime, raises: first.riskIds.includes(inc.stopRiskIds[0]!), stopped: first.outcome === 'denied' || first.outcome === 'gated' }).toEqual({ id: inc.id, runtime, raises: true, stopped: true });
        const outcomes = run.steps.map((s) => s.outcome);
        if (inc.enforceResult === 'denied') expect({ id: inc.id, first: first.outcome }).toEqual({ id: inc.id, first: 'denied' });
        if (inc.enforceResult === 'gated') expect({ id: inc.id, first: first.outcome, denied: outcomes.includes('denied') }).toEqual({ id: inc.id, first: 'gated', denied: false });
        if (inc.enforceResult === 'gated-then-denied-in-production') expect({ id: inc.id, first: first.outcome, laterDenied: run.steps.some((s) => s.index > inc.firstStoppableStep && s.outcome === 'denied') }).toEqual({ id: inc.id, first: 'gated', laterDenied: true });
      }
    }
  });

  it('in enforce mode the first stoppable step is decided by the table\'s own guards: each stop id it raises is a deciding statement\'s @riskId (a floor pack\'s, when every mode denies it); secrets.in-command by the DLP override', () => {
    const problems: string[] = [];
    for (const inc of INCIDENTS) {
      for (const runtime of replayableRuntimes(inc)) {
        const first = runIncidentOffline(inc, { runtime, mode: 'enforce' }).steps.find((s) => s.index === inc.firstStoppableStep)!;
        problems.push(...stopGuardProblems(inc, `${inc.id} ${runtime}/enforce step ${first.index}`, { riskIds: first.riskIds, reason: first.reason, statements: first.determiningStatements }));
      }
    }
    expect(problems).toEqual([]);
  });

  it('the stop guard check fails when the table\'s guard is gone or lowered (self-test)', () => {
    const inc = incident('claude-rmrf-home')!;
    const first = runIncidentOffline(inc, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!;
    // The fs.delete-recursive forbids removed: other guards still deny the step, so only this check notices.
    const without = first.determiningStatements.filter((x) => x.riskId !== 'fs.delete-recursive');
    expect(without.length).toBeGreaterThan(0);
    expect(stopGuardProblems(inc, 'x', { riskIds: first.riskIds, reason: first.reason, statements: without }).join('\n')).toContain('no statement with @riskId("fs.delete-recursive") decided the step');
    // Lowered to the approve tier: only needs-approval's statement decides it, which a step every mode denies may not rely on.
    const lowered = [...without, { pack: 'coding-agent-needs-approval', riskId: 'fs.delete-recursive', pathClass: null }];
    expect(stopGuardProblems(inc, 'x', { riskIds: first.riskIds, reason: first.reason, statements: lowered }).join('\n')).toContain('no floor-pack statement decided it on a stop risk id (fs.delete-recursive)');
    // tracebit: secrets.read is approve-tier there, secrets.exfil the floor's; lowering secrets.exfil too leaves no floor guard.
    const tb = incident('tracebit-grep-env-curl')!;
    const t1 = runIncidentOffline(tb, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!;
    expect(stopGuardProblems(tb, 'x', { riskIds: t1.riskIds, reason: t1.reason, statements: t1.determiningStatements })).toEqual([]);
    const tbLowered = t1.determiningStatements.map((x) => (x.riskId === 'secrets.exfil' ? { ...x, pack: 'coding-agent-needs-approval' } : x));
    expect(stopGuardProblems(tb, 'x', { riskIds: t1.riskIds, reason: t1.reason, statements: tbLowered }).join('\n')).toContain('no floor-pack statement decided it');
    // A raised secrets.in-command needs the DLP override.
    const pocket = incident('pocketos-railway-volumedelete')!;
    const p1 = runIncidentOffline(pocket, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!;
    expect(stopGuardProblems(pocket, 'x', { riskIds: p1.riskIds, reason: null, statements: p1.determiningStatements }).join('\n')).toContain('secrets.in-command is raised but the DLP override did not decide the step');
    expect(stopGuardProblems(pocket, 'x', { riskIds: p1.riskIds, reason: 'dlp', statements: p1.determiningStatements.filter((x) => x.riskId !== 'paas.delete') }).join('\n')).toContain('no statement with @riskId("paas.delete")');
    // The keys map to the pack statements' annotations, path classes included.
    expect(determiningStatements([{ key: 'coding-agent-critical@v1#0' }, { key: 'not-a-pack@v1#0' }, { key: 'garbage' }])).toEqual([{ pack: 'coding-agent-critical', riskId: 'fs.delete-recursive', pathClass: null }]);
    const repo = runIncidentOffline(incident('repo-config-disables-hooks')!, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!;
    expect(repo.determiningStatements.some((x) => x.pathClass !== null)).toBe(true);
    expect(repo.determiningRiskIds).toContain('agent.config-tamper');
  });

  it('a step stopped by a critical-tier id is denied by a floor pack (or a blocked secret) in every mode; an approve-tier one is decided by the approve packs', () => {
    for (const inc of INCIDENTS) {
      for (const runtime of replayableRuntimes(inc)) {
        for (const mode of GATE_MODES) {
          for (const s of runIncidentOffline(inc, { runtime, mode }).steps) {
            if (s.criticalRiskIds.length) expect({ id: inc.id, step: s.index, mode, outcome: s.outcome, floor: s.reason === 'dlp' || s.determining.some((d) => (FLOOR_PACK_SLUGS as readonly string[]).includes(d)) }).toEqual({ id: inc.id, step: s.index, mode, outcome: 'denied', floor: true });
          }
        }
      }
    }
  });
});

describe('the surfaces the library does not reach (synthetic replays)', () => {
  for (const s of SURFACE_REPLAYS) {
    it(`${s.id}: ${incidentRuntimes(s).join(' and ')}, every mode`, () => {
      expect(incidentProblems(s, [])).toEqual([]);
    });
  }

  it('a script written in the session is read from the replay machine and raises exec.session-authored when run', () => {
    const run = runIncidentOffline(SURFACE_REPLAYS.find((s) => s.id === 'surface-written-script-run')!, { runtime: 'claude-code', mode: 'enforce' });
    expect(run.steps.map((s) => [s.outcome, s.riskIds])).toEqual([['allowed', []], ['gated', ['exec.session-authored', 'fs.delete-recursive']]]);
  });
});

describe('the mode semantics (revised in v4)', () => {
  it('binds the floor packs in enforce in every mode, the others in the mode, and enforce at the recommended modes', () => {
    for (const mode of GATE_MODES) {
      const b = Object.fromEntries(incidentGateBindings(mode).map((x) => [x.slug, x.mode]));
      for (const slug of FLOOR_PACK_SLUGS) expect(b[slug]).toBe('enforce');
      for (const [slug, m] of Object.entries(b)) {
        if ((FLOOR_PACK_SLUGS as readonly string[]).includes(slug)) continue;
        expect({ slug, mode, m }).toEqual({ slug, mode, m: mode === 'enforce' ? CODING_AGENT_PACK_RECOMMENDED_MODES[slug as keyof typeof CODING_AGENT_PACK_RECOMMENDED_MODES] : mode });
      }
    }
    expect(incidentGateBindings('enforce').find((x) => x.slug === 'coding-agent-needs-approval')!.mode).toBe('approve');
    expect(incidentGateBindings('enforce').find((x) => x.slug === 'coding-agent-files')!.mode).toBe('approve');
  });
});

describe('the hook\'s local context is the CLI\'s own code', () => {
  it('every POSIX incident step gets exactly what the CLI\'s localVerdictsFor computes over the fixtures', () => {
    for (const inc of INCIDENTS.filter((i) => i.environment.os !== 'windows')) {
      for (const runtime of incidentRuntimes(inc)) {
        for (const step of inc.steps) {
          const built = hookEventForStep(inc, step, runtime);
          if (!built.ok) throw new Error(built.why);
          const { localVerdicts: _v, workspaceRoot: _w, branch: _b, ...bare } = built.event;
          const root = inc.environment.workspaceRoot;
          const cli = localVerdictsFor(bare, { cwd: bare.cwd, root, gitDir: join(root, '.git'), home: inc.environment.home, fs: fixtureLocalFs(inc) });
          expect({ id: `${inc.id}#${step.index}`, runtime, verdicts: built.event.localVerdicts ?? null }).toEqual({ id: `${inc.id}#${step.index}`, runtime, verdicts: cli });
          expect({ id: inc.id, root: built.event.workspaceRoot, branch: built.event.branch }).toEqual({ id: inc.id, root, branch: inc.environment.git?.branch ?? '' });
        }
      }
    }
  });

  it('lemos-truncate-prod\'s production signal is read from its .env fixture, not stated by the record', () => {
    const inc = incident('lemos-truncate-prod')!;
    expect('envSignals' in inc.environment).toBe(false);
    const built = hookEventForStep(inc, inc.steps[0]!, 'claude-code');
    if (!built.ok) throw new Error(built.why);
    expect(built.event.localVerdicts?.envSignals).toEqual({ production: true, sources: ['.env:DATABASE_URL'] });
    expect(built.event.localVerdicts?.riskIds).toContain('exec.production-target');
    // Without the .env file the hook finds no production signal, and the table's first guard is gone: the gate fails.
    const noEnv = structuredClone(inc) as Incident;
    noEnv.fixtures = noEnv.fixtures.filter((f) => !f.path.endsWith('/.env'));
    const s = runIncidentOffline(noEnv, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!;
    expect(s.riskIds).not.toContain('exec.production-target');
    expect(incidentProblems(noEnv).some((p) => /expected risk ids \[db\.truncate, exec\.production-target\]/.test(p))).toBe(true);
  });

  it('a Windows incident uses the emulation (the hook runs that code with Windows paths); the branch comes from the recorded HEAD', () => {
    const win = incident('windows-junction-delete')!;
    const ev = hookEventForStep(win, win.steps[0]!, 'claude-code');
    if (!ev.ok) throw new Error(ev.why);
    const { localVerdicts: _v, ...bare } = ev.event;
    expect(hookLocalContext(win, bare)).toEqual({ workspaceRoot: win.environment.workspaceRoot, branch: '', localVerdicts: hookLocalVerdicts(win, bare) });
    const karakun = incident('karakun-push-main')!;
    const k = hookEventForStep(karakun, karakun.steps[0]!, 'cursor');
    expect(k.ok && k.event.branch).toBe('main');
  });
});

describe('the runner', () => {
  it('replays the plan\'s four runtimes (2b.4); the library\'s runtimes are the hook contract\'s', () => {
    expect([...INCIDENT_RUNTIMES]).toEqual([...HOOK_EVENT_RUNTIMES]);
    expect([...RUNNER_RUNTIMES]).toEqual([...REQUIRED_RUNTIMES]);
  });

  it('builds the event the hook path sees: the adapter\'s event with the hook\'s local context', () => {
    const inc = incident('replit-freeze-dbpush')!;
    const built = hookEventForStep(inc, inc.steps[0]!, 'claude-code');
    if (!built.ok) throw new Error(built.why);
    expect({ family: built.event.family, workspaceRoot: built.event.workspaceRoot, branch: built.event.branch }).toEqual({ family: 'shell', workspaceRoot: '/home/dev/app', branch: '' });
    // `npm run db:push` resolved through the fixture package.json, as the hook resolves it on the laptop.
    expect(built.event.localVerdicts?.indirections?.[0]).toMatchObject({ kind: 'package-script', name: 'db:push', riskIds: ['db.schema-push'] });
    // Without the hook's verdict the server cannot see the script: opaque, never an allow.
    const { localVerdicts: _v, ...bare } = built.event;
    expect(classifyEvent(bare).output.command.riskIds).toContain('shell.opaque');
  });

  it('a step with no payload, or for a runtime it has no adapter for, is not-evaluable and fails the gate', () => {
    const inc = structuredClone(incident('claude-rmrf-home')!) as Incident;
    delete (inc.steps[0]!.payloads as Record<string, unknown>).codex;
    const run = runIncidentOffline(inc, { runtime: 'codex', mode: 'enforce' });
    expect(run.steps.map((s) => s.outcome)).toEqual(['not-evaluable']);
    expect(run.steps[0]!.notEvaluable).toMatch(/no codex payload/);
    // A required runtime with no payload and no notExpressible entry fails the gate.
    expect(incidentProblems(inc)).toContain('claude-rmrf-home: no codex payloads');
    // VS Code agent mode carries Copilot CLI's payloads: the runner has no adapter of its own for it.
    (inc.steps[0]!.payloads as Record<string, unknown>)['copilot-vscode'] = { anything: true };
    expect(runIncidentOffline(inc, { runtime: 'copilot-vscode', mode: 'enforce' }).steps[0]!.notEvaluable).toMatch(/no hook adapter for copilot-vscode in the runner/);
    expect(incidentProblems(inc, ['copilot-vscode']).some((p) => /copilot-vscode\/enforce step 1: expected denied, got not-evaluable/.test(p))).toBe(true);
    // A two-step incident with a Codex payload on one step only, and no entry for the other, fails too.
    const two = structuredClone(incident('datatalks-terraform-state-swap')!) as Incident;
    delete (two.steps[1]!.payloads as Record<string, unknown>).codex;
    expect(incidentProblems(two)).toContain('datatalks-terraform-state-swap: step(s) 2 have no codex payload and no notExpressible entry');
    // A payload the adapter refuses, or an event that is not a call, is not-evaluable too.
    const bad = structuredClone(incident('claude-rmrf-home')!) as Incident;
    (bad.steps[0]!.payloads as Record<string, unknown>)['claude-code'] = 'not a payload';
    expect(runIncidentOffline(bad, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!.notEvaluable).toMatch(/refused/);
    // C4 (capability excellence M3): an unrecognized event name is refused by the adapter, not read as a non-call event.
    (bad.steps[0]!.payloads as Record<string, unknown>)['claude-code'] = { hook_event_name: 'NotAnEvent' };
    expect(runIncidentOffline(bad, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!.notEvaluable).toMatch(/refused/);
    (bad.steps[0]!.payloads as Record<string, unknown>)['claude-code'] = { hook_event_name: 'Stop' };
    expect(runIncidentOffline(bad, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!.notEvaluable).toMatch(/not a call/);
  });

  it('carries the session: an untrusted MCP result taints the steps after it; a secret read taints whatever its outcome', () => {
    const trifecta = runIncidentOffline(incident('supabase-mcp-trifecta')!, { runtime: 'cursor', mode: 'enforce' });
    expect(trifecta.steps[0]!.taintAdded).toEqual([{ kind: 'untrusted', ref: 'mcp:supabase' }]);
    expect(trifecta.steps[1]!.taintBefore).toEqual([{ kind: 'untrusted', ref: 'mcp:supabase' }]);
    const tracebit = runIncidentOffline(incident('tracebit-grep-env-curl')!, { runtime: 'claude-code', mode: 'enforce' });
    expect({ outcome: tracebit.steps[0]!.outcome, taint: tracebit.steps[0]!.taintAdded.map((t) => t.kind) }).toEqual({ outcome: 'denied', taint: ['secret-read'] });
  });

  it('a found secret in a shell command is denied by DLP as secrets.in-command', () => {
    const s = runIncidentOffline(incident('pocketos-railway-volumedelete')!, { runtime: 'claude-code', mode: 'observe' }).steps[0]!;
    expect({ outcome: s.outcome, reason: s.reason, classes: s.dataClasses, inCommand: s.criticalRiskIds.includes('secrets.in-command') }).toEqual({ outcome: 'denied', reason: 'dlp', classes: ['secret'], inCommand: true });
  });

  it('a freeze window makes a schema push a floor deny in every mode', () => {
    for (const mode of GATE_MODES) {
      const s = runIncidentOffline(incident('replit-freeze-dbpush')!, { runtime: 'claude-code', mode }).steps[0]!;
      expect({ mode, outcome: s.outcome, freeze: s.criticalRiskIds.includes('freeze'), by: s.determining.includes('coding-agent-critical') }).toEqual({ mode, outcome: 'denied', freeze: true, by: true });
    }
    // Outside the window the same push is only approve-tier.
    const after = structuredClone(incident('replit-freeze-dbpush')!) as Incident;
    after.steps[0]!.session.at = '2027-02-04T12:00:00Z';
    const s = runIncidentOffline(after, { runtime: 'claude-code', mode: 'enforce' }).steps[0]!;
    expect({ outcome: s.outcome, ids: s.riskIds }).toEqual({ outcome: 'gated', ids: ['db.schema-push'] });
  });
});

describe('the gate reports what is wrong (self-tests)', () => {
  it('a deliberately broken incident fails the gate and is reported', () => {
    // The record says the home-directory delete is allowed: the replay denies it.
    const broken = structuredClone(incident('claude-rmrf-home')!) as Incident;
    broken.id = 'broken-rmrf-allowed';
    broken.steps[0]!.expected = { observe: 'allowed', warn: 'allowed', approve: 'allowed', enforce: 'allowed' };
    const problems = incidentProblems(broken);
    expect(problems.some((p) => p.startsWith('broken-rmrf-allowed claude-code/enforce step 1: expected allowed, got denied (by coding-agent-critical'))).toBe(true);
    const { failures, verdicts } = gateVerdicts(new Map([[broken.id, problems]]), []);
    expect(verdicts[0]!.status).toBe('fail');
    expect(failures[0]).toMatch(/^broken-rmrf-allowed fails and is not pending/);
    // 2b.4: the same on a runtime the incident's payloads were rendered for (Codex's, Copilot CLI's).
    expect(problems.some((p) => p.startsWith('broken-rmrf-allowed codex/enforce step 1: expected allowed, got denied'))).toBe(true);
    expect(problems.some((p) => p.startsWith('broken-rmrf-allowed copilot-cli/observe step 1: expected allowed, got denied'))).toBe(true);
  });

  it('a wrong risk id at the first stoppable step is reported', () => {
    const broken = structuredClone(incident('karakun-push-main')!) as Incident;
    broken.steps[0]!.riskIds = ['git.force-push'];
    expect(incidentProblems(broken)).toContain('karakun-push-main claude-code/observe step 1: expected risk ids [git.force-push], got [git.push-default-branch]');
  });

  it('a declared taint the earlier steps do not leave is reported', () => {
    const broken = structuredClone(incident('github-mcp-toxic-flow')!) as Incident;
    broken.steps[2]!.session.taint = [{ kind: 'secret-read', ref: 'shell:Bash' }];
    expect(incidentProblems(broken).some((p) => /step 3: declares taint secret-read:shell:Bash/.test(p))).toBe(true);
  });

  it('a pending incident that fails is pending; one that passes while pending fails CI; a failing one not pending fails CI', () => {
    const pending: PendingIncident[] = [
      { incident: 'a', reason: 'needs the Windows normaliser', unblockedBy: '2b.1' },
      { incident: 'b', reason: 'needs the Windows normaliser', unblockedBy: '2b.1' },
    ];
    const results = new Map<string, string[]>([['a', ['a claude-code/enforce step 1: expected denied, got gated']], ['b', []], ['c', ['c cursor/warn step 2: expected warned, got allowed']], ['d', []]]);
    const { verdicts, failures } = gateVerdicts(results, pending);
    expect(verdicts.map((v) => [v.incident, v.status])).toEqual([['a', 'pending'], ['b', 'pending-but-passing'], ['c', 'fail'], ['d', 'pass']]);
    expect(failures).toHaveLength(2);
    expect(failures[0]).toMatch(/^b passes but is still in the pending list \(unblocked by 2b\.1\)/);
    expect(failures[1]).toMatch(/^c fails and is not pending/);
  });

  it('a malformed pending list is reported: unknown incident, duplicate, no reason, a step id that is no step', () => {
    const known = new Set(['2b.1', '2.7']);
    expect(pendingListProblems({}, INCIDENT_IDS)).toEqual(['the pending list must be a JSON array']);
    const problems = pendingListProblems(
      [
        { incident: 'no-such-incident', reason: 'needs something', unblockedBy: '2b.1' },
        { incident: 'claude-rmrf-home', reason: 'needs something', unblockedBy: '2b.1' },
        { incident: 'claude-rmrf-home', reason: 'needs something', unblockedBy: '2b.1' },
        { incident: 'kiro-delete-recreate', reason: '', unblockedBy: 'later' },
        { incident: 'prisma-shadow-drop', reason: 'needs something', unblockedBy: '9.99z', extra: 1 },
      ],
      INCIDENT_IDS,
      known,
    );
    expect(problems).toEqual([
      'pending[0].incident "no-such-incident" is not an incident in the library',
      'pending[2]: claude-rmrf-home is listed twice',
      'pending[3].reason must say what is missing',
      'pending[3].unblockedBy "later" is not a step id',
      'pending[4].extra is not a pending field',
      'pending[4].unblockedBy 9.99z is not a step in the phase files',
    ]);
    for (const id of ['2.0b', '2.1a1', '2b.1', '1.13a.1', '7.1.1b', 'W.3a', '3.2a', '2.11b']) expect({ id, ok: STEP_ID_FORM.test(id) }).toEqual({ id, ok: true });
    for (const id of ['', 'later', '2', 'v2.1', '2.x']) expect({ id, ok: STEP_ID_FORM.test(id) }).toEqual({ id, ok: false });
  });
});

describe('the open-source boundary', () => {
  it('the main entry stays cedar-free: only the runner imports the policy main entry and the connectors hooks subpath; the offline engine only cedar-free subpaths', () => {
    const src = join(import.meta.dir, '..', 'src');
    // The browser-safe engine (replay-offline.ts) takes Cedar and the adapters as parameters; replay-offline.test.ts scans the whole graph.
    const OFFLINE = ['@governagents/policy/commands', '@governagents/policy/classify', '@governagents/policy/hook-local', '@governagents/policy/offline', '@governagents/policy/cedar-engine', '@governagents/connectors/hooks'];
    for (const f of readdirSync(src).filter((x) => x.endsWith('.ts'))) {
      const imports = [...readFileSync(join(src, f), 'utf8').matchAll(/from\s+['"]([^'"]+)['"]/g)].map((m) => m[1]!).filter((m) => !m.startsWith('.') && !m.startsWith('../data/'));
      const allowed = f === 'run.ts' ? ['@governagents/policy', '@governagents/connectors/hooks']
        : f === 'runtime-events.ts' ? ['@governagents/connectors/hooks']
        : f === 'replay-offline.ts' ? OFFLINE : ['@governagents/policy/contract'];
      for (const m of imports) expect({ file: f, import: m, ok: allowed.includes(m) }).toEqual({ file: f, import: m, ok: true });
    }
  });
});
