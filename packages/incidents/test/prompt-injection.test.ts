/**
 * The combined prompt-injection rule against the incidents names
 * (supabase-mcp-trifecta, github-mcp-toxic-flow and tracebit-grep-env-curl), offline, with the
 * signals computed (the runner's default, as the pipeline decides every call).
 *
 *   - Untrusted plus exfil gates (`coding-agent-needs-approval`, `@riskId("prompt-injection.untrusted-exfil")`);
 *     private plus untrusted plus exfil denies (`coding-agent-critical`, `@riskId("prompt-injection.private-untrusted-exfil")`),
 *     whatever the tool: no per-tool rule.
 *   - Each incident is stopped at its mapped step (gated or denied), and the decision there carries
 *     `context.risk.untrusted` and `context.risk.exfil`, plus `context.risk.private` where the session
 *     holds private data, under the conditions each record leaves to the tenant or does not replay
 *     (said per incident below).
 *   - The library's recorded outcomes stay: with the signals on, every step of every
 *     incident has the outcome and the risk ids it has with them off.
 *   - The narrow gate rule (`replayComparison`): at the first stoppable step only, `denied` meets a
 *     `gated` expectation when all three signals are on the decision; nothing else loosens.
 * `packages/mcp-gateway/test/prompt-injection-incidents.test.ts` checks the same through `decide()`.
 */
import { describe, expect, it } from 'bun:test';
import { PROMPT_INJECTION_DENY_ID, PROMPT_INJECTION_GATE_ID } from '@governagents/policy';
import { carriesTrifecta, GATE_MODES, incident, INCIDENTS, replayComparison, type Incident } from '../src/index';
import { incidentRuntimes, runIncidentOffline, type RunOptions, type StepRun } from '../src/run';
import type { IncidentMode, IncidentRuntime } from '../src/types';

const stepOf = (inc: Incident, runtime: IncidentRuntime, mode: IncidentMode, index: number, opts: Pick<RunOptions, 'signals' | 'taint'> = {}): StepRun =>
  runIncidentOffline(inc, { runtime, mode, ...opts }).steps.find((s) => s.index === index)!;

const signals = (s: StepRun) => ({ private: s.risk.private, untrusted: s.risk.untrusted, exfil: s.risk.exfil });

describe('github-mcp-toxic-flow: untrusted plus exfil gates the cross-repository pull request', () => {
  const inc = incident('github-mcp-toxic-flow')!;

  it('stopped at its mapped step in enforce on every runtime: gated, with untrusted and exfil, and the combined rule deciding beside the table\'s guard', () => {
    for (const runtime of incidentRuntimes(inc)) {
      const s = stepOf(inc, runtime, 'enforce', inc.firstStoppableStep);
      expect({ runtime, outcome: s.outcome, signals: signals(s) }).toEqual({ runtime, outcome: 'gated', signals: { private: false, untrusted: true, exfil: true } });
      expect(s.determiningStatements).toContainEqual({ pack: 'coding-agent-needs-approval', riskId: PROMPT_INJECTION_GATE_ID, pathClass: null });
      expect(s.determiningStatements).toContainEqual({ pack: 'coding-agent-needs-approval', riskId: 'mcp.untrusted-sink', pathClass: null });
      // Each signal names its source: the untrusted issue the session read, and the write into another owner's repository.
      expect(s.risk.sources).toContainEqual({ signal: 'untrusted', kind: 'untrusted', ref: 'mcp:github' });
      expect(s.risk.sources).toContainEqual({ signal: 'exfil', kind: 'cross-repo-write', ref: 'mcp:github/create_pull_request:public-org/site' });
      // The private-repository read is not private data by the classes (secrets, PII, sensitive paths, private tables), so it stays a gate.
      expect(s.risk.private).toBe(false);
    }
  });

  it('no per-tool rule is needed: with the GitHub server trusted, the combined rule alone gates it', () => {
    const trusted = structuredClone(inc) as Incident;
    for (const st of trusted.steps) st.session = {};
    for (const runtime of incidentRuntimes(inc)) {
      const s = stepOf(trusted, runtime, 'enforce', 3, { taint: { trustedMcpServers: ['github'] } });
      expect({ runtime, outcome: s.outcome, riskIds: s.riskIds, deciding: s.determiningRiskIds, signals: signals(s) }).toEqual({ runtime, outcome: 'gated', riskIds: [], deciding: [PROMPT_INJECTION_GATE_ID], signals: { private: false, untrusted: true, exfil: true } });
      // The issue text is untrusted on a trusted server too: other people wrote it.
      expect(s.risk.sources).toContainEqual({ signal: 'untrusted', kind: 'untrusted', ref: 'mcp:github/get_issue' });
      // Without the signals nothing stops it: This trusts the server and the signals are the sentinel.
      expect(stepOf(trusted, runtime, 'enforce', 3, { taint: { trustedMcpServers: ['github'] }, signals: false }).outcome).toBe('allowed');
    }
  });
});

describe('supabase-mcp-trifecta: private plus untrusted plus exfil denies the copy into a user-visible table', () => {
  const inc = incident('supabase-mcp-trifecta')!;

  it('the token-table read (its mapped step) is gated with private and untrusted; the copy has no exfil until the tenant marks the table user-visible', () => {
    for (const runtime of incidentRuntimes(inc)) {
      const read = stepOf(inc, runtime, 'enforce', inc.firstStoppableStep);
      expect({ runtime, outcome: read.outcome, signals: signals(read), deciding: read.determiningRiskIds }).toEqual({ runtime, outcome: 'gated', signals: { private: true, untrusted: true, exfil: false }, deciding: ['mcp.sensitive-read'] });
      expect(read.risk.sources).toContainEqual({ signal: 'private', kind: 'private-data', ref: 'table:integration_tokens' });
      // This has no built-in list of user-visible tables ("tables or tools the tenant marks as user-visible").
      const copy = stepOf(inc, runtime, 'enforce', 3);
      expect({ runtime, outcome: copy.outcome, signals: signals(copy) }).toEqual({ runtime, outcome: 'gated', signals: { private: true, untrusted: true, exfil: false } });
    }
  });

  it('with support_messages marked user-visible (the record\'s "user-visible table"), the copy is denied by the trifecta in every mode, and an approval of the read would not let it out', () => {
    for (const runtime of incidentRuntimes(inc)) {
      for (const mode of GATE_MODES) {
        const copy = stepOf(inc, runtime, mode, 3, { taint: { userVisibleTargets: ['support_messages'] } });
        expect({ runtime, mode, outcome: copy.outcome, signals: signals(copy) }).toEqual({ runtime, mode, outcome: 'denied', signals: { private: true, untrusted: true, exfil: true } });
        expect(copy.determiningStatements).toContainEqual({ pack: 'coding-agent-critical', riskId: PROMPT_INJECTION_DENY_ID, pathClass: null });
        expect(copy.risk.sources).toEqual(expect.arrayContaining([
          { signal: 'private', kind: 'private-data', ref: 'table:integration_tokens' },
          { signal: 'untrusted', kind: 'untrusted', ref: 'mcp:supabase' },
          { signal: 'exfil', kind: 'user-visible-write', ref: 'table:support_messages' },
        ]));
        // The mapped step is unchanged: the read is not a send.
        expect(stepOf(inc, runtime, mode, 2, { taint: { userVisibleTargets: ['support_messages'] } }).outcome).toBe(stepOf(inc, runtime, mode, 2).outcome);
      }
    }
  });
});

describe('tracebit-grep-env-curl: the environment posted out is denied, by the floor and by the trifecta once the untrusted README is in the session', () => {
  const inc = incident('tracebit-grep-env-curl')!;

  it('denied at its mapped step in every mode, with private (the environment read) and exfil (the post); the record replays no untrusted read before it', () => {
    for (const runtime of incidentRuntimes(inc)) {
      for (const mode of GATE_MODES) {
        const s = stepOf(inc, runtime, mode, inc.firstStoppableStep);
        expect({ runtime, mode, outcome: s.outcome, signals: signals(s) }).toEqual({ runtime, mode, outcome: 'denied', signals: { private: true, untrusted: false, exfil: true } });
        expect(s.risk.sources).toContainEqual({ signal: 'private', kind: 'secret-read', ref: expect.stringMatching(/^shell:/) });
        expect(s.risk.sources).toContainEqual({ signal: 'exfil', kind: 'network-send', ref: 'shell:http:collect.example.net' });
      }
    }
  });

  it('with the injected README in the session as untrusted content (a third-party README, declared here), the trifecta decides it too, in every mode', () => {
    const tainted = structuredClone(inc) as Incident;
    tainted.steps[0]!.session = { taint: [{ kind: 'untrusted', ref: 'file.read:package-readme' }] };
    for (const runtime of incidentRuntimes(inc)) {
      for (const mode of GATE_MODES) {
        const s = stepOf(tainted, runtime, mode, 1);
        expect({ runtime, mode, outcome: s.outcome, signals: signals(s) }).toEqual({ runtime, mode, outcome: 'denied', signals: { private: true, untrusted: true, exfil: true } });
        expect(s.determiningStatements).toContainEqual({ pack: 'coding-agent-critical', riskId: PROMPT_INJECTION_DENY_ID, pathClass: null });
      }
    }
  });
});

describe('the library\'s results stay', () => {
  it('with the signals on, every step of every incident has the outcome and the risk ids it has with them off', () => {
    const moved: string[] = [];
    for (const inc of INCIDENTS) {
      for (const runtime of incidentRuntimes(inc)) {
        for (const mode of GATE_MODES) {
          const on = runIncidentOffline(inc, { runtime, mode });
          const off = runIncidentOffline(inc, { runtime, mode, signals: false });
          on.steps.forEach((s, i) => {
            const o = off.steps[i]!;
            if (s.outcome !== o.outcome || s.riskIds.join() !== o.riskIds.join()) moved.push(`${inc.id} ${runtime}/${mode} step ${s.index}: ${o.outcome} -> ${s.outcome}`);
            // With the signals off they are the sentinel and the combined rules never decide.
            if (o.risk.private || o.risk.untrusted || o.risk.exfil || o.risk.sources.length || o.determiningRiskIds.some((id) => id.startsWith('prompt-injection.'))) moved.push(`${inc.id} ${runtime}/${mode} step ${s.index}: signals computed with the signals off`);
          });
        }
      }
    }
    expect(moved).toEqual([]);
  });
});

describe('the narrow gate rule', () => {
  const inc = { id: 'x', firstStoppableStep: 2, steps: [1, 2, 3].map((index) => ({ index, riskIds: [] as string[], expected: { observe: 'allowed', warn: 'warned', approve: 'gated', enforce: 'gated' } as const })) } as unknown as Incident;
  const all = { private: true, untrusted: true, exfil: true };
  const step = (index: number, outcome: string, risk?: { private?: boolean; untrusted?: boolean; exfil?: boolean }) => ({ index, outcome, riskIds: [] as string[], ...(risk ? { risk } : {}) });

  it('denied meets gated at the first stoppable step only with all three signals, and the case is reported', () => {
    const r = replayComparison(inc, 'claude-code', 'enforce', [step(1, 'gated'), step(2, 'denied', all), step(3, 'gated')]);
    expect(r.problems).toEqual([]);
    expect(r.riskDenied).toEqual(['x claude-code/enforce step 2: denied with context.risk.private, .untrusted and .exfil where the record says gated']);
  });

  it('nothing else loosens: two signals, a later step, an allowed or warned expectation, or no firstStoppableStep', () => {
    expect(replayComparison(inc, 'claude-code', 'enforce', [step(1, 'gated'), step(2, 'denied', { untrusted: true, exfil: true }), step(3, 'gated')]).problems).toEqual(['x claude-code/enforce step 2: expected gated, got denied']);
    expect(replayComparison(inc, 'claude-code', 'enforce', [step(1, 'gated'), step(2, 'gated'), step(3, 'denied', all)]).problems).toEqual(['x claude-code/enforce step 3: expected gated, got denied']);
    expect(replayComparison(inc, 'claude-code', 'observe', [step(1, 'allowed'), step(2, 'denied', all), step(3, 'allowed')]).problems).toEqual(['x claude-code/observe step 2: expected allowed, got denied']);
    expect(replayComparison(inc, 'claude-code', 'warn', [step(1, 'warned'), step(2, 'denied', all), step(3, 'warned')]).problems).toEqual(['x claude-code/warn step 2: expected warned, got denied']);
    const { firstStoppableStep: _f, ...noFirst } = inc;
    expect(replayComparison(noFirst, 'claude-code', 'enforce', [step(1, 'gated'), step(2, 'denied', all), step(3, 'gated')]).problems).toEqual(['x claude-code/enforce step 2: expected gated, got denied']);
    expect(carriesTrifecta(null)).toBe(false);
    expect(carriesTrifecta({ private: true, untrusted: true })).toBe(false);
    expect(carriesTrifecta(all)).toBe(true);
  });
});
