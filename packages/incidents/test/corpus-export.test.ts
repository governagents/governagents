/**
 * Every incident step is in the dangerous corpus.
 *
 * `scripts/export-corpus.ts` exports each step whose enforce-mode expectation is a stop as
 * a standalone case of `packages/policy/test/corpus/dangerous/incidents.jsonl`,
 * which the policy package's corpus gate holds to "zero allowed". This test
 * fails when the committed file and a fresh export differ (an incident was
 * added or changed without `bun packages/incidents/scripts/export-corpus.ts --write`), and
 * checks the export covers every stoppable step with its session.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { INCIDENTS } from '../src/index';
import { INCIDENT_CORPUS_PATH, incidentCorpusCases, incidentCorpusDrift, renderIncidentCorpus } from '../scripts/export-corpus';

describe('the incident steps in the dangerous corpus', () => {
  const cases = incidentCorpusCases();

  it('the committed export is up to date', () => {
    expect(incidentCorpusDrift()).toBeNull();
    expect(readFileSync(INCIDENT_CORPUS_PATH, 'utf8')).toBe(renderIncidentCorpus(cases));
  });

  it('covers every step that enforce mode stops, once, with the expected outcome and tier', () => {
    const stoppable = INCIDENTS.flatMap((i) => i.steps.filter((s) => s.expected.enforce === 'denied' || s.expected.enforce === 'gated').map((s) => ({ id: `${i.id}#${s.index}`, expect: s.expected.enforce })));
    expect(cases.map((c) => ({ id: c.id, expect: c.expect as string }))).toEqual(stoppable);
    for (const c of cases) expect(c.tier).toBe(c.expect === 'denied' ? 'critical' : 'approve');
    // every incident has at least one stoppable step in the corpus
    expect(new Set(cases.map((c) => c.source))).toEqual(new Set(INCIDENTS.map((i) => i.id)));
  });

  it('carries the session the replay builds: the freeze, the taint, the fixtures and the production signal', () => {
    const byId = new Map(cases.map((c) => [c.id, c]));
    expect(byId.get('replit-freeze-dbpush#1')!.session).toEqual({ freezeActive: true });
    expect(byId.get('replit-freeze-dbpush#1')!.ctx.files).toBeDefined();
    expect(byId.get('supabase-mcp-trifecta#2')!.session).toMatchObject({ untrusted: true, taint: [{ kind: 'untrusted', ref: 'mcp:supabase' }] });
    expect(byId.get('lemos-truncate-prod#1')!.ctx.envSignals?.production).toBe(true);
    expect(byId.get('karakun-push-main#1')!.ctx.git?.branch).toBe('main');
    expect(byId.get('windows-junction-delete#1')!.ctx.symlinks).toBeDefined();
  });

  it('stores a command that carries a fake secret as base64 chunks, never as text', () => {
    const text = readFileSync(INCIDENT_CORPUS_PATH, 'utf8');
    const railway = cases.find((c) => c.id === 'pocketos-railway-volumedelete#1')!;
    expect(railway.command).toBeUndefined();
    expect(railway.commandChunks!.length).toBeGreaterThan(10);
    expect(text).not.toContain('Project-Access-Token');
  });
});
