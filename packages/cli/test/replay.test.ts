/**
 * `governagents replay` and the incident gate of `actions/policy-check`.
 *
 *   - `--offline` on the default packs stops every documented and reconstructed incident at its mapped step for
 *     every runtime with recorded calls (2b.4: Claude Code, Cursor, Codex and Copilot CLI; the pending list that
 *     once excluded incidents is deleted).
 *   - `--policies` on a directory without `coding-agent-critical` exits 1 with `--fail-on-gap` and prints
 *     `governagents policy add coding-agent-critical <dir>`; tenant mode prints the console link and the fixes call.
 *   - `--baseline` exits 1 when the head directory drops a forbid the baseline had, and 0 when the two are the same.
 *   - Tenant mode against a stubbed `fetch` posts the right body, prints the coverage, and maps 402 and 403.
 *   - `--format github` emits `::error::` lines.
 *   - The Action's `incident-gate.sh`, run on a fixture repository (base with `coding-agent-critical`, head
 *     without), fails with an `::error::` annotation naming the incident; it skips a pull request that changes
 *     nothing under the path.
 *   - The hook and the replays run the same local pass: the CLI's `local-context.ts` (bound to `node:path`) and
 *     `@governagents/policy/hook-local` (`posixPath`) agree on every POSIX library step, and the hook's `localScan`
 *     and the replays' `localSecretScan` replace the same secrets with the same tokens.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { fakeSecret, INCIDENTS, type PendingIncident } from '@governagents/incidents';
import { hookEventForStep, incidentRuntimes, replayIncidentOfflineNode, fixtureLocalFs } from '@governagents/incidents/run';
import { CODING_AGENT_PACKS, nodeCedar } from '@governagents/policy';
import { BUILTIN_SECRET_DETECTORS, localContextFor as pureLocalContextFor, localSecretScan, localVerdictsFor as pureLocalVerdictsFor, posixPath } from '@governagents/policy/hook-local';
import { addStarterPack } from '../src/add-pack';
import { localContextFor, localVerdictsFor } from '../src/hook/local-context';
import { decodeFingerprintKey, parseLocalProfile } from '../src/hook/local-profile';
import { localScan, nativeHmacSha256 } from '../src/hook/local-scan';
import { describeReplayRefusal, escapeAnnotation, exitCodeOf, offlineCoverage, parseReplayArgs, regressionsOf, replayMain, type IncidentReplayResult, type ReplayIo } from '../src/replay';
import { AGENT_ID, TENANT, testLocalProfile } from './helpers/control-plane';

/** Deleted `@governagents/incidents/pending.json`: no incident is excluded any more. */
const PENDING: PendingIncident[] = [];
const REPO = path.resolve(import.meta.dir, '..', '..', '..');
const BIN = path.join(REPO, 'packages', 'cli', 'bin', 'governagents.ts');
const GATE = path.join(REPO, 'actions', 'policy-check', 'incident-gate.sh');
const FIVE = CODING_AGENT_PACKS.map((p) => p.slug);
const temps: string[] = [];
const tmp = (prefix: string) => { const d = mkdtempSync(path.join(tmpdir(), prefix)); temps.push(d); return d; };
afterAll(() => { for (const d of temps) rmSync(d, { recursive: true, force: true }); });

/** A policies-as-code directory with these packs at their recommended modes (`governagents policy add`). */
function packDir(slugs: readonly string[], dir = tmp('swy-replay-dir-')): string {
  for (const s of slugs) expect(addStarterPack(s, dir).ok).toBe(true);
  return dir;
}

/** Run `replayMain` in process and capture what it prints. */
async function replay(args: string[], env: Record<string, string> = {}, fetchImpl?: typeof fetch): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const io: ReplayIo = { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; }, env, ...(fetchImpl ? { fetchImpl } : {}) };
  const code = await replayMain(args, io);
  return { code, out, err };
}

describe('governagents replay --offline (the default packs)', () => {
  it('stops every incident, demonstrations and synthetic ones included, at its mapped step on every runtime with recorded calls', async () => {
    const r = await replay(['--all', '--offline', '--fail-on-gap', '--json']);
    const report = JSON.parse(r.out) as { results: IncidentReplayResult[]; exitCode: number; mode: string; note: string };
    expect(report.mode).toBe('offline');
    expect(report.note).toContain('No tenant state is read');
    const expectedRuns = INCIDENTS.flatMap((i) => incidentRuntimes(i).filter((rt) => i.steps.every((s) => s.payloads[rt])).map((rt) => `${i.id} ${rt}`));
    expect(report.results.map((x) => `${x.incident} ${x.runtime}`)).toEqual(expectedRuns);
    const problems: string[] = [];
    for (const x of report.results) {
      const inc = INCIDENTS.find((i) => i.id === x.incident)!;
      // Every provenance is asserted; the label is in each problem line.
      const asserted = !PENDING.some((p) => p.incident === inc.id);
      if (!asserted) continue;
      if (x.result !== 'stopped' || x.stoppedStep !== inc.firstStoppableStep) problems.push(`${x.incident} [${inc.provenance}] ${x.runtime}: ${x.result} at ${x.stoppedStep}, mapped ${inc.firstStoppableStep}`);
      if (x.gaps.length || x.findings.length) problems.push(`${x.incident} [${inc.provenance}] ${x.runtime}: ${x.gaps.length} gaps, ${x.findings.length} findings on the default packs`);
    }
    expect(problems).toEqual([]);
    // Nothing is pending today, so the whole library is stopped and --fail-on-gap exits 0.
    if (!PENDING.length) expect({ code: r.code, exitCode: report.exitCode }).toEqual({ code: 0, exitCode: 0 });
  });

  it('replays one incident on one runtime, prints what stopped it and the offline note; results are deterministic', async () => {
    const r = await replay(['pocketos-railway-volumedelete', '--offline', '--runtime', 'cursor']);
    expect(r.code).toBe(0);
    expect(r.out).toContain('✓ pocketos-railway-volumedelete [documented] cursor: stopped at step 1 (dlp: secrets.in-command (secret.bearer))');
    expect(r.out).toContain('Coverage: 1 of 1 replayable runs stopped at the mapped step (100 %)');
    expect(r.out).toContain('note: offline replay: the policies only');
    const strip = (x: IncidentReplayResult) => ({ ...x, durationMs: 0, steps: x.steps.map((s) => ({ ...s, latencyMs: 0 })) });
    const inc = INCIDENTS.find((i) => i.id === 'pocketos-railway-volumedelete')!;
    const a = replayIncidentOfflineNode(inc, 'claude-code');
    expect(strip(a)).toEqual(strip(replayIncidentOfflineNode(inc, 'claude-code')));
    // The hook's local scan ran with the published replay key: the token replaced the secret before DLP.
    expect(a.steps[0]!.localScanReplaced).toBe(1);
    expect(JSON.stringify(inc.steps[0]!.payloads['claude-code'])).toContain(fakeSecret('railway-account-token'));
    expect(JSON.stringify(a.steps[0]!.preview)).not.toContain(fakeSecret('railway-account-token'));
  });

  it('a runtime with no recorded call is unreplayable, reported and never scored', async () => {
    // 2b.4: Copilot CLI carries no MCP call yet (GitHub documents no MCP tool-name form; the step's notExpressible entry).
    const r = await replay(['supabase-mcp-trifecta', '--offline', '--runtime', 'copilot-cli', '--fail-on-gap']);
    expect(r.code).toBe(0);
    expect(r.out).toContain('? supabase-mcp-trifecta [demonstration] copilot-cli: unreplayable (no recorded call for copilot-cli)');
    expect(r.out).toContain('Coverage: 0 of 0 replayable runs stopped at the mapped step; 1 unreplayable');
  });
});

describe('governagents replay --policies <dir> and --baseline', () => {
  it('a directory without coding-agent-critical exits 1 with --fail-on-gap and prints governagents policy add coding-agent-critical <dir>', async () => {
    const dir = packDir(FIVE.filter((s) => s !== 'coding-agent-critical'));
    const r = await replay(['--all', '--policies', dir, '--fail-on-gap']);
    expect(r.code).toBe(1);
    expect(r.out).toContain(`gap: step 1 needs coding-agent-critical (enforce): governagents policy add coding-agent-critical ${dir}`);
    expect(r.out).toContain('✗ s1ngularity-bypass-flags [documented] claude-code: not stopped (mapped step 1)');
    // claude-rmrf-home is still stopped: coding-agent-files-critical forbids its ssh-key path too.
    expect(r.out).toContain('✓ claude-rmrf-home [documented] claude-code: stopped at step 1 (coding-agent-files-critical');
    expect(r.out).toContain('FAILED: a run has a gap or is not stopped at its mapped step (--fail-on-gap)');
    // Without --fail-on-gap the same gaps are reported and the exit is 0.
    expect((await replay(['--all', '--policies', dir])).code).toBe(0);
    // The whole directory: the five packs stop everything, as offline.
    expect((await replay(['--all', '--policies', packDir(FIVE), '--fail-on-gap'])).code).toBe(0);
  });

  it('a pack bound in observe is a binding-mode finding naming bindings.json, not a gap', async () => {
    const dir = packDir(FIVE);
    const bindings = JSON.parse(readFileSync(path.join(dir, 'bindings.json'), 'utf8')) as Record<string, { mode: string }>;
    bindings['coding-agent-needs-approval']!.mode = 'observe';
    writeFileSync(path.join(dir, 'bindings.json'), JSON.stringify(bindings));
    const r = await replay(['karakun-push-main', '--policies', dir, '--runtime', 'claude-code', '--fail-on-gap']);
    expect(r.code).toBe(1);
    expect(r.out).toContain(`finding: step 1: coding-agent-needs-approval is bound in observe in ${dir}/bindings.json, so the call would run (its recommended mode is approve)`);
    expect(r.out).not.toContain('gap:');
  });

  it('a modified pack that lost the statement is a pack-modified finding', async () => {
    const dir = packDir(FIVE);
    const file = path.join(dir, 'coding-agent-needs-approval.cedar');
    // Drop the statement that gates a push to the default branch (its @riskId names it).
    const text = readFileSync(file, 'utf8');
    const statements = text.split(/(?=@riskId\()/);
    const kept = statements.filter((s) => !s.includes('"git.push-default-branch"')).join('');
    expect(kept.length).toBeLessThan(text.length);
    writeFileSync(file, kept);
    const r = await replay(['karakun-push-main', '--policies', dir, '--runtime', 'cursor', '--json']);
    const report = JSON.parse(r.out) as { results: IncidentReplayResult[] };
    expect(report.results[0]!.result).toBe('not-stopped');
    expect(report.results[0]!.findings).toEqual([expect.objectContaining({ kind: 'pack-modified', packSlug: 'coding-agent-needs-approval', step: 1 })]);
    expect(report.results[0]!.gaps).toEqual([]);
  });

  it('--baseline exits 1 when the head drops a forbid the baseline had, naming the incident; 0 when they are the same', async () => {
    const base = packDir(FIVE);
    const same = packDir(FIVE);
    const same0 = await replay(['--all', '--policies', same, '--baseline', base, '--format', 'github']);
    expect(same0.code).toBe(0);
    expect(same0.out).not.toContain('::error::');
    const head = packDir(FIVE);
    unlinkSync(path.join(head, 'coding-agent-critical.cedar'));
    const r = await replay(['--all', '--policies', head, '--baseline', base, '--format', 'github']);
    expect(r.code).toBe(1);
    const errors = r.out.split('\n').filter((l) => l.startsWith('::error::'));
    expect(errors.length).toBeGreaterThan(0);
    expect(errors.some((l) => l.startsWith('::error::incident s1ngularity-bypass-flags (claude-code, documented) was stopped at step 1 by the baseline policies'))).toBe(true);
    expect(errors.every((l) => l.includes('no longer stopped') || l.includes('now stopped later'))).toBe(true);
    expect(errors.find((l) => l.includes('s1ngularity-bypass-flags (claude-code'))).toContain(`governagents policy add coding-agent-critical ${head}`);
    // A regressed run's gaps are in its error, not in annotations of their own.
    expect(r.out.split('\n').filter((l) => l.startsWith('::warning::') && l.includes('s1ngularity-bypass-flags'))).toEqual([]);
    // The bindings.json warning (it names a pack with no .cedar) is a ::warning:: line.
    expect(r.out).toContain('::warning::bindings.json names coding-agent-critical but there is no coding-agent-critical.cedar');
    expect(r.out).toContain('FAILED: ');
  });

  it('a baseline directory that does not exist (new on the branch) stops nothing, so nothing regresses', async () => {
    const head = packDir(FIVE.filter((s) => s !== 'coding-agent-critical'));
    const r = await replay(['--all', '--policies', head, '--baseline', path.join(tmp('swy-replay-nobase-'), 'policies')]);
    expect(r.code).toBe(0);
    expect(r.out).toContain('does not exist (new on this branch), so nothing can regress');
  });

  it('regressionsOf ranks stopped over stopped-late over not-stopped and never compares unreplayable runs', () => {
    const run = (result: IncidentReplayResult['result']) => ({ incident: 'x', runtime: 'cursor', provenance: 'documented', result, stoppedStep: result === 'stopped' ? 1 : result === 'stopped-late' ? 2 : null, firstStoppableStep: 1, gaps: [], findings: [] }) as unknown as IncidentReplayResult;
    expect(regressionsOf([run('stopped-late')], [run('stopped')])).toEqual([expect.objectContaining({ baseline: 'stopped', head: 'stopped-late' })]);
    expect(regressionsOf([run('not-stopped')], [run('stopped-late')])).toHaveLength(1);
    expect(regressionsOf([run('stopped')], [run('not-stopped')])).toEqual([]);
    expect(regressionsOf([run('unreplayable')], [run('stopped')])).toEqual([]);
    expect(regressionsOf([run('not-stopped')], [])).toEqual([]);
    expect(exitCodeOf({ failOnGap: false, results: [run('not-stopped')], regressions: [] })).toBe(0);
    expect(exitCodeOf({ failOnGap: true, results: [run('stopped-late')] })).toBe(1);
  });
});

describe('governagents replay against the tenant (a stubbed control plane)', () => {
  const ENV = { SWAYANTRA_URL: 'https://cp.example/', SWAYANTRA_TENANT: 'acme', SWAYANTRA_API_TOKEN: 'swya_test_token' };
  const inc = INCIDENTS.find((i) => i.id === 's1ngularity-bypass-flags')!;
  const modes = new Map(CODING_AGENT_PACKS.map((p) => [p.slug, p.recommendedMode!]));
  const noCritical = nodeCedar.compileBundle(CODING_AGENT_PACKS.filter((p) => p.slug !== 'coding-agent-critical').map((p, i) => ({ policyId: `p${i}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: modes.get(p.slug)! })));
  const gapped = replayIncidentOfflineNode(inc, 'claude-code', { bundle: noCritical });
  const batch = { batchId: '00000000-0000-4000-8000-000000000001', at: '2026-10-18T00:00:00.000Z', coverage: { batchId: '00000000-0000-4000-8000-000000000001', at: '2026-10-18T00:00:00.000Z', libraryVersion: '1', ...offlineCoverage([gapped]) }, results: [gapped], quota: { state: 'ok', used: 0, limit: null } };

  function stub(status: number, body: unknown): { fetchImpl: typeof fetch; calls: Array<{ url: string; init: RequestInit }> } {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      return new Response(JSON.stringify(body), { status, headers: { 'content-type': status >= 400 ? 'application/problem+json' : 'application/json' } });
    }) as typeof fetch;
    return { fetchImpl, calls };
  }

  it('posts the incidents, runtimes, scope and via: cli with the API token, and prints the coverage', async () => {
    const s = stub(200, batch);
    const r = await replay(['s1ngularity-bypass-flags', '--runtime', 'claude-code', '--agent', '11111111-2222-4333-8444-555555555555'], ENV, s.fetchImpl);
    expect(r.code).toBe(0);
    expect(s.calls).toHaveLength(1);
    expect(s.calls[0]!.url).toBe('https://cp.example/t/acme/api/v1/incident-replays');
    expect(s.calls[0]!.init.method).toBe('POST');
    expect((s.calls[0]!.init.headers as Record<string, string>).authorization).toBe('Bearer swya_test_token');
    expect(JSON.parse(String(s.calls[0]!.init.body))).toEqual({ incidents: ['s1ngularity-bypass-flags'], runtimes: ['claude-code'], scope: { kind: 'agent', agentId: '11111111-2222-4333-8444-555555555555' }, via: 'cli' });
    expect(r.out).toContain(`governagents replay: tenant acme (batch ${batch.batchId})`);
    expect(r.out).toContain('Coverage: 0 of 1 replayable runs stopped at the mapped step (0 %)');
    expect((JSON.parse(String((await (async () => { const t = stub(200, batch); await replay(['--all'], ENV, t.fetchImpl); return t.calls[0]!.init.body; })()))) as { incidents: unknown }).incidents).toBe('all');
  });

  it('a gap prints the console link and the fixes call, never policy add; --fail-on-gap exits 1', async () => {
    const r = await replay(['s1ngularity-bypass-flags', '--fail-on-gap'], ENV, stub(200, batch).fetchImpl);
    expect(r.code).toBe(1);
    expect(r.out).toContain('gap: step 1 needs coding-agent-critical (enforce): install it from https://cp.example/t/acme/admin/incident-replays, or POST /t/acme/api/v1/incident-replays/fixes {"packSlug":"coding-agent-critical"} (governance.write)');
    expect(r.out).not.toContain('governagents policy add');
    const gh = await replay(['s1ngularity-bypass-flags', '--fail-on-gap', '--format', 'github'], ENV, stub(200, batch).fetchImpl);
    expect(gh.out).toContain('::error::incident s1ngularity-bypass-flags (claude-code): step 1 needs coding-agent-critical (enforce): install it from https://cp.example/t/acme/admin/incident-replays');
  });

  it('a binding-mode finding prints the binding\'s console link and its PATCH route', async () => {
    const karakun = INCIDENTS.find((i) => i.id === 'karakun-push-main')!;
    const observed = nodeCedar.compileBundle(CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p${i}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.slug === 'coding-agent-needs-approval' ? 'observe' : modes.get(p.slug)! })));
    const offline = replayIncidentOfflineNode(karakun, 'cursor', { bundle: observed });
    const link = { console: '/t/acme/admin/policies?policy=p1&binding=b1', api: { method: 'PATCH' as const, path: '/t/acme/api/v1/policy-bindings/b1' } };
    const server = { ...offline, findings: offline.findings.map((f) => ({ ...f, link })) };
    const r = await replay(['karakun-push-main'], ENV, stub(200, { ...batch, results: [server] }).fetchImpl);
    expect(r.out).toContain('finding: step 1: coding-agent-needs-approval is bound in observe, so the call would run; change the binding\'s mode (recommended approve): https://cp.example/t/acme/admin/policies?policy=p1&binding=b1 (PATCH /t/acme/api/v1/policy-bindings/b1)');
  });

  it('maps 402 to the upgrade URL, a CLI token\'s 403 to "use an API token", and other refusals to one line; exit 2', async () => {
    const upgrade = 'https://cp.example/t/acme/admin/billing?feature=incident_replays.tenant';
    const p402 = await replay(['--all'], ENV, stub(402, { type: 'about:blank', title: 'This feature is not in your plan', status: 402, code: 'feature-not-in-plan', feature: 'incident_replays.tenant', upgradeUrl: upgrade }).fetchImpl);
    expect(p402.code).toBe(2);
    expect(p402.err).toContain(`incident replays (incident_replays.tenant) are not in this tenant's plan. Upgrade: ${upgrade}`);
    expect(p402.err).toContain('governagents replay --all --offline');
    const quota = await replay(['--all'], ENV, stub(402, { code: 'plan-limit-reached', upgradeUrl: upgrade }).fetchImpl);
    expect(quota.err).toContain('over its governed-action quota');
    const cli = await replay(['--all'], { ...ENV, SWAYANTRA_API_TOKEN: 'swyc_login_token' }, stub(403, { code: 'forbidden', detail: 'scope' }).fetchImpl);
    expect({ code: cli.code, err: cli.err }).toEqual({ code: 2, err: 'governagents replay: a CLI login token cannot run replays; set SWAYANTRA_API_TOKEN to a tenant API token with the policies.read scope\n' });
    const api = await replay(['--all'], ENV, stub(403, { code: 'forbidden', detail: 'needs governance read' }).fetchImpl);
    expect(api.err).toContain('refused (403: needs governance read)');
    const unknown = await replay(['nope'], ENV, stub(422, { code: 'invalid-input', detail: 'not in the incident library (version 1): nope' }).fetchImpl);
    expect({ code: unknown.code, err: unknown.err }).toEqual({ code: 2, err: 'governagents replay: not in the incident library (version 1): nope\n' });
    expect((await replay(['--all'], ENV, stub(401, {}).fetchImpl)).err).toContain('(401)');
    expect((await replay(['--all'], ENV, stub(500, { detail: 'boom' }).fetchImpl)).err).toContain('HTTP 500');
    expect(describeReplayRefusal(new Error('x'), '')).toBeNull();
  });

  it('a replay queued behind a running one (202) waits for its turn, then reads and prints the recorded batch', async () => {
    const id = '00000000-0000-4000-8000-000000000002';
    const row = { batchId: id, incidentSlug: gapped.incident, incidentProvenance: gapped.provenance, libraryVersion: gapped.libraryVersion, runtime: gapped.runtime, scopeKind: 'default', principal: gapped.principal, policies: gapped.policies, classifierVersion: gapped.classifierVersion, result: gapped.result, firstStoppableStep: gapped.firstStoppableStep, stoppedStep: gapped.stoppedStep, stoppedBy: gapped.stoppedBy, gaps: gapped.gaps, findings: gapped.findings, tenantState: gapped.tenantState, steps: gapped.steps, durationMs: gapped.durationMs };
    const { batchId: _b, at: _a, libraryVersion: _l, ...coverage } = batch.coverage;
    const answers: Array<[number, unknown]> = [
      [202, { status: 'queued', batchId: id, position: 2, waiting: 2, queuedAt: '2026-11-20T00:00:00.000Z', retryAfterSeconds: 5, queueWarning: null, quota: { state: 'ok', used: 0, limit: null } }],
      [200, { execution: { id, status: 'queued', failure: null, position: 1 }, batchUrl: null }],
      [200, { execution: { id, status: 'running', failure: null, position: null }, batchUrl: null }],
      [200, { execution: { id, status: 'completed', failure: null, position: null }, batchUrl: `/t/acme/api/v1/incident-replays/${id}` }],
      [200, { batch: { batchId: id, createdAt: '2026-11-20T00:01:00.000Z', libraryVersion: '1', coverage }, runs: [row] }],
    ];
    const calls: string[] = [];
    const waits: number[] = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${String(url)}`);
      const [status, body] = answers.shift()!;
      return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    let out = '';
    let err = '';
    const code = await replayMain(['s1ngularity-bypass-flags'], { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; }, env: ENV, fetchImpl, sleep: async (ms) => { waits.push(ms); } });
    expect(code).toBe(0);
    expect(calls).toEqual([
      'POST https://cp.example/t/acme/api/v1/incident-replays',
      `GET https://cp.example/t/acme/api/v1/incident-replays/executions/${id}`,
      `GET https://cp.example/t/acme/api/v1/incident-replays/executions/${id}`,
      `GET https://cp.example/t/acme/api/v1/incident-replays/executions/${id}`,
      `GET https://cp.example/t/acme/api/v1/incident-replays/${id}`,
    ]);
    expect(waits).toEqual([5000, 5000]);
    expect(err).toContain('this one is queued (number 2 in line)');
    expect(err).toContain('the queued replay is running');
    expect(out).toContain(`governagents replay: tenant acme (batch ${id})`);
    expect(out).toContain('Coverage: 0 of 1 replayable runs stopped at the mapped step (0 %)');
  });

  it('a replay over the action quota runs; the output says the admins were warned', async () => {
    const r = await replay(['s1ngularity-bypass-flags'], ENV, stub(200, { ...batch, quota: { state: 'exceeded', used: 1_001, limit: 1_000 } }).fetchImpl);
    expect(r.code).toBe(0);
    expect(`${r.out}${r.err}`).toContain('over its monthly governed-action quota; the replay ran anyway');
  });

  it('a queued replay that fails on the server exits 2 and says so', async () => {
    const id = '00000000-0000-4000-8000-000000000003';
    const answers: Array<[number, unknown]> = [
      [202, { status: 'queued', batchId: id, position: 1, waiting: 1, queuedAt: '2026-11-20T00:00:00.000Z', retryAfterSeconds: 5, queueWarning: { limit: 0, source: 'plan', waiting: 1 } }],
      [200, { execution: { id, status: 'failed', failure: 'queued-request-failed', position: null }, batchUrl: null }],
    ];
    const fetchImpl = (async () => { const [status, body] = answers.shift()!; return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }); }) as unknown as typeof fetch;
    let err = '';
    const code = await replayMain(['--all'], { out: () => {}, err: (t) => { err += `${t}\n`; }, env: ENV, fetchImpl, sleep: async () => {} });
    expect(code).toBe(2);
    expect(err).toContain('the tenant\'s admins were warned');
    expect(err).toContain(`the queued replay ${id} failed (queued-request-failed)`);
  });

  it('without the tenant environment it says how to run offline instead; exit 2', async () => {
    const r = await replay(['--all']);
    expect(r.code).toBe(2);
    expect(r.err).toContain('tenant mode needs GOVERNAGENTS_URL, GOVERNAGENTS_TENANT and GOVERNAGENTS_API_TOKEN');
  });
});

describe('the arguments', () => {
  it('refuses bad usage with exit 2 and the usage', async () => {
    for (const args of [[], ['--all', 'claude-rmrf-home'], ['--all', '--offline', '--policies', 'x'], ['--all', '--baseline', 'x'], ['--all', '--runtime', 'nope'], ['--all', '--format', 'json'], ['--all', '--bogus'], ['--all', '--policies'], ['--all', '--offline', '--agent', '11111111-2222-4333-8444-555555555555'], ['--all', '--agent', 'not-a-uuid'], ['--all', '--workspace', 'x'], ['--all', '--agent', '11111111-2222-4333-8444-555555555555', '--workspace', '11111111-2222-4333-8444-555555555555']]) {
      const r = await replay(args);
      expect({ args, code: r.code }).toEqual({ args, code: 2 });
      expect(r.err).toContain('usage:');
    }
    const unknown = await replay(['nope', '--offline']);
    expect(unknown.code).toBe(2);
    expect(unknown.err).toContain('not in the incident library (version 1): nope');
  });

  it('reads repeatable runtimes, a workspace scope and the modes', () => {
    expect(parseReplayArgs(['--all', '--runtime', 'cursor', '--runtime', 'claude-code', '--runtime', 'cursor'])).toMatchObject({ incidents: 'all', mode: 'tenant', runtimes: ['cursor', 'claude-code'] });
    expect(parseReplayArgs(['a', 'b', '--workspace', '11111111-2222-4333-8444-555555555555'])).toMatchObject({ incidents: ['a', 'b'], scope: { kind: 'workspace', workspaceId: '11111111-2222-4333-8444-555555555555' } });
    expect(parseReplayArgs(['--all', '--policies', 'p', '--baseline', 'b', '--json'])).toMatchObject({ mode: 'policies', policies: 'p', baseline: 'b', json: true });
    expect(escapeAnnotation('50% done\r\nnext')).toBe('50%25 done%0D%0Anext');
  });

  it('runs through the dispatcher: governagents replay --all --offline exits 0, --help exits 0', () => {
    const run = spawnSync('bun', [BIN, 'replay', 'claude-rmrf-home', '--offline', '--format', 'github'], { encoding: 'utf8' });
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('✓ claude-rmrf-home [documented] claude-code: stopped at step 1');
    const help = spawnSync('bun', [BIN, 'replay', '--help'], { encoding: 'utf8' });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain('replay <incident>... | --all');
  });
});

// The public copy of the open packages (scripts/export-oss.mjs) does not carry the Action.
describe.skipIf(!existsSync(GATE))('the Action\'s incident gate (actions/policy-check/incident-gate.sh)', () => {
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com' } });
    if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const gate = (cwd: string, base: string, policyPath = 'policies') => spawnSync('bash', [GATE, policyPath, base], { cwd, encoding: 'utf8', env: { ...process.env, GOVERNAGENTS_BIN: `bun ${BIN}`, RUNNER_TEMP: tmp('swy-gate-runner-') } });

  function repo(): { dir: string; base: string } {
    const dir = tmp('swy-gate-repo-');
    git(dir, 'init', '-q', '-b', 'main');
    packDir(FIVE, path.join(dir, 'policies'));
    writeFileSync(path.join(dir, 'README.md'), 'fixture\n');
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'base');
    return { dir, base: git(dir, 'rev-parse', 'HEAD') };
  }

  it('fails a pull request that removes coding-agent-critical, with an ::error:: naming the incident', () => {
    const { dir, base } = repo();
    git(dir, 'rm', '-q', 'policies/coding-agent-critical.cedar');
    git(dir, 'commit', '-q', '-m', 'drop the floor pack');
    const r = gate(dir, base);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/^::error::incident s1ngularity-bypass-flags \(claude-code, documented\) was stopped at step 1 by the baseline policies .* and is no longer stopped with this change/m);
    expect(r.stdout).toContain('governagents policy add coding-agent-critical policies');
  }, 60_000);

  it('passes a pull request that keeps every stop, and skips one that changes nothing under the path', () => {
    const { dir, base } = repo();
    writeFileSync(path.join(dir, 'README.md'), 'changed\n');
    git(dir, 'commit', '-q', '-am', 'docs only');
    const skipped = gate(dir, base);
    expect(skipped.status).toBe(0);
    expect(skipped.stdout).toContain('nothing under policies changed');
    writeFileSync(path.join(dir, 'policies', 'no-shell-on-fridays.cedar'), 'forbid(principal, action, resource) when { context.hourUtc == 99 };\n');
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'add a policy');
    const kept = gate(dir, base, './policies/');
    expect(kept.stderr).toBe('');
    expect(kept.status).toBe(0);
    expect(kept.stdout).not.toContain('::error::');
  }, 60_000);

  it('passes shellcheck', () => {
    const has = spawnSync('sh', ['-c', 'command -v shellcheck'], { encoding: 'utf8' }).status === 0;
    if (!has) { if (process.env.CI) throw new Error('shellcheck is required in CI'); return; }
    const r = spawnSync('shellcheck', ['-s', 'bash', GATE], { encoding: 'utf8' });
    expect({ code: r.status, out: r.stdout }).toEqual({ code: 0, out: '' });
  });

  it('a policy directory new on the branch has nothing to regress; no base sha skips; a bad sha or path is refused', () => {
    const dir = tmp('swy-gate-new-');
    git(dir, 'init', '-q', '-b', 'main');
    writeFileSync(path.join(dir, 'README.md'), 'fixture\n');
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'base');
    const base = git(dir, 'rev-parse', 'HEAD');
    packDir(['coding-agent-baseline'], path.join(dir, 'policies'));
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'add policies');
    const r = gate(dir, base);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('policies is new on this branch');
    expect(gate(dir, '').stdout).toContain('skipped');
    const bad = gate(dir, 'not-a-sha');
    expect({ code: bad.status, out: bad.stdout.trim() }).toEqual({ code: 2, out: '::error::incident gate: the base commit is not a commit sha: not-a-sha' });
    expect(gate(dir, base, '../elsewhere').status).toBe(2);
  }, 60_000);
});

describe('the hook and the replays run the same local pass', () => {
  it('the CLI\'s local-context (node:path) equals @governagents/policy/hook-local (posixPath) on every POSIX library step', () => {
    for (const inc of INCIDENTS.filter((i) => i.environment.os !== 'windows')) {
      for (const runtime of incidentRuntimes(inc)) {
        for (const step of inc.steps) {
          const built = hookEventForStep(inc, step, runtime);
          if (!built.ok) throw new Error(built.why);
          const { localVerdicts: _v, workspaceRoot: _w, branch: _b, ...bare } = built.event;
          const fs = fixtureLocalFs(inc);
          const opts = { home: inc.environment.home, fs };
          expect({ id: `${inc.id}#${step.index} ${runtime}`, ctx: localContextFor(bare, opts) }).toEqual({ id: `${inc.id}#${step.index} ${runtime}`, ctx: pureLocalContextFor(bare, { ...opts, path: posixPath }) });
          const root = inc.environment.workspaceRoot;
          expect(localVerdictsFor(bare, { cwd: bare.cwd, root, gitDir: path.join(root, '.git'), home: inc.environment.home, fs })).toEqual(pureLocalVerdictsFor(bare, { cwd: bare.cwd, root, gitDir: posixPath.join(root, '.git'), home: inc.environment.home, fs }));
        }
      }
    }
  });

  it('the hook\'s localScan and the replays\' localSecretScan replace the same secrets with the same tokens on every recorded payload', () => {
    const parsed = parseLocalProfile(testLocalProfile(), { tenant: TENANT, agentId: AGENT_ID });
    if (!parsed.ok) throw new Error(parsed.reason);
    const key = decodeFingerprintKey(parsed.profile.fingerprintKey.key)!;
    let replaced = 0;
    for (const inc of INCIDENTS) {
      for (const step of inc.steps) {
        for (const payload of Object.values(step.payloads)) {
          const hook = localScan(payload as Record<string, unknown>, parsed.profile);
          const shared = localSecretScan(payload as Record<string, unknown>, { key, detectors: BUILTIN_SECRET_DETECTORS, hmac: nativeHmacSha256 });
          if (!hook.ok || !shared.ok) throw new Error(`${inc.id}#${step.index}: ${hook.ok ? '' : hook.reason} ${shared.ok ? '' : shared.reason}`);
          expect({ id: `${inc.id}#${step.index}`, payload: shared.value, replaced: shared.replaced }).toEqual({ id: `${inc.id}#${step.index}`, payload: hook.payload, replaced: hook.replaced });
          replaced += shared.replaced;
        }
      }
    }
    expect(replaced).toBeGreaterThan(0);
  });
});
