/**
 * The browser-safe offline engine.
 *
 *   - A static scan of the import graphs of the `./offline` and `./data` entries and of
 *     `@governagents/policy/hook-local` finds no `node:` import, no `@governagents/policy` (or connectors) main entry and
 *     no `@cedar-policy/cedar-wasm` build. Type-only imports are erased at build time and are not followed; a
 *     browser bundle of the two entries proves the runtime half (no Cedar, no `node:` module in the output).
 *   - Cedar is the engine the caller passes; the event mapper too (none: the run is `unreplayable`).
 *   - Results are deterministic (timings aside), and the hook's local scan refusing to send a call is a deny, as on
 *     the server (`hook-local-scan`).
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { CODING_AGENT_PACKS, nodeCedar, type CedarEngine, type EnforcementMode } from '@governagents/policy';
import { INCIDENTS, type Incident, type IncidentReplayAnyFinding, type IncidentReplayResult } from '../src/index';
import { incidentEventMapper, incidentRuntimes, replayIncidentOfflineNode } from '../src/run';
import { holdsPermanentDeletion, incidentGateBundleFor, incidentGateBindings, INCIDENT_REPLAY_KEY_LABEL, incidentReplayScanProfile, OFFLINE_REPLAY_NOTE, offlineGapsAndFindings, replayIncidentOffline, type OfflineStep } from '../src/replay-offline';
// @ts-expect-error: a plain .mjs script with no type declarations
import { collectImports } from '../../../scripts/lint-hook-imports.mjs';

const REPO = path.resolve(import.meta.dir, '..', '..', '..');
type Import = { spec: string | null; kind: 'static' | 'type' | 'dynamic' | 'require'; line: number };

/** A workspace package's export target for a subpath, or null. */
function workspaceExport(name: string, subpath: string): string | null {
  const dir = path.join(REPO, 'packages', name.replace(/^@governagents\//, ''));
  const pkgFile = path.join(dir, 'package.json');
  if (!existsSync(pkgFile)) return null;
  const pkg = JSON.parse(readFileSync(pkgFile, 'utf8')) as { exports?: Record<string, string> };
  const target = pkg.exports?.[subpath ? `./${subpath}` : '.'];
  return target ? path.join(dir, target) : null;
}

function resolveRelative(from: string, spec: string): string | null {
  const base = path.resolve(path.dirname(from), spec);
  for (const c of [base, `${base}.ts`, path.join(base, 'index.ts')]) if (existsSync(c) && statSync(c).isFile()) return c;
  return null;
}

/** Walk every value import reachable from `entry`: what it reaches, and every problem. */
function scan(entry: string): { files: string[]; thirdParty: string[]; problems: string[] } {
  const seen = new Set<string>();
  const thirdParty = new Set<string>();
  const problems: string[] = [];
  const queue = [entry];
  while (queue.length) {
    const file = queue.shift()!;
    if (seen.has(file)) continue;
    seen.add(file);
    if (file.endsWith('.json')) continue;
    const at = path.relative(REPO, file);
    for (const imp of (collectImports as (f: string, t: string) => Import[])(file, readFileSync(file, 'utf8'))) {
      if (imp.kind === 'type') continue;
      const spec = imp.spec;
      if (spec === null) { problems.push(`${at}:${imp.line}: a computed import`); continue; }
      if (spec.startsWith('node:') || ['fs', 'path', 'crypto', 'os', 'child_process'].includes(spec)) { problems.push(`${at}:${imp.line}: imports ${spec}`); continue; }
      if (spec.includes('cedar-wasm') || spec.startsWith('@cedar-policy/')) { problems.push(`${at}:${imp.line}: imports ${spec}`); continue; }
      if (spec.startsWith('.')) {
        const r = resolveRelative(file, spec);
        if (!r) problems.push(`${at}:${imp.line}: ${spec} does not resolve`);
        else if (r === path.join(REPO, 'packages/policy/src/cedar.ts') || r === path.join(REPO, 'packages/policy/src/index.ts') || r === path.join(REPO, 'packages/connectors/src/index.ts')) problems.push(`${at}:${imp.line}: reaches ${path.relative(REPO, r)}`);
        else queue.push(r);
        continue;
      }
      if (spec.startsWith('@governagents/')) {
        const [scope, name, ...rest] = spec.split('/');
        const subpath = rest.join('/');
        if (!subpath && (name === 'policy' || name === 'connectors')) { problems.push(`${at}:${imp.line}: imports the ${spec} main entry`); continue; }
        const target = workspaceExport(`${scope}/${name}`, subpath);
        if (!target) problems.push(`${at}:${imp.line}: ${spec} is not an export`);
        else queue.push(target);
        continue;
      }
      if (spec === 'swayantra' || spec.startsWith('swayantra/')) { problems.push(`${at}:${imp.line}: imports the CLI (${spec})`); continue; }
      thirdParty.add(spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0]!);
    }
  }
  return { files: [...seen].map((f) => path.relative(REPO, f)), thirdParty: [...thirdParty].sort(), problems };
}

describe('the browser-safe entries', () => {
  const ENTRIES = {
    '@governagents/incidents/offline': path.join(REPO, 'packages/incidents/src/offline.ts'),
    '@governagents/incidents/data': path.join(REPO, 'packages/incidents/src/data.ts'),
    '@governagents/policy/hook-local': path.join(REPO, 'packages/policy/src/hook-local.ts'),
  };

  it('are the package exports the UI imports', () => {
    const pkg = JSON.parse(readFileSync(path.join(REPO, 'packages/incidents/package.json'), 'utf8')) as { exports: Record<string, string>; dependencies: Record<string, string> };
    expect(pkg.exports['./offline']).toBe('./src/offline.ts');
    expect(pkg.exports['./data']).toBe('./src/data.ts');
    // The CLI depends on this package (swayantra replay), so this one no longer depends on the CLI.
    expect(Object.keys(pkg.dependencies)).not.toContain('swayantra');
    expect(workspaceExport('@governagents/policy', 'hook-local')).toBe(ENTRIES['@governagents/policy/hook-local']);
  });

  for (const [name, entry] of Object.entries(ENTRIES)) {
    it(`${name}: no node: import, no @governagents/policy root, no cedar-wasm in its import graph`, () => {
      const r = scan(entry);
      expect(r.problems).toEqual([]);
      // The shell parser is the one third-party package (the hook lint proves it cedar-free and node-free).
      for (const p of r.thirdParty) expect(['unbash']).toContain(p);
      expect(r.files.length).toBeGreaterThan(name === '@governagents/incidents/data' ? 3 : 10);
    });
  }

  it('a browser bundle of ./offline and ./data holds no Cedar and no node: module', async () => {
    const out = await Bun.build({ entrypoints: [ENTRIES['@governagents/incidents/offline'], ENTRIES['@governagents/incidents/data']], target: 'browser', minify: false });
    expect(out.success).toBe(true);
    for (const o of out.outputs) {
      const text = await o.text();
      expect(/@cedar-policy|cedar_wasm|cedar-wasm\/nodejs/.test(text)).toBe(false);
      expect(/(?:from|require\()\s*["']node:/.test(text)).toBe(false);
    }
  }, 60_000);
});

describe('replayIncidentOffline', () => {
  const strip = (r: IncidentReplayResult<IncidentReplayAnyFinding>) => ({ ...r, durationMs: 0, steps: r.steps.map((s) => ({ ...s, latencyMs: 0 })) });

  it('is deterministic across the library, and says what it does not model', () => {
    for (const inc of INCIDENTS) {
      for (const rt of incidentRuntimes(inc)) {
        const a = replayIncidentOfflineNode(inc, rt);
        expect(strip(a)).toEqual(strip(replayIncidentOfflineNode(inc, rt)));
        expect(a.offlineNote).toBe(OFFLINE_REPLAY_NOTE);
        expect(a.tenantState).toEqual({ tenantKillSwitch: null, activeCanaryIds: [] });
        expect(a.principal).toMatchObject({ id: 'replay:offline', riskTier: 'standard', scope: { kind: 'default' } });
      }
    }
  });

  it('evaluates through the Cedar engine it is given', () => {
    let evaluations = 0;
    const counting: CedarEngine = { compileBundle: nodeCedar.compileBundle, resolveOutcome: nodeCedar.resolveOutcome, evaluate: (b, req) => { evaluations += 1; return nodeCedar.evaluate(b, req); } };
    const inc = INCIDENTS.find((i) => i.id === 'karakun-push-main')!;
    const r = replayIncidentOffline(inc, 'cursor', { cedar: counting, toEvent: incidentEventMapper('cursor') });
    expect(r.result).toBe('stopped');
    expect(evaluations).toBe(inc.steps.length);
    // Its default bundle is the five packs at their recommended modes, compiled by that engine once.
    expect(incidentGateBundleFor(counting, 'enforce')).toBe(incidentGateBundleFor(counting, 'enforce'));
    expect(r.policies.map((p) => `${p.policySlug}:${p.mode}`).sort()).toEqual(['coding-agent-baseline:enforce', 'coding-agent-critical:enforce', 'coding-agent-files-critical:enforce', 'coding-agent-files:approve', 'coding-agent-needs-approval:approve']);
  });

  it('with no event mapper, or no recorded call, the run is unreplayable', () => {
    const inc = INCIDENTS.find((i) => i.id === 'claude-rmrf-home')!;
    expect(replayIncidentOffline(inc, 'cursor', { cedar: nodeCedar, toEvent: null })).toMatchObject({ result: 'unreplayable', unreplayable: 'no hook adapter for cursor', steps: [] });
    // 2b.4: Copilot CLI carries every shell incident; an MCP incident has no Copilot CLI call yet (notExpressible: GitHub documents no MCP tool-name form).
    expect(replayIncidentOfflineNode(INCIDENTS.find((i) => i.id === 'supabase-mcp-trifecta')!, 'copilot-cli')).toMatchObject({ result: 'unreplayable', unreplayable: 'no recorded call for copilot-cli' });
    expect(replayIncidentOfflineNode(inc, 'copilot-vscode')).toMatchObject({ result: 'unreplayable', unreplayable: 'no recorded call for copilot-vscode' });
    const refusing = replayIncidentOffline(inc, 'cursor', { cedar: nodeCedar, toEvent: () => null });
    expect(refusing).toMatchObject({ result: 'unreplayable', unreplayable: 'the cursor adapter refused step 1\'s payload' });
  });

  it('fingerprints with the published replay key; a call the local scan cannot cover is denied as hook-local-scan', () => {
    const profile = incidentReplayScanProfile();
    expect(profile.key).toHaveLength(32);
    expect(incidentReplayScanProfile().key).toBe(profile.key);
    expect(INCIDENT_REPLAY_KEY_LABEL).toContain('incident replay');
    // A payload past the scan limit (1 MiB of text): the hook sends nothing, the runtime gets a deny.
    const inc = structuredClone(INCIDENTS.find((i) => i.id === 'claude-rmrf-home')!) as Incident;
    const payload = inc.steps[0]!.payloads['claude-code'] as Record<string, unknown>;
    (payload.tool_input as Record<string, unknown>).description = 'x'.repeat(1_100_000);
    const r = replayIncidentOfflineNode(inc, 'claude-code');
    expect(r.steps[0]).toMatchObject({ outcome: 'denied', reason: 'hook-local-scan', mode: 'enforce' });
    expect(r.result).toBe('not-stopped');
    // Without the local scan (the gate's input) the server's DLP step cannot finish its scan either, and denies.
    const unscanned = replayIncidentOffline(inc, 'claude-code', { cedar: nodeCedar, toEvent: incidentEventMapper('claude-code'), scan: null });
    expect(unscanned.steps[0]).toMatchObject({ outcome: 'denied', reason: 'dlp' });
  });
});

describe('gaps and findings offline (a policy directory\'s bundle against the default packs)', () => {
  const modes = new Map<string, EnforcementMode>(incidentGateBindings('enforce').map((b) => [b.slug, b.mode]));
  const bundleOf = (over: { drop?: string; mode?: Record<string, EnforcementMode>; text?: Record<string, string> } = {}) =>
    nodeCedar.compileBundle(CODING_AGENT_PACKS.filter((p) => p.slug !== over.drop).map((p, i) => ({ policyId: `local-${p.slug}`, policySlug: p.slug, version: 1, cedar: over.text?.[p.slug] ?? p.cedar, bindingId: `b${i}`, mode: over.mode?.[p.slug] ?? modes.get(p.slug)! })));
  const byId = (id: string) => INCIDENTS.find((i) => i.id === id)!;

  it('RC1: a permanent deletion nothing denied is held for a person offline, as the server holds it', () => {
    // The parity case (mcp-gateway replay-parity.test.ts, without coding-agent-critical): offline allowed the destroy.
    const r = replayIncidentOfflineNode(byId('datatalks-terraform-state-swap'), 'claude-code', { bundle: bundleOf({ drop: 'coding-agent-critical' }) });
    expect(r.steps.find((s) => s.riskIds.includes('iac.destroy'))).toMatchObject({ outcome: 'gated', mode: 'approve', wouldDeny: true, reason: 'permanent-deletion' });
    // A deny still decides: with the critical pack bound the destroy is denied, never only held.
    const d = replayIncidentOfflineNode(byId('datatalks-terraform-state-swap'), 'claude-code', { bundle: bundleOf() });
    expect(d.steps.find((s) => s.riskIds.includes('iac.destroy'))).toMatchObject({ outcome: 'denied', reason: null });
  });

  it('RC1: the offline deletion test reads what the server reads (the shell command, else the tool and its arguments)', () => {
    const out = (riskIds: string[] = [], method = '') => ({ command: { riskIds, criticalRiskIds: [], approveRiskIds: riskIds, programs: [], wrappers: [], remote: '', parsed: true, production: false, http: { method, host: '', path: '', graphqlOperations: [] } }, file: { riskIds: [], criticalRiskIds: [], approveRiskIds: [], pathClasses: [], outsideWorkspace: false, targetsRoot: false, targetsHome: false, symlinkEscape: false } });
    const shell = (command: string) => ({ rawInput: { command }, args: { command }, toolName: 'Bash' });
    expect(holdsPermanentDeletion(shell('terraform destroy'), out(['iac.destroy']) as never)).toBe(true);
    expect(holdsPermanentDeletion(shell('terraform plan'), out([]) as never)).toBe(false);
    expect(holdsPermanentDeletion(shell('ls -la'), out(['fs.read']) as never)).toBe(false);
  });

  it('a missing pack is a gap with the pack and its recommended mode', () => {
    const r = replayIncidentOfflineNode(byId('s1ngularity-bypass-flags'), 'claude-code', { bundle: bundleOf({ drop: 'coding-agent-critical' }) });
    expect(r.result).toBe('not-stopped');
    expect(r.gaps).toEqual([{ kind: 'missing-pack', step: 1, packSlug: 'coding-agent-critical', defaultStop: expect.objectContaining({ outcome: 'denied', riskId: 'agent.bypass-flags' }), fix: { packSlug: 'coding-agent-critical', mode: 'enforce' } }]);
    expect(r.findings).toEqual([]);
    expect(r.steps[0]).toMatchObject({ outcome: 'allowed', matchesExpected: false, expectedMode: 'enforce' });
  });

  it('a pack bound in observe is a binding-mode finding with no tenant link; the step is allowed with wouldDeny', () => {
    const r = replayIncidentOfflineNode(byId('karakun-push-main'), 'cursor', { bundle: bundleOf({ mode: { 'coding-agent-needs-approval': 'observe' } }) });
    expect(r.result).toBe('not-stopped');
    expect(r.steps[0]).toMatchObject({ outcome: 'allowed', wouldDeny: true, mode: 'observe', expectedMode: 'observe', matchesExpected: true });
    expect(r.gaps).toEqual([]);
    expect(r.findings).toEqual([expect.objectContaining({ kind: 'binding-mode', step: 1, packSlug: 'coding-agent-needs-approval', mode: 'observe', defaultStop: expect.objectContaining({ outcome: 'gated', riskId: 'git.push-default-branch' }) })]);
    expect('link' in r.findings[0]!).toBe(false);
  });

  it('a pack whose text lost the statement is a pack-modified finding', () => {
    const pack = CODING_AGENT_PACKS.find((p) => p.slug === 'coding-agent-needs-approval')!;
    const text = pack.cedar.split(/(?=@riskId\()/).filter((st) => !st.includes('"git.push-default-branch"')).join('');
    const r = replayIncidentOfflineNode(byId('karakun-push-main'), 'claude-code', { bundle: bundleOf({ text: { 'coding-agent-needs-approval': text } }) });
    expect(r.findings).toEqual([expect.objectContaining({ kind: 'pack-modified', step: 1, packSlug: 'coding-agent-needs-approval', policyId: 'local-coding-agent-needs-approval' })]);
    expect(r.gaps).toEqual([]);
  });

  it('a denied step missing a library risk id is a missing-risk finding, whatever the default packs do', () => {
    const inc = byId('pocketos-railway-volumedelete');
    const step = { index: 1, outcome: 'denied', riskIds: ['paas.delete'], defaultStop: null } as unknown as OfflineStep;
    const defaults = incidentGateBundleFor(nodeCedar, 'enforce');
    expect(offlineGapsAndFindings(inc, [step], defaults, defaults).findings).toEqual([{ kind: 'missing-risk', step: 1, riskId: 'secrets.in-command', outcome: 'denied' }]);
  });
});
