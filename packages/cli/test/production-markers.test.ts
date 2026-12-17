/**
 * The tenant's production markers in the hook.
 *
 *   - the local profile's optional `productionMarkers` parses leniently (bad entries dropped, empty lists left out,
 *     a malformed field is no field) and survives the cache;
 *   - `localContextFor(event, { markers })` classifies the scripts it resolves and `.env` with them;
 *   - through the hook: a Bash `npm run deploy` whose script targets a kube context the tenant marked carries
 *     `k8s.delete` at the critical tier in `swayantra_local_verdicts`; with a profile without markers it does not.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import { localContextFor } from '../src/hook/local-context';
import { parseLocalProfile, type LocalProfile } from '../src/hook/local-profile';
import { runHook, type HookIo } from '../src/hook/main';
import { AGENT_ID, TENANT, decision, hookSandbox, json, startStub, testLocalProfile, type Stub } from './helpers/control-plane';

const sandbox = hookSandbox();
const ROOT = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-production-markers-')));
const stubs: Stub[] = [];
afterAll(() => { for (const s of stubs) s.stop(); rmSync(ROOT, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });

const MARKERS = { kubeContexts: ['eks-main'], databaseHosts: ['*.acme.internal'], protectedBranches: ['deploy/*'] };
function profile(fields: Record<string, unknown> = {}): LocalProfile {
  const p = parseLocalProfile(testLocalProfile(TENANT, fields), { tenant: TENANT, agentId: AGENT_ID });
  if (!p.ok) throw new Error(p.reason);
  return p.profile;
}

const WS = path.join(ROOT, 'ws');
mkdirSync(path.join(WS, '.git'), { recursive: true });
writeFileSync(path.join(WS, '.git', 'HEAD'), 'ref: refs/heads/feature/x\n');
writeFileSync(path.join(WS, 'package.json'), JSON.stringify({ scripts: { deploy: 'kubectl --context eks-main delete ns payments', push: 'git push --force origin deploy/eu' } }));
writeFileSync(path.join(WS, '.env'), 'DATABASE_URL=postgres://app@pg.acme.internal/app\n');

const shell = (command: string): HookEventV2 => ({ runtime: 'claude-code', phase: 'pre', family: 'shell', toolName: 'Bash', cwd: WS, rawInput: command, args: { command } } as unknown as HookEventV2);
type Verdicts = { criticalRiskIds?: string[]; envSignals?: { production: boolean; sources: string[] }; indirections?: Array<{ criticalRiskIds?: string[] }> };

describe('the profile field (2b.2)', () => {
  it('parses leniently: bad entries dropped, empty lists left out; absent or malformed is no field', () => {
    expect(profile().productionMarkers).toBeUndefined();
    expect(profile({ productionMarkers: MARKERS }).productionMarkers).toEqual(MARKERS);
    expect(profile({ productionMarkers: { kubeContexts: ['eks-main', 'eks-main', 'two words', 9], hosts: [], unknown: ['x'] } }).productionMarkers).toEqual({ kubeContexts: ['eks-main'] });
    for (const bad of [null, 'eks-main', ['eks-main'], {}, { hosts: 'api.acme.io' }]) expect(profile({ productionMarkers: bad }).productionMarkers).toBeUndefined();
  });
});

describe('the local context with markers (2b.2)', () => {
  it('a resolved script and .env are judged with the markers; without them they are not', () => {
    const without = localContextFor(shell('npm run deploy'), { home: null }).swayantra_local_verdicts as Verdicts;
    expect(without.criticalRiskIds ?? []).not.toContain('k8s.delete');
    expect(without.envSignals?.production).toBe(false);
    const withMarkers = localContextFor(shell('npm run deploy'), { home: null, markers: MARKERS }).swayantra_local_verdicts as Verdicts;
    expect(withMarkers.criticalRiskIds).toContain('k8s.delete');
    expect(withMarkers.indirections?.[0]?.criticalRiskIds).toContain('k8s.delete');
    expect(withMarkers.envSignals).toEqual({ production: true, sources: ['.env:DATABASE_URL'] });
    const push = localContextFor(shell('npm run push'), { home: null, markers: MARKERS }).swayantra_local_verdicts as Verdicts;
    expect(push.criticalRiskIds).toContain('git.force-push');
  });
});

describe('through the hook (2b.2)', () => {
  function io(stdin: string): HookIo {
    const started = performance.now();
    return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
  }
  const bash = (command: string) => JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 's-pm', cwd: WS, permission_mode: 'default', tool_name: 'Bash', tool_use_id: 'toolu_pm', tool_input: { command } });

  for (const [label, fields, critical] of [['with the profile\'s markers', { productionMarkers: MARKERS }, true], ['without markers', {}, false]] as const) {
    it(`npm run deploy ${label}: k8s.delete ${critical ? 'is' : 'is not'} critical in the local verdicts the hook sends`, async () => {
      const stateDir = mkdtempSync(path.join(ROOT, 'state-'));
      const s = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey, localProfile: () => json(testLocalProfile(TENANT, fields)) });
      stubs.push(s);
      const deps = { loadConfig: () => ({ ok: true as const, config: sandbox.config(s.url, { stateDir }) }), readKey: () => ({ ok: true as const, pem: sandbox.privateKeyPem }), notifier: { notify: () => {} }, pin: null };
      expect((await runHook(['claude-code', '--timeout', '10'], io(bash('npm run deploy')), deps)).exitCode).toBe(0);
      const body = s.requests.at(-1)!.json!;
      const verdicts = body.swayantra_local_verdicts as Verdicts;
      expect((verdicts.criticalRiskIds ?? []).includes('k8s.delete')).toBe(critical);
      // the markers themselves, and the .env value, never leave the machine
      expect(JSON.stringify(body)).not.toContain('acme.internal');
    });
  }
});
