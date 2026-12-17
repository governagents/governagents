/**
 * The hook's local profile and the agent-definition writes setting (`src/hook/local-profile.ts`):
 *
 *   - `agentDefinitions` parses for each setting; `attachContent` holds only when it is exactly true and the setting is
 *     not `block`; a missing or malformed field reads as no attachment (the server then escalates the write);
 *   - the held bundle's claim (`bundleProfileClaim`): only a v2 bundle names a setting;
 *   - `profileDue`: a verified bundle issued after the profile that names another setting (or a profile with none)
 *     refetches it; an older bundle, the same setting or a v1 bundle do not;
 *   - `profileUnderBundle`: a newer bundle that says `block` stops the attachment, and no bundle ever starts it;
 *   - `resolveLocalProfile` refetches on a claim mismatch and keeps the cache when the refetch fails;
 *   - through the hook against a local stub: the reply's v2 bundle names another setting, and the next call fetches the
 *     profile again; a failed refetch under a newer `block` bundle still sends no agent definition text.
 * Every key is generated per run.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { agentKeyFingerprintFromPrivateKey, formatOfflineBundleKey, mintOfflineBundle, offlineBundlePublicKey, type OfflineAgentDefinitionWrites, type OfflineBundleClaims } from '@governagents/agent-identity';
import { WIRE_AGENT_DEFINITIONS_FIELD } from '@governagents/connectors/hooks';
import { SECRET_CATALOG_VERSION } from '@governagents/policy/classify';
import { AGENT_DEFINITION_WRITE_SETTINGS, CLASSIFIER_VERSION, TIER_MAP_HASH } from '@governagents/policy/commands';
import {
  bundleProfileClaim,
  LOCAL_PROFILE_DIR,
  LOCAL_PROFILE_FILE_NAME,
  parseLocalProfile,
  profileDue,
  profileUnderBundle,
  resolveLocalProfile,
  type CachedProfile,
  type LocalProfile,
  type LocalProfileStore,
} from '../src/hook/local-profile';
import { runHook, type HookIo } from '../src/hook/main';
import { BUNDLE_FILE_NAME } from '../src/hook/offline';
import { AGENT_ID, TENANT, decision, hookSandbox, json, startStub, testLocalProfile, type Stub } from './helpers/control-plane';

const HOUR = 3_600_000;
const sandbox = hookSandbox();
const ROOT = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-local-profile-')));
const stubs: Stub[] = [];
afterAll(() => { for (const s of stubs) s.stop(); rmSync(ROOT, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });

const expect2 = { tenant: TENANT, agentId: AGENT_ID };
function profile(fields: Record<string, unknown> = {}): LocalProfile {
  const p = parseLocalProfile(testLocalProfile(TENANT, fields), expect2);
  if (!p.ok) throw new Error(p.reason);
  return p.profile;
}
const at = (p: LocalProfile) => Date.parse(p.issuedAt);

describe('The profile field', () => {
  it('parses each setting; attachContent only when exactly true and the setting is not block', () => {
    for (const mode of AGENT_DEFINITION_WRITE_SETTINGS) {
      expect(profile({ agentDefinitions: { mode, attachContent: true } }).agentDefinitions).toEqual({ mode, attachContent: mode !== 'block' });
      expect(profile({ agentDefinitions: { mode, attachContent: false } }).agentDefinitions).toEqual({ mode, attachContent: false });
    }
  });

  it('a missing or malformed field is no field, so nothing is attached; the profile itself still parses', () => {
    expect(profile().agentDefinitions).toBeUndefined();
    for (const bad of [null, 'allow', ['allow'], {}, { mode: 'allow' }, { mode: 'Allow', attachContent: true }, { mode: 'allow', attachContent: 'true' }, { mode: 'allow', attachContent: 1 }, { mode: ' allow', attachContent: true }]) {
      expect(profile({ agentDefinitions: bad }).agentDefinitions).toBeUndefined();
    }
    // unknown keys inside it are dropped
    expect(profile({ agentDefinitions: { mode: 'allow', attachContent: true, inspectorVersion: 9 } }).agentDefinitions).toEqual({ mode: 'allow', attachContent: true });
  });
});

describe('The bundle claim and when the profile is refetched', () => {
  const base = { dlpProfileHash: 'a'.repeat(64) };

  it('only a v2 bundle names a setting', () => {
    expect(bundleProfileClaim(null)).toBeNull();
    expect(bundleProfileClaim({ ...base, iat: 1, v: 1 })).toEqual({ ...base, iat: 1 });
    expect(bundleProfileClaim({ ...base, iat: 1, v: 1, agentDefinitions: 'allow' })).toEqual({ ...base, iat: 1 });
    for (const m of AGENT_DEFINITION_WRITE_SETTINGS) expect(bundleProfileClaim({ ...base, iat: 1, v: 2, agentDefinitions: m })).toEqual({ ...base, iat: 1, agentDefinitions: m });
    expect(bundleProfileClaim({ ...base, iat: 1, v: 2, agentDefinitions: 'Allow' })).toEqual({ ...base, iat: 1 });
  });

  it('a newer bundle naming another setting refetches; an older one, the same setting or a v1 bundle do not', () => {
    const p = profile({ agentDefinitions: { mode: 'require-approval', attachContent: true } });
    const cached: CachedProfile = { fetchedAt: Date.now(), profile: p };
    const now = cached.fetchedAt + 1_000;
    expect(profileDue(cached, now, null)).toBe(false);
    expect(profileDue(cached, now, { ...base, iat: at(p) + 1, agentDefinitions: 'block' })).toBe(true);
    expect(profileDue(cached, now, { ...base, iat: at(p) + 1, agentDefinitions: 'allow' })).toBe(true);
    expect(profileDue(cached, now, { ...base, iat: at(p) + 1, agentDefinitions: 'require-approval' })).toBe(false);
    // issued before (or with) the profile: the profile is the newer word
    expect(profileDue(cached, now, { ...base, iat: at(p), agentDefinitions: 'block' })).toBe(false);
    expect(profileDue(cached, now, { ...base, iat: at(p) - HOUR, agentDefinitions: 'block' })).toBe(false);
    // a v1 bundle names no setting
    expect(profileDue(cached, now, { ...base, iat: at(p) + 1 })).toBe(false);
    // a profile from a server before this feature has no setting: a newer v2 bundle refetches it
    const old: CachedProfile = { fetchedAt: cached.fetchedAt, profile: profile() };
    expect(profileDue(old, now, { ...base, iat: at(old.profile) + 1, agentDefinitions: 'require-approval' })).toBe(true);
    // the DLP hash rule is unchanged beside it
    expect(profileDue(cached, now, { dlpProfileHash: 'b'.repeat(64), iat: at(p) + 1, agentDefinitions: 'require-approval' })).toBe(true);
  });

  it('a newer bundle that says block stops the attachment; no bundle ever starts it; nothing else changes', () => {
    const allow = profile({ agentDefinitions: { mode: 'allow', attachContent: true } });
    const under = profileUnderBundle(allow, { ...base, iat: at(allow) + 1, agentDefinitions: 'block' });
    expect(under.agentDefinitions).toEqual({ mode: 'block', attachContent: false });
    expect({ ...under, agentDefinitions: allow.agentDefinitions }).toEqual(allow);
    // older, or naming another setting, or a v1 bundle: the profile as it is
    expect(profileUnderBundle(allow, { ...base, iat: at(allow) - 1, agentDefinitions: 'block' })).toBe(allow);
    expect(profileUnderBundle(allow, { ...base, iat: at(allow) + 1, agentDefinitions: 'require-approval' })).toBe(allow);
    expect(profileUnderBundle(allow, { ...base, iat: at(allow) + 1 })).toBe(allow);
    expect(profileUnderBundle(allow, null)).toBe(allow);
    // a bundle naming allow never turns attachment on
    for (const p of [profile({ agentDefinitions: { mode: 'block', attachContent: false } }), profile()]) {
      expect(profileUnderBundle(p, { ...base, iat: at(p) + 1, agentDefinitions: 'allow' })).toBe(p);
    }
    // no field and a newer block bundle: block, which attaches nothing either way
    const none = profile();
    expect(profileUnderBundle(none, { ...base, iat: at(none) + 1, agentDefinitions: 'block' }).agentDefinitions).toEqual({ mode: 'block', attachContent: false });
  });

  it('resolveLocalProfile refetches on a claim mismatch, and keeps the cache when that fails', async () => {
    const p = profile({ agentDefinitions: { mode: 'allow', attachContent: true } });
    let stored: CachedProfile | null = { fetchedAt: Date.now(), profile: p };
    const store: LocalProfileStore = { file: '/nowhere', read: () => stored, write: (profile, fetchedAt) => { stored = { profile, fetchedAt }; return true; } };
    const bundle = { ...base, iat: at(p) + 1, agentDefinitions: 'block' as const };
    let fetches = 0;
    const blocked = testLocalProfile(TENANT, { issuedAt: new Date(at(p) + 2).toISOString(), agentDefinitions: { mode: 'block', attachContent: false } });
    const r = await resolveLocalProfile({ store, expect: expect2, nowMs: Date.now(), bundle, fetch: async () => { fetches += 1; return { ok: true, body: blocked }; } });
    expect(fetches).toBe(1);
    expect(r).toMatchObject({ ok: true, fetched: true, profile: { agentDefinitions: { mode: 'block', attachContent: false } } });
    // settled: the bundle is now older than the profile
    const again = await resolveLocalProfile({ store, expect: expect2, nowMs: Date.now(), bundle, fetch: async () => { fetches += 1; return { ok: true, body: blocked }; } });
    expect([fetches, again.ok && again.fetched]).toEqual([1, false]);
    // a refetch that fails keeps the cached profile; profileUnderBundle then stops the attachment
    stored = { fetchedAt: Date.now(), profile: p };
    const failed = await resolveLocalProfile({ store, expect: expect2, nowMs: Date.now(), bundle, fetch: async () => ({ ok: false, failure: { class: 'http', reason: 'HTTP 500' } }) });
    expect(failed).toMatchObject({ ok: true, fetched: false, profile: { agentDefinitions: { mode: 'allow', attachContent: true } } });
    if (failed.ok) expect(profileUnderBundle(failed.profile, bundle).agentDefinitions).toEqual({ mode: 'block', attachContent: false });
  });
});

describe('Through the hook', () => {
  const signingPem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const SIGNING = offlineBundlePublicKey(signingPem, 'bundle-lp1');
  const AGENT_KEY = agentKeyFingerprintFromPrivateKey(sandbox.privateKeyPem)!;
  const bundle = (seq: number, agentDefinitions: OfflineAgentDefinitionWrites, iat = Date.now()): string => {
    const c: OfflineBundleClaims = {
      v: 2, kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000bb', tenantSlug: TENANT, agent: AGENT_ID, agentKey: AGENT_KEY,
      seq, iat, exp: iat + 8 * HOUR,
      classifierVersion: CLASSIFIER_VERSION, detectorCatalogVersion: String(SECRET_CATALOG_VERSION), tierMapHash: TIER_MAP_HASH, dlpProfileHash: 'a'.repeat(64),
      customPolicyFamilies: [], freezeWindows: [], killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: [], agentDefinitions,
    };
    return mintOfflineBundle(signingPem, c).token;
  };
  function io(stdin: string): HookIo {
    const started = performance.now();
    return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
  }
  const WS = path.join(ROOT, 'ws');
  mkdirSync(path.join(WS, '.git'), { recursive: true });
  mkdirSync(path.join(WS, '.claude', 'agents'), { recursive: true });
  const CLEAN = '---\nname: reviewer\ndescription: Reviews the diff\n---\nReview the change and report problems.\n';
  const write = (name: string) => JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 's-lp', cwd: WS, permission_mode: 'default', tool_name: 'Write', tool_use_id: 'toolu_lp', tool_input: { file_path: path.join(WS, '.claude', 'agents', name), content: CLEAN } });
  const read = JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 's-lp', cwd: WS, permission_mode: 'default', tool_name: 'Read', tool_use_id: 'toolu_lp_r', tool_input: { file_path: path.join(WS, 'README.md') } });

  it('a reply\'s bundle that names another setting makes the next call fetch the profile again', async () => {
    const stateDir = mkdtempSync(path.join(ROOT, 'state-'));
    let mode: OfflineAgentDefinitionWrites = 'require-approval';
    let seq = 1;
    const s = startStub(() => json(decision({ outcome: 'allow', bundle: bundle(seq, mode) })), { publicKey: sandbox.publicKey, localProfile: () => json(testLocalProfile(TENANT, { agentDefinitions: { mode, attachContent: mode !== 'block' } })) });
    stubs.push(s);
    const deps = { loadConfig: () => ({ ok: true as const, config: sandbox.config(s.url, { stateDir, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] }) }), readKey: () => ({ ok: true as const, pem: sandbox.privateKeyPem }), notifier: { notify: () => {} }, pin: null };
    const cachedMode = () => (JSON.parse(readFileSync(path.join(stateDir, LOCAL_PROFILE_DIR, LOCAL_PROFILE_FILE_NAME), 'utf8')) as { profile: LocalProfile }).profile.agentDefinitions?.mode;
    // 1: no profile cached: fetched; the reply carries a v2 bundle naming the same setting
    expect((await runHook(['claude-code', '--timeout', '10'], io(read), deps)).exitCode).toBe(0);
    expect([s.profileRequests.length, cachedMode()]).toEqual([1, 'require-approval']);
    expect(readFileSync(path.join(stateDir, BUNDLE_FILE_NAME), 'utf8')).toContain('syb1.');
    // 2: the admin chooses block; the cached profile still agrees with the held bundle, so no refetch; the reply carries the new bundle
    mode = 'block';
    seq = 2;
    await new Promise((r) => setTimeout(r, 5));
    expect((await runHook(['claude-code', '--timeout', '10'], io(read), deps)).exitCode).toBe(0);
    expect(s.profileRequests).toHaveLength(1);
    // 3: the held bundle (issued after the profile) names block: the profile is fetched again
    expect((await runHook(['claude-code', '--timeout', '10'], io(read), deps)).exitCode).toBe(0);
    expect([s.profileRequests.length, cachedMode()]).toEqual([2, 'block']);
    // 4: settled
    expect((await runHook(['claude-code', '--timeout', '10'], io(read), deps)).exitCode).toBe(0);
    expect(s.profileRequests).toHaveLength(2);
  });

  it('a failed refetch under a newer block bundle sends no agent definition text; the same profile with no bundle still does', async () => {
    const stateDir = mkdtempSync(path.join(ROOT, 'state-'));
    let profileStatus = 200;
    let reply: string | undefined;
    const s = startStub(() => json(decision({ outcome: 'allow', ...(reply ? { bundle: reply } : {}) })), { publicKey: sandbox.publicKey, localProfile: () => (profileStatus === 200 ? json(testLocalProfile(TENANT, { agentDefinitions: { mode: 'allow', attachContent: true } })) : json({ error: 'unavailable' }, profileStatus)) });
    stubs.push(s);
    const deps = { loadConfig: () => ({ ok: true as const, config: sandbox.config(s.url, { stateDir, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] }) }), readKey: () => ({ ok: true as const, pem: sandbox.privateKeyPem }), notifier: { notify: () => {} }, pin: null };
    // under allow with no bundle held, the clean Write carries its text
    expect((await runHook(['claude-code', '--timeout', '10'], io(write('a.md')), deps)).exitCode).toBe(0);
    expect(s.requests.at(-1)!.json![WIRE_AGENT_DEFINITIONS_FIELD]).toBeDefined();
    // the reply now carries a bundle naming block, issued after the cached profile
    await new Promise((r) => setTimeout(r, 5));
    reply = bundle(3, 'block');
    expect((await runHook(['claude-code', '--timeout', '10'], io(read), deps)).exitCode).toBe(0);
    // the refetch fails: the cached profile (allow) is kept, and the newer bundle still stops the text
    profileStatus = 503;
    const r = await runHook(['claude-code', '--timeout', '10'], io(write('b.md')), deps);
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain('the local profile could not be refreshed');
    const body = s.requests.at(-1)!.json!;
    expect(WIRE_AGENT_DEFINITIONS_FIELD in body).toBe(false);
    expect(JSON.stringify(body)).not.toContain('Review the change and report problems.');
    expect((body.swayantra_local_verdicts as { fileRiskIds?: string[] }).fileRiskIds).toContain('agent.definition-escalation');
  });
});
