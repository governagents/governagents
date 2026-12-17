/**
 * Golden parity: the
 * Claude Code and Cursor documented payloads (the conformance fixtures until
 * the live captures land, `packages/connectors/test/*-documented-payloads.ts`)
 * and the data-minimisation cases go through the compiled hook against a
 * local stub control plane, over a fixed fixture tree
 * (`fixtures/parity/tree`, copied into the sandbox home) with a fixed `PATH`
 * and a fixed environment. The outbound bodies and the printed outputs must
 * match the committed golden file `golden/parity.json`, on this host and on
 * the Windows job alike. Two differences are allowed, and `normalise` names
 * them:
 *
 *   1. the `~` replacement of Windows paths: `~\work\doc\file.txt` on Windows
 *      is `~/work/doc/file.txt` here;
 *   2. the `ecd1` digest (`ecd.digest`, and the keyed part hashes it is made
 *      of, `ecd.parts`), masked, because it folds in real paths, file
 *      identities and the `PATH` hash, which differ per platform by design.
 *      The set of parts is still compared.
 * This adds a third, on the Windows job only (`windowsShellNormalise`): a
 * runtime with no documented Windows shell (Cursor's `Shell` today,
 * `WINDOWS_TOOL_SHELLS`) puts its programs under the digest's "Unresolved"
 * as `program.shell` lines, which raise the production signal (2.1). Each
 * such line for a word found under no shell's rule is compared as the
 * `program: <word> is not on PATH` line the other platforms write, and the
 * `ecd:program.shell` production source is taken out. The capture
 * removes the difference when it records Cursor's Windows shell.
 * The run itself differs from any other run in two ways the golden cannot
 * hold, and `normalise` puts a fixed token for them: the sandbox's own
 * directory (a fresh temporary directory, the hook's home in this test
 * build), which a runtime field such as `file_path` carries as the runtime
 * sent it and which is put as `~` (what the server's expansion of
 * `swayantra_home` gives back), and the per-call `swayantra_invocation_id`.
 * Every other field matches byte for byte, script content hashes included.
 * The local profile's fingerprint key and the agent's digest key are fixed,
 * so fingerprints are the same on every run.
 *
 * `UPDATE_GOLDEN=1 bun test test/golden-parity.test.ts` rewrites the golden
 * file (on macOS or Linux; never on the Windows job, which only compares).
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { generateAgentKeypair } from '@governagents/agent-identity';
import * as claude from '../../connectors/test/claude-code-documented-payloads';
import * as cursor from '../../connectors/test/cursor-documented-payloads';
import { encodeFingerprintKey } from '../src/hook/fingerprint-key';
import { testOverridesForSandbox } from '../scripts/build-bin';
import { AGENT_ID, TENANT, decision, json, startStub, testLocalProfile, TEST_FINGERPRINT_KID, type Stub, type StubRequest } from './helpers/control-plane';
import { compiledTestBinary, spawnHook } from './helpers/hook';
import { writeSuiteMarker } from './windows-guard';

const GOLDEN = path.join(import.meta.dir, 'golden', 'parity.json');
const TREE = path.join(import.meta.dir, 'fixtures', 'parity', 'tree');
const UPDATE = process.env.UPDATE_GOLDEN === '1';
/** Fixed keys, so every fingerprint is the same on every run (obviously fake). */
const PROFILE_KEY = Buffer.alloc(32, 0x5a);
const DIGEST_KEY = new Uint8Array(32).fill(0x3c);
/** A fake Stripe-shaped secret, built at run time from fixed parts (no literal in the source). */
const FAKE_SECRET = ['sk', 'live', 'PARITYPARITYPARITYPARITY0'].join('_');

// ---------------------------------------------------------------------------
// The sandbox (cross-platform: no chmod or account lookup a Windows host lacks)
// ---------------------------------------------------------------------------

// The real path (macOS's /var is a link to /private/var; a Windows temp path can hold 8.3 short names), so the
// fixture tree is no symlink escape on any platform.
const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'sy-parity-')));
const home = path.join(dir, 'home');
const state = path.join(home, '.governagents');
const doc = path.join(home, 'work', 'doc');
const kp = generateAgentKeypair();
const overrides = testOverridesForSandbox(dir, process.getuid?.() ?? 0);
let bin = '';
let stub: Stub;

function setUpTree(): void {
  mkdirSync(path.join(state, 'keys'), { recursive: true, mode: 0o700 });
  mkdirSync(path.join(dir, 'etc'), { recursive: true, mode: 0o755 });
  cpSync(TREE, doc, { recursive: true });
  mkdirSync(path.join(doc, '.git'), { recursive: true });
  writeFileSync(path.join(doc, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  writeFileSync(path.join(state, 'agent.pem'), kp.privateKeyPem, { mode: 0o600 });
  writeFileSync(path.join(state, 'keys', `${AGENT_ID}.fpkey`), encodeFingerprintKey(DIGEST_KEY), { mode: 0o600 });
}

/** The PreToolUse:Bash call is denied (so a deny's printed form is compared too); everything else is allowed. */
function handler(req: StubRequest): Response {
  const toolInput = (req.json?.tool_input ?? {}) as Record<string, unknown>;
  if (req.json?.hook_event_name === 'PreToolUse' && typeof toolInput.command === 'string') return json(decision({ outcome: 'deny', reason: 'parity: denied by policy', decisionId: '00000000-0000-4000-8000-00000000d001' }));
  return json(decision({ outcome: 'allow', reason: 'parity: allowed by policy', decisionId: '00000000-0000-4000-8000-00000000d002' }));
}

beforeAll(async () => {
  if (process.platform === 'win32') writeSuiteMarker('golden parity');
  setUpTree();
  stub = startStub(handler, { publicKey: kp.publicKey, localProfile: () => json(testLocalProfile(TENANT, { fingerprintKey: { kid: TEST_FINGERPRINT_KID, key: PROFILE_KEY.toString('base64url') } })) });
  writeFileSync(overrides.userConfigPath!, JSON.stringify({ version: 1, url: stub.url, tenant: TENANT, agentId: AGENT_ID, keyPath: path.join(state, 'agent.pem'), pinnedHost: stub.host }), { mode: 0o600 });
  bin = (await compiledTestBinary(overrides)).file;
}, 180_000);
afterAll(() => { stub?.stop(); rmSync(dir, { recursive: true, force: true }); });

// ---------------------------------------------------------------------------
// The fixtures
// ---------------------------------------------------------------------------

/**
 * The documented payload with `/workspace/doc` moved into the fixture tree, in this host's path form. The tool's own
 * output (`tool_response`, `output`) is left as documented: the hook sends only its hash and size, so a sandbox path
 * inside it would change the hash on every run.
 */
function placed(payload: Record<string, unknown>): Record<string, unknown> {
  const keep = new Set(['tool_response', 'output', 'result_json']);
  const move = (v: unknown): unknown => {
    if (typeof v === 'string') return v.replace(/\/workspace\/doc((?:\/[^"\\\s]*)?)/g, (_m, rest: string) => doc + rest.split('/').join(path.sep));
    if (Array.isArray(v)) return v.map(move);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, keep.has(k) ? x : move(x)]));
    return v;
  };
  return move(payload) as Record<string, unknown>;
}

const write = claude.PRE_TOOL_USE_BY_TOOL.Write as Record<string, unknown>;
const FIXTURES: Array<{ label: string; runtime: 'claude-code' | 'cursor'; payload: Record<string, unknown> }> = [
  { label: 'claude-code PreToolUse:Bash', runtime: 'claude-code', payload: claude.preToolUseBash },
  { label: 'claude-code PreToolUse:Write', runtime: 'claude-code', payload: write },
  { label: 'claude-code PreToolUse:Edit', runtime: 'claude-code', payload: claude.PRE_TOOL_USE_BY_TOOL.Edit! },
  { label: 'claude-code PreToolUse:Read', runtime: 'claude-code', payload: claude.PRE_TOOL_USE_BY_TOOL.Read! },
  { label: 'claude-code PreToolUse:Grep', runtime: 'claude-code', payload: claude.PRE_TOOL_USE_BY_TOOL.Grep! },
  { label: 'claude-code PostToolUse:Write', runtime: 'claude-code', payload: claude.postToolUseWrite },
  { label: 'claude-code PostToolUse:Bash', runtime: 'claude-code', payload: claude.postToolUseBash },
  { label: 'claude-code UserPromptSubmit', runtime: 'claude-code', payload: claude.userPromptSubmit },
  // Data minimisation: a seeded secret in file content and in a prompt goes out as fingerprints only
  { label: 'claude-code PreToolUse:Write with a secret', runtime: 'claude-code', payload: { ...write, tool_input: { file_path: '/workspace/doc/src/config.ts', content: `export const key = "${FAKE_SECRET}";\n` } } },
  { label: 'claude-code UserPromptSubmit with a secret', runtime: 'claude-code', payload: { ...claude.userPromptSubmit, prompt: `use the key ${FAKE_SECRET} for the deploy` } },
  { label: 'cursor beforeShellExecution', runtime: 'cursor', payload: cursor.beforeShellExecution },
  { label: 'cursor preToolUse:Shell', runtime: 'cursor', payload: cursor.preToolUseShell },
  { label: 'cursor beforeReadFile', runtime: 'cursor', payload: cursor.beforeReadFile },
  { label: 'cursor afterFileEdit', runtime: 'cursor', payload: cursor.afterFileEdit },
  { label: 'cursor beforeSubmitPrompt', runtime: 'cursor', payload: cursor.beforeSubmitPrompt },
  { label: 'cursor afterShellExecution', runtime: 'cursor', payload: cursor.afterShellExecution },
];

// ---------------------------------------------------------------------------
// The two allowed differences
// ---------------------------------------------------------------------------

/**
 * The body as compared: (1) a Windows path after `~` with `/` separators, (2) the digest and its parts masked; and
 * the run's own values (the sandbox home as `~`, `swayantra_home`, the invocation id) as fixed tokens. Nothing
 * else is touched, so every other byte must agree.
 */
export function normalise(value: unknown, sandboxHome: string | null = null): unknown {
  const walk = (v: unknown, keys: readonly string[]): unknown => {
    const key = keys[keys.length - 1] ?? null;
    const parent = keys[keys.length - 2] ?? null;
    if (typeof v === 'string') {
      if (key === 'digest' && parent === 'ecd') return '<masked: ecd1 digest>';
      if (parent === 'parts' && keys[keys.length - 3] === 'ecd') return '<masked: ecd1 part>';
      if (key === 'swayantra_home') return '<the sandbox home>';
      if (key === 'swayantra_invocation_id') return '<the invocation id>';
      const homed = sandboxHome ? v.split(sandboxHome).join('~') : v;
      return homed.replace(/~(\\[^\s"';,)\]}]*)/g, (m) => m.replace(/\\/g, '/'));
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, [...keys, '[]']));
    // The record number and its epoch are the run's own state (`~/.governagents/sequence.json`), like the
    // invocation id; they are left out at the top level of a body, so the golden file never depends on them.
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v as Record<string, unknown>).filter(([k]) => keys.length > 0 || (k !== 'swayantra_seq' && k !== 'swayantra_seq_epoch')).map(([k, x]) => [k, walk(x, [...keys, k])]));
    return v;
  };
  return walk(value, []);
}

/**
 * The named difference (Windows job only): `program.shell: <word>: the shell that runs it on Windows is not known (…)`
 * as `program: <word> is not on PATH`, and the production signal those lines raised (`ecd:program.shell`) taken out of
 * the local verdicts. Every other field is left as it is.
 */
export function windowsShellNormalise(body: unknown): unknown {
  if (!body || typeof body !== 'object') return body;
  const b = structuredClone(body) as Record<string, unknown>;
  const ecd = b.ecd as { unresolved?: unknown } | undefined;
  if (ecd && Array.isArray(ecd.unresolved)) {
    ecd.unresolved = (ecd.unresolved as unknown[]).map((u) => (typeof u === 'string' ? u.replace(/^program\.shell: (.+?): the shell that runs it on Windows is not known(?: \(.*\))?$/, 'program: $1 is not on PATH') : u)).sort();
  }
  const verdicts = b.swayantra_local_verdicts as { envSignals?: { production?: boolean; sources?: string[] } } | undefined;
  const env = verdicts?.envSignals;
  if (env && Array.isArray(env.sources) && env.sources.includes('ecd:program.shell')) {
    const sources = env.sources.filter((x) => x !== 'ecd:program.shell');
    if (sources.length) env.sources = sources;
    else {
      delete verdicts!.envSignals;
      // `withExecutionContext` made the verdicts for the signal alone (a post event has none of its own): gone with it.
      if (Object.keys(verdicts!).length === 1 && Array.isArray((verdicts as { riskIds?: unknown }).riskIds) && !(verdicts as { riskIds: unknown[] }).riskIds.length) delete b.swayantra_local_verdicts;
    }
  }
  return b;
}

interface Observed { label: string; exitCode: number | null; stdout: unknown; bodies: unknown[] }

async function observe(f: (typeof FIXTURES)[number]): Promise<Observed> {
  const before = stub.requests.length;
  // A fixed environment: the fixture tree's empty bin as the whole PATH (and what a Windows process needs to start).
  const env: Record<string, string> = { PATH: path.join(doc, 'bin'), HOME: home };
  if (process.platform === 'win32') for (const k of ['SYSTEMROOT', 'SystemRoot', 'WINDIR']) if (process.env[k]) env[k] = process.env[k]!;
  const r = await spawnHook([bin, 'hook', f.runtime, '--timeout', '10'], JSON.stringify(placed(f.payload)), { env, cwd: doc });
  const bodies = stub.requests.slice(before).filter((q) => q.method === 'POST' && q.path.startsWith(`/t/${TENANT}/hooks/`)).map((q) => normalise(process.platform === 'win32' ? windowsShellNormalise(q.json) : q.json, home));
  return { label: f.label, exitCode: r.code, stdout: r.stdout ? normalise(JSON.parse(r.stdout), home) : '', bodies };
}

describe('golden parity: the same payload gives the same bodies and outputs on every platform', () => {
  it('matches the committed golden file, with only the two named differences', async () => {
    const observed: Observed[] = [];
    for (const f of FIXTURES) observed.push(await observe(f));
    // Sanity: every governed event sent one body, the secret never left, and paths left with home as ~.
    for (const o of observed) expect({ label: o.label, sent: o.bodies.length }).toEqual({ label: o.label, sent: 1 });
    const all = JSON.stringify(observed);
    expect(all).not.toContain(FAKE_SECRET);
    expect(all).not.toContain(JSON.stringify(dir).slice(1, -1));
    expect(all).not.toContain(home);
    if (UPDATE && process.platform !== 'win32') {
      mkdirSync(path.dirname(GOLDEN), { recursive: true });
      writeFileSync(GOLDEN, `${JSON.stringify({ note: 'Golden parity: regenerate with UPDATE_GOLDEN=1 on macOS or Linux (test/golden-parity.test.ts)', fixtures: observed }, null, 2)}\n`);
    }
    expect(existsSync(GOLDEN)).toBe(true);
    const golden = JSON.parse(readFileSync(GOLDEN, 'utf8')) as { fixtures: Observed[] };
    expect(observed).toEqual(golden.fixtures);
  }, 120_000);

  it('WindowsShellNormalise reads a program.shell line as the not-on-PATH line, and takes out only its production source', () => {
    const body = {
      ecd: { unresolved: ['program.shell: npm: the shell that runs it on Windows is not known (cursor documents no Windows shell for Shell; the Windows capture records it)', 'kube.context: no current context'] },
      swayantra_local_verdicts: { riskIds: [], envSignals: { production: true, sources: ['ecd:program.shell', 'ecd:kube.context'] } },
    };
    expect(windowsShellNormalise(body)).toEqual({
      ecd: { unresolved: ['kube.context: no current context', 'program: npm is not on PATH'] },
      swayantra_local_verdicts: { riskIds: [], envSignals: { production: true, sources: ['ecd:kube.context'] } },
    });
    expect(windowsShellNormalise({ swayantra_local_verdicts: { riskIds: [], classifierVersion: 'v', envSignals: { production: true, sources: ['ecd:program.shell'] } } })).toEqual({ swayantra_local_verdicts: { riskIds: [], classifierVersion: 'v' } });
    expect(windowsShellNormalise({ hook_event_name: 'afterShellExecution', swayantra_local_verdicts: { riskIds: [], envSignals: { production: true, sources: ['ecd:program.shell'] } } })).toEqual({ hook_event_name: 'afterShellExecution' });
    expect(windowsShellNormalise({ ecd: { unresolved: ['program.shim: tsc: x'] } })).toEqual({ ecd: { unresolved: ['program.shim: tsc: x'] } });
  });

  it('normalise changes only Windows separators after ~, the ecd digest and parts, and the run\'s own values', () => {
    expect(normalise({ a: '~\\work\\doc\\x.ts', b: 'C:\\keep\\this', c: ['~/same'], ecd: { digest: 'abc', v: 'ecd1', parts: { path: 'h1:x' }, display: { 'git.branch': 'main' } }, d: { digest: 'kept', parts: { p: 'kept' } }, file_path: 'C:\\sb\\home\\work\\a.ts', swayantra_home: 'C:\\sb\\home', swayantra_invocation_id: 'inv_1' }, 'C:\\sb\\home'))
      .toEqual({ a: '~/work/doc/x.ts', b: 'C:\\keep\\this', c: ['~/same'], ecd: { digest: '<masked: ecd1 digest>', v: 'ecd1', parts: { path: '<masked: ecd1 part>' }, display: { 'git.branch': 'main' } }, d: { digest: 'kept', parts: { p: 'kept' } }, file_path: '~/work/a.ts', swayantra_home: '<the sandbox home>', swayantra_invocation_id: '<the invocation id>' });
  });
});
