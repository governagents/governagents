/**
 * What leaves the laptop (§4).
 *
 * Spawn tests on the compiled binary (the host target as a test build whose configuration lives in
 * a sandbox) against a local capture server (`startStub`, which records every request's headers and
 * body). For each event §4 lists, on Claude Code and Cursor, with a seeded secret, file contents and
 * tool output (each with a marker no excerpt can reach), the captured requests hold no raw secret,
 * no file content beyond the redacted excerpts (each at most 512 bytes), no tool output, and none
 * of the dropped fields (`user`, `user_email`, `swayantra_agent`, transcript paths, scratch
 * directories, model names, workspace roots, attachments). Also:
 *   - the events: a post event sends only `swayantra_output`; a prompt only its tokens, length
 *     and verdict;
 *   - the working directory goes relative to the repository root, the root with home as `~`, and
 *     `swayantra_home` only when the runtime's own fields name the home directory;
 *   - a file over the 1 MiB scan limit is sent as its summary, marked `limitExceeded`;
 *   - a gated `npm run` uploads the script's redacted excerpt once, signed, beside the wait;
 *   - review: with no local profile and the control plane unreachable, the offline log (uploaded on the
 *     next successful call) keeps the same allowlisted fields, contents as hash and size only, home as `~`.
 * The unit half checks `buildWirePayload`, `minimiseLocation` and `gatedExcerptsFor` in process.
 * Every secret is generated at run time.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { claudeCodeHooksV2, codexHooks, cursorHooksV2, isWireContentSummary, WIRE_ALLOWLISTS, WIRE_EXCERPT_LIMITS, WIRE_EXCERPT_MAX_BYTES, WIRE_NEVER_SENT, wireHashHex, type HookEventV2, type WireContentSummary } from '@governagents/connectors/hooks';
import { HOOK_RUNTIMES } from '../src/hook/main';
import { BUILTIN_DETECTORS, fingerprintSecret, fingerprintToken, parseFingerprintTokens, scanString, SCAN_LIMIT } from '@governagents/policy/classify';
import { patchTargetsFromText } from '@governagents/policy/commands';
import { LOCAL_PROFILE_DIR, LOCAL_PROFILE_FILE_NAME, parseLocalProfile, type LocalProfile } from '../src/hook/local-profile';
import { buildWirePayload, cwdOnWire, minimiseLocation, minimiseWithoutProfile, tildeAll, tildeValue } from '../src/hook/wire-payload';
import { offlineLogPath } from '../src/hook/offline-log';
import { gatedExcerptsFor } from '../src/hook/gated-excerpts';
import { AGENT_ID, TENANT, TEST_FINGERPRINT_KEY, approvalStatus, decision, hookSandbox, json, selfSignedCert, startStub, testLocalProfile, type Stub, type StubHandler, type StubRequest } from './helpers/control-plane';
import { checkCapture, startCaptureProxy, type CapturedRequest } from '../scripts/wire-capture-proxy';
import { compiledTestBinary, spawnHook, type Spawned } from './helpers/hook';

const sandbox = hookSandbox();
const stateDir = path.dirname(sandbox.userPath);
/** The account's home as the hook sees it (the state directory's parent). */
const HOME = path.dirname(stateDir);
const keysDir = path.join(stateDir, LOCAL_PROFILE_DIR);
const profileFile = path.join(keysDir, LOCAL_PROFILE_FILE_NAME);
const stubs: Stub[] = [];
let bin = '';

beforeAll(async () => {
  bin = (await compiledTestBinary(sandbox.overrides)).file;
}, 120_000);
afterAll(() => { for (const s of stubs) s.stop(); rmSync(sandbox.dir, { recursive: true, force: true }); });

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const randomFrom = (alphabet: string, n: number) => [...crypto.randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join('');
const fakeStripeKey = () => ['sk', 'live', randomFrom(ALNUM, 24)].join('_');
/** A marker no excerpt may carry: it sits more than 512 bytes from any finding. */
const marker = (what: string) => `${what}-${randomFrom(ALNUM, 20)}`;
const FILLER = (n: number) => 'lorem ipsum dolor sit amet '.repeat(Math.ceil(n / 27)).slice(0, n);

function tokenFor(text: string, value: string): string {
  const f = scanString(text, BUILTIN_DETECTORS).findings.find((x) => x.cls === 'secret' && text.slice(x.valueStart ?? x.start, x.valueEnd ?? x.end) === value);
  if (!f) throw new Error('the fixture secret is not detected');
  return fingerprintToken(f.detector, fingerprintSecret(TEST_FINGERPRINT_KEY, f.detector, value));
}
const sha = (s: string) => crypto.createHash('sha256').update(s).digest('hex');
function profile(fields: Record<string, unknown> = {}): LocalProfile {
  const p = parseLocalProfile(testLocalProfile(TENANT, fields), { tenant: TENANT, agentId: AGENT_ID });
  if (!p.ok) throw new Error(p.reason);
  return p.profile;
}
function seedProfile(fields: Record<string, unknown> = {}): void {
  mkdirSync(keysDir, { recursive: true, mode: 0o700 });
  chmodSync(keysDir, 0o700);
  writeFileSync(profileFile, JSON.stringify({ fetchedAt: Date.now(), profile: testLocalProfile(TENANT, fields) }), { mode: 0o600 });
  chmodSync(profileFile, 0o600);
}
const allow = (): StubHandler => () => json(decision({ outcome: 'allow' }));
function stub(handler: StubHandler = allow()): Stub {
  const s = startStub(handler, { publicKey: sandbox.publicKey });
  stubs.push(s);
  return s;
}
const run = (stdin: unknown, opts: { runtime?: string; timeout?: string } = {}): Promise<Spawned> =>
  spawnHook([bin, 'hook', opts.runtime ?? 'claude-code', '--timeout', opts.timeout ?? '10'], JSON.stringify(stdin), { cwd: sandbox.dir });

/** A repository under the sandbox home: `~/code/app` with a `.git` directory, and a package directory in it. */
const REPO = path.join(HOME, 'code', 'app');
const PKG_DIR = path.join(REPO, 'packages', 'web');
mkdirSync(path.join(REPO, '.git'), { recursive: true });
writeFileSync(path.join(REPO, '.git', 'HEAD'), 'ref: refs/heads/feat/wire\n');
mkdirSync(PKG_DIR, { recursive: true });

/** Identity and other fields every runtime may send that the allowlist drops (§4 "Never sent"; the rest by omission). */
const IDENTITY = { user: 'dev-user', user_email: 'dev@example.test', swayantra_agent: 'agt_forged', model: 'model-fixture', scratchpad_dir: path.join(HOME, 'scratch'), prompt_id: 'p-1' };
const claude = (fields: Record<string, unknown>) => ({ session_id: 'sess-wire', transcript_path: path.join(HOME, '.claude', 'projects', 'app', 't.jsonl'), cwd: PKG_DIR, permission_mode: 'default', ...IDENTITY, ...fields });
const cursorCommon = { conversation_id: 'conv-wire', generation_id: 'gen-wire', model: 'model-fixture', cursor_version: '1.7.0', workspace_roots: [REPO], user_email: 'dev@example.test', transcript_path: path.join(HOME, '.cursor', 't.jsonl') };
const cursor = (fields: Record<string, unknown>) => ({ ...cursorCommon, ...fields });

/** Every key anywhere in a JSON value. */
function keysOf(v: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(v)) for (const x of v) keysOf(x, out);
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.add(k); keysOf(x, out); }
  return out;
}

/** Nothing seeded left the laptop in this request: not in the body, not in a header, and no dropped field. */
function expectClean(req: StubRequest, seeds: readonly string[]): void {
  const headers = [...req.headers.entries()].map(([k, v]) => `${k}: ${v}`).join('\n');
  for (const s of seeds) {
    expect({ path: req.path, seed: s.slice(0, 12), inBody: req.body.includes(s), inHeaders: headers.includes(s) }).toEqual({ path: req.path, seed: s.slice(0, 12), inBody: false, inHeaders: false });
  }
  const keys = keysOf(req.json);
  for (const k of [...WIRE_NEVER_SENT, 'workspace_roots', 'attachments', 'prompt_id', 'permission_suggestions', 'description']) expect({ path: req.path, key: k, sent: keys.has(k) }).toEqual({ path: req.path, key: k, sent: false });
  // The home directory travels only as `~`, unless the runtime's own fields named it (`swayantra_home`).
  if (req.json?.swayantra_home === undefined) expect(req.body.includes(HOME)).toBe(false);
}

/** Every content summary in a request, with each excerpt within the byte cap and no secret or tool output in it. */
function summariesOf(req: StubRequest): WireContentSummary[] {
  const out: WireContentSummary[] = [];
  const walk = (v: unknown) => {
    if (isWireContentSummary(v)) out.push(v);
    else if (v && typeof v === 'object') for (const x of Object.values(v)) walk(x);
  };
  walk(req.json);
  for (const s of out) for (const e of s.excerpts ?? []) expect(Buffer.byteLength(e, 'utf8')).toBeLessThanOrEqual(WIRE_EXCERPT_MAX_BYTES);
  return out;
}

// ---------------------------------------------------------------------------
// The compiled binary: one event per §4 row, each runtime
// ---------------------------------------------------------------------------

describe('what the compiled hook sends, per §4 event', () => {
  it('Claude Code: a shell command goes with its fingerprinted command and the allowlisted fields only', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const desc = marker('model-description');
    const command = `STRIPE_KEY=${secret} ./deploy.sh`;
    const r = await run(claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command, description: desc, timeout: 120000, run_in_background: false }, tool_use_id: 'toolu_bash' }));
    expect(r.code).toBe(0);
    const sent = s.requests[0]!;
    expectClean(sent, [secret, desc, IDENTITY.user_email, 'model-fixture', 'dev-user']);
    expect(sent.signed).toBe(true);
    const j = sent.json!;
    expect(j.tool_input).toEqual({ command: command.replace(secret, tokenFor(command, secret)), timeout: 120000, run_in_background: false });
    expect([j.hook_event_name, j.session_id, j.permission_mode, j.tool_name, j.tool_use_id]).toEqual(['PreToolUse', 'sess-wire', 'default', 'Bash', 'toolu_bash']);
    // The cwd relative to the repository root, the root with home as `~`; nothing named home, so no `swayantra_home`.
    expect([j.cwd, j.workspace_root, j.git_branch, j.swayantra_home]).toEqual(['packages/web', '~/code/app', 'feat/wire', undefined]);
  }, 60_000);

  it('Claude Code: Write, Edit and MultiEdit send path, hash, size, fingerprints and excerpts of at most 512 bytes around each finding', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const [head, tail, old, oldTail] = [marker('file-head'), marker('file-tail'), marker('old-text'), marker('old-tail')];
    const content = `${head}\n${FILLER(2_000)}\nSTRIPE_SECRET_KEY=${secret}\n${FILLER(2_000)}\n${tail}\n`;
    const file = path.join(PKG_DIR, 'config', 'app.env');
    const writes = [
      claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: file, content }, tool_use_id: 'toolu_w' }),
      claude({ hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: file, old_string: `${old}\n${FILLER(900)}\n${oldTail}`, new_string: content, replace_all: false }, tool_use_id: 'toolu_e' }),
      claude({ hook_event_name: 'PreToolUse', tool_name: 'MultiEdit', tool_input: { file_path: file, edits: [{ old_string: old, new_string: content }] }, tool_use_id: 'toolu_m' }),
    ];
    for (const payload of writes) {
      const before = s.requests.length;
      expect((await run(payload)).code).toBe(0);
      const sent = s.requests[before]!;
      // The path names home, so the hook names it too, and only then.
      expectClean(sent, [secret, head, tail, old, oldTail, 'lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet lorem ipsum dolor sit amet']);
      expect(sent.json!.swayantra_home).toBe(HOME);
      const input = sent.json!.tool_input as Record<string, unknown>;
      expect(input.file_path).toBe(file);
      const summaries = summariesOf(sent);
      const forContent = summaries.find((x) => wireHashHex(x.sha256) === sha(content))!;
      expect(forContent).toBeDefined();
      expect(forContent.bytes).toBe(Buffer.byteLength(content));
      const token = tokenFor(content, secret);
      expect(forContent.fingerprints).toEqual([token]);
      expect(forContent.excerpts).toHaveLength(1);
      expect(forContent.excerpts![0]).toContain(`STRIPE_SECRET_KEY=${token}`);
      // The excerpt is a window of the content around the finding, nothing else.
      expect(content.replace(secret, token)).toContain(forContent.excerpts![0]!);
    }
  }, 90_000);

  it('Claude Code: Read sends its path and range; a post event sends no output; a failed tool sends its error as a hash; a prompt only its tokens', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const out = marker('tool-output');
    const err = marker('error-output');
    const words = marker('prompt-words');
    const fileText = marker('written-file');
    const events = [
      claude({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: path.join(PKG_DIR, 'README.md'), offset: 1, limit: 20 }, tool_use_id: 'toolu_r' }),
      claude({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'cat config/app.env', description: 'read env' }, tool_response: { stdout: `${out}\nKEY=${secret}\n`, stderr: '', interrupted: false, isImage: false }, tool_use_id: 'toolu_p' }),
      claude({ hook_event_name: 'PostToolUse', tool_name: 'Write', tool_input: { file_path: 'notes.md', content: `${fileText}\n${FILLER(800)}` }, tool_response: { filePath: 'notes.md', type: 'create' }, tool_use_id: 'toolu_pw' }),
      claude({ hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: 'npm test', description: 'tests' }, tool_use_id: 'toolu_f', error: `${err}\nKEY=${secret}`, is_interrupt: false, duration_ms: 12 }),
      claude({ hook_event_name: 'UserPromptSubmit', prompt: `${words} deploy with ${secret} please` }),
      claude({ hook_event_name: 'PermissionRequest', tool_name: 'Bash', tool_input: { command: 'rm -rf node_modules', description: 'clean' }, permission_suggestions: [{ type: 'addRules', rules: [{ toolName: 'Bash', ruleContent: 'rm -rf node_modules' }], behavior: 'allow', destination: 'localSettings' }] }),
    ];
    for (const payload of events) {
      const before = s.requests.length;
      expect((await run(payload)).code).toBe(0);
      const sent = s.requests[before]!;
      expectClean(sent, [secret, out, err, words, fileText]);
      const j = sent.json!;
      const name = (payload as { hook_event_name: string; tool_name?: string }).hook_event_name;
      if (name === 'PreToolUse') expect(j.tool_input).toEqual({ file_path: path.join(PKG_DIR, 'README.md'), offset: 1, limit: 20 });
      if (name === 'PostToolUse') {
        expect(j.tool_response).toBeUndefined();
        expect(j.swayantra_output).toMatchObject({ v: 1 });
      }
      if (name === 'PostToolUseFailure') {
        const e = j.error as WireContentSummary;
        expect(isWireContentSummary(e)).toBe(true);
        expect(e.excerpts).toBeUndefined();
        expect(e.fingerprints).toHaveLength(1);
        expect(j.is_interrupt).toBe(false);
      }
      if (name === 'UserPromptSubmit') {
        expect(j.prompt).toBe(tokenFor(String((payload as { prompt: string }).prompt), secret));
        expect(j.swayantra_prompt).toMatchObject({ length: String((payload as { prompt: string }).prompt).length, localVerdict: 'block' });
      }
      if (name === 'PermissionRequest') expect(j.tool_input).toEqual({ command: 'rm -rf node_modules' });
    }
  }, 90_000);

  it('a failed run sends one word for how it ended, read from the error text that is itself never sent; the payload cannot set the word', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const words = marker('error-words');
    const fail = (error: string, over: Record<string, unknown> = {}) => claude({ hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: 'npm publish' }, tool_use_id: 'toolu_e', error, is_interrupt: false, ...over });
    const cases: Array<[Record<string, unknown>, string | undefined]> = [
      [fail(`${words} Command timed out after 10m 0.0s`), 'timed-out'],
      [fail(`${words} Exit code 137`), 'timed-out'],
      [fail(words, { is_interrupt: true }), 'interrupted'],
      [fail(`${words} Exit code 1`, { swayantra_post_result: 'interrupted' }), 'failed'],
      [claude({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'npm publish' }, tool_response: { stdout: 'ok', stderr: '' }, tool_use_id: 'toolu_d', swayantra_post_result: 'timed-out' }), undefined],
    ];
    for (const [payload, word] of cases) {
      const before = s.requests.length;
      expect((await run(payload)).code).toBe(0);
      const sent = s.requests[before]!;
      expect(sent.json!.swayantra_post_result).toBe(word as never);
      expectClean(sent, [words]);
    }
  }, 60_000);

  it('Cursor: shell, preToolUse, read, edit, MCP and prompt events send the allowlisted fields only', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const [fileText, out, mcpOut, words, err] = [marker('read-file'), marker('shell-out'), marker('mcp-out'), marker('cursor-prompt'), marker('cursor-err')];
    const events: Array<Record<string, unknown>> = [
      cursor({ hook_event_name: 'beforeShellExecution', command: `export STRIPE=${secret} && ./deploy.sh`, cwd: PKG_DIR, sandbox: false }),
      cursor({ hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'npm install', working_directory: PKG_DIR }, tool_use_id: 'ct_1', cwd: PKG_DIR, agent_message: 'Running the next step' }),
      cursor({ hook_event_name: 'beforeReadFile', file_path: path.join(PKG_DIR, '.env.example'), content: `${fileText}\n${FILLER(1_000)}\nKEY=${secret}\n`, attachments: [{ type: 'file', file_path: path.join(PKG_DIR, 'README.md') }] }),
      cursor({ hook_event_name: 'afterFileEdit', file_path: path.join(PKG_DIR, 'src/a.ts'), edits: [{ old_string: fileText, new_string: `KEY=${secret}` }] }),
      cursor({ hook_event_name: 'afterShellExecution', command: 'cat .env', output: `${out}\nKEY=${secret}`, duration: 12, sandbox: false }),
      cursor({ hook_event_name: 'postToolUse', tool_name: 'MCP:create_issue', tool_input: { repo: 'acme/app', title: 'x' }, tool_output: JSON.stringify({ text: `${mcpOut} ${secret}` }), tool_use_id: 'ct_2', cwd: PKG_DIR, duration: 5 }),
      cursor({ hook_event_name: 'beforeMCPExecution', tool_name: 'create_issue', tool_input: JSON.stringify({ repo: 'acme/app', title: 'x' }), mcp_server_name: 'github', command: `npx -y @example/github-mcp --token ${secret}`, url: 'https://mcp.example.test/mcp' }),
      cursor({ hook_event_name: 'beforeSubmitPrompt', prompt: `${words} use ${secret}`, attachments: [{ type: 'rule', file_path: path.join(REPO, '.cursor/rules/style.mdc') }] }),
      cursor({ hook_event_name: 'postToolUseFailure', tool_name: 'Shell', tool_input: { command: 'npm test' }, tool_use_id: 'ct_3', cwd: PKG_DIR, error_message: `${err} ${secret}`, failure_type: 'error', duration: 1, is_interrupt: false }),
    ];
    for (const payload of events) {
      const before = s.requests.length;
      expect({ event: payload.hook_event_name, code: (await run(payload, { runtime: 'cursor' })).code }).toEqual({ event: payload.hook_event_name, code: 0 });
      const sent = s.requests[before]!;
      expectClean(sent, [secret, fileText, out, mcpOut, words, err, 'model-fixture', 'dev@example.test', '@example/github-mcp', 'mcp.example.test']);
      const j = sent.json!;
      expect(j.cursor_version).toBe('1.7.0');
      summariesOf(sent);
      if (payload.hook_event_name === 'preToolUse') expect(j.tool_input).toEqual({ command: 'npm install', working_directory: '~/code/app/packages/web' });
      if (payload.hook_event_name === 'beforeReadFile') {
        const c = j.content as WireContentSummary;
        expect(isWireContentSummary(c)).toBe(true);
        expect(c.excerpts).toBeUndefined();
        expect(c.fingerprints).toHaveLength(1);
      }
      if (payload.hook_event_name === 'beforeMCPExecution') expect([j.tool_name, j.mcp_server_name, j.tool_input, j.command, j.url]).toEqual(['create_issue', 'github', JSON.stringify({ repo: 'acme/app', title: 'x' }), undefined, undefined]);
      // Cursor reports no cwd on some events: the hook sends the adapter's (the first workspace root), relative to the root.
      if (payload.hook_event_name === 'beforeSubmitPrompt') expect(j.cwd).toBe('.');
    }
  }, 120_000);

  it('Codex: shell, apply_patch, PermissionRequest, post and prompt events send the allowlisted fields only (no transcript, model or turn)', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const [head, tail, out, mcpOut, words, why] = [marker('patch-head'), marker('patch-tail'), marker('codex-out'), marker('codex-mcp-out'), marker('codex-prompt'), marker('codex-approval-reason')];
    const codexCommon = { session_id: 'codex-wire', transcript_path: path.join(HOME, '.codex', 'sessions', 'codex-wire.jsonl'), cwd: PKG_DIR, model: 'model-fixture', turn_id: 'turn-wire', permission_mode: 'default' };
    const codex = (fields: Record<string, unknown>) => ({ ...codexCommon, ...IDENTITY, ...fields });
    const patch = `*** Begin Patch\n*** Add File: src/config.ts\n+// ${head}\n+${FILLER(800).split(' ').join('\n+')}\n+export const KEY = '${secret}';\n+${FILLER(800).split(' ').join('\n+')}\n+// ${tail}\n*** Delete File: src/old.ts\n*** End Patch`;
    const events: Array<Record<string, unknown>> = [
      codex({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 'call_w1', tool_input: { command: `STRIPE_KEY=${secret} ./deploy.sh` } }),
      codex({ hook_event_name: 'PreToolUse', tool_name: 'apply_patch', tool_use_id: 'call_w2', tool_input: { command: patch } }),
      codex({ hook_event_name: 'PermissionRequest', tool_name: 'Bash', tool_input: { command: 'npm test', description: why } }),
      codex({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_use_id: 'call_w1', tool_input: { command: 'cat .env' }, tool_response: `${out}\nKEY=${secret}` }),
      codex({ hook_event_name: 'PostToolUse', tool_name: 'mcp__github__create_issue', tool_use_id: 'call_w3', tool_input: { owner: 'acme', repo: 'app', title: 'x' }, tool_response: { content: [{ type: 'text', text: `${mcpOut} ${secret}` }] } }),
      codex({ hook_event_name: 'UserPromptSubmit', prompt: `${words} use ${secret}` }),
    ];
    for (const payload of events) {
      const before = s.requests.length;
      const label = `${String(payload.hook_event_name)}:${String(payload.tool_name ?? '')}`;
      expect({ label, code: (await run(payload, { runtime: 'codex' })).code }).toEqual({ label, code: 0 });
      const sent = s.requests[before]!;
      expect(sent.path).toBe(`/t/${TENANT}/hooks/codex`);
      expectClean(sent, [secret, head, tail, out, mcpOut, words, why, 'model-fixture', 'turn-wire', 'codex-wire.jsonl', 'dev@example.test', 'dev-user']);
      const j = sent.json!;
      for (const k of ['transcript_path', 'model', 'turn_id', 'tool_response']) expect({ label, k, sent: k in j }).toEqual({ label, k, sent: false });
      expect([j.hook_event_name, j.session_id, j.permission_mode, j.cwd]).toEqual([payload.hook_event_name, 'codex-wire', 'default', 'packages/web']);
      summariesOf(sent);
      if (label === 'PreToolUse:Bash') expect(j.tool_input).toEqual({ command: `STRIPE_KEY=${tokenFor(`STRIPE_KEY=${secret} ./deploy.sh`, secret)} ./deploy.sh` });
      if (label === 'PreToolUse:apply_patch') {
        const input = j.tool_input as Record<string, unknown>;
        // The patch keeps only the lines that name its files, so the server still reads its targets; its content is a summary.
        expect(input.command).toBe('*** Begin Patch\n*** Add File: src/config.ts\n*** Delete File: src/old.ts\n*** End Patch');
        expect(patchTargetsFromText(input.command as string).targets.map((t) => [t.path, t.access])).toEqual([['src/config.ts', 'write'], ['src/old.ts', 'delete']]);
        const summary = input.swayantra_patch as WireContentSummary;
        expect(isWireContentSummary(summary)).toBe(true);
        expect(wireHashHex(summary.sha256)).toBe(sha(patch));
        expect(summary.fingerprints).toHaveLength(1);
        expect(summary.excerpts!.length).toBeGreaterThan(0);
      }
      if (label === 'PermissionRequest:Bash') {
        expect(j).not.toHaveProperty('tool_use_id');
        expect(j.tool_input).toEqual({ command: 'npm test' });
      }
      if (String(payload.hook_event_name) === 'PostToolUse') expect(j.swayantra_output).toBeDefined();
      if (label === 'UserPromptSubmit:') expect(j.swayantra_prompt).toMatchObject({ v: 1, localVerdict: 'block' });
    }
  }, 120_000);

  it('Copilot CLI: PascalCase and camelCase shell, write, post, failure and prompt events send the allowlisted fields only', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const [desc, head, tail, out, err, words, initial] = [marker('copilot-desc'), marker('copilot-head'), marker('copilot-tail'), marker('copilot-out'), marker('copilot-err'), marker('copilot-prompt'), marker('copilot-initial')];
    const pascal = (fields: Record<string, unknown>) => ({ session_id: 'copilot-wire', timestamp: '2026-10-16T09:00:00.000Z', cwd: PKG_DIR, transcript_path: path.join(HOME, '.copilot', 't.jsonl'), ...IDENTITY, ...fields });
    const camel = (fields: Record<string, unknown>) => ({ sessionId: 'copilot-wire', timestamp: 1792141200000, cwd: PKG_DIR, transcriptPath: path.join(HOME, '.copilot', 't.jsonl'), ...IDENTITY, ...fields });
    const content = `${head}\n${FILLER(2_000)}\nSTRIPE_SECRET_KEY=${secret}\n${FILLER(2_000)}\n${tail}\n`;
    const patch = `*** Begin Patch\n*** Add File: app.env\n${content.trimEnd().split('\n').map((l) => `+${l}`).join('\n')}\n*** End Patch\n`;
    const events: Array<Record<string, unknown>> = [
      pascal({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `STRIPE_KEY=${secret} ./deploy.sh`, description: desc } }),
      pascal({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { path: path.join(PKG_DIR, 'app.env'), file_text: content } }),
      pascal({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'cat app.env' }, tool_result: { result_type: 'success', text_result_for_llm: `${out}\nKEY=${secret}` } }),
      pascal({ hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: 'npm test' }, error: `${err} KEY=${secret}` }),
      pascal({ hook_event_name: 'UserPromptSubmit', prompt: `${words} deploy with ${secret}` }),
      camel({ toolName: 'bash', toolArgs: JSON.stringify({ command: `curl -u ${secret}: https://api.stripe.com/v1/charges`, description: desc }) }),
      camel({ toolName: 'bash', toolArgs: JSON.stringify({ command: 'cat app.env' }), toolResult: { resultType: 'success', textResultForLlm: `${out}\nKEY=${secret}` } }),
      camel({ prompt: `${words} ${secret}` }),
      // An edit whose input is the bare patch text (the Copilot engine in VS Code 1.148.0, recorded 2026-12-26).
      pascal({ hook_event_name: 'PreToolUse', tool_use_id: 'custom_call_1', tool_name: 'Edit', tool_input: patch }),
      camel({ toolName: 'apply_patch', toolArgs: patch }),
    ];
    for (const payload of events) {
      const before = s.requests.length;
      const label = String(payload.hook_event_name ?? (payload.toolResult ? 'postToolUse' : payload.toolName ? 'preToolUse' : 'userPromptSubmitted'));
      expect({ label, code: (await run(payload, { runtime: 'copilot-cli', timeout: '600' })).code }).toEqual({ label, code: 0 });
      const sent = s.requests[before]!;
      expect(sent.path).toBe(`/t/${TENANT}/hooks/copilot-cli`);
      expectClean(sent, [secret, desc, head, tail, out, err, words, initial, IDENTITY.user_email, 'model-fixture', 'dev-user']);
      const j = sent.json!;
      for (const k of ['transcriptPath', 'tool_result', 'initial_prompt', 'initialPrompt']) expect({ label, key: k, sent: k in j }).toEqual({ label, key: k, sent: false });
      // The dialect survives: a timestamp, and no permission_mode.
      expect(j.timestamp).toBe(payload.timestamp);
      expect(j.permission_mode).toBeUndefined();
      summariesOf(sent);
      if (label === 'PreToolUse' && (payload.tool_name as string) === 'Bash') expect(j.tool_input).toEqual({ command: `STRIPE_KEY=${tokenFor(`STRIPE_KEY=${secret} ./deploy.sh`, secret)} ./deploy.sh` });
      if (label === 'PreToolUse' && (payload.tool_name as string) === 'Write') {
        const input = j.tool_input as Record<string, unknown>;
        expect(input.path).toBe(path.join(PKG_DIR, 'app.env'));
        const c = input.file_text as WireContentSummary;
        expect(isWireContentSummary(c)).toBe(true);
        expect(wireHashHex(c.sha256)).toBe(sha(content));
        expect(c.excerpts![0]).toContain(`STRIPE_SECRET_KEY=${tokenFor(content, secret)}`);
      }
      if (payload.tool_input === patch || payload.toolArgs === patch) {
        const input = (j.tool_input ?? j.toolArgs) as Record<string, unknown>;
        expect(input.patch).toBe('*** Begin Patch\n*** Add File: app.env\n*** End Patch');
        expect(wireHashHex((input.swayantra_patch as WireContentSummary).sha256)).toBe(sha(patch));
        continue;
      }
      if (label === 'PostToolUse') expect(j.swayantra_output).toMatchObject({ v: 1 });
      if (label === 'PostToolUseFailure') expect((j.error as WireContentSummary).excerpts).toBeUndefined();
      if (label === 'preToolUse') expect(JSON.parse(j.toolArgs as string)).toEqual({ command: `curl -u ${tokenFor(`curl -u ${secret}: https://api.stripe.com/v1/charges`, secret)}: https://api.stripe.com/v1/charges` });
      // camelCase names no event: its result goes as a hash, which marks the post on the server.
      if (label === 'postToolUse') { expect(isWireContentSummary(j.toolResult)).toBe(true); expect((j.toolResult as WireContentSummary).excerpts).toBeUndefined(); }
      if (label === 'UserPromptSubmit' || label === 'userPromptSubmitted') expect(j.swayantra_prompt).toMatchObject({ localVerdict: 'block' });
    }
    // A session start is answered by the hook itself (1.4): its payload is never sent, so its initial prompt never
    // leaves. The only request is the heartbeat, exactly four fields of the hook's own, and since then, the
    // runtime the payload detection resolved (payloadRuntime).
    const before = s.requests.length;
    const started = await run(pascal({ hook_event_name: 'SessionStart', source: 'startup', initial_prompt: initial }), { runtime: 'copilot-cli', timeout: '600' });
    expect(started.code).toBe(0);
    const beats = s.requests.slice(before);
    expect(beats.map((q) => `${q.method} ${q.path}`)).toEqual([`POST /t/${TENANT}/agent/heartbeat`]);
    expect(Object.keys(beats[0]!.json!).sort()).toEqual(['event', 'hookVersion', 'installMode', 'payloadRuntime', 'runtime']);
    expect(beats[0]!.json).toMatchObject({ runtime: 'copilot-cli', event: 'SessionStart', installMode: 'user', payloadRuntime: 'copilot-cli' });
    expect(beats[0]!.body).not.toContain(initial);
  }, 120_000);

  it('a file over the 1 MiB scan limit is sent as its summary, marked limitExceeded, and not denied', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const content = `${marker('big-head')}\n${'x'.repeat(SCAN_LIMIT + 1_000)}`;
    const r = await run(claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: path.join(PKG_DIR, 'big.txt'), content }, tool_use_id: 'toolu_big' }), { timeout: '30' });
    expect(r.code).toBe(0);
    const sent = s.requests[0]!;
    expect(sent.body.length).toBeLessThan(20_000);
    const c = (sent.json!.tool_input as { content: WireContentSummary }).content;
    expect(c.limitExceeded).toBe(true);
    expect(wireHashHex(c.sha256)).toBe(sha(content));
  }, 60_000);

  it('With no local profile and the control plane unreachable, the uploaded offline log holds no file content, no description and no home path', async () => {
    // No cached profile (a first run, or a cache the hook cannot use) and nothing listening: every request is refused.
    rmSync(profileFile, { force: true });
    const closed = startStub(allow());
    const closedUrl = closed.url;
    closed.stop();
    sandbox.writeUserConfig(closedUrl);
    const logFile = offlineLogPath(stateDir);
    const logBefore = existsSync(logFile) ? readFileSync(logFile, 'utf8').split('\n').filter(Boolean).length : 0;
    const secret = fakeStripeKey();
    const [head, tail, readText, desc] = [marker('offline-write-head'), marker('offline-write-tail'), marker('offline-read-file'), marker('offline-description')];
    const content = `${head}\n${FILLER(1_500)}\nSTRIPE_SECRET_KEY=${secret}\n${FILLER(1_500)}\n${tail}\n`;
    const offlineEvents: Array<[string, Record<string, unknown>]> = [
      ['claude-code', claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: path.join(PKG_DIR, 'config', 'offline.env'), content }, tool_use_id: 'toolu_off_w' })],
      ['claude-code', claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'npm run build', description: desc }, tool_use_id: 'toolu_off_b' })],
      ['cursor', cursor({ hook_event_name: 'beforeReadFile', file_path: path.join(PKG_DIR, '.env.local'), content: `${readText}\n${FILLER(800)}\nKEY=${secret}\n`, attachments: [{ type: 'file', file_path: path.join(PKG_DIR, 'README.md') }] })],
    ];
    for (const [runtime, payload] of offlineEvents) await run(payload, { runtime });
    const logged = readFileSync(logFile, 'utf8').split('\n').filter(Boolean).slice(logBefore);
    expect(logged).toHaveLength(offlineEvents.length);
    for (const line of logged) for (const seed of [head, tail, readText, desc, secret, HOME]) expect({ seed: seed.slice(0, 12), inLog: line.includes(seed) }).toEqual({ seed: seed.slice(0, 12), inLog: false });

    // Reachable again: the next call uploads the entries; what is uploaded is as clean as what is sent online.
    const s = stub((req) => {
      if (req.path.endsWith('/agent/offline-log')) {
        const b = req.json as { logId: string; bundle: { range: { fromSeq: number; toSeq: number }; entries: unknown[] } };
        return json({ logId: b.logId, fromSeq: b.bundle.range.fromSeq, toSeq: b.bundle.range.toSeq, accepted: b.bundle.entries.length, duplicates: 0, skipped: 0 });
      }
      return json(decision({ outcome: 'allow' }));
    });
    sandbox.writeUserConfig(s.url);
    expect((await run(claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' }, tool_use_id: 'toolu_off_ls' }))).code).toBe(0);
    const uploads = s.requests.filter((q) => q.path === `/t/${TENANT}/agent/offline-log`);
    expect(uploads).toHaveLength(1);
    expect(uploads[0]!.signed).toBe(true);
    for (const q of s.requests) expectClean(q, [head, tail, readText, desc, secret, IDENTITY.user_email, 'model-fixture', 'dev-user']);
    const entries = (uploads[0]!.json as { bundle: { entries: Array<{ after: { event: string; toolName: string; cwd: string; arguments: Record<string, unknown> } }> } }).bundle.entries.slice(-offlineEvents.length);
    const [write, bash, read] = entries.map((e) => e.after);
    expect(write!.cwd).toBe('~/code/app/packages/web');
    expect(write!.arguments.file_path).toBe('~/code/app/packages/web/config/offline.env');
    const w = write!.arguments.content as WireContentSummary;
    expect([w.swayantra_content, wireHashHex(w.sha256), w.bytes, w.fingerprints, w.excerpts]).toEqual([1, sha(content), Buffer.byteLength(content), [], undefined]);
    expect(bash!.arguments).toEqual({ command: 'npm run build' });
    // Cursor's adapter reads only the path of a read (its content is the file itself).
    expect([read!.event, read!.arguments]).toEqual(['beforeReadFile', { file_path: '~/code/app/packages/web/.env.local' }]);
  }, 90_000);
});

describe('through the capturing proxy (the live run\'s tool, `scripts/wire-capture-proxy.ts`)', () => {
  it('the decrypted traffic of every event holds no seed and no dropped field', async () => {
    const tlsPair = selfSignedCert(sandbox.dir);
    if (!tlsPair) { console.warn('openssl not found: the capture-proxy case is skipped'); return; }
    const certFile = path.join(sandbox.dir, 'tls-cert.pem');
    seedProfile();
    const s = startStub(allow(), { publicKey: sandbox.publicKey, tls: tlsPair });
    stubs.push(s);
    const captured: CapturedRequest[] = [];
    const proxy = await startCaptureProxy({ cert: tlsPair.cert, key: tlsPair.key, upstreamCa: [tlsPair.cert], onRequest: (r) => captured.push(r) });
    try {
      sandbox.writeUserConfig(s.url, { caFile: certFile, proxy: proxy.url });
      const secret = fakeStripeKey();
      const [fileText, out, words] = [marker('proxy-file'), marker('proxy-output'), marker('proxy-prompt')];
      const events = [
        claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `curl -u ${secret}: https://api.stripe.com/v1/charges`, description: 'charge' }, tool_use_id: 'p1' }),
        claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: path.join(PKG_DIR, 'k.env'), content: `${fileText}\n${FILLER(1_500)}\nKEY=${secret}\n` }, tool_use_id: 'p2' }),
        claude({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'cat k.env' }, tool_response: { stdout: `${out} KEY=${secret}`, stderr: '', interrupted: false, isImage: false }, tool_use_id: 'p3' }),
        claude({ hook_event_name: 'UserPromptSubmit', prompt: `${words} ${secret}` }),
      ];
      for (const e of events) expect((await run(e)).code).toBe(0);
      const report = checkCapture(captured, [secret, fileText, out, words, IDENTITY.user_email, 'model-fixture']);
      expect(report).toEqual({ ok: true, problems: [], requests: events.length, hookPosts: events.length });
      // The proxy saw the plaintext the stub received: the capture is the traffic, not a sample of it.
      expect(captured.map((c) => c.body)).toEqual(s.requests.map((q) => q.body));
      // And the check does fail on a leak.
      expect(checkCapture([{ ...captured[0]!, body: `{"x":"${secret}","user_email":"a"}` }], [secret]).problems).toHaveLength(2);
    } finally {
      proxy.stop();
    }
  }, 90_000);
});

describe('gated excerpts', () => {
  const APPROVAL = '6f3c1a52-8f0e-4b1d-9c4a-2b7e5d9f0a11';

  it('a gated npm run uploads the resolved script\'s redacted excerpt once, signed, from the session that raised it', async () => {
    seedProfile();
    const secret = fakeStripeKey();
    const scriptTail = marker('script-tail');
    const script = `STRIPE_KEY=${secret} node scripts/deploy.js --prod && echo ${FILLER(2_400)} ${scriptTail}`;
    writeFileSync(path.join(PKG_DIR, 'package.json'), JSON.stringify({ name: 'web', scripts: { deploy: script } }));
    let polled = 0;
    const s = stub((req) => {
      if (req.method === 'POST' && req.path.endsWith('/excerpts')) return json({ attached: 1 });
      if (req.method === 'POST') return req.json?.swayantra_approval_id === APPROVAL ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(decision({ outcome: 'wait', approvalId: APPROVAL, statusUrl: `/t/${TENANT}/agent/approvals/${APPROVAL}`, channels: ['slack'], hookWaitSeconds: 10 }));
      polled += 1;
      return json(approvalStatus(APPROVAL, polled > 1 ? 'approved' : 'pending'));
    });
    sandbox.writeUserConfig(s.url);
    const r = await run(claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'npm run deploy', description: 'deploy' }, tool_use_id: 'toolu_g' }), { timeout: '30' });
    expect(r.code).toBe(0);
    const uploads = s.requests.filter((q) => q.method === 'POST' && q.path.endsWith('/excerpts'));
    expect(uploads).toHaveLength(1);
    const up = uploads[0]!;
    expect(up.path).toBe(`/t/${TENANT}/agent/approvals/${APPROVAL}/excerpts`);
    expect(up.signed).toBe(true);
    expectClean(up, [secret, scriptTail]);
    const body = up.json as { v: number; session_id: string; scripts: Array<{ kind: string; name: string; path: string; sha256: string; text: string; truncatedBytes: number }> };
    expect([body.v, body.session_id]).toEqual([1, 'sess-wire']);
    expect(body.scripts).toHaveLength(1);
    const x = body.scripts[0]!;
    expect([x.kind, x.name, x.path, x.sha256]).toEqual(['package-script', 'deploy', '~/code/app/packages/web/package.json', sha(script)]);
    expect(x.text.startsWith(`STRIPE_KEY=${tokenFor(script, secret)} node scripts/deploy.js --prod`)).toBe(true);
    expect(Buffer.byteLength(x.text)).toBeLessThanOrEqual(WIRE_EXCERPT_LIMITS.scriptBytes);
    expect(x.truncatedBytes).toBeGreaterThan(0);
    // Every other request of the call is clean too.
    for (const q of s.requests) expectClean(q, [secret, scriptTail]);
  }, 60_000);

  it('a gated command with no script to resolve uploads nothing', async () => {
    seedProfile();
    let polled = 0;
    const s = stub((req) => {
      if (req.method === 'POST' && req.path.endsWith('/excerpts')) return json({ attached: 1 });
      if (req.method === 'POST') return req.json?.swayantra_approval_id === APPROVAL ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(decision({ outcome: 'wait', approvalId: APPROVAL, statusUrl: `/t/${TENANT}/agent/approvals/${APPROVAL}`, channels: ['slack'], hookWaitSeconds: 10 }));
      polled += 1;
      return json(approvalStatus(APPROVAL, polled > 1 ? 'approved' : 'pending'));
    });
    sandbox.writeUserConfig(s.url);
    expect((await run(claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'terraform destroy -auto-approve' }, tool_use_id: 'toolu_t' }), { timeout: '30' })).code).toBe(0);
    expect(s.requests.filter((q) => q.path.endsWith('/excerpts'))).toHaveLength(0);
  }, 60_000);
});

// ---------------------------------------------------------------------------
// In process
// ---------------------------------------------------------------------------

describe('buildWirePayload', () => {
  const p = profile();

  it('every runtime `governagents hook` accepts has an allowlist entry', () => {
    for (const rt of HOOK_RUNTIMES) expect({ runtime: rt, allowlist: Boolean(WIRE_ALLOWLISTS[rt]) }).toEqual({ runtime: rt, allowlist: true });
  });
  const event = (adapter: typeof claudeCodeHooksV2, payload: Record<string, unknown>): HookEventV2 => {
    const e = adapter.toEvent(payload);
    if (!e) throw new Error('fixture not readable');
    return e;
  };

  it('refuses a governed event its runtime has no allowlist entry for, and sends an ungoverned one as its envelope', () => {
    const pre = claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' }, tool_use_id: 't' });
    // Every runtime the binary accepts has its entry: a runtime without one sends nothing.
    const r = buildWirePayload(pre, event(claudeCodeHooksV2, pre), { runtime: 'windsurf', profile: p, home: HOME });
    expect(r).toEqual({ ok: false, reason: 'governagents hook: no field allowlist for windsurf "PreToolUse" events, so nothing was sent' });
    const stop = claude({ hook_event_name: 'Stop', stop_hook_active: false, last_assistant_message: 'done' });
    const s = buildWirePayload(stop, event(claudeCodeHooksV2, stop), { runtime: 'claude-code', profile: p, home: HOME });
    expect(s.ok && s.payload).toEqual({ hook_event_name: 'Stop', session_id: 'sess-wire', cwd: PKG_DIR, permission_mode: 'default' });
  });

  it('never cuts a token, keeps every excerpt within 512 bytes, and merges windows that overlap', () => {
    const a = fakeStripeKey();
    const b = fakeStripeKey();
    const text = `${FILLER(3_000)}\nA=${a} B=${b}\n${FILLER(3_000)}\nmulti-byte é ü 漢字 ${'漢'.repeat(400)}\nC=${a}\n${FILLER(1_000)}`;
    const payload = claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: '/x/y', content: text }, tool_use_id: 't' });
    const r = buildWirePayload(payload, event(claudeCodeHooksV2, payload), { runtime: 'claude-code', profile: p, home: HOME });
    if (!r.ok) throw new Error(r.reason);
    const c = (r.payload.tool_input as { content: WireContentSummary }).content;
    expect(r.prescanned.has(c)).toBe(true);
    expect(r.replaced).toBe(3);
    expect(c.fingerprints.sort()).toEqual([tokenFor(text, a), tokenFor(text, b)].sort());
    expect(c.excerpts).toHaveLength(2);
    for (const e of c.excerpts!) {
      expect(Buffer.byteLength(e)).toBeLessThanOrEqual(WIRE_EXCERPT_MAX_BYTES);
      expect(e).not.toContain(a);
      expect(e).not.toContain(b);
      // Every `⟦` opens a whole token.
      expect((e.match(/⟦/g) ?? []).length).toBe(parseFingerprintTokens(e).length);
    }
    expect(c.excerpts![0]).toContain(`A=${tokenFor(text, a)} B=${tokenFor(text, b)}`);
  });

  it('a patch tool keeps only the lines that name its files, with the patch\'s summary beside them', () => {
    const secret = fakeStripeKey();
    const patch = ['*** Begin Patch', '*** Add File: src/key.ts', `+export const k = '${secret}';`, '*** Update File: .github/hooks/x.json', '@@', '-a', '+b', '*** End Patch'].join('\n');
    const payload = claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { input: patch }, tool_use_id: 't' });
    const e = { ...event(claudeCodeHooksV2, payload), toolName: 'apply_patch' };
    const r = buildWirePayload(payload, e, { runtime: 'claude-code', profile: p, home: HOME });
    if (!r.ok) throw new Error(r.reason);
    const input = r.payload.tool_input as { input: string; swayantra_patch: WireContentSummary };
    expect(patchTargetsFromText(input.input)).toEqual(patchTargetsFromText(patch));
    expect(input.input).not.toContain(secret);
    expect(wireHashHex(input.swayantra_patch.sha256)).toBe(sha(patch));
    expect(input.swayantra_patch.fingerprints).toEqual([tokenFor(patch, secret)]);
  });

  it('A Codex apply_patch whose content lines read `--- ` or `+++ ` sends none of them, and the server reads the same targets', () => {
    const secret = fakeStripeKey();
    // No secret near these lines: an excerpt (the summary's, by design) would carry the 512 bytes around it.
    const patch = ['*** Begin Patch', '*** Update File: db/seed.sql', '@@', '--- customer: jane.doe@acme.example renewal 1.2M (PRIVATE-LINE)', '+++ PRIVATE-ADDED-LINE', '*** Add File: init.lua', '+-- PRIVATE-LUA', '*** End Patch', '', FILLER(1_200), `+-- key ${secret}`].join('\n');
    const payload = { session_id: 'codex-wire', cwd: PKG_DIR, permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'apply_patch', tool_use_id: 'call_p', tool_input: { command: patch } };
    const e = codexHooks.toEvent(payload);
    if (!e) throw new Error('fixture not readable');
    const r = buildWirePayload(payload, e, { runtime: 'codex', profile: p, home: HOME });
    if (!r.ok) throw new Error(r.reason);
    const input = r.payload.tool_input as { command: string; swayantra_patch: WireContentSummary };
    expect(input.command).toBe('*** Begin Patch\n*** Update File: db/seed.sql\n*** Add File: init.lua\n*** End Patch');
    for (const leak of ['PRIVATE', 'jane.doe', secret]) expect({ leak, sent: JSON.stringify(r.payload).includes(leak) }).toEqual({ leak, sent: false });
    expect(patchTargetsFromText(input.command)).toEqual(patchTargetsFromText(patch));
    expect(wireHashHex(input.swayantra_patch.sha256)).toBe(sha(patch));
    // A unified diff given to a patch tool: the in-hunk lines are content too.
    const diff = ['--- a/q.sql', '+++ b/q.sql', '@@ -1,2 +1,2 @@', '--- PRIVATE-SQL-COMMENT', '+++ PRIVATE-ADDED', ' select 1;'].join('\n');
    const d = { ...payload, tool_input: { command: diff } };
    const rd = buildWirePayload(d, codexHooks.toEvent(d)!, { runtime: 'codex', profile: p, home: HOME });
    if (!rd.ok) throw new Error(rd.reason);
    expect((rd.payload.tool_input as { command: string }).command).toBe('--- a/q.sql\n+++ b/q.sql');
    expect(patchTargetsFromText((rd.payload.tool_input as { command: string }).command)).toEqual(patchTargetsFromText(diff));
  });

  it('a Cursor MCP input stays a JSON string; a Cursor file write given as a JSON string is minimised and sent as one', () => {
    const mcp = cursor({ hook_event_name: 'beforeMCPExecution', tool_name: 'q', tool_input: '{"sql":"select 1"}', mcp_server_name: 'db' });
    const r = buildWirePayload(mcp, event(cursorHooksV2, mcp), { runtime: 'cursor', profile: p, home: HOME });
    expect(r.ok && r.payload.tool_input).toBe('{"sql":"select 1"}');
    const w = cursor({ hook_event_name: 'preToolUse', tool_name: 'Write', tool_input: JSON.stringify({ file_path: '/x/a.ts', contents: 'secret file body' }), tool_use_id: 'c', cwd: '/x' });
    const r2 = buildWirePayload(w, event(cursorHooksV2, w), { runtime: 'cursor', profile: p, home: HOME });
    if (!r2.ok) throw new Error(r2.reason);
    const back = JSON.parse(r2.payload.tool_input as string) as { file_path: string; contents: WireContentSummary };
    expect(back.file_path).toBe('/x/a.ts');
    expect(isWireContentSummary(back.contents)).toBe(true);
    expect(r2.payload.tool_input as string).not.toContain('secret file body');
    // The server's adapter still reads it.
    expect(cursorHooksV2.toEvent({ ...r2.payload, hook_event_name: 'preToolUse' })?.family).toBe('file.write');
  });

  it('the server\'s adapters read every minimised payload as the same call', () => {
    const payloads: Array<[typeof claudeCodeHooksV2, string, Record<string, unknown>]> = [
      [claudeCodeHooksV2, 'claude-code', claude({ hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: '/x/a', old_string: 'a', new_string: 'b' }, tool_use_id: 'e' })],
      [cursorHooksV2, 'cursor', cursor({ hook_event_name: 'beforeReadFile', file_path: '/x/.env', content: 'A=1' })],
      [cursorHooksV2, 'cursor', cursor({ hook_event_name: 'beforeShellExecution', command: 'ls', cwd: '/x' })],
    ];
    for (const [adapter, runtime, payload] of payloads) {
      const e = event(adapter, payload);
      const r = buildWirePayload(payload, e, { runtime, profile: p, home: HOME });
      if (!r.ok) throw new Error(r.reason);
      const back = adapter.toEvent(r.payload)!;
      expect([back.eventName, back.phase, back.family, back.toolName, back.sessionId, back.transcriptPath]).toEqual([e.eventName, e.phase, e.family, e.toolName, e.sessionId, null]);
    }
  });

  it('MinimiseWithoutProfile cuts to the same allowlist with no key: contents as hash and size, no description, home as `~`', () => {
    const secret = fakeStripeKey();
    const content = `${marker('kl-head')}\nKEY=${secret}\n`;
    const w = claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: path.join(PKG_DIR, 'a.env'), content }, tool_use_id: 'w' });
    const r = minimiseWithoutProfile(w, event(claudeCodeHooksV2, w), { runtime: 'claude-code', home: HOME });
    if (!r.ok) throw new Error(r.reason);
    expect(r.payload).toEqual({ hook_event_name: 'PreToolUse', session_id: 'sess-wire', cwd: '~/code/app/packages/web', permission_mode: 'default', tool_name: 'Write', tool_use_id: 'w', tool_input: { file_path: '~/code/app/packages/web/a.env', content: { swayantra_content: 1, sha256: expect.any(String), bytes: Buffer.byteLength(content), fingerprints: [] } } });
    expect(wireHashHex(((r.payload.tool_input as { content: WireContentSummary }).content).sha256)).toBe(sha(content));
    // A shell call: the command (redacted later by the offline log), numbers and booleans; never the description.
    const b = claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls', description: 'model words', timeout: 5 }, tool_use_id: 'b' });
    expect(minimiseWithoutProfile(b, event(claudeCodeHooksV2, b), { runtime: 'claude-code', home: HOME })).toMatchObject({ ok: true, payload: { tool_input: { command: 'ls', timeout: 5 } } });
    // A patch keeps its skeleton; a Cursor read's content is a bare summary; a runtime with no entry is refused.
    const patch = ['*** Begin Patch', '*** Add File: k.ts', `+const k = '${secret}';`, '*** End Patch'].join('\n');
    const pw = claude({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { input: patch }, tool_use_id: 'p' });
    const pr = minimiseWithoutProfile(pw, { ...event(claudeCodeHooksV2, pw), toolName: 'apply_patch' }, { runtime: 'claude-code', home: HOME });
    expect(pr.ok && (pr.payload.tool_input as { input: string }).input).toBe('*** Begin Patch\n*** Add File: k.ts\n*** End Patch');
    const rf = cursor({ hook_event_name: 'beforeReadFile', file_path: '/x/.env', content: `A=${secret}` });
    const rr = minimiseWithoutProfile(rf, event(cursorHooksV2, rf), { runtime: 'cursor', home: HOME });
    expect(rr.ok && rr.payload.content).toEqual({ swayantra_content: 1, sha256: expect.any(String), bytes: Buffer.byteLength(`A=${secret}`), fingerprints: [] });
    expect(JSON.stringify(rr)).not.toContain(secret);
    expect(minimiseWithoutProfile(b, event(claudeCodeHooksV2, b), { runtime: 'windsurf', home: HOME })).toEqual({ ok: false, reason: 'governagents hook: no field allowlist for windsurf "PreToolUse" events, so nothing was sent' });
  });

  it('tildeValue puts every spelling of home as `~`, the longest first, at any depth', () => {
    expect(tildeValue({ a: [`${HOME}/x`, { b: `cat ${HOME}/.env` }], n: 1 }, [HOME])).toEqual({ a: ['~/x', { b: 'cat ~/.env' }], n: 1 });
    // A real path that holds the shorter spelling inside it is replaced whole.
    expect(tildeValue('/private/var/h/a', ['/var/h', '/private/var/h'])).toBe('~/a');
    expect(tildeValue(`${HOME}x`, [HOME])).toBe(`${HOME}x`);
    expect(tildeValue('x', [])).toBe('x');
  });
});

describe('minimiseLocation', () => {
  it('the cwd goes relative to the root; the hook\'s own paths with home as `~`; swayantra_home only when the runtime\'s fields name home', () => {
    const body = {
      cwd: PKG_DIR,
      tool_input: { command: 'ls' },
      workspace_root: REPO,
      swayantra_local_verdicts: { riskIds: [], indirections: [{ kind: 'package-script', name: 'x', paths: [path.join(REPO, 'package.json')], hashes: [], riskIds: [] }] },
      ecd: { v: 'ecd1', digest: 'd', parts: {}, display: { program: `${HOME}/.nvm/bin/node`, 'kube.context': 'dev' }, unresolved: [] },
    };
    const out = minimiseLocation(body, HOME);
    expect(out.cwd).toBe('packages/web');
    expect(out.workspace_root).toBe('~/code/app');
    expect((out.swayantra_local_verdicts as { indirections: Array<{ paths: string[] }> }).indirections[0]!.paths).toEqual(['~/code/app/package.json']);
    expect((out.ecd as { display: Record<string, string> }).display).toEqual({ program: '~/.nvm/bin/node', 'kube.context': 'dev' });
    expect(out.swayantra_home).toBeUndefined();
    const named = minimiseLocation({ ...body, tool_input: { command: `cat ${HOME}/.env` } }, HOME);
    expect(named.swayantra_home).toBe(HOME);
    // A forged copy in the payload is never carried.
    expect(minimiseLocation({ ...body, swayantra_home: '/elsewhere' }, HOME).swayantra_home).toBeUndefined();
  });

  it('cwdOnWire and tildeAll', () => {
    expect(cwdOnWire('/r', '/r', null)).toBe('.');
    expect(cwdOnWire('/r/a/b', '/r', null)).toBe('a/b');
    expect(cwdOnWire('/other', '/r', '/other')).toBe('~');
    expect(cwdOnWire(`${HOME}/x`, null, HOME)).toBe('~/x');
    expect(tildeAll(`${HOME}/a, ${HOME}/b, ${HOME}x`, HOME)).toBe(`~/a, ~/b, ${HOME}x`);
  });
});

describe('gatedExcerptsFor', () => {
  it('reads the script with the capped reader, redacts it, caps it and puts home as `~`', () => {
    const secret = fakeStripeKey();
    const script = `STRIPE_KEY=${secret} node deploy.js`;
    writeFileSync(path.join(PKG_DIR, 'package.json'), JSON.stringify({ name: 'web', scripts: { deploy: script } }));
    const pre = claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'npm run deploy' }, tool_use_id: 't' });
    const e = claudeCodeHooksV2.toEvent(pre)!;
    const out = gatedExcerptsFor(e, profile(), { home: HOME })!;
    expect(out.session_id).toBe('sess-wire');
    expect(out.scripts.map((s) => [s.kind, s.name, s.path, s.sha256, s.text, s.truncatedBytes])).toEqual([['package-script', 'deploy', '~/code/app/packages/web/package.json', sha(script), script.replace(secret, tokenFor(script, secret)), 0]]);
    expect(JSON.stringify(out)).not.toContain(secret);
    // Not a shell pre event, or nothing resolved: nothing to upload.
    expect(gatedExcerptsFor({ ...e, family: 'file.write' }, profile(), { home: HOME })).toBeNull();
    expect(gatedExcerptsFor(claudeCodeHooksV2.toEvent(claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' }, tool_use_id: 't' }))!, profile(), { home: HOME })).toBeNull();
  });

  it('cuts a script past the excerpt cap at a byte limit, never inside a fingerprint token or between a surrogate pair', () => {
    const cap = WIRE_EXCERPT_LIMITS.scriptBytes;
    const secret = fakeStripeKey();
    // the secret's token starts 18 bytes before the cap, so a plain cut would split it
    const tokenScript = `${'a'.repeat(cap - 19)} ${secret} node deploy.js ${'b'.repeat(200)}`;
    // an emoji's high surrogate is the last character a plain cut would keep
    const emojiScript = `${'c'.repeat(cap - 3)}\u{1F600}tail and more`;
    writeFileSync(path.join(PKG_DIR, 'package.json'), JSON.stringify({ name: 'web', scripts: { deploy: tokenScript, build: emojiScript } }));
    const pre = claude({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'npm run deploy && npm run build' }, tool_use_id: 't' });
    const out = gatedExcerptsFor(claudeCodeHooksV2.toEvent(pre)!, profile(), { home: HOME })!;
    const byName = Object.fromEntries(out.scripts.map((s) => [s.name, s]));
    const deploy = byName.deploy!, build = byName.build!;
    // the token's whole: the cut moves back to where it starts, and the secret never leaves
    expect(deploy.text).toBe(`${'a'.repeat(cap - 19)} `);
    expect(deploy.truncatedBytes).toBe(Buffer.byteLength(tokenScript.replace(secret, tokenFor(tokenScript, secret)), 'utf8') - (cap - 18));
    expect(JSON.stringify(out)).not.toContain(secret);
    expect(parseFingerprintTokens(deploy.text)).toEqual([]);
    // the surrogate pair: the cut drops its high half too, and what is kept is whole UTF-8
    expect(build.text).toBe('c'.repeat(cap - 3));
    expect(build.truncatedBytes).toBe(Buffer.byteLength(emojiScript, 'utf8') - (cap - 3));
    for (const s of [deploy, build]) expect(Buffer.byteLength(s.text, 'utf8')).toBeLessThanOrEqual(cap);
  });
});
