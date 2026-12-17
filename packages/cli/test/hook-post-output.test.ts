/**
 * Output scrubbing and prompt minimisation in the hook.
 *
 * Spawn tests on the compiled binary (a test build against a local capture
 * server, `startStub`):
 *   - a Claude Code PostToolUse whose output holds a secret: the runtime
 *     receives the locally redacted output in `updatedToolOutput` (the token
 *     in place of the value, the rest of the output's shape unchanged), and
 *     the control plane receives no output at all, only `swayantra_output`
 *     (classes, fingerprints, a SHA-256 of the output);
 *   - with the committed capabilities record (the rewrite not yet observed on
 *     the real runtime) the hook prints no rewrite and says so on stderr, and
 *     still sends no output;
 *   - Cursor's postToolUse for an MCP tool: `updated_mcp_tool_output`;
 *   - the tenant's `block` response action withholds the output;
 *   - offline (the control plane unreachable), the output is still scrubbed;
 *   - a prompt with a secret is sent as its token only, with
 *     `swayantra_prompt`; a redacted excerpt only when the tenant opted in
 *     (`promptExcerptOnBlock`); a deny from the control plane blocks it.
 * Step 2b.3 adds Copilot (`hook copilot-cli`, on the payloads GitHub documents,
 * `packages/connectors/test/copilot-cli-documented-payloads.ts`, in both
 * dialects): `modifiedResult` carries the locally redacted result, and the
 * control plane gets only the classes, the fingerprints and a hash (the
 * camelCase `toolResult` itself only as the allowlist's hash summary).
 * The test build that reads every output rewrite as observed
 * (`outputRewriteObserved`) stands in for the 0.4 harness's record; the live
 * check on Claude Code and Cursor is in the runbook (`ops/runbooks/live-harness-staging.md`),
 * and Copilot's in `packages/agent-harness/checklists/copilot-cli.md`.
 *
 * The unit half checks `scrubOutput`, `outputFieldOf`, `minimisePostEvent` and
 * `minimisePromptEvent` in process. Every secret is generated at run time.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { BUILTIN_DETECTORS, fingerprintSecret, fingerprintToken, scanString, SCAN_LIMIT } from '@governagents/policy/classify';
import { claudeCodeOutputProblems, copilotCliHooks, copilotCliOutputProblems, createCopilotCliHooks, isWireContentSummary, type HookDecisionV2, type WireContentSummary } from '@governagents/connectors/hooks';
import { COPILOT_CLI_DOCUMENTED } from '../../connectors/test/copilot-cli-documented-payloads';
import { LOCAL_PROFILE_DIR, LOCAL_PROFILE_FILE_NAME, parseLocalProfile, type LocalProfile } from '../src/hook/local-profile';
import { minimisePostEvent, minimisePromptEvent, offlineEventWithoutProfile, outputFieldOf, PROMPT_EXCERPT_CHARS, scrubOutput, withheldNotice } from '../src/hook/post-output';
import { decisionAfter } from '../src/hook/offline-log';
import { claudeCodeHooksV2 } from '@governagents/connectors/hooks';
import { NO_ANSWER_REASON, runHook, withObservedOutputRewrites, type HookDeps, type HookIo } from '../src/hook/main';
import { CAPABILITIES } from '@governagents/connectors/hooks';
import { AGENT_ID, TENANT, TEST_FINGERPRINT_KEY, decision, hookSandbox, json, startStub, testLocalProfile, type Stub, type StubHandler } from './helpers/control-plane';
import { compiledTestBinary, spawnHook, type Spawned } from './helpers/hook';

const sandbox = hookSandbox();
const stateDir = path.dirname(sandbox.userPath);
const keysDir = path.join(stateDir, LOCAL_PROFILE_DIR);
const profileFile = path.join(keysDir, LOCAL_PROFILE_FILE_NAME);
const stubs: Stub[] = [];
let observed = '';
let release = '';

beforeAll(async () => {
  [observed, release] = await Promise.all([compiledTestBinary({ ...sandbox.overrides, outputRewriteObserved: true }), compiledTestBinary(sandbox.overrides)]).then((b) => b.map((x) => x.file));
}, 240_000);
afterAll(() => { for (const s of stubs) s.stop(); rmSync(sandbox.dir, { recursive: true, force: true }); });

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const randomFrom = (alphabet: string, n: number) => [...crypto.randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join('');
const fakeStripeKey = () => ['sk', 'live', randomFrom(ALNUM, 24)].join('_');

function tokenFor(text: string, value: string): string {
  const f = scanString(text, BUILTIN_DETECTORS).findings.find((x) => x.cls === 'secret' && text.slice(x.valueStart ?? x.start, x.valueEnd ?? x.end) === value);
  if (!f) throw new Error('the fixture secret is not detected');
  return fingerprintToken(f.detector, fingerprintSecret(TEST_FINGERPRINT_KEY, f.detector, value));
}
const sha = (s: string) => crypto.createHash('sha256').update(s).digest('hex');
const profile = (fields: Record<string, unknown> = {}): LocalProfile => {
  const p = parseLocalProfile(testLocalProfile(TENANT, fields), { tenant: TENANT, agentId: AGENT_ID });
  if (!p.ok) throw new Error(p.reason);
  return p.profile;
};
function seedProfile(fields: Record<string, unknown> = {}): void {
  mkdirSync(keysDir, { recursive: true, mode: 0o700 });
  chmodSync(keysDir, 0o700);
  writeFileSync(profileFile, JSON.stringify({ fetchedAt: Date.now(), profile: testLocalProfile(TENANT, fields) }), { mode: 0o600 });
  chmodSync(profileFile, 0o600);
}
const recorded = (): StubHandler => () => json(decision({ outcome: 'allow', reason: 'Govern Agents: recorded' }));
const stub = (handler: StubHandler = recorded()): Stub => {
  const s = startStub(handler, { publicKey: sandbox.publicKey });
  stubs.push(s);
  return s;
};
const run = (bin: string, stdin: unknown, runtime = 'claude-code'): Promise<Spawned> => spawnHook([bin, 'hook', runtime, '--timeout', '10'], JSON.stringify(stdin), { cwd: sandbox.dir });
/** The Cursor version the capabilities record has an entry for (the adapters match the version exactly). */
const CURSOR_RECORDED_VERSION = Object.keys((CAPABILITIES as unknown as { runtimes: Record<string, { versions: Record<string, unknown> }> }).runtimes.cursor!.versions)[0]!;
const common = { session_id: 'sess-out', transcript_path: '~/.claude/projects/fixture/t.jsonl', cwd: '/workspace/fixture', permission_mode: 'default' };
const bashPost = (stdout: string) => ({ ...common, hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'cat config/app.env', description: 'read config' }, tool_response: { stdout, stderr: '', interrupted: false, isImage: false }, tool_use_id: 'toolu_out' });

// ---------------------------------------------------------------------------
// In process
// ---------------------------------------------------------------------------

describe('scrubOutput and the payload rewrites (in process)', () => {
  it('redacts secrets to their tokens and other classes by their action, keeping the shape; reports classes, fingerprints and a hash', () => {
    const secret = fakeStripeKey();
    const value = { stdout: `KEY=${secret}\nmail jane.doe@example.com`, stderr: '', interrupted: false, isImage: false };
    const r = scrubOutput(value, profile({ actions: { secret: { onRequest: 'deny', onResponse: 'redact' }, pii: { onRequest: 'flag', onResponse: 'redact' } } }));
    if (!r.ok) throw new Error(r.reason);
    const token = tokenFor(value.stdout, secret);
    expect(r.value).toEqual({ stdout: `KEY=${token}\nmail [REDACTED:pii]`, stderr: '', interrupted: false, isImage: false });
    expect(r).toMatchObject({ changed: true, classes: ['pii', 'secret'], fingerprints: [token], action: 'redact', redactions: 2, limitExceeded: false, sha256: sha(JSON.stringify(value)), bytes: Buffer.byteLength(JSON.stringify(value)) });
    // PII flagged (the default) stays; nothing changed
    const flagged = scrubOutput({ stdout: 'mail jane.doe@example.com' }, profile({ actions: {} }));
    expect(flagged).toMatchObject({ ok: true, changed: false, classes: ['pii'], action: 'flag', fingerprints: [] });
    // nothing found: unchanged, allow
    expect(scrubOutput('all good', profile())).toMatchObject({ ok: true, changed: false, classes: [], action: 'allow', value: 'all good' });
  });

  it('block withholds every string in the shape; past the scan limit the tail is masked when secrets redact', () => {
    const secret = fakeStripeKey();
    const r = scrubOutput({ stdout: `KEY=${secret}`, exit: 0 }, profile({ actions: { secret: { onRequest: 'deny', onResponse: 'block' } } }));
    expect(r).toMatchObject({ ok: true, changed: true, action: 'block', value: { stdout: withheldNotice(['secret']), exit: 0 } });
    // a JSON string (Cursor's tool_output) keeps being a JSON string
    const s = scrubOutput(JSON.stringify({ content: [{ type: 'text', text: `KEY=${secret}` }] }), profile({ actions: { secret: { onRequest: 'deny', onResponse: 'block' } } }));
    expect(s.ok && JSON.parse(s.value as string)).toEqual({ content: [{ type: 'text', text: withheldNotice(['secret']) }] });
    const big = scrubOutput({ stdout: `${'x'.repeat(SCAN_LIMIT + 10)}` }, profile());
    expect(big).toMatchObject({ ok: true, limitExceeded: true, action: 'redact', changed: true });
    expect(big.ok && (big.value as { stdout: string }).stdout.endsWith('[UNSCANNED]')).toBe(true);
    // a tenant detector that does not compile is a failure (the hook denies, as the local scan does)
    expect(scrubOutput('x', profile({ detectors: [{ id: 'acme-broken', cls: 'pii', kind: 'regex', pattern: '(unclosed' }] }))).toMatchObject({ ok: false });
  });

  it('finds the output per runtime and event, and builds the rewrite only where the runtime has a field for it', () => {
    const secret = fakeStripeKey();
    expect(outputFieldOf(bashPost('x'), { dialect: 'claude', eventName: 'PostToolUse', phase: 'post' })).toEqual({ key: 'tool_response', encoding: 'value' });
    expect(outputFieldOf({ error: 'x' }, { dialect: 'claude', eventName: 'PostToolUseFailure', phase: 'post' })).toBeNull();
    expect(outputFieldOf({ tool_output: '{}' }, { dialect: 'cursor', eventName: 'postToolUse', phase: 'post' })).toEqual({ key: 'tool_output', encoding: 'json-string' });
    expect(outputFieldOf({ output: 'x' }, { dialect: 'cursor', eventName: 'afterShellExecution', phase: 'post' })).toEqual({ key: 'output', encoding: 'text' });
    expect(outputFieldOf({ result_json: '{}' }, { dialect: 'cursor', eventName: 'afterMCPExecution', phase: 'post' })).toEqual({ key: 'result_json', encoding: 'json-string' });
    expect(outputFieldOf({ edits: [] }, { dialect: 'cursor', eventName: 'afterFileEdit', phase: 'post' })).toEqual({ key: 'edits', encoding: 'value' });
    expect(outputFieldOf({ tool_response: {} }, { dialect: 'claude', eventName: 'PreToolUse', phase: 'pre' })).toBeNull();
    // Claude Code: the rewrite is the redacted output; the payload loses the output and gains the summary
    const p = minimisePostEvent(bashPost(`KEY=${secret}`), { dialect: 'claude', eventName: 'PostToolUse', phase: 'post', family: 'shell' }, profile());
    if (!p.ok) throw new Error(p.reason);
    expect(p.payload.tool_response).toBeUndefined();
    expect(p.payload.swayantra_output).toMatchObject({ v: 1, classes: ['secret'], action: 'redact', redactions: 1 });
    expect(JSON.stringify(p.payload)).not.toContain(secret);
    expect((p.updatedOutput as { stdout: string }).stdout).toBe(`KEY=${tokenFor(`KEY=${secret}`, secret)}`);
    // Cursor: an object for an MCP tool on postToolUse, nothing for a shell tool or afterShellExecution
    const mcp = { hook_event_name: 'postToolUse', conversation_id: 'c', tool_name: 'MCP:get_doc', tool_input: '{}', tool_output: JSON.stringify({ content: [{ type: 'text', text: `KEY=${secret}` }] }) };
    const m = minimisePostEvent(mcp, { dialect: 'cursor', eventName: 'postToolUse', phase: 'post', family: 'mcp' }, profile());
    expect(m.ok && (m.updatedOutput as { content: Array<{ text: string }> }).content[0]!.text).toContain('⟦secret:');
    const sh = minimisePostEvent({ hook_event_name: 'afterShellExecution', command: 'cat x', output: `KEY=${secret}` }, { dialect: 'cursor', eventName: 'afterShellExecution', phase: 'post', family: 'shell' }, profile());
    expect(sh.ok && sh.updatedOutput).toBeUndefined();
    expect(sh.ok && sh.payload.output).toBeUndefined();
    // no profile (offline before the first one): the defaults, and no fingerprints (no key)
    const off = minimisePostEvent(bashPost(`KEY=${secret}`), { dialect: 'claude', eventName: 'PostToolUse', phase: 'post', family: 'shell' }, null);
    expect(off.ok && (off.updatedOutput as { stdout: string }).stdout).toMatch(/^KEY=\[REDACTED:secret:/);
  });

  it('a prompt goes as its tokens; an excerpt only when blocked and opted in, at most 512 characters, other classes masked', () => {
    const token = fingerprintToken('secret.stripe-live-key', 'ab'.repeat(12));
    const original = { hook_event_name: 'UserPromptSubmit', prompt: 'x' };
    const scanned = { hook_event_name: 'UserPromptSubmit', prompt: `${'a '.repeat(400)}deploy with ${token} and mail jane.doe@example.com ${'b '.repeat(400)}` };
    const plain = minimisePromptEvent(scanned, { ...original, prompt: 'p'.repeat(1234) }, { phase: 'prompt' }, profile());
    expect(plain.prompt).toBe(token);
    expect(plain.swayantra_prompt).toEqual({ v: 1, length: 1234, fingerprints: [token], localVerdict: 'block', excerpt: false });
    const withExcerpt = minimisePromptEvent(scanned, original, { phase: 'prompt' }, profile({ promptExcerptOnBlock: true }));
    const text = withExcerpt.prompt as string;
    expect(text).toContain(`deploy with ${token} and mail [REDACTED:pii]`);
    expect(text.startsWith('…') && text.endsWith('…')).toBe(true);
    expect(text.length).toBeLessThanOrEqual(PROMPT_EXCERPT_CHARS + 2 + 40);
    expect(withExcerpt.swayantra_prompt).toMatchObject({ localVerdict: 'block', excerpt: true });
    // nothing found: the prompt is sent empty, verdict pass, and no excerpt even when opted in
    const clean = minimisePromptEvent({ prompt: 'refactor the parser' }, { prompt: 'refactor the parser' }, { phase: 'prompt' }, profile({ promptExcerptOnBlock: true }));
    expect(clean).toEqual({ prompt: '', swayantra_prompt: { v: 1, length: 19, fingerprints: [], localVerdict: 'pass', excerpt: false } });
    // any other event is untouched
    const pre = { tool_input: { command: 'ls' } };
    expect(minimisePromptEvent(pre, pre, { phase: 'pre' }, profile())).toBe(pre);
  });

  it('the observed-rewrite record marks every output rewrite field as observed and leaves the committed one alone', () => {
    const rec = withObservedOutputRewrites(CAPABILITIES) as unknown as { runtimes: Record<string, { versions: Record<string, { outputRewrite: Record<string, Record<string, { value: string }>> }> }> };
    const values = Object.values(rec.runtimes).flatMap((r) => Object.values(r.versions).flatMap((v) => Object.values(v.outputRewrite ?? {}).flatMap((f) => Object.values(f).map((o) => o.value))));
    expect(values.length).toBeGreaterThan(0);
    expect(new Set(values)).toEqual(new Set(['blocks']));
    const committed = CAPABILITIES as unknown as typeof rec;
    expect(committed.runtimes['claude-code']!.versions[Object.keys(committed.runtimes['claude-code']!.versions)[0]!]!.outputRewrite.shell!.updatedToolOutput!.value).not.toBe('blocks');
  });
});

// ---------------------------------------------------------------------------
// The compiled binary
// ---------------------------------------------------------------------------

describe('offline with no local profile: the offline log keeps no prompt text and no output', () => {
  it('a prompt is its length and local verdict; a post event loses its output; other events are kept', () => {
    const typed = 'please deploy; the customer list is ACME-CUST-7f3a9b2c and the token is ' + ['sk', 'live', 'Zq8RkV2mXy7Lw3Pn9Tb4Hs6D'].join('_');
    const prompt = claudeCodeHooksV2.toEvent({ hook_event_name: 'UserPromptSubmit', session_id: 's1', cwd: '/w', prompt: typed })!;
    const logged = offlineEventWithoutProfile(prompt);
    expect(logged.args).toEqual({ prompt: '', swayantra_prompt: { v: 1, length: typed.length, fingerprints: [], localVerdict: 'block', excerpt: false } });
    const entry = JSON.stringify(decisionAfter(`log_${'0'.repeat(32)}`, { event: logged, verdict: { allow: false, reason: 'offline deny' }, held: { state: 'missing' }, transportReason: 'unreachable' } as never));
    expect(entry).not.toContain('ACME-CUST');
    expect(entry).not.toContain('deploy');
    expect(offlineEventWithoutProfile(claudeCodeHooksV2.toEvent({ hook_event_name: 'UserPromptSubmit', session_id: 's1', cwd: '/w', prompt: 'add tests' })!).args).toMatchObject({ prompt: '', swayantra_prompt: { length: 9, localVerdict: 'pass' } });
    const post = claudeCodeHooksV2.toEvent({ hook_event_name: 'PostToolUse', session_id: 's1', cwd: '/w', tool_name: 'Read', tool_input: { file_path: '/w/a.txt' }, tool_response: { content: 'customer ACME-CUST-7f3a9b2c' } })!;
    expect(post.response).toBeDefined();
    const loggedPost = offlineEventWithoutProfile(post);
    expect(loggedPost.response).toBeUndefined();
    expect(JSON.stringify(loggedPost)).not.toContain('ACME-CUST');
    const pre = claudeCodeHooksV2.toEvent({ hook_event_name: 'PreToolUse', session_id: 's1', cwd: '/w', tool_name: 'Bash', tool_input: { command: 'ls' } })!;
    expect(offlineEventWithoutProfile(pre)).toBe(pre);
  });
});

describe('the compiled hook scrubs tool output and minimises prompts', () => {
  it('Claude Code PostToolUse: the runtime receives the redacted output; the control plane only classes, fingerprints and a hash', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const stdout = `STRIPE_SECRET_KEY=${secret}\nPORT=8080\n`;
    const payload = bashPost(stdout);
    const r = await run(observed, payload);
    expect(r.code).toBe(0);
    const token = tokenFor(stdout, secret);
    const out = JSON.parse(r.stdout) as { hookSpecificOutput: { hookEventName: string; updatedToolOutput: unknown } };
    expect(out).toEqual({ hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: { stdout: stdout.replace(secret, token), stderr: '', interrupted: false, isImage: false } } });
    expect(claudeCodeOutputProblems('PostToolUse', r.stdout)).toEqual([]);
    expect(r.stdout).not.toContain(secret);
    expect(s.requests).toHaveLength(1);
    const sent = s.requests[0]!;
    expect(sent.body).not.toContain(secret);
    expect(sent.body).not.toContain('PORT=8080');
    expect(sent.json!.tool_response).toBeUndefined();
    expect(sent.json!.swayantra_output).toEqual({ v: 1, classes: ['secret'], fingerprints: [token], sha256: sha(JSON.stringify(payload.tool_response)), bytes: Buffer.byteLength(JSON.stringify(payload.tool_response)), action: 'redact', redactions: 1, limitExceeded: false });
  }, 60_000);

  it('with the committed capabilities record the rewrite is not printed (not yet observed), and still no output is sent', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const r = await run(release, bashPost(`KEY=${secret}`));
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toContain('tool-output rewrite is not verified');
    expect(s.requests[0]!.body).not.toContain(secret);
    expect(s.requests[0]!.json!.tool_response).toBeUndefined();
  }, 60_000);

  it('Cursor postToolUse for an MCP tool: updated_mcp_tool_output carries the redacted result', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    const result = { content: [{ type: 'text', text: `the key is ${secret}` }] };
    const payload = { hook_event_name: 'postToolUse', conversation_id: 'conv-out', generation_id: 'gen-out', cursor_version: CURSOR_RECORDED_VERSION, workspace_roots: ['/workspace/fixture'], tool_name: 'MCP:get_doc', tool_input: '{"id":1}', tool_output: JSON.stringify(result), tool_use_id: 'cursor-out', cwd: '/workspace/fixture' };
    const r = await run(observed, payload, 'cursor');
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout) as { updated_mcp_tool_output: { content: Array<{ text: string }> } };
    expect(out.updated_mcp_tool_output.content[0]!.text).toBe(`the key is ${tokenFor(result.content[0]!.text, secret)}`);
    expect(s.requests[0]!.body).not.toContain(secret);
    expect(s.requests[0]!.json!.tool_output).toBeUndefined();
    expect(s.requests[0]!.json!.swayantra_output).toMatchObject({ classes: ['secret'] });
  }, 60_000);

  it('the tenant\'s block response action withholds the output', async () => {
    seedProfile({ actions: { secret: { onRequest: 'deny', onResponse: 'block' } } });
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const r = await run(observed, bashPost(`KEY=${fakeStripeKey()}\nother lines`));
    const out = JSON.parse(r.stdout) as { hookSpecificOutput: { updatedToolOutput: { stdout: string; stderr: string; interrupted: boolean } } };
    expect(out.hookSpecificOutput.updatedToolOutput).toEqual({ stdout: withheldNotice(['secret']), stderr: withheldNotice(['secret']), interrupted: false, isImage: false } as never);
    expect(s.requests[0]!.json!.swayantra_output).toMatchObject({ action: 'block' });
  }, 60_000);

  it('offline (the control plane unreachable) the output is still scrubbed for the runtime', async () => {
    seedProfile();
    sandbox.writeUserConfig('http://127.0.0.1:9');
    const secret = fakeStripeKey();
    const r = await run(observed, bashPost(`KEY=${secret}`));
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout) as { hookSpecificOutput: { updatedToolOutput: { stdout: string } } };
    expect(out.hookSpecificOutput.updatedToolOutput.stdout).toBe(`KEY=${tokenFor(`KEY=${secret}`, secret)}`);
  }, 60_000);

  it('a prompt with a secret goes as its token only; the excerpt only when opted in; the control plane\'s deny blocks it', async () => {
    const secret = fakeStripeKey();
    const text = `please deploy with ${secret} to staging`;
    const token = tokenFor(text, secret);
    const deny: StubHandler = (req) => json(decision(String(req.json?.prompt ?? '').includes('⟦secret:') ? { outcome: 'deny', reason: 'denied: a secret (secret.stripe-live-key) was found in the prompt' } : { outcome: 'allow' }));
    seedProfile();
    const s = stub(deny);
    sandbox.writeUserConfig(s.url);
    const r = await run(observed, { ...common, hook_event_name: 'UserPromptSubmit', prompt: text });
    expect(r.code).toBe(2);
    expect(JSON.parse(r.stdout)).toMatchObject({ decision: 'block' });
    expect(s.requests[0]!.json!.prompt).toBe(token);
    expect(s.requests[0]!.json!.swayantra_prompt).toEqual({ v: 1, length: text.length, fingerprints: [token], localVerdict: 'block', excerpt: false });
    expect(s.requests[0]!.body).not.toContain('staging');
    // opted in: a redacted excerpt with the words around the secret
    seedProfile({ promptExcerptOnBlock: true });
    const s2 = stub(deny);
    sandbox.writeUserConfig(s2.url);
    expect((await run(observed, { ...common, hook_event_name: 'UserPromptSubmit', prompt: text })).code).toBe(2);
    expect(s2.requests[0]!.json!.prompt).toBe(text.replace(secret, token));
    expect(s2.requests[0]!.body).not.toContain(secret);
    // a clean prompt is sent empty and allowed
    seedProfile();
    const s3 = stub(deny);
    sandbox.writeUserConfig(s3.url);
    const ok = await run(observed, { ...common, hook_event_name: 'UserPromptSubmit', prompt: 'refactor the parser and add tests' });
    expect([ok.code, ok.stdout]).toEqual([0, '']);
    expect(s3.requests[0]!.json!.prompt).toBe('');
    expect(s3.requests[0]!.body).not.toContain('refactor');
  }, 60_000);
});

// ---------------------------------------------------------------------------
// 2b.3: Copilot's modifiedResult
// ---------------------------------------------------------------------------

/** A documented Copilot CLI post payload (PascalCase `PostToolUse:Bash` or camelCase `postToolUse:bash`) with its result text replaced. */
function copilotPost(label: 'PostToolUse:Bash' | 'postToolUse:bash', text: string): Record<string, unknown> {
  const doc = structuredClone(COPILOT_CLI_DOCUMENTED[label]!) as Record<string, unknown>;
  if (label === 'PostToolUse:Bash') doc.tool_result = { result_type: 'success', text_result_for_llm: text };
  else doc.toolResult = { resultType: 'success', textResultForLlm: text };
  return doc;
}

describe('Copilot tool output (2b.3, in process)', () => {
  it('both dialects: the result is scrubbed; PascalCase loses tool_result, camelCase keeps toolResult for the allowlist to hash', () => {
    const secret = fakeStripeKey();
    const text = `STRIPE_SECRET_KEY=${secret}`;
    const pascal = copilotPost('PostToolUse:Bash', text);
    const camel = copilotPost('postToolUse:bash', text);
    const ev = (p: Record<string, unknown>) => copilotCliHooks.toEvent(p)!;
    expect(outputFieldOf(pascal, ev(pascal))).toEqual({ key: 'tool_result', encoding: 'value' });
    expect(outputFieldOf(camel, ev(camel))).toEqual({ key: 'toolResult', encoding: 'value', keep: true });
    const token = tokenFor(text, secret);
    const p = minimisePostEvent(pascal, ev(pascal), profile());
    const c = minimisePostEvent(camel, ev(camel), profile());
    if (!p.ok || !c.ok) throw new Error('scrub failed');
    expect(p.payload.tool_result).toBeUndefined();
    expect(p.updatedOutput).toEqual({ result_type: 'success', text_result_for_llm: `STRIPE_SECRET_KEY=${token}` });
    expect(c.payload.toolResult).toEqual(camel.toolResult);
    expect(c.updatedOutput).toEqual({ resultType: 'success', textResultForLlm: `STRIPE_SECRET_KEY=${token}` });
    for (const m of [p, c]) expect(m.payload.swayantra_output).toMatchObject({ v: 1, classes: ['secret'], fingerprints: [token], action: 'redact', redactions: 1 });
    // The adapter prints the redacted text as modifiedResult where the record observes it working, and nothing where it does not.
    const allow: HookDecisionV2 = { outcome: 'allow', reason: '', decisionId: 'd', approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null };
    const observedAdapter = createCopilotCliHooks({ capabilities: withObservedOutputRewrites(CAPABILITIES) });
    for (const [m, payload] of [[p, pascal], [c, camel]] as const) {
      const out = observedAdapter.toOutput({ ...allow, updatedOutput: m.updatedOutput }, ev(payload));
      expect(out).toEqual({ stdout: JSON.stringify({ modifiedResult: { resultType: 'success', textResultForLlm: `STRIPE_SECRET_KEY=${token}` } }), stderr: '', exitCode: 0 });
      expect(copilotCliHooks.toOutput({ ...allow, updatedOutput: m.updatedOutput }, ev(payload)).stdout).toBe('');
    }
    // A clean result changes nothing, so no rewrite.
    const clean = minimisePostEvent(copilotPost('postToolUse:bash', 'nothing to commit'), ev(camel), profile());
    expect(clean.ok && clean.updatedOutput).toBeUndefined();
  });
});

describe('the compiled hook returns Copilot\'s modifiedResult (2b.3)', () => {
  for (const label of ['PostToolUse:Bash', 'postToolUse:bash'] as const) {
    it(`${label}: modifiedResult carries the locally redacted result; the control plane receives only classes, fingerprints and a hash`, async () => {
      seedProfile();
      const s = stub();
      sandbox.writeUserConfig(s.url);
      const secret = fakeStripeKey();
      const text = `STRIPE_SECRET_KEY=${secret}\nPORT=8080\n`;
      const payload = copilotPost(label, text);
      const result = label === 'PostToolUse:Bash' ? payload.tool_result : payload.toolResult;
      const r = await run(observed, payload, 'copilot-cli');
      expect(r.code).toBe(0);
      const token = tokenFor(text, secret);
      expect(JSON.parse(r.stdout)).toEqual({ modifiedResult: { resultType: 'success', textResultForLlm: text.replace(secret, token) } });
      expect(copilotCliOutputProblems(label.split(':')[0]!, r.stdout)).toEqual([]);
      expect(r.stdout).not.toContain(secret);
      expect(s.requests).toHaveLength(1);
      const sent = s.requests[0]!;
      expect(sent.path).toBe(`/t/${TENANT}/hooks/copilot-cli`);
      expect(sent.body).not.toContain(secret);
      expect(sent.body).not.toContain('PORT=8080');
      expect(sent.json!.tool_result).toBeUndefined();
      expect(sent.json!.swayantra_output).toEqual({ v: 1, classes: ['secret'], fingerprints: [token], sha256: sha(JSON.stringify(result)), bytes: Buffer.byteLength(JSON.stringify(result)), action: 'redact', redactions: 1, limitExceeded: false });
      if (label === 'postToolUse:bash') {
        // camelCase names no event: its result goes only as the allowlist's hash summary, which marks the post on the server.
        expect(isWireContentSummary(sent.json!.toolResult)).toBe(true);
        expect((sent.json!.toolResult as WireContentSummary).excerpts).toBeUndefined();
      } else expect(sent.json!.toolResult).toBeUndefined();
    }, 60_000);
  }

  it('with the committed capabilities record modifiedResult is not printed (not yet observed), and still no output is sent', async () => {
    seedProfile();
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const secret = fakeStripeKey();
    for (const label of ['PostToolUse:Bash', 'postToolUse:bash'] as const) {
      const before = s.requests.length;
      const r = await run(release, copilotPost(label, `KEY=${secret}`), 'copilot-cli');
      expect([r.code, r.stdout]).toEqual([0, '']);
      expect(r.stderr).toContain('tool-output rewrite (modifiedResult) is not verified');
      expect(s.requests[before]!.body).not.toContain(secret);
      expect(s.requests[before]!.json!.swayantra_output).toMatchObject({ classes: ['secret'] });
    }
  }, 60_000);

  it('offline (the control plane unreachable) Copilot\'s result is still scrubbed for the runtime', async () => {
    seedProfile();
    sandbox.writeUserConfig('http://127.0.0.1:9');
    const secret = fakeStripeKey();
    const r = await run(observed, copilotPost('postToolUse:bash', `KEY=${secret}`), 'copilot-cli');
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({ modifiedResult: { resultType: 'success', textResultForLlm: `KEY=${tokenFor(`KEY=${secret}`, secret)}` } });
  }, 60_000);
});

// ---------------------------------------------------------------------------
// Fixture contexts in the file-read scrubbing
// ---------------------------------------------------------------------------

const fakeSandboxKey = () => ['sk', 'test', randomFrom(ALNUM, 24)].join('_');
const readPost = (filePath: string, content: string) => ({ ...common, hook_event_name: 'PostToolUse', tool_name: 'Read', tool_input: { file_path: filePath }, tool_response: { type: 'text', file: { filePath, content, numLines: 1, startLine: 1, totalLines: 1 } }, tool_use_id: 'toolu_read' });
const FIXTURES = ['**/test/fixtures/**', '.env.example'];

describe('Fixture contexts leave sandbox and public secrets visible in a file read from them (in process)', () => {
  it('a sandbox key read from a fixture file stays as it is; a live key beside it is still redacted; elsewhere both are', () => {
    const sandboxKey = fakeSandboxKey();
    const live = fakeStripeKey();
    const p = profile({ fixtureContexts: FIXTURES });
    const only = scrubOutput({ content: `KEY=${sandboxKey}` }, p, { fixtureContext: FIXTURES[0] });
    if (!only.ok) throw new Error(only.reason);
    expect(only).toMatchObject({ changed: false, action: 'flag', classes: ['secret'], fixtureExempted: 1, fixtureContext: FIXTURES[0], value: { content: `KEY=${sandboxKey}` } });
    // Detection is unchanged: its fingerprint is still in the summary.
    expect(only.fingerprints).toEqual([tokenFor(`KEY=${sandboxKey}`, sandboxKey)]);
    const both = scrubOutput({ content: `A=${sandboxKey}\nB=${live}` }, p, { fixtureContext: FIXTURES[0] });
    if (!both.ok) throw new Error(both.reason);
    expect(both.action).toBe('redact');
    expect((both.value as { content: string }).content).toBe(`A=${sandboxKey}\nB=${tokenFor(`B=${live}`, live)}`);
    expect(both.fixtureExempted).toBe(1);
    const outside = scrubOutput({ content: `KEY=${sandboxKey}` }, p, { fixtureContext: null });
    expect(outside).toMatchObject({ ok: true, changed: true, action: 'redact', fixtureExempted: 0, fixtureContext: null });
    // A live key alone under a fixture context is redacted as before.
    expect(scrubOutput({ content: `KEY=${live}` }, p, { fixtureContext: FIXTURES[0] })).toMatchObject({ ok: true, changed: true, action: 'redact', fixtureExempted: 0 });
    // block: a stricter secret beside it withholds everything, and nothing counts as left visible.
    expect(scrubOutput({ content: `A=${sandboxKey}\nB=${live}` }, profile({ fixtureContexts: FIXTURES, actions: { secret: { onRequest: 'deny', onResponse: 'block' } } }), { fixtureContext: FIXTURES[0] })).toMatchObject({ ok: true, action: 'block', fixtureExempted: 0 });
  });

  it('minimisePostEvent: only a file-read post event, with its one target inside a fixture glob; the summary says how many and which glob', () => {
    const sandboxKey = fakeSandboxKey();
    const p = profile({ fixtureContexts: FIXTURES });
    const ev = (filePath: string, family: 'file.read' | 'shell' = 'file.read') => ({ dialect: 'claude' as const, eventName: 'PostToolUse', phase: 'post' as const, family, args: { file_path: filePath }, cwd: '/workspace/fixture' });
    const fixture = minimisePostEvent(readPost('/workspace/fixture/test/fixtures/stripe.json', `KEY=${sandboxKey}`), ev('/workspace/fixture/test/fixtures/stripe.json'), p);
    if (!fixture.ok) throw new Error(fixture.reason);
    expect(fixture.updatedOutput).toBeUndefined();
    expect(fixture.payload.swayantra_output).toMatchObject({ action: 'flag', fixtureExempted: 1, fixtureContext: '**/test/fixtures/**' });
    expect(JSON.stringify(fixture.payload)).not.toContain(sandboxKey);
    const elsewhere = minimisePostEvent(readPost('/workspace/fixture/src/config.ts', `KEY=${sandboxKey}`), ev('/workspace/fixture/src/config.ts'), p);
    expect(elsewhere.ok && (elsewhere.payload.swayantra_output as Record<string, unknown>).fixtureExempted).toBeUndefined();
    expect(elsewhere.ok && JSON.stringify(elsewhere.updatedOutput)).not.toContain(sandboxKey);
    // A path that climbs out of the fixture directory is not a fixture.
    const climbs = minimisePostEvent(readPost('/workspace/fixture/test/fixtures/../../src/a.ts', `KEY=${sandboxKey}`), ev('/workspace/fixture/test/fixtures/../../src/a.ts'), p);
    expect(climbs.ok && JSON.stringify(climbs.updatedOutput)).not.toContain(sandboxKey);
    // Not a file read: the glob does not apply.
    const shell = minimisePostEvent(bashPost(`KEY=${sandboxKey}`), { ...ev('/workspace/fixture/test/fixtures/x', 'shell') }, p);
    expect(shell.ok && JSON.stringify(shell.updatedOutput)).not.toContain(sandboxKey);
  });

  it('the local profile keeps valid fixture globs only (an invalid one is the strict side to drop)', () => {
    expect(profile({ fixtureContexts: ['**/test/fixtures/**', '/etc/**', 7, '../up', '.env.example'] }).fixtureContexts).toEqual(['**/test/fixtures/**', '.env.example']);
    expect(parseLocalProfile(testLocalProfile(TENANT, { fixtureContexts: 'nope' }), { tenant: TENANT, agentId: AGENT_ID }).ok).toBe(false);
  });
});

describe('the compiled hook applies the fixture contexts to a file read', () => {
  it('Claude Code Read of a fixture file: nothing rewritten; the control plane gets the count and the glob, never the value', async () => {
    seedProfile({ fixtureContexts: FIXTURES });
    const s = stub();
    sandbox.writeUserConfig(s.url);
    const sandboxKey = fakeSandboxKey();
    const fixture = await run(observed, readPost('/workspace/fixture/test/fixtures/stripe.json', `STRIPE_KEY=${sandboxKey}`));
    expect(fixture.code).toBe(0);
    expect(fixture.stdout).not.toContain('updatedToolOutput');
    expect(s.requests).toHaveLength(1);
    expect(s.requests[0]!.body).not.toContain(sandboxKey);
    expect(s.requests[0]!.json!.swayantra_output).toMatchObject({ action: 'flag', fixtureExempted: 1, fixtureContext: '**/test/fixtures/**' });
    // The same file outside the fixtures is redacted for the runtime.
    const other = await run(observed, readPost('/workspace/fixture/src/stripe.json', `STRIPE_KEY=${sandboxKey}`));
    expect(other.code).toBe(0);
    const out = JSON.parse(other.stdout) as { hookSpecificOutput: { updatedToolOutput: { file: { content: string } } } };
    expect(out.hookSpecificOutput.updatedToolOutput.file.content).not.toContain(sandboxKey);
    expect(s.requests[1]!.json!.swayantra_output).not.toHaveProperty('fixtureExempted');
  }, 60_000);
});

// ---------------------------------------------------------------------------
// Review of 2b.3: a refusal after the scrub still hands over the redacted output
// ---------------------------------------------------------------------------

describe('a post event the control plane does not answer still gets the redacted output (review of 2b.3, in process)', () => {
  /** The local profile is served; the POST answers HTTP `post`, or never (`'hang'`, so the hook's own deadline answers). */
  const cpFetch = (post: number | 'hang'): NonNullable<HookDeps['fetch']> => async (_url, init) => {
    if (init.method === 'GET') return { status: 200, headers: new Headers({ 'content-type': 'application/json' }), text: async () => JSON.stringify(testLocalProfile()) };
    if (post === 'hang') return new Promise(() => {});
    return { status: post, headers: new Headers({ 'content-type': 'application/problem+json' }), text: async () => JSON.stringify({ title: 'unavailable' }) };
  };
  const io = (stdin: string): HookIo => {
    const t0 = performance.now();
    return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - t0, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
  };
  async function inProcess(runtime: 'claude-code' | 'copilot-cli', payload: unknown, post: number | 'hang', timeout = '10') {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-post-refuse-'));
    try {
      const deps: Partial<HookDeps> = {
        capabilities: withObservedOutputRewrites(CAPABILITIES),
        loadConfig: () => ({ ok: true, config: sandbox.config('https://cp.example.invalid', { stateDir: dir }) }),
        readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
        notifier: { notify: () => {} },
        fetch: cpFetch(post),
      };
      return await runHook([runtime, '--timeout', timeout], io(JSON.stringify(payload)), deps);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  for (const [label, post, timeout, reason] of [['HTTP 503', 503, '10', 'HTTP 503'], ['HTTP 429', 429, '10', 'HTTP 429'], ["the hook's deadline", 'hang', '1', NO_ANSWER_REASON]] as const) {
    it(`Copilot postToolUse (observed record), ${label}: modifiedResult carries the redacted result, exit 0, the reason on stderr`, async () => {
      const secret = fakeStripeKey();
      const text = `KEY=${secret}`;
      const r = await inProcess('copilot-cli', copilotPost('postToolUse:bash', text), post, timeout);
      expect(r.exitCode).toBe(0);
      expect(JSON.parse(r.stdout)).toEqual({ modifiedResult: { resultType: 'success', textResultForLlm: `KEY=${tokenFor(text, secret)}` } });
      expect(copilotCliOutputProblems('postToolUse', r.stdout)).toEqual([]);
      expect(r.stdout + r.stderr).not.toContain(secret);
      expect(r.stderr).toContain(reason);
    }, 30_000);

    it(`Claude Code PostToolUse (observed record), ${label}: updatedToolOutput carries the redacted output, exit 0, the reason on stderr`, async () => {
      const secret = fakeStripeKey();
      const r = await inProcess('claude-code', bashPost(`KEY=${secret}`), post, timeout);
      expect(r.exitCode).toBe(0);
      const out = JSON.parse(r.stdout) as { hookSpecificOutput: { hookEventName: string; updatedToolOutput: { stdout: string } } };
      expect(out.hookSpecificOutput.hookEventName).toBe('PostToolUse');
      expect(out.hookSpecificOutput.updatedToolOutput.stdout).toBe(`KEY=${tokenFor(`KEY=${secret}`, secret)}`);
      expect(claudeCodeOutputProblems('PostToolUse', r.stdout)).toEqual([]);
      expect(r.stdout + r.stderr).not.toContain(secret);
      expect(r.stderr).toContain(reason);
    }, 30_000);
  }

  it('a post event with nothing redacted, and a pre event, are still refused on HTTP 503', async () => {
    const clean = await inProcess('copilot-cli', copilotPost('postToolUse:bash', 'nothing to commit'), 503);
    expect(clean.exitCode).toBe(2);
    expect(clean.stdout).toBe('');
    expect(clean.reason).toContain('HTTP 503');
    const pre = await inProcess('claude-code', { ...common, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' }, tool_use_id: 'toolu_pre' }, 503);
    expect(pre.exitCode).toBe(2);
    expect(pre.reason).toContain('HTTP 503');
  }, 30_000);

  it("Copilot's adapter prints modifiedResult on a post deny or wait that carries a redacted result, and its deny where the record does not let it", () => {
    const secret = fakeStripeKey();
    const text = `KEY=${secret}`;
    const payload = copilotPost('postToolUse:bash', text);
    const ev = copilotCliHooks.toEvent(payload)!;
    const m = minimisePostEvent(payload, ev, profile());
    if (!m.ok) throw new Error('scrub failed');
    const observedAdapter = createCopilotCliHooks({ capabilities: withObservedOutputRewrites(CAPABILITIES) });
    const base: HookDecisionV2 = { outcome: 'deny', reason: 'denied by policy', decisionId: 'd', approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null };
    for (const outcome of ['deny', 'wait'] as const) {
      expect(observedAdapter.toOutput({ ...base, outcome, updatedOutput: m.updatedOutput }, ev)).toEqual({ stdout: JSON.stringify({ modifiedResult: { resultType: 'success', textResultForLlm: `KEY=${tokenFor(text, secret)}` } }), stderr: 'denied by policy', exitCode: 0 });
      // Nothing redacted, or the committed record (modifiedResult not yet observed): the deny as before.
      expect(observedAdapter.toOutput({ ...base, outcome }, ev)).toMatchObject({ stdout: '', exitCode: 2 });
      expect(copilotCliHooks.toOutput({ ...base, outcome, updatedOutput: m.updatedOutput }, ev)).toMatchObject({ stdout: '', exitCode: 2 });
    }
  });
});
