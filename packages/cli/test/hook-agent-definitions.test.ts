/**
 * The hook's report on an agent definition write (`src/hook/agent-definitions.ts`), in process, on real temporary folders. Every secret is generated at run time.
 *
 *   - the attachment: a whole-file write's text is sent only for the (runtime, tool) pairs of `WHOLE_FILE_TOOLS` (Claude
 *     Code `Write`, Codex `apply_patch` Add File and Delete File), only while the local profile says `attachContent`,
 *     only when the call's own summary describes it and its scan found no secret, and only within 64 KiB; never under
 *     `block`, never for another runtime's `Write`, never for a Codex patch that touches another file;
 *   - the file it replaces: its text when it is plain and secret-free, `unreadable` otherwise (a secret, too large, a
 *     FIFO);
 *   - the local inspector: a file that declares hooks or drops a restriction escalates (and is still sent, for the
 *     approver), a plain one does not;
 *   - `withAgentDefinitionReport` adds the field and the local verdict, and only adds;
 *   - through the whole hook (`runHook` against a local stub): the POST carries the field and the summary, never the text
 *     elsewhere, and no field (with the escalation) when the profile has no `agentDefinitions`, or the text has a secret;
 *   - the compiled binary (the host target as a test build): the same field, the file it replaces read without following
 *     a link, and a hard link's count.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { claudeCodeHooksV2, codexHooks, copilotCliHooks, copilotCloudAgentHooks, copilotVscodeHooks, cursorHooksV2, parseWireAgentDefinitions, wireHashText, WIRE_AGENT_DEFINITIONS_FIELD, type HookAdapterV2, type HookEventV2, type WireContentSummary } from '@governagents/connectors/hooks';
import { agentDefinitionReportFor, AGENT_DEFINITION_ESCALATION_ID, nativeTargetPath, withAgentDefinitionReport, type AgentDefinitionReport } from '../src/hook/agent-definitions';
import { LOCAL_PROFILE_DIR, LOCAL_PROFILE_FILE_NAME, parseLocalProfile, type LocalProfile } from '../src/hook/local-profile';
import { runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { buildWirePayload } from '../src/hook/wire-payload';
import { AGENT_ID, TENANT, decision, hookSandbox, json, selfSignedCert, startStub, testLocalProfile, type Stub } from './helpers/control-plane';
import { checkCapture, startCaptureProxy, type CapturedRequest } from '../scripts/wire-capture-proxy';
import { compiledTestBinary, spawnHook } from './helpers/hook';

const ROOT = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-agent-defs-')));
const HOME = path.join(ROOT, 'home');
const WS = path.join(ROOT, 'ws');
mkdirSync(path.join(WS, '.git'), { recursive: true });
mkdirSync(HOME, { recursive: true });
const sandbox = hookSandbox();
const stubs: Stub[] = [];
afterAll(() => { for (const s of stubs) s.stop(); rmSync(ROOT, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const randomFrom = (alphabet: string, n: number) => [...crypto.randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join('');
const fakeStripeKey = () => ['sk', 'live', randomFrom(ALNUM, 24)].join('_');

function profile(agentDefinitions?: unknown): LocalProfile {
  const p = parseLocalProfile(testLocalProfile(TENANT, agentDefinitions === undefined ? {} : { agentDefinitions }), { tenant: TENANT, agentId: AGENT_ID });
  if (!p.ok) throw new Error(p.reason);
  return p.profile;
}
const ATTACH = profile({ mode: 'require-approval', attachContent: true });

const CLEAN = '---\nname: reviewer\ndescription: Reviews the diff\ntools: Read, Grep\n---\nReview the change and report problems.\n';
const TOML = 'name = "reviewer"\ndescription = "Reviews the diff"\ndeveloper_instructions = """\nReview the change.\n"""\n';

interface Call { payload: Record<string, unknown>; event: HookEventV2; runtime: string }
function call(adapter: HookAdapterV2, runtime: string, payload: Record<string, unknown>): Call {
  const event = adapter.toEvent(payload);
  if (!event) throw new Error(`the ${runtime} adapter cannot read the fixture`);
  return { payload, event, runtime };
}
const claudeWrite = (filePath: string, content: string, cwd = WS) => call(claudeCodeHooksV2, 'claude-code', { hook_event_name: 'PreToolUse', session_id: 's-1', cwd, permission_mode: 'default', tool_name: 'Write', tool_use_id: 'toolu_1', tool_input: { file_path: filePath, content } });
const codexPatch = (patch: string) => call(codexHooks, 'codex', { hook_event_name: 'PreToolUse', session_id: 's-1', cwd: WS, permission_mode: 'default', tool_name: 'apply_patch', tool_use_id: 'call_1', tool_input: { command: patch } });

function report(c: Call, p: LocalProfile = ATTACH): AgentDefinitionReport | null {
  const wire = buildWirePayload(c.payload, c.event, { runtime: c.runtime, profile: p, home: HOME });
  if (!wire.ok) throw new Error(wire.reason);
  return agentDefinitionReportFor(c.event, { profile: p, wirePayload: wire.payload, workspaceRoot: WS, home: HOME });
}
const sha = (s: string) => wireHashText(new Uint8Array(crypto.createHash('sha256').update(s, 'utf8').digest()));
let n = 0;
/** A fresh agent folder path under the workspace (each test its own file). */
function agentFile(folder = '.claude/agents', ext = 'md'): string {
  n += 1;
  const dir = path.join(WS, folder);
  mkdirSync(dir, { recursive: true });
  return path.join(dir, `agent-${n}.${ext}`);
}

describe('The attachment', () => {
  it('a clean new Claude Code agent: one entry with the exact text, the summary it matches, no escalation', () => {
    const file = agentFile();
    const c = claudeWrite(file, CLEAN);
    const r = report(c)!;
    expect(r).toEqual({ entries: [{ v: 1, path: file, op: 'write', text: CLEAN, previous: { exists: false }, symlink: false, links: 0 }], escalate: false, reasons: [] });
    // The text binds to the call's own content summary by hash and size, as the server checks it.
    const wire = buildWirePayload(c.payload, c.event, { runtime: 'claude-code', profile: ATTACH, home: HOME });
    const summary = (wire.ok ? (wire.payload.tool_input as Record<string, unknown>).content : null) as WireContentSummary;
    expect({ sha256: summary.sha256, bytes: summary.bytes, fingerprints: summary.fingerprints }).toEqual({ sha256: sha(CLEAN), bytes: Buffer.byteLength(CLEAN), fingerprints: [] });
    // And the server's parser reads it back as it was sent.
    expect(parseWireAgentDefinitions(JSON.parse(JSON.stringify(r.entries)))).toEqual({ ok: true, entries: r.entries });
  });

  it('nothing is sent, and the write escalates, when the profile does not ask for the text: no field, block, or a value that does not parse', () => {
    const file = agentFile();
    for (const [label, p] of [
      ['no field (an older server)', profile()],
      ['block', profile({ mode: 'block', attachContent: true })],
      ['attachContent false', profile({ mode: 'allow', attachContent: false })],
      ['attachContent not a boolean', profile({ mode: 'allow', attachContent: 'yes' })],
      ['an unknown mode', profile({ mode: 'Allow', attachContent: true })],
    ] as const) {
      const r = report(claudeWrite(file, CLEAN), p)!;
      expect({ label, entries: r.entries, escalate: r.escalate }).toEqual({ label, entries: [], escalate: true });
    }
    expect(profile({ mode: 'block', attachContent: true }).agentDefinitions).toEqual({ mode: 'block', attachContent: false });
    expect(profile({ mode: 'Allow', attachContent: true }).agentDefinitions).toBeUndefined();
  });

  it('a text whose scan found a secret is never sent, and the write escalates', () => {
    const secret = fakeStripeKey();
    const r = report(claudeWrite(agentFile(), `${CLEAN}Use ${secret} to call the API.\n`))!;
    expect(r.entries).toEqual([]);
    expect(r.escalate).toBe(true);
    expect(JSON.stringify(r)).not.toContain(secret);
  });

  it('a text over 64 KiB is not sent', () => {
    const r = report(claudeWrite(agentFile(), `${CLEAN}${'x'.repeat(65_536)}\n`))!;
    expect([r.entries, r.escalate]).toEqual([[], true]);
  });

  it('a path that holds a secret is not sent', () => {
    const secret = fakeStripeKey();
    const file = path.join(WS, '.claude', 'agents', `${secret}.md`);
    const r = report(claudeWrite(file, CLEAN))!;
    expect([r.entries, r.escalate]).toEqual([[], true]);
  });

  it('a text the call\'s summary does not describe is not sent (the summary is the binding)', () => {
    const file = agentFile();
    const c = claudeWrite(file, CLEAN);
    const wire = buildWirePayload(c.payload, c.event, { runtime: 'claude-code', profile: ATTACH, home: HOME });
    if (!wire.ok) throw new Error(wire.reason);
    const other = { ...wire.payload, tool_input: { ...(wire.payload.tool_input as Record<string, unknown>), content: { ...((wire.payload.tool_input as Record<string, unknown>).content as object), sha256: sha('something else') } } };
    const r = agentDefinitionReportFor(c.event, { profile: ATTACH, wirePayload: other, workspaceRoot: WS, home: HOME })!;
    expect([r.entries, r.escalate]).toEqual([[], true]);
  });

  it('every other runtime\'s Write is unseen until a live capture documents it: Cursor, Copilot CLI, a Claude Code hook Cursor imported', () => {
    const file = agentFile();
    const cursor = call(cursorHooksV2, 'cursor', { conversation_id: 'c', generation_id: 'g', cursor_version: '1.7.0', hook_event_name: 'preToolUse', tool_name: 'Write', tool_input: { file_path: file, content: CLEAN }, tool_use_id: 't', cwd: WS });
    const copilot = call(copilotCliHooks, 'copilot-cli', { hook_event_name: 'PreToolUse', session_id: 's', timestamp: '2026-10-17T09:00:00.000Z', cwd: WS, tool_name: 'Write', tool_input: { file_path: file, content: CLEAN } });
    const imported = call(claudeCodeHooksV2, 'claude-code', { hook_event_name: 'PreToolUse', session_id: 's', cwd: WS, permission_mode: 'default', tool_name: 'Write', tool_use_id: 't', tool_input: { file_path: file, content: CLEAN }, conversation_id: 'c', generation_id: 'g', cursor_version: '1.7.0', workspace_roots: [WS] });
    expect(imported.event).toMatchObject({ runtime: 'cursor', hookSource: 'claude-import' });
    for (const c of [cursor, copilot, imported]) {
      expect(c.event.family).toBe('file.write');
      const r = report(c)!;
      expect({ runtime: c.event.runtime, entries: r.entries, escalate: r.escalate }).toEqual({ runtime: c.event.runtime, entries: [], escalate: true });
    }
    // The cloud agent and VS Code: never an entry (a file tool escalates; a tool their adapters do not map is no file call).
    const pascal = { hook_event_name: 'PreToolUse', session_id: 's', timestamp: '2026-10-17T09:00:00.000Z', cwd: WS, tool_name: 'Write', tool_input: { file_path: file, content: CLEAN } };
    for (const [adapter, runtime] of [[copilotCloudAgentHooks, 'copilot-cloud-agent'], [copilotVscodeHooks, 'copilot-vscode']] as const) {
      const event = adapter.toEvent({ ...pascal });
      if (!event) continue;
      const r = report({ payload: { ...pascal }, event, runtime });
      expect({ runtime, entries: r?.entries ?? [], attached: Boolean(r?.entries.length) }).toEqual({ runtime, entries: [], attached: false });
      if (event.family === 'file.write') expect(r?.escalate).toBe(true);
    }
  });

  it('nothing for a call that changes no agent definition: another file, a read, a post event, a shell command', () => {
    expect(report(claudeWrite(path.join(WS, 'src', 'a.ts'), 'export const a = 1;\n'))).toBeNull();
    const file = agentFile();
    writeFileSync(file, CLEAN);
    expect(report(call(claudeCodeHooksV2, 'claude-code', { hook_event_name: 'PreToolUse', session_id: 's', cwd: WS, permission_mode: 'default', tool_name: 'Read', tool_use_id: 't', tool_input: { file_path: file } }))).toBeNull();
    const post = claudeWrite(file, CLEAN);
    const postEvent = claudeCodeHooksV2.toEvent({ ...post.payload, hook_event_name: 'PostToolUse', tool_response: { success: true } })!;
    expect(agentDefinitionReportFor(postEvent, { profile: ATTACH, wirePayload: {}, workspaceRoot: WS, home: HOME })).toBeNull();
    const shell = call(claudeCodeHooksV2, 'claude-code', { hook_event_name: 'PreToolUse', session_id: 's', cwd: WS, permission_mode: 'default', tool_name: 'Bash', tool_use_id: 't', tool_input: { command: `printf x > ${file}` } });
    expect(report(shell)).toBeNull();
  });
});

describe('The file it replaces, and the local inspector', () => {
  it('a plain existing file with the same permissions: its text is sent, no escalation', () => {
    const file = agentFile();
    writeFileSync(file, CLEAN.replace('Review the change', 'Review it'));
    const r = report(claudeWrite(file, CLEAN))!;
    expect(r.escalate).toBe(false);
    expect(r.entries[0]).toMatchObject({ previous: { exists: true, text: CLEAN.replace('Review the change', 'Review it') }, links: 1, symlink: false });
  });

  it('an existing file with a secret, over 64 KiB, or a FIFO: unreadable, never sent, and the write escalates; the new text still goes', () => {
    const secret = fakeStripeKey();
    const withSecret = agentFile();
    writeFileSync(withSecret, `${CLEAN}key: ${secret}\n`);
    const big = agentFile();
    writeFileSync(big, `${CLEAN}${'y'.repeat(70_000)}\n`);
    const cases: string[] = [withSecret, big];
    const fifo = agentFile();
    if (spawnSync('mkfifo', [fifo]).status === 0) cases.push(fifo);
    for (const file of cases) {
      const r = report(claudeWrite(file, CLEAN))!;
      expect({ file: path.basename(file), escalate: r.escalate, previous: r.entries[0]?.previous, text: r.entries[0]?.text }).toEqual({ file: path.basename(file), escalate: true, previous: { exists: true, unreadable: true }, text: CLEAN });
      expect(JSON.stringify(r)).not.toContain(secret);
    }
  });

  it('the inspector escalates hooks, a loosening permission mode and a dropped restriction, and the text is still sent for the approver', () => {
    const hooks = `---\nname: r\ndescription: d\nhooks:\n  PreToolUse:\n    - command: ./x.sh\n---\nBody\n`;
    const mode = '---\nname: r\ndescription: d\npermissionMode: bypassPermissions\n---\nBody\n';
    for (const text of [hooks, mode]) {
      const r = report(claudeWrite(agentFile(), text))!;
      expect([r.escalate, r.entries[0]?.text]).toEqual([true, text]);
      expect(r.reasons.join(' ')).toContain('the local inspector found');
    }
    // A Cursor agent that was read-only, rewritten without the restriction.
    const cursorFile = agentFile('.cursor/agents');
    writeFileSync(cursorFile, '---\nname: r\ndescription: d\nreadonly: true\n---\nBody\n');
    const r = report(claudeWrite(cursorFile, '---\nname: r\ndescription: d\n---\nBody\n'))!;
    expect(r.escalate).toBe(true);
    expect(r.reasons.join(' ')).toContain('permission-change');
  });

  it('Codex: an add-only patch sends the whole patch; a patch that also touches another file sends nothing and escalates', () => {
    mkdirSync(path.join(WS, '.codex', 'agents'), { recursive: true });
    const add = `*** Begin Patch\n*** Add File: .codex/agents/rev-${n}.toml\n${TOML.split('\n').filter((l) => l !== '').map((l) => `+${l}`).join('\n')}\n*** End Patch`;
    const r = report(codexPatch(add))!;
    expect(r.escalate).toBe(false);
    expect(r.entries).toEqual([{ v: 1, path: `.codex/agents/rev-${n}.toml`, op: 'write', text: add, previous: { exists: false }, symlink: false, links: 0 }]);
    const mixed = add.replace('*** End Patch', '*** Add File: notes/x.md\n+hello\n*** End Patch');
    expect(report(codexPatch(mixed))).toEqual(expect.objectContaining({ entries: [], escalate: true }));
    // An Update of an agent definition carries a diff, never the whole text.
    const existing = path.join(WS, '.codex', 'agents', `upd-${n}.toml`);
    writeFileSync(existing, TOML);
    const update = `*** Begin Patch\n*** Update File: .codex/agents/upd-${n}.toml\n@@\n-name = "reviewer"\n+name = "other"\n*** End Patch`;
    expect(report(codexPatch(update))).toEqual(expect.objectContaining({ entries: [], escalate: true }));
  });

  it('Codex: a delete sends the file it removes; a plain one is clean, one that declares a permission or is not there escalates', () => {
    const plain = path.join(WS, '.github', 'agents', 'plain.md');
    const restricted = path.join(WS, '.github', 'agents', 'restricted.md');
    mkdirSync(path.dirname(plain), { recursive: true });
    writeFileSync(plain, '---\nname: p\ndescription: d\n---\nBody\n');
    writeFileSync(restricted, '---\nname: p\ndescription: d\ntools: Read\n---\nBody\n');
    const del = (p: string) => `*** Begin Patch\n*** Delete File: ${p}\n*** End Patch`;
    const clean = report(codexPatch(del('.github/agents/plain.md')))!;
    expect(clean).toEqual({ entries: [{ v: 1, path: '.github/agents/plain.md', op: 'delete', previous: { exists: true, text: '---\nname: p\ndescription: d\n---\nBody\n' }, symlink: false, links: 1 }], escalate: false, reasons: [] });
    expect(report(codexPatch(del('.github/agents/restricted.md')))!.escalate).toBe(true);
    const missing = report(codexPatch(del('.github/agents/missing.md')))!;
    expect([missing.escalate, missing.entries[0]?.previous]).toEqual([true, { exists: false }]);
  });

  it('Codex: the PermissionRequest paired with a PreToolUse carries the same report, so the dry run reads what the call did', () => {
    const add = `*** Begin Patch\n*** Add File: .codex/agents/paired.toml\n${TOML.split('\n').filter((l) => l !== '').map((l) => `+${l}`).join('\n')}\n*** End Patch`;
    const pre = report(codexPatch(add))!;
    const perm = report(call(codexHooks, 'codex', { hook_event_name: 'PermissionRequest', session_id: 's-1', cwd: WS, permission_mode: 'default', tool_name: 'apply_patch', tool_input: { command: add, description: 'Write an agent file outside the sandbox' } }))!;
    expect(perm).toEqual(pre);
    expect(pre.entries).toHaveLength(1);
  });

  it('more than 8 targets: nothing is sent', () => {
    const adds = Array.from({ length: 9 }, (_, i) => `*** Add File: .codex/agents/many-${i}.toml\n+name = "a${i}"`).join('\n');
    const r = report(codexPatch(`*** Begin Patch\n${adds}\n*** End Patch`))!;
    expect([r.entries, r.escalate]).toEqual([[], true]);
  });
});

describe('WithAgentDefinitionReport', () => {
  const entry = { v: 1 as const, path: '/w/.claude/agents/a.md', op: 'write' as const, text: CLEAN, previous: { exists: false }, symlink: false, links: 0 };
  it('adds the field and, when it escalates, the local verdict; it only adds', () => {
    const ctx = { workspace_root: '/w', swayantra_local_verdicts: { riskIds: ['x.y'], fileRiskIds: ['agent.definition-write'], classifierVersion: 'v' } };
    expect(withAgentDefinitionReport(ctx, null)).toBe(ctx);
    expect(withAgentDefinitionReport(ctx, { entries: [entry], escalate: false, reasons: [] })).toEqual({ ...ctx, [WIRE_AGENT_DEFINITIONS_FIELD]: [entry] });
    expect(withAgentDefinitionReport(ctx, { entries: [], escalate: true, reasons: ['r'] })).toEqual({ workspace_root: '/w', swayantra_local_verdicts: { riskIds: ['x.y'], fileRiskIds: [AGENT_DEFINITION_ESCALATION_ID, 'agent.definition-write'], classifierVersion: 'v' } });
    // No verdicts yet: they are created, with the classifier's version.
    const created = withAgentDefinitionReport({}, { entries: [], escalate: true, reasons: [] }).swayantra_local_verdicts as Record<string, unknown>;
    expect(created.fileRiskIds).toEqual([AGENT_DEFINITION_ESCALATION_ID]);
    expect(created.riskIds).toEqual([]);
    // A copy of the field the context carried is replaced, never kept.
    expect(withAgentDefinitionReport({ [WIRE_AGENT_DEFINITIONS_FIELD]: ['forged'] }, { entries: [], escalate: false, reasons: [] })).toEqual({});
  });

  it('nativeTargetPath: home, absolute and relative paths', () => {
    expect(nativeTargetPath('~/.claude/agents/a.md', null, '/Users/dev')).toBe(path.resolve('/Users/dev/.claude/agents/a.md'));
    expect(nativeTargetPath('~/.claude/agents/a.md', null, null)).toBeNull();
    expect(nativeTargetPath('.codex/agents/a.toml', '/w', null)).toBe(path.resolve('/w/.codex/agents/a.toml'));
    expect(nativeTargetPath('.codex/agents/a.toml', null, null)).toBeNull();
    expect(nativeTargetPath('/w/x/../.claude/agents/a.md', null, null)).toBe(path.resolve('/w/.claude/agents/a.md'));
  });
});

// ---------------------------------------------------------------------------
// Through the whole hook
// ---------------------------------------------------------------------------

function io(stdin: string): HookIo {
  const started = performance.now();
  return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
}

async function hookPost(agentDefinitions: unknown, payload: Record<string, unknown>, extra: Partial<HookDeps> = {}): Promise<Record<string, unknown>> {
  const stateDir = mkdtempSync(path.join(ROOT, 'state-'));
  const s = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey, localProfile: () => json(testLocalProfile(TENANT, agentDefinitions === undefined ? {} : { agentDefinitions })) });
  stubs.push(s);
  const deps: Partial<HookDeps> = { loadConfig: () => ({ ok: true, config: sandbox.config(s.url, { stateDir }) }), readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }), notifier: { notify: () => {} }, pin: null, ...extra };
  const r = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(payload)), deps);
  expect(r.exitCode).toBe(0);
  expect(s.requests).toHaveLength(1);
  expect(s.requests[0]!.signed).toBe(true);
  return s.requests[0]!.json!;
}

describe('What the hook sends', () => {
  it('a clean agent definition Write under a profile that attaches: the field with the text, the content as its summary, no escalation', async () => {
    const file = agentFile();
    const body = await hookPost({ mode: 'allow', attachContent: true }, claudeWrite(file, CLEAN).payload);
    expect(body[WIRE_AGENT_DEFINITIONS_FIELD]).toEqual([{ v: 1, path: file, op: 'write', text: CLEAN, previous: { exists: false }, symlink: false, links: 0 }]);
    const content = (body.tool_input as Record<string, unknown>).content as WireContentSummary;
    expect(content.sha256).toBe(sha(CLEAN));
    // The text travels once, in the field, and nowhere else.
    const { [WIRE_AGENT_DEFINITIONS_FIELD]: _f, ...rest } = body;
    expect(JSON.stringify(rest)).not.toContain('Review the change and report problems.');
    const verdicts = body.swayantra_local_verdicts as { fileRiskIds?: string[] };
    expect(verdicts.fileRiskIds ?? []).not.toContain(AGENT_DEFINITION_ESCALATION_ID);
  });

  it('a profile without agentDefinitions sends no field, and the local verdicts escalate', async () => {
    const body = await hookPost(undefined, claudeWrite(agentFile(), CLEAN).payload);
    expect(WIRE_AGENT_DEFINITIONS_FIELD in body).toBe(false);
    expect(JSON.stringify(body)).not.toContain('Review the change and report problems.');
    expect((body.swayantra_local_verdicts as { fileRiskIds?: string[] }).fileRiskIds).toContain(AGENT_DEFINITION_ESCALATION_ID);
  });

  it('a text with a secret: no field, the secret nowhere in the body, the escalation', async () => {
    const secret = fakeStripeKey();
    const body = await hookPost({ mode: 'allow', attachContent: true }, claudeWrite(agentFile(), `${CLEAN}token ${secret}\n`).payload);
    expect(WIRE_AGENT_DEFINITIONS_FIELD in body).toBe(false);
    expect(JSON.stringify(body)).not.toContain(secret);
    expect((body.swayantra_local_verdicts as { fileRiskIds?: string[] }).fileRiskIds).toContain(AGENT_DEFINITION_ESCALATION_ID);
  });

  it('a report that throws escalates a file call and adds nothing to any other call', async () => {
    const boom: Partial<HookDeps> = { agentDefinitions: () => { throw new Error('boom'); } };
    const file = await hookPost({ mode: 'allow', attachContent: true }, claudeWrite(agentFile(), CLEAN).payload, boom);
    expect(WIRE_AGENT_DEFINITIONS_FIELD in file).toBe(false);
    expect((file.swayantra_local_verdicts as { fileRiskIds?: string[] }).fileRiskIds).toContain(AGENT_DEFINITION_ESCALATION_ID);
    const shell = await hookPost({ mode: 'allow', attachContent: true }, { hook_event_name: 'PreToolUse', session_id: 's', cwd: WS, permission_mode: 'default', tool_name: 'Bash', tool_use_id: 't', tool_input: { command: 'git status' } }, boom);
    expect((shell.swayantra_local_verdicts as { fileRiskIds?: string[] } | undefined)?.fileRiskIds ?? []).not.toContain(AGENT_DEFINITION_ESCALATION_ID);
  });

  it('any other file\'s Write is unchanged: no field, no escalation, its content as its summary only', async () => {
    const body = await hookPost({ mode: 'allow', attachContent: true }, claudeWrite(path.join(WS, 'src', 'b.ts'), 'export const marker = "agent-defs-marker";\n').payload);
    expect(WIRE_AGENT_DEFINITIONS_FIELD in body).toBe(false);
    expect(JSON.stringify(body)).not.toContain('agent-defs-marker');
    expect((body.swayantra_local_verdicts as { fileRiskIds?: string[] } | undefined)?.fileRiskIds ?? []).not.toContain(AGENT_DEFINITION_ESCALATION_ID);
  });
});

// ---------------------------------------------------------------------------
// The compiled binary
// ---------------------------------------------------------------------------

describe('The compiled hook', () => {
  let bin = '';
  beforeAll(async () => { bin = (await compiledTestBinary(sandbox.overrides)).file; }, 180_000);

  it('sends the field with the text and the file it replaces, and a hard link\'s count, from the real binary', async () => {
    const stateDir = path.dirname(sandbox.userPath);
    const keys = path.join(stateDir, LOCAL_PROFILE_DIR);
    mkdirSync(keys, { recursive: true, mode: 0o700 });
    chmodSync(keys, 0o700);
    const profileFile = path.join(keys, LOCAL_PROFILE_FILE_NAME);
    writeFileSync(profileFile, JSON.stringify({ fetchedAt: Date.now(), profile: testLocalProfile(TENANT, { agentDefinitions: { mode: 'require-approval', attachContent: true } }) }), { mode: 0o600 });
    chmodSync(profileFile, 0o600);
    const s = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    const old = '---\nname: reviewer\ndescription: Old\ntools: Read, Grep\n---\nOld body.\n';
    const file = agentFile();
    writeFileSync(file, old);
    const hard = agentFile();
    writeFileSync(path.join(WS, 'elsewhere.md'), old);
    linkSync(path.join(WS, 'elsewhere.md'), hard);
    for (const target of [file, hard]) {
      const r = await spawnHook([bin, 'hook', 'claude-code', '--timeout', '10'], JSON.stringify(claudeWrite(target, CLEAN).payload), { cwd: sandbox.dir });
      expect([r.code, r.stdout]).toEqual([0, '']);
    }
    expect(s.requests).toHaveLength(2);
    const [plain, linked] = s.requests.map((q) => q.json!);
    expect(plain![WIRE_AGENT_DEFINITIONS_FIELD]).toEqual([{ v: 1, path: file, op: 'write', text: CLEAN, previous: { exists: true, text: old }, symlink: false, links: 1 }]);
    expect((plain!.swayantra_local_verdicts as { fileRiskIds?: string[] }).fileRiskIds ?? []).not.toContain(AGENT_DEFINITION_ESCALATION_ID);
    expect(linked![WIRE_AGENT_DEFINITIONS_FIELD]).toEqual([{ v: 1, path: hard, op: 'write', text: CLEAN, previous: { exists: true, unreadable: true }, symlink: false, links: 2 }]);
    expect((linked!.swayantra_local_verdicts as { fileRiskIds?: string[] }).fileRiskIds).toContain(AGENT_DEFINITION_ESCALATION_ID);
  }, 60_000);

  it('through the capturing proxy: an agent definition\'s text only inside the field, nothing else of any file, no secret', async () => {
    const tlsPair = selfSignedCert(sandbox.dir);
    if (!tlsPair) { console.warn('openssl not found: the capture-proxy case is skipped'); return; }
    const certFile = path.join(sandbox.dir, 'tls-cert.pem');
    const s = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey, tls: tlsPair, localProfile: () => json(testLocalProfile(TENANT, { agentDefinitions: { mode: 'allow', attachContent: true } })) });
    stubs.push(s);
    const captured: CapturedRequest[] = [];
    const proxy = await startCaptureProxy({ cert: tlsPair.cert, key: tlsPair.key, upstreamCa: [tlsPair.cert], onRequest: (r) => captured.push(r) });
    try {
      rmSync(path.join(path.dirname(sandbox.userPath), LOCAL_PROFILE_DIR), { recursive: true, force: true });
      sandbox.writeUserConfig(s.url, { caFile: certFile, proxy: proxy.url });
      const secret = fakeStripeKey();
      const [agentText, fileText, secretAgent] = ['agentdef', 'otherfile', 'secretagent'].map((w) => `${w}-${randomFrom(ALNUM, 20)}`);
      const writes = [
        claudeWrite(agentFile(), `${CLEAN}${agentText}\n`),
        claudeWrite(path.join(WS, 'src', 'c.ts'), `// ${fileText}\nexport const c = 1;\n`),
        // The marker sits more than 512 bytes from the secret, so no redacted excerpt can carry it.
        claudeWrite(agentFile(), `${CLEAN}${secretAgent}\n${'lorem ipsum dolor sit amet '.repeat(40)}\n${secret}\n`),
      ];
      for (const w of writes) expect((await spawnHook([bin, 'hook', 'claude-code', '--timeout', '10'], JSON.stringify(w.payload), { cwd: sandbox.dir })).code).toBe(0);
      const hookPosts = captured.filter((c) => c.method === 'POST');
      expect(hookPosts).toHaveLength(3);
      expect(JSON.parse(hookPosts[0]!.body)[WIRE_AGENT_DEFINITIONS_FIELD]).toHaveLength(1);
      expect(WIRE_AGENT_DEFINITIONS_FIELD in JSON.parse(hookPosts[2]!.body)).toBe(false);
      const report = checkCapture(captured, [secret, fileText, secretAgent], { agentDefinitionSeeds: [agentText] });
      expect(report).toEqual({ ok: true, problems: [], requests: captured.length, hookPosts: 3 });
      // The check fails when the text is anywhere else, or the report is malformed.
      const first = hookPosts[0]!;
      const moved = { ...first, body: first.body.replace('"hook_event_name"', `"note":"${agentText}","hook_event_name"`) };
      expect(checkCapture([moved], [], { agentDefinitionSeeds: [agentText] }).problems).toEqual([expect.stringContaining('outside swayantra_agent_definitions')]);
      const malformed = { ...first, body: JSON.stringify({ ...JSON.parse(first.body), [WIRE_AGENT_DEFINITIONS_FIELD]: [{ v: 2 }] }) };
      expect(checkCapture([malformed], [], {}).problems).toEqual([expect.stringContaining('report is malformed')]);
      // Without the exception the same capture fails: the field is the one place a file's text leaves.
      expect(checkCapture(captured, [agentText]).ok).toBe(false);
    } finally {
      proxy.stop();
    }
  }, 90_000);
});
