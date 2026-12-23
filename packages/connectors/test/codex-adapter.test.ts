/**
 * The Codex hook adapter (Hooks, Output Codex accepts,
 * Never `ask`, Tool coverage). Pure: the payloads are the ones learn.chatgpt.com/docs/hooks
 * documents, with fake values (`codex-documented-payloads.ts`), plus every recorded capture under
 * `test/fixtures/codex/<version>/` once the harness writes one. Families are stated from the
 * hooks page's tool list, not read from the adapter.
 */
import { describe, expect, it } from 'bun:test';
import { fileToolTargets } from '@governagents/policy/commands';
import {
  CAPABILITIES,
  CODEX_OUTPUT_KEYS,
  codexHooks,
  codexOutputProblems,
  codexSessionFields,
  createCodexHooks,
  denyRecipe,
  isPairedPermissionRequest,
  wireRuleFor,
  WIRE_NEVER_SENT,
  validateCapabilities,
  type CapabilitiesFile,
  type HookDecisionV2,
  type HookEventV2,
  type HookPhase,
  type ToolFamily,
} from '../src/hooks';
import { CODEX_DELETE_PATCH, CODEX_DOCUMENTED, CODEX_PATCH, codexPermissionRequestBash, codexPostToolUseBash } from './codex-documented-payloads';
import { loadRecordedFixtures } from './fixtures';

const e = (family: ToolFamily, phase: HookPhase, known = true) => ({ family, phase, known });

/** The documented payloads by label: their family per the hooks page's tool list. */
const EXPECT: Record<string, ReturnType<typeof e>> = {
  'PreToolUse:Bash': e('shell', 'pre'),
  'PreToolUse:apply_patch': e('file.write', 'pre'),
  'PreToolUse:apply_patch:delete': e('file.delete', 'pre'),
  'PreToolUse:mcp__github__create_issue': e('mcp', 'pre'),
  'PreToolUse:mcp__filesystem__read_file': e('mcp', 'pre'),
  'PreToolUse:update_plan': e('other', 'pre'),
  'PreToolUse:spawn_agent': e('agent', 'pre'),
  'PermissionRequest:Bash': e('shell', 'permission-request'),
  'PostToolUse:Bash': e('shell', 'post'),
  'PostToolUse:mcp': e('mcp', 'post'),
  UserPromptSubmit: e('prompt', 'prompt'),
  SessionStart: e('other', 'other'),
  Stop: e('other', 'other'),
};

const base: Omit<HookDecisionV2, 'outcome' | 'reason'> = { decisionId: 'd-1', approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null };
const decision = (outcome: HookDecisionV2['outcome'], reason = 'Govern Agents: denied by policy', extra: Partial<HookDecisionV2> = {}): HookDecisionV2 => ({ ...base, outcome, reason, ...extra });
const ev = (label: string): HookEventV2 => {
  const event = codexHooks.toEvent(CODEX_DOCUMENTED[label]);
  if (!event) throw new Error(`${label} was refused`);
  return event;
};
const pre = (tool_name: string, tool_input: unknown) => ({ ...CODEX_DOCUMENTED['PreToolUse:Bash'], tool_name, tool_input });

/** Every key at any depth, and every string, of a printed object. */
function walk(v: unknown, keys: Set<string>, strings: string[]): void {
  if (Array.isArray(v)) { for (const x of v) walk(x, keys, strings); return; }
  if (v && typeof v === 'object') { for (const [k, x] of Object.entries(v)) { keys.add(k); walk(x, keys, strings); } return; }
  if (typeof v === 'string') strings.push(v);
}

/** Every key path `CODEX_OUTPUT_KEYS` allows for an event. */
function allowedKeys(eventName: string): Set<string> {
  const schema = CODEX_OUTPUT_KEYS[eventName];
  const out = new Set<string>();
  if (!schema) return out;
  for (const k of Object.keys(schema.top)) out.add(k);
  if (schema.specific) {
    out.add('hookSpecificOutput');
    for (const [k, rule] of Object.entries(schema.specific)) {
      out.add(k);
      if (rule.type === 'object' && rule.keys) for (const sub of Object.keys(rule.keys)) out.add(sub);
    }
  }
  return out;
}

describe('toEvent: every documented and recorded Codex payload maps to its family', () => {
  it('the documented payloads', () => {
    expect(Object.keys(CODEX_DOCUMENTED).filter((k) => !EXPECT[k])).toEqual([]);
    for (const [label, want] of Object.entries(EXPECT)) {
      const event = codexHooks.toEvent(CODEX_DOCUMENTED[label]);
      expect({ label, family: event?.family, phase: event?.phase, known: event?.known, runtime: event?.runtime, dialect: event?.dialect }).toEqual({ label, ...want, runtime: 'codex', dialect: 'claude' });
    }
  });

  it('the recorded captures (none until the first capture run), each with its reviewed family', () => {
    const { fixtures, problems } = loadRecordedFixtures('codex');
    expect(problems).toEqual([]);
    for (const f of fixtures) {
      const event = codexHooks.toEvent(f.payload);
      if (f.expect.family === null) expect(event).toBeNull();
      else expect({ id: f.id, family: event?.family }).toEqual({ id: f.id, family: f.expect.family });
    }
  });

  it('reads the documented fields and never the model, the turn or the transcript into the decision inputs', () => {
    const event = ev('PreToolUse:Bash');
    expect(event).toMatchObject({ eventName: 'PreToolUse', toolUseId: 'call_doc_1', sessionId: 'codex-sess-doc-1', cwd: '/workspace/doc', permissionMode: 'default', runtimeVersion: null, toolName: 'Bash', rawInput: 'npm test', args: { command: 'npm test' }, hookSource: 'native', generationId: null });
    expect(JSON.stringify(event.args)).not.toContain('model-doc');
    // A PermissionRequest has no tool_use_id; its approval reason is not an argument of the command.
    const pr = ev('PermissionRequest:Bash');
    expect(pr.toolUseId).toBeNull();
    expect(pr.args).toEqual({ command: 'npm test' });
    expect(pr.rawInput).toBe('npm test');
    expect(isPairedPermissionRequest(pr)).toBe(true);
    expect(isPairedPermissionRequest(ev('PreToolUse:Bash'))).toBe(false);
    expect(isPairedPermissionRequest({ runtime: 'claude-code', phase: 'permission-request' })).toBe(false);
    // The post event carries the tool's response.
    expect(ev('PostToolUse:Bash').response).toBe(codexPostToolUseBash.tool_response);
  });

  it('a PermissionRequest for a patch drops the approval reason (so its request hash is the PreToolUse\'s), and keeps an MCP tool\'s description argument', () => {
    const patch = codexHooks.toEvent({ ...codexPermissionRequestBash, tool_name: 'apply_patch', tool_input: { command: CODEX_PATCH, description: 'Write outside the workspace' } })!;
    expect(patch.family).toBe('file.write');
    expect(patch.rawInput).toEqual({ command: CODEX_PATCH });
    expect(patch.args).toEqual({ command: CODEX_PATCH });
    const mcp = codexHooks.toEvent({ ...codexPermissionRequestBash, tool_name: 'mcp__github__create_issue', tool_input: { title: 'x', description: 'the issue body' } })!;
    expect(mcp.args).toEqual({ title: 'x', description: 'the issue body' });
    // A PreToolUse keeps whatever tool_input holds.
    const p = codexHooks.toEvent(pre('apply_patch', { command: CODEX_PATCH, description: 'kept' }))!;
    expect(p.args).toEqual({ command: CODEX_PATCH, description: 'kept' });
  });

  it('keeps an argv array exactly (the request hash reads it) and reads a JSON-string tool_input', () => {
    const argv = ['bash', '-lc', 'rm -rf ~'];
    const event = codexHooks.toEvent(pre('Bash', { command: argv }))!;
    expect(event.family).toBe('shell');
    expect(event.rawInput).toEqual(argv);
    expect(Array.isArray(event.rawInput)).toBe(true);
    expect(event.args.command).toEqual(argv);
    const asString = codexHooks.toEvent(pre('Bash', JSON.stringify({ command: 'ls -la' })))!;
    expect(asString.rawInput).toBe('ls -la');
  });

  it('a multi-file apply_patch yields every target, and a delete-only patch is file.delete', () => {
    const event = ev('PreToolUse:apply_patch');
    const { targets, unreadable } = fileToolTargets({ family: event.family, toolName: event.toolName, args: event.args, rawInput: event.rawInput });
    expect(unreadable).toEqual([]);
    expect(targets.map((t) => [t.path, t.access]).sort()).toEqual([['notes/new.md', 'write'], ['src/app.ts', 'delete'], ['src/main.ts', 'write'], ['tmp/old.txt', 'delete']]);
    const del = ev('PreToolUse:apply_patch:delete');
    expect(del.family).toBe('file.delete');
    expect(fileToolTargets({ family: del.family, toolName: del.toolName, args: del.args, rawInput: del.rawInput }).targets.map((t) => t.path)).toEqual(['tmp/old.txt', 'tmp/older.txt']);
    // An unreadable patch stays a write (the classifier makes it opaque), never a silent delete.
    expect(codexHooks.toEvent(pre('apply_patch', { command: '*** Begin Patch\n*** Delete File: a\n' }))!.family).toBe('file.write');
    expect(CODEX_DELETE_PATCH).toContain('*** Delete File');
  });

  it('parses mcp__ names, maps the matcher aliases, and fails closed on an unknown tool and on write_stdin', () => {
    const mcp = ev('PreToolUse:mcp__github__create_issue');
    expect([mcp.mcpServer, mcp.mcpTool]).toEqual(['github', 'create_issue']);
    expect(ev('PreToolUse:mcp__filesystem__read_file').mcpTool).toBe('read_file');
    for (const [tool, family] of [['exec_command', 'shell'], ['Edit', 'file.write'], ['Write', 'file.write'], ['Agent', 'agent']] as const) {
      expect({ tool, family: codexHooks.toEvent(pre(tool, { command: 'x' }))?.family, known: codexHooks.toEvent(pre(tool, { command: 'x' }))?.known }).toEqual({ tool, family, known: true });
    }
    // update_plan is a known tool outside the families: Cedar decides it, it is not denied as unknown.
    expect(ev('PreToolUse:update_plan')).toMatchObject({ family: 'other', known: true });
    for (const tool of ['write_stdin', 'WebSearch', 'Read', 'bash', 'mcp__x']) expect({ tool, ...(({ family, known }) => ({ family, known }))(codexHooks.toEvent(pre(tool, { chars: 'rm -rf ~\n' }))!) }).toEqual({ tool, family: 'other', known: false });
  });

  it('refuses what Codex does not send: no tool name, a tool_input that is not an object, a Cursor payload, no event name', () => {
    expect(codexHooks.toEvent({ ...CODEX_DOCUMENTED['PreToolUse:Bash'], tool_name: undefined })).toBeNull();
    expect(codexHooks.toEvent(pre('Bash', 'not json'))).toBeNull();
    expect(codexHooks.toEvent(pre('Bash', ['a']))).toBeNull();
    expect(codexHooks.toEvent({ ...CODEX_DOCUMENTED['PreToolUse:Bash'], cursor_version: '1.7.0' })).toBeNull();
    expect(codexHooks.toEvent({ tool_name: 'Bash', tool_input: { command: 'ls' } })).toBeNull();
    expect(codexHooks.toEvent({ ...CODEX_DOCUMENTED.UserPromptSubmit, prompt: 7 })).toBeNull();
    expect(codexHooks.toEvent(null)).toBeNull();
  });
});

describe('interactiveSession: a tty or stdin session is shell.interactive', () => {
  /** A test-only record that lists a session field; the committed record lists none (the hooks page documents none). */
  const withField = (field: string, equals: boolean | string | number): CapabilitiesFile => {
    const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    for (const v of Object.values(rec.runtimes.codex!.versions)) v.interactiveSession = { fields: [{ field, equals }], source: 'test record (not a Codex field)' };
    return rec;
  };

  it('the committed record lists no session field, so nothing is guessed from a field Codex does not document', () => {
    expect(codexSessionFields()).toEqual([]);
    const rec = Object.values(CAPABILITIES.runtimes.codex!.versions)[0]!;
    expect(rec.interactiveSession?.fields).toEqual([]);
    expect(rec.interactiveSession?.reason).toContain('documents no tool_input field');
    expect(codexHooks.toEvent(pre('Bash', { command: 'python3 worker.py', tty: true }))!.args.interactiveSession).toBeUndefined();
  });

  it('a call whose recorded session field matches gets interactiveSession, for every tool event; others do not', () => {
    const adapter = createCodexHooks({ capabilities: withField('session_test_field', true) });
    for (const label of ['PreToolUse:Bash', 'PermissionRequest:Bash', 'PostToolUse:Bash']) {
      const p = CODEX_DOCUMENTED[label] as Record<string, unknown>;
      const on = adapter.toEvent({ ...p, tool_input: { ...(p.tool_input as object), session_test_field: true } })!;
      expect({ label, s: on.args.interactiveSession }).toEqual({ label, s: true });
      const off = adapter.toEvent({ ...p, tool_input: { ...(p.tool_input as object), session_test_field: false } })!;
      expect({ label, s: off.args.interactiveSession }).toEqual({ label, s: undefined });
    }
    // Only the shell family: a patch with the same key is not a session.
    expect(adapter.toEvent(pre('apply_patch', { command: CODEX_PATCH, session_test_field: true }))!.args.interactiveSession).toBeUndefined();
    // The raw input the request hash reads is still the command alone.
    expect(adapter.toEvent(pre('Bash', { command: 'bash', session_test_field: true }))!.rawInput).toBe('bash');
  });

  it('the record validates a session field list, and refuses a malformed one or an empty one with no reason', () => {
    const bad = (interactiveSession: unknown): string[] => {
      const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
      (Object.values(rec.runtimes.codex!.versions)[0] as unknown as Record<string, unknown>).interactiveSession = interactiveSession;
      const v = validateCapabilities(rec);
      return v.ok ? [] : v.errors;
    };
    expect(bad({ fields: [{ field: 'session_test_field', equals: true }], source: 'test' })).toEqual([]);
    expect(bad('x')).toEqual([expect.stringContaining('interactiveSession must be an object')]);
    expect(bad({ fields: 'x', source: 'test' })).toEqual([expect.stringContaining('interactiveSession.fields must be a list')]);
    expect(bad({ fields: [{ field: 'a.b', equals: true }, { field: 'ok', equals: {} }], source: 'test' })).toEqual([expect.stringContaining('fields[0]'), expect.stringContaining('fields[1]')]);
    expect(bad({ fields: [], source: '' })).toEqual([expect.stringContaining('source must say'), expect.stringContaining('reason is required')]);
    expect(bad({ fields: [], source: 'x', reason: 'none yet', note: 7 })).toEqual([expect.stringContaining('note must be a string')]);
  });

  it('a recorded field is kept on the wire, so the server reads the same session', () => {
    expect(wireRuleFor('codex', 'PreToolUse', 'pre')!.shellInput).toEqual({ command: 'keep' });
  });
});

describe('toOutput: exactly what Codex accepts, never ask', () => {
  const labels = Object.keys(EXPECT);
  const outcomes: HookDecisionV2[] = [
    decision('allow', 'allowed'),
    decision('allow', 'allowed', { autoApprove: true }),
    decision('allow', 'allowed', { additionalContext: 'context' }),
    decision('allow', 'allowed', { updatedInput: { command: 'governagents exec --lease x -- true' }, updatedOutput: { redacted: true } }),
    decision('deny'),
    decision('deny', 'Govern Agents: denied', { additionalContext: 'pending line' }),
    decision('wait', 'Govern Agents: approval a1 is pending', { approvalId: 'a1', statusUrl: '/t/x/agent/approvals/a1' }),
    decision('ask', 'Govern Agents: approval required', { approvalId: 'a1' }),
  ];

  it('never prints ask, never a key outside CODEX_OUTPUT_KEYS, never Govern Agents metadata or the decision id', () => {
    for (const label of labels) {
      const event = ev(label);
      for (const d of outcomes) {
        const o = codexHooks.toOutput(d, event);
        const at = `${label} ${d.outcome}`;
        expect({ at, problems: codexOutputProblems(event.eventName, o.stdout) }).toEqual({ at, problems: [] });
        const keys = new Set<string>();
        const strings: string[] = [];
        if (o.stdout) walk(JSON.parse(o.stdout), keys, strings);
        expect({ at, ask: strings.includes('ask') }).toEqual({ at, ask: false });
        const allowed = allowedKeys(event.eventName);
        for (const k of keys) expect({ at, k, ok: allowed.has(k) }).toEqual({ at, k, ok: true });
        expect(o.stdout.includes('d-1')).toBe(false);
        expect(/swayantra/i.test([...keys].join(' '))).toBe(false);
        expect([0, 2]).toContain(o.exitCode);
      }
    }
  });

  it('a note on an allow is printed alone, with no verdict, before and after a tool ran, and nowhere else', () => {
    for (const label of labels) {
      const event = ev(label);
      const out = codexHooks.toOutput(outcomes[2]!, event);
      if (event.eventName === 'PreToolUse' || event.eventName === 'PostToolUse') expect({ label, out: JSON.parse(out.stdout) }).toEqual({ label, out: { hookSpecificOutput: { hookEventName: event.eventName, additionalContext: 'context' } } });
      else expect({ label, out }).toEqual({ label, out: { stdout: '', stderr: '', exitCode: 0 } });
      expect(out.exitCode).toBe(0);
    }
  });

  it('a bare allow is empty on every event, auto-approve or not', () => {
    for (const label of labels) for (const d of outcomes.slice(0, 2)) expect({ label, out: codexHooks.toOutput(d, ev(label)) }).toEqual({ label, out: { stdout: '', stderr: '', exitCode: 0 } });
  });

  it('a PreToolUse deny, wait or ask is the §3 recipe byte for byte: reason on stderr, the deny on stdout, exit 2', () => {
    const event = ev('PreToolUse:Bash');
    for (const d of [decision('deny', 'Govern Agents: denied: rm -rf ~'), decision('wait', 'Govern Agents: approval a1 is pending; re-run once approved'), decision('ask', 'Govern Agents: approval required'), decision('deny', '')]) {
      const o = codexHooks.toOutput(d, event);
      const why = d.reason || 'Govern Agents: denied';
      expect(o).toEqual(denyRecipe('codex', why));
      expect(o.stderr.trim()).not.toBe('');
      expect(JSON.parse(o.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: why } });
    }
    // The pending-approval line goes in the reason: Codex has no other field for it.
    expect(codexHooks.toOutput(decision('deny', 'r', { additionalContext: 'the pending line' }), event).stdout).not.toContain('the pending line');
  });

  it('an allow with a rewrite prints only updatedInput, and only where capabilities.json records it working', () => {
    const event = ev('PreToolUse:Bash');
    const rewrite = decision('allow', 'approved', { updatedInput: { command: 'governagents exec --lease n -- npm test' } });
    // The committed record observes no input rewrite on Codex: nothing is printed, and stderr says why.
    const plain = codexHooks.toOutput(rewrite, event);
    expect(plain.stdout).toBe('');
    expect(plain.exitCode).toBe(0);
    expect(plain.stderr).toContain('not verified');
    const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    for (const v of Object.values(rec.runtimes.codex!.versions)) v.inputRewrite = { shell: { updatedInput: { value: 'blocks', os: 'linux', date: '2026-10-16', measuredBy: 'test' } } };
    const observed = createCodexHooks({ capabilities: rec }).toOutput(rewrite, event);
    expect(JSON.parse(observed.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', updatedInput: { command: 'governagents exec --lease n -- npm test' } } });
    expect(codexOutputProblems('PreToolUse', observed.stdout)).toEqual([]);
    // A note never travels with a rewrite: a Codex that refused the extra key would run the call without the rewrite.
    expect(createCodexHooks({ capabilities: rec }).toOutput({ ...rewrite, additionalContext: 'a note' }, event).stdout).toBe(observed.stdout);
    // Recorded for shell only: a patch's rewrite is still dropped.
    expect(createCodexHooks({ capabilities: rec }).toOutput(rewrite, ev('PreToolUse:apply_patch')).stdout).toBe('');
  });

  it('PermissionRequest: a deny is the decision object with exit 0; an allow prints nothing (never an escalation granted for Codex)', () => {
    const event = ev('PermissionRequest:Bash');
    for (const d of [decision('deny', 'Govern Agents: denied: the kill switch is engaged'), decision('wait', 'Govern Agents: pending'), decision('ask', 'Govern Agents: approval required')]) {
      const o = codexHooks.toOutput(d, event);
      expect(JSON.parse(o.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: d.reason } } });
      expect(o.stderr).toBe(d.reason);
      expect(o.exitCode).toBe(0);
    }
    expect(codexHooks.toOutput(decision('allow', 'Govern Agents: allowed (paired with PreToolUse)'), event)).toEqual({ stdout: '', stderr: '', exitCode: 0 });
  });

  it('PostToolUse prints nothing on allow, and a block with exit 2 on a refusal; UserPromptSubmit blocks with exit 2', () => {
    const post = ev('PostToolUse:mcp');
    const scrubbed = codexHooks.toOutput(decision('allow', 'recorded', { updatedOutput: { content: [] } }), post);
    expect(scrubbed.stdout).toBe('');
    expect(scrubbed.stderr).toContain('not verified');
    expect(codexHooks.toOutput(decision('deny', 'Govern Agents: could not record'), post)).toEqual({ stdout: JSON.stringify({ decision: 'block', reason: 'Govern Agents: could not record' }), stderr: 'Govern Agents: could not record', exitCode: 2 });
    const prompt = ev('UserPromptSubmit');
    expect(codexHooks.toOutput(decision('deny', 'Govern Agents: denied: a secret in the prompt'), prompt)).toEqual({ stdout: JSON.stringify({ decision: 'block', reason: 'Govern Agents: denied: a secret in the prompt' }), stderr: 'Govern Agents: denied: a secret in the prompt', exitCode: 2 });
    // An event Govern Agents does not govern: never exit 2, which would change Codex's loop.
    expect(codexHooks.toOutput(decision('deny', 'Govern Agents: denied'), ev('Stop'))).toEqual({ stdout: '', stderr: 'Govern Agents: denied', exitCode: 0 });
  });

  it('a deny exits 2 with non-empty stderr; a refusal without an event is the recipe; another runtime\'s event gets the recipe', () => {
    for (const label of ['PreToolUse:Bash', 'PreToolUse:apply_patch', 'PreToolUse:mcp__github__create_issue', 'PreToolUse:update_plan', 'PostToolUse:Bash', 'UserPromptSubmit']) {
      const o = codexHooks.refusal('Govern Agents: the payload is unreadable', ev(label));
      expect({ label, exit: o.exitCode, stderr: o.stderr }).toEqual({ label, exit: 2, stderr: 'Govern Agents: the payload is unreadable' });
    }
    expect(codexHooks.refusal('x')).toEqual(denyRecipe('codex', 'x'));
    expect(codexHooks.refusal('')).toEqual(denyRecipe('codex', 'Govern Agents: denied'));
    // Codex's deny is Claude Code's bytes (the same documented keys).
    expect(denyRecipe('codex', 'r')).toEqual(denyRecipe('claude-code', 'r'));
    const other = { ...ev('PreToolUse:Bash'), runtime: 'claude-code' as const };
    expect(codexHooks.toOutput(decision('deny', 'r'), other)).toEqual(denyRecipe('codex', 'r'));
    expect(codexHooks.toOutput(decision('allow', 'r'), other).stdout).toBe('');
  });

  it('codexOutputProblems catches a bare allow, ask, an extra key and a missing reason', () => {
    expect(codexOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow' } }))).toEqual([expect.stringContaining('bare allow')]);
    expect(codexOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'x' } }))[0]).toContain('must be one of allow, deny');
    expect(codexOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'x' }, swayantra: {} }))).toEqual(['swayantra is not a key this adapter prints for PreToolUse']);
    expect(codexOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny' } }))).toEqual(['a deny needs a reason']);
    expect(codexOutputProblems('PostToolUse', JSON.stringify({ decision: 'block' }))).toEqual(['a block needs a reason']);
    expect(codexOutputProblems('Stop', '{}')).toEqual(['this adapter prints nothing for Stop']);
    expect(codexOutputProblems('PreToolUse', '')).toEqual([]);
  });
});

describe('the field allowlist for Codex events (added)', () => {
  it('has a rule for every governed event, names no never-sent field, and drops the transcript, the model and the turn', () => {
    for (const [label, want] of Object.entries(EXPECT)) {
      const rule = wireRuleFor('codex', ev(label).eventName, want.phase);
      expect({ label, rule: rule !== null }).toEqual({ label, rule: true });
      for (const k of Object.keys(rule!.fields)) expect({ label, k, never: WIRE_NEVER_SENT.includes(k) }).toEqual({ label, k, never: false });
      for (const k of ['transcript_path', 'model', 'turn_id', 'tool_response']) expect({ label, k, sent: k in rule!.fields }).toEqual({ label, k, sent: false });
    }
    // A PermissionRequest names no tool_use_id (Codex sends none), PreToolUse and PostToolUse do.
    expect(Object.keys(wireRuleFor('codex', 'PermissionRequest', 'permission-request')!.fields).sort()).toEqual(['cwd', 'hook_event_name', 'permission_mode', 'session_id', 'tool_input', 'tool_name']);
    expect(wireRuleFor('codex', 'PreToolUse', 'pre')!.fields.tool_use_id).toBe('keep');
    // An event outside the table that Govern Agents governs would be refused; an ungoverned one sends its envelope only.
    expect(wireRuleFor('codex', 'SubagentStop', 'other')!.fields).toEqual({ hook_event_name: 'keep', session_id: 'keep', cwd: 'cwd', permission_mode: 'keep' });
    expect(wireRuleFor('codex', 'SomeNewEvent', 'pre')).toBeNull();
  });
});
