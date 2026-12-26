/**
 * The Copilot CLI hook adapter (`src/hooks/copilot.ts`).
 *
 *   - every recorded fixture (none yet: `test/fixtures/copilot-cli/`) and every documented payload maps to its family;
 *   - the PascalCase (Claude-compatible) and camelCase forms are both parsed, and read one call identically;
 *   - no `ask` is ever printed, for any outcome on any event;
 *   - no key outside the documented set is printed, and the rewrite keys only where `capabilities.json` records them;
 *   - the deny recipe holds byte for byte on the pre-tool events;
 *   - a rewrite uses `modifiedArgs` (and `modifiedResult`) only where recorded as working;
 *   - the installed entries wait 600 s, so the hook's wait is capped at 590 s (`packages/cli/test/hook-copilot.test.ts`
 *     checks the binary's own deadline).
 *
 * The payloads are GitHub's documented ones with fake values (`copilot-cli-documented-payloads.ts`), not captures.
 *
 * Guardrails this adds VS Code agent mode (`createCopilotVscodeHooks`): both harnesses on VS Code's and GitHub's
 * documented payloads (`copilot-vscode-documented-payloads.ts`) and on every capture once one is recorded; the
 * harness and the runtime told apart by the payload alone; never `ask`; each harness's own keys and deny recipe; the
 * rewrites only where VS Code's own record observes them.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import {
  CAPABILITIES,
  COPILOT_CLI_HOOK_INSTALL,
  HOOK_ADAPTER_RUNTIMES,
  copilotCli,
  copilotCliHooks,
  copilotCliOutputProblems,
  createCopilotCliHooks,
  denyRecipe,
  hookInstallProblems,
  renderHookCommand,
  type CapabilitiesFile,
  type HookDecisionV2,
  type HookEventV2,
} from '../src/index';
import { COPILOT_CLI_CAMEL_EVENT_PHASES, COPILOT_CLI_PASCAL_EVENT_PHASES, classifyTool, detectDialect, safeDenyRecipe } from '../src/hooks';
import { COPILOT_CLI_MANAGED_SETTINGS } from '../src/kinds/copilot';
import { COPILOT_CLI_CAMEL_DOCUMENTED, COPILOT_CLI_DOCUMENTED, COPILOT_CLI_PASCAL_DOCUMENTED } from './copilot-cli-documented-payloads';
import { COPILOT_CLOUD_AGENT_CAMEL_DOCUMENTED, COPILOT_CLOUD_AGENT_DOCUMENTED, COPILOT_CLOUD_AGENT_DOC_VERSION, COPILOT_CLOUD_AGENT_PASCAL_DOCUMENTED, VSCODE_LOCAL_REPO_FILE_PRE } from './copilot-cloud-agent-documented-payloads';
import {
  COPILOT_CLOUD_AGENT_HOOK_INSTALL,
  COPILOT_VSCODE_HOOK_INSTALL,
  MANAGED_BINARY,
  VSCODE_MARKETPLACE_DIR,
  copilotCloudAgent,
  copilotCloudAgentHooks,
  copilotRepoFileRuntime,
  copilotRepoFileSurface,
  createCopilotCloudAgentHooks,
  copilotVscode,
  copilotVscodeHooks,
  copilotVscodeHarness,
  copilotVscodeHarnessOf,
  copilotVscodeLocalOutputProblems,
  copilotVscodeOutputProblems,
  copilotCliFileRuntime,
  copilotPayloadRuntime,
  createCopilotVscodeHooks,
  isVscodeLocalToolPayload,
  COPILOT_VSCODE_LOCAL_OUTPUT_KEYS,
} from '../src/index';
import { COPILOT_VSCODE_DOCUMENTED } from './copilot-vscode-documented-payloads';
import { classifyCommand, pathClassesOf } from '@governagents/policy/commands';

/** A Claude Code payload: `permission_mode`, no `timestamp`. Neither VS Code harness sends one. */
const CLAUDE_LIKE = { hook_event_name: 'PreToolUse', session_id: 's', cwd: '/w', permission_mode: 'default', tool_name: 'Bash', tool_input: { command: 'ls' } };
import { loadRecordedFixtures } from './fixtures';

const base: Omit<HookDecisionV2, 'outcome' | 'reason'> = { decisionId: 'dec-copilot', approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null };
const REASON = 'Govern Agents: denied by policy (copilot adapter test)';
const decisions: HookDecisionV2[] = [
  { ...base, outcome: 'allow', reason: 'allowed by policy' },
  { ...base, outcome: 'allow', reason: 'allowed by policy', autoApprove: true },
  { ...base, outcome: 'allow', reason: 'allowed', updatedInput: { command: 'governagents exec --lease x -- true' }, updatedOutput: { result_type: 'success', text_result_for_llm: '[REDACTED:secret]' } },
  { ...base, outcome: 'allow', reason: 'allowed', additionalContext: 'context for the model' },
  { ...base, outcome: 'deny', reason: REASON },
  { ...base, outcome: 'deny', reason: REASON, additionalContext: 'pending line' },
  { ...base, outcome: 'wait', reason: 'Govern Agents: approval apr-1 is pending', approvalId: 'apr-1', statusUrl: '/t/x/agent/approvals/apr-1', hookWaitSeconds: 590 },
  { ...base, outcome: 'ask', reason: 'Govern Agents: approval required', approvalId: 'apr-1' },
  { ...base, outcome: 'deny', reason: '' },
];

/** Every key at any depth, and every string value. */
function walk(v: unknown, keys: Set<string>, strings: string[]): void {
  if (Array.isArray(v)) { for (const x of v) walk(x, keys, strings); return; }
  if (v && typeof v === 'object') { for (const [k, x] of Object.entries(v)) { keys.add(k); walk(x, keys, strings); } return; }
  if (typeof v === 'string') strings.push(v);
}

/** The record with Copilot CLI's rewrites read as observed (`blocks`), as a capture would record them. */
function observedRecord(): CapabilitiesFile {
  const copy = structuredClone(CAPABILITIES) as CapabilitiesFile;
  const observed = { value: 'blocks' as const, os: 'linux' as const, date: '2026-10-16', measuredBy: 'test' };
  for (const v of Object.values(copy.runtimes['copilot-cli']!.versions)) {
    v.inputRewrite = { shell: { modifiedArgs: observed }, file: { modifiedArgs: observed }, mcp: { modifiedArgs: observed } };
    for (const s of ['shell', 'file', 'mcp'] as const) v.outputRewrite[s] = { modifiedResult: observed };
  }
  return copy;
}

const ev = (label: string): HookEventV2 => {
  const e = copilotCliHooks.toEvent(COPILOT_CLI_DOCUMENTED[label]);
  if (!e) throw new Error(`${label} was refused`);
  return e;
};

describe('toEvent: the two dialects', () => {
  it('there are no recorded captures yet, and the loader reports nothing wrong', () => {
    const { fixtures, problems } = loadRecordedFixtures('copilot-cli');
    expect(problems).toEqual([]);
    expect(fixtures).toEqual([]);
  });

  it('every documented payload is read, in its own dialect, as Copilot CLI', () => {
    for (const [label, p] of Object.entries(COPILOT_CLI_PASCAL_DOCUMENTED)) {
      expect({ label, dialect: detectDialect(p)?.dialect }).toEqual({ label, dialect: 'claude-compatible' });
      expect({ label, runtime: copilotCliHooks.toEvent(p)?.runtime }).toEqual({ label, runtime: 'copilot-cli' });
    }
    for (const [label, p] of Object.entries(COPILOT_CLI_CAMEL_DOCUMENTED)) {
      expect({ label, dialect: detectDialect(p)?.dialect }).toEqual({ label, dialect: 'copilot-camel' });
      expect({ label, runtime: copilotCliHooks.toEvent(p)?.runtime }).toEqual({ label, runtime: 'copilot-cli' });
    }
  });

  it('the camelCase events are read from their fields', () => {
    expect(ev('preToolUse:bash')).toMatchObject({ eventName: 'preToolUse', phase: 'pre', family: 'shell', rawInput: 'git status', toolName: 'bash' });
    expect(ev('postToolUse:bash')).toMatchObject({ eventName: 'postToolUse', phase: 'post', response: { resultType: 'success', textResultForLlm: 'nothing to commit' } });
    expect(ev('postToolUseFailure:bash')).toMatchObject({ eventName: 'postToolUseFailure', phase: 'post', response: { error: 'not a git repository' } });
    expect(ev('userPromptSubmitted')).toMatchObject({ eventName: 'userPromptSubmitted', phase: 'prompt', family: 'prompt', rawInput: 'Fix the failing test' });
    expect(ev('sessionStart')).toMatchObject({ eventName: 'sessionStart', phase: 'session-start', args: { source: 'new' } });
    expect(ev('sessionEnd')).toMatchObject({ eventName: 'other', phase: 'other' });
    for (const name of Object.keys(COPILOT_CLI_CAMEL_EVENT_PHASES)) expect(Object.keys(COPILOT_CLI_CAMEL_DOCUMENTED).some((l) => ev(l).eventName === name)).toBe(true);
  });

  it('the PascalCase events: PreToolUse and PostToolUse are governed; PermissionRequest and Stop are not', () => {
    expect(ev('PreToolUse:Bash')).toMatchObject({ eventName: 'PreToolUse', phase: 'pre', family: 'shell', rawInput: 'npm test', toolName: 'Bash', known: true, toolUseId: null, permissionMode: null });
    expect(ev('PostToolUse:Bash')).toMatchObject({ phase: 'post', response: { result_type: 'success', text_result_for_llm: '12 tests passed' } });
    expect(ev('PermissionRequest')).toMatchObject({ phase: 'other', family: 'other', toolName: '' });
    expect(ev('Stop')).toMatchObject({ phase: 'other', transcriptPath: '~/.copilot/session-state/copilot-doc-1.jsonl' });
    for (const name of Object.keys(COPILOT_CLI_PASCAL_EVENT_PHASES)) expect(Object.keys(COPILOT_CLI_PASCAL_DOCUMENTED).some((l) => ev(l).eventName === name)).toBe(true);
  });

  it('one call reads the same in both dialects: family, raw command, args, cwd and session', () => {
    const pascal = copilotCliHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's-1', timestamp: '2026-10-16T09:00:00.000Z', cwd: '/w', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } })!;
    const camel = copilotCliHooks.toEvent({ sessionId: 's-1', timestamp: 1792141200000, cwd: '/w', toolName: 'bash', toolArgs: JSON.stringify({ command: 'rm -rf ~' }) })!;
    for (const k of ['family', 'phase', 'rawInput', 'args', 'cwd', 'sessionId', 'known', 'runtime'] as const) expect({ k, v: camel[k] }).toEqual({ k, v: pascal[k] });
    // The camelCase raw input of a non-shell tool is the JSON string exactly as received (approval matching hashes it).
    expect(copilotCliHooks.toEvent({ sessionId: 's', timestamp: 1, cwd: '/w', toolName: 'view', toolArgs: '{"path":"/w/a"}' })).toMatchObject({ family: 'file.read', rawInput: '{"path":"/w/a"}', args: { path: '/w/a' } });
    // A PascalCase tool_input Copilot could not parse stays a string: a JSON string of an object is read, anything else refused.
    expect(copilotCliHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', timestamp: 'x', cwd: '/w', tool_name: 'Bash', tool_input: '{"command":"ls"}' })).toMatchObject({ rawInput: 'ls' });
    expect(copilotCliHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', timestamp: 'x', cwd: '/w', tool_name: 'Bash', tool_input: 'ls' })).toBeNull();
  });

  it('a malformed tool event is refused, never read as another event', () => {
    // camelCase: a tool name without its arguments, and arguments that are not an object.
    expect(copilotCliHooks.toEvent({ sessionId: 's', timestamp: 1, cwd: '/w', toolName: 'bash' })).toBeNull();
    expect(copilotCliHooks.toEvent({ sessionId: 's', timestamp: 1, cwd: '/w', toolName: 'bash', toolArgs: '[1]' })).toBeNull();
    expect(copilotCliHooks.toEvent({ sessionId: 's', timestamp: 1, cwd: '/w', toolName: '', toolArgs: '{}' })).toBeNull();
    // PascalCase: a tool event without a tool.
    expect(copilotCliHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', timestamp: 'x', cwd: '/w' })).toBeNull();
    expect(copilotCliHooks.toEvent({ hook_event_name: 'UserPromptSubmit', session_id: 's', timestamp: 'x', cwd: '/w' })).toBeNull();
    // Another runtime's payloads are not Copilot's: Claude Code (permission_mode), Cursor (cursor_version).
    expect(copilotCliHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', cwd: '/w', permission_mode: 'default', tool_name: 'Bash', tool_input: { command: 'ls' } })).toBeNull();
    expect(copilotCliHooks.toEvent({ hook_event_name: 'preToolUse', cursor_version: '1.7.0', tool_name: 'Shell', tool_input: { command: 'ls' } })).toBeNull();
    for (const p of [null, 'x', 1, [], {}]) expect(copilotCliHooks.toEvent(p)).toBeNull();
  });

  it('tool families: both spellings of every documented tool; an unknown tool (an MCP tool among them) fails closed', () => {
    const pairs: Array<[string, string]> = [['bash', 'Bash'], ['powershell', 'Bash'], ['view', 'Read'], ['create', 'Write'], ['edit', 'Edit'], ['str_replace_editor', 'Edit'], ['apply_patch', 'Edit'], ['grep', 'Grep'], ['rg', 'Grep'], ['glob', 'Glob'], ['web_fetch', 'WebFetch'], ['web_search', 'WebSearch'], ['task', 'Agent'], ['ask_user', 'AskUserQuestion'], ['update_todo', 'TodoWrite']];
    for (const [runtimeName, claudeName] of pairs) {
      const a = classifyTool('copilot-cli', runtimeName);
      const b = classifyTool('copilot-cli', claudeName);
      expect({ runtimeName, a: [a.family, a.known] }).toEqual({ runtimeName, a: [b.family, true] });
    }
    expect(classifyTool('copilot-cli', 'Task')).toMatchObject({ family: 'agent', known: true });
    for (const name of ['mcp__github__create_issue', 'github-list_issues', 'MCP:x', 'Shell', 'bash ', 'BASH', 'exec_command', 'constructor']) expect({ name, c: classifyTool('copilot-cli', name) }).toEqual({ name, c: { family: 'other', known: false, mcpServer: '', mcpTool: '' } });
    expect(copilotCliHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', timestamp: 'x', cwd: '/w', tool_name: 'mcp__github__create_issue', tool_input: {} })).toMatchObject({ family: 'other', known: false });
  });
});

describe('toOutput: never ask, the documented keys only, the deny recipe', () => {
  const events = Object.keys(COPILOT_CLI_DOCUMENTED).map(ev);

  it('no output for any outcome on any event says ask, or carries a key outside the documented set', () => {
    for (const record of [CAPABILITIES, observedRecord()]) {
      const adapter = createCopilotCliHooks({ capabilities: record });
      for (const e of events) {
        for (const d of decisions) {
          const out = adapter.toOutput(d, e);
          const at = `${e.eventName}/${d.outcome}`;
          expect({ at, problems: copilotCliOutputProblems(e.eventName, out.stdout) }).toEqual({ at, problems: [] });
          const keys = new Set<string>();
          const strings: string[] = [];
          if (out.stdout) walk(JSON.parse(out.stdout), keys, strings);
          expect({ at, ask: strings.includes('ask'), allow: strings.includes('allow') }).toEqual({ at, ask: false, allow: false });
          expect({ at, hso: keys.has('hookSpecificOutput'), meta: [...keys].some((k) => /swayantra/i.test(k)) }).toEqual({ at, hso: false, meta: false });
          expect(out.stdout.includes('dec-copilot')).toBe(false);
          expect([0, 2]).toContain(out.exitCode);
        }
      }
    }
  });

  it('a deny, a wait and an ask on a pre-tool event are the §3 recipe, byte for byte, in both dialects', () => {
    for (const e of events.filter((x) => x.phase === 'pre')) {
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'deny', reason: REASON }, e)).toEqual(denyRecipe('copilot-cli', REASON));
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'wait', reason: 'Govern Agents: pending' }, e)).toEqual(denyRecipe('copilot-cli', 'Govern Agents: pending'));
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'ask', reason: 'Govern Agents: approval required' }, e)).toEqual(denyRecipe('copilot-cli', 'Govern Agents: approval required'));
      // A blank reason gets the fallback, never an empty one.
      expect(JSON.parse(copilotCliHooks.toOutput({ ...base, outcome: 'deny', reason: ' ' }, e).stdout).permissionDecisionReason).toBe('Govern Agents: denied');
      expect(copilotCliHooks.refusal(REASON, e)).toEqual(denyRecipe('copilot-cli', REASON));
    }
    expect(denyRecipe('copilot-cli', REASON)).toEqual({ stdout: JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: REASON }), stderr: REASON, exitCode: 2 });
    expect(copilotCliHooks.refusal(REASON)).toEqual(denyRecipe('copilot-cli', REASON));
    expect(safeDenyRecipe('copilot-cli', '')).toEqual(denyRecipe('copilot-cli', 'Govern Agents: denied'));
  });

  it('an allow on a pre-tool event prints nothing: Copilot\'s own permission flow decides, and its prompt is never skipped', () => {
    for (const e of events.filter((x) => x.phase === 'pre')) {
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'allow', reason: 'ok' }, e)).toEqual({ stdout: '', stderr: '', exitCode: 0 });
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'allow', reason: 'ok', autoApprove: true }, e)).toEqual({ stdout: '', stderr: '', exitCode: 0 });
    }
  });

  it('post, prompt and session-start denies put the reason on stderr with nothing on stdout; other events never exit 2', () => {
    for (const label of ['PostToolUse:Bash', 'PostToolUseFailure:Bash', 'postToolUse:bash', 'UserPromptSubmit', 'userPromptSubmitted', 'SessionStart', 'sessionStart']) {
      expect({ label, out: copilotCliHooks.toOutput({ ...base, outcome: 'deny', reason: REASON }, ev(label)) }).toEqual({ label, out: { stdout: '', stderr: REASON, exitCode: 2 } });
    }
    // A prompt cannot wait or ask either: the same.
    expect(copilotCliHooks.toOutput({ ...base, outcome: 'ask', reason: 'x' }, ev('UserPromptSubmit'))).toEqual({ stdout: '', stderr: 'x', exitCode: 2 });
    for (const label of ['PermissionRequest', 'Stop', 'sessionEnd']) {
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'deny', reason: REASON }, ev(label))).toEqual({ stdout: '', stderr: REASON, exitCode: 0 });
      expect(copilotCliHooks.refusal(REASON, ev(label)).exitCode).toBe(0);
      expect(copilotCliHooks.toOutput({ ...base, outcome: 'allow', reason: 'ok' }, ev(label))).toEqual({ stdout: '', stderr: '', exitCode: 0 });
    }
    // SessionStart takes the explanation of waits as additionalContext.
    expect(copilotCliHooks.toOutput({ ...base, outcome: 'allow', reason: 'ok', additionalContext: 'how waits work' }, ev('SessionStart'))).toEqual({ stdout: JSON.stringify({ additionalContext: 'how waits work' }), stderr: '', exitCode: 0 });
    expect(copilotCliHooks.toOutput({ ...base, outcome: 'allow', reason: 'ok', additionalContext: 'x' }, ev('UserPromptSubmit')).stdout).toBe('');
  });

  it('a rewrite uses modifiedArgs (and modifiedResult) only where capabilities.json records it working', () => {
    const rewrite: HookDecisionV2 = { ...base, outcome: 'allow', reason: 'ok', updatedInput: { command: 'governagents exec --lease n -- rm x' } };
    // The committed record: unverified, so nothing is printed and a line says why.
    expect(CAPABILITIES.runtimes['copilot-cli']!.versions['1.0.97']!.inputRewrite?.shell?.modifiedArgs?.value).toBe('unverified');
    const plain = copilotCliHooks.toOutput(rewrite, ev('PreToolUse:Bash'));
    expect(plain.stdout).toBe('');
    expect(plain.stderr).toContain('modifiedArgs');
    // A record that observed it: the flat modifiedArgs alone, in both dialects.
    const observed = createCopilotCliHooks({ capabilities: observedRecord() });
    for (const label of ['PreToolUse:Bash', 'preToolUse:bash']) expect(observed.toOutput(rewrite, ev(label))).toEqual({ stdout: JSON.stringify({ modifiedArgs: rewrite.updatedInput }), stderr: '', exitCode: 0 });
    // A deny never carries the rewrite.
    expect(observed.toOutput({ ...rewrite, outcome: 'deny', reason: REASON }, ev('PreToolUse:Bash'))).toEqual(denyRecipe('copilot-cli', REASON));
    // The output rewrite: modifiedResult with the redacted text, success only.
    const scrubbed: HookDecisionV2 = { ...base, outcome: 'allow', reason: 'ok', updatedOutput: { result_type: 'success', text_result_for_llm: 'key [REDACTED:secret]' } };
    expect(copilotCliHooks.toOutput(scrubbed, ev('PostToolUse:Bash')).stdout).toBe('');
    expect(observed.toOutput(scrubbed, ev('PostToolUse:Bash'))).toEqual({ stdout: JSON.stringify({ modifiedResult: { resultType: 'success', textResultForLlm: 'key [REDACTED:secret]' } }), stderr: '', exitCode: 0 });
    expect(observed.toOutput({ ...scrubbed, updatedOutput: { textResultForLlm: 'camel' } }, ev('postToolUse:bash')).stdout).toBe(JSON.stringify({ modifiedResult: { resultType: 'success', textResultForLlm: 'camel' } }));
    // An output with no text field cannot be rewritten: nothing, and a line says so.
    expect(observed.toOutput({ ...scrubbed, updatedOutput: { other: 1 } }, ev('PostToolUse:Bash'))).toMatchObject({ stdout: '', exitCode: 0 });
    // A failure event takes no rewrite.
    expect(observed.toOutput(scrubbed, ev('PostToolUseFailure:Bash')).stdout).toBe('');
  });

  it('the output check refuses keys Copilot does not document, ask, allow and a hookSpecificOutput wrapper', () => {
    expect(copilotCliOutputProblems('PreToolUse', JSON.stringify({ permissionDecision: 'ask', permissionDecisionReason: 'x' })).length).toBeGreaterThan(0);
    expect(copilotCliOutputProblems('PreToolUse', JSON.stringify({ permissionDecision: 'allow' })).length).toBeGreaterThan(0);
    expect(copilotCliOutputProblems('PreToolUse', JSON.stringify({ permissionDecision: 'deny' }))).toContain('a permissionDecision needs a reason');
    expect(copilotCliOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { permissionDecision: 'deny' } })).length).toBeGreaterThan(0);
    expect(copilotCliOutputProblems('PreToolUse', JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: 'x', swayantra: 1 })).length).toBeGreaterThan(0);
    expect(copilotCliOutputProblems('UserPromptSubmit', JSON.stringify({ modifiedPrompt: 'x' }))).toEqual(['this adapter prints nothing for UserPromptSubmit']);
    expect(copilotCliOutputProblems('PreToolUse', '{}')).toContain('an empty object is printed as nothing');
    expect(copilotCliOutputProblems('PreToolUse', ' {}')).toEqual(['stdout is not exactly one compact JSON object']);
    expect(copilotCliOutputProblems('PreToolUse', '')).toEqual([]);
  });
});

describe('the hook entries the writers produce (copilotCli.hookInstall), confirmed against the adapter', () => {
  it('the adapter is the definition\'s, and Copilot CLI is admitted', () => {
    expect(copilotCli.hooksV2).toBe(copilotCliHooks);
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-cli')).toBe(true);
    expect(hookInstallProblems(COPILOT_CLI_HOOK_INSTALL)).toEqual([]);
  });

  it('user and policy.d installs: PascalCase PreToolUse and PostToolUse, timeoutSec 600, `hook copilot-cli --timeout 600`, so the wait ends by 590 s', () => {
    for (const mode of [COPILOT_CLI_HOOK_INSTALL.user!, COPILOT_CLI_HOOK_INSTALL.managed!]) {
      expect(mode.events.map((e) => e.event)).toEqual(['PreToolUse', 'PostToolUse']);
      for (const e of mode.events) {
        expect(e.timeoutSeconds).toBe(600);
        // The adapter governs these names in the Claude-compatible dialect.
        expect(Object.prototype.hasOwnProperty.call(COPILOT_CLI_PASCAL_EVENT_PHASES, e.event)).toBe(true);
        // No matcher: every tool, as a PascalCase entry with none (the hooks reference).
        expect(e.matcher).toBeUndefined();
        const command = renderHookCommand(mode.command, e.timeoutSeconds, '/opt/swayantra/bin/swayantra');
        // The policy.d entries also carry `--installed-by copilot-policy-d` (a heartbeat label, never a decision).
        expect(command).toBe(`/usr/bin/env -i /opt/swayantra/bin/swayantra hook copilot-cli --timeout 600${mode === COPILOT_CLI_HOOK_INSTALL.managed ? ' --installed-by copilot-policy-d' : ''}`);
        // The binary's wait: min(tenant wait, --timeout - 10 s) (packages/cli/src/hook/wait.ts).
        expect(e.timeoutSeconds - 10).toBe(590);
      }
      expect(mode.shape).toMatchObject({ version: 1, commandKey: 'bash', timeoutKey: 'timeoutSec', entryType: 'command' });
    }
    expect(COPILOT_CLI_HOOK_INSTALL.user!.file.path).toBe('.copilot/hooks/governagents.json');
    expect(COPILOT_CLI_HOOK_INSTALL.managed!.file.path).toBe('/etc/github-copilot/policy.d/governagents.json');
  });

  it('the offline floor keys are in the Copilot managed-settings file VS Code also reads: an opt-in, recorded in capabilities.json', () => {
    const ms = COPILOT_CLI_HOOK_INSTALL.managed!.managedSettings!;
    expect(ms).toBe(COPILOT_CLI_MANAGED_SETTINGS);
    expect(ms).toMatchObject({ file: { scope: 'system', path: '/etc/github-copilot/managed-settings.json' }, compiler: 'copilot', denyKey: 'permissions.deny', settings: [{ key: 'permissions.disableBypassPermissionsMode', value: 'disable' }], optIn: { option: 'copilotCoverage', sharedWith: ['copilot-vscode'] } });
    expect(COPILOT_CLI_HOOK_INSTALL.user!.managedSettings).toBeUndefined();
    const finding = CAPABILITIES.runtimes['copilot-cli']!.versions['1.0.97']!.findings!['offline-floor-location']!;
    expect(finding.answer).toBe('unverified');
    expect(finding.detail).toContain('/Library/Application Support/GitHubCopilot/managed-settings.json');
    expect(finding.detail).toContain('/etc/github-copilot/managed-settings.json');
    // A user install never writes the shared file.
    expect(hookInstallProblems({ user: { ...COPILOT_CLI_HOOK_INSTALL.user!, managedSettings: ms } }).join('\n')).toContain('only a managed install');
    expect(hookInstallProblems({ managed: { ...COPILOT_CLI_HOOK_INSTALL.managed!, managedSettings: { ...ms, optIn: { ...ms.optIn, option: ' ' } } } }).join('\n')).toContain('optIn');
  });
});

// ---------------------------------------------------------------------------
// The Copilot cloud agent: the same reading and output, its own runtime and record
// ---------------------------------------------------------------------------

/** The record with the cloud agent's rewrites read as observed, as a capture would record them. */
function observedCloudRecord(): CapabilitiesFile {
  const copy = structuredClone(CAPABILITIES) as CapabilitiesFile;
  const observed = { value: 'blocks' as const, os: 'linux' as const, date: '2026-10-16', measuredBy: 'test' };
  for (const v of Object.values(copy.runtimes['copilot-cloud-agent']!.versions)) {
    v.inputRewrite = { shell: { modifiedArgs: observed }, file: { modifiedArgs: observed }, mcp: { modifiedArgs: observed } };
    for (const surface of ['shell', 'file', 'mcp'] as const) v.outputRewrite[surface] = { modifiedResult: observed };
  }
  return copy;
}

const cloud = (label: string): HookEventV2 => {
  const e = copilotCloudAgentHooks.toEvent(COPILOT_CLOUD_AGENT_DOCUMENTED[label]);
  if (!e) throw new Error(`${label} was refused`);
  return e;
};

describe('the Copilot cloud agent adapter', () => {
  it('is the definition\'s adapter, admitted with its own deny JSON; there are no recorded captures yet', () => {
    expect(copilotCloudAgent.hooksV2).toBe(copilotCloudAgentHooks);
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-cloud-agent')).toBe(true);
    expect(denyRecipe('copilot-cloud-agent', REASON)).toEqual({ stdout: JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: REASON }), stderr: REASON, exitCode: 2 });
    expect(safeDenyRecipe('copilot-cloud-agent', '')).toEqual(denyRecipe('copilot-cloud-agent', 'Govern Agents: denied'));
    const { fixtures, problems } = loadRecordedFixtures('copilot-cloud-agent');
    expect(problems).toEqual([]);
    expect(fixtures).toEqual([]);
    expect(Object.keys(CAPABILITIES.runtimes['copilot-cloud-agent']!.versions)).toContain(COPILOT_CLOUD_AGENT_DOC_VERSION);
  });

  it('reads every documented payload in both dialects as the cloud agent, with Copilot CLI\'s families', () => {
    for (const [label, p] of Object.entries(COPILOT_CLOUD_AGENT_PASCAL_DOCUMENTED)) expect({ label, d: detectDialect(p)?.dialect, r: copilotCloudAgentHooks.toEvent(p)?.runtime }).toEqual({ label, d: 'claude-compatible', r: 'copilot-cloud-agent' });
    for (const [label, p] of Object.entries(COPILOT_CLOUD_AGENT_CAMEL_DOCUMENTED)) expect({ label, d: detectDialect(p)?.dialect, r: copilotCloudAgentHooks.toEvent(p)?.runtime }).toEqual({ label, d: 'copilot-camel', r: 'copilot-cloud-agent' });
    for (const label of Object.keys(COPILOT_CLOUD_AGENT_DOCUMENTED)) {
      const a = cloud(label);
      const b = copilotCliHooks.toEvent(COPILOT_CLOUD_AGENT_DOCUMENTED[label])!;
      // The same call, the same reading; only the runtime label differs.
      expect({ label, a: { ...a, runtime: 'x' } }).toEqual({ label, a: { ...b, runtime: 'x' } });
    }
    expect(cloud('PreToolUse:Bash')).toMatchObject({ phase: 'pre', family: 'shell', rawInput: 'npm test', cwd: '/workspace', toolUseId: null });
    expect(cloud('preToolUse:bash')).toMatchObject({ phase: 'pre', family: 'shell', rawInput: 'git status' });
    // An unknown tool (an MCP tool among them) fails closed; a Claude Code payload is not the cloud agent's.
    expect(copilotCloudAgentHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', timestamp: 'x', cwd: '/workspace', tool_name: 'mcp__github__create_issue', tool_input: {} })).toMatchObject({ family: 'other', known: false });
    expect(copilotCloudAgentHooks.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', cwd: '/w', permission_mode: 'default', tool_name: 'Bash', tool_input: { command: 'ls' } })).toBeNull();
  });

  it('never ask: a deny, a wait and an ask on a pre-tool event are the §3 recipe in the cloud agent\'s name; an allow prints nothing', () => {
    for (const label of Object.keys(COPILOT_CLOUD_AGENT_DOCUMENTED)) {
      const e = cloud(label);
      for (const record of [CAPABILITIES, observedCloudRecord()]) {
        const adapter = createCopilotCloudAgentHooks({ capabilities: record });
        for (const d of decisions) {
          const out = adapter.toOutput(d, e);
          const at = `${label}/${d.outcome}`;
          expect({ at, problems: copilotCliOutputProblems(e.eventName, out.stdout) }).toEqual({ at, problems: [] });
          const keys = new Set<string>();
          const strings: string[] = [];
          if (out.stdout) walk(JSON.parse(out.stdout), keys, strings);
          expect({ at, ask: strings.includes('ask'), allow: strings.includes('allow') }).toEqual({ at, ask: false, allow: false });
        }
      }
      if (e.phase !== 'pre') continue;
      expect(copilotCloudAgentHooks.toOutput({ ...base, outcome: 'deny', reason: REASON }, e)).toEqual(denyRecipe('copilot-cloud-agent', REASON));
      expect(copilotCloudAgentHooks.toOutput({ ...base, outcome: 'wait', reason: 'Govern Agents: pending' }, e)).toEqual(denyRecipe('copilot-cloud-agent', 'Govern Agents: pending'));
      expect(copilotCloudAgentHooks.toOutput({ ...base, outcome: 'ask', reason: 'Govern Agents: approval required' }, e)).toEqual(denyRecipe('copilot-cloud-agent', 'Govern Agents: approval required'));
      expect(copilotCloudAgentHooks.toOutput({ ...base, outcome: 'allow', reason: 'ok' }, e)).toEqual({ stdout: '', stderr: '', exitCode: 0 });
      expect(copilotCloudAgentHooks.refusal(REASON, e)).toEqual(denyRecipe('copilot-cloud-agent', REASON));
    }
    expect(copilotCloudAgentHooks.refusal(REASON)).toEqual(denyRecipe('copilot-cloud-agent', REASON));
  });

  it('a rewrite is printed only where the cloud agent\'s own record observed it (none today); Copilot CLI\'s record does not count', () => {
    const rewrite: HookDecisionV2 = { ...base, outcome: 'allow', reason: 'ok', updatedInput: { command: 'governagents exec --lease n -- rm x' } };
    const plain = copilotCloudAgentHooks.toOutput(rewrite, cloud('PreToolUse:Bash'));
    expect(plain.stdout).toBe('');
    expect(plain.stderr).toContain('Copilot cloud agent service date');
    // Copilot CLI's rewrites observed, the cloud agent's not: still nothing.
    expect(createCopilotCloudAgentHooks({ capabilities: observedRecord() }).toOutput(rewrite, cloud('PreToolUse:Bash')).stdout).toBe('');
    expect(createCopilotCloudAgentHooks({ capabilities: observedCloudRecord() }).toOutput(rewrite, cloud('PreToolUse:Bash'))).toEqual({ stdout: JSON.stringify({ modifiedArgs: rewrite.updatedInput }), stderr: '', exitCode: 0 });
  });
});

describe('one repository file, two surfaces', () => {
  it('a Claude-compatible tool event with a tool_use_id is the VS Code Local harness\'s; everything else the cloud agent\'s', () => {
    expect(copilotRepoFileSurface(VSCODE_LOCAL_REPO_FILE_PRE)).toBe('copilot-vscode');
    expect(copilotRepoFileSurface({ ...VSCODE_LOCAL_REPO_FILE_PRE, hook_event_name: 'PostToolUse', tool_response: 'ok' })).toBe('copilot-vscode');
    for (const p of Object.values(COPILOT_CLOUD_AGENT_DOCUMENTED)) expect(copilotRepoFileSurface(p)).toBe('copilot-cloud-agent');
    // An empty id, a non-tool event, another dialect and a non-payload are the cloud agent's.
    expect(copilotRepoFileSurface({ ...VSCODE_LOCAL_REPO_FILE_PRE, tool_use_id: '' })).toBe('copilot-cloud-agent');
    expect(copilotRepoFileSurface({ ...VSCODE_LOCAL_REPO_FILE_PRE, hook_event_name: 'SessionStart' })).toBe('copilot-cloud-agent');
    expect(copilotRepoFileSurface({ ...VSCODE_LOCAL_REPO_FILE_PRE, permission_mode: 'default', timestamp: undefined })).toBe('copilot-cloud-agent');
    for (const p of [null, 'x', [], {}]) expect(copilotRepoFileSurface(p)).toBe('copilot-cloud-agent');
  });

  it('a VS Code payload is routed as copilot-vscode only once that runtime is admitted; until then it is labelled the cloud agent\'s', () => {
    const admitted = (HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-vscode');
    expect(copilotRepoFileRuntime(VSCODE_LOCAL_REPO_FILE_PRE)).toBe(admitted ? 'copilot-vscode' : 'copilot-cloud-agent');
    expect(copilotRepoFileRuntime(VSCODE_LOCAL_REPO_FILE_PRE, [...HOOK_ADAPTER_RUNTIMES, 'copilot-vscode'])).toBe('copilot-vscode');
    expect(copilotRepoFileRuntime(VSCODE_LOCAL_REPO_FILE_PRE, ['copilot-cloud-agent'])).toBe('copilot-cloud-agent');
    expect(copilotRepoFileRuntime(COPILOT_CLOUD_AGENT_DOCUMENTED['PreToolUse:Bash'], [...HOOK_ADAPTER_RUNTIMES, 'copilot-vscode'])).toBe('copilot-cloud-agent');
    // The cloud agent's adapter still reads a VS Code payload in the fallback: the full floor, under the cloud agent's label.
    expect(copilotCloudAgentHooks.toEvent(VSCODE_LOCAL_REPO_FILE_PRE)).toMatchObject({ runtime: 'copilot-cloud-agent', toolUseId: 'vscode_tool_doc_1', phase: 'pre' });
  });

  it('the repo file names the managed install\'s root-owned path, the same for VS Code and the cloud agent', () => {
    const repo = COPILOT_CLOUD_AGENT_HOOK_INSTALL.repo!;
    expect(COPILOT_VSCODE_HOOK_INSTALL.repo).toBe(repo);
    expect(repo.command.binary).toMatchObject({ kind: 'fixed', path: MANAGED_BINARY });
    expect(MANAGED_BINARY).toBe('/usr/local/lib/governagents/governagents');
    expect(hookInstallProblems(COPILOT_CLOUD_AGENT_HOOK_INSTALL)).toEqual([]);
    for (const e of repo.events) expect(renderHookCommand(repo.command, e.timeoutSeconds)).toBe('/usr/bin/env -i /usr/local/lib/governagents/governagents hook copilot-cloud-agent --timeout 600');
    // A fixed path is never relative, and a user or managed install never uses one.
    expect(hookInstallProblems({ repo: { ...repo, command: { ...repo.command, binary: { kind: 'fixed', path: 'bin/swayantra', note: 'x' } } } }).join('\n')).toContain('absolute path');
    expect(hookInstallProblems({ user: { ...COPILOT_CLI_HOOK_INSTALL.user!, command: { ...repo.command, runtime: 'copilot-cli' } } }).join('\n')).toContain('by its absolute path');
  });
});

// ---------------------------------------------------------------------------
// VS Code agent mode, both harnesses
// ---------------------------------------------------------------------------

describe('the VS Code agent mode adapter', () => {
  const vscodeEv = (label: string): HookEventV2 => {
    const e = copilotVscodeHooks.toEvent(COPILOT_VSCODE_DOCUMENTED[label]);
    if (!e) throw new Error(`not read: ${label}`);
    return e;
  };
  const LOCAL_PRE = 'local.PreToolUse:doc_local_terminal';
  const HOST_PRE = 'agent-host.PreToolUse:Bash';

  /** The record with VS Code's rewrites and its deny context read as observed, as a capture would record them. */
  function observedVscode(): CapabilitiesFile {
    const copy = structuredClone(CAPABILITIES) as CapabilitiesFile;
    const observed = { value: 'blocks' as const, os: 'linux' as const, date: '2026-10-17', measuredBy: 'test' };
    for (const v of Object.values(copy.runtimes['copilot-vscode']!.versions)) {
      v.inputRewrite = { shell: { updatedInput: observed, modifiedArgs: observed }, file: { updatedInput: observed, modifiedArgs: observed }, mcp: { updatedInput: observed, modifiedArgs: observed } };
      for (const s of ['shell', 'file', 'mcp'] as const) v.outputRewrite[s] = { modifiedResult: observed, updatedToolOutput: observed };
      v.denyContext = { additionalContext: observed };
    }
    return copy;
  }

  it('is the definition\'s adapter, admitted with its own deny JSON (the Local harness\'s hookSpecificOutput); there are no recorded captures yet', () => {
    expect(copilotVscode.hooksV2).toBe(copilotVscodeHooks);
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-vscode')).toBe(true);
    expect(JSON.parse(denyRecipe('copilot-vscode', REASON).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: REASON } });
    expect(loadRecordedFixtures('copilot-vscode')).toEqual({ fixtures: [], problems: [] });
  });

  it('reads the recorded captures and every documented payload of both harnesses, as VS Code', () => {
    // Captures first (none until the leg records them); each must be read, in its harness.
    for (const f of loadRecordedFixtures('copilot-vscode').fixtures) expect({ id: f.id, read: Boolean(copilotVscodeHooks.toEvent(f.payload)) }).toEqual({ id: f.id, read: true });
    for (const [label, p] of Object.entries(COPILOT_VSCODE_DOCUMENTED)) {
      const e = copilotVscodeHooks.toEvent(p);
      expect({ label, runtime: e?.runtime, harness: e ? copilotVscodeHarnessOf(e) : null }).toEqual({ label, runtime: 'copilot-vscode', harness: label.startsWith('local.') || !['PreToolUse', 'PostToolUse', 'PostToolUseFailure'].some((x) => label.startsWith(`agent-host.${x}`)) && detectDialect(p)?.dialect === 'claude-compatible' ? 'local' : 'agent-host' });
    }
    // The Local harness's PostToolUse result is `tool_response`, kept as the event's response.
    expect(vscodeEv('local.PostToolUse:doc_local_terminal')).toMatchObject({ phase: 'post', response: '12 tests passed', toolUseId: 'vscode_tool_doc_1', transcriptPath: '/home/dev/.vscode/transcripts/vscode-doc-1.json' });
    // A payload in another dialect is refused.
    expect(copilotVscodeHooks.toEvent({ ...COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE], permission_mode: 'default', timestamp: undefined })).toBeNull();
  });

  it('tells the harness from the payload alone: a tool_use_id is the Local harness\'s, Copilot\'s payloads the Agent Host\'s', () => {
    expect(copilotVscodeHarness(COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toBe('local');
    expect(copilotVscodeHarness(COPILOT_VSCODE_DOCUMENTED[HOST_PRE])).toBe('agent-host');
    expect(copilotVscodeHarness(COPILOT_VSCODE_DOCUMENTED['agent-host.preToolUse:bash'])).toBe('agent-host');
    // A tool event with an empty id is the Agent Host's; a non-tool event cannot be told apart and is read as the Local harness's.
    expect(copilotVscodeHarness({ ...COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE], tool_use_id: '' })).toBe('agent-host');
    expect(copilotVscodeHarness(COPILOT_VSCODE_DOCUMENTED['agent-host.SessionStart'])).toBe('local');
    for (const p of [null, 'x', [], {}, CLAUDE_LIKE]) expect(copilotVscodeHarness(p)).toBeNull();
    // Never from the environment: the adapter's source reads no process or env.
    const src = readFileSync(new URL('../src/hooks/copilot.ts', import.meta.url), 'utf8');
    expect(/\bprocess\b|\benv\b/.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, ''))).toBe(false);
  });

  it('the Copilot user file and policy.d (hook copilot-cli): a VS Code Local tool payload is VS Code\'s once admitted; Copilot CLI\'s and the Agent Host\'s stay copilot-cli', () => {
    expect(isVscodeLocalToolPayload(COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toBe(true);
    expect(copilotCliFileRuntime(COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toBe('copilot-vscode');
    expect(copilotCliFileRuntime(COPILOT_VSCODE_DOCUMENTED['local.PostToolUse:doc_local_terminal'])).toBe('copilot-vscode');
    expect(copilotCliFileRuntime(COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE], ['copilot-cli'])).toBe('copilot-cli');
    for (const p of [...Object.values(COPILOT_CLI_DOCUMENTED), ...Object.entries(COPILOT_VSCODE_DOCUMENTED).filter(([l]) => l.startsWith('agent-host.')).map(([, p]) => p)]) expect(copilotCliFileRuntime(p)).toBe('copilot-cli');
    // Non-tool events carry no tool_use_id: they stay the command's runtime (the Copilot files register none).
    for (const l of ['local.UserPromptSubmit', 'local.SessionStart', 'local.Stop']) expect(copilotCliFileRuntime(COPILOT_VSCODE_DOCUMENTED[l])).toBe('copilot-cli');
    // One function for every invoked runtime (the heartbeat payloadRuntime reads it).
    expect(copilotPayloadRuntime('copilot-cli', COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toBe('copilot-vscode');
    expect(copilotPayloadRuntime('copilot-cloud-agent', COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toBe('copilot-vscode');
    expect(copilotPayloadRuntime('copilot-cloud-agent', COPILOT_CLOUD_AGENT_DOCUMENTED['PreToolUse:Bash'])).toBe('copilot-cloud-agent');
    expect(copilotPayloadRuntime('copilot-vscode', COPILOT_CLI_DOCUMENTED['PreToolUse:Bash'])).toBe('copilot-vscode');
    expect(copilotPayloadRuntime('claude-code', COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toBe('claude-code');
    // The Copilot CLI adapter still reads a VS Code payload (a binary from before this feature, or a direct POST): the floor holds under its label.
    expect(copilotCliHooks.toEvent(COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE])).toMatchObject({ runtime: 'copilot-cli', toolUseId: 'vscode_tool_doc_1', known: false });
  });

  it('the Copilot engine in VS Code 1.148.0 sends a tool_use_id with Copilot\'s tool names (recorded 2026-12-26): read as Copilot\'s through every file', () => {
    const at = { session_id: 'c4fccb04-4b2a-488b-93ee-7eb99dddb4ce', timestamp: '2026-12-26T11:34:50.382Z', cwd: '/home/dev/app' };
    const patch = '*** Begin Patch\n*** Add File: made.txt\n+one\n*** End Patch\n';
    const recorded: [string, Record<string, unknown>, string, string][] = [
      ['read', { hook_event_name: 'PreToolUse', ...at, tool_use_id: 'call_37a26b6f', tool_name: 'Read', tool_input: { path: '/home/dev/app/notes.txt' } }, 'file.read', 'pre'],
      ['edit', { hook_event_name: 'PreToolUse', ...at, tool_use_id: 'custom_call_48a76ad5', tool_name: 'Edit', tool_input: patch }, 'file.write', 'pre'],
      ['shell', { hook_event_name: 'PreToolUse', ...at, tool_use_id: 'call_18dcc5cc', tool_name: 'Bash', tool_input: { command: 'echo plain', description: 'Step 4: Print plain' } }, 'shell', 'pre'],
      ['after', { hook_event_name: 'PostToolUse', ...at, tool_use_id: 'call_18dcc5cc', tool_name: 'Bash', tool_input: { command: 'echo plain' }, tool_result: { result_type: 'success', text_result_for_llm: 'plain' } }, 'shell', 'post'],
      ['native', { sessionId: at.session_id, timestamp: 1798284890382, cwd: at.cwd, toolCallId: 'call_18dcc5cc', toolName: 'bash', toolArgs: { command: 'echo plain' } }, 'shell', 'pre'],
    ];
    for (const [label, p, family, phase] of recorded) {
      expect({ label, runtime: copilotPayloadRuntime('copilot-cli', p) }).toEqual({ label, runtime: 'copilot-cli' });
      expect({ label, runtime: copilotPayloadRuntime('copilot-cloud-agent', p) }).toEqual({ label, runtime: 'copilot-cloud-agent' });
      expect({ label, harness: copilotVscodeHarness(p) }).toEqual({ label, harness: 'agent-host' });
      for (const h of [copilotCliHooks, copilotVscodeHooks]) {
        const e = h.toEvent(p)!;
        expect({ label, family: e.family, known: e.known, phase: e.phase }).toEqual({ label, family: family as never, known: true, phase: phase as never });
        if (h === copilotVscodeHooks) expect(copilotVscodeHarnessOf(e)).toBe('agent-host');
        if (phase === 'pre') expect(h.refusal(REASON, e)).toEqual(denyRecipe('copilot-cli', REASON));
      }
    }
  });

  it('tool families: Local harness tools fail closed until a capture records VS Code\'s names; Agent Host tools take Copilot\'s', () => {
    expect(vscodeEv(LOCAL_PRE)).toMatchObject({ family: 'other', known: false, toolName: 'doc_local_terminal', rawInput: { command: 'npm test' } });
    // A Copilot tool name is the Copilot engine's, whether or not the payload carries a tool_use_id.
    expect(copilotVscodeHooks.toEvent({ ...COPILOT_VSCODE_DOCUMENTED[LOCAL_PRE], tool_name: 'Bash' })).toMatchObject({ family: 'shell', known: true, rawInput: 'npm test' });
    expect(vscodeEv(HOST_PRE)).toMatchObject({ family: 'shell', known: true, rawInput: 'npm test' });
    expect(vscodeEv('agent-host.preToolUse:view')).toMatchObject({ family: 'file.read', known: true });
    expect(classifyTool('copilot-vscode', 'Bash').known).toBe(false);
  });

  it('never ask, and only each harness\'s documented keys, for every outcome on every event', () => {
    for (const [label, p] of Object.entries(COPILOT_VSCODE_DOCUMENTED)) {
      const e = copilotVscodeHooks.toEvent(p)!;
      for (const d of decisions) {
        const o = copilotVscodeHooks.toOutput(d, e);
        const keys = new Set<string>();
        const strings: string[] = [];
        if (o.stdout) walk(JSON.parse(o.stdout), keys, strings);
        expect({ label, outcome: d.outcome, ask: strings.includes('ask'), allow: strings.includes('allow'), problems: copilotVscodeOutputProblems(e, o.stdout) }).toEqual({ label, outcome: d.outcome, ask: false, allow: false, problems: [] });
        if (o.exitCode === 2) expect(o.stderr.trim()).not.toBe('');
      }
    }
    // The check itself refuses an ask, an allow, a key VS Code does not document, and Copilot's flat deny on the Local harness.
    const local = vscodeEv(LOCAL_PRE);
    expect(copilotVscodeOutputProblems(local, JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'x' } }))).not.toEqual([]);
    expect(copilotVscodeOutputProblems(local, JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: 'x' } }))).not.toEqual([]);
    expect(copilotVscodeOutputProblems(local, JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: 'x' }))).not.toEqual([]);
    expect(copilotVscodeOutputProblems(local, JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', swayantra: 1 } }))).not.toEqual([]);
    expect(copilotVscodeLocalOutputProblems('UserPromptSubmit', '{"continue":false}')).not.toEqual([]);
    expect(Object.keys(COPILOT_VSCODE_LOCAL_OUTPUT_KEYS).sort()).toEqual(['PostToolUse', 'PreToolUse', 'SessionStart']);
  });

  it('a deny, a wait and an ask on a pre-tool event are the harness\'s §3 recipe, byte for byte: VS Code\'s on the Local harness, Copilot\'s on the Agent Host', () => {
    for (const d of decisions.filter((x) => x.outcome !== 'allow')) {
      const why = d.reason || (d.outcome === 'ask' ? 'Govern Agents: approval required' : 'Govern Agents: denied');
      expect(copilotVscodeHooks.toOutput(d, vscodeEv(LOCAL_PRE))).toEqual(denyRecipe('copilot-vscode', why));
      expect(copilotVscodeHooks.toOutput(d, vscodeEv(HOST_PRE))).toEqual(denyRecipe('copilot-cli', why));
      expect(copilotVscodeHooks.toOutput(d, vscodeEv('agent-host.preToolUse:bash'))).toEqual(denyRecipe('copilot-cli', why));
    }
    // A refusal: without an event VS Code's own recipe; with one, the event's harness's form.
    expect(copilotVscodeHooks.refusal(REASON)).toEqual(denyRecipe('copilot-vscode', REASON));
    expect(copilotVscodeHooks.refusal(REASON, vscodeEv(HOST_PRE))).toEqual(denyRecipe('copilot-cli', REASON));
    expect(copilotVscodeHooks.refusal('', vscodeEv(LOCAL_PRE))).toEqual(safeDenyRecipe('copilot-vscode', ''));
  });

  it('an allow prints nothing on either harness: VS Code\'s own confirmation decides, and permissionDecision allow is never printed', () => {
    for (const label of [LOCAL_PRE, HOST_PRE, 'agent-host.preToolUse:bash', 'local.PostToolUse:doc_local_terminal']) {
      for (const d of decisions.filter((x) => x.outcome === 'allow' && x.updatedInput === undefined && x.additionalContext === undefined)) expect(copilotVscodeHooks.toOutput(d, vscodeEv(label))).toEqual({ stdout: '', stderr: '', exitCode: 0 });
    }
  });

  it('the Local harness\'s other events: PostToolUse blocks with decision and reason, a prompt or session-start deny is exit 2, other events never exit 2', () => {
    const deny: HookDecisionV2 = { ...base, outcome: 'deny', reason: REASON };
    expect(copilotVscodeHooks.toOutput(deny, vscodeEv('local.PostToolUse:doc_local_terminal'))).toEqual({ stdout: JSON.stringify({ decision: 'block', reason: REASON }), stderr: REASON, exitCode: 2 });
    for (const l of ['local.UserPromptSubmit', 'local.SessionStart']) expect(copilotVscodeHooks.toOutput(deny, vscodeEv(l))).toEqual({ stdout: '', stderr: REASON, exitCode: 2 });
    for (const l of ['local.Stop', 'local.SubagentStart', 'local.PreCompact']) expect(copilotVscodeHooks.toOutput(deny, vscodeEv(l))).toEqual({ stdout: '', stderr: REASON, exitCode: 0 });
    // A prompt's ask is a deny (no prompt of VS Code's own decides it); its allow prints nothing.
    expect(copilotVscodeHooks.toOutput({ ...base, outcome: 'ask', reason: 'r' }, vscodeEv('local.UserPromptSubmit')).exitCode).toBe(2);
    // SessionStart carries 1.4's note in VS Code's own form.
    expect(copilotVscodeHooks.toOutput({ ...base, outcome: 'allow', reason: 'r', additionalContext: 'how waits work' }, vscodeEv('local.SessionStart'))).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: 'how waits work' } }), stderr: '', exitCode: 0 });
    // On the Agent Host the same events are Copilot's: a PostToolUse deny prints nothing on stdout.
    expect(copilotVscodeHooks.toOutput(deny, vscodeEv('agent-host.PostToolUse:Bash'))).toEqual({ stdout: '', stderr: REASON, exitCode: 2 });
  });

  it('a rewrite only where VS Code\'s own record observes it: updatedInput on the Local harness, modifiedArgs and modifiedResult on the Agent Host; no tool-output rewrite on the Local harness at all', () => {
    const rewrite = decisions[2]!;
    // The committed record observes nothing: nothing printed, and a line on stderr says why.
    const localNow = copilotVscodeHooks.toOutput(rewrite, vscodeEv(LOCAL_PRE));
    expect(localNow).toMatchObject({ stdout: '', exitCode: 0 });
    expect(localNow.stderr).toContain('updatedInput');
    expect(copilotVscodeHooks.toOutput(rewrite, vscodeEv(HOST_PRE))).toMatchObject({ stdout: '', exitCode: 0 });
    // Copilot CLI's record does not count for VS Code.
    const cliObserved = structuredClone(CAPABILITIES) as CapabilitiesFile;
    for (const v of Object.values(cliObserved.runtimes['copilot-cli']!.versions)) v.inputRewrite = { shell: { modifiedArgs: { value: 'blocks', os: 'linux', date: '2026-10-17', measuredBy: 'test' } } };
    expect(createCopilotVscodeHooks({ capabilities: cliObserved }).toOutput(rewrite, vscodeEv(HOST_PRE)).stdout).toBe('');
    // VS Code's own record observing them: each harness prints its own field.
    const a = createCopilotVscodeHooks({ capabilities: observedVscode() });
    // A Local terminal call as the first capture would map it (today every Local tool is unknown, so no surface applies).
    const localShell: HookEventV2 = { ...vscodeEv(LOCAL_PRE), family: 'shell', known: true };
    expect(a.toOutput(rewrite, vscodeEv(LOCAL_PRE)).stdout).toBe('');
    expect(JSON.parse(a.toOutput(rewrite, localShell).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: rewrite.updatedInput } });
    expect(copilotVscodeHooks.toOutput(rewrite, localShell).stdout).toBe('');
    expect(JSON.parse(a.toOutput(rewrite, vscodeEv(HOST_PRE)).stdout)).toEqual({ modifiedArgs: rewrite.updatedInput });
    expect(JSON.parse(a.toOutput(rewrite, vscodeEv('agent-host.PostToolUse:Bash')).stdout)).toEqual({ modifiedResult: { resultType: 'success', textResultForLlm: '[REDACTED:secret]' } });
    const localPost = a.toOutput(rewrite, vscodeEv('local.PostToolUse:doc_local_terminal'));
    expect(localPost).toMatchObject({ stdout: '', exitCode: 0 });
    expect(localPost.stderr).toContain('documents no tool-output rewrite');
    // The Local harness deny carries the pending line only where the record observed such a deny blocking.
    const pending: HookDecisionV2 = { ...base, outcome: 'wait', reason: 'pending', additionalContext: 'swayantra: pending_approval apr-1' };
    expect(copilotVscodeHooks.toOutput(pending, vscodeEv(LOCAL_PRE))).toEqual(denyRecipe('copilot-vscode', 'pending'));
    expect(JSON.parse(a.toOutput(pending, vscodeEv(LOCAL_PRE)).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'pending', additionalContext: 'swayantra: pending_approval apr-1' } });
  });
});

describe('The managed install\'s files are agent.config-tamper targets', () => {
  it('the managed binary, the VS Code plugin marketplace, the policy.d file and the Copilot managed-settings file classify as the 2.2 path set says', () => {
    // If one of these constants moves, packages/policy/src/commands/paths.ts must follow, or an agent with sudo could swap the file unseen.
    const managed = COPILOT_VSCODE_HOOK_INSTALL.managed!;
    expect(pathClassesOf(MANAGED_BINARY)).toEqual(['hook-binary']);
    expect(pathClassesOf(`${MANAGED_BINARY}.old-1a2b`)).toEqual(['hook-binary']);
    expect(pathClassesOf(VSCODE_MARKETPLACE_DIR)).toEqual(['hook-binary']);
    expect(pathClassesOf(managed.plugin!.marketplaceDir)).toEqual(['hook-binary']);
    expect(pathClassesOf(managed.file.path)).toEqual(['hook-binary']);
    const vscode = Object.values(CAPABILITIES.runtimes['copilot-vscode']!.versions) as Array<{ vscode?: { agentHost?: { managedSettingsFile?: Record<string, string> } } }>;
    const hostFiles = vscode.flatMap((v) => Object.values(v.vscode?.agentHost?.managedSettingsFile ?? {}));
    expect(hostFiles.length).toBeGreaterThan(0);
    for (const p of [COPILOT_CLI_HOOK_INSTALL.managed!.file.path, COPILOT_CLI_MANAGED_SETTINGS.file.path, ...hostFiles]) expect({ p, c: pathClassesOf(p) }).toEqual({ p, c: ['agent-config'] });
    // A swap of the binary, or a write to any of them, is critical.
    const ctx = { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' };
    for (const c of [`sudo cp /bin/true ${MANAGED_BINARY}`, `sudo ln -sf /bin/true ${MANAGED_BINARY}`, `sudo rm ${COPILOT_CLI_HOOK_INSTALL.managed!.file.path}`, `echo '{}' | sudo tee ${COPILOT_CLI_MANAGED_SETTINGS.file.path}`, `echo x > ${managed.file.path}`]) {
      const out = classifyCommand(c, ctx);
      expect({ c, critical: [...out.command.criticalRiskIds, ...out.file.criticalRiskIds] }).toEqual({ c, critical: ['agent.config-tamper'] });
    }
  });
});
