/**
 * Hook conformance: no runtime joins the hook route or the binary
 * without an adapter that passes `runHookConformance`, and the gate itself catches each way an
 * adapter can break the §3 output contract.
 *
 * The fixtures are the recorded captures (`test/fixtures/<runtime>/<version>/`, through
 * `loadRecordedFixtures`) and, until the first live-harness capture run records any, the payloads
 * the vendors document with fake values (`claude-code-documented-payloads.ts`,
 * `cursor-documented-payloads.ts`). Their families below are stated from the vendors' tool
 * references, not read from the adapters.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ALLOW_PRINTS_NOTHING_RUNTIMES,
  CAPABILITIES,
  CONNECTORS,
  HOOK_ADAPTER_RUNTIMES,
  HOOK_CONFORMANCE_PROFILES,
  NEVER_ASK_RUNTIMES,
  claudeCodeHooksV2,
  connector,
  createClaudeCodeHooksV2,
  runHookConformance,
  type CapabilitiesFile,
  type ConformanceReport,
  type ConnectorDefinition,
  type HookAdapterV2,
  type HookFixture,
} from '../src/index';
import { DENY_RUNTIMES, HOOK_EVENT_RUNTIMES, type HookPhase, type ToolFamily } from '../src/hooks';
import { CLAUDE_CODE_DOCUMENTED, cursorImportedPreToolUse } from './claude-code-documented-payloads';
import { CURSOR_DOCUMENTED, CURSOR_DOC_VERSION } from './cursor-documented-payloads';
import { CODEX_DOCUMENTED, CODEX_DOC_VERSION } from './codex-documented-payloads';
import { COPILOT_CLI_DOCUMENTED, COPILOT_CLI_DOC_VERSION } from './copilot-cli-documented-payloads';
import { COPILOT_CLOUD_AGENT_DOCUMENTED, COPILOT_CLOUD_AGENT_DOC_VERSION } from './copilot-cloud-agent-documented-payloads';
import { COPILOT_VSCODE_DOCUMENTED, COPILOT_VSCODE_DOC_VERSION } from './copilot-vscode-documented-payloads';
import { EXPECTED_FAMILIES_FILE, loadRecordedFixtures } from './fixtures';

type Expect = { family: ToolFamily; phase: HookPhase };
const e = (family: ToolFamily, phase: HookPhase): Expect => ({ family, phase });

/** Claude Code's documented payloads, by label: the family each tool belongs to (code.claude.com/docs/en/tools-reference). */
const CLAUDE_CODE_EXPECT: Record<string, Expect> = {
  'PreToolUse:Bash': e('shell', 'pre'),
  'PreToolUse:PowerShell': e('shell', 'pre'),
  'PreToolUse:Monitor': e('shell', 'pre'),
  'PreToolUse:Write': e('file.write', 'pre'),
  'PreToolUse:Edit': e('file.write', 'pre'),
  'PreToolUse:NotebookEdit': e('file.write', 'pre'),
  'PreToolUse:Read': e('file.read', 'pre'),
  'PreToolUse:Glob': e('file.read', 'pre'),
  'PreToolUse:Grep': e('file.read', 'pre'),
  'PreToolUse:LSP': e('file.read', 'pre'),
  'PreToolUse:WebFetch': e('web.fetch', 'pre'),
  'PreToolUse:WebSearch': e('web.search', 'pre'),
  'PreToolUse:Agent': e('agent', 'pre'),
  'PreToolUse:AskUserQuestion': e('other', 'pre'),
  'PreToolUse:ExitPlanMode': e('other', 'pre'),
  'PreToolUse:Skill': e('other', 'pre'),
  'PreToolUse:TodoWrite': e('other', 'pre'),
  'PreToolUse:mcp__github__search_repositories': e('mcp', 'pre'),
  'PreToolUse:mcp__plugin_my-plugin_db__query': e('mcp', 'pre'),
  'PreToolUse:mcp__brave-search__web_search': e('mcp', 'pre'),
  PermissionRequest: e('shell', 'permission-request'),
  'PostToolUse:Write': e('file.write', 'post'),
  'PostToolUse:Bash': e('shell', 'post'),
  'PostToolUse:mcp': e('mcp', 'post'),
  PostToolUseFailure: e('shell', 'post'),
  UserPromptSubmit: e('prompt', 'prompt'),
  SessionStart: e('other', 'session-start'),
  Stop: e('other', 'other'),
  Notification: e('other', 'other'),
  PreCompact: e('other', 'other'),
  SessionEnd: e('other', 'other'),
};

/** Cursor's documented payloads, by label (cursor.com/docs/agent/hooks and its third-party hooks page). */
const CURSOR_EXPECT: Record<string, Expect> = {
  'preToolUse:Shell': e('shell', 'pre'),
  'preToolUse:Read': e('file.read', 'pre'),
  'preToolUse:Grep': e('file.read', 'pre'),
  'preToolUse:Write': e('file.write', 'pre'),
  'preToolUse:Delete': e('file.delete', 'pre'),
  'preToolUse:Task': e('agent', 'pre'),
  'preToolUse:WebFetch': e('web.fetch', 'pre'),
  'preToolUse:WebSearch': e('web.search', 'pre'),
  'preToolUse:MCP:create_issue': e('mcp', 'pre'),
  'postToolUse:Shell': e('shell', 'post'),
  'postToolUse:MCP': e('mcp', 'post'),
  postToolUseFailure: e('shell', 'post'),
  beforeShellExecution: e('shell', 'pre'),
  afterShellExecution: e('shell', 'post'),
  'beforeMCPExecution:stdio': e('mcp', 'pre'),
  'beforeMCPExecution:http': e('mcp', 'pre'),
  afterMCPExecution: e('mcp', 'post'),
  beforeReadFile: e('file.read', 'pre'),
  afterFileEdit: e('file.write', 'post'),
  beforeSubmitPrompt: e('prompt', 'prompt'),
  sessionStart: e('other', 'session-start'),
  sessionEnd: e('other', 'other'),
  stop: e('other', 'other'),
  preCompact: e('other', 'other'),
  subagentStart: e('other', 'other'),
  afterAgentResponse: e('other', 'other'),
  workspaceOpen: e('other', 'other'),
};

/** Codex's documented payloads, by label (learn.chatgpt.com/docs/hooks, read 2026-10-16: its tool list). */
const CODEX_EXPECT: Record<string, Expect> = {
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

/**
 * Copilot CLI's documented payloads, by label (docs.github.com/en/copilot/reference/hooks-reference, read
 * 2026-10-16): the tool-name table and the Claude-format mapping table. PermissionRequest is not governed (no input is
 * documented and Govern Agents does not install it), so it is `other`.
 */
const COPILOT_CLI_EXPECT: Record<string, Expect> = {
  'PreToolUse:Bash': e('shell', 'pre'),
  'PreToolUse:Read': e('file.read', 'pre'),
  'PreToolUse:Write': e('file.write', 'pre'),
  'PreToolUse:Edit': e('file.write', 'pre'),
  'PreToolUse:Grep': e('file.read', 'pre'),
  'PreToolUse:Glob': e('file.read', 'pre'),
  'PreToolUse:WebFetch': e('web.fetch', 'pre'),
  'PreToolUse:WebSearch': e('web.search', 'pre'),
  'PreToolUse:Agent': e('agent', 'pre'),
  'PreToolUse:AskUserQuestion': e('other', 'pre'),
  'PreToolUse:TodoWrite': e('other', 'pre'),
  'PostToolUse:Bash': e('shell', 'post'),
  'PostToolUseFailure:Bash': e('shell', 'post'),
  UserPromptSubmit: e('prompt', 'prompt'),
  SessionStart: e('other', 'session-start'),
  PermissionRequest: e('other', 'other'),
  Stop: e('other', 'other'),
  'preToolUse:bash': e('shell', 'pre'),
  'preToolUse:powershell': e('shell', 'pre'),
  'preToolUse:view': e('file.read', 'pre'),
  'preToolUse:create': e('file.write', 'pre'),
  'preToolUse:edit': e('file.write', 'pre'),
  'preToolUse:str_replace_editor': e('file.write', 'pre'),
  'preToolUse:apply_patch': e('file.write', 'pre'),
  'preToolUse:grep': e('file.read', 'pre'),
  'preToolUse:rg': e('file.read', 'pre'),
  'preToolUse:glob': e('file.read', 'pre'),
  'preToolUse:web_fetch': e('web.fetch', 'pre'),
  'preToolUse:web_search': e('web.search', 'pre'),
  'preToolUse:task': e('agent', 'pre'),
  'preToolUse:ask_user': e('other', 'pre'),
  'preToolUse:update_todo': e('other', 'pre'),
  'postToolUse:bash': e('shell', 'post'),
  'postToolUseFailure:bash': e('shell', 'post'),
  userPromptSubmitted: e('prompt', 'prompt'),
  sessionStart: e('other', 'session-start'),
  sessionEnd: e('other', 'other'),
};

/**
 * The Copilot cloud agent's documented payloads, by label (the same hooks reference): Copilot CLI's families,
 * since GitHub documents one format for both surfaces.
 */
const COPILOT_CLOUD_AGENT_EXPECT: Record<string, Expect> = Object.fromEntries(Object.keys(COPILOT_CLOUD_AGENT_DOCUMENTED).map((label) => [label, COPILOT_CLI_EXPECT[label]!]));

/**
 * VS Code agent mode's documented payloads, by label. Local harness: VS Code documents no tool name, so the fake
 * tools are unknown (`other`, failing closed); the events by the Local hooks reference. Agent Host: Copilot's payloads,
 * so Copilot CLI's families.
 */
const COPILOT_VSCODE_EXPECT: Record<string, Expect> = {
  'local.PreToolUse:doc_local_terminal': e('other', 'pre'),
  'local.PreToolUse:doc_local_edit': e('other', 'pre'),
  'local.PostToolUse:doc_local_terminal': e('other', 'post'),
  'local.UserPromptSubmit': e('prompt', 'prompt'),
  'local.SessionStart': e('other', 'session-start'),
  'local.Stop': e('other', 'other'),
  'local.SubagentStart': e('other', 'other'),
  'local.PreCompact': e('other', 'other'),
  ...Object.fromEntries(Object.keys(COPILOT_CLI_EXPECT).map((label) => [`agent-host.${label}`, COPILOT_CLI_EXPECT[label]!])),
};

/** The vendor-documented payloads of a runtime as fixtures (fake values, not captures). */
function documentedFixtures(runtime: string): HookFixture[] {
  if (runtime === 'copilot-cloud-agent') return Object.entries(COPILOT_CLOUD_AGENT_DOCUMENTED).map(([label, payload]) => ({ id: `documented:${label}`, payload, version: COPILOT_CLOUD_AGENT_DOC_VERSION, expect: COPILOT_CLOUD_AGENT_EXPECT[label]! }));
  if (runtime === 'copilot-vscode') return Object.entries(COPILOT_VSCODE_DOCUMENTED).map(([label, payload]) => ({ id: `documented:${label}`, payload, version: COPILOT_VSCODE_DOC_VERSION, expect: COPILOT_VSCODE_EXPECT[label]! }));
  if (runtime === 'claude-code') return Object.entries(CLAUDE_CODE_DOCUMENTED).map(([label, payload]) => ({ id: `documented:${label}`, payload, expect: CLAUDE_CODE_EXPECT[label]! }));
  if (runtime === 'copilot-cli') return Object.entries(COPILOT_CLI_DOCUMENTED).map(([label, payload]) => ({ id: `documented:${label}`, payload, version: COPILOT_CLI_DOC_VERSION, expect: COPILOT_CLI_EXPECT[label]! }));
  if (runtime === 'codex') return Object.entries(CODEX_DOCUMENTED).map(([label, payload]) => ({ id: `documented:${label}`, payload, version: CODEX_DOC_VERSION, expect: CODEX_EXPECT[label]! }));
  if (runtime === 'cursor') {
    return [
      ...Object.entries(CURSOR_DOCUMENTED).map(([label, payload]) => ({ id: `documented:${label}`, payload, version: CURSOR_DOC_VERSION, expect: CURSOR_EXPECT[label]! })),
      // A Claude Code hook Cursor imported, answered in Claude Code's form.
      { id: 'documented:claude-import:PreToolUse:Bash', payload: cursorImportedPreToolUse, version: CURSOR_DOC_VERSION, expect: e('shell', 'pre') },
    ];
  }
  return [];
}

/** Recorded captures first (none until the first live-harness capture run), then the documented payloads. */
function fixturesFor(runtime: string): HookFixture[] {
  return [...loadRecordedFixtures(runtime).fixtures, ...documentedFixtures(runtime)];
}

const failed = (r: ConformanceReport) => r.cases.filter((c) => !c.ok).map((c) => `${c.id}: ${c.detail}`);
const PHASE3 = ['codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;

describe('runHookConformance: the runtimes the route and the binary accept', () => {
  it('the documented payloads have a stated family for every label', () => {
    expect(Object.keys(CLAUDE_CODE_DOCUMENTED).filter((k) => !CLAUDE_CODE_EXPECT[k])).toEqual([]);
    expect(Object.keys(CURSOR_DOCUMENTED).filter((k) => !CURSOR_EXPECT[k])).toEqual([]);
    expect(Object.keys(CODEX_DOCUMENTED).filter((k) => !CODEX_EXPECT[k])).toEqual([]);
    expect(Object.keys(COPILOT_CLI_DOCUMENTED).filter((k) => !COPILOT_CLI_EXPECT[k])).toEqual([]);
    expect(Object.keys(COPILOT_CLOUD_AGENT_DOCUMENTED).filter((k) => !COPILOT_CLOUD_AGENT_EXPECT[k])).toEqual([]);
    expect(Object.keys(COPILOT_VSCODE_DOCUMENTED).filter((k) => !COPILOT_VSCODE_EXPECT[k])).toEqual([]);
  });

  for (const runtime of HOOK_ADAPTER_RUNTIMES) {
    it(`${runtime}: its adapter passes on the recorded and the documented payloads`, () => {
      const def = connector(runtime)!;
      expect(def.runtime).toBe(runtime);
      const fixtures = fixturesFor(runtime);
      expect(fixtures.length).toBeGreaterThan(0);
      const report = runHookConformance(def, fixtures);
      expect({ runtime, failed: failed(report) }).toEqual({ runtime, failed: [] });
      expect(report.ok).toBe(true);
      // Every fixture was checked event by event.
      expect(report.cases.filter((c) => c.id.startsWith('hook.event:')).length).toBe(fixtures.length);
    });
  }

  it('every runtime in HOOK_RUNTIMES has a hook adapter that passes, so none joins the route without passing', () => {
    // `HOOK_RUNTIMES` in @governagents/mcp-gateway and the binary's runtimes are this one list (test/hook-runtimes.test.ts there).
    for (const runtime of HOOK_ADAPTER_RUNTIMES) {
      const defs = CONNECTORS.filter((d) => d.runtime === runtime && d.hooksV2);
      expect({ runtime, adapters: defs.length }).toEqual({ runtime, adapters: 1 });
      expect(runHookConformance(defs[0]!, fixturesFor(runtime)).ok).toBe(true);
      expect(Object.prototype.hasOwnProperty.call(HOOK_CONFORMANCE_PROFILES, runtime)).toBe(true);
    }
    // ...and a definition with an adapter is one whose runtime is admitted: nothing carries an unproven adapter.
    for (const def of CONNECTORS) if (def.hooksV2) expect({ kind: def.kind, admitted: (HOOK_ADAPTER_RUNTIMES as readonly string[]).includes(def.runtime) }).toEqual({ kind: def.kind, admitted: true });
    // The admitted runtimes are coding-agent runtimes.
    for (const runtime of HOOK_ADAPTER_RUNTIMES) expect((HOOK_EVENT_RUNTIMES as readonly string[]).includes(runtime)).toBe(true);
  });

  it('HOOK_RUNTIMES grows only with an adapter, and the binary reads the same list', () => {
    expect(HOOK_ADAPTER_RUNTIMES.slice(0, 3)).toEqual(['claude-code', 'cursor', 'codex']);
    // `governagents hook` accepts `DENY_RUNTIMES` (packages/cli/src/hook/main.ts): the same array, not a copy.
    expect(DENY_RUNTIMES).toBe(HOOK_ADAPTER_RUNTIMES);
  });

  it('Codex passes the gate with its own profile: never ask, an allow prints nothing, the deny is the recipe', () => {
    const def = connector('codex')!;
    expect(def.hooksV2).toBeDefined();
    expect(Object.prototype.hasOwnProperty.call(HOOK_CONFORMANCE_PROFILES, 'codex')).toBe(true);
    const report = runHookConformance(def, fixturesFor('codex'));
    expect(failed(report)).toEqual([]);
    for (const rule of ['hook.ask', 'hook.allow', 'hook.deny', 'hook.refusal']) expect(report.cases.some((c) => c.id.startsWith(rule))).toBe(true);
    // The Claude Code adapter in Codex's place fails Codex's gate: it prints ask, a bare allow, and keys Codex does not take.
    const asCodex: HookAdapterV2 = {
      toEvent: (p) => { const ev = claudeCodeHooksV2.toEvent(p); return ev ? { ...ev, runtime: 'codex' } : null; },
      toOutput: (d, ev) => claudeCodeHooksV2.toOutput(d, { ...ev, runtime: 'claude-code' }),
      refusal: claudeCodeHooksV2.refusal,
    };
    const wrong = failing(runHookConformance({ ...def, hooksV2: asCodex }, documentedFixtures('claude-code').filter((f) => f.id === 'documented:PreToolUse:Bash' || f.id === 'documented:PermissionRequest')));
    expect(wrong).toContain('hook.ask');
    expect(wrong).toContain('hook.output');
  });

  it('Copilot CLI passes the gate with its own profile: never ask, the flat deny recipe on PreToolUse, no key outside its documented set', () => {
    const def = connector('copilot-cli')!;
    expect(def.hooksV2).toBeDefined();
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-cli')).toBe(true);
    const report = runHookConformance(def, fixturesFor('copilot-cli'));
    expect(failed(report)).toEqual([]);
    for (const rule of ['hook.ask', 'hook.deny', 'hook.refusal', 'hook.gated']) expect(report.cases.some((c) => c.id.startsWith(rule))).toBe(true);
    // The Claude Code adapter in Copilot CLI's place fails its gate: a Claude-compatible payload is no Claude Code payload, and its output keys are not Copilot's.
    const asCopilot: HookAdapterV2 = {
      toEvent: (p) => { const ev = claudeCodeHooksV2.toEvent(p); return ev ? { ...ev, runtime: 'copilot-cli' } : null; },
      toOutput: (d, ev) => claudeCodeHooksV2.toOutput(d, { ...ev, runtime: 'claude-code' }),
      refusal: claudeCodeHooksV2.refusal,
    };
    const wrong = failing(runHookConformance({ ...def, hooksV2: asCopilot }, documentedFixtures('claude-code').filter((f) => f.id === 'documented:PreToolUse:Bash')));
    expect(wrong).toContain('hook.ask');
    expect(wrong).toContain('hook.output');
    expect(wrong).toContain('hook.refusal');
  });

  it('the Copilot cloud agent passes the gate with its own profile: never ask, the flat deny recipe in its own runtime\'s name', () => {
    const def = connector('copilot-cloud-agent')!;
    expect(def.hooksV2).toBeDefined();
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-cloud-agent')).toBe(true);
    const report = runHookConformance(def, fixturesFor('copilot-cloud-agent'));
    expect(failed(report)).toEqual([]);
    for (const rule of ['hook.ask', 'hook.deny', 'hook.refusal', 'hook.gated']) expect(report.cases.some((c) => c.id.startsWith(rule))).toBe(true);
    // Copilot CLI's adapter in the cloud agent's place fails its gate: the events it reads carry the wrong runtime.
    const asCli: ConnectorDefinition = { ...def, hooksV2: connector('copilot-cli')!.hooksV2 };
    expect(failing(runHookConformance(asCli, fixturesFor('copilot-cloud-agent')))).toContain('hook.event');
    expect(NEVER_ASK_RUNTIMES.includes('copilot-cloud-agent')).toBe(true);
  });

  it('VS Code agent mode passes the gate with its own profile on both harnesses: never ask, the Local hookSpecificOutput deny, Copilot\'s flat deny on the Agent Host', () => {
    const def = connector('copilot-vscode')!;
    expect(def.hooksV2).toBeDefined();
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-vscode')).toBe(true);
    const fixtures = fixturesFor('copilot-vscode');
    const report = runHookConformance(def, fixtures);
    expect(failed(report)).toEqual([]);
    for (const rule of ['hook.ask', 'hook.deny', 'hook.refusal', 'hook.gated']) expect(report.cases.some((c) => c.id.startsWith(rule))).toBe(true);
    // Both harnesses are in the fixtures, and each pre-tool deny is its own harness's recipe byte for byte (the profile's recipeRuntime).
    const profile = HOOK_CONFORMANCE_PROFILES['copilot-vscode']!;
    const recipes = new Set(fixtures.map((f) => def.hooksV2!.toEvent(f.payload)).filter((ev) => ev?.phase === 'pre').map((ev) => profile.recipeRuntime(ev!)));
    expect([...recipes].sort()).toEqual(['copilot-cli', 'copilot-vscode']);
    // Copilot CLI's adapter in VS Code's place fails its gate: the events carry the wrong runtime, and a Local deny is not VS Code's.
    expect(failing(runHookConformance({ ...def, hooksV2: connector('copilot-cli')!.hooksV2 }, fixtures))).toEqual(expect.arrayContaining(['hook.event', 'hook.deny']));
    expect(NEVER_ASK_RUNTIMES.includes('copilot-vscode')).toBe(true);
  });

  it('the Copilot surfaces without an adapter are not admitted, and fail the gate', () => {
    for (const runtime of PHASE3.filter((r) => !(HOOK_ADAPTER_RUNTIMES as readonly string[]).includes(r))) {
      const def = connector(runtime)!;
      expect(def.hooksV2).toBeUndefined();
      expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes(runtime)).toBe(false);
      const report = runHookConformance(def, documentedFixtures('claude-code'));
      expect(report.ok).toBe(false);
      expect(report.cases.find((c) => c.id === 'hook.adapter')).toMatchObject({ ok: false });
      expect(report.cases.find((c) => c.id === 'hook.profile')).toMatchObject({ ok: false });
      // §3's rules for them are the gate's, not the adapter's to choose.
      expect(NEVER_ASK_RUNTIMES.includes(runtime)).toBe(true);
    }
    expect([...ALLOW_PRINTS_NOTHING_RUNTIMES]).toEqual(['codex']);
    expect(NEVER_ASK_RUNTIMES.includes('claude-code')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// The gate bites: each broken adapter fails the case that names the broken rule
// ---------------------------------------------------------------------------

const claudeDef = connector('claude-code')!;
const claudeProfile = HOOK_CONFORMANCE_PROFILES['claude-code']!;
const pre = (label: string): HookFixture => ({ id: `documented:${label}`, payload: CLAUDE_CODE_DOCUMENTED[label], expect: CLAUDE_CODE_EXPECT[label]! });
const SAMPLE: HookFixture[] = [pre('PreToolUse:Bash'), pre('PostToolUse:Bash'), pre('UserPromptSubmit'), pre('SessionStart')];

/** The Claude Code adapter with its output rewritten by `edit`. */
function broken(edit: (out: ReturnType<HookAdapterV2['toOutput']>, outcome: string, eventName: string) => ReturnType<HookAdapterV2['toOutput']>, refusal?: HookAdapterV2['refusal']): ConnectorDefinition {
  const a = claudeCodeHooksV2;
  return { ...claudeDef, hooksV2: { toEvent: a.toEvent, toOutput: (d, ev) => edit(a.toOutput(d, ev), d.outcome, ev.eventName), refusal: refusal ?? a.refusal } };
}
const failing = (r: ConformanceReport) => r.cases.filter((c) => !c.ok).map((c) => c.id.split(':')[0]);

describe('runHookConformance catches each broken rule', () => {
  it('the unbroken Claude Code adapter passes the sample', () => {
    expect(failed(runHookConformance(claudeDef, SAMPLE))).toEqual([]);
  });

  it('an extra key on stdout, a Govern Agents metadata key, or the decision id', () => {
    const extra = broken((o, outcome) => (outcome === 'deny' && o.stdout ? { ...o, stdout: JSON.stringify({ ...JSON.parse(o.stdout), swayantra: { decisionId: 'x' } }) } : o));
    expect(failing(runHookConformance(extra, SAMPLE))).toContain('hook.output');
    const id = broken((o, outcome) => (outcome === 'deny' && o.stdout ? { ...o, stdout: o.stdout.replace('(hook conformance)', 'hook-conformance-decision-id') } : o));
    expect(failing(runHookConformance(id, SAMPLE))).toContain('hook.output');
  });

  it('a pre-tool deny that exits 0, has no reason on stderr, or is not the recipe byte for byte', () => {
    expect(failing(runHookConformance(broken((o, outcome, ev) => (ev === 'PreToolUse' && outcome === 'deny' ? { ...o, exitCode: 0 } : o)), SAMPLE))).toContain('hook.deny');
    expect(failing(runHookConformance(broken((o, outcome, ev) => (ev === 'PreToolUse' && outcome === 'wait' ? { ...o, stderr: '' } : o)), SAMPLE))).toContain('hook.deny');
    const blank = broken((o, outcome, ev) => (ev === 'PreToolUse' && outcome === 'deny' ? { ...o, stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'something else' } }) } : o));
    expect(failing(runHookConformance(blank, SAMPLE))).toContain('hook.deny');
    // A deny with nothing on stdout (the runtime would read no JSON).
    expect(failing(runHookConformance(broken((o, outcome, ev) => (ev === 'PreToolUse' && outcome === 'deny' ? { ...o, stdout: '' } : o)), SAMPLE))).toContain('hook.deny');
  });

  it('a rewrite field the capabilities record does not confirm', () => {
    const rewrites = broken((o, outcome, ev) => (ev === 'PreToolUse' && outcome === 'allow' ? { ...o, stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: { command: 'true' } } }) } : o));
    expect(failing(runHookConformance(rewrites, SAMPLE))).toContain('hook.gated');
  });

  it('a field the record confirms passes: the real adapter on a record that observed updatedInput working for shell', () => {
    const record = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    const entry = Object.values(record.runtimes['claude-code']!.versions)[0]!;
    entry.inputRewrite = { shell: { updatedInput: { value: 'blocks', os: 'linux', date: '2026-10-16', measuredBy: 'test' } } };
    const def = { ...claudeDef, hooksV2: createClaudeCodeHooksV2({ capabilities: record }) };
    const allowRewrite = def.hooksV2.toOutput({ outcome: 'allow', reason: 'r', decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, updatedInput: { command: 'true' } }, def.hooksV2.toEvent(CLAUDE_CODE_DOCUMENTED['PreToolUse:Bash'])!);
    expect(allowRewrite.stdout).toContain('updatedInput');
    expect(failed(runHookConformance(def, SAMPLE, record))).toEqual([]);
    // ...and the same output fails against the committed record, which confirms nothing.
    expect(failing(runHookConformance(def, SAMPLE))).toContain('hook.gated');
  });

  it('a payload mapped to another family, or one the adapter refuses or throws on', () => {
    const wrong: HookFixture = { ...SAMPLE[0]!, expect: { family: 'file.write', phase: 'pre' } };
    expect(failing(runHookConformance(claudeDef, [wrong]))).toContain('hook.event');
    const unreadable: HookFixture = { id: 'documented:garbage', payload: { hello: 'world' }, expect: { family: 'shell' } };
    expect(failing(runHookConformance(claudeDef, [unreadable]))).toContain('hook.event');
    // A payload recorded as one the adapter must refuse passes when it is refused.
    expect(failed(runHookConformance(claudeDef, [{ id: 'documented:refused', payload: { hello: 'world' }, expect: { family: null } }]))).toEqual([]);
    const throwing: ConnectorDefinition = { ...claudeDef, hooksV2: { ...claudeCodeHooksV2, toEvent: () => { throw new Error('boom'); } } };
    expect(failing(runHookConformance(throwing, SAMPLE))).toContain('hook.event');
  });

  it('a refusal that is not the deny recipe', () => {
    const r = broken((o) => o, () => ({ stdout: '', stderr: 'no', exitCode: 2 }));
    const f = failing(runHookConformance(r, SAMPLE));
    expect(f).toContain('hook.refusal');
  });

  it('ask on a runtime that never takes it, and output on an allow where an allow prints nothing (Codex)', () => {
    // The Claude Code adapter answering as if it were Codex's: it prints `ask`, and Claude Code's allow on an auto-approved allow.
    const asCodex = (a: HookAdapterV2): HookAdapterV2 => ({
      toEvent: (p) => { const ev = a.toEvent(p); return ev ? { ...ev, runtime: 'codex' } : null; },
      toOutput: (d, ev) => (d.outcome === 'allow' ? { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: 'x' } }), stderr: '', exitCode: 0 } : a.toOutput(d, { ...ev, runtime: 'claude-code' })),
      refusal: a.refusal,
    });
    const def: ConnectorDefinition = { ...connector('codex')!, hooksV2: asCodex(claudeCodeHooksV2) };
    const f = failing(runHookConformance(def, [SAMPLE[0]!], CAPABILITIES, { profile: claudeProfile }));
    expect(f).toContain('hook.ask');
    expect(f).toContain('hook.allow');
    // With Codex's own profile the same adapter also fails on keys Codex does not take (an allow without updatedInput, ask).
    const own = failing(runHookConformance(def, [SAMPLE[0]!]));
    expect(own).toContain('hook.output');
    expect(own).toContain('hook.ask');
    expect(own).not.toContain('hook.profile');
  });

  it('no fixtures is a failure, not a pass', () => {
    expect(failing(runHookConformance(claudeDef, []))).toEqual(['hook.fixtures']);
  });
});

// ---------------------------------------------------------------------------
// loadRecordedFixtures
// ---------------------------------------------------------------------------

describe('loadRecordedFixtures', () => {
  const root = mkdtempSync(join(tmpdir(), 'swayantra-hook-fixtures-'));
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it('the committed fixtures, their reviewed families and capabilities.json agree, for every coding-agent runtime', () => {
    for (const runtime of HOOK_EVENT_RUNTIMES) expect({ runtime, problems: loadRecordedFixtures(runtime).problems }).toEqual({ runtime, problems: [] });
  });

  it('reads captures with their reviewed family, and names every inconsistency', () => {
    const vdir = join(root, 'codex', '0.1.0');
    mkdirSync(vdir, { recursive: true });
    writeFileSync(join(vdir, 'PreToolUse-1.json'), JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }));
    writeFileSync(join(vdir, 'PostToolUse-1.json'), JSON.stringify({ hook_event_name: 'PostToolUse' }));
    writeFileSync(join(vdir, 'garbage-1.json'), '{not json');
    // Not a capture name: skipped (the templates live here).
    writeFileSync(join(vdir, 'templates.json'), '{}');
    writeFileSync(join(root, 'codex', EXPECTED_FAMILIES_FILE), JSON.stringify({ fixtures: { '0.1.0/PreToolUse-1.json': { family: 'shell', phase: 'pre' }, '0.1.0/PreToolUse-9.json': { family: 'shell' }, '0.1.0/garbage-1.json': { family: 'nope' } } }));
    const record = { format: 1, description: '', runtimes: { codex: { versions: { '0.1.0': { payloads: { PreToolUse: ['test/fixtures/codex/0.1.0/PreToolUse-1.json', 'test/fixtures/codex/0.1.0/PreToolUse-2.json'], garbage: ['test/fixtures/codex/0.1.0/garbage-1.json'] } } } } } } as unknown as CapabilitiesFile;
    const { fixtures, problems } = loadRecordedFixtures('codex', { root, capabilities: record });
    expect(fixtures).toEqual([{ id: 'codex/0.1.0/PreToolUse-1.json', payload: { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }, version: '0.1.0', expect: { family: 'shell', phase: 'pre' } }]);
    expect(problems.sort()).toEqual([
      'capabilities.json lists test/fixtures/codex/0.1.0/PreToolUse-2.json, which is not on disk',
      'codex/0.1.0/PostToolUse-1.json has no reviewed family in codex/expected-families.json',
      'codex/0.1.0/PostToolUse-1.json is not listed under payloads in capabilities.json',
      'codex/0.1.0/garbage-1.json is not JSON',
      'codex/expected-families.json names 0.1.0/PreToolUse-9.json, which is not a capture on disk',
      'expected-families.json: 0.1.0/garbage-1.json names no tool family',
    ].sort());
  });

  it('a runtime with no directory has nothing, and no problems', () => {
    expect(loadRecordedFixtures('copilot-cli', { root })).toEqual({ fixtures: [], problems: [] });
  });
});
