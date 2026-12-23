/**
 * HookAdapter v2: the shared pieces and the Claude Code adapter.
 *
 *   - Every recorded Claude Code fixture (`fixtures/claude-code/<version>/`,
 *     written by the live-agent harness) is read: the dialect is right,
 *     `toEvent` fills the fields, every tool name maps with `known: true`, and
 *     `toOutput` for allow, deny and post is valid for the event. Until the
 *     first capture run there are none, so the same checks also run on the
 *     payloads the Claude Code hooks reference documents
 *     (`claude-code-documented-payloads.ts`).
 *   - Recorded Cursor, Codex and Copilot fixtures, when present, get the right
 *     dialect; so do the documented shapes.
 *   - An invented tool name maps to `other` with `known: false`.
 *   - `toOutput` prints only the keys `CLAUDE_CODE_OUTPUT_KEYS` lists for the
 *     event (no `swayantra` metadata), a deny has a non-empty reason on stderr
 *     and exits 2 wherever exit 2 blocks, and the rewrites appear only when
 *     the decision carries them and the capabilities record allows them.
 *   - the auto-approve matrix holds for the v2 adapter.
 *   - The old environment variables change nothing.
 *
 * And the Cursor adapter: the same checks for every
 * recorded Cursor fixture (`fixtures/cursor/<version>/`) and, until the first
 * capture, for the payloads the Cursor hooks reference documents
 * (`cursor-documented-payloads.ts`); a JSON-string `tool_input` parses;
 * `mcp_server_name`, `generation_id` and `preToolUse` for `Shell` are read; a
 * Claude-format payload that carries Cursor fields is `claude-import`; every
 * output is Cursor's snake_case, valid for its event (`cursorOutputProblems`);
 * `updated_mcp_tool_output` appears only on MCP post events with a rewrite
 * the record confirms.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { ENFORCEMENT_MODES } from '@governagents/policy';
import {
  CAPABILITIES,
  CLAUDE_CODE_AUTO_APPROVE_SETTINGS,
  claudeCodeAllowJson,
  claudeCodeAutoApprove,
  connector,
  validateCapabilities,
  type AutoApproveInput,
  type CapabilitiesFile,
} from '../src/index';
import * as legacyRecipe from '../src/deny-recipe';
import {
  CLAUDE_CODE_EVENT_PHASES,
  CLAUDE_CODE_OUTPUT_KEYS,
  CLAUDE_CODE_TOOL_FAMILIES,
  DEFAULT_FALLBACK_DENY_REASON,
  DENY_RUNTIMES,
  HOOK_DECISION_OUTCOMES,
  KNOWN_OTHER_TOOLS,
  TOOL_FAMILIES,
  capabilitiesFor,
  claudeCodeHooksV2,
  claudeCodeOutputProblems,
  classifyTool,
  copilotPreToolUseJson,
  createClaudeCodeHooksV2,
  denyJson,
  denyRecipe,
  detectDialect,
  parseMcpToolName,
  rewriteSurfaceFor,
  rewriteWorks,
  safeDenyJson,
  safeDenyRecipe,
  type HookDecisionV2,
  type HookEventV2,
  type HookOutput,
} from '../src/hooks';
import * as hooks from '../src/hooks';
import * as DOC from './claude-code-documented-payloads';

const adapter = claudeCodeHooksV2;
const FIXTURES_DIR = join(import.meta.dir, 'fixtures');
const SRC_HOOKS = join(import.meta.dir, '..', 'src', 'hooks');

const decision = (over: Partial<HookDecisionV2> = {}): HookDecisionV2 => ({
  outcome: 'allow',
  reason: 'why',
  decisionId: '00000000-0000-4000-8000-0000000000d1',
  approvalId: null,
  statusUrl: null,
  channels: [],
  expiresAt: null,
  hookWaitSeconds: null,
  ...over,
});
const event = (payload: unknown): HookEventV2 => {
  const e = adapter.toEvent(payload);
  if (!e) throw new Error(`toEvent returned null for ${JSON.stringify(payload).slice(0, 120)}`);
  return e;
};
const NOTHING: HookOutput = { stdout: '', stderr: '', exitCode: 0 };
const json = (o: HookOutput) => (o.stdout === '' ? undefined : JSON.parse(o.stdout));

/** Captured payloads under fixtures/<runtime>/<version>/*.json. */
function captured(runtime?: string): Array<{ runtime: string; version: string; file: string; payload: unknown }> {
  if (!existsSync(FIXTURES_DIR)) return [];
  const out: Array<{ runtime: string; version: string; file: string; payload: unknown }> = [];
  for (const r of readdirSync(FIXTURES_DIR)) {
    if (runtime && r !== runtime) continue;
    const rdir = join(FIXTURES_DIR, r);
    if (!statSync(rdir).isDirectory()) continue;
    for (const version of readdirSync(rdir)) {
      const vdir = join(rdir, version);
      if (!statSync(vdir).isDirectory()) continue;
      // The `templates.json` sits beside the captures and is not one.
      for (const file of readdirSync(vdir).filter((f) => f.endsWith('.json') && f !== 'templates.json')) out.push({ runtime: r, version, file, payload: JSON.parse(readFileSync(join(vdir, file), 'utf8')) });
    }
  }
  return out;
}

/** The checks every Claude Code payload must pass, recorded or documented. */
function checkClaudePayload(label: string, payload: Record<string, unknown>): HookEventV2 {
  expect({ label, d: detectDialect(payload) }).toEqual({ label, d: { dialect: 'claude', hookSource: 'native' } });
  const e = adapter.toEvent(payload);
  expect({ label, parsed: e !== null }).toEqual({ label, parsed: true });
  const ev = e!;
  expect(ev.runtime).toBe('claude-code');
  expect(ev.eventName).toBe(payload.hook_event_name as string);
  expect(ev.phase).toBe(CLAUDE_CODE_EVENT_PHASES[ev.eventName] ?? 'other');
  expect(ev.sessionId).toBe((payload.session_id as string) ?? 'unknown-session');
  expect(ev.cwd).toBe((payload.cwd as string) ?? '');
  expect(ev.permissionMode).toBe((payload.permission_mode as string) ?? null);
  expect(ev.transcriptPath).toBe((payload.transcript_path as string) ?? null);
  expect(ev.toolUseId).toBe((payload.tool_use_id as string) ?? null);
  expect(ev.generationId).toBeNull();
  expect(ev.runtimeVersion).toBeNull();
  expect(TOOL_FAMILIES).toContain(ev.family);
  if (typeof payload.tool_name === 'string') {
    expect({ label, tool: ev.toolName, known: ev.known }).toEqual({ label, tool: payload.tool_name, known: true });
    const command = (payload.tool_input as { command?: unknown }).command;
    if (ev.family === 'shell' && typeof command === 'string') expect(ev.rawInput).toBe(command);
    else expect(ev.rawInput).toBe(payload.tool_input as never);
    expect(ev.args).toEqual(payload.tool_input as never);
  }
  for (const outcome of HOOK_DECISION_OUTCOMES) {
    const out = adapter.toOutput(decision({ outcome }), ev);
    expect({ label, outcome, problems: claudeCodeOutputProblems(ev.eventName, out.stdout) }).toEqual({ label, outcome, problems: [] });
    expect(out.stdout).not.toContain('swayantra');
    expect(out.stdout).not.toContain('00000000-0000-4000-8000-0000000000d1');
    if (outcome === 'deny') expect(out.stderr).toBe('why');
  }
  return ev;
}

describe('detectDialect: from the payload alone', () => {
  it('reads the four dialects and the imported Claude hook', () => {
    expect(detectDialect(DOC.preToolUseBash)).toEqual({ dialect: 'claude', hookSource: 'native' });
    for (const p of Object.values(DOC.CLAUDE_CODE_DOCUMENTED)) expect(detectDialect(p)).toEqual({ dialect: 'claude', hookSource: 'native' });
    expect(detectDialect(DOC.cursorBeforeShell)).toEqual({ dialect: 'cursor', hookSource: 'native' });
    expect(detectDialect({ ...DOC.cursorBeforeShell, hook_event_name: 'preToolUse' })).toEqual({ dialect: 'cursor', hookSource: 'native' });
    expect(detectDialect(DOC.copilotCamelPreToolUse)).toEqual({ dialect: 'copilot-camel', hookSource: 'native' });
    expect(detectDialect(DOC.copilotCamelSessionStart)).toEqual({ dialect: 'copilot-camel', hookSource: 'native' });
    expect(detectDialect(DOC.copilotPascalPreToolUse)).toEqual({ dialect: 'claude-compatible', hookSource: 'native' });
    expect(detectDialect(DOC.cursorImportedPreToolUse)).toEqual({ dialect: 'claude', hookSource: 'claude-import' });
  });

  it('a Claude Code payload is never taken for the Claude-compatible dialect, whatever field a later version adds', () => {
    expect(detectDialect({ ...DOC.preToolUseBash, timestamp: '2026-10-15T00:00:00.000Z' })).toEqual({ dialect: 'claude', hookSource: 'native' });
    // only cursor_version marks an imported hook; other Cursor-looking fields do not
    expect(detectDialect({ ...DOC.preToolUseBash, conversation_id: 'c', generation_id: 'g', workspace_roots: ['/w'] })).toEqual({ dialect: 'claude', hookSource: 'native' });
    expect(detectDialect({ ...DOC.preToolUseBash, cursor_version: '' })).toEqual({ dialect: 'claude', hookSource: 'native' });
  });

  it('returns null for anything else, and never throws', () => {
    for (const p of [null, undefined, 1, 'PreToolUse', [], [DOC.preToolUseBash], {}, { hook_event_name: '' }, { hook_event_name: 42 }, { hook_event_name: 'pre_tool_use' }, { hook_event_name: 'beforeShellExecution' }, { hook_event_name: 'Pre Tool' }, { toolName: 'bash' }, { sessionId: 's', timestamp: '2026' }]) {
      expect(detectDialect(p)).toBeNull();
    }
  });
});

describe('the old environment variables change nothing', () => {
  const HOSTILE = {
    SWAYANTRA_URL: 'https://attacker.invalid',
    SWAYANTRA_TENANT: 'evil',
    SWAYANTRA_AGENT_ID: 'agt_evil',
    SWAYANTRA_AGENT_KEY_FILE: '/nonexistent/key.pem',
    SWAYANTRA_TOKEN: 'sy_test_not_a_real_token',
    SWAYANTRA_RUNTIME: 'cursor',
    SWAYANTRA_HOOK_FAIL: 'open',
    SWAYANTRA_HOOK_TIMEOUT_MS: '1',
    SWAYANTRA_DIALECT: 'cursor',
  };
  const saved: Record<string, string | undefined> = {};
  const all = { ...DOC.CLAUDE_CODE_DOCUMENTED, cursor: DOC.cursorBeforeShell, imported: DOC.cursorImportedPreToolUse, camel: DOC.copilotCamelPreToolUse, pascal: DOC.copilotPascalPreToolUse };
  const snapshot = () => Object.fromEntries(Object.entries(all).map(([k, p]) => [k, { dialect: detectDialect(p), event: adapter.toEvent(p) }]));
  let before: ReturnType<typeof snapshot>;
  beforeAll(() => {
    before = snapshot();
    for (const [k, v] of Object.entries(HOSTILE)) { saved[k] = process.env[k]; process.env[k] = v; }
  });
  afterAll(() => {
    for (const k of Object.keys(HOSTILE)) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });

  it('set to hostile values, the dialect and the event are the same', () => {
    expect(snapshot()).toEqual(before);
  });

  it('no hook module reads the process, the environment or the file system', () => {
    for (const file of readdirSync(SRC_HOOKS).filter((f) => f.endsWith('.ts'))) {
      const sf = ts.createSourceFile(file, readFileSync(join(SRC_HOOKS, file), 'utf8'), ts.ScriptTarget.Latest, true);
      const names: string[] = [];
      const visit = (n: ts.Node) => { if (ts.isIdentifier(n)) names.push(n.text); ts.forEachChild(n, visit); };
      visit(sf);
      for (const forbidden of ['process', 'Bun', 'Deno', 'require', 'readFileSync', 'env']) expect({ file, uses: names.includes(forbidden) ? forbidden : null }).toEqual({ file, uses: null });
      for (const s of sf.statements) if (ts.isImportDeclaration(s)) expect({ file, spec: (s.moduleSpecifier as ts.StringLiteral).text.startsWith('node:') }).toEqual({ file, spec: false });
    }
  });
});

describe('tool families (Claude Code)', () => {
  it('maps the named families, from the phase file and the tools reference', () => {
    const expected: Record<string, string> = {
      Bash: 'shell', PowerShell: 'shell', Monitor: 'shell',
      Read: 'file.read', Glob: 'file.read', Grep: 'file.read', LS: 'file.read', LSP: 'file.read',
      Write: 'file.write', Edit: 'file.write', MultiEdit: 'file.write', NotebookEdit: 'file.write',
      WebFetch: 'web.fetch', WebSearch: 'web.search', Agent: 'agent', Task: 'agent',
    };
    expect({ ...CLAUDE_CODE_TOOL_FAMILIES }).toEqual(expected);
    for (const [tool, family] of Object.entries(expected)) expect(classifyTool('claude-code', tool)).toEqual({ family: family as never, known: true, mcpServer: '', mcpTool: '' });
  });

  it('maps MCP tools by their mcp__<server>__<tool> name, plugin and hyphenated servers included', () => {
    expect(classifyTool('claude-code', 'mcp__github__search_repositories')).toEqual({ family: 'mcp', known: true, mcpServer: 'github', mcpTool: 'search_repositories' });
    expect(classifyTool('claude-code', 'mcp__plugin_my-plugin_db__query')).toEqual({ family: 'mcp', known: true, mcpServer: 'plugin_my-plugin_db', mcpTool: 'query' });
    expect(classifyTool('claude-code', 'mcp__brave-search__web_search')).toEqual({ family: 'mcp', known: true, mcpServer: 'brave-search', mcpTool: 'web_search' });
    expect(parseMcpToolName('mcp__memory__create__entities')).toEqual({ server: 'memory', tool: 'create__entities' });
    for (const bad of ['mcp__', 'mcp__x', 'mcp__x__', 'mcp____tool', 'mcp_x__y', 'MCP__x__y', 'xmcp__a__b']) expect(parseMcpToolName(bad)).toBeNull();
  });

  it('lists the known tools that fit no family as other with known: true, disjoint from the families', () => {
    const others = KNOWN_OTHER_TOOLS['claude-code'];
    expect(others).toContain('TodoWrite');
    expect(others).toContain('ExitPlanMode');
    expect(others).toContain('AskUserQuestion');
    expect(new Set(others).size).toBe(others.length);
    for (const t of others) {
      expect(Object.keys(CLAUDE_CODE_TOOL_FAMILIES)).not.toContain(t);
      expect(classifyTool('claude-code', t)).toEqual({ family: 'other', known: true, mcpServer: '', mcpTool: '' });
    }
    // the phase file's examples that today's tools reference no longer lists stay unknown (fail closed) until a capture shows them
    for (const t of ['BashOutput', 'KillShell', 'NotebookRead', 'SlashCommand']) expect(classifyTool('claude-code', t).known).toBe(false);
  });

  it('an invented name, a near miss in case, an inherited property name and a non-string are other with known: false', () => {
    for (const t of ['SomeNewTool', 'bash', 'BASH', 'Bash ', 'todowrite', 'constructor', '__proto__', 'toString', 'hasOwnProperty', '', 'mcp__x']) {
      expect({ t, c: classifyTool('claude-code', t) }).toEqual({ t, c: { family: 'other', known: false, mcpServer: '', mcpTool: '' } });
    }
    for (const t of [null, undefined, 42, {}, ['Bash']]) expect(classifyTool('claude-code', t).known).toBe(false);
    expect(classifyTool('cursor' as never, 'Bash')).toEqual({ family: 'other', known: false, mcpServer: '', mcpTool: '' });
  });

  it('the rewrite surface of each family', () => {
    expect(TOOL_FAMILIES.map((f) => [f, rewriteSurfaceFor(f)])).toEqual([['shell', 'shell'], ['file.read', 'file'], ['file.write', 'file'], ['file.delete', 'file'], ['mcp', 'mcp'], ['web.fetch', null], ['web.search', null], ['prompt', null], ['agent', null], ['other', null]]);
  });
});

describe('recorded Claude Code fixtures (live-agent harness captures)', () => {
  const fixtures = captured('claude-code');

  it('every one is read: dialect, fields, known tools, valid output', () => {
    for (const f of fixtures) checkClaudePayload(`${f.version}/${f.file}`, f.payload as Record<string, unknown>);
    if (fixtures.length === 0) console.info('no recorded Claude Code fixtures yet (the first live capture run writes them; see test/fixtures/README.md); the documented payloads below stand in');
    expect(Array.isArray(fixtures)).toBe(true);
  });

  it('every captured file is listed in capabilities.json, and every listed one exists', () => {
    const listed = new Set(Object.values(CAPABILITIES.runtimes['claude-code']?.versions ?? {}).flatMap((v) => Object.values(v.payloads).flat()));
    for (const f of fixtures) expect(listed.has(`test/fixtures/claude-code/${f.version}/${f.file}`)).toBe(true);
  });
});

describe('recorded Cursor, Codex and Copilot fixtures get the right dialect (when present)', () => {
  it('Cursor: cursor, or claude with claude-import for an imported Claude hook', () => {
    for (const f of captured('cursor')) {
      const d = detectDialect(f.payload);
      const pascal = typeof (f.payload as Record<string, unknown>).hook_event_name === 'string' && /^[A-Z]/.test((f.payload as Record<string, string>).hook_event_name!);
      expect({ file: f.file, d }).toEqual({ file: f.file, d: pascal ? { dialect: 'claude', hookSource: 'claude-import' } : { dialect: 'cursor', hookSource: 'native' } });
    }
  });

  it('Copilot CLI: camelCase registrations are copilot-camel, the PascalCase ones (pascal.<Event>-<n>.json) claude-compatible', () => {
    for (const f of captured('copilot-cli')) {
      expect({ file: f.file, d: detectDialect(f.payload) }).toEqual({ file: f.file, d: { dialect: f.file.startsWith('pascal.') ? 'claude-compatible' : 'copilot-camel', hookSource: 'native' } });
    }
  });

  it('VS Code agent mode: claude-compatible; Codex: a PascalCase dialect', () => {
    for (const f of captured('copilot-vscode')) expect({ file: f.file, d: detectDialect(f.payload)?.dialect }).toEqual({ file: f.file, d: 'claude-compatible' });
    for (const f of captured('codex')) expect({ file: f.file, ok: ['claude', 'claude-compatible'].includes(detectDialect(f.payload)?.dialect ?? '') }).toEqual({ file: f.file, ok: true });
  });

  it('the Claude Code adapter reads none of them as its own', () => {
    for (const f of [...captured('copilot-cli'), ...captured('copilot-vscode')]) expect(adapter.toEvent(f.payload)).toBeNull();
    for (const p of [DOC.cursorBeforeShell, DOC.copilotCamelPreToolUse, DOC.copilotPascalPreToolUse]) expect(adapter.toEvent(p)).toBeNull();
  });
});

describe('the documented Claude Code payloads (stand-ins until the captures land)', () => {
  it('every one is read: dialect, fields, known tools, valid output for every outcome', () => {
    for (const [label, payload] of Object.entries(DOC.CLAUDE_CODE_DOCUMENTED)) checkClaudePayload(label, payload);
  });

  it('PreToolUse for Bash: every field, the exact command as the raw input, args a copy of tool_input', () => {
    const e = event(DOC.preToolUseBash);
    expect(e).toEqual({
      runtime: 'claude-code',
      dialect: 'claude',
      hookSource: 'native',
      eventName: 'PreToolUse',
      phase: 'pre',
      toolUseId: 'toolu_doc_bash',
      generationId: null,
      sessionId: 'sess-doc-1',
      cwd: '/workspace/doc',
      permissionMode: 'default',
      transcriptPath: '~/.claude/projects/doc/sess-doc-1.jsonl',
      runtimeVersion: null,
      family: 'shell',
      toolName: 'Bash',
      known: true,
      rawInput: 'npm test',
      args: { command: 'npm test', description: 'Run test suite', timeout: 120000, run_in_background: false },
    });
    // classification may normalise args without touching what the runtime sent
    (e.args as Record<string, unknown>).command = 'changed';
    expect(DOC.preToolUseBash.tool_input.command).toBe('npm test');
    // no identity field from the payload, no transcript content, no prompt_id
    expect(Object.keys(e)).not.toContain('principal');
  });

  it('families and raw inputs per tool: the shell family hashes the command, others the input object as received', () => {
    const got = Object.fromEntries(Object.entries(DOC.PRE_TOOL_USE_BY_TOOL).map(([t, p]) => { const e = event(p); return [t, [e.family, e.known, typeof e.rawInput === 'string' ? 'command' : 'object']]; }));
    expect(got).toEqual({
      Bash: ['shell', true, 'command'], PowerShell: ['shell', true, 'command'], Write: ['file.write', true, 'object'], Edit: ['file.write', true, 'object'], Read: ['file.read', true, 'object'], Glob: ['file.read', true, 'object'], Grep: ['file.read', true, 'object'],
      WebFetch: ['web.fetch', true, 'object'], WebSearch: ['web.search', true, 'object'], Agent: ['agent', true, 'object'], AskUserQuestion: ['other', true, 'object'], ExitPlanMode: ['other', true, 'object'], NotebookEdit: ['file.write', true, 'object'],
      Monitor: ['shell', true, 'object'], LSP: ['file.read', true, 'object'], Skill: ['other', true, 'object'], TodoWrite: ['other', true, 'object'],
      mcp__github__search_repositories: ['mcp', true, 'object'], 'mcp__plugin_my-plugin_db__query': ['mcp', true, 'object'], 'mcp__brave-search__web_search': ['mcp', true, 'object'],
    });
    const raw = event(DOC.PRE_TOOL_USE_BY_TOOL.Write!).rawInput;
    expect(raw).toBe(DOC.PRE_TOOL_USE_BY_TOOL.Write!.tool_input);
  });

  it('an invented tool is read, with other and known: false', () => {
    const e = event({ ...DOC.preToolUseBash, tool_name: 'SomeNewTool', tool_input: { anything: true } });
    expect([e.family, e.known, e.toolName, e.rawInput, e.args]).toEqual(['other', false, 'SomeNewTool', { anything: true }, { anything: true }]);
  });

  it('PermissionRequest, PostToolUse and PostToolUseFailure carry their own fields', () => {
    const pr = event(DOC.permissionRequest);
    expect([pr.phase, pr.toolUseId, pr.family, pr.rawInput]).toEqual(['permission-request', null, 'shell', 'rm -rf node_modules']);
    const post = event(DOC.postToolUseWrite);
    expect([post.phase, post.family, post.response]).toEqual(['post', 'file.write', { filePath: '/workspace/doc/file.txt', type: 'create' }]);
    const fail = event(DOC.postToolUseFailure);
    expect([fail.phase, fail.response]).toEqual(['post', { error: "Exit code 1\nError: Cannot find module 'express'", is_interrupt: false }]);
    expect('response' in event(DOC.preToolUseBash)).toBe(false);
  });

  it('UserPromptSubmit is the prompt family with the prompt as its raw input; SessionStart and lifecycle events have no tool', () => {
    const p = event(DOC.userPromptSubmit);
    expect([p.phase, p.family, p.toolName, p.known, p.rawInput, p.args, p.toolUseId]).toEqual(['prompt', 'prompt', '', true, DOC.userPromptSubmit.prompt, { prompt: DOC.userPromptSubmit.prompt }, null]);
    const s = event(DOC.sessionStart);
    expect([s.phase, s.family, s.toolName, s.known, s.rawInput, s.args]).toEqual(['session-start', 'other', '', true, null, { source: 'startup' }]);
    for (const p2 of [DOC.stop, DOC.notification, DOC.preCompact, DOC.sessionEnd]) {
      const e = event(p2);
      expect([e.eventName, e.phase, e.family, e.toolName, e.known, e.rawInput, e.args]).toEqual([p2.hook_event_name, 'other', 'other', '', true, null, {}]);
    }
  });

  it('a malformed tool event or prompt gives null (the caller refuses it)', () => {
    for (const p of [
      { ...DOC.preToolUseBash, tool_name: undefined },
      { ...DOC.preToolUseBash, tool_name: '' },
      { ...DOC.preToolUseBash, tool_name: 7 },
      { ...DOC.preToolUseBash, tool_input: undefined },
      { ...DOC.preToolUseBash, tool_input: null },
      { ...DOC.preToolUseBash, tool_input: 'rm -rf /' },
      { ...DOC.preToolUseBash, tool_input: ['rm', '-rf'] },
      { ...DOC.preToolUseBash, tool_input: 42 },
      { ...DOC.postToolUseWrite, tool_name: undefined },
      { ...DOC.permissionRequest, tool_input: undefined },
      { ...DOC.userPromptSubmit, prompt: undefined },
      { ...DOC.userPromptSubmit, prompt: { text: 'x' } },
    ]) expect(adapter.toEvent(p)).toBeNull();
  });

  it('a tool_input sent as a JSON string of an object is kept unparsed as the raw input and parsed for args', () => {
    const e = event({ ...DOC.preToolUseBash, tool_name: 'mcp__github__create_issue', tool_input: '{"repo":"acme/app","title":"x"}' });
    expect([e.family, e.rawInput, e.args]).toEqual(['mcp', '{"repo":"acme/app","title":"x"}', { repo: 'acme/app', title: 'x' }]);
    const shell = event({ ...DOC.preToolUseBash, tool_input: '{"command":"git push --force"}' });
    expect(shell.rawInput).toBe('git push --force');
  });

  it('a payload with no session id still reads, with a fixed placeholder', () => {
    const { session_id: _s, ...rest } = DOC.preToolUseBash;
    expect(event(rest).sessionId).toBe('unknown-session');
  });

  it('a Cursor-imported Claude hook is read as runtime cursor, with Cursor\'s generation id and version', () => {
    const e = event(DOC.cursorImportedPreToolUse);
    expect([e.runtime, e.dialect, e.hookSource, e.generationId, e.runtimeVersion, e.sessionId, e.family, e.rawInput]).toEqual(['cursor', 'claude', 'claude-import', 'gen-doc-1', '1.7.0', 'sess-doc-1', 'shell', 'npm test']);
    const { session_id: _s, cwd: _c, ...noSession } = DOC.cursorImportedPreToolUse;
    const e2 = event(noSession);
    expect([e2.sessionId, e2.cwd]).toEqual(['conv-doc-1', '/workspace/doc']);
  });
});

describe('toOutput: the exact output per event and outcome', () => {
  const pre = () => event(DOC.preToolUseBash);
  const deny = (reason = 'why') => adapter.toOutput(decision({ outcome: 'deny', reason }), pre());

  it('PreToolUse deny and wait are the §3 recipe, byte for byte the shared denyRecipe', () => {
    expect(deny()).toEqual(denyRecipe('claude-code', 'why'));
    expect(adapter.toOutput(decision({ outcome: 'wait', reason: 'Waiting for approval (2 approvers asked on slack, phone). Re-run the exact same command once approved.' }), pre())).toEqual(denyRecipe('claude-code', 'Waiting for approval (2 approvers asked on slack, phone). Re-run the exact same command once approved.'));
    expect(deny()).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'why' } }), stderr: 'why', exitCode: 2 });
  });

  it('PreToolUse allow prints nothing, unless auto-approve applied; ask prints Claude Code\'s ask', () => {
    expect(adapter.toOutput(decision(), pre())).toEqual(NOTHING);
    expect(adapter.toOutput(decision({ autoApprove: false }), pre())).toEqual(NOTHING);
    expect(adapter.toOutput(decision({ autoApprove: true }), pre())).toEqual({ stdout: JSON.stringify(claudeCodeAllowJson('why')), stderr: '', exitCode: 0 });
    expect(adapter.toOutput(decision({ outcome: 'ask', approvalId: 'a-1' }), pre())).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'why' } }), stderr: '', exitCode: 0 });
  });

  it('PermissionRequest: a deny is the decision object on exit 0 (exit 2 is not honoured there); allow and ask print nothing, auto-approve or not', () => {
    const e = event(DOC.permissionRequest);
    for (const outcome of ['deny', 'wait'] as const) {
      expect(adapter.toOutput(decision({ outcome }), e)).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: 'why' } } }), stderr: 'why', exitCode: 0 });
    }
    for (const autoApprove of [true, false, undefined]) {
      expect(adapter.toOutput(decision({ autoApprove }), e)).toEqual(NOTHING);
      expect(adapter.toOutput(decision({ outcome: 'ask', autoApprove }), e)).toEqual(NOTHING);
    }
  });

  it('PostToolUse and PostToolUseFailure: deny and wait block with the reason on exit 2; allow and ask print nothing', () => {
    for (const p of [DOC.postToolUseWrite, DOC.postToolUseBash, DOC.postToolUseFailure]) {
      const e = event(p);
      for (const outcome of ['deny', 'wait'] as const) expect(adapter.toOutput(decision({ outcome }), e)).toEqual({ stdout: JSON.stringify({ decision: 'block', reason: 'why' }), stderr: 'why', exitCode: 2 });
      for (const outcome of ['allow', 'ask'] as const) expect(adapter.toOutput(decision({ outcome, autoApprove: true }), e)).toEqual(NOTHING);
    }
  });

  it('a note on an allow is printed alone, with no verdict, before and after a tool ran; an ask, a blank note and a hook Cursor imported print none', () => {
    for (const p of [DOC.preToolUseBash, DOC.postToolUseBash, DOC.postToolUseFailure]) {
      const e = event(p);
      const out = adapter.toOutput(decision({ additionalContext: 'a note' }), e);
      expect(out).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: e.eventName, additionalContext: 'a note' } }), stderr: '', exitCode: 0 });
      expect(claudeCodeOutputProblems(e.eventName, out.stdout)).toEqual([]);
      expect(adapter.toOutput(decision({ additionalContext: '  ' }), e)).toEqual(NOTHING);
      expect(adapter.toOutput(decision({ additionalContext: 'a note' }), { ...e, hookSource: 'claude-import' }).stdout).not.toContain('a note');
    }
  });

  it('UserPromptSubmit: allow prints nothing or the additional context; ask, wait and deny block it on exit 2', () => {
    const e = event(DOC.userPromptSubmit);
    expect(adapter.toOutput(decision(), e)).toEqual(NOTHING);
    expect(adapter.toOutput(decision({ additionalContext: '   ' }), e)).toEqual(NOTHING);
    expect(adapter.toOutput(decision({ additionalContext: 'ctx' }), e)).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'UserPromptSubmit', additionalContext: 'ctx' } }), stderr: '', exitCode: 0 });
    for (const outcome of ['ask', 'wait', 'deny'] as const) expect(adapter.toOutput(decision({ outcome }), e)).toEqual({ stdout: JSON.stringify({ decision: 'block', reason: 'why' }), stderr: 'why', exitCode: 2 });
  });

  it('SessionStart: allow and ask print the additional context when there is one; deny and wait show the reason to the user (exit 2, nothing on stdout)', () => {
    const e = event(DOC.sessionStart);
    const ctx = 'A gated command waits for an approval; the hook says when, and the same call continues once approved.';
    for (const outcome of ['allow', 'ask'] as const) {
      expect(adapter.toOutput(decision({ outcome }), e)).toEqual(NOTHING);
      expect(adapter.toOutput(decision({ outcome, additionalContext: ctx }), e)).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: ctx } }), stderr: '', exitCode: 0 });
    }
    for (const outcome of ['deny', 'wait'] as const) expect(adapter.toOutput(decision({ outcome, additionalContext: ctx }), e)).toEqual({ stdout: '', stderr: 'why', exitCode: 2 });
  });

  it('other events never print and never exit 2 (it would keep Stop from stopping or block compaction); a deny\'s reason goes to stderr', () => {
    for (const p of [DOC.stop, DOC.notification, DOC.preCompact, DOC.sessionEnd]) {
      const e = event(p);
      for (const outcome of ['deny', 'wait'] as const) expect(adapter.toOutput(decision({ outcome }), e)).toEqual({ stdout: '', stderr: 'why', exitCode: 0 });
      for (const outcome of ['allow', 'ask'] as const) expect(adapter.toOutput(decision({ outcome, autoApprove: true, additionalContext: 'ctx' }), e)).toEqual(NOTHING);
    }
  });

  it('a blank reason gets a fallback and nothing throws; a deny is never without a reason', () => {
    for (const p of Object.values(DOC.CLAUDE_CODE_DOCUMENTED)) {
      const e = event(p);
      for (const reason of ['', '   ', undefined as unknown as string]) {
        for (const outcome of ['deny', 'wait'] as const) {
          const out = adapter.toOutput(decision({ outcome, reason }), e);
          expect(out.stderr).toBe('Govern Agents: denied');
          expect(claudeCodeOutputProblems(e.eventName, out.stdout)).toEqual([]);
        }
        const ask = adapter.toOutput(decision({ outcome: 'ask', reason }), e);
        expect(claudeCodeOutputProblems(e.eventName, ask.stdout)).toEqual([]);
        expect(claudeCodeOutputProblems(e.eventName, adapter.toOutput(decision({ reason, autoApprove: true }), e).stdout)).toEqual([]);
      }
    }
    expect(json(adapter.toOutput(decision({ outcome: 'ask', reason: '' }), event(DOC.preToolUseBash))).hookSpecificOutput.permissionDecisionReason).toBe('Govern Agents: approval required');
  });

  it('never prints Govern Agents metadata: no swayantra key, no decision or approval id, no status URL, no channels', () => {
    const d = decision({ decisionId: 'decision-1', approvalId: 'approval-1', statusUrl: 'https://app.example.test/t/acme/agent/approvals/approval-1', channels: ['slack'], expiresAt: '2026-10-15T12:00:00.000Z', hookWaitSeconds: 240, bundle: 'syb1.example' });
    for (const p of Object.values(DOC.CLAUDE_CODE_DOCUMENTED)) {
      const e = event(p);
      for (const outcome of HOOK_DECISION_OUTCOMES) for (const autoApprove of [true, false]) {
        const out = adapter.toOutput({ ...d, outcome, autoApprove }, e);
        for (const s of ['swayantra', 'decision-1', 'approval-1', 'app.example.test', 'slack', 'syb1', '240']) expect(out.stdout).not.toContain(s);
      }
    }
  });

  it('an event in another dialect is never formatted as Claude Code\'s: allow and ask print nothing, a deny is the PreToolUse recipe', () => {
    const cursorEvent = { ...event(DOC.preToolUseBash), dialect: 'cursor', eventName: 'preToolUse', runtime: 'cursor' } as HookEventV2;
    expect(adapter.toOutput(decision({ autoApprove: true }), cursorEvent)).toEqual(NOTHING);
    expect(adapter.toOutput(decision({ outcome: 'deny' }), cursorEvent)).toEqual(denyRecipe('claude-code', 'why'));
    expect(adapter.toOutput(decision({ outcome: 'wait' }), cursorEvent)).toEqual(denyRecipe('claude-code', 'why'));
  });
});

describe('refusal: the deny for a call Govern Agents could not decide', () => {
  it('without an event it is the PreToolUse recipe; with one, the event\'s deny', () => {
    expect(adapter.refusal('governagents hook: not configured')).toEqual(denyRecipe('claude-code', 'governagents hook: not configured'));
    expect(adapter.refusal('r', event(DOC.preToolUseBash))).toEqual(denyRecipe('claude-code', 'r'));
    expect(adapter.refusal('r', event(DOC.permissionRequest)).exitCode).toBe(0);
    expect(json(adapter.refusal('r', event(DOC.permissionRequest)))).toEqual({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: 'r' } } });
    expect(adapter.refusal('r', event(DOC.postToolUseWrite))).toEqual({ stdout: '{"decision":"block","reason":"r"}', stderr: 'r', exitCode: 2 });
    expect(adapter.refusal('r', event(DOC.userPromptSubmit))).toEqual({ stdout: '{"decision":"block","reason":"r"}', stderr: 'r', exitCode: 2 });
    expect(adapter.refusal('r', event(DOC.sessionStart))).toEqual({ stdout: '', stderr: 'r', exitCode: 2 });
    expect(adapter.refusal('r', event(DOC.stop))).toEqual({ stdout: '', stderr: 'r', exitCode: 0 });
    expect(adapter.refusal('', event(DOC.preToolUseBash))).toEqual(denyRecipe('claude-code', 'Govern Agents: denied'));
  });
});

describe('Claude Code auto-approve through the v2 adapter', () => {
  const OUTCOMES = ['allow', 'ask', 'deny'] as const;
  const READ = { server: 'claude-code', toolName: 'Read', actionClass: 'informational', args: { file_path: '/w/README.md' } };
  const input = (over: Partial<AutoApproveInput>): AutoApproveInput => ({ runtime: 'claude-code', outcome: 'allow', wouldDeny: false, dlpAction: 'allow', bindingModes: ['enforce'], setting: 'all-allowed', action: READ, ...over });

  it('prints Claude Code\'s allow exactly when the rule applied, across runtime × setting × binding mode × outcome × classifier', () => {
    const lowRisk = () => true;
    const e = event(DOC.PRE_TOOL_USE_BY_TOOL.Read!);
    let printed = 0;
    for (const runtime of ['claude-code', 'cursor'] as const) for (const setting of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) for (const mode of ENFORCEMENT_MODES) for (const outcome of OUTCOMES) for (const classify of [undefined, lowRisk]) {
      const verdict = claudeCodeAutoApprove(input({ runtime, setting, bindingModes: [mode], outcome }), classify);
      const out = adapter.toOutput(decision({ outcome, reason: 'r', autoApprove: verdict.apply }), e);
      const expected: HookOutput = outcome === 'deny' ? denyRecipe('claude-code', 'r') : outcome === 'ask' ? { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'r' } }), stderr: '', exitCode: 0 } : verdict.apply ? { stdout: JSON.stringify(claudeCodeAllowJson('r')), stderr: '', exitCode: 0 } : NOTHING;
      expect({ runtime, setting, mode, outcome, lowRisk: Boolean(classify), out }).toEqual({ runtime, setting, mode, outcome, lowRisk: Boolean(classify), out: expected });
      if (out.stdout.includes('"permissionDecision":"allow"')) printed += 1;
    }
    // claude-code × × allow: all-allowed twice (with and without a classifier), low-risk once
    expect(printed).toBe(6);
  });

  it('autoApprove is read only for a PreToolUse allow from Claude Code itself', () => {
    for (const p of [DOC.permissionRequest, DOC.postToolUseBash, DOC.userPromptSubmit, DOC.sessionStart, DOC.stop]) {
      expect(adapter.toOutput(decision({ autoApprove: true }), event(p)).stdout).not.toContain('"allow"');
    }
    expect(adapter.toOutput(decision({ outcome: 'deny', autoApprove: true }), event(DOC.preToolUseBash))).toEqual(denyRecipe('claude-code', 'why'));
  });

  it('a Cursor-imported Claude hook always gets the schema-valid allow (Cursor blocks a hook with no valid answer), and never an empty one', () => {
    const e = event(DOC.cursorImportedPreToolUse);
    for (const autoApprove of [true, false, undefined]) expect(adapter.toOutput(decision({ autoApprove }), e)).toEqual({ stdout: JSON.stringify(claudeCodeAllowJson('why')), stderr: '', exitCode: 0 });
    expect(adapter.toOutput(decision({ outcome: 'deny' }), e)).toEqual(denyRecipe('claude-code', 'why'));
    // Cursor does not enforce "ask" on preToolUse, so a gated call is a deny there, never a silent allow
    expect(adapter.toOutput(decision({ outcome: 'ask' }), e)).toEqual(denyRecipe('claude-code', 'why'));
    expect(adapter.toOutput(decision({ outcome: 'ask', reason: '' }), e)).toEqual(denyRecipe('claude-code', 'Govern Agents: approval required'));
  });

  it('a payload that only looks like Cursor\'s (no cursor_version) is Claude Code\'s, so it does not get the always-printed allow', () => {
    const e = event({ ...DOC.preToolUseBash, conversation_id: 'c', generation_id: 'g' });
    expect(e.runtime).toBe('claude-code');
    expect(adapter.toOutput(decision(), e)).toEqual(NOTHING);
  });
});

describe('rewrites: only when the decision carries one and the capabilities record allows it', () => {
  const observed = { value: 'blocks' as const, os: 'linux' as const, date: '2026-10-15', measuredBy: 'test' };
  const proceeds = { value: 'proceeds' as const, os: 'linux' as const, date: '2026-10-15', measuredBy: 'test' };
  /** A copy of the committed record where Claude Code's newest version rewrites shell input, and shell and MCP output. */
  function verifiedRecord(): CapabilitiesFile {
    const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    const versions = rec.runtimes['claude-code']!.versions;
    const newest = capabilitiesFor('claude-code', undefined, rec)!.version;
    const v = versions[newest]!;
    v.inputRewrite = { shell: { updatedInput: observed }, file: { updatedInput: proceeds } };
    v.outputRewrite.shell.updatedToolOutput = observed;
    v.outputRewrite.mcp.updatedToolOutput = observed;
    v.outputRewrite.file.updatedToolOutput = proceeds;
    return rec;
  }
  const record = verifiedRecord();
  const verified = createClaudeCodeHooksV2({ capabilities: record });
  const lease = { command: 'governagents exec --lease lease-1 -- npm test' };
  const scrubbed = { stdout: '[redacted]', stderr: '', interrupted: false, isImage: false };

  it('the test record is a valid capabilities record, and the committed one verifies no rewrite for Claude Code', () => {
    expect(validateCapabilities(record)).toMatchObject({ ok: true });
    const committed = capabilitiesFor('claude-code');
    for (const s of ['shell', 'file', 'mcp'] as const) {
      expect(rewriteWorks(committed, 'input', s, 'updatedInput')).toBe(false);
      expect(rewriteWorks(committed, 'output', s, 'updatedToolOutput')).toBe(false);
    }
    expect(rewriteWorks(undefined, 'output', 'shell', 'updatedToolOutput')).toBe(false);
    expect(rewriteWorks(capabilitiesFor('claude-code', undefined, record), 'output', null, 'updatedToolOutput')).toBe(false);
  });

  it('updatedInput rides on a PreToolUse allow, auto-approved allow or ask where the record confirms it, and never on a deny', () => {
    const e = event(DOC.preToolUseBash);
    expect(verified.toOutput(decision({ updatedInput: lease }), e)).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: lease } }), stderr: '', exitCode: 0 });
    expect(verified.toOutput(decision({ updatedInput: lease, autoApprove: true }), e)).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { ...claudeCodeAllowJson('why').hookSpecificOutput, updatedInput: lease } }), stderr: '', exitCode: 0 });
    expect(json(verified.toOutput(decision({ outcome: 'ask', updatedInput: lease }), e))).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'why', updatedInput: lease } });
    for (const outcome of ['deny', 'wait'] as const) expect(verified.toOutput(decision({ outcome, updatedInput: lease }), e)).toEqual(denyRecipe('claude-code', 'why'));
    for (const outcome of HOOK_DECISION_OUTCOMES) expect(claudeCodeOutputProblems('PreToolUse', verified.toOutput(decision({ outcome, updatedInput: lease }), e).stdout)).toEqual([]);
    // no rewrite asked for: no key
    expect(verified.toOutput(decision(), e)).toEqual(NOTHING);
  });

  it('updatedInput is dropped, with a note on stderr, where the record does not confirm it: the committed record, another surface, a proceeds observation', () => {
    const note = 'Govern Agents: the tool-input rewrite is not verified for this Claude Code version, so it was not applied';
    expect(adapter.toOutput(decision({ updatedInput: lease }), event(DOC.preToolUseBash))).toEqual({ stdout: '', stderr: note, exitCode: 0 });
    expect(adapter.toOutput(decision({ updatedInput: lease, autoApprove: true }), event(DOC.preToolUseBash))).toEqual({ stdout: JSON.stringify(claudeCodeAllowJson('why')), stderr: note, exitCode: 0 });
    expect(verified.toOutput(decision({ updatedInput: { file_path: '/x' } }), event(DOC.PRE_TOOL_USE_BY_TOOL.Write!))).toEqual({ stdout: '', stderr: note, exitCode: 0 });
    expect(verified.toOutput(decision({ updatedInput: { url: 'https://x.test' } }), event(DOC.PRE_TOOL_USE_BY_TOOL.WebFetch!))).toEqual({ stdout: '', stderr: note, exitCode: 0 });
    // a non-object updatedInput is no rewrite at all
    expect(verified.toOutput(decision({ updatedInput: 'rm -rf /' as never }), event(DOC.preToolUseBash))).toEqual(NOTHING);
    // never on other events
    expect(verified.toOutput(decision({ updatedInput: lease }), event(DOC.permissionRequest))).toEqual(NOTHING);
  });

  it('updatedToolOutput rides on a PostToolUse allow for a surface the record confirms (shell, mcp), and is dropped elsewhere with a note', () => {
    for (const p of [DOC.postToolUseBash, DOC.postToolUseMcp]) {
      const out = verified.toOutput(decision({ updatedOutput: scrubbed }), event(p));
      expect(out).toEqual({ stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: scrubbed } }), stderr: '', exitCode: 0 });
      expect(claudeCodeOutputProblems('PostToolUse', out.stdout)).toEqual([]);
    }
    const note = 'Govern Agents: the tool-output rewrite is not verified for this Claude Code version, so it was not applied';
    expect(verified.toOutput(decision({ updatedOutput: scrubbed }), event(DOC.postToolUseWrite))).toEqual({ stdout: '', stderr: note, exitCode: 0 });
    expect(adapter.toOutput(decision({ updatedOutput: scrubbed }), event(DOC.postToolUseBash))).toEqual({ stdout: '', stderr: note, exitCode: 0 });
    // a deny on a post event blocks; the rewrite is not applied with it
    expect(verified.toOutput(decision({ outcome: 'deny', updatedOutput: scrubbed }), event(DOC.postToolUseBash))).toEqual({ stdout: '{"decision":"block","reason":"why"}', stderr: 'why', exitCode: 2 });
    // never on a pre event, a failure or a prompt
    for (const p of [DOC.preToolUseBash, DOC.postToolUseFailure, DOC.userPromptSubmit]) expect(verified.toOutput(decision({ updatedOutput: scrubbed }), event(p)).stdout).not.toContain('updatedToolOutput');
    // no rewrite asked for: nothing
    expect(verified.toOutput(decision(), event(DOC.postToolUseBash))).toEqual(NOTHING);
  });
});

describe('claudeCodeOutputProblems: the schema the outputs are checked against', () => {
  it('lists the governed events, each with hookEventName when it has hook-specific output', () => {
    expect(Object.keys(CLAUDE_CODE_OUTPUT_KEYS).sort()).toEqual(Object.keys(CLAUDE_CODE_EVENT_PHASES).sort());
    for (const [name, keys] of Object.entries(CLAUDE_CODE_OUTPUT_KEYS)) if (keys.specific) expect(keys.specific.hookEventName).toEqual({ type: 'enum', values: [name] });
  });

  it('rejects extra keys, the swayantra key, a wrong hookEventName, a missing reason and non-JSON', () => {
    const ok = JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'r' } });
    expect(claudeCodeOutputProblems('PreToolUse', ok)).toEqual([]);
    expect(claudeCodeOutputProblems('PreToolUse', '')).toEqual([]);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'r' }, swayantra: { decisionId: 'd' } }))).toEqual(['swayantra is not a key this adapter prints for PreToolUse']);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PostToolUse', permissionDecision: 'deny', permissionDecisionReason: 'r' } }))).toEqual(['hookSpecificOutput.hookEventName must be one of PreToolUse']);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny' } }))).toEqual(['a permissionDecision needs a reason']);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: ' ' } }))).toEqual(['hookSpecificOutput.permissionDecisionReason must not be empty']);
    expect(claudeCodeOutputProblems('PreToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'defer', permissionDecisionReason: 'r' } }))).toEqual(['hookSpecificOutput.permissionDecision must be one of allow, deny, ask']);
    expect(claudeCodeOutputProblems('PostToolUse', JSON.stringify({ decision: 'block' }))).toEqual(['a block needs a reason']);
    expect(claudeCodeOutputProblems('PermissionRequest', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'allow' } } }))).toEqual(['hookSpecificOutput.decision.behavior must be one of deny', 'hookSpecificOutput.decision.message is required']);
    expect(claudeCodeOutputProblems('PreToolUse', '{"a":1}{"b":2}')).toEqual(['stdout is not JSON']);
    expect(claudeCodeOutputProblems('PreToolUse', '{ "hookSpecificOutput": {} }')).toEqual(['stdout is not exactly one compact JSON object']);
    expect(claudeCodeOutputProblems('PreToolUse', '[]')).toEqual(['stdout must be a JSON object']);
    expect(claudeCodeOutputProblems('Stop', '{}')).toEqual(['this adapter prints nothing for Stop']);
  });
});

describe('the shared recipe in @governagents/connectors/hooks', () => {
  it('src/deny-recipe.ts re-exports the same functions, so the callers and the hook share one copy', () => {
    expect(legacyRecipe.denyJson).toBe(denyJson);
    expect(legacyRecipe.denyRecipe).toBe(denyRecipe);
    expect(legacyRecipe.safeDenyRecipe).toBe(safeDenyRecipe);
    expect(hooks.denyRecipe).toBe(denyRecipe);
    // This adds codex (its deny is Claude Code's bytes); each adapter step adds its runtime.
    expect(DENY_RUNTIMES.slice(0, 3)).toEqual(['claude-code', 'cursor', 'codex']);
  });

  it('strict for the server (an empty reason or an unknown runtime throws), total for the hook\'s own refusals', () => {
    expect(() => denyRecipe('claude-code', ' ')).toThrow(/non-empty/);
    expect(() => denyJson('nonsense' as never, 'r')).toThrow(/unknown runtime/);
    expect(denyJson('codex', 'r')).toEqual(denyJson('claude-code', 'r'));
    expect(safeDenyRecipe('cursor', '')).toEqual({ stdout: JSON.stringify({ permission: 'deny', user_message: DEFAULT_FALLBACK_DENY_REASON, agent_message: DEFAULT_FALLBACK_DENY_REASON }), stderr: DEFAULT_FALLBACK_DENY_REASON, exitCode: 2 });
    expect(safeDenyRecipe('codex', 'r')).toEqual(denyRecipe('claude-code', 'r'));
    expect(safeDenyRecipe(null, undefined, 'mine')).toEqual(denyRecipe('claude-code', 'mine'));
    expect(safeDenyRecipe(null, undefined, '  ')).toEqual(denyRecipe('claude-code', DEFAULT_FALLBACK_DENY_REASON));
    expect(safeDenyJson('cursor', 'r')).toEqual(denyJson('cursor', 'r'));
  });

  it('every deny the adapter prints on PreToolUse is exactly the shared recipe', () => {
    for (const reason of ['denied by policy: claude-code-safe-defaults', 'quote " and newline \n', 'unicode ✓']) {
      expect(adapter.toOutput(decision({ outcome: 'deny', reason }), event(DOC.preToolUseBash))).toEqual(denyRecipe('claude-code', reason));
    }
  });
});

describe('the Copilot modifiedArgs builder (used)', () => {
  it('prints only Copilot\'s documented keys; a deny always has a reason; modifiedArgs only as a plain object, copied', () => {
    expect(copilotPreToolUseJson({})).toEqual({});
    expect(copilotPreToolUseJson({ permissionDecision: 'deny' })).toEqual({ permissionDecision: 'deny', permissionDecisionReason: DEFAULT_FALLBACK_DENY_REASON });
    expect(copilotPreToolUseJson({ permissionDecision: 'deny', reason: 'no' })).toEqual({ permissionDecision: 'deny', permissionDecisionReason: 'no' });
    expect(copilotPreToolUseJson({ permissionDecision: 'allow' })).toEqual({ permissionDecision: 'allow' });
    expect(copilotPreToolUseJson({ permissionDecision: 'ask', reason: 'held' })).toEqual({ permissionDecision: 'ask', permissionDecisionReason: 'held' });
    const args = { command: 'governagents exec --lease l -- ls' };
    const out = copilotPreToolUseJson({ permissionDecision: 'allow', modifiedArgs: args });
    expect(out).toEqual({ permissionDecision: 'allow', modifiedArgs: args });
    args.command = 'changed';
    expect(out.modifiedArgs).toEqual({ command: 'governagents exec --lease l -- ls' });
    for (const bad of ['ls', ['ls'], null, 1, new Date(0)]) expect(copilotPreToolUseJson({ modifiedArgs: bad })).toEqual({});
    expect(copilotPreToolUseJson({ permissionDecision: 'block' as never })).toEqual({});
  });
});

describe('the connector definitions', () => {
  it('Claude Code and Cursor each carry their own v2 adapter, and no v1 adapter (Cursor does not inherit Claude Code\'s)', () => {
    expect(connector('claude-code')!.hooksV2).toBe(claudeCodeHooksV2);
    expect('hooks' in connector('claude-code')!).toBe(false);
    expect(connector('cursor')!.hooksV2).toBe(hooks.cursorHooksV2);
    expect(connector('cursor')!.hooksV2).not.toBe(claudeCodeHooksV2);
    expect('hooks' in connector('cursor')!).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Cursor
// ---------------------------------------------------------------------------

import {
  CURSOR_EVENT_PHASES,
  CURSOR_EVENT_TOOLS,
  CURSOR_OUTPUT_KEYS,
  CURSOR_PERMISSION_EVENTS,
  CURSOR_TOOL_FAMILIES,
  askProceeds,
  classifyImportedTool,
  createCursorHooksV2,
  cursorHooksV2,
  cursorOutputProblems,
  ideCapabilitiesFor,
  parseCursorMcpToolName,
  type RuntimeVersionCapabilities,
} from '../src/hooks';
import * as CUR from './cursor-documented-payloads';

const cursorAdapter = cursorHooksV2;
const cursorEvent = (payload: unknown): HookEventV2 => {
  const e = cursorAdapter.toEvent(payload);
  if (!e) throw new Error(`cursor toEvent returned null for ${JSON.stringify(payload).slice(0, 120)}`);
  return e;
};
const CURSOR_RECIPE = (reason = 'why') => denyRecipe('cursor', reason);
const printed = (json: unknown, stderr = '', exitCode: 0 | 2 = 0): HookOutput => ({ stdout: JSON.stringify(json), stderr, exitCode });
const NOTHING_WITH = (stderr: string): HookOutput => ({ stdout: '', stderr, exitCode: 0 });

/** The checks every native Cursor payload must pass, recorded or documented. */
function checkCursorPayload(label: string, payload: Record<string, unknown>): HookEventV2 {
  expect({ label, d: detectDialect(payload) }).toEqual({ label, d: { dialect: 'cursor', hookSource: 'native' } });
  const e = cursorAdapter.toEvent(payload);
  expect({ label, parsed: e !== null }).toEqual({ label, parsed: true });
  const ev = e!;
  expect([ev.runtime, ev.dialect, ev.hookSource, ev.eventName]).toEqual(['cursor', 'cursor', 'native', payload.hook_event_name as string]);
  expect(ev.phase).toBe(CURSOR_EVENT_PHASES[ev.eventName] ?? 'other');
  const str = (v: unknown) => (typeof v === 'string' && v !== '' ? v : undefined);
  expect(ev.sessionId).toBe(str(payload.conversation_id) ?? str(payload.session_id) ?? 'unknown-session');
  expect(ev.generationId).toBe(typeof payload.generation_id === 'string' ? payload.generation_id : null);
  expect(ev.toolUseId).toBe(typeof payload.tool_use_id === 'string' ? payload.tool_use_id : null);
  expect(ev.runtimeVersion).toBe(payload.cursor_version as string);
  expect(ev.permissionMode).toBeNull();
  expect(ev.transcriptPath).toBe(typeof payload.transcript_path === 'string' ? payload.transcript_path : null);
  const roots = Array.isArray(payload.workspace_roots) ? (payload.workspace_roots as unknown[]) : [];
  expect(ev.cwd).toBe(typeof payload.cwd === 'string' ? payload.cwd : typeof roots[0] === 'string' ? roots[0] : '');
  expect(TOOL_FAMILIES).toContain(ev.family);
  // every tool a recorded or documented payload names is one the adapter knows
  expect({ label, tool: ev.toolName, known: ev.known }).toEqual({ label, tool: ev.toolName, known: true });
  if (ev.family === 'shell') expect(ev.rawInput).toBe(((payload.tool_input as { command?: string } | undefined)?.command ?? payload.command) as string);
  else if (payload.tool_input !== undefined) expect(ev.rawInput).toBe(payload.tool_input as never);
  if (ev.family === 'mcp') expect([typeof ev.mcpServer, typeof ev.mcpTool]).toEqual(['string', 'string']);
  else expect([ev.mcpServer, ev.mcpTool]).toEqual([undefined, undefined]);
  // beforeReadFile's `content` is the file itself, and never reaches the event
  if (ev.eventName === 'beforeReadFile' && typeof payload.content === 'string' && payload.content !== '') expect(JSON.stringify(ev)).not.toContain(JSON.stringify(payload.content).slice(1, -1));
  const version = payload.cursor_version as string;
  const askHonoured = !askProceeds(capabilitiesFor('cursor', version), ideCapabilitiesFor('cursor', version));
  for (const outcome of HOOK_DECISION_OUTCOMES) {
    const out = cursorAdapter.toOutput(decision({ outcome }), ev);
    expect({ label, outcome, problems: cursorOutputProblems(ev.eventName, out.stdout) }).toEqual({ label, outcome, problems: [] });
    expect(out.stdout).not.toContain('swayantra');
    expect(out.stdout).not.toContain('00000000-0000-4000-8000-0000000000d1');
    expect(out.stdout).not.toContain('hookSpecificOutput');
    if (outcome === 'deny') expect(out.stderr).toBe('why');
    // a permission hook always gets a valid answer: Cursor blocks one whose output is invalid or missing a permission
    if (CURSOR_PERMISSION_EVENTS.includes(ev.eventName)) expect({ label, outcome, permission: (json(out) as { permission?: string } | undefined)?.permission ?? null }).toEqual({ label, outcome, permission: outcome === 'allow' ? 'allow' : outcome === 'ask' && askHonoured && ['beforeShellExecution', 'beforeMCPExecution'].includes(ev.eventName) ? 'ask' : 'deny' });
  }
  return ev;
}

/** The checks for a Claude-format payload Cursor sent to a Claude Code hook it imported. */
function checkImportedPayload(label: string, payload: Record<string, unknown>): HookEventV2 {
  expect({ label, d: detectDialect(payload) }).toEqual({ label, d: { dialect: 'claude', hookSource: 'claude-import' } });
  const e = cursorAdapter.toEvent(payload);
  expect({ label, parsed: e !== null }).toEqual({ label, parsed: true });
  const ev = e!;
  // one reader for that format: the Cursor adapter and the Claude Code adapter give the same event
  expect(ev).toEqual(adapter.toEvent(payload)!);
  expect([ev.runtime, ev.dialect, ev.hookSource]).toEqual(['cursor', 'claude', 'claude-import']);
  expect(ev.generationId).toBe(typeof payload.generation_id === 'string' ? payload.generation_id : null);
  expect(ev.runtimeVersion).toBe(payload.cursor_version as string);
  if (typeof payload.tool_name === 'string') expect({ label, known: ev.known }).toEqual({ label, known: true });
  for (const outcome of HOOK_DECISION_OUTCOMES) {
    const d = decision({ outcome });
    const out = cursorAdapter.toOutput(d, ev);
    expect(out).toEqual(adapter.toOutput(d, ev));
    expect({ label, outcome, problems: claudeCodeOutputProblems(ev.eventName, out.stdout) }).toEqual({ label, outcome, problems: [] });
  }
  return ev;
}

describe('Cursor: detectDialect', () => {
  it('reads every documented Cursor payload as cursor, and an imported Claude hook as claude-import', () => {
    for (const p of Object.values(CUR.CURSOR_DOCUMENTED)) expect(detectDialect(p)).toEqual({ dialect: 'cursor', hookSource: 'native' });
    expect(detectDialect(DOC.cursorImportedPreToolUse)).toEqual({ dialect: 'claude', hookSource: 'claude-import' });
  });

  it('a lower-camel payload without cursor_version is no dialect, and the Cursor adapter reads none of the others', () => {
    const { cursor_version: _v, ...noVersion } = CUR.beforeShellExecution;
    expect(detectDialect(noVersion)).toBeNull();
    expect(cursorAdapter.toEvent(noVersion)).toBeNull();
    for (const p of [...Object.values(DOC.CLAUDE_CODE_DOCUMENTED), DOC.copilotCamelPreToolUse, DOC.copilotPascalPreToolUse, null, undefined, 'x', [], {}]) expect(cursorAdapter.toEvent(p)).toBeNull();
    for (const f of [...captured('claude-code'), ...captured('copilot-cli'), ...captured('copilot-vscode')]) expect(cursorAdapter.toEvent(f.payload)).toBeNull();
  });
});

describe('Cursor: tool families', () => {
  it('maps Cursor\'s own tool names, from its hooks reference and its third-party hooks page', () => {
    const expected: Record<string, string> = { Shell: 'shell', Read: 'file.read', Grep: 'file.read', Write: 'file.write', Delete: 'file.delete', Task: 'agent', WebFetch: 'web.fetch', WebSearch: 'web.search' };
    expect({ ...CURSOR_TOOL_FAMILIES }).toEqual(expected);
    for (const [tool, family] of Object.entries(expected)) expect(classifyTool('cursor', tool)).toEqual({ family: family as never, known: true, mcpServer: '', mcpTool: '' });
  });

  it('maps MCP tools by MCP:<tool>, which names no server', () => {
    expect(classifyTool('cursor', 'MCP:create_issue')).toEqual({ family: 'mcp', known: true, mcpServer: '', mcpTool: 'create_issue' });
    expect(parseCursorMcpToolName('MCP:a:b')).toEqual({ server: '', tool: 'a:b' });
    for (const bad of ['MCP:', 'mcp:x', 'MCPx', ' MCP:x', 'mcp__github__x']) expect(parseCursorMcpToolName(bad)).toBeNull();
    // the Claude Code form is not a Cursor name
    expect(classifyTool('cursor', 'mcp__github__create_issue').known).toBe(false);
  });

  it('has no known-other tools until a capture shows one; Claude Code\'s names, near misses and inherited names are unknown', () => {
    expect([...KNOWN_OTHER_TOOLS.cursor]).toEqual([]);
    for (const t of ['Bash', 'Edit', 'Glob', 'shell', 'SHELL', 'Shell ', 'TodoWrite', 'constructor', '__proto__', '', 'SomeNewTool']) expect({ t, c: classifyTool('cursor', t) }).toEqual({ t, c: { family: 'other', known: false, mcpServer: '', mcpTool: '' } });
  });

  it('the per-tool events carry their family from the event', () => {
    expect(Object.fromEntries(Object.entries(CURSOR_EVENT_TOOLS).map(([e, s]) => [e, s.family]))).toEqual({
      beforeShellExecution: 'shell', afterShellExecution: 'shell', beforeMCPExecution: 'mcp', afterMCPExecution: 'mcp', beforeReadFile: 'file.read', afterFileEdit: 'file.write', beforeSubmitPrompt: 'prompt',
    });
  });

  it('an imported Claude hook reads either runtime\'s names: Claude Code\'s first, then Cursor\'s', () => {
    expect(classifyImportedTool('Bash')).toEqual(classifyTool('claude-code', 'Bash'));
    expect(classifyImportedTool('Shell')).toEqual({ family: 'shell', known: true, mcpServer: '', mcpTool: '' });
    expect(classifyImportedTool('Delete')).toEqual({ family: 'file.delete', known: true, mcpServer: '', mcpTool: '' });
    expect(classifyImportedTool('TodoWrite')).toEqual({ family: 'other', known: true, mcpServer: '', mcpTool: '' });
    expect(classifyImportedTool('mcp__github__x')).toEqual({ family: 'mcp', known: true, mcpServer: 'github', mcpTool: 'x' });
    expect(classifyImportedTool('MCP:x')).toEqual({ family: 'mcp', known: true, mcpServer: '', mcpTool: 'x' });
    for (const t of ['SomeNewTool', 'shell', '', null, 7]) expect(classifyImportedTool(t).known).toBe(false);
  });
});

describe('recorded Cursor fixtures (live-agent harness captures)', () => {
  const fixtures = captured('cursor');

  it('every one is read: dialect, fields, known tools, valid output (native, and imported Claude hooks)', () => {
    for (const f of fixtures) {
      const p = f.payload as Record<string, unknown>;
      const pascal = typeof p.hook_event_name === 'string' && /^[A-Z]/.test(p.hook_event_name);
      if (pascal) checkImportedPayload(`${f.version}/${f.file}`, p);
      else checkCursorPayload(`${f.version}/${f.file}`, p);
    }
    if (fixtures.length === 0) console.info('no recorded Cursor fixtures yet (the first live capture run writes them; see test/fixtures/README.md); the documented payloads below stand in');
    expect(Array.isArray(fixtures)).toBe(true);
  });

  it('every captured file is listed in capabilities.json, and every listed one exists', () => {
    const listed = Object.values(CAPABILITIES.runtimes.cursor?.versions ?? {}).flatMap((v) => Object.values(v.payloads).flat());
    for (const f of fixtures) expect(listed).toContain(`test/fixtures/cursor/${f.version}/${f.file}`);
    for (const path of listed) expect(existsSync(join(import.meta.dir, '..', path))).toBe(true);
  });
});

describe('the documented Cursor payloads (stand-ins until the captures land)', () => {
  it('every one is read: dialect, fields, known tools, valid output for every outcome', () => {
    for (const [label, payload] of Object.entries(CUR.CURSOR_DOCUMENTED)) checkCursorPayload(label, payload);
  });

  it('preToolUse for Shell: every field, generation_id, the exact command as the raw input', () => {
    const e = cursorEvent(CUR.preToolUseShell);
    expect(e).toEqual({
      runtime: 'cursor',
      dialect: 'cursor',
      hookSource: 'native',
      eventName: 'preToolUse',
      phase: 'pre',
      toolUseId: 'cursor_tool_doc_1',
      generationId: 'gen-cursor-doc-1',
      sessionId: 'conv-cursor-doc-1',
      cwd: '/workspace/doc',
      permissionMode: null,
      transcriptPath: null,
      runtimeVersion: '1.7.0',
      family: 'shell',
      toolName: 'Shell',
      known: true,
      rawInput: 'npm install',
      args: { command: 'npm install', working_directory: '/workspace/doc' },
    });
    (e.args as Record<string, unknown>).command = 'changed';
    expect(CUR.preToolUseShell.tool_input).toEqual({ command: 'npm install', working_directory: '/workspace/doc' });
    expect(Object.keys(e)).not.toContain('principal');
  });

  it('families per preToolUse tool; MCP:<tool> is the mcp family with no server', () => {
    const got = Object.fromEntries(Object.entries(CUR.PRE_TOOL_USE_BY_TOOL).map(([t, p]) => { const e = cursorEvent(p); return [t, [e.family, e.known]]; }));
    expect(got).toEqual({ Shell: ['shell', true], Read: ['file.read', true], Grep: ['file.read', true], Write: ['file.write', true], Delete: ['file.delete', true], Task: ['agent', true], WebFetch: ['web.fetch', true], WebSearch: ['web.search', true], 'MCP:create_issue': ['mcp', true] });
    const mcp = cursorEvent(CUR.PRE_TOOL_USE_BY_TOOL['MCP:create_issue']!);
    expect([mcp.toolName, mcp.mcpServer, mcp.mcpTool]).toEqual(['MCP:create_issue', '', 'create_issue']);
  });

  it('an invented tool, and Claude Code\'s names on a native preToolUse, are read with other and known: false', () => {
    for (const t of ['SomeNewTool', 'Bash', 'Edit', 'Glob']) {
      const e = cursorEvent({ ...CUR.preToolUseShell, tool_name: t, tool_input: { anything: true } });
      expect([e.family, e.known, e.toolName, e.rawInput]).toEqual(['other', false, t, { anything: true }]);
    }
  });

  it('a JSON-string tool_input is kept unparsed as the raw input and parsed for args, on every event that carries one', () => {
    const mcp = cursorEvent(CUR.beforeMcpExecutionStdio);
    expect([mcp.phase, mcp.family, mcp.known, mcp.toolName, mcp.rawInput, mcp.args, mcp.mcpServer, mcp.mcpTool, mcp.toolUseId]).toEqual(['pre', 'mcp', true, 'create_issue', '{"repo":"acme/app","title":"x"}', { repo: 'acme/app', title: 'x' }, 'github', 'create_issue', null]);
    const http = cursorEvent(CUR.beforeMcpExecutionHttp);
    expect([http.mcpServer, http.mcpTool, http.args]).toEqual(['docs', 'search', { query: 'swayantra' }]);
    // an object tool_input is read too
    expect(cursorEvent({ ...CUR.beforeMcpExecutionStdio, tool_input: { repo: 'acme/app' } }).rawInput).toEqual({ repo: 'acme/app' });
    // preToolUse with a JSON-string tool_input: a shell command is still the command's text
    const shell = cursorEvent({ ...CUR.preToolUseShell, tool_input: '{"command":"git push --force","working_directory":"/w"}' });
    expect([shell.rawInput, shell.args]).toEqual(['git push --force', { command: 'git push --force', working_directory: '/w' }]);
    const read = cursorEvent({ ...CUR.PRE_TOOL_USE_BY_TOOL.Read!, tool_input: '{"file_path":"/w/a"}' });
    expect([read.rawInput, read.args]).toEqual(['{"file_path":"/w/a"}', { file_path: '/w/a' }]);
    const post = cursorEvent(CUR.afterMcpExecution);
    expect([post.phase, post.rawInput, post.args, post.response]).toEqual(['post', '{"repo":"acme/app","title":"x"}', { repo: 'acme/app', title: 'x' }, '{"number":42}']);
  });

  it('reads mcp_server_name, not the v1 adapter\'s server_name', () => {
    const { mcp_server_name: _s, ...withoutServer } = CUR.beforeMcpExecutionStdio;
    expect(cursorAdapter.toEvent({ ...withoutServer, server_name: 'github' })).toBeNull();
    expect(cursorEvent(CUR.beforeMcpExecutionStdio).mcpServer).toBe('github');
  });

  it('beforeShellExecution reads like preToolUse for Shell: tool Shell, the same raw input for the same command', () => {
    const e = cursorEvent(CUR.beforeShellExecution);
    expect([e.phase, e.family, e.toolName, e.known, e.rawInput, e.args, e.toolUseId, e.generationId]).toEqual(['pre', 'shell', 'Shell', true, 'npm install', { command: 'npm install', cwd: '/workspace/doc' }, null, 'gen-cursor-doc-1']);
    expect(e.rawInput).toBe(cursorEvent(CUR.preToolUseShell).rawInput);
    const after = cursorEvent(CUR.afterShellExecution);
    expect([after.phase, after.family, after.toolName, after.response]).toEqual(['post', 'shell', 'Shell', { output: 'added 1 package' }]);
  });

  it('beforeReadFile is file.read with only the path: the file content is never in the event', () => {
    const e = cursorEvent(CUR.beforeReadFile);
    expect([e.phase, e.family, e.toolName, e.rawInput, e.args]).toEqual(['pre', 'file.read', 'Read', { file_path: '/workspace/doc/.env.example' }, { file_path: '/workspace/doc/.env.example' }]);
    expect(JSON.stringify(e)).not.toContain('API_URL');
  });

  it('afterFileEdit is a file.write post with the edits as its response; postToolUse and postToolUseFailure carry theirs', () => {
    const e = cursorEvent(CUR.afterFileEdit);
    expect([e.phase, e.family, e.toolName, e.rawInput, e.response]).toEqual(['post', 'file.write', 'Write', { file_path: '/workspace/doc/src/a.ts' }, { edits: CUR.afterFileEdit.edits }]);
    expect(cursorEvent(CUR.postToolUseShell).response).toBe('{"exitCode":0,"stdout":"All tests passed"}');
    expect(cursorEvent(CUR.postToolUseFailure).response).toEqual({ error_message: 'Command timed out after 30s', failure_type: 'timeout', is_interrupt: false });
    expect('response' in cursorEvent(CUR.preToolUseShell)).toBe(false);
  });

  it('beforeSubmitPrompt is the prompt family; sessionStart and the lifecycle events have no tool', () => {
    const p = cursorEvent(CUR.beforeSubmitPrompt);
    expect([p.phase, p.family, p.toolName, p.known, p.rawInput, p.args]).toEqual(['prompt', 'prompt', '', true, 'Add a test for the parser', { prompt: 'Add a test for the parser' }]);
    const s = cursorEvent(CUR.sessionStart);
    expect([s.phase, s.family, s.toolName, s.rawInput, s.args, s.sessionId]).toEqual(['session-start', 'other', '', null, { composer_mode: 'agent', is_background_agent: false }, 'conv-cursor-doc-1']);
    for (const p2 of [CUR.stop, CUR.sessionEnd, CUR.preCompact, CUR.subagentStart, CUR.afterAgentResponse]) {
      const e = cursorEvent(p2);
      expect([e.eventName, e.phase, e.family, e.toolName, e.known, e.rawInput, e.args]).toEqual([p2.hook_event_name, 'other', 'other', '', true, null, {}]);
    }
    const w = cursorEvent(CUR.workspaceOpen);
    expect([w.sessionId, w.generationId, w.cwd, w.transcriptPath]).toEqual(['unknown-session', null, '/workspace/doc', null]);
  });

  it('a malformed tool event, prompt or file event gives null (the caller refuses it)', () => {
    for (const p of [
      { ...CUR.preToolUseShell, tool_name: undefined },
      { ...CUR.preToolUseShell, tool_name: '' },
      { ...CUR.preToolUseShell, tool_input: undefined },
      { ...CUR.preToolUseShell, tool_input: 'npm install' },
      { ...CUR.preToolUseShell, tool_input: '["npm","install"]' },
      { ...CUR.preToolUseShell, tool_input: ['npm'] },
      { ...CUR.postToolUseShell, tool_name: 7 },
      { ...CUR.postToolUseFailure, tool_input: null },
      { ...CUR.beforeShellExecution, command: undefined },
      { ...CUR.beforeShellExecution, command: ['npm', 'install'] },
      { ...CUR.afterShellExecution, command: 1 },
      { ...CUR.beforeMcpExecutionStdio, tool_name: undefined },
      { ...CUR.beforeMcpExecutionStdio, mcp_server_name: '' },
      { ...CUR.beforeMcpExecutionStdio, tool_input: undefined },
      { ...CUR.beforeMcpExecutionStdio, tool_input: '{not json' },
      { ...CUR.afterMcpExecution, tool_input: '"x"' },
      { ...CUR.beforeReadFile, file_path: undefined },
      { ...CUR.afterFileEdit, file_path: '' },
      { ...CUR.beforeSubmitPrompt, prompt: undefined },
      { ...CUR.beforeSubmitPrompt, prompt: { text: 'x' } },
    ]) expect(cursorAdapter.toEvent(p)).toBeNull();
  });

  it('the old environment variables change nothing for Cursor either', () => {
    const before = Object.fromEntries(Object.entries(CUR.CURSOR_DOCUMENTED).map(([k, p]) => [k, cursorAdapter.toEvent(p)]));
    const saved = { r: process.env.SWAYANTRA_RUNTIME, d: process.env.SWAYANTRA_DIALECT };
    process.env.SWAYANTRA_RUNTIME = 'claude-code';
    process.env.SWAYANTRA_DIALECT = 'claude';
    try {
      expect(Object.fromEntries(Object.entries(CUR.CURSOR_DOCUMENTED).map(([k, p]) => [k, cursorAdapter.toEvent(p)]))).toEqual(before);
    } finally {
      if (saved.r === undefined) delete process.env.SWAYANTRA_RUNTIME; else process.env.SWAYANTRA_RUNTIME = saved.r;
      if (saved.d === undefined) delete process.env.SWAYANTRA_DIALECT; else process.env.SWAYANTRA_DIALECT = saved.d;
    }
  });
});

describe('Cursor: a Claude Code hook Cursor imported from ~/.claude/settings.json', () => {
  it('a Claude-format payload that carries Cursor\'s fields is claude-import, with generation_id, read like the Claude Code adapter reads it', () => {
    const e = checkImportedPayload('documented', DOC.cursorImportedPreToolUse);
    expect([e.runtime, e.hookSource, e.generationId, e.runtimeVersion, e.sessionId, e.family, e.toolName, e.rawInput]).toEqual(['cursor', 'claude-import', 'gen-doc-1', '1.7.0', 'sess-doc-1', 'shell', 'Bash', 'npm test']);
  });

  it('Cursor\'s own tool names on an imported payload are known (Cursor maps Bash onto Shell and does not say which it sends)', () => {
    const shell = checkImportedPayload('Shell', { ...DOC.cursorImportedPreToolUse, tool_name: 'Shell' });
    expect([shell.family, shell.known, shell.rawInput]).toEqual(['shell', true, 'npm test']);
    const del = cursorEvent({ ...DOC.cursorImportedPreToolUse, tool_name: 'Delete', tool_input: { file_path: '/w/a' } });
    expect([del.family, del.known]).toEqual(['file.delete', true]);
    const mcp = cursorEvent({ ...DOC.cursorImportedPreToolUse, tool_name: 'MCP:create_issue', tool_input: { repo: 'x' } });
    expect([mcp.family, mcp.known, mcp.mcpServer, mcp.mcpTool]).toEqual(['mcp', true, '', 'create_issue']);
    const claudeMcp = cursorEvent({ ...DOC.cursorImportedPreToolUse, tool_name: 'mcp__github__create_issue', tool_input: { repo: 'x' } });
    expect([claudeMcp.family, claudeMcp.mcpServer, claudeMcp.mcpTool]).toEqual(['mcp', 'github', 'create_issue']);
    expect(cursorEvent({ ...DOC.cursorImportedPreToolUse, tool_name: 'SomeNewTool' }).known).toBe(false);
    // a Claude Code payload of its own is not read with Cursor's names
    expect(event({ ...DOC.preToolUseBash, tool_name: 'Shell' }).known).toBe(false);
  });

  it('the native arrival and the imported one of the same call share the generation id, family and raw input, and differ in hook source (what dedupes on)', () => {
    const native = cursorEvent({ ...CUR.preToolUseShell, generation_id: 'gen-same', tool_input: { command: 'npm test', working_directory: '/w' } });
    const imported = cursorEvent({ ...DOC.cursorImportedPreToolUse, generation_id: 'gen-same' });
    expect([native.generationId, native.family, native.rawInput, native.runtime]).toEqual([imported.generationId, imported.family, imported.rawInput, imported.runtime]);
    expect([native.hookSource, imported.hookSource]).toEqual(['native', 'claude-import']);
  });
});

describe('Cursor toOutput: Cursor\'s snake_case output per event and outcome', () => {
  const pre = () => cursorEvent(CUR.preToolUseShell);

  it('preToolUse: deny, wait and ask are the §3 recipe (ask is not enforced there); allow is {"permission":"allow"}', () => {
    expect(cursorAdapter.toOutput(decision({ outcome: 'deny' }), pre())).toEqual(CURSOR_RECIPE());
    expect(cursorAdapter.toOutput(decision({ outcome: 'wait' }), pre())).toEqual(CURSOR_RECIPE());
    expect(cursorAdapter.toOutput(decision({ outcome: 'ask' }), pre())).toEqual(CURSOR_RECIPE());
    expect(cursorAdapter.toOutput(decision({ outcome: 'ask', reason: '' }), pre())).toEqual(CURSOR_RECIPE('Govern Agents: approval required'));
    expect(cursorAdapter.toOutput(decision(), pre())).toEqual(printed({ permission: 'allow' }));
    expect(CURSOR_RECIPE()).toEqual({ stdout: '{"permission":"deny","user_message":"why","agent_message":"why"}', stderr: 'why', exitCode: 2 });
  });

  it('beforeShellExecution and beforeMCPExecution: deny and wait are the recipe; ask is Cursor\'s ask; allow is the allow', () => {
    for (const p of [CUR.beforeShellExecution, CUR.beforeMcpExecutionStdio]) {
      const e = cursorEvent(p);
      for (const outcome of ['deny', 'wait'] as const) expect(cursorAdapter.toOutput(decision({ outcome }), e)).toEqual(CURSOR_RECIPE());
      expect(cursorAdapter.toOutput(decision({ outcome: 'ask' }), e)).toEqual(printed({ permission: 'ask', user_message: 'why', agent_message: 'why' }));
      expect(cursorAdapter.toOutput(decision(), e)).toEqual(printed({ permission: 'allow' }));
    }
  });

  it('beforeReadFile and subagentStart take permission and user_message only; beforeTabFileRead permission alone; ask and wait deny', () => {
    for (const p of [CUR.beforeReadFile, CUR.subagentStart]) {
      const e = cursorEvent(p);
      expect(cursorAdapter.toOutput(decision(), e)).toEqual(printed({ permission: 'allow' }));
      for (const outcome of ['deny', 'wait', 'ask'] as const) expect(cursorAdapter.toOutput(decision({ outcome }), e)).toEqual(printed({ permission: 'deny', user_message: 'why' }, 'why', 2));
    }
    const tab = cursorEvent({ ...CUR.beforeReadFile, hook_event_name: 'beforeTabFileRead' });
    expect(cursorAdapter.toOutput(decision(), tab)).toEqual(printed({ permission: 'allow' }));
    expect(cursorAdapter.toOutput(decision({ outcome: 'deny' }), tab)).toEqual(printed({ permission: 'deny' }, 'why', 2));
  });

  it('beforeSubmitPrompt: allow is {"continue":true}; deny, ask and wait stop it with the reason', () => {
    const e = cursorEvent(CUR.beforeSubmitPrompt);
    expect(cursorAdapter.toOutput(decision(), e)).toEqual(printed({ continue: true }));
    expect(cursorAdapter.toOutput(decision({ additionalContext: 'ctx' }), e)).toEqual(printed({ continue: true }));
    for (const outcome of ['deny', 'ask', 'wait'] as const) expect(cursorAdapter.toOutput(decision({ outcome }), e)).toEqual(printed({ continue: false, user_message: 'why' }, 'why', 2));
  });

  it('postToolUse and postToolUseFailure: a deny tells the model through additional_context (the tool already ran); allow and ask print nothing', () => {
    for (const p of [CUR.postToolUseShell, CUR.postToolUseMcp, CUR.postToolUseFailure]) {
      const e = cursorEvent(p);
      for (const outcome of ['deny', 'wait'] as const) expect(cursorAdapter.toOutput(decision({ outcome }), e)).toEqual(printed({ additional_context: 'why' }, 'why', 0));
      for (const outcome of ['allow', 'ask'] as const) expect(cursorAdapter.toOutput(decision({ outcome, autoApprove: true }), e)).toEqual(NOTHING);
    }
  });

  it('a note on an allow is printed after a tool ran, never before it', () => {
    for (const p of [CUR.postToolUseShell, CUR.postToolUseFailure]) expect(cursorAdapter.toOutput(decision({ additionalContext: 'a note' }), cursorEvent(p))).toEqual(printed({ additional_context: 'a note' }));
    expect(cursorAdapter.toOutput(decision({ additionalContext: 'a note' }), cursorEvent(CUR.beforeShellExecution)).stdout).not.toContain('a note');
  });

  it('sessionStart: allow and ask print the additional context when there is one; a deny cannot block it (reason on stderr, exit 0)', () => {
    const e = cursorEvent(CUR.sessionStart);
    for (const outcome of ['allow', 'ask'] as const) {
      expect(cursorAdapter.toOutput(decision({ outcome }), e)).toEqual(NOTHING);
      expect(cursorAdapter.toOutput(decision({ outcome, additionalContext: '  ' }), e)).toEqual(NOTHING);
      expect(cursorAdapter.toOutput(decision({ outcome, additionalContext: 'ctx' }), e)).toEqual(printed({ additional_context: 'ctx' }));
    }
    for (const outcome of ['deny', 'wait'] as const) expect(cursorAdapter.toOutput(decision({ outcome, additionalContext: 'ctx' }), e)).toEqual({ stdout: '', stderr: 'why', exitCode: 0 });
  });

  it('events with no output (after*, stop, …) never print and never exit 2; a deny\'s reason goes to stderr', () => {
    for (const p of [CUR.afterShellExecution, CUR.afterMcpExecution, CUR.afterFileEdit, CUR.stop, CUR.sessionEnd, CUR.preCompact, CUR.afterAgentResponse, CUR.workspaceOpen]) {
      const e = cursorEvent(p);
      for (const outcome of ['deny', 'wait'] as const) expect(cursorAdapter.toOutput(decision({ outcome }), e)).toEqual({ stdout: '', stderr: 'why', exitCode: 0 });
      for (const outcome of ['allow', 'ask'] as const) expect(cursorAdapter.toOutput(decision({ outcome, additionalContext: 'ctx', updatedOutput: { x: 1 } }), e)).toEqual(NOTHING);
    }
  });

  it('auto-approve is Claude Code\'s only: it changes nothing a native Cursor event prints', () => {
    for (const p of Object.values(CUR.CURSOR_DOCUMENTED)) {
      const e = cursorEvent(p);
      for (const outcome of HOOK_DECISION_OUTCOMES) expect(cursorAdapter.toOutput(decision({ outcome, autoApprove: true }), e)).toEqual(cursorAdapter.toOutput(decision({ outcome, autoApprove: false }), e));
    }
  });

  it('a blank reason gets a fallback and nothing throws; every output stays valid', () => {
    for (const p of Object.values(CUR.CURSOR_DOCUMENTED)) {
      const e = cursorEvent(p);
      for (const reason of ['', '   ', undefined as unknown as string]) for (const outcome of HOOK_DECISION_OUTCOMES) {
        const out = cursorAdapter.toOutput(decision({ outcome, reason }), e);
        expect(cursorOutputProblems(e.eventName, out.stdout)).toEqual([]);
        if (outcome === 'deny' || outcome === 'wait') expect(out.stderr).toBe('Govern Agents: denied');
      }
    }
  });

  it('never prints Govern Agents metadata or Claude Code\'s keys: no swayantra key, no ids, no status URL, no camelCase', () => {
    const d = decision({ decisionId: 'decision-1', approvalId: 'approval-1', statusUrl: 'https://app.example.test/t/acme/agent/approvals/approval-1', channels: ['slack'], expiresAt: '2026-10-15T12:00:00.000Z', hookWaitSeconds: 240, bundle: 'syb1.example' });
    for (const p of Object.values(CUR.CURSOR_DOCUMENTED)) {
      const e = cursorEvent(p);
      for (const outcome of HOOK_DECISION_OUTCOMES) {
        const out = cursorAdapter.toOutput({ ...d, outcome }, e);
        for (const s of ['swayantra', 'decision-1', 'approval-1', 'app.example.test', 'slack', 'syb1', '240', 'hookSpecificOutput', 'userMessage', 'agentMessage', 'permissionDecision']) expect(out.stdout).not.toContain(s);
      }
    }
  });

  it('an event in another dialect is never formatted as Cursor\'s: allow prints nothing, anything else is the recipe', () => {
    const claudeEvent = event(DOC.preToolUseBash);
    expect(cursorAdapter.toOutput(decision(), claudeEvent)).toEqual(NOTHING);
    for (const outcome of ['deny', 'wait'] as const) expect(cursorAdapter.toOutput(decision({ outcome }), claudeEvent)).toEqual(CURSOR_RECIPE());
    expect(cursorAdapter.toOutput(decision({ outcome: 'ask' }), claudeEvent)).toEqual(CURSOR_RECIPE());
  });

  it('every governed Cursor event has an output schema, and the permission hooks require a permission', () => {
    for (const name of Object.keys(CURSOR_EVENT_PHASES)) if (!['afterShellExecution', 'afterMCPExecution', 'afterFileEdit'].includes(name)) expect(Object.keys(CURSOR_OUTPUT_KEYS)).toContain(name);
    for (const name of CURSOR_PERMISSION_EVENTS) {
      expect(Object.keys(CURSOR_OUTPUT_KEYS[name]!.top)).toContain('permission');
      expect(cursorOutputProblems(name, '{}')).toEqual(['permission is required']);
    }
  });
});

describe('Cursor refusal: the deny for a call Govern Agents could not decide', () => {
  it('without an event it is the recipe; with one, the event\'s deny; an imported hook gets Claude Code\'s', () => {
    expect(cursorAdapter.refusal('governagents hook: not configured')).toEqual(CURSOR_RECIPE('governagents hook: not configured'));
    expect(cursorAdapter.refusal('r', cursorEvent(CUR.preToolUseShell))).toEqual(CURSOR_RECIPE('r'));
    expect(cursorAdapter.refusal('r', cursorEvent(CUR.beforeMcpExecutionStdio))).toEqual(CURSOR_RECIPE('r'));
    expect(cursorAdapter.refusal('r', cursorEvent(CUR.beforeReadFile))).toEqual(printed({ permission: 'deny', user_message: 'r' }, 'r', 2));
    expect(cursorAdapter.refusal('r', cursorEvent(CUR.beforeSubmitPrompt))).toEqual(printed({ continue: false, user_message: 'r' }, 'r', 2));
    expect(cursorAdapter.refusal('r', cursorEvent(CUR.postToolUseMcp))).toEqual(printed({ additional_context: 'r' }, 'r', 0));
    expect(cursorAdapter.refusal('r', cursorEvent(CUR.stop))).toEqual({ stdout: '', stderr: 'r', exitCode: 0 });
    expect(cursorAdapter.refusal('r', cursorEvent(DOC.cursorImportedPreToolUse))).toEqual(denyRecipe('claude-code', 'r'));
    expect(cursorAdapter.refusal('', cursorEvent(CUR.beforeShellExecution))).toEqual(CURSOR_RECIPE('Govern Agents: denied'));
  });
});

describe('Cursor rewrites and ask: read from the capabilities record for the exact Cursor version', () => {
  const blocks = { value: 'blocks' as const, os: 'linux' as const, date: '2026-10-15', measuredBy: 'test' };
  const proceeds = { value: 'proceeds' as const, os: 'linux' as const, date: '2026-10-15', measuredBy: 'test' };
  const CLI = capabilitiesFor('cursor')!.version;
  /** A copy of the committed record with Cursor's recorded CLI version changed by `mutate`. */
  function cursorRecord(mutate: (v: RuntimeVersionCapabilities, rec: CapabilitiesFile) => void): CapabilitiesFile {
    const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    mutate(rec.runtimes.cursor!.versions[CLI]!, rec);
    return rec;
  }
  const at = <T extends Record<string, unknown>>(p: T, version = CLI): T => ({ ...p, cursor_version: version });
  const verified = createCursorHooksV2({ capabilities: cursorRecord((v) => {
    v.outputRewrite.mcp.updated_mcp_tool_output = blocks;
    v.outputRewrite.shell.updated_mcp_tool_output = blocks;
    v.inputRewrite = { shell: { updated_input: blocks }, file: { updated_input: proceeds } };
  }) });
  const scrubbed = { content: [{ type: 'text', text: '[redacted]' }] };
  const lease = { command: 'governagents exec --lease lease-1 -- npm install' };
  const OUT_NOTE = 'Govern Agents: the tool-output rewrite is not verified for this Cursor version and tool, so it was not applied';
  const IN_NOTE = 'Govern Agents: the tool-input rewrite is not verified for this Cursor version, so it was not applied';

  it('the adapters reference capabilities.json for both runtimes: the committed record verifies no Cursor rewrite and no ask that proceeds', () => {
    const committed = capabilitiesFor('cursor');
    expect(committed?.runtime).toBe('cursor');
    for (const s of ['shell', 'file', 'mcp'] as const) {
      expect(rewriteWorks(committed, 'output', s, 'updated_mcp_tool_output')).toBe(false);
      expect(rewriteWorks(committed, 'input', s, 'updated_input')).toBe(false);
    }
    expect(askProceeds(committed, ideCapabilitiesFor('cursor', CLI))).toBe(false);
    // an unrecorded version resolves to nothing, never a neighbour's values
    expect(capabilitiesFor('cursor', '1.7.0')).toBeUndefined();
    expect(askProceeds(undefined, undefined)).toBe(false);
  });

  it('updated_mcp_tool_output rides on a postToolUse allow for an MCP tool where the record confirms it, and nowhere else', () => {
    const e = cursorEvent(at(CUR.postToolUseMcp));
    const out = verified.toOutput(decision({ updatedOutput: scrubbed }), e);
    expect(out).toEqual(printed({ updated_mcp_tool_output: scrubbed }));
    expect(cursorOutputProblems('postToolUse', out.stdout)).toEqual([]);
    expect(verified.toOutput(decision({ outcome: 'ask', updatedOutput: scrubbed }), e)).toEqual(printed({ updated_mcp_tool_output: scrubbed }));
    // MCP tools only, whatever the record says for shell
    expect(verified.toOutput(decision({ updatedOutput: scrubbed }), cursorEvent(at(CUR.postToolUseShell)))).toEqual(NOTHING_WITH(OUT_NOTE));
    // an object only
    expect(verified.toOutput(decision({ updatedOutput: '[redacted]' }), e)).toEqual(NOTHING_WITH(OUT_NOTE));
    // the committed record, and a version the record does not hold
    expect(cursorAdapter.toOutput(decision({ updatedOutput: scrubbed }), cursorEvent(at(CUR.postToolUseMcp)))).toEqual(NOTHING_WITH(OUT_NOTE));
    expect(verified.toOutput(decision({ updatedOutput: scrubbed }), cursorEvent(at(CUR.postToolUseMcp, '1.7.0')))).toEqual(NOTHING_WITH(OUT_NOTE));
    // a deny on a post event is the reason, not the rewrite
    expect(verified.toOutput(decision({ outcome: 'deny', updatedOutput: scrubbed }), e)).toEqual(printed({ additional_context: 'why' }, 'why', 0));
    // never on a pre event, afterMCPExecution (no documented output) or a failure
    for (const p of [CUR.beforeMcpExecutionStdio, CUR.afterMcpExecution, CUR.postToolUseFailure, CUR.PRE_TOOL_USE_BY_TOOL['MCP:create_issue']!]) expect(verified.toOutput(decision({ updatedOutput: scrubbed }), cursorEvent(at(p))).stdout).not.toContain('updated_mcp_tool_output');
    // no rewrite asked for: nothing
    expect(verified.toOutput(decision(), e)).toEqual(NOTHING);
  });

  it('updated_input rides on a preToolUse allow where the record confirms it for the surface; it is dropped with a note elsewhere and never rides on a deny', () => {
    const e = cursorEvent(at(CUR.preToolUseShell));
    expect(verified.toOutput(decision({ updatedInput: lease }), e)).toEqual(printed({ permission: 'allow', updated_input: lease }));
    expect(cursorOutputProblems('preToolUse', verified.toOutput(decision({ updatedInput: lease }), e).stdout)).toEqual([]);
    for (const outcome of ['deny', 'wait', 'ask'] as const) expect(verified.toOutput(decision({ outcome, updatedInput: lease }), e)).toEqual(CURSOR_RECIPE());
    expect(verified.toOutput(decision({ updatedInput: { file_path: '/x' } }), cursorEvent(at(CUR.PRE_TOOL_USE_BY_TOOL.Write!)))).toEqual(printed({ permission: 'allow' }, IN_NOTE));
    expect(cursorAdapter.toOutput(decision({ updatedInput: lease }), e)).toEqual(printed({ permission: 'allow' }, IN_NOTE));
    expect(verified.toOutput(decision({ updatedInput: 'rm -rf /' as never }), e)).toEqual(printed({ permission: 'allow' }));
    // beforeShellExecution takes no input rewrite
    expect(verified.toOutput(decision({ updatedInput: lease }), cursorEvent(at(CUR.beforeShellExecution)))).toEqual(printed({ permission: 'allow' }));
  });

  it('an ask becomes a deny on a Cursor version a recorded run saw run the call after an ask (CLI or IDE entry), and stays an ask otherwise', () => {
    const askOut = printed({ permission: 'ask', user_message: 'why', agent_message: 'why' });
    const cliProceeds = createCursorHooksV2({ capabilities: cursorRecord((v) => { v.blocking.nonInteractive.ask = proceeds; }) });
    const cliInteractiveProceeds = createCursorHooksV2({ capabilities: cursorRecord((v) => { v.blocking.interactive.ask = proceeds; }) });
    const cliBlocks = createCursorHooksV2({ capabilities: cursorRecord((v) => { v.blocking.nonInteractive.ask = blocks; v.blocking.interactive.ask = blocks; }) });
    const ideRecord = cursorRecord((_v, rec) => {
      rec.runtimes.cursor!.ide = { versions: { '1.7.0': { blocking: { interactive: { deny: blocks, ask: proceeds, exit2: blocks } }, results: 'packages/agent-harness/results/cursor/ide-1.7.0.json' } } };
    });
    expect(validateCapabilities(ideRecord)).toMatchObject({ ok: true });
    const ideProceeds = createCursorHooksV2({ capabilities: ideRecord });
    for (const p of [CUR.beforeShellExecution, CUR.beforeMcpExecutionStdio]) {
      expect(cliProceeds.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p)))).toEqual(CURSOR_RECIPE());
      expect(cliInteractiveProceeds.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p)))).toEqual(CURSOR_RECIPE());
      expect(cliBlocks.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p)))).toEqual(askOut);
      // the CLI's observation does not stand for another version
      expect(cliProceeds.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p, '1.7.0')))).toEqual(askOut);
      expect(ideProceeds.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p, '1.7.0')))).toEqual(CURSOR_RECIPE());
      expect(ideProceeds.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p)))).toEqual(askOut);
      expect(cursorAdapter.toOutput(decision({ outcome: 'ask' }), cursorEvent(at(p)))).toEqual(askOut);
    }
  });
});

describe('cursorOutputProblems: the schema the Cursor outputs are checked against', () => {
  it('rejects the v1 drift and anything else Cursor would not accept', () => {
    expect(cursorOutputProblems('beforeShellExecution', '{"permission":"allow"}')).toEqual([]);
    expect(cursorOutputProblems('beforeShellExecution', '')).toEqual([]);
    expect(cursorOutputProblems('beforeShellExecution', JSON.stringify({ permission: 'deny', user_message: 'r', agent_message: 'r', swayantra: { decisionId: 'd' } }))).toEqual(['swayantra is not a key this adapter prints for beforeShellExecution']);
    expect(cursorOutputProblems('beforeShellExecution', JSON.stringify({ permission: 'deny', userMessage: 'r', agentMessage: 'r' }))).toEqual(['userMessage is not a key this adapter prints for beforeShellExecution', 'agentMessage is not a key this adapter prints for beforeShellExecution', 'a deny or an ask needs a user_message', 'a deny or an ask needs an agent_message']);
    expect(cursorOutputProblems('preToolUse', JSON.stringify({ permission: 'ask', user_message: 'r', agent_message: 'r' }))).toEqual(['permission must be one of allow, deny']);
    expect(cursorOutputProblems('preToolUse', JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow' } }))).toEqual(['hookSpecificOutput is not a key this adapter prints for preToolUse', 'permission is required']);
    expect(cursorOutputProblems('beforeReadFile', JSON.stringify({ permission: 'deny', user_message: 'r', agent_message: 'r' }))).toEqual(['agent_message is not a key this adapter prints for beforeReadFile']);
    expect(cursorOutputProblems('beforeReadFile', JSON.stringify({ permission: 'deny' }))).toEqual(['a deny or an ask needs a user_message']);
    expect(cursorOutputProblems('beforeSubmitPrompt', JSON.stringify({ continue: false }))).toEqual(['a deny or an ask needs a user_message']);
    expect(cursorOutputProblems('beforeSubmitPrompt', JSON.stringify({ continue: 'no', user_message: 'r' }))).toEqual(['continue must be a boolean']);
    expect(cursorOutputProblems('postToolUse', JSON.stringify({ updated_mcp_tool_output: 'x' }))).toEqual(['updated_mcp_tool_output must be an object']);
    expect(cursorOutputProblems('beforeMCPExecution', JSON.stringify({ permission: 'deny', user_message: ' ', agent_message: 'r' }))).toEqual(['user_message must not be empty']);
    expect(cursorOutputProblems('beforeShellExecution', '{ "permission": "allow" }')).toEqual(['stdout is not exactly one compact JSON object']);
    expect(cursorOutputProblems('beforeShellExecution', '{"permission":"allow"}{"permission":"deny"}')).toEqual(['stdout is not JSON']);
    expect(cursorOutputProblems('beforeShellExecution', '[]')).toEqual(['stdout must be a JSON object']);
    expect(cursorOutputProblems('stop', '{"followup_message":"go on"}')).toEqual(['this adapter prints nothing for stop']);
  });
});
