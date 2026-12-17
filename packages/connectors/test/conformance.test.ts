import { describe, expect, it } from 'bun:test';
import { codingAgentConnectorPack, codingAgentPackCedar, compileBundle, evaluate, parsePolicySet, validatePackAgainstContract } from '@governagents/policy';
import { CLAUDE_CODE_SAFE_DEFAULTS_PACK, CODING_AGENT_CONNECTOR_PACK, CONNECTORS, CONNECTOR_KINDS, CURSOR_SAFE_DEFAULTS_PACK, LEGACY_HOOK_PACKS, claudeCodeHooksV2, connector, cursorHooksV2, denyJson, denyRecipe, describeConnector, isConnectorKind, parseRecords, runConformance, type DenyRuntime, type HookDecisionV2, type HookEventV2 } from '../src/index';

/** A HookDecisionV2 with no wait fields (the server renders every hook output with the v2 adapters). */
const decision = (outcome: HookDecisionV2['outcome'], reason: string, ids: { decisionId?: string | null; approvalId?: string | null } = {}): HookDecisionV2 => ({ outcome, reason, decisionId: ids.decisionId ?? 'd', approvalId: ids.approvalId ?? null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null });
const CURSOR_COMMON = { conversation_id: 'c1', generation_id: 'g1', cursor_version: '1.7.0', workspace_roots: ['/w'] };
const CLAUDE_PRE = claudeCodeHooksV2.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', cwd: '/w', permission_mode: 'default', tool_name: 'Bash', tool_input: { command: 'rm -rf /' }, tool_use_id: 'toolu_1' })!;
const CURSOR_SHELL = cursorHooksV2.toEvent({ ...CURSOR_COMMON, hook_event_name: 'beforeShellExecution', command: 'git push --force', cwd: '/w' })!;
const json = (stdout: string): unknown => (stdout ? JSON.parse(stdout) : {});

describe('runtime connectors', () => {
  it('ships one definition per kind and every one passes conformance', () => {
    expect(CONNECTORS.map((c) => c.kind)).toEqual([...CONNECTOR_KINDS]);
    for (const def of CONNECTORS) {
      const report = runConformance(def);
      expect({ kind: def.kind, failed: report.cases.filter((c) => !c.ok) }).toEqual({ kind: def.kind, failed: [] });
      expect(report.ok).toBe(true);
    }
    expect(isConnectorKind('n8n')).toBe(true);
    expect(isConnectorKind('nope')).toBe(false);
    expect(connector('langgraph')?.runtime).toBe('langgraph');
    const described = describeConnector(connector('claude-code')!);
    expect(described).toMatchObject({ kind: 'claude-code', hooks: true, enforcement: ['mcp-proxy', 'hooks'] });
    expect(JSON.stringify(described)).not.toContain('function');
  });

  it('parses JSON arrays, wrapped objects, NDJSON and skips garbage', () => {
    expect(parseRecords('[{"a":1},{"a":2}]')).toHaveLength(2);
    expect(parseRecords('{"records":[{"a":1}]}')).toHaveLength(1);
    expect(parseRecords('{"a":1}\n\n{"a":2}\nnot json\n')).toHaveLength(2);
    expect(parseRecords('')).toEqual([]);
    expect(parseRecords({ runs: [1, 2] })).toEqual([1, 2]);
  });

  it('hook adapters map Claude Code and Cursor events to one shape and back (HookAdapter v2)', () => {
    expect(CLAUDE_PRE).toMatchObject({ runtime: 'claude-code', phase: 'pre', toolName: 'Bash', family: 'shell', known: true, args: { command: 'rm -rf /' }, rawInput: 'rm -rf /' });
    // a v2 event carries no principal: the signed agent is who made the call
    expect('principal' in CLAUDE_PRE).toBe(false);
    expect(claudeCodeHooksV2.toEvent({ hook_event_name: 'Stop', session_id: 's', permission_mode: 'default' })).toMatchObject({ phase: 'other', toolName: '' });
    expect(json(claudeCodeHooksV2.toOutput(decision('deny', 'no'), CLAUDE_PRE).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'no' } });
    expect(CURSOR_SHELL).toMatchObject({ runtime: 'cursor', phase: 'pre', toolName: 'Shell', family: 'shell', args: { command: 'git push --force' }, generationId: 'g1', sessionId: 'c1' });
    const mcp = cursorHooksV2.toEvent({ ...CURSOR_COMMON, hook_event_name: 'beforeMCPExecution', mcp_server_name: 'github', tool_name: 'create_issue', tool_input: '{"repo":"x"}' });
    expect(mcp).toMatchObject({ family: 'mcp', toolName: 'create_issue', mcpServer: 'github', mcpTool: 'create_issue', args: { repo: 'x' }, rawInput: '{"repo":"x"}' });
    expect(cursorHooksV2.toEvent({ ...CURSOR_COMMON, hook_event_name: 'afterFileEdit', file_path: '/w/a.ts', edits: [{}, {}] })).toMatchObject({ phase: 'post', toolName: 'Write', family: 'file.write', response: { edits: [{}, {}] } });
    expect(json(cursorHooksV2.toOutput(decision('ask', 'approval', { approvalId: 'a' }), CURSOR_SHELL).stdout)).toEqual({ permission: 'ask', user_message: 'approval', agent_message: 'approval' });
  });

  it('toOutput carries only the runtime\'s own keys, never Govern Agents metadata', () => {
    // a Claude Code allow prints nothing (no decision), so Claude Code's own permission flow decides; an allow JSON would skip its prompt
    expect(claudeCodeHooksV2.toOutput(decision('allow', 'allowed in observe mode; policy would deny: p'), CLAUDE_PRE).stdout).toBe('');
    expect(json(claudeCodeHooksV2.toOutput(decision('ask', 'why', { approvalId: 'a' }), CLAUDE_PRE).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'why' } });
    // Cursor: only its documented snake_case keys
    expect(json(cursorHooksV2.toOutput(decision('allow', 'why'), CURSOR_SHELL).stdout)).toEqual({ permission: 'allow' });
    for (const outcome of ['deny', 'ask'] as const) {
      expect(Object.keys(json(cursorHooksV2.toOutput(decision(outcome, 'why', { approvalId: 'a' }), CURSOR_SHELL).stdout) as object).sort()).toEqual(['agent_message', 'permission', 'user_message']);
    }
    const pairs: Array<[typeof claudeCodeHooksV2, HookEventV2]> = [[claudeCodeHooksV2, CLAUDE_PRE], [cursorHooksV2, CURSOR_SHELL]];
    for (const [hooks, event] of pairs) {
      for (const outcome of ['allow', 'deny', 'ask'] as const) {
        const out = hooks.toOutput(decision(outcome, 'why', { decisionId: 'decision-1', approvalId: 'approval-1' }), event).stdout;
        expect(out).not.toContain('swayantra');
        expect(out).not.toContain('decision-1');
        expect(out).not.toContain('approval-1');
      }
    }
  });
});

/**
 * The Claude Code and Cursor connector pack is the complete coding-agent set
 * (the `coding-agent-baseline` permit and the `coding-agent-critical` forbids), because the
 * conformance suite compiles it alone and Cedar is default-deny. The earlier packs stay
 * exported for pinned tenants, the design-partner runbook and the staging harness.
 */
describe('the coding-agent connector pack', () => {
  it('both runtimes carry the generated complete set under coding-agent-baseline-critical', () => {
    for (const runtime of ['claude-code', 'cursor'] as const) {
      const pack = connector(runtime)!.policyPack;
      expect(pack).toBe(CODING_AGENT_CONNECTOR_PACK);
      expect(pack.slug).toBe('coding-agent-baseline-critical');
      expect(pack.cedar).toBe(codingAgentConnectorPack().cedar);
      expect(pack.cedar.startsWith(codingAgentPackCedar('coding-agent-baseline'))).toBe(true);
      expect(pack.cedar.endsWith(codingAgentPackCedar('coding-agent-critical'))).toBe(true);
      expect(validatePackAgainstContract(pack.cedar)).toEqual([]);
      // its checks read the classifier's attributes on coding-agent ids
      for (const check of connector(runtime)!.conformance.policyChecks) {
        expect(check.resource.server).toBe('coding-agent');
        expect(check.resource.attributes).toMatchObject({ runtime, classifierVersion: expect.stringContaining('swayantra-commands/') });
      }
      expect(connector(runtime)!.conformance.policyChecks.map((c) => c.title)).toContain('an approval does not lift a critical deny');
    }
    // Cursor checks are its own (its shell tool is `Shell`)
    expect(connector('cursor')!.conformance.policyChecks.find((c) => c.resource.name === 'shell')!.resource.attributes).toMatchObject({ toolName: 'Shell' });
  });

  it('a forbid-only pack would fail conformance: the set must carry its own permit', () => {
    const def = connector('claude-code')!;
    const forbidOnly = runConformance({ ...def, policyPack: { ...def.policyPack, cedar: codingAgentPackCedar('coding-agent-critical') } });
    expect(forbidOnly.cases.find((c) => c.title === 'reading a file is allowed')!.ok).toBe(false);
  });

  it('the earlier packs keep their slugs and text for tenants whose bound policies are stored rows', () => {
    expect(CLAUDE_CODE_SAFE_DEFAULTS_PACK.slug).toBe('claude-code-safe-defaults');
    expect(CURSOR_SAFE_DEFAULTS_PACK).toMatchObject({ slug: 'cursor-safe-defaults', cedar: CLAUDE_CODE_SAFE_DEFAULTS_PACK.cedar });
    expect(LEGACY_HOOK_PACKS).toEqual({ 'claude-code': CLAUDE_CODE_SAFE_DEFAULTS_PACK, cursor: CURSOR_SAFE_DEFAULTS_PACK });
    expect(parsePolicySet(CLAUDE_CODE_SAFE_DEFAULTS_PACK.cedar).ok).toBe(true);
    // still today's behaviour on today's ids: a force push on `claude-code/Bash` is held
    const bundle = compileBundle([{ policyId: 'p', policySlug: 'claude-code-safe-defaults', version: 1, cedar: CLAUDE_CODE_SAFE_DEFAULTS_PACK.cedar, bindingId: 'b', mode: 'enforce' }]);
    const ev = evaluate(bundle, { principal: { id: 'a', slug: 'a', runtime: 'claude-code', riskTier: 'standard' }, action: 'tool.call', resource: { id: 'claude-code/Bash', server: 'claude-code', name: 'Bash', actionClass: 'irreversible-write' }, context: { arguments: { command: 'git push --force origin main' }, dataClasses: [], approved: false, spendCents: 0 } });
    expect(ev.decision).toBe('deny');
  });
});

describe('the deny recipe every runtime honours', () => {
  const exactKeys: Record<DenyRuntime, unknown> = {
    'claude-code': { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'denied by policy: coding-agent-baseline-critical' } },
    cursor: { permission: 'deny', user_message: 'denied by policy: coding-agent-baseline-critical', agent_message: 'denied by policy: coding-agent-baseline-critical' },
  };
  const adapters = { 'claude-code': claudeCodeHooksV2, cursor: cursorHooksV2 } as const;
  const events = { 'claude-code': CLAUDE_PRE, cursor: CURSOR_SHELL } as const;
  const reason = 'denied by policy: coding-agent-baseline-critical';

  for (const runtime of ['claude-code', 'cursor'] as const) {
    it(`${runtime}: denyJson is exactly the runtime's deny object and is what toOutput returns for a deny`, () => {
      expect(denyJson(runtime, reason)).toEqual(exactKeys[runtime] as never);
      expect(json(adapters[runtime].toOutput(decision('deny', reason, { decisionId: 'd-1' }), events[runtime]).stdout)).toEqual(denyJson(runtime, reason));
      // the adapter of the runtime is the one the registry hands out
      expect(connector(runtime)!.hooksV2).toBe(adapters[runtime]);
    });

    it(`${runtime}: denyRecipe prints the deny JSON on stdout, the reason on stderr, and exits 2`, () => {
      const recipe = denyRecipe(runtime, reason);
      expect(Object.keys(recipe).sort()).toEqual(['exitCode', 'stderr', 'stdout']);
      expect(recipe.exitCode).toBe(2);
      expect(recipe.stderr).toBe(reason);
      expect(recipe.stdout).toBe(JSON.stringify(denyJson(runtime, reason)));
      const parsed = JSON.parse(recipe.stdout) as Record<string, unknown>;
      expect(parsed).toEqual(exactKeys[runtime] as never);
      expect(adapters[runtime].toOutput(decision('deny', reason, { decisionId: 'd-1', approvalId: 'a-1' }), events[runtime])).toEqual(recipe);
      expect(recipe.stdout).not.toContain('swayantra');
    });

    it(`${runtime}: an empty reason throws, so no deny goes out without one`, () => {
      expect(() => denyJson(runtime, '')).toThrow(/non-empty/);
      expect(() => denyJson(runtime, '   ')).toThrow(/non-empty/);
      expect(() => denyRecipe(runtime, '')).toThrow(/non-empty/);
      // the adapters never throw: a blank reason gets a fallback, so the deny still goes out with one
      const blank = adapters[runtime].toOutput(decision('deny', '', { decisionId: null }), events[runtime]);
      expect(blank.exitCode).toBe(2);
      expect(blank.stderr.trim()).not.toBe('');
    });
  }

  it('refuses a runtime it has no deny shape for', () => {
    // Gave copilot-vscode its deny JSON (the Local harness's hookSpecificOutput form, Claude Code's bytes).
    expect(denyJson('copilot-vscode', 'no')).toEqual(denyJson('claude-code', 'no'));
    expect(() => denyJson('windsurf' as never, 'no')).toThrow(/unknown runtime windsurf/);
    expect(() => denyRecipe('nonsense' as never, 'no')).toThrow(/unknown runtime/);
  });
});

// Captured payloads (test/fixtures/<runtime>/<version>/, written by the
// live-agent harness). 
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join as joinPath } from 'node:path';

const FIXTURES_DIR = joinPath(import.meta.dir, 'fixtures');
/** The runtimes whose captures must all parse on their v2 adapter. */
const V2_RUNTIMES = ['claude-code', 'cursor'] as const;

function capturedFixtures(): Array<{ runtime: string; version: string; file: string; payload: unknown }> {
  if (!existsSync(FIXTURES_DIR)) return [];
  const out: Array<{ runtime: string; version: string; file: string; payload: unknown }> = [];
  for (const runtime of readdirSync(FIXTURES_DIR)) {
    const rdir = joinPath(FIXTURES_DIR, runtime);
    if (!statSync(rdir).isDirectory()) continue;
    for (const version of readdirSync(rdir)) {
      const vdir = joinPath(rdir, version);
      if (!statSync(vdir).isDirectory()) continue;
      // The `templates.json` sits beside the captures and is not one.
      for (const file of readdirSync(vdir).filter((f) => f.endsWith('.json') && f !== 'templates.json')) {
        let payload: unknown = null;
        try { payload = JSON.parse(readFileSync(joinPath(vdir, file), 'utf8')); } catch { /* listed as unparsable below */ }
        out.push({ runtime, version, file, payload });
      }
    }
  }
  return out;
}

describe('captured fixtures against the v2 adapters', () => {
  for (const runtime of V2_RUNTIMES) {
    it(`${runtime}: every one parses: an unparsable capture is a failure`, () => {
      const v2 = connector(runtime)!.hooksV2!;
      expect(v2).toBeDefined();
      const unparsed: string[] = [];
      // Cursor's captures include the Claude-format payloads of the Claude Code hooks it imports; its adapter reads those too.
      for (const f of capturedFixtures().filter((x) => x.runtime === runtime)) {
        let parsed: unknown = null;
        try { parsed = v2.toEvent(f.payload); } catch (err) { unparsed.push(`${f.version}/${f.file}: threw ${(err as Error).message}`); continue; }
        if (!parsed) unparsed.push(`${f.version}/${f.file}: toEvent returned null`);
      }
      expect(unparsed).toEqual([]);
    });
  }

  it('the v1 adapters are gone: the definitions carry only HookAdapter v2', () => {
    expect(connector('cursor')!.hooksV2).toBe(cursorHooksV2);
    expect(connector('claude-code')!.hooksV2).toBe(claudeCodeHooksV2);
    for (const def of CONNECTORS) expect('hooks' in def).toBe(false);
  });
});

describe('captured fixtures of runtimes with no adapter yet', () => {
  it('lists them without failing', () => {
    const pending = capturedFixtures().filter((f) => !(V2_RUNTIMES as readonly string[]).includes(f.runtime)).map((f) => `${f.runtime}/${f.version}/${f.file}: no adapter for ${f.runtime}`);
    if (pending.length) console.info(`captured fixtures with no adapter yet:\n  ${pending.join('\n  ')}`);
    expect(Array.isArray(pending)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Codex and Copilot's three surfaces in every registry
// ---------------------------------------------------------------------------
import { CODEX_FLOOR_SYNTAX } from '@governagents/policy/floors';
import { CODEX_HOOK_INSTALL, CODEX_RULES_FILE, COPILOT_CLI_HOOK_INSTALL, COPILOT_CLOUD_AGENT_HOOK_INSTALL, COPILOT_VSCODE_HOOK_INSTALL, HOOK_ADAPTER_RUNTIMES, HOOK_ENV_PREFIX, HOOK_INSTALL_MODES, INSTALLED_BY_LABELS, MANAGED_BINARY, PER_MACHINE_BINARY, SHARED_HOOK_MODES, hookInstallProblems, parseCodexHookEvents, parseCopilotCliHookEvents, renderHookCommand, vscodeDefaultPolicies, type HookInstallMode, type HookInstallModeSpec } from '../src/index';

const PHASE3_KINDS = ['codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;

/** The install modes each hook runtime supports today. */
const MODES: Record<string, readonly HookInstallMode[]> = {
  // Added the managed modes of Claude Code and Cursor.
  'claude-code': ['user', 'repo', 'managed'],
  cursor: ['user', 'repo', 'managed'],
  codex: ['user', 'managed'],
  'copilot-cli': ['user', 'managed'],
  'copilot-vscode': ['user', 'repo', 'managed'],
  'copilot-cloud-agent': ['repo'],
};

describe('the coding-agent runtimes', () => {
  it('appends the four kinds in order, one definition each, each passing conformance, with a hook adapter exactly when admitted (codex)', () => {
    expect(CONNECTOR_KINDS.slice(-4)).toEqual([...PHASE3_KINDS]);
    expect(CONNECTORS.slice(-4).map((c) => c.kind)).toEqual([...PHASE3_KINDS]);
    for (const kind of PHASE3_KINDS) {
      const def = connector(kind)!;
      expect(def.runtime).toBe(kind);
      expect(def.enforcement).toEqual(['hooks', 'mcp-proxy', 'egress-proxy']);
      // An adapter step sets the adapter and admits the runtime together.
      const admitted = (HOOK_ADAPTER_RUNTIMES as readonly string[]).includes(kind);
      expect({ kind, adapter: Boolean(def.hooksV2) }).toEqual({ kind, adapter: admitted });
      expect('hooks' in def).toBe(false);
      expect(def.setupGuide).toBe(`docs/connectors/${kind}.md`);
      expect(def.policyPack).toBe(CODING_AGENT_CONNECTOR_PACK);
      expect(describeConnector(def)).toMatchObject({ kind, hooks: admitted });
      const report = runConformance(def);
      expect({ kind, failed: report.cases.filter((c) => !c.ok) }).toEqual({ kind, failed: [] });
      // One benign allow and one critical deny, on the shared pack, for this runtime.
      expect(def.conformance.policyChecks.map((c) => c.expect)).toEqual(['allow', 'deny']);
      for (const c of def.conformance.policyChecks) expect(c.resource.attributes).toMatchObject({ runtime: kind, family: 'shell' });
      // Identity from enrollment: the payload is evidence only.
      expect(def.identity.describe).toContain('enrollment');
    }
    expect((HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('codex')).toBe(true);
  });

  it('every hook runtime has hookInstall for each mode it supports, and the data is sound', () => {
    for (const [kind, modes] of Object.entries(MODES)) {
      const def = connector(kind)!;
      expect({ kind, modes: HOOK_INSTALL_MODES.filter((m) => def.hookInstall?.[m]) }).toEqual({ kind, modes: [...modes] });
      expect({ kind, problems: hookInstallProblems(def.hookInstall!) }).toEqual({ kind, problems: [] });
    }
    
    const vscode = connector('copilot-vscode')!;
    if (vscode.hooksV2) expect(vscode.hookInstall?.managed).toBeDefined();
    // No default sets ChatAllowManagedHooksOnly (it drops every standalone hook file in the Local harness): the plugin data
    // names it once, as a tenant opt-in under managedHooksOnly, and nowhere else.
    for (const def of CONNECTORS) {
      for (const mode of HOOK_INSTALL_MODES) {
        const m = def.hookInstall?.[mode];
        if (!m) continue;
        // Nothing a writer writes names it (the entries, settings and floors); only the plugin's policy data, as an opt-in.
        const { plugin, notes: _notes, sources: _sources, ...written } = m;
        expect({ kind: def.kind, mode, names: JSON.stringify(written).includes('ChatAllowManagedHooksOnly') }).toEqual({ kind: def.kind, mode, names: false });
        for (const p of plugin?.policies.policies ?? []) if (p.name === 'ChatAllowManagedHooksOnly' || p.role === 'managed-hooks-only') expect(p).toMatchObject({ use: 'opt-in', optIn: 'managedHooksOnly' });
        expect(vscodeDefaultPolicies(plugin?.policies ?? { policies: [] }).map((p) => p.name)).not.toContain('ChatAllowManagedHooksOnly');
      }
    }
  });

  it('every command is <binary> hook <runtime> --timeout <entry timeout>, optionally --installed-by <label>, and nothing else', () => {
    const ABS = '/opt/swayantra/bin/swayantra';
    const FORM = /^\/usr\/bin\/env -i (\S+) hook ([a-z-]+) --timeout (\d+)(?: --installed-by ([a-z-]+))?$/;
    for (const [kind, modes] of Object.entries(MODES)) {
      for (const mode of modes) {
        const m = connector(kind)!.hookInstall![mode]!;
        expect(m.command.prefix).toEqual(HOOK_ENV_PREFIX);
        const runtime = SHARED_HOOK_MODES[kind as keyof typeof SHARED_HOOK_MODES]?.[mode] ?? kind;
        for (const ev of m.events) {
          const cmd = renderHookCommand(m.command, ev.timeoutSeconds, ABS);
          const parts = cmd.match(FORM);
          expect({ kind, mode, event: ev.event, cmd, ok: Boolean(parts) }).toEqual({ kind, mode, event: ev.event, cmd, ok: true });
          // The Copilot repo file (VS Code and the cloud agent) names the managed install's root-owned path.
          const repoBinary = m.command.binary.kind === 'fixed' ? MANAGED_BINARY : `"${PER_MACHINE_BINARY}"`;
          expect(parts![1]).toBe(mode === 'repo' ? repoBinary : ABS);
          expect({ kind, mode, runtime: parts![2] }).toEqual({ kind, mode, runtime });
          expect(Number(parts![3])).toBe(ev.timeoutSeconds);
          if (parts![4] !== undefined) expect(INSTALLED_BY_LABELS).toContain(parts![4]);
        }
      }
    }
  });

  it('Codex: hooks.json with PreToolUse, PermissionRequest and PostToolUse over every tool; features.hooks; requirements.toml managed', () => {
    const user = CODEX_HOOK_INSTALL.user!;
    expect(user.file).toEqual({ id: 'codex.hooks.user', scope: 'home', path: '.codex/hooks.json', format: 'json' });
    expect(user.shape).toEqual({ grouping: 'matcher-groups', commandKey: 'command', timeoutKey: 'timeout', entryType: 'command' });
    expect(user.events.map((e) => [e.event, e.matcher, e.timeoutSeconds])).toEqual([['PreToolUse', '', 600], ['PermissionRequest', '', 600], ['PostToolUse', '', 600]]);
    expect(user.settings).toEqual([{ file: { id: 'codex.config.user', scope: 'home', path: '.codex/config.toml', format: 'toml' }, key: 'features.hooks', value: true }]);
    expect(user.command.binary).toEqual({ kind: 'absolute' });
    expect(user.nativeFloor).toBeUndefined();
    // The 2b.3 floor is Govern Agents' own rules file, at the path the floor syntax records.
    expect(user.nativeFloorFile).toEqual({ compiler: 'codex', file: CODEX_RULES_FILE, render: 'codex-rules-file' });
    expect(`~/${CODEX_RULES_FILE.path}`).toBe(CODEX_FLOOR_SYNTAX.rulesFile);
    expect(CODEX_RULES_FILE).toEqual({ id: 'codex.rules.user', scope: 'home', path: '.codex/rules/governagents.rules', format: 'text' });
    expect(hookInstallProblems({ user: { ...user, nativeFloorFile: { ...user.nativeFloorFile!, file: { ...CODEX_RULES_FILE, format: 'toml' } } } }).join('\n')).toContain('plain text');
    expect(hookInstallProblems({ user: { ...user, nativeFloorFile: { ...user.nativeFloorFile!, file: user.settings[0]!.file } } }).join('\n')).toContain('Govern Agents\' alone');
    const managed = CODEX_HOOK_INSTALL.managed!;
    expect(managed.file).toEqual({ id: 'codex.requirements.managed', scope: 'system', path: '/etc/codex/requirements.toml', format: 'toml' });
    expect(managed.settings.map((s) => [s.key, s.value, s.file.id])).toEqual([['allow_managed_hooks_only', true, 'codex.requirements.managed'], ['features.hooks', true, 'codex.requirements.managed']]);
    expect(managed.events).toBe(user.events);
    for (const m of [user, managed]) for (const s of m.sources) expect(s).toMatch(/read \d{4}-\d{2}-\d{2}|\(codex /);
  });

  it('Copilot: one user file (CLI and VS Code), root-owned policy.d, one repo file (VS Code and the cloud agent), timeoutSec 600 and no matcher', () => {
    const user = COPILOT_CLI_HOOK_INSTALL.user!;
    expect(user.file).toEqual({ id: 'copilot-cli.hooks.user', scope: 'home', path: '.copilot/hooks/governagents.json', format: 'json' });
    expect(user.shape).toEqual({ version: 1, grouping: 'flat', commandKey: 'bash', timeoutKey: 'timeoutSec', entryType: 'command' });
    expect(user.events.map((e) => e.event)).toEqual(['PreToolUse', 'PostToolUse']);
    for (const e of user.events) { expect(e.timeoutSeconds).toBe(600); expect('matcher' in e).toBe(false); }
    expect(COPILOT_CLI_HOOK_INSTALL.managed!.file).toEqual({ id: 'copilot-cli.policy.managed', scope: 'system', path: '/etc/github-copilot/policy.d/governagents.json', format: 'json' });
    expect(COPILOT_VSCODE_HOOK_INSTALL.user).toBe(user);
    expect(COPILOT_VSCODE_HOOK_INSTALL.repo).toBe(COPILOT_CLOUD_AGENT_HOOK_INSTALL.repo);
    const repo = COPILOT_CLOUD_AGENT_HOOK_INSTALL.repo!;
    expect(repo.file).toEqual({ id: 'copilot-cloud-agent.hooks.project', scope: 'project', path: '.github/hooks/governagents.json', format: 'json' });
    // One fixed absolute path, the managed install's root-owned one, which the cloud agent's setup steps install the binary at.
    expect(repo.command).toMatchObject({ runtime: 'copilot-cloud-agent', binary: { kind: 'fixed', path: MANAGED_BINARY } });
    // VS Code's managed mode is the Govern Agents plugin's hooks.json, in the test plugin's layout, labelled.
    const managed = COPILOT_VSCODE_HOOK_INSTALL.managed!;
    expect(managed.file).toEqual({ id: 'copilot-vscode.plugin-hooks.managed', scope: 'system', path: '/usr/local/lib/governagents/vscode-marketplace/governagents/hooks.json', format: 'json' });
    expect(managed.shape).toEqual({ grouping: 'matcher-groups', commandKey: 'command', timeoutKey: 'timeout', entryType: 'command' });
    expect(managed.events.map((e) => [e.event, e.matcher, e.timeoutSeconds])).toEqual([['PreToolUse', '', 600], ['PostToolUse', '', 600]]);
    expect(managed.command).toMatchObject({ runtime: 'copilot-vscode', binary: { kind: 'absolute' }, suffix: ['--installed-by', 'vscode-plugin'] });
    expect(renderHookCommand(managed.command, 600, '/usr/local/lib/governagents/governagents')).toBe('/usr/bin/env -i /usr/local/lib/governagents/governagents hook copilot-vscode --timeout 600 --installed-by vscode-plugin');
    expect(managed.plugin).toMatchObject({ name: 'governagents', marketplace: 'governagents-managed', marketplaceDir: '/usr/local/lib/governagents/vscode-marketplace', manifest: 'plugin.json', hooksFile: 'hooks.json', recordedFor: '1.142.0' });
    // The plugin's data is checked: a plugin outside a managed install, a default ChatAllowManagedHooksOnly, a missing label.
    const bad = (edit: (m: HookInstallModeSpec) => HookInstallModeSpec, mode: HookInstallMode = 'managed') => hookInstallProblems({ [mode]: edit(structuredClone(managed) as HookInstallModeSpec) });
    expect(bad((m) => m)).toEqual([]);
    expect(bad((m) => ({ ...m, file: { ...m.file, scope: 'home', path: 'x/hooks.json' } }), 'user').join('\n')).toContain('only a managed install lays down a force-enabled plugin');
    expect(bad((m) => ({ ...m, command: { ...m.command, suffix: undefined } })).join('\n')).toContain('--installed-by vscode-plugin');
    expect(bad((m) => { m.plugin!.policies.policies.find((p) => p.name === 'ChatAllowManagedHooksOnly')!.use = 'default'; return m; }).join('\n')).toContain('ChatAllowManagedHooksOnly is a tenant opt-in only');
    expect(bad((m) => ({ ...m, file: { ...m.file, path: '/etc/elsewhere/hooks.json' } })).join('\n')).toContain('must be the plugin\'s hooks file');
  });

  it('evidence: stable refs without timestamps, the runtime\'s offline-log entries only, tool-use ids as correlation refs', () => {
    const fx = connector('codex')!.conformance.fixture;
    const a = parseCodexHookEvents(fx);
    expect(a.map((x) => x.importRef)).toEqual(parseCodexHookEvents(fx).map((x) => x.importRef));
    expect(a.map((x) => x.correlationRef)).toEqual(['call_doc_1', 'call_doc_2', 'call_doc_3', 'call_doc_4']);
    expect(a[3]).toMatchObject({ outcome: 'denied', principal: { externalId: expect.stringMatching(/^agent:/) }, argumentPreview: { command: 'rm -rf ~' } });
    // A Claude Code offline entry in the same log is not Codex's.
    expect(a.some((x) => x.toolName === 'Read')).toBe(false);
    // Neither the transcript path nor the model name is kept.
    expect(JSON.stringify(a)).not.toContain('model-doc');
    expect(JSON.stringify(a)).not.toContain('sessions/codex-doc-1.jsonl');
    const c = parseCopilotCliHookEvents(connector('copilot-cli')!.conformance.fixture);
    expect(c.map((x) => [x.toolName, x.correlationRef, x.argKeys])).toEqual([['Bash', null, ['command']], ['bash', null, ['command']], ['Bash', null, ['command']]]);
    expect(c[1]!.occurredAt.toISOString()).toBe('2026-10-15T00:00:02.000Z');
    // Garbage is skipped, never thrown; a tool input that is not an object (or a JSON string of one) previews as empty.
    expect(parseCodexHookEvents('{"hook_event_name":"PreToolUse"}\n[1,2]\nnope')).toEqual([]);
    const odd = parseCopilotCliHookEvents([{ sessionId: 's', toolName: 'bash', toolArgs: 'not json' }, { hook_event_name: 'PreToolUse', session_id: 's', tool_name: 'Bash', tool_input: 42 }, { hook_event_name: 'PreToolUse', session_id: 's', tool_name: 'Bash', tool_input: '"a string"' }]);
    expect(odd.map((x) => x.argKeys)).toEqual([[], [], []]);
    // An offline entry with no tool name, or another action, is not imported.
    expect(parseCodexHookEvents([{ seq: 1, action: 'log.reset', after: { log: 'log_x', runtime: 'codex', toolName: 'Bash' } }, { seq: 2, action: 'decision.allowed', after: { log: 'log_x', runtime: 'codex', toolName: '' } }])).toEqual([]);
  });
});
