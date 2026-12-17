/**
 * Claude Code auto-approve.
 *
 * Claude Code's PreToolUse `permissionDecision: "allow"` skips the
 * developer's own permission prompt. Govern Agents prints it only when the
 * tenant's admin chose to, and only for a call the policy allowed outright:
 *
 *   auto-approve = the runtime is Claude Code
 *                AND the outcome is allow (never gated, never denied)
 *                AND the policy would not deny it (no observe- or warn-mode shadow deny)
 *                AND DLP did not ask to redact the arguments (a hook cannot rewrite them)
 *                AND at least one policy binding was live, and every live binding is in approve or enforce mode
 *                AND the tool is not one that asks the developer (AskUserQuestion, ExitPlanMode)
 *                AND the call does not change an agent definition file
 *                AND ( the setting is "all-allowed"
 *                      OR the setting is "low-risk" AND the action is classified low risk )
 *
 * "Classified low risk" (`isLowRiskAction`; the default rule, which the maintainers confirm before it ships): the classify
 * step parsed all of the call and raised no risk id at any tier, the tool is
 * known, there is no secret finding and the session is not tainted. A tenant
 * inside its behaviour-snapshot window gets no classifier output here, so
 * nothing is low risk for it until the window ends or its admin opts in.
 *
 * Otherwise a Claude Code allow prints nothing, as before: no decision, so
 * Claude Code's own permission flow decides. Cursor is not affected: it keeps
 * printing its schema-valid allow. The hook binary's own refusals
 * (`SWAYANTRA_HOOK_FAIL=open`) never print an allow, and the binary honours
 * the control plane's verdict only when its origin and tenant were pinned at
 * build time (`bin/swayantra-hook.ts`), so an environment or a cloned repo
 * that redirects the hook cannot switch auto-approve on.
 *
 * Pure: no I/O, no database, no network (`pnpm lint:oss`). The tenant setting
 * lives in `tenants.settings.hooks.claudeCodeAutoApprove`; its reader is
 * `readHookSettings` in `packages/tenant/src/hook-settings.ts`.
 *
 * Cedar-free imports only: the Claude
 * Code adapter in `@governagents/connectors/hooks` prints `claudeCodeAllowJson`,
 * so this module is in the compiled hook's import graph, which may not reach
 * the `@governagents/policy` main entry even for a type
 * (`scripts/lint-hook-imports.mjs`). It imports only the
 * `@governagents/policy/commands` subpath (2.2's `isLowRisk`), which the hook
 * already loads for its local verdicts, and a type from
 * `@governagents/policy/contract`. The binding modes are spelled out below;
 * `test/auto-approve.test.ts` checks they equal `ENFORCEMENT_MODES`.
 */
import { isLowRisk } from '@governagents/policy/commands';
import type { ClassifierOutput } from '@governagents/policy/contract';

/** The policy-binding modes, as `ENFORCEMENT_MODES` in `@governagents/policy` (`src/model.ts`) lists them. */
export const AUTO_APPROVE_BINDING_MODES = ['observe', 'warn', 'approve', 'enforce'] as const;
export type AutoApproveBindingMode = (typeof AUTO_APPROVE_BINDING_MODES)[number];

/** The values a tenant admin can choose, in the order the console shows them. */
export const CLAUDE_CODE_AUTO_APPROVE_SETTINGS = ['off', 'low-risk', 'all-allowed'] as const;
export type ClaudeCodeAutoApprove = (typeof CLAUDE_CODE_AUTO_APPROVE_SETTINGS)[number];

/** The maintainer's recommendation: only calls the classifier finds low risk (`isLowRiskAction`) skip the prompt. */
export const DEFAULT_CLAUDE_CODE_AUTO_APPROVE: ClaudeCodeAutoApprove = 'low-risk';

export function isClaudeCodeAutoApprove(value: unknown): value is ClaudeCodeAutoApprove {
  return typeof value === 'string' && (CLAUDE_CODE_AUTO_APPROVE_SETTINGS as readonly string[]).includes(value);
}

/**
 * The response header the hook route sets when auto-approve applied. The hook
 * binary prints Claude Code's allow only when this header and an allow body
 * agree, so a control plane built before this setting never auto-approves.
 */
export const AUTO_APPROVE_HEADER = 'x-swayantra-auto-approve';
export const AUTO_APPROVE_APPLIED = 'applied';

/**
 * Claude Code's own tools that exist to get the developer's answer: a bare
 * allow is not enough for them (Claude Code wants `updatedInput` with the
 * answer), so auto-approve never applies to them. A fixed list of tools that
 * need the human, not a command allowlist.
 */
export const CLAUDE_CODE_USER_INTERACTION_TOOLS: readonly string[] = ['AskUserQuestion', 'ExitPlanMode'];

/** The DLP verdict on the request (`enforceToolCall`'s `dlp.action`). */
export type AutoApproveDlpAction = 'allow' | 'flag' | 'redact' | 'deny';

/**
 * The governed action, as the hook route saw it. The last four fields are
 * what the low-risk rule reads; the hook route fills them
 * after the pipeline decides, and leaves them out for a tenant inside its behaviour-snapshot window.
 */
export interface AutoApproveAction {
  server: string;
  toolName: string;
  actionClass: string;
  args: Record<string, unknown>;
  /** The classify step's output for this call. Absent: nothing is low risk. */
  classifier?: ClassifierOutput;
  /** The runtime adapter knew the tool (the `known`). Absent counts as unknown, which is never low risk. */
  known?: boolean;
  /** The request held a secret, or text the secret scan could not finish (DLP's `secret` class, or `limitExceeded`). */
  secretFinding?: boolean;
  /** The session is tainted. Absent counts as not tainted. */
  sessionTainted?: boolean;
  /**
   * The call changes an agent definition file (its classification carries
   * `agent.definition-write` or `agent.definition-escalation`). Set by the hook route from the pipeline's risk ids, on
   * the behaviour-snapshot path too. Auto-approve never applies to such a call, whatever the setting.
   */
  agentDefinition?: boolean;
  /** An agent's write to Govern Agents' own policies or governance (`agent.governance-write`); never auto-approved. */
  governanceWrite?: boolean;
}

export interface AutoApproveInput {
  /** The hook runtime (`claude-code`, `cursor`). */
  runtime: string;
  /** The hook outcome: `allow` (the pipeline allowed it), `ask` (gated) or `deny`. */
  outcome: 'allow' | 'deny' | 'ask';
  /** True when Cedar denied but an observe- or warn-mode binding let the call through. */
  wouldDeny: boolean;
  /**
   * The request DLP verdict. `redact` asks for masked arguments, which only the
   * proxies can forward; a hook cannot rewrite Claude Code's tool input, so a
   * redact-class match is never auto-approved.
   */
  dlpAction: AutoApproveDlpAction;
  /** The mode of every policy binding that was live for this decision (`snapshot.policies[].mode`). */
  bindingModes: readonly AutoApproveBindingMode[];
  /** The tenant's setting. Anything that is not one of the three values counts as "off". */
  setting: ClaudeCodeAutoApprove;
  action: AutoApproveAction;
}

/** Why auto-approve applied or not; recorded on the decision's action bundle. */
export type AutoApproveWhy =
  | 'applied'
  | 'not-claude-code'
  | 'not-allowed'
  | 'would-deny'
  | 'dlp-redact'
  | 'no-bindings'
  | 'binding-mode'
  | 'user-interaction'
  | 'setting-off'
  | 'not-low-risk'
  | 'agent-definition'
  | 'governance-write';

export interface AutoApproveVerdict {
  apply: boolean;
  why: AutoApproveWhy;
}

/**
 * Whether an action counts as low risk for the "low-risk" setting (the default rule): `isLowRisk` in `@governagents/policy/commands`
 * over the classify step's output. True only when the classifier parsed all
 * of the call and raised no risk id at any tier, so never for `shell.opaque`,
 * a parse failure, an MCP call (its arguments are read, not what the tool
 * does), an unknown tool, a secret finding or a tainted session. False
 * whenever the classifier output is absent. It is not a command allowlist:
 * whatever the classifier raises no id for is judged by the same rule.
 */
export function isLowRiskAction(action: AutoApproveAction): boolean {
  if (!action.classifier) return false;
  return isLowRisk(action.classifier, { knownTool: action.known === true, secretFinding: action.secretFinding === true, sessionTainted: action.sessionTainted === true });
}

/**
 * The auto-approve rule. `classify` defaults to `isLowRiskAction`; it is a
 * parameter only so the rule's "low-risk" branch can be tested apart from the
 * classifier.
 */
export function claudeCodeAutoApprove(input: AutoApproveInput, classify: (action: AutoApproveAction) => boolean = isLowRiskAction): AutoApproveVerdict {
  if (input.runtime !== 'claude-code') return { apply: false, why: 'not-claude-code' };
  // An agent definition change is never auto-approved, before the setting is read, so neither
  // `all-allowed` nor `low-risk` can apply; Claude Code's own prompt decides an allowed one.
  if (input.action.agentDefinition === true) return { apply: false, why: 'agent-definition' };
  if (input.action.governanceWrite === true) return { apply: false, why: 'governance-write' };
  if (input.outcome !== 'allow') return { apply: false, why: 'not-allowed' };
  if (input.wouldDeny) return { apply: false, why: 'would-deny' };
  if (input.dlpAction === 'redact') return { apply: false, why: 'dlp-redact' };
  if (input.bindingModes.length === 0) return { apply: false, why: 'no-bindings' };
  // Approve-mode bindings count, as enforce-mode ones do. A Cedar allow means
  // the same in both modes; only observe and warn (shadow modes, where a deny would still run) keep auto-approve off.
  if (!input.bindingModes.every((m) => m === 'enforce' || m === 'approve')) return { apply: false, why: 'binding-mode' };
  if (input.action.server === 'claude-code' && CLAUDE_CODE_USER_INTERACTION_TOOLS.includes(input.action.toolName)) return { apply: false, why: 'user-interaction' };
  if (input.setting === 'all-allowed') return { apply: true, why: 'applied' };
  if (input.setting !== 'low-risk') return { apply: false, why: 'setting-off' };
  return classify(input.action) ? { apply: true, why: 'applied' } : { apply: false, why: 'not-low-risk' };
}

export type ClaudeCodeAllowJson = {
  hookSpecificOutput: { hookEventName: 'PreToolUse'; permissionDecision: 'allow'; permissionDecisionReason: string };
};

const FALLBACK_ALLOW_REASON = 'Govern Agents: allowed by policy (auto-approved)';

/** Claude Code's exact PreToolUse allow: only its own keys, and a non-empty reason (a blank one gets the fallback). */
export function claudeCodeAllowJson(reason: string): ClaudeCodeAllowJson {
  const why = typeof reason === 'string' && reason.trim() ? reason : FALLBACK_ALLOW_REASON;
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: why } };
}

/** The reason sent with an auto-approved allow; Claude Code writes it to its debug log and does not show it. */
export function autoApproveReason(setting: ClaudeCodeAutoApprove): string {
  return setting === 'all-allowed' ? 'Govern Agents: allowed by policy, auto-approved (all allowed calls)' : 'Govern Agents: allowed by policy, auto-approved (low-risk call)';
}
