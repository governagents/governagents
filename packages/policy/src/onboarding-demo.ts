/**
 * The console's guided first approval ("New first run": "a guided first approval").
 *
 * A new free tenant has nothing that gates a command by default: the
 * approve-tier coding-agent packs stay at observe until the 2.7 and 2.9 targets
 * are met (`APPROVE_TIER_TARGETS_MET`), and the `coding-agent-approval-test`
 * pack is a harness aid only. So the onboarding page starts a one-rule demo
 * policy (`POST /onboarding/guided-approval`), bound in approve mode to the
 * caller's own coding agents only, and removes it when the step finishes or is
 * skipped (`DELETE /onboarding/guided-approval`).
 *
 * The rule gates exactly one command, `GUIDED_APPROVAL_MARKER`, on a shell
 * call (`resource.op == "shell.exec"`, a classifier contract field that the
 * classify step always sets), read from the call's own arguments
 * (`context.arguments.command`, after a `has` test, so a call without a
 * `command` argument never errors). It permits nothing: the tenant's bound
 * baseline pack (`coding-agent-baseline`) supplies the permit. It ends in
 * `unless { context.approved }`, so the approval for that exact request lets
 * the same call continue. It reads only contract and entity-model paths
 * (`validatePackAgainstContract`, `packages/policy/test/onboarding-demo.test.ts`).
 *
 * Pure and Cedar-free: text and constants only.
 */
import { ACTIONS, TOOL_TYPE } from './model';
import { normalizePackText } from './coding-agent-packs';

/** The exact command the developer asks the agent to run in the guided approval. */
export const GUIDED_APPROVAL_MARKER = 'echo swayantra-guided-approval';

/** The demo policy's slug is this prefix, a dash, and the caller's user id (one demo per user, at most 63 characters). */
export const GUIDED_APPROVAL_SLUG_PREFIX = 'onboarding-guided-approval';

/** The demo policy's display name. */
export const GUIDED_APPROVAL_POLICY_NAME = 'Guided first approval (onboarding demo)';

/** The demo policy's description, as the policies page shows it. */
export const GUIDED_APPROVAL_POLICY_DESCRIPTION = `The console's guided first approval: only the exact command \`${GUIDED_APPROVAL_MARKER}\` on a shell call waits for a person. Bound in approve mode to one user's own coding agents, and removed when the onboarding step finishes or is skipped. It permits nothing.`;

/** The demo policy's Cedar text. */
export const GUIDED_APPROVAL_CEDAR = `// onboarding-guided-approval: the console's guided first approval.
// One rule: the exact marker command on a shell call waits for a person. It permits nothing;
// the tenant's bound baseline pack supplies the permit. Bound in approve mode to one user's own
// coding agents, and removed when the onboarding step finishes or is skipped.
// resource.op is a classifier contract field the classify step always sets (missing values are "");
// the command is read from the call's own arguments after a has test, so this rule never errors.
@guidedApproval(${JSON.stringify(GUIDED_APPROVAL_MARKER)})
forbid(principal, action == SwaYantra::Action::${JSON.stringify(ACTIONS.toolCall)}, resource is ${TOOL_TYPE})
when { resource.op == "shell.exec" && context.arguments has command && context.arguments.command == ${JSON.stringify(GUIDED_APPROVAL_MARKER)} }
unless { context.approved };`;

/** The demo policy's slug for one user. */
export function guidedApprovalSlug(userId: string): string {
  return `${GUIDED_APPROVAL_SLUG_PREFIX}-${userId.trim().toLowerCase()}`;
}

/** Whether a policy slug is a guided-approval demo policy (any user's). */
export function isGuidedApprovalSlug(slug: unknown): boolean {
  return typeof slug === 'string' && slug.startsWith(`${GUIDED_APPROVAL_SLUG_PREFIX}-`);
}

/** Whether `text` is the demo policy's text, layout aside. */
export function isGuidedApprovalText(text: string): boolean {
  return normalizePackText(text) === normalizePackText(GUIDED_APPROVAL_CEDAR);
}
