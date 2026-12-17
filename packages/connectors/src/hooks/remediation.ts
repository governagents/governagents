/**
 * Versioned, runtime-neutral remediation presentation. This is deliberately
 * metadata-only: no command, URL, policy text, tool text, or bearer token is
 * accepted as a presentation input.
 */

export const REMEDIATION_STEPS = [
  'wait-for-existing-approval',
  'request-new-review',
  'refresh-context',
  'use-approved-sandbox',
  'request-scoped-access',
  'repair-install',
  'contact-admin',
  // Row 14: a safer variant of the same command that policy allows now.
  'use-safe-alternative',
] as const;
export type RemediationStep = (typeof REMEDIATION_STEPS)[number];

export const REMEDIATION_RETRY_DISPOSITIONS = [
  'none',
  ...REMEDIATION_STEPS,
] as const;
export type RemediationRetryDisposition = (typeof REMEDIATION_RETRY_DISPOSITIONS)[number];

export const REMEDIATION_LIMITATIONS = [
  'floor-denial-no-override',
  'approval-must-match-current-request',
  'scanner-must-not-be-disabled',
] as const;
export type RemediationLimitation = (typeof REMEDIATION_LIMITATIONS)[number];

export type RemediationEffectiveAction = 'allow' | 'deny' | 'deny-and-wait' | 'ask';
export const REMEDIATION_REASON_CODES = [
  'kill-switch', 'budget', 'rate-limited', 'dlp', 'delegation', 'anomaly',
  'approval-rejected', 'approval-consumed', 'no-policy', 'unknown-tool',
  'too-many-pending', 'no-owner', 'entitlement', 'approval-context-changed',
  'agent-definition', 'broker', 'decoy',
  // Row 2 and the deletion decision.
  'task-scope', 'permanent-deletion', 'legal-hold',
] as const;
export type RemediationReasonCode = (typeof REMEDIATION_REASON_CODES)[number];

/**
 * Row 14: the kinds of safer variant (the same list as `SAFE_ALTERNATIVE_KINDS` in `@governagents/policy`,
 * kept here because this module is part of the hook graph and never imports Cedar; a test holds the two equal).
 */
export const REMEDIATION_SAFE_ALTERNATIVE_KINDS = ['dry-run', 'preview', 'staging-target', 'narrower-delete'] as const;
export type RemediationSafeAlternativeKind = (typeof REMEDIATION_SAFE_ALTERNATIVE_KINDS)[number];

/**
 * A safer variant of the held command that the server decided through the same pipeline and found allowed. It is a
 * rewrite of the agent's own command, never text from a page, tool output or policy. Running it is an ordinary call:
 * it is checked again like any other.
 */
export interface RemediationSafeAlternative {
  kind: RemediationSafeAlternativeKind;
  command: string;
}

/** The longest safe-alternative command the contract carries. */
export const REMEDIATION_SAFE_ALTERNATIVE_MAX_CHARS = 1_000;

export interface RemediationContract {
  schemaVersion: 1;
  decisionId: string | null;
  /** Existing decision reason id; null for a Cedar-only denial or an older record. */
  reasonCode: RemediationReasonCode | null;
  effectiveAction: RemediationEffectiveAction;
  /** A policy slug already visible on the caller's surface, otherwise null. */
  policyRef: string | null;
  safeSummary: string;
  retryDisposition: RemediationRetryDisposition;
  nextSteps: RemediationStep[];
  limitations: RemediationLimitation[];
  /** Row 14: present exactly when `nextSteps` holds `use-safe-alternative`. */
  safeAlternative?: RemediationSafeAlternative;
}

export interface BuildRemediationInput {
  decisionId?: string | null;
  reasonCode?: string | null;
  effectiveAction: RemediationEffectiveAction;
  policyRef?: string | null;
  /** A trusted caller supplies only options it has established are available. */
  availableSteps?: readonly RemediationStep[];
  floorDenied?: boolean;
  /** True only when the caller can establish a repair action is available locally. */
  repairAvailable?: boolean;
  /** True only when the tenant has an active configured approver for policy review. */
  eligibleAdminAvailable?: boolean;
  /** True only when an approved sandbox is explicitly configured for this action. */
  approvedSandboxAvailable?: boolean;
  /** A local scanner failure, distinct from a policy DLP decision. */
  scannerFailure?: boolean;
  /** Row 14: a safer variant the server decided and found allowed (offered only then). */
  safeAlternative?: RemediationSafeAlternative | null;
}

const SAFE_SUMMARIES: Readonly<Record<string, string>> = Object.freeze({
  'kill-switch': 'A safety control has stopped this action.',
  'rate-limited': 'The request limit has been reached.',
  budget: 'The available budget for this action has been reached.',
  dlp: 'Data-handling policy blocked this action.',
  delegation: 'This action is outside the delegated scope.',
  anomaly: 'This agent is temporarily under stricter review.',
  'approval-rejected': 'A reviewer rejected this exact request.',
  'approval-consumed': 'The approval for this exact request was already used.',
  'no-policy': 'No coding-agent policy is bound.',
  'unknown-tool': 'This tool cannot be classified safely.',
  'too-many-pending': 'The pending-approval limit has been reached.',
  'no-owner': 'No eligible owner is available to request approval.',
  entitlement: 'The plan does not include this delegated action.',
  'approval-context-changed': 'The execution context changed since it was reviewed.',
  'agent-definition': 'The agent-definition change is blocked by its configured guardrail.',
  broker: 'The credential broker refused this operation.',
  decoy: 'A decoy credential was detected and the action was stopped.',
  'task-scope': 'This action is outside the task this session is bound to.',
  'permanent-deletion': 'Permanent deletion waits for a person by default.',
  'legal-hold': 'This data is under a legal hold and cannot be deleted.',
});

const STEP_LABELS: Readonly<Record<RemediationStep, string>> = Object.freeze({
  'wait-for-existing-approval': 'wait for the existing approval; do not create another request',
  'request-new-review': 'request a new review for the current request',
  'refresh-context': 'refresh the execution context and submit it for review',
  'use-approved-sandbox': 'use an approved sandbox',
  'request-scoped-access': 'request the required scoped access from an eligible administrator',
  'repair-install': 'repair the installation and retry the check',
  'contact-admin': 'contact an eligible administrator to review the applicable policy',
  'use-safe-alternative': 'run the safer alternative below instead; it is checked like any other call',
});

const SAFE_ALTERNATIVE_LABELS: Readonly<Record<RemediationSafeAlternativeKind, string>> = Object.freeze({
  'dry-run': 'dry run',
  preview: 'preview',
  'staging-target': 'staging instead of production',
  'narrower-delete': 'narrower, reversible delete',
});

/** A safe-alternative value the contract may carry: a known kind and a single-line command within the size limit. */
export function readSafeAlternative(value: unknown): RemediationSafeAlternative | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  if (!(REMEDIATION_SAFE_ALTERNATIVE_KINDS as readonly unknown[]).includes(v.kind)) return null;
  if (typeof v.command !== 'string' || !v.command.trim() || v.command.length > REMEDIATION_SAFE_ALTERNATIVE_MAX_CHARS || /[\u0000-\u001f\u007f]/.test(v.command)) return null;
  return { kind: v.kind as RemediationSafeAlternativeKind, command: v.command };
}

const LIMITATION_LABELS: Readonly<Record<RemediationLimitation, string>> = Object.freeze({
  'floor-denial-no-override': 'A floor-pack denial cannot be overridden by approval.',
  'approval-must-match-current-request': 'An approval applies only to the identical request and execution context.',
  'scanner-must-not-be-disabled': 'Do not disable or bypass scanning.',
});

const isStep = (value: unknown): value is RemediationStep =>
  typeof value === 'string' && (REMEDIATION_STEPS as readonly string[]).includes(value);

function permittedStep(step: RemediationStep, input: BuildRemediationInput, floorDenied: boolean): boolean {
  // Row 14: a safer variant is offered whatever denied the original (a floor deny included): it was decided on its own.
  if (step === 'use-safe-alternative') return readSafeAlternative(input.safeAlternative) !== null && input.effectiveAction !== 'allow';
  if (floorDenied) return false;
  switch (step) {
    case 'wait-for-existing-approval':
      return input.effectiveAction === 'deny-and-wait';
    case 'request-new-review':
    case 'refresh-context':
      return input.reasonCode === 'approval-context-changed';
    case 'request-scoped-access':
      return input.reasonCode === 'delegation' || input.reasonCode === 'entitlement';
    case 'repair-install':
      return input.scannerFailure === true && input.repairAvailable === true;
    case 'use-approved-sandbox':
      return input.reasonCode === 'dlp' && input.approvedSandboxAvailable === true;
    case 'contact-admin':
      return input.eligibleAdminAvailable === true && (
        input.reasonCode === 'no-owner'
        || input.reasonCode === 'entitlement'
        || input.reasonCode === 'kill-switch'
        || input.reasonCode === 'broker'
        || input.reasonCode === 'no-policy'
        || (input.reasonCode === null && input.effectiveAction === 'deny')
      );
  }
}

function safeId(value: unknown): string | null {
  return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(value) ? value : null;
}

function reasonCodeOf(value: unknown): RemediationReasonCode | null {
  return typeof value === 'string' && (REMEDIATION_REASON_CODES as readonly string[]).includes(value)
    ? value as RemediationReasonCode
    : null;
}

/** Build a fixed-text contract and intersect offered options with known, reason-compatible steps. */
export function buildRemediation(input: BuildRemediationInput): RemediationContract {
  const reasonCode = reasonCodeOf(input.reasonCode);
  const floorDenied = input.floorDenied === true;
  const available = new Set((input.availableSteps ?? []).filter(isStep));
  const safeAlternative = readSafeAlternative(input.safeAlternative);
  if (safeAlternative) available.add('use-safe-alternative');
  const nextSteps = REMEDIATION_STEPS.filter((step) =>
    available.has(step) && permittedStep(step, { ...input, reasonCode }, floorDenied),
  );
  const limitations: RemediationLimitation[] = [];
  if (floorDenied) limitations.push('floor-denial-no-override');
  if (reasonCode === 'approval-context-changed' || input.effectiveAction === 'deny-and-wait') {
    limitations.push('approval-must-match-current-request');
  }
  if (reasonCode === 'dlp' || input.scannerFailure) limitations.push('scanner-must-not-be-disabled');
  return {
    schemaVersion: 1,
    decisionId: safeId(input.decisionId),
    reasonCode,
    effectiveAction: input.effectiveAction,
    policyRef: safeId(input.policyRef),
    safeSummary: input.scannerFailure
      ? 'Repair the local scanner setup and retry scanning; nothing was sent.'
      : reasonCode
      ? SAFE_SUMMARIES[reasonCode] ?? 'This action was stopped by policy.'
      : input.effectiveAction === 'ask' || input.effectiveAction === 'deny-and-wait'
        ? 'This action is awaiting approval.'
        : 'A policy denied this action.',
    retryDisposition: nextSteps[0] ?? 'none',
    nextSteps,
    limitations,
    ...(safeAlternative && nextSteps.includes('use-safe-alternative') ? { safeAlternative } : {}),
  };
}

/** Human-safe text for supported message fields; only labels from this module are rendered. */
export function formatRemediation(contract: RemediationContract): string {
  const lines = [`Govern Agents remediation: ${contract.safeSummary}`];
  if (contract.nextSteps.length) lines.push(`Next steps: ${contract.nextSteps.map((step) => STEP_LABELS[step]).join('; ')}.`);
  if (contract.safeAlternative) lines.push(`Safer alternative (${SAFE_ALTERNATIVE_LABELS[contract.safeAlternative.kind]}), allowed by policy now: ${contract.safeAlternative.command}`);
  if (contract.limitations.length) lines.push(`Limitations: ${contract.limitations.map((limitation) => LIMITATION_LABELS[limitation]).join(' ')}`);
  return lines.join('\n');
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

/** Validate an untrusted wire value. Invalid metadata is ignored, never used to soften a denial. */
export function parseRemediation(value: unknown): RemediationContract | null {
  if (!isObject(value) || value.schemaVersion !== 1) return null;
  if (!(value.effectiveAction === 'allow' || value.effectiveAction === 'deny' || value.effectiveAction === 'deny-and-wait' || value.effectiveAction === 'ask')) return null;
  if (typeof value.safeSummary !== 'string' || value.safeSummary.length > 200
    || ![...Object.values(SAFE_SUMMARIES), 'A policy denied this action.', 'This action is awaiting approval.', 'Repair the local scanner setup and retry scanning; nothing was sent.'].includes(value.safeSummary)) return null;
  if (!Array.isArray(value.nextSteps) || !value.nextSteps.every(isStep)) return null;
  if (!Array.isArray(value.limitations) || !value.limitations.every((x) => (REMEDIATION_LIMITATIONS as readonly unknown[]).includes(x))) return null;
  if (!(value.retryDisposition === 'none' || isStep(value.retryDisposition))) return null;
  const retryDisposition = value.retryDisposition as RemediationRetryDisposition;
  if (retryDisposition !== 'none' && !value.nextSteps.includes(retryDisposition)) return null;
  if (!(value.decisionId === null || safeId(value.decisionId) === value.decisionId)) return null;
  if (!(value.reasonCode === null || reasonCodeOf(value.reasonCode) === value.reasonCode)) return null;
  if (!(value.policyRef === null || safeId(value.policyRef) === value.policyRef)) return null;
  // Row 14: a safe alternative travels only with its step, and only in a form this module accepts.
  const safeAlternative = value.safeAlternative === undefined ? null : readSafeAlternative(value.safeAlternative);
  if (value.safeAlternative !== undefined && !safeAlternative) return null;
  if (Boolean(safeAlternative) !== (value.nextSteps as unknown[]).includes('use-safe-alternative')) return null;
  const rawNextSteps = value.nextSteps as unknown[];
  const rawLimitations = value.limitations as unknown[];
  const parsed: RemediationContract = {
    schemaVersion: 1,
    decisionId: value.decisionId as string | null,
    reasonCode: value.reasonCode as RemediationReasonCode | null,
    effectiveAction: value.effectiveAction,
    policyRef: value.policyRef as string | null,
    safeSummary: value.safeSummary,
    retryDisposition,
    nextSteps: [...new Set(value.nextSteps as RemediationStep[])],
    limitations: [...new Set(value.limitations as RemediationLimitation[])],
    ...(safeAlternative ? { safeAlternative } : {}),
  };
  const canonical = buildRemediation({
    decisionId: parsed.decisionId,
    reasonCode: parsed.reasonCode,
    effectiveAction: parsed.effectiveAction,
    policyRef: parsed.policyRef,
    availableSteps: parsed.nextSteps,
    floorDenied: parsed.limitations.includes('floor-denial-no-override'),
    repairAvailable: parsed.nextSteps.includes('repair-install'),
    scannerFailure: parsed.safeSummary === 'Repair the local scanner setup and retry scanning; nothing was sent.',
    eligibleAdminAvailable: parsed.nextSteps.includes('contact-admin'),
    approvedSandboxAvailable: parsed.nextSteps.includes('use-approved-sandbox'),
    safeAlternative: parsed.safeAlternative ?? null,
  });
  if (parsed.safeSummary !== canonical.safeSummary
    || parsed.retryDisposition !== canonical.retryDisposition
    || parsed.nextSteps.length !== canonical.nextSteps.length
    || parsed.nextSteps.some((step, index) => step !== canonical.nextSteps[index])
    || parsed.nextSteps.length !== rawNextSteps.length
    || parsed.nextSteps.some((step, index) => step !== rawNextSteps[index])
    || parsed.limitations.length !== rawLimitations.length
    || parsed.limitations.some((limitation, index) => limitation !== rawLimitations[index])
    || parsed.limitations.length !== canonical.limitations.length
    || parsed.limitations.some((limitation, index) => limitation !== canonical.limitations[index])) return null;
  return parsed;
}
