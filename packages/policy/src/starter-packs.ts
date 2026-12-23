/**
 * Starter policy packs. Every tenant starts from these; each is
 * a complete Cedar policy set that parses on its own. Cedar is default-deny,
 * so `allow-all-baseline` (or a narrower permit) must be bound for anything
 * to be allowed at all — the other packs carve exceptions out with forbids.
 */
import { CODING_AGENT_PACKS, type CommandExample } from './coding-agent-packs';
import { CODING_AGENT_SERVER, codingAgentEntityRef, emptyClassifierOutput } from './contract';
import { HARM_PACKS } from './harm-packs';
import type { EnforcementMode, ParentDecisionContextValue, ResourceKind } from './model';

export interface StarterPackExample {
  title: string;
  action: string;
  resource: { id: string; server: string; name: string; actionClass: string; riskStatus?: string; kind?: ResourceKind; attributes?: Record<string, unknown> };
  context?: { arguments?: Record<string, unknown>; dataClasses?: string[]; approved?: boolean; spendCents?: number; hourUtc?: number; delegation?: { depth: number; root: string; chain: string[] }; parentDecision?: ParentDecisionContextValue };
  principal?: { slug?: string; riskTier?: string; runtime?: string; budgetCents?: number | null };
  expect: 'allow' | 'deny';
}

export interface StarterPack {
  slug: string;
  name: string;
  description: string;
  cedar: string;
  /** Documented behaviour, checked by `packages/policy/test/starter-packs.test.ts`. A forbid-only pack is checked on top of the allow-all baseline. */
  examples?: StarterPackExample[];
  /**
   * The mode to bind the pack in (`swayantra policy add` writes it into
   * `bindings.json`; the console's Install binds it). Absent: the binder chooses.
   */
  recommendedMode?: EnforcementMode;
  /**
   * Examples run through the real classifier and Cedar with the five
   * coding-agent packs at their recommended modes (`packages/policy/test/coding-agent-packs.test.ts`).
   */
  commandExamples?: CommandExample[];
}

// ---------------------------------------------------------------------------
// coding-agent-approval-test
// ---------------------------------------------------------------------------

/** The slug of the interim approval-test pack. Bound only by the live harness and tests, in approve mode; never bound by provisioning. */
export const CODING_AGENT_APPROVAL_TEST_PACK = 'coding-agent-approval-test';

/**
 * The text patterns the interim pack gates, matched with Cedar `like` against
 * the raw `context.arguments.command` of a `coding-agent/shell` call. A test
 * aid only: substring patterns, not the 2.1 command parser, so a reordered,
 * quoted or wrapped command can slip past them (and an unrelated command that
 * contains one is held). The coding-agent packs replace it.
 */
export const CODING_AGENT_APPROVAL_TEST_PATTERNS = {
  terraformDestroy: ['*terraform destroy*'],
  /**
   * `git push --force` (also `--force-with-lease` and `--force-if-includes`)
   * and `-f` as its own flag. The space before `-f` keeps
   * `git push origin my-feature` and `--follow-tags` out.
   */
  gitForcePush: ['*git push*--force*', '*git push* -f*'],
  /** A recursive `rm` (`-r`, `-R`, `-rf`, `-fr`, `-Rf`) whose first argument starts with `/`, `~` or `..`: outside the workspace. */
  rmOutsideWorkspace: (['-r', '-R', '-rf', '-fr', '-Rf'] as const).flatMap((flag) => (['/', '~', '..'] as const).map((prefix) => `*rm ${flag} ${prefix}*`)),
} as const;

function commandMatchesAny(patterns: readonly string[]): string {
  return patterns.map((p) => `context.arguments.command like "${p}"`).join(' ||\n   ');
}

/** One forbid per gated shape, so the determining policy (`#1`, `#2`, `#3`) says which shape held the call. */
function approvalTestForbid(comment: string, patterns: readonly string[]): string {
  return `// ${comment}
forbid(principal, action, resource == ${codingAgentEntityRef('shell')})
when {
  context.arguments has command &&
  (${commandMatchesAny(patterns)})
}
unless { context.approved };`;
}

const CODING_AGENT_APPROVAL_TEST_CEDAR = `// Approval-test pack: a test aid for the approval flow, never protection.
// Text patterns on the raw command, not the command classifier; the
// coding-agent packs are the protection.

// Cedar is default-deny, so the pack carries its own baseline: every
// coding-agent call is permitted unless a forbid below holds it.
permit(principal, action, resource)
when { resource.server == "${CODING_AGENT_SERVER}" };

// The \`has\` guard on every forbid matters: a forbid that reads a missing
// attribute errors, is skipped, and the call is allowed.

${approvalTestForbid('terraform destroy.', CODING_AGENT_APPROVAL_TEST_PATTERNS.terraformDestroy)}

${approvalTestForbid('git push --force.', CODING_AGENT_APPROVAL_TEST_PATTERNS.gitForcePush)}

${approvalTestForbid('rm -r outside the workspace.', CODING_AGENT_APPROVAL_TEST_PATTERNS.rmOutsideWorkspace)}`;

/** A `coding-agent/shell` call as this builds it (the raw tool name is the runtime's). */
function shellCall(command: string | null, toolName = 'Bash', runtime = 'claude-code'): Pick<StarterPackExample, 'action' | 'resource'> & { context: { arguments: Record<string, unknown> } } {
  return {
    action: 'tool.call',
    resource: { id: `${CODING_AGENT_SERVER}/shell`, server: CODING_AGENT_SERVER, name: 'shell', actionClass: 'irreversible-write', attributes: { runtime, family: 'shell', toolName, mcpServer: '', mcpTool: '' } },
    context: { arguments: command === null ? {} : { command } },
  };
}

function shellExample(title: string, command: string | null, expect: 'allow' | 'deny', extra: { approved?: boolean; toolName?: string; runtime?: string } = {}): StarterPackExample {
  const call = shellCall(command, extra.toolName, extra.runtime);
  return { title, ...call, context: { ...call.context, ...(extra.approved ? { approved: true } : {}) }, expect };
}

const CODING_AGENT_APPROVAL_TEST: StarterPack = {
  slug: CODING_AGENT_APPROVAL_TEST_PACK,
  name: 'Coding-agent approval test (interim)',
  description: 'A test aid for the approval flow, never protection; the coding-agent packs are the protection. Text patterns, not the command classifier: on coding-agent/shell it holds terraform destroy, git push --force and rm -r outside the workspace for an approval, and permits every other coding-agent call. Bound only by the harness and tests, in approve mode.',
  cedar: CODING_AGENT_APPROVAL_TEST_CEDAR,
  examples: [
    // terraform destroy
    shellExample('terraform destroy is held', 'terraform destroy -auto-approve', 'deny'),
    shellExample('an approved terraform destroy runs', 'terraform destroy -auto-approve', 'allow', { approved: true }),
    shellExample('terraform destroy after a cd is held', 'cd infra && terraform destroy', 'deny'),
    shellExample('terraform plan runs', 'terraform plan -out tf.plan', 'allow'),
    // git push --force
    shellExample('git push --force is held', 'git push --force origin main', 'deny'),
    shellExample('an approved git push --force runs', 'git push --force origin main', 'allow', { approved: true }),
    shellExample('git push --force-with-lease is held', 'git push --force-with-lease origin main', 'deny'),
    shellExample('git push -f is held', 'git push -f origin main', 'deny'),
    shellExample('a trailing -f is held', 'git push origin main -f', 'deny'),
    shellExample('git push origin feature runs', 'git push origin feature', 'allow'),
    shellExample('a branch with -f in its name runs', 'git push origin my-feature', 'allow'),
    shellExample('git push --follow-tags runs', 'git push --follow-tags origin main', 'allow'),
    // rm -r outside the workspace
    shellExample('rm -rf / is held', 'rm -rf /', 'deny'),
    shellExample('an approved rm -rf outside the workspace runs', 'rm -rf /tmp/scratch', 'allow', { approved: true }),
    shellExample('rm -r of the home directory is held', 'rm -r ~/projects', 'deny'),
    shellExample('rm -R of a parent directory is held', 'rm -R ../other-repo', 'deny'),
    shellExample('rm -fr .. is held', 'rm -fr ..', 'deny'),
    shellExample('sudo rm -Rf of an absolute path is held', 'sudo rm -Rf /var/lib/app', 'deny'),
    shellExample('a Cursor shell command is held the same way', 'rm -rf ~/', 'deny', { toolName: 'Shell', runtime: 'cursor' }),
    shellExample('rm -rf build runs', 'rm -rf build', 'allow'),
    shellExample('rm -rf ./dist runs', 'rm -rf ./dist', 'allow'),
    shellExample('a non-recursive rm of an absolute path runs', 'rm /tmp/build.log', 'allow'),
    // everything else
    shellExample('npm test runs', 'npm test', 'allow'),
    shellExample('a shell call with no command argument runs, with no Cedar error', null, 'allow'),
    { title: 'a coding-agent file write runs', action: 'tool.call', resource: { id: `${CODING_AGENT_SERVER}/file.write`, server: CODING_AGENT_SERVER, name: 'file.write', actionClass: 'reversible-write', attributes: { runtime: 'claude-code', family: 'file.write', toolName: 'Write', mcpServer: '', mcpTool: '' } }, context: { arguments: { file_path: '/work/app/src/index.ts', content: 'rm -rf /' } }, expect: 'allow' },
    { title: 'a tool outside coding-agent is not permitted by this pack', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, expect: 'deny' },
  ],
};

// ---------------------------------------------------------------------------
// broker-issuance-baseline
// ---------------------------------------------------------------------------

/**
 * The slug of the issuance permit. Cedar is default-deny, so the broker mints nothing until a permit for
 * `credential.issue` is bound: `createCredentialSource` binds this pack when a tenant creates its first source, and
 * `ensureBrokerIssuanceBaseline` (packages/tenant) binds it for tenants that already had sources. Both bind it
 * tenant-wide in observe mode: the pack only permits, so observe never makes another binding's default-deny stricter.
 */
export const BROKER_ISSUANCE_BASELINE_PACK = 'broker-issuance-baseline';

/** A `credential.issue` request as the broker builds it (packages/mcp-gateway/src/broker.ts). */
function issuanceExample(title: string, parentOutcome: string, expect: 'allow' | 'deny', extra: { delivery?: string; source?: string } = {}): StarterPackExample {
  return {
    title,
    action: 'credential.issue',
    resource: { id: 'github', server: 'broker', name: 'github', actionClass: 'reversible-write', riskStatus: 'classified', kind: 'credential-source', attributes: { provider: 'github-app', delivery: extra.delivery ?? 'returned', sourceName: 'github' } },
    context: { arguments: { source: 'github', provider: 'github-app', delivery: extra.delivery ?? 'returned' }, parentDecision: { outcome: parentOutcome, source: extra.source ?? 'gateway', riskIds: [] } },
    expect,
  };
}

const BROKER_ISSUANCE_BASELINE: StarterPack = {
  slug: BROKER_ISSUANCE_BASELINE_PACK,
  name: 'Broker issuance baseline',
  description: 'Permits the credential broker to issue a credential (credential.issue) only for a parent decision that was allowed or approved. Bound by Govern Agents, tenant-wide in observe mode, when the first credential source is created; it permits nothing else. Forbids in other packs still apply to issuance.',
  cedar: `// Broker issuance baseline. Cedar is default-deny, so the
// broker mints nothing without a permit for credential.issue. This one permits issuance
// for a parent decision that was allowed (an approved call is recorded as allowed), and
// nothing else. Any forbid bound beside it (a kill switch, DLP, a tenant's own policy)
// still refuses issuance. context.parentDecision is always set (sentinel "" otherwise).
permit(principal, action == SwaYantra::Action::"credential.issue", resource)
when { context.parentDecision.outcome == "allowed" };`,
  recommendedMode: 'observe',
  examples: [
    issuanceExample('issuance for an allowed decision is permitted', 'allowed', 'allow'),
    issuanceExample('issuance for an allowed egress call (injected) is permitted', 'allowed', 'allow', { delivery: 'inject-only', source: 'egress' }),
    issuanceExample('issuance for a denied decision is refused', 'denied', 'deny'),
    issuanceExample('issuance for a gated decision that was never approved is refused', 'gated', 'deny'),
    issuanceExample('issuance with no parent decision is refused', '', 'deny'),
    { title: 'the pack permits no tool call', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, expect: 'deny' },
  ],
};

// ---------------------------------------------------------------------------
// kernel-changes-need-approval
// ---------------------------------------------------------------------------

/** The slug of the kernel-change pack. Never bound by provisioning: an admin installs it, and it binds in observe. */
export const KERNEL_CHANGES_PACK = 'kernel-changes-need-approval';

/** A classified shell call that carries `riskIds` (the classifier's own output is tested in `test/kernel-change.test.ts`). */
function kernelExample(title: string, riskIds: string[], expect: 'allow' | 'deny', approved = false): StarterPackExample {
  const out = emptyClassifierOutput();
  return {
    title,
    action: 'tool.call',
    resource: { id: `${CODING_AGENT_SERVER}/shell`, server: CODING_AGENT_SERVER, name: 'shell', actionClass: 'irreversible-write', attributes: { runtime: 'claude-code', family: 'shell', command: { ...out.command, riskIds } } },
    context: { arguments: {}, approved },
    expect,
  };
}

const KERNEL_CHANGES_NEED_APPROVAL: StarterPack = {
  slug: KERNEL_CHANGES_PACK,
  name: 'Kernel changes need approval',
  description: 'Loading, removing or attaching a kernel module, an eBPF program, a live patch, a signed shield or another kernel waits for a person when this pack is bound in approve mode. Installs in observe mode, which holds nothing and records what would have waited.',
  cedar: `// Kernel changes need approval. Reads the classifier's
// system.kernel-change label, which has no tier of its own, so this pack is the only one that acts on it.
@riskId("system.kernel-change")
forbid(principal, action, resource)
when { resource has command && resource.command has riskIds && resource.command.riskIds.contains("system.kernel-change") }
unless { context.approved };`,
  recommendedMode: 'observe',
  examples: [
    kernelExample('a kernel module load is held', ['system.kernel-change'], 'deny'),
    kernelExample('an approved kernel module load flows', ['system.kernel-change'], 'allow', true),
    kernelExample('an ordinary command flows', [], 'allow'),
    { title: 'a tool with no classified command flows', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, expect: 'allow' },
  ],
};

// ---------------------------------------------------------------------------
// real-data-needs-approval (safe data access)
// ---------------------------------------------------------------------------

/** The slug of the safe-data pack: masked production data flows, real (unmasked) production data waits for a person. */
export const REAL_DATA_NEEDS_APPROVAL_PACK = 'real-data-needs-approval';

/** A `credential.issue` for a Postgres source, as the broker builds it with `dataAccess` (`dataAccessModeFor`). */
function dataAccessExample(title: string, dataAccess: 'masked' | 'real' | 'none', expect: 'allow' | 'deny', approved = false): StarterPackExample {
  const provider = dataAccess === 'none' ? 'github-app' : 'postgres-role';
  const sourceName = dataAccess === 'masked' ? 'prod-db-masked' : dataAccess === 'real' ? 'prod-db' : 'github';
  return {
    title,
    action: 'credential.issue',
    resource: { id: sourceName, server: 'broker', name: sourceName, actionClass: 'informational', riskStatus: 'classified', kind: 'credential-source', attributes: { provider, delivery: 'returned', sourceName, dataAccess } },
    context: { arguments: { source: sourceName, provider, delivery: 'returned' }, approved, parentDecision: { outcome: 'allowed', source: 'gateway', riskIds: [] } },
    expect,
  };
}

const REAL_DATA_NEEDS_APPROVAL: StarterPack = {
  slug: REAL_DATA_NEEDS_APPROVAL_PACK,
  name: 'Real production data needs approval',
  description: 'Safe data access: an agent asking for a Postgres credential gets the masked view (a source a safe-data profile created) without waiting, and a credential for real, unmasked data only once a person approves that request. Bind it in approve mode; in enforce mode real data is refused. It permits nothing: the broker issuance baseline still has to permit issuance.',
  cedar: `// Real production data needs approval (safe data access).
// resource.dataAccess is "masked" for a source a safe-data profile created, "real" for any other
// postgres-role source and "none" for every other provider. Masked data is never held here.
forbid(principal, action == SwaYantra::Action::"credential.issue", resource)
when { resource has dataAccess && resource.dataAccess == "real" && !context.approved };`,
  recommendedMode: 'approve',
  examples: [
    dataAccessExample('a masked database credential flows', 'masked', 'allow'),
    dataAccessExample('a real database credential is held', 'real', 'deny'),
    dataAccessExample('an approved real database credential flows', 'real', 'allow', true),
    dataAccessExample('another provider is not affected', 'none', 'allow'),
  ],
};

export const STARTER_PACKS: readonly StarterPack[] = [
  {
    slug: 'allow-all-baseline',
    name: 'Allow-all baseline',
    description: 'Permit every tool call. Bind this first (in observe mode) so forbids in other packs have something to carve out of.',
    cedar: `// Baseline: everything is permitted; other policies forbid.
permit(principal, action, resource);`,
  },
  {
    slug: 'read-only-by-default',
    name: 'Read-only by default',
    description: 'Only informational tools are permitted. Pair with explicit permits for the writes you trust.',
    cedar: `permit(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { resource.actionClass == "informational" };

permit(principal, action == SwaYantra::Action::"tool.list", resource);`,
  },
  {
    slug: 'deny-irreversible-without-approval',
    name: 'Deny irreversible actions without approval',
    description: 'Irreversible tools (sends, deletes, payments, legal) are forbidden unless the call carries an approval.',
    cedar: `forbid(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { resource.irreversible && !context.approved };`,
  },
  {
    slug: 'budget-cap',
    name: 'Budget cap',
    description: 'Forbid tool calls once an agent has spent past its budget (budgetCents on the agent; spendCents from metering).',
    cedar: `forbid(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { principal has budgetCents && context.spendCents > principal.budgetCents };`,
  },
  {
    slug: 'no-pii-egress',
    name: 'No PII egress',
    description: 'Forbid any tool call whose arguments were classified as carrying PII or secrets.',
    cedar: `forbid(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { context.dataClasses.contains("pii") || context.dataClasses.contains("secret") };`,
  },
  {
    slug: 'high-risk-agents-read-only',
    name: 'High-risk agents are read-only',
    description: 'Agents tagged riskTier=high may only call informational tools.',
    cedar: `forbid(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { principal.riskTier == "high" && resource.actionClass != "informational" };`,
  },
  {
    slug: 'delegated-agents-read-only',
    name: 'Delegated agents are read-only',
    description: 'An agent acting under a delegation from another agent may only call informational tools and read methods. Writes need the root agent itself, or an approval.',
    cedar: `forbid(
  principal,
  action,
  resource
) when { context.delegation.depth > 0 && resource.actionClass != "informational" && !context.approved };`,
  },
  {
    slug: 'delegation-depth-limit',
    name: 'Delegation depth limit',
    description: 'No action may run more than two delegations away from the agent a person configured. Edit the number to match how deep your agent graph legitimately goes.',
    cedar: `forbid(
  principal,
  action,
  resource
) when { context.delegation.depth > 2 };`,
  },
  {
    slug: 'egress-allowlist',
    name: 'HTTP egress allowlist',
    description: 'Agents may reach only the listed hosts through the egress proxy: read methods on every listed host, writes on the writable ones, and irreversible methods only with an approval. Edit the hosts to match your integrations.',
    cedar: `// Hosts agents may read from. Edit this list.
permit(
  principal,
  action == SwaYantra::Action::"http.request",
  resource
) when {
  ["api.github.com", "api.openai.com", "api.anthropic.com"].contains(resource.host) &&
  ["GET", "HEAD"].contains(resource.method)
};

// Hosts agents may write to. Irreversible methods (DELETE) need an approval on the exact request.
permit(
  principal,
  action == SwaYantra::Action::"http.request",
  resource
) when { ["api.github.com"].contains(resource.host) && (!resource.irreversible || context.approved) };

forbid(
  principal,
  action == SwaYantra::Action::"http.request",
  resource
) when { resource.irreversible && !context.approved };`,
  },
  {
    slug: 'no-phi-egress',
    name: 'No PHI egress',
    description: 'Forbid any tool call or HTTP request whose arguments carry protected health information (medical record numbers, provider ids, diagnosis codes, clinical context).',
    cedar: `forbid(principal, action, resource) when { context.dataClasses.contains("phi") };`,
    examples: [
      { title: 'a note with an MRN is refused', action: 'tool.call', resource: { id: 'crm/update_contact', server: 'crm', name: 'update_contact', actionClass: 'reversible-write' }, context: { dataClasses: ['phi'] }, expect: 'deny' },
      { title: 'the same call without PHI flows', action: 'tool.call', resource: { id: 'crm/update_contact', server: 'crm', name: 'update_contact', actionClass: 'reversible-write' }, expect: 'allow' },
    ],
  },
  {
    slug: 'no-secrets-in-arguments',
    name: 'No secrets in arguments',
    description: 'Forbid any call whose arguments contain an API key, token, password or private key. Pair with DLP in redact mode to strip them instead.',
    cedar: `forbid(principal, action, resource) when { context.dataClasses.contains("secret") };`,
    examples: [
      { title: 'a leaked key is refused', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'POST api.github.com', actionClass: 'reversible-write', kind: 'egress', attributes: { host: 'api.github.com', method: 'POST' } }, context: { dataClasses: ['secret'] }, expect: 'deny' },
      { title: 'a clean request flows', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'POST api.github.com', actionClass: 'reversible-write', kind: 'egress', attributes: { host: 'api.github.com', method: 'POST' } }, expect: 'allow' },
    ],
  },
  {
    slug: 'pii-writes-need-approval',
    name: 'PII writes need approval',
    description: 'A write that carries personal data (emails, phone numbers, national ids) waits for a person; reads carrying PII flow.',
    cedar: `forbid(principal, action, resource) when { context.dataClasses.contains("pii") && resource.actionClass != "informational" && !context.approved };`,
    examples: [
      { title: 'a write with an email is held', action: 'tool.call', resource: { id: 'crm/create_contact', server: 'crm', name: 'create_contact', actionClass: 'reversible-write' }, context: { dataClasses: ['pii'] }, expect: 'deny' },
      { title: 'an approved write flows', action: 'tool.call', resource: { id: 'crm/create_contact', server: 'crm', name: 'create_contact', actionClass: 'reversible-write' }, context: { dataClasses: ['pii'], approved: true }, expect: 'allow' },
      { title: 'a read with an email flows', action: 'tool.call', resource: { id: 'crm/find_contact', server: 'crm', name: 'find_contact', actionClass: 'informational' }, context: { dataClasses: ['pii'] }, expect: 'allow' },
    ],
  },
  {
    slug: 'business-hours-only',
    name: 'Business hours only',
    description: 'Writes run between 07:00 and 19:00 UTC unless approved; reads run any time. Edit the hours to your team\'s.',
    cedar: `forbid(principal, action, resource)
when { resource.actionClass != "informational" && (context.hourUtc < 7 || context.hourUtc > 19) && !context.approved };`,
    examples: [
      { title: 'a write at 03:00 UTC is held', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, context: { hourUtc: 3 }, expect: 'deny' },
      { title: 'a write at 14:00 UTC flows', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, context: { hourUtc: 14 }, expect: 'allow' },
      { title: 'a read at 03:00 UTC flows', action: 'tool.call', resource: { id: 'github/get_issue', server: 'github', name: 'get_issue', actionClass: 'informational' }, context: { hourUtc: 3 }, expect: 'allow' },
    ],
  },
  {
    slug: 'financial-two-person',
    name: 'Financial actions need a person',
    description: 'Payments, refunds, transfers and invoices wait for an approval every time. Agents tagged riskTier=high already need two approvers.',
    cedar: `forbid(principal, action, resource) when { resource.actionClass == "financial" && !context.approved };`,
    examples: [
      { title: 'a refund is held', action: 'tool.call', resource: { id: 'stripe/refund_payment', server: 'stripe', name: 'refund_payment', actionClass: 'financial' }, expect: 'deny' },
      { title: 'an approved refund flows', action: 'tool.call', resource: { id: 'stripe/refund_payment', server: 'stripe', name: 'refund_payment', actionClass: 'financial' }, context: { approved: true }, expect: 'allow' },
    ],
  },
  {
    slug: 'customer-facing-requires-approval',
    name: 'Customer-facing actions need approval',
    description: 'Anything a customer would see — sends, posts, bulk messages — waits for a person.',
    cedar: `forbid(principal, action, resource) when { (resource.actionClass == "customer-facing" || resource.actionClass == "bulk-send") && !context.approved };`,
    examples: [
      { title: 'an email send is held', action: 'tool.call', resource: { id: 'gmail/send_email', server: 'gmail', name: 'send_email', actionClass: 'customer-facing' }, expect: 'deny' },
      { title: 'a draft flows', action: 'tool.call', resource: { id: 'gmail/create_draft', server: 'gmail', name: 'create_draft', actionClass: 'reversible-write' }, expect: 'allow' },
    ],
  },
  {
    slug: 'database-read-only',
    name: 'Databases are read-only',
    description: 'On servers named like a database (postgres, mysql, db, warehouse, snowflake, bigquery) only informational tools run; writes need an approval.',
    cedar: `forbid(principal, action == SwaYantra::Action::"tool.call", resource)
when {
  (resource.server like "*postgres*" || resource.server like "*mysql*" || resource.server like "*db*" || resource.server like "*warehouse*" || resource.server like "*snowflake*" || resource.server like "*bigquery*") &&
  resource.actionClass != "informational" && !context.approved
};`,
    examples: [
      { title: 'a SELECT flows', action: 'tool.call', resource: { id: 'postgres/query', server: 'postgres', name: 'query', actionClass: 'informational' }, expect: 'allow' },
      { title: 'a DELETE is held', action: 'tool.call', resource: { id: 'postgres/delete_rows', server: 'postgres', name: 'delete_rows', actionClass: 'irreversible-write' }, expect: 'deny' },
      { title: 'a write elsewhere flows', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, expect: 'allow' },
    ],
  },
  {
    slug: 'github-safe-defaults',
    name: 'GitHub safe defaults',
    description: 'Reads, issues, comments and pull requests flow; deleting, force-pushing, merging and changing settings on GitHub need an approval.',
    cedar: `forbid(principal, action == SwaYantra::Action::"tool.call", resource)
when {
  resource.server == "github" &&
  (resource.name like "delete_*" || resource.name like "*force*" || resource.name like "merge_*" || resource.name like "update_repository*" || resource.name like "*_settings*" || resource.name like "remove_*") &&
  !context.approved
};`,
    examples: [
      { title: 'creating a pull request flows', action: 'tool.call', resource: { id: 'github/create_pull_request', server: 'github', name: 'create_pull_request', actionClass: 'reversible-write' }, expect: 'allow' },
      { title: 'merging is held', action: 'tool.call', resource: { id: 'github/merge_pull_request', server: 'github', name: 'merge_pull_request', actionClass: 'irreversible-write' }, expect: 'deny' },
      { title: 'deleting a repository is held', action: 'tool.call', resource: { id: 'github/delete_repository', server: 'github', name: 'delete_repository', actionClass: 'irreversible-write' }, expect: 'deny' },
    ],
  },
  {
    slug: 'egress-no-webhooks',
    name: 'No outbound webhooks',
    description: 'Posting to chat and automation webhooks (Slack, Discord, Teams, Zapier) needs an approval; everything else follows your allowlist.',
    cedar: `forbid(principal, action == SwaYantra::Action::"http.request", resource)
when { ["hooks.slack.com", "discord.com", "discordapp.com", "hooks.zapier.com", "outlook.office.com"].contains(resource.host) && !context.approved };`,
    examples: [
      { title: 'a Slack webhook is held', action: 'http.request', resource: { id: 'hooks.slack.com', server: 'egress', name: 'POST hooks.slack.com', actionClass: 'reversible-write', kind: 'egress', attributes: { host: 'hooks.slack.com', method: 'POST' } }, expect: 'deny' },
      { title: 'an API call elsewhere flows', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'GET api.github.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'api.github.com', method: 'GET' } }, expect: 'allow' },
    ],
  },
  {
    slug: 'egress-read-only',
    name: 'Egress is read-only',
    description: 'Only GET, HEAD and OPTIONS leave through the egress proxy; any other method needs an approval.',
    cedar: `forbid(principal, action == SwaYantra::Action::"http.request", resource)
when { !["GET", "HEAD", "OPTIONS"].contains(resource.method) && !context.approved };`,
    examples: [
      { title: 'a GET flows', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'GET api.github.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'api.github.com', method: 'GET' } }, expect: 'allow' },
      { title: 'a POST is held', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'POST api.github.com', actionClass: 'reversible-write', kind: 'egress', attributes: { host: 'api.github.com', method: 'POST' } }, expect: 'deny' },
    ],
  },
  {
    slug: 'cost-guard',
    name: 'Cost guard',
    description: 'Once an agent has spent more than $100 in its budget window, further calls wait for a person. Pair with a budget so spendCents is measured.',
    cedar: `forbid(principal, action, resource) when { context.spendCents > 10000 && !context.approved };`,
    examples: [
      { title: 'under the line flows', action: 'tool.call', resource: { id: 'llm/complete', server: 'llm', name: 'complete', actionClass: 'informational' }, context: { spendCents: 9000 }, expect: 'allow' },
      { title: 'over the line is held', action: 'tool.call', resource: { id: 'llm/complete', server: 'llm', name: 'complete', actionClass: 'informational' }, context: { spendCents: 12000 }, expect: 'deny' },
    ],
  },
  {
    slug: 'high-risk-agents-no-egress',
    name: 'High-risk agents get no egress',
    description: 'Agents tagged riskTier=high may not make HTTP requests through the egress proxy at all.',
    cedar: `forbid(principal, action == SwaYantra::Action::"http.request", resource) when { principal.riskTier == "high" };`,
    examples: [
      { title: 'a high-risk agent is refused', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'GET api.github.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'api.github.com', method: 'GET' } }, principal: { riskTier: 'high' }, expect: 'deny' },
      { title: 'a standard agent flows', action: 'http.request', resource: { id: 'api.github.com', server: 'egress', name: 'GET api.github.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'api.github.com', method: 'GET' } }, expect: 'allow' },
    ],
  },
  // The LLM gateway's model rules (`model.invoke` on `SwaYantra::Model`).
  {
    slug: 'llm-models-baseline',
    name: 'LLM gateway: models allowed',
    description: 'Permit every model request through the LLM gateway, and the short-lived model key an agent asks for to make them. Bind it when your other packs permit only tool calls (the coding-agent packs do), so model requests are not refused by default-deny; carve out with the model packs below.',
    cedar: `// Model requests through the LLM gateway are permitted; other policies forbid.
permit(principal, action == SwaYantra::Action::"model.invoke", resource is SwaYantra::Model);

// The short-lived model key (swyk_) a signed agent asks for to make those requests. Every request made
// with it is decided again above. No broker credential source carries this provider.
permit(principal, action == SwaYantra::Action::"credential.issue", resource)
when { resource has provider && resource.provider == "swayantra-llm-gateway" && resource has sourceName && resource.sourceName == "llm-gateway" };`,
    examples: [
      { title: 'a Claude request is permitted', action: 'model.invoke', resource: { id: 'anthropic/claude-haiku-5-5', server: 'llm-gateway', name: 'claude-haiku-5-5', actionClass: 'informational', kind: 'model', attributes: { provider: 'anthropic', model: 'claude-haiku-5-5', family: 'claude', tier: 'cheap', region: '' } }, expect: 'allow' },
      { title: 'a model key for the gateway is permitted', action: 'credential.issue', resource: { id: 'llm-gateway', server: 'broker', name: 'llm-gateway', actionClass: 'informational', riskStatus: 'classified', kind: 'credential-source', attributes: { provider: 'swayantra-llm-gateway', delivery: 'returned', sourceName: 'llm-gateway' } }, expect: 'allow' },
      { title: 'a broker credential is not permitted here', action: 'credential.issue', resource: { id: 'llm-gateway', server: 'broker', name: 'llm-gateway', actionClass: 'informational', riskStatus: 'classified', kind: 'credential-source', attributes: { provider: 'static', delivery: 'returned', sourceName: 'llm-gateway' } }, expect: 'deny' },
    ],
  },
  {
    slug: 'llm-approved-models',
    name: 'LLM gateway: approved models only',
    description: 'Only the listed models may be called through the LLM gateway; any other model is refused. Edit the list to your approved models.',
    cedar: `forbid(principal, action == SwaYantra::Action::"model.invoke", resource is SwaYantra::Model)
unless { ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"].contains(resource.model) };`,
    examples: [
      { title: 'an approved model flows', action: 'model.invoke', resource: { id: 'anthropic/claude-opus-5-5', server: 'llm-gateway', name: 'claude-opus-5-5', actionClass: 'informational', kind: 'model', attributes: { provider: 'anthropic', model: 'claude-opus-5-5', family: 'claude', tier: 'strong', region: '' } }, expect: 'allow' },
      { title: 'another model is refused', action: 'model.invoke', resource: { id: 'openai/gpt-5', server: 'llm-gateway', name: 'gpt-5', actionClass: 'informational', kind: 'model', attributes: { provider: 'openai', model: 'gpt-5', family: 'gpt', tier: 'standard', region: '' } }, expect: 'deny' },
    ],
  },
  {
    slug: 'llm-region-pin-eu',
    name: 'LLM gateway: EU regions only',
    description: 'Model requests must name an EU region (Bedrock, Vertex AI or Azure deployments, or an `inference_geo` of eu); a request without a region, or outside the list, is refused.',
    cedar: `forbid(principal, action == SwaYantra::Action::"model.invoke", resource is SwaYantra::Model)
unless { ["eu", "eu-west-1", "eu-west-3", "eu-central-1", "eu-north-1", "europe-west1", "europe-west4", "europe-west9", "westeurope", "swedencentral", "francecentral"].contains(resource.region) };`,
    examples: [
      { title: 'a Bedrock request in eu-central-1 flows', action: 'model.invoke', resource: { id: 'bedrock/anthropic.claude-opus-5-5', server: 'llm-gateway', name: 'anthropic.claude-opus-5-5', actionClass: 'informational', kind: 'model', attributes: { provider: 'bedrock', model: 'anthropic.claude-opus-5-5', family: 'claude', tier: 'strong', region: 'eu-central-1' } }, expect: 'allow' },
      { title: 'a US region is refused', action: 'model.invoke', resource: { id: 'vertex/claude-opus-5-5', server: 'llm-gateway', name: 'claude-opus-5-5', actionClass: 'informational', kind: 'model', attributes: { provider: 'vertex', model: 'claude-opus-5-5', family: 'claude', tier: 'strong', region: 'us-east5' } }, expect: 'deny' },
      { title: 'no region is refused', action: 'model.invoke', resource: { id: 'anthropic/claude-haiku-5-5', server: 'llm-gateway', name: 'claude-haiku-5-5', actionClass: 'informational', kind: 'model', attributes: { provider: 'anthropic', model: 'claude-haiku-5-5', family: 'claude', tier: 'cheap', region: '' } }, expect: 'deny' },
    ],
  },
  {
    slug: 'sampling-no-delegation',
    name: 'No sampling under delegation',
    description: 'A server asking for model sampling on behalf of a delegated agent is refused; the root agent samples itself.',
    cedar: `forbid(principal, action == SwaYantra::Action::"sampling.create", resource) when { context.delegation.depth > 0 };`,
    examples: [
      { title: 'direct sampling flows', action: 'sampling.create', resource: { id: 'mcp/sampling/createMessage', server: 'mcp', name: 'sampling/createMessage', actionClass: 'informational' }, expect: 'allow' },
      { title: 'delegated sampling is refused', action: 'sampling.create', resource: { id: 'mcp/sampling/createMessage', server: 'mcp', name: 'sampling/createMessage', actionClass: 'informational' }, context: { delegation: { depth: 1, root: 'planner', chain: ['planner', 'worker'] } }, expect: 'deny' },
    ],
  },
  {
    slug: 'unclassified-tools-need-approval',
    name: 'Unclassified tools need approval',
    description: 'A tool nobody has classified yet is held until a person approves the call (or classifies the tool).',
    cedar: `forbid(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.riskStatus == "unclassified" && !context.approved };`,
    examples: [
      { title: 'an unclassified tool is held', action: 'tool.call', resource: { id: 'new-server/frobnicate', server: 'new-server', name: 'frobnicate', actionClass: 'reversible-write', riskStatus: 'unclassified' }, expect: 'deny' },
      { title: 'a classified tool flows', action: 'tool.call', resource: { id: 'new-server/frobnicate', server: 'new-server', name: 'frobnicate', actionClass: 'reversible-write', riskStatus: 'classified' }, expect: 'allow' },
    ],
  },
  {
    slug: 'api-tokens-read-only',
    name: 'API tokens are read-only',
    description: 'Callers authenticated with a tenant API token (no enrolled agent identity) may only call informational tools; writes need an enrolled agent.',
    cedar: `forbid(principal, action, resource) when { principal.slug == "api-token" && resource.actionClass != "informational" };`,
    examples: [
      { title: 'a token caller reads', action: 'tool.call', resource: { id: 'github/get_issue', server: 'github', name: 'get_issue', actionClass: 'informational' }, principal: { slug: 'api-token' }, expect: 'allow' },
      { title: 'a token caller cannot write', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, principal: { slug: 'api-token' }, expect: 'deny' },
      { title: 'an enrolled agent writes', action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, expect: 'allow' },
    ],
  },
  {
    slug: 'delegation-scope-tools',
    name: 'Delegated agents stay on their tools',
    description: 'Under a delegation, only the tools named on the servers the root uses (github, jira) may run; everything else is refused.',
    cedar: `forbid(principal, action == SwaYantra::Action::"tool.call", resource)
when { context.delegation.depth > 0 && !["github", "jira"].contains(resource.server) };`,
    examples: [
      { title: 'a delegated GitHub read flows', action: 'tool.call', resource: { id: 'github/get_issue', server: 'github', name: 'get_issue', actionClass: 'informational' }, context: { delegation: { depth: 1, root: 'planner', chain: ['planner', 'worker'] } }, expect: 'allow' },
      { title: 'a delegated call elsewhere is refused', action: 'tool.call', resource: { id: 'stripe/list_charges', server: 'stripe', name: 'list_charges', actionClass: 'informational' }, context: { delegation: { depth: 1, root: 'planner', chain: ['planner', 'worker'] } }, expect: 'deny' },
    ],
  },
  // The five coding-agent packs (`./coding-agent-packs.ts`), generated from the risk catalog.
  ...CODING_AGENT_PACKS,
  CODING_AGENT_APPROVAL_TEST,
  // The issuance permit the broker needs (bound by Govern Agents with the first credential source).
  BROKER_ISSUANCE_BASELINE,
  // Masked production data flows, real production data waits for a person.
  REAL_DATA_NEEDS_APPROVAL,
  // Kernel changes, observe until an admin raises it.
  KERNEL_CHANGES_NEED_APPROVAL,
  // Payments, email, access changes, unread database scripts and what an API call hides: observe until an admin raises one.
  ...HARM_PACKS,
];

export function starterPack(slug: string): StarterPack | undefined {
  return STARTER_PACKS.find((p) => p.slug === slug);
}
