/**
 * HookEventV2 and HookDecisionV2: the
 * runtime-neutral hook event that HookAdapter v2 produces from each
 * runtime's own payload, and the decision the server and the compiled hook turn back into that runtime's output.
 *
 * Published as `@governagents/connectors/hooks`. This subpath imports only
 * `@governagents/policy/contract`, never the `@governagents/policy` main entry
 * (which loads cedar-wasm through `src/cedar.ts`), so the compiled hook can
 * import it. `packages/connectors/test/hook-event.test.ts` walks its imports.
 *
 * Vendor field names in these comments come from each vendor's hook
 * reference: Claude Code (`code.claude.com/docs/en/hooks`), Cursor
 * (`cursor.com/docs/agent/hooks`) and GitHub Copilot CLI
 * (`docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference`).
 * Any change after this step lands goes through a contract PR.
 */
import type { ToolFamily } from '@governagents/policy/contract';
import type { RemediationContract } from './remediation';

export { TOOL_FAMILIES, isToolFamily, type ToolFamily } from '@governagents/policy/contract';

/**
 * The coding-agent runtimes a hook event can come from: the same six as
 * `CAPABILITY_RUNTIMES` (`../capabilities.ts`) and the `CODING_AGENT_RUNTIME_KINDS`. Which of them the server and the binary accept
 * is a separate list (`HOOK_RUNTIMES`), widened only with each adapter.
 */
export const HOOK_EVENT_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;
export type HookEventRuntime = (typeof HOOK_EVENT_RUNTIMES)[number];

/**
 * The payload's dialect, detected from the payload alone, never from
 * environment variables:
 *   - `claude`: Claude Code's PascalCase `hook_event_name` with snake_case fields;
 *   - `cursor`: Cursor's lower-camel events (`beforeShellExecution`, `preToolUse`, …) with `cursor_version`;
 *   - `copilot-camel`: Copilot's camelCase events with `toolName` and `toolArgs`;
 *   - `claude-compatible`: the PascalCase Claude-compatible dialect Copilot CLI and VS Code send.
 */
export const HOOK_DIALECTS = ['claude', 'cursor', 'copilot-camel', 'claude-compatible'] as const;
export type HookDialect = (typeof HOOK_DIALECTS)[number];

/**
 * Which registration delivered the event: the runtime's own hook (`native`),
 * or a Claude Code hook the runtime imported from the Claude settings files
 * (`claude-import`; Cursor runs them by default, so one call can arrive twice,
 * and dedupes exactly that case).
 */
export const HOOK_SOURCES = ['native', 'claude-import'] as const;
export type HookSource = (typeof HOOK_SOURCES)[number];

/** Where in the agent loop the event fires. */
export const HOOK_PHASES = ['session-start', 'prompt', 'pre', 'permission-request', 'post', 'other'] as const;
export type HookPhase = (typeof HOOK_PHASES)[number];

/**
 * The tool input exactly as received: for the shell family the command string
 * (its exact bytes) or the argv array (Codex); for other tools the input
 * object, or the JSON string a runtime sent in its place (Cursor's MCP
 * `tool_input`, Copilot's camelCase `toolArgs`), unparsed; null when the event
 * has no tool input. Approval matching (1.2.1) hashes this, never `args`.
 */
export type HookRawInput = string | string[] | Record<string, unknown> | null;

/**
 * What the hook found on the laptop that the server cannot see (2.1):
 * risk ids from resolved scripts, expanded aliases and symlink escapes. They
 * only add to the server's classification; they never remove or lower it. Add fields here through a contract PR.
 *
 * the fields (the compiled hook sends them as `swayantra_local_verdicts`
 * inside the signed body; the server validates and bounds every field and
 * drops what is malformed):
 *   - `riskIds` / `criticalRiskIds`: the command's (or tool call's) ids at any
 *     tier, and those the laptop put at the critical tier;
 *   - `fileRiskIds` / `fileCriticalRiskIds`: the same for the call's file
 *     targets, which the laptop can follow through symlinks;
 *   - `indirections`: one per script the hook resolved (`npm run`, `make`,
 *     `just`, `./x.sh`, `manage.py`): its files, the bodies' SHA-256 and the
 *     ids the bodies raised, never the bodies;
 *   - `symlinkEscape`: a target resolves through a link to somewhere else;
 *   - `envSignals`: the production signal of the workspace's `.env` files,
 *     with variable names only, never values;
 *   - `classifierVersion`: the hook's own classifier version.
 *
 * the field:
 *   - `fileTracking`: for a file write, whether git tracks every target
 *     (`tracked`) or ignores every one and tracks none (`ignored`). The file
 *     write rule reads it: a sandbox credential is denied going into a tracked
 *     file and flagged in an ignored env file. Absent or anything else counts
 *     as tracked, so a hook that cannot tell never softens the rule.
 */
export interface HookLocalVerdicts {
  riskIds: string[];
  criticalRiskIds?: string[];
  fileRiskIds?: string[];
  fileCriticalRiskIds?: string[];
  indirections?: HookIndirectionVerdict[];
  symlinkEscape?: true;
  envSignals?: { production: boolean; sources: string[] };
  classifierVersion?: string;
  fileTracking?: 'tracked' | 'ignored';
}

/**
 * One indirection the hook resolved, the shape of
 * `IndirectionVerdict` in `@governagents/policy/commands`: matched on the server
 * by `kind` and `name`.
 */
export interface HookIndirectionVerdict {
  /** `package-script`, `make-target`, `just-recipe`, `script-file` or `manage-py`. */
  kind: string;
  name: string;
  /** The files read (absolute). */
  paths: string[];
  /** SHA-256 (hex) of each body, in order. */
  hashes: string[];
  riskIds: string[];
  criticalRiskIds?: string[];
  partial?: true;
}

export interface HookEventV2 {
  runtime: HookEventRuntime;
  dialect: HookDialect;
  hookSource: HookSource;
  /** The runtime's event name, unchanged (`PreToolUse`, `beforeShellExecution`, `preToolUse`, …). */
  eventName: string;
  phase: HookPhase;
  /** The runtime's id for this tool call (Claude Code and Cursor `tool_use_id`); null when the runtime sends none. */
  toolUseId: string | null;
  /** Cursor's `generation_id`; null for every other runtime. */
  generationId: string | null;
  /** The runtime's session or conversation id (Claude Code `session_id`, Cursor `conversation_id`, Copilot `sessionId`). */
  sessionId: string;
  /** The working directory the runtime reported, or the first workspace root when it reports only those. */
  cwd: string;
  /** Claude Code's `permission_mode` (`default`, `plan`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions`); null when the runtime has none. */
  permissionMode: string | null;
  /**
   * The runtime's transcript path. For local use only: never stored, and
   * never sent once applies §4's field allowlist. Null when absent.
   */
  transcriptPath: string | null;
  /** The runtime's version when the payload carries it (Cursor `cursor_version`); null otherwise. */
  runtimeVersion: string | null;
  family: ToolFamily;
  /** The runtime's raw tool name (`Bash`, `Shell`, `bash`, `mcp__github__create_issue`, …); `""` for an event with no tool. */
  toolName: string;
  /** False for a tool the adapter does not know; unknown tools fail closed. */
  known: boolean;
  rawInput: HookRawInput;
  /** Normalised arguments, used only for classification, never for approval matching. */
  args: Record<string, unknown>;
  /**
   * For the `mcp` family only: the MCP server and tool the runtime reported,
   * the values of the `mcpServer` and `mcpTool` resource attributes. Claude
   * Code names both in `mcp__<server>__<tool>`; Cursor's `beforeMCPExecution`
   * sends the server in `mcp_server_name`, and its `preToolUse` names only the
   * tool (`MCP:<tool>`), so `mcpServer` is `""` there. Absent on every other
   * family. Not in the spec's field list; added by because
   * `toolName` alone cannot carry Cursor's server (confirm in the
   * contract-week review).
   */
  mcpServer?: string;
  mcpTool?: string;
  /** The tool's response, on post events. */
  response?: unknown;
  /** The workspace root the hook reports. */
  workspaceRoot?: string;
  /** A hash of the repository's identity, never its remote URL. */
  repoIdHash?: string;
  /** The git branch (the `git_branch`). */
  branch?: string;
  /** The `ecd1` execution-context digest. */
  ecd?: string;
  /** The hook's local verdicts. */
  localVerdicts?: HookLocalVerdicts;
}

/**
 * The decision for one event:
 *   - `allow`: the call proceeds;
 *   - `deny`: the call stops, with the reason shown to the model (the §3 deny recipe);
 *   - `wait`: the call is gated and the hook waits in place for the approval (1.4);
 *   - `ask`: the runtime's own prompt decides (today's gated hook call, kept for
 *     snapshotted tenants until their window ends).
 */
export const HOOK_DECISION_OUTCOMES = ['allow', 'deny', 'wait', 'ask'] as const;
export type HookDecisionOutcome = (typeof HOOK_DECISION_OUTCOMES)[number];

/**
 * There is no `replayed` field: a lost-reply replay returns the
 * original bytes unchanged and is marked only by the response header
 * `x-swayantra-replayed: true`.
 */
export interface HookDecisionV2 {
  outcome: HookDecisionOutcome;
  reason: string;
  decisionId: string | null;
  approvalId: string | null;
  /** The signed-agent approval-status route the hook polls while it waits (1.3, 1.11); null unless gated. */
  statusUrl: string | null;
  /** The channels the approval request went to (Slack, phone link, email, …); empty when none. */
  channels: string[];
  /** When the pending approval expires, ISO-8601; null unless gated. */
  expiresAt: string | null;
  /** How long the hook waits in place before it returns the pending-approval status (1.4, 1.11); null unless `wait`. */
  hookWaitSeconds: number | null;
  /**
   * Claude Code only: the verdict of `claudeCodeAutoApprove` (`../auto-approve.ts`), which the route also signals with the
   * `x-swayantra-auto-approve` header. An allow prints Claude Code's allow
   * only when this is true. The allow printed after a human approval of this
   * exact call (1.4) is separate and does not read it. Not in the spec's
   * field list; added so the adapters keep the rule (confirm in
   * the contract-week review).
   */
  autoApprove?: boolean;
  /**
   * Text for the model on events that take it: Claude Code's SessionStart
   * and UserPromptSubmit `additionalContext` (1.4's SessionStart explanation
   * of waits) and, from 1.11, a Claude Code PreToolUse deny (the
   * pending-approval line), there only where the capabilities record
   * observed such a deny still blocking (`denyContext.additionalContext`).
   * The adapter prints it only on those events and only when it is
   * non-empty. Not in the spec's field list; added, because
   * `reason` is the decision's reason and is not meant for the model's
   * context (confirm in the contract-week review).
   */
  additionalContext?: string;
  /** A rewrite of the tool's input before it runs; the adapter maps it to the runtime's own field. */
  updatedInput?: Record<string, unknown>;
  /** A rewrite of the tool's output on a post event; the adapter maps it to the runtime's own field. */
  updatedOutput?: unknown;
  /** A refreshed `syb1` signed offline bundle. */
  bundle?: string;
  /**
   * The agent is frozen (the Freeze button), so besides refusing this action the runtime is
   * told to end the agent's turn. Only set on a deny. The Claude Code adapter prints it (`continue: false` with the
   * reason as `stopReason`, beside the deny, which is what refuses the call). Cursor documents `continue` on
   * `beforeSubmitPrompt` only, where every refused prompt carries it already. Codex fails open on `continue` in a
   * `PreToolUse` reply and Copilot documents no such field, so their adapters never print it.
   */
  stopAgent?: boolean;
  /**
   * Set when the tenant's plan shaped the decision (for a
   * hook, `delegation_not_included`: a delegated call on a plan without
   * delegation is denied). Governed endpoints answer 200 with the decision
   * and this field, never 402. The adapters never print it.
   * Also `runtime_not_included` (with `runtime`) for a runtime outside the plan.
   */
  entitlement?: { code: string; feature: string | null; runtime?: string };
  /**
   * The month's governed actions against the plan's quota and what is
   * degraded past it (`payloads`, `history`, `exports`, `replays`). It never changes the
   * outcome; the adapters never print it. Absent when no limit applies.
   */
  quota?: { metric: string; state: 'ok' | 'warning' | 'exceeded'; used: number; limit: number | null; percent: number | null; degraded: string[] };
  /**
   * The credential leases an allowed call opened, one per matching credential source, for the
   * `governagents hook` binary (7.2.1 renders the rewrite that hands a nonce to the command). The adapters never print
   * them. Each nonce is shown once: only its hash is stored, and a recorded reply never holds one.
   */
  leases?: Array<{ nonce: string; source: string; expiresAt: string; segment?: number }>;
  /**
   * The month's broker credentials (`broker_credentials`) against the plan's limit, when they are
   * used up and the call therefore opened no lease. It never changes the outcome; never a 402.
   */
  brokerQuota?: { metric: string; state: 'ok' | 'warning' | 'exceeded'; used: number; limit: number | null; percent: number | null };
  /** M5: safe, versioned denial guidance; runtime adapters must never print this as native JSON keys. */
  remediation?: RemediationContract;
}
