/**
 * `governagents hook <runtime> --timeout <s>`.
 *
 * The coding-agent runtime starts this command for every hook event, writes
 * the event's JSON payload to stdin and reads the answer from stdout and the
 * exit code. In order:
 *
 *   1. Parse `<runtime> --timeout <s>` and start the hook's own deadline
 *      (`answerDeadlineMs`, counted from process start, inside the runtime's
 *      timeout). Read stdin to the end within it.
 *   2. Read the payload with the runtime's HookAdapter v2
 *      (`@governagents/connectors/hooks`): the same adapter the server uses, so
 *      both print the same bytes for the same decision. A payload it cannot
 *      read is refused.
 *   3. Load the configuration (`./config.ts`): `/etc/governagents/config.json`
 *      when present, else `~/.swayantra/config.json` of the OS account. No
 *      environment variable is read; `SWAYANTRA_HOOK_FAIL=open` is gone.
 *      Windows: the platform layer (`../platform/host.ts`) is
 *      loaded first; `<ProgramData>\GovernAgents\config.json` wins only when it
 *      is administrator-only, an untrusted one is ignored with a note, and
 *      `<profile>\.swayantra\config.json` is read from the account's profile
 *      (`loadHookConfigWindows`).
 *   4. SessionStart is answered here, with `additionalContext` that explains
 *      waits to the model. Every other event goes to the control plane.
 *      A session start also sends the heartbeat
 *      (`./heartbeat.ts`: runtime, event, hook version, install mode), after
 *      the answer is ready and within a short deadline; it never changes the
 *      answer, and a failure is ignored.
 *   5. Read the agent's key, then the local secret scan (`./local-scan.ts`): refuse when the detector catalog compiled in is
 *      older than the signed offline bundle requires; get the local profile
 *      (the tenant's fingerprint key and detectors, cached at
 *      `~/.swayantra/keys/local-profile.json`, `./local-profile.ts`); scan the
 *      payload and replace every secret with `⟦secret:<detector>:<fingerprint>⟧`.
 *      Then POST the scanned payload, signed, with
 *      `x-swayantra-hook-protocol: 2` (`./transport.ts`). The hook adds only
 *      its meta fields; it never adds `user` or `swayantra_agent`. A scan that
 *      fails, a stale catalog or a missing fingerprint key sends nothing and
 *      denies. This adds the execution-context digest (`ecd`,
 *      `./ecd.ts`) for commands and file writes, its card values scanned the
 *      same way; it is computed again before the approved re-POST, so a
 *      script, target or branch that changed while the approval was pending
 *      is refused by the server (`approval-context-changed`). Step
 *      Before the scan, the payload is cut to
 *      the fields the runtime's allowlist names for the event, file contents
 *      become summaries (SHA-256, size, fingerprints, redacted excerpts) and
 *      an event with no allowlist entry is refused; after the context is
 *      added, the cwd goes relative to the workspace root and the hook's own
 *      paths with home as `~`. A gated shell command also uploads its resolved
 *      scripts' redacted excerpts once per approval (`./gated-excerpts.ts`).
 *      After
 *      the scan, a whole-file write to an agent definition carries its
 *      secret-free text, the file it replaces and its link facts in
 *      `swayantra_agent_definitions`, only while the local profile says
 *      `attachContent`; anything that needs a person adds
 *      `agent.definition-escalation` to the local verdicts. A verified bundle issued after the profile that names another
 *      agent-definition writes setting refetches the profile, and one that
 *      names `block` stops the attachment even when that refetch fails.
 *   6. Answer the `HookDecisionV2` through the adapter:
 *        allow  nothing for Claude Code, so its own permission flow decides,
 *               except Claude Code's exact allow when the tenant's
 *               auto-approve applied (the
 *               `x-swayantra-auto-approve: applied` header and the body's
 *               `autoApprove` must agree) and the hook is pinned
 *               (`allowTrusted`, below); Cursor's schema-valid allow;
 *        deny   the §3 recipe;
 *        ask    the runtime's own prompt (a snapshotted tenant, or the
 *               tenant's `local-ask` setting);
 *        wait   hold the call (`./wait.ts`): a status line on stderr and a
 *               desktop notification (`./notify.ts`), then long-poll the
 *               approval until the wait's deadline. Approved: re-POST the same
 *               payload with `swayantra_approval_id` inside the signed body;
 *               the full pipeline runs again and consumes the approval, and an
 *               allow for that approval prints the runtime's allow. That allow
 *               follows a person's approval of this exact call, so it is not
 *               the auto-approve and the tenant's setting does not
 *               suppress it; like auto-approve, Claude
 *               Code's allow needs a pinned hook. Rejected or expired: a
 *               deny with the reason. Used by another call
 *               (`consumedByAttempt` is not this attempt's): a deny. The deadline: a deny whose reason
 *               starts with the pending-approval line (1.11: id, the
 *               signed-agent status URL, the channels asked, the expiry) and
 *               then says to re-run the exact same command once approved.
 *
 * The exec wrapper (`./exec-lease.ts`): an allow that
 * follows a person's approval of a critical or production shell command, on
 * a runtime whose record observes the input rewrite, writes a single-use lease
 * at `~/.swayantra/leases/<nonce>.json` and rewrites the command to
 * `/usr/bin/env -u … <this binary> exec --lease <nonce> -- <shell> -c <command>`
 * (`HookDecisionV2.updatedInput`, which the adapter prints). The wrapper
 * (`../exec/main.ts`) recomputes the digest just before `execve` and refuses
 * on any mismatch. When the rewrite applies but the lease cannot be kept, or
 * the adapter did not print it, the call is denied, never run unwrapped. A
 * post event of a wrapped call computes its digest over the command as the
 * model wrote it (`eventBeforeLease`).
 *
 * Lost-reply recovery (`./attempts.ts`): the approved
 * re-POST carries an `attempt_id` stored at mode 0600 before it is sent. If its
 * reply is lost (a transport failure after the server may have consumed the
 * approval), the attempt is kept and the deny says to re-run the exact same
 * command; the re-run's first POST names the approval and the attempt, and
 * the server replays the recorded allow (within 120 seconds, at most 3 times,
 * and only while no post event was seen for the call). The attempt is marked
 * used before an allow is printed for it (an attempt that cannot be marked is
 * denied, never printed), so a later run of the same command is a new attempt
 * and is gated again; the post event of that call names the attempt, which
 * closes the window. A final deny or ask retires the attempt.
 *
 * Pinned (auto-approve never applies "through a hook
 * build that is not pinned to the tenant's control plane and tenant"). A
 * user install's `~/.swayantra/config.json` is writable by the account the
 * agent runs as, so it is not a pin: an agent (or a postinstall script) that
 * points it at a server it runs could otherwise answer `allow` with
 * auto-approve, or `wait` then `approved`, and every Claude Code prompt would
 * be skipped. Claude Code's allow (`permissionDecision: "allow"`) is printed
 * only when `allowTrusted` holds: the configuration is the managed install's
 * root-owned `/etc/governagents/config.json`, or this binary was built pinned
 * (`scripts/build-bin.ts --pin-origin --pin-tenant`, the defines) to
 * exactly the configured origin and tenant. Otherwise the hook prints
 * nothing for that allow, so Claude Code's own permission flow decides, and
 * notes `auto-approve=ignored-unpinned` on stderr. Cursor's allow is always
 * printed (Cursor needs it; this is Claude Code's only).
 *
 * Fail closed inside our own code: a missing or unreadable key, a
 * signing error, a failed local scan, a detector catalog older than the
 * bundle requires, a missing fingerprint key, a network error (DNS, TCP,
 * TLS, a timeout) and any HTTP response other than a 2xx decision all print
 * the deny recipe in the event's form; nothing on those paths can print an
 * allow. The one exception is a network error on the event's first POST (or
 * on the local-profile fetch before it, when no profile is cached), which
 * goes to offline mode (`./offline.ts`): the signed bundle's rules
 * decide, with the classifier, tier map and secret detectors compiled into
 * this binary labelling the call (`./offline-classifier.ts`); an agent
 * definition change is denied offline whatever the setting. A post event (the
 * tool already ran: Claude Code PostToolUse, Cursor afterFileEdit and the
 * other after-events) is not decided offline: it is recorded in the offline
 * log as `event.recorded` and answered with the runtime's non-blocking
 * output, as the control plane records it online (an observe-mode allow).
 * Every reply that carries a refreshed bundle is verified and stored at
 * `~/.swayantra/bundle`.
 * An exception anywhere, thrown or rejected, prints the internal-error
 * deny once (`hookMain`). The hook answers by its own deadline whatever is
 * still in flight. What this cannot cover (§3): a binary that is missing,
 * killed, or too slow to start never reaches this code, and the runtime then
 * does what §3's table says (Claude Code v2.1.295+ with `onFailure: "block"`
 * and Cursor with `failClosed` block; elsewhere only T1 and T2 protections
 * survive). The compiled binary is built with `.env` and `bunfig.toml`
 * autoload switched off (`scripts/build-bin.ts`); `BUN_BE_BUN`, `BUN_OPTIONS`
 * and `BUN_INSPECT` are read by the Bun runtime before this file runs, so the
 * documented hook command starts the binary by absolute path under
 * `/usr/bin/env -i`, with an empty environment (`HOOK_COMMAND_PREFIX`,
 * `packages/cli/README.md`, "Known limits").
 *
 * Arguments:
 *   - `<runtime>` names the dialect and the route: `claude-code`, `cursor`,
 *     `codex`, `copilot-cli`, `copilot-vscode` (the
 *     5.10 plugin's entries) or `copilot-cloud-agent` (the repository
 *     file). A VS Code Local harness payload through the Copilot user file,
 *     `policy.d` (`copilot-cli`) or the repository file is answered and sent
 *     as VS Code's, from the payload alone (`hookRuntimeFor`), and signed with
 *     the config's `copilot-vscode` agent when it names one, else the agent of
 *     the runtime the hook was invoked as (`copilot-cli`), else the config's
 *     own (`configForRuntime`).
 *     A missing or unknown runtime denies in Claude Code's form, because
 *     exit 2 blocks on every runtime.
 *   - `--timeout <s>` (or `--timeout=<s>`) is the timeout the runtime was
 *     configured with, in seconds, from 1 to 86400; the writers pass it.
 * A missing or invalid value denies.
 *   - `--installed-by <label>`, optional: `vscode-plugin`
 *     (the Govern Agents VS Code plugin's entries) or `copilot-policy-d`. It only labels the SessionStart heartbeat
 *     (`installedBy`, beside `payloadRuntime`) and never changes a decision.
 *     Like every input it comes from the config the runtime reads, never
 *     from an environment variable. Any other value, or the flag twice, denies.
 *   - `--run-label <label>`, optional: `person`,
 *     `schedule`, `message`, `ci` or `cloud`, for a machine or runner whose runs
 *     are started a known way. It labels each call's run (`swayantra_run`,
 *     `./run-report.ts`) and never changes a decision. Any other value, a
 *     missing value or the flag twice is ignored with a note on stderr (the
 *     A label never stops a call), and the call goes on unlabelled
 *     (or with the first label).
 *   - `--run-env <NAME=value,…>`, optional:
 *     what `governagents init --run-info` writes so the shell passes the
 *     runtime's and the CI system's own signals (`RUN_ENV_PASS` in
 *     `./run-report.ts`). Only those names are read; anything else in it, or
 *     a second one, is ignored. It labels the run and never changes a decision.
 *   - Any other option or argument denies, so a typo in a hook command fails
 *     closed rather than half-working.
 *
 * Import rule: this file is the root of the hook graph. It and everything it
 * imports may not reach cedar-wasm, the `@governagents/policy` or
 * `@governagents/connectors` main entries, or proprietary code
 * (`scripts/lint-hook-imports.mjs`, run by `pnpm lint`).
 */
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, claudeCodeHooksV2, codexHooks, copilotCliHooks, copilotCloudAgentHooks, copilotPayloadRuntime, copilotVscodeHooks, vscodeCopilotFormatTimeoutCap, createClaudeCodeHooksV2, createCodexHooks, createCopilotCliHooks, createCopilotCloudAgentHooks, createCopilotVscodeHooks, createCursorHooksV2, cursorHooksV2, formatRemediation, type CapabilitiesFile, type HookAdapterV2, type HookDecisionV2, type HookEventV2, type HookOutput } from '@governagents/connectors/hooks';
import { buildTestOverrides, configForRuntime, currentAccount, loadHookConfig, loadHookConfigWindows, NOT_CONFIGURED_REASON, readAgentKey, type ConfigResult, type HookConfig, type KeyResult } from './config';
import { isCompiledModulePath } from '../platform/compiled';
import { loadHostPlatform, type AccountResult, type HostLoad, type Platform, type PrivateFiles } from '../platform/host';
import type { WindowsPlatform } from '../platform/windows';
import { DENY_RUNTIMES, denyRecipe, isDenyRuntime, type DenyRuntime } from './deny';
import type { HookFetch } from './http-client';
import { composeWaitNotice, processNotifier, type Notifier } from './notify';
import { BUNDLE_FILE_NAME, createOfflineSession, fileBundleStore, refusedBundleNote, type BundleStore, type HeldBundle, type OfflineClassifier, type OfflineVerdict } from './offline';
import { fileOfflineLog, offlineLogPath, recordOfflineDecision, recordOfflineEvent, UPLOAD_SETTLE_MS, type OfflineLog } from './offline-log';
import { bundleProfileClaim, fileLocalProfileStore, PROFILE_REFRESH_BUDGET_MS, profileUnderBundle, resolveLocalProfile, runtimeLocalProfileFileName, type LocalProfile, type LocalProfileStore } from './local-profile';
import { catalogBehindNote, catalogProblem, localScan, profileCatalogProblem, profileDetectors, type LocalScanOptions, type LocalScanResult } from './local-scan';
import { leaseScanText, minimisePostEvent, minimisePromptEvent, offlineEventWithoutProfile } from './post-output';
import type { Detector } from '@governagents/policy/classify';
import { postResultOf, WIRE_POST_RESULT_FIELD } from '@governagents/policy/outcome-unknown';
import { localContextFor, withLocalContext } from './local-context';
import { executionContextFor, withExecutionContext, type ExecutionContextDigest } from './ecd';
import { accountLoginShell, dropLease, eventBeforeLease, issueExecLease, planExecLease, type ExecLeaseHost, type LeasePlan, type WindowsLeaseHost } from './exec-lease';
import { attemptKey, fileAttemptStore, type AttemptClaim, type AttemptStore, type HookAttempt } from './attempts';
import { createTransport, newInvocationId } from './transport';
import { fileSequenceStore, SEQUENCE_FILE_NAME, type HookSequence, type SequenceStore } from './sequence';
import { expiredReason, pendingReason, rejectedReason, waitDeadlineMs, waitForApproval } from './wait';
import { buildWirePayload, homeSpellings, minimiseLocation, minimiseWithoutProfile, tildeValue } from './wire-payload';
import type { WireApprovalExcerpts, WireUndoCopy } from '@governagents/connectors/hooks';
import { agentDefinitionReportFor, withAgentDefinitionReport, type AgentDefinitionReport } from './agent-definitions';
import { currentHookVersion, HEARTBEAT_BUDGET_MS, heartbeatBody, HOOK_INSTALLED_BY, isHookInstalledBy, type HeartbeatLabels, type HookInstalledBy } from './heartbeat';
import type { UndoSettingsPatch } from '../undo/settings';
import { HOOK_RUN_LABELS, isHookRunLabel, parseRunEnvWord, runReportFor, withRunReport, type HookRunLabel } from './run-report';

export { NOT_CONFIGURED_REASON };

/** The runtimes `governagents hook` answers for. */
export const HOOK_RUNTIMES = DENY_RUNTIMES;
export type HookRuntime = DenyRuntime;

export const MIN_TIMEOUT_SECONDS = 1;
export const MAX_TIMEOUT_SECONDS = 86_400;
/** When the arguments are invalid there is no deadline to keep, so stdin gets this long (from process start) to close before the deny. */
export const INVALID_ARGS_READ_MS = 1_000;
/** The most of the runtime's timeout the hook leaves unused, so its answer is printed before the runtime gives up. */
export const MAX_DEADLINE_MARGIN_MS = 1_000;
/** The hook's own requests end this long before its answer deadline, so their failure is reported with its own reason. */
export const ANSWER_RESERVE_MS = 100;
/** At most this many waits in one invocation (an approved re-POST can be gated again, for example after the approval was used elsewhere). */
export const MAX_WAIT_ROUNDS = 3;

export const DEADLINE_REASON = 'governagents hook: the hook payload did not arrive before the deadline';
export const READ_ERROR_REASON = 'governagents hook: could not read the hook payload';
export const INTERNAL_ERROR_REASON = 'governagents hook: internal error';
export const UNREADABLE_PAYLOAD_REASON = 'governagents hook: the hook payload is not one this runtime sends (not JSON, an unknown format, or a tool event without its tool)';
export const NO_ANSWER_REASON = "governagents hook: no answer from the control plane before the hook's deadline";
export const TOO_MANY_ROUNDS_REASON = 'governagents hook: the call was gated again after an approval too many times; re-run the exact same command';
/** An approved call whose attempt could not be marked used is not printed as allowed (a re-run recovers it). */
export const ATTEMPT_NOT_RECORDED_REASON = 'governagents hook: the approved call could not be recorded as used in attempts.json in the state folder (~/.governagents, or ~/.swayantra before the rename), so it is denied; re-run the exact same command within 2 minutes and it continues without another approval';
/** The lease rewrite was asked for but the adapter did not print it, so the call would run unwrapped. */
export const REWRITE_NOT_PRINTED_REASON = 'governagents hook: this call must run through governagents exec, but the runtime\'s input rewrite was not printed for this event; it is denied rather than run unchecked';
/** How long past the hook's own deadline its claim on an attempt holds. */
export const CLAIM_SLACK_MS = 1_000;

/** The approval was used by another call of the same command (another hook invocation, another attempt). */
export function consumedElsewhereReason(approvalId: string): string {
  return `Govern Agents: approval ${approvalId} was already used by another run of this command; it is single-use, so this call is denied. Re-running the command asks again.`;
}

/** The approved re-POST got no decision back; the server may have used the approval, and a re-run recovers the reply. */
export function lostReplyReason(reason: string, approvalId: string): string {
  return `${reason}; approval ${approvalId} may already have been used for this call: re-run the exact same command within 2 minutes and it continues without another approval`;
}
/** The stderr note when Claude Code's allow was asked for (auto-approve, or an approval) and the hook is not pinned (the wording). */
export const UNPINNED_NOTE = 'governagents hook: auto-approve=ignored-unpinned (this hook is not pinned to the control plane and tenant: a user install\'s config is not a pin; use a managed install or a pinned build), so Claude Code\'s own permission flow decides';
const RUNTIME_CHOICES = HOOK_RUNTIMES.join(' or ');

/**
 * How the documented hook command starts the binary (review fix to and
 * 1.4): `/usr/bin/env -i` with the binary's absolute path, so nothing in the
 * runtime's environment reaches it. The Bun runtime inside the compiled
 * binary reads `BUN_BE_BUN` (the binary becomes the `bun` CLI and runs a file
 * called `hook` from the working directory), `BUN_OPTIONS` (`--preload <file>`
 * runs code first) and `BUN_INSPECT` (opens a debugger port) before any of
 * the hook's code runs, and a cloned repository's runtime settings can set
 * any of them (a project `.claude/settings.json` `env` block, a Cursor
 * `sessionStart` hook's `env`). The absolute path stops a `PATH` from that
 * environment swapping the binary. The hook reads no environment variable of
 * its own; on Linux the desktop notification needs the display variables
 * passed explicitly after `-i` (docs/connectors/claude-code.md).
 */
export const HOOK_COMMAND_PREFIX = '/usr/bin/env -i';
/** Where the docs install the binary. */
export const DOCUMENTED_BINARY = '/usr/local/bin/governagents';

/** The hook command the docs register (and the writers write): `/usr/bin/env -i <abs> hook <runtime> --timeout <s>`. */
export function hookCommand(runtime: HookRuntime, timeoutSeconds: number, binary: string = DOCUMENTED_BINARY): string {
  return `${HOOK_COMMAND_PREFIX} ${binary} hook ${runtime} --timeout ${timeoutSeconds}`;
}

/** Fixed with `bun build --define` in a pinned build (`scripts/build-bin.ts --pin-origin --pin-tenant`); undefined otherwise. */
declare const __SWAYANTRA_PINNED_ORIGIN__: string | undefined;
declare const __SWAYANTRA_PINNED_TENANT__: string | undefined;

/** The control plane and tenant this build is pinned to, or null for an unpinned build. */
export interface HookPin {
  origin: string;
  tenant: string;
}

/** This build's pin, or null. */
export function buildPin(): HookPin | null {
  return typeof __SWAYANTRA_PINNED_ORIGIN__ === 'string' && typeof __SWAYANTRA_PINNED_TENANT__ === 'string' ? { origin: __SWAYANTRA_PINNED_ORIGIN__, tenant: __SWAYANTRA_PINNED_TENANT__ } : null;
}

/**
 * Whether Claude Code's allow may be printed for this configuration: a managed install's root-owned file, or a pinned build whose origin
 * and tenant are exactly the configured ones. Total: an unparsable pin is no
 * match.
 */
export function allowTrusted(config: Pick<HookConfig, 'source' | 'origin' | 'tenant'>, pin: HookPin | null): boolean {
  if (config.source === 'managed') return true;
  if (!pin || !pin.tenant || pin.tenant !== config.tenant) return false;
  try {
    const origin = new URL(pin.origin).origin;
    return origin !== 'null' && origin === config.origin;
  } catch {
    return false;
  }
}

/**
 * What the model is told at session start ("A SessionStart
 * `additionalContext` note explains the behaviour to the model").
 */
export const SESSION_START_CONTEXT =
  'Govern Agents checks the tool calls in this session. When a call needs a person\'s approval, the hook holds it while approvers are asked (in Slack, by email or on a phone), and the call continues by itself once it is approved. ' +
  'If the wait ends first, the call is denied with a reason whose first line starts "governagents: pending_approval" (or "swayantra: pending_approval" from an older version) and names the approval id, its status URL, the channels asked and the expiry: the approval is still pending. Do not change the command or work around it; re-run exactly the same command once it is approved, because only the identical command matches the approval. A rejected call is denied with the reason. ' +
  'Before a command that can lose files, a copy of the project may be saved on this machine: if work is lost, tell the person that governagents undo can bring it back.';

export type HookArgs =
  // `installedBy` only when the command carries `--installed-by`; it labels the heartbeat and nothing else.
  // `runLabel` only when the command carries `--run-label`; it labels the call's run and nothing else.
  // A `--run-label` that does not read is ignored: `runLabelNote` says why, for stderr, and the call goes on.
  | { ok: true; runtime: HookRuntime; timeoutSeconds: number; installedBy?: HookInstalledBy; runLabel?: HookRunLabel; runLabelNote?: string; runEnv?: Record<string, string> }
  | { ok: false; runtime: HookRuntime | null; reason: string };

/** An argument quoted for a reason: JSON-escaped, so a control character or a quote cannot break the stderr line, and capped. */
function quoted(value: string): string {
  return JSON.stringify(value.length > 64 ? `${value.slice(0, 64)}…` : value);
}

/** Parse `<runtime> --timeout <s> [--installed-by <label>] [--run-label <label>] [--run-env <NAME=value,…>]` (the words after `hook`). Total: never throws. */
export function parseHookArgs(args: readonly string[]): HookArgs {
  const positional: string[] = [];
  let timeoutRaw: string | null = null;
  let timeoutSeen = false;
  let installedBy: HookInstalledBy | null = null;
  let installedBySeen = false;
  let runLabel: HookRunLabel | null = null;
  let runLabelSeen = false;
  let runLabelNote: string | null = null;
  let runEnv: Record<string, string> | null = null;
  let problem: string | null = null;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    // `--run-env NAME=value,…` (`governagents init --run-info`), the runtime's and CI's own signals
    // as the shell expanded them. Labels only: whatever does not read is dropped, a second one ignored, never a deny.
    if (arg === '--run-env' || arg.startsWith('--run-env=')) {
      let value: string | null = null;
      if (arg !== '--run-env') value = arg.slice('--run-env='.length);
      else if (args[i + 1] !== undefined && !args[i + 1]!.startsWith('--')) value = args[++i]!;
      if (runEnv === null && value !== null) runEnv = parseRunEnvWord(value);
      continue;
    }
    // `--run-label <label>` says how this machine's or runner's runs are started. Only the fixed labels; it
    // labels the call's run and never changes a decision, so one that does not read is ignored with a note, never a deny.
    if (arg === '--run-label' || arg.startsWith('--run-label=')) {
      let value: string | null = null;
      if (arg !== '--run-label') value = arg.slice('--run-label='.length);
      else if (args[i + 1] !== undefined && !args[i + 1]!.startsWith('--')) value = args[++i]!;
      const ignored = 'governagents hook: ignored';
      if (runLabelSeen) runLabelNote ??= `${ignored} a second --run-label`;
      else if (value === null) runLabelNote ??= `${ignored} --run-label without a label (${HOOK_RUN_LABELS.join(', ')})`;
      else if (!isHookRunLabel(value)) runLabelNote ??= `${ignored} --run-label ${quoted(value)} (it must be one of ${HOOK_RUN_LABELS.join(', ')})`;
      else runLabel = value;
      runLabelSeen = true;
      continue;
    }
    // `--installed-by <label>` names what installed this entry (the VS Code plugin, the policy.d entries).
    // Only the fixed labels; it labels the SessionStart heartbeat and never changes a decision.
    if (arg === '--installed-by' || arg.startsWith('--installed-by=')) {
      let value: string | null = null;
      if (arg !== '--installed-by') value = arg.slice('--installed-by='.length);
      else if (args[i + 1] !== undefined && !args[i + 1]!.startsWith('--')) value = args[++i]!;
      if (installedBySeen) problem ??= 'governagents hook: --installed-by is given more than once';
      else if (value === null) problem ??= `governagents hook: --installed-by needs a label (${HOOK_INSTALLED_BY.join(' or ')})`;
      else if (!isHookInstalledBy(value)) problem ??= `governagents hook: --installed-by must be ${HOOK_INSTALLED_BY.join(' or ')}, not ${quoted(value)}`;
      else installedBy = value;
      installedBySeen = true;
      continue;
    }
    if (arg === '--timeout' || arg.startsWith('--timeout=')) {
      let value: string | null = null;
      if (arg !== '--timeout') value = arg.slice('--timeout='.length);
      else if (args[i + 1] !== undefined && !args[i + 1]!.startsWith('--')) value = args[++i]!;
      if (timeoutSeen) problem ??= 'governagents hook: --timeout is given more than once';
      else timeoutRaw = value;
      timeoutSeen = true;
      continue;
    }
    if (arg.startsWith('-')) { problem ??= `governagents hook: unknown option ${quoted(arg)}`; continue; }
    positional.push(arg);
  }
  const [name, ...extra] = positional;
  const runtime = isDenyRuntime(name) ? name : null;
  if (name === undefined) return { ok: false, runtime, reason: `governagents hook: missing <runtime> (${RUNTIME_CHOICES})` };
  if (!runtime) return { ok: false, runtime, reason: `governagents hook: unknown runtime ${quoted(name)} (${RUNTIME_CHOICES})` };
  if (extra.length) return { ok: false, runtime, reason: `governagents hook: unexpected argument ${quoted(extra[0]!)}` };
  if (problem) return { ok: false, runtime, reason: problem };
  if (!timeoutSeen || timeoutRaw === null) return { ok: false, runtime, reason: 'governagents hook: --timeout <seconds> is required' };
  const seconds = /^\d+(\.\d+)?$/.test(timeoutRaw) ? Number(timeoutRaw) : Number.NaN;
  if (!Number.isFinite(seconds) || seconds < MIN_TIMEOUT_SECONDS || seconds > MAX_TIMEOUT_SECONDS) {
    return { ok: false, runtime, reason: `governagents hook: --timeout must be a number of seconds from ${MIN_TIMEOUT_SECONDS} to ${MAX_TIMEOUT_SECONDS}, not ${quoted(timeoutRaw)}` };
  }
  return { ok: true, runtime, timeoutSeconds: seconds, ...(installedBy ? { installedBy } : {}), ...(runLabel ? { runLabel } : {}), ...(runLabelNote ? { runLabelNote } : {}), ...(runEnv && Object.keys(runEnv).length ? { runEnv } : {}) };
}

/**
 * When the hook must have answered, in milliseconds from process start: the
 * runtime's timeout less a margin of a fifth of it, at most 1 s. A 5 s timeout
 * answers by 4 s, a 60 s timeout by 59 s. The approval wait ends earlier, at
 * `min(tenant wait, --timeout − 10 s)` (`waitDeadlineMs`).
 */
export function answerDeadlineMs(timeoutSeconds: number): number {
  const total = timeoutSeconds * 1000;
  return total - Math.min(MAX_DEADLINE_MARGIN_MS, total / 5);
}

/** What the hook needs from its process; tests pass fakes. */
export interface HookIo {
  /** The whole of stdin, resolved at end of input. */
  readStdin(): Promise<string>;
  /** Writes the answer. The hook calls it exactly once. */
  write(stdout: string, stderr: string): Promise<void>;
  /** Milliseconds since the process started. */
  now(): number;
  /** Runs `fn` after `ms`; returns a function that cancels it. */
  setTimer(fn: () => void, ms: number): () => void;
  /** Writes one progress line to stderr before the answer (the wait's status line). Optional: without it there is none. */
  status?(line: string): void;
}

/** The local scan's verdict (`./local-scan.ts`). */
export type { LocalScanResult };

/** What the hook talks to besides its process; every field has a real default, and tests replace them. */
export interface HookDeps {
  recordSession?(sessionId: string, runtime: string): Promise<void>;
  scanOutput?(output: string): Promise<string[]>;
  /** The configuration (`./config.ts`): the OS account, then the managed or the user file. */
  loadConfig(): ConfigResult;
  readKey(keyPath: string): KeyResult;
  /** The PEM certificates of the config's `caFile`. */
  readCa(caFile: string): { ok: true; certificates: string[] } | { ok: false; reason: string };
  /** The HTTP client; null is `./http-client.ts` through the config's `proxy` (never the environment's). Tests pass a fake. */
  fetch: HookFetch | null;
  /** The build's pin; `buildPin()` by default. Tests pass one. */
  pin: HookPin | null;
  notifier: Notifier;
  sleep(ms: number): Promise<void>;
  invocationId(): string;
  /** The local secret scan: the payload as received and the local profile, to the payload to send. `localScan` from `./local-scan.ts` by default. */
  localScan(event: Record<string, unknown>, profile: LocalProfile, opts?: LocalScanOptions): LocalScanResult;
  /** Where the local profile is cached for this config: `~/.swayantra/keys/local-profile.json`; null keeps none (it is fetched on every call). */
  localProfileStore(config: HookConfig): LocalProfileStore | null;
  /**
   * `workspace_root`, `git_branch` and the local verdicts (`./local-context.ts`)
   * for the event, scanned and added to the body after the local scan. `localContextFor` by default; it never throws.
   * 2b.2: `profile` is the local profile in use, whose `productionMarkers` the local classification reads.
   */
  localContext(event: HookEventV2, config: HookConfig, profile?: LocalProfile): Record<string, unknown>;
  /** Where the offline bundle is kept for this config; null keeps none. */
  bundleStore(config: HookConfig): BundleStore | null;
  /** Wall-clock Unix milliseconds: the offline bundle carries absolute times. */
  wallNow(): number;
  /**
   * The local classifier offline mode uses for this config: the embedded one
   * (`./offline-classifier.ts`) by default, with the home the state directory's parent. Null
   * (tests) leaves offline mode no classification, so it denies every call.
   */
  offlineClassifier(config: HookConfig): OfflineClassifier | null;
  /** The offline log for this config: `~/.swayantra/logs/hook.ndjson`; null keeps none (an offline allow then becomes a deny). */
  offlineLog(config: HookConfig, wallNow: () => number): OfflineLog | null;
  /**
   * The record numbers for this config's agent (`./sequence.ts`, `~/.swayantra/sequence.json`). Absent or
   * null keeps none: records then go without a number, which the server reports as "not reported".
   */
  sequenceStore?(config: HookConfig): SequenceStore | null;
  /**
   * The execution-context digest for the event (`./ecd.ts`), or null for an event that carries
   * none. Called before the first POST and again before the approved re-POST, so the server compares the context the
   * call would run in now with the one the approval was raised in. `executionContextFor` by default; it never throws.
   */
  executionContext(event: HookEventV2, config: HookConfig): ExecutionContextDigest | null;
  /**
   * The attempt store for this config (`./attempts.ts`, `~/.swayantra/attempts.json`);
   * null keeps none, and approved calls then run without lost-reply recovery, as before this feature.
   */
  attemptStore(config: HookConfig): AttemptStore | null;
  /**
   * The environment `executionContext` computes the digest with (`process.env` for both by
   * default: empty under the documented `/usr/bin/env -i` registration). The lease records which it was and a keyed
   * hash of its `PATH` and target-selecting variables, so the wrapper recomputes the digest the same way.
   */
  hookEnv: Readonly<Record<string, string | undefined>>;
  /** How the rewritten command starts this binary: the compiled binary's absolute path; null in a source run, where the rewrite is refused. */
  execSelf: readonly string[] | null;
  /** On Windows, what the lease needs beyond the POSIX host (`./exec-lease-windows.ts`); absent or null elsewhere. */
  windowsLease?(config: HookConfig): WindowsLeaseHost | null;
  /**
   * On Windows, the shell a tool's command runs in (`windowsShellFor`), so a broker lease's nonce (7.2.1) is
   * written in that shell's form (`windowsBrokerLeaseRewrite`); absent on macOS and Linux, where the adapters' POSIX
   * rewrite applies.
   */
  windowsBrokerShell?(event: HookEventV2): 'bash' | 'powershell' | 'cmd' | 'unknown';
  /** The account's login shell, from the account database (`accountLoginShell`); null when unknown. */
  loginShell(): string | null;
  /** The capabilities record the adapters print from and the input-rewrite check reads; null is this build's own. Tests pass one. */
  capabilities: CapabilitiesFile | null;
  /**
   * The redacted excerpts of a gated shell command's resolved scripts
   * (`./gated-excerpts.ts`), uploaded once per approval beside the wait; null uploads nothing.
   * `gatedExcerptsFor` by default; it never throws.
   */
  gatedExcerpts(event: HookEventV2, config: HookConfig, profile: LocalProfile): WireApprovalExcerpts | null;
  /**
   * The report on an agent definition write (`./agent-definitions.ts`): the
   * secret-free text of a whole-file write, the file it replaces and its link facts, sent as `swayantra_agent_definitions`
   * only while the profile says `attachContent`, and `agent.definition-escalation` as a local verdict when anything needs
   * a person. Null for every other event. `agentDefinitionReportFor` by default; it never throws.
   */
  agentDefinitions(event: HookEventV2, config: HookConfig, input: { profile: LocalProfile; wirePayload: Record<string, unknown>; workspaceRoot: string | null }): AgentDefinitionReport | null;
  /**
   * The copy of the project saved before a command that can lose files in it (`./undo-copy.ts`), in at most `budgetMs`;
   * null when the call needs none or copies are off. It never changes a decision. `undoCopyFor` by default; it never throws.
   */
  undoCopy(event: HookEventV2, input: { stateDir: string; riskIds: readonly string[] | null; workspace: UndoSettingsPatch | null; budgetMs: number }): WireUndoCopy | null;
}

/** How this binary starts itself: its own path when compiled (`isCompiledModulePath`), null in a source run. */
export function compiledSelf(): readonly string[] | null {
  return isCompiledModulePath(import.meta.path) ? [process.execPath] : null;
}

const PEM_CERT = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/** The Windows platform's folders beyond `Platform` (`../platform/windows.ts`, `WindowsPlatform`), read where present. */
type WindowsHostExtras = { appDataDir?: () => string; systemDir?: () => string; programFilesDir?: () => string };

/** What the Windows digest takes from the platform: RoamingAppData (gcloud) and the file identity fallback. */
function windowsEcdHost(win: Platform): { appData: string | null; fileIdentity: (p: string) => ReturnType<Platform['fileIdentity']> } {
  let appData: string | null = null;
  try { appData = (win as WindowsHostExtras).appDataDir?.() ?? null; } catch { appData = null; }
  return { appData, fileIdentity: (p) => win.fileIdentity(p) };
}

/**
 * The real dependencies. `host` is the platform beyond the POSIX code (`../platform/host.ts`): null on
 * macOS and Linux; on Windows the platform over `bun:ffi`, which reads the account and the configuration
 * (`loadHookConfigWindows`) and gives the stores their state-file primitives (the protected DACL, `LockFileEx`). A
 * Windows platform layer that did not load denies through the configuration step.
 */
/** Loaded only when a copy may be due: most calls need none. */
const lazyUndoCopy = () => require('./undo-copy') as typeof import('./undo-copy');

function defaultDeps(io: HookIo, host: HostLoad = { ok: true, platform: null }): HookDeps {
  const win = host.ok ? host.platform : null;
  const files = (config: HookConfig): { files?: PrivateFiles } => (win && config.stateDir ? { files: win.privateFiles(config.stateDir) } : {});
  // The OS account, read from the account database once per hook process: the configuration and the daemon calls
  // need the same account, and on macOS each read is a `/usr/bin/id -P` process.
  let accountRead: AccountResult | null = null;
  const theAccount = (): AccountResult => (accountRead ??= currentAccount());
  return {
    scanOutput: async (output) => {
      // On Windows through the pipe client (no daemon running means nothing is cached, so nothing leaked).
      if (win) return (await import('../daemon/windows-calls')).hookScanOutput(win as WindowsPlatform, output);
      const account = theAccount();
      if (!account.ok) throw new Error(account.reason);
      const { scanDaemonOutput } = await import('../daemon/record');
      return scanDaemonOutput(account.account.home, output);
    },
    recordSession: async (sessionId, runtime) => {
      // On Windows through the pipe client; with the pipe missing on a user install the daemon is started
      // detached and this record is lost; on a managed install the hook never starts it.
      if (win) { await (await import('../daemon/windows-calls')).hookRecordSession(win as WindowsPlatform, sessionId, runtime); return; }
      const account = theAccount();
      if (!account.ok) throw new Error(account.reason);
      const { recordDaemonSession } = await import('../daemon/record');
      await recordDaemonSession(account.account.home, sessionId, runtime);
    },
    ...(win ? { windowsBrokerShell: (event: HookEventV2) => (require('./ecd-windows') as typeof import('./ecd-windows')).windowsShellFor(event).shell } : {}),
    loadConfig: () => {
      if (!host.ok) return { ok: false, reason: host.reason };
      if (win) return loadHookConfigWindows(win);
      const account = theAccount();
      return account.ok ? loadHookConfig(account.account) : account;
    },
    readKey: (keyPath) => readAgentKey(keyPath),
    readCa: (caFile) => {
      try {
        const certificates = readFileSync(caFile, 'utf8').match(PEM_CERT) ?? [];
        return certificates.length ? { ok: true, certificates } : { ok: false, reason: `governagents hook: ${caFile} holds no PEM certificate` };
      } catch {
        return { ok: false, reason: `governagents hook: cannot read the CA file ${caFile}` };
      }
    },
    fetch: null,
    pin: buildPin(),
    // On Windows the desktop notification is a toast through Windows PowerShell, started by its absolute path
    // under the system known folder (`../platform/notify-windows.ts`); macOS and Linux keep `desktopCommand`.
    notifier: processNotifier({ status: (line) => io.status?.(line), desktop: buildTestOverrides()?.desktopNotifications !== false, ...(win?.os === 'win32' ? { run: (require('../platform/win32-ffi') as typeof import('../platform/win32-ffi')).spawnCleanWindowsProcess, command: (require('../platform/notify-windows') as typeof import('../platform/notify-windows')).windowsToastProvider(win as WindowsPlatform, { powerShell: buildTestOverrides()?.toastPowerShellPath }) } : {}) }),
    sleep: (ms) => new Promise<void>((r) => setTimeout(r, Math.max(0, ms))),
    invocationId: newInvocationId,
    // The local secret scan; a failed scan is a deny.
    localScan,
    // A runtime's own agent (`runtimeAgent`) keeps its own profile, bundle and offline log beside the default agent's.
    localProfileStore: (config) => (config.stateDir ? fileLocalProfileStore(config.stateDir, { uid: typeof process.getuid === 'function' ? process.getuid() : undefined, ...files(config), ...(config.runtimeAgent ? { fileName: runtimeLocalProfileFileName(config.runtimeAgent) } : {}) }) : null),
    // The workspace, the branch and the embedded classifier's local verdicts; the home is the state directory's parent.
    localContext: (event, config, profile) => localContextFor(event, { home: config.stateDir ? path.dirname(config.stateDir) : null, credentialDenyPaths: profile?.credentialDenyPaths, ...(profile?.productionMarkers ? { markers: profile.productionMarkers } : {}) }),
    // `~/.swayantra/bundle`, next to the user config (a managed install keeps it there too).
    bundleStore: (config) => (config.stateDir ? fileBundleStore(path.join(config.stateDir, runtimeAgentFile(BUNDLE_FILE_NAME, config)), { uid: typeof process.getuid === 'function' ? process.getuid() : undefined, ...files(config) }) : null),
    wallNow: () => Date.now(),
    // The classifier, tier map and secret detectors compiled into this binary label the call offline.
    // Load the offline evaluator only when transport fails; online calls still run their local secret scan.
    offlineClassifier: (config) => (input) => (require('./offline-classifier') as typeof import('./offline-classifier')).classifyOffline(input, { home: config.stateDir ? path.dirname(config.stateDir) : null }),
    // `~/.swayantra/logs/hook.ndjson`, next to the bundle.
    offlineLog: (config, wallNow) => (config.stateDir ? fileOfflineLog({ file: runtimeAgentPath(offlineLogPath(config.stateDir), config), tenant: config.tenant, agentId: config.agentId, uid: typeof process.getuid === 'function' ? process.getuid() : undefined, now: wallNow, ...files(config) }) : null),
    // `~/.swayantra/sequence.json`, next to the bundle (a runtime's own agent keeps its own).
    sequenceStore: (config) => (config.stateDir ? fileSequenceStore(config.stateDir, config.agentId, { uid: typeof process.getuid === 'function' ? process.getuid() : undefined, ...files(config), fileName: runtimeAgentFile(SEQUENCE_FILE_NAME, config) }) : null),
    // The digest from files only, keyed with ~/.swayantra/keys/<agentId>.fpkey; the environment is what this process saw.
    // On Windows the digest's Windows rules (`./ecd-windows.ts`): paths in the Git Bash form, the shell from the runtime.
    executionContext: (event, config) => (win
      ? (require('./ecd-windows') as typeof import('./ecd-windows')).executionContextForWindows(event, { stateDir: config.stateDir ?? null, agentId: config.agentId, home: config.stateDir ? path.dirname(config.stateDir) : null, env: process.env, ...files(config), windows: windowsEcdHost(win) })
      : executionContextFor(event, { stateDir: config.stateDir ?? null, agentId: config.agentId, home: config.stateDir ? path.dirname(config.stateDir) : null, env: process.env, ...(typeof process.getuid === 'function' ? { uid: process.getuid() } : {}), ...files(config) })),
    // `~/.swayantra/attempts.json`, next to the bundle.
    attemptStore: (config) => (config.stateDir ? fileAttemptStore(config.stateDir, { uid: typeof process.getuid === 'function' ? process.getuid() : undefined, ...files(config) }) : null),
    // The lease rewrite (`./exec-lease.ts`).
    hookEnv: process.env,
    execSelf: compiledSelf(),
    // The Windows lease's state primitives and the shells' host (the System folder for Windows PowerShell).
    windowsLease: (config) => (win && config.stateDir ? { files: win.privateFiles(config.stateDir), fs: (require('./ecd-windows') as typeof import('./ecd-windows')).nodeWindowsFs({ identity: (p) => win.fileIdentity(p) }), shells: (require('./exec-lease-windows') as typeof import('./exec-lease-windows')).nodeShellHost(process.env, () => { try { return (win as WindowsHostExtras).systemDir?.() ?? null; } catch { return null; } }, () => { try { return (win as WindowsHostExtras).programFilesDir?.() ?? null; } catch { return null; } }) } : null),
    loginShell: () => accountLoginShell(),
    capabilities: null,
    // The gated command's scripts, read with the same capped reader as its local verdicts.
    gatedExcerpts: (event, config, profile) => (require('./gated-excerpts') as typeof import('./gated-excerpts')).gatedExcerptsFor(event, profile, { home: config.stateDir ? path.dirname(config.stateDir) : null }),
    // The agent definition report, on the real file system; the home is the state directory's parent.
    agentDefinitions: (event, config, input) => agentDefinitionReportFor(event, { ...input, home: config.stateDir ? path.dirname(config.stateDir) : null }),
    undoCopy: (event, { stateDir, riskIds, workspace, budgetMs }) => {
      if (event.phase !== 'pre' || event.family !== 'shell') return null;
      const ids = riskIds ?? (require('./offline-classifier') as typeof import('./offline-classifier')).classifyOffline({ event, payload: {} }, { home: path.dirname(stateDir) })?.riskIds ?? [];
      return lazyUndoCopy().undoCopyFor({ event, riskIds: ids, stateDir, workspace, budgetMs });
    },
  };
}

/** A state file's name for a runtime's own agent: `<name>.<runtime>` (`bundle.copilot-vscode`); the name itself for the default agent. */
export function runtimeAgentFile(name: string, config: Pick<HookConfig, 'runtimeAgent'>): string {
  return config.runtimeAgent ? `${name}.${config.runtimeAgent}` : name;
}

/** The same for a path whose file has an extension: `logs/hook.ndjson` → `logs/hook.copilot-vscode.ndjson`. */
export function runtimeAgentPath(file: string, config: Pick<HookConfig, 'runtimeAgent'>): string {
  if (!config.runtimeAgent) return file;
  const ext = path.extname(file);
  return path.join(path.dirname(file), `${path.basename(file, ext)}.${config.runtimeAgent}${ext}`);
}

/** A store call that never throws: a failure is the fallback. */
function attemptSafely<T>(fn: () => T, fallback: T): T {
  try { return fn(); } catch { return fallback; }
}

/** An ISO time as wall-clock ms, or null. */
function wallMs(iso: string | null): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Each runtime's adapter factory, on a given capabilities record (a test build's observed-rewrite one, or a test's own).
 * Every runtime `governagents hook` accepts has one; an adapter step adds its runtime here.
 */
const ADAPTER_FACTORIES: Readonly<Record<HookRuntime, (opts: { capabilities: CapabilitiesFile }) => HookAdapterV2>> = {
  'claude-code': createClaudeCodeHooksV2,
  cursor: createCursorHooksV2,
  codex: createCodexHooks,
  'copilot-cli': createCopilotCliHooks,
  'copilot-vscode': createCopilotVscodeHooks,
  'copilot-cloud-agent': createCopilotCloudAgentHooks,
};
const ADAPTERS: Readonly<Record<HookRuntime, HookAdapterV2>> = { 'claude-code': claudeCodeHooksV2, cursor: cursorHooksV2, codex: codexHooks, 'copilot-cli': copilotCliHooks, 'copilot-vscode': copilotVscodeHooks, 'copilot-cloud-agent': copilotCloudAgentHooks };
/** The adapters on one record, for every runtime. */
function adaptersOn(record: CapabilitiesFile): Readonly<Record<HookRuntime, HookAdapterV2>> {
  return Object.fromEntries(HOOK_RUNTIMES.map((r) => [r, ADAPTER_FACTORIES[r]({ capabilities: record })])) as Record<HookRuntime, HookAdapterV2>;
}
/**
 * The input-rewrite fields each runtime's adapter prints on a shell call: what a test build reads as observed.
 * VS Code prints `updatedInput` on its Local harness and Copilot's `modifiedArgs` on its Agent Host.
 */
const INPUT_REWRITE_FIELDS: Readonly<Record<string, readonly string[]>> = { cursor: ['updated_input'], 'copilot-cli': ['modifiedArgs'], 'copilot-vscode': ['updatedInput', 'modifiedArgs'], 'copilot-cloud-agent': ['modifiedArgs'] };

/**
 * The runtime a call is answered and sent as. The repository
 * file `.github/hooks/governagents.json` names `hook copilot-cloud-agent`, and the Copilot user file and `policy.d` name
 * `hook copilot-cli`; VS Code's Local harness reads the repository file and the user file too. So the payload decides
 * (`copilotPayloadRuntime`, never an environment variable): a VS Code Local tool payload goes to VS Code's own adapter and
 * route, `copilot-vscode`. VS Code's Agent Host sends Copilot's payloads, which no field tells from Copilot CLI's, so its
 * calls stay `copilot-cli`. Every other runtime is the one the command names.
 */
export function hookRuntimeFor(invoked: HookRuntime, payload: unknown): HookRuntime {
  const surface = copilotPayloadRuntime(invoked, payload, HOOK_RUNTIMES);
  return isDenyRuntime(surface) ? surface : invoked;
}

/**
 * The capabilities record with every output-rewrite field read as observed (`blocks`). Only a test
 * build uses it (`outputRewriteObserved` in its baked overrides, the spawn tests), so the
 * tests see the rewrite the adapters print once the 0.4 harness records it on the real runtime. A
 * release build reads the committed record, where an unconfirmed field is left out.
 */
export function withObservedOutputRewrites(record: CapabilitiesFile): CapabilitiesFile {
  const copy = structuredClone(record) as unknown as { runtimes?: Record<string, { versions?: Record<string, { outputRewrite?: Record<string, Record<string, { value: string }>> }> }> };
  for (const rt of Object.values(copy.runtimes ?? {})) {
    for (const v of Object.values(rt.versions ?? {})) {
      for (const fields of Object.values(v.outputRewrite ?? {})) for (const obs of Object.values(fields)) obs.value = 'blocks';
    }
  }
  return copy as unknown as CapabilitiesFile;
}

/**
 * The record with every input-rewrite field read as observed: Claude Code's `updatedInput` and Cursor's
 * `updated_input` on the shell surface. Only a test build uses it (`inputRewriteObserved`), so the compiled
 * binary's test sees the lease rewrite it prints once a live capture records the field.
 */
export function withObservedInputRewrites(record: CapabilitiesFile): CapabilitiesFile {
  const copy = structuredClone(record) as unknown as { runtimes?: Record<string, { versions?: Record<string, { inputRewrite?: Record<string, Record<string, unknown>> }> }> };
  const observed = { value: 'blocks', os: null, date: '1970-01-01', reason: 'a test build reads every input rewrite as observed' };
  for (const [runtime, rt] of Object.entries(copy.runtimes ?? {})) {
    for (const v of Object.values(rt.versions ?? {})) v.inputRewrite = { ...(v.inputRewrite ?? {}), shell: Object.fromEntries((INPUT_REWRITE_FIELDS[runtime] ?? ['updatedInput']).map((f) => [f, observed])) };
  }
  return copy as unknown as CapabilitiesFile;
}

type RewriteOverrides = { outputRewriteObserved?: boolean; inputRewriteObserved?: boolean } | null;
const observedRecords = new Map<string, { record: CapabilitiesFile; adapters: Readonly<Record<HookRuntime, HookAdapterV2>> }>();
/** The record this build's adapters print from (and this reads its input rewrites from): the committed one, or a test build's observed-rewrite one. */
function observedFor(overrides: RewriteOverrides): { record: CapabilitiesFile; adapters: Readonly<Record<HookRuntime, HookAdapterV2>> } | null {
  const output = overrides?.outputRewriteObserved === true;
  const input = overrides?.inputRewriteObserved === true;
  if (!output && !input) return null;
  const key = `${output}:${input}`;
  let hit = observedRecords.get(key);
  if (!hit) {
    let record = CAPABILITIES;
    if (output) record = withObservedOutputRewrites(record);
    if (input) record = withObservedInputRewrites(record);
    hit = { record, adapters: adaptersOn(record) };
    observedRecords.set(key, hit);
  }
  return hit;
}
function recordFor(overrides: RewriteOverrides): CapabilitiesFile {
  return observedFor(overrides)?.record ?? CAPABILITIES;
}
/** The adapters this build answers with: the committed record's, or (a test build only) the observed-rewrite record's. */
function adaptersFor(overrides: RewriteOverrides): Readonly<Record<HookRuntime, HookAdapterV2>> {
  return observedFor(overrides)?.adapters ?? ADAPTERS;
}

export interface HookResult {
  exitCode: 0 | 2;
  stdout: string;
  stderr: string;
  reason: string;
}

interface Answer {
  out: HookOutput;
  reason: string;
  /** Lines added to stderr when the answer exits 0 (a deny's stderr stays its one reason line). */
  notes?: string[];
}

/** The decision shape for an answer the hook makes itself. */
function ownDecision(outcome: HookDecisionV2['outcome'], reason: string, extra: Partial<HookDecisionV2> = {}): HookDecisionV2 {
  return { outcome, reason, decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, ...extra };
}

/**
 * The answer for a frozen agent whose signing key was cancelled (401 `agent-frozen`): the refusal, and `stopAgent` for
 * the runtimes whose adapter can end the agent's turn (Claude Code).
 */
function frozenAnswer(adapter: HookAdapterV2, reason: string, event: HookEventV2): Answer {
  return { out: adapter.toOutput(ownDecision('deny', reason, { stopAgent: true }), event), reason };
}

export function approvedAllowReason(approvalId: string): string {
  return `Govern Agents: approved by a person (approval ${approvalId})`;
}

/**
 * Print an allow. After a person approved this exact call (`approvedBy`), the
 * runtime's allow is printed whatever the tenant's auto-approve setting: the adapter prints Claude Code's allow only when the decision's
 * `autoApprove` is true, so it is set here for that reason alone. Otherwise
 * holds: Claude Code's allow only when the header and the body's
 * `autoApprove` agree; nothing printed means Claude Code's own permission flow
 * decides. Either way Claude Code's allow needs `trusted` (`allowTrusted`):
 * an unpinned hook prints nothing and notes why.
 */
function allowAnswer(adapter: HookAdapterV2, d: HookDecisionV2, event: HookEventV2, opts: { autoApproveHeader: boolean; approvedBy: string | null; trusted: boolean }): Answer {
  // Only Claude Code's own allow skips a prompt; Cursor's (and an imported Claude-format hook's in Cursor) is always printed.
  const claudeAllow = event.runtime === 'claude-code' && event.hookSource !== 'claude-import';
  if (opts.approvedBy) {
    const reason = approvedAllowReason(opts.approvedBy);
    return { out: adapter.toOutput({ ...d, outcome: 'allow', reason, autoApprove: opts.trusted }, event), reason, notes: claudeAllow && !opts.trusted ? [UNPINNED_NOTE] : [] };
  }
  const wanted = d.autoApprove === true && opts.autoApproveHeader;
  return { out: adapter.toOutput({ ...d, autoApprove: wanted && opts.trusted }, event), reason: d.reason, notes: claudeAllow && wanted && !opts.trusted ? [UNPINNED_NOTE] : [] };
}

/**
 * The answer when the first POST cannot reach the control plane (a
 * `transport` failure only; an HTTP reply never comes here): offline mode's
 * decision from the signed bundle (`./offline.ts`) and the embedded
 * classifier. An offline allow prints the runtime's plain allow (for
 * Claude Code, nothing: its own permission flow decides).
 */
function offlineAnswer(adapter: HookAdapterV2, event: HookEventV2, transportReason: string, verdict: OfflineVerdict): Answer {
  if (verdict.allow) {
    const reason = `${transportReason}; offline mode allows this call: ${verdict.reason}`;
    return { out: adapter.toOutput(ownDecision('allow', reason, { autoApprove: false }), event), reason };
  }
  const reason = `${transportReason}; offline mode denies this call: ${verdict.reason}`;
  return { out: adapter.refusal(reason, event), reason };
}

/** The event with nothing of its input or output (what the offline log keeps when no minimised form reads back). */
function withoutArguments(event: HookEventV2): HookEventV2 {
  const { response: _response, ...rest } = event;
  return { ...rest, args: {}, rawInput: null };
}

/**
 * The answer for a post event (the tool already ran) when the control plane
 * cannot be reached: nothing to decide, so it is recorded in the offline log
 * (`event.recorded`) and answered with the runtime's non-blocking
 * output, as the control plane answers it online. Events Govern Agents does not
 * govern (phase `other`) are answered the same way and not logged, as online.
 */
async function offlineRecorded(adapter: HookAdapterV2, event: HookEventV2, transportReason: string, log: OfflineLog | null, held: () => HeldBundle, logged: HookEventV2 = event, updatedOutput: unknown = undefined, sequence: () => HookSequence | null = () => null): Promise<Answer> {
  let recorded = false;
  if (event.phase === 'post') { try { recorded = (await recordOfflineEvent(log, { event: logged, held: held(), transportReason, sequence: sequence() })).ok; } catch { recorded = false; } }
  const reason = `${transportReason}; offline mode ${event.phase === 'post' ? (recorded ? 'recorded this event (the tool already ran)' : 'could not record this event (the tool already ran)') : 'does not govern this event'}`;
  // The output is scrubbed offline too (the runtime's rewrite field, where it has one).
  return { out: adapter.toOutput(ownDecision('allow', reason, { autoApprove: false, ...(updatedOutput !== undefined ? { updatedOutput } : {}) }), event), reason, notes: [reason] };
}

/** Mutable state the deadline reads: what to print if the hook's own deadline passes now. */
interface DeadlineState {
  onDeadline: () => Answer;
  /** Work that may finish after the answer is ready (the offline-log upload); awaited briefly, never past the deadline. */
  background: Array<Promise<unknown>>;
  /** Lines for stderr when the answer exits 0 (an offline bundle the hook refused, for example). */
  notes: string[];
  /** Moves the deadline earlier (never later), when the payload shows the runtime kills the hook sooner than `--timeout` says. */
  shorten: (answerAt: number) => void;
}

/** Wait for `work` at most `ms` (nothing when `ms` <= 0). Never rejects. */
async function settleWithin(work: ReadonlyArray<Promise<unknown>>, ms: number, io: HookIo): Promise<void> {
  if (work.length === 0 || ms <= 0) return;
  let cancel: () => void = () => {};
  const timeout = new Promise<void>((resolve) => { cancel = io.setTimer(resolve, ms); });
  await Promise.race([Promise.allSettled(work), timeout]);
  cancel();
}

/** The hook, without the process: parse, read stdin, decide (waiting if asked), answer once by the deadline. */
export async function runHook(args: readonly string[], io: HookIo, deps: Partial<HookDeps> = {}): Promise<HookResult> {
  const parsed = parseHookArgs(args);
  const answerAt = parsed.ok ? answerDeadlineMs(parsed.timeoutSeconds) : INVALID_ARGS_READ_MS;
  const fallback = (reason: string): Answer => ({ out: denyRecipe(parsed.runtime, reason), reason });
  const state: DeadlineState = { onDeadline: () => fallback(parsed.ok ? DEADLINE_REASON : parsed.reason), background: [], notes: [], shorten: () => {} };
  let cancel: () => void = () => {};
  let deadlineAt = answerAt;
  const deadline = new Promise<null>((resolve) => {
    cancel = io.setTimer(() => resolve(null), Math.max(0, answerAt - io.now()));
    // `decide` may learn from the payload that the runtime kills the hook sooner (`vscodeCopilotFormatTimeoutCap`).
    state.shorten = (at) => {
      if (at >= deadlineAt) return;
      deadlineAt = at;
      cancel();
      cancel = io.setTimer(() => resolve(null), Math.max(0, at - io.now()));
    };
  });
  // The Windows platform layer is loaded first (null, at once, on macOS and Linux).
  const work = loadHostPlatform()
    .then((host) => decide(parsed, io, { ...defaultDeps(io, host), ...deps }, answerAt, state))
    .catch((): Answer => fallback(INTERNAL_ERROR_REASON));
  const answer = (await Promise.race([work, deadline])) ?? state.onDeadline();
  cancel();
  // A deny's stderr is its one reason line (the §3 recipe); notes go only with an answer that exits 0.
  const lines = [answer.out.stderr, ...(answer.out.exitCode === 0 ? [...(answer.notes ?? []), ...state.notes] : [])].filter((l) => l);
  const stderr = lines.length ? `${[...new Set(lines)].join('\n')}\n` : '';
  await io.write(answer.out.stdout, stderr);
  // An offline-log upload still running gets a moment to finish after the answer is written, never past the deadline.
  await settleWithin(state.background, Math.min(UPLOAD_SETTLE_MS, deadlineAt - ANSWER_RESERVE_MS - io.now()), io);
  return { exitCode: answer.out.exitCode, stdout: answer.out.stdout, stderr, reason: answer.reason };
}

/**
 * The SessionStart heartbeat (`./heartbeat.ts`), signed with the runtime's agent key, one attempt within
 * `HEARTBEAT_BUDGET_MS`. Null when there is nothing to sign with or no CA to trust (the session start is answered
 * all the same). Never throws, and the promise never rejects.
 */
function startHeartbeat(config: HookConfig, runtime: HookRuntime, io: HookIo, deps: HookDeps, answerAt: number, labels: HeartbeatLabels = {}): Promise<unknown> | null {
  try {
    const key = deps.readKey(config.keyPath);
    if (!key.ok) return null;
    let extraCa: string[] = [];
    if (config.caFile) {
      const ca = deps.readCa(config.caFile);
      if (!ca.ok) return null;
      extraCa = ca.certificates;
    }
    const transport = createTransport({ config, runtime, privateKeyPem: key.pem, invocationId: deps.invocationId(), now: () => io.now(), ...(deps.fetch ? { fetch: deps.fetch } : {}), proxy: config.proxy ?? null, extraCa, sleep: deps.sleep });
    const deadlineAt = Math.min(answerAt - ANSWER_RESERVE_MS, io.now() + HEARTBEAT_BUDGET_MS);
    return currentHookVersion().then((version) => transport.heartbeat(JSON.stringify(heartbeatBody(runtime, config, version, labels)), { deadlineAt })).catch(() => null);
  } catch {
    return null;
  }
}

async function decide(parsed: HookArgs, io: HookIo, deps: HookDeps, answerAt: number, state: DeadlineState): Promise<Answer> {
  const read = await io.readStdin().then((text) => ({ ok: true as const, text }), () => ({ ok: false as const }));
  if (!parsed.ok) return { out: denyRecipe(parsed.runtime, parsed.reason), reason: parsed.reason };
  if (!read.ok) return { out: denyRecipe(parsed.runtime, READ_ERROR_REASON), reason: READ_ERROR_REASON };
  const { runtime: invoked } = parsed;
  let { timeoutSeconds } = parsed;
  // A record given in the deps (tests) is read by the adapters and by the input-rewrite check alike.
  const record = deps.capabilities ?? recordFor(buildTestOverrides());
  const adapterOf = (r: HookRuntime): HookAdapterV2 => (deps.capabilities ? ADAPTER_FACTORIES[r]({ capabilities: record }) : adaptersFor(buildTestOverrides())[r]);
  let adapter = adapterOf(invoked);
  const refuse = (reason: string, event?: HookEventV2): Answer => ({ out: adapter.refusal(reason, event), reason });

  let payload: unknown;
  try { payload = JSON.parse(read.text); } catch { return refuse(UNREADABLE_PAYLOAD_REASON); }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return refuse(UNREADABLE_PAYLOAD_REASON);
  // A call from VS Code's Local harness through the repository file or the Copilot user file is answered and sent as VS Code's.
  const runtime = hookRuntimeFor(invoked, payload);
  if (runtime !== invoked) adapter = adapterOf(runtime);
  // Those files are in Copilot's format (`timeoutSec: 600`), and nothing records that VS Code's Local
  // harness honours `timeoutSec` (capabilities.json copilot-vscode findings.copilot-format-timeoutsec). If it does not, it
  // kills the hook at its own default and lets the call proceed, so until it is recorded as honoured the hook answers by
  // that default instead: the wait ends at default − 10 s (20 s) and a gated call is denied with the pending line.
  const vscodeCap = runtime === 'copilot-vscode' && invoked !== runtime ? vscodeCopilotFormatTimeoutCap(record) : null;
  if (vscodeCap !== null && vscodeCap < timeoutSeconds) {
    timeoutSeconds = vscodeCap;
    answerAt = Math.min(answerAt, answerDeadlineMs(vscodeCap));
    state.shorten(answerAt);
  }
  let event = adapter.toEvent(payload);
  if (!event) return refuse(UNREADABLE_PAYLOAD_REASON);
  if (event.phase === 'post' && event.family === 'shell' && typeof event.rawInput === 'string') {
    event = eventBeforeLease(event);
    const p = payload as Record<string, unknown>;
    for (const key of ['tool_input', 'toolArgs']) {
      const value = p[key];
      if (value && typeof value === 'object' && !Array.isArray(value)) p[key] = { ...value, command: event.rawInput };
      else if (typeof value === 'string') {
        try { p[key] = JSON.stringify({ ...JSON.parse(value), command: event.rawInput }); } catch { return refuse(UNREADABLE_PAYLOAD_REASON); }
      }
    }
    if (typeof p.command === 'string') p.command = event.rawInput;
  }
  state.onDeadline = () => refuse(NO_ANSWER_REASON, event);

  const loaded = deps.loadConfig();
  // Local mode (`governagents init --local`): no workspace, so the call is decided on this machine and nothing is sent.
  if (!loaded.ok && loaded.local) {
    const local = loaded.local;
    // Loaded only here, so a hook with a workspace starts as fast as before.
    const { appendLocalLog, decideLocal, homeOfStateDir } = require('./local-mode') as typeof import('./local-mode');
    const home = homeOfStateDir(local.stateDir);
    return decideLocal(adapter, event, payload as Record<string, unknown>, local, {
      classify: (input) => (require('./offline-classifier') as typeof import('./offline-classifier')).classifyOffline(input, { home }),
      log: (line) => appendLocalLog(local.stateDir, line),
      now: () => deps.wallNow(),
      undoCopy: (riskIds) => deps.undoCopy(event, { stateDir: local.stateDir, riskIds, workspace: null, budgetMs: (answerAt - io.now()) / 2 }),
    });
  }
  if (!loaded.ok) return refuse(loaded.reason, event);
  // An untrusted Windows machine config that was ignored is said on stderr (with an answer that exits 0).
  if (loaded.notes) state.notes.push(...loaded.notes);
  // Signed as the runtime's own agent when the config names one (a VS Code call from the Copilot user file uses the
  // copilot-vscode agent's key), else as the agent of the runtime the hook was invoked as (the copilot-cli agent for that
  // file), else as the config's agent.
  const config: HookConfig = configForRuntime(loaded.config, runtime, invoked);
  if ((event.phase === 'pre' || event.phase === 'session-start') && deps.recordSession) {
    try { await deps.recordSession(event.sessionId, runtime); }
    catch { state.notes.push('Govern Agents: daemon session registration failed; credential helpers will refuse without a live session (run governagents doctor).'); }
  }

  // SessionStart: no decision to ask for; tell the model how waits work.
  if (event.phase === 'session-start') {
    // And tell the control plane the hook is live. Sent now, awaited only after the answer is written, and its
    // outcome never changes the answer (`./heartbeat.ts`).
    // With the command's --installed-by label and the runtime the payload detection resolved (`payloadRuntime`).
    const beat = startHeartbeat(config, runtime, io, deps, answerAt, { installedBy: parsed.installedBy ?? null, payloadRuntime: runtime });
    if (beat) state.background.push(beat);
    return { out: adapter.toOutput(ownDecision('allow', 'Govern Agents: session start', { additionalContext: SESSION_START_CONTEXT }), event), reason: 'session start' };
  }

  const key = deps.readKey(config.keyPath);
  if (!key.ok) return refuse(key.reason, event);
  let extraCa: string[] = [];
  if (config.caFile) {
    const ca = deps.readCa(config.caFile);
    if (!ca.ok) return refuse(ca.reason, event);
    extraCa = ca.certificates;
  }
  // The offline bundle this hook holds; refreshed from any reply, used only when the control plane cannot be reached.
  const offline = createOfflineSession({ store: deps.bundleStore(config), config, privateKeyPem: key.pem, now: () => deps.wallNow(), classifier: deps.offlineClassifier(config), floor: config.offline ?? null });
  // A detector catalog older than the signed bundle requires sends nothing.
  const stale = catalogProblem(offline.held());
  if (stale) return refuse(stale, event);

  const invocationId = deps.invocationId();
  // The record's number, taken once, when the record is first sent or logged offline (never for an event
  // that is neither: a session start, an event offline mode does not govern, a call refused before it is sent).
  let numbered: HookSequence | null | undefined;
  const sequenceOf = (): HookSequence | null => {
    if (numbered !== undefined) return numbered;
    numbered = null;
    if (event.phase !== 'pre' && event.phase !== 'post' && event.phase !== 'prompt') return null;
    try { numbered = deps.sequenceStore?.(config)?.take() ?? null; } catch { numbered = null; }
    return numbered;
  };
  const transport = createTransport({ config, runtime, privateKeyPem: key.pem, invocationId, now: () => io.now(), ...(deps.fetch ? { fetch: deps.fetch } : {}), proxy: config.proxy ?? null, extraCa, sleep: deps.sleep, sequence: sequenceOf });
  const requestDeadline = answerAt - ANSWER_RESERVE_MS;
  const trusted = allowTrusted(config, deps.pin);
  // Every offline decision is appended to the offline log before it is printed, and uploaded after the next successful call.
  const offlineLog = deps.offlineLog(config, () => deps.wallNow());
  /** The control plane is unreachable before anything was decided: offline mode, with `logged` (the event as it would have been sent) in the offline log. */
  /** The secret detectors for offline mode's scan: the built-in ones, plus the tenant's once the local profile is resolved. */
  let scanDetectors: readonly Detector[] | undefined;
  /** The local profile's agent-definition writes setting, which offline reasons name when no verified bundle does. */
  let profileAgentDefinitions: NonNullable<LocalProfile['agentDefinitions']>['mode'] | undefined;
  /** The scrubbed output for the runtime's rewrite field; set once the post event was scrubbed with the local profile. */
  let updatedOutput: unknown;
  let outputScrubbed = false;
  // The account's home directory as the hook sees it (the state directory's parent), and its other spellings.
  const home = config.stateDir ? path.dirname(config.stateDir) : null;
  const homes = homeSpellings(home);
  const goOffline = async (transportReason: string, asSent: HookEventV2): Promise<Answer> => {
    // What the offline log keeps, and uploads on the next successful call, names home only as `~`.
    const logged: HookEventV2 = { ...asSent, cwd: tildeValue(asSent.cwd, homes) as string, args: tildeValue(asSent.args, homes) as Record<string, unknown> };
    // The tool already ran (or Govern Agents does not govern the event): nothing to decide offline.
    if (event.phase === 'post' || event.phase === 'other') {
      // Without the local profile yet, the output is scrubbed with the built-in detectors and the default actions.
      if (event.phase === 'post' && !outputScrubbed) { const m = minimisePostEvent(payload as Record<string, unknown>, event, null); if (m.ok) updatedOutput = m.updatedOutput; }
      return offlineRecorded(adapter, event, transportReason, offlineLog, () => offline.held(), logged, updatedOutput, event.phase === 'post' ? sequenceOf : () => null);
    }
    // The classifier scans the payload as received, with the tenant's detectors once the local profile is known.
    const verdict = await recordOfflineDecision(offlineLog, { event: logged, verdict: offline.decide(event, { payload: payload as Record<string, unknown>, ...(scanDetectors ? { detectors: scanDetectors } : {}), ...(profileAgentDefinitions ? { profileAgentDefinitions } : {}) }), held: offline.held(), transportReason, sequence: sequenceOf() });
    return offlineAnswer(adapter, event, transportReason, verdict);
  };

  // The local profile (fingerprint key, tenant detectors), then the scan; nothing about the event is sent before both succeed.
  const held = offline.held();
  const claims = held.state === 'valid' || held.state === 'stale' ? held.claims : null;
  // A v2 bundle's agent-definition writes setting too, so a bundle issued after the profile that names another one refetches it.
  const bundleClaim = bundleProfileClaim(claims);
  const profile = await resolveLocalProfile({
    store: deps.localProfileStore(config),
    expect: { tenant: config.tenant, agentId: config.agentId },
    nowMs: deps.wallNow(),
    bundle: bundleClaim,
    fetch: (retry) => transport.localProfile(retry
      ? { deadlineAt: requestDeadline }
      : { deadlineAt: Math.min(requestDeadline, io.now() + Math.min(PROFILE_REFRESH_BUDGET_MS, (requestDeadline - io.now()) / 2)), retry: false }),
  });
  if (!profile.ok) {
    if (profile.frozen && event.phase !== 'post') return frozenAnswer(adapter, profile.reason, event);
    if (!profile.transport) return refuse(profile.reason, event);
    // Without a profile the offline log still keeps only the allowlisted fields, file contents as their
    // hash and size, home as `~` (it is uploaded on the next successful call); review: no prompt text and
    // no tool output. An event with no allowlist entry is refused, as online.
    const cut = minimiseWithoutProfile(payload as Record<string, unknown>, event, { runtime, home, homes });
    if (!cut.ok) return refuse(cut.reason, event);
    return goOffline(profile.reason, offlineEventWithoutProfile(adapter.toEvent(cut.payload) ?? withoutArguments(event)));
  }
  if (profile.note) state.notes.push(profile.note);
  profileAgentDefinitions = profile.profile.agentDefinitions?.mode;
  // Without a verified bundle, the profile says which catalog the control plane uses.
  const behind = profileCatalogProblem(held, profile.profile);
  if (behind) return refuse(behind, event);
  // P25: a catalog behind the control plane's that it still accepts goes on, with a warning on stderr.
  const lagging = catalogBehindNote(profile.profile);
  if (lagging) state.notes.push(lagging);
  const compiledDetectors = profileDetectors(profile.profile);
  if (compiledDetectors.ok) scanDetectors = compiledDetectors.detectors;
  // A post event's output is scrubbed here and never sent: the runtime gets the redacted output, the control plane its classes, fingerprints and hash.
  const post = minimisePostEvent(payload as Record<string, unknown>, event, profile.profile);
  if (!post.ok) return refuse(post.reason, event);
  if (event.phase === 'post' && deps.scanOutput) {
    try {
      const text = leaseScanText(payload as Record<string, unknown>, event);
      if (text !== null) {
        const leakedLeaseIds = await deps.scanOutput(text);
        if (leakedLeaseIds.length && post.scrub) {
          const summary = post.payload.swayantra_output;
          if (summary && typeof summary === 'object' && !Array.isArray(summary)) post.payload.swayantra_output = { ...summary, leakedLeaseIds };
        }
      }
    } catch { state.notes.push('Govern Agents: credential leak scan unavailable; completion still requests lease release; run governagents doctor.'); }
  }
  outputScrubbed = true;
  updatedOutput = post.updatedOutput;
  // A failure's error text is sent only as a hash, so how the run ended (a timeout, a kill, a plain failure) is read here
  // and sent as one word. The word is this hook's own: one already in the payload is replaced.
  const postResult = event.phase === 'post' ? postResultOf(event) : 'done';
  if (postResult !== 'done') post.payload = { ...post.payload, [WIRE_POST_RESULT_FIELD]: postResult };
  // Review of 2b.3: the tool already ran, so a refusal from here on (an HTTP error, a local failure, the deadline) cannot
  // undo it; the runtime still gets the redacted output, as offline mode gives it, with the reason on stderr. A post
  // event with nothing redacted, and every other phase, gets the refusal as before.
  const postRefuse = (reason: string): Answer =>
    event.phase === 'post' && updatedOutput !== undefined
      ? { out: adapter.toOutput(ownDecision('allow', reason, { autoApprove: false, updatedOutput }), event), reason, notes: [reason] }
      : refuse(reason, event);
  /** Review of 2b.3: a post event's deny or wait carries the redacted output too, for a runtime whose adapter prints it there. */
  const withScrub = (d: HookDecisionV2): HookDecisionV2 => (event.phase === 'post' && updatedOutput !== undefined ? { ...d, updatedOutput } : d);
  state.onDeadline = () => postRefuse(NO_ANSWER_REASON);
  // Only the fields the runtime's allowlist names for this event, file contents as summaries (SHA-256, size,
  // fingerprints, redacted excerpts), before the scan, so the scan limit applies only to what is still sent as text.
  const wire = buildWirePayload(post.payload, event, { runtime, profile: profile.profile, home, carry: [...(post.scrub ? ['swayantra_output'] : []), ...(postResult !== 'done' ? [WIRE_POST_RESULT_FIELD] : [])] });
  if (!wire.ok) return postRefuse(wire.reason);
  // A shell command's words are checked for a secret the shell assembles from quoted pieces.
  const shellCommand = event.family === 'shell' ? (typeof event.rawInput === 'string' || Array.isArray(event.rawInput) ? (event.rawInput as string | string[]) : typeof event.args?.command === 'string' ? event.args.command : null) : null;
  const scan = deps.localScan(wire.payload, profile.profile, { shellCommand, prescanned: wire.prescanned, detectorPlanPrepared: true });
  if (!scan.ok) return postRefuse(scan.reason);
  // The scan covers the whole event, the file contents the wire build summarised included (their detector pass and
  // plan); `wire-ms` is the whole wire build (hashes and summaries too), reported beside it.
  if (buildTestOverrides()?.scanTimings === true) state.notes.push(`governagents hook: local-scan prepare-ms=${(scan.timings.prepareMs + wire.timings.prepareMs).toFixed(3)} scan-ms=${(scan.timings.scanMs + wire.timings.scanMs).toFixed(3)} replaced=${scan.replaced + wire.replaced} wire-ms=${wire.timings.totalMs.toFixed(3)}`);
  // What the laptop knows that the server cannot see (workspace, branch, local verdicts); they only add.
  // A prompt goes as its fingerprint tokens (a redacted excerpt only when blocked and the tenant opted in).
  const minimised = minimisePromptEvent(scan.payload, payload as Record<string, unknown>, event, profile.profile);
  // The local context is read from files on the laptop (a branch name is whatever the repository says): scanned like
  // the payload before it is merged, so a secret it carried leaves as its fingerprint token too.
  const rawContext = deps.localContext(event, config, profile.profile);
  const context = scannedLocalContext(rawContext, profile.profile, deps.localScan);
  if (!context.ok) return postRefuse(context.reason);
  // After the scan, an agent definition write's secret-free text, the file it replaces and its link
  // facts, and the escalation as a local verdict when anything needs a person. A file call whose report cannot be built escalates.
  const fileCall = event.phase !== 'post' && (event.family === 'file.write' || event.family === 'file.delete');
  // A verified bundle issued after the profile that says `block` stops the attachment, even if the refetch failed.
  const definitions = attemptSafely(() => deps.agentDefinitions(event, config, { profile: profileUnderBundle(profile.profile, bundleClaim), wirePayload: wire.payload, workspaceRoot: typeof rawContext.workspace_root === 'string' ? rawContext.workspace_root : null }), fileCall ? { entries: [], escalate: true, reasons: ['the report could not be built'] } : null);
  // How this run was started, as a label (`./run-report.ts`); never a decision input.
  if (parsed.runLabelNote) state.notes.push(parsed.runLabelNote);
  // The `--run-env` word's signals, under any the hook's own environment carries (an admin's names after `-i`).
  const runReport = attemptSafely(() => runReportFor(parsed.runEnv ? { ...parsed.runEnv, ...deps.hookEnv } : deps.hookEnv, parsed.runLabel ?? null), null);
  const withoutEcd = withLocalContext(minimised, withRunReport(withAgentDefinitionReport(context.context, definitions), runReport));
  // The execution-context digest, its card values and unresolved names scanned like the payload.
  // A post event of a wrapped call is digested over the command as the model wrote it, as its pre event was.
  const ecdEvent = event.phase === 'post' ? eventBeforeLease(event) : event;
  // Before a command that can lose files: save a copy of the project and report it with the call, so the person who
  // decides knows whether it can be undone. Nothing about the answer depends on it. Scanned like everything else sent.
  let undo: WireUndoCopy | null = null;
  const saveUndoCopy = (): void => {
    if (event.phase !== 'pre' || !config.stateDir) return;
    const stateDir = config.stateDir;
    const r = attemptSafely(() => deps.undoCopy(event, { stateDir, riskIds: null, workspace: profile.profile.undo ?? null, budgetMs: (requestDeadline - io.now()) / 2 }), null);
    if (!r) return;
    const { undoCopySays, withUndoReport } = lazyUndoCopy();
    undo = scannedLocalContext(withUndoReport({}, r), profile.profile, deps.localScan).ok ? r : null;
    state.notes.push(`Govern Agents: ${undoCopySays(r)}`);
  };
  saveUndoCopy();
  const ecdBody = (): { ok: true; body: Record<string, unknown>; ecd: ExecutionContextDigest | null } | { ok: false; reason: string } => {
    const ecd = scannedEcd(deps.executionContext(ecdEvent, config), profile.profile, deps.localScan);
    // The working directory relative to the workspace root, home as `~` in what the hook adds.
    return ecd.ok ? { ok: true, body: minimiseLocation(withExecutionContext(undo ? lazyUndoCopy().withUndoReport(withoutEcd, undo) : withoutEcd, ecd.ecd), home, homes), ecd: ecd.ecd } : ecd;
  };
  const firstBody = ecdBody();
  if (!firstBody.ok) return postRefuse(firstBody.reason);
  const body = firstBody.body;
  // What the offline log keeps: the event as sent (its allowlisted fields), secrets as tokens, no output or prompt text.
  // Never the event as received; an adapter that cannot read its own minimised body leaves the arguments out.
  const sent = adapter.toEvent(body) ?? withoutArguments(event);
  const bundleSeq = (): number | null => { try { return offline.seqToSend(); } catch { return null; } };
  const refresh = (token: string | undefined): void => {
    try {
      const r = offline.accept(token);
      // The note names the bundle offline mode keeps.
      if (r && !r.stored && r.refused) state.notes.push(refusedBundleNote(r.reason, offline.held(), config.path));
    } catch { /* a refresh never changes the online answer */ }
  };
  // A pre event reuses the attempt this command left unused (its approved reply was lost): the first POST names
  // the approval and the attempt, and the server replays the recorded reply. A post event names the attempt that printed
  // allow for its tool use, so the server pairs it with the consumed decision and closes the replay window.
  const attempts = event.phase === 'pre' || event.phase === 'post' ? attemptSafely(() => deps.attemptStore(config), null) : null;
  const commandKey = event.phase === 'pre' && attempts ? attemptSafely(() => attemptKey(event, config), null) : null;
  const claim = (): AttemptClaim => ({ by: invocationId, pid: process.pid, until: Math.ceil(deps.wallNow() + Math.max(0, answerAt - io.now()) + CLAIM_SLACK_MS) });
  const release = (a: HookAttempt | null, retire: boolean): void => { if (a && attempts) attemptSafely(() => attempts.release(a.id, invocationId, { retire }, deps.wallNow()), undefined); };
  const markUsed = (a: HookAttempt): boolean => (attempts ? attemptSafely(() => attempts.markUsed(a.id, deps.wallNow(), event.toolUseId), false) : false);
  // The exec-wrapper rewrite (`./exec-lease.ts`), for an allow that follows a person's approval.
  const leaseHost: ExecLeaseHost = {
    self: deps.execSelf,
    loginShell: () => deps.loginShell(),
    capabilities: record,
    stateDir: config.stateDir ?? null,
    agentId: config.agentId,
    home: config.stateDir ? path.dirname(config.stateDir) : null,
    ...(typeof process.getuid === 'function' ? { uid: process.getuid() } : {}),
    env: deps.hookEnv,
    nowMs: () => deps.wallNow(),
    ...(() => { const w = deps.windowsLease?.(config) ?? null; return w ? { windows: w } : {}; })(),
  };
  /**
   * The allow for decision `d`, which used an approval: through the wrapper when the call needs it (`plan`, made before
   * the approval was used where it could be), then the attempt marked used before anything is printed. A
   * lease that cannot be kept, or a rewrite the adapter did not print, is a deny; the attempt is kept, so a re-run
   * recovers the reply.
   */
  /**
   * On Windows, an allow that carries broker leases (7.2.1) and no rewrite of its own gets the nonce in the
   * form of the shell the tool runs in (`windowsBrokerLeaseRewrite`); the adapters then print it as the runtime's
   * rewrite. A command the form cannot carry is a deny with the reason. Elsewhere, and with no lease, `d` as is.
   */
  const windowsLeased = (d: HookDecisionV2): { ok: true; decision: HookDecisionV2 } | { ok: false; reason: string } => {
    if (!deps.windowsBrokerShell || !d.leases?.length || d.updatedInput || event.phase !== 'pre' || event.family !== 'shell' || typeof event.rawInput !== 'string') return { ok: true, decision: d };
    const r = (require('./exec-lease-windows') as typeof import('./exec-lease-windows')).windowsBrokerLeaseRewrite(event.rawInput, d.leases, deps.windowsBrokerShell(event));
    return r.ok ? { ok: true, decision: { ...d, updatedInput: { ...event.args, command: r.command } } } : r;
  };
  const approvedAllow = (d: HookDecisionV2, opts: { approvedBy: string | null; header: boolean; ecd: ExecutionContextDigest | null; attempt: HookAttempt | null; plan?: LeasePlan }): Answer => {
    const plan = opts.plan ?? planExecLease(event, payload, opts.ecd, leaseHost);
    if (plan.kind === 'refuse') { release(opts.attempt, false); return refuse(plan.reason, event); }
    let lease: { dir: string; nonce: string } | null = null;
    let allowed = d;
    if (plan.kind === 'ready' && opts.ecd) {
      const issued = issueExecLease(plan, { event, decision: d, ecd: opts.ecd, host: leaseHost });
      if (!issued.ok) { release(opts.attempt, false); return refuse(issued.reason, event); }
      lease = { dir: plan.dir, nonce: issued.nonce };
      allowed = { ...d, updatedInput: issued.updatedInput };
    } else {
      const w = windowsLeased(d);
      if (!w.ok) { release(opts.attempt, false); return refuse(w.reason, event); }
      allowed = w.decision;
    }
    const answer = allowAnswer(adapter, allowed, event, { autoApproveHeader: opts.header, approvedBy: opts.approvedBy, trusted });
    if (lease && !answer.out.stdout.includes(lease.nonce)) { dropLease(lease.dir, lease.nonce); release(opts.attempt, false); return refuse(REWRITE_NOT_PRINTED_REASON, event); }
    if (opts.attempt && !markUsed(opts.attempt)) { if (lease) dropLease(lease.dir, lease.nonce); release(opts.attempt, false); return deny(ATTEMPT_NOT_RECORDED_REASON, d); }
    return answer;
  };
  const reused = commandKey && attempts ? attemptSafely(() => attempts.reuse(commandKey, claim(), deps.wallNow()), null) : null;
  const postAttempt = event.phase === 'post' && attempts && event.toolUseId ? attemptSafely(() => attempts.usedFor(event.toolUseId!, deps.wallNow()), null) : null;
  const named = reused ?? postAttempt;
  const first = await transport.postEvent(body, { approvalId: named?.approvalId ?? null, attemptId: named?.id ?? null, deadlineAt: requestDeadline, bundleSeq: bundleSeq() });
  if (!first.ok) {
    release(reused, false);
    if (first.failure.class === 'http' && first.failure.frozen && event.phase !== 'post') return frozenAnswer(adapter, first.failure.reason, event);
    if (first.failure.class !== 'transport') return postRefuse(first.failure.reason);
    return goOffline(first.failure.reason, sent);
  }
  refresh(first.decision.bundle);
  if (offlineLog) state.background.push(offlineLog.uploadPending({ privateKeyPem: key.pem, upload: (b) => transport.uploadOfflineLog(b, { deadlineAt: requestDeadline }) }));

  let decision = first.decision;
  let autoApproveHeader = first.autoApproveHeader;
  /** The attempt the last POST carried; an allow that used its approval is a person's approval of this call. */
  let sentWith: HookAttempt | null = reused;
  /** The approvals this invocation uploaded its gated excerpts for. */
  const excerptsSent = new Set<string>();
  const presentRemediation = (reason: string, d: HookDecisionV2) => {
    if (!d.remediation) return reason;
    const guidance = formatRemediation(d.remediation);
    return guidance && !reason.includes(guidance) ? `${reason}\n${guidance}` : reason;
  };
  const deny = (reason: string, from: HookDecisionV2 = decision): Answer => {
    const presented = presentRemediation(reason, from);
    return { out: adapter.toOutput(withScrub({ ...from, outcome: 'deny', reason: presented }), event), reason: presented };
  };
  for (let round = 0; ; round += 1) {
    switch (decision.outcome) {
      case 'allow':
        // The approval this attempt holds was used for this call (a recovered reply, or an approval used on the
        // first POST): marked used before it is printed, so a later run of the command is gated again.
        if (sentWith && decision.approvalId?.toLowerCase() === sentWith.approvalId) {
          // Through the wrapper when the call needs it (the lease before the attempt is marked used).
          return approvedAllow(decision, { approvedBy: sentWith.approvalId, header: autoApproveHeader, ecd: firstBody.ecd, attempt: sentWith });
        }
        release(sentWith, false);
        // An allow that used an approval without an attempt (no attempt store) goes through the wrapper too.
        if (decision.approvalId && event.phase === 'pre') return approvedAllow(decision, { approvedBy: null, header: autoApproveHeader, ecd: firstBody.ecd, attempt: null });
        // A post event's allow carries the scrubbed output for the runtime's rewrite field.
        if (updatedOutput !== undefined) return allowAnswer(adapter, { ...decision, updatedOutput }, event, { autoApproveHeader, approvedBy: null, trusted });
        {
          // A broker lease's nonce in the Windows shell's form (macOS and Linux: the adapters' POSIX rewrite).
          const w = windowsLeased(decision);
          if (!w.ok) return deny(w.reason);
          return allowAnswer(adapter, w.decision, event, { autoApproveHeader, approvedBy: null, trusted });
        }
      case 'deny':
      case 'ask':
        // A final answer: the attempt's approval cannot run this command any more.
        release(sentWith, true);
        const presented = decision.outcome === 'deny' ? presentRemediation(decision.reason, decision) : undo ? lazyUndoCopy().withUndoWords(decision.reason, undo) : decision.reason;
        return { out: adapter.toOutput(withScrub({ ...decision, reason: presented }), event), reason: presented };
      case 'wait':
        break;
    }
    if (round >= MAX_WAIT_ROUNDS) { release(sentWith, false); return deny(TOO_MANY_ROUNDS_REASON); }
    // parseHookDecision accepts a `wait` only with a uuid approval id.
    const approvalId = decision.approvalId!.toLowerCase();
    // The attempt for this approval, stored (and claimed) before the re-POST that may consume it. One held for
    // another approval is retired: that approval can no longer run this command.
    if (sentWith && sentWith.approvalId !== approvalId) { release(sentWith, true); sentWith = null; }
    const mine: HookAttempt | null = sentWith ?? (commandKey && attempts ? attemptSafely(() => attempts.forApproval(commandKey, approvalId, claim(), deps.wallNow(), wallMs(decision.expiresAt)), null) : null);
    sentWith = mine;
    const waiting = decision;
    let channels = waiting.channels;
    let votesRequired: number | null = null;
    let expiresAt = waiting.expiresAt;
    // 1.11: the pending-approval line first, then the sentence; also as `additionalContext` where the runtime's record allows it on a deny.
    const pendingAnswer = (): Answer => {
      const pending = pendingReason({ approvalId, origin: config.origin, tenant: config.tenant, channels, votesRequired, expiresAt });
      const guidance = waiting.remediation ? formatRemediation(waiting.remediation) : '';
      const reason = guidance ? `${pending}\n${guidance}` : pending;
      return { out: adapter.toOutput(withScrub({ ...waiting, outcome: 'wait', reason, additionalContext: reason }), event), reason };
    };
    state.onDeadline = pendingAnswer;
    // Once the approval is settled (rejected, expired or used elsewhere), the waiting decision's remediation
    // ("awaiting approval", "wait for the existing approval") no longer describes the call; it is not repeated.
    const settled = (): HookDecisionV2 => { const d = { ...waiting }; delete d.remediation; return d; };
    // Once per approval, the resolved scripts' redacted excerpts for the approver's phone page, beside the wait;
    // the upload never changes the answer.
    if (!excerptsSent.has(approvalId)) {
      excerptsSent.add(approvalId);
      const excerpts = attemptSafely(() => deps.gatedExcerpts(event, config, profile.profile), null);
      if (excerpts) state.background.push(transport.attachExcerpts(approvalId, JSON.stringify(excerpts), { deadlineAt: requestDeadline }).catch(() => null));
    }
    const waitUntil = Math.min(waitDeadlineMs(timeoutSeconds, waiting.hookWaitSeconds), requestDeadline);
    if (waitUntil <= io.now()) { release(mine, false); return pendingAnswer(); }
    deps.notifier.notify(composeWaitNotice({ runtime: event.runtime, toolName: event.toolName, approvalId, channels, votesRequired: null, waitSeconds: (waitUntil - io.now()) / 1000 }));
    const waited = await waitForApproval({
      approvalId,
      deadlineAt: waitUntil,
      now: () => io.now(),
      sleep: deps.sleep,
      poll: async (id, o) => {
        const r = await transport.approvalStatus(id, o);
        if (r.ok) { channels = r.status.channelsNotified; votesRequired = r.status.votesRequired; expiresAt = r.status.expiresAt; }
        return r;
      },
    });
    switch (waited.kind) {
      case 'deadline':
        release(mine, false);
        return pendingAnswer();
      case 'rejected':
        release(mine, true);
        return deny(rejectedReason(approvalId, waited.status.rejectionReason), settled());
      case 'expired':
        release(mine, true);
        return deny(expiredReason(approvalId), settled());
      case 'failed':
        release(mine, false);
        return deny(`${waited.failure.reason}; approval ${approvalId} could not be checked, so this call is denied. Re-run the exact same command once approved.`, waiting);
      case 'approved':
        break;
    }
    // Used by another call (consumed by another attempt, or by a call without one): single use, so no re-POST.
    if (waited.status.consumed && waited.status.consumedByAttempt !== (mine?.id ?? null)) {
      release(mine, true);
      return deny(consumedElsewhereReason(approvalId), settled());
    }
    // Approved: the same payload again, naming the approval inside the signed body. The full pipeline runs again.
    // With the execution context recomputed now, so a script, target or branch that changed while the
    // approval was pending is refused (`approval-context-changed`) instead of running.
    state.onDeadline = () => refuse(`${NO_ANSWER_REASON} (after approval ${approvalId})`, event);
    // The project may have changed while the approval was open; a copy of what is there now costs little when it has not.
    saveUndoCopy();
    const againBody = ecdBody();
    if (!againBody.ok) { release(mine, false); return refuse(againBody.reason, event); }
    // Whether the allow will need the wrapper, and whether it can have it, before the approval is used.
    const leasePlan = planExecLease(event, payload, againBody.ecd, leaseHost);
    if (leasePlan.kind === 'refuse') { release(mine, false); return refuse(leasePlan.reason, event); }
    const again = await transport.postEvent(againBody.body, { approvalId, attemptId: mine?.id ?? null, deadlineAt: requestDeadline, bundleSeq: bundleSeq() });
    if (!again.ok) {
      // No decision came back, so the server may have used the approval: the attempt is kept for the re-run.
      release(mine, false);
      const recoverable = mine !== null && (again.failure.class === 'transport' || (again.failure.class === 'http' && again.failure.status >= 500));
      return refuse(recoverable ? lostReplyReason(again.failure.reason, approvalId) : again.failure.reason, event);
    }
    refresh(again.decision.bundle);
    if (again.decision.outcome === 'allow' && again.decision.approvalId?.toLowerCase() === approvalId) {
      // Marked used before the allow is printed (after the lease is written, through the wrapper).
      return approvedAllow(again.decision, { approvedBy: approvalId, header: again.autoApproveHeader, ecd: againBody.ecd, attempt: mine, plan: leasePlan });
    }
    decision = again.decision;
    autoApproveHeader = again.autoApproveHeader;
  }
}

/**
 * The local context (`workspace_root`, `git_branch`, `swayantra_local_verdicts`, `./local-context.ts`) scanned by the
 * local secret scan before it joins the body: nothing the hook sends leaves unscanned. An empty context is not
 * scanned. A scan that fails sends nothing.
 */
export function scannedLocalContext(context: Record<string, unknown>, profile: LocalProfile, scan: HookDeps['localScan']): { ok: true; context: Record<string, unknown> } | { ok: false; reason: string } {
  if (Object.keys(context).length === 0) return { ok: true, context };
  const r = scan(context, profile);
  return r.ok ? { ok: true, context: r.payload } : { ok: false, reason: r.reason };
}

/**
 * The digest with its card values (`display`) and its `unresolved` names scanned by the local secret scan, like the
 * payload: a secret a value carried leaves the laptop as its fingerprint token. The part hashes are keyed
 * HMACs and are not scanned. A scan that fails sends nothing.
 */
function scannedEcd(ecd: ExecutionContextDigest | null, profile: LocalProfile, scan: HookDeps['localScan']): { ok: true; ecd: ExecutionContextDigest | null } | { ok: false; reason: string } {
  if (!ecd) return { ok: true, ecd: null };
  const r = scan({ display: ecd.display, unresolved: ecd.unresolved }, profile);
  if (!r.ok) return { ok: false, reason: r.reason };
  const out = r.payload as { display?: unknown; unresolved?: unknown };
  const display = out.display && typeof out.display === 'object' && !Array.isArray(out.display) ? (out.display as Record<string, string>) : {};
  const unresolved = Array.isArray(out.unresolved) ? out.unresolved.filter((u): u is string => typeof u === 'string') : [];
  return { ok: true, ecd: { ...ecd, display, unresolved } };
}

/** The parts of `process` the hook uses; tests pass a fake. */
export interface HookProcess {
  stdin: { on(event: 'data', fn: (chunk: Buffer | string) => void): unknown; once(event: 'end' | 'error', fn: (err?: unknown) => void): unknown };
  stdout: { write(text: string, cb: (err?: Error | null) => void): unknown };
  stderr: { write(text: string, cb: (err?: Error | null) => void): unknown };
  on(event: 'uncaughtException' | 'unhandledRejection', fn: (err: unknown) => void): unknown;
  exit(code: number): void;
}

/** Writes stdout and stderr once, waits for both to flush (at most `flushMs`), and ignores a closed pipe. */
function onceWriter(proc: HookProcess, flushMs: number): (stdout: string, stderr: string) => Promise<void> {
  let written = false;
  return (stdout, stderr) => {
    if (written) return Promise.resolve();
    written = true;
    return new Promise<void>((resolve) => {
      let pending = 2;
      const timer = setTimeout(resolve, flushMs);
      const done = () => { pending -= 1; if (pending === 0) { clearTimeout(timer); resolve(); } };
      for (const [stream, text] of [[proc.stdout, stdout], [proc.stderr, stderr]] as const) {
        try { stream.write(text, () => done()); } catch { done(); }
      }
    });
  };
}

function processIo(proc: HookProcess, write: (stdout: string, stderr: string) => Promise<void>): HookIo {
  return {
    readStdin: () => new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      proc.stdin.on('data', (c) => { chunks.push(typeof c === 'string' ? Buffer.from(c, 'utf8') : c); });
      // Windows PowerShell puts a byte order mark in front of what it passes on when its console is set to UTF-8.
      proc.stdin.once('end', () => resolve(Buffer.concat(chunks).toString('utf8').replace(/^\uFEFF/, '')));
      proc.stdin.once('error', reject);
    }),
    write,
    now: () => performance.now(),
    setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
    status: (line) => { try { proc.stderr.write(`${line}\n`, () => {}); } catch { /* a closed pipe: nothing to do */ } },
  };
}

/**
 * The process entry `bin/governagents.ts` calls for `governagents hook …`: runs the
 * hook on the real stdin, stdout and stderr and exits with its code. An
 * exception anywhere, including one thrown asynchronously, still prints the
 * deny recipe (once) and exits 2. It exits exactly once: after a crash the
 * code is 2 whatever the normal answer would have exited with, and the
 * normal path waits for the internal-error deny to flush before exiting.
 */
export async function hookMain(args: readonly string[], proc: HookProcess = process as unknown as HookProcess, opts: { flushMs?: number; deps?: Partial<HookDeps> } = {}): Promise<void> {
  // stderr is the reason channel (§3): no runtime warning may add a line to it (for example the one
  // `NODE_TLS_REJECT_UNAUTHORIZED=0` in the environment triggers on the first TLS connection, which changes nothing here).
  if (proc === (process as unknown as HookProcess)) { try { process.emitWarning = (() => {}) as typeof process.emitWarning; } catch { /* nothing to silence */ } }
  const write = onceWriter(proc, opts.flushMs ?? 1_000);
  const runtime = parseHookArgs(args).runtime;
  const internalError = () => {
    const recipe = denyRecipe(runtime, INTERNAL_ERROR_REASON);
    return write(recipe.stdout, `${recipe.stderr}\n`);
  };
  // One exit, whichever path reaches it first. Before this guard a crash and the normal answer both exited: while the
  // internal-error deny was still flushing, an answer that exits 0 (an allow, a SessionStart) reached `proc.exit(0)`
  // first, so the process left with the deny on stdout and exit 0 (and could cut that deny off before it was flushed).
  let exited = false;
  const exitOnce = (exitCode: number) => { if (exited) return; exited = true; proc.exit(exitCode); };
  /** The first crash's deny write; a second crash adds nothing. */
  let crashed = null as Promise<void> | null;
  const crash = () => { crashed ??= internalError().finally(() => exitOnce(2)); };
  proc.on('uncaughtException', crash);
  proc.on('unhandledRejection', crash);
  let code = 2;
  try {
    code = (await runHook(args, processIo(proc, write), opts.deps)).exitCode;
  } catch {
    await internalError();
  }
  // A crash on the way decides the code: never the normal answer's 0 after the internal-error deny.
  if (crashed) {
    await crashed;
    code = 2;
  }
  exitOnce(code);
}
