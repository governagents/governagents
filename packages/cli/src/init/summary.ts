/**
 * The summary `governagents init` prints last. It says, honestly:
 *
 *   - per runtime, what was written (and what was not, and why);
 *   - that a user install is T5, best effort: it checks every call it sees and blocks what policy
 *     denies, and does not claim that every call is checked;
 *   - the ways around it on each detected runtime (§3's list, as `docs/connectors/` documents each);
 *   - the fail-open warning for Claude Code before v2.1.295;
 *   - the observe-only trial, when the workspace is on it (the safety floor still blocks);
 *   - a skipped second factor (self-approval then stays unavailable, 1.6);
 *   - each runtime whose hook has not reported in yet ("not yet seen");
 *   - the console link, and a pointer to the managed install for stronger guarantees.
 *
 * No line states a stronger guarantee than §3 and §4 (the phase rule): the managed install's tiers
 * are §3's words, and nothing here says a runtime is covered beyond "checks every call it sees".
 *
 * The same T5 sentence, with what it means there (the DACLs and Windows
 * Credential Manager give no protection from the same user), the Windows ways around it on each detected runtime,
 * and a pointer to the Windows managed install, whose tiers are claimed only once 0.8 measures them on Windows.
 */
import { WRITER_LABELS, type WriterRuntime } from '../writers/types';

/** §3, plan L149: the one sentence every user install's summary carries. */
export const USER_INSTALL_TIER_SENTENCE =
  'This is a user install: tier T5, best effort. It checks every call it sees and blocks what policy denies. It does not claim that every call is checked.';

/** §3's ways around a user install, per runtime, in the words of `docs/connectors/<runtime>.md`. */
export const WAYS_AROUND: Readonly<Record<WriterRuntime, readonly string[]>> = Object.freeze({
  'claude-code': [
    'a project\'s `disableAllHooks` (.claude/settings.json or .claude/settings.local.json) switches the hooks off in that repository',
    'starting `claude --bare`, or `claude --settings <file>`, runs without these settings',
  ],
  cursor: [
    'a repository\'s project settings (§3: project `disableAllHooks`) can switch hooks off in that repository',
    '~/.cursor/hooks.json can be edited or removed by you or by any process running as you',
  ],
  codex: [
    'the trust step: ChatGPT (Codex) skips a hook that was never trusted in `/hooks`, or that changed after it was trusted',
    '`[features] hooks = false` in ~/.codex/config.toml, or `codex -c features.hooks=false` / `codex --disable hooks`, turns hooks off',
  ],
  'copilot-cli': [
    'a repository `disableAllHooks` (.github/copilot/settings.json or settings.local.json) switches the hooks off in that repository',
    '`disableAllHooks` in ~/.copilot/settings.json, or COPILOT_HOME pointing elsewhere, skips ~/.copilot/hooks/governagents.json',
  ],
});

/** The ways around a user install that only Windows has, per runtime (each from the runtime's own docs). */
export const WAYS_AROUND_WINDOWS: Readonly<Partial<Record<WriterRuntime, readonly string[]>>> = Object.freeze({
  'claude-code': [
    'a policy in the registry under HKCU\\SOFTWARE\\Policies\\ClaudeCode (value Settings), which your account can write, applies when no administrator policy is present and can switch the hooks off (code.claude.com/docs/en/managed-settings)',
    '%USERPROFILE%\\.claude\\settings.json can be edited or removed by you or by any process running as you',
  ],
  cursor: [
    '%USERPROFILE%\\.cursor\\hooks.json can be edited or removed by you or by any process running as you; Grok Build (Cursor) documents no Windows hook launcher, so how its hooks start there is to be confirmed (https://governagents.io/docs/coding-agents, Windows)',
  ],
  
  codex: [
    'ChatGPT (Codex) runs the hook command through the shell COMSPEC names (cmd.exe by default), and lets the call proceed when the hook cannot start; a COMSPEC that names another shell in its environment can keep the hook from starting (https://governagents.io/docs/coding-agents/codex, "On Windows")',
  ],
  'copilot-cli': [
    '%USERPROFILE%\\.copilot\\hooks\\governagents.json can be edited or removed by you or by any process running as you; its entries run in PowerShell, and how Copilot CLI starts PowerShell for a hook (with your PowerShell profile or without) is to be confirmed (https://governagents.io/docs/coding-agents/copilot-cli, "On Windows")',
  ],
});

/** What T5 means on Windows. */
export const WINDOWS_USER_INSTALL_NOTE =
  'On Windows too: the hook files, the keys and the hook configuration are your account\'s (a DACL for you and SYSTEM), and the CLI login is in Windows Credential Manager. Neither gives any protection from your own account, which the coding agent runs as.';

/** The Windows managed install, with no tier claimed before 0.8 measures it on Windows. */
export const WINDOWS_MANAGED_INSTALL_POINTER =
  'For guarantees a developer cannot switch off, your admin can roll out the Windows managed install through Intune or Group Policy; its tiers on Windows are claimed only once the guarantee matrix has measured them there (docs/connectors/guarantees.md).';

export const MANAGED_INSTALL_POINTER =
  'For guarantees a developer cannot switch off, your admin can roll out the managed install through device management (MDM): it is T2 for the critical tier, plus T3 or T4 hooks (docs/connectors/guarantees.md).';

export const OBSERVE_TRIAL_NOTE =
  'This workspace is on the observe-only trial: the approval-tier packs only record what they would have stopped. The safety floor still blocks (the self-test\'s `rm -rf ~` was denied).';

export const CLAUDE_FAIL_OPEN_VERSION = '2.1.295';

export interface RuntimeSummary {
  runtime: WriterRuntime;
  /** Installed on this machine (detect). */
  detected: boolean;
  version: string | null;
  /** False: the runtime's version does not honour the fail-closed key (Claude Code before v2.1.295); null: unknown. */
  failClosedSupported: boolean | null;
  /** What happened to it, in this run. */
  status: 'configured' | 'not-detected' | 'skipped' | 'failed';
  /** Files written, and files already as they should be. */
  written: string[];
  unchanged: string[];
  /** Why it was skipped or failed. */
  detail?: string;
  /** The agent its calls are signed as. */
  agent?: { id: string; slug: string | null };
  /** Steps no installer can do (Codex's `/hooks` trust step). */
  userSteps: string[];
  /** Step 8: `seen` (with the time), `not-yet-seen`, or `no-session-hook` (the runtime has no session-start event to report in with). */
  heartbeat: { state: 'seen'; at: string } | { state: 'not-yet-seen' } | { state: 'no-session-hook' } | null;
}

export interface InitSummary {
  ok: boolean;
  /** The OS the install is on (`win32` adds the Windows lines); absent: macOS or Linux. */
  os?: 'darwin' | 'linux' | 'win32';
  mode: 'user' | 'repo' | 'token' | 'rotate-key';
  tenant: { slug: string; name: string | null };
  user: { email: string } | null;
  consoleUrl: string;
  configPath: string | null;
  observeTrial: boolean;
  /** Step 6: enrolled, enrolled during this run, skipped, or not applicable (`--token`). */
  factor: 'enrolled' | 'enrolled-now' | 'skipped' | 'not-applicable';
  factorUrl: string | null;
  /** The self-test answer (step 3), or null when it did not run (`--token`). */
  selfTest: { outcome: string; reason: string | null } | null;
  runtimes: RuntimeSummary[];
  notes: string[];
}

/** The summary as lines of text (also carried as `text` in the `--non-interactive` JSON). */
export function summaryLines(s: InitSummary): string[] {
  const lines: string[] = [];
  const workspace = s.tenant.name ? `${s.tenant.name} (${s.tenant.slug})` : s.tenant.slug;
  lines.push(s.ok ? `Govern Agents is set up for ${s.user ? `${s.user.email} in ` : ''}${workspace}.` : `Govern Agents setup for ${workspace} did not finish; see the lines marked FAILED.`);
  for (const r of s.runtimes) {
    const label = WRITER_LABELS[r.runtime];
    if (r.status === 'not-detected') continue;
    if (r.status === 'skipped') { lines.push(`- ${label}: skipped: ${r.detail ?? 'not configured'}`); continue; }
    if (r.status === 'failed') { lines.push(`- ${label}: FAILED: ${r.detail ?? 'not configured'}`); continue; }
    const files = [...r.written.map((p) => `wrote ${p}`), ...r.unchanged.map((p) => `${p} already up to date`)];
    lines.push(`- ${label}${r.version ? ` ${r.version}` : ''}: ${files.join('; ') || 'configured'}${r.agent ? ` (agent ${r.agent.slug ?? r.agent.id})` : ''}`);
    for (const step of r.userSteps) lines.push(`    next: ${step}`);
    if (r.heartbeat?.state === 'seen') lines.push(`    live: the hook reported in at ${r.heartbeat.at}`);
    else if (r.heartbeat?.state === 'not-yet-seen') lines.push(`    not yet seen: no SessionStart heartbeat since the configs were written. Open a new ${label} session; \`governagents doctor\` reports it until then.`);
    else if (r.heartbeat?.state === 'no-session-hook') lines.push(`    not verified here: the hooks of ${label} have no session-start event to report in with. Run one command in a new ${label} session; \`governagents doctor\` confirms it.`);
    if (r.runtime === 'claude-code' && r.failClosedSupported === false) {
      lines.push(`    WARNING: Claude Code ${r.version} is older than v${CLAUDE_FAIL_OPEN_VERSION}: if the hook cannot start or crashes, the call runs unchecked (fail open). Update Claude Code.`);
    } else if (r.runtime === 'claude-code' && r.failClosedSupported === null) {
      lines.push(`    WARNING: the Claude Code version could not be read. Before v${CLAUDE_FAIL_OPEN_VERSION} a hook that cannot start lets the call run unchecked (fail open).`);
    }
  }
  lines.push('');
  lines.push(USER_INSTALL_TIER_SENTENCE);
  const windows = s.os === 'win32';
  if (windows) lines.push(WINDOWS_USER_INSTALL_NOTE);
  const detected = s.runtimes.filter((r) => r.detected);
  if (detected.length) {
    lines.push('The ways around it on this machine:');
    for (const r of detected) for (const w of [...WAYS_AROUND[r.runtime], ...(windows ? WAYS_AROUND_WINDOWS[r.runtime] ?? [] : [])]) lines.push(`- ${WRITER_LABELS[r.runtime]}: ${w}`);
    lines.push('`governagents doctor`, the SessionStart heartbeat and the console (Agents, Tools) report each of these gaps.');
  }
  if (s.selfTest) lines.push(`Self-test: \`rm -rf ~\` was ${s.selfTest.outcome}${s.selfTest.reason ? ` (${s.selfTest.reason})` : ''}.`);
  if (s.selfTest?.reason === 'no-policy') lines.push('This workspace has no policy for coding agents, so every call is denied (no-policy) until an admin binds the coding-agent packs (console: Rules, Rules).');
  if (s.observeTrial) lines.push(OBSERVE_TRIAL_NOTE);
  if (s.factor === 'skipped') lines.push(`No second factor is enrolled, so self-approval stays unavailable: you cannot approve your own agents' requests until you enroll one${s.factorUrl ? ` at ${s.factorUrl}` : ''}.`);
  for (const n of s.notes) lines.push(n);
  lines.push(`Console: ${s.consoleUrl}`);
  lines.push(windows ? WINDOWS_MANAGED_INSTALL_POINTER : MANAGED_INSTALL_POINTER);
  return lines;
}
