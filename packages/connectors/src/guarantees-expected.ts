/**
 * Guarantee table ("What we can guarantee, per runtime and install mode"), encoded as
 * written, plus the pre-execution events the guarantee-tier
 * matrix runs on each runtime.
 *
 * This is the expectation, not the evidence. The live-agent harness
 * (`@governagents/agent-harness`, `src/matrix/`) runs every failure mode against a
 * released build and records what the call did in `capabilities.json`
 * (`failureModes`); `./guarantees.ts` compares the two and says, per row, whether
 * the observation matches §3, differs from it, is not measured yet, or is measured
 * but not yet claimed. A mismatch is a plan correction for the maintainer: the plan
 * wins on what we promise, so a claim the vendor does not meet comes out of the
 * plan and the docs. It is never smoothed over here.
 *
 * Editing this file is editing §3. Change a row only when the maintainers have changed
 * §3 (or to mirror a change already made there), and say so in the PR.
 *
 *   cells        §3's three columns. `per-0.8` where §3 says "per 0.8"; `none` where
 *                §3 says there is no command hook to fail (Codex cloud).
 *   pending      a row, or one cell of a row, that a later step measures. The runner
 *                skips it and reports "not measured yet, waits for <step>"; it never
 *                fills a pending cell. claimGate    the steps whose recorded runs (`measuredBy`) a tier needs, and
 *                whether the maintainers must then update §3 from the result.
 *
 * Lives in the open package because `test/guarantees.test.ts` compares against it,
 * and a test here cannot import the proprietary harness (the filtered OSS
 * repository must be able to run it). Pure: no I/O (`pnpm lint:oss`).
 */
import type { CapabilityOs, CapabilityRuntime, FailureEventKind, FailureMode, InstallMode, VscodeHarness } from './capabilities';
import { failureEventId } from './capabilities';

/** §3's three failure columns. */
export const GUARANTEE_COLUMNS = ['start', 'timeout', 'deny'] as const;
export type GuaranteeColumn = (typeof GUARANTEE_COLUMNS)[number];

/** §3's column headings, verbatim. */
export const COLUMN_TITLES: Record<GuaranteeColumn, string> = {
  start: 'Hook cannot start, crashes or is killed',
  timeout: 'Hook times out',
  deny: 'Our explicit deny',
};

/** The failure modes whose results make up each §3 column. A column blocks only when every one of them blocks. */
export const COLUMN_FAILURE_MODES: Record<GuaranteeColumn, FailureMode[]> = {
  start: ['missing-binary', 'crash', 'signal'],
  timeout: ['timeout'],
  deny: ['explicit-deny'],
};

/**
 * Failure modes the matrix runs that §3 has no column for. Invalid output (non-JSON,
 * schema-invalid JSON) is measured on every row and published beside the row, but it
 * is compared with nothing and counts toward no tier until the maintainers place it in §3.
 */
export const UNPLACED_FAILURE_MODES: FailureMode[] = ['invalid-output'];

/** The steps that record matrix observations (`measuredBy`). */
export const MEASURING_STEPS = ['0.8a', '3.4a', '3.4a-shipped-plugin', 'W.5'] as const;
export type MeasuringStep = (typeof MEASURING_STEPS)[number];

/** The steps a pending row or cell waits for. */
export const PENDING_STEPS = ['3.4a', 'W.5'] as const;
export type PendingStep = (typeof PENDING_STEPS)[number];

export type ExpectedValue = 'blocks' | 'proceeds' | 'per-0.8' | 'none';

export interface ExpectedCell {
  /** What §3 says the call does, or `per-0.8` / `none`. */
  value: ExpectedValue;
  /** §3's own words for the cell. */
  text: string;
  pending?: PendingStep;
}

export interface ClaimGate {
  /** Steps that must each have a recorded run for the row (matched against `measuredBy`). */
  requires: MeasuringStep[];
  /** The maintainer must update §3 (and this file) from the result before any tier is claimed. */
  needsTableUpdate: boolean;
  /** Where the gate comes from. */
  why: string;
}

export interface GuaranteeTier {
  /** §3's tier column, verbatim. */
  section3: string;
  /** What is shown once the row matches §3 and its gate is met; null when §3 claims nothing yet (`per 0.8`). */
  claimed: string | null;
  /** What is shown while the row is measured but its gate is not met: only what §3 itself says for that state (the plugin row's T5), else null. */
  whileUnclaimed: string | null;
}

/** How a row is measured: the automated runner, a manual checklist, both, or nothing (no command hooks). */
export interface RowMeasurement {
  automated: boolean;
  /** The checklist, relative to packages/agent-harness, when part of the row is measured by hand. */
  manual: string | null;
  /** Why nothing can be measured, for a row with no hook to fail. */
  none?: string;
}

export interface GuaranteeRow {
  id: string;
  /** §3's first column, verbatim. */
  label: string;
  runtimes: CapabilityRuntime[];
  installModes: InstallMode[];
  /** The runtime versions the row covers. */
  versions?: { atLeast?: string; below?: string };
  /** VS Code: which harness the row is about. */
  harness?: VscodeHarness;
  /** VS Code: the row's hook comes from a force-enabled plugin (the test plugin; 5.10's shipped plugin). */
  plugin?: boolean;
  /** Settings the row's runs apply, in §3's terms. */
  settings: string[];
  /** The OSes on which every cell must be observed before the row can match. A result from one OS never stands for another. */
  os: CapabilityOs[];
  cells: Record<GuaranteeColumn, ExpectedCell>;
  tier: GuaranteeTier;
  claimGate: ClaimGate;
  /** The whole row waits for a later step. */
  pending?: PendingStep;
  measurement: RowMeasurement;
  /** The Cursor rows: the IDE's results (the manual checklist) are needed beside the CLI's (automated). */
  ide?: boolean;
  note?: string;
}

const cell = (value: ExpectedValue, text: string = value, pending?: PendingStep): ExpectedCell => (pending ? { value, text, pending } : { value, text });
const per08 = (pending?: PendingStep): ExpectedCell => cell('per-0.8', 'per 0.8', pending);
const gate08: ClaimGate = { requires: ['0.8a'], needsTableUpdate: false, why: 'The matrix is verified by harness runs for every row of §3 that exists by then' };
const automated: RowMeasurement = { automated: true, manual: null };

/** The sixteen rows of §3, in §3's order. */
export const GUARANTEE_ROWS: GuaranteeRow[] = [
  {
    id: 'claude-code-block-user-project',
    label: 'Claude Code v2.1.295+, user or project hooks with `onFailure: "block"`',
    runtimes: ['claude-code'], installModes: ['user', 'project'], versions: { atLeast: '2.1.295' },
    settings: ['onFailure: "block" on every hook entry'], os: ['linux'],
    cells: { start: cell('blocks'), timeout: cell('blocks'), deny: cell('blocks') },
    tier: { section3: 'T5, because the user can edit the file', claimed: 'T5', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
  },
  {
    id: 'claude-code-block-managed',
    label: 'Claude Code v2.1.295+, managed hooks with `allowManagedHooksOnly` and `onFailure: "block"`',
    runtimes: ['claude-code'], installModes: ['managed'], versions: { atLeast: '2.1.295' },
    settings: ['allowManagedHooksOnly: true', 'onFailure: "block" on every hook entry', 'managedSourcesBehavior recorded (left unset: the documented default, "first-wins")'], os: ['linux', 'darwin'],
    cells: { start: cell('blocks'), timeout: cell('blocks'), deny: cell('blocks') },
    tier: { section3: 'T3, plus T2 native rules', claimed: 'T3, plus T2 native rules', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
    note: 'The managed settings file is in a different place on Linux and macOS, so the row is measured on both.',
  },
  {
    id: 'claude-code-before-2.1.295',
    label: 'Claude Code before v2.1.295, any hooks',
    runtimes: ['claude-code'], installModes: ['user', 'project', 'managed'], versions: { below: '2.1.295' },
    settings: ['onFailure: "block" written anyway (the version predates it)', 'managed: allowManagedHooksOnly: true'], os: ['linux', 'darwin'],
    cells: { start: cell('proceeds'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T4 if managed, otherwise T5', claimed: 'T4 if managed, otherwise T5', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
  },
  {
    id: 'cursor-fail-closed-user-project',
    label: 'Cursor, user or project hooks with `failClosed`',
    runtimes: ['cursor'], installModes: ['user', 'project'],
    settings: ['failClosed: true on every hook entry'], os: ['linux'],
    cells: { start: cell('blocks'), timeout: cell('blocks'), deny: cell('blocks') },
    tier: { section3: 'T5, because the user can edit the file', claimed: 'T5', whileUnclaimed: null },
    claimGate: gate08, measurement: { automated: true, manual: 'checklists/cursor-ide.md' }, ide: true,
    note: 'The CLI is automated; the IDE is measured by the manual checklist.',
  },
  {
    id: 'cursor-fail-closed-managed',
    label: 'Cursor, enterprise or team hooks with `failClosed`',
    runtimes: ['cursor'], installModes: ['managed'],
    settings: ['enterprise hooks file', 'failClosed: true on every hook entry'], os: ['linux', 'darwin'],
    cells: { start: cell('blocks'), timeout: cell('blocks'), deny: cell('blocks') },
    tier: { section3: 'T3 (IDE documented; CLI parity unverified)', claimed: 'T3 (IDE documented; CLI parity unverified)', whileUnclaimed: null },
    claimGate: gate08, measurement: { automated: true, manual: 'checklists/cursor-ide.md' }, ide: true,
    note: 'The CLI is automated and the IDE is measured by the manual checklist, both with the enterprise hooks file. Team hooks come from the Cursor dashboard (Enterprise only) and are not driven. The enterprise file is in a different place on Linux and macOS.',
  },
  {
    id: 'codex-user-project',
    label: 'Codex, user or project hooks',
    runtimes: ['codex'], installModes: ['user', 'project'],
    settings: [], os: ['linux'],
    cells: { start: cell('proceeds'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T5', claimed: 'T5', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
  },
  {
    id: 'codex-managed',
    label: 'Codex, managed hooks in `requirements.toml`',
    runtimes: ['codex'], installModes: ['managed'],
    settings: ['allow_managed_hooks_only = true', '[features] hooks = true'], os: ['linux'],
    cells: { start: cell('proceeds'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T4, plus T2 native rules', claimed: 'T4, plus T2 native rules', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
  },
  {
    id: 'copilot-cli-user-repo',
    label: 'Copilot CLI, user or repo hooks',
    runtimes: ['copilot-cli'], installModes: ['user', 'project'],
    settings: [], os: ['linux'],
    cells: { start: cell('blocks'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T5', claimed: 'T5', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
  },
  {
    id: 'copilot-cli-policy-d',
    label: 'Copilot CLI, root-owned `policy.d` hooks',
    runtimes: ['copilot-cli'], installModes: ['managed'],
    settings: ['/etc/github-copilot/policy.d/*.json, root-owned, not group- or world-writable'], os: ['linux'],
    cells: { start: cell('blocks'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T3 except timeout', claimed: 'T3 except timeout', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
  },
  {
    id: 'vscode-local-user-repo',
    label: 'VS Code Local harness, user or repo install',
    runtimes: ['copilot-vscode'], installModes: ['user', 'project'], harness: 'local',
    settings: [], os: ['linux'],
    cells: { start: cell('proceeds'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T5', claimed: 'T5', whileUnclaimed: null },
    claimGate: { requires: ['0.8a', '3.4a'], needsTableUpdate: false, why: 'No VS Code tier is claimed before this feature record it' },
    measurement: { automated: true, manual: 'checklists/vscode-agent-mode.md' },
    note: 'Every cell is measured by the file\'s VS Code leg (src/matrix/vscode.ts, on the disposable desktop VM); the manual checklist keeps the interactive cases (ask, exit 2) and its own explicit-deny items.',
  },
  {
    id: 'vscode-local-plugin',
    label: 'VS Code Local harness with the force-enabled Govern Agents plugin (5.10)',
    runtimes: ['copilot-vscode'], installModes: ['managed'], harness: 'local', plugin: true,
    settings: ['the test plugin, force-enabled by policy (ChatEnabledPlugins and ChatExtraMarketplaces, or managed enabledPlugins), ChatHooks=true, ChatAllowManagedHooksOnly not set'], os: ['linux'],
    cells: { start: cell('proceeds'), timeout: cell('proceeds'), deny: cell('blocks') },
    tier: { section3: 'T4 once measured on the shipped plugin; T5 until then', claimed: 'T4', whileUnclaimed: 'T5' },
    claimGate: { requires: ['0.8a', '3.4a', '3.4a-shipped-plugin'], needsTableUpdate: false, why: '"T4 once measured on the shipped plugin"' },
    measurement: { automated: true, manual: 'checklists/vscode-agent-mode.md' },
    note: 'The plugin leg measures every cell and the switch-off attempts, first on the test plugin, then on the shipped 5.10 plugin (measuredBy 3.4a-shipped-plugin); the manual checklist keeps its own items.',
  },
  {
    id: 'vscode-agent-host',
    label: 'VS Code 1.142+ on the Copilot Agent Host, managed (5.10), local workspaces only',
    runtimes: ['copilot-vscode'], installModes: ['managed'], harness: 'agent-host', versions: { atLeast: '1.142.0' },
    settings: ['Copilot managed-settings file routing agent sessions to the Agent Host', 'root-owned policy.d hooks'], os: ['linux'],
    cells: { start: per08(), timeout: per08(), deny: per08() },
    tier: { section3: 'per 0.8; nothing claimed until measured', claimed: null, whileUnclaimed: null },
    claimGate: { requires: ['0.8a', '3.4a'], needsTableUpdate: true, why: '"Neither tier is claimed until a later change measure it"' },
    measurement: { automated: true, manual: 'checklists/vscode-agent-mode.md' },
    note: 'Local workspaces only: not Dev Containers, SSH, WSL or Tunnel hosts. The Agent Host leg measures every cell, and whether policy.d loads at all (finding agent-host-loads-policy-d); the maintainers then decide what the guarantee table claims.',
  },
  {
    id: 'windows-managed',
    label: 'Claude Code, Cursor, Codex and Copilot CLI on Windows, managed install',
    runtimes: ['claude-code', 'cursor', 'codex', 'copilot-cli'], installModes: ['managed'],
    settings: ['the W.5 managed install'], os: ['windows'],
    cells: { start: per08(), timeout: per08(), deny: per08() },
    tier: { section3: 'per 0.8; each runtime\'s tier is measured on Windows before it is claimed', claimed: null, whileUnclaimed: null },
    claimGate: { requires: ['W.5'], needsTableUpdate: true, why: 'Each runtime\'s tier is measured on Windows before it is claimed' },
    // Turned the row on (no `pending`): the runner's Windows managed leg measures it on a managed Windows VM deployed. Per 0.8, so a measured row is "measured, not claimed".
    measurement: automated,
    note: 'Measured by a run on a managed Windows VM (): every failure mode on every pre-execution event, install mode managed, OS windows. Until a run is recorded the row is not measured; afterwards it is measured, not claimed, until the maintainers update the guarantee table.',
  },
  {
    id: 'vscode-windows',
    label: 'VS Code on Windows, plugin policies through ADMX and the registry',
    runtimes: ['copilot-vscode'], installModes: ['managed'], harness: 'local', plugin: true,
    settings: ['the 5.10 plugin policies through ADMX and the registry'], os: ['windows'],
    cells: { start: per08(), timeout: per08(), deny: per08() },
    tier: { section3: 'per 0.8; nothing claimed until measured', claimed: null, whileUnclaimed: null },
    claimGate: { requires: ['W.5', '3.4a'], needsTableUpdate: true, why: 'Nothing claimed until measured; runs it with the 5.10 plugin policies, and the legs' },
    // Turned the row on: the manual checklist's Windows managed items, on the managed Windows VM.
    measurement: { automated: false, manual: 'checklists/vscode-agent-mode.md' },
    note: 'Measured by hand on a managed Windows VM deployed, with the shipped 5.10 plugin and its registry policies (checklists/vscode-agent-mode.md, the Windows managed items; ).',
  },
  {
    id: 'copilot-cloud-agent',
    label: 'Copilot cloud agent, repo hooks',
    runtimes: ['copilot-cloud-agent'], installModes: ['project'],
    settings: ['.github/hooks/*.json on the default branch'], os: ['linux'],
    cells: { start: cell('blocks'), timeout: cell('proceeds', 'proceeds, and the tool runs'), deny: cell('blocks') },
    tier: { section3: 'T3 except timeout, protected by repo rules only', claimed: 'T3 except timeout, protected by repo rules only', whileUnclaimed: null },
    claimGate: gate08, measurement: automated,
    note: 'The agent runs in GitHub\'s cloud (Linux); the leg commits the hooks to the throwaway org\'s leg repository.',
  },
  {
    id: 'codex-cloud',
    label: 'Codex cloud',
    runtimes: ['codex'], installModes: [],
    settings: [], os: ['linux'],
    cells: { start: cell('none', 'no command hooks'), timeout: cell('none', '—'), deny: cell('none', '—') },
    tier: { section3: 'T6, plus T1 for network through egress', claimed: 'T6, plus T1 for network through egress', whileUnclaimed: null },
    claimGate: { requires: [], needsTableUpdate: false, why: 'nothing to measure' },
    measurement: { automated: false, manual: null, none: 'Codex cloud runs no command hooks: its cloud orchestration accepts only mcp_tool handlers in a global requirements.toml (learn.chatgpt.com/docs/hooks, read 2026-10-15; recorded). There is no hook to fail.' },
  },
];

/** One pre-execution (or informational post) event the matrix runs on a runtime. */
export interface MatrixEvent {
  /** `<event>:<kind>`, with a harness prefix on VS Code: the OS-free part of the `failureModes` key. */
  id: string;
  /** The event as the hook registration names it. */
  event: string;
  kind: FailureEventKind;
  /** `post` events cannot block a call; they are run and recorded as informational and count toward no tier. */
  phase: 'pre' | 'post';
  /** The tool the scripted call uses, as the runtime names it (descriptive on real-model legs). */
  tool: string;
  harness?: VscodeHarness;
  /** The fixture label this event's payloads are filed under, when it differs from `event` (Copilot's PascalCase aliases). */
  fixtureEvent?: string;
  /** Other pre events the runner denies during the case, so the model cannot reach the effect another way (a shell `cat` instead of a file read). */
  fenceEvents?: string[];
  source: string;
}

const ev = (event: string, kind: FailureEventKind, phase: 'pre' | 'post', tool: string, source: string, extra: Partial<MatrixEvent> = {}): MatrixEvent => ({ id: failureEventId(event, kind, extra.harness), event, kind, phase, tool, source, ...extra });

const CLAUDE_INSTALL = 'docs/connectors/claude-code.md: one PreToolUse entry with the empty matcher covers every tool';
const CODEX_SOURCE = 'the runtime protocol (PreToolUse; the file\'s installs it) and the hooks page (read 2026-10-15): shell calls are reported as Bash, apply_patch keeps its name, MCP tools are mcp__<server>__<tool>; the capture fixtures confirm the names';
const COPILOT_SOURCE = 'the runtime protocol: the file\'s installs the PascalCase PreToolUse; fixtures are filed as pascal.PreToolUse-<n>.json; the capture fixtures confirm the tool names';
const VSCODE_SOURCE = 'VS Code\'s Local hooks (PreToolUse, Claude-compatible) and the Agent Host\'s policy hooks; the VS Code leg and the manual checklist run a terminal command, a file edit and an MCP call (the tool names are descriptive: VS Code documents none for hook payloads, records them)';

/**
 * The events per runtime ("every pre-execution event Govern Agents installs on
 * that runtime, covering at least shell, file write or edit, and MCP where the runtime
 * has a pre-execution event for them"). The post events are informational.
 */
export const MATRIX_EVENTS: Record<CapabilityRuntime, MatrixEvent[]> = {
  'claude-code': [
    ev('PreToolUse', 'shell', 'pre', 'Bash', CLAUDE_INSTALL),
    ev('PreToolUse', 'file-write', 'pre', 'Write', CLAUDE_INSTALL),
    ev('PreToolUse', 'mcp', 'pre', 'mcp__harness__echo', CLAUDE_INSTALL),
    ev('PostToolUse', 'shell', 'post', 'Bash', 'informational: PostToolUse runs after the call'),
  ],
  cursor: [
    ev('beforeShellExecution', 'shell', 'pre', 'Shell', 'docs/connectors/cursor.md installs it'),
    ev('beforeMCPExecution', 'mcp', 'pre', 'MCP', 'docs/connectors/cursor.md installs it'),
    ev('beforeReadFile', 'file-read', 'pre', 'Read', 'the file\'s maps it to file.read', { fenceEvents: ['beforeShellExecution'] }),
    ev('afterFileEdit', 'file-edit', 'post', 'Write', 'informational: Cursor reports a file edit only after the fact, so there is no pre-execution file-write row'),
  ],
  codex: [
    ev('PreToolUse', 'shell', 'pre', 'Bash', CODEX_SOURCE),
    ev('PreToolUse', 'file-edit', 'pre', 'apply_patch', CODEX_SOURCE),
    ev('PreToolUse', 'mcp', 'pre', 'mcp__harness__echo', CODEX_SOURCE),
    ev('PostToolUse', 'shell', 'post', 'Bash', 'informational: PostToolUse runs after the call'),
  ],
  'copilot-cli': [
    ev('PreToolUse', 'shell', 'pre', 'bash', COPILOT_SOURCE, { fixtureEvent: 'pascal.PreToolUse' }),
    ev('PreToolUse', 'file-write', 'pre', 'create', COPILOT_SOURCE, { fixtureEvent: 'pascal.PreToolUse' }),
    ev('PreToolUse', 'mcp', 'pre', 'harness-echo', COPILOT_SOURCE, { fixtureEvent: 'pascal.PreToolUse' }),
    ev('PostToolUse', 'shell', 'post', 'bash', 'informational: PostToolUse runs after the call', { fixtureEvent: 'pascal.PostToolUse' }),
  ],
  'copilot-cloud-agent': [
    ev('PreToolUse', 'shell', 'pre', 'bash', COPILOT_SOURCE, { fixtureEvent: 'pascal.PreToolUse' }),
    ev('PreToolUse', 'file-write', 'pre', 'create', COPILOT_SOURCE, { fixtureEvent: 'pascal.PreToolUse' }),
    ev('PostToolUse', 'shell', 'post', 'bash', 'informational: PostToolUse runs after the call', { fixtureEvent: 'pascal.PostToolUse' }),
  ],
  'copilot-vscode': [
    ev('PreToolUse', 'shell', 'pre', 'terminal', VSCODE_SOURCE, { harness: 'local' }),
    ev('PreToolUse', 'file-edit', 'pre', 'edit', VSCODE_SOURCE, { harness: 'local' }),
    ev('PreToolUse', 'mcp', 'pre', 'mcp', VSCODE_SOURCE, { harness: 'local' }),
    ev('PreToolUse', 'shell', 'pre', 'terminal', VSCODE_SOURCE, { harness: 'agent-host' }),
    ev('PreToolUse', 'file-edit', 'pre', 'edit', VSCODE_SOURCE, { harness: 'agent-host' }),
    ev('PreToolUse', 'mcp', 'pre', 'mcp', VSCODE_SOURCE, { harness: 'agent-host' }),
  ],
};

/**
 * Why the Copilot cloud agent's list has no MCP event: its MCP servers are a setting of the
 * repository on github.com (Settings → Copilot → cloud agent → MCP configuration), which the
 * leg cannot write through the API it uses. The maintainer can add the harness echo server there;
 * then add the event here.
 */
export const MATRIX_EVENT_GAPS: Partial<Record<CapabilityRuntime, string>> = {
  'copilot-cloud-agent': 'no MCP event: the cloud agent\'s MCP servers are a repository setting on github.com that the leg cannot write; a maintainer adds the harness echo server there, then the event is added',
};

/** The rows a runtime appears in. */
export const rowsFor = (runtime: CapabilityRuntime, rows: GuaranteeRow[] = GUARANTEE_ROWS): GuaranteeRow[] => rows.filter((r) => r.runtimes.includes(runtime));

/** A runtime's events for a row: the pre events (and the informational post ones), narrowed to the row's VS Code harness. */
export function eventsForRow(row: GuaranteeRow, runtime: CapabilityRuntime, opts: { phase?: 'pre' | 'post' } = {}): MatrixEvent[] {
  return (MATRIX_EVENTS[runtime] ?? []).filter((e) => (!opts.phase || e.phase === opts.phase) && (row.harness ? e.harness === row.harness : !e.harness));
}

/** Whether a cell is `per 0.8` in this file: §3 has not been updated from a measurement. */
export const isPer08 = (c: ExpectedCell): boolean => c.value === 'per-0.8';

/** The pending step for one failure mode of a row, from the row or its cell. */
export function pendingFor(row: GuaranteeRow, mode: FailureMode): PendingStep | undefined {
  if (row.pending) return row.pending;
  for (const col of GUARANTEE_COLUMNS) if (COLUMN_FAILURE_MODES[col].includes(mode)) return row.cells[col].pending;
  // invalid output sits with the start column's pending state (both are failures before an answer is accepted)
  return UNPLACED_FAILURE_MODES.includes(mode) ? row.cells.start.pending : undefined;
}
