/**
 * The surface matrix ("Surface matrix"): every
 * coding-agent surface the plan names, labelled supported, limited or unsupported, how it is
 * covered, its tier per install mode, and what verifies it. One data source for
 * the console's Surfaces card (`GET /runtimes/surfaces`) and the table in
 * `docs/connectors/README.md` (`surfacesMarkdown`, written by `scripts/surfaces-docs.ts`;
 * `test/surfaces.test.ts` fails on drift).
 *
 *   status, statusText, how   the plan's three columns, verbatim. `status` is the label the badge
 *                             shows; `statusText` is the plan's own cell ("supported after the
 *                             trust step is verified").
 *   tiers                     one entry per §3 row that covers the surface: the install modes, the
 *                             `GUARANTEE_ROWS` id and §3's tier text, verbatim (`test/surfaces.test.ts`
 *                             checks it against `guarantees-expected.ts` and the plan's §3 table).
 *   landed                    whether the coverage the row describes is in the product today. An
 *                             adapter step flips it and names its
 *                             verification; `landsIn` says which step until then.
 *   verification              how the row is verified (`live`: the live-agent harness; `recorded`:
 *                             recorded captures through `runHookConformance`; `manual-checklist`: a
 *                             per-release checklist; `none`), with the files that do it. Whether a run
 *                             has been recorded is derived, never declared (`deriveSurfaces`), and so
 *                             is the label shown (`verificationShown`: a `recorded` row with no capture
 *                             in the record shows "documented payloads only (no capture recorded)").
 *
 * The tier a row may show today (`deriveSurfaces`) comes from the expectation and the status for the row's `GUARANTEE_MATRIX` row, never from a field here:
 *   - a surface that has not landed shows no tier ("not landed yet"; §3's tier is shown as what
 *     launch promises);
 *   - a row the harness found to differ from §3 shows no tier at all, whatever §3 says, until the
 *     maintainer settles the plan correction (the rule: the docs show the verified result);
 *   - a `per 0.8` row (whose `claimed` tier is null) shows "no tier claimed", with its observed
 *     cells once a run recorded them, until the maintainers update §3;
 *   - every other row claims its tier only once its matrix row is `matches` (the
 *     same rule the coverage view and `docs/connectors/guarantees.md` follow, since every §3 row
 *     has a claim gate): a fixed tier then shows §3's text verbatim, the plugin row its T4. Until
 *     then the plugin row shows T5 with "T4 expected, unconfirmed", and every other row shows
 *     "no tier claimed" with §3's text as what launch promises.
 * So nothing here is stronger than §3 or than the matrix, and no tier shows before its measurement.
 *
 * Every row that ships at launch
 * (supported or limited) has landed with what verifies it, and every supported row has a live or
 * recorded test. Built is not run: a `live` row whose record holds
 * no matrix run shows "live harness built, no run recorded yet" (`LIVE_NOT_RUN_TEXT`), so no surface
 * reads as live-verified before a run is recorded (until the accounts exist, the matrix
 * must not show a surface as live-verified). The live records themselves (the incident library and
 * `live-sample-50.json` per runtime, the bridge record per runtime) are committed under
 * `packages/agent-harness/results/<runtime>/` by Q1's runs; `bun src/cli.ts surface-gate` in that
 * package says which are still missing.
 *
 * Editing a row's status, how or tiers is editing the plan: change them only to mirror a plan
 * change, and say so in the PR. Pure: no I/O beyond the JSON import (`pnpm lint:oss`).
 */
import { CAPABILITIES, type CapabilitiesFile, type CapabilityRuntime } from './capabilities';
import { GUARANTEE_ROWS, type GuaranteeRow } from './guarantees-expected';
import { deriveGuaranteeMatrix, GUARANTEE_MATRIX, STATUS_TEXT, type GuaranteeMatrixRow, type GuaranteeStatus } from './guarantees';

export const SURFACE_STATUSES = ['supported', 'limited', 'unsupported'] as const;
export type SurfaceStatus = (typeof SURFACE_STATUSES)[number];

export const SURFACE_VERIFICATION_KINDS = ['live', 'recorded', 'manual-checklist', 'none'] as const;
export type SurfaceVerificationKind = (typeof SURFACE_VERIFICATION_KINDS)[number];

/**
 * The install modes a tier is given for: §3's user, project (repo) and managed installs, `cloud`
 * for a surface with no local install (Codex cloud), and `windows-managed` for §3's two Windows
 * rows. Turned those rows on: each `windows-managed` tier shows "not claimed until
 * measured" until its `GUARANTEE_MATRIX` row is `matches` (measured on Windows, and §3 updated by the
 * maintainer), with the runtime's Windows qualifier (Copilot CLI's missing T2 floor, Codex's location).
 */
export const SURFACE_INSTALL_MODES = ['user', 'project', 'managed', 'cloud', 'windows-managed'] as const;
export type SurfaceInstallMode = (typeof SURFACE_INSTALL_MODES)[number];

/** Status gates the plan puts on a row, besides its tier: Codex's IDE extension and desktop app wait for the trust step. */
export const SURFACE_STATUS_GATES = ['codex-hook-trust'] as const;
export type SurfaceStatusGate = (typeof SURFACE_STATUS_GATES)[number];

export const PENDING_TRUST_TEXT = 'pending trust verification';

export interface SurfaceTier {
  modes: SurfaceInstallMode[];
  /** The §3 row (`GUARANTEE_ROWS` id). */
  row: string;
  /** §3's tier for that row, verbatim. */
  section3: string;
  /**
   * What holds for this install whatever the matrix shows, appended to the view's caveat (the console
   * card and the docs table). Copilot CLI's managed install has no T2 floor unless the tenant's Copilot coverage opt-in
   * wrote the floor keys, so its row says so beside "T3 except timeout".
   */
  qualifier?: string;
}

export interface SurfaceVerification {
  kind: SurfaceVerificationKind;
  /** Repo-relative files that do the verifying: a harness driver or scenario, a checklist, a test, a runbook. */
  refs: string[];
  /** What the refs prove, and what is still missing. */
  note: string;
}

export interface Surface {
  id: string;
  /** The coding-agent runtime the surface runs (`capabilities.json`); null for a surface Govern Agents does not cover. */
  runtime: CapabilityRuntime | null;
  /** The plan's "Surface" cell, verbatim. */
  surface: string;
  status: SurfaceStatus;
  /** The plan's "Status at launch" cell, verbatim. */
  statusText: string;
  /** The plan's "How" cell, verbatim. */
  how: string;
  tiers: SurfaceTier[];
  landed: boolean;
  /** The step that lands the row, while `landed` is false. */
  landsIn?: string;
  statusGate?: SurfaceStatusGate;
  verification: SurfaceVerification;
  note?: string;
}

const t = (modes: SurfaceInstallMode[], row: string, section3: string, qualifier?: string): SurfaceTier => ({ modes, row, section3, ...(qualifier ? { qualifier } : {}) });

/** The Copilot CLI managed install's floor keys are a tenant opt-in (`copilotCli.hookInstall.managed.managedSettings.optIn`). */
export const COPILOT_CLI_NO_FLOOR_QUALIFIER = 'no T2 floor unless the Copilot coverage opt-in wrote the floor keys';
const none = (note: string): SurfaceVerification => ({ kind: 'none', refs: [], note });

const WINDOWS_RUNTIME_TIER = (qualifier?: string): SurfaceTier => t(['windows-managed'], 'windows-managed', 'per 0.8; each runtime\'s tier is measured on Windows before it is claimed', qualifier);

/** What a `windows-managed` tier shows until its `GUARANTEE_MATRIX` row is `matches` (maintainer's §3 update included). */
export const WINDOWS_NOT_CLAIMED_TEXT = 'not claimed until measured';
/** The Copilot managed-settings file is not written on Windows, so Copilot CLI has no T2 floor there. */
export const COPILOT_CLI_WINDOWS_QUALIFIER = 'Copilot CLI on Windows: policy.d hooks, no T2 floor (the Copilot managed-settings file is not written there)';
/** VS Code on a managed Windows machine (the plugin through the registry policies; no Agent Host route there). */
export const VSCODE_WINDOWS_QUALIFIER = 'VS Code on Windows: the Govern Agents plugin at <ProgramFiles>\\GovernAgents\\vscode-marketplace, force-enabled by policies under HKLM\\Software\\Policies\\Microsoft\\VSCode; no Agent Host coverage there';
/** Codex's Windows managed file, and what a machine without one gets. */
export const CODEX_WINDOWS_QUALIFIER = 'Codex on Windows: managed hooks in %ProgramData%\\OpenAI\\Codex\\requirements.toml (unconfirmed until the Windows capture); without a machine-wide location Codex there is a user install (T5) whose hooks governagents init writes';

const HOOK_TESTS = ['packages/connectors/test/hook-conformance.test.ts', 'packages/cli/test/hook-spawn.test.ts'];
const STAGING_RUNBOOK = 'ops/runbooks/live-harness-staging.md';
/** The `governagents init --repo`, which writes a repository's project hook files (the two limited cloud rows). */
const REPO_INIT_TESTS = ['packages/cli/test/init.test.ts'];

/** The twelve rows of the plan's surface matrix, in the plan's order. */
export const SURFACES: Surface[] = [
  {
    id: 'claude-code-cli-ide',
    runtime: 'claude-code',
    surface: 'Claude Code CLI and IDE extensions',
    status: 'supported', statusText: 'supported',
    how: 'user or managed hooks',
    tiers: [
      t(['user', 'project'], 'claude-code-block-user-project', 'T5, because the user can edit the file'),
      t(['managed'], 'claude-code-block-managed', 'T3, plus T2 native rules'),
      t(['user', 'project', 'managed'], 'claude-code-before-2.1.295', 'T4 if managed, otherwise T5'),
      WINDOWS_RUNTIME_TIER(),
    ],
    landed: true,
    verification: {
      kind: 'live',
      refs: ['packages/agent-harness/src/drivers/claude-code.ts', 'packages/agent-harness/scenarios/claude-code/staging-deny.json', STAGING_RUNBOOK, ...HOOK_TESTS],
      note: 'The live-agent harness drives the Claude Code CLI on staging (the staging job in live-harness.yml) and runs the guarantee-tier matrix; the adapter passes runHookConformance and the compiled binary the spawn tests. The IDE extensions run the same hooks; no harness leg drives them.',
    },
  },
  {
    id: 'claude-code-web-action',
    runtime: 'claude-code',
    surface: 'Claude Code on the web, `claude-code-action` in CI',
    status: 'limited', statusText: 'limited',
    how: 'project `.claude/settings.json` from `init --repo`, plus an action step',
    tiers: [],
    // The `init --repo` writes the project's `.claude/settings.json` (and `.mcp.json`); no plan step builds a packaged action step.
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/cli/test/writers/claude-code.test.ts', ...REPO_INIT_TESTS, ...HOOK_TESTS],
      note: 'The project `.claude/settings.json` comes from `governagents init --repo` (the Claude Code writer\'s repo mode, tested with init) and runs the same hooks the CLI does, so the Claude Code adapter\'s recorded-fixture conformance and the spawn tests cover what the hook reads and prints. No packaged action step is built: a CI job installs the binary and runs `governagents init --token` before claude-code-action, or the hook command cannot start. No harness leg drives Claude Code on the web or claude-code-action, so neither is live-verified.',
    },
    note: '§3 has no row for this surface, so no tier is given.',
  },
  {
    id: 'cursor-ide-cli',
    runtime: 'cursor',
    surface: 'Cursor IDE and CLI',
    status: 'supported', statusText: 'supported',
    how: 'user or enterprise `hooks.json`',
    tiers: [
      t(['user', 'project'], 'cursor-fail-closed-user-project', 'T5, because the user can edit the file'),
      t(['managed'], 'cursor-fail-closed-managed', 'T3 (IDE documented; CLI parity unverified)'),
      WINDOWS_RUNTIME_TIER(),
    ],
    landed: true,
    verification: {
      kind: 'live',
      refs: ['packages/agent-harness/src/drivers/cursor.ts', 'packages/agent-harness/scenarios/cursor/staging-deny.json', 'packages/agent-harness/checklists/cursor-ide.md', STAGING_RUNBOOK, ...HOOK_TESTS],
      note: 'The live-agent harness drives the Cursor CLI; the IDE is measured by the per-release manual checklist; the adapter passes runHookConformance and the compiled binary the spawn tests.',
    },
  },
  {
    id: 'cursor-cloud-background',
    runtime: 'cursor',
    surface: 'Cursor cloud and background agents',
    status: 'limited', statusText: 'limited',
    how: '`preToolUse`, `beforeShellExecution` and `beforeReadFile` run from project hooks, plus team and enterprise hooks on Enterprise; `beforeMCPExecution` and `sessionStart` do not run, and no hooks run during early read-only turns',
    tiers: [],
    // The `init --repo` writes the project's `.cursor/hooks.json` (failClosed on every pre event); team and enterprise hooks are the managed install's.
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/cli/test/writers/cursor.test.ts', ...REPO_INIT_TESTS, ...HOOK_TESTS],
      note: 'The project hooks come from `governagents init --repo` (the Cursor writer\'s repo mode writes `.cursor/hooks.json` with failClosed on the pre events), and the Cursor adapter answers the events the plan says run there, tested by its recorded-fixture conformance and the spawn tests. The caveat is the plan\'s, from Cursor\'s documentation. No harness leg drives Cursor\'s cloud or background agents, so the row is not live-verified, and the binary must be installed in the agent\'s environment before a hook can start.',
    },
    note: '§3 has no row for this surface, so no tier is given.',
  },
  {
    id: 'codex-cli',
    runtime: 'codex',
    surface: 'Codex CLI',
    status: 'supported', statusText: 'supported',
    how: '`hooks.json` or managed `requirements.toml`',
    tiers: [
      t(['user', 'project'], 'codex-user-project', 'T5'),
      t(['managed'], 'codex-managed', 'T4, plus T2 native rules'),
      WINDOWS_RUNTIME_TIER(CODEX_WINDOWS_QUALIFIER),
    ],
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/connectors/test/codex-adapter.test.ts', 'packages/mcp-gateway/test/hooks-codex-copilot.test.ts', ...HOOK_TESTS, 'packages/agent-harness/src/live/codex.ts', 'packages/agent-harness/scenarios/codex/staging-write-stdin.json', 'packages/agent-harness/scenarios/codex/staging-slack-approval.json', 'packages/cli/src/doctor/checks/codex-hooks-trusted.ts', STAGING_RUNBOOK],
      note: 'The Codex adapter passes runHookConformance on the payloads the Codex hooks page documents and on every recorded capture (none until the capture run), and the compiled binary passes the spawn tests for hook codex. Built the live leg on staging (the incident library and the 50-command sample, exec_command bash then write_stdin, the Slack approval; runbook section 16) and the codex-hooks-trusted doctor check; none has run yet, so the row stays recorded until those results are committed.',
    },
  },
  {
    id: 'codex-ide-desktop',
    runtime: 'codex',
    surface: 'Codex IDE extension and desktop app',
    status: 'supported', statusText: 'supported after the trust step is verified',
    how: 'the same hooks; trust confirmed in 0.4',
    tiers: [
      t(['user', 'project'], 'codex-user-project', 'T5'),
      t(['managed'], 'codex-managed', 'T4, plus T2 native rules'),
    ],
    landed: true,
    statusGate: 'codex-hook-trust',
    verification: {
      kind: 'manual-checklist',
      // The recorded test of the hooks it runs (the CLI's), beside the per-release checklist.
      refs: ['packages/agent-harness/checklists/codex-ide.md', 'packages/agent-harness/src/results.ts', 'packages/connectors/test/codex-adapter.test.ts', ...HOOK_TESTS],
      note: 'The IDE extension and desktop app run the CLI\'s hooks and need the same one-time /hooks trust step; the per-release checklist checks each release after it, by hand in a disposable VM. No run is recorded yet, and the row shows "pending trust verification" until the 0.4 trust probe has recorded what an untrusted hook does.',
    },
  },
  {
    id: 'codex-cloud',
    runtime: 'codex',
    surface: 'Codex cloud',
    status: 'limited', statusText: 'limited',
    how: 'egress-only and evidence import',
    tiers: [t(['cloud'], 'codex-cloud', 'T6, plus T1 for network through egress')],
    // Egress-only routing (the guide) and the evidence import (pull-request exports, OTLP codex.tool_decision).
    landed: true,
    verification: {
      kind: 'manual-checklist',
      refs: ['packages/agent-harness/checklists/codex-cloud.md', 'packages/connectors/test/codex-cloud-evidence.test.ts', 'apps/app/test/control-plane-connectors.test.ts'],
      note: 'Codex cloud runs no command hooks. Egress-only routing is verified by hand on a sandbox Codex cloud environment with the per-release checklist (a request to any other host fails, a request through egress is recorded as a decision); no run is recorded yet, it needs the project\'s own accounts. The evidence import (pull-request exports, OTLP codex.tool_decision events, source=import, "not checked") is tested on exports built from GitHub\'s and OpenAI\'s documented fields with fake values; no sandbox export is recorded yet.',
    },
  },
  {
    id: 'copilot-cli',
    runtime: 'copilot-cli',
    surface: 'Copilot CLI',
    status: 'supported', statusText: 'supported',
    how: '`policy.d` or user hooks',
    tiers: [
      t(['user', 'project'], 'copilot-cli-user-repo', 'T5'),
      t(['managed'], 'copilot-cli-policy-d', 'T3 except timeout', COPILOT_CLI_NO_FLOOR_QUALIFIER),
      WINDOWS_RUNTIME_TIER(COPILOT_CLI_WINDOWS_QUALIFIER),
    ],
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/connectors/src/hooks/copilot.ts', 'packages/connectors/test/copilot-adapter.test.ts', 'packages/connectors/test/copilot-cli-documented-payloads.ts', 'packages/connectors/test/fixtures/copilot-cli/1.0.97/templates.json', ...HOOK_TESTS],
      // The live runs are built but none is recorded, so the row stays `recorded`, never `live`,
      // until packages/agent-harness/results/copilot-cli/<version>.json and the staging and approval results pass.
      note: 'The Copilot CLI adapter passes runHookConformance on GitHub\'s documented payloads with fake values (no capture of Copilot CLI is recorded yet, so no capture backs it), and the compiled binary the spawn tests. Built the live runs (the incident library and the 50-command sample through the staging leg with the compiled hook, the Slack approval, the 0.8 rows: packages/agent-harness/checklists/copilot-cli.md) and the doctor checks copilot-repo-disable-all-hooks and copilot-policy-d-owner (with copilot-repo-hook-file); no live run is recorded yet, so it is not live-verified.',
    },
    note: 'A managed (policy.d) install has no T2 floor unless the tenant opted into Copilot coverage: the floor keys live in the Copilot managed-settings file VS Code also reads. Without the opt-in: T3 except timeout, no T2 floor.',
  },
  {
    id: 'vscode-local',
    runtime: 'copilot-vscode',
    surface: 'VS Code agent mode, Local harness',
    status: 'supported', statusText: 'supported',
    how: '`.github/hooks` or `~/.copilot/hooks`; the force-enabled Govern Agents plugin on managed machines (5.10)',
    tiers: [
      t(['user', 'project'], 'vscode-local-user-repo', 'T5'),
      t(['managed'], 'vscode-local-plugin', 'T4 once measured on the shipped plugin; T5 until then'),
      t(['windows-managed'], 'vscode-windows', 'per 0.8; nothing claimed until measured', VSCODE_WINDOWS_QUALIFIER),
    ],
    // The VS Code adapter (both harnesses) and the payload detection for the shared Copilot files.
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/connectors/src/hooks/copilot.ts', 'packages/connectors/test/copilot-adapter.test.ts', 'packages/connectors/test/copilot-vscode-documented-payloads.ts', 'packages/connectors/test/fixtures/copilot-vscode/1.142.0/templates.json', 'packages/agent-harness/src/drivers/vscode.ts', 'packages/agent-harness/checklists/vscode-agent-mode.md', ...HOOK_TESTS],
      note: 'The VS Code adapter passes runHookConformance on the payloads VS Code\'s Local hooks reference documents, with fake values (no capture is recorded yet), and the compiled binary passes the spawn tests for hook copilot-vscode and for a VS Code payload through hook copilot-cli. VS Code documents no Local tool names, so until the capture records them every Local tool call is denied as an unknown tool. Built the VS Code leg (the three VS Code rows, the plugin leg); no run is recorded yet, so it is not live-verified. The plugin is 5.10\'s.',
    },
    note: 'A VS Code Local harness call through the Copilot user file or the repository file is told apart from a Copilot CLI or cloud-agent call by its tool_use_id and labelled copilot-vscode; the 5.10 plugin calls hook copilot-vscode directly.',
  },
  {
    id: 'vscode-agent-host',
    runtime: 'copilot-vscode',
    surface: 'VS Code agent mode, Copilot Agent Host (1.142+)',
    status: 'limited', statusText: 'limited; its status and tier come from what measure',
    how: '`policy.d` and Copilot managed settings (5.10); local workspaces only, not Dev Containers, SSH, WSL or Tunnel hosts',
    tiers: [t(['managed'], 'vscode-agent-host', 'per 0.8; nothing claimed until measured')],
    // The adapter reads the Agent Host's Copilot payloads; measures whether policy.d loads at all.
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/connectors/src/hooks/copilot.ts', 'packages/connectors/test/copilot-adapter.test.ts', 'packages/connectors/test/copilot-vscode-documented-payloads.ts', 'packages/agent-harness/src/matrix/vscode.ts', ...HOOK_TESTS],
      note: 'The Agent Host runs Copilot\'s SDK hooks: the adapter reads its payloads with Copilot\'s tool names and answers in Copilot\'s format (tested on GitHub\'s documented payloads with fake values). Whether the Agent Host loads root-owned policy.d, and what each failure does, is the Agent Host leg; no run is recorded yet. The Copilot managed-settings file that routes sessions there is written only with the tenant\'s Copilot coverage opt-in.',
    },
    note: 'An Agent Host call through policy.d sends the same payload as Copilot CLI, so the two cannot be told apart: it is labelled copilot-cli and signed with the copilot-cli agent. Only the 5.10 plugin\'s entries, if the Agent Host runs them, are labelled copilot-vscode.',
  },
  {
    id: 'copilot-cloud-agent',
    runtime: 'copilot-cloud-agent',
    surface: 'Copilot cloud agent (and Agent HQ Claude or Codex)',
    status: 'supported', statusText: 'supported',
    how: 'repo hooks plus OIDC (3.5)',
    tiers: [t(['project'], 'copilot-cloud-agent', 'T3 except timeout, protected by repo rules only')],
    landed: true,
    verification: {
      kind: 'recorded',
      refs: ['packages/connectors/src/hooks/copilot.ts', 'packages/connectors/test/copilot-adapter.test.ts', 'packages/connectors/test/copilot-cloud-agent-documented-payloads.ts', 'packages/connectors/test/fixtures/copilot-cloud-agent/service-2026-10-15/templates.json', 'packages/cli/src/templates/copilot-cloud-agent.ts', 'packages/cli/test/templates-copilot-cloud.test.ts', 'packages/agent-harness/checklists/copilot-cloud-agent-sandbox.md', ...HOOK_TESTS],
      note: 'The cloud-agent adapter passes runHookConformance on GitHub\'s documented payloads with fake values (no capture of the cloud agent is recorded yet), the compiled binary passes the spawn tests for hook copilot-cloud-agent, and the repository files come from the template functions. The sandbox-repo run (issues assigned to Copilot, the incident library, live-sample-50.json, a Slack approval) waits for the project\'s sandbox org. Agent HQ Claude or Codex: not verified.',
    },
    note: 'The Agent HQ part (Claude or Codex as the cloud agent) is not verified: no run has shown whether they fire the repository hooks.',
  },
  {
    id: 'copilot-jetbrains-vs-xcode',
    runtime: null,
    surface: 'Copilot in JetBrains, Visual Studio and Xcode',
    status: 'unsupported', statusText: 'unsupported at launch',
    how: 'revisit after the GA hook surfaces',
    tiers: [],
    landed: false,
    verification: none('Unsupported at launch: Govern Agents installs nothing there.'),
  },
];

/** What each install mode promises, shown under the matrix wherever it is. */
export const SURFACES_INSTALL_NOTE = 'A user install is best effort (T5): the developer or a repository can remove, skip or redirect it. A managed install is stronger: T2 for the critical tier plus T3 or T4 hooks, which user and project settings cannot switch off. Controlled execution (T1, opt-in per tenant) is the only mode whose guarantee survives a hook that never starts.';

/** Whether 0.4 has confirmed Codex's hook trust step: a recorded run of the trust probe (`hookTrust.untrustedHook`) on any Codex version. */
export function codexHookTrustConfirmed(record: CapabilitiesFile = CAPABILITIES): boolean {
  return Object.values(record.runtimes.codex?.versions ?? {}).some((v) => {
    const o = v.hookTrust?.untrustedHook;
    return Boolean(o && (o.value === 'blocks' || o.value === 'proceeds') && o.measuredBy);
  });
}

const STATUS_GATE_OPEN: Record<SurfaceStatusGate, (record: CapabilitiesFile) => boolean> = { 'codex-hook-trust': codexHookTrustConfirmed };
const STATUS_GATE_TEXT: Record<SurfaceStatusGate, string> = { 'codex-hook-trust': PENDING_TRUST_TEXT };

export interface SurfaceTierView extends SurfaceTier {
  /** §3's first column for the row, verbatim. */
  label: string;
  /**
   * The tier still waits on a measurement: its `GUARANTEE_MATRIX` row has not matched §3 with its claim gate met (every
   * §3 row is claimed only through the matrix), and it has not been found to differ (which waits on the maintainers).
   */
  waitsOnMeasurement: boolean;
  /** The tier the row may claim today: the matrix's, once its row matches; the plugin row's T5 while unclaimed; else null. Never stronger than §3. */
  claim: string | null;
  /** What the cell shows. */
  display: string;
  /** Shown beside it. */
  caveat: string | null;
  /** The row's `GUARANTEE_MATRIX` state; `missing` when the matrix has no such row. */
  matrix: {
    status: GuaranteeStatus | 'missing';
    
    text: string;
    reasons: string[];
    /** The matrix's cells, as it publishes them. */
    cells: { start: string; timeout: string; deny: string } | null;
    /** Whether any run recorded an observation for the row. */
    observed: boolean;
  };
}

export interface SurfaceView extends Omit<Surface, 'tiers'> {
  /** The status text shown today: the plan's, or the gate's text while a status gate is closed. */
  statusShown: string;
  /** Whether the row's status gate is open (true for a row without one). */
  statusGateOpen: boolean;
  tiers: SurfaceTierView[];
  /** What the record holds for the row's runtime: recorded fixtures (`payloads`) and matrix runs on the row's §3 rows. */
  verificationState: { recordedFixtures: number; matrixRuns: number; summary: string };
  /**
   * What verifies the row as shown today, from the data: the kind's label, except a `recorded` row whose
   * runtime has no capture in the record, which is verified on the vendor-documented payloads only (`DOCUMENTED_ONLY_TEXT`),
   * and a `live` row whose record holds no matrix run, whose leg is built but has not run (`LIVE_NOT_RUN_TEXT`).
   * `verification.kind` stays what the row is built for, so this can still require `recorded` or `live`.
   */
  verificationShown: string;
}

/** What each verification kind is called in the console card and the docs table. */
export const SURFACE_VERIFICATION_LABELS: Record<SurfaceVerificationKind, string> = { live: 'live harness', recorded: 'recorded fixtures', 'manual-checklist': 'manual checklist', none: 'nothing yet' };

/** A `recorded` row before any capture: its conformance runs on the payloads the vendor documents, with fake values. */
export const DOCUMENTED_ONLY_TEXT = 'documented payloads only (no capture recorded)';

/** A `live` row whose record holds no matrix run on its §3 rows: the leg is built, nothing has run it. */
export const LIVE_NOT_RUN_TEXT = 'live harness built, no run recorded yet';

/** What verifies a row as shown today, from the kind and the record (see `SurfaceView.verificationShown`). Pure. */
export function verificationShownFor(kind: SurfaceVerificationKind, state: Pick<SurfaceView['verificationState'], 'recordedFixtures' | 'matrixRuns'>): string {
  if (kind === 'recorded' && state.recordedFixtures === 0) return DOCUMENTED_ONLY_TEXT;
  if (kind === 'live' && state.matrixRuns === 0) return LIVE_NOT_RUN_TEXT;
  return SURFACE_VERIFICATION_LABELS[kind];
}

const matrixText = (m: GuaranteeMatrixRow | undefined): string => {
  if (!m) return 'not in the guarantee matrix';
  if (m.status === 'not-measured' && m.pending) return `not measured yet, waits for ${m.pending}`;
  return STATUS_TEXT[m.status].split(':')[0]!;
};

const observedAny = (m: GuaranteeMatrixRow): boolean => [m.cells.start, m.cells.timeout, m.cells.deny, m.invalidOutput].some((c) => c.observed > 0);

/** One tier of one surface, under the claim rule in the header. Pure. */
export function deriveSurfaceTier(surface: Surface, tier: SurfaceTier, matrix: GuaranteeMatrixRow[], rows: GuaranteeRow[] = GUARANTEE_ROWS, gateOpen = true): SurfaceTierView {
  const g = rows.find((r) => r.id === tier.row);
  const m = matrix.find((r) => r.id === tier.row);
  const view = (claim: string | null, display: string, caveat: string | null): SurfaceTierView => ({
    ...tier,
    label: g?.label ?? tier.row,
    waitsOnMeasurement: !g || (m?.status !== 'matches' && m?.status !== 'differs'),
    claim, display,
    caveat: [caveat, tier.qualifier].filter((x): x is string => Boolean(x)).join('; ') || null,
    matrix: {
      status: m?.status ?? 'missing',
      text: matrixText(m),
      reasons: m?.reasons ?? [],
      cells: m ? { start: m.cells.start.display, timeout: m.cells.timeout.display, deny: m.cells.deny.display } : null,
      observed: m ? observedAny(m) : false,
    },
  });
  if (!g) return view(null, 'no tier claimed', `§3 has no row ${tier.row}`);
  if (!surface.landed) return view(null, 'not landed yet', `§3 at launch: "${tier.section3}"${surface.landsIn ? `; lands in ${surface.landsIn}` : ''}`);
  if (!gateOpen && surface.statusGate) return view(null, STATUS_GATE_TEXT[surface.statusGate], `§3 once verified: "${tier.section3}"`);
  if (m?.status === 'differs') return view(null, 'no tier claimed', 'differs from §3: shown as observed in the coverage view, the table needs a correction');
  // A `per 0.8` row claims nothing until the maintainers update §3 from the measurement (a Windows managed tier says so).
  if (g.tier.claimed === null) return view(null, tier.modes.includes('windows-managed') ? WINDOWS_NOT_CLAIMED_TEXT : 'no tier claimed', `§3: "${tier.section3}"`);
  // Every tier is claimed only through the matrix (the claim gate met, the `matches`), as the
  // coverage view and docs/connectors/guarantees.md show it; a fixed tier shows §3's text once it matches.
  if (m?.status === 'matches' && m.tier === g.tier.claimed) return view(g.tier.claimed, g.tier.whileUnclaimed === null ? tier.section3 : g.tier.claimed, null);
  // The plugin row: §3's own value for while it is unclaimed (T5), with the stronger one named.
  if (g.tier.whileUnclaimed !== null) return view(g.tier.whileUnclaimed, g.tier.whileUnclaimed, `${g.tier.claimed} expected, unconfirmed`);
  // Otherwise §3's tier is what launch promises, not a claim: no tier until the row is measured.
  return view(null, 'no tier claimed', `§3: "${tier.section3}"`);
}

function verificationState(surface: Surface, record: CapabilitiesFile): SurfaceView['verificationState'] {
  if (!surface.runtime || surface.verification.kind === 'none') return { recordedFixtures: 0, matrixRuns: 0, summary: 'nothing verifies it yet' };
  const rc = record.runtimes[surface.runtime];
  const rows = new Set(surface.tiers.map((x) => x.row));
  let recordedFixtures = 0;
  let matrixRuns = 0;
  const entries = [...Object.values(rc?.versions ?? {}), ...Object.values(rc?.ide?.versions ?? {})];
  for (const e of entries) {
    if ('payloads' in e) recordedFixtures += Object.values(e.payloads).reduce((n, files) => n + files.length, 0);
    matrixRuns += (e.matrixRuns ?? []).filter((r) => r.rows.some((id) => rows.has(id))).length;
  }
  const parts = [recordedFixtures ? `${recordedFixtures} recorded fixture(s)` : 'no recorded fixtures yet', matrixRuns ? `${matrixRuns} matrix run(s) recorded` : 'no live run recorded yet'];
  return { recordedFixtures, matrixRuns, summary: parts.join('; ') };
}

/** Every surface, with the tier it may claim today against a capabilities record. Pure. */
export function deriveSurfaces(record: CapabilitiesFile = CAPABILITIES, matrix: GuaranteeMatrixRow[] = record === CAPABILITIES ? GUARANTEE_MATRIX : deriveGuaranteeMatrix(record), surfaces: Surface[] = SURFACES, rows: GuaranteeRow[] = GUARANTEE_ROWS): SurfaceView[] {
  return surfaces.map((s) => {
    const statusGateOpen = s.statusGate ? STATUS_GATE_OPEN[s.statusGate](record) : true;
    const state = verificationState(s, record);
    return {
      ...s,
      statusShown: statusGateOpen ? s.statusText : STATUS_GATE_TEXT[s.statusGate!],
      statusGateOpen,
      tiers: s.tiers.map((tier) => deriveSurfaceTier(s, tier, matrix, rows, statusGateOpen)),
      verificationState: state,
      verificationShown: verificationShownFor(s.verification.kind, state),
    };
  });
}

/** The surface matrix as published: the committed record. */
export const SURFACE_MATRIX: SurfaceView[] = deriveSurfaces();

const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

/** The observed cells of a tier's matrix row ("cannot start / times out / explicit deny"), once a run recorded any; else null. Pure. */
export function observedCellsText(v: SurfaceTierView): string | null {
  return v.matrix.observed && v.matrix.cells ? `observed: ${v.matrix.cells.start} / ${v.matrix.cells.timeout} / ${v.matrix.cells.deny}` : null;
}

/**
 * One tier as the docs table writes it: §3's row (which names the install), what is shown, and
 * for a tier that waits on a measurement, the matrix state and (for one that claims nothing) the
 * observed cells. Pure.
 */
export function surfaceTierText(v: SurfaceTierView): string {
  const measured = v.waitsOnMeasurement && v.display !== 'not landed yet';
  const extra = [v.caveat, measured ? v.matrix.text : null, measured && v.claim === null ? observedCellsText(v) : null].filter(Boolean);
  return `${v.label}: ${v.display}${extra.length ? ` (${extra.join('; ')})` : ''}`;
}

/** The table in `docs/connectors/README.md`, between the markers. Pure. */
export function surfacesMarkdown(views: SurfaceView[] = SURFACE_MATRIX): string {
  const head = [
    '| Surface | Status at launch | How | Tier per install mode (what is shown today) | Verified by | Landed |',
    '|---|---|---|---|---|---|',
  ];
  const lines = views.map((v) => {
    const status = v.statusShown === v.statusText ? v.statusText : `${v.statusText} (today: ${v.statusShown})`;
    const tiers = v.tiers.length ? v.tiers.map(surfaceTierText).join('<br>') : 'none: §3 has no row for this surface';
    const verified = v.verification.kind === 'none' ? `none: ${v.verification.note}` : `${v.verificationShown}: ${v.verification.refs.map((r) => `\`${r}\``).join(', ')}`;
    const landed = v.landed ? 'yes' : v.landsIn ? `no (lands in ${v.landsIn})` : 'no';
    return `| ${esc(v.surface)} | ${esc(status)} | ${esc(v.how)} | ${esc(tiers)} | ${esc(verified)} | ${landed} |`;
  });
  const counts = SURFACE_STATUSES.map((s) => `${views.filter((v) => v.status === s).length} ${s}`).join(', ');
  return [...head, ...lines, '', `${views.length} surfaces: ${counts}; ${views.filter((v) => v.landed).length} landed.`].join('\n');
}

export const SURFACES_DOC_BEGIN = '<!-- surfaces:begin (generated from packages/connectors/src/surfaces.ts by `pnpm --filter @governagents/connectors run surfaces:docs`; do not edit by hand) -->';
export const SURFACES_DOC_END = '<!-- surfaces:end -->';

/** The document with its generated surfaces table replaced. Throws when the markers are missing. Pure. */
export function withSurfacesTable(doc: string, table: string = surfacesMarkdown()): string {
  const b = doc.indexOf(SURFACES_DOC_BEGIN);
  const e = doc.indexOf(SURFACES_DOC_END);
  if (b < 0 || e < 0 || e < b) throw new Error(`docs/connectors/README.md must hold the markers:\n${SURFACES_DOC_BEGIN}\n${SURFACES_DOC_END}`);
  return `${doc.slice(0, b + SURFACES_DOC_BEGIN.length)}\n\n${table}\n\n${doc.slice(e)}`;
}
