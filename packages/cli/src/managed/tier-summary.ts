/**
 * The managed installer's tier summary.
 *
 * Per runtime the install wrote (its version, the managed install mode, this OS), the `GUARANTEE_MATRIX` row
 * (`@governagents/connectors`, compiled into this release) for that runtime and mode. The line names the
 * row's tier only when the row's status is `matches` and the row was observed on this OS; otherwise it says "expected,
 * unconfirmed" and names no tier. So nothing printed is stronger than §3, and nothing stronger than T5 is stated where
 * the matrix did not measure it. The §3 tiers the matrix is expected to record (the golden tests' fixture rows):
 *
 *   Claude Code v2.1.295+ managed     T3, plus T2 native rules; before v2.1.295: T4 if managed;
 *   Cursor enterprise hooks           T3 (IDE documented; CLI parity unverified);
 *   Codex managed                     T4, plus T2 native rules;
 *   Copilot CLI policy.d              T3 except timeout; its native floor only with the Copilot coverage opt-in, and no
 *                                     row of the matrix measures that floor, so it is "expected, unconfirmed" even then;
 *   VS Code                   a line per route the install set up (`../vscode/tier.ts`, the lookup doctor's
 *                                     `vscode-harness` check uses): the Local harness with the force-enabled plugin is
 *                                     T5, with "T4 expected, unconfirmed", until the matrix row on the shipped plugin is
 *                                     `matches`, then T4; VS Code 1.142+ on the Agent Host (the Copilot coverage opt-in)
 *                                     is "expected, unconfirmed" until measured, then the measured tier ("routing does
 *                                     not apply" below 1.142); a user or repo install is T5; every line says "local
 *                                     workspaces only". The summary runs before any VS Code session exists, so it never
 *                                     has runtime evidence: it quotes a measured row or says "expected, unconfirmed", and
 *                                     points to `governagents doctor` for the runtime check;
 *   Windows                    a runtime's line only from a row measured on Windows (VS Code too: no T5 line there),
 *                                     never above the same runtime's managed row in §3 (a stronger Windows tier is capped at
 *                                     it); a measured `per 0.8` row §3 has not taken up says "measured, not claimed"; Copilot
 *                                     CLI has "policy.d hooks, no T2 floor" there, and Codex without a
 *                                     machine-wide location is "user install (T5); hooks are written by governagents init".
 *
 *
 * Claude Code has two rows, split at v2.1.295. The installer runs as root and never runs a program an account could
 * replace, so it does not read the runtimes' versions: a Claude Code line without a version names no tier.
 * `governagents init`, run as the developer on a managed machine, reads the versions and prints the same lines with them.
 * A Claude Code that needs the admin step (server-managed settings, an MDM profile) is not covered yet, so no tier.
 * Every summary ends with the local-admin caveat.
 *
 * Pure: no I/O (the caller passes what it read). Open source (`packages/cli`).
 */
import { GUARANTEE_MATRIX, GUARANTEE_ROWS, inRange, MANAGED_INSTALL_CAVEAT, type CapabilityOs, type GuaranteeMatrixRow, type GuaranteeRow, type GuaranteeStatus } from '@governagents/connectors';
import { compileNativeFloor, COPILOT_FLOOR_SYNTAX } from '@governagents/policy/floors';
import { WRITER_LABELS } from '../writers/types';
import { VSCODE_LOCAL_WORKSPACES_ONLY, VSCODE_ROUTE_LABELS, VSCODE_USER_INSTALL_TIER, vscodeMeasuredTier, type VscodeRoute, type VscodeTierStatus } from '../vscode/tier';

export const EXPECTED_UNCONFIRMED = 'expected, unconfirmed';
/** A row the matrix measured whose tier §3 has not taken up yet (status `measured-not-claimed`). */
export const MEASURED_NOT_CLAIMED = 'measured, not claimed';
/** Copilot CLI on a Windows managed install. */
export const COPILOT_WINDOWS_NO_FLOOR = 'policy.d hooks, no T2 floor (the Copilot managed-settings file is not written on Windows)';
/** Codex on a Windows machine with no machine-wide Codex location. */
export const CODEX_WINDOWS_USER_INSTALL = 'user install (T5); hooks are written by governagents init';

/** One runtime the managed install wrote. */
export interface TierSummaryRuntime {
  runtime: string;
  /** Its version, where the caller read it (init, as the developer); null for the installer. */
  version: string | null;
  /** False: the managed files do not apply until an admin step is done (Claude Code's server-managed settings, an MDM profile). */
  covered?: boolean;
  /** Copilot CLI: whether the Copilot coverage opt-in wrote the native floor keys. */
  floorWritten?: boolean;
  
  windowsUserInstall?: boolean;
  
  vscodeRoutes?: readonly VscodeRoute[];
}

export interface TierSummaryInput {
  /** The OS as `process.platform` names it (`win32` is Windows). */
  platform: string;
  runtimes: readonly TierSummaryRuntime[];
  /** The published matrix (default `GUARANTEE_MATRIX`); tests pass a fixture. */
  matrix?: readonly GuaranteeMatrixRow[];
  /** §3's rows (default `GUARANTEE_ROWS`): which row a runtime, a mode, a version and an OS fall in. */
  rows?: readonly GuaranteeRow[];
}

export type TierLineStatus = GuaranteeStatus | 'no-row' | 'version-unknown' | 'not-covered' | 'other-os' | 'user-install' | Exclude<VscodeTierStatus, GuaranteeStatus>;

export interface TierLine {
  runtime: string;
  label: string;
  version: string | null;
  /** The matrix row the line comes from (null: none, or the version decides between two). */
  rowId: string | null;
  status: TierLineStatus;
  /** The row's tier: only for a `matches` row observed on this OS (and VS Code release line); a VS Code user or repo install's line carries §3's T5. */
  tier: string | null;
  text: string;
  /** The VS Code route the line is about. */
  route?: VscodeRoute;
}

export interface TierSummary {
  os: CapabilityOs;
  lines: TierLine[];
  caveat: string;
}

const OS_LABEL: Record<CapabilityOs, string> = { darwin: 'macOS', linux: 'Linux', windows: 'Windows' };

/** `process.platform` as the matrix names an OS. */
export function capabilityOs(platform: string): CapabilityOs {
  return platform === 'win32' || platform === 'windows' ? 'windows' : platform === 'darwin' ? 'darwin' : 'linux';
}

const labelOf = (runtime: string) => (WRITER_LABELS as Record<string, string>)[runtime] ?? runtime;

/** §3's managed rows for a runtime on an OS (a Windows row only on Windows, and the other rows only elsewhere). */
function candidates(rows: readonly GuaranteeRow[], runtime: string, os: CapabilityOs): GuaranteeRow[] {
  return rows.filter((r) => (r.runtimes as readonly string[]).includes(runtime) && r.installModes.includes('managed') && !r.harness && (os === 'windows' ? r.os.includes('windows') : !r.os.includes('windows')));
}

function reasonOf(row: GuaranteeMatrixRow, os: CapabilityOs): string {
  switch (row.status) {
    case 'not-measured': return `the guarantee matrix has not measured "${row.label}" yet`;
    case 'differs': return `the guarantee matrix observed something other than §3 for "${row.label}", so no tier is claimed`;
    case 'measured-not-claimed': return `"${row.label}" is measured, and the guarantee table has not been updated from the result yet`;
    default: return `"${row.label}" was measured on ${row.osObserved.map((o) => OS_LABEL[o]).join(' and ') || 'another OS'}, not on ${OS_LABEL[os]}`;
  }
}

const DOCTOR_POINTER = 'governagents doctor checks the runtime evidence after the first VS Code session';

/** VS Code's lines, one per route, from the lookup doctor's `vscode-harness` check uses. */
function vscodeLines(r: TierSummaryRuntime, os: CapabilityOs, matrix: readonly GuaranteeMatrixRow[], rows: readonly GuaranteeRow[]): TierLine[] {
  const who = `VS Code${r.version ? ` ${r.version}` : ''}`;
  const routes: VscodeRoute[] = [...new Set<VscodeRoute>(r.vscodeRoutes ?? ['plugin'])];
  return routes.map((route): TierLine => {
    const base = { runtime: r.runtime, label: 'VS Code', version: r.version, route };
    const head = `${who}, ${VSCODE_ROUTE_LABELS[route]}`;
    const t = vscodeMeasuredTier({ route, version: r.version, os, matrix, rows });
    if (route === 'user-repo' && os !== 'windows') {
      return { ...base, rowId: t.rowId, status: t.status, tier: VSCODE_USER_INSTALL_TIER, text: `${head}: ${VSCODE_USER_INSTALL_TIER} (best effort: the Local harness lets a call proceed when the hook cannot start, crashes or times out); ${VSCODE_LOCAL_WORKSPACES_ONLY}` };
    }
    if (t.tier) return { ...base, rowId: t.rowId, status: t.status, tier: t.tier, text: `${head}: ${t.tier} (measured by the guarantee matrix on ${OS_LABEL[os]} for VS Code ${t.measuredOn}); ${VSCODE_LOCAL_WORKSPACES_ONLY}; ${DOCTOR_POINTER}` };
    if (t.status === 'not-applicable') return { ...base, rowId: t.rowId, status: t.status, tier: null, text: `${head}: routing does not apply on this version (${t.reason}); the Copilot managed-settings file still serves Copilot CLI` };
    // The plugin route's floor is T5 (as a user install) until the shipped plugin is measured; never on Windows.
    const floor = route === 'plugin' && os !== 'windows' ? `${VSCODE_USER_INSTALL_TIER}, with ${t.claimable ?? 'a stronger tier'} ${EXPECTED_UNCONFIRMED}` : EXPECTED_UNCONFIRMED;
    return { ...base, rowId: t.rowId, status: t.status, tier: null, text: `${head}: ${floor} (${t.reason}); ${VSCODE_LOCAL_WORKSPACES_ONLY}; ${DOCTOR_POINTER}` };
  });
}

/** The strength of a §3 tier text: the number of its first `T<n>` (a lower number is stronger); null when it names none. */
export function tierRank(tier: string | null): number | null {
  const m = tier ? /\bT(\d)\b/.exec(tier) : null;
  return m ? Number(m[1]) : null;
}

/** §3's managed row for the runtime off Windows, the one a Windows tier may never be stronger than. */
function section3ManagedTier(rows: readonly GuaranteeRow[], runtime: string, version: string | null): string | null {
  const off = rows.filter((x) => (x.runtimes as readonly string[]).includes(runtime) && x.installModes.includes('managed') && !x.harness && !x.os.includes('windows'));
  const fit = version ? off.filter((x) => inRange(version, x.versions)) : off;
  return fit.length === 1 ? fit[0]!.tier.section3 : null;
}

function lineFor(r: TierSummaryRuntime, os: CapabilityOs, matrix: readonly GuaranteeMatrixRow[], rows: readonly GuaranteeRow[]): TierLine | null {
  const label = labelOf(r.runtime);
  const who = `${label}${r.version ? ` ${r.version}` : ''}`;
  const base = { runtime: r.runtime, label, version: r.version };
  // Codex on a Windows machine with no machine-wide location is a user install.
  if (os === 'windows' && r.windowsUserInstall) return { ...base, rowId: null, status: 'user-install', tier: 'T5', text: `${who}: ${CODEX_WINDOWS_USER_INSTALL}` };
  const copilot = r.runtime === 'copilot-cli'
    ? os === 'windows'
      ? `; ${COPILOT_WINDOWS_NO_FLOOR}`
      : r.floorWritten
        ? `; its native floor (the Copilot coverage opt-in) is written, ${EXPECTED_UNCONFIRMED}: no row of the guarantee matrix measures it`
        : '; no native floor: the workspace has not opted into Copilot coverage'
    : '';
  if (r.covered === false) return { ...base, rowId: null, status: 'not-covered', tier: null, text: `${who}: not covered until the admin step above is done, so no tier${copilot}` };
  const all = candidates(rows, r.runtime, os);
  const fit = r.version ? all.filter((x) => inRange(r.version!, x.versions)) : all;
  if (fit.length === 0) return { ...base, rowId: null, status: 'no-row', tier: null, text: `${who}: ${EXPECTED_UNCONFIRMED} (no row of the guarantee matrix covers it on ${OS_LABEL[os]})${copilot}` };
  if (fit.length > 1) {
    return { ...base, rowId: null, status: 'version-unknown', tier: null, text: `${who}: ${EXPECTED_UNCONFIRMED} (the guarantee matrix has a row per version range, and the installer does not run a program an account could replace to read the version; governagents init and doctor, run as the developer, read it)${copilot}` };
  }
  const row = matrix.find((x) => x.id === fit[0]!.id);
  if (!row) return { ...base, rowId: fit[0]!.id, status: 'no-row', tier: null, text: `${who}: ${EXPECTED_UNCONFIRMED} (the guarantee matrix in this release has no row ${fit[0]!.id})${copilot}` };
  if (row.status === 'matches' && row.tier && row.osObserved.includes(os)) {
    // Never above the runtime's managed row in §3 (a Windows row measured stronger is capped at it).
    const cap = os === 'windows' ? section3ManagedTier(rows, r.runtime, r.version) : null;
    const capped = cap !== null && tierRank(cap) !== null && tierRank(row.tier) !== null && tierRank(row.tier)! < tierRank(cap)!;
    const tier = capped ? cap! : row.tier;
    return { ...base, rowId: row.id, status: 'matches', tier, text: `${who}: ${tier} (measured by the guarantee matrix on ${OS_LABEL[os]}${capped ? `; capped at §3's managed row for ${label}` : ''})${copilot}` };
  }
  // A measured row §3 has not taken up says so, and names no tier.
  if (row.status === 'measured-not-claimed') return { ...base, rowId: row.id, status: row.status, tier: null, text: `${who}: ${MEASURED_NOT_CLAIMED} (${reasonOf(row, os)})${copilot}` };
  return { ...base, rowId: row.id, status: row.status === 'matches' ? 'other-os' : row.status, tier: null, text: `${who}: ${EXPECTED_UNCONFIRMED} (${reasonOf(row, os)})${copilot}` };
}

/** The summary for the runtimes a managed install wrote. */
export function tierSummary(input: TierSummaryInput): TierSummary {
  const os = capabilityOs(input.platform);
  const matrix = input.matrix ?? GUARANTEE_MATRIX;
  const rows = input.rows ?? GUARANTEE_ROWS;
  const lines = input.runtimes.flatMap((r) => (r.runtime === 'copilot-vscode' ? vscodeLines(r, os, matrix, rows) : [lineFor(r, os, matrix, rows)])).filter((l): l is TierLine => l !== null);
  return { os, lines, caveat: MANAGED_INSTALL_CAVEAT };
}

/** The summary as lines: a heading, one line per runtime, then the local-admin caveat (unless the caller says it already). */
export function tierSummaryLines(s: TierSummary, opts: { caveat?: boolean } = {}): string[] {
  if (s.lines.length === 0) return [];
  const out = [`Guarantee tier per coding agent (managed install on ${OS_LABEL[s.os]}), as the guarantee matrix in this release measured it:`];
  for (const l of s.lines) out.push(`- ${l.text}`);
  if (opts.caveat !== false) out.push(s.caveat);
  return out;
}

/**
 * Whether the Copilot managed-settings file holds Copilot CLI's native floor (every compiled rule in `permissions.deny`).
 * `readText` reads a machine-wide file (null when absent); `init` passes its own reader, the installer the plan's state.
 */
export function copilotFloorWritten(readText: (path: string) => string | null, os: CapabilityOs): boolean {
  const file = os === 'windows' ? null : COPILOT_FLOOR_SYNTAX.settingsFiles[os];
  if (!file) return false;
  let doc: unknown;
  try { const t = readText(file); if (t === null) return false; doc = JSON.parse(t); } catch { return false; }
  const deny = (doc as { permissions?: { deny?: unknown } } | null)?.permissions?.deny;
  if (!Array.isArray(deny)) return false;
  return compileNativeFloor('copilot').rules.every((r) => deny.includes(r.rule));
}
