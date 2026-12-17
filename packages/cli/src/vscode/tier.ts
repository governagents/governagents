/**
 * One lookup, shared by doctor's `vscode-harness` check
 * (`../doctor/checks/vscode-harness.ts`) and the managed installer's tier summary (`../managed/tier-summary.ts`), so the
 * two never say different things.
 *
 * The routes, and what §3 says of each (`GUARANTEE_ROWS` in `@governagents/connectors`):
 *
 *   user-repo   VS Code's Local harness reading Govern Agents' user or repository hook files: T5. T5 is stated without a
 *               measurement, as for every user install (no tier stronger than T5 is stated unmeasured).
 *   plugin      the Local harness with the force-enabled Govern Agents plugin (the plugin, the device policies):
 *               §3's T4 "once measured on the shipped plugin", T5 until then.
 *   agent-host  VS Code 1.142 and later on the Copilot Agent Host (the Copilot coverage opt-in): "per 0.8; nothing
 *               claimed until measured". Below its minimum version the routing does not apply.
 *
 * On Windows only a row measured on Windows counts (`vscode-windows`); the macOS and Linux rows never stand for it.
 *
 * A tier is quoted only from a `GUARANTEE_MATRIX` row whose status is `matches` (so its claim gate is met: for the plugin
 * row that is the run on the shipped plugin, `3.4a-shipped-plugin`), observed on this OS, from observations of this
 * VS Code release line (the same major and minor version as the installed one; a patch release is the same line).
 * Anything else, a version that is not known among them, answers no tier and the reason. The rows carry no plugin
 * version; if a re-check per plugin release is wanted, the owner adds `pluginVersion` to the plugin row first, and
 * nothing here reads one before then.
 *
 * Pure: no I/O. Open source (`packages/cli`).
 */
import { GUARANTEE_MATRIX, GUARANTEE_ROWS, inRange, type CapabilityOs, type GuaranteeMatrixRow, type GuaranteeRow, type GuaranteeStatus } from '@governagents/connectors';

export const VSCODE_ROUTES = ['user-repo', 'plugin', 'agent-host'] as const;
export type VscodeRoute = (typeof VSCODE_ROUTES)[number];

/** How a route is named in doctor's lines and the installer's summary. */
export const VSCODE_ROUTE_LABELS: Readonly<Record<VscodeRoute, string>> = Object.freeze({
  'user-repo': 'Local harness, user or repo install',
  plugin: 'Local harness with the force-enabled Govern Agents plugin',
  'agent-host': 'Copilot Agent Host (the Copilot coverage opt-in)',
});

/** The `--installed-by` label a route's hook carries: the heartbeat evidence for that route. */
export const VSCODE_ROUTE_INSTALLED_BY: Readonly<Record<Exclude<VscodeRoute, 'user-repo'>, string>> = Object.freeze({ plugin: 'vscode-plugin', 'agent-host': 'copilot-policy-d' });

/** §3's tier for a user or repo install, stated without a measurement (a user install is T5, best effort). */
export const VSCODE_USER_INSTALL_TIER = 'T5';

/** Printed with every VS Code tier: what VS Code coverage never reaches. */
export const VSCODE_LOCAL_WORKSPACES_ONLY = 'local workspaces only: Dev Containers, SSH, WSL and Tunnel hosts are not covered';

export const VSCODE_EXPECTED_UNCONFIRMED = 'expected, unconfirmed';

export type VscodeTierStatus = GuaranteeStatus | 'no-row' | 'version-unknown' | 'other-os' | 'other-version' | 'not-applicable';

export interface VscodeTierLookup {
  route: VscodeRoute;
  os: CapabilityOs;
  /** The installed VS Code, as read (null: unknown). */
  version: string | null;
  /** The §3 row the route falls in (null: none here, or the version decides and is unknown). */
  rowId: string | null;
  status: VscodeTierStatus;
  /** The measured tier: only for a `matches` row observed on this OS for this VS Code release line. */
  tier: string | null;
  /** The tier §3 claims for the route once it is measured (the plugin row's T4); null where §3 claims none yet. */
  claimable: string | null;
  /** The VS Code version the row's observations come from, when it has any. */
  measuredOn: string | null;
  /** Why there is no tier; empty when there is one. */
  reason: string;
  /** Agent Host only: the first VS Code version the routing applies to (from the row's range). */
  minimumVersion: string | null;
}

const OS_LABEL: Record<CapabilityOs, string> = { darwin: 'macOS', linux: 'Linux', windows: 'Windows' };
export const vscodeOsLabel = (os: CapabilityOs): string => OS_LABEL[os];

/** The major and minor version (`1.142`), or null for something that is not a version. */
function releaseLine(v: string): string | null {
  const m = /^(\d+)\.(\d+)/.exec(v.replace(/^ide /, ''));
  return m ? `${m[1]}.${m[2]}` : null;
}

function routeMatches(route: VscodeRoute, r: GuaranteeRow): boolean {
  if (!(r.runtimes as readonly string[]).includes('copilot-vscode')) return false;
  switch (route) {
    case 'user-repo': return r.harness === 'local' && !r.plugin && (r.installModes.includes('user') || r.installModes.includes('project'));
    case 'plugin': return r.harness === 'local' && r.plugin === true && r.installModes.includes('managed');
    case 'agent-host': return r.harness === 'agent-host' && r.installModes.includes('managed');
  }
}

/** §3's rows for a route on an OS: a Windows row only on Windows, and the other rows only elsewhere. */
export function vscodeRowsFor(route: VscodeRoute, os: CapabilityOs, rows: readonly GuaranteeRow[] = GUARANTEE_ROWS): GuaranteeRow[] {
  return rows.filter((r) => routeMatches(route, r) && (os === 'windows' ? r.os.includes('windows') : !r.os.includes('windows')));
}

function statusReason(row: GuaranteeMatrixRow): string {
  switch (row.status) {
    case 'not-measured': return `the guarantee matrix has not measured "${row.label}" yet`;
    case 'differs': return `the guarantee matrix observed something other than §3 for "${row.label}", so no tier is claimed`;
    case 'measured-not-claimed': return `"${row.label}" is measured but not claimed yet${row.gate.missing.length ? ` (no recorded run by ${row.gate.missing.join(', ')})` : ''}`;
    default: return '';
  }
}

/** The route's tier on this machine as the matrix measured it, or why there is none. Pure. */
export function vscodeMeasuredTier(input: { route: VscodeRoute; version: string | null; os: CapabilityOs; matrix?: readonly GuaranteeMatrixRow[]; rows?: readonly GuaranteeRow[] }): VscodeTierLookup {
  const { route, version, os } = input;
  const matrix = input.matrix ?? GUARANTEE_MATRIX;
  const all = vscodeRowsFor(route, os, input.rows ?? GUARANTEE_ROWS);
  const minimumVersion = route === 'agent-host' ? all.map((r) => r.versions?.atLeast).find((v): v is string => Boolean(v)) ?? null : null;
  const base = { route, os, version, minimumVersion };
  const none = (status: VscodeTierStatus, reason: string, row: GuaranteeRow | null = null, measuredOn: string | null = null): VscodeTierLookup => ({ ...base, rowId: row?.id ?? null, status, tier: null, claimable: row?.tier.claimed ?? null, measuredOn, reason });
  if (all.length === 0) return none('no-row', `no row of the guarantee matrix covers the VS Code ${VSCODE_ROUTE_LABELS[route]} on ${OS_LABEL[os]}`);
  const ranged = all.some((r) => r.versions);
  if (ranged && !version) return none('version-unknown', 'the installed VS Code version is not known, so no measured row can be matched to it', all.length === 1 ? all[0]! : null);
  const fit = version ? all.filter((r) => inRange(version, r.versions)) : all;
  if (fit.length === 0) {
    const below = minimumVersion !== null && version !== null && /^\d/.test(version) && !inRange(version, { atLeast: minimumVersion });
    return below
      ? none('not-applicable', `the Agent Host routing applies from VS Code ${minimumVersion}; this is VS Code ${version}`, all[0]!)
      : none('no-row', `no row of the guarantee matrix covers VS Code ${version} on this route`);
  }
  if (fit.length > 1) return none('version-unknown', 'the guarantee matrix has a row per version range here, and the version does not pick one');
  const spec = fit[0]!;
  const row = matrix.find((x) => x.id === spec.id);
  if (!row) return none('no-row', `the guarantee matrix in this release has no row ${spec.id}`, spec);
  const provenance = row.provenance.filter((p) => p.runtime === 'copilot-vscode' && p.dates.length > 0);
  const measuredOn = provenance.find((p) => p.os.includes(os))?.version.replace(/^ide /, '') ?? provenance[0]?.version.replace(/^ide /, '') ?? null;
  if (row.status !== 'matches' || !row.tier) return none(row.status === 'matches' ? 'measured-not-claimed' : row.status, statusReason(row) || `"${row.label}" claims no tier yet`, spec, measuredOn);
  if (!row.osObserved.includes(os)) return none('other-os', `"${row.label}" was measured on ${row.osObserved.map((o) => OS_LABEL[o]).join(' and ') || 'another OS'}, not on ${OS_LABEL[os]}`, spec, measuredOn);
  if (!version) return none('version-unknown', `"${row.label}" was measured on VS Code ${measuredOn ?? 'another version'}, and the installed version is not known`, spec, measuredOn);
  const line = releaseLine(version);
  const onThisLine = provenance.filter((p) => p.os.includes(os)).find((p) => line !== null && releaseLine(p.version) === line);
  if (!onThisLine) return none('other-version', `"${row.label}" was measured on VS Code ${measuredOn ?? 'another version'}, not on ${version}`, spec, measuredOn);
  return { ...base, rowId: row.id, status: 'matches', tier: row.tier, claimable: spec.tier.claimed, measuredOn: onThisLine.version.replace(/^ide /, ''), reason: '' };
}
