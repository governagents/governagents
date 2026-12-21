/**
 * The scan summary: the one definition of what a signed-in `governagents scan` sends.
 *
 *   - Per runtime found (installed, or with a hook file): its version, its overall status, the hook
 *     status per install mode (present, trusted, fail-closed, switched off) and the number of MCP
 *     servers in the configs it reads, and whether it runs its commands in its own sandbox.
 *   - The number of plaintext credential files per type.
 *
 * It holds **no value, no fingerprint and no path**: every field is an enum, a boolean, a count or a
 * version string cut to `parseVersion`'s shape (digits, dots, one `-suffix`), so nothing read from a
 * file can ride along. The server's matching zod schema (`ScanSummarySchema`,
 * `packages/tenant/src/machine-scans.ts`, strict at every level) refuses any other key, and both
 * sides are pinned to `packages/cli/test/fixtures/scan-summary.golden.json`. The Windows track
 * reuses `buildScanSummary` unchanged. Adding a field (a path or a fingerprint, say) is a change to
 * this step and to the server schema first, and a maintainer question.
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import type { HookInstallMode } from '@governagents/connectors';
import type { AgentSandboxState } from '../sandbox/state';
import { CREDENTIAL_TYPES, type CredentialType } from './credentials';
import type { FailClosedState, HookFileReport, HookPresence, TrustState } from './hooks';
import type { RuntimeStatus, ScanReport } from './report';
import type { ScanRuntime } from './runtimes';

/** The format number (`format`); the server refuses any other. */
export const SCAN_SUMMARY_FORMAT = 1;

/** The install modes in the order the summary lists them. */
export const SUMMARY_HOOK_MODES: readonly HookInstallMode[] = Object.freeze(['user', 'repo', 'managed']);

/** A version the server takes (`SCAN_RUNTIME_VERSION_RE` there): digits, one to five dotted parts more, one `-suffix`. */
export const SUMMARY_VERSION_RE = /^\d{1,9}(?:\.\d{1,9}){1,5}(?:-[0-9A-Za-z]{1,40})?$/;
const VERSION_IN_TEXT = /\d{1,9}(?:\.\d{1,9}){1,5}(?:-[0-9A-Za-z]{1,40})?/;

export interface ScanSummaryHookMode {
  /** The best of the mode's files: `present`, then `partial`, `unreadable`, `absent`. */
  present: HookPresence;
  /** Over the mode's files with a Govern Agents entry: `no` if any is fail-open, `unknown` if any does not show it, else `yes`; null with none. */
  failClosed: FailClosedState | null;
  /** Over the same files, the weakest: `untrusted`, `unknown`, `not-recorded`, `by-policy`, `trusted`; null with none. */
  trust: TrustState | null;
  /** A settings key the hooks need is set otherwise in one of the mode's files. */
  switchedOff: boolean;
}

export interface ScanSummaryRuntime {
  runtime: ScanRuntime;
  installed: boolean;
  /** Cut to `SUMMARY_VERSION_RE`; null when the runtime gave none in that shape. */
  version: string | null;
  status: RuntimeStatus;
  /** One entry per install mode the scan read a hook file for. */
  hooks: Partial<Record<HookInstallMode, ScanSummaryHookMode>>;
  /** MCP servers in the config files this runtime reads (a shared file counts for each runtime that reads it). */
  mcpServers: number;
  /** Whether it runs its commands in its own sandbox; absent when it is not installed. */
  sandbox?: AgentSandboxState;
}

export interface ScanSummary {
  format: typeof SCAN_SUMMARY_FORMAT;
  /** This CLI's version (`governagents --version`). */
  scanVersion: string;
  runtimes: ScanSummaryRuntime[];
  /** Plaintext credential files per type: files with at least one credential. */
  credentialFiles: Record<CredentialType, number>;
}

/** A version in the server's shape, or null: the version itself when it already is, else the first one in the text. */
export function summaryVersion(v: string | null): string | null {
  if (v === null) return null;
  const t = v.trim();
  if (t.length <= 64 && SUMMARY_VERSION_RE.test(t)) return t;
  const m = VERSION_IN_TEXT.exec(t)?.[0] ?? null;
  return m !== null && SUMMARY_VERSION_RE.test(m) ? m : null;
}

const PRESENCE_RANK: Readonly<Record<HookPresence, number>> = { present: 3, partial: 2, unreadable: 1, absent: 0 };
const TRUST_RANK: Readonly<Record<TrustState, number>> = { untrusted: 0, unknown: 1, 'not-recorded': 2, 'by-policy': 3, trusted: 4 };

function modeSummary(files: readonly HookFileReport[]): ScanSummaryHookMode {
  const present = files.reduce<HookPresence>((best, f) => (PRESENCE_RANK[f.present] > PRESENCE_RANK[best] ? f.present : best), 'absent');
  const hooked = files.filter((f) => f.present === 'present' || f.present === 'partial');
  const failClosed: FailClosedState | null = hooked.length === 0 ? null : hooked.some((f) => f.failClosed === 'no') ? 'no' : hooked.some((f) => f.failClosed === 'unknown') ? 'unknown' : 'yes';
  const trust: TrustState | null = hooked.length === 0 ? null : hooked.reduce<TrustState>((worst, f) => (TRUST_RANK[f.trust] < TRUST_RANK[worst] ? f.trust : worst), 'trusted');
  return { present, failClosed, trust, switchedOff: files.some((f) => f.switchedOff !== null) };
}

/** The summary of a report (see the header). Pure: the same report gives the same summary. */
export function buildScanSummary(report: Pick<ScanReport, 'build' | 'runtimes' | 'mcpServers' | 'credentialFiles'>): ScanSummary {
  const runtimes: ScanSummaryRuntime[] = [];
  for (const r of report.runtimes) {
    if (!r.installed && r.status === 'not-found') continue;
    const hooks: Partial<Record<HookInstallMode, ScanSummaryHookMode>> = {};
    for (const mode of SUMMARY_HOOK_MODES) {
      const files = r.hooks.filter((h) => h.mode === mode);
      if (files.length > 0) hooks[mode] = modeSummary(files);
    }
    runtimes.push({
      runtime: r.runtime,
      installed: r.installed,
      version: summaryVersion(r.version),
      status: r.status,
      hooks,
      mcpServers: report.mcpServers.filter((s) => s.runtimes.includes(r.runtime)).length,
      ...(r.sandbox ? { sandbox: r.sandbox.state } : {}),
    });
  }
  const credentialFiles = Object.fromEntries(CREDENTIAL_TYPES.map((t) => [t, 0])) as Record<CredentialType, number>;
  for (const f of report.credentialFiles) if (f.credentials.length > 0) credentialFiles[f.type] += 1;
  return { format: SCAN_SUMMARY_FORMAT, scanVersion: report.build.version, runtimes, credentialFiles };
}
