import { createHash } from 'node:crypto';
import { rootCertificates } from 'node:tls';
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import {
  CAPABILITY_RUNTIMES, HOOK_HEARTBEAT_STALE_AFTER_DAYS, PROTECTION_CHECKS, deriveProtectionReport, parseProtectionSnapshot,
  type ProtectionCheck, type ProtectionConfigState, type ProtectionReport, type ProtectionSnapshot,
} from '@governagents/connectors';
import { configForRuntime, readAgentKey } from '../hook/config';
import { hookFetch, type HookFetch } from '../hook/http-client';
import { allCommands, hookFileState } from './hook-files';
import type { DoctorContext } from './context';
import type { DoctorResult } from './types';

const CHECK_IDS: Record<ProtectionCheck, readonly string[]> = {
  'hook-config': ['hook-config', 'binary', 'key-permissions'],
  'hook-registration': ['hooks-present', 'codex-hooks-trusted'],
  'managed-config': [],
  daemon: ['daemon'],
  'credential-helpers': ['git-credential-helpers'],
  'credential-restrictions': ['broker-side-doors'],
  'project-overrides': ['project-hooks-disabled', 'copilot-repo-disable-all-hooks', 'double-registration'],
};

function configurationState(check: ProtectionCheck, runtime: string, results: readonly DoctorResult[]): ProtectionConfigState {
  const findings = results.filter((r) => CHECK_IDS[check].includes(r.check) && (!r.runtime || r.runtime === runtime));
  if (!findings.length) return 'unknown';
  if (findings.some((r) => r.status === 'fail')) return 'invalid';
  if (findings.some((r) => r.status === 'warn')) return 'unknown';
  // An ok side-door check can mean restrictions are deliberately disabled.
  return check === 'credential-restrictions' ? 'unknown' : 'present';
}

export async function collectProtectionReports(ctx: DoctorContext, results: readonly DoctorResult[]): Promise<ProtectionReport[]> {
  const reports: ProtectionReport[] = [];
  const now = new Date(ctx.now());
  for (const runtime of CAPABILITY_RUNTIMES) {
    const writerRuntime = ctx.writerRuntimes.find((r) => r === runtime);
    const detection = writerRuntime ? await ctx.detect(writerRuntime) : null;
    if (!detection?.installed && !results.some((r) => r.runtime === runtime)) continue;
    const versions = new Set(detection?.binaries.map((b) => b.version).filter((v) => v !== null));
    const cliOnly = !!detection?.binaries.length && detection.apps.length === 0;
    const checks = {} as Record<ProtectionCheck, ProtectionConfigState>;
    for (const check of PROTECTION_CHECKS) checks[check] = configurationState(check, runtime, results);
    const files = writerRuntime ? (['user', 'repo'] as const).map((mode) => hookFileState(ctx, writerRuntime, mode)).filter((s): s is NonNullable<typeof s> => s !== null && allCommands(s).length > 0) : [];
    // Fingerprint only allowlisted health facts; arbitrary runtime config can contain secrets.
    const configurationDigest = files.length ? createHash('sha256').update(JSON.stringify({ runtime, modes: files.map((s) => s.mode), checks })).digest('hex') : null;
    const cfg = ctx.hookConfig().result;
    const snapshot = parseProtectionSnapshot({
      schemaVersion: 1, collectedAt: now.toISOString(), runtime,
      runtimeVersion: cliOnly && versions.size === 1 && detection.binaries.every((b) => b.version !== null) ? detection.version : null,
      surface: cliOnly ? 'cli' : 'unknown',
      os: ctx.platform.os === 'win32' ? 'windows' : ctx.platform.os,
      // A managed Govern Agents config does not prove that the runtime's managed hooks are in force.
      installMode: cfg.ok && cfg.config.source === 'managed' ? 'unknown' : files.length === 1 ? files[0]!.mode === 'repo' ? 'project' : 'user' : 'unknown',
      swayantraVersion: ctx.build.version, configurationDigest, checks,
    });
    const event = await ctx.lastHookEvent(runtime);
    reports.push(deriveProtectionReport(snapshot, {
      now, freshnessMs: HOOK_HEARTBEAT_STALE_AFTER_DAYS * 86_400_000,
      observedAt: event.state === 'seen' ? event.at : null, capabilities: ctx.capabilities,
    }));
  }
  return reports;
}

export async function uploadProtectionSnapshot(ctx: DoctorContext, snapshot: ProtectionSnapshot, fetchImpl?: HookFetch): Promise<void> {
  const loaded = ctx.hookConfig().result;
  if (!loaded.ok) throw new Error('Protection upload requires a valid enrolled hook configuration');
  const config = configForRuntime(loaded.config, snapshot.runtime);
  const key = readAgentKey(config.keyPath, (p) => ctx.fs.readFile(p), (p) => ctx.fs.stat(p).size);
  if (!key.ok) throw new Error(key.reason);
  const path = `/t/${config.tenant}/agent/protection-report`;
  const body = JSON.stringify(snapshot);
  const headers = signedHeaders({ agentId: config.agentId, method: 'POST', path, body, privateKeyPem: key.pem });
  if (config.keyId) headers[HEADER_KEY_ID] = config.keyId;
  const extraCa = config.caFile ? ctx.fs.readFile(config.caFile).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) : [];
  if (config.caFile && !extraCa?.length) throw new Error('Protection upload CA file contains no certificate');
  const response = await (fetchImpl ?? hookFetch(config.proxy, { maxBodyBytes: 8192 }))(`${config.origin}${path}`, {
    method: 'POST', headers: { ...headers, 'content-type': 'application/json', accept: 'application/json' },
    body, redirect: 'manual', signal: AbortSignal.timeout(5_000), tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...(extraCa ?? [])] },
  });
  if (response.status < 200 || response.status >= 300) throw new Error(`Protection upload refused (HTTP ${response.status}); no successful upload is claimed`);
  const ack: unknown = JSON.parse(await response.text());
  if (!ack || typeof ack !== 'object' || !('recorded' in ack) || ack.recorded !== true) throw new Error('Protection upload returned no valid acknowledgement');
}

export function protectionText(reports: readonly ProtectionReport[]): string {
  if (!reports.length) return 'Protection report: no installed runtime was detected; coverage is unknown.';
  return ['Protection report (device self-report; no installation enforcement claim):', ...reports.map((r) => {
    const s = r.snapshot!;
    return `${s.runtime} ${s.runtimeVersion ?? 'version unknown'} / ${s.os} / ${s.installMode}: ${r.freshness}; enforcement ${r.verification}; credential/network bypass unknown; ${r.failureModes.length} runtime-reference failure observations`;
  }), 'Use --json for configuration checks, limitations and failure-mode evidence.'].join('\n');
}
