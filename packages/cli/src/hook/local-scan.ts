/**
 * The hook's local secret scan ("The same
 * detector catalog is compiled into the hook", and §4).
 *
 * Before anything is sent, `localScan(event, profile)` scans the whole
 * runtime payload (commands, file contents, tool output, prompts, and every
 * other field and key) with the catalog compiled into this binary (the
 * secret detectors of `BUILTIN_DETECTORS` from `@governagents/policy/classify`,
 * no cedar-wasm) plus the tenant's custom secret-class detectors from the
 * local profile (`./local-profile.ts`),
 * and replaces each secret span with `⟦secret:<detector>:<fingerprint>⟧`,
 * keyed by the tenant's fingerprint key (`fingerprintSecret`). Only secrets
 * are replaced; PII and the other classes travel as typed, as before. The
 * server scans what it receives again (`scanRequest`), and its engine treats
 * every token as that detector's secret finding, so a replaced secret still
 * drives the tenant's DLP rules, `context.dataClasses` and evidence.
 *
 * When it cannot scan, the hook sends nothing and denies (`./main.ts`, 1.4's
 * fail-closed path):
 *   - the scan threw, or a tenant detector does not compile here
 *     (`compileDetector`, the same ReDoS check the server ran);
 *   - the payload holds more than the engine scans (`SCAN_LIMIT`, 1 MiB of
 *     text, or containers nested past the redaction depth), so part of it was
 *     not scanned and would leave the laptop as typed. - the detector catalog in this binary is older than the signed offline
 *     bundle requires (`catalogProblem`), or, with no verified bundle held,
 *     than the local profile says the control plane accepts
 *     (`profileCatalogProblem`). Both name the
 *     oldest version the control plane accepts (one behind its own), so a
 *     hook one version behind goes on with a warning (`catalogBehindNote`);
 *   - a shell command's secret is split by quoting (`"sk_live_""…"`): the
 *     shell joins the pieces, the text holds none of them whole, and it cannot
 *     be rewritten safely (`splitSecretInCommand`).
 *
 * What stays true (docs/dev/secrets.md): a secret the detectors miss is sent
 * as typed and can be stored, so the 2.4 recall target is a release gate.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`); only
 * cedar-free policy subpaths and the runtime-neutral connectors hook contract.
 */
import { createHmac } from 'node:crypto';
import { BUILTIN_DETECTORS, compileDetector, findingValue, fingerprintSecret, fingerprintToken, redactForTransmission, scanString, SECRET_CATALOG_VERSION, type Detector, type HmacSha256, type TextFinding } from '@governagents/policy/classify';
import { shellWordsForScan } from '@governagents/policy/commands';
import { buildRemediation, formatRemediation } from '@governagents/connectors/hooks';
import { decodeFingerprintKey, missingKeyReason, type LocalProfile } from './local-profile';
import type { HeldBundle } from './offline';

/** The detector catalog compiled into this binary (`packages/policy/src/secrets/manifest.json` `catalogVersion`). */
export const HOOK_DETECTOR_CATALOG_VERSION: number = SECRET_CATALOG_VERSION;

const SCANNER_FAILURE_GUIDANCE = formatRemediation(buildRemediation({ effectiveAction: 'deny', scannerFailure: true })).replace(/\s*\n\s*/g, ' ');
export const SCAN_INCOMPLETE_REASON = `governagents hook: the local secret scan could not cover the whole event (more than 1 MiB of text, or nested too deep), so nothing was sent. ${SCANNER_FAILURE_GUIDANCE}`;

/** The deny reason for a scan that failed. */
export function scanFailedReason(detail: string): string {
  return `governagents hook: the local secret scan failed (${detail}), so nothing was sent. ${SCANNER_FAILURE_GUIDANCE}`;
}

// ---------------------------------------------------------------------------
// The catalog version the signed bundle requires
// ---------------------------------------------------------------------------

/**
 * The detector-catalog version the held bundle requires: its signed
 * `detectorCatalogVersion` claim, a decimal `catalogVersion`. The server signs the oldest version it accepts, one behind
 * its own (`minAcceptedDetectorCatalogVersion` in
 * `packages/tenant/src/offline-bundles.ts`), so a hook one catalog version
 * behind keeps working and warns (`catalogBehindNote`). A bundle that is stale,
 * or refused but signed, still requires its version: the claim restricts, it
 * never permits. A missing or unsigned bundle requires nothing.
 */
export function requiredCatalogVersion(held: HeldBundle): { required: number | null } | { unreadable: string } {
  const claims = held.state === 'valid' || held.state === 'stale' ? held.claims : held.state === 'unverifiable' ? held.claims ?? null : null;
  const raw = claims?.detectorCatalogVersion ?? '';
  if (raw === '') return { required: null };
  return /^\d{1,9}$/.test(raw) ? { required: Number(raw) } : { unreadable: raw.slice(0, 40) };
}

/** Why this binary's catalog cannot serve the held bundle, or null. */
export function catalogProblem(held: HeldBundle, own: number = HOOK_DETECTOR_CATALOG_VERSION): string | null {
  const r = requiredCatalogVersion(held);
  if ('unreadable' in r) return `governagents hook: the offline bundle requires a secret-detector catalog version this hook cannot read (${JSON.stringify(r.unreadable)}); update swayantra, nothing was sent`;
  if (r.required !== null && r.required > own) return `governagents hook: this hook's secret-detector catalog (version ${own}) is older than the version ${r.required} the offline bundle requires; update swayantra, nothing was sent`;
  return null;
}

/**
 * With no verified or stale bundle held (none, or no `bundlePublicKeys` to verify
 * it), the local profile (fetched from the pinned origin) is the requirement: a hook whose catalog
 * is older than the control plane accepts sends nothing. The profile's `minDetectorCatalogVersion`, the oldest catalog the control plane accepts (one
 * behind its own), when it carries one; else its `detectorCatalogVersion`, as before. A held
 * bundle that verifies (or verified, and is stale) keeps the say (`catalogProblem`).
 */
export function profileCatalogProblem(held: HeldBundle, profile: Pick<LocalProfile, 'detectorCatalogVersion' | 'minDetectorCatalogVersion'>, own: number = HOOK_DETECTOR_CATALOG_VERSION): string | null {
  if (held.state === 'valid' || held.state === 'stale') return null;
  const current = profile.detectorCatalogVersion;
  const min = profile.minDetectorCatalogVersion;
  if (min !== undefined && Number.isSafeInteger(min) && min <= current) {
    if (min > own) return `governagents hook: this hook's secret-detector catalog (version ${own}) is older than the oldest version ${min} the control plane accepts (it uses version ${current}); update swayantra, nothing was sent`;
    return null;
  }
  if (Number.isSafeInteger(current) && current > own) return `governagents hook: this hook's secret-detector catalog (version ${own}) is older than the version ${current} the control plane uses; update swayantra, nothing was sent`;
  return null;
}

/**
 * The warning when this hook's catalog is behind the control plane's
 * (`detectorCatalogVersion` in the local profile) but still accepted, so the call goes on. Null when it is not behind.
 * Only for the stderr notes: it never changes a decision. Checked after `catalogProblem` and `profileCatalogProblem`,
 * so a catalog the control plane no longer accepts is refused before this is reached.
 */
export function catalogBehindNote(profile: Pick<LocalProfile, 'detectorCatalogVersion'>, own: number = HOOK_DETECTOR_CATALOG_VERSION): string | null {
  const current = profile.detectorCatalogVersion;
  if (!Number.isSafeInteger(current) || current <= own) return null;
  return `governagents hook: warning: this hook's secret-detector catalog (version ${own}) is behind the control plane's (version ${current}). Calls go on, because the control plane still accepts this version, but a secret only the newer detectors know is not replaced on this machine before the call is sent (the control plane still scans it) and is not caught offline; update swayantra`;
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

export type CompiledProfileDetectors = { ok: true; detectors: readonly Detector[] } | { ok: false; reason: string };

/**
 * The built-in secret detectors, in `BUILTIN_DETECTORS` order. Only secrets are
 * replaced, and the engine lets secrets claim their spans before any other
 * class runs (a PII, financial or PHI match never changes a secret finding),
 * so leaving the other classes out gives the same secret findings for less
 * work: no digit-shape regex over the whole input.
 */
export const BUILTIN_SECRET_DETECTORS: readonly Detector[] = BUILTIN_DETECTORS.filter((d) => d.cls === 'secret');

const compiledCache = new WeakMap<LocalProfile, CompiledProfileDetectors>();

/**
 * The built-in secret detectors plus the profile's tenant detectors of the
 * `secret` class, compiled here with the server's check (`compileDetector`).
 * Every tenant detector must compile, whatever its class: one that does not is
 * a scan failure, as the server would run it.
 */
export function profileDetectors(profile: LocalProfile): CompiledProfileDetectors {
  const hit = compiledCache.get(profile);
  if (hit) return hit;
  let out: CompiledProfileDetectors;
  if (profile.detectors.length === 0) out = { ok: true, detectors: BUILTIN_SECRET_DETECTORS };
  else {
    const detectors: Detector[] = [...BUILTIN_SECRET_DETECTORS];
    out = { ok: true, detectors };
    for (const spec of profile.detectors) {
      const c = compileDetector({ id: spec.id, cls: spec.cls, kind: spec.kind, pattern: spec.pattern });
      if (!c.ok) { out = { ok: false, reason: scanFailedReason(`the tenant detector ${spec.id} does not compile here: ${c.error}`) }; break; }
      if (c.detector.cls === 'secret') detectors.push(c.detector);
    }
  }
  compiledCache.set(profile, out);
  return out;
}

export type LocalScanResult =
  | {
      ok: true;
      /** The payload to send: every secret replaced by its token. The input when nothing was found. */
      payload: Record<string, unknown>;
      /** Secret spans replaced. */
      replaced: number;
      /** Milliseconds: compiling the tenant detectors and building the detector plan (a fixed start-up cost), and the scan of the payload. */
      timings: { prepareMs: number; scanMs: number };
    }
  | { ok: false; reason: string };

const SECRETS_ONLY: ReadonlySet<string> = new Set(['secret']);

/**
 * HMAC-SHA-256 from `node:crypto`: the same bytes as the policy package's portable one (its tests
 * compare them), without running a SHA-256 in JavaScript before the JIT has warmed up, which in a
 * hook process (new every call) cost about 0.1 ms per secret (2.7 bench work).
 */
export const nativeHmacSha256: HmacSha256 = (key, message) => new Uint8Array(createHmac('sha256', key).update(message).digest());

/** The mask that turns one secret finding into its token (a token already in the text keeps its fingerprint). */
function tokenMask(key: Uint8Array): (finding: TextFinding, value: string) => string {
  return (f, value) => fingerprintToken(f.detector, f.fingerprint ?? fingerprintSecret(key, f.detector, value, nativeHmacSha256));
}

const now = (): number => (typeof performance !== 'undefined' ? performance.now() : Date.now());

/** The deny reason for a shell command whose secret only the shell's quote removal assembles. */
export const SPLIT_SECRET_REASON = scanFailedReason('a secret is split by shell quoting');

/**
 * True when the words the shell passes (`shellWordsForScan`: adjacent quoted pieces joined,
 * escaping backslashes dropped) hold a secret the command text does not hold verbatim
 * (`"sk_live_""4eC3…"`, `sk_li\ve_…`). The text cannot be rewritten safely around such a
 * secret, so the event is not sent. Never throws.
 */
export function splitSecretInCommand(command: string | readonly string[] | null | undefined, detectors: readonly Detector[]): boolean {
  try {
    const words = shellWordsForScan(command);
    if (!words.length) return false;
    const text = typeof command === 'string' ? command : (command ?? []).join('\n');
    return words.some((w) => scanString(w, detectors).findings.some((f) => f.cls === 'secret' && f.fingerprint === undefined && !text.includes(findingValue(w, f))));
  } catch {
    return true;
  }
}

/** What the caller knows about the event that the payload alone does not say. */
export interface LocalScanOptions {
  /** A shell event's command as the runtime sent it (its text or argv), for `splitSecretInCommand`; absent or null for every other event. */
  shellCommand?: string | readonly string[] | null;
  /** Exact wire-summary objects already scanned with this profile; their safe summaries need no second detector pass. */
  prescanned?: ReadonlySet<object>;
  /** The caller already built the detector plan with this profile while producing `prescanned`. */
  detectorPlanPrepared?: boolean;
}

/** Replace only caller-proven, identity-matched summaries with null during the remaining payload scan. */
function withoutPrescanned(value: unknown, prescanned: ReadonlySet<object>): unknown {
  if (value !== null && typeof value === 'object' && prescanned.has(value)) return null;
  if (Array.isArray(value)) return value.map((v) => withoutPrescanned(v, prescanned));
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, withoutPrescanned(v, prescanned)]));
  return value;
}

/** Put the exact pre-scanned objects back after `redactValue` has copied and redacted the rest of the payload. */
function restorePrescanned(original: unknown, redacted: unknown, prescanned: ReadonlySet<object>): unknown {
  if (original !== null && typeof original === 'object' && prescanned.has(original)) return original;
  if (Array.isArray(original) && Array.isArray(redacted)) return original.map((v, i) => restorePrescanned(v, redacted[i], prescanned));
  if (original !== null && typeof original === 'object' && redacted !== null && typeof redacted === 'object' && !Array.isArray(redacted)) {
    const source = Object.entries(original as Record<string, unknown>);
    const scanned = Object.entries(redacted as Record<string, unknown>);
    return Object.fromEntries(source.map(([_, v], i) => [scanned[i]?.[0] ?? source[i]![0], restorePrescanned(v, scanned[i]?.[1], prescanned)]));
  }
  return redacted;
}

/**
 * Scan `event` (the runtime's payload as received) and replace every secret
 * with its fingerprint token. A shell command whose secret is split by
 * quoting is refused (`SPLIT_SECRET_REASON`). Total: never throws; a failure
 * is a reason.
 */
export function localScan(event: Record<string, unknown>, profile: LocalProfile, opts: LocalScanOptions = {}): LocalScanResult {
  try {
    const started = now();
    const key = decodeFingerprintKey(profile.fingerprintKey.key);
    if (!key) return { ok: false, reason: missingKeyReason('the local profile holds no usable key') };
    const compiled = profileDetectors(profile);
    if (!compiled.ok) return compiled;
    // Build the detector plan (the keyword automaton) before the clock for the scan starts: a fixed cost, whatever the input.
    if (!opts.detectorPlanPrepared) scanString(' ', compiled.detectors);
    const target = opts.prescanned?.size ? withoutPrescanned(event, opts.prescanned) as Record<string, unknown> : event;
    const prepared = now();
    const r = redactForTransmission(target, compiled.detectors, { classes: SECRETS_ONLY, mask: tokenMask(key) });
    if (!r.ok) return { ok: false, reason: r.reason === 'scan-incomplete' ? SCAN_INCOMPLETE_REASON : scanFailedReason('the detector scan did not complete') };
    if (opts.shellCommand !== undefined && opts.shellCommand !== null && splitSecretInCommand(opts.shellCommand, compiled.detectors)) return { ok: false, reason: SPLIT_SECRET_REASON };
    if (!r.value || typeof r.value !== 'object' || Array.isArray(r.value)) return { ok: false, reason: scanFailedReason('the scanned event is not an object') };
    const scanned = r.redactions === 0 ? event : (r.value as Record<string, unknown>);
    const restored = r.redactions > 0 && opts.prescanned?.size ? restorePrescanned(event, scanned, opts.prescanned) as Record<string, unknown> : scanned;
    const done = now();
    return { ok: true, payload: restored, replaced: r.redactions, timings: { prepareMs: prepared - started, scanMs: done - prepared } };
  } catch (err) {
    return { ok: false, reason: scanFailedReason(err instanceof Error ? err.name : 'an error') };
  }
}
