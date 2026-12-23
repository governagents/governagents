/**
 * The hook's local profile (plan and §4).
 *
 * Before the hook sends anything it scans the event with the detector
 * catalog compiled into the binary and replaces each detected secret with
 * `⟦secret:<detector>:<fingerprint>⟧` (`./local-scan.ts`). The fingerprint
 * is keyed by the tenant, so the hook needs the tenant's fingerprint key,
 * and its custom detectors, from the control plane:
 * `GET /t/{tenant}/agent/local-profile` (signed agent only,
 * `apps/app/src/routes/agent.ts`). The answer, version 1:
 *
 *   {
 *     "v": 1,
 *     "tenant": "<slug>", "agentId": "<agent id>",
 *     "issuedAt": "<ISO time>", "refreshAfterSeconds": 3600,
 *     "fingerprintKey": { "kid": "dfk1-…", "key": "<base64url, 32 bytes>" },
 *     "detectors": [{ "id": "<slug>", "cls": "<class>", "kind": "regex" | "keyword", "pattern": "…" }],
 *     "actions": { "<class>": { "onRequest": "…", "onResponse": "…" } },
 *     "fixtureContexts": ["**\/test/fixtures/**"],  // Fixture path globs
 *     "promptExcerptOnBlock": false,      // This fills it
 *     "dlpProfileHash": "<sha256 hex>",   // the same hash the signed offline bundle carries
 *     "detectorCatalogVersion": 5,        // the server's catalog
 *     "minDetectorCatalogVersion": 4,     // P25: the oldest catalog the server accepts; optional
 *     "productionMarkers": { "kubeContexts": ["eks-main"], "databaseHosts": ["*.db.example.internal"] }  // 2b.2; optional
 *   }
 *
 * `productionMarkers`: the tenant's own production markers (`tenants.settings.production_markers`),
 * non-empty lists only. The hook passes them to its local classification (`./local-context.ts`), so a script it
 * resolves, or a `.env` value, that targets one of them carries production as the server would see it. Optional and
 * lenient (`productionMarkersFrom`): an entry that does not parse is dropped, which only means the server alone
 * judges what it sees; a marker never loosens anything.
 *
 * `standingKeyScan`: the workspace's plan values
 * for how far `governagents scan --report-keys` walks a repository (`{ maxFiles, maxFileBytes }`, each a positive whole
 * number or null for no limit). Optional and lenient: a value that does not parse is dropped, and the walk then uses the
 * CLI's built-in defaults. It never loosens a decision; past either value the report is marked incomplete.
 *
 * `agentDefinitions`: the tenant's agent-definition writes setting
 * and whether the hook attaches an agent definition's secret-free text to a whole-file write
 * (`./agent-definitions.ts`). It only decides whether that text is sent and how offline reasons name the setting; it
 * never loosens a decision. Optional: a profile without it, or with a value that does not parse, attaches nothing (the
 * server then escalates the write), and `attachContent` counts only when it is exactly `true` and the mode is not
 * `block`. The signed offline bundle (claims v2) carries the same setting: a verified bundle issued after the profile
 * that names another setting refetches the profile (`profileDue`), and one that names `block` stops the attachment at
 * once, even when that refetch fails (`profileUnderBundle`).
 *
 * The cache. The hook keeps the answer at `~/.swayantra/keys/local-profile.json`
 * (`{ fetchedAt, profile }`, mode 0600, in a `keys` directory of mode 0700),
 * written by an atomic rename. It lives under `keys/` on purpose: reads of
 * `~/.swayantra/keys` are critical (2.2, `secrets.read`), so an agent on the
 * same OS account cannot read the key ungated and dictionary-test the
 * tenant's fingerprints. A cached file is used only when it is a regular file
 * (not a symlink) owned by the account, with no group or other permission
 * bits, in a directory with the same rules; anything else is refetched and
 * rewritten.
 *
 * Refresh ("refreshes it with the bundle"). The hook refetches the profile
 * when it has none it may use, when `refreshAfterSeconds` has passed since it
 * was fetched, or when the signed offline bundle it holds was issued after the
 * profile and names another DLP profile hash (the tenant changed its
 * detectors or rules: the next reply after that change carries the new
 * bundle, and the call after it refetches the profile), or another
 * agent-definition writes setting (a v2 bundle's claim). A refresh that fails
 * keeps the cached profile: a stale key still replaces every secret it finds,
 * and the server treats every token as a finding whatever key made it.
 *
 * What a missing profile means (`./main.ts`): with no usable cache, a
 * transport failure fetching it is the control plane being unreachable, so
 * the call goes to offline mode as a failed first POST would (nothing about
 * the event was sent); any other failure (an HTTP error, a 503 because the
 * server has no fingerprint key, an answer that is not a profile) is the
 * missing-fingerprint-key deny.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { pathGlobProblem } from '@governagents/policy/classify';
import type { PrivateFiles } from '../platform/host';
import { hasProductionMarkers, isAgentDefinitionWriteSetting, productionMarkersFrom, type AgentDefinitionWriteSetting, type ProductionMarkers } from '@governagents/policy/commands';
import { undoSettingsFrom, type UndoSettingsPatch } from '../undo/settings';

export const LOCAL_PROFILE_VERSION = 1;
/** The cache's directory under the state directory (`~/.swayantra/keys`) and its file. */
export const LOCAL_PROFILE_DIR = 'keys';
export const LOCAL_PROFILE_FILE_NAME = 'local-profile.json';
/** The cache of a runtime's own agent (`runtimeAgents` in the config): the hook writes it, `scan --report-keys` reads it. */
export const runtimeLocalProfileFileName = (runtime: string): string => `local-profile.${runtime}.json`;
/** A profile (or a cache file) larger than this is refused. */
export const MAX_LOCAL_PROFILE_BYTES = 256 * 1024;
/** Bounds on the server's `refreshAfterSeconds`. */
export const MIN_PROFILE_REFRESH_SECONDS = 60;
export const MAX_PROFILE_REFRESH_SECONDS = 86_400;
/** At most this many tenant detectors (the server sends the enabled ones that compile). */
export const MAX_PROFILE_DETECTORS = 500;
/** A tenant pattern longer than this is refused (`compileDetector`'s own limit is 300). */
const MAX_PATTERN_CHARS = 300;
/** Fixture-context globs kept (the server stores at most 50). */
const MAX_FIXTURE_CONTEXTS = 50;
/** A cached profile fetched this far in the future (a clock moved back) is refreshed. */
const MAX_CLOCK_SKEW_MS = 5 * 60_000;
const KID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const HEX_RE = /^[0-9a-f]{64}$/;
const DETECTOR_ID_RE = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const CLASS_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export interface LocalProfileDetector {
  id: string;
  cls: string;
  kind: 'regex' | 'keyword';
  pattern: string;
}

export interface LocalProfile {
  v: 1;
  tenant: string;
  agentId: string;
  issuedAt: string;
  refreshAfterSeconds: number;
  fingerprintKey: { kid: string; key: string };
  detectors: LocalProfileDetector[];
  actions: Record<string, { onRequest: string; onResponse: string }>;
  /** The tenant's fixture-context path globs (each valid; invalid ones are dropped). */
  fixtureContexts: string[];
  promptExcerptOnBlock: boolean;
  dlpProfileHash: string;
  detectorCatalogVersion: number;
  /**
   * The oldest detector catalog version the control plane accepts from a hook.
   * Absent when the profile has none, or one that is not a whole number between 0 and `detectorCatalogVersion`; the
   * hook then requires `detectorCatalogVersion` itself, as before P25 (`profileCatalogProblem` in `./local-scan.ts`).
   */
  minDetectorCatalogVersion?: number;
  /** The agent-definition writes setting; absent when the profile has none that parses (nothing is attached). */
  agentDefinitions?: { mode: AgentDefinitionWriteSetting; attachContent: boolean };
  /** 2b.2: the tenant's production markers (non-empty lists only); absent when the profile carries none. */
  productionMarkers?: ProductionMarkers;
  credentialDenyPaths?: string[];
  /** Capacity limits: the plan's repository key scan values; absent when the profile has none that parse. */
  standingKeyScan?: { maxFiles?: number | null; maxFileBytes?: number | null };
  /** The workspace's settings for the copy saved before a risky command (`../undo/settings.ts`); a value that does not read is dropped. */
  undo?: UndoSettingsPatch;
  /** Whether this workspace checks what agents say they did, and whether an AI model reads the message (`../claims/main.ts`). Absent: no. */
  claims?: { enabled: boolean; modelReading: boolean };
}

/** A positive safe whole number, or null (no limit); undefined for anything else (dropped). */
const scanLimitOf = (v: unknown): number | null | undefined => (v === null ? null : typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : undefined);

/** `standingKeyScan` from the answer, or undefined; a field that does not parse is dropped (the built-in default then applies). */
function parseStandingKeyScan(v: unknown): LocalProfile['standingKeyScan'] {
  if (!isObject(v)) return undefined;
  const maxFiles = scanLimitOf(v.maxFiles);
  const maxFileBytes = scanLimitOf(v.maxFileBytes);
  if (maxFiles === undefined && maxFileBytes === undefined) return undefined;
  return { ...(maxFiles !== undefined ? { maxFiles } : {}), ...(maxFileBytes !== undefined ? { maxFileBytes } : {}) };
}

/** `agentDefinitions` from the answer, or undefined: `attachContent` only when exactly `true` and the mode is not `block`. */
function parseAgentDefinitions(v: unknown): LocalProfile['agentDefinitions'] {
  if (!isObject(v) || !isAgentDefinitionWriteSetting(v.mode) || typeof v.attachContent !== 'boolean') return undefined;
  return { mode: v.mode, attachContent: v.attachContent === true && v.mode !== 'block' };
}

export type ProfileParse = { ok: true; profile: LocalProfile } | { ok: false; reason: string };

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** The key's bytes: base64url, 16 to 64 bytes, in canonical form; null otherwise. */
export function decodeFingerprintKey(key: unknown): Uint8Array | null {
  if (typeof key !== 'string' || !B64URL_RE.test(key) || key.length > 128) return null;
  const bytes = Buffer.from(key, 'base64url');
  if (bytes.length < 16 || bytes.length > 64 || bytes.toString('base64url') !== key) return null;
  return new Uint8Array(bytes);
}

/**
 * The control plane's answer as a profile for this tenant and agent, or why
 * it is not one. Total: never throws. Unknown fields are dropped.
 */
export function parseLocalProfile(body: unknown, expect: { tenant: string; agentId: string }): ProfileParse {
  const bad = (what: string): ProfileParse => ({ ok: false, reason: `the local profile is not valid (${what})` });
  try {
    if (!isObject(body)) return bad('not a JSON object');
    if (body.v !== LOCAL_PROFILE_VERSION) return bad(`version must be ${LOCAL_PROFILE_VERSION}`);
    if (body.tenant !== expect.tenant) return bad('it names another tenant');
    if (typeof body.agentId !== 'string' || body.agentId.toLowerCase() !== expect.agentId.toLowerCase()) return bad('it names another agent');
    if (typeof body.issuedAt !== 'string' || !Number.isFinite(Date.parse(body.issuedAt))) return bad('issuedAt');
    const refresh = body.refreshAfterSeconds;
    if (typeof refresh !== 'number' || !Number.isInteger(refresh) || refresh < MIN_PROFILE_REFRESH_SECONDS || refresh > MAX_PROFILE_REFRESH_SECONDS) return bad('refreshAfterSeconds');
    const fk = body.fingerprintKey;
    if (!isObject(fk) || typeof fk.kid !== 'string' || !KID_RE.test(fk.kid) || !decodeFingerprintKey(fk.key)) return bad('fingerprintKey');
    if (!Array.isArray(body.detectors) || body.detectors.length > MAX_PROFILE_DETECTORS) return bad('detectors');
    const detectors: LocalProfileDetector[] = [];
    for (const d of body.detectors) {
      if (!isObject(d) || typeof d.id !== 'string' || !DETECTOR_ID_RE.test(d.id) || typeof d.cls !== 'string' || !CLASS_RE.test(d.cls)) return bad('a detector id or class');
      if ((d.kind !== 'regex' && d.kind !== 'keyword') || typeof d.pattern !== 'string' || d.pattern === '' || d.pattern.length > MAX_PATTERN_CHARS) return bad(`detector ${d.id}`);
      detectors.push({ id: d.id, cls: d.cls, kind: d.kind, pattern: d.pattern });
    }
    if (!isObject(body.actions)) return bad('actions');
    const actions: LocalProfile['actions'] = {};
    for (const [cls, rule] of Object.entries(body.actions)) {
      if (!CLASS_RE.test(cls) || !isObject(rule) || typeof rule.onRequest !== 'string' || typeof rule.onResponse !== 'string') return bad(`the actions of ${cls}`);
      actions[cls] = { onRequest: rule.onRequest, onResponse: rule.onResponse };
    }
    if (!Array.isArray(body.fixtureContexts) || body.fixtureContexts.length > 1_000) return bad('fixtureContexts');
    // A glob that is not valid here is dropped (a fixture context only ever loosens scrubbing, so dropping one is the strict side).
    const fixtureContexts = body.fixtureContexts.filter((g): g is string => typeof g === 'string' && pathGlobProblem(g) === null).slice(0, MAX_FIXTURE_CONTEXTS);
    if (typeof body.promptExcerptOnBlock !== 'boolean') return bad('promptExcerptOnBlock');
    if (typeof body.dlpProfileHash !== 'string' || !HEX_RE.test(body.dlpProfileHash)) return bad('dlpProfileHash');
    const catalog = body.detectorCatalogVersion;
    if (typeof catalog !== 'number' || !Number.isSafeInteger(catalog) || catalog < 0) return bad('detectorCatalogVersion');
    // P25: optional and strict-side lenient; a value that does not parse, or one above the server's own, is dropped (the
    // hook then requires the server's own version, as before).
    const minCatalog = body.minDetectorCatalogVersion;
    const minDetectorCatalogVersion = typeof minCatalog === 'number' && Number.isSafeInteger(minCatalog) && minCatalog >= 0 && minCatalog <= catalog ? minCatalog : undefined;
    if (JSON.stringify(body).length > MAX_LOCAL_PROFILE_BYTES) return bad(`larger than ${MAX_LOCAL_PROFILE_BYTES} bytes`);
    // Optional; a value that does not parse is dropped, which attaches nothing (the strict side).
    const agentDefinitions = parseAgentDefinitions(body.agentDefinitions);
    // 2b.2: optional and lenient; entries that do not parse are dropped.
    const productionMarkers = productionMarkersFrom(body.productionMarkers);
    // Capacity limits: optional and lenient.
    const standingKeyScan = parseStandingKeyScan(body.standingKeyScan);
    const undo = undoSettingsFrom(body.undo);
    const claims = isObject(body.claims) && body.claims.enabled === true ? { enabled: true, modelReading: body.claims.modelReading === true } : null;
    if (body.credentialDenyPaths !== undefined && (!Array.isArray(body.credentialDenyPaths) || body.credentialDenyPaths.length > 100 || !body.credentialDenyPaths.every((p: unknown) => typeof p === 'string' && p.length > 0 && p.length <= 1024))) return { ok: false, reason: 'invalid standing-credential paths' };
    return {
      ok: true,
      profile: {
        v: 1,
        tenant: body.tenant,
        agentId: body.agentId,
        issuedAt: body.issuedAt,
        refreshAfterSeconds: refresh,
        fingerprintKey: { kid: fk.kid, key: fk.key as string },
        detectors,
        actions,
        fixtureContexts,
        promptExcerptOnBlock: body.promptExcerptOnBlock,
        dlpProfileHash: body.dlpProfileHash,
        detectorCatalogVersion: catalog,
        ...(minDetectorCatalogVersion !== undefined ? { minDetectorCatalogVersion } : {}),
        ...(agentDefinitions ? { agentDefinitions } : {}),
        ...(hasProductionMarkers(productionMarkers) ? { productionMarkers } : {}),
        ...(Array.isArray(body.credentialDenyPaths) ? { credentialDenyPaths: body.credentialDenyPaths } : {}),
        ...(standingKeyScan ? { standingKeyScan } : {}),
        ...(Object.keys(undo).length ? { undo } : {}),
        ...(claims ? { claims } : {}),
      },
    };
  } catch {
    return bad('unreadable');
  }
}

// ---------------------------------------------------------------------------
// The cache
// ---------------------------------------------------------------------------

/** A cached profile and when (wall-clock Unix ms) the hook fetched it. */
export interface CachedProfile {
  fetchedAt: number;
  profile: LocalProfile;
}

export interface LocalProfileStore {
  /** The cache file (`~/.swayantra/keys/local-profile.json`). */
  readonly file: string;
  /** The cached profile for this tenant and agent, or null when there is none the hook may trust. Never throws. */
  read(expect: { tenant: string; agentId: string }): CachedProfile | null;
  /** Replace the cache (mode 0600 in a 0700 directory, atomically); false when it could not be written. Never throws. */
  write(profile: LocalProfile, fetchedAt: number): boolean;
}

const privateMode = (mode: number) => (mode & 0o077) === 0;

/** The directory is ours to use: a real directory owned by `uid` (when given) with no group or other bits. */
function trustedDir(dir: string, uid: number | undefined): boolean {
  try {
    const s = lstatSync(dir);
    return s.isDirectory() && !s.isSymbolicLink() && (uid === undefined || s.uid === uid) && privateMode(s.mode);
  } catch {
    return false;
  }
}

/**
 * Create the `keys` directory with mode 0700, or tighten one the account owns
 * to 0700. False when the path is a symlink, not a directory, or another
 * account's: nothing is written there.
 */
function ensurePrivateDir(dir: string, uid: number | undefined): boolean {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const s = lstatSync(dir);
    if (!s.isDirectory() || s.isSymbolicLink() || (uid !== undefined && s.uid !== uid)) return false;
    if (!privateMode(s.mode)) chmodSync(dir, 0o700);
    return trustedDir(dir, uid);
  } catch {
    return false;
  }
}

/** `~/.swayantra/keys/local-profile.json` under `stateDir`, checked as the module comment says. */
export function fileLocalProfileStore(stateDir: string, opts: { uid?: number; fileName?: string; files?: PrivateFiles } = {}): LocalProfileStore {
  const P = opts.files?.path ?? path;
  const dir = P.join(stateDir, LOCAL_PROFILE_DIR);
  // A runtime's own agent (`runtimeAgents` in the config) keeps its profile in a file of its own.
  const name = opts.fileName && /^[A-Za-z0-9._-]+\.json$/.test(opts.fileName) ? opts.fileName : LOCAL_PROFILE_FILE_NAME;
  const file = P.join(dir, name);
  // Windows: the platform's state-file primitives; the profile carries the tenant's fingerprint key, so it is a secret.
  const files = opts.files;
  if (files) {
    return {
      file,
      read(expect) {
        try {
          if (files.checkDir(dir, { secret: true }) !== null) return null;
          const c = files.checkFile(file, { secret: true });
          if (!c.ok || c.size > MAX_LOCAL_PROFILE_BYTES + 1_024) return null;
          const text = files.readText(file, { maxBytes: MAX_LOCAL_PROFILE_BYTES + 1_024, secret: true });
          if (text === null) return null;
          const raw = JSON.parse(text) as unknown;
          if (!isObject(raw) || typeof raw.fetchedAt !== 'number' || !Number.isSafeInteger(raw.fetchedAt) || raw.fetchedAt < 0) return null;
          const parsed = parseLocalProfile(raw.profile, expect);
          return parsed.ok ? { fetchedAt: raw.fetchedAt, profile: parsed.profile } : null;
        } catch {
          return null;
        }
      },
      write(profile, fetchedAt) {
        if (files.ensureDir(dir) !== null) return false;
        return files.atomicReplace(file, `${JSON.stringify({ fetchedAt, profile })}\n`);
      },
    };
  }
  return {
    file,
    read(expect) {
      try {
        if (!trustedDir(dir, opts.uid)) return null;
        const s = lstatSync(file);
        if (!s.isFile() || s.isSymbolicLink() || s.size > MAX_LOCAL_PROFILE_BYTES + 1_024 || !privateMode(s.mode)) return null;
        if (opts.uid !== undefined && s.uid !== opts.uid) return null;
        const raw = JSON.parse(readFileSync(file, 'utf8')) as unknown;
        if (!isObject(raw) || typeof raw.fetchedAt !== 'number' || !Number.isSafeInteger(raw.fetchedAt) || raw.fetchedAt < 0) return null;
        const parsed = parseLocalProfile(raw.profile, expect);
        return parsed.ok ? { fetchedAt: raw.fetchedAt, profile: parsed.profile } : null;
      } catch {
        return null;
      }
    },
    write(profile, fetchedAt) {
      if (!ensurePrivateDir(dir, opts.uid)) return false;
      const tmp = path.join(dir, `.${name}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
      let fd: number | null = null;
      try {
        fd = openSync(tmp, 'wx', 0o600);
        writeSync(fd, `${JSON.stringify({ fetchedAt, profile })}\n`);
        fsyncSync(fd);
        closeSync(fd);
        fd = null;
        chmodSync(tmp, 0o600);
        renameSync(tmp, file);
        return true;
      } catch {
        if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
        try { unlinkSync(tmp); } catch { /* nothing to remove */ }
        return false;
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Freshness
// ---------------------------------------------------------------------------

/** What the held offline bundle says about the DLP profile: its hash and when it was issued (server time). */
export interface BundleProfileClaim {
  dlpProfileHash: string;
  iat: number;
  /** A v2 bundle's agent-definition writes setting; absent for a v1 bundle, which names none. */
  agentDefinitions?: AgentDefinitionWriteSetting;
}

/** The part of a held bundle's verified claims the profile is compared with (only a v2 bundle names the setting). */
export function bundleProfileClaim(claims: { dlpProfileHash: string; iat: number; v: number; agentDefinitions?: string } | null): BundleProfileClaim | null {
  if (!claims) return null;
  const agentDefinitions = claims.v === 2 && isAgentDefinitionWriteSetting(claims.agentDefinitions) ? claims.agentDefinitions : undefined;
  return { dlpProfileHash: claims.dlpProfileHash, iat: claims.iat, ...(agentDefinitions ? { agentDefinitions } : {}) };
}

/**
 * Whether the cached profile should be refetched now: none, past its refresh
 * time, fetched "in the future" (the clock moved back), or older than a held
 * bundle that names another DLP profile hash or another
 * agent-definition writes setting (a profile with no setting counts as
 * another). Only a bundle issued after the profile counts, so a refetched
 * profile settles it.
 */
export function profileDue(cached: CachedProfile | null, nowMs: number, bundle: BundleProfileClaim | null = null): boolean {
  if (!cached) return true;
  if (nowMs >= cached.fetchedAt + cached.profile.refreshAfterSeconds * 1_000) return true;
  if (cached.fetchedAt > nowMs + MAX_CLOCK_SKEW_MS) return true;
  const newer = bundle !== null && bundle.iat > Date.parse(cached.profile.issuedAt);
  if (newer && bundle.dlpProfileHash !== '' && bundle.dlpProfileHash !== cached.profile.dlpProfileHash) return true;
  if (newer && bundle.agentDefinitions !== undefined && bundle.agentDefinitions !== cached.profile.agentDefinitions?.mode) return true;
  return false;
}

/**
 * The profile as the hook uses it with the held bundle: when a verified bundle issued after the profile says
 * `block`, nothing is attached, whatever the profile says (under `block` no agent definition text leaves
 * the laptop), so a refetch that failed cannot keep sending text. A bundle never turns attachment on, and nothing else
 * changes.
 */
export function profileUnderBundle(profile: LocalProfile, bundle: BundleProfileClaim | null): LocalProfile {
  if (!bundle || bundle.agentDefinitions !== 'block' || !(bundle.iat > Date.parse(profile.issuedAt))) return profile;
  if (profile.agentDefinitions?.mode === 'block' && !profile.agentDefinitions.attachContent) return profile;
  return { ...profile, agentDefinitions: { mode: 'block', attachContent: false } };
}

// ---------------------------------------------------------------------------
// Getting a profile for this call
// ---------------------------------------------------------------------------

/** A refresh with a cached profile in hand gets at most this long (and never more than half of what is left), so the event's POST keeps its time. */
export const PROFILE_REFRESH_BUDGET_MS = 1_500;

export type ProfileOutcome =
  | { ok: true; profile: LocalProfile; fetched: boolean; note: string | null }
  /** `transport`: the control plane could not be reached (offline mode applies); otherwise the missing-fingerprint-key deny. */
  | { ok: false; transport: boolean; reason: string; frozen?: true };

/** What `resolveLocalProfile` asks the transport for (`Transport.localProfile`). */
export type ProfileFetch = (retry: boolean) => Promise<{ ok: true; body: unknown } | { ok: false; failure: { class: string; reason: string; frozen?: true } }>;

const detail = (reason: string) => reason.replace(/^(?:governagents|swayantra) hook: /, '');

/** The deny reason when there is no fingerprint key (no profile the hook can use). */
export function missingKeyReason(why: string): string {
  return `governagents hook: no fingerprint key for the local secret scan (${detail(why)}), so nothing was sent`;
}

/**
 * The profile for this call: the cache while it is fresh, else a fetch
 * (stored on success). A failed refresh keeps the cached profile and says so
 * in `note`; with no cache, a transport failure is `transport: true` and
 * anything else the missing-key reason. Never throws.
 */
export async function resolveLocalProfile(opts: {
  store: LocalProfileStore | null;
  expect: { tenant: string; agentId: string };
  /** Wall-clock Unix ms. */
  nowMs: number;
  bundle?: BundleProfileClaim | null;
  fetch: ProfileFetch;
}): Promise<ProfileOutcome> {
  let cached: CachedProfile | null = null;
  try { cached = opts.store?.read(opts.expect) ?? null; } catch { cached = null; }
  if (cached && !profileDue(cached, opts.nowMs, opts.bundle ?? null)) return { ok: true, profile: cached.profile, fetched: false, note: null };
  let r: Awaited<ReturnType<ProfileFetch>>;
  try { r = await opts.fetch(cached === null); } catch { r = { ok: false, failure: { class: 'local', reason: 'the local profile request failed' } }; }
  const keep = (why: string): ProfileOutcome => ({ ok: true, profile: cached!.profile, fetched: false, note: `governagents hook: the local profile could not be refreshed (${detail(why)}); the cached one was used` });
  if (!r.ok) {
    if (cached) return keep(r.failure.reason);
    if (r.failure.frozen) return { ok: false, transport: false, reason: r.failure.reason, frozen: true };
    return r.failure.class === 'transport' ? { ok: false, transport: true, reason: r.failure.reason } : { ok: false, transport: false, reason: missingKeyReason(r.failure.reason) };
  }
  const parsed = parseLocalProfile(r.body, opts.expect);
  if (!parsed.ok) return cached ? keep(parsed.reason) : { ok: false, transport: false, reason: missingKeyReason(parsed.reason) };
  let stored = true;
  if (opts.store) { try { stored = opts.store.write(parsed.profile, opts.nowMs); } catch { stored = false; } }
  return { ok: true, profile: parsed.profile, fetched: true, note: stored ? null : `governagents hook: could not write ${opts.store!.file} (mode 0600 in a 0700 directory owned by this account), so the next call fetches the local profile again` };
}
