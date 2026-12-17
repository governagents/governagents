/**
 * Offline mode for `governagents hook`.
 *
 * Used only when the control plane cannot be reached at all: a `transport`
 * failure (DNS, TCP, TLS or a timeout, `./transport.ts`) of the event's first
 * POST. An HTTP reply of any kind, a 503 included, is never offline: it is the
 * control plane answering, and the hook denies as before. Nor is a failure
 * while waiting for an approval: the server already gated that call.
 *
 * The bundle. Every successful call may carry a refreshed `syb1` bundle in
 * `HookDecisionV2.bundle` (the hook sends the sequence it holds in
 * `x-swayantra-bundle-seq`, or 0 when it holds none or wants a renewal). The
 * hook verifies it against the config's `bundlePublicKeys` (`<kid>:<key>`),
 * checks it names this tenant, this agent and this agent's key, refuses one
 * whose sequence is lower than the one it holds (no rollback), and stores it
 * at `~/.swayantra/bundle`, mode 0600, by an atomic rename, with the highest
 * sequence it ever stored, and that bundle's `mode` and `stale`, in
 * `~/.swayantra/bundle.seq`. A refresh that fails to verify or store changes
 * nothing about the online answer. One that fails to verify (a stale
 * `bundlePublicKeys` entry after a key rotation, for example) is noted in
 * `~/.swayantra/bundle.refused` with the sequence it offered, and for the
 * next hour the hook sends that sequence instead of 0, so the server does not
 * mint, sign and audit a bundle on every call that the hook will refuse
 * again; the hook says so on stderr.
 *
 * The rules, in `offlineRule`:
 *   - an agent definition change (a
 *     write, edit or delete the classifier gives `agent.definition-write` or
 *     `agent.definition-escalation`, or an `agent-definition` path class) is
 *     denied first, under every claim, bundle state and floor, whatever the
 *     tenant's agent-definition writes setting: only the control plane
 *     inspects the file, raises the approval or records the change. The
 *     reason names the setting, from the held bundle's verified claims (a v2
 *     bundle's `agentDefinitions`; a v1 bundle reads as `block`), else the
 *     local profile's, else the default; it is a label and never allows. The
 *     decision is logged and uploaded like any other (`./offline-log.ts`);
 *   - `mode: 'fail-closed'`: deny everything. The mode and the stale rule
 *     come from the most restrictive of three places: the bundle's signed
 *     claims (also those of a bundle that verifies but is refused, as rolled
 *     back, for another agent or not yet valid: their restrictions still
 *     apply), the choice recorded in `bundle.seq` with the last bundle
 *     stored (so deleting the bundle file does not lift it), and the
 *     configuration file's `offline` (`./config.ts`; in the managed
 *     `/etc/governagents/config.json` the agent's account cannot remove it);
 *   - the kill switch was engaged at issue time, or a scheduled freeze window
 *     is in effect: deny everything;
 *   - a valid bundle allows a read, or a call made only of
 *     operations the tenant marked offline-safe, and only when the local
 *     classifier labels the call without risk, it parsed fully (no
 *     `shell.opaque`, no parse failure), the tool is known, it writes no
 *     sensitive path, sends nothing over the network, the local secret scan
 *     is clean, and its family has no custom policy; everything else is
 *     denied. A valid bundle issued for another classifier or tier map than
 *     the one compiled into this binary (its `classifierVersion` and
 *     `tierMapHash` claims) labels calls with rules the server no longer
 *     uses, so it allows informational calls only, as a stale one does;
 *   - a stale bundle (past its expiry), a missing one, a rolled-back one
 *     (below the high-water mark), or one whose signature does not verify,
 *     allows reads only (informational calls and plain read-only commands,
 *     under the same checks), or nothing
 *     when the tenant chose `stale: 'deny-all'`. A stale
 *     bundle keeps its signed rules (custom-policy families, freeze windows,
 *     kill switch, mode), so it is never more permissive than a valid one; a
 *     refused bundle whose signature verified keeps its restrictive rules
 *     the same way; a missing or unsigned one has no rules of its own and
 *     applies the recorded and configured choice, else the default `reads`.
 *
 * The classifier (`./offline-classifier.ts`). The binary embeds the
 * command classifier, the tier map and the secret detectors, so it labels
 * the call itself: "informational" is the classifier's own action class (a
 * read through the runtime's read tools, a prompt, a subagent task; never a
 * shell command), the plain read-only commands (P25) and the offline-safe
 * operations are recognised from the command's exact shape. The guard (`OFFLINE_CLASSIFIER_AVAILABLE`,
 * which denied every call in every bundle state until then) is gone, so the
 * valid-bundle rules and the stale reads-only rule apply together. With no
 * classification (it failed, or a test passes none) `offlineRule` denies.
 *
 * What offline mode cannot do (docs/dev/offline-mode.md): it cannot see a
 * kill switch, a suspension, a revoked key, a policy change, rate limits,
 * budgets or approval state after the bundle was issued, and a same-user
 * agent can cause transport failures or delete the bundle. It can also put
 * back any older bundle that has not expired (one issued before a kill
 * switch, say) and delete `bundle.seq` with it, and the hook then reads that
 * bundle as valid: every file here is the account's own. It is the weakest
 * point of the design, which is why a tenant can choose full fail-closed, and
 * fail-closed holds against a same-user agent only when the managed
 * `/etc/governagents/config.json` carries it (`offline.mode`).
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import { agentKeyFingerprintFromPrivateKey, offlineBundleAgentDefinitions, OFFLINE_AGENT_DEFINITION_WRITES, parseOfflineBundle, parseOfflineBundleKey, verifyOfflineBundle, type OfflineAgentDefinitionWrites, type OfflineBundleClaims, type OfflineBundleKey } from '@governagents/agent-identity';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import type { Detector } from '@governagents/policy/classify';
import { DEFAULT_AGENT_DEFINITION_WRITES } from '@governagents/policy/commands';
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import type { PrivateFiles } from '../platform/host';
import type { OfflineFloor } from './config';

/** The bundle file, next to the user config: `~/.swayantra/bundle`. */
export const BUNDLE_FILE_NAME = 'bundle';
/** A bundle file larger than this is not read. */
export const MAX_BUNDLE_FILE_BYTES = 64 * 1024;
/** Past this fraction of its lifetime, the hook asks for a renewal (it sends sequence 0). */
export const RENEW_AT_FRACTION = 0.5;
/** After it refused a refreshed bundle, the hook sends that bundle's sequence (not 0) for this long. */
export const REFUSED_BUNDLE_BACKOFF_MS = 3_600_000;
/** A refusal note dated further in the future than this is ignored. */
const MAX_NOTE_SKEW_MS = 5 * 60_000;

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

export interface BundleStore {
  /** The stored token, or null when there is none the hook may trust as its own file. */
  read(): string | null;
  /**
   * The highest sequence this hook ever stored (`bundle.seq` beside the
   * bundle), or null when unknown. A stored bundle below it was rolled back
   * and is not used.
   */
  highWater(): number | null;
  /** The `mode` and `stale` of the last bundle stored (kept in `bundle.seq`), or null when unknown. */
  recorded(): OfflineFloor | null;
  /** Replace the stored token and raise the high-water mark to `seq`, recording `floor` (the bundle's mode and stale) with it; false when it could not be written. Never throws. */
  write(token: string, seq: number, floor?: OfflineFloor): boolean;
  /** The last refused refresh (`bundle.refused`): the sequence it offered and when, or null. */
  refused(): { seq: number; at: number } | null;
  /** Note a refused refresh. Never throws. */
  markRefused(seq: number, at: number): boolean;
}

const writableByOthers = (mode: number) => (mode & 0o022) !== 0;

/** A file's text when it is a regular file (not a symlink), small, owned by `uid` (when given) and not writable by group or others. */
function readOwnFile(file: string, uid: number | undefined): string | null {
  try {
    const s = lstatSync(file);
    if (!s.isFile() || s.size > MAX_BUNDLE_FILE_BYTES || writableByOthers(s.mode)) return null;
    if (uid !== undefined && s.uid !== uid) return null;
    const text = readFileSync(file, 'utf8').trim();
    return text === '' ? null : text;
  } catch {
    return null;
  }
}

/** Write `text` to `file` with mode 0600: a temporary file in the same directory, synced, then renamed over it. */
function writeAtomically(file: string, text: string): boolean {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
  let fd: number | null = null;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    fd = openSync(tmp, 'wx', 0o600);
    writeSync(fd, `${text}\n`);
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
}

/** `bundle.seq`'s text: `<seq>`, or `<seq> <mode> <stale>` since the review fix. Null when it is neither. */
export function parseSeqFile(text: string | null): { seq: number; floor: OfflineFloor | null } | null {
  if (text === null) return null;
  const m = /^(\d{1,15})(?: (bounded|fail-closed) (reads|deny-all))?$/.exec(text);
  if (!m) return null;
  return { seq: Number(m[1]), floor: m[2] ? { mode: m[2] as 'bounded' | 'fail-closed', stale: m[3] as 'reads' | 'deny-all' } : null };
}

/**
 * The bundle file (`~/.swayantra/bundle`), its high-water mark and the
 * tenant's recorded choice (`bundle.seq`), and the last refused refresh
 * (`bundle.refused`): each is read only when it is a regular file (not a
 * symlink), owned by the account (when `uid` is given), not writable by group
 * or others, and small; each is written atomically with mode 0600. They
 * resist a mistake, not the account itself: a same-user process can delete
 * or replace any of them, put back an older unexpired bundle with
 * `bundle.seq` removed (the hook then reads it as valid), or delete the
 * bundle (the stale rule then applies, with the choice in `bundle.seq` if
 * that is still there). Only the managed configuration's `offline` setting
 * holds against that (`./config.ts`).
 */
export function fileBundleStore(file: string, opts: { uid?: number; files?: PrivateFiles } = {}): BundleStore {
  const seqFile = `${file}.seq`;
  const refusedFile = `${file}.refused`;
  // Windows: the platform's state-file primitives (the protected user-and-SYSTEM DACL), same rules otherwise.
  const files = opts.files;
  const readOwn = (f: string): string | null => {
    if (!files) return readOwnFile(f, opts.uid);
    const c = files.checkFile(f);
    if (!c.ok || c.size > MAX_BUNDLE_FILE_BYTES) return null;
    const text = files.readText(f, { maxBytes: MAX_BUNDLE_FILE_BYTES })?.trim() ?? '';
    return text === '' ? null : text;
  };
  const writeOwn = (f: string, text: string): boolean => (files ? files.atomicReplace(f, `${text}\n`) : writeAtomically(f, text));
  const seqState = () => parseSeqFile(readOwn(seqFile));
  return {
    read: () => readOwn(file),
    highWater: () => seqState()?.seq ?? null,
    recorded: () => seqState()?.floor ?? null,
    write(token, seq, floor) {
      if (!writeOwn(file, token)) return false;
      const before = seqState();
      const mark = Math.max(seq, before?.seq ?? 0);
      // The recorded choice follows the bundle at the mark: this one, unless an older sequence is being stored.
      const keep = seq >= (before?.seq ?? 0) ? floor ?? null : before?.floor ?? null;
      return writeOwn(seqFile, keep?.mode && keep.stale ? `${mark} ${keep.mode} ${keep.stale}` : String(mark));
    },
    refused() {
      const m = /^(\d{1,15}) (\d{1,15})$/.exec(readOwn(refusedFile) ?? '');
      return m ? { seq: Number(m[1]), at: Number(m[2]) } : null;
    },
    markRefused(seq, at) {
      return Number.isSafeInteger(seq) && seq >= 0 && Number.isSafeInteger(at) && at >= 0 ? writeOwn(refusedFile, `${seq} ${at}`) : false;
    },
  };
}

// ---------------------------------------------------------------------------
// The held bundle
// ---------------------------------------------------------------------------

export type HeldBundle =
  | { state: 'valid'; claims: OfflineBundleClaims }
  /** Signed and bound to this agent, but past its expiry: its signed rules still apply. */
  | { state: 'stale'; claims: OfflineBundleClaims }
  | { state: 'missing' }
  /**
   * Not usable. `claims` is set when the signature verified but the bundle
   * was refused (rolled back, another tenant, agent or agent key, not yet
   * valid): only its restrictive rules apply (mode, kill switch, freeze
   * windows, custom-policy families, `stale: 'deny-all'`), never its
   * offline-safe list.
   */
  | { state: 'unverifiable'; reason: string; claims?: OfflineBundleClaims };

/** What a bundle must be for this hook: the keys it verifies with and who it must name. */
export interface BundleContext {
  publicKeys: OfflineBundleKey[];
  tenantSlug: string;
  agentId: string;
  /** The fingerprint of this hook's agent key; null when the key does not parse (nothing then verifies). */
  agentKey: string | null;
}

export function bundleContext(config: { bundlePublicKeys: readonly string[]; tenant: string; agentId: string }, privateKeyPem: string): BundleContext {
  const publicKeys = config.bundlePublicKeys.map(parseOfflineBundleKey).filter((k): k is OfflineBundleKey => k !== null);
  return { publicKeys, tenantSlug: config.tenant, agentId: config.agentId, agentKey: agentKeyFingerprintFromPrivateKey(privateKeyPem) };
}

/** Classify the stored token. Total: never throws. */
export function readHeldBundle(store: BundleStore | null, ctx: BundleContext, nowMs: number): HeldBundle {
  const token = store?.read() ?? null;
  if (!token) return { state: 'missing' };
  if (!ctx.agentKey) return { state: 'unverifiable', reason: 'the agent key does not parse' };
  if (ctx.publicKeys.length === 0) return { state: 'unverifiable', reason: 'no bundle signing key is configured (bundlePublicKeys)' };
  const minSeq = store?.highWater() ?? undefined;
  const r = verifyOfflineBundle(token, ctx.publicKeys, { now: nowMs, minSeq, tenantSlug: ctx.tenantSlug, agentId: ctx.agentId, agentKey: ctx.agentKey });
  if (r.ok) return { state: 'valid', claims: r.claims };
  if (r.reason === 'expired' && r.claims) return { state: 'stale', claims: r.claims };
  // The signature verified, so its restrictions are the tenant's own: keep them (offlineRule never uses its permissions).
  return r.claims ? { state: 'unverifiable', reason: r.reason, claims: r.claims } : { state: 'unverifiable', reason: r.reason };
}

/**
 * The sequence to send: the held one while valid and young, else 0 (none,
 * stale, or due for renewal). After a refused refresh (`refused`, within
 * `REFUSED_BUNDLE_BACKOFF_MS`), at least that refresh's sequence, so the
 * server does not issue the same bundle again on every call.
 */
export function bundleSeqToSend(held: HeldBundle, nowMs: number, refused: { seq: number; at: number } | null = null): number {
  let seq = 0;
  if (held.state === 'valid') {
    const { iat, exp } = held.claims;
    seq = nowMs >= iat + (exp - iat) * RENEW_AT_FRACTION ? 0 : held.claims.seq;
  }
  if (refused && refused.at <= nowMs + MAX_NOTE_SKEW_MS && nowMs - refused.at < REFUSED_BUNDLE_BACKOFF_MS) seq = Math.max(seq, refused.seq);
  return seq;
}

/** The bundle offline mode keeps, in a few words, for a note. */
export function heldBundleSummary(held: HeldBundle): string {
  switch (held.state) {
    case 'valid': return `sequence ${held.claims.seq}, valid until ${new Date(held.claims.exp).toISOString()}`;
    case 'stale': return `sequence ${held.claims.seq}, expired at ${new Date(held.claims.exp).toISOString()}: informational calls only`;
    case 'missing': return 'none: informational calls only';
    case 'unverifiable': return `one that does not verify (${held.reason}): informational calls only`;
  }
}

/**
 * The stderr note when a refreshed bundle was refused: the reason, what offline mode keeps, and the
 * fix when there is one this machine can make. It never changes the online answer.
 */
export function refusedBundleNote(reason: string, held: HeldBundle, configPath: string): string {
  const fix = reason === 'signature' || reason === 'unknown-key' ? `; check bundlePublicKeys in ${configPath}` : '';
  // A token too large or malformed to read names no sequence, so no refusal note is kept for it (`acceptBundle`).
  const backoff = reason === 'too-large' || reason === 'malformed' ? '' : ', and the next hour of calls does not ask for another';
  return `governagents hook: the offline bundle the control plane sent was refused (${reason})${fix}. Offline mode keeps the bundle it holds (${heldBundleSummary(held)})${backoff}`;
}

/** `refused` is set when the bundle itself was refused (it did not verify for this hook), not when nothing could be checked or written. */
export type AcceptResult = { stored: true; claims: OfflineBundleClaims } | { stored: false; reason: string; refused?: boolean };

/** Verify a refreshed bundle against this hook (and the sequence it holds) and store it. Never throws. */
export function acceptBundle(store: BundleStore | null, token: string, ctx: BundleContext, held: HeldBundle, nowMs: number): AcceptResult {
  if (!store) return { stored: false, reason: 'no bundle store' };
  if (!ctx.agentKey || ctx.publicKeys.length === 0) return { stored: false, reason: 'cannot verify bundles (no agent key or no bundlePublicKeys)' };
  const heldSeq = held.state === 'valid' || held.state === 'stale' ? held.claims.seq : 0;
  const minSeq = Math.max(heldSeq, store.highWater() ?? 0);
  const r = verifyOfflineBundle(token, ctx.publicKeys, { now: nowMs, minSeq, tenantSlug: ctx.tenantSlug, agentId: ctx.agentId, agentKey: ctx.agentKey });
  if (!r.ok) {
    // The sequence it offered (unverified: it only tells the server what not to send again for a while).
    const offered = parseOfflineBundle(token)?.seq;
    if (typeof offered === 'number' && Number.isSafeInteger(offered) && offered >= 0) store.markRefused(offered, nowMs);
    return { stored: false, reason: r.reason, refused: true };
  }
  return store.write(token, r.claims.seq, { mode: r.claims.mode, stale: r.claims.stale }) ? { stored: true, claims: r.claims } : { stored: false, reason: 'could not write the bundle file' };
}

// ---------------------------------------------------------------------------
// The decision
// ---------------------------------------------------------------------------

/**
 * What the local classifier says about a call (`./offline-classifier.ts`: the embedded classifier and tier map, and the
 * secret detectors of the local scan).
 */
export interface OfflineClassification {
  /** The classifier's action class for the call is `informational`: it changes nothing (a read, a prompt, a subagent task). */
  informational: boolean;
  /** The classifier's op (2.1's `op`: `shell.exec`, `file.read`, …); only reasons name it. */
  op: string;
  /** The offline-safe operations the call is made of (`build`, `test`, `install.lockfile`, `git.commit`); empty when it is anything else. Every one must be in the bundle's `offlineSafe`. */
  offlineOps: string[];
  /**
   * The shell command is made only of plain read-only commands (`ls`, `pwd`,
   * `git status`, …; `offlineReadOnlyCommand` in `./offline-classifier.ts`), named here for the reason, and the
   * classifier found nothing else in it. Offline mode counts it as a read, like an informational call, in every bundle
   * state that allows reads. Absent for everything else.
   */
  readOnlyCommand?: string[];
  /** Risk ids the embedded tier map puts at the critical and the approve tier (2.2). */
  criticalRiskIds: string[];
  approveRiskIds: string[];
  /** Every risk id the call raised at any tier; any id at all means the call is not risk-free. */
  riskIds: string[];
  /**
   * For a call labelled `git.history-rewrite` or `git.discard`: what the catalog found, in its own words
   * (`git reset --hard`, `git branch -D`), and which of those labels something else raised too. Words for a question
   * (`./local-mode.ts`); no decision reads it.
   */
  gitFindings?: { found: { riskId: string; detail: string }[]; movesBranch: boolean; otherRiskIds: string[] };
  /** The parser understood all of the call: false for `shell.opaque` and parse failures. */
  parsed: boolean;
  sensitivePathWrite: boolean;
  networkSend: boolean;
  /** The local secret scan ran and found nothing. */
  scanClean: boolean;
  /** The classifier version and tier-map hash compiled into this binary, compared with the bundle's claims. */
  classifierVersion: string;
  tierMapHash: string;
  /**
   * The call changes an agent definition file (an `agent-definition` write target, or either agent-definition
   * risk id). `offlineRule` also reads the ids themselves, so a classification without this flag is never let through.
   */
  agentDefinitionChange?: boolean;
}

/** What the classifier reads for one call: the event, the payload as received (for the secret scan) and the scan's detectors. */
export interface OfflineClassifierInput {
  event: HookEventV2;
  /** The runtime's payload as received, before the local scan replaced anything. */
  payload?: Record<string, unknown> | null;
  /** The built-in secret detectors plus the tenant's from the local profile; the built-in ones when absent. */
  detectors?: readonly Detector[];
}

export type OfflineClassifier = (input: OfflineClassifierInput) => OfflineClassification | null;

export type OfflineVerdict = { allow: boolean; reason: string };

export interface OfflineInput {
  held: HeldBundle;
  event: Pick<HookEventV2, 'family' | 'known'>;
  classification: OfflineClassification | null;
  nowMs: number;
  /**
   * Restrictions from outside the bundle: the choice recorded with the last
   * bundle stored (`bundle.seq`) and the configuration file's `offline`. They
   * apply in every bundle state and only ever deny more.
   */
  floor?: OfflineFloor | null;
  /** The cached local profile's agent-definition writes setting, for the wording of a reason only (never allows). */
  profileAgentDefinitions?: OfflineAgentDefinitionWrites | null;
}

/** The risk ids of an agent definition change (the catalog ids; `test/hook-offline.test.ts` checks them against `RISK_CATALOG`). */
export const AGENT_DEFINITION_RISK_IDS: readonly string[] = Object.freeze(['agent.definition-write', 'agent.definition-escalation']);

/** Does the classification describe an agent definition change (the flag, or either id at any tier)? */
export function isAgentDefinitionChange(c: Pick<OfflineClassification, 'riskIds' | 'criticalRiskIds' | 'approveRiskIds' | 'agentDefinitionChange'>): boolean {
  if (c.agentDefinitionChange === true) return true;
  return [c.riskIds, c.criticalRiskIds, c.approveRiskIds].some((ids) => ids.some((id) => AGENT_DEFINITION_RISK_IDS.includes(id)));
}

/**
 * The agent-definition writes setting offline mode names, and where it read it: the held bundle's verified
 * claims (valid or expired; a v1 bundle reads as `block`), else the local profile's, else the default. A label only.
 */
export function offlineAgentDefinitionsSetting(held: HeldBundle, profile: OfflineAgentDefinitionWrites | null | undefined): { mode: OfflineAgentDefinitionWrites; source: string } {
  if (held.state === 'valid' || held.state === 'stale') {
    const label = held.state === 'valid' ? `the offline bundle, sequence ${held.claims.seq}` : `the expired offline bundle, sequence ${held.claims.seq}`;
    return { mode: offlineBundleAgentDefinitions(held.claims), source: held.claims.v === 2 ? label : `${label}, which names no setting` };
  }
  if (profile && (OFFLINE_AGENT_DEFINITION_WRITES as readonly string[]).includes(profile)) return { mode: profile, source: 'the local profile' };
  return { mode: DEFAULT_AGENT_DEFINITION_WRITES, source: 'the default' };
}

/** The deny reason of an agent definition change offline; it names the setting and never allows. */
export function agentDefinitionOfflineReason(setting: { mode: OfflineAgentDefinitionWrites; source: string }): string {
  const why = setting.mode === 'block'
    ? 'which denies it online too'
    : setting.mode === 'allow'
      ? 'and only the control plane can inspect the file and record the change'
      : 'and only the control plane can ask a person to approve it';
  return `an agent definition change is never allowed offline: the tenant's agent-definition setting is ${setting.mode} (${setting.source}), ${why}`;
}

/** The most restrictive of several offline choices. */
export function strictestFloor(...floors: ReadonlyArray<OfflineFloor | null | undefined>): OfflineFloor {
  const out: OfflineFloor = {};
  for (const f of floors) {
    if (!f) continue;
    if (f.mode === 'fail-closed' || (f.mode === 'bounded' && !out.mode)) out.mode = f.mode;
    if (f.stale === 'deny-all' || (f.stale === 'reads' && !out.stale)) out.stale = f.stale;
  }
  return out;
}

const deny = (reason: string): OfflineVerdict => ({ allow: false, reason });

function heldLabel(held: HeldBundle): string {
  switch (held.state) {
    case 'valid': return `the offline bundle (sequence ${held.claims.seq})`;
    case 'stale': return `the offline bundle expired at ${new Date(held.claims.exp).toISOString()}, so`;
    case 'missing': return 'there is no offline bundle, so';
    case 'unverifiable': return `the offline bundle does not verify (${held.reason}), so`;
  }
}

/** The rules for one call, given the held bundle, the restrictions from outside it and the local classification. */
export function offlineRule(input: OfflineInput): OfflineVerdict {
  const { held, event, nowMs } = input;
  const c = input.classification;
  // First, so no bundle state, claim, floor or offline-safe list can reach an allow for it.
  if (c && isAgentDefinitionChange(c)) return deny(agentDefinitionOfflineReason(offlineAgentDefinitionsSetting(held, input.profileAgentDefinitions)));
  // A refused bundle's verified claims restrict; only a valid one's ever permit (offline-safe, below).
  const claims = held.state === 'unverifiable' ? held.claims ?? null : held.state === 'missing' ? null : held.claims;
  const stale = held.state !== 'valid';
  const choice = strictestFloor(claims ? { mode: claims.mode, stale: claims.stale } : null, input.floor);
  if (choice.mode === 'fail-closed') return deny('the tenant chose full fail-closed: nothing runs while the control plane is unreachable');
  if (claims?.killSwitch) return deny('a kill switch covered this agent when the offline bundle was issued');
  const freeze = claims?.freezeWindows.find((w) => w.startsAt <= nowMs && nowMs < w.endsAt);
  if (freeze) return deny(`a scheduled freeze window (${freeze.id}) is in effect until ${new Date(freeze.endsAt).toISOString()}`);
  if (stale && choice.stale === 'deny-all') return deny(`${heldLabel(held)} the tenant allows nothing offline`);
  if (!event.known) return deny('the tool is unknown');
  if (!c) return deny(UNCLASSIFIED_REASON);
  if (!c.parsed) return deny('the call could not be fully parsed (shell.opaque or a parse failure)');
  if (c.criticalRiskIds.length || c.approveRiskIds.length) return deny(`the call carries an approve-tier or critical risk (${[...c.criticalRiskIds, ...c.approveRiskIds].join(', ')})`);
  if (c.riskIds.length) return deny(`the call is not risk-free (${c.riskIds.join(', ')})`);
  if (c.sensitivePathWrite) return deny('the call writes a sensitive path');
  if (c.networkSend) return deny('the call sends data over the network');
  if (!c.scanClean) return deny('the local secret scan is not clean');
  if (claims?.customPolicyFamilies.includes(event.family)) return deny(`the ${event.family} family has custom policy, which only the control plane evaluates`);
  if (c.informational) return { allow: true, reason: `an informational call (${c.op || 'no op'}), allowed offline (${held.state === 'valid' ? `bundle sequence ${held.claims.seq}` : `${held.state} bundle: informational calls only`})` };
  // P25: a plain read-only shell command is a read too, under every check above and in every state that allows reads.
  if (event.family === 'shell' && c.readOnlyCommand?.length) return { allow: true, reason: `a plain read-only command (${[...new Set(c.readOnlyCommand)].join(', ')}), allowed offline (${held.state === 'valid' ? `bundle sequence ${held.claims.seq}` : `${held.state} bundle: reads only`})` };
  if (held.state !== 'valid') return deny(`${heldLabel(held)} only informational calls (reads) are allowed`);
  const mismatch = classifierMismatch(held.claims, c);
  if (mismatch) return deny(`the offline bundle (sequence ${held.claims.seq}) was issued for ${mismatch} than this hook's, so only informational calls (reads) are allowed offline; update swayantra`);
  if (c.offlineOps.length === 0) return deny('a write the tenant has not marked offline-safe');
  const notSafe = [...new Set(c.offlineOps.filter((op) => !held.claims.offlineSafe.includes(op)))];
  if (notSafe.length) return deny(`${notSafe.join(', ')} ${notSafe.length === 1 ? 'is' : 'are'} not marked offline-safe by the tenant`);
  const ops = [...new Set(c.offlineOps)];
  return { allow: true, reason: `${ops.join(', ')} ${ops.length === 1 ? 'is' : 'are'} marked offline-safe in the offline bundle (sequence ${held.claims.seq})` };
}

/** The deny reason when the call could not be classified here (the classifier failed, or there is none). */
export const UNCLASSIFIED_REASON = 'the call could not be classified on this machine, so offline mode allows nothing';

/**
 * How the bundle's classifier differs from this binary's, or null: its
 * `classifierVersion` and `tierMapHash` claims name what the server decides
 * with (an empty claim, from a server before this feature, names nothing and counts
 * as different).
 */
export function classifierMismatch(claims: Pick<OfflineBundleClaims, 'classifierVersion' | 'tierMapHash'>, c: Pick<OfflineClassification, 'classifierVersion' | 'tierMapHash'>): string | null {
  const parts: string[] = [];
  if (claims.classifierVersion === '' || claims.classifierVersion !== c.classifierVersion) parts.push(`another classifier (${claims.classifierVersion ? JSON.stringify(claims.classifierVersion.slice(0, 80)) : 'none named'})`);
  if (claims.tierMapHash === '' || claims.tierMapHash !== c.tierMapHash) parts.push(`another tier map (${claims.tierMapHash ? claims.tierMapHash.slice(0, 12) : 'none named'})`);
  return parts.length ? parts.join(' and ') : null;
}

/** The offline decision the hook prints: the rules with the local classification. */
export function decideOffline(input: OfflineInput): OfflineVerdict {
  return offlineRule(input);
}

// ---------------------------------------------------------------------------
// One invocation's offline state
// ---------------------------------------------------------------------------

export interface OfflineSession {
  /** The `x-swayantra-bundle-seq` value to send, or null to send none (the hook could not use a bundle). */
  seqToSend(): number | null;
  /** A reply's refreshed bundle (or undefined). */
  accept(token: string | undefined): AcceptResult | null;
  /**
   * The decision for a call when the control plane is unreachable; `extra` is what the classifier scans (the payload
   * as received, the detectors), and the local profile's agent-definition writes setting, for reasons only.
   */
  decide(event: HookEventV2, extra?: Omit<OfflineClassifierInput, 'event'> & { profileAgentDefinitions?: OfflineAgentDefinitionWrites | null }): OfflineVerdict;
  /** The held bundle's state (read once). */
  held(): HeldBundle;
}

export function createOfflineSession(opts: {
  store: BundleStore | null;
  config: { bundlePublicKeys: readonly string[]; tenant: string; agentId: string };
  privateKeyPem: string;
  /** Wall-clock Unix ms (bundles carry absolute times). */
  now: () => number;
  classifier: OfflineClassifier | null;
  /** The configuration file's `offline` restrictions (`./config.ts`); null for none. */
  floor?: OfflineFloor | null;
}): OfflineSession {
  let ctx: BundleContext | null = null;
  let held: HeldBundle | null = null;
  const context = () => (ctx ??= bundleContext(opts.config, opts.privateKeyPem));
  const current = () => (held ??= readHeldBundle(opts.store, context(), opts.now()));
  const safely = <T>(fn: () => T, fallback: T): T => { try { return fn(); } catch { return fallback; } };
  return {
    held: current,
    seqToSend() {
      if (!opts.store) return null;
      const c = context();
      if (!c.agentKey || c.publicKeys.length === 0) return null;
      return bundleSeqToSend(current(), opts.now(), safely(() => opts.store!.refused(), null));
    },
    accept(token) {
      if (!token) return null;
      const r = acceptBundle(opts.store, token, context(), current(), opts.now());
      if (r.stored) held = { state: 'valid', claims: r.claims };
      return r;
    },
    decide(event, extra = {}) {
      const { profileAgentDefinitions, ...scan } = extra;
      let classification: OfflineClassification | null = null;
      // A classifier that throws is no classification, which denies.
      try { classification = opts.classifier ? opts.classifier({ ...scan, event }) : null; } catch { classification = null; }
      const recorded = opts.store ? safely(() => opts.store!.recorded(), null) : null;
      return decideOffline({ held: current(), event, classification, nowMs: opts.now(), floor: strictestFloor(recorded, opts.floor), ...(profileAgentDefinitions ? { profileAgentDefinitions } : {}) });
    },
  };
}
