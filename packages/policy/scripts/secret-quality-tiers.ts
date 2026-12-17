/** Separate launch targets from CI no-regression ratchets. */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

export type TierFamily = 'structured' | 'url-command' | 'generic' | 'identifier' | 'published-vector';
export interface TierCounts { tp: number; fn: number; fp: number }
export type TierTotals = Record<TierFamily, TierCounts>;
export const newTierTotals = (): TierTotals => Object.fromEntries(['structured', 'url-command', 'generic', 'identifier', 'published-vector'].map((k) => [k, { tp: 0, fn: 0, fp: 0 }])) as TierTotals;
const PRIVATE = new Set(['PEM Private Key', 'BASE64 Private Key', 'BASE64 encoded PEM Private Key', 'JWK', 'PASERK Keys']);
const AUTH = new Set(['Basic Authorization', 'Bearer Authorization', 'NTLM Token']);
const PROVIDER = new Set(['AWS Multi', 'Akamai Credentials', 'Alibaba Access Key ID', 'Alibaba Multi', 'Anthropic API Key', 'Azure Access Token', 'Docker Swarm Token', 'Dropbox App secret', 'Facebook Access Token', 'Github Classic Token', 'Google API Key', 'Google Multi', 'Google OAuth Access Token', 'Google OAuth Refresh Token', 'Grafana Access Policy Token', 'Grafana Provisioned API Key', 'Grafana Service Account Token', 'JSON Web Token', 'Jira / Confluence PAT token', 'MailGun API Key', 'NKEY Seed', 'OTP / 2FA Secret', 'PASETO Token', 'Perplexity API Key', 'PostHog Credentials', 'Postman Credentials', 'Product Activation Key', 'Salesforce Credentials', 'Slack Token', 'Stripe Credentials', 'Twilio Credentials', 'Twilio Multi', 'WunderGraph API Key']);
const URL_COMMAND = new Set(['URL Credentials', 'CMD ConvertTo-SecureString', 'CMD Password', 'CMD Secret', 'CMD Token', 'CURL Options', 'CURL User Password', 'SQL Password']);
const IDENTIFIER = new Set(['UUID', 'Nonce', 'Salt', 'AWS Client ID', 'AWS S3 Bucket', 'Firebase Domain', 'Tencent WeChat API App ID']);
const GENERIC = new Set(['Password', 'Secret', 'Token', 'Key', 'API', 'Auth', 'Credential', 'Other']);
/** Reviewed OpenSSL scalar test-vector files at the pinned CredData commit. No directory-wide exemption.
 * NIST CCM, X963/TLS PRFs, RFC5869 HKDF, FIPS CMAC and RFC3961 KRB5KDF (their Title lines identify the source).
 * Structured credentials still belong to Tier 1 even in these files; the detector's behavior never changes.
 */
export interface Tier3Manifest { version: 1; creddataCommit: string; files: Array<{ path: string; reason: string }>; identifierRules: Array<{ category: string; reason: string }> }
export const TIER3_PATH = new URL('./secret-quality-tier3.json', import.meta.url);
export function validateTier3(m: Tier3Manifest): void {
  if (m.version !== 1 || m.creddataCommit !== '0b1940e171725ad8937311120b191602608a4801' || !Array.isArray(m.files) || !Array.isArray(m.identifierRules)) throw new Error('invalid Tier 3 manifest metadata');
  const paths = new Set<string>(), categories = new Set<string>();
  for (const e of m.files) {
    if (!/^data\/2ba83c6a\/test\/[a-f0-9]{8}\.txt$/.test(e.path) || paths.has(e.path) || typeof e.reason !== 'string' || e.reason.trim().length < 20) throw new Error('Tier 3 file needs an exact reviewed path and reason');
    paths.add(e.path);
  }
  for (const e of m.identifierRules) {
    if (!IDENTIFIER.has(e.category) || categories.has(e.category) || typeof e.reason !== 'string' || e.reason.trim().length < 20) throw new Error('Tier 3 identifier rule needs a reviewed category and reason');
    categories.add(e.category);
  }
}
export const readTier3 = (): Tier3Manifest => { const m = JSON.parse(readFileSync(TIER3_PATH, 'utf8')) as Tier3Manifest; validateTier3(m); return m; };
export const TIER3 = readTier3();
export const PUBLISHED_VECTOR_FILES = new Set(TIER3.files.map((f) => f.path));
const manifests = new WeakMap<Tier3Manifest, { files: Set<string>; identifiers: Set<string> }>();
export function tierFamily(categories: readonly string[], filePath: string, manifest: Tier3Manifest = TIER3): TierFamily {
  const known = [PRIVATE, AUTH, PROVIDER, URL_COMMAND, IDENTIFIER, GENERIC];
  if (!categories.length || categories.some((c) => !known.some((s) => s.has(c)))) throw new Error(`unclassified CredData category at ${filePath}`);
  let mapped = manifests.get(manifest);
  if (!mapped) { validateTier3(manifest); mapped = { files: new Set(manifest.files.map((f) => f.path)), identifiers: new Set(manifest.identifierRules.map((f) => f.category)) }; manifests.set(manifest, mapped); }
  if (categories.some((c) => PRIVATE.has(c) || PROVIDER.has(c) || AUTH.has(c))) return 'structured';
  if (categories.some((c) => URL_COMMAND.has(c))) return 'url-command';
  if (mapped.files.has(filePath)) return 'published-vector';
  if (categories.some((c) => mapped.identifiers.has(c))) return 'identifier';
  return 'generic';
}
export const tier3Fingerprint = (m: Tier3Manifest) => createHash('sha256').update(JSON.stringify(m)).digest('hex');
export function tier3AtBase(base: string): Tier3Manifest | null {
  if (!/^[0-9a-f]{40}$/.test(base)) throw new Error('Tier 3 base must be an exact commit SHA');
  const rel = 'packages/policy/scripts/secret-quality-tier3.json';
  const tree = spawnSync('git', ['ls-tree', '--name-only', base, '--', rel], { encoding: 'utf8' });
  if (tree.status !== 0) throw new Error('cannot read Tier 3 base commit');
  if (!tree.stdout.trim()) return null;
  const old = spawnSync('git', ['show', `${base}:${rel}`], { encoding: 'utf8' });
  if (old.status !== 0) throw new Error('cannot read prior Tier 3 manifest');
  const m = JSON.parse(old.stdout) as Tier3Manifest; validateTier3(m); return m;
}
export function tieringChange(before: Tier3Manifest | null, previous: TierTotals, current: TierTotals) {
  const old = before ?? { ...TIER3, files: [], identifierRules: [] };
  const changed = tier3Fingerprint(old) !== tier3Fingerprint(TIER3);
  const delta = newTierTotals();
  for (const family of Object.keys(delta) as TierFamily[]) for (const n of ['tp', 'fn', 'fp'] as const) delta[family][n] = current[family][n] - previous[family][n];
  return { changed, beforeFingerprint: before ? tier3Fingerprint(before) : null, afterFingerprint: tier3Fingerprint(TIER3), membership: { filesBefore: old.files.length, filesAfter: TIER3.files.length, identifierRulesBefore: old.identifierRules.length, identifierRulesAfter: TIER3.identifierRules.length }, before: previous, after: current, delta };
}
const sum = (...counts: TierCounts[]): TierCounts => counts.reduce((a, b) => ({ tp: a.tp + b.tp, fn: a.fn + b.fn, fp: a.fp + b.fp }), { tp: 0, fn: 0, fp: 0 });
export const rates = (c: TierCounts) => ({ recall: c.tp + c.fn ? c.tp / (c.tp + c.fn) : 0, precision: c.tp + c.fp ? c.tp / (c.tp + c.fp) : 0 });
export const tierMeasures = (c: TierTotals) => ({ tier1: sum(c.structured, c['url-command']), structured: c.structured, tier2: c.generic, tier3: sum(c.identifier, c['published-vector']) });
export const LAUNCH_TARGETS = { tier1: { recall: 0.95, precision: 0.95 }, tier2: { precision: 0.8 } } as const;
export const BASELINE_PATH = new URL('./secret-quality-baselines.json', import.meta.url);
export interface Baselines { version: 1; creddataCommit: string; measuredAt: string; ratchets: Record<'tier1' | 'structured' | 'tier2', TierCounts> }
/** Bootstrap floors approved before the baseline file first exists on main; later PRs also compare with their base. */
const APPROVED_FLOORS: Baselines = {
  version: 1, creddataCommit: '0b1940e171725ad8937311120b191602608a4801', measuredAt: '2026-10-22',
  ratchets: { tier1: { tp: 2546, fn: 780, fp: 166 }, structured: { tp: 2402, fn: 579, fp: 61 }, tier2: { tp: 2873, fn: 2328, fp: 3237 } },
};
export const readBaselines = (): Baselines => JSON.parse(readFileSync(BASELINE_PATH, 'utf8')) as Baselines;
/** Validate metadata, then compare ratios exactly by integer cross-products, never rounded display percentages. */
export function baselineProblems(next: Baselines, prior?: Baselines): string[] {
  const problems: string[] = [];
  if (next.version !== 1 || next.creddataCommit !== '0b1940e171725ad8937311120b191602608a4801' || !/^\d{4}-\d{2}-\d{2}$/.test(next.measuredAt)) problems.push('invalid ratchet metadata');
  for (const key of ['tier1', 'structured', 'tier2'] as const) {
    const c = next.ratchets?.[key];
    if (!c || ![c.tp, c.fn, c.fp].every((v) => Number.isSafeInteger(v) && v >= 0) || c.tp === 0) { problems.push(`${key}: invalid baseline counts`); continue; }
    const old = prior?.ratchets[key] ?? APPROVED_FLOORS.ratchets[key];
    if (old) {
      if (c.tp * (old.tp + old.fn) < old.tp * (c.tp + c.fn)) problems.push(`${key}: recall baseline may only move up`);
      if (c.tp * (old.tp + old.fp) < old.tp * (c.tp + c.fp)) problems.push(`${key}: precision baseline may only move up`);
    }
  }
  if (prior && (prior.version !== next.version || prior.creddataCommit !== next.creddataCommit)) problems.push('ratchet dataset/policy identity changed; a person must review it');
  return problems;
}
export function launchGaps(totals: TierTotals) {
  const m = tierMeasures(totals), one = rates(m.tier1), two = rates(m.tier2);
  return { targets: LAUNCH_TARGETS, percentagePoints: { tier1: { recall: 100 * Math.max(0, 0.95 - one.recall), precision: 100 * Math.max(0, 0.95 - one.precision) }, tier2: { precision: 100 * Math.max(0, 0.8 - two.precision) } } };
}
/** CI compares against the PR base (or previous main). Missing file is allowed only for its initial introduction. */
export function baselineHistoryProblems(base: string, next: Baselines): string[] {
  if (!/^[0-9a-f]{40}$/.test(base)) return ['ratchet base must be an exact commit SHA'];
  const rel = 'packages/policy/scripts/secret-quality-baselines.json';
  const tree = spawnSync('git', ['ls-tree', '--name-only', base, '--', rel], { encoding: 'utf8' });
  if (tree.status !== 0) return ['cannot read ratchet base commit'];
  if (!tree.stdout.trim()) return baselineProblems(next);
  const old = spawnSync('git', ['show', `${base}:${rel}`], { encoding: 'utf8' });
  if (old.status !== 0) return ['cannot read prior ratchet baseline'];
  try { return baselineProblems(next, JSON.parse(old.stdout) as Baselines); } catch { return ['invalid prior ratchet baseline']; }
}
export function tierGateProblems(own: TierCounts, totals: TierTotals, baseline: Baselines): string[] {
  const problems = baselineProblems(baseline);
  const ownRates = rates(own);
  if (ownRates.recall < 0.95 || ownRates.precision < 0.9) problems.push('labelled corpus: requires recall >= 95% and precision >= 90%');
  const current = tierMeasures(totals);
  for (const key of ['tier1', 'structured', 'tier2'] as const) {
    const c = current[key], old = baseline.ratchets[key];
    if (!old) continue;
    if (c.tp + c.fn === 0 || c.tp + c.fp === 0) { problems.push(`${key}: empty measured denominator`); continue; }
    if (c.tp * (old.tp + old.fn) < old.tp * (c.tp + c.fn)) problems.push(`${key}: recall regressed below checked-in baseline`);
    if (c.tp * (old.tp + old.fp) < old.tp * (c.tp + c.fp)) problems.push(`${key}: precision regressed below checked-in baseline`);
  }
  return problems;
}
export function renderTiers(totals: TierTotals, baseline: Baselines): string[] {
  const measures = tierMeasures(totals);
  const pct = (n: number) => `${(100 * n).toFixed(3)}%`;
  const lines = ['secret-quality: approved tiered CI ratchets (launch targets remain open):'];
  for (const key of ['tier1', 'structured', 'tier2', 'tier3'] as const) {
    const c = measures[key], r = rates(c);
    const old = key === 'tier3' ? null : rates(baseline.ratchets[key]);
    lines.push(`  ${key}: recall ${pct(r.recall)} (${c.tp}/${c.tp + c.fn}), precision ${pct(r.precision)} (${c.tp}/${c.tp + c.fp}); ${old ? `ratchet ${pct(old.recall)} / ${pct(old.precision)}` : 'report only'}`);
  }
  const one = rates(measures.tier1), two = rates(measures.tier2);
  lines.push(`  FULL Tier 1 launch target: recall >= 95%, precision >= 95%; gap ${pct(Math.max(0, 0.95 - one.recall))} recall, ${pct(Math.max(0, 0.95 - one.precision))} precision (percentage points)`);
  lines.push(`  Tier 2 launch target: precision >= 80%, recall only increases; precision gap ${pct(Math.max(0, 0.8 - two.precision))} (percentage points)`);
  return lines;
}
