/**
 * What a finding does on each surface.
 *
 * `evaluateDlpRequest(findings, ctx)` takes what the detector engine found in
 * one request (each secret finding carries its confidence, class and provider
 * host set from `./classes`) and the request's surface, destinations and the
 * tenant's per-surface rule, and returns each finding's effective action, the
 * request's strictest action and the risk ids the decision gains. Three layers,
 * in this order:
 *
 *   1. The tenant's rule for the class on this surface (`ruleFor`; the
 *      settings' `onRequestBySurface`, falling back to `onRequest`). Non-secret
 *      classes (PII, financial, PHI, tenant classes) stop here.
 *   2. For a secret, the 2.4 class table refines that rule:
 *        - public classes (Stripe and Clerk `pk_`, Supabase `sb_publishable_`
 *          and the `anon` JWT, the Azurite emulator key) flag at most;
 *        - low confidence flags where the rule says deny (otherwise the rule);
 *        - where the rule is deny (the default on shell, web.fetch, MCP,
 *          egress and prompt), high and medium confidence:
 *            * a value the broker injected flags (floor 1 still applies);
 *            * a Firebase client config's `AIza…` flags on file writes and
 *              prompts; every network surface keeps the generic Google rule;
 *            * `sk_test_`/`rk_test_` and other sandbox credentials flag only
 *              when every destination is the provider's own (shell and egress)
 *              or the MCP server is bound to that provider; they deny when sent
 *              anywhere else, when a destination cannot be resolved, in web
 *              fetches, in prompts and in sampling;
 *            * on file writes: live and elevated keys at high confidence deny,
 *              sandbox credentials deny going into tracked files (unknown
 *              counts as tracked) and flag in ignored env files, everything
 *              else flags;
 *            * every other live or elevated secret (Stripe `sk_live_`,
 *              Supabase `sb_secret_`, `AIza…`, …) denies.
 *        A rule below deny is the tenant's choice and stands, except where a
 *        floor applies.
 *   3. The hard floors, whatever the settings, an exemption, an
 *      entitlement or the billing state say. They read high- and
 *      medium-confidence, non-public secrets only (low confidence is a flag by
 *      assumption 1, and a floor that denied it would deny every
 *      `*_TOKEN=` assignment):
 *        - floor 1: a secret sent to a host outside its provider's host set is
 *          denied: by egress, a web fetch, a shell command's network
 *          destination (a host the classifier cannot resolve counts as
 *          outside) or an MCP server not bound to that provider. A secret
 *          whose provider set is empty (a generic password, a bearer token, a
 *          private key) has no host of its own, so any destination is outside;
 *        - floor 2: live and elevated secrets are denied on shell, web fetch,
 *          MCP and prompt surfaces unless the broker injected them (a Firebase
 *          client config in a prompt is the class table's flag, not a live
 *          key, so floor 2 does not read it);
 *        - a request the engine could not scan in full (`limitExceeded`: past
 *          1 MiB or the depth limit) is denied on shell, web fetch, MCP,
 *          egress and prompt surfaces.
 *
 * Every secret finding whose effective action is deny adds the risk id
 * `secrets.in-command` (2.2's catalog, critical tier), so the critical packs
 * and the decision record carry it too. Flagged findings stay data classes.
 *
 * Exemptions ("Exemptions change the action, never detection
 * or redaction") apply between layers 2 and 3, after the class table and
 * before the floors, so a floor always wins (`ctx.exemptions`):
 *   - a fingerprint exemption (`DlpExemptionRule`, an admin's entry in
 *     `dlp_exemptions`): the finding's detector and tenant-keyed fingerprint,
 *     on one of its surfaces, inside its repository and path globs, and, when
 *     the request leaves the machine, only to its allowed hosts; it lowers the
 *     action to its `maxDowngrade` (flag or redact) and never below flag;
 *   - a fixture context (admin-declared path globs): file writes only, sandbox
 *     and public classes only, every target inside a fixture glob, and never a
 *     fingerprint the session already sent to a network surface; deny to flag;
 *   - a vendor-published sample (`./vendor-samples`): file writes and shell
 *     commands only; deny to flag; floor 1 still denies it off-provider.
 * Placeholders are not findings at all (`./placeholders`), so a fixture
 * context has nothing to soften for them. Each hit is on the verdict
 * (`exempted`) and in `exemptionHits`; a hit a floor overrode is not a hit.
 * The fingerprints of secrets on a network surface (egress, web fetch, MCP, a
 * shell command with a network destination) come back as
 * `networkFingerprints`, which the session keeps, so a value sent once is
 * never softened by a fixture context later in the session.
 *
 * Pure: imports only `./classes` and `./path-globs`, so the hook and the
 * offline incident runner can call it beside the pipeline's DLP step.
 */
import { hostInSet, UNKNOWN_SECRET, type SecretClassification } from './classes';
import { allPathsMatch, repoMatches } from './path-globs';

/** The DLP surfaces, as `DLP_SURFACES` in `../contract` (a test keeps them equal; this file imports only `./classes`). */
export const SECRET_ACTION_SURFACES = ['shell', 'web.fetch', 'mcp', 'egress', 'prompt', 'file.write', 'sampling'] as const;
export type SecretActionSurface = (typeof SECRET_ACTION_SURFACES)[number];
export type SecretRequestAction = 'allow' | 'flag' | 'redact' | 'deny';

/** Surfaces a request leaves the machine on, to a destination floor 1 reads. */
export const DESTINATION_SURFACES: readonly SecretActionSurface[] = ['shell', 'web.fetch', 'mcp', 'egress'];
/** Floor 2: live and elevated secrets are denied here unless the broker injected them. */
export const LIVE_SECRET_FLOOR_SURFACES: readonly SecretActionSurface[] = ['shell', 'web.fetch', 'mcp', 'prompt'];
/** A request the engine could not scan in full is denied here. */
export const SCAN_LIMIT_DENY_SURFACES: readonly SecretActionSurface[] = ['shell', 'web.fetch', 'mcp', 'egress', 'prompt'];

const RANK: Readonly<Record<SecretRequestAction, number>> = { allow: 0, flag: 1, redact: 2, deny: 3 };
const atMost = (a: SecretRequestAction, cap: SecretRequestAction): SecretRequestAction => (RANK[a] > RANK[cap] ? cap : a);
const strictest = (a: SecretRequestAction, b: SecretRequestAction): SecretRequestAction => (RANK[b] > RANK[a] ? b : a);

// ---------------------------------------------------------------------------
// Providers an MCP server can be bound to (`tenants.settings.dlp.mcpProviders`)
// ---------------------------------------------------------------------------

/**
 * A host each provider serves, from the vendor's API documentation (the same
 * sets `./classes` lists per detector). An MCP server an admin binds to a
 * provider sends to that provider: a secret is bound to it when one of these
 * hosts is in the secret's own provider set. `gemini` is apart from `google`
 * so that a Google key bound to a Gemini server is still denied unless the
 * broker injects it (the generic live rule).
 */
export const SECRET_PROVIDERS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  anthropic: ['api.anthropic.com'],
  aws: ['sts.amazonaws.com'],
  azure: ['account.blob.core.windows.net', 'namespace.servicebus.windows.net'],
  clerk: ['api.clerk.com'],
  discord: ['discord.com'],
  fly: ['api.fly.io'],
  gemini: ['generativelanguage.googleapis.com'],
  github: ['api.github.com'],
  gitlab: ['gitlab.com'],
  google: ['www.googleapis.com'],
  heroku: ['api.heroku.com'],
  huggingface: ['huggingface.co'],
  netlify: ['api.netlify.com'],
  npm: ['registry.npmjs.org'],
  openai: ['api.openai.com'],
  pypi: ['upload.pypi.org'],
  railway: ['backboard.railway.com'],
  shopify: ['shop.myshopify.com'],
  slack: ['slack.com', 'hooks.slack.com'],
  stripe: ['api.stripe.com'],
  supabase: ['api.supabase.com', 'project.supabase.co'],
  vercel: ['api.vercel.com'],
});
export const SECRET_PROVIDER_IDS: readonly string[] = Object.freeze(Object.keys(SECRET_PROVIDERS).sort());

export function isSecretProvider(v: unknown): v is string {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(SECRET_PROVIDERS, v);
}

/** True when an MCP server bound to `provider` is one of the secret's own destinations. */
export function providerBound(provider: string | null | undefined, providerHosts: readonly string[]): boolean {
  if (!provider || !isSecretProvider(provider)) return false;
  return SECRET_PROVIDERS[provider]!.some((h) => hostInSet(h, providerHosts));
}

/**
 * True for a host a destination can be judged by: a DNS name or an IP literal. A host the
 * classifier read from a variable or a substitution (`$STRIPE_URL`, `${BASE}`) is not one, so the
 * destination is unresolved.
 */
export function isResolvedHost(host: string): boolean {
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.?)+$/i.test(host) || /^\[[0-9a-f:.]+\]$/i.test(host);
}

/** Destinations from the hosts a classifier read: unreadable ones are dropped and make the set unresolved. */
export function destinationsFromHosts(hosts: readonly string[], unresolved = false): DlpDestinations {
  const ok = new Set<string>();
  let missing = unresolved;
  for (const h of hosts) {
    const host = h.toLowerCase();
    if (host && isResolvedHost(host)) ok.add(host.replace(/\.$/, ''));
    else missing = true;
  }
  return { hosts: [...ok], unresolved: missing };
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/** An env file by its name: `.env`, `.env.<anything>`, `<anything>.env`, `.envrc`. Paths are `/` or `\` separated. */
export function isEnvFilePath(path: string): boolean {
  const base = path.split(/[\\/]/).pop() ?? '';
  return /^\.env(?:\..+)?$/i.test(base) || /^.+\.env$/i.test(base) || /^\.envrc$/i.test(base);
}

// ---------------------------------------------------------------------------
// The evaluation
// ---------------------------------------------------------------------------

/** One finding as the evaluation reads it. */
export interface DlpFinding {
  /** The detector id (`secret.stripe-live-key`, `pii.email`, a tenant class slug). */
  detector: string;
  /** The data class (`secret`, `pii`, …). */
  cls: string;
  /** Set on every `secret` finding by the engine; absent means the strictest case (`UNKNOWN_SECRET`). */
  secret?: SecretClassification;
  /** The broker injected this value (it is the broker's, not the agent's). */
  brokerInjected?: boolean;
  /** The tenant-keyed fingerprint (a hook token's, or the server's over the value); absent when there is no key. */
  fingerprint?: string;
}

/** What softened a finding. */
export type DlpExemptionKind = 'fingerprint' | 'fixture-context' | 'vendor-sample';

/** One active fingerprint exemption, as the evaluation reads it (`dlp_exemptions`). */
export interface DlpExemptionRule {
  id: string;
  detector: string;
  /** The tenant-keyed fingerprint (24 hex). */
  fingerprint: string;
  surfaces: readonly SecretActionSurface[];
  /** Repository directory names; empty: every repository. */
  repoGlobs: readonly string[];
  /** Target paths; empty: any (and a call with no file target). */
  pathGlobs: readonly string[];
  /** Hosts the value may go to, inside the provider's host set; empty: no network destination. */
  allowedHosts: readonly string[];
  /** The lowest action it allows: `flag` (deny or redact to flag) or `redact` (deny to redact). */
  maxDowngrade: 'flag' | 'redact';
  /** Epoch milliseconds; at or past it the entry is ignored. */
  expiresAt: number;
}

/** What exemptions the request can use, and where it is. */
export interface DlpExemptionContext {
  exemptions?: readonly DlpExemptionRule[];
  /** Fixture-context path globs (`tenants.settings.dlp.fixtureContexts`). */
  fixtureContexts?: readonly string[];
  /** Vendor samples by `<detector>:<fingerprint>` under the tenant's key: the sample's id. */
  vendorSamples?: ReadonlyMap<string, string>;
  /** `<detector>:<fingerprint>` of every secret the session already sent to a network surface. */
  networkSeen?: ReadonlySet<string>;
  /** The call's file targets, as the tool named them (file writes, reads and deletes). */
  paths?: readonly string[];
  /** The workspace root the hook reported: paths are read relative to it, repository globs match its last segment. */
  workspaceRoot?: string | null;
  /** Epoch milliseconds the request is judged at. */
  now?: number;
}

/** One exemption that changed a finding's action. */
export interface DlpExemptionHit {
  kind: DlpExemptionKind;
  /** The `dlp_exemptions` id, the vendor sample's id, or the fixture glob that covered the targets. */
  id: string;
  detector: string;
  /** The tenant-keyed fingerprint; `""` when there is none. */
  fingerprint: string;
  surface: SecretActionSurface;
  from: SecretRequestAction;
  to: SecretRequestAction;
}

/** The `<detector>:<fingerprint>` key the session's `network_fingerprints` and the vendor samples use. */
export function fingerprintKeyOf(detector: string, fingerprint: string): string {
  return `${detector}:${fingerprint}`;
}

/** Surfaces a fingerprint exemption may name for live and elevated classes: never floor 2's (shell, web fetch, MCP, prompt). */
export function exemptionSurfaceRefused(secretClass: SecretClassification['secretClass'], surface: SecretActionSurface): boolean {
  return (secretClass === 'live' || secretClass === 'elevated') && LIVE_SECRET_FLOOR_SURFACES.includes(surface);
}

/** Vendor samples soften only here ("file writes and shell commands only"). */
export const VENDOR_SAMPLE_SURFACES: readonly SecretActionSurface[] = ['file.write', 'shell'];
/** Fixture contexts soften only here (file writes; the hook's file-read scrubbing applies them on the laptop). */
export const FIXTURE_CONTEXT_SURFACES: readonly SecretActionSurface[] = ['file.write'];

/** Where a request is sent. */
export interface DlpDestinations {
  /** The hosts it is sent to, lower-case. */
  hosts: readonly string[];
  /** Some destination could not be resolved (`curl $URL`, an `ssh` or `nc` the classifier does not read). */
  unresolved: boolean;
}

/** What the hook reported about a file write's target. */
export interface DlpFileContext {
  /** `ignored` only when the hook proved the target is ignored and untracked; anything else counts as tracked. */
  tracking?: 'tracked' | 'ignored' | null;
  /** Every target is an env file (`isEnvFilePath`). */
  envFile?: boolean;
}

export interface DlpRequestContext {
  surface: SecretActionSurface;
  /** The tenant's action for a class on this surface; `flag` when it has none. */
  ruleFor: (cls: string) => SecretRequestAction | undefined;
  /** Shell, web fetch and egress: where the request goes. Null or absent: none known (a web fetch or egress then counts as unresolved). */
  destinations?: DlpDestinations | null;
  /** MCP: the provider the server is bound to (`mcpProviders`), null when it is bound to none. */
  mcpProvider?: string | null;
  /** File writes: what the hook reported about the target. */
  fileContext?: DlpFileContext | null;
  /** The engine could not scan the whole request (past 1 MiB or the depth limit). */
  limitExceeded?: boolean;
  /** The exemptions the request can use; absent: none. */
  exemptions?: DlpExemptionContext | null;
}

/** Why a finding got its action. */
export type DlpActionReason =
  | 'rule'
  | 'public'
  | 'low-confidence'
  | 'broker'
  | 'firebase-client'
  | 'sandbox-own-provider'
  | 'sandbox'
  | 'sandbox-tracked-file'
  | 'sandbox-ignored-env-file'
  | 'live'
  | 'file-write'
  | 'floor-off-provider'
  | 'floor-live-secret';

export interface DlpFindingVerdict {
  detector: string;
  cls: string;
  action: SecretRequestAction;
  reason: DlpActionReason;
  /** A hard floor set the action; nothing lowers it. */
  floor: boolean;
  /** The exemption that lowered the action (absent when none did, or a floor overrode it). */
  exempted?: { kind: DlpExemptionKind; id: string; from: SecretRequestAction };
}

export interface DlpRequestEvaluation {
  /** The strictest action over every finding and the scan limit. */
  action: SecretRequestAction;
  findings: DlpFindingVerdict[];
  /** The request could not be scanned in full and its surface denies that. */
  limitDenied: boolean;
  /** `secrets.in-command` when a secret finding's effective action is deny. */
  riskIds: string[];
  /** The first denied secret finding (else the first denied finding), for the deny message; null when none. */
  denied: DlpFindingVerdict | null;
  /** Every exemption that changed a finding's action. */
  exemptionHits: DlpExemptionHit[];
  /** `<detector>:<fingerprint>` of each secret this request sends to a network surface (unique). */
  networkFingerprints: string[];
}

const isLive = (s: SecretClassification) => s.secretClass === 'live' || s.secretClass === 'elevated';

/** Every destination is one of the secret's own provider hosts, and there is at least one, and none is unresolved. */
function onlyOwnProvider(d: DlpDestinations | null | undefined, providerHosts: readonly string[]): boolean {
  if (!d || d.unresolved || d.hosts.length === 0) return false;
  return d.hosts.every((h) => hostInSet(h, providerHosts));
}

/** Floor 1: the request sends the secret somewhere outside its provider's host set. */
function sentOffProvider(s: SecretClassification, ctx: DlpRequestContext): boolean {
  const d = ctx.destinations;
  switch (ctx.surface) {
    case 'mcp':
      return !providerBound(ctx.mcpProvider, s.providerHosts);
    case 'web.fetch':
    case 'egress':
      // A URL is always sent somewhere; one the caller could not resolve counts as outside.
      return !onlyOwnProvider(d, s.providerHosts);
    case 'shell':
      // Only a command with a network destination sends the secret anywhere.
      if (!d || (d.hosts.length === 0 && !d.unresolved)) return false;
      return !onlyOwnProvider(d, s.providerHosts);
    default:
      return false;
  }
}

/** Layer 2 for a high- or medium-confidence, non-public secret whose rule is deny. */
function classTable(s: SecretClassification, f: DlpFinding, ctx: DlpRequestContext): { action: SecretRequestAction; reason: DlpActionReason } {
  if (f.brokerInjected) return { action: 'flag', reason: 'broker' };
  const surface = ctx.surface;
  if (s.subclass === 'firebase-client' && (surface === 'file.write' || surface === 'prompt')) return { action: 'flag', reason: 'firebase-client' };
  if (surface === 'file.write') {
    if (s.secretClass === 'sandbox') {
      const ignoredEnv = ctx.fileContext?.tracking === 'ignored' && ctx.fileContext.envFile === true;
      return ignoredEnv ? { action: 'flag', reason: 'sandbox-ignored-env-file' } : { action: 'deny', reason: 'sandbox-tracked-file' };
    }
    if (s.confidence === 'high' && isLive(s)) return { action: 'deny', reason: 'live' };
    return { action: 'flag', reason: 'file-write' };
  }
  if (s.secretClass === 'sandbox') {
    if (surface === 'mcp') return providerBound(ctx.mcpProvider, s.providerHosts) ? { action: 'flag', reason: 'sandbox-own-provider' } : { action: 'deny', reason: 'sandbox' };
    if (surface === 'shell' || surface === 'egress') return onlyOwnProvider(ctx.destinations, s.providerHosts) ? { action: 'flag', reason: 'sandbox-own-provider' } : { action: 'deny', reason: 'sandbox' };
    // A web fetch, a prompt or a sampling request: no destination of the provider's own.
    return { action: 'deny', reason: 'sandbox' };
  }
  return { action: 'deny', reason: 'live' };
}

// ---------------------------------------------------------------------------
// Exemptions
// ---------------------------------------------------------------------------

/** The request leaves the machine on this surface: egress, a web fetch, an MCP call, or a shell command with a network destination. */
export function sendsToNetwork(ctx: Pick<DlpRequestContext, 'surface' | 'destinations'>): boolean {
  switch (ctx.surface) {
    case 'egress':
    case 'web.fetch':
    case 'mcp':
      return true;
    case 'shell': {
      const d = ctx.destinations;
      return Boolean(d && (d.hosts.length > 0 || d.unresolved));
    }
    default:
      return false;
  }
}

/** A fingerprint exemption lets the value go where this request sends it: nowhere, or only to its allowed hosts. */
function destinationsAllowed(rule: DlpExemptionRule, ctx: DlpRequestContext): boolean {
  if (!sendsToNetwork(ctx)) return true;
  if (rule.allowedHosts.length === 0) return false;
  if (ctx.surface === 'mcp') {
    const p = ctx.mcpProvider;
    if (!p || !isSecretProvider(p)) return false;
    return SECRET_PROVIDERS[p]!.some((h) => hostInSet(h, rule.allowedHosts));
  }
  const d = ctx.destinations;
  if (!d || d.unresolved || d.hosts.length === 0) return false;
  return d.hosts.every((h) => hostInSet(h, rule.allowedHosts));
}

interface ExemptionCandidate {
  kind: DlpExemptionKind;
  id: string;
  to: 'flag' | 'redact';
}

const KIND_ORDER: Readonly<Record<DlpExemptionKind, number>> = { fingerprint: 0, 'vendor-sample': 1, 'fixture-context': 2 };

/** The exemption that softens this finding most (flag before redact; a fingerprint entry before a vendor sample before a fixture context), or null. */
function exemptionFor(f: DlpFinding, s: SecretClassification, ctx: DlpRequestContext): ExemptionCandidate | null {
  const ex = ctx.exemptions;
  if (!ex || !f.fingerprint) return null;
  const key = fingerprintKeyOf(f.detector, f.fingerprint);
  const now = ex.now ?? Date.now();
  const found: ExemptionCandidate[] = [];
  for (const r of ex.exemptions ?? []) {
    if (r.detector !== f.detector || r.fingerprint !== f.fingerprint || !r.surfaces.includes(ctx.surface)) continue;
    if (!(r.expiresAt > now) || exemptionSurfaceRefused(s.secretClass, ctx.surface)) continue;
    if (r.repoGlobs.length > 0 && !repoMatches(r.repoGlobs, ex.workspaceRoot)) continue;
    if (r.pathGlobs.length > 0 && !allPathsMatch(r.pathGlobs, ex.paths ?? [], ex.workspaceRoot)) continue;
    if (!destinationsAllowed(r, ctx)) continue;
    found.push({ kind: 'fingerprint', id: r.id, to: r.maxDowngrade === 'redact' ? 'redact' : 'flag' });
  }
  const sample = VENDOR_SAMPLE_SURFACES.includes(ctx.surface) ? ex.vendorSamples?.get(key) : undefined;
  if (sample) found.push({ kind: 'vendor-sample', id: sample, to: 'flag' });
  const fixtures = ex.fixtureContexts ?? [];
  const paths = ex.paths ?? [];
  if (FIXTURE_CONTEXT_SURFACES.includes(ctx.surface) && (s.secretClass === 'sandbox' || s.secretClass === 'public') && fixtures.length > 0 && !ex.networkSeen?.has(key) && allPathsMatch(fixtures, paths, ex.workspaceRoot)) {
    found.push({ kind: 'fixture-context', id: fixtures.find((g) => allPathsMatch([g], paths.slice(0, 1), ex.workspaceRoot)) ?? fixtures[0]!, to: 'flag' });
  }
  if (found.length === 0) return null;
  found.sort((a, b) => RANK[a.to] - RANK[b.to] || KIND_ORDER[a.kind] - KIND_ORDER[b.kind]);
  return found[0]!;
}

function secretVerdict(f: DlpFinding, ctx: DlpRequestContext): DlpFindingVerdict {
  const s = f.secret ?? UNKNOWN_SECRET;
  const rule = ctx.ruleFor('secret') ?? 'flag';
  let action: SecretRequestAction;
  let reason: DlpActionReason;
  if (s.secretClass === 'public') {
    action = atMost(rule, 'flag');
    reason = 'public';
  } else if (s.confidence === 'low') {
    action = rule === 'deny' ? 'flag' : rule;
    reason = 'low-confidence';
  } else if (rule !== 'deny') {
    action = rule;
    reason = 'rule';
  } else {
    ({ action, reason } = classTable(s, f, ctx));
  }
  // An exemption changes the action after the class table and before the floors, never below flag.
  let exempted: DlpFindingVerdict['exempted'];
  if (RANK[action] > RANK.flag) {
    const ex = exemptionFor(f, s, ctx);
    if (ex && RANK[ex.to] < RANK[action]) {
      exempted = { kind: ex.kind, id: ex.id, from: action };
      action = ex.to;
    }
  }
  const base = { detector: f.detector, cls: f.cls };
  const soft = exempted ? { exempted } : {};
  if (s.secretClass === 'public' || s.confidence === 'low') return { ...base, action, reason, floor: false, ...soft };
  if (sentOffProvider(s, ctx)) return { ...base, action: 'deny', reason: 'floor-off-provider', floor: true };
  const firebaseLocal = s.subclass === 'firebase-client' && ctx.surface === 'prompt';
  if (LIVE_SECRET_FLOOR_SURFACES.includes(ctx.surface) && isLive(s) && !f.brokerInjected && !firebaseLocal) return { ...base, action: 'deny', reason: 'floor-live-secret', floor: true };
  return { ...base, action, reason, floor: false, ...soft };
}

/** Apply the per-surface rule, the class table, the exemptions and the hard floors to one request's findings. */
export function evaluateDlpRequest(findings: readonly DlpFinding[], ctx: DlpRequestContext): DlpRequestEvaluation {
  const verdicts: DlpFindingVerdict[] = findings.map((f) => (f.cls === 'secret' ? secretVerdict(f, ctx) : { detector: f.detector, cls: f.cls, action: ctx.ruleFor(f.cls) ?? 'flag', reason: 'rule', floor: false }));
  const limitDenied = ctx.limitExceeded === true && SCAN_LIMIT_DENY_SURFACES.includes(ctx.surface);
  let action: SecretRequestAction = limitDenied ? 'deny' : 'allow';
  for (const v of verdicts) action = strictest(action, v.action);
  const deniedSecret = verdicts.find((v) => v.cls === 'secret' && v.action === 'deny') ?? null;
  const exemptionHits: DlpExemptionHit[] = [];
  verdicts.forEach((v, i) => {
    if (v.exempted) exemptionHits.push({ kind: v.exempted.kind, id: v.exempted.id, detector: v.detector, fingerprint: findings[i]!.fingerprint ?? '', surface: ctx.surface, from: v.exempted.from, to: v.action });
  });
  const network = new Set<string>();
  if (sendsToNetwork(ctx)) for (const f of findings) if (f.cls === 'secret' && f.fingerprint) network.add(fingerprintKeyOf(f.detector, f.fingerprint));
  return {
    action,
    findings: verdicts,
    limitDenied,
    riskIds: deniedSecret ? ['secrets.in-command'] : [],
    denied: deniedSecret ?? verdicts.find((v) => v.action === 'deny') ?? null,
    exemptionHits,
    networkFingerprints: [...network],
  };
}

/** How a surface reads in a sentence ("a secret was found in the shell command"). */
export const SURFACE_LABELS: Readonly<Record<SecretActionSurface, string>> = Object.freeze({
  shell: 'shell command',
  'web.fetch': 'web fetch',
  mcp: 'MCP call',
  egress: 'egress request',
  prompt: 'prompt',
  'file.write': 'file write',
  sampling: 'sampling request',
});

/**
 * The deny message the agent sees for a denied secret ("The deny
 * message tells the agent what to do"). It names the detector and the surface,
 * never the value.
 */
export function secretDenyMessage(detector: string, surface: SecretActionSurface): string {
  return `denied: a secret (${detector}) was found in the ${SURFACE_LABELS[surface]}. Use an environment variable reference instead of the value, or the Govern Agents broker.`;
}

/** The deny message for a request the engine could not scan in full. */
export function scanLimitDenyMessage(surface: SecretActionSurface): string {
  return `denied: the ${SURFACE_LABELS[surface]} is too large or too deeply nested to scan for secrets (over 1 MiB, or nested too deep). Send less at once, or reference a file instead of inlining it.`;
}
