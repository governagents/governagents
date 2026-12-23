/**
 * plan: what applying the directory to the tenant would change.
 * apply: do it — one audited API call per change, published as it goes.
 *
 * - a mode change of a floor pack's binding to observe, warn or approve;
 *   - a `create` or `bind` of a floor pack in a mode other than enforce (so
 *     the CLI never creates and publishes a floor pack and then gets a 422 on
 *     its binding: nothing is sent for it);
 *   - archiving a floor pack under `--prune`.
 * `applyPlan` never sends a refused change, and `governagents policy plan` and
 * `policy apply` exit non-zero when one is listed (`policy apply` then sends
 * nothing at all). A text change to a floor pack is sent as is: the server is
 * the judge of its catalog's text, and `apply` prints its 422 and stops.
 * A floor pack file that is the CLI catalog's generated text with full-line
 * comments added (what `policy add` writes) is sent as the generated text,
 * since that is the only text the lock accepts.
 * The server refusal is the guarantee; these checks only explain it earlier.
 */
import { floorPackCedar, isFloorPackSlug, normalizePackText, type EnforcementMode } from '@governagents/policy';
import { ApiError, type ApiClient } from './api';
import { normalizeCedar, type LoadedPolicyDir, type LocalPolicy } from './policy-dir';

interface RemotePolicy { id: string; slug: string; name: string; status: string; currentVersion: number | null; latestVersion: number; bindings: Array<{ id: string; agentId: string | null; mode: EnforcementMode; enabled: boolean }> }
interface RemoteDetail { policy: RemotePolicy & { currentVersionId: string | null }; versions: Array<{ id: string; version: number; cedar: string }>; bindings: RemotePolicy['bindings'] }

/** Why the plan refused a change to a floor pack: a mode below enforce, or an archive. */
export type RefusedRule = 'mode' | 'archive';

export type PlanChange =
  | { kind: 'create'; slug: string; detail: string }
  | { kind: 'update'; slug: string; policyId: string; detail: string }
  | { kind: 'publish'; slug: string; policyId: string; detail: string }
  | { kind: 'bind'; slug: string; policyId: string; mode: EnforcementMode; detail: string }
  | { kind: 'mode'; slug: string; policyId: string; bindingId: string; mode: EnforcementMode; detail: string }
  | { kind: 'archive'; slug: string; policyId: string; detail: string }
  /** A change the floor lock refuses; never sent. */
  | { kind: 'refused'; slug: string; rule: RefusedRule; detail: string };

export interface Plan { changes: PlanChange[]; unchanged: string[]; remoteOnly: string[] }

/** The changes of a plan that the floor lock refuses. */
export function refusedChanges(plan: Plan): Array<Extract<PlanChange, { kind: 'refused' }>> {
  return plan.changes.filter((c): c is Extract<PlanChange, { kind: 'refused' }> => c.kind === 'refused');
}

function refusedMode(slug: string, what: string): PlanChange {
  return { kind: 'refused', slug, rule: 'mode', detail: `${slug}: ${what} is refused: ${slug} is a safety floor and is locked at enforce (set it to enforce in bindings.json; nothing is sent for it)` };
}

/** Text with full-line `//` comments, line endings, surrounding whitespace and blank lines taken out. */
function withoutLineComments(text: string): string {
  return normalizePackText(text.split(/\r\n?|\n/).filter((l) => !l.trim().startsWith('//')).join('\n'));
}

/**
 * The Cedar `apply` sends for a policy. For a floor pack whose file is the CLI
 * catalog's generated text with only full-line comments added or removed (as
 * `policy add` writes it, with its name and description on top), the generated
 * text itself, which is the only text the floor lock accepts; every other file
 * as it is.
 */
export function cedarToSend(local: Pick<LocalPolicy, 'slug' | 'cedar'>): string {
  if (!isFloorPackSlug(local.slug)) return local.cedar;
  const generated = floorPackCedar(local.slug);
  return withoutLineComments(local.cedar) === withoutLineComments(generated) ? generated : local.cedar;
}

export async function planPolicies(loaded: LoadedPolicyDir, client: ApiClient, opts: { prune?: boolean } = {}): Promise<Plan> {
  const { policies: remote } = await client.get<{ policies: RemotePolicy[] }>('/policies');
  const changes: PlanChange[] = [];
  const unchanged: string[] = [];
  for (const local of loaded.policies) {
    const floor = isFloorPackSlug(local.slug);
    const belowFloor = floor && local.mode !== 'enforce';
    const r = remote.find((x) => x.slug === local.slug);
    if (!r) {
      // Never create and publish a floor pack whose binding the server would then refuse.
      if (belowFloor) { changes.push(refusedMode(local.slug, `create and bind in ${local.mode}`)); continue; }
      changes.push({ kind: 'create', slug: local.slug, detail: `create ${local.slug} (${local.mode}) and publish v1` });
      continue;
    }
    const detail = await client.get<RemoteDetail>(`/policies/${r.id}`);
    const current = detail.versions.find((v) => v.version === r.currentVersion) ?? detail.versions[0];
    const same = current ? normalizeCedar(current.cedar) === normalizeCedar(cedarToSend(local)) : false;
    let touched = false;
    if (!same) { changes.push({ kind: 'update', slug: local.slug, policyId: r.id, detail: `new version of ${local.slug} (v${r.latestVersion + 1}) and publish${floor ? ' (a safety floor: the server accepts only its current catalog\'s generated text)' : ''}` }); touched = true; }
    else if (r.status !== 'published') { changes.push({ kind: 'publish', slug: local.slug, policyId: r.id, detail: `publish ${local.slug} v${current?.version ?? 1}` }); touched = true; }
    const tenantWide = detail.bindings.find((b) => b.agentId === null && b.enabled);
    if (!tenantWide) {
      changes.push(belowFloor ? refusedMode(local.slug, `bind to every agent in ${local.mode}`) : { kind: 'bind', slug: local.slug, policyId: r.id, mode: local.mode, detail: `bind ${local.slug} to every agent in ${local.mode} mode` });
      touched = true;
    } else if (tenantWide.mode !== local.mode) {
      changes.push(belowFloor ? refusedMode(local.slug, `${tenantWide.mode} → ${local.mode}`) : { kind: 'mode', slug: local.slug, policyId: r.id, bindingId: tenantWide.id, mode: local.mode, detail: `${local.slug}: ${tenantWide.mode} → ${local.mode}` });
      touched = true;
    }
    if (!touched) unchanged.push(local.slug);
  }
  const remoteOnly = remote.filter((r) => r.status !== 'archived' && !loaded.policies.some((p) => p.slug === r.slug)).map((r) => r.slug);
  if (opts.prune) {
    for (const slug of remoteOnly) {
      const r = remote.find((x) => x.slug === slug)!;
      // A floor pack is never archived.
      if (isFloorPackSlug(slug)) changes.push({ kind: 'refused', slug, rule: 'archive', detail: `${slug}: archive (--prune) is refused: ${slug} is a safety floor and cannot be archived (add it to the directory with: governagents policy add ${slug})` });
      else changes.push({ kind: 'archive', slug, policyId: r.id, detail: `archive ${slug} (not in the directory)` });
    }
  }
  return { changes, unchanged, remoteOnly };
}

/**
 * A 422 the server answered (the floor lock's `floor-locked`, the DLP floor's
 * `dlp-floor`, an invalid policy), as one line: the problem code, the pack and
 * rule it names, and the server's own detail, as it sent them. Null for any
 * other error.
 */
export function describeServerRefusal(err: unknown): string | null {
  if (!(err instanceof ApiError) || err.status !== 422) return null;
  const body = (err.body && typeof err.body === 'object' ? err.body : {}) as { code?: unknown; slug?: unknown; rule?: unknown; detail?: unknown; title?: unknown };
  const named = [body.slug, body.rule ? `rule ${String(body.rule)}` : null].filter((x) => typeof x === 'string' && x !== '');
  const text = typeof body.detail === 'string' ? body.detail : typeof body.title === 'string' ? body.title : err.message;
  return `the server refused it (HTTP 422${typeof body.code === 'string' ? ` ${body.code}` : ''}${named.length ? `: ${named.join(', ')}` : ''}): ${text}`;
}

export async function applyPlan(loaded: LoadedPolicyDir, plan: Plan, client: ApiClient, log: (line: string) => void = () => {}): Promise<{ applied: number; refused: number; waiting: number }> {
  let applied = 0;
  let refused = 0;
  // Changes the workspace keeps for a second person because they widen access (the server answers `held: true`).
  let waiting = 0;
  for (const change of plan.changes) {
    // A change the floor lock refuses is never sent.
    if (change.kind === 'refused') { refused++; log(`refused, not sent: ${change.detail}`); continue; }
    const local = loaded.policies.find((p) => p.slug === change.slug);
    const replies: unknown[] = [];
    try {
      switch (change.kind) {
        case 'create': {
          const created = await client.post<{ policy: { id: string } }>('/policies', { slug: local!.slug, name: local!.name, description: local!.description ?? undefined, cedar: cedarToSend(local!) });
          replies.push(await client.post(`/policies/${created.policy.id}/publish`, {}));
          replies.push(await client.post(`/policies/${created.policy.id}/bindings`, { agentId: null, mode: local!.mode, enabled: true }));
          break;
        }
        case 'update': {
          const v = await client.post<{ version: { id: string } }>(`/policies/${change.policyId}/versions`, { cedar: cedarToSend(local!), notes: 'governagents policy apply' });
          replies.push(await client.post(`/policies/${change.policyId}/publish`, { versionId: v.version.id }));
          break;
        }
        case 'publish': replies.push(await client.post(`/policies/${change.policyId}/publish`, {})); break;
        case 'bind': replies.push(await client.post(`/policies/${change.policyId}/bindings`, { agentId: null, mode: change.mode, enabled: true })); break;
        case 'mode': replies.push(await client.patch(`/policy-bindings/${change.bindingId}`, { mode: change.mode })); break;
        case 'archive': replies.push(await client.post(`/policies/${change.policyId}/archive`, {})); break;
      }
    } catch (err) {
      // A 422 (a floor-pack text the server's catalog does not hold, say) stops the run here, shown as the server sent it.
      const refusal = describeServerRefusal(err);
      if (refusal) log(`stopped at: ${change.detail}: ${refusal}`);
      throw err;
    }
    if (replies.some((r) => (r as { held?: unknown } | null)?.held === true)) { waiting++; log(`waits for a second person (it widens access): ${change.detail}`); continue; }
    applied++;
    log(`applied: ${change.detail}`);
  }
  return { applied, refused, waiting };
}
