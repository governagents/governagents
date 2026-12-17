/**
 * `@swayantra/policy/safety-copies`: the try-on-a-copy reports the developer's machine sends, shared by the CLI (`swayantra copy …`, which builds them) and the control plane (which checks them).
 *
 *   - A Terraform plan is summarized on the machine that ran it: resource addresses, types and actions, never an
 *     attribute value (`terraform show -json` includes sensitive values, so the plan itself never leaves the machine).
 *   - A Postgres migration run on a copy reports its exit code, duration and a redacted tail of its output.
 *   - Kubernetes manifests for a server-side dry run are sent without any Secret.
 *
 * The checks are strict about shape: an unknown field or a value of the wrong shape is refused. Length is not a reason
 * to refuse: an over-long list or text is cut to what a card shows, with its counts kept. No dependency.
 */
import { redactText } from './classify';

/**
 * Display bounds (what a card can show), not business limits: past them a report is summarized (cut, with its counts
 * kept), never refused. How large a copy may be is the plan's `copyMaxBytes`.
 */
export const COPY_REPORT_BOUNDS = Object.freeze({ changes: 200, addressLength: 512, outputTail: 4_000, commandLength: 300, warnings: 20, warningLength: 300 });

export type TerraformAction = 'create' | 'update' | 'delete' | 'read' | 'no-op';
const TF_ACTIONS: ReadonlySet<string> = new Set(['create', 'update', 'delete', 'read', 'no-op']);

export interface TerraformPlanSummary {
  kind: 'terraform-plan';
  terraformVersion: string | null;
  /** Counts over every resource change (not only the listed ones). */
  counts: { create: number; update: number; delete: number; replace: number; read: number; noOp: number };
  /** Resource changes that do something (no-op and read left out), in plan order; `listed < total` when cut for display. */
  changes: Array<{ address: string; type: string; actions: TerraformAction[] }>;
  total: number;
  /** Addresses Terraform will destroy (a delete or a replace). */
  destroys: number;
  /** Drift Terraform detected outside its own changes. */
  drift: number;
  errored: boolean;
}

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const bound = (s: string, n: number) => s.replace(/[\r\n\0\t]+/g, ' ').slice(0, n);

/** Summarize `terraform show -json <planfile>` output: addresses and actions only. */
export function summarizeTerraformPlan(plan: unknown): TerraformPlanSummary {
  const p = isRecord(plan) ? plan : {};
  const counts = { create: 0, update: 0, delete: 0, replace: 0, read: 0, noOp: 0 };
  const changes: TerraformPlanSummary['changes'] = [];
  let total = 0, destroys = 0;
  for (const rc of Array.isArray(p.resource_changes) ? p.resource_changes : []) {
    if (!isRecord(rc) || !isRecord(rc.change)) continue;
    const actions = (Array.isArray(rc.change.actions) ? rc.change.actions : []).filter((a): a is TerraformAction => typeof a === 'string' && TF_ACTIONS.has(a));
    const replace = actions.includes('delete') && actions.includes('create');
    if (replace) counts.replace++;
    else if (actions.includes('create')) counts.create++;
    else if (actions.includes('update')) counts.update++;
    else if (actions.includes('delete')) counts.delete++;
    else if (actions.includes('read')) counts.read++;
    else counts.noOp++;
    if (actions.includes('delete')) destroys++;
    if (actions.every((a) => a === 'no-op' || a === 'read')) continue;
    total++;
    if (changes.length < COPY_REPORT_BOUNDS.changes) {
      changes.push({ address: bound(String(rc.address ?? ''), COPY_REPORT_BOUNDS.addressLength), type: bound(String(rc.type ?? ''), 128), actions });
    }
  }
  const drift = Array.isArray(p.resource_drift) ? p.resource_drift.length : 0;
  return { kind: 'terraform-plan', terraformVersion: typeof p.terraform_version === 'string' ? bound(p.terraform_version, 32) : null, counts, changes, total, destroys, drift, errored: p.errored === true };
}

export class CopyReportError extends Error {}

const count = (v: unknown, name: string): number => {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new CopyReportError(`${name} must be a whole number`);
  return v;
};
const onlyKeys = (v: Record<string, unknown>, keys: readonly string[], name: string) => {
  const extra = Object.keys(v).filter((k) => !keys.includes(k));
  if (extra.length) throw new CopyReportError(`${name} has unknown fields: ${extra.slice(0, 5).join(', ')}`);
};

/** The control plane's check of a reported plan summary (strict, bounded). */
export function parseTerraformPlanSummary(value: unknown): TerraformPlanSummary {
  if (!isRecord(value) || value.kind !== 'terraform-plan') throw new CopyReportError('summary.kind must be terraform-plan');
  onlyKeys(value, ['kind', 'terraformVersion', 'counts', 'changes', 'total', 'destroys', 'drift', 'errored'], 'summary');
  if (!isRecord(value.counts)) throw new CopyReportError('summary.counts is required');
  onlyKeys(value.counts, ['create', 'update', 'delete', 'replace', 'read', 'noOp'], 'summary.counts');
  const counts = { create: count(value.counts.create, 'create'), update: count(value.counts.update, 'update'), delete: count(value.counts.delete, 'delete'), replace: count(value.counts.replace, 'replace'), read: count(value.counts.read, 'read'), noOp: count(value.counts.noOp, 'noOp') };
  if (!Array.isArray(value.changes)) throw new CopyReportError('summary.changes must be a list');
  // A display bound summarizes; a longer list keeps its first entries (`total` and the counts cover all).
  const changes = value.changes.slice(0, COPY_REPORT_BOUNDS.changes).map((c, i) => {
    if (!isRecord(c) || typeof c.address !== 'string' || typeof c.type !== 'string' || !Array.isArray(c.actions)) throw new CopyReportError(`summary.changes[${i}] is malformed`);
    onlyKeys(c, ['address', 'type', 'actions'], `summary.changes[${i}]`);
    if (!c.actions.length || !c.actions.every((a) => typeof a === 'string' && TF_ACTIONS.has(a))) throw new CopyReportError(`summary.changes[${i}].actions are not Terraform actions`);
    return { address: bound(c.address, COPY_REPORT_BOUNDS.addressLength), type: bound(c.type, 128), actions: c.actions as TerraformAction[] };
  });
  if (value.terraformVersion !== null && typeof value.terraformVersion !== 'string') throw new CopyReportError('summary.terraformVersion must be a string or null');
  if (typeof value.errored !== 'boolean') throw new CopyReportError('summary.errored must be true or false');
  return {
    kind: 'terraform-plan', terraformVersion: value.terraformVersion === null ? null : bound(value.terraformVersion as string, 32), counts, changes,
    total: count(value.total, 'total'), destroys: count(value.destroys, 'destroys'), drift: count(value.drift, 'drift'), errored: value.errored,
  };
}

export interface MigrationRunReport {
  exitCode: number;
  durationMs: number;
  /** The command as typed, redacted and bounded (display only). */
  command: string;
  /** The last lines of the command's output, redacted and bounded. */
  outputTail: string;
  timedOut: boolean;
  /**
   * What the machine found that may point the command at another database (a `.env` file or config naming
   * one, a separate host variable): names only, redacted and bounded. Absent when there was nothing.
   */
  warnings?: string[];
}

/** Redact secrets and personal data from text the developer's machine reports; line breaks are kept (output tails). */
export function redactReportText(text: string, max: number): string {
  const lines = text.slice(-max * 2).replace(/\r\n?/g, '\n').replace(/[\0\t]+/g, ' ');
  return redactText(lines).text.slice(-max);
}

/** Warnings as a card shows them: each one line, redacted; past the display bound, the rest are counted, never refused. */
export function boundedWarnings(list: readonly string[]): string[] {
  const shown = list.slice(0, COPY_REPORT_BOUNDS.warnings).map((w) => bound(redactReportText(w, COPY_REPORT_BOUNDS.warningLength), COPY_REPORT_BOUNDS.warningLength));
  return list.length > shown.length ? [...shown, `… and ${list.length - shown.length} more`] : shown;
}

export function parseMigrationRunReport(value: unknown): MigrationRunReport {
  if (!isRecord(value)) throw new CopyReportError('the report must be an object');
  onlyKeys(value, ['exitCode', 'durationMs', 'command', 'outputTail', 'timedOut', 'warnings'], 'report');
  if (typeof value.exitCode !== 'number' || !Number.isInteger(value.exitCode) || value.exitCode < -1 || value.exitCode > 255) throw new CopyReportError('exitCode must be -1 to 255');
  if (typeof value.command !== 'string' || typeof value.outputTail !== 'string' || typeof value.timedOut !== 'boolean') throw new CopyReportError('command, outputTail and timedOut are required');
  if (value.warnings !== undefined && (!Array.isArray(value.warnings) || !value.warnings.every((w) => typeof w === 'string'))) throw new CopyReportError('warnings must be a list of strings');
  const warnings = Array.isArray(value.warnings) && value.warnings.length ? boundedWarnings(value.warnings as string[]) : null;
  return {
    exitCode: value.exitCode, durationMs: count(value.durationMs, 'durationMs'), timedOut: value.timedOut,
    command: bound(redactReportText(value.command, COPY_REPORT_BOUNDS.commandLength), COPY_REPORT_BOUNDS.commandLength), outputTail: redactReportText(value.outputTail, COPY_REPORT_BOUNDS.outputTail),
    ...(warnings ? { warnings } : {}),
  };
}

// ---- which held change a copy tries ------------------------------------------------

export type CopyTargetKind = 'terraform' | 'kubernetes' | 'postgres';
const TARGET_WORD: Readonly<Record<CopyTargetKind, string>> = { terraform: 'Terraform', kubernetes: 'Kubernetes', postgres: 'Postgres' };

/** What the control plane knows of the held change an approval holds (its decision row and its leases). */
export interface HeldChangeFacts {
  /** `decisions.source`: hook, proxy, gateway, … */
  source: string;
  /** `decisions.tool_name` (the resource id): `coding-agent/shell`, `proxy/kubernetes`, an MCP tool, … */
  toolName: string;
  riskIds: readonly string[];
  /** The classifier's programs; null when the decision kept no classification. */
  programs: readonly string[] | null;
  /** The credential sources the held change used (its leases), by name. */
  sourceNames: readonly string[];
  /** The database hosts the held change named (its leases' intents), lower case. */
  hosts: readonly string[];
}

const TERRAFORM_PROGRAMS: ReadonlySet<string> = new Set(['terraform', 'tofu', 'terragrunt', 'cdktf']);
const KUBERNETES_PROGRAMS: ReadonlySet<string> = new Set(['kubectl', 'kubecolor', 'oc', 'helm', 'helmfile', 'kustomize', 'skaffold', 'kapp']);
const POSTGRES_PROGRAMS: ReadonlySet<string> = new Set([
  'psql', 'pg_restore', 'prisma', 'alembic', 'flyway', 'liquibase', 'knex', 'sequelize', 'sequelize-cli', 'typeorm', 'drizzle-kit', 'dbmate', 'goose', 'migrate',
  'sqitch', 'atlas', 'diesel', 'sqlx', 'rails', 'rake', 'django-admin', 'node-pg-migrate', 'graphile-migrate', 'db-migrate', 'mikro-orm', 'supabase', 'pgroll',
]);
/**
 * Programs that run something else (package scripts, interpreters, shells, containers): a held `npm run migrate` or
 * `python manage.py migrate` cannot be told apart from any other command, so its copy is left to policy.
 */
const RUNNER_PROGRAMS: ReadonlySet<string> = new Set([
  'npm', 'npx', 'pnpm', 'pnpx', 'yarn', 'bun', 'bunx', 'deno', 'node', 'python', 'python3', 'py', 'uv', 'uvx', 'poetry', 'pipenv', 'pdm', 'hatch', 'ruby', 'bundle',
  'php', 'composer', 'go', 'cargo', 'make', 'just', 'task', 'mix', 'dotnet', 'java', 'mvn', 'mvnw', 'gradle', 'gradlew', 'sh', 'bash', 'zsh', 'dash', 'fish', 'pwsh',
  'powershell', 'cmd', 'docker', 'docker-compose', 'podman', 'nerdctl', 'env', 'nix', 'nix-shell', 'direnv', 'earthly',
]);

/**
 * The copy targets that can try the held change: those its programs, its risks or the proxy protocol name, or `'any'`
 * when the call cannot be told apart (a package runner or interpreter, an opaque command, a call with no classified
 * command). `'any'` leaves the request to policy (`enforceToolCall`); an empty set means the held change is something
 * else (`rm`, `git push`, a proxied git request), which no copy tries.
 */
export function heldChangeCopyTargets(held: HeldChangeFacts): ReadonlySet<CopyTargetKind> | 'any' {
  if (held.toolName.startsWith('proxy/')) {
    const protocol = held.toolName.slice('proxy/'.length);
    return new Set<CopyTargetKind>(protocol === 'kubernetes' ? ['kubernetes'] : protocol === 'postgres' ? ['postgres'] : []);
  }
  const programs = held.programs ?? [];
  const found = new Set<CopyTargetKind>();
  if (held.riskIds.some((r) => r.startsWith('iac.')) || programs.some((p) => TERRAFORM_PROGRAMS.has(p))) found.add('terraform');
  if (held.riskIds.some((r) => r.startsWith('db.')) || programs.some((p) => POSTGRES_PROGRAMS.has(p))) found.add('postgres');
  if (held.riskIds.some((r) => r.startsWith('k8s.')) || programs.some((p) => KUBERNETES_PROGRAMS.has(p))) found.add('kubernetes');
  if (found.size) return found;
  if (!programs.length || held.riskIds.includes('shell.opaque') || programs.every((p) => RUNNER_PROGRAMS.has(p))) return 'any';
  return found;
}

/**
 * Why a copy request does not try the held change, or null when it may: the target must be one the held change can be
 * tried as, a Kubernetes copy must use a source the held change used (when it used one), and a Postgres copy must name
 * a host the held change named (when it named one). The message is for the developer's terminal: names only, no values.
 */
export function copyHeldChangeMismatch(held: HeldChangeFacts, request: { target: CopyTargetKind; source?: string | null; host?: string | null }): string | null {
  const targets = heldChangeCopyTargets(held);
  if (targets !== 'any' && !targets.has(request.target)) {
    const kinds = [...targets].map((t) => TARGET_WORD[t]);
    return kinds.length
      ? `the held change is a ${kinds.join(' or ')} change; a ${TARGET_WORD[request.target]} copy does not try it`
      : `the held change is not a Terraform, Postgres or Kubernetes change, so no copy tries it`;
  }
  if (request.target === 'kubernetes' && request.source && held.sourceNames.length && !held.sourceNames.includes(request.source)) {
    return `the held change used the source ${held.sourceNames.map((s) => JSON.stringify(s)).join(' or ')}; name that source (--source)`;
  }
  const host = request.host?.trim().toLowerCase();
  if (request.target === 'postgres' && host && held.hosts.length && !held.hosts.includes(host)) {
    return `the held change named the database host ${held.hosts.join(' or ')}; the copy is of that database (--host)`;
  }
  return null;
}

/** The governed tool of a copy request (`enforceToolCall`): `copy/<target>` or `copy/<target>.<source>`. */
export function copyToolFor(target: CopyTargetKind, source: string | null): { toolId: string; serverName: 'copy'; toolName: string } {
  const toolName = source ? `${target}.${source}` : target;
  return { toolId: `copy/${toolName}`, serverName: 'copy', toolName };
}

/**
 * Manifests for a Kubernetes server-side dry run: objects with apiVersion, kind and a name; never a Secret. No count or size is refused here; the plan's copy size limit (`copyMaxBytes`) decides, and over it the copy is
 * recorded `unavailable` (`too-large`), never refused.
 */
export function parseKubernetesManifests(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value) || !value.length) throw new CopyReportError('manifests must list at least one object');
  return value.map((m, i) => {
    if (!isRecord(m) || typeof m.apiVersion !== 'string' || typeof m.kind !== 'string' || !isRecord(m.metadata) || typeof m.metadata.name !== 'string') throw new CopyReportError(`manifests[${i}] needs apiVersion, kind and metadata.name`);
    if (m.kind === 'Secret' || m.kind === 'SecretList') throw new CopyReportError(`manifests[${i}] is a Secret; Secrets are never sent`);
    return m;
  });
}
