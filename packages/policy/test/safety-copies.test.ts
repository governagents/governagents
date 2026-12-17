/**
 * The reports the developer's machine sends. A Terraform plan is reduced to addresses and
 * actions (values never leave the machine); reports are checked strictly; output is redacted; Secrets are refused.
 */
import { describe, expect, it } from 'bun:test';
import {
  COPY_REPORT_BOUNDS, CopyReportError, copyHeldChangeMismatch, copyToolFor, heldChangeCopyTargets, parseKubernetesManifests, parseMigrationRunReport, parseTerraformPlanSummary,
  summarizeTerraformPlan, type HeldChangeFacts,
} from '../src/safety-copies';

const PLAN = {
  format_version: '1.2', terraform_version: '1.9.8',
  resource_changes: [
    { address: 'aws_db_instance.main', type: 'aws_db_instance', change: { actions: ['delete', 'create'], before: { password: 'hunter2' }, after: { password: 'hunter3' } } },
    { address: 'aws_s3_bucket.logs', type: 'aws_s3_bucket', change: { actions: ['update'], after: { tags: { secret: 'x' } } } },
    { address: 'aws_iam_role.old', type: 'aws_iam_role', change: { actions: ['delete'] } },
    { address: 'aws_sqs_queue.new', type: 'aws_sqs_queue', change: { actions: ['create'] } },
    { address: 'data.aws_caller_identity.me', type: 'aws_caller_identity', change: { actions: ['read'] } },
    { address: 'aws_vpc.main', type: 'aws_vpc', change: { actions: ['no-op'] } },
  ],
  resource_drift: [{ address: 'aws_vpc.main' }],
};

describe('summarizeTerraformPlan', () => {
  it('counts every action, lists only what changes, and carries no attribute value', () => {
    const s = summarizeTerraformPlan(PLAN);
    expect(s.counts).toEqual({ create: 1, update: 1, delete: 1, replace: 1, read: 1, noOp: 1 });
    expect(s.changes.map((c) => `${c.address}:${c.actions.join('+')}`)).toEqual(['aws_db_instance.main:delete+create', 'aws_s3_bucket.logs:update', 'aws_iam_role.old:delete', 'aws_sqs_queue.new:create']);
    expect([s.total, s.destroys, s.drift, s.errored, s.terraformVersion]).toEqual([4, 2, 1, false, '1.9.8']);
    expect(JSON.stringify(s)).not.toContain('hunter');
    expect(JSON.stringify(s)).not.toContain('secret');
  });

  it('keeps counts for a plan longer than a card shows, and survives garbage', () => {
    const big = { resource_changes: Array.from({ length: COPY_REPORT_BOUNDS.changes + 5 }, (_, i) => ({ address: `r.${i}`, type: 't', change: { actions: ['create'] } })) };
    const s = summarizeTerraformPlan(big);
    expect([s.changes.length, s.total, s.counts.create]).toEqual([COPY_REPORT_BOUNDS.changes, COPY_REPORT_BOUNDS.changes + 5, COPY_REPORT_BOUNDS.changes + 5]);
    expect(summarizeTerraformPlan(null)).toMatchObject({ total: 0, errored: false, changes: [] });
  });
});

describe('parseTerraformPlanSummary', () => {
  it('accepts a summary the CLI built and refuses unknown fields or values', () => {
    const s = summarizeTerraformPlan(PLAN);
    expect(parseTerraformPlanSummary(JSON.parse(JSON.stringify(s)))).toEqual(s);
    expect(() => parseTerraformPlanSummary({ ...s, plan: PLAN })).toThrow(CopyReportError);
    expect(() => parseTerraformPlanSummary({ ...s, changes: [{ address: 'a', type: 't', actions: ['create'], after: { password: 'x' } }] })).toThrow('unknown fields');
    expect(() => parseTerraformPlanSummary({ ...s, changes: [{ address: 'a', type: 't', actions: ['explode'] }] })).toThrow(CopyReportError);
    expect(() => parseTerraformPlanSummary({ ...s, counts: { ...s.counts, create: -1 } })).toThrow(CopyReportError);
    expect(() => parseTerraformPlanSummary({ kind: 'other' })).toThrow(CopyReportError);
  });
});

describe('parseMigrationRunReport', () => {
  it('redacts secrets in the command and the output', () => {
    const r = parseMigrationRunReport({ exitCode: 1, durationMs: 1200, timedOut: false, command: 'psql postgresql://app:Sup3rS3cretPassw0rd@db/app -f m.sql', outputTail: 'ERROR: column "email" contains null values\naws_secret_access_key = 9dKf2LmN8pQr4StU6vWx0YzA1bC3dE5fG7hJ9kL2' });
    expect(r.exitCode).toBe(1);
    expect(r.outputTail).toContain('contains null values');
    expect(r.outputTail).not.toContain("9dKf2LmN8pQr4StU6vWx0YzA1bC3dE5fG7hJ9kL2");
    expect(r.command).not.toContain('Sup3rS3cretPassw0rd');
    expect(r.outputTail.split('\n')[0]).toBe('ERROR: column "email" contains null values');
    expect(parseMigrationRunReport({ exitCode: 0, durationMs: 1, timedOut: false, command: 'a\nb', outputTail: 'x' }).command).toBe('a b');
  });
  it('Carries the machine\'s warnings about config that names a database, redacted, and only when there are some', () => {
    const r = parseMigrationRunReport({ exitCode: 0, durationMs: 1, timedOut: false, command: 'x', outputTail: '', warnings: ['alembic.ini sets sqlalchemy.url: the command may use it instead of the copy', 'leaked postgresql://app:Sup3rS3cretPassw0rd@db/app'] });
    expect(r.warnings).toHaveLength(2);
    expect(r.warnings![0]).toContain('alembic.ini');
    expect(JSON.stringify(r.warnings)).not.toContain('Sup3rS3cretPassw0rd');
    expect(parseMigrationRunReport({ exitCode: 0, durationMs: 1, timedOut: false, command: 'x', outputTail: '' }).warnings).toBeUndefined();
    expect(() => parseMigrationRunReport({ exitCode: 0, durationMs: 1, timedOut: false, command: 'x', outputTail: '', warnings: [7] })).toThrow(CopyReportError);
  });

  it('is strict', () => {
    expect(() => parseMigrationRunReport({ exitCode: 0, durationMs: 1, timedOut: false, command: 'x', outputTail: '', url: 'postgres://' })).toThrow(CopyReportError);
    expect(() => parseMigrationRunReport({ exitCode: 999, durationMs: 1, timedOut: false, command: 'x', outputTail: '' })).toThrow(CopyReportError);
  });
});

describe('parseKubernetesManifests', () => {
  it('needs apiVersion, kind and a name, and never takes a Secret', () => {
    const ok = parseKubernetesManifests([{ apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' } }]);
    expect(ok.length).toBe(1);
    expect(() => parseKubernetesManifests([{ apiVersion: 'v1', kind: 'Secret', metadata: { name: 'db' }, data: { password: 'eA==' } }])).toThrow('Secrets are never sent');
    expect(() => parseKubernetesManifests([{ kind: 'Deployment' }])).toThrow(CopyReportError);
    expect(() => parseKubernetesManifests([])).toThrow(CopyReportError);
  });
});

describe('Display bounds summarize, they never refuse', () => {
  it('a plan summary listing more changes than a card shows keeps the first ones and its counts', () => {
    const big = summarizeTerraformPlan({ resource_changes: Array.from({ length: COPY_REPORT_BOUNDS.changes + 50 }, (_, i) => ({ address: `r.${i}`, type: 't', change: { actions: ['create'] } })) });
    const sent = { ...big, changes: Array.from({ length: COPY_REPORT_BOUNDS.changes + 50 }, (_, i) => ({ address: `r.${i}`, type: 't', actions: ['create'] })) };
    const parsed = parseTerraformPlanSummary(sent);
    expect(parsed.changes).toHaveLength(COPY_REPORT_BOUNDS.changes);
    expect([parsed.total, parsed.counts.create]).toEqual([COPY_REPORT_BOUNDS.changes + 50, COPY_REPORT_BOUNDS.changes + 50]);
  });

  it('any number and size of manifests is taken (the plan\'s copy size limit decides, as unavailable, never a refusal)', () => {
    const many = Array.from({ length: 120 }, (_, i) => ({ apiVersion: 'v1', kind: 'ConfigMap', metadata: { name: `cm-${i}` }, data: { blob: 'x'.repeat(12_000) } }));
    expect(JSON.stringify(many).length).toBeGreaterThan(1024 * 1024);
    expect(parseKubernetesManifests(many)).toHaveLength(120);
  });
});

describe('the held change a copy may try', () => {
  const shell = (programs: string[] | null, riskIds: string[] = [], over: Partial<HeldChangeFacts> = {}): HeldChangeFacts =>
    ({ source: 'hook', toolName: 'coding-agent/shell', riskIds, programs, sourceNames: [], hosts: [], ...over });
  const targets = (held: HeldChangeFacts) => { const t = heldChangeCopyTargets(held); return t === 'any' ? 'any' : [...t].sort(); };

  it('names the copy targets of a held command by its programs and risks', () => {
    expect(targets(shell(['terraform'], ['iac.apply']))).toEqual(['terraform']);
    expect(targets(shell(['tofu']))).toEqual(['terraform']);
    expect(targets(shell(['prisma'], ['db.schema-push']))).toEqual(['postgres']);
    expect(targets(shell(['alembic']))).toEqual(['postgres']);
    expect(targets(shell(['kubectl'], ['deploy.production']))).toEqual(['kubernetes']);
    expect(targets(shell(['kustomize', 'kubectl']))).toEqual(['kubernetes']);
    expect(targets(shell(['curl'], ['db.drop']))).toEqual(['postgres']);
    // A request the credential proxy held names its protocol.
    expect(targets(shell([], [], { source: 'proxy', toolName: 'proxy/kubernetes' }))).toEqual(['kubernetes']);
    expect(targets(shell([], [], { source: 'proxy', toolName: 'proxy/postgres' }))).toEqual(['postgres']);
    expect(targets(shell([], [], { source: 'proxy', toolName: 'proxy/git' }))).toEqual([]);
  });

  it('cannot tell a package runner, an opaque command or an unclassified call apart, and leaves those to policy', () => {
    for (const held of [shell(['npm'], ['shell.opaque']), shell(['pnpm']), shell(['python']), shell(['go']), shell(null), shell([]), shell([], [], { source: 'gateway', toolName: 'supabase/apply_migration' })]) {
      expect(heldChangeCopyTargets(held)).toBe('any');
      expect(copyHeldChangeMismatch(held, { target: 'postgres' })).toBeNull();
    }
  });

  it('refuses a copy of another kind than the held change', () => {
    expect(copyHeldChangeMismatch(shell(['rm']), { target: 'postgres' })).toContain('not a Terraform, Postgres or Kubernetes change');
    expect(copyHeldChangeMismatch(shell(['git'], ['git.push-force']), { target: 'kubernetes' })).not.toBeNull();
    expect(copyHeldChangeMismatch(shell(['terraform'], ['iac.apply']), { target: 'postgres' })).toContain('Terraform');
    expect(copyHeldChangeMismatch(shell(['prisma'], ['db.schema-push']), { target: 'kubernetes' })).toContain('Postgres');
    expect(copyHeldChangeMismatch(shell(['terraform'], ['iac.apply']), { target: 'terraform' })).toBeNull();
    expect(copyHeldChangeMismatch(shell([], [], { source: 'proxy', toolName: 'proxy/git' }), { target: 'kubernetes' })).not.toBeNull();
  });

  it('a Kubernetes copy uses the source the held change used, and a Postgres copy its host, when the held change named them', () => {
    const held = shell(['kubectl'], ['deploy.production'], { sourceNames: ['prod-cluster'] });
    expect(copyHeldChangeMismatch(held, { target: 'kubernetes', source: 'prod-cluster' })).toBeNull();
    expect(copyHeldChangeMismatch(held, { target: 'kubernetes', source: 'other-cluster' })).toContain('prod-cluster');
    // Nothing named: any source (policy decides).
    expect(copyHeldChangeMismatch(shell(['kubectl']), { target: 'kubernetes', source: 'any-cluster' })).toBeNull();
    const pg = shell(['psql'], [], { hosts: ['db.prod.example'] });
    expect(copyHeldChangeMismatch(pg, { target: 'postgres', host: 'DB.Prod.Example' })).toBeNull();
    expect(copyHeldChangeMismatch(pg, { target: 'postgres', host: 'db.other.example' })).toContain('db.prod.example');
    expect(copyHeldChangeMismatch(pg, { target: 'postgres' })).toBeNull();
  });

  it('names the governed tool of a copy request: copy/<target>[.<source>]', () => {
    expect(copyToolFor('terraform', null)).toMatchObject({ toolId: 'copy/terraform', serverName: 'copy', toolName: 'terraform' });
    expect(copyToolFor('kubernetes', 'prod-cluster')).toMatchObject({ toolId: 'copy/kubernetes.prod-cluster', serverName: 'copy', toolName: 'kubernetes.prod-cluster' });
    expect(copyToolFor('postgres', 'neon-staging')).toMatchObject({ toolId: 'copy/postgres.neon-staging' });
  });
});
