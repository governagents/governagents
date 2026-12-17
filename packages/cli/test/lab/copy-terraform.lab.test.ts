/**
 * QA row UC-06 (lab only): `governagents copy terraform` with the real terraform binary on a disposable local-backend
 * workspace. Skipped unless `SWAYANTRA_LAB_TERRAFORM` names a terraform binary (1.4 or later). Procedure:
 * the design notes
 *
 * The workspace holds only terraform's built-in `terraform_data` resources and the local backend: `terraform init`
 * downloads no provider, and nothing reaches a network or a cloud account. A first state is applied locally, then the
 * configuration changes so that the plan has a create, a delete, a replace and a no-op. The control plane is a fake
 * that captures the signed request: the body that leaves the machine carries only resource addresses and actions,
 * never an attribute value, the sensitive variable, the var-file, the plan file or the workspace path. A plan that
 * cannot run is still reported (errored), and the temporary plan directory is removed in both cases.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { copyMain, defaultCopyDeps, type CopyDeps } from '../../src/commands/copy';
import { spawnRunner } from '../../src/copy/runner';
import type { HookConfig } from '../../src/hook/config';
import type { HookRequestInit, HookResponse } from '../../src/hook/http-client';

const TERRAFORM = process.env.SWAYANTRA_LAB_TERRAFORM ?? '';
const describeLab = TERRAFORM ? describe : describe.skip;

const APPROVAL = '6f1c1f5e-8d0a-4a51-9a51-2f6d7f0c9a11';
const SENSITIVE = 'uc06-sensitive-value-that-must-stay-local';
const KEPT_INPUT = 'uc06-attribute-value-that-must-stay-local';

const v1 = `
variable "db_password" {
  type      = string
  sensitive = true
}
resource "terraform_data" "keep" { input = "${KEPT_INPUT}" }
resource "terraform_data" "gone" { input = "${KEPT_INPUT}-gone" }
resource "terraform_data" "rotate" {
  input            = var.db_password
  triggers_replace = ["v1"]
}
`;
const v2 = `
variable "db_password" {
  type      = string
  sensitive = true
}
resource "terraform_data" "keep" { input = "${KEPT_INPUT}" }
resource "terraform_data" "rotate" {
  input            = var.db_password
  triggers_replace = ["v2"]
}
resource "terraform_data" "added" { input = "${KEPT_INPUT}-added" }
`;

describeLab('UC-06: governagents copy terraform on a disposable local workspace (lab, real terraform)', () => {
  const kp = generateAgentKeypair();
  let work = '';
  let keyFile = '';
  const config = (): HookConfig => ({
    source: 'user', path: path.join(work, 'config'), origin: 'https://control.lab.invalid', tenant: 'uc06', agentId: 'agent-uc06', keyPath: keyFile,
    pinnedHost: 'control.lab.invalid', bundlePublicKeys: [], caFile: null, osUser: 'qa',
  });
  const sent: Array<{ method: string; path: string; raw: string; body: Record<string, unknown> }> = [];
  const out: string[] = [];
  const err: string[] = [];

  /** The fake control plane: checks the signature, keeps the raw body, answers like `POST /t/{slug}/copies`. */
  const fetch = async (url: string, init: HookRequestInit): Promise<HookResponse> => {
    const u = new URL(url);
    const headers = new Headers(init.headers as Record<string, string>);
    const signed = verifySignedRequest({ method: init.method!, path: u.pathname, body: init.body ?? '', header: (n: string) => headers.get(n) ?? undefined, publicKey: kp.publicKey });
    expect(signed.ok).toBe(true);
    const raw = String(init.body ?? '');
    const body = raw ? JSON.parse(raw) as Record<string, unknown> : {};
    sent.push({ method: init.method!, path: u.pathname, raw, body });
    const summary = body.summary as { errored?: boolean } | undefined;
    const copy = {
      id: `copy-${sent.length}`, decisionId: 'd-1', approvalId: APPROVAL, target: 'terraform', method: 'plan', runner: 'developer-machine',
      status: summary?.errored ? 'failed' : 'passed', reportedBy: 'developer-machine', reason: summary?.errored ? 'plan-errored' : null, detail: null,
      summary: null, sourceName: null, cleanup: { status: 'not-needed', detail: null, at: null }, createdAt: new Date().toISOString(), finishedAt: null, deadlineAt: null,
    };
    return { status: 201, headers: new Headers(), text: async () => JSON.stringify({ copy }) };
  };

  const deps = (): CopyDeps => ({
    ...defaultCopyDeps(),
    loadConfig: () => ({ ok: true, config: config() }),
    readKey: () => ({ ok: true, pem: kp.privateKeyPem }),
    fetch,
    run: spawnRunner,
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: work, TF_IN_AUTOMATION: '1', CHECKPOINT_DISABLE: '1' },
    cwd: () => work,
    out: (l) => { out.push(l); },
    err: (l) => { err.push(l); },
  });

  const tf = async (args: string[]) => {
    const r = await spawnRunner([TERRAFORM, ...args], { cwd: work, env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: work, TF_IN_AUTOMATION: '1', CHECKPOINT_DISABLE: '1' }, timeoutMs: 120_000, tailChars: 4_000 });
    if (r.exitCode !== 0) throw new Error(`terraform ${args[0]} exited ${r.exitCode}: ${r.tail}`);
  };
  const copyTempDirs = () => readdirSync(tmpdir()).filter((n) => n.startsWith('swayantra-copy-')).sort();

  beforeAll(async () => {
    work = mkdtempSync(path.join(tmpdir(), 'uc06-workspace-'));
    keyFile = path.join(work, 'agent.key');
    writeFileSync(keyFile, kp.privateKeyPem, { mode: 0o600 });
    writeFileSync(path.join(work, 'secret.tfvars'), `db_password = "${SENSITIVE}"\n`);
    writeFileSync(path.join(work, 'main.tf'), v1);
    await tf(['init', '-input=false', '-no-color']);
    await tf(['apply', '-auto-approve', '-input=false', '-no-color', '-var-file=secret.tfvars']);
    writeFileSync(path.join(work, 'main.tf'), v2);
  }, 300_000);
  afterAll(() => { if (work) rmSync(work, { recursive: true, force: true }); });

  it('plans with the real terraform and sends only addresses and actions', async () => {
    sent.length = 0;
    const before = copyTempDirs();
    const code = await copyMain(['terraform', '--approval', APPROVAL, '--terraform', TERRAFORM, '--var-file', 'secret.tfvars'], deps());
    expect({ code, err: err.join('\n') }).toEqual({ code: 0, err: '' });
    expect(sent).toHaveLength(1);
    const call = sent[0]!;
    expect(call).toMatchObject({ method: 'POST', path: '/t/uc06/copies' });
    expect(Object.keys(call.body).sort()).toEqual(['approvalId', 'summary', 'target']);
    const summary = call.body.summary as { kind: string; errored: boolean; changes: Array<{ address: string; actions?: string[]; action?: string }>; counts: Record<string, number> };
    expect(summary).toMatchObject({ kind: 'terraform-plan', errored: false });
    const actions = Object.fromEntries(summary.changes.map((c) => [c.address, JSON.stringify(c.actions ?? c.action)]));
    expect(actions['terraform_data.added']).toContain('create');
    expect(actions['terraform_data.gone']).toContain('delete');
    expect(actions['terraform_data.rotate']).toMatch(/replace|delete.*create|create.*delete/);
    expect(summary.counts).toMatchObject({ create: 1, delete: 1, replace: 1 });
    // Nothing but addresses and actions leaves the machine.
    for (const secret of [SENSITIVE, KEPT_INPUT, work, 'secret.tfvars', 'tfplan', 'db_password']) expect({ secret, inBody: call.raw.includes(secret) }).toEqual({ secret, inBody: false });
    // The plan directory is gone.
    expect(copyTempDirs()).toEqual(before);
    expect(out.join('\n')).not.toContain(SENSITIVE);
  }, 300_000);

  it('a plan that cannot run is still reported, as errored, and its directory is removed', async () => {
    sent.length = 0;
    err.length = 0;
    const before = copyTempDirs();
    writeFileSync(path.join(work, 'broken.tf'), 'resource "terraform_data" "broken" { input = var.missing_variable }\n');
    try {
      const code = await copyMain(['terraform', '--approval', APPROVAL, '--terraform', TERRAFORM, '--var-file', 'secret.tfvars'], deps());
      expect(code).toBe(1);
      expect(sent).toHaveLength(1);
      expect(sent[0]!.body.summary).toMatchObject({ kind: 'terraform-plan', errored: true, total: 0 });
      expect(sent[0]!.raw.includes(SENSITIVE)).toBe(false);
      expect(err.join('\n')).toContain('terraform plan exited');
      expect(copyTempDirs()).toEqual(before);
    } finally { rmSync(path.join(work, 'broken.tf'), { force: true }); }
  }, 300_000);
});
