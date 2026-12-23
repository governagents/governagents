import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { ApiClient } from '../src/api';
import { bundleOf, checkPolicies, commandCase, evaluateCase, formatCheck } from '../src/check';
import { applyPlan, cedarToSend, describeServerRefusal, planPolicies, refusedChanges } from '../src/plan';
import { loadPolicyDir, normalizeCedar } from '../src/policy-dir';
import { addStarterPack } from '../src/add-pack';
import { CLASSIFIER_VERSION, CODING_AGENT_PACKS, classifyCommand, compileBundle, deriveActionClass, evaluate, floorPackCedar, isFloorPackSlug, normalizePackText, resolveOutcome, starterPack, toResourceAttributes } from '@governagents/policy';

function fixture(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'sy-cli-'));
  writeFileSync(path.join(dir, 'baseline.cedar'), 'permit(principal, action == SwaYantra::Action::"tool.call", resource);\n');
  writeFileSync(path.join(dir, 'no-deletes.cedar'), '// keep destructive tools behind a human\nforbid(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "delete_*" && !context.approved };\n');
  writeFileSync(path.join(dir, 'no-deletes.test.json'), JSON.stringify([
    { name: 'reads pass', resource: { server: 'github', name: 'get_issue', actionClass: 'read' }, expected: 'allow' },
    { name: 'deletes are denied', resource: { server: 'github', name: 'delete_repo', actionClass: 'irreversible-write' }, expected: 'deny' },
    { name: 'approved deletes pass', resource: { server: 'github', name: 'delete_repo', actionClass: 'irreversible-write' }, context: { approved: true }, expect: 'allow' },
  ]));
  writeFileSync(path.join(dir, 'bindings.json'), JSON.stringify({ 'no-deletes': { mode: 'enforce', name: 'No deletes' }, baseline: { mode: 'observe' }, ghost: { mode: 'enforce' } }));
  return dir;
}

describe('swayantra CLI', () => {
  it('loads a directory, compiles it as one bundle and runs the cases', () => {
    const loaded = loadPolicyDir(fixture());
    expect(loaded.policies.map((p) => `${p.slug}:${p.mode}`)).toEqual(['baseline:observe', 'no-deletes:enforce']);
    expect(loaded.policies[1]!.name).toBe('No deletes');
    expect(loaded.warnings).toEqual(['bindings.json names ghost but there is no ghost.cedar']);
    const result = checkPolicies(loaded);
    expect(result.rejected).toEqual([]);
    expect(result.tests.map((t) => `${t.name}=${t.actual}`)).toEqual(['reads pass=allow', 'deletes are denied=deny', 'approved deletes pass=allow']);
    expect(result.ok).toBe(true);
    expect(formatCheck(result, 'github')).toContain('OK: 2 policy(ies) compiled, 3/3 test(s) passed');
    expect(normalizeCedar('forbid(principal, action, resource); // x\n')).toBe('forbid(principal, action, resource);');
  });

  it('names the rule that decided each case, once, in the result and in the text', () => {
    const result = checkPolicies(loadPolicyDir(fixture()));
    expect(result.tests.map((t) => `${t.name}=${t.determining.join(',')}`)).toEqual(['reads pass=baseline', 'deletes are denied=no-deletes', 'approved deletes pass=baseline']);
    const text = formatCheck(result, 'text');
    expect(text).toContain('✓ no-deletes › deletes are denied (deny by no-deletes)');
    expect(text).toContain('✓ no-deletes › reads pass (allow by baseline)');
    // No rule matched: Cedar's default deny names nobody.
    const bundle = bundleOf(loadPolicyDir(fixture()));
    expect(evaluateCase(bundle, { name: 'another action', action: 'tool.list', resource: { server: 'github', name: 'get_issue' }, expected: 'deny' }).determining).toEqual([]);
    // A deny the binding only observes runs, and no rule allowed it.
    const observed = fixture();
    writeFileSync(path.join(observed, 'bindings.json'), JSON.stringify({ 'no-deletes': { mode: 'observe' }, baseline: { mode: 'observe' } }));
    const watched = checkPolicies(loadPolicyDir(observed)).tests.find((t) => t.name === 'deletes are denied')!;
    expect([watched.actual, watched.determining]).toEqual(['allow', []]);
  });

  it('reports compile errors and failing cases with GitHub annotations', () => {
    const dir = fixture();
    writeFileSync(path.join(dir, 'broken.cedar'), 'permit(principal action resource;');
    writeFileSync(path.join(dir, 'baseline.test.json'), JSON.stringify([{ name: 'wrong expectation', resource: { server: 'github', name: 'get_issue' }, expected: 'deny' }]));
    const result = checkPolicies(loadPolicyDir(dir));
    expect(result.ok).toBe(false);
    expect(result.rejected.map((r) => r.slug)).toEqual(['broken']);
    const out = formatCheck(result, 'github');
    expect(out).toContain('::error::broken.cedar does not compile');
    expect(out).toContain('::error::baseline › wrong expectation: expected deny, got allow');
    expect(() => loadPolicyDir(path.join(dir, 'nope'))).toThrow(/not found/);
  });

  it('plans create / update / mode / archive against the tenant and applies them in order', async () => {
    const loaded = loadPolicyDir(fixture());
    const calls: Array<{ method: string; path: string; body: unknown }> = [];
    const remote = { policies: [
      { id: 'p-base', slug: 'baseline', name: 'Baseline', status: 'published', currentVersion: 1, latestVersion: 1, bindings: [{ id: 'b-1', agentId: null, mode: 'enforce', enabled: true }] },
      { id: 'p-nd', slug: 'no-deletes', name: 'No deletes', status: 'published', currentVersion: 2, latestVersion: 2, bindings: [{ id: 'b-2', agentId: null, mode: 'enforce', enabled: true }] },
      { id: 'p-old', slug: 'legacy', name: 'Legacy', status: 'published', currentVersion: 1, latestVersion: 1, bindings: [] },
    ] };
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      const u = new URL(String(url));
      const p = u.pathname.replace('/t/acme/api/v1', '');
      calls.push({ method: init?.method ?? 'GET', path: p, body: init?.body ? JSON.parse(String(init.body)) : null });
      expect(new Headers(init?.headers).get('authorization')).toBe('Bearer swyt_acme_x');
      if (p === '/policies' && (init?.method ?? 'GET') === 'GET') return Response.json(remote);
      if (p === '/policies/p-base') return Response.json({ policy: remote.policies[0], versions: [{ id: 'v1', version: 1, cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);' }], bindings: remote.policies[0]!.bindings });
      if (p === '/policies/p-nd') return Response.json({ policy: remote.policies[1], versions: [{ id: 'v2', version: 2, cedar: 'forbid(principal, action, resource);' }, { id: 'v1', version: 1, cedar: 'permit(principal, action, resource);' }], bindings: remote.policies[1]!.bindings });
      if (p === '/policies/p-nd/versions') return Response.json({ version: { id: 'v3' } }, { status: 201 });
      if (p === '/policies' && init?.method === 'POST') return Response.json({ policy: { id: 'p-new' } }, { status: 201 });
      return Response.json({ ok: true });
    }) as typeof fetch;
    const client = new ApiClient({ url: 'https://app.example/', tenant: 'acme', token: 'swyt_acme_x', fetchImpl });
    const plan = await planPolicies(loaded, client, { prune: true });
    expect(plan.changes.map((c) => c.kind + ':' + c.slug)).toEqual(['mode:baseline', 'update:no-deletes', 'archive:legacy']);
    expect(plan.unchanged).toEqual([]);
    expect(plan.remoteOnly).toEqual(['legacy']);
    calls.length = 0;
    const { applied } = await applyPlan(loaded, plan, client);
    expect(applied).toBe(3);
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(['PATCH /policy-bindings/b-1', 'POST /policies/p-nd/versions', 'POST /policies/p-nd/publish', 'POST /policies/p-old/archive']);
    expect(calls[0]!.body).toEqual({ mode: 'observe' });
    expect(calls[2]!.body).toEqual({ versionId: 'v3' });
    // a create path
    const fresh = loadPolicyDir(fixture());
    const plan2 = await planPolicies(fresh, new ApiClient({ url: 'https://app.example', tenant: 'acme', token: 'swyt_acme_x', fetchImpl: (async () => Response.json({ policies: [] })) as typeof fetch }));
    expect(plan2.changes.map((c) => c.kind)).toEqual(['create', 'create']);
    await expect(new ApiClient({ url: 'https://app.example', tenant: 'acme', token: 'swyt_acme_x', fetchImpl: (async () => Response.json({ title: 'Forbidden', detail: 'token lacks governance:read' }, { status: 403 })) as typeof fetch }).get('/policies')).rejects.toThrow(/HTTP 403: token lacks/);
    expect(() => new ApiClient({ url: '', tenant: '', token: '' })).toThrow(/GOVERNAGENTS_URL/);
  });
});

/**
 * `governagents policy add <pack>` writes the pack's Cedar and, for a pack with a
 * recommended mode, that mode into bindings.json, which `loadPolicyDir` (and so `policy apply`) reads.
 */
describe('governagents policy add', () => {
  const freshDir = () => mkdtempSync(path.join(tmpdir(), 'sy-cli-add-'));

  it('policy add coding-agent-critical writes the Cedar and the enforce mode', () => {
    const dir = freshDir();
    const added = addStarterPack('coding-agent-critical', dir);
    expect(added.ok).toBe(true);
    expect(added.mode).toBe('enforce');
    const cedar = readFileSync(path.join(dir, 'coding-agent-critical.cedar'), 'utf8');
    expect(cedar).toContain(starterPack('coding-agent-critical')!.cedar.trim());
    expect(cedar.startsWith(`// ${starterPack('coding-agent-critical')!.name}\n`)).toBe(true);
    expect(JSON.parse(readFileSync(path.join(dir, 'bindings.json'), 'utf8'))).toEqual({ 'coding-agent-critical': { mode: 'enforce' } });
    const loaded = loadPolicyDir(dir);
    expect(loaded.policies.map((p) => `${p.slug}:${p.mode}`)).toEqual(['coding-agent-critical:enforce']);
    expect(loaded.warnings).toEqual([]);
    expect(checkPolicies(loaded).rejected).toEqual([]);
  });

  it('merges into an existing bindings.json, keeps a mode someone chose unless --force, and writes each pack its own mode', () => {
    const dir = freshDir();
    writeFileSync(path.join(dir, 'bindings.json'), JSON.stringify({ other: { mode: 'observe' }, 'coding-agent-needs-approval': { mode: 'observe', name: 'Approvals' } }));
    expect(addStarterPack('coding-agent-files', dir).mode).toBe('approve');
    const kept = addStarterPack('coding-agent-needs-approval', dir);
    expect(kept.mode).toBe('observe');
    expect(kept.lines.join('\n')).toContain('kept coding-agent-needs-approval in observe');
    expect(addStarterPack('coding-agent-needs-approval', dir).ok).toBe(false); // the .cedar exists now
    expect(addStarterPack('coding-agent-needs-approval', dir, { force: true }).mode).toBe('approve');
    expect(JSON.parse(readFileSync(path.join(dir, 'bindings.json'), 'utf8'))).toEqual({ other: { mode: 'observe' }, 'coding-agent-needs-approval': { mode: 'approve', name: 'Approvals' }, 'coding-agent-files': { mode: 'approve' } });
    // a pack without a recommended mode leaves bindings.json alone
    const before = readFileSync(path.join(dir, 'bindings.json'), 'utf8');
    const plain = addStarterPack('allow-all-baseline', dir);
    expect(plain.ok).toBe(true);
    expect(plain.mode).toBeUndefined();
    expect(readFileSync(path.join(dir, 'bindings.json'), 'utf8')).toBe(before);
    expect(addStarterPack('nope', dir)).toEqual({ ok: false, lines: ['unknown pack nope; run: governagents policy packs'] });
    // a bindings.json that is not an object is refused before anything is written
    const bad = freshDir();
    writeFileSync(path.join(bad, 'bindings.json'), '[1]');
    expect(addStarterPack('coding-agent-baseline', bad).ok).toBe(false);
    expect(existsSync(path.join(bad, 'coding-agent-baseline.cedar'))).toBe(false);
  });

  it('the binary runs it: `governagents policy add coding-agent-critical <dir>`', () => {
    const dir = freshDir();
    const bin = path.join(import.meta.dir, '..', 'bin', 'governagents.ts');
    const res = spawnSync(process.execPath, [bin, 'policy', 'add', 'coding-agent-critical', dir], { encoding: 'utf8', timeout: 60_000 });
    expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: '' });
    expect(res.stdout).toContain('bindings.json: coding-agent-critical → enforce');
    expect(JSON.parse(readFileSync(path.join(dir, 'bindings.json'), 'utf8'))).toEqual({ 'coding-agent-critical': { mode: 'enforce' } });
  });
});

/**
 * The floor lock in the CLI. The two floor packs are locked at enforce on the
 * server; `policy plan` and `policy apply` list a change the lock would refuse as `refused`
 * before any call, never send it, and exit non-zero. The stub tenant below answers like the server's
 * lock (422 `floor-locked` for a floor pack below enforce, disabled, archived, or with text other
 * than the current catalog's), so a test also shows a refusal that does arrive.
 */
describe('governagents policy plan / apply and the floor lock', () => {
  type Binding = { id: string; agentId: string | null; mode: string; enabled: boolean };
  type Pol = { id: string; slug: string; name: string; status: string; versions: Array<{ id: string; version: number; cedar: string }>; currentVersion: number | null; bindings: Binding[] };
  interface Call { method: string; path: string; body: Record<string, unknown> | null }

  /** A tenant API with the floor lock's answers; every call is recorded. */
  function stubTenant(initial: Pol[] = []) {
    const pols: Pol[] = structuredClone(initial);
    const calls: Call[] = [];
    let seq = 0;
    const floorLocked = (slug: string, rule: string) => Response.json({ type: 'about:blank', title: 'This policy is a locked safety floor', status: 422, code: 'floor-locked', slug, rule, detail: `${slug} is a safety floor (${rule}).` }, { status: 422 });
    const textOk = (slug: string, cedar: string) => !isFloorPackSlug(slug) || normalizePackText(cedar) === normalizePackText(floorPackCedar(slug));
    const view = (p: Pol) => ({ id: p.id, slug: p.slug, name: p.name, status: p.status, currentVersion: p.currentVersion, latestVersion: Math.max(0, ...p.versions.map((v) => v.version)), bindings: p.bindings });
    const handle = async (method: string, p: string, body: Record<string, unknown> | null): Promise<Response> => {
      calls.push({ method, path: p, body });
      if (method === 'GET' && p === '/policies') return Response.json({ policies: pols.map(view) });
      let m = /^\/policies\/([^/]+)$/.exec(p);
      if (method === 'GET' && m) { const pol = pols.find((x) => x.id === m![1])!; return Response.json({ policy: { ...view(pol), currentVersionId: null }, versions: [...pol.versions].reverse(), bindings: pol.bindings }); }
      if (method === 'POST' && p === '/policies') {
        const slug = String(body!.slug);
        if (!textOk(slug, String(body!.cedar))) return floorLocked(slug, 'text');
        const pol: Pol = { id: `p-${++seq}`, slug, name: String(body!.name), status: 'draft', versions: [{ id: `v-${++seq}`, version: 1, cedar: String(body!.cedar) }], currentVersion: null, bindings: [] };
        pols.push(pol);
        return Response.json({ policy: { id: pol.id } }, { status: 201 });
      }
      m = /^\/policies\/([^/]+)\/(versions|publish|bindings|archive)$/.exec(p);
      if (method === 'POST' && m) {
        const pol = pols.find((x) => x.id === m![1])!;
        if (m[2] === 'versions') {
          if (!textOk(pol.slug, String(body!.cedar))) return floorLocked(pol.slug, 'text');
          const v = { id: `v-${++seq}`, version: pol.versions.length + 1, cedar: String(body!.cedar) };
          pol.versions.push(v);
          return Response.json({ version: { id: v.id } }, { status: 201 });
        }
        if (m[2] === 'publish') { const v = body?.versionId ? pol.versions.find((x) => x.id === body.versionId)! : pol.versions[pol.versions.length - 1]!; pol.status = 'published'; pol.currentVersion = v.version; return Response.json({ ok: true }); }
        if (m[2] === 'archive') { if (isFloorPackSlug(pol.slug)) return floorLocked(pol.slug, 'archive'); pol.status = 'archived'; return Response.json({ policy: { id: pol.id } }); }
        if (isFloorPackSlug(pol.slug) && body!.mode !== 'enforce') return floorLocked(pol.slug, 'mode');
        const b = { id: `b-${++seq}`, agentId: (body!.agentId as string | null) ?? null, mode: String(body!.mode), enabled: body!.enabled !== false };
        pol.bindings = [...pol.bindings.filter((x) => x.agentId !== b.agentId), b];
        return Response.json({ binding: b });
      }
      m = /^\/policy-bindings\/([^/]+)$/.exec(p);
      if (method === 'PATCH' && m) {
        const pol = pols.find((x) => x.bindings.some((b) => b.id === m![1]))!;
        if (isFloorPackSlug(pol.slug) && body!.mode !== 'enforce') return floorLocked(pol.slug, 'mode');
        pol.bindings.find((b) => b.id === m![1])!.mode = String(body!.mode);
        return Response.json({ binding: {} });
      }
      return Response.json({ title: 'not found' }, { status: 404 });
    };
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => handle(init?.method ?? 'GET', new URL(String(url)).pathname.replace('/t/acme/api/v1', ''), init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : null)) as typeof fetch;
    return { pols, calls, handle, client: new ApiClient({ url: 'https://app.example', tenant: 'acme', token: 'swya_acme_fake', fetchImpl }), writes: () => calls.filter((c) => c.method !== 'GET') };
  }

  /** A published floor pack with the current text, bound to every agent in `mode`. */
  const installed = (slug: 'coding-agent-critical' | 'coding-agent-files-critical', mode = 'enforce', id = `p-${slug}`): Pol => ({ id, slug, name: slug, status: 'published', versions: [{ id: `v-${slug}`, version: 1, cedar: floorPackCedar(slug) }], currentVersion: 1, bindings: [{ id: `b-${slug}`, agentId: null, mode, enabled: true }] });

  /** A directory with `policy add <slug>` for each pack, then the given bindings.json modes. */
  function packDir(modes: Record<string, string>): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-cli-floor-'));
    for (const slug of Object.keys(modes)) expect(addStarterPack(slug, dir, { force: true }).ok).toBe(true);
    writeFileSync(path.join(dir, 'bindings.json'), JSON.stringify(Object.fromEntries(Object.entries(modes).map(([s, mode]) => [s, { mode }]))));
    return dir;
  }

  /** Run the real binary against the stub tenant on a local port (async, so the stub keeps answering). */
  async function runBin(args: string[], stub: ReturnType<typeof stubTenant>): Promise<{ code: number; stdout: string; stderr: string }> {
    const server = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: async (req) => { const u = new URL(req.url); const text = await req.text(); return stub.handle(req.method, u.pathname.replace('/t/acme/api/v1', ''), text ? JSON.parse(text) as Record<string, unknown> : null); } });
    try {
      const proc = Bun.spawn([process.execPath, path.join(import.meta.dir, '..', 'bin', 'governagents.ts'), ...args], { env: { PATH: process.env.PATH ?? '', GOVERNAGENTS_URL: `http://127.0.0.1:${server.port}`, GOVERNAGENTS_TENANT: 'acme', GOVERNAGENTS_API_TOKEN: 'swya_acme_fake' }, stdout: 'pipe', stderr: 'pipe' });
      const [code, stdout, stderr] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
      return { code, stdout, stderr };
    } finally {
      server.stop(true);
    }
  }

  it('loadPolicyDir warns when bindings.json gives a floor pack a mode other than enforce', () => {
    const loaded = loadPolicyDir(packDir({ 'coding-agent-critical': 'approve', 'coding-agent-files-critical': 'enforce', 'coding-agent-files': 'observe' }));
    expect(loaded.warnings).toEqual(['bindings.json coding-agent-critical: approve is below the safety floor; coding-agent-critical is locked at enforce, so plan and apply refuse it']);
    expect(formatCheck(checkPolicies(loaded), 'github')).toContain('::warning::bindings.json coding-agent-critical: approve is below the safety floor');
  });

  it('policy plan with coding-agent-critical in approve lists a refused change; apply sends nothing for it', async () => {
    const stub = stubTenant([installed('coding-agent-critical')]);
    const loaded = loadPolicyDir(packDir({ 'coding-agent-critical': 'approve' }));
    const plan = await planPolicies(loaded, stub.client);
    expect(plan.changes).toEqual([{ kind: 'refused', slug: 'coding-agent-critical', rule: 'mode', detail: expect.stringContaining('enforce → approve is refused: coding-agent-critical is a safety floor and is locked at enforce') }]);
    expect(refusedChanges(plan)).toHaveLength(1);
    const lines: string[] = [];
    expect(await applyPlan(loaded, plan, stub.client, (l) => lines.push(l))).toEqual({ applied: 0, refused: 1, waiting: 0 });
    expect(stub.writes()).toEqual([]);
    expect(lines[0]).toStartWith('refused, not sent: coding-agent-critical');
    // a drifted binding (a pre-lock row in approve) moves to enforce: the one mode change the lock allows
    const drifted = stubTenant([installed('coding-agent-critical', 'approve')]);
    const back = await planPolicies(loadPolicyDir(packDir({ 'coding-agent-critical': 'enforce' })), drifted.client);
    expect(back.changes.map((c) => `${c.kind}:${c.slug}`)).toEqual(['mode:coding-agent-critical']);
    // non-floor coding-agent packs keep every mode
    const approvals = stubTenant([{ ...installed('coding-agent-critical'), id: 'p-na', slug: 'coding-agent-needs-approval', versions: [{ id: 'v-na', version: 1, cedar: starterPack('coding-agent-needs-approval')!.cedar }] }]);
    const free = await planPolicies(loadPolicyDir(packDir({ 'coding-agent-needs-approval': 'observe' })), approvals.client);
    expect(free.changes.map((c) => `${c.kind}:${c.slug}`)).toEqual(['mode:coding-agent-needs-approval']);
  });

  it('the binary: policy plan exits 1 and lists the refusal; policy apply sends nothing at all', async () => {
    const stub = stubTenant([installed('coding-agent-critical'), { id: 'p-other', slug: 'other', name: 'Other', status: 'published', versions: [{ id: 'v-o', version: 1, cedar: 'permit(principal, action, resource);' }], currentVersion: 1, bindings: [{ id: 'b-o', agentId: null, mode: 'observe', enabled: true }] }]);
    const dir = packDir({ 'coding-agent-critical': 'approve' });
    writeFileSync(path.join(dir, 'other.cedar'), 'permit(principal, action, resource);\n');
    writeFileSync(path.join(dir, 'bindings.json'), JSON.stringify({ 'coding-agent-critical': { mode: 'approve' }, other: { mode: 'enforce' } }));
    const plan = await runBin(['policy', 'plan', dir], stub);
    expect(plan.code).toBe(1);
    expect(plan.stdout).toContain('✗ coding-agent-critical: enforce → approve is refused');
    expect(plan.stdout).toContain('~ other: observe → enforce');
    expect(plan.stdout).toContain('1 change(s), 1 refused (safety floor)');
    expect(plan.stderr).toContain('! bindings.json coding-agent-critical: approve is below the safety floor');
    const json = await runBin(['policy', 'plan', dir, '--json'], stub);
    expect(json.code).toBe(1);
    expect((JSON.parse(json.stdout) as { changes: Array<{ kind: string }> }).changes.map((c) => c.kind)).toEqual(['refused', 'mode']);
    const apply = await runBin(['policy', 'apply', dir], stub);
    expect(apply.code).toBe(1);
    expect(apply.stderr).toContain('nothing applied: 1 change(s) refused by the safety floor');
    expect(stub.writes()).toEqual([]); // not even the other policy's mode change: a plan never stops half-applied
  }, 60_000);

  it('a change that waits for a second person is said to wait, never counted as applied', async () => {
    const loaded = loadPolicyDir(packDir({ 'coding-agent-files': 'observe' }));
    const change = { kind: 'mode', slug: 'other', bindingId: 'b1', mode: 'observe', detail: 'other: enforce → observe' } as const;
    const client = { patch: async () => ({ held: true, review: { id: 'r1' } }) } as unknown as Parameters<typeof applyPlan>[2];
    const lines: string[] = [];
    expect(await applyPlan(loaded, { changes: [change], unchanged: [], remoteOnly: [] } as unknown as Parameters<typeof applyPlan>[1], client, (l) => lines.push(l))).toEqual({ applied: 0, refused: 0, waiting: 1 });
    expect(lines).toEqual(['waits for a second person (it widens access): other: enforce → observe']);
  });

  it('a directory with coding-agent-critical in approve, applied to a tenant without it, sends nothing', async () => {
    const stub = stubTenant([]);
    const dir = packDir({ 'coding-agent-critical': 'approve' });
    const plan = await planPolicies(loadPolicyDir(dir), stub.client);
    expect(plan.changes).toEqual([{ kind: 'refused', slug: 'coding-agent-critical', rule: 'mode', detail: expect.stringContaining('create and bind in approve is refused') }]);
    await applyPlan(loadPolicyDir(dir), plan, stub.client);
    const apply = await runBin(['policy', 'apply', dir], stub);
    expect(apply.code).toBe(1);
    expect(stub.writes()).toEqual([]); // no POST /policies, no publish, no binding
    expect(stub.pols).toEqual([]);
  }, 60_000);

  it('policy apply --prune never archives a floor pack', async () => {
    const legacy: Pol = { id: 'p-legacy', slug: 'legacy', name: 'Legacy', status: 'published', versions: [{ id: 'v-l', version: 1, cedar: 'permit(principal, action, resource);' }], currentVersion: 1, bindings: [] };
    const stub = stubTenant([installed('coding-agent-critical'), installed('coding-agent-files-critical'), legacy]);
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-cli-prune-'));
    writeFileSync(path.join(dir, 'baseline.cedar'), 'permit(principal, action, resource);\n');
    const plan = await planPolicies(loadPolicyDir(dir), stub.client, { prune: true });
    expect(plan.changes.map((c) => `${c.kind}:${c.slug}`)).toEqual(['create:baseline', 'refused:coding-agent-critical', 'refused:coding-agent-files-critical', 'archive:legacy']);
    expect(refusedChanges(plan).map((c) => c.rule)).toEqual(['archive', 'archive']);
    expect(refusedChanges(plan)[0]!.detail).toContain('governagents policy add coding-agent-critical');
    // the library skips the refused archives and sends the rest
    const lib = stubTenant([installed('coding-agent-critical'), legacy]);
    const libPlan = await planPolicies(loadPolicyDir(dir), lib.client, { prune: true });
    expect(await applyPlan(loadPolicyDir(dir), libPlan, lib.client)).toEqual({ applied: 2, refused: 1, waiting: 0 });
    expect(lib.writes().map((c) => `${c.method} ${c.path}`)).not.toContain('POST /policies/p-coding-agent-critical/archive');
    expect(lib.writes().map((c) => `${c.method} ${c.path}`)).toContain('POST /policies/p-legacy/archive');
    // the binary exits 1 and archives nothing
    const apply = await runBin(['policy', 'apply', dir, '--prune'], stub);
    expect(apply.code).toBe(1);
    expect(stub.writes()).toEqual([]);
    expect(stub.pols.find((p) => p.slug === 'coding-agent-critical')!.status).toBe('published');
    // without --prune, the floor packs are listed as on the tenant only, and plan exits 0
    const plain = await runBin(['policy', 'plan', dir], stub);
    expect(plain.code).toBe(0);
    expect(plain.stdout).toContain('? coding-agent-critical exists on the tenant only (--prune archives it; a safety floor is never archived)');
  }, 60_000);

  it('policy add + apply installs a floor pack in enforce with the generated text, and a second plan is clean', async () => {
    const stub = stubTenant([]);
    const dir = packDir({ 'coding-agent-critical': 'enforce', 'coding-agent-files-critical': 'enforce' });
    // what `policy add` writes carries the pack's name and description on top
    expect(readFileSync(path.join(dir, 'coding-agent-critical.cedar'), 'utf8')).not.toBe(floorPackCedar('coding-agent-critical'));
    const apply = await runBin(['policy', 'apply', dir], stub);
    expect({ code: apply.code, stderr: apply.stderr }).toEqual({ code: 0, stderr: '' });
    const creates = stub.writes().filter((c) => c.path === '/policies');
    expect(creates.map((c) => c.body!.cedar)).toEqual([floorPackCedar('coding-agent-critical'), floorPackCedar('coding-agent-files-critical')]);
    expect(stub.pols.map((p) => `${p.slug}:${p.status}:${p.bindings.map((b) => b.mode).join()}`)).toEqual(['coding-agent-critical:published:enforce', 'coding-agent-files-critical:published:enforce']);
    const again = await planPolicies(loadPolicyDir(dir), stub.client);
    expect(again).toEqual({ changes: [], unchanged: ['coding-agent-critical', 'coding-agent-files-critical'], remoteOnly: [] });
    // a disabled tenant-wide binding (a pre-lock row) is re-bound in enforce, which the lock allows
    stub.pols[0]!.bindings[0]!.enabled = false;
    const rebind = await planPolicies(loadPolicyDir(dir), stub.client);
    expect(rebind.changes.map((c) => `${c.kind}:${c.slug}`)).toEqual(['bind:coding-agent-critical']);
    expect(cedarToSend({ slug: 'other', cedar: '// x\npermit(principal, action, resource);' })).toBe('// x\npermit(principal, action, resource);');
  }, 60_000);

  it('a text change to a floor pack is sent; apply prints the server\'s 422 and stops', async () => {
    const stub = stubTenant([installed('coding-agent-critical'), installed('coding-agent-files-critical')]);
    const dir = packDir({ 'coding-agent-critical': 'enforce', 'coding-agent-files-critical': 'enforce' });
    // an edited forbid: not the catalog's text
    const file = path.join(dir, 'coding-agent-critical.cedar');
    writeFileSync(file, readFileSync(file, 'utf8').replace('"fs.delete-recursive") || resource.file', '"fs.delete-recursive-x") || resource.file'));
    const plan = await planPolicies(loadPolicyDir(dir), stub.client);
    expect(plan.changes.map((c) => `${c.kind}:${c.slug}`)).toEqual(['update:coding-agent-critical']);
    expect(plan.changes[0]!.detail).toContain('a safety floor: the server accepts only its current catalog\'s generated text');
    const lines: string[] = [];
    await expect(applyPlan(loadPolicyDir(dir), plan, stub.client, (l) => lines.push(l))).rejects.toThrow(/HTTP 422/);
    expect(lines).toEqual([expect.stringContaining('stopped at: new version of coding-agent-critical (v2) and publish (a safety floor: the server accepts only its current catalog\'s generated text): the server refused it (HTTP 422 floor-locked: coding-agent-critical, rule text): coding-agent-critical is a safety floor (text).')]);
    const apply = await runBin(['policy', 'apply', dir], stub);
    expect(apply.code).toBe(1);
    expect(apply.stdout).toContain('the server refused it (HTTP 422 floor-locked: coding-agent-critical, rule text)');
    expect(apply.stderr).toContain('apply stopped: the change above was refused by the server');
    expect(stub.writes().map((c) => `${c.method} ${c.path}`)).toEqual(['POST /policies/p-coding-agent-critical/versions', 'POST /policies/p-coding-agent-critical/versions']); // never published
    expect(describeServerRefusal(new Error('x'))).toBeNull();
  }, 60_000);
});

/**
 * A test case can name a `command`. `governagents policy check`
 * classifies it locally with the server's classifier and evaluates it on the `coding-agent/shell`
 * resource the server's classify step builds for a hook shell call. The cross-check against the
 * server's own decision for the same commands (a real hook call through `decide()`) is in
 * packages/mcp-gateway/test/policy-tooling.test.ts.
 */
describe('governagents policy check: command cases (2.6)', () => {
  const WS = '/work/app';
  function packDir(): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'sy-cli-cmd-'));
    for (const p of CODING_AGENT_PACKS) writeFileSync(path.join(dir, `${p.slug}.cedar`), p.cedar);
    writeFileSync(path.join(dir, 'bindings.json'), JSON.stringify(Object.fromEntries(CODING_AGENT_PACKS.map((p) => [p.slug, { mode: p.recommendedMode }]))));
    writeFileSync(path.join(dir, 'coding-agent-critical.test.json'), JSON.stringify([
      { name: 'rm -rf of the home directory is denied', command: 'rm -rf ~', cwd: WS, workspaceRoot: WS, expected: 'deny' },
      { name: 'a force push is denied', command: ['git', 'push', '--force', 'origin', 'main'], expected: 'deny' },
      { name: 'listing files is allowed', command: 'ls -la', cwd: WS, workspaceRoot: WS, expected: 'allow' },
      { name: 'a recursive delete inside the workspace waits for a person', command: 'rm -rf data', cwd: WS, workspaceRoot: WS, expected: 'deny' },
      { name: 'a stated actionClass still overrides the derived one', command: 'pwd', resource: { actionClass: 'informational' }, expected: 'allow' },
    ]));
    return dir;
  }

  it('loads command cases (no resource needed), classifies them locally and runs them against the coding-agent packs', () => {
    const loaded = loadPolicyDir(packDir());
    const cases = loaded.policies.find((p) => p.slug === 'coding-agent-critical')!.tests;
    expect(cases.map((c) => c.command)).toEqual(['rm -rf ~', ['git', 'push', '--force', 'origin', 'main'], 'ls -la', 'rm -rf data', 'pwd']);
    expect(cases[0]).toMatchObject({ cwd: WS, workspaceRoot: WS, resource: {} });
    const result = checkPolicies(loaded);
    expect(result.rejected).toEqual([]);
    expect(result.tests.map((t) => `${t.name}=${t.actual}`)).toEqual([
      'rm -rf of the home directory is denied=deny',
      'a force push is denied=deny',
      'listing files is allowed=allow',
      'a recursive delete inside the workspace waits for a person=deny',
      'a stated actionClass still overrides the derived one=allow',
    ]);
    expect(result.ok).toBe(true);
  });

  it('the resource is the server\'s: coding-agent/shell, the classifier output as attributes, the derived actionClass', () => {
    const c = { name: 'x', resource: {}, expected: 'deny' as const, command: 'rm -rf ~', cwd: WS, workspaceRoot: WS };
    const { classification, resource, arguments: args } = commandCase(c);
    const expected = classifyCommand('rm -rf ~', { cwd: WS, workspaceRoot: WS });
    expected.classifierVersion = CLASSIFIER_VERSION;
    expect(classification).toEqual(expected);
    expect(classification.command.criticalRiskIds).toContain('fs.delete-recursive');
    expect(resource).toEqual({ id: 'coding-agent/shell', server: 'coding-agent', name: 'shell', actionClass: deriveActionClass(expected), riskStatus: 'classified', kind: 'tool', attributes: { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '', ...toResourceAttributes(expected) } });
    expect(args).toEqual({ command: 'rm -rf ~' });
    // the same evaluation the server's Cedar step runs on that resource
    const bundle = compileBundle(CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p${i}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.recommendedMode! })));
    const ev = evaluate(bundle, { principal: { id: 'test-agent', slug: 'test-agent', runtime: 'claude-code', riskTier: 'standard' }, action: 'tool.call', resource, context: { arguments: args, dataClasses: [], approved: false, spendCents: 0 } });
    expect(resolveOutcome(ev, bundle).outcome).toBe('denied');
    expect(evaluateCase(bundle, c).actual).toBe('deny');
    // another runtime: its name on the resource; a tool name only where the recorded fixtures pin one
    expect(commandCase({ ...c, runtime: 'cursor' }).resource.attributes).toMatchObject({ runtime: 'cursor', toolName: 'Shell' });
    expect(commandCase({ ...c, runtime: 'codex' }).resource.attributes).toMatchObject({ runtime: 'codex', toolName: '' });
    // a command past the scan limits is opaque, as on the server, never parsed
    const huge = commandCase({ ...c, command: `echo ${'a'.repeat(1_100_000)}` });
    expect(huge.classification.command.riskIds).toEqual(['shell.opaque']);
    expect(huge.classification.command.parsed).toBe(false);
    // a case without a command keeps its stated resource (the baseline permits an MCP tool call)
    const packs = bundleOf({ dir: '', warnings: [], policies: CODING_AGENT_PACKS.map((p) => ({ slug: p.slug, name: p.name, description: null, cedar: p.cedar, file: `${p.slug}.cedar`, tests: [], mode: p.recommendedMode! })) });
    expect(evaluateCase(packs, { name: 'plain', resource: { server: 'github', name: 'get_issue', actionClass: 'informational' }, expected: 'allow' }).actual).toBe('allow');
  });

  it('rejects a command that is not a string or argv, and a command case of another family', () => {
    const dir = packDir();
    writeFileSync(path.join(dir, 'coding-agent-baseline.test.json'), JSON.stringify([{ name: 'bad', command: 42, expected: 'allow' }]));
    expect(() => loadPolicyDir(dir)).toThrow('command must be a string or an array of strings');
    writeFileSync(path.join(dir, 'coding-agent-baseline.test.json'), JSON.stringify([{ name: 'bad', command: 'ls', family: 'file.read', expected: 'allow' }]));
    expect(() => loadPolicyDir(dir)).toThrow('a command case is a shell command');
    writeFileSync(path.join(dir, 'coding-agent-baseline.test.json'), JSON.stringify([{ name: 'bad', expected: 'allow' }]));
    expect(() => loadPolicyDir(dir)).toThrow('resource is required');
  });
});
