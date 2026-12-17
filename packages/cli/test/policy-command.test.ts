import { afterEach, describe, expect, it, spyOn } from 'bun:test';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { STARTER_PACKS } from '@governagents/policy';
import { policyMain } from '../src/commands/policy';

// `governagents policy packs|add|check` and the usage answer, through the command table's
// entry point. Local only: plan and apply, which call the control plane, are covered in cli.test.ts.

const roots: string[] = [];
afterEach(() => { for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });
const dir = () => { const d = mkdtempSync(join(tmpdir(), 'policy-cmd-')); roots.push(d); return d; };

async function run(args: string[]) {
  const out: string[] = [], err: string[] = [];
  const log = spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.join(' ')); });
  const error = spyOn(console, 'error').mockImplementation((...a: unknown[]) => { err.push(a.join(' ')); });
  try { return { code: await policyMain(args), out, err }; } finally { log.mockRestore(); error.mockRestore(); }
}

describe('governagents policy (command entry)', () => {
  it('packs lists every starter pack, with its recommended mode where it has one', async () => {
    const r = await run(['packs']);
    expect(r.code).toBe(0);
    expect(r.out).toHaveLength(STARTER_PACKS.length);
    const withMode = STARTER_PACKS.find((p) => p.recommendedMode);
    if (withMode) expect(r.out.some((l) => l.startsWith(withMode.slug) && l.includes(`[${withMode.recommendedMode}]`))).toBe(true);
  });

  it('add writes a pack once, refuses to overwrite without --force, and refuses an unknown pack', async () => {
    const d = dir();
    const slug = STARTER_PACKS[0]!.slug;
    const first = await run(['add', slug, d]);
    expect(first.code).toBe(0);
    expect(readdirSync(d)).toContain(`${slug}.cedar`);
    const again = await run(['add', slug, d]);
    expect(again.code).toBe(1);
    expect(again.err.join('\n')).toContain('exists (use --force)');
    expect((await run(['add', slug, d, '--force'])).code).toBe(0);
    const unknown = await run(['add', 'no-such-pack', d]);
    expect(unknown.code).toBe(1);
    expect(unknown.err.join('\n')).toContain('unknown pack no-such-pack');
  });

  it('check passes a directory of starter packs and fails a policy that does not parse', async () => {
    const good = dir();
    expect((await run(['add', STARTER_PACKS[0]!.slug, good])).code).toBe(0);
    const ok = await run(['check', good]);
    expect(ok.code).toBe(0);
    expect(ok.out.join('\n').length).toBeGreaterThan(0);
    const bad = dir();
    writeFileSync(join(bad, 'broken.cedar'), 'permit (principal, action, resource) when { this is not cedar');
    const failed = await run(['check', bad]);
    expect(failed.code).toBe(1);
  });

  it('plan and apply stop before any request when the directory does not check', async () => {
    const bad = dir();
    writeFileSync(join(bad, 'broken.cedar'), 'permit (principal, action, resource) when { this is not cedar');
    const saved = { url: process.env.SWAYANTRA_URL, token: process.env.SWAYANTRA_TOKEN };
    // No control plane is configured: a request would throw, so reaching one would fail this test.
    delete process.env.SWAYANTRA_URL; delete process.env.SWAYANTRA_TOKEN;
    try {
      for (const command of ['plan', 'apply']) {
        const r = await run([command, bad]);
        expect({ command, code: r.code }).toEqual({ command, code: 1 });
        expect(r.err.join('\n').length).toBeGreaterThan(0);
        expect(r.out).toEqual([]);
      }
    } finally {
      if (saved.url !== undefined) process.env.SWAYANTRA_URL = saved.url;
      if (saved.token !== undefined) process.env.SWAYANTRA_TOKEN = saved.token;
    }
  });

  it('answers usage for a sub-command it does not know', async () => {
    expect((await run(['frobnicate'])).code).toBe('usage');
    expect((await run([])).code).toBe('usage');
  });
});
