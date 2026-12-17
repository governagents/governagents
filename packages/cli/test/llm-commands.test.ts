/**
 * `governagents llm key` prints only the key (for Claude Code's apiKeyHelper) from a signed request,
 * and `governagents push-check` warns and lets the push go on, holds only when the control plane says hold, and never
 * blocks when the scan cannot run. Fake configuration, key and transport; no network.
 */
import { describe, expect, it } from 'bun:test';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { llmMain, pushCheckMain, type LlmCommandDeps } from '../src/commands/llm';
import type { HookConfig } from '../src/hook/config';

const keypair = generateAgentKeypair();
const config = { source: 'user', path: '/x', origin: 'https://cp.example', tenant: 'acme', agentId: '11111111-1111-4111-8111-111111111111', keyPath: '/k', pinnedHost: 'cp.example', bundlePublicKeys: [], caFile: null, osUser: 'dev' } as unknown as HookConfig;

function deps(reply: (url: string, init: RequestInit) => Response, git: (args: string[]) => string = () => ''): LlmCommandDeps & { out: string[]; err: string[]; calls: Array<{ url: string; headers: Record<string, string>; body: string }> } {
  const d = {
    out: [] as string[], err: [] as string[], calls: [] as Array<{ url: string; headers: Record<string, string>; body: string }>,
    loadConfig: () => ({ ok: true as const, config }),
    readKey: () => ({ ok: true as const, pem: keypair.privateKeyPem }),
    git,
    stdout: (l: string) => { d.out.push(l); },
    stderr: (l: string) => { d.err.push(l); },
    fetch: (async (url: string, init: RequestInit) => { d.calls.push({ url, headers: init.headers as Record<string, string>, body: String(init.body) }); return reply(url, init); }) as unknown as LlmCommandDeps['fetch'],
  };
  return d;
}

describe('governagents llm key', () => {
  it('prints only the key, from a signed request to the model-keys route', async () => {
    const d = deps(() => Response.json({ key: 'swyk_abc', captureNotice: 'Full prompts are recorded.' }, { status: 201 }));
    expect(await llmMain(['key', '--ttl-hours', '2', '--models', 'claude-*'], d)).toBe(0);
    expect(d.out).toEqual(['swyk_abc']);
    expect(d.err[0]).toContain('Full prompts are recorded');
    expect(d.calls[0]!.url).toBe('https://cp.example/t/acme/llm/model-keys');
    expect(JSON.parse(d.calls[0]!.body)).toEqual({ ttlSeconds: 7200, models: ['claude-*'] });
    expect(Object.keys(d.calls[0]!.headers).some((h) => h.startsWith('x-swayantra-'))).toBe(true);
  });
  it('a refusal prints nothing on stdout', async () => {
    const d = deps(() => Response.json({ error: 'denied-by-policy' }, { status: 403 }));
    expect(await llmMain(['key'], d)).toBe(1);
    expect(d.out).toEqual([]);
  });
});

describe('governagents push-check', () => {
  const git = (args: string[]) => (args[0] === 'diff' ? 'diff --git a/a b/a\n+x' : args[0] === 'rev-parse' ? (args[1] === 'HEAD' ? `${'a1'.repeat(20)}\n` : 'feat\n') : 'git@github.com:acme/api.git\n');
  it('warns and lets the push go on', async () => {
    const d = deps(() => Response.json({ verdict: 'warn', findings: [{ severity: 'medium', title: 'Changes ci pipeline', location: { file: '.github/workflows/ci.yml' } }], notice: 'Scanning does not find every bug.' }), git);
    expect(await pushCheckMain([], d)).toBe(0);
    expect(d.err.join('\n')).toContain('[medium] Changes ci pipeline (.github/workflows/ci.yml)');
    // the commit goes with the scan, so a proof certificate for it lists this scan
    expect(JSON.parse(d.calls[0]!.body)).toMatchObject({ repo: 'acme/api', ref: 'refs/heads/feat', commitSha: 'a1'.repeat(20) });
  });
  it('exits 1 only on a hold, naming the approval', async () => {
    const d = deps(() => Response.json({ verdict: 'hold', approvalId: 'appr-1', findings: [] }, { status: 202 }), git);
    expect(await pushCheckMain([], d)).toBe(1);
    expect(d.err.join('\n')).toContain('approval appr-1');
  });
  it('exits 1 when a person already said no, and does not tell the developer to wait for an approval', async () => {
    const d = deps(() => Response.json({ verdict: 'hold', rejected: true, approvalId: 'appr-1', findings: [] }, { status: 202 }), git);
    expect(await pushCheckMain([], d)).toBe(1);
    expect(d.err.join('\n')).toContain('a person said no to this push');
    expect(d.err.join('\n')).not.toContain('once it is approved');
  });
  it('never blocks when the scan cannot run', async () => {
    const down = deps(() => { throw new Error('connect refused'); }, git);
    expect(await pushCheckMain([], down)).toBe(0);
    const noGit = deps(() => Response.json({}), () => { throw new Error('not a git repository'); });
    expect(await pushCheckMain([], noGit)).toBe(0);
  });
  it('capacity limits: a large change is sent in part with its full size, the partial scan is said, the push goes on', async () => {
    const big = `diff --git a/a b/a\n${'+line of the change\n'.repeat(200)}`;
    const bigGit = (args: string[]) => (args[0] === 'diff' ? big : git(args));
    const d = deps(() => Response.json({ verdict: 'warn', status: 'partial', failures: ['the change is 4 KiB, past this workspace\'s plan value of 1 KiB a scan (scanDiffMaxBytes): the first 1 KiB was scanned and the rest was not'], findings: [] }), bigGit);
    expect(await pushCheckMain(['--max-diff-bytes', '1000'], d)).toBe(0);
    const body = JSON.parse(d.calls[0]!.body) as { diff: string; diffBytes?: number };
    expect(Buffer.byteLength(body.diff)).toBeLessThanOrEqual(1000);
    expect(body.diff.endsWith('\n')).toBe(true);
    expect(body.diffBytes).toBe(Buffer.byteLength(big));
    expect(d.err.join('\n')).toContain('--max-diff-bytes raises it');
    expect(d.err.join('\n')).toContain('partial scan: the change is 4 KiB');
    // A change that fits is sent whole, with no size field.
    const small = deps(() => Response.json({ verdict: 'pass', findings: [] }), git);
    expect(await pushCheckMain([], small)).toBe(0);
    expect(JSON.parse(small.calls[0]!.body)).not.toHaveProperty('diffBytes');
    expect(await pushCheckMain(['--max-diff-bytes', 'lots'], small)).toBe('usage');
  });

  it.each([
    { sizeMiB: 9, sentWhole: true },
    { sizeMiB: 33, sentWhole: false },
  ])('allows a partial scan for a $sizeMiB MiB change using the default send limit', async ({ sizeMiB, sentWhole }) => {
    const MiB = 1024 * 1024;
    const line = `+${'x'.repeat(1022)}\n`;
    const diff = `diff --git a/a b/a\n${line.repeat(sizeMiB * 1024)}`;
    const d = deps(
      () => Response.json({ verdict: 'warn', status: 'partial', failures: ['The workspace scan covered the first 8 MiB.'], findings: [] }),
      (args) => args[0] === 'diff' ? diff : git(args),
    );
    expect(await pushCheckMain([], d)).toBe(0);

    const body = JSON.parse(d.calls[0]!.body);
    const diagnostics = d.err.join('\n');
    expect(diagnostics).toContain('partial scan: The workspace scan covered the first 8 MiB.');
    if (sentWhole) {
      expect(body.diff).toBe(diff);
      expect(body).not.toHaveProperty('diffBytes');
      expect(diagnostics).not.toContain('--max-diff-bytes raises it');
    } else {
      expect(body.diffBytes).toBe(Buffer.byteLength(diff));
      expect(Buffer.byteLength(body.diff)).toBeLessThanOrEqual(32 * MiB);
      expect(Buffer.byteLength(body.diff)).toBeGreaterThan(32 * MiB - line.length);
      expect(body.diff.endsWith('\n')).toBe(true);
      expect(diff.startsWith(body.diff)).toBe(true);
      expect(diagnostics).toContain('--max-diff-bytes raises it');
    }
  });
});
