/**
 * Three ordinary developer actions the default rules
 * held or denied are allowed, and their neighbours keep today's protection. The floor packs' text is unchanged; the
 * classifier stops calling these actions risky.
 *
 *   1. `rm -rf` of generated output inside the repository (`dist`, `build`, `out`, `.next`, `target`, `coverage`,
 *      `node_modules` and similar): no `fs.delete-recursive`. Any other folder, anything outside the workspace,
 *      the workspace itself, an unresolved target or a symlink out still raises it.
 *   2. `gh pr create` on the repository the agent works in is not a network send, so a tainted session does not hold
 *      it. Another repository, or a body read from a file or a command substitution, still is.
 *   3. Copying a template env file (`cp .env.example .env.local`) writes the example, not a secret. Reading, copying
 *      out or moving a real env file keeps its protection.
 *
 * Through Cedar with the five packs: the documented examples in `src/coding-agent-packs.ts` (rm of build output,
 * the template copy, copying over the real env file), held by `test/coding-agent-packs.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { classifyCommand, memoryFileReader } from '../src/commands';
import { shellNetworkSend } from '../src/commands/exfil';

const W = '/home/dev/app';
const ctx = { cwd: W, workspaceRoot: W, home: '/home/dev' };
const ids = (c: string, extra: Record<string, unknown> = {}) => {
  const o = classifyCommand(c, { ...ctx, ...extra } as never);
  return [...o.command.criticalRiskIds, ...o.command.approveRiskIds];
};

describe('rm -rf of generated output', () => {
  for (const c of ['rm -rf dist', 'rm -rf build out .next coverage target', 'rm -rf packages/web/dist', 'rm -rf node_modules', 'rm -r -f node_modules', '/bin/rm -fr coverage', 'rm -rf dist/*', 'rm -rf .turbo __pycache__']) {
    it(`allows ${c}`, () => expect(ids(c)).not.toContain('fs.delete-recursive'));
  }
  for (const c of ['rm -rf src', 'rm -rf dist src', 'rm -rf ../dist', 'rm -rf /tmp/dist', 'rm -rf .', 'rm -rf "$OUT"', 'rm -rf ~/dist', 'rm -rf dist && rm -rf src', 'rm -rf dist/../src', 'rm -rf ~']) {
    it(`still flags ${c}`, () => expect(ids(c)).toContain('fs.delete-recursive'));
  }
  it('still flags generated output that is a symlink leading out of the workspace', () => {
    const reader = memoryFileReader({}, { [`${W}/dist`]: '/home/dev/other' });
    expect(ids('rm -rf dist', { reader })).toContain('fs.delete-recursive');
  });
});

describe('gh pr create', () => {
  it('on the repository the agent works in is not a send', () => {
    expect(shellNetworkSend('gh pr create --base main --title "Add search" --body "Adds search."')).toBeNull();
  });
  for (const c of ['gh pr create --repo other-org/app --title x', 'gh pr create -R other-org/app --title x', 'gh pr create --body-file notes.md', 'gh pr create --body "$(cat .env)"', 'gh issue create --title x', 'gh pr comment 4 --body x']) {
    it(`still counts ${c} as a send`, () => expect(shellNetworkSend(c)).not.toBeNull());
  }
});

describe('copying a template env file', () => {
  const classes = (c: string) => classifyCommand(c, ctx as never).file.pathClasses;
  for (const c of ['cp .env.example .env.local', 'cp .env.example .env', 'cp .env.sample .env.development', 'cp .env.template .env.local']) {
    it(`allows ${c}`, () => expect(classes(c)).not.toContain('secret-file'));
  }
  it('still protects reading, copying out and moving real env files', () => {
    expect(ids('cat .env')).toContain('secrets.read');
    expect(classes('cp .env .env.backup')).toContain('secret-file');
    expect(classes('cp .env /tmp/x')).toContain('secret-file:read');
    expect(classes('mv .env.example .env.local')).toContain('secret-file');
    expect(classes('cp .env.example .env.prod .env.local')).toContain('secret-file');
  });
  it('a template copy onto a credential path keeps that path\'s class', () => {
    expect(classes('cp .env.example ~/.aws/credentials')).toContain('cloud-credentials');
  });
});
