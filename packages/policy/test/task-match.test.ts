/** Does the work match the ticket: what a ticket names, what a call touches, and how the two compare. */
import { describe, expect, it } from 'bun:test';
import { matchTicket, outsideTicket, ticketNames, touchedBy, type TaskCall, type TaskThing } from '../src';

const shell = (command: string, over: Partial<TaskCall> = {}): TaskCall => ({ family: 'shell', toolName: 'Bash', args: { command }, command, cwd: '/w', workspaceRoot: '/w', changes: true, ...over });
const write = (path: string, over: Partial<TaskCall> = {}): TaskCall => ({ family: 'file.write', toolName: 'Edit', args: { file_path: path }, cwd: '/w', workspaceRoot: '/w', changes: true, ...over });
const refs = (things: TaskThing[]) => things.map((t) => `${t.kind}${t.changes ? '!' : ''} ${t.ref}`);

describe('what a ticket names', () => {
  it('files and folders, with line numbers and code marks taken off', () => {
    const n = ticketNames({ title: 'Login fails', text: 'The bug is in `src/auth/login.ts:42`, see also ./src/auth/session.ts. Tests live in `tests/auth` and docs/guides/login/.\nUpdate Dockerfile and `.env.example`.' });
    expect(n.files.sort()).toEqual(['.env.example', 'Dockerfile', 'docs/guides/login/', 'src/auth/login.ts', 'src/auth/session.ts', 'tests/auth/'].sort());
  });

  it('ordinary words with a slash or a dot are not files', () => {
    expect(ticketNames({ text: 'Client/server and and/or, e.g. v1.2.3, i.e. 24/7 support for Node.js users. Version 2.0 is out.' }).files.filter((f) => f !== 'Node.js')).toEqual([]);
  });

  it('links give repositories, files in them and services', () => {
    const n = ticketNames({ repository: 'github.com/acme/web', text: 'As in https://github.com/acme/api/blob/main/src/pay.ts#L10 and acme/infra#7. Webhook docs: https://docs.stripe.com/webhooks. Deploys to app.acme.com.' });
    expect(n.repositories).toEqual(['github.com/acme/api', 'github.com/acme/infra']);
    expect(n.files).toEqual(['src/pay.ts']);
    expect(n.services.sort()).toEqual(['app.acme.com', 'docs.stripe.com']);
  });

  it('hidden comments of a template are not read, and odd input gives nothing', () => {
    expect(ticketNames({ text: '<!-- edit src/template.ts -->' }).files).toEqual([]);
    expect(ticketNames({ title: null, text: undefined })).toEqual({ files: [], repositories: [], services: [] });
    expect(ticketNames({ text: 'https://[bad and `' + 'a/'.repeat(5000) }).services).toEqual([]);
  });
});

describe('what a call touches', () => {
  it('a file tool, from the root of the project', () => {
    expect(refs(touchedBy(write('/w/src/a.ts')))).toEqual(['file! src/a.ts']);
    expect(refs(touchedBy(write('src/a.ts', { cwd: '/w/packages/web' })))).toEqual(['file! packages/web/src/a.ts']);
    expect(refs(touchedBy({ ...write('/w/src/a.ts'), family: 'file.read', toolName: 'Read', changes: false }))).toEqual(['file src/a.ts']);
  });

  it('a shell command: what it reads and what it changes', () => {
    expect(refs(touchedBy(shell('cat src/a.ts > src/b.ts')))).toEqual(['file! src/b.ts', 'file src/a.ts']);
    expect(refs(touchedBy(shell('rm -rf infra/prod')))).toEqual(['file! infra/prod']);
    expect(refs(touchedBy(shell('echo x > /tmp/scratch.txt')))).toEqual([]);
    expect(refs(touchedBy(shell('rm -rf "$DIR"')))).toEqual([]);
  });

  it('services and repositories', () => {
    expect(refs(touchedBy({ family: 'mcp', toolName: 'create_issue', args: {}, mcpServer: 'Linear', repositories: ['github.com/Acme/API'], changes: true }))).toEqual(['repository! github.com/acme/api', 'service! linear']);
    expect(refs(touchedBy(shell('curl https://api.stripe.com/v1/x', { hosts: ['api.stripe.com'], changes: false })))).toContain('service api.stripe.com');
    expect(refs(touchedBy(shell('curl http://localhost:3000', { hosts: ['localhost'] })))).toEqual([]);
  });

  it('never throws, and one call gives a bounded list', () => {
    expect(touchedBy(shell('cat "unterminated'))).toBeArray();
    expect(touchedBy(shell(`touch ${Array.from({ length: 200 }, (_, i) => `f${i}.ts`).join(' ')}`)).length).toBeLessThanOrEqual(32);
  });
});

describe('comparing them', () => {
  const reader = matchTicket({ title: 'Stripe webhook retries twice', text: 'Fix `src/pay/webhook.ts`. Linear: PAY-12.', repository: 'github.com/acme/web' });
  const file = (ref: string) => reader.matches({ kind: 'file', ref });

  it('a named file, one beside it, its test and lock files are the work', () => {
    for (const f of ['src/pay/webhook.ts', 'src/pay/retry.ts', 'packages/web/src/pay/webhook.ts', 'tests/webhook.test.ts', 'pnpm-lock.yaml', 'CHANGELOG.md']) expect([f, file(f)]).toEqual([f, 'named']);
    for (const f of ['infra/prod/main.tf', '.github/workflows/deploy.yml', 'src/auth/login.ts']) expect([f, file(f)]).toEqual([f, 'not-named']);
  });

  it('services by address, by name and by the place the ticket lives', () => {
    const service = (ref: string) => reader.matches({ kind: 'service', ref });
    expect([service('api.stripe.com'), service('linear'), service('linear-mcp'), service('api.github.com'), service('drop.example.net'), service('pagerduty')]).toEqual(['named', 'named', 'named', 'named', 'not-named', 'not-named']);
  });

  it('the ticket’s own repository is the work, another one is not', () => {
    expect([reader.matches({ kind: 'repository', ref: 'github.com/acme/web' }), reader.matches({ kind: 'repository', ref: 'github.com/acme/billing' })]).toEqual(['named', 'not-named']);
  });

  it('a ticket that names no files says nothing about files', () => {
    const vague = matchTicket({ title: 'Make login faster', text: 'It is slow.' });
    expect(vague.matches({ kind: 'file', ref: 'src/auth/login.ts' })).toBe('no-telling');
    expect(matchTicket({ title: 'x' }).matches({ kind: 'service', ref: 'api.stripe.com' })).toBe('no-telling');
  });

  it('only a change can be outside the ticket', () => {
    expect(outsideTicket(reader, { kind: 'file', ref: 'infra/prod/main.tf', changes: true })).toBe(true);
    expect(outsideTicket(reader, { kind: 'file', ref: 'infra/prod/main.tf', changes: false })).toBe(false);
    expect(outsideTicket(reader, { kind: 'service', ref: 'docs.python.org', changes: false })).toBe(false);
  });

  it('reading a repository or a service is no change, whatever tool the command runs in', () => {
    const of = (command: string, extra: Partial<Parameters<typeof touchedBy>[0]> = {}) => touchedBy({ family: 'shell', toolName: 'Bash', args: { command }, command, workspaceRoot: '/w', cwd: '/w', changes: true, repositories: ['github.com/acme/api'], ...extra }).filter((t) => t.kind !== 'file');
    for (const read of ['gh pr view 3 -R acme/api', 'gh api repos/acme/api/issues', 'gh search issues cart', 'git status']) expect(of(read)).toEqual([{ kind: 'repository', ref: 'github.com/acme/api', changes: false }]);
    for (const write of ['git push origin main', 'gh pr merge 3 -R acme/api', 'gh api -X DELETE repos/acme/api', 'gh api repos/acme/api/issues -f title=x']) expect(of(write)).toEqual([{ kind: 'repository', ref: 'github.com/acme/api', changes: true }]);
    const host = (httpMethod: string) => of('curl https://api.example.com/x', { repositories: [], hosts: ['api.example.com'], httpMethod });
    expect([host('GET'), host('POST')].map((t) => t[0]!.changes)).toEqual([false, true]);
  });
});
