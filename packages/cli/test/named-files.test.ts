/**
 * The `files` part of the execution-context digest (`src/hook/named-files.ts`), on files written for each test.
 *
 *   - editing a file the command names, or one its tool reads, changes `files` and nothing else; another file does not;
 *   - the same bytes written again change nothing;
 *   - the working directory is followed across `cd`, and the scripts a command runs are read too;
 *   - a file the command writes itself is not "changed" by the run, so an approved run reports no drift;
 *   - a command that writes migrations or config, or runs somewhere else, has no `files` part;
 *   - no content leaves: the part is a keyed hash and the card gets names;
 *   - what is missing or not known is listed, and never counts as a production target.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { changedEcdParts, driftedEcdParts, type HookEventV2 } from '@governagents/connectors/hooks';
import { computeEcd1, nodeEcdFs, withExecutionContext, type EcdFs, type ExecutionContextDigest } from '../src/hook/ecd';
import { MAX_HASHED_FILES } from '../src/hook/named-files';

const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const KEY = new Uint8Array(32).fill(7);

function repo(files: Record<string, string> = {}) {
  const root = mkdtempSync(path.join(tmpdir(), 'ga-files-'));
  dirs.push(root);
  const w = (rel: string, text: string) => { const p = path.join(root, rel); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, text); };
  for (const [rel, text] of Object.entries(files)) w(rel, text);
  const run = (command: string, fs: EcdFs = nodeEcdFs()): ExecutionContextDigest => {
    const event: HookEventV2 = {
      runtime: 'claude-code', dialect: 'claude', hookSource: 'native', eventName: 'PreToolUse', phase: 'pre', toolUseId: 't', generationId: null, sessionId: 's', cwd: root, permissionMode: 'default', transcriptPath: null, runtimeVersion: null,
      family: 'shell', toolName: 'Bash', known: true, rawInput: command, args: { command },
    };
    return computeEcd1(event, { PATH: '/nowhere' }, fs, { key: KEY, home: path.join(root, 'home'), workspaceRoot: root, gitDir: null })!;
  };
  return { root, w, run };
}
const changed = (a: ExecutionContextDigest, b: ExecutionContextDigest) => changedEcdParts(a.parts, b.parts);
const fileMisses = (d: ExecutionContextDigest) => d.unresolved.filter((u) => u.startsWith('files'));

/** The command, and a file it reads. */
const READS: ReadonlyArray<[string, string]> = [
  ['psql -f db/change.sql', 'db/change.sql'],
  ['psql -1f db/change.sql', 'db/change.sql'],
  ['psql --file=db/change.sql', 'db/change.sql'],
  ['cd db && psql -f change.sql', 'db/change.sql'],
  ['bash -c "cd db && psql -f change.sql"', 'db/change.sql'],
  ['(cd other); psql -f db/change.sql', 'db/change.sql'],
  ['psql app < db/change.sql', 'db/change.sql'],
  ['mysql app < db/change.sql', 'db/change.sql'],
  ['cat db/change.sql | psql app', 'db/change.sql'],
  ['ssh host psql < db/change.sql', 'db/change.sql'],
  ['cat db/change.sql | ssh host psql', 'db/change.sql'],
  ['bash -c "psql app" < db/change.sql', 'db/change.sql'],
  ['docker exec -i db psql < db/change.sql', 'db/change.sql'],
  ["psql -c '\\i db/change.sql'", 'db/change.sql'],
  ['sqlite3 app.db ".read db/change.sql"', 'db/change.sql'],
  ['sqlcmd -i db/change.sql', 'db/change.sql'],
  ['mongosh app seed.js', 'seed.js'],
  ['kubectl apply -f k8s/web.yaml', 'k8s/web.yaml'],
  ['kubectl apply -f k8s/', 'k8s/web.yaml'],
  ['kubectl apply -f k8s/a.yaml,k8s/web.yaml', 'k8s/web.yaml'],
  ['kubectl apply -f k8s/*.yaml', 'k8s/web.yaml'],
  ['kubectl apply -R -f k8s', 'k8s/deep/more.yaml'],
  ['kubectl apply -k overlays/prod', 'overlays/prod/patch.yaml'],
  ['kubectl create configmap c --from-file=app=conf/app.ini', 'conf/app.ini'],
  ['kustomize build overlays/prod | kubectl apply -f -', 'overlays/prod/patch.yaml'],
  ['envsubst < k8s/web.yaml | kubectl apply -f -', 'k8s/web.yaml'],
  ['helm upgrade --install web ./chart -f values.yaml', 'values.yaml'],
  ['helm upgrade --install web ./chart -f values.yaml', 'chart/templates/web.yaml'],
  ['docker compose -f stack.yml up -d', 'stack.yml'],
  ['docker compose up -d', 'compose.yaml'],
  ['docker stack deploy -c stack.yml web', 'stack.yml'],
  ['npx prisma migrate deploy', 'prisma/migrations/1_init/migration.sql'],
  ['npx prisma migrate deploy --schema=api/schema.prisma', 'api/migrations/1/migration.sql'],
  ['npx prisma db push', 'prisma/schema.prisma'],
  ['npx prisma db execute --file db/change.sql', 'db/change.sql'],
  ['npx drizzle-kit migrate', 'drizzle/0001.sql'],
  ['npx knex migrate:latest', 'migrations/1.js'],
  ['bundle exec rails db:migrate', 'db/migrate/1_init.rb'],
  ['python manage.py migrate', 'shop/migrations/0001_initial.py'],
  ['alembic upgrade head', 'alembic/versions/1.py'],
  ['dbmate up', 'db/migrations/1.sql'],
  ['goose -dir db/migrations postgres dsn up', 'db/migrations/1.sql'],
  ['migrate -path db/migrations -database dsn up', 'db/migrations/1.sql'],
  ['atlas migrate apply --dir file://db/migrations', 'db/migrations/1.sql'],
  ['flyway -locations=filesystem:db/migrations migrate', 'db/migrations/1.sql'],
  ['supabase db push', 'supabase/migrations/1.sql'],
  ['php artisan migrate', 'database/migrations/1.php'],
  ['vercel --prod', 'vercel.json'],
  ['fly deploy', 'fly.toml'],
  ['fly deploy -c fly.prod.toml', 'fly.prod.toml'],
  ['wrangler deploy', 'wrangler.toml'],
  ['firebase deploy', 'firestore.rules'],
  ['serverless deploy', 'serverless.yml'],
  ['aws cloudformation deploy --stack-name s --template-file stack.yml', 'stack.yml'],
  ['aws cloudformation update-stack --template-body file://stack.yml', 'stack.yml'],
  ['gcloud run services replace stack.yml', 'stack.yml'],
  ['ansible-playbook -i hosts stack.yml', 'stack.yml'],
  ['terraform apply -auto-approve', 'main.tf'],
  ['terraform -chdir=infra apply', 'infra/net.tf'],
  ['npm run ship', 'k8s/web.yaml'],
  ['./ship.sh', 'k8s/web.yaml'],
];

const TREE: Record<string, string> = {
  ...Object.fromEntries(READS.map(([, f]) => [f, `first ${f}\n`])),
  'api/schema.prisma': 'x\n', 'k8s/a.yaml': 'a\n', 'chart/Chart.yaml': 'name: web\n', 'other/x.txt': 'x\n', 'README.md': 'hello\n', 'manage.py': '#\n',
  'package.json': JSON.stringify({ scripts: { ship: 'kubectl apply -f k8s/' } }), 'ship.sh': '#!/bin/sh\nkubectl apply -f k8s/\n',
};

describe('files a command acts on', () => {
  for (const [command, target] of READS) {
    it(`${command}: an edit of ${target} changes the part`, () => {
      const r = repo(TREE);
      const before = r.run(command);
      expect(fileMisses(before)).toEqual([]);
      expect(r.run(command)).toEqual(before);
      r.w('README.md', 'other\n');
      r.w(target, `first ${target}\n`); // the same bytes again
      expect(changed(before, r.run(command))).toEqual([]);
      r.w(target, `second ${target}\n`);
      expect(changed(before, r.run(command))).toEqual(['files']);
    });
  }

  it('a file added to or removed from the folder counts too', () => {
    const r = repo(TREE);
    const before = r.run('npx prisma migrate deploy');
    r.w('prisma/migrations/2_more/migration.sql', 'drop table users;');
    expect(changed(before, r.run('npx prisma migrate deploy'))).toEqual(['files']);
    rmSync(path.join(r.root, 'prisma/migrations/2_more'), { recursive: true });
    expect(changed(before, r.run('npx prisma migrate deploy'))).toEqual([]);
  });

  it('a script that a SQL file includes is read too', () => {
    const r = repo({ 'db/all.sql': '\\ir parts/one.sql\n\\i db/two.sql\n', 'db/parts/one.sql': '1', 'db/two.sql': '2' });
    const before = r.run('psql -f db/all.sql');
    for (const f of ['db/parts/one.sql', 'db/two.sql']) {
      r.w(f, 'changed');
      expect(changed(before, r.run('psql -f db/all.sql')), f).toEqual(['files']);
      r.w(f, f.includes('one') ? '1' : '2');
    }
  });

  it('a file the command writes itself is not a change after the run', () => {
    const r = repo({ 'src.sql': 'x' });
    for (const [command, wrote, known] of [
      ['cat > new.yaml <<EOF\nkind: Pod\nEOF\nkubectl apply -f new.yaml', 'new.yaml', true],
      ['echo "select 1" > new.sql && psql -f new.sql', 'new.sql', true],
      ['cp src.sql copy.sql && psql -f copy.sql', 'copy.sql', false],
      ['curl -o got.sql https://example.com/x.sql && psql -f got.sql', 'got.sql', false],
    ] as const) {
      const before = r.run(command);
      r.w(wrote, 'written by the run\n');
      expect(changed(before, r.run(command)), command).toEqual([]);
      expect(fileMisses(before), command).toEqual(known ? [] : [`files: ${wrote} is written by the command before it is read`]);
    }
    // Writing after the read, or adding to what is there, does not hide the file.
    r.w('a.sql', 'one');
    for (const command of ['psql -f a.sql && echo x > a.sql', 'touch a.sql && psql -f a.sql', 'echo x >> a.sql && psql -f a.sql']) {
      const before = r.run(command);
      r.w('a.sql', 'two');
      expect(changed(before, r.run(command)), command).toEqual(['files.steps']);
      r.w('a.sql', 'one');
    }
  });

  it('a command with other steps binds the files until it runs, and its own changes to them are not drift', () => {
    const r = repo(TREE);
    for (const [command, target] of [
      ["sed -i 's/a/b/' k8s/web.yaml && kubectl apply -f k8s/", 'k8s/web.yaml'],
      ['cd overlays/prod && kustomize edit set image web=web:2 && kubectl apply -k .', 'overlays/prod/patch.yaml'],
      ['npm run build && npx wrangler deploy', 'wrangler.toml'],
      ['git pull && psql -f db/change.sql', 'db/change.sql'],
      ['python gen.py && psql -f gen.sql', 'gen.sql'],
    ] as const) {
      const before = r.run(command);
      expect(before.parts.files, command).toBeUndefined();
      r.w(target, `edited for ${command}\n`);
      const after = r.run(command);
      expect(changed(before, after), command).toEqual(['files.steps']);
      expect(driftedEcdParts(before.parts, after.parts), command).toEqual([]);
    }
    expect(repo().run('python gen.py && psql -f gen.sql').display['files.steps']).toBe('gen.sql (not there yet)');
    // With nothing else in the command, a change during the run is drift.
    const before = r.run('cd db && psql -f change.sql');
    r.w('db/change.sql', 'swapped');
    expect(driftedEcdParts(before.parts, r.run('cd db && psql -f change.sql').parts)).toEqual(['files']);
  });

  it('commands that make the files, read only, or run somewhere else have no part', () => {
    const r = repo(TREE);
    for (const command of ['npx prisma migrate dev', 'alembic revision -m x', 'fly launch', 'fly logs', 'kubectl logs -f web', 'kubectl get pods', 'helm list', 'docker compose logs -f', 'terraform plan', 'docker exec -i db psql -f /tmp/x.sql', 'ssh host psql -f db/change.sql', 'ls db', 'git status', 'cat db/change.sql | wc -l', 'cat db/change.sql'])
      expect(r.run(command).parts.files, command).toBeUndefined();
  });

  it('only names leave, and what cannot be read is said without calling it production', () => {
    const r = repo({ 'db/change.sql': "update users set password = 'pw-0f9e8d7c6b5a'" });
    const d = r.run('psql -f db/change.sql');
    expect(d.parts.files).toMatch(/^h1:[a-z2-7]{52}$/);
    expect(d.display.files).toBe('db/change.sql');
    expect(JSON.stringify(d)).not.toContain('pw-0f9e8d7c6b5a');
    for (const [command, says] of [
      ['psql -f gone.sql', 'files: gone.sql does not exist'],
      ['psql -f "$SCRIPT"', 'files: $SCRIPT is not known until it runs'],
      ['kubectl apply -f https://u:p@example.com/x.yaml', 'files: a web address is read when the command runs'],
    ] as const) {
      const m = r.run(command);
      expect(fileMisses(m), command).toEqual([says]);
      const verdicts = withExecutionContext({}, m).swayantra_local_verdicts as { envSignals?: { sources: string[] } } | undefined;
      expect((verdicts?.envSignals?.sources ?? []).filter((x) => x.includes('files'))).toEqual([]);
    }
    const missing = r.run('psql -f gone.sql');
    r.w('gone.sql', 'now here');
    expect(changed(missing, r.run('psql -f gone.sql'))).toContain('files');
  });

  it('a very large folder stays bound past the files that are hashed', () => {
    const r = repo();
    for (let i = 0; i < MAX_HASHED_FILES + 20; i++) r.w(`migrations/${String(i).padStart(4, '0')}.sql`, 'x');
    const command = 'dbmate -d migrations up';
    const t = performance.now();
    const before = r.run(command);
    console.log(`[named-files] ${MAX_HASHED_FILES + 20} files in ${(performance.now() - t).toFixed(1)} ms`);
    r.w(`migrations/${MAX_HASHED_FILES + 10}.sql`.replace(/\/(\d+)/, (_, n: string) => `/${n.padStart(4, '0')}`), 'xy');
    expect(changed(before, r.run(command))).toEqual(['files']);
  });
});
