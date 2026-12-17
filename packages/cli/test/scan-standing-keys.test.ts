/**
 * `governagents scan --report-keys` builds findings from fingerprints only
 * (credential files and a git checkout read with the hook's detectors), never values. No network here.
 */
import { describe, expect, it } from 'bun:test';
import { parseScanArgs } from '../src/commands/scan';
import { safeLabel, type CredentialFileReport } from '../src/scan/credentials';
import { SecretRedactor } from '../src/scan/secrets';
import { credentialFileFindings, projectScopeKey, REPO_WALK_MAX_BYTES, REPO_WALK_MAX_FILES, repoWalkLimitNote, repoWalkLimits, walkRepository, type RepoWalkDeps } from '../src/scan/standing-keys';

const KEY = new Uint8Array(32).fill(3);
/** The encoding (as packages/policy/test/helpers/catalog-corpus.ts): base64 chunks of 6 bytes, so no secret-shaped literal sits in this file. */
const decodeChunks = (chunks: readonly string[]): string => Buffer.concat(chunks.map((c) => Buffer.from(c, 'base64'))).toString('utf8');
const GH = decodeChunks(['Z2hwXzAx', 'MjM0NTY3', 'ODlhYmNk', 'ZWZnaGlq', 'QUJDREVG', 'R0hJSjAx', 'MjM0NQ==']);
const AWS = decodeChunks(['QUtJQUlP', 'U0ZPRE5O', 'N1NBTVBM', 'RVo=']);

const HEAD = 'a'.repeat(40);
const OTHER = 'b'.repeat(40);

/**
 * A fake git for the walk: `tree` is what HEAD holds, `work` the working tree (undefined: deleted locally). Commands the
 * walk does not use answer `ok: false`.
 */
function fakeRepo(o: { tree: Record<string, string>; work?: Record<string, string | undefined>; head?: string | null; originHead?: string | null; links?: string[]; remote?: string | null }): Required<RepoWalkDeps> {
  const work = o.work ?? { ...o.tree };
  const head = o.head === undefined ? HEAD : o.head;
  const rel = (f: string) => f.slice('/repo/'.length);
  return {
    git: (args) => {
      if (args[0] === 'remote') return o.remote === null ? { ok: false, stdout: '' } : { ok: true, stdout: `${o.remote ?? 'git@github.com:Acme/API.git'}\n` };
      if (args[0] === 'rev-parse') {
        const want = args[args.length - 1]!;
        const sha = want.startsWith('HEAD') ? head : o.originHead === undefined ? head : o.originHead;
        return sha ? { ok: true, stdout: `${sha}\n` } : { ok: false, stdout: '' };
      }
      if (args[0] === 'ls-tree') return { ok: true, stdout: Object.keys(o.tree).map((p) => `${o.links?.includes(p) ? '120000' : '100644'} blob ${'0'.repeat(40)}\t${p}`).join('\0') + '\0' };
      if (args[0] === 'diff') return { ok: true, stdout: Object.keys(o.tree).filter((p) => work[p] !== o.tree[p]).join('\0') + '\0' };
      if (args[0] === 'cat-file') {
        const p = args[2]!.slice(args[2]!.indexOf(':') + 1);
        return p in o.tree ? { ok: true, stdout: o.tree[p]! } : { ok: false, stdout: '' };
      }
      return { ok: false, stdout: '' };
    },
    size: (f) => (work[rel(f)] === undefined ? null : Buffer.byteLength(work[rel(f)]!)),
    readFile: (f) => (work[rel(f)] === undefined ? null : Buffer.from(work[rel(f)]!)),
  };
}

const file = (over: Partial<CredentialFileReport>): CredentialFileReport => ({
  type: 'aws', label: 'AWS credentials', path: '/home/dev/.aws/credentials', scope: 'home', mode: '0600', readableByOthers: false, symlink: false, truncated: false,
  helpers: [], credentials: [], source: 'https://docs.aws.amazon.com', ...over,
});

describe('the flag', () => {
  it('is opt-in and parsed once', () => {
    expect(parseScanArgs([])).toMatchObject({ reportKeys: false });
    expect(parseScanArgs(['--report-keys', '--json'])).toMatchObject({ reportKeys: true, json: true });
    expect(parseScanArgs(['--report-keys', '--report-keys'])).toBeNull();
  });
});

describe('credential-file findings', () => {
  it('reports home files for the laptop and project dotenv files for this laptop\'s project, never the repository (SK-2)', () => {
    const out = credentialFileFindings([
      file({ credentials: [{ location: '[default] aws_access_key_id', detector: 'secret.aws-access-key', confidence: 'high', fingerprint: 'a'.repeat(24) }] }),
      file({ type: 'netrc', path: '/home/dev/.netrc', credentials: [{ location: 'machine github.com password', detector: null, confidence: null, fingerprint: 'b'.repeat(24) }] }),
      file({ type: 'mcp-config', path: '/home/dev/.cursor/mcp.json', credentials: [{ location: 'servers.db.env.PGPASSWORD', detector: null, confidence: null, fingerprint: 'c'.repeat(24) }] }),
      file({ type: 'dotenv', path: '/work/api/.env', scope: 'project', credentials: [{ location: 'line 3 STRIPE_KEY', detector: 'secret.stripe-live-key', confidence: 'high', fingerprint: 'd'.repeat(24) }] }),
      file({ type: 'kube', path: '/home/dev/.kube/config', truncated: true }),
    ], '/home/dev', '/work/api', 'dfk1-x');
    expect(out.machine.map((f) => [f.origin, f.location, f.detector, f.fileType, f.host ?? null])).toEqual([
      ['machine', '~/.aws/credentials [default] aws_access_key_id', 'secret.aws-access-key', 'aws', null],
      ['machine', '~/.netrc machine github.com password', 'scan.unclassified', 'netrc', 'github.com'],
      ['config', '~/.cursor/mcp.json servers.db.env.PGPASSWORD', 'scan.unclassified', 'mcp-config', null],
    ]);
    // An (often untracked) project .env is this laptop's, not the repository's.
    expect(out).not.toHaveProperty('repo');
    expect(out.project).toEqual([{ fingerprint: 'd'.repeat(24), kid: 'dfk1-x', detector: 'secret.stripe-live-key', confidence: 'high', origin: 'config', location: '.env line 3 STRIPE_KEY', fileType: 'dotenv' }]);
    // A truncated home file makes the laptop report incomplete (nothing is marked gone on the server).
    expect(out.machineComplete).toBe(false);
    expect(out.projectComplete).toBe(true);
  });

  it('masks a credential value in a label or a path however it looks, and keeps ordinary labels (QA DH-A9b)', () => {
    // Built at run time: the PQ2b fixture, an npm token whose body is one repeated character (a placeholder to the catalog).
    const npm = `npm_${'b'.repeat(36)}`;
    const redactor = new SecretRedactor(KEY);
    expect(safeLabel(redactor, `//registry.npmjs.org/:_authToken=${npm}`)).toBe('//registry.npmjs.org/:_authToken=[REDACTED:secret]');
    expect(safeLabel(redactor, `line 2: https://ci:${npm}@registry.example.com`)).not.toContain(npm);
    expect(safeLabel(redactor, `run.sh line 4: tool --token ${npm}`)).toBe('run.sh line 4: tool --token [REDACTED:secret]');
    for (const ok of ['[default] aws_access_key_id', 'machine github.com password', 'auths.ghcr.io.auth', 'line 12: users.0.user.token']) expect(safeLabel(redactor, ok)).toBe(ok);
    // A detected secret keeps the CLI's fingerprint token.
    expect(safeLabel(redactor, `deploy ${GH}`)).toMatch(/^deploy ⟦secret:secret\.[a-z0-9-]+:[0-9a-f]{24}⟧$/);
    const out = credentialFileFindings([
      file({ type: 'dotenv', path: `/work/api/${npm}/.env`, scope: 'project', credentials: [{ location: 'line 3 STRIPE_KEY', detector: null, confidence: null, fingerprint: 'e'.repeat(24) }] }),
    ], '/home/dev', '/work/api', 'dfk1-x');
    expect(out.project[0]!.location).toBe('[REDACTED:secret]/.env line 3 STRIPE_KEY');
  });

  it('names a laptop\'s project by its repository, else by a hash of its path that never sends the path', () => {
    expect(projectScopeKey('/work/api', 'github.com/acme/api')).toBe('github.com/acme/api');
    const local = projectScopeKey('/work/secret-project', null);
    expect(local).toMatch(/^local-[0-9a-f]{16}$/);
    expect(local).not.toContain('secret');
    expect(projectScopeKey('/work/other', null)).not.toBe(local);
  });
});

describe('the repository walk', () => {
  it('reads tracked text files with the hook\'s detectors and keeps fingerprints, never values', () => {
    const files: Record<string, string> = {
      'src/deploy.ts': `const a = 1;\nconst token = "${GH}";\n`,
      'deploy/prod.tfvars': `access_key = "${AWS}"\n`,
      'logo.png': '\u0000PNG',
      'README.md': 'nothing here',
    };
    const redactor = new SecretRedactor(KEY);
    const walk = walkRepository('/repo', redactor, 'dfk1-x', fakeRepo({ tree: files }));
    expect(walk.ref).toBe('github.com/acme/api');
    expect(walk).toMatchObject({ commit: HEAD, defaultBranch: true });
    expect(walk.truncated).toBe(false);
    expect(walk.files).toBe(3);
    const byPath = Object.fromEntries(walk.findings.map((f) => [f.location, f]));
    expect(byPath['src/deploy.ts:2']).toMatchObject({ origin: 'repo', kid: 'dfk1-x' });
    expect(byPath['deploy/prod.tfvars:1']).toMatchObject({ origin: 'config' });
    const text = JSON.stringify(walk);
    expect(text).not.toContain(GH);
    expect(text).not.toContain(AWS);
    // The same key under the same key file gives the same fingerprint (one inventory row).
    expect(walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({ tree: { 'src/deploy.ts': files['src/deploy.ts']! }, remote: 'https://github.com/acme/api' }))
      .findings[0]!.fingerprint).toBe(byPath['src/deploy.ts:2']!.fingerprint);
  });

  it('calls a walk with an oversized file incomplete, and one without a remote unattributed', () => {
    const walk = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({ tree: { 'big.json': 'x'.repeat(5 * 1024 * 1024) }, remote: null }));
    expect(walk).toMatchObject({ ref: null, truncated: true, files: 0, findings: [], overLimit: { files: 0, largeFiles: 1, maxFiles: REPO_WALK_MAX_FILES, maxFileBytes: REPO_WALK_MAX_BYTES } });
  });

  it('capacity limits: the walk follows a flag, then the workspace\'s plan value, then the built-in default', () => {
    expect(repoWalkLimits({}, null)).toEqual({ maxFiles: REPO_WALK_MAX_FILES, maxFileBytes: REPO_WALK_MAX_BYTES, sources: { maxFiles: 'built-in', maxFileBytes: 'built-in' } });
    expect(repoWalkLimits({}, { maxFiles: 200_000, maxFileBytes: null })).toEqual({ maxFiles: 200_000, maxFileBytes: null, sources: { maxFiles: 'workspace', maxFileBytes: 'workspace' } });
    expect(repoWalkLimits({ maxFiles: 10 }, { maxFiles: 200_000 })).toMatchObject({ maxFiles: 10, maxFileBytes: REPO_WALK_MAX_BYTES, sources: { maxFiles: 'flag', maxFileBytes: 'built-in' } });
    const tree = { 'a.ts': `const t = "${GH}";\n`, 'b.ts': 'b', 'c.ts': 'c', 'big.txt': 'x'.repeat(2048) };
    // Past the file count: the first files are read, the rest named, and the report is incomplete.
    const few = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', { ...fakeRepo({ tree }), limits: { maxFiles: 2, maxFileBytes: null } });
    expect(few).toMatchObject({ truncated: true, files: 2, overLimit: { files: 2, maxFiles: 2, largeFiles: 0 } });
    expect(repoWalkLimitNote(few, { sources: { maxFiles: 'workspace', maxFileBytes: 'built-in' } })).toBe('the repository report is incomplete, so it marks no key gone: 2 files were past the limit of 2 files (your workspace\'s plan; --max-files raises it).');
    // A smaller file size: the larger file is skipped and named; no limit reads everything.
    const small = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', { ...fakeRepo({ tree }), limits: { maxFiles: null, maxFileBytes: 1024 } });
    expect(small).toMatchObject({ truncated: true, files: 3, overLimit: { files: 0, largeFiles: 1, maxFileBytes: 1024 } });
    expect(repoWalkLimitNote(small, { sources: { maxFiles: 'built-in', maxFileBytes: 'flag' } })).toContain('1 file was larger than 1024 bytes (this run\'s flag; --max-file-bytes raises it)');
    const all = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', { ...fakeRepo({ tree }), limits: { maxFiles: null, maxFileBytes: null } });
    expect(all).toMatchObject({ truncated: false, files: 4, overLimit: { files: 0, largeFiles: 0 } });
    expect(repoWalkLimitNote(all, { sources: { maxFiles: 'built-in', maxFileBytes: 'built-in' } })).toBeNull();
  });

  it('capacity limits: --max-files and --max-file-bytes take a positive whole number, once each', () => {
    expect(parseScanArgs(['--report-keys', '--max-files', '200000', '--max-file-bytes', '4194304'])).toMatchObject({ reportKeys: true, maxFiles: 200_000, maxFileBytes: 4_194_304 });
    for (const bad of [['--max-files'], ['--max-files', '0'], ['--max-files', '-3'], ['--max-files', '1.5'], ['--max-file-bytes', 'big'], ['--max-files', '5', '--max-files', '6']]) expect(parseScanArgs(bad)).toBeNull();
  });

  it('reads what HEAD holds, not the working tree (SK-2): a key deleted locally is still reported, an untracked file never is', () => {
    const tree = { 'src/deploy.ts': `const token = "${GH}";\n` };
    const walk = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({
      tree,
      // The developer deleted the key line without committing, and keeps an untracked file with another key.
      work: { 'src/deploy.ts': 'const token = process.env.TOKEN;\n', 'scratch.ts': `const k = "${AWS}";\n` },
    }));
    expect(walk.findings.map((f) => f.location)).toEqual(['src/deploy.ts:1']);
    expect(walk.truncated).toBe(false);
    // A file deleted locally is read from the commit too.
    const gone = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({ tree, work: {} }));
    expect(gone.findings.map((f) => f.location)).toEqual(['src/deploy.ts:1']);
  });

  it('says which commit it read and whether it is the default branch\'s tip; with no commit it reads nothing', () => {
    const tree = { 'src/deploy.ts': `const token = "${GH}";\n` };
    expect(walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({ tree, originHead: OTHER }))).toMatchObject({ commit: HEAD, defaultBranch: false });
    expect(walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({ tree, originHead: null }))).toMatchObject({ commit: HEAD, defaultBranch: false });
    expect(walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({ tree, head: null }))).toMatchObject({ commit: null, defaultBranch: false, truncated: true, findings: [] });
  });

  it('never follows a committed symbolic link out of the repository', () => {
    const walk = walkRepository('/repo', new SecretRedactor(KEY), 'dfk1-x', fakeRepo({
      tree: { 'creds': `aws_access_key_id = ${AWS}\n` },
      links: ['creds'],
    }));
    expect(walk.findings).toEqual([]);
  });
});
