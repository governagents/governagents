/**
 * The Copilot cloud pull request of `governagents init --repo` (`src/writers/copilot-cloud.ts`). The `templates-copilot-cloud.test.ts` covers the template
 * functions themselves; this file checks that the pull request carries their output exactly.
 *
 * Real git, on a throwaway repository whose `origin` is configured as `https://github.com/acme/app.git`
 * and rewritten (`url.<bare repo>.insteadOf`) to a local bare repository, so fetch and push stay on this
 * machine. `gh` is a fake script that records its arguments and the pull request's description. The
 * release manifest is signed with a throwaway test key. Every value is fake (`*.test` hosts, made-up
 * hashes, no network).
 */
import { afterEach, describe, expect, it, setDefaultTimeout } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { canonicalManifest, utcSeconds, type ReleaseManifest } from '../../src/release/manifest';
import { installedManifestFiles } from '../../src/release/site';
import {
  COPILOT_HOOKS_FILE,
  COPILOT_SETUP_STEPS_FILE,
  copilotCloudHooksJson,
  copilotCodeownersLines,
  copilotRepoGuidance,
  copilotRulesetJson,
  copilotSetupStepsYaml,
} from '../../src/templates/copilot-cloud-agent';
import {
  COPILOT_CLOUD_BRANCH_PREFIX,
  COPILOT_CLOUD_PR_TITLE,
  cloudEnv,
  copilotCloudNote,
  copilotCloudWriter,
  defaultCloudExec,
  mergeCodeowners,
  parseGitHubRemote,
  type CopilotCloudDeps,
  type CopilotCloudInput,
  type CopilotCloudPlan,
} from '../../src/writers/copilot-cloud';
import { signManifestWith, testKey } from '../helpers/release';

const GIT = Bun.which('git', { PATH: '/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin' })!;

// Each case runs a dozen real git (and stub gh) processes, about 2 s on a quiet machine; the 5 s default cut one
// short at a load average over 100 (the Windows batch's gate, 20 October 2026).
setDefaultTimeout(30_000);

const NOW = Date.parse('2026-11-02T10:00:00Z');
const DAY = 86_400_000;
const SITE = 'https://get.swayantra.test';
const VERSION = '1.4.0';
const LINUX_SHA = 'b'.repeat(64);
const OWNERS = ['@acme/platform-security'];
const INPUT_BASE = { tenantSlug: 'acme', apiBase: 'https://app.swayantra.test', owners: OWNERS } as const;
const SETUP_INPUT = { tenantSlug: 'acme', host: 'app.swayantra.test', version: VERSION, manifestUrl: `${SITE}/v${VERSION}/manifest.json`, binarySha256: LINUX_SHA };
const GUIDANCE = { host: 'app.swayantra.test', tenantSlug: 'acme', consoleOrigin: 'https://app.swayantra.test' };

/** The fake gh: logs `ARGS <args>`, answers auth status by `FAKE_GH_SIGNED_IN`, the login, `pr list` by `FAKE_GH_LIST`, and `pr create` with a URL (the description to `FAKE_GH_BODY`). */
const FAKE_GH = `#!/bin/sh
printf 'ARGS %s\\n' "$*" >> "$FAKE_GH_LOG"
case "$1 $2" in
  "auth status") if [ "\${FAKE_GH_SIGNED_IN:-1}" = 1 ]; then exit 0; fi; echo "You are not logged into any GitHub hosts." >&2; exit 1 ;;
  "api --hostname") echo "octo-dev"; exit 0 ;;
  "pr list") printf '%s\\n' "\${FAKE_GH_LIST:-[]}"; exit 0 ;;
  "pr create") cat > "$FAKE_GH_BODY"; echo "Creating pull request for the branch into main"; echo "https://github.com/acme/app/pull/7"; exit 0 ;;
esac
echo "fake gh: unexpected $*" >&2
exit 3
`;

interface Fx {
  root: string;
  home: string;
  work: string;
  remote: string;
  log: string;
  bodyFile: string;
  gh: string;
  env: Record<string, string>;
  /** Runs git in the work tree (or `cwd`); throws on failure. */
  git(args: string[], cwd?: string): string;
  /** A file on a branch of the bare remote, or null. */
  remoteFile(ref: string, file: string): string | null;
  deps(over?: Partial<CopilotCloudDeps>): CopilotCloudDeps;
  input(over?: Partial<CopilotCloudInput>): CopilotCloudInput;
  ghCalls(): string[];
}

let fx: Fx | undefined;
afterEach(() => { if (fx) rmSync(fx.root, { recursive: true, force: true }); fx = undefined; });

function manifest(over: Partial<ReleaseManifest> = {}): ReleaseManifest {
  return {
    v: 'srm1', kid: 'srm-test-a', version: VERSION, channel: 'beta',
    issuedAt: utcSeconds(NOW - DAY), expiresAt: utcSeconds(NOW + 30 * DAY),
    artifacts: {
      'darwin-arm64': { sha256: 'c'.repeat(64), size: 10, url: `${SITE}/v${VERSION}/swayantra-darwin-arm64` },
      'linux-x64': { sha256: LINUX_SHA, size: 10, url: `${SITE}/v${VERSION}/governagents-linux-x64` },
    },
    installScriptSha256: 'a'.repeat(64),
    ...over,
  };
}

function setup(opts: { remoteUrl?: string | null; savedManifest?: boolean } = {}): Fx {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-cloud-pr-')));
  const home = path.join(root, 'home');
  const work = path.join(root, 'work');
  const remote = path.join(root, 'remote.git');
  const bin = path.join(root, 'bin');
  mkdirSync(home);
  mkdirSync(bin);
  const gh = path.join(bin, 'gh');
  writeFileSync(gh, FAKE_GH, { mode: 0o755 });
  const log = path.join(root, 'gh.log');
  const bodyFile = path.join(root, 'gh-body.md');
  const env: Record<string, string> = { PATH: `${bin}:/usr/bin:/bin`, HOME: home, GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0', FAKE_GH_LOG: log, FAKE_GH_BODY: bodyFile };
  const git = (args: string[], cwd = work): string => {
    const r = spawnSync(GIT, args, { cwd, env, encoding: 'utf8' });
    if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  git(['init', '-q', '--bare', '-b', 'main', remote], root);
  git(['init', '-q', '-b', 'main', work], root);
  git(['config', 'user.name', 'Dev Test']);
  git(['config', 'user.email', 'dev@example.test']);
  git(['config', 'commit.gpgsign', 'false']);
  writeFileSync(path.join(work, 'README.md'), '# app\n');
  git(['add', 'README.md']);
  git(['commit', '-q', '-m', 'first']);
  const remoteUrl = opts.remoteUrl === undefined ? 'https://github.com/acme/app.git' : opts.remoteUrl;
  if (remoteUrl !== null) {
    git(['remote', 'add', 'origin', remoteUrl]);
    git(['config', `url.file://${remote}.insteadOf`, remoteUrl]);
    git(['push', '-q', 'origin', 'main']);
  }
  const key = testKey();
  if (opts.savedManifest !== false) {
    const saved = installedManifestFiles(home);
    mkdirSync(path.dirname(saved.manifest), { recursive: true });
    const mf = manifest();
    writeFileSync(saved.manifest, `${canonicalManifest(mf)}\n`);
    writeFileSync(saved.signature, signManifestWith(key.privateKey, mf));
  }
  const f: Fx = {
    root, home, work, remote, log, bodyFile, gh, env, git,
    remoteFile: (ref, file) => {
      const r = spawnSync(GIT, ['--git-dir', remote, 'show', `${ref}:${file}`], { env, encoding: 'utf8' });
      return r.status === 0 ? r.stdout : null;
    },
    deps: (over = {}) => ({ exec: defaultCloudExec, env, git: GIT, gh, home, releaseKeys: key.keys, now: () => NOW, tmpDir: () => mkdtempSync(path.join(root, 'idx-')), ...over }),
    input: (over = {}) => ({ projectDir: work, ...INPUT_BASE, ...over }),
    ghCalls: () => (existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean) : []),
  };
  fx = f;
  return f;
}

function planOf(f: Fx, over: Partial<CopilotCloudDeps> = {}, input: Partial<CopilotCloudInput> = {}): CopilotCloudPlan {
  const p = copilotCloudWriter(f.deps(over)).plan(f.input(input));
  if ('state' in p) throw new Error(`no plan: ${JSON.stringify(p)}`);
  return p;
}

const CODEOWNERS_TEXT = `${copilotCodeownersLines({ owners: OWNERS }).join('\n')}\n`;

describe('with gh signed in: the branch is pushed and the pull request opened', () => {
  it('carries .github/hooks/governagents.json, the setup steps and the CODEOWNERS lines exactly as the template functions return them, and the ruleset in its description', () => {
    const f = setup();
    // The working tree is dirty (the project writers have just written it): none of it may move.
    writeFileSync(path.join(f.work, 'README.md'), '# app, edited\n');
    mkdirSync(path.join(f.work, '.claude'));
    writeFileSync(path.join(f.work, '.claude', 'settings.json'), '{}\n');
    f.git(['add', '.claude/settings.json']);
    const statusBefore = f.git(['status', '--porcelain']);
    const headBefore = f.git(['rev-parse', 'HEAD']);
    const mainBefore = f.git(['rev-parse', 'HEAD']).trim();

    const w = copilotCloudWriter(f.deps());
    const p = w.plan(f.input());
    if ('state' in p) throw new Error(JSON.stringify(p));
    expect(p.repo).toMatchObject({ host: 'github.com', owner: 'acme', name: 'app', remote: 'origin' });
    expect(p.defaultBranch).toBe('main');
    expect(p.base).toBe(mainBefore);
    expect(p.gh).toBe('signed-in');
    expect(p.branch).toBe(`${COPILOT_CLOUD_BRANCH_PREFIX}${p.tree.slice(0, 8)}`);
    expect(p.files.map((x) => [x.path, x.changed])).toEqual([[COPILOT_HOOKS_FILE, true], [COPILOT_SETUP_STEPS_FILE, true], ['.github/CODEOWNERS', true]]);
    expect(p.release).toEqual({ version: VERSION, sha256: LINUX_SHA, manifestUrl: `${SITE}/v${VERSION}/manifest.json` });

    const r = w.apply(p);
    expect(r).toEqual({ state: 'opened', branch: p.branch, base: 'main', url: 'https://github.com/acme/app/pull/7', files: [COPILOT_HOOKS_FILE, COPILOT_SETUP_STEPS_FILE, '.github/CODEOWNERS'] });

    // The pushed branch holds the template output byte for byte, on top of main, and nothing else changed.
    expect(f.remoteFile(p.branch, COPILOT_HOOKS_FILE)).toBe(copilotCloudHooksJson());
    expect(f.remoteFile(p.branch, COPILOT_SETUP_STEPS_FILE)).toBe(copilotSetupStepsYaml(SETUP_INPUT));
    expect(f.remoteFile(p.branch, '.github/CODEOWNERS')).toBe(CODEOWNERS_TEXT);
    expect(f.git(['--git-dir', f.remote, 'rev-parse', `${p.branch}^`], f.root).trim()).toBe(mainBefore);
    expect(f.git(['--git-dir', f.remote, 'diff', '--name-only', 'main', p.branch], f.root).split('\n').filter(Boolean).sort()).toEqual(['.github/CODEOWNERS', COPILOT_SETUP_STEPS_FILE, COPILOT_HOOKS_FILE].sort());
    expect(f.git(['--git-dir', f.remote, 'log', '-1', '--format=%s', p.branch], f.root).trim()).toBe(COPILOT_CLOUD_PR_TITLE);

    // gh: signed in checked for the repository's host, the open-PR lookup, then the pull request.
    const calls = f.ghCalls();
    expect(calls[0]).toBe('ARGS auth status --hostname github.com');
    expect(calls).toContain(`ARGS pr list --repo github.com/acme/app --head ${p.branch} --state open --json url --limit 1`);
    expect(calls.at(-1)).toBe(`ARGS pr create --repo github.com/acme/app --base main --head ${p.branch} --title ${COPILOT_CLOUD_PR_TITLE} --body-file -`);
    const body = readFileSync(f.bodyFile, 'utf8');
    expect(body).toBe(p.body);
    expect(body).toContain(`\`\`\`json\n${copilotRulesetJson().trimEnd()}\n\`\`\``);
    expect(body).toContain(copilotRepoGuidance(GUIDANCE));
    expect(body).toContain('Copilot CLI and VS Code read `.github/hooks/governagents.json` too');
    expect(p.guidance).toBe(copilotRepoGuidance(GUIDANCE));
    expect(p.ruleset).toBe(copilotRulesetJson());

    // The user's working tree, index and HEAD are as they were; no temporary index is left behind.
    expect(f.git(['status', '--porcelain'])).toBe(statusBefore);
    expect(f.git(['rev-parse', 'HEAD'])).toBe(headBefore);
    expect(f.git(['symbolic-ref', 'HEAD']).trim()).toBe('refs/heads/main');
    expect(readdirSync(f.root).filter((n) => n.startsWith('idx-'))).toEqual([]);
    expect(copilotCloudNote(r, 'github.com/acme/app')).toContain('https://github.com/acme/app/pull/7');
  });

  it('a re-run with the same files finds the same branch and its open pull request, and opens no second one', () => {
    const f = setup();
    const first = planOf(f);
    copilotCloudWriter(f.deps()).apply(first);
    const again = planOf(f);
    expect(again.branch).toBe(first.branch);
    f.env.FAKE_GH_LIST = '[{"url":"https://github.com/acme/app/pull/7"}]';
    expect(copilotCloudWriter(f.deps()).apply(again)).toEqual({ state: 'existing', branch: first.branch, base: 'main', url: 'https://github.com/acme/app/pull/7', files: [COPILOT_HOOKS_FILE, COPILOT_SETUP_STEPS_FILE, '.github/CODEOWNERS'] });
    expect(f.ghCalls().filter((c) => c.startsWith('ARGS pr create'))).toHaveLength(1);
  });

  it('with no --code-owner, the signed-in gh account owns the lines', () => {
    const f = setup();
    const p = planOf(f, {}, { owners: null });
    expect(p.owners).toEqual(['@octo-dev']);
    expect(p.ownersFrom).toBe('gh');
    expect(f.ghCalls()).toContain('ARGS api --hostname github.com user --jq .login');
    expect(p.files[2]!.after).toBe(`${copilotCodeownersLines({ owners: ['@octo-dev'] }).join('\n')}\n`);
  });
});

describe('without gh: the branch is made here, and the branch and the commands are printed', () => {
  it('gh not installed: a local branch with the same files, nothing pushed, the push and pull-request commands and the guidance', () => {
    const f = setup();
    const w = copilotCloudWriter(f.deps({ gh: null }));
    const p = w.plan(f.input());
    if ('state' in p) throw new Error(JSON.stringify(p));
    expect(p.gh).toBe('absent');
    const r = w.apply(p);
    if (r.state !== 'branch') throw new Error(JSON.stringify(r));
    expect(r.commands).toEqual([`git push origin ${p.branch}`, `gh pr create --repo github.com/acme/app --base main --head ${p.branch} --fill`]);
    expect(r.compareUrl).toBe(`https://github.com/acme/app/compare/main...${p.branch}?expand=1`);
    expect(r.why).toBe('gh is not installed');
    // Made here, not on the remote.
    expect(f.git(['show', `${p.branch}:${COPILOT_HOOKS_FILE}`])).toBe(copilotCloudHooksJson());
    expect(f.git(['show', `${p.branch}:${COPILOT_SETUP_STEPS_FILE}`])).toBe(copilotSetupStepsYaml(SETUP_INPUT));
    expect(f.git(['show', `${p.branch}:.github/CODEOWNERS`])).toBe(CODEOWNERS_TEXT);
    expect(f.remoteFile(p.branch, COPILOT_HOOKS_FILE)).toBeNull();
    // The commit message is the description, so gh pr create --fill and the compare page start from it.
    expect(f.git(['log', '-1', '--format=%B', p.branch])).toContain(copilotRulesetJson().trimEnd());
    expect(p.guidance).toBe(copilotRepoGuidance(GUIDANCE));
    const note = copilotCloudNote(r, 'github.com/acme/app');
    expect(note).toContain(`git push origin ${p.branch}`);
    expect(note).toContain(p.branch);
    // A second apply finds the branch it made.
    expect(w.apply(p)).toMatchObject({ state: 'branch', branch: p.branch });
  });

  it('gh installed but not signed in: the same, with how to sign it in', () => {
    const f = setup();
    f.env.FAKE_GH_SIGNED_IN = '0';
    const p = planOf(f);
    expect(p.gh).toBe('signed-out');
    const r = copilotCloudWriter(f.deps()).apply(p);
    expect(r).toMatchObject({ state: 'branch', why: 'gh is not signed in to github.com (gh auth login --hostname github.com)' });
    expect(f.ghCalls().some((c) => c.startsWith('ARGS pr '))).toBe(false);
    // ... and with no --code-owner there is no owner to name: nothing is made.
    expect(copilotCloudWriter(f.deps()).plan(f.input({ owners: null }))).toMatchObject({ state: 'skipped', reason: 'no-owners' });
  });
});

describe('what the default branch already has', () => {
  it('an existing CODEOWNERS keeps its lines and gets ours at the end; after the merge nothing is made', () => {
    const f = setup();
    writeFileSync(path.join(f.work, 'CODEOWNERS'), '* @acme/devs\n/src/ @acme/core\n');
    f.git(['add', 'CODEOWNERS']);
    f.git(['commit', '-q', '-m', 'owners']);
    f.git(['push', '-q', 'origin', 'main']);
    const p = planOf(f);
    const lines = copilotCodeownersLines({ owners: OWNERS, codeownersPath: 'CODEOWNERS' });
    expect(p.files[2]!.path).toBe('CODEOWNERS');
    expect(p.files[2]!.after).toBe(`* @acme/devs\n/src/ @acme/core\n\n${lines.join('\n')}\n`);
    expect(lines).toContain(`/CODEOWNERS ${OWNERS[0]}`);
    const r = copilotCloudWriter(f.deps()).apply(p);
    expect(r.state).toBe('opened');
    // Merge it (the remote's main moves to the branch), then run again: nothing to do.
    f.git(['--git-dir', f.remote, 'update-ref', 'refs/heads/main', p.branch], f.root);
    const after = planOf(f);
    expect(after.changed).toBe(false);
    expect(copilotCloudWriter(f.deps()).apply(after)).toEqual({ state: 'unchanged', base: 'main' });
    expect(copilotCloudNote({ state: 'unchanged', base: 'main' }, 'github.com/acme/app')).toContain('already on main');
  });

  it('other owners on a re-run replace our block, not add a second one', () => {
    const one = mergeCodeowners('* @acme/devs\n', copilotCodeownersLines({ owners: ['@acme/a'] }));
    const two = mergeCodeowners(one, copilotCodeownersLines({ owners: ['@acme/b'] }));
    expect(two).toBe(`* @acme/devs\n\n${copilotCodeownersLines({ owners: ['@acme/b'] }).join('\n')}\n`);
    expect(mergeCodeowners(two, copilotCodeownersLines({ owners: ['@acme/b'] }))).toBe(two);
    // CRLF files stay CRLF.
    expect(mergeCodeowners('* @acme/devs\r\n', copilotCodeownersLines({ owners: ['@acme/b'] }))).toBe(`* @acme/devs\r\n\r\n${copilotCodeownersLines({ owners: ['@acme/b'] }).join('\r\n')}\r\n`);
  });

  it('a repository\'s own setup steps are replaced, and the plan and the description say so', () => {
    const f = setup();
    mkdirSync(path.join(f.work, '.github', 'workflows'), { recursive: true });
    writeFileSync(path.join(f.work, COPILOT_SETUP_STEPS_FILE), 'jobs:\n  copilot-setup-steps:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm ci\n');
    f.git(['add', COPILOT_SETUP_STEPS_FILE]);
    f.git(['commit', '-q', '-m', 'setup']);
    f.git(['push', '-q', 'origin', 'main']);
    const p = planOf(f);
    expect(p.files[1]!.before).toContain('npm ci');
    expect(p.files[1]!.diff).toContain('-      - run: npm ci');
    expect(p.notes.join('\n')).toContain('replaces the repository\'s own .github/workflows/copilot-setup-steps.yml');
    expect(p.body).toContain('replaces the repository\'s own');
  });
});

describe('skipped, with why, before anything is made', () => {
  it('a remote that is not GitHub, no remote, or no repository', () => {
    const gitlab = setup({ remoteUrl: 'https://gitlab.example.test/acme/app.git' });
    expect(copilotCloudWriter(gitlab.deps()).plan(gitlab.input())).toMatchObject({ state: 'skipped', reason: 'not-github' });
    rmSync(gitlab.root, { recursive: true, force: true });
    const none = setup({ remoteUrl: null });
    expect(copilotCloudWriter(none.deps()).plan(none.input())).toMatchObject({ state: 'skipped', reason: 'not-github' });
    const outside = path.join(none.root, 'not-a-repo');
    mkdirSync(outside);
    expect(copilotCloudWriter(none.deps({ env: { ...none.env, GIT_CEILING_DIRECTORIES: none.root } })).plan(none.input({ projectDir: outside }))).toMatchObject({ state: 'skipped', reason: 'not-a-repository' });
    expect(copilotCloudWriter(none.deps({ git: null })).plan(none.input())).toMatchObject({ state: 'skipped', reason: 'no-git' });
  });

  it('no verified release manifest on this machine (none saved, or one this build\'s keys refuse): nothing to pin', () => {
    const f = setup({ savedManifest: false });
    const r = copilotCloudWriter(f.deps()).plan(f.input());
    expect(r).toMatchObject({ state: 'skipped', reason: 'no-release' });
    expect((r as { detail: string }).detail).toContain('no verified release manifest');
    rmSync(f.root, { recursive: true, force: true });
    const g = setup();
    // The compiled-in table (empty until the maintainers make the release key) refuses every manifest.
    const refused = copilotCloudWriter(g.deps({ releaseKeys: {} })).plan(g.input());
    expect(refused).toMatchObject({ state: 'skipped', reason: 'no-release' });
    expect((refused as { detail: string }).detail).toContain('unknown-key');
    expect(g.ghCalls()).toEqual([]);
  });

  it('a control plane that is not https', () => {
    const f = setup();
    expect(copilotCloudWriter(f.deps()).plan(f.input({ apiBase: 'http://localhost:8787' }))).toMatchObject({ state: 'skipped', reason: 'not-https' });
  });

  it('an owner that is not one is refused by the template, with its message', () => {
    const f = setup();
    expect(copilotCloudWriter(f.deps()).plan(f.input({ owners: ['not an owner'] }))).toMatchObject({ state: 'failed', step: 'template' });
  });
});

describe('the environment and the remote forms', () => {
  it('git runs with nothing that points it at another repository or index, and no prompt', () => {
    const env = cloudEnv({ PATH: '/usr/bin', GIT_DIR: '/x', GIT_INDEX_FILE: '/y', GIT_WORK_TREE: '/z', HOME: '/h' });
    expect(env).toEqual({ PATH: '/usr/bin', HOME: '/h', GIT_TERMINAL_PROMPT: '0', GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1' });
  });

  it('GitHub remotes: https, scp-like ssh, ssh://, and <name>.ghe.com; nothing else', () => {
    expect(parseGitHubRemote('https://github.com/acme/app.git')).toEqual({ host: 'github.com', owner: 'acme', name: 'app' });
    expect(parseGitHubRemote('https://x-access-token@github.com/acme/app')).toEqual({ host: 'github.com', owner: 'acme', name: 'app' });
    expect(parseGitHubRemote('git@github.com:acme/my.app.git')).toEqual({ host: 'github.com', owner: 'acme', name: 'my.app' });
    expect(parseGitHubRemote('ssh://git@github.com/acme/app.git')).toEqual({ host: 'github.com', owner: 'acme', name: 'app' });
    expect(parseGitHubRemote('https://octo.ghe.com/acme/app.git')).toEqual({ host: 'octo.ghe.com', owner: 'acme', name: 'app' });
    expect(parseGitHubRemote('https://gitlab.com/acme/app.git')).toBeNull();
    expect(parseGitHubRemote('https://github.com.evil.test/acme/app.git')).toBeNull();
    expect(parseGitHubRemote('https://github.com/acme/app/extra')).toBeNull();
    expect(parseGitHubRemote('/srv/git/app.git')).toBeNull();
  });
});
