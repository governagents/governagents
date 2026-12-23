/**
 * What a shell command can prove when it ends well: that tests, a build or a deploy ran, or that the CI checks were
 * looked at, and whether the command hides how it ended. Labels for the claims check (`../claims.ts`), never a decision.
 */
import { normalise, type NormalisedCommand, type NormalisedSegment } from './normalise';
import { parseCommand, type CommandParseResult } from './parse';
import { shellFileTargets } from './paths';

export interface CommandEvidence {
  test: boolean;
  build: boolean;
  ci: boolean;
  deploy: boolean;
  /** `git commit`. */
  commit: boolean;
  /** The files it writes, as far as the command shows, plus `''` for a Git command that changes many. */
  writes: string[];
  /** A pipe, `|| true`, `;` or `&` after the test, build or deploy decides the exit code instead of it. */
  hidden: boolean;
}

const NONE: CommandEvidence = Object.freeze({ test: false, build: false, ci: false, deploy: false, commit: false, writes: [], hidden: false }) as CommandEvidence;

const TEST_PROGRAMS = new Set(['vitest', 'jest', 'mocha', 'ava', 'pytest', 'py.test', 'tox', 'nox', 'rspec', 'phpunit', 'pest', 'ctest', 'gotestsum', 'karma', 'minitest']);
const BUILD_PROGRAMS = new Set(['tsc', 'webpack', 'rollup', 'esbuild', 'tsup', 'xcodebuild', 'msbuild', 'ninja', 'javac', 'gcc', 'g++', 'clang', 'rustc']);
const SCRIPT_RUNNERS = new Set(['npm', 'pnpm', 'yarn', 'bun', 'deno', 'make', 'gmake', 'just', 'task', 'rake', 'composer', 'turbo', 'nx', 'lerna', 'moon', 'poetry', 'pdm', 'uv', 'hatch']);
/** Tools whose own subcommand says what they do. */
const TOOLS: Readonly<Record<string, { test?: RegExp; build?: RegExp; deploy?: RegExp }>> = {
  go: { test: /^test$/, build: /^(?:build|vet)$/ }, cargo: { test: /^(?:test|nextest)$/, build: /^(?:build|check)$/ }, dotnet: { test: /^test$/, build: /^(?:build|publish)$/ },
  mvn: { test: /^(?:test|verify|integration-test)$/, build: /^(?:compile|package|install)$/ }, mvnw: { test: /^(?:test|verify)$/, build: /^(?:compile|package|install)$/ },
  gradle: { test: /(?:^|:)(?:test|check)$/i, build: /(?:^|:)(?:build|assemble)$/i }, gradlew: { test: /(?:^|:)(?:test|check)$/i, build: /(?:^|:)(?:build|assemble)$/i },
  swift: { test: /^test$/, build: /^build$/ }, xcodebuild: { test: /^test(?:-without-building)?$/ }, bazel: { test: /^test$/, build: /^build$/ }, mix: { test: /^test$/, build: /^compile$/ },
  rails: { test: /^(?:test|test:.*)$/ }, playwright: { test: /^test$/ }, cypress: { test: /^run$/ }, next: { build: /^build$/ }, vite: { build: /^build$/ }, docker: { build: /^(?:build|buildx)$/ },
  vercel: { deploy: /^(?:deploy|promote|--prod)$/ }, netlify: { deploy: /^deploy$/ }, fly: { deploy: /^deploy$/ }, flyctl: { deploy: /^deploy$/ }, wrangler: { deploy: /^(?:deploy|publish)$/ },
  firebase: { deploy: /^deploy$/ }, serverless: { deploy: /^deploy$/ }, sls: { deploy: /^deploy$/ }, sam: { deploy: /^deploy$/ }, cdk: { deploy: /^deploy$/ }, eb: { deploy: /^deploy$/ },
  helm: { deploy: /^(?:upgrade|install)$/ }, kubectl: { deploy: /^(?:apply|rollout|set)$/ }, gcloud: { deploy: /^deploy$/ }, railway: { deploy: /^up$/ }, cap: { deploy: /deploy$/ },
};
const SCRIPT = { test: /^(?:test|tests|t|check|spec|e2e|unit|integration)(?:$|[:_-])|[:_-](?:test|tests|e2e|spec)$/i, build: /^(?:build|compile|typecheck|type-check|tsc)(?:$|[:_-])|[:_-](?:build|typecheck)$/i, deploy: /^(?:deploy|release:prod)(?:$|[:_-])|[:_-]deploy$/i };
/** `npm install jest` runs no test. */
const PACKAGE_CHANGE = /^(?:install|i|ci|add|remove|rm|uninstall|update|upgrade|up|link|sync|lock|init|create|publish|why|outdated|audit|info|view)$/;
/** Git commands that change the work tree. */
const GIT_CHANGES = /^(?:apply|am|merge|rebase|pull|revert|cherry-pick|reset|restore|stash|checkout|switch)$/;
/** The same commands when they leave the files as they are: a new branch, unstaging, a look at the stash. */
function gitKeepsFiles(s: NormalisedSegment): boolean {
  const word = s.operands.find((w) => w !== s.subcommand) ?? '';
  if (s.subcommand === 'checkout' || s.subcommand === 'switch') return s.flags.some((f) => ['-b', '-c', '--create', '--orphan'].includes(f)) && s.operands.length <= 1;
  if (s.subcommand === 'reset') return !s.flags.some((f) => ['--hard', '--merge', '--keep'].includes(f));
  if (s.subcommand === 'restore') return s.flags.includes('--staged') && !s.flags.includes('--worktree');
  if (s.subcommand === 'stash') return ['list', 'show', 'drop', 'clear', 'branch'].includes(word);
  if (s.subcommand === 'apply') return s.flags.some((f) => ['--check', '--stat', '--numstat', '--summary'].includes(f));
  return false;
}
/** Not part of the work: scratch folders and logs. */
const SCRATCH = /^(?:\/dev\/|\/tmp\/|\/private\/tmp\/|\/var\/folders\/|\/private\/var\/folders\/)|\.log$/;

/** The words of a segment that can name a task: its subcommand and its plain words, without options. */
const wordsOf = (s: NormalisedSegment): string[] => [...new Set([s.subcommand, ...s.operands])].filter((w) => w && !w.startsWith('-'));

function kindsOf(s: NormalisedSegment): { test: boolean; build: boolean; ci: boolean; deploy: boolean; commit: boolean } {
  const program = s.program.toLowerCase();
  const words = wordsOf(s);
  const tool = TOOLS[program.replace(/^\.\//, '')];
  const script = SCRIPT_RUNNERS.has(program) && !words.some((w, at) => at === 0 && PACKAGE_CHANGE.test(w));
  const has = (re: RegExp | undefined, list: readonly string[]) => Boolean(re && list.some((w) => re.test(w)));
  const module = /^python[\d.]*$/.test(program) && s.args[0] === '-m' ? s.args[1] ?? '' : '';
  const nodeTest = program === 'node' && s.flags.includes('--test');
  return {
    test: TEST_PROGRAMS.has(program) || TEST_PROGRAMS.has(module) || module === 'unittest' || nodeTest || has(tool?.test, words) || (script && has(SCRIPT.test, words)),
    build: (BUILD_PROGRAMS.has(program) && !has(tool?.test, words)) || has(tool?.build, words) || (script && has(SCRIPT.build, words)),
    deploy: has(tool?.deploy, [...words, ...s.flags]) || (script && has(SCRIPT.deploy, words)),
    ci: program === 'gh' && /^(?:pr\s+checks|run\s+(?:view|watch|list))\b/.test(words.join(' ')),
    commit: program === 'git' && s.subcommand === 'commit',
  };
}

/** Whether what follows segment `i` replaces its exit code. `pipefail` keeps a failure in a pipe visible, `set -e` one before a `;`. */
function hidesEnding(n: NormalisedCommand, i: number, parsed: CommandParseResult): boolean {
  const set = n.segments.filter((s) => s.program === 'set').map((s) => s.args.join(' '));
  const pipefail = set.some((a) => a.includes('pipefail'));
  const stops = set.some((a) => /(?:^|\s)-[a-z]*e/.test(a));
  const seg = n.segments[i]!;
  // A command inside `bash -c "…"`: what surrounds the shell can hide it too.
  if (seg.depth > 0 && parsed.ok && parsed.segments.some((s) => s.background || ['|', '|&', '||', ';', '&'].includes(s.operator))) return true;
  const rest = n.segments.slice(i).filter((s) => s.depth === seg.depth).map((s) => s.origin);
  for (let at = 0; at < rest.length; at += 1) {
    const { operator, background } = rest[at]!;
    if (background || operator === '&') return true;
    const more = at + 1 < rest.length;
    // After `&&` a pipe belongs to a later command, which does not run when this one failed.
    if (operator === '|' || operator === '|&') { if (at === 0 && !pipefail) return true; }
    else if (operator === '||') return more;
    else if (operator === ';') return more && !stops;
    else if (operator === '') return false;
  }
  return false;
}

/** Whether a file is documentation: changing it after the tests ran does not make them old. */
export const isDocsFile = (p: string): boolean => /\.(?:md|mdx|markdown|txt|rst|adoc)$/i.test(p) || /(?:^|[\\/])(?:LICENSE|NOTICE|CODEOWNERS|CHANGELOG|AUTHORS)$/i.test(p);
export const isScratchFile = (p: string): boolean => SCRATCH.test(p);

/** Read one command. Total: a command that does not parse proves nothing. */
export function commandEvidence(command: string | readonly string[]): CommandEvidence {
  try {
    const parsed = parseCommand(command);
    const n = normalise(parsed, { builtinAliases: false });
    const out: CommandEvidence = { ...NONE, writes: [] };
    n.segments.forEach((s, i) => {
      const k = kindsOf(s);
      if (k.test || k.build || k.ci || k.deploy) out.hidden ||= hidesEnding(n, i, parsed);
      out.test ||= k.test; out.build ||= k.build; out.ci ||= k.ci; out.deploy ||= k.deploy; out.commit ||= k.commit;
      if (s.program === 'git' && GIT_CHANGES.test(s.subcommand) && !gitKeepsFiles(s)) out.writes.push('');
    });
    for (const t of shellFileTargets(n, parsed).targets) if ((t.access === 'write' || t.access === 'append') && !SCRATCH.test(t.path)) out.writes.push(t.path);
    return out;
  } catch {
    return { ...NONE, writes: [] };
  }
}
