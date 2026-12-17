/**
 * What the hook reports about its run (`swayantra_run` in the signed body;
 * the server's `parseRunReport` in packages/tenant/src/unattended-runs.ts, which keeps the same vocabulary).
 *
 * Two sources, both labels only (never an input to a decision, never part of the request hash; the server strips the
 * field before the adapter sees the payload):
 *
 *   - `--run-label <label>` on the hook command (`person`, `schedule`, `message`, `ci`, `cloud`): an admin's word for a
 *     machine or runner whose runs are started a known way (a scheduled job on a server, a chat bot, a CI runner).
 *   - The runtime's and the CI system's own variables, when the hook can see them. Under the documented
 *     `/usr/bin/env -i` registration it sees none (`HOOK_COMMAND_PREFIX` in ./main.ts says why), so these are read
 *     only where an admin passes them explicitly after `-i`, the way the Linux display variables are passed
 *     (docs/dev/unattended-runs.md lists the names), or, opted into with `governagents init --run-info`, from the
 *     hook command's `--run-env` word (`RUN_ENV_PASS`). Only a fixed vocabulary leaves the machine: a known entrypoint
 *     name, a CI system's name and its trigger word, and yes/no facts. Never a value, a token or a person's login.
 *
 * This file imports nothing: it is part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */

/** The signed body's field (`WIRE_RUN_FIELD` in packages/mcp-gateway/src/hook-local.ts). */
export const WIRE_RUN_FIELD = 'swayantra_run';

/** The labels `--run-label` accepts (`RUN_LABELS` on the server). */
export const HOOK_RUN_LABELS = ['person', 'schedule', 'message', 'ci', 'cloud'] as const;
export type HookRunLabel = (typeof HOOK_RUN_LABELS)[number];

export function isHookRunLabel(v: unknown): v is HookRunLabel {
  return typeof v === 'string' && (HOOK_RUN_LABELS as readonly string[]).includes(v);
}

/** Claude Code's launch surfaces (`CLAUDE_CODE_ENTRYPOINT`); any other value is not sent (`RUN_ENTRYPOINTS`). */
const ENTRYPOINTS = new Set(['cli', 'sdk-cli', 'sdk-ts', 'sdk-py', 'claude-vscode', 'claude-desktop', 'claude-desktop-3p', 'claude-in-slack', 'remote', 'remote_desktop', 'remote_mobile', 'claude-code-github-action']);
const TRIGGER = /^[a-z][a-z_]{0,63}$/;

type Env = Readonly<Record<string, string | undefined>>;

/**
 * The default hook command stays as it is;
 * `governagents init --run-info` adds one word after `--timeout`, `--run-env "NAME=$NAME,…"`, which the shell running
 * the hook command expands. `value`: a fixed word the report reads (an entrypoint name, `true`, a trigger word).
 * `set`: the shell passes `1` when the variable is set (`${NAME:+1}`), so a URL, a path or an id never leaves it.
 * Left out on purpose: `COPILOT_AGENT_PROMPT` (the prompt itself) and `GITHUB_COPILOT_GIT_TOKEN` (a token).
 */
export const RUN_ENV_PASS: ReadonlyArray<{ name: string; form: 'value' | 'set' }> = Object.freeze([
  { name: 'CLAUDE_CODE_ENTRYPOINT', form: 'value' }, { name: 'CLAUDE_CODE_REMOTE', form: 'value' },
  { name: 'CODEX_INTERNAL_ORIGINATOR_OVERRIDE', form: 'value' }, { name: 'DEVIN_PROJECT_DIR', form: 'set' },
  { name: 'GITHUB_ACTIONS', form: 'value' }, { name: 'GITHUB_EVENT_NAME', form: 'value' },
  { name: 'GITLAB_CI', form: 'value' }, { name: 'CI_PIPELINE_SOURCE', form: 'value' },
  { name: 'BUILDKITE', form: 'value' }, { name: 'BUILDKITE_SOURCE', form: 'value' }, { name: 'CIRCLECI', form: 'value' },
  { name: 'JENKINS_URL', form: 'set' }, { name: 'BUILD_ID', form: 'set' }, { name: 'CI', form: 'value' },
  { name: 'CODEX_CI', form: 'set' }, { name: 'CURSOR_AGENT', form: 'set' }, { name: 'CODEX_THREAD_ID', form: 'set' },
] as const);

/** The words `--run-info` appends to a POSIX hook command, exactly as written (not shell-quoted again). */
export function runEnvWords(): string[] {
  return ['--run-env', `"${RUN_ENV_PASS.map((p) => (p.form === 'value' ? `${p.name}=$${p.name}` : `${p.name}=\${${p.name}:+1}`)).join(',')}"`];
}

/** Whether a hook command already carries the `--run-info` words (the writers keep them on a later `init`). */
export function hasRunEnvWords(command: unknown): boolean {
  return typeof command === 'string' && command.includes(' --run-env ');
}

const PASSED = new Set(RUN_ENV_PASS.map((p) => p.name));

/**
 * The variables in a `--run-env` word, as the shell expanded it. Names outside `RUN_ENV_PASS`, empty values, values
 * the shell did not expand (a runtime that runs the command without a shell leaves `$NAME` as written) and values past
 * 128 characters are dropped. Pure and total.
 */
export function parseRunEnvWord(word: string): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    for (const piece of word.split(',')) {
      const eq = piece.indexOf('=');
      if (eq <= 0) continue;
      const name = piece.slice(0, eq);
      const value = piece.slice(eq + 1);
      if (!PASSED.has(name) || value === '' || value.startsWith('$') || value.length > 128) continue;
      out[name] = value;
    }
  } catch { /* nothing read */ }
  return out;
}

/** Every variable `runReportFor` reads, and no other (docs/dev/unattended-runs.md lists them for admins). */
export const RUN_REPORT_ENV_NAMES = [
  'CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_CODE_REMOTE', 'COPILOT_AGENT_PROMPT', 'GITHUB_COPILOT_GIT_TOKEN', 'CODEX_INTERNAL_ORIGINATOR_OVERRIDE', 'DEVIN_PROJECT_DIR',
  'GITHUB_ACTIONS', 'GITHUB_EVENT_NAME', 'GITLAB_CI', 'CI_PIPELINE_SOURCE', 'BUILDKITE', 'BUILDKITE_SOURCE', 'CIRCLECI', 'JENKINS_URL', 'BUILD_ID', 'CI',
  'CODEX_CI', 'CURSOR_AGENT', 'CODEX_THREAD_ID',
] as const;

const set = (env: Env, name: string): boolean => typeof env[name] === 'string' && env[name] !== '';
const trigger = (v: string | undefined): string | null => (typeof v === 'string' && TRIGGER.test(v) ? v : null);

/** The CI system and its trigger, from the CI system's own variables (`CODEX_CI` and an agent's own `CI=1` are not CI). */
function ciOf(env: Env): { ci: string; ciEvent?: string } | null {
  if (env.GITHUB_ACTIONS === 'true') { const e = trigger(env.GITHUB_EVENT_NAME); return { ci: 'github', ...(e ? { ciEvent: e } : {}) }; }
  if (env.GITLAB_CI === 'true') { const e = trigger(env.CI_PIPELINE_SOURCE); return { ci: 'gitlab', ...(e ? { ciEvent: e } : {}) }; }
  if (env.BUILDKITE === 'true') { const e = trigger(env.BUILDKITE_SOURCE); return { ci: 'buildkite', ...(e ? { ciEvent: e } : {}) }; }
  if (env.CIRCLECI === 'true') return { ci: 'circleci' };
  if (set(env, 'JENKINS_URL') && set(env, 'BUILD_ID')) return { ci: 'jenkins' };
  // A bare CI flag counts only when no coding agent set it for its own shells (Codex's CODEX_CI, Cursor's CURSOR_AGENT).
  if ((env.CI === 'true' || env.CI === '1') && !set(env, 'CODEX_CI') && !set(env, 'CURSOR_AGENT') && !set(env, 'CODEX_THREAD_ID')) return { ci: 'other' };
  return null;
}

/**
 * The run report for this call, or null when there is nothing to say. Pure and total: it reads only the names below
 * from `env` (the hook's own environment) and never throws.
 */
export function runReportFor(env: Env, label: HookRunLabel | null | undefined): Record<string, unknown> | null {
  const out: Record<string, unknown> = {};
  try {
    if (isHookRunLabel(label)) out.label = label;
    const entrypoint = env.CLAUDE_CODE_ENTRYPOINT;
    if (typeof entrypoint === 'string' && ENTRYPOINTS.has(entrypoint)) out.entrypoint = entrypoint;
    if (env.CLAUDE_CODE_REMOTE === 'true') out.remote = true;
    if (set(env, 'COPILOT_AGENT_PROMPT') || set(env, 'GITHUB_COPILOT_GIT_TOKEN')) out.copilotAgent = true;
    if (env.CODEX_INTERNAL_ORIGINATOR_OVERRIDE === 'codex_github_action') out.codexAction = true;
    if (set(env, 'DEVIN_PROJECT_DIR')) out.devin = true;
    const ci = ciOf(env);
    if (ci) Object.assign(out, ci);
  } catch {
    // A label never changes the answer: with anything unreadable, the report is what was read so far.
  }
  return Object.keys(out).length ? out : null;
}

/** The context to send with the run report added (or left out when there is none). */
export function withRunReport(context: Record<string, unknown>, report: Record<string, unknown> | null): Record<string, unknown> {
  if (!report) return context;
  return { ...context, [WIRE_RUN_FIELD]: report };
}
