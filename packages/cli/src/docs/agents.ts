/**
 * `governagents docs agents` ("An agent skill
 * file"): writes a short skill that tells a coding agent what a Govern Agents
 * deny, a pending approval and a change-set approval mean, and how to wait
 * and re-run the exact command. Every runtime reads the same Agent Skills layout: a folder named after the
 * skill holding `SKILL.md`, which starts with YAML frontmatter carrying
 * `name` (lowercase letters, digits and hyphens, the folder's name) and
 * `description`. Where each one looks, from its documentation (read
 * 2026-10-16; `SKILL_DIRECTORIES` keeps the sources):
 *
 *   Claude Code  `.claude/skills/`, and `~/.claude/skills/` for the user;
 *   Cursor       `.cursor/skills/` and `.agents/skills/` (and, for
 *                compatibility, `.claude/skills/` and `.codex/skills/`), the
 *                same under `~`;
 *   Codex        `.agents/skills/` (from the working directory up to the
 *                repository root), and `~/.agents/skills/`;
 *   Copilot      `.github/skills/`, `.claude/skills/` and `.agents/skills/`,
 *                and `~/.copilot/skills/` or `~/.agents/skills/`.
 *
 * Several runtimes read the same directory, so the skill is written to the
 * fewest directories that reach every runtime asked for (`skillTargets`):
 * all four in a project is `.claude/skills/` (Claude Code, Cursor, Copilot)
 * plus `.agents/skills/` (Codex, Cursor, Copilot). Cursor and Copilot then
 * see the same skill twice, with identical text; no single directory reaches
 * both Claude Code and Codex.
 *
 * Idempotent: an identical file is left alone; a file this command wrote
 * (it carries `SKILL_MARKER`) is brought up to date; any other file at that
 * path is left alone unless `force`. A symlink is never written through. The
 * file is written to a temporary name beside it and renamed into place.
 *
 * Loaded by the dispatcher with `import()` inside its own branch, never on
 * the hook's start-up path. No network, no database.
 */
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import * as path from 'node:path';
import { LEGACY_PENDING_APPROVAL_PREFIX, PENDING_APPROVAL_PREFIX, PENDING_APPROVAL_STATUS_METHOD, REQUEST_CREATED_STATUS } from '@governagents/connectors/hooks';

/** The skill's name: its folder and its frontmatter `name`. */
export const AGENT_SKILL_NAME = 'governagents-approvals';
/** The line that marks a file this command wrote, so a re-run may update it. */
export const SKILL_MARKER = '<!-- governagents-skill v1: written by `governagents docs agents`; run it again to update this file. -->';
/** The marker before the rename (in a `swayantra-approvals` folder): a file that carries it is ours too. */
export const LEGACY_SKILL_MARKER = '<!-- swayantra-skill v1: written by `swayantra docs agents`; run it again to update this file. -->';

export const AGENT_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot'] as const;
export type AgentRuntime = (typeof AGENT_RUNTIMES)[number];
export const RUNTIME_LABELS: Readonly<Record<AgentRuntime, string>> = Object.freeze({ 'claude-code': 'Claude Code', cursor: 'Grok Build (Cursor)', codex: 'ChatGPT (Codex)', copilot: 'GitHub Copilot' });

export type SkillScope = 'project' | 'user';

/** Where each runtime reads skills, its own directory first; `~/` is the user's home. Sources read 2026-10-16. */
export const SKILL_DIRECTORIES: Readonly<Record<AgentRuntime, { project: readonly string[]; user: readonly string[]; source: string }>> = Object.freeze({
  'claude-code': { project: ['.claude/skills'], user: ['~/.claude/skills'], source: 'https://code.claude.com/docs/en/skills (read 2026-10-16)' },
  cursor: {
    project: ['.cursor/skills', '.agents/skills', '.claude/skills', '.codex/skills'],
    user: ['~/.cursor/skills', '~/.agents/skills', '~/.claude/skills', '~/.codex/skills'],
    source: 'https://cursor.com/docs/context/skills (read 2026-10-16)',
  },
  codex: { project: ['.agents/skills'], user: ['~/.agents/skills'], source: 'https://learn.chatgpt.com/docs/build-skills (read 2026-10-16; developers.openai.com/codex/skills redirects there)' },
  copilot: {
    project: ['.github/skills', '.claude/skills', '.agents/skills'],
    user: ['~/.copilot/skills', '~/.agents/skills'],
    source: 'https://docs.github.com/en/copilot/concepts/agents/about-agent-skills (read 2026-10-16)',
  },
});

export interface SkillTarget {
  /** The skills directory, as `SKILL_DIRECTORIES` names it (`.claude/skills`, `~/.agents/skills`). */
  directory: string;
  /** The runtimes asked for that read it, in `AGENT_RUNTIMES` order. */
  readBy: AgentRuntime[];
}

/**
 * The fewest skills directories that reach every runtime in `runtimes`:
 * repeatedly the directory read by the most runtimes not reached yet, ties
 * going to the earliest such runtime's own order. Deterministic.
 */
export function skillTargets(runtimes: readonly AgentRuntime[], scope: SkillScope): SkillTarget[] {
  const wanted = AGENT_RUNTIMES.filter((r) => runtimes.includes(r));
  const reads = (r: AgentRuntime, dir: string) => SKILL_DIRECTORIES[r][scope].includes(dir);
  const chosen: string[] = [];
  let left = [...wanted];
  while (left.length > 0) {
    let pick = SKILL_DIRECTORIES[left[0]!][scope][0]!;
    let most = 0;
    // Runtimes in order, each one's directories in its own order: the first directory with the most readers wins.
    for (const r of left) {
      for (const dir of SKILL_DIRECTORIES[r][scope]) {
        const covers = left.filter((x) => reads(x, dir)).length;
        if (covers > most) { most = covers; pick = dir; }
      }
    }
    chosen.push(pick);
    const reached = pick;
    left = left.filter((r) => !reads(r, reached));
  }
  return chosen.map((directory) => ({ directory, readBy: wanted.filter((r) => reads(r, directory)) }));
}

/** The skill file's text: the same for every runtime, so a runtime that finds it twice reads the same words. */
export function agentSkillText(): string {
  return `---
name: ${AGENT_SKILL_NAME}
description: What a Govern Agents deny, a pending approval, a change-set approval, a safer alternative and a task scope mean, and how to wait and re-run the exact command. Use when a tool call is denied with a reason that starts with "Govern Agents", "governagents", "swayantra", "${PENDING_APPROVAL_PREFIX}" or "${LEGACY_PENDING_APPROVAL_PREFIX}", or when an MCP tool result has status "${REQUEST_CREATED_STATUS}".
---
${SKILL_MARKER}

# Govern Agents approvals

Govern Agents checks the tool calls in this session against the team's policy. Some calls need a person's approval: a person decides, never the agent, and changing the command does not get around the policy.

## A pending approval

When a call needs approval, the hook holds it while people are asked (in Slack, Microsoft Teams, Telegram, by email or on a phone), and the call continues by itself once someone approves it. If the wait ends first, the call is denied, and the reason's first line is:

\`\`\`
${PENDING_APPROVAL_PREFIX} id=<approval id> status_url=<url> channels=<where people were asked> expires=<when the request expires>
\`\`\`

An older version writes \`${LEGACY_PENDING_APPROVAL_PREFIX}\` at the start instead. It means the same.

This means the call did not run and the approval is still pending. Then:

1. Do not rewrite the command to get around it: no other flags, no wrapper (\`sh -c\`, \`bash -c\`, \`env\`, \`xargs\`), no script file, no split into smaller steps. Only the identical command matches the approval, and a rewritten one is gated again and recorded.
2. Tell the user that the call is waiting for approval: give the approval id, where people were asked (\`channels\`) and when the request expires (\`expires\`). Carry on with work that does not depend on the call, or wait.
3. Once it is approved, run exactly the same command again, from the same directory. It runs once: an approval is used by one run and is valid only for a short time after it is approved.
4. After \`expires\`, re-running the command asks again.

The status URL is for the Govern Agents hook and the \`governagents mcp\` bridge, which sign their requests. A browser cannot open it and you do not need to: the hook checks it for you.

## Trying a held change on a copy

When the held call is a Terraform change, a Postgres migration or a Kubernetes apply, you can try it on a disposable copy while it waits, so the approver sees what it does before deciding. Use the approval id from the pending line and run, from the same directory:

- Terraform: \`governagents copy terraform --approval <approval id> [--dir <dir>]\` (a plan only; it sends resource addresses and actions)
- A Postgres migration: \`governagents copy postgres --approval <approval id> -- <the migration command>\` (the command runs against a disposable copy of the database)
- Kubernetes manifests: \`governagents copy kubernetes --approval <approval id> --source <credential source> -f <file>\` (a server-side dry run; Secrets are left out)

This never runs the real change and never approves it: the approver sees the result on the change-review card and still decides. The copy must be of the held change (a Postgres copy for a held migration, a Terraform plan for a held Terraform change), one copy of an approval runs at a time, and Govern Agents' policy may hold or refuse a copy like any other call. \`unavailable\` means no copy could be made; it is not a pass. Do not change the command to make the copy pass. If the command says this machine has an agent per runtime, add \`--runtime <runtime>\` with the runtime you run in.

## MCP tools

A governed MCP tool call that needs approval returns an error result whose \`structuredContent.status\` is \`${REQUEST_CREATED_STATUS}\`, with \`approvalId\`, \`statusUrl\`, \`channels\` and \`expiresAt\`, and the same first line in its text. A client signed in with a token reads the status with the MCP method \`${PENDING_APPROVAL_STATUS_METHOD}\` and the approval id. The rule is the same: once it is approved, make the identical call again, with the same arguments.

## A change-set approval

An approver can approve a set of changes for a limited time, 30 minutes by default: then the commands it names (the tests or the build, for example) run without asking again, as long as the files they are bound to stay unchanged. Changing a bound file, adding a file, or another target or branch ends it, and the next run asks again. It never covers critical risks, production targets, sending secrets over the network, or commands it does not name.

## A safer alternative

When a call is held or denied, the reason may end with a line that starts \`Safer alternative\`: a dry run, a preview, the same action against staging, or a narrower delete (moving the files to \`.swayantra-trash/\` in the workspace). Govern Agents already checked that variant against the same policy, and it is allowed now. You may run that exact command on your own and carry on, for example to see what a change would do before asking for the real one. It is checked again like any other call, so changing it makes it an ordinary command that may be held. It does not run the held command: if the user still needs the original, it waits for its approval as above.

## A task scope

A session can be bound to a GitHub issue or pull request: its repository, its branch and the environments it may touch. A call outside them (another repository, another branch, a production target the task does not include) waits for an approver, with a reason that names the task. Stay on the task's branch, and ask the user before working outside it. Credentials issued for the task stop working when the pull request is merged or closed.

## Permanent deletion

Deleting data for good (dropping a database or table, deleting a bucket, a repository, a Kubernetes namespace or cloud resources, destroying infrastructure) waits for a person's approval by default; some teams require two. Data under a legal hold can never be deleted: that deny is final. When a team allows a deletion to run on its own, the reason may say \`Govern Agents safety net: back up first\`: take that backup or trash step before you delete.

## A deny

A reason that says a call was denied by policy, or that its approval was rejected, is final for that command: do not retry it or work around it. Tell the user the reason and ask how to proceed.
`;
}

export type SkillWriteState = 'created' | 'updated' | 'unchanged' | 'skipped';

export interface SkillWriteResult {
  directory: string;
  file: string;
  readBy: AgentRuntime[];
  state: SkillWriteState;
  /** Why a file was skipped. */
  reason?: string;
}

export interface WriteAgentSkillsOptions {
  runtimes?: readonly AgentRuntime[];
  scope?: SkillScope;
  /** The repository root for `project` (default: the working directory). */
  projectDir?: string;
  /** The home directory for `user` (default: the OS account's home). */
  homeDir?: string;
  /** Replace a file at the skill's path that this command did not write. */
  force?: boolean;
  /** Report what would happen; write nothing. */
  dryRun?: boolean;
}

/** The OS account's home from the account database, else `os.homedir()`. */
function accountHome(): string {
  try {
    const h = userInfo().homedir;
    if (h) return h;
  } catch { /* no account entry */ }
  return homedir();
}

function isSymlink(p: string): boolean {
  try { return lstatSync(p).isSymbolicLink(); } catch { return false; }
}

/** Write the skill for `runtimes` (all four by default) into `scope`'s directories. Never throws for a file it skips; it says why. */
export function writeAgentSkills(opts: WriteAgentSkillsOptions = {}): SkillWriteResult[] {
  const scope = opts.scope ?? 'project';
  const base = scope === 'project' ? path.resolve(opts.projectDir ?? process.cwd()) : path.resolve(opts.homeDir ?? accountHome());
  const text = agentSkillText();
  const out: SkillWriteResult[] = [];
  for (const target of skillTargets(opts.runtimes ?? AGENT_RUNTIMES, scope)) {
    const relative = target.directory.replace(/^~\//, '');
    const skillDir = path.join(base, relative, AGENT_SKILL_NAME);
    const file = path.join(skillDir, 'SKILL.md');
    const result = (state: SkillWriteState, reason?: string): SkillWriteResult => ({ directory: target.directory, file, readBy: target.readBy, state, ...(reason ? { reason } : {}) });
    // Never write through a symlink: not the skills directory, the skill's folder or the file.
    const linked = [path.join(base, relative.split('/')[0]!), path.join(base, relative), skillDir, file].find(isSymlink);
    if (linked) { out.push(result('skipped', `${linked} is a symbolic link`)); continue; }
    let existing: string | null = null;
    if (existsSync(file)) {
      try { existing = readFileSync(file, 'utf8'); } catch (err) { out.push(result('skipped', `cannot read it: ${(err as Error).message}`)); continue; }
    }
    if (existing === text) { out.push(result('unchanged')); continue; }
    if (existing !== null && !existing.includes(SKILL_MARKER) && !existing.includes(LEGACY_SKILL_MARKER) && !opts.force) { out.push(result('skipped', 'a file this command did not write is there (use --force to replace it)')); continue; }
    const state: SkillWriteState = existing === null ? 'created' : 'updated';
    if (opts.dryRun) { out.push(result(state)); continue; }
    try {
      mkdirSync(skillDir, { recursive: true });
      const tmp = path.join(skillDir, `.SKILL.md.${process.pid}.${Date.now()}.tmp`);
      try {
        writeFileSync(tmp, text, { mode: 0o644, flag: 'wx' });
        renameSync(tmp, file);
      } finally {
        rmSync(tmp, { force: true });
      }
      out.push(result(state));
    } catch (err) {
      out.push(result('skipped', `cannot write it: ${(err as Error).message}`));
    }
  }
  return out;
}

/** The runtimes a `--runtime` value names (comma-separated, or `all`); null when one is unknown. */
export function parseRuntimes(value: string | null): AgentRuntime[] | null {
  if (value === null || value === '' || value === 'all') return [...AGENT_RUNTIMES];
  const names = value.split(',').map((s) => s.trim()).filter(Boolean);
  if (names.length === 0 || !names.every((n) => (AGENT_RUNTIMES as readonly string[]).includes(n))) return null;
  return AGENT_RUNTIMES.filter((r) => names.includes(r));
}

const USAGE = `governagents docs agents [--runtime claude-code,cursor,codex,copilot] [--scope project|user] [--dir <repo>] [--dry-run] [--force] [--json]

Writes the Govern Agents skill (${AGENT_SKILL_NAME}/SKILL.md) that tells coding agents what a deny, a pending approval and a change-set approval mean, and how to wait and re-run the exact command.`;

/** The `docs agents` command: parse, write, report. Returns the exit code. */
export function docsAgentsMain(args: readonly string[], io: { out: (line: string) => void; err: (line: string) => void } = { out: (l) => process.stdout.write(`${l}\n`), err: (l) => process.stderr.write(`${l}\n`) }): number {
  const value = (name: string): string | null => { const i = args.indexOf(`--${name}`); return i >= 0 && args[i + 1] !== undefined && !args[i + 1]!.startsWith('--') ? args[i + 1]! : null; };
  const known = new Set(['--runtime', '--scope', '--dir', '--dry-run', '--force', '--json', '--help']);
  const valued = new Set(['--runtime', '--scope', '--dir']);
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (!known.has(a)) { io.err(`governagents docs agents: unknown argument ${JSON.stringify(a)}\n\n${USAGE}`); return 1; }
    if (valued.has(a)) { if (value(a.slice(2)) === null) { io.err(`governagents docs agents: ${a} needs a value\n\n${USAGE}`); return 1; } i += 1; }
  }
  if (args.includes('--help')) { io.out(USAGE); return 0; }
  const runtimes = parseRuntimes(value('runtime'));
  if (!runtimes) { io.err(`governagents docs agents: --runtime takes ${AGENT_RUNTIMES.join(', ')} (comma-separated) or all`); return 1; }
  const scope = value('scope') ?? 'project';
  if (scope !== 'project' && scope !== 'user') { io.err('governagents docs agents: --scope is project or user'); return 1; }
  if (scope === 'user' && value('dir') !== null) { io.err('governagents docs agents: --dir applies to --scope project only'); return 1; }
  const results = writeAgentSkills({ runtimes, scope, projectDir: value('dir') ?? undefined, force: args.includes('--force'), dryRun: args.includes('--dry-run') });
  if (args.includes('--json')) io.out(JSON.stringify({ skill: AGENT_SKILL_NAME, scope, dryRun: args.includes('--dry-run'), results }, null, 2));
  else for (const r of results) io.out(`${args.includes('--dry-run') && (r.state === 'created' || r.state === 'updated') ? `would be ${r.state}` : r.state.padEnd(9)} ${r.file} (read by ${r.readBy.map((x) => RUNTIME_LABELS[x]).join(', ')})${r.reason ? `: ${r.reason}` : ''}`);
  return results.some((r) => r.state === 'skipped') ? 1 : 0;
}
