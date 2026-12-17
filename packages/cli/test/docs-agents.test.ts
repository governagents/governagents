/**
 * `governagents docs agents`: the skill file for Claude
 * Code, Cursor, Codex and Copilot.
 *
 *   - Written for the four runtimes: every runtime asked for reads at least
 *     one written `SKILL.md`, from the directories its documentation names,
 *     with the fewest files (all four in a project: `.claude/skills` and
 *     `.agents/skills`).
 *   - Idempotent: a second run changes nothing; a file it wrote is updated;
 *     a file it did not write is left alone without `--force`; a symlink is
 *     never written through.
 *   - The text: valid frontmatter (`name` is the folder's name, lowercase and
 *     hyphens), the pending-approval line's prefix, `request_created`, the
 *     MCP status method, how to wait and re-run, the change-set approval, and
 *     no approval link or link token.
 *   - The dispatcher runs it (`bin/governagents.ts docs agents`).
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { LEGACY_PENDING_APPROVAL_PREFIX, PENDING_APPROVAL_PREFIX, PENDING_APPROVAL_STATUS_METHOD, REQUEST_CREATED_STATUS } from '@governagents/connectors/hooks';
import { AGENT_RUNTIMES, AGENT_SKILL_NAME, agentSkillText, docsAgentsMain, parseRuntimes, SKILL_DIRECTORIES, SKILL_MARKER, skillTargets, writeAgentSkills, type AgentRuntime } from '../src/docs/agents';

const dirs: string[] = [];
const fresh = () => { const d = mkdtempSync(path.join(tmpdir(), 'sy-docs-agents-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

/** Every skills directory a runtime reads, resolved under `base`. */
const readsFrom = (runtime: AgentRuntime, scope: 'project' | 'user', base: string) => SKILL_DIRECTORIES[runtime][scope].map((d) => path.join(base, d.replace(/^~\//, ''), AGENT_SKILL_NAME, 'SKILL.md'));

describe('where the skill goes', () => {
  it('the fewest directories that reach every runtime; each runtime reads one of them', () => {
    expect(skillTargets(AGENT_RUNTIMES, 'project')).toEqual([
      { directory: '.claude/skills', readBy: ['claude-code', 'cursor', 'copilot'] },
      { directory: '.agents/skills', readBy: ['cursor', 'codex', 'copilot'] },
    ]);
    expect(skillTargets(['cursor'], 'project')).toEqual([{ directory: '.cursor/skills', readBy: ['cursor'] }]);
    expect(skillTargets(['copilot'], 'project')).toEqual([{ directory: '.github/skills', readBy: ['copilot'] }]);
    expect(skillTargets(['codex'], 'project')).toEqual([{ directory: '.agents/skills', readBy: ['codex'] }]);
    expect(skillTargets(['cursor', 'copilot'], 'project')).toEqual([{ directory: '.agents/skills', readBy: ['cursor', 'copilot'] }]);
    expect(skillTargets(AGENT_RUNTIMES, 'user')).toEqual([
      { directory: '~/.agents/skills', readBy: ['cursor', 'codex', 'copilot'] },
      { directory: '~/.claude/skills', readBy: ['claude-code', 'cursor'] },
    ]);
    // every subset reaches every runtime in it
    for (let mask = 1; mask < 1 << AGENT_RUNTIMES.length; mask++) {
      const subset = AGENT_RUNTIMES.filter((_, i) => mask & (1 << i));
      for (const scope of ['project', 'user'] as const) {
        const targets = skillTargets(subset, scope);
        for (const r of subset) expect({ r, scope, reached: targets.some((t) => SKILL_DIRECTORIES[r][scope].includes(t.directory)) }).toEqual({ r, scope, reached: true });
      }
    }
  });

  it('parseRuntimes: a list, all, or null for an unknown name', () => {
    expect(parseRuntimes(null)).toEqual([...AGENT_RUNTIMES]);
    expect(parseRuntimes('all')).toEqual([...AGENT_RUNTIMES]);
    expect(parseRuntimes('codex,claude-code')).toEqual(['claude-code', 'codex']);
    expect(parseRuntimes('windsurf')).toBeNull();
    expect(parseRuntimes(',')).toBeNull();
  });
});

describe('files written for the four runtimes, idempotent', () => {
  it('a project: every runtime reads a SKILL.md; a second run leaves them alone', () => {
    const repo = fresh();
    const first = writeAgentSkills({ projectDir: repo });
    expect(first.map((r) => [path.relative(repo, r.file), r.state])).toEqual([
      [`.claude/skills/${AGENT_SKILL_NAME}/SKILL.md`, 'created'],
      [`.agents/skills/${AGENT_SKILL_NAME}/SKILL.md`, 'created'],
    ]);
    for (const runtime of AGENT_RUNTIMES) {
      const found = readsFrom(runtime, 'project', repo).filter((f) => existsSync(f));
      expect({ runtime, found: found.length > 0 }).toEqual({ runtime, found: true });
      for (const f of found) expect(readFileSync(f, 'utf8')).toBe(agentSkillText());
    }
    const again = writeAgentSkills({ projectDir: repo });
    expect(again.map((r) => r.state)).toEqual(['unchanged', 'unchanged']);
    // no temporary file is left behind
    for (const r of again) expect(readFileSync(r.file, 'utf8')).toBe(agentSkillText());
    expect(spawnSync('find', [repo, '-name', '*.tmp']).stdout.toString()).toBe('');
  });

  it('the user scope writes under the home directory; --dry-run writes nothing', () => {
    const home = fresh();
    const dry = writeAgentSkills({ scope: 'user', homeDir: home, dryRun: true });
    expect(dry.map((r) => r.state)).toEqual(['created', 'created']);
    expect(dry.every((r) => !existsSync(r.file))).toBe(true);
    const done = writeAgentSkills({ scope: 'user', homeDir: home });
    expect(done.map((r) => path.relative(home, r.file))).toEqual([`.agents/skills/${AGENT_SKILL_NAME}/SKILL.md`, `.claude/skills/${AGENT_SKILL_NAME}/SKILL.md`]);
    for (const runtime of AGENT_RUNTIMES) expect(readsFrom(runtime, 'user', home).some((f) => existsSync(f))).toBe(true);
  });

  it('a file it wrote is updated; a file it did not write is skipped unless --force', () => {
    const repo = fresh();
    const [claude] = writeAgentSkills({ projectDir: repo, runtimes: ['claude-code'] });
    writeFileSync(claude!.file, `${agentSkillText()}\nan older version\n`);
    expect(writeAgentSkills({ projectDir: repo, runtimes: ['claude-code'] })[0]!.state).toBe('updated');
    expect(readFileSync(claude!.file, 'utf8')).toBe(agentSkillText());
    writeFileSync(claude!.file, '---\nname: swayantra-approvals\ndescription: our own\n---\nhand-written\n');
    const kept = writeAgentSkills({ projectDir: repo, runtimes: ['claude-code'] })[0]!;
    expect(kept).toMatchObject({ state: 'skipped', reason: expect.stringContaining('--force') });
    expect(readFileSync(claude!.file, 'utf8')).toContain('hand-written');
    expect(writeAgentSkills({ projectDir: repo, runtimes: ['claude-code'], force: true })[0]!.state).toBe('updated');
    expect(readFileSync(claude!.file, 'utf8')).toBe(agentSkillText());
  });

  it('never writes through a symbolic link', () => {
    const repo = fresh();
    const elsewhere = fresh();
    mkdirSync(path.join(repo, '.claude'), { recursive: true });
    symlinkSync(elsewhere, path.join(repo, '.claude', 'skills'));
    const [r] = writeAgentSkills({ projectDir: repo, runtimes: ['claude-code'] });
    expect(r).toMatchObject({ state: 'skipped', reason: expect.stringContaining('symbolic link') });
    expect(existsSync(path.join(elsewhere, AGENT_SKILL_NAME))).toBe(false);
    const repo2 = fresh();
    mkdirSync(path.join(repo2, '.agents', 'skills', AGENT_SKILL_NAME), { recursive: true });
    symlinkSync(path.join(elsewhere, 'target.md'), path.join(repo2, '.agents', 'skills', AGENT_SKILL_NAME, 'SKILL.md'));
    expect(writeAgentSkills({ projectDir: repo2, runtimes: ['codex'] })[0]!.state).toBe('skipped');
    expect(existsSync(path.join(elsewhere, 'target.md'))).toBe(false);
  });
});

describe('the text', () => {
  const text = agentSkillText();

  it('frontmatter first: the name is the folder name (lowercase letters, digits, hyphens) and a description', () => {
    const m = /^---\nname: ([^\n]+)\ndescription: ([^\n]+)\n---\n/.exec(text);
    expect(m).not.toBeNull();
    expect(m![1]).toBe(AGENT_SKILL_NAME);
    expect(m![1]).toMatch(/^[a-z0-9-]+$/);
    expect(m![2]!.length).toBeLessThan(1_024);
    expect(text).toContain(SKILL_MARKER);
  });

  it('explains a deny, a pending approval (the line), the MCP result, a change-set approval, and to wait and re-run the exact command', () => {
    for (const want of [`${PENDING_APPROVAL_PREFIX} id=<approval id> status_url=<url> channels=`, `\`${REQUEST_CREATED_STATUS}\``, `\`${PENDING_APPROVAL_STATUS_METHOD}\``, 'run exactly the same command again', 'Do not rewrite the command', 'change-set approval', 'A deny']) expect(text).toContain(want);
    expect(text).not.toContain('syal_');
    expect(text).not.toContain('/approve/');
  });

  it('teaches the line as it is now and as an older version writes it', () => {
    expect(PENDING_APPROVAL_PREFIX).toBe('governagents: pending_approval');
    expect(text).toContain(`\`${LEGACY_PENDING_APPROVAL_PREFIX}\``);
    const description = /^---\nname: [^\n]+\ndescription: ([^\n]+)\n/.exec(text)![1]!;
    for (const prefix of [PENDING_APPROVAL_PREFIX, LEGACY_PENDING_APPROVAL_PREFIX]) expect(description).toContain(`"${prefix}"`);
  });
});

describe('the command', () => {
  it('docsAgentsMain: writes, reports, exits 0; a skipped file exits 1; bad flags exit 1', () => {
    const repo = fresh();
    const out: string[] = [];
    const err: string[] = [];
    const io = { out: (l: string) => out.push(l), err: (l: string) => err.push(l) };
    expect(docsAgentsMain(['--dir', repo], io)).toBe(0);
    expect(out.join('\n')).toContain('read by Claude Code, Grok Build (Cursor), GitHub Copilot');
    expect(docsAgentsMain(['--dir', repo, '--json'], io)).toBe(0);
    expect(JSON.parse(out.at(-1)!).results.map((r: { state: string }) => r.state)).toEqual(['unchanged', 'unchanged']);
    writeFileSync(path.join(repo, '.agents', 'skills', AGENT_SKILL_NAME, 'SKILL.md'), 'mine');
    expect(docsAgentsMain(['--dir', repo], io)).toBe(1);
    for (const bad of [['--runtime', 'windsurf'], ['--scope', 'system'], ['--frobnicate'], ['--runtime'], ['--scope', 'user', '--dir', repo]]) expect(docsAgentsMain(bad, io)).toBe(1);
  });

  it('the dispatcher runs `governagents docs agents`', () => {
    const repo = fresh();
    const bin = path.join(import.meta.dir, '..', 'bin', 'governagents.ts');
    const r = spawnSync(process.execPath, [bin, 'docs', 'agents', '--runtime', 'cursor', '--dir', repo], { encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(`.cursor/skills/${AGENT_SKILL_NAME}/SKILL.md`);
    expect(readFileSync(path.join(repo, '.cursor', 'skills', AGENT_SKILL_NAME, 'SKILL.md'), 'utf8')).toBe(agentSkillText());
  });
});
