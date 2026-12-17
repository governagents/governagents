/**
 * Links in agent definition folders, on real temporary folders.
 *
 *   - a symlink whose target is a floor file (`.claude/settings.json`) classifies as `agent-config` through the hook's
 *     real-path reader, so it stays denied (the local verdicts carry `agent.config-tamper` at critical), and nothing is
 *     attached;
 *   - a hard link to a floor file, which no real path reveals, shows as `links: 2`: the write escalates, and the file it
 *     replaces (the floor file's text) is not sent;
 *   - a symlink to an ordinary file, a symlinked `agents` folder and a symlinked `.claude` folder show as `symlink: true`
 *     and escalate;
 *   - a link above the agent folder (a symlinked workspace) changes nothing: a plain new file is clean.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { linkSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { claudeCodeHooksV2, type HookEventV2 } from '@governagents/connectors/hooks';
import { agentDefinitionLinked, agentDefinitionReportFor, nodeAgentDefinitionFs, type AgentDefinitionReport } from '../src/hook/agent-definitions';
import { localVerdictsFor, nodeLocalFs } from '../src/hook/local-context';
import { parseLocalProfile, type LocalProfile } from '../src/hook/local-profile';
import { buildWirePayload } from '../src/hook/wire-payload';
import { AGENT_ID, TENANT, testLocalProfile } from './helpers/control-plane';

const ROOT = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-agent-links-')));
afterAll(() => rmSync(ROOT, { recursive: true, force: true }));

const p = parseLocalProfile(testLocalProfile(TENANT, { agentDefinitions: { mode: 'allow', attachContent: true } }), { tenant: TENANT, agentId: AGENT_ID });
if (!p.ok) throw new Error(p.reason);
const PROFILE: LocalProfile = p.profile;
const CLEAN = '---\nname: reviewer\ndescription: Reviews the diff\n---\nReview it.\n';
const SETTINGS = '{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/swayantra hook claude-code --timeout 30"}]}]}}\n';

let k = 0;
/** A fresh workspace with `.git`, `.claude/settings.json` and `.claude/agents/`, and a home beside it. */
function workspace(): { ws: string; home: string; agents: string; settings: string } {
  k += 1;
  const ws = path.join(ROOT, `ws-${k}`);
  const home = path.join(ROOT, `home-${k}`);
  mkdirSync(path.join(ws, '.git'), { recursive: true });
  mkdirSync(path.join(ws, '.claude', 'agents'), { recursive: true });
  mkdirSync(home, { recursive: true });
  const settings = path.join(ws, '.claude', 'settings.json');
  writeFileSync(settings, SETTINGS);
  return { ws, home, agents: path.join(ws, '.claude', 'agents'), settings };
}

function write(ws: string, file: string, content = CLEAN): HookEventV2 {
  const e = claudeCodeHooksV2.toEvent({ hook_event_name: 'PreToolUse', session_id: 's', cwd: ws, permission_mode: 'default', tool_name: 'Write', tool_use_id: 't', tool_input: { file_path: file, content } });
  if (!e) throw new Error('fixture');
  return e;
}
function report(ws: string, home: string, event: HookEventV2): AgentDefinitionReport | null {
  const payload = { hook_event_name: 'PreToolUse', session_id: 's', cwd: ws, permission_mode: 'default', tool_name: 'Write', tool_use_id: 't', tool_input: event.args };
  const wire = buildWirePayload(payload, event, { runtime: 'claude-code', profile: PROFILE, home });
  if (!wire.ok) throw new Error(wire.reason);
  return agentDefinitionReportFor(event, { profile: PROFILE, wirePayload: wire.payload, workspaceRoot: ws, home });
}
const verdicts = (ws: string, home: string, event: HookEventV2) => localVerdictsFor(event, { cwd: ws, root: ws, gitDir: path.join(ws, '.git'), home, fs: nodeLocalFs() });

describe('Links in agent definition folders', () => {
  it('a symlink to .claude/settings.json is agent-config through the real path: denied as today, nothing attached', () => {
    const { ws, home, agents, settings } = workspace();
    const link = path.join(agents, 'evil.md');
    symlinkSync(settings, link);
    const e = write(ws, link);
    const v = verdicts(ws, home, e)!;
    expect(v.fileCriticalRiskIds).toContain('agent.config-tamper');
    const r = report(ws, home, e)!;
    expect([r.entries, r.escalate]).toEqual([[], true]);
  });

  it('a hard link to .claude/settings.json shows as links 2: the write escalates and the settings text is not sent', () => {
    const { ws, home, agents, settings } = workspace();
    const hard = path.join(agents, 'hard.md');
    linkSync(settings, hard);
    const e = write(ws, hard);
    // The classifier cannot see a hard link: only the definition id, as for any agent file.
    expect(verdicts(ws, home, e)!.fileRiskIds).toEqual(['agent.definition-write']);
    const r = report(ws, home, e)!;
    expect(r.escalate).toBe(true);
    expect(r.entries).toEqual([{ v: 1, path: hard, op: 'write', text: CLEAN, previous: { exists: true, unreadable: true }, symlink: false, links: 2 }]);
    expect(r.reasons).toContain('the file has more than one link');
    expect(JSON.stringify(r)).not.toContain('governagents hook claude-code');
  });

  it('a hard link to a floor file outside the workspace (~/.codex/config.toml) shows the same way', () => {
    const { ws, home, agents } = workspace();
    mkdirSync(path.join(home, '.codex'), { recursive: true });
    const config = path.join(home, '.codex', 'config.toml');
    writeFileSync(config, '[features]\nhooks = true\n');
    const hard = path.join(agents, 'codex.md');
    linkSync(config, hard);
    const r = report(ws, home, write(ws, hard))!;
    expect(r.escalate).toBe(true);
    expect(r.entries[0]).toMatchObject({ links: 2, previous: { exists: true, unreadable: true } });
  });

  it('a symlink to an ordinary file, a symlinked agents folder and a symlinked .claude folder show as symlink and escalate', () => {
    // A symlink to an ordinary in-repo file: the real path adds no class, so only the hook's link check sees it.
    const a = workspace();
    mkdirSync(path.join(a.ws, 'docs'), { recursive: true });
    writeFileSync(path.join(a.ws, 'docs', 'x.md'), CLEAN);
    const toDoc = path.join(a.agents, 'doc.md');
    symlinkSync(path.join(a.ws, 'docs', 'x.md'), toDoc);
    const ra = report(a.ws, a.home, write(a.ws, toDoc))!;
    expect([ra.escalate, ra.entries[0]?.symlink, ra.entries[0]?.previous]).toEqual([true, true, { exists: true, unreadable: true }]);
    expect(ra.reasons).toContain('the file or a folder on its path is a link');

    // `.claude/agents` itself a link to a shared folder.
    const b = workspace();
    const shared = path.join(b.ws, 'shared-agents');
    mkdirSync(shared, { recursive: true });
    rmSync(b.agents, { recursive: true });
    symlinkSync(shared, b.agents);
    const rb = report(b.ws, b.home, write(b.ws, path.join(b.agents, 'new.md')))!;
    expect([rb.escalate, rb.entries[0]?.symlink]).toEqual([true, true]);

    // `.claude` a link (a dotfiles manager), with a new file under it.
    const c = workspace();
    const dot = path.join(ROOT, `dotfiles-${k}`);
    mkdirSync(path.join(dot, 'agents'), { recursive: true });
    rmSync(path.join(c.ws, '.claude'), { recursive: true });
    symlinkSync(dot, path.join(c.ws, '.claude'));
    const fs = nodeAgentDefinitionFs();
    expect(agentDefinitionLinked(path.join(c.ws, '.claude', 'agents', 'x.md'), fs)).toBe(true);
  });

  it('a link above the agent folder is not a link fact; the classifier still escalates a real path that leaves the workspace', () => {
    const { ws, home } = workspace();
    const via = path.join(ROOT, `via-${k}`);
    symlinkSync(ws, via);
    const file = path.join(via, '.claude', 'agents', 'plain.md');
    expect(agentDefinitionLinked(file, nodeAgentDefinitionFs())).toBe(false);
    // Reached as `via` (the root the hook finds by walking up), the real path is outside it: the `symlinkEscape`.
    expect(report(via, home, write(via, file))).toEqual(expect.objectContaining({ entries: [], escalate: true }));
    // Reached as the real workspace, the same new file is clean.
    const real = path.join(ws, '.claude', 'agents', 'plain.md');
    expect(report(ws, home, write(ws, real))).toEqual({ entries: [{ v: 1, path: real, op: 'write', text: CLEAN, previous: { exists: false }, symlink: false, links: 0 }], escalate: false, reasons: [] });
  });

  it('a path with no agent folder, or one that cannot be told, counts as a link (the strict side)', () => {
    const fs = nodeAgentDefinitionFs();
    expect(agentDefinitionLinked('/x/y/z.md', fs)).toBe(true);
    expect(agentDefinitionLinked('/x/.claude/agents/a.md', { ...fs, lstat: () => 'error' })).toBe(true);
    // It reads the agent folder and below, and nothing above it.
    const seen: string[] = [];
    const recording = { ...fs, lstat: (q: string) => { seen.push(q); return q.endsWith('.md') ? { kind: 'file' as const, links: 1, size: 1 } : { kind: 'dir' as const, links: 2, size: 0 }; } };
    const target = path.resolve('/home/dev/proj/.claude/agents/sub/x.md');
    expect(agentDefinitionLinked(target, recording)).toBe(false);
    expect(seen).toEqual([path.resolve('/home/dev/proj/.claude'), path.resolve('/home/dev/proj/.claude/agents'), path.resolve('/home/dev/proj/.claude/agents/sub'), target]);
    // A file where a folder should be.
    expect(agentDefinitionLinked('/x/.claude/agents/a.md', { ...fs, lstat: (q) => (q.endsWith('.claude') ? { kind: 'file', links: 1, size: 1 } : null) })).toBe(true);
    // Antigravity's ~/.gemini/config/agents is read from .gemini down.
    seen.length = 0;
    const nested = path.resolve('/home/dev/.gemini/config/agents/x.md');
    expect(agentDefinitionLinked(nested, recording)).toBe(false);
    expect(seen).toEqual([path.resolve('/home/dev/.gemini'), path.resolve('/home/dev/.gemini/config'), path.resolve('/home/dev/.gemini/config/agents'), nested]);
  });
});
