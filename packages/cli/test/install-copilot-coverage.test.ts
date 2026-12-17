/**
 * `governagents install --managed` and the workspace's Copilot coverage opt-in (the `POST /fleet/enroll`
 * answer's `vscode.copilotCoverage`, the block), against a temporary machine root and a stub control plane:
 *
 *   - off (or not known): no Copilot managed-settings file after install, and the summary says why;
 *   - on: the file is written root-owned at 0644 with the floor keys, the Copilot CLI lines print every effect of
 *     `VSCODE_COVERAGE_EFFECTS.copilotCoverage`, and `allowedMcpServers` is there only with controlled MCP;
 *   - a repeat run that enrolls nothing keeps the option it was last given (and prints the effects again); a later
 *     enrolling run that answers off takes the file we created out;
 *   - with VS Code absent the file is still written, for Copilot CLI alone;
 *   - nothing names a tier for VS Code on the Agent Host.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { VSCODE_COVERAGE_EFFECTS } from '@governagents/connectors';
import { compileNativeFloor } from '@governagents/policy/floors';
import { installMain, type InstallDeps, type InstallSummary } from '../src/commands/install';
import { VSCODE_COVERAGE_STATE_PATH } from '../src/managed/vscode';
import { PLATFORM_TABLES } from '../src/platform/index';
import type { VscodePresence } from '../src/writers/managed/index';
import { GID, UID, managedMachine, noExec, rootFs, type ManagedMachine } from './writers/managed/helpers';

const ORIGIN = 'https://app.example.test';
const MACHINE_ID = '7a1e0000-0000-4000-8000-0000000000aa';
const TOKEN = mintSwyToken('fleet');
const SETTINGS = '/etc/github-copilot/managed-settings.json';
const RULES = compileNativeFloor('copilot').rules.map((r) => r.rule);
const MCP_URL = `${ORIGIN}/t/acme/mcp`;
const FOUND: VscodePresence = { installed: true, version: '1.142.0', found: ['/usr/bin/code'], notes: [] };
const NOT_FOUND: VscodePresence = { installed: false, version: null, found: [], notes: [] };
const RUNTIME_INDEX: Record<string, number> = { 'claude-code': 0, cursor: 1, codex: 2, 'copilot-cli': 3, 'copilot-vscode': 4 };
const BASE = ['--managed', '--url', ORIGIN, '--tenant', 'acme', '--json'];

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); m.write('/src/swayantra', 'BINARY-v1\n', 0o755); });
afterEach(() => m.cleanup());

/** A stub control plane whose enroll answer carries `vscode` (or none, `vscode: null`). */
function stubServer(vscode: () => Record<string, unknown> | null) {
  const enrolls: unknown[] = [];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      enrolls.push(body);
      const v = vscode();
      return json(201, {
        machine: { id: MACHINE_ID, hostname: 'mdm-linux-1', installMode: 'managed', created: true },
        osUser: body.osUser,
        agents: body.runtimes.map((r: { runtime: string }) => { const i = RUNTIME_INDEX[r.runtime]; return { runtime: r.runtime, id: `50000000-0000-4000-8000-0000000${body.osUser === 'dev' ? '00' : '01'}00${i}`, slug: `${r.runtime}-${body.osUser}`, keyId: `60000000-0000-4000-8000-0000000${body.osUser === 'dev' ? '00' : '01'}00${i}`, ownerUserId: null, created: true, keyAdded: true }; }),
        seat: { id: 'seat-1', kind: 'fleet', overCap: false, created: true },
        tenant: { slug: 'acme' },
        apiBase: ORIGIN,
        fleetToken: { id: 'ft-1', usesLeft: 9 },
        ...(v ? { vscode: v } : {}),
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
  return { fetch: fetchImpl, enrolls };
}

function deps(server: ReturnType<typeof stubServer>, out: string[], presence: VscodePresence): Partial<InstallDeps> {
  return {
    out: (l) => out.push(l),
    err: (l) => out.push(`ERR ${l}`),
    root: m.root,
    euid: 0,
    platform: 'linux',
    table: () => PLATFORM_TABLES.linux,
    fs: rootFs(),
    exec: noExec,
    fetch: server.fetch,
    sourceBinary: m.sys('/src/swayantra'),
    accounts: { platform: 'linux', readFile: (f) => (f === '/etc/passwd' ? `root:x:0:0:root:/root:/bin/sh\ndev:x:${UID}:${GID}:Dev:/home/dev:/bin/sh\nops:x:${UID}:${GID}:Ops:/home/ops:/bin/sh\n` : ''), run: () => null, consoleUid: () => null },
    readOwned: () => null,
    hostname: 'mdm-linux-1',
    arch: 'x64',
    now: () => new Date('2026-10-19T10:00:00.000Z'),
    detectVscode: () => presence,
    buildVersion: () => '0.1.0',
  };
}

const block = (o: { copilotCoverage?: boolean; controlledMcp?: boolean }) => ({ managedHooksOnly: false, controlledMcp: o.controlledMcp ?? false, ...(o.copilotCoverage === undefined ? {} : { copilotCoverage: o.copilotCoverage }), mcpUrl: MCP_URL });
const summaryOf = (out: string[]) => JSON.parse(out.at(-1)!) as InstallSummary;
const copilotNotes = (s: InstallSummary) => s.runtimes.find((r) => r.runtime === 'copilot-cli')!.notes.join('\n');

describe('governagents install --managed: the Copilot coverage opt-in', () => {
  it('off: no managed-settings file, and the Copilot CLI lines say it is written only for a workspace that opted in', async () => {
    const server = stubServer(() => block({ copilotCoverage: false }));
    const out: string[] = [];
    expect(await installMain([...BASE, '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(0);
    const s = summaryOf(out);
    expect(m.exists(SETTINGS)).toBe(false);
    expect(s.copilotCoverage).toEqual({ on: false, known: true, receivedAt: '2026-10-19T10:00:00.000Z' });
    expect(copilotNotes(s)).toContain('written only for a tenant that opted into Copilot coverage');
    expect(copilotNotes(s)).not.toContain('effect: ');
    // An answer from before this feature (no copilotCoverage key) is off too.
    const older = stubServer(() => block({}));
    const m2 = m;
    m = managedMachine();
    try {
      m.write('/src/swayantra', 'BINARY-v1\n', 0o755);
      const out2: string[] = [];
      expect(await installMain([...BASE, '--user', 'dev', '--fleet-token', TOKEN], deps(older, out2, FOUND))).toBe(0);
      expect(m.exists(SETTINGS)).toBe(false);
    } finally { m.cleanup(); m = m2; }
  });

  it('not known (no vscode block, nothing kept): off, and the summary says why', async () => {
    const server = stubServer(() => null);
    const out: string[] = [];
    expect(await installMain([...BASE, '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, NOT_FOUND))).toBe(0);
    const s = summaryOf(out);
    expect(m.exists(SETTINGS)).toBe(false);
    expect(s.copilotCoverage).toEqual({ on: false, known: false, receivedAt: null });
    expect(s.notes.join('\n')).toContain('Copilot coverage option is not known on this run');
  });

  it('on: the file is written with the floor, the effects are printed every run, and a repeat run keeps the option', async () => {
    const server = stubServer(() => block({ copilotCoverage: true }));
    const out: string[] = [];
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(0);
    expect(JSON.parse(m.read(SETTINGS))).toEqual({ permissions: { disableBypassPermissionsMode: 'disable', deny: RULES } });
    expect(m.mode(SETTINGS)).toBe(0o644);
    const text = out.join('\n');
    for (const e of VSCODE_COVERAGE_EFFECTS.copilotCoverage.effects) expect(text).toContain(`effect: ${e}`);
    expect(text).toContain('VS Code 1.142.0 is on this machine');
    // Nothing names a tier for VS Code on the Agent Host.
    expect(text.split('\n').filter((l) => l.includes('Agent Host')).join('\n')).not.toMatch(/\bT[1-5]\b/);
    expect(JSON.parse(m.read(VSCODE_COVERAGE_STATE_PATH))).toMatchObject({ copilotCoverage: true });

    // A repeat run enrolls nothing, keeps the option it was last given, and prints the effects again.
    const again: string[] = [];
    expect(await installMain([...BASE, '--user', 'dev'], deps(server, again, FOUND))).toBe(0);
    expect(server.enrolls).toHaveLength(1);
    const s = summaryOf(again);
    expect(s.copilotCoverage).toEqual({ on: true, known: true, receivedAt: '2026-10-19T10:00:00.000Z' });
    expect(s.runtimes.find((r) => r.runtime === 'copilot-cli')).toMatchObject({ status: 'unchanged' });
    for (const e of VSCODE_COVERAGE_EFFECTS.copilotCoverage.effects) expect(copilotNotes(s)).toContain(`effect: ${e}`);
    expect(m.exists(SETTINGS)).toBe(true);
  });

  it('with controlled MCP as well: allowedMcpServers names the gateway and the bridge; a later enrolling run that answers off takes the file out', async () => {
    let answer = block({ copilotCoverage: true, controlledMcp: true });
    const server = stubServer(() => answer);
    const out: string[] = [];
    expect(await installMain([...BASE, '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(0);
    const doc = JSON.parse(m.read(SETTINGS));
    expect(doc.allowedMcpServers[0]).toEqual({ serverUrl: MCP_URL });
    expect(doc.allowedMcpServers.slice(1).map((e: { serverCommand: string[] }) => e.serverCommand.slice(4, 6))).toEqual([['--runtime', 'copilot-vscode'], ['--runtime', 'copilot-cli']]);
    // The workspace opts out; the next run that enrolls an account brings the answer, and the file we created goes.
    answer = block({ copilotCoverage: false, controlledMcp: true });
    const later: string[] = [];
    expect(await installMain([...BASE, '--user', 'ops'], deps(server, later, FOUND))).toBe(0);
    expect(server.enrolls).toHaveLength(2);
    expect(m.exists(SETTINGS)).toBe(false);
    expect(summaryOf(later).copilotCoverage).toMatchObject({ on: false, known: true });
  });

  it('VS Code not installed: the file is still written, for Copilot CLI alone', async () => {
    const server = stubServer(() => block({ copilotCoverage: true }));
    const out: string[] = [];
    expect(await installMain([...BASE, '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, NOT_FOUND))).toBe(0);
    expect(m.exists(SETTINGS)).toBe(true);
    expect(copilotNotes(summaryOf(out))).toContain('VS Code is not installed on this machine: the file serves Copilot CLI alone');
  });
});
