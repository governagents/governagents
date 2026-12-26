import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CAPABILITIES, CAPABILITY_RUNTIMES, capabilitiesFor, capabilityRuntimes, compareRuntimeVersions, documentedDifferences, ideCapabilitiesFor, validateCapabilities, type CapabilitiesFile } from '../src/index';

const PKG = join(import.meta.dir, '..');
const raw = JSON.parse(readFileSync(join(PKG, 'src', 'capabilities.json'), 'utf8')) as CapabilitiesFile;
const clone = (): any => JSON.parse(JSON.stringify(raw));
const firstVersion = (r: any, runtime: string) => r.runtimes[runtime].versions[Object.keys(r.runtimes[runtime].versions)[0]!];
const errorsOf = (v: unknown) => { const r = validateCapabilities(v); return r.ok ? [] : r.errors; };

describe('capabilities.json', () => {
  it('matches the type', () => {
    expect(errorsOf(raw)).toEqual([]);
    expect(CAPABILITIES).toEqual(raw);
  });

  it('has all four runtimes (Claude Code, Cursor, Codex, and Copilot CLI, VS Code agent mode and cloud agent), and every runtime present has at least one version', () => {
    // The first half of the exit criterion "capabilities.json exists for all four runtimes"
    expect(capabilityRuntimes()).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent']);
    expect([...CAPABILITY_RUNTIMES]).toEqual(capabilityRuntimes());
    for (const [runtime, rc] of Object.entries(raw.runtimes)) {
      expect(CAPABILITY_RUNTIMES).toContain(runtime as never);
      expect(Object.keys(rc!.versions).length).toBeGreaterThan(0);
    }
  });

  it('every referenced fixture exists', () => {
    for (const rc of Object.values(raw.runtimes)) for (const entry of Object.values(rc!.versions)) for (const paths of Object.values(entry.payloads)) for (const p of paths) expect(existsSync(join(PKG, p))).toBe(true);
  });

  it('records no value without its version, OS and date, and no unverified value without a reason', () => {
    for (const rc of Object.values(raw.runtimes)) for (const entry of Object.values(rc!.versions)) {
      const all = [entry.unknownOutputKeys, ...Object.values(entry.hookTimeout), ...Object.values(entry.blocking.nonInteractive), ...Object.values(entry.blocking.interactive), ...Object.values(entry.outputRewrite).flatMap((f) => Object.values(f))];
      for (const o of all) {
        expect(o.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        if (o.value === 'unverified' || o.value === 'n/a') expect(o.reason!.length).toBeGreaterThan(0);
        else expect(o.os).not.toBeNull();
      }
    }
  });
});

describe('the interactive fields', () => {
  it('are observed or unverified with a reason, and none still waits on the TUI driver', () => {
    for (const runtime of ['claude-code', 'cursor'] as const) for (const entry of Object.values(raw.runtimes[runtime]!.versions)) {
      for (const o of Object.values(entry.blocking.interactive)) {
        if (o.value === 'unverified') expect(o.reason).not.toContain('TUI driver, 0.4a.2');
        else expect(o.measuredBy).toBeTruthy();
      }
    }
  });
});

describe('the IDE section', () => {
  const obs = { value: 'blocks', os: 'linux', date: '2026-10-20', measuredBy: '0.4a.2' };
  const ide = { versions: { '2.0.43': { blocking: { interactive: { deny: obs, ask: obs, exit2: { value: 'unverified', os: null, date: '2026-10-20', reason: 'not run' } } }, results: 'packages/agent-harness/results/cursor/ide-2.0.43.json' } } };

  it('validates and resolves by IDE version, never a neighbour\'s', () => {
    const r = clone();
    r.runtimes.cursor.ide = ide;
    expect(errorsOf(r)).toEqual([]);
    expect(ideCapabilitiesFor('cursor', undefined, r)).toMatchObject({ runtime: 'cursor', ideVersion: '2.0.43', blocking: { interactive: { deny: { value: 'blocks' } } } });
    expect(ideCapabilitiesFor('cursor', '2.0.44', r)).toBeUndefined();
    expect(ideCapabilitiesFor('claude-code', undefined, r)).toBeUndefined();
    // the CLI's record is untouched by the IDE's
    expect(capabilitiesFor('cursor', undefined, r)!.version).toBe(capabilitiesFor('cursor')!.version);
  });

  it('rejects a broken IDE entry', () => {
    const r = clone();
    r.runtimes.cursor.ide = { versions: { a: 'x', b: { blocking: {}, results: 'elsewhere.json', notes: [1] }, c: { blocking: { interactive: { deny: { value: 'blocks', os: 'linux', date: '2026-10-20' }, ask: obs, exit2: obs } }, results: 'packages/agent-harness/results/claude-code/x.json' } } };
    const errs = errorsOf(r).join('\n');
    for (const want of ['ide.versions.a must be an object', 'ide.versions.b.blocking.interactive must be an object', 'ide.versions.b.results must be packages/agent-harness/results/', 'ide.versions.b.notes must be a list of strings', 'ide.versions.c.blocking.interactive.deny.measuredBy is required', 'ide.versions.c.results is filed under another runtime']) expect(errs).toContain(want);
    const s = clone();
    s.runtimes.cursor.ide = { versions: 3 };
    expect(errorsOf(s)).toEqual(['runtimes.cursor.ide.versions must be an object']);
  });
});

describe('capabilitiesFor', () => {
  it('returns the exact version, or the newest one, and never a neighbour\'s values', () => {
    const latest = capabilitiesFor('claude-code')!;
    expect(latest.runtime).toBe('claude-code');
    expect(capabilitiesFor('claude-code', latest.version)).toEqual(latest);
    expect(capabilitiesFor('claude-code', '0.0.1')).toBeUndefined();
    expect(capabilitiesFor('codex', undefined, { ...raw, runtimes: {} })).toBeUndefined();
    const entry = firstVersion(clone(), 'cursor');
    const two = { ...raw, runtimes: { cursor: { versions: { '2026.10.2-bbbbbbb': entry, '2026.9.30-aaaaaaa': entry } } } } as CapabilitiesFile;
    expect(capabilitiesFor('cursor', undefined, two)!.version).toBe('2026.10.2-bbbbbbb');
    expect(capabilitiesFor('cursor', undefined, { ...raw, runtimes: { cursor: { versions: {} } } })).toBeUndefined();
  });

  it('orders versions numerically per segment', () => {
    expect(compareRuntimeVersions('2.1.299', '2.1.295')).toBe(1);
    expect(compareRuntimeVersions('2.1.9', '2.1.10')).toBe(-1);
    expect(compareRuntimeVersions('2.1', '2.1.0')).toBe(-1);
    expect(compareRuntimeVersions('2.1.0', '2.1')).toBe(1);
    expect(compareRuntimeVersions('2026.10.14-0f9edde', '2026.10.2-ffffff0')).toBe(1);
    expect(compareRuntimeVersions('1.0.0-b', '1.0.0-a')).toBe(1);
    expect(compareRuntimeVersions('1.0.0-a', '1.0.0-b')).toBe(-1);
    expect(compareRuntimeVersions('1.2.3', '1.2.3')).toBe(0);
  });
});

describe('validateCapabilities', () => {
  it('rejects a record that is not one', () => {
    expect(errorsOf(null)).toEqual(['the record must be an object']);
    expect(errorsOf({ format: 2, description: 1, runtimes: [] })).toEqual(['format must be 1', 'description must be a string', 'runtimes must be an object']);
    expect(errorsOf({ ...raw, runtimes: { vim: { versions: {} } } })).toEqual(['runtimes.vim is not a known runtime']);
    expect(errorsOf({ ...raw, runtimes: { codex: {} } })).toEqual(['runtimes.codex.versions must be an object']);
    expect(errorsOf({ ...raw, runtimes: { codex: { versions: {} } } })).toEqual(['runtimes.codex has no version']);
    expect(errorsOf({ ...raw, runtimes: { codex: { versions: { '1': 'x' } } } })).toEqual(['runtimes.codex.versions.1 must be an object']);
  });

  it('rejects bad values, missing reasons, missing OS and bad dates', () => {
    const r = clone();
    const e = firstVersion(r, 'claude-code');
    e.blocking.nonInteractive.deny = { value: 'maybe', os: 'linux', date: '2026-10-14' };
    e.blocking.nonInteractive.ask = { value: 'unverified', os: null, date: '2026-10-14' };
    e.blocking.nonInteractive.exit2 = { value: 'blocks', os: null, date: 'today' };
    e.unknownOutputKeys = { value: 'proceeds', os: 'beos', date: '2026-10-14', note: 3 };
    e.hookTimeout.defaultSeconds = { value: -1, os: 'linux', date: '2026-10-14', bound: 'roughly' };
    e.hookTimeout.maximumSeconds = 'x';
    e.hookTimeout.onTimeout = 'x';
    const errs = errorsOf(r);
    const wanted = [
      'nonInteractive.deny.value must be one of blocks, proceeds, n/a, unverified',
      'nonInteractive.ask.reason is required when the value is unverified',
      'nonInteractive.exit2.date must be YYYY-MM-DD',
      'nonInteractive.exit2.os must name the OS an observed value was recorded on',
      'unknownOutputKeys.os must be one of linux, darwin, windows or null',
      'unknownOutputKeys.note must be a string',
      'defaultSeconds.value must be a number of seconds, n/a or unverified',
      'defaultSeconds.bound must be exact or at-least',
      'maximumSeconds must be an observation object',
      'onTimeout must be an observation object',
    ];
    for (const want of wanted) expect({ want, found: errs.some((x) => x.endsWith(want)) }).toEqual({ want, found: true });
  });

  it('rejects broken sections, payload paths filed elsewhere, and failure modes without measuredBy', () => {
    const r = clone();
    const e = firstVersion(r, 'cursor');
    e.payloads = { beforeShellExecution: ['test/fixtures/claude-code/2.1.299/a-1.json', '../x.json'], other: 'nope' };
    e.failureModes = { user: { 'beforeShellExecution:shell@linux': { crash: { value: 'blocks', os: 'linux', date: '2026-10-14' }, explode: { value: 'unverified', os: null, date: '2026-10-14', reason: 'r' } }, stop: 'x', 'beforeMCPExecution:mcp@darwin': { crash: { value: 'blocks', os: 'linux', date: '2026-10-14', measuredBy: '0.8a' } } }, project: 'x', admin: {} };
    e.notes = [1];
    e.outputRewrite.file = 'x';
    e.blocking.interactive = 'x';
    const errs = errorsOf(r).join('\n');
    for (const want of ['is filed under another runtime or version', '../x.json is not test/fixtures/', 'payloads.other must be a list of fixture paths', 'failureModes.admin is not an install mode', 'failureModes.project must be an object', 'failureModes.user.stop must be an object', 'failureModes.user.stop is not an <event>:<kind>@<os> key', 'failureModes.user.beforeShellExecution:shell@linux.crash.measuredBy is required', 'failureModes.user.beforeShellExecution:shell@linux.explode is not a failure mode', 'beforeMCPExecution:mcp@darwin.crash was observed on linux, not darwin: a result from one OS never stands for another', 'notes must be a list of strings', 'outputRewrite.file must be an object', 'blocking.interactive must be an object']) expect(errs).toContain(want);
    const s = clone();
    const f = firstVersion(s, 'cursor');
    f.hookTimeout = 1;
    f.blocking = 1;
    f.outputRewrite = 1;
    f.payloads = 1;
    f.failureModes = 1;
    expect(errorsOf(s).join('\n')).toMatch(/hookTimeout must be an object[\s\S]*blocking must be an object[\s\S]*outputRewrite must be an object[\s\S]*payloads must be an object[\s\S]*failureModes must be an object/);
    const t = clone();
    firstVersion(t, 'cursor').failureModes.managed['beforeShellExecution:shell@linux'] = { timeout: { value: 'proceeds', os: 'linux', date: '2026-10-14', measuredBy: '0.8a' } };
    expect(errorsOf(t)).toEqual([]);
  });

  it('the optional inputRewrite section: absent is fine, an observed field validates, a broken one is named', () => {
    // No run has observed an input rewrite yet: the section is absent, or (Copilot CLI's documented modifiedArgs) only unverified.
    expect(Object.values(raw.runtimes).every((rc) => Object.values(rc!.versions).every((v) => v.inputRewrite === undefined || Object.values(v.inputRewrite).every((fields) => Object.values(fields ?? {}).every((o) => o.value === 'unverified'))))).toBe(true);
    const ok = clone();
    firstVersion(ok, 'claude-code').inputRewrite = { shell: { updatedInput: { value: 'blocks', os: 'linux', date: '2026-10-15', measuredBy: '0.4a.1' } }, mcp: {} };
    expect(errorsOf(ok)).toEqual([]);
    const bad = clone();
    firstVersion(bad, 'claude-code').inputRewrite = { shell: { updatedInput: { value: 'works', os: 'linux', date: '2026-10-15' } }, web: {}, file: 'x' };
    const errs = errorsOf(bad).join('\n');
    for (const want of ['inputRewrite.shell.updatedInput.value must be one of', 'inputRewrite.web is not a rewrite surface', 'inputRewrite.file must be an object']) expect(errs).toContain(want);
    const notObject = clone();
    firstVersion(notObject, 'claude-code').inputRewrite = 1;
    expect(errorsOf(notObject).join('\n')).toContain('inputRewrite must be an object');
    const diff = clone();
    firstVersion(diff, 'claude-code').inputRewrite = { shell: { updatedInput: { value: 'proceeds', os: 'linux', date: '2026-10-15', documented: { value: 'blocks', source: 'test (read 2026-10-15)' } } } };
    expect(documentedDifferences(firstVersion(diff, 'claude-code'))).toEqual([{ path: 'inputRewrite.shell.updatedInput', observed: 'proceeds', documented: 'blocks', source: 'test (read 2026-10-15)' }]);
  });
});

describe('the entries: documented, never observed', () => {
  const entries = (['codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const).map((r) => capabilitiesFor(r)!);

  it('claim nothing observed: every value is unverified or n/a, with a reason, until a live capture records it', () => {
    for (const e of entries) {
      const all = [e.unknownOutputKeys, ...Object.values(e.hookTimeout), ...Object.values(e.blocking.nonInteractive), ...Object.values(e.blocking.interactive), ...Object.values(e.outputRewrite).flatMap((f) => Object.values(f)), ...(e.hookTrust ? [e.hookTrust.untrustedHook] : [])];
      for (const o of all) {
        expect({ runtime: e.runtime, value: o.value }).toEqual({ runtime: e.runtime, value: expect.stringMatching(/^(unverified|n\/a)$/) });
        expect(o.os).toBeNull();
        expect(o.reason!.length).toBeGreaterThan(20);
        if (o.documented) expect(o.documented.source).toMatch(/read 2026-10-15|guarantee table/);
      }
      expect(e.payloads).toEqual({});
      expect(documentedDifferences(e)).toEqual([]);
    }
  });

  it('record what the vendors document for the decisive values, with the source', () => {
    const [codex, copilot, vscode, cloud] = entries;
    expect(codex!.blocking.nonInteractive.ask.documented).toMatchObject({ value: 'proceeds' });
    expect(codex!.hookTrust!.untrustedHook.documented).toMatchObject({ value: 'proceeds' });
    expect(codex!.unknownOutputKeys.documented).toMatchObject({ value: 'proceeds' });
    expect(codex!.hookTimeout.defaultSeconds.documented).toMatchObject({ value: 600 });
    expect(copilot!.hookTimeout.defaultSeconds.documented).toMatchObject({ value: 30 });
    expect(copilot!.hookTimeout.onTimeout.documented).toMatchObject({ value: 'proceeds' });
    expect(cloud!.blocking.nonInteractive.ask.documented).toMatchObject({ value: 'blocks' });
    expect(cloud!.blocking.interactive.deny).toMatchObject({ value: 'n/a' });
    expect(vscode!.blocking.nonInteractive.deny).toMatchObject({ value: 'n/a' });
    expect(vscode!.blocking.interactive.deny.documented).toMatchObject({ value: 'blocks' });
    expect(codex!.notes!.join(' ')).toContain('Codex cloud');
  });
});

describe('documented values and hook trust', () => {
  it('validate, and an observation that differs from the documented value is reported', () => {
    const r = clone();
    const e = r.runtimes.codex.versions['0.162.1'];
    e.blocking.nonInteractive.ask = { ...e.blocking.nonInteractive.ask, value: 'blocks', os: 'linux', measuredBy: '0.4b' };
    e.hookTrust.untrustedHook = { ...e.hookTrust.untrustedHook, value: 'proceeds', os: 'linux', measuredBy: '0.4b' };
    e.hookTimeout.defaultSeconds = { ...e.hookTimeout.defaultSeconds, value: 300, os: 'linux', bound: 'exact' };
    e.failureModes.user['PreToolUse:shell@linux'] = { crash: { value: 'blocks', os: 'linux', date: '2026-10-20', measuredBy: '0.8a', documented: { value: 'proceeds', source: 'the guarantee table' } } };
    expect(errorsOf(r)).toEqual([]);
    expect(documentedDifferences(e)).toEqual([
      { path: 'hookTimeout.defaultSeconds', observed: 300, documented: 600, source: expect.any(String) },
      { path: 'blocking.nonInteractive.ask', observed: 'blocks', documented: 'proceeds', source: expect.any(String) },
      { path: 'failureModes.user.PreToolUse:shell@linux.crash', observed: 'blocks', documented: 'proceeds', source: 'the guarantee table' },
    ]);
  });

  it('rejects a broken documented value or hookTrust section', () => {
    const r = clone();
    const e = r.runtimes.codex.versions['0.162.1'];
    e.blocking.nonInteractive.deny.documented = { value: 'unverified', source: ' ', note: 1 };
    e.blocking.nonInteractive.ask.documented = 'blocks';
    e.hookTrust = { untrustedHook: 'x' };
    const errs = errorsOf(r).join('\n');
    for (const want of ['deny.documented.value must be blocks, proceeds, n/a or a number of seconds', 'deny.documented.source must say where it is documented', 'deny.documented.note must be a string', 'ask.documented must be an object', 'hookTrust.untrustedHook must be an observation object']) expect(errs).toContain(want);
    const s = clone();
    s.runtimes.codex.versions['0.162.1'].hookTrust = 1;
    expect(errorsOf(s)).toEqual(['runtimes.codex.versions.0.162.1.hookTrust must be an object']);
  });
});

// The runtime-level `mcp` entry the `governagents mcp` bridge and its installers read.
describe('the mcp entry', () => {
  it('every runtime with mcpBridgeInstall has an mcp entry with a tool-timeout default, and every bridge runtime has both', async () => {
    const { CONNECTORS, MCP_BRIDGE_INSTALL, MCP_BRIDGE_RUNTIMES, mcpCapabilitiesFor, mcpToolTimeoutDefault } = await import('../src/index');
    const withBridge = CONNECTORS.filter((c) => c.mcpBridgeInstall);
    expect(withBridge.map((c) => c.kind)).toEqual(expect.arrayContaining(['claude-code', 'cursor']));
    for (const c of withBridge) {
      const mcp = mcpCapabilitiesFor(c.runtime as never);
      expect({ runtime: c.runtime, has: Boolean(mcp) }).toEqual({ runtime: c.runtime, has: true });
      // (a plain read: Bun's toMatchObject with an asymmetric matcher writes the matcher into the received object, here the shared record)
      expect(mcp!.toolTimeout.defaultSeconds.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(mcpToolTimeoutDefault(c.runtime as never).seconds).toBeGreaterThan(0);
    }
    for (const r of MCP_BRIDGE_RUNTIMES) {
      const mcp = mcpCapabilitiesFor(r)!;
      expect(mcp.toolTimeout.defaultSeconds.value === 'unverified' ? mcp.toolTimeout.defaultSeconds.reason!.length : 1).toBeGreaterThan(0);
      expect(Object.keys(MCP_BRIDGE_INSTALL[r]).length).toBeGreaterThan(0);
    }
    // the cloud agent has no local MCP config
    expect(mcpCapabilitiesFor('copilot-cloud-agent')).toBeUndefined();
  });

  it('records the documented defaults with their sources, and nothing observed yet', () => {
    const doc = (r: string) => raw.runtimes[r as 'codex']!.mcp!.toolTimeout;
    expect(doc('codex')).toMatchObject({ key: 'tool_timeout_sec', unit: 'seconds', defaultSeconds: { value: 'unverified', documented: { value: 60 } } });
    expect(doc('copilot-cli')).toMatchObject({ key: 'timeout', unit: 'milliseconds', defaultSeconds: { value: 'unverified', documented: { value: 30 } } });
    expect(doc('claude-code')).toMatchObject({ key: 'timeout', unit: 'milliseconds', defaultSeconds: { value: 'unverified', documented: { value: 100000 } } });
    for (const r of ['cursor', 'copilot-vscode']) expect(doc(r)).toMatchObject({ key: null, unit: null, defaultSeconds: { value: 'unverified' } });
    for (const r of ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode']) {
      const m = raw.runtimes[r as 'codex']!.mcp!;
      for (const f of Object.values(m.configFiles)) expect(f!.source).toMatch(/read 2026-10-16/);
      expect(m.toolTimeout.source).toMatch(/read 2026-10-16/);
    }
    expect(raw.runtimes['claude-code']!.mcp!.configFiles.user).toMatchObject({ path: '~/.claude.json', key: 'mcpServers' });
    expect(raw.runtimes['copilot-vscode']!.mcp!.configFiles).toEqual({ project: expect.objectContaining({ path: '.vscode/mcp.json', key: 'servers' }) });
  });

  it('rejects a broken mcp entry, naming each problem', () => {
    const r = clone();
    r.runtimes.cursor.mcp = { configFiles: { user: { path: '/etc/x.json', key: 'a b', source: '' }, project: { path: '~/x', key: 'k', source: 's', note: 1 }, nope: {} }, toolTimeout: { key: 'timeout', unit: null, defaultSeconds: { value: 'soon', os: null, date: 'x' }, source: ' ', note: 2 }, notes: [1] };
    const errs = errorsOf(r).join('\n');
    for (const want of [
      'mcp.configFiles.user.path must be ~/-relative (user)',
      'mcp.configFiles.user.key must name the servers map',
      'mcp.configFiles.user.source must say where',
      'mcp.configFiles.project.path must be',
      'mcp.configFiles.project.note must be a string',
      'mcp.configFiles.nope: nope is not an install mode',
      'mcp.toolTimeout.unit must be seconds or milliseconds with a key',
      'mcp.toolTimeout.defaultSeconds.value must be a number of seconds',
      'mcp.toolTimeout.source must say where',
      'mcp.toolTimeout.note must be a string',
      'mcp.notes must be a list of strings',
    ]) expect(errs).toContain(want);
    const s = clone();
    s.runtimes.cursor.mcp = 1;
    expect(errorsOf(s)).toEqual(['runtimes.cursor.mcp must be an object']);
    const t = clone();
    t.runtimes.cursor.mcp = { configFiles: [], toolTimeout: 1 };
    expect(errorsOf(t)).toEqual(['runtimes.cursor.mcp.configFiles must be an object', 'runtimes.cursor.mcp.toolTimeout must be an object']);
    const u = clone();
    u.runtimes.cursor.mcp.toolTimeout.key = '9x';
    u.runtimes.cursor.mcp.configFiles.user = 'x';
    expect(errorsOf(u).join('\n')).toContain('mcp.toolTimeout.key must be the entry key');
    expect(errorsOf(u).join('\n')).toContain('mcp.configFiles.user must be an object');
    const v = clone();
    v.runtimes.codex.mcp.toolTimeout.unit = null;
    expect(errorsOf(v)).toEqual(['runtimes.codex.mcp.toolTimeout.unit must be seconds or milliseconds with a key, null without one']);
  });
});

// ---------------------------------------------------------------------------
// The VS Code enterprise policies 5.10 reads
// ---------------------------------------------------------------------------

import { COPILOT_VSCODE_HOOK_INSTALL, newestVscodeEnterprisePolicies, vscodeDefaultPolicies, type VscodeEnterprisePolicies } from '../src/index';

describe('copilot-vscode enterprisePolicies', () => {
  const versions = () => Object.entries(raw.runtimes['copilot-vscode']!.versions);
  const policy = (p: VscodeEnterprisePolicies, name: string) => p.policies.find((x) => x.name === name);

  it('every recorded VS Code version has one, naming the plugin policies, ChatHooks, ChatAllowManagedHooksOnly as an opt-in, the Agent Host routing rule and the escape hatch', () => {
    expect(versions().length).toBeGreaterThan(0);
    for (const [v, e] of versions()) {
      const p = e.enterprisePolicies;
      expect({ v, has: Boolean(p) }).toEqual({ v, has: true });
      expect(vscodeDefaultPolicies(p!).map((x) => x.name).sort()).toEqual(['ChatEnabledPlugins', 'ChatExtraMarketplaces', 'ChatHooks', 'ChatPluginsEnabled']);
      expect(policy(p!, 'ChatHooks')).toMatchObject({ setting: 'chat.useHooks', valueType: 'boolean', value: true, use: 'default', appliesTo: ['local'] });
      expect(policy(p!, 'ChatEnabledPlugins')).toMatchObject({ role: 'enabled-plugins', value: { '{{pluginId}}': true }, use: 'default' });
      expect(policy(p!, 'ChatExtraMarketplaces')).toMatchObject({ role: 'extra-marketplaces', value: { '{{marketplace}}': '{{marketplaceUri}}' }, use: 'default' });
      expect(policy(p!, 'ChatAllowManagedHooksOnly')).toMatchObject({ role: 'managed-hooks-only', use: 'opt-in', optIn: 'managedHooksOnly' });
      expect(policy(p!, 'ChatAllowedMcpServers')).toMatchObject({ use: 'opt-in', optIn: 'controlledMcp', valueType: 'unverified', value: null });
      expect(policy(p!, 'ChatTemporaryDefaultToLocalHarness')).toMatchObject({ role: 'escape-hatch', use: 'never', value: null });
      // The routing rule and the escape hatch, as the VS Code record has them.
      const c = p!.copilotManagedSettings;
      expect(c.agentHostRouting.rule).toBe(e.vscode!.agentHost.rule);
      expect(c.escapeHatch).toMatchObject({ key: e.vscode!.agentHost.escapeHatch.setting, minimumVersion: e.vscode!.agentHost.escapeHatch.minimumVersion, use: 'never' });
      expect(c.file).toEqual(e.vscode!.agentHost.managedSettingsFile);
      expect(c.optIn).toBe('copilotCoverage');
      expect(c.keys.find((k) => k.key === 'vscode.temporaryDefaultToLocalHarness')).toMatchObject({ use: 'never', value: null });
      expect(c.keys.find((k) => k.key === 'enabledPlugins')).toMatchObject({ use: 'opt-in', optIn: 'copilotCoverage' });
      expect(c.keys.find((k) => k.key === 'allowedMcpServers')).toMatchObject({ use: 'opt-in', optIn: 'controlledMcp', valueType: 'array' });
      expect(c.sideEffects.join(' ')).toContain('Claude and Codex');
      // Per OS: the Windows registry (ADMX), the macOS profile domain (the plan's, not documented), Linux's policy file.
      expect(p!.locations).toMatchObject({ windows: { kind: 'registry', path: 'Software\\Policies\\Microsoft\\VSCode', documented: true }, darwin: { kind: 'configuration-profile', path: 'com.microsoft.VSCode', documented: false }, linux: { kind: 'file', path: '/etc/vscode/policy.json', documented: true } });
      for (const s of p!.sources) expect(s).toMatch(/\(read \d{4}-\d{2}-\d{2}\)$/);
    }
  });

  it('the newest one is exactly what copilotVscode.hookInstall.managed carries, and no default there sets ChatAllowManagedHooksOnly', () => {
    const newest = newestVscodeEnterprisePolicies();
    const latest = versions().map(([v]) => v).sort(compareRuntimeVersions).at(-1)!;
    expect(newest.version).toBe(latest);
    const plugin = COPILOT_VSCODE_HOOK_INSTALL.managed!.plugin!;
    expect(plugin.recordedFor).toBe(latest);
    expect(plugin.policies).toEqual(raw.runtimes['copilot-vscode']!.versions[latest]!.enterprisePolicies!);
    expect(vscodeDefaultPolicies(plugin.policies).some((x) => x.name === 'ChatAllowManagedHooksOnly' || x.role === 'managed-hooks-only')).toBe(false);
    expect(() => newestVscodeEnterprisePolicies({ ...raw, runtimes: { ...raw.runtimes, 'copilot-vscode': { versions: {} } } } as CapabilitiesFile)).toThrow(/no copilot-vscode enterprisePolicies/);
  });

  it('the validator refuses a default ChatAllowManagedHooksOnly, a written escape hatch, a value for an unverified type, an unknown placeholder, and the record on another runtime', () => {
    const at = (r: any) => r.runtimes['copilot-vscode'].versions['1.142.0'].enterprisePolicies;
    const refuse = (edit: (p: any) => void, want: string) => {
      const r = clone();
      edit(at(r));
      expect(errorsOf(r).join('\n')).toContain(want);
    };
    refuse((p) => { const x = p.policies.find((y: any) => y.name === 'ChatAllowManagedHooksOnly'); x.use = 'default'; delete x.optIn; }, 'the managed-hooks-only policy is an opt-in under managedHooksOnly, never a default');
    refuse((p) => { p.policies.find((y: any) => y.name === 'ChatTemporaryDefaultToLocalHarness').use = 'opt-in'; }, 'an escape hatch is never written');
    refuse((p) => { p.policies.find((y: any) => y.name === 'ChatAllowedMcpServers').value = ['x']; }, 'nothing is written for a type no page states');
    refuse((p) => { p.policies.find((y: any) => y.name === 'ChatEnabledPlugins').value = { '{{nope}}': true }; }, 'unknown placeholder {{nope}}');
    refuse((p) => { p.policies.find((y: any) => y.name === 'ChatHooks').value = 'yes'; }, 'is not a boolean');
    refuse((p) => { p.copilotManagedSettings.optIn = 'controlledMcp'; }, 'must be copilotCoverage');
    refuse((p) => { p.copilotManagedSettings.keys.find((k: any) => k.role === 'escape-hatch').use = 'opt-in'; p.copilotManagedSettings.keys.find((k: any) => k.role === 'escape-hatch').optIn = 'copilotCoverage'; }, 'an escape hatch is never written');
    refuse((p) => { p.locations.linux.path = 'etc/vscode/policy.json'; }, 'path must be absolute');
    const other = clone();
    firstVersion(other, 'copilot-cli').enterprisePolicies = at(clone());
    expect(errorsOf(other).filter((e) => e.includes('enterprisePolicies is for copilot-vscode only'))).toHaveLength(1);
  });

  it('the VS Code tool events: the Agent Host\'s shell (Copilot\'s Bash) and the prompt are present; every Local tool kind waits on the capture', () => {
    const t = capabilitiesFor('copilot-vscode')!.toolEvents!;
    expect(t.shell).toMatchObject({ value: 'present', events: ['agent-host.PreToolUse:Bash', 'agent-host.preToolUse:bash'] });
    expect(t.prompt).toMatchObject({ value: 'present' });
    for (const k of ['shell.argv', 'file.write', 'file.read', 'file.search', 'file.delete', 'mcp', 'web.fetch'] as const) expect({ k, v: t[k]!.value }).toEqual({ k, v: 'unverified' });
    expect(capabilitiesFor('copilot-vscode')!.findings!['vscode-payload-detection']).toMatchObject({ answer: 'no', os: 'darwin', date: '2026-12-26' });
  });
});
