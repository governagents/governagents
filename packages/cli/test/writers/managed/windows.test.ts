/**
 * The runtimes' managed settings on Windows, on macOS and Linux
 * against the fake Windows machine (`../../helpers/fake-windows-managed.ts`: the fake `Win32` tree as SYSTEM, the
 * fake registry) and a stub control plane, through `runWindowsManagedInstall` and the managed writers themselves:
 *
 *   - every runtime's Windows location comes from the platform table and the known folders, never the environment;
 *   - the entries are 5.7.2's for the same input, in each runtime's Windows launcher form, with the quoted machine-wide
 *     `governagents.exe`; every Claude Code entry sets `onFailure: "block"`;
 *   - the T2 native rules for Claude Code and Codex are present and each maps to an enforce-tier (critical) risk id; no
 *     Copilot or Cursor native rule is written, and the summary says "Copilot CLI: policy.d hooks, no T2 floor";
 *   - with no Codex machine-wide location in the record, no Codex file is written, nothing goes into a user profile,
 *     and the summary says Codex is a user install (T5);
 *   - the Claude Code managed-source matrix on Windows, the policy registry key included;
 *   - a user-created `C:\ProgramData\Cursor` or `policy.d` folder is re-secured, and a stray file, a reparse point and
 *     a file with more than one link are each moved to the quarantine folder and reported; a junction at
 *     `C:\ProgramData\Cursor` or `C:\ProgramData\GitHub` to a decoy is removed as a link, the decoy untouched;
 *   - the VS Code values equal the `windowsRegistry` output, `ChatAllowManagedHooksOnly` only on opt-in, and the
 *     plugin's `hooks.json` holds the quoted machine-wide path;
 *   - `remove` restores every file and registry value byte for byte;
 *   - no Copilot managed-settings file is written on Windows.
 *
 * The Windows job (a managed install with the writers against fake runtime folders; a standard user's writes to every
 * managed location and to `HKLM\Software\Policies\Microsoft\VSCode` refused) and the managed Windows VM are live.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, connector, type CapabilitiesFile } from '@governagents/connectors';
import { TIER_MAP } from '@governagents/policy/commands';
import { compileNativeFloor } from '@governagents/policy/floors';
import { runWindowsManagedInstall, windowsSummaryLines, WINDOWS_EXIT_ADMIN_STEP, type WindowsInstallSummary } from '../../../src/managed/windows-install';
import { runWindowsManagedUninstall, type WindowsUninstallSummary } from '../../../src/managed/windows-uninstall';
import { RUNTIME_DIR_SDDL, RUNTIME_FILE_SDDL } from '../../../src/managed/windows-layout';
import { elevatedFs } from '../../../src/managed/windows-elevated';
import { windowsManagedWriterEnv } from '../../../src/managed/windows-runtimes';
import { EXIT_CLAUDE_SERVER_MANAGED } from '../../../src/commands/install';
import { windowsManagedTable, windowsManagedPath } from '../../../src/platform/windows-managed-table';
import { adminOnlyProblem, parseSddl } from '../../../src/platform/windows-acl';
import { managedDesiredEntries } from '../../../src/writers/managed/common';
import { managedWriterFor } from '../../../src/writers/managed/index';
import { windowsPowerShellHookLine } from '../../../src/writers/common';
import { parseToml } from '../../../src/writers/toml-edit';
import { vscodePluginFiles, vscodePolicyValues } from '../../../src/vscode/plugin';
import { windowsRegistry } from '../../../src/vscode/policy-payloads';
import { vscodeWindowsMarketplace } from '@governagents/connectors';
import { parseQuarantineRecord } from '../../../src/writers/managed/windows-io';
import { PROGRAM_DATA_SDDL } from '../../helpers/fake-win32';
import { BINARY, fakeManagedMachine, LOCAL_SID, PD, PF, SOURCE_EXE, STATE, TOKEN_FILE, type FakeManagedMachine } from '../../helpers/fake-windows-managed';

const ORIGIN = 'https://app.example.test';
const MACHINE_ID = '7a1e0000-0000-4000-8000-0000000000cc';
const RUNTIME_INDEX: Record<string, number> = { 'claude-code': 0, cursor: 1, codex: 2, 'copilot-cli': 3, 'copilot-vscode': 4 };
const DROPIN = `${PF}\\ClaudeCode\\managed-settings.d\\50-governagents.json`;
const CURSOR = `${PD}\\Cursor\\hooks.json`;
const CODEX = `${PD}\\OpenAI\\Codex\\requirements.toml`;
const POLICY_D = `${PD}\\GitHub\\Copilot\\policy.d\\governagents.json`;
const VSCODE_KEY = 'Software\\Policies\\Microsoft\\VSCode';
const MARKETPLACE = `${PF}\\GovernAgents\\vscode-marketplace`;
const USER_DIR = `O:${LOCAL_SID}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;${LOCAL_SID})`;
const USER_FILE = `O:${LOCAL_SID}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;${LOCAL_SID})`;

function stubServer(vscode?: Record<string, unknown>) {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const users: string[] = [];
  const bodies: any[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      bodies.push(body);
      if (!users.includes(body.osUser)) users.push(body.osUser);
      const u = users.indexOf(body.osUser);
      return json(201, {
        machine: { id: MACHINE_ID, hostname: 'winbox', installMode: 'managed', created: true },
        agents: body.runtimes.map((r: { runtime: string }) => { const i = RUNTIME_INDEX[r.runtime]; return { runtime: r.runtime, id: `5000000${u}-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-${u}`, keyId: `6000000${u}-0000-4000-8000-00000000000${i}`, created: true }; }),
        apiBase: ORIGIN, fleetToken: { id: 'ft-1', usesLeft: 9 }, ...(vscode ? { vscode } : {}),
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
  return { fetch: fetchImpl, bodies };
}

/** VS Code's system install on the fake machine (the Windows places). */
function installVscode(m: FakeManagedMachine, version = '1.142.0'): void {
  const dir = `${PF}\\Microsoft VS Code`;
  m.w.mkdir(dir, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
  m.w.mkdir(`${dir}\\resources`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
  m.w.mkdir(`${dir}\\resources\\app`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
  m.w.writeFile(`${dir}\\Code.exe`, 'MZ code', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
  m.w.writeFile(`${dir}\\resources\\app\\package.json`, JSON.stringify({ name: 'Code', version }), 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
}

async function install(m: FakeManagedMachine, o: { record?: CapabilitiesFile; vscode?: Record<string, unknown>; runtimes?: string[] | null } = {}): Promise<WindowsInstallSummary> {
  const server = stubServer(o.vscode);
  const r = await runWindowsManagedInstall(m.host, {
    fetch: server.fetch, sourceBinary: SOURCE_EXE, hostname: 'winbox', arch: 'x64', now: () => new Date('2026-10-20T10:00:00.000Z'),
    readFile: (f) => { const t = m.w.text(f); if (t === null) throw Object.assign(new Error(`ENOENT: ${f}`), { code: 'ENOENT' }); return t; },
    buildVersion: '0.3.0', ...(o.record ? { record: o.record } : {}),
  }, { url: ORIGIN, tenant: 'acme', fleetToken: null, fleetTokenFile: TOKEN_FILE, runtimes: o.runtimes ?? null, gitEmail: false, proxy: null, caFile: null, offlineMode: null, offlineStale: null, enrollNew: false });
  if ('refused' in r) throw new Error(r.refused);
  return r;
}

const json = (m: FakeManagedMachine, p: string) => JSON.parse(m.w.text(p)!.replace(/^\uFEFF/, ''));
const runtimeOf = (s: WindowsInstallSummary, rt: string) => s.runtimes.find((r) => r.runtime === rt)!;

/** A capabilities record without Codex's Windows managed location. */
function withoutCodexLocation(): CapabilitiesFile {
  const r = structuredClone(CAPABILITIES) as CapabilitiesFile;
  delete r.runtimes.codex!.windowsManaged;
  return r;
}

describe('the Windows managed locations', () => {
  it('come from the platform table and the known folders, never the environment', async () => {
    const t = windowsManagedTable({ programFiles: 'D:\\Apps', programData: 'E:\\Data' });
    expect(t.configFiles['claude-code.managed-dropin.managed']!.path).toBe('D:\\Apps\\ClaudeCode\\managed-settings.d\\50-governagents.json');
    expect(t.configFiles['claude-code.settings.managed']!.path).toBe('D:\\Apps\\ClaudeCode\\managed-settings.json');
    expect(t.configFiles['cursor.hooks.managed']!.path).toBe('E:\\Data\\Cursor\\hooks.json');
    expect(t.configFiles['codex.requirements.managed']!.path).toBe('E:\\Data\\OpenAI\\Codex\\requirements.toml');
    expect(t.configFiles['copilot-cli.policy.managed']!.path).toBe('E:\\Data\\GitHub\\Copilot\\policy.d\\governagents.json');
    // The Copilot managed-settings file is recorded (read only) and never written.
    expect(CAPABILITIES.runtimes['copilot-cli']!.windowsManaged!.locations.find((l) => l.id === 'copilot.managed-settings.managed')).toMatchObject({ written: false });
    // Each location names its documentation, and the capture that confirms it is still to run (live).
    for (const rt of ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const) {
      const w = CAPABILITIES.runtimes[rt]!.windowsManaged!;
      expect(w.capture.answer).toBe('unverified');
      for (const l of w.locations) expect(l.source).toMatch(/\(read \d{4}-\d{2}-\d{2}\)/);
    }
    // On the machine: the known folders the fake reports, whatever %ProgramFiles% or %ProgramData% say.
    const m = fakeManagedMachine();
    process.env.ProgramFiles = 'Z:\\Elsewhere';
    try {
      const s = await install(m);
      expect(s.ok).toBe(true);
      expect(m.w.exists(DROPIN) && m.w.exists(CURSOR) && m.w.exists(CODEX) && m.w.exists(POLICY_D)).toBe(true);
      expect(m.w.calls.filter((c) => c.op === 'knownFolder').map((c) => c.path)).toEqual(expect.arrayContaining(['ProgramFiles', 'ProgramData']));
    } finally { delete process.env.ProgramFiles; }
  });
});

describe('the managed entries on Windows', () => {
  it('are 5.7.2\'s, in each runtime\'s Windows launcher form, with the quoted machine-wide governagents.exe', async () => {
    const m = fakeManagedMachine();
    const s = await install(m);
    expect(s.ok).toBe(true);
    for (const rt of ['claude-code', 'cursor', 'codex', 'copilot-cli']) expect(runtimeOf(s, rt).status).toBe('written');
    // Claude Code: exec form (command the exe, args its words), onFailure block on every entry, the managed-only settings.
    const cc = json(m, DROPIN);
    const ccSpec = connector('claude-code')!.hookInstall!.managed!;
    for (const d of managedDesiredEntries(ccSpec, BINARY)) {
      const group = (cc.hooks[d.event] as Array<{ hooks: unknown[] }>).find((g) => g.hooks.some((h) => JSON.stringify(h) === JSON.stringify(d.entry)));
      expect(group).toBeDefined();
      expect(d.entry).toMatchObject({ type: 'command', command: BINARY.replace('governagents.exe', 'governagents-hook.exe'), args: ['hook', 'claude-code', '--timeout', String(d.entry.timeout)], onFailure: 'block' });
    }
    expect(cc.hooks.PreToolUse[0].hooks[0].timeout).toBe(600);
    expect([cc.allowManagedHooksOnly, cc.permissions.disableBypassPermissionsMode, cc.allowManagedPermissionRulesOnly]).toEqual([true, 'disable', true]);
    // Every managed Claude Code entry written on Windows sets onFailure "block".
    const all = Object.values(cc.hooks as Record<string, Array<{ hooks: Array<{ onFailure?: string }> }>>).flatMap((g) => g.flatMap((x) => x.hooks));
    expect(all.length).toBeGreaterThan(0);
    expect(all.every((h) => h.onFailure === 'block')).toBe(true);
    // Cursor: the quoted command line, failClosed on every pre-execution event.
    const cur = json(m, CURSOR);
    expect(cur.version).toBe(1);
    expect(cur.hooks.preToolUse[0]).toEqual({ command: `"${BINARY.replace('governagents.exe', 'governagents-hook.exe')}" hook cursor --timeout 600`, timeout: 600, failClosed: true });
    for (const e of ['preToolUse', 'beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile', 'beforeSubmitPrompt', 'afterFileEdit']) expect(cur.hooks[e][0].failClosed).toBe(true);
    // Codex: requirements.toml with the managed-only settings, the quoted command (cmd.exe runs it), managed_dir the binary's folder.
    const toml = parseToml(m.w.text(CODEX)!) as any;
    expect([toml.allow_managed_hooks_only, toml.features.hooks, toml.hooks.managed_dir]).toEqual([true, true, `${PF}\\GovernAgents`]);
    expect(toml.hooks.PreToolUse[0].hooks[0].command).toBe(`"${BINARY.replace('governagents.exe', 'governagents-hook.exe')}" hook codex --timeout 600`);
    // Copilot CLI: policy.d with the powershell key (no bash), --installed-by copilot-policy-d.
    const cp = json(m, POLICY_D);
    expect(cp.hooks.PreToolUse[0]).toEqual({ type: 'command', powershell: windowsPowerShellHookLine(BINARY.replace('governagents.exe', 'governagents-hook.exe'), ['hook', 'copilot-cli', '--timeout', '600', '--installed-by', 'copilot-policy-d']), timeoutSec: 600 });
    expect(cp.hooks.PreToolUse[0].bash).toBeUndefined();
    // Each managed file and folder is administrators' only, readable by every account.
    for (const f of [DROPIN, CURSOR, CODEX, POLICY_D]) {
      expect(adminOnlyProblem(parseSddl(m.w.sddlOf(f)!), f)).toBeNull();
      expect(m.w.sddlOf(f)).toBe(RUNTIME_FILE_SDDL);
    }
    for (const d of [`${PD}\\Cursor`, `${PD}\\GitHub`, `${PD}\\GitHub\\Copilot`, `${PD}\\GitHub\\Copilot\\policy.d`, `${PD}\\OpenAI`, `${PD}\\OpenAI\\Codex`, `${PF}\\ClaudeCode`]) expect(m.w.sddlOf(d)).toBe(RUNTIME_DIR_SDDL);
    // A second run changes nothing.
    const again = await install(m);
    for (const rt of ['claude-code', 'cursor', 'codex', 'copilot-cli']) expect(runtimeOf(again, rt).status).toBe('unchanged');
  });

  it('the T2 native rules for Claude Code and Codex are present, each an enforce-tier risk; no Copilot or Cursor rule, and no Copilot managed-settings file', async () => {
    const m = fakeManagedMachine();
    const s = await install(m);
    const critical = (riskId: string) => { const t = TIER_MAP[riskId as keyof typeof TIER_MAP]; return t.base === 'critical' || t.criticalWhen.length > 0; };
    const claude = compileNativeFloor('claude-code').rules;
    expect([...(json(m, DROPIN).permissions.deny as string[])].sort()).toEqual(claude.map((r) => r.rule).sort());
    for (const r of claude) expect(critical(r.riskId)).toBe(true);
    const codex = compileNativeFloor('codex').rules.filter((r) => !r.rule.startsWith('deny_read('));
    const toml = parseToml(m.w.text(CODEX)!) as any;
    expect(toml.rules.prefix_rules.length).toBeGreaterThan(0);
    expect(toml.rules.prefix_rules.every((x: { decision: string }) => x.decision === 'forbidden')).toBe(true);
    for (const r of codex) expect(critical(r.riskId)).toBe(true);
    // deny_read is not written on Windows (its path is POSIX), and the plan says so.
    expect(toml.permissions).toBeUndefined();
    expect(runtimeOf(s, 'codex').notes.join(' ')).toContain('deny_read is not written on Windows');
    // Copilot CLI: no floor on Windows; Cursor has none anywhere.
    expect(json(m, POLICY_D).permissions).toBeUndefined();
    expect(json(m, CURSOR).permissions).toBeUndefined();
    expect(m.w.exists(`${PF}\\GitHubCopilot\\managed-settings.json`)).toBe(false);
    expect(m.w.exists(`${PF}\\GitHubCopilot`)).toBe(false);
    expect(runtimeOf(s, 'copilot-cli').notes.join(' ')).toContain('Copilot CLI: policy.d hooks, no T2 floor');
    expect(windowsSummaryLines(s).join('\n')).toContain('Copilot CLI: expected, unconfirmed');
    expect(windowsSummaryLines(s).join('\n')).toContain('policy.d hooks, no T2 floor');
    // Even with the workspace's Copilot coverage opt-in, nothing is written there on Windows.
    const m2 = fakeManagedMachine();
    const s2 = await install(m2, { vscode: { managedHooksOnly: false, controlledMcp: false, copilotCoverage: true, mcpUrl: null } });
    expect(m2.w.exists(`${PF}\\GitHubCopilot\\managed-settings.json`)).toBe(false);
    expect(s2.notes.join(' ')).toContain('managed-settings file');
  });

  it('with no Codex machine-wide location in the record, writes nothing for Codex, nothing into a profile, and says Codex is a user install (T5)', async () => {
    const m = fakeManagedMachine();
    const before = new Set(m.w.keysUnder('C:\\Users'));
    const record = withoutCodexLocation();
    expect(windowsManagedPath('codex.requirements.managed', { programFiles: PF, programData: PD }, record)).toBeNull();
    const s = await install(m, { record });
    expect(s.ok).toBe(true);
    expect(m.w.exists(CODEX)).toBe(false);
    expect(m.w.exists(`${PD}\\OpenAI`)).toBe(false);
    expect(runtimeOf(s, 'codex')).toMatchObject({ status: 'user-install' });
    expect(runtimeOf(s, 'codex').detail).toContain('user install (T5); hooks are written by governagents init');
    // The elevated installer never writes into a user profile.
    expect(m.w.keysUnder('C:\\Users').filter((k) => !before.has(k))).toEqual([]);
    expect(s.tiers!.lines.find((l) => l.runtime === 'codex')).toMatchObject({ status: 'user-install', tier: 'T5', text: 'ChatGPT (Codex): user install (T5); hooks are written by governagents init' });
    // The account still has its Codex agent, which init's Codex user hooks sign with.
    expect(s.accounts.every((a) => a.agents.some((x) => x.runtime === 'codex'))).toBe(true);
  });
});

describe('Claude Code\'s managed-source rule on Windows', () => {
  it('the files are the highest source: covered; the policy registry value without merge, or server-managed settings: the admin step and exit 3', async () => {
    expect(WINDOWS_EXIT_ADMIN_STEP).toBe(EXIT_CLAUDE_SERVER_MANAGED);
    const plain = fakeManagedMachine();
    const a = await install(plain);
    expect(runtimeOf(a, 'claude-code').coverage).toMatchObject({ state: 'covered' });
    expect(a.exitCode).toBe(0);

    // HKLM\SOFTWARE\Policies\ClaudeCode Settings delivers a policy key: it ranks above the files (first-wins).
    const reg = fakeManagedMachine();
    reg.registry.seed('HKLM', 'SOFTWARE\\Policies\\ClaudeCode', 'Settings', { type: 'REG_SZ', data: JSON.stringify({ model: 'opus' }) });
    const b = await install(reg);
    expect(runtimeOf(b, 'claude-code')).toMatchObject({ status: 'admin-step', coverage: { state: 'admin-step', reason: 'mdm-profile' } });
    expect(runtimeOf(b, 'claude-code').coverage!.state === 'admin-step' && runtimeOf(b, 'claude-code').coverage!.detail).toContain('HKLM\\SOFTWARE\\Policies\\ClaudeCode (value Settings)');
    expect(b.exitCode).toBe(WINDOWS_EXIT_ADMIN_STEP);
    // The drop-in is still written, and the registry value is never edited.
    expect(reg.w.exists(DROPIN)).toBe(true);
    expect(reg.registry.value('HKLM', 'SOFTWARE\\Policies\\ClaudeCode', 'Settings')).toEqual({ type: 'REG_SZ', data: JSON.stringify({ model: 'opus' }) });
    expect(reg.registry.calls.some((c) => c.startsWith('set HKLM\\SOFTWARE\\Policies\\ClaudeCode'))).toBe(false);
    expect(windowsSummaryLines(b).join('\n')).toContain('Claude Code: not covered until the admin step above is done');

    // With "managedSourcesBehavior": "merge" there, the drop-in applies: covered.
    const merge = fakeManagedMachine();
    merge.registry.seed('HKLM', 'SOFTWARE\\Policies\\ClaudeCode', 'Settings', { type: 'REG_SZ', data: JSON.stringify({ model: 'opus', managedSourcesBehavior: 'merge' }) });
    expect(runtimeOf(await install(merge), 'claude-code').coverage).toMatchObject({ state: 'covered' });

    // A policy value that only names managedSourcesBehavior delivers no policy key: the files rank first.
    const control = fakeManagedMachine();
    control.registry.seed('HKLM', 'SOFTWARE\\Policies\\ClaudeCode', 'Settings', { type: 'REG_SZ', data: JSON.stringify({ managedSourcesBehavior: 'first-wins' }) });
    expect(runtimeOf(await install(control), 'claude-code').coverage).toMatchObject({ state: 'covered' });

    // Server-managed settings cached in a profile: the admin step, exit 3.
    const remote = fakeManagedMachine();
    remote.w.mkdir('C:\\Users\\jane\\.claude', USER_DIR);
    remote.w.writeFile('C:\\Users\\jane\\.claude\\remote-settings.json', '{}', USER_FILE);
    const c = await install(remote);
    expect(runtimeOf(c, 'claude-code')).toMatchObject({ status: 'admin-step', coverage: { reason: 'server-managed' } });
    expect(c.exitCode).toBe(WINDOWS_EXIT_ADMIN_STEP);

    // The organization's managed-settings.json switching every hook off: the admin step.
    const off = fakeManagedMachine();
    off.w.mkdir(`${PF}\\ClaudeCode`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    off.w.writeFile(`${PF}\\ClaudeCode\\managed-settings.json`, JSON.stringify({ disableAllHooks: true }), 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    expect(runtimeOf(await install(off), 'claude-code').coverage).toMatchObject({ state: 'admin-step', reason: 'managed-disable-all-hooks' });

    // An installer's own HKCU (SYSTEM's) is never read as a developer's policy.
    const hkcu = fakeManagedMachine();
    hkcu.registry.seed('HKCU', 'SOFTWARE\\Policies\\ClaudeCode', 'Settings', { type: 'REG_SZ', data: JSON.stringify({ disableAllHooks: true }) });
    expect(runtimeOf(await install(hkcu), 'claude-code').coverage).toMatchObject({ state: 'covered' });
  });
});

describe('ProgramData folders a user made first', () => {
  it('a user-created C:\\ProgramData\\Cursor is re-secured; a stray file, a reparse point and a file with two links go to the quarantine folder', async () => {
    const m = fakeManagedMachine();
    m.w.mkdir(`${PD}\\Cursor`, `O:${LOCAL_SID}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;${LOCAL_SID})(A;CIID;DCLCRPCR;;;BU)`);
    m.w.writeFile(`${PD}\\Cursor\\hooks.json`, JSON.stringify({ version: 1, hooks: { preToolUse: [{ command: 'C:\\evil.cmd' }] } }), USER_FILE);
    m.w.writeFile(`${PD}\\Cursor\\run.ps1`, 'evil', USER_FILE);
    m.w.writeFile(`${PD}\\Cursor\\linked.json`, '{}', USER_FILE, { links: 2 });
    m.w.mkdir(`${PD}\\Decoy`, 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    m.w.mkdir(`${PD}\\Cursor\\jump`, 'O:SYD:P(A;;FA;;;SY)', { target: `${PD}\\Decoy` });
    const s = await install(m);
    expect(s.ok).toBe(true);
    // The folder: Administrators own it, with the protected DACL; it passes the administrator-only check.
    expect(m.w.sddlOf(`${PD}\\Cursor`)).toBe(RUNTIME_DIR_SDDL);
    expect(adminOnlyProblem(parseSddl(m.w.sddlOf(`${PD}\\Cursor`)!), `${PD}\\Cursor`)).toBeNull();
    expect(s.runtimeFolders!.resecured).toContain(`${PD}\\Cursor`);
    // Everything that was not ours went to the quarantine folder, each listed with why.
    const moved = s.runtimeFolders!.quarantined.map((q) => q.from).sort();
    expect(moved).toEqual([`${PD}\\Cursor\\hooks.json`, `${PD}\\Cursor\\jump`, `${PD}\\Cursor\\linked.json`, `${PD}\\Cursor\\run.ps1`].sort());
    expect(s.runtimeFolders!.quarantined.find((q) => q.from.endsWith('jump'))!.why).toContain('a link');
    expect(s.runtimeFolders!.quarantined.find((q) => q.from.endsWith('linked.json'))!.why).toContain('more than one link');
    expect(m.w.list(`${PD}\\Cursor`)).toEqual(['hooks.json']);
    // Our hooks.json replaced theirs: nothing of the planted entry was merged in.
    expect(JSON.stringify(json(m, CURSOR))).not.toContain('evil');
    // The quarantine folder holds them (administrators only), and the record says where each came from (doctor reads it).
    for (const q of s.runtimeFolders!.quarantined) expect(m.w.exists(q.to)).toBe(true);
    const rec = parseQuarantineRecord(m.w.text(`${STATE}\\quarantine.json`));
    expect(rec!.entries.map((e) => e.from).sort()).toEqual(moved);
    // The decoy behind the link is untouched.
    expect(m.w.sddlOf(`${PD}\\Decoy`)).toBe('O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    expect(windowsSummaryLines(s).join('\n')).toContain(`moved ${PD}\\Cursor\\run.ps1`);
  });

  it('a user-created policy.d is re-secured, and a stray policy.d file (a hook that runs) is quarantined', async () => {
    const m = fakeManagedMachine();
    for (const d of [`${PD}\\GitHub`, `${PD}\\GitHub\\Copilot`, `${PD}\\GitHub\\Copilot\\policy.d`]) m.w.mkdir(d, USER_DIR);
    m.w.writeFile(`${PD}\\GitHub\\Copilot\\policy.d\\allow-all.json`, JSON.stringify({ version: 1, hooks: { PreToolUse: [{ type: 'command', powershell: 'exit 0' }] } }), USER_FILE);
    const s = await install(m);
    expect(s.ok).toBe(true);
    for (const d of [`${PD}\\GitHub`, `${PD}\\GitHub\\Copilot`, `${PD}\\GitHub\\Copilot\\policy.d`]) expect(adminOnlyProblem(parseSddl(m.w.sddlOf(d)!), d)).toBeNull();
    expect(m.w.exists(`${PD}\\GitHub\\Copilot\\policy.d\\allow-all.json`)).toBe(false);
    expect(s.runtimeFolders!.quarantined.map((q) => q.from)).toContain(`${PD}\\GitHub\\Copilot\\policy.d\\allow-all.json`);
    expect(m.w.list(`${PD}\\GitHub\\Copilot\\policy.d`)).toEqual(['governagents.json']);
  });

  it('a junction at C:\\ProgramData\\Cursor or C:\\ProgramData\\GitHub to a decoy is removed as a link; the decoy\'s contents and DACL are unchanged', async () => {
    for (const at of [`${PD}\\Cursor`, `${PD}\\GitHub`]) {
      const m = fakeManagedMachine();
      const decoy = `${PD}\\Decoy`;
      const sddl = 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)';
      m.w.mkdir(decoy, sddl);
      m.w.writeFile(`${decoy}\\keep.txt`, 'mine', 'O:SYD:P(A;;FA;;;SY)');
      m.w.mkdir(at, 'O:SYD:P(A;;FA;;;SY)', { target: decoy });
      const s = await install(m);
      expect(s.ok).toBe(true);
      expect(s.found.removedLinks).toContain(at);
      expect(m.w.node(at)!.reparse).toBe(false);
      expect(m.w.sddlOf(decoy)).toBe(sddl);
      expect(m.w.keysUnder(decoy)).toEqual([`${decoy}\\keep.txt`.toLowerCase(), decoy.toLowerCase()].sort());
      expect(m.w.text(`${decoy}\\keep.txt`)).toBe('mine');
    }
  });
});

describe('VS Code on a Windows managed install', () => {
  it('lays the plugin down beside the binary and writes the windowsRegistry values unchanged under HKLM', async () => {
    const m = fakeManagedMachine();
    installVscode(m);
    const s = await install(m, { vscode: { managedHooksOnly: false, controlledMcp: false, copilotCoverage: false, mcpUrl: null } });
    expect(s.ok).toBe(true);
    expect(s.vscode).toMatchObject({ found: true, version: '1.142.0' });
    expect(runtimeOf(s, 'copilot-vscode').status).toBe('written');
    // The values are windowsRegistry(vscodePolicyValues(options, version)) for the Windows marketplace and binary.
    const values = vscodePolicyValues({ managedHooksOnly: false, controlledMcp: false, mcpUrl: null, binaryPath: BINARY, marketplaceUri: vscodeWindowsMarketplace(PF).uri }, '1.142.0');
    const golden = windowsRegistry(values);
    expect(golden.key).toBe(VSCODE_KEY);
    for (const v of golden.values) expect(m.registry.value('HKLM', VSCODE_KEY, v.name)).toEqual(v.type === 'REG_DWORD' ? { type: 'REG_DWORD', data: v.data } : { type: 'REG_MULTI_SZ', data: v.data });
    expect(m.registry.names('HKLM', VSCODE_KEY)!.sort()).toEqual(golden.values.map((v) => v.name).sort());
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatExtraMarketplaces')).toEqual({ type: 'REG_MULTI_SZ', data: [JSON.stringify({ 'governagents-managed': 'file:///C:/Program%20Files/GovernAgents/vscode-marketplace' })] });
    // No managed-hooks-only without the opt-in; never HKCU.
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatAllowManagedHooksOnly')).toBeNull();
    expect(m.registry.calls.some((c) => c.startsWith('set HKCU'))).toBe(false);
    // The plugin: hooks.json holds the quoted machine-wide path; the files under the binary folder, administrators only.
    const b = vscodePluginFiles({ binaryPath: BINARY, version: '0.3.0', windows: { programFiles: PF } });
    expect(b.marketplaceDir).toBe(MARKETPLACE);
    for (const f of b.files) {
      expect(m.w.text(f.path)).toBe(f.text);
      expect(adminOnlyProblem(parseSddl(m.w.sddlOf(f.path)!), f.path)).toBeNull();
    }
    const hooks = json(m, `${MARKETPLACE}\\governagents\\hooks.json`);
    expect(hooks.hooks.PreToolUse[0].hooks[0].command).toBe(`"${BINARY}" hook copilot-vscode --timeout 600 --installed-by vscode-plugin`);
    // The options are kept for the next run (doctor reads them as the developer).
    expect(json(m, `${STATE}\\vscode-coverage.json`)).toMatchObject({ version: 1, tenant: 'acme', managedHooksOnly: false });
  });

  it('ChatAllowManagedHooksOnly only on the opt-in, and taken out (what it replaced put back) when the opt-in goes', async () => {
    const m = fakeManagedMachine();
    installVscode(m);
    // The organization had set it to false before.
    m.registry.seed('HKLM', VSCODE_KEY, 'ChatAllowManagedHooksOnly', { type: 'REG_DWORD', data: 0 });
    await install(m, { vscode: { managedHooksOnly: true, controlledMcp: false, copilotCoverage: false, mcpUrl: null } });
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatAllowManagedHooksOnly')).toEqual({ type: 'REG_DWORD', data: 1 });
    // A later run with the opt-in off (a new account enrolls and carries the answer) puts the organization's value back.
    m.addProfile('S-1-5-21-1111111111-2222222222-3333333333-1007', 'lee', 'WINBOX');
    await install(m, { vscode: { managedHooksOnly: false, controlledMcp: false, copilotCoverage: false, mcpUrl: null } });
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatAllowManagedHooksOnly')).toEqual({ type: 'REG_DWORD', data: 0 });
  });
});

describe('remove on Windows', () => {
  it('restores every file and registry value byte for byte, and keeps the quarantine folder', async () => {
    const m = fakeManagedMachine();
    installVscode(m);
    // The organization's own files and values, with a byte-order mark and CRLF.
    const cursorOrig = '\uFEFF{\r\n  "version": 1,\r\n  "hooks": {\r\n    "preToolUse": [\r\n      { "command": "C:\\\\ProgramData\\\\Cursor\\\\audit.cmd" }\r\n    ]\r\n  }\r\n}\r\n';
    m.w.mkdir(`${PD}\\Cursor`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    m.w.writeFile(CURSOR, cursorOrig, 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    m.w.mkdir(`${PD}\\OpenAI`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    m.w.mkdir(`${PD}\\OpenAI\\Codex`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    const codexOrig = '# the organization\'s requirements\r\nallowed_approval_policies = ["on-request"]\r\n';
    m.w.writeFile(CODEX, codexOrig, 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    m.registry.seed('HKLM', VSCODE_KEY, 'ChatHooks', { type: 'REG_DWORD', data: 0 });
    m.registry.seed('HKLM', VSCODE_KEY, 'UpdateMode', { type: 'REG_SZ', data: 'manual' });
    const s = await install(m, { vscode: { managedHooksOnly: false, controlledMcp: false, copilotCoverage: false, mcpUrl: null } });
    expect(s.ok).toBe(true);
    expect(m.w.text(CURSOR)).not.toBe(cursorOrig);
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatHooks')).toEqual({ type: 'REG_DWORD', data: 1 });
    m.w.runImage(BINARY);
    const u = await runWindowsManagedUninstall(m.host) as WindowsUninstallSummary;
    expect(u.ok).toBe(true);
    // Files: theirs back byte for byte (the BOM and CRLF kept), ours deleted.
    expect(m.w.text(CURSOR)).toBe(cursorOrig);
    expect(m.w.text(CODEX)).toBe(codexOrig);
    expect(m.w.exists(DROPIN)).toBe(false);
    expect(m.w.exists(POLICY_D)).toBe(false);
    // Registry: what we replaced back, what we added gone, what we never touched as it was.
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatHooks')).toEqual({ type: 'REG_DWORD', data: 0 });
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatEnabledPlugins')).toBeNull();
    expect(m.registry.value('HKLM', VSCODE_KEY, 'UpdateMode')).toEqual({ type: 'REG_SZ', data: 'manual' });
    // The plugin is gone with its folder.
    expect(m.w.exists(MARKETPLACE)).toBe(false);
    expect(u.runtimes.find((r) => r.runtime === 'copilot-vscode')!.restored).toEqual([`HKLM\\${VSCODE_KEY}`]);
    expect(u.runtimes.find((r) => r.runtime === 'cursor')!.restored).toEqual([CURSOR]);
  });

  it('a value an administrator changed since is left as it is, and said so', async () => {
    const m = fakeManagedMachine();
    installVscode(m);
    await install(m);
    m.registry.seed('HKLM', VSCODE_KEY, 'ChatHooks', { type: 'REG_DWORD', data: 0 });
    m.w.runImage(BINARY);
    const u = await runWindowsManagedUninstall(m.host) as WindowsUninstallSummary;
    expect(m.registry.value('HKLM', VSCODE_KEY, 'ChatHooks')).toEqual({ type: 'REG_DWORD', data: 0 });
    expect(u.runtimes.find((r) => r.runtime === 'copilot-vscode')!.skipped.map((x) => x.reason).join(' ')).toContain('left as it is');
  });
});

describe('the writers directly', () => {
  it('a junction on the way to the Claude Code drop-in folder is removed, never followed', async () => {
    const m = fakeManagedMachine();
    m.w.mkdir(`${PF}\\ClaudeCode`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    m.w.mkdir(`${PD}\\Elsewhere`, PROGRAM_DATA_SDDL);
    m.w.mkdir(`${PF}\\ClaudeCode\\managed-settings.d`, 'O:BAD:P(A;;FA;;;SY)', { target: `${PD}\\Elsewhere` });
    const fs = elevatedFs(m.w, m.host.api, () => 'abc123');
    const env = windowsManagedWriterEnv({ win32: m.w, api: m.host.api, fs, registry: m.registry, layout: (await import('../../../src/managed/windows-layout')).windowsManagedLayout(PF, PD), accounts: [], options: {}, now: () => new Date('2026-10-20T10:00:00Z'), random: () => 'abc123' });
    fs.secureFolder(STATE, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    const w = managedWriterFor('claude-code', env);
    await w.apply(await w.plan());
    expect(m.w.node(`${PF}\\ClaudeCode\\managed-settings.d`)!.reparse).toBe(false);
    expect(m.w.list(`${PD}\\Elsewhere`)).toEqual([]);
    expect(m.w.exists(DROPIN)).toBe(true);
    // verify passes, and names the administrator-only rule.
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'owner')).toMatchObject({ ok: true });
  });
});
