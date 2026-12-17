/**
 * The VS Code record in capabilities.json
 * (`runtimes['copilot-vscode'].versions[v].vscode`, `src/vscode-capabilities.ts`): per harness
 * and hook source, the Agent Host routing and the escape hatch, and the names the VS Code leg
 * writes. Nothing in it is observed yet (the leg runs on the disposable VM at the end of the
 * build); what the vendors document sits beside each answer.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, validateCapabilities, VSCODE_HOOK_SOURCES, VSCODE_SOURCE_FAILURES, type CapabilitiesFile } from '../src/capabilities';

const clone = (): CapabilitiesFile => JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
const entries = () => Object.entries(CAPABILITIES.runtimes['copilot-vscode']!.versions);

describe('the VS Code record', () => {
  it('every recorded VS Code version has one, with both harnesses', () => {
    expect(entries().length).toBeGreaterThan(0);
    for (const [, e] of entries()) {
      expect(e.vscode).toBeDefined();
      expect(Object.keys(e.vscode!.harnesses).sort()).toEqual(['agent-host', 'local']);
    }
  });

  it('records which hook sources each harness reads, with the documented answer beside it: policy.d does not reach the Local harness, and the vendors disagree on the Agent Host', () => {
    const v = CAPABILITIES.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode!;
    const local = v.harnesses.local.hookSources;
    expect(Object.keys(local).sort()).toEqual([...VSCODE_HOOK_SOURCES].sort());
    expect([local.project!.reads.documented?.answer, local.user!.reads.documented?.answer, local.plugin!.reads.documented?.answer]).toEqual(['yes', 'yes', 'yes']);
    expect(local['policy-d']!.reads.documented?.answer).toBe('no');
    expect(local['claude-settings']!.reads.documented?.answer).toBe('no');
    expect(v.harnesses['agent-host'].hookSources['policy-d']!.reads.documented?.answer).toBe('disputed');
    expect(v.harnesses['agent-host'].minimumVersion).toBe('1.142.0');
    // the cells the matrix measures are filed under the install mode each source names
    expect([local.user!.install, local.project!.install, local.plugin!.install, v.harnesses['agent-host'].hookSources['policy-d']!.install]).toEqual(['user', 'project', 'managed', 'managed']);
  });

  it('nothing is observed yet: every answer and every failure summary is unverified with a reason', () => {
    for (const [, e] of entries()) {
      for (const h of Object.values(e.vscode!.harnesses)) {
        expect(h.hookTimeout.defaultSeconds.value).toBe('unverified');
        for (const s of Object.values(h.hookSources)) {
          expect(s!.reads.answer).toBe('unverified');
          for (const f of VSCODE_SOURCE_FAILURES) expect([s!.onFailure[f].value, Boolean(s!.onFailure[f].reason)]).toEqual(['unverified', true]);
        }
      }
      expect(e.vscode!.agentHost.routed.answer).toBe('unverified');
      expect(e.vscode!.extension).toBeNull();
    }
  });

  it('the Local harness failures carry guarantee table\'s documented "proceeds", never as an observation', () => {
    const user = CAPABILITIES.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode!.harnesses.local.hookSources.user!;
    for (const f of VSCODE_SOURCE_FAILURES) expect([user.onFailure[f].value, user.onFailure[f].documented?.value]).toEqual(['unverified', 'proceeds']);
    // the Agent Host is per 0.8: nothing documented as its behaviour
    const host = CAPABILITIES.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode!.harnesses['agent-host'].hookSources['policy-d']!;
    for (const f of VSCODE_SOURCE_FAILURES) expect(host.onFailure[f].documented).toBeUndefined();
  });

  it('records the Agent Host routing rule, the managed-settings file per OS and the escape hatch', () => {
    const a = CAPABILITIES.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode!.agentHost;
    expect(a.rule).toContain('permissions object at least one key');
    expect(a.managedSettingsFile).toEqual({ linux: '/etc/github-copilot/managed-settings.json', darwin: '/Library/Application Support/GitHubCopilot/managed-settings.json' });
    expect(Object.keys(a.routeWith)).toEqual(['permissions']);
    expect(a.escapeHatch).toMatchObject({ setting: 'vscode.temporaryDefaultToLocalHarness', minimumVersion: '1.142.0' });
    // the escape hatch is never what the leg writes to route
    expect(JSON.stringify(a.routeWith)).not.toContain('temporaryDefaultToLocalHarness');
  });

  it('names what the leg writes; ChatAllowManagedHooksOnly is named as a policy role, never a user setting the leg sets', () => {
    const l = CAPABILITIES.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode!.leg;
    expect(l.userSettings).toEqual({ useHooks: 'chat.useHooks', hookFilesLocations: 'chat.hookFilesLocations', pluginsEnabled: 'chat.plugins.enabled', enabledPlugins: 'chat.plugins.enabledPlugins', autoApprove: 'chat.tools.global.autoApprove' });
    expect(l.policies).toEqual({ hooks: 'ChatHooks', pluginsEnabled: 'ChatPluginsEnabled', enabledPlugins: 'ChatEnabledPlugins', extraMarketplaces: 'ChatExtraMarketplaces', allowManagedHooksOnly: 'ChatAllowManagedHooksOnly' });
    expect(l.policyFile).toEqual({ linux: '/etc/vscode/policy.json' });
    expect(JSON.stringify(l.userSettings)).not.toContain('AllowManagedHooksOnly');
  });

  it('the validator refuses a broken record, and a record on another runtime', () => {
    const rec = clone();
    const v = rec.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode as unknown as Record<string, any>;
    v.harnesses.local.hookSources.user.reads = { answer: 'yes', os: null, date: '2026-10-16' };
    v.harnesses.local.hookSources.nowhere = v.harnesses.local.hookSources.user;
    v.agentHost.routeWith = {};
    v.leg.policies.hooks = 'chat.useHooks';
    const r = validateCapabilities(rec);
    expect(r.ok).toBe(false);
    const errors = r.ok ? [] : r.errors.join('\n');
    expect(errors).toContain('hookSources.user.reads.os must name the OS an answer was observed on');
    expect(errors).toContain('hookSources.user.reads.measuredBy is required once answered');
    expect(errors).toContain('nowhere is not a hook source');
    expect(errors).toContain('agentHost.routeWith must hold the managed setting that routes sessions');
    expect(errors).toContain('leg.policies must name every policy the plugin leg writes');
    const other = clone();
    const cc = other.runtimes['claude-code']!;
    cc.versions[Object.keys(cc.versions)[0]!]!.vscode = CAPABILITIES.runtimes['copilot-vscode']!.versions['1.142.0']!.vscode;
    const r2 = validateCapabilities(other);
    expect(r2.ok ? [] : r2.errors.filter((e) => e.includes('.vscode is for copilot-vscode only'))).toHaveLength(1);
  });

  it('accepts VS Code fixtures filed under <VS Code version>-<Copilot Chat version>, and nothing else', () => {
    const rec = clone();
    const e = rec.runtimes['copilot-vscode']!.versions['1.142.0']!;
    e.payloads = { 'local.PreToolUse': ['test/fixtures/copilot-vscode/1.142.0-0.33.0/local.PreToolUse-1.json'] };
    expect(validateCapabilities(rec).ok).toBe(true);
    e.payloads = { 'local.PreToolUse': ['test/fixtures/copilot-vscode/1.143.0-0.33.0/local.PreToolUse-1.json'] };
    const r = validateCapabilities(rec);
    expect(r.ok ? [] : r.errors).toEqual(['runtimes.copilot-vscode.versions.1.142.0.payloads.local.PreToolUse: test/fixtures/copilot-vscode/1.143.0-0.33.0/local.PreToolUse-1.json is filed under another runtime or version']);
  });
});
