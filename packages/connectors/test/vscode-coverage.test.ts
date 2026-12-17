/**
 * `VSCODE_COVERAGE_EFFECTS` (`src/vscode-coverage.ts`), the one text the CLI,
 * the API and the console share for the tenant's VS Code coverage options, and `vscodeCoveragePolicies`, which reads
 * the device policies each option adds from `capabilities.json`, never from its own list. This adds
 * `copilotCoverage`: its effects, and the Copilot managed-settings file and keys it writes.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, VSCODE_COVERAGE_OPTIONS, type CapabilitiesFile } from '../src/capabilities';
import { newestVscodeEnterprisePolicies } from '../src/kinds/copilot';
import {
  VSCODE_COVERAGE_DEFAULTS,
  VSCODE_COVERAGE_DELIVERY,
  VSCODE_COVERAGE_EFFECTS,
  VSCODE_COVERAGE_FACTOR,
  VSCODE_COVERAGE_SETTING_OPTIONS,
  vscodeCoveragePolicies,
} from '../src/vscode-coverage';
import * as index from '../src/index';

const clone = (): CapabilitiesFile => JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;

describe('VS Code coverage options', () => {
  it('stores managedHooksOnly, controlledMcp and copilotCoverage, all off by default; each is an opt-in the record may name', () => {
    expect([...VSCODE_COVERAGE_SETTING_OPTIONS]).toEqual(['managedHooksOnly', 'controlledMcp', 'copilotCoverage']);
    for (const o of VSCODE_COVERAGE_SETTING_OPTIONS) expect(VSCODE_COVERAGE_OPTIONS).toContain(o);
    expect(VSCODE_COVERAGE_DEFAULTS).toEqual({ managedHooksOnly: false, controlledMcp: false, copilotCoverage: false });
    expect(Object.keys(VSCODE_COVERAGE_EFFECTS).sort()).toEqual([...VSCODE_COVERAGE_SETTING_OPTIONS].sort());
  });

  it('states each effect in plain words, as the file gives it, and claims no tier', () => {
    expect(VSCODE_COVERAGE_EFFECTS.managedHooksOnly.effects[0]).toContain('Local harness then runs only hooks from');
    expect(VSCODE_COVERAGE_EFFECTS.managedHooksOnly.effects[0]).toContain('plugins that policy force-enables, so every other hook the customer uses stops running');
    expect(VSCODE_COVERAGE_EFFECTS.controlledMcp.effects[0]).toBe('VS Code may then use only the Govern Agents gateway and bridge as MCP servers.');
    const all = [...Object.values(VSCODE_COVERAGE_EFFECTS).flatMap((e) => [e.label, ...e.effects]), VSCODE_COVERAGE_DELIVERY, VSCODE_COVERAGE_FACTOR];
    for (const text of all) {
      expect(text.trim().length).toBeGreaterThan(0);
      expect({ text, tier: /\bT[1-5]\b|guarantee|cannot be (?:switched|turned) off/i.test(text) }).toEqual({ text, tier: false });
    }
    expect(VSCODE_COVERAGE_DELIVERY).toContain('the next time your MDM runs');
    expect(VSCODE_COVERAGE_FACTOR).toContain('10 minutes');
    expect(Object.isFrozen(VSCODE_COVERAGE_EFFECTS)).toBe(true);
    expect(Object.isFrozen(VSCODE_COVERAGE_EFFECTS.managedHooksOnly.effects)).toBe(true);
  });

  it('is exported from the package index', () => {
    expect(index.VSCODE_COVERAGE_EFFECTS).toBe(VSCODE_COVERAGE_EFFECTS);
    expect(index.vscodeCoveragePolicies).toBe(vscodeCoveragePolicies);
  });

  it('reads the device policies each option adds from the newest recorded enterprisePolicies', () => {
    const { version, policies } = newestVscodeEnterprisePolicies();
    const got = vscodeCoveragePolicies();
    expect(got.recordedFor).toBe(version);
    for (const option of VSCODE_COVERAGE_SETTING_OPTIONS) {
      const recorded = policies.policies.filter((p) => p.use === 'opt-in' && p.optIn === option).map((p) => p.name);
      expect({ option, names: got.options[option].map((p) => p.name) }).toEqual({ option, names: recorded });
    }
    expect(got.options.managedHooksOnly.length).toBeGreaterThan(0);
    expect(got.options.controlledMcp.length).toBeGreaterThan(0);
    // CopilotCoverage adds no device policy; it writes the Copilot managed-settings file.
    expect(got.options.copilotCoverage).toEqual([]);
    expect(got.options.managedHooksOnly.map((p) => p.name)).toEqual(['ChatAllowManagedHooksOnly']);
    expect(got.options.controlledMcp.map((p) => p.name)).toEqual(['ChatAllowedMcpServers']);
    // ChatAllowManagedHooksOnly's type is documented (boolean, true); ChatAllowedMcpServers' is not yet, so nothing
    // is written for it until it is read from the vscode.admx, and the answer says so.
    expect(got.options.managedHooksOnly[0]).toMatchObject({ writable: true, pending: null });
    expect(got.options.controlledMcp[0]).toMatchObject({ writable: false });
    expect(got.options.controlledMcp[0]!.pending).toContain('vscode.admx');
    // No default policy is ever reported as an option's.
    const defaults = policies.policies.filter((p) => p.use === 'default').map((p) => p.name);
    for (const option of VSCODE_COVERAGE_SETTING_OPTIONS) for (const p of got.options[option]) expect(defaults).not.toContain(p.name);
  });

  it('follows the record: a value type once recorded makes the policy writable', () => {
    const record = clone();
    const version = newestVscodeEnterprisePolicies(record).version;
    const mcp = record.runtimes['copilot-vscode']!.versions[version]!.enterprisePolicies!.policies.find((p) => p.name === 'ChatAllowedMcpServers')!;
    mcp.valueType = 'array';
    mcp.valueTypeFrom = 'documented';
    mcp.value = ['{{gatewayUrl}}', '{{bridgeCommand}}'];
    expect(vscodeCoveragePolicies(record).options.controlledMcp[0]).toMatchObject({ name: 'ChatAllowedMcpServers', writable: true, pending: null });
  });

  it('every opt-in the record names is a stored option', () => {
    const { policies } = newestVscodeEnterprisePolicies();
    const named = new Set([...policies.policies.map((p) => p.optIn), ...policies.copilotManagedSettings.keys.map((k) => k.optIn), policies.copilotManagedSettings.optIn].filter((o): o is NonNullable<typeof o> => Boolean(o)));
    const beyond = [...named].filter((o) => !(VSCODE_COVERAGE_SETTING_OPTIONS as readonly string[]).includes(o));
    expect(beyond).toEqual([]);
    expect(named.has('copilotCoverage')).toBe(true);
  });

  it('CopilotCoverage states the four effects the file lists, then Windows and Controlled MCP', () => {
    const e = VSCODE_COVERAGE_EFFECTS.copilotCoverage.effects;
    expect(VSCODE_COVERAGE_EFFECTS.copilotCoverage.label).toBe('Copilot coverage (Agent Host)');
    expect(e[0]).toContain('turns off VS Code\'s built-in Claude and Codex agent sessions');
    // The routing version comes from the record, not from this file.
    const min = newestVscodeEnterprisePolicies().policies.copilotManagedSettings.agentHostRouting.minimumVersion;
    expect(e[1]).toContain(`On VS Code ${min} and later, a permissions key`);
    expect(e[1]).toContain('inline chat stays on Local, and Govern Agents does not check it');
    expect(e[2]).toBe('Local workspaces only: Dev Containers, SSH, WSL and Tunnel hosts are not covered.');
    expect(e[3]).toContain('Copilot CLI\'s native floor');
    expect(e[4]).toContain('on Windows the managed install writes no Copilot managed-settings file');
    expect(e[5]).toContain('allowedMcpServers');
    expect(Object.isFrozen(e)).toBe(true);
  });

  it('Names the Copilot managed-settings file per OS and which of its keys the managed install writes', () => {
    const { policies } = newestVscodeEnterprisePolicies();
    const c = vscodeCoveragePolicies().copilotManagedSettings;
    expect(c.file).toEqual(policies.copilotManagedSettings.file);
    expect(c.file.linux).toBe('/etc/github-copilot/managed-settings.json');
    expect(c.file.darwin).toBe('/Library/Application Support/GitHubCopilot/managed-settings.json');
    expect(c.file.windows).toBeUndefined();
    expect(c.windows).toContain('Not written on Windows');
    expect(c.floorKeys).toEqual(['permissions.deny', 'permissions.disableBypassPermissionsMode']);
    const byKey = Object.fromEntries(c.keys.map((k) => [k.key, k]));
    expect(byKey.permissions).toMatchObject({ role: 'route-to-agent-host', writtenWith: ['copilotCoverage'], written: false });
    expect(byKey.permissions!.why).toContain('the floor keys are permissions keys');
    expect(byKey.allowedMcpServers).toMatchObject({ writtenWith: ['copilotCoverage', 'controlledMcp'], written: true, why: null });
    expect(byKey.enabledPlugins).toMatchObject({ written: false });
    expect(byKey['vscode.temporaryDefaultToLocalHarness']).toMatchObject({ writtenWith: 'never', written: false });
    expect(c.escapeHatch).toBe('vscode.temporaryDefaultToLocalHarness');
    expect(c.routing.minimumVersion).toBe(policies.copilotManagedSettings.agentHostRouting.minimumVersion);
    expect(c.precedence).toBe(policies.copilotManagedSettings.precedence);
  });

  it('throws when no VS Code version records enterprisePolicies', () => {
    const record = clone();
    for (const v of Object.values(record.runtimes['copilot-vscode']!.versions)) delete v.enterprisePolicies;
    expect(() => vscodeCoveragePolicies(record)).toThrow('enterprisePolicies');
  });
});
