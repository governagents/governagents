/**
 * The Copilot cloud agent's repository files (`src/templates/copilot-cloud-agent.ts`), which the file's writer puts in a pull
 * request:
 *
 *   - the workflow requests `id-token: write`, pins the version, verifies the binary (the pinned
 *     sha256, then the signed manifest) and never uses `pull_request_target` (nor `pull_request`, which
 *     the exchange refuses as `fork-context`);
 *   - the hook entries use the given absolute path and `--timeout`, and are the repo mode's data
 *     (`copilotCloudAgent.hookInstall.repo`) as the writers would render it;
 *   - the CODEOWNERS lines and the ruleset cover `.github/hooks/` and the setup-steps file;
 *   - the guidance names the ruleset, the firewall allowlist, the console trust and the time limit.
 *
 * Every value is fake (`*.test` hosts, a made-up sha256).
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { COPILOT_CLOUD_AGENT_HOOK_INSTALL, MANAGED_BINARY } from '@governagents/connectors';
import {
  COPILOT_CLOUD_RUNTIME,
  COPILOT_HOOKS_FILE,
  COPILOT_RULESET_NAME,
  COPILOT_SETUP_STEPS_FILE,
  COPILOT_SETUP_STEPS_JOB,
  CopilotTemplateError,
  copilotCloudHooksJson,
  copilotCodeownersLines,
  copilotRepoGuidance,
  copilotRulesetJson,
  copilotSetupStepsYaml,
  defaultCopilotCloudBinary,
  type CopilotSetupStepsInput,
} from '../src/templates/copilot-cloud-agent';
import { parseOidcExchangeArgs } from '../src/commands/oidc-exchange';
import { HOOK_RUNTIMES, parseHookArgs } from '../src/hook/main';
import { desiredEntries } from '../src/writers/common';

const SHA = 'a'.repeat(64);
const INPUT: CopilotSetupStepsInput = { tenantSlug: 'acme', host: 'app.swayantra.test', version: '1.4.0', manifestUrl: 'https://get.swayantra.test/v1.4.0/manifest.json', binarySha256: SHA };

type Workflow = { name: string; on: Record<string, unknown>; jobs: Record<string, { 'runs-on': string; permissions: Record<string, string>; steps: Array<{ name: string; shell: string; run: string }> }> };
const parseYaml = (text: string): Workflow => (Bun as unknown as { YAML: { parse(t: string): unknown } }).YAML.parse(text) as Workflow;

describe('copilotSetupStepsYaml: .github/workflows/copilot-setup-steps.yml', () => {
  const text = copilotSetupStepsYaml(INPUT);
  const wf = parseYaml(text);
  const job = wf.jobs[COPILOT_SETUP_STEPS_JOB]!;

  it('is one job named copilot-setup-steps, which requests id-token: write and contents: read, and nothing else', () => {
    expect(COPILOT_SETUP_STEPS_FILE).toBe('.github/workflows/copilot-setup-steps.yml');
    expect(Object.keys(wf.jobs)).toEqual(['copilot-setup-steps']);
    expect(job.permissions).toEqual({ 'id-token': 'write', contents: 'read' });
    expect(job['runs-on']).toBe('ubuntu-latest');
    // Only the job keys Copilot honours (steps, permissions, runs-on, services, snapshot, timeout-minutes).
    for (const k of Object.keys(job)) expect(['steps', 'permissions', 'runs-on', 'services', 'snapshot', 'timeout-minutes']).toContain(k);
    expect(text.endsWith('\n')).toBe(true);
  });

  it('never runs on pull_request_target, nor on pull_request (the exchange refuses refs/pull/ as fork-context): workflow_dispatch only', () => {
    expect(Object.keys(wf.on)).toEqual(['workflow_dispatch']);
    // The comment that warns against it is the only mention, and no trigger line names a pull request event.
    for (const line of text.split('\n').filter((l) => !l.trimStart().startsWith('#'))) expect(line).not.toMatch(/pull_request/);
  });

  it('pins the version: the manifest, its signature and the linux-x64 binary of exactly that release', () => {
    const install = job.steps[0]!;
    expect(install.name).toContain('1.4.0');
    expect(install.run).toContain("fetch 'https://get.swayantra.test/v1.4.0/manifest.json' \"$work/manifest.json\"");
    expect(install.run).toContain("fetch 'https://get.swayantra.test/v1.4.0/manifest.json.sig' \"$work/manifest.json.sig\"");
    expect(install.run).toContain("fetch 'https://get.swayantra.test/v1.4.0/governagents-linux-x64' \"$work/governagents\"");
    // https only, redirects included.
    expect(install.run).toContain("--proto '=https' --proto-redir '=https'");
    expect(install.run).toContain('Linux-x86_64');
  });

  it('a release from before the rename: the manifest\'s own file name, swayantra-linux-x64; any other name is refused', () => {
    const legacy = parseYaml(copilotSetupStepsYaml({ ...INPUT, binaryFile: 'swayantra-linux-x64' })).jobs[COPILOT_SETUP_STEPS_JOB]!.steps[0]!.run;
    expect(legacy).toContain("fetch 'https://get.swayantra.test/v1.4.0/swayantra-linux-x64' \"$work/governagents\"");
    expect(() => copilotSetupStepsYaml({ ...INPUT, binaryFile: 'other-linux-x64' })).toThrow('binaryFile must be one of governagents-linux-x64, swayantra-linux-x64');
  });

  it('verifies before it installs: the pinned sha256, then the release manifest\'s signature through governagents release verify, then a root-owned install at the hook file\'s path', () => {
    const run = job.steps[0]!.run;
    const order = [`echo '${SHA}  '"$work/governagents" | sha256sum --check --strict -`, 'release verify --manifest "$work/manifest.json" --signature "$work/manifest.json.sig" --binary "$work/governagents"', `sudo install -D -o root -g root -m 0755 "$work/governagents" '${MANAGED_BINARY}'`];
    const at = order.map((s) => run.indexOf(s));
    expect(at.every((i) => i >= 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(run.startsWith('set -euo pipefail\n')).toBe(true);
  });

  it('runs the exchange with the host written into the file, never from a variable', () => {
    const exchange = job.steps[1]!.run.trim();
    expect(exchange).toBe(`'${MANAGED_BINARY}' oidc-exchange --provider github-actions --tenant 'acme' --runtime copilot-cloud-agent --url 'https://app.swayantra.test'`);
    const argv = exchange.split(' ').slice(2).map((w) => w.replace(/^'|'$/g, ''));
    expect(parseOidcExchangeArgs(argv)).toEqual({ ok: true, args: { provider: 'github-actions', tenant: 'acme', runtime: 'copilot-cloud-agent', origin: 'https://app.swayantra.test' } });
    // No expression, no secret, no SWAYANTRA_* variable anywhere in the file.
    expect(text).not.toContain('${{');
    expect(text).not.toMatch(/SWAYANTRA_|secrets\./);
  });

  it('every run block is valid bash (and shellcheck-clean where shellcheck is installed)', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'copilot-setup-'));
    try {
      job.steps.forEach((s, i) => {
        expect(s.shell).toBe('bash');
        const file = path.join(dir, `step-${i}.sh`);
        writeFileSync(file, `#!/usr/bin/env bash\n${s.run}`);
        const r = spawnSync('bash', ['-n', file], { encoding: 'utf8' });
        expect({ step: i, code: r.status, err: r.stderr }).toEqual({ step: i, code: 0, err: '' });
        const sc = spawnSync('shellcheck', ['--shell=bash', file], { encoding: 'utf8' });
        if (!sc.error) expect({ step: i, code: sc.status, out: sc.stdout }).toEqual({ step: i, code: 0, out: '' });
      });

    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('starts an explicit per-job lease daemon after exchange and waits for readiness, without an OS service', () => {
    const start = job.steps[2]!;
    expect(start.run).toContain(`'${MANAGED_BINARY}' git-credential --install`);
    expect(start.run).toContain(`'${MANAGED_BINARY}' daemon > "$RUNNER_TEMP/governagentsd.log" 2>&1 < /dev/null &`);
    expect(start.run).toContain(`'${MANAGED_BINARY}' daemon --check`);
    expect(start.run).toContain('kill -0 "$daemon_pid"');
    expect(start.run).not.toMatch(/launchctl|systemctl/);
  });

  it('takes another binary path and runner, and refuses inputs that would not pin what it says', () => {
    const other = parseYaml(copilotSetupStepsYaml({ ...INPUT, binaryPath: '/opt/swayantra/swayantra', runsOn: 'ubuntu-24.04' })).jobs[COPILOT_SETUP_STEPS_JOB]!;
    expect(other['runs-on']).toBe('ubuntu-24.04');
    expect(other.steps[0]!.run).toContain("'/opt/swayantra/swayantra'");
    expect(other.steps[1]!.run.trim().startsWith("'/opt/swayantra/swayantra' oidc-exchange")).toBe(true);
    const bad: Array<[Partial<CopilotSetupStepsInput>, RegExp]> = [
      [{ tenantSlug: 'Acme!' }, /tenantSlug/],
      [{ host: 'https://app.swayantra.test' }, /host/],
      [{ host: 'app.swayantra.test/x' }, /host/],
      [{ version: 'latest' }, /version/],
      [{ binarySha256: 'abc' }, /binarySha256/],
      [{ binarySha256: 'A'.repeat(64) }, /binarySha256/],
      [{ manifestUrl: 'http://get.swayantra.test/v1.4.0/manifest.json' }, /https/],
      [{ manifestUrl: 'https://get.swayantra.test/v1.3.9/manifest.json' }, /pinned release/],
      [{ manifestUrl: 'https://get.swayantra.test/stable/manifest.json' }, /pinned release/],
      [{ manifestUrl: 'https://get.swayantra.test/v1.4.0/manifest.json?x=1' }, /query/],
      [{ manifestUrl: "https://get.swayantra.test/it's/v1.4.0/manifest.json" }, /plain characters/],
      [{ binaryPath: 'bin/swayantra' }, /absolute path/],
      [{ binaryPath: "/opt/sway antra'" }, /absolute path/],
      [{ runsOn: 'ubuntu-latest\n    services: {}' }, /runsOn/],
    ];
    for (const [over, why] of bad) expect(() => copilotSetupStepsYaml({ ...INPUT, ...over })).toThrow(why);
    expect(() => copilotSetupStepsYaml({ ...INPUT, version: 'x' })).toThrow(CopilotTemplateError);
  });
});

describe('copilotCloudHooksJson: .github/hooks/governagents.json', () => {
  it('uses the given absolute path and --timeout on every entry, with timeoutSec to match', () => {
    const doc = JSON.parse(copilotCloudHooksJson({ binaryPath: '/opt/swayantra/swayantra', timeoutSec: 900 })) as { version: number; hooks: Record<string, Array<Record<string, unknown>>> };
    expect(doc.version).toBe(1);
    expect(Object.keys(doc.hooks)).toEqual(['PreToolUse', 'PostToolUse']);
    for (const entries of Object.values(doc.hooks)) {
      expect(entries).toEqual([{ type: 'command', bash: '/usr/bin/env -i /opt/swayantra/swayantra hook copilot-cloud-agent --timeout 900', timeoutSec: 900 }]);
    }
  });

  it('by default names the managed install\'s root-owned path, with the repo mode\'s 600 s, exactly as the writers render the data', () => {
    expect(COPILOT_HOOKS_FILE).toBe(COPILOT_CLOUD_AGENT_HOOK_INSTALL.repo!.file.path);
    expect(defaultCopilotCloudBinary()).toBe(MANAGED_BINARY);
    const text = copilotCloudHooksJson();
    expect(text.endsWith('}\n')).toBe(true);
    const doc = JSON.parse(text) as { hooks: Record<string, Array<Record<string, unknown>>> };
    const spec = COPILOT_CLOUD_AGENT_HOOK_INSTALL.repo!;
    // The writers' own entry builder, fed the same data, gives the same entries.
    const writer = desiredEntries(spec, undefined);
    expect(Object.entries(doc.hooks).flatMap(([event, entries]) => entries.map((entry) => ({ event, entry })))).toEqual(writer.map((d) => ({ event: d.event, entry: d.entry })));
    for (const entries of Object.values(doc.hooks)) {
      for (const e of entries) {
        expect(e.timeoutSec).toBe(600);
        // The command the binary sees after `env -i <binary>`: accepted, with its own timeout (the wait then ends by 590 s).
        const words = String(e.bash).split(' ');
        expect(words.slice(0, 3)).toEqual(['/usr/bin/env', '-i', MANAGED_BINARY]);
        expect(words[3]).toBe('hook');
        expect(parseHookArgs(words.slice(4))).toEqual({ ok: true, runtime: COPILOT_CLOUD_RUNTIME, timeoutSeconds: 600 });
      }
    }
    expect((HOOK_RUNTIMES as readonly string[]).includes(COPILOT_CLOUD_RUNTIME)).toBe(true);
  });

  it('the setup steps install the binary at the path the hook file names', () => {
    const hooks = JSON.parse(copilotCloudHooksJson()) as { hooks: Record<string, Array<{ bash: string }>> };
    const steps = parseYaml(copilotSetupStepsYaml(INPUT)).jobs[COPILOT_SETUP_STEPS_JOB]!.steps;
    const binary = hooks.hooks.PreToolUse![0]!.bash.split(' ')[2]!;
    expect(steps[0]!.run).toContain(`'${binary}'`);
    expect(steps[1]!.run.trim().startsWith(`'${binary}' `)).toBe(true);
  });

  it('refuses a relative or unsafe path and a timeout governagents hook would not take', () => {
    for (const binaryPath of ['swayantra', './bin/swayantra', '/opt/a b/swayantra', '/opt/../swayantra', '/opt/$(id)/swayantra']) expect(() => copilotCloudHooksJson({ binaryPath })).toThrow(/absolute path/);
    for (const timeoutSec of [0, 1.5, 86_401]) expect(() => copilotCloudHooksJson({ timeoutSec })).toThrow(/timeoutSec/);
  });
});

/** A CODEOWNERS pattern as GitHub reads the ones these lines use: an anchored path, a trailing `/` for a whole directory. */
function codeownersMatches(pattern: string, file: string): boolean {
  const p = pattern.replace(/^\//, '');
  return p.endsWith('/') ? file.startsWith(p) : file === p;
}

describe('copilotCodeownersLines and copilotRulesetJson: the files are protected by repo rules', () => {
  const lines = copilotCodeownersLines({ owners: ['@acme/platform-security', 'secops@example.test'] });

  it('the CODEOWNERS lines cover .github/hooks/ (every file there), the setup steps and CODEOWNERS itself', () => {
    const rules = lines.filter((l) => !l.startsWith('#')).map((l) => l.split(' '));
    for (const r of rules) expect(r.slice(1)).toEqual(['@acme/platform-security', 'secops@example.test']);
    const covered = (file: string) => rules.some((r) => codeownersMatches(r[0]!, file));
    for (const file of ['.github/hooks/governagents.json', '.github/hooks/another.json', '.github/workflows/copilot-setup-steps.yml', '.github/CODEOWNERS']) expect({ file, covered: covered(file) }).toEqual({ file, covered: true });
    expect(covered('.github/workflows/ci.yml')).toBe(false);
    expect(copilotCodeownersLines({ owners: ['@octo'], codeownersPath: 'docs/CODEOWNERS' }).at(-1)).toBe('/docs/CODEOWNERS @octo');
  });

  it('a line with no valid owner would protect nothing, so the owners are required', () => {
    expect(() => copilotCodeownersLines({ owners: [] })).toThrow(/at least one code owner/);
    for (const o of ['acme', '@', '@acme team', '@-x', 'not an email']) expect(() => copilotCodeownersLines({ owners: [o] })).toThrow(/not a code owner/);
    expect(() => copilotCodeownersLines({ owners: ['@octo'], codeownersPath: '../CODEOWNERS' })).toThrow(/codeownersPath/);
  });

  it('the ruleset makes those lines binding on the default branch: a code owner\'s review, no force push, no deletion', () => {
    const r = JSON.parse(copilotRulesetJson()) as { name: string; target: string; enforcement: string; bypass_actors: unknown[]; conditions: { ref_name: { include: string[]; exclude: string[] } }; rules: Array<{ type: string; parameters?: Record<string, unknown> }> };
    expect(Object.keys(r).sort()).toEqual(['bypass_actors', 'conditions', 'enforcement', 'name', 'rules', 'target']);
    expect([r.name, r.target, r.enforcement]).toEqual([COPILOT_RULESET_NAME, 'branch', 'active']);
    expect(r.conditions.ref_name).toEqual({ include: ['~DEFAULT_BRANCH'], exclude: [] });
    expect(r.rules.map((x) => x.type)).toEqual(['deletion', 'non_fast_forward', 'pull_request']);
    const pr = r.rules.find((x) => x.type === 'pull_request')!.parameters!;
    // The five parameters the REST API requires on a pull_request rule, with the code owners' review on.
    expect(pr).toEqual({ required_approving_review_count: 1, dismiss_stale_reviews_on_push: true, require_code_owner_review: true, require_last_push_approval: true, required_review_thread_resolution: false });
    expect(r.bypass_actors).toEqual([]);
    // Together they cover both paths: every change on the default branch comes through a pull request, and a pull request that
    // touches .github/hooks/ or the setup steps needs a review from the owners those lines name.
    for (const file of [COPILOT_HOOKS_FILE, COPILOT_SETUP_STEPS_FILE]) expect(lines.some((l) => !l.startsWith('#') && codeownersMatches(l.split(' ')[0]!, file))).toBe(true);
  });
});

describe('copilotRepoGuidance', () => {
  it('names the ruleset, the firewall allowlist with the host, the trust in the console, and what waiting costs', () => {
    const text = copilotRepoGuidance({ host: 'app.swayantra.test', tenantSlug: 'acme' });
    expect(text).toContain('Merge this pull request into the default branch');
    expect(text).toContain('Apply the ruleset');
    expect(text).toContain('repos/<owner>/<repo>/rulesets');
    expect(text).toContain("Add app.swayantra.test to the Copilot cloud agent's firewall allowlist");
    expect(text).toContain('https://app.swayantra.test/t/acme/admin/runtimes (Agents, Tools, Sign in from GitHub Actions)');
    expect(text).toContain('up to 590 s');
    expect(text).toContain("counts against the job's time limit");
    expect(text).toContain('can read its short-lived key');
    expect(text).toContain('T3 except timeout, protected by repo rules only');
    // The setup-steps job's id-token: write may be the agent's too: no cloud or Vault trust may accept that job's tokens.
    expect(text).toContain('id-token: write');
    expect(text).toContain('GitHub OIDC tokens for any audience');
    expect(text).toContain("No cloud-provider or Vault trust (AWS, Azure, GCP, Vault) may accept tokens whose sub or job_workflow_ref matches this repository's copilot-setup-steps job");
    expect(copilotRepoGuidance({ host: 'app.swayantra.test', tenantSlug: 'acme', consoleOrigin: 'https://console.swayantra.test', timeoutSec: 300 })).toContain('https://console.swayantra.test/t/acme/admin/runtimes');
    expect(() => copilotRepoGuidance({ host: 'app.swayantra.test', tenantSlug: 'acme', consoleOrigin: 'http://console.swayantra.test' })).toThrow(/https origin/);
    expect(() => copilotRepoGuidance({ host: 'App', tenantSlug: 'acme' })).toThrow(/host/);
  });
});
