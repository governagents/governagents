/**
 * The managed Claude Code writer.
 *
 * Writes `managed-settings.d/50-governagents.json` beside `managed-settings.json`
 * (`/Library/Application Support/ClaudeCode/` on macOS, `/etc/claude-code/` on Linux; the path tables), from
 * `connector('claude-code').hookInstall.managed`:
 *
 *   hooks          PreToolUse, PostToolUse, UserPromptSubmit and SessionStart, each
 *                  { type: "command", command: "/usr/bin/env -i /usr/local/lib/governagents/governagents hook claude-code --timeout <s>",
 *                    timeout: <s>, onFailure: "block" } (PreToolUse 600 s);
 *   allowManagedHooksOnly: true;
 *   permissions.disableBypassPermissionsMode: "disable";
 *   sandbox        only with `--sandbox --egress-host <host>` (`./claude-sandbox.ts`): Claude Code's sandbox
 *                  with failIfUnavailable and a network allowlist of only the tenant's egress host.
 *
 * The managed-sources trap (code.claude.com/docs/en/managed-settings, read 2026-10-19). Claude Code ranks its
 * managed sources remote (server-managed settings) > MDM (the `com.anthropic.claudecode` managed preferences) >
 * the files (`managed-settings.json` and `managed-settings.d/*.json`, merged as one source). Under the default
 * `managedSourcesBehavior` of `"first-wins"` it applies only the highest-ranked source that delivers a policy
 * key and ignores the rest with no warning, so a drop-in is silently ignored when server-managed settings or an
 * MDM profile deliver anything. Before writing, the writer reads the sources this machine has (doctor's
 * `claudeManagedPolicy`, the reader Claude Code's own order is built into) and:
 *
 *   - **the files are the highest source in use** (or no source exists): the drop-in is part of that source, so
 *     writing it is writing there. Covered;
 *   - **an MDM profile delivers a policy key** without `"merge"`: the installer cannot write a configuration
 *     profile (MDM owns it, and macOS replaces the managed preferences), so it prints the keys to add to the
 *     profile, or `"managedSourcesBehavior": "merge"` (Claude Code v2.1.242+), and reports Claude Code as not
 *     covered by the drop-in. With `"merge"` in the profile the drop-in applies: covered;
 *   - **server-managed settings** (the cache `~/.claude/remote-settings.json` in an enrolled account, or
 *     `--claude-server-managed`): a machine installer cannot write them, so it prints the exact settings for the
 *     claude.ai admin console and reports Claude Code as not covered by the drop-in. Hooks delivered that way
 *     show each user an approval dialog, and rejecting it exits Claude Code;
 *   - **the selected source names a `policyHelper`**, whose output replaces every managed source, or a managed
 *     `disableAllHooks: true`, which unloads every managed hook: not covered, with what to change.
 *
 * In each "not covered" case the drop-in is still written (it applies once the higher source is gone or merges),
 * the other runtimes are still written and enrolled, and `install` exits `EXIT_CLAUDE_SERVER_MANAGED` (3).
 */
import { connector } from '@governagents/connectors';
import { createDoctorContext, type DoctorContext } from '../../doctor/context';
import { claudeManagedPolicy, type ClaudeManagedPolicy } from '../../doctor/hook-files';
import { configFileCandidates, tablePathApi } from '../../platform/index';
import type { RegistryApi } from '../../platform/registry-windows';
import type { JsonObject } from '../common';
import type { VerifyCheck } from '../types';
import { createManagedJsonWriter, managedFilePath, managedHookDocument, sysPath, type ManagedCoverage, type ManagedWriter, type ManagedWriterEnv } from './common';
import { claudeSandboxChecks, claudeSandboxNotes, claudeSandboxOwnedKeys, claudeSandboxState, installedSandboxEntry } from './claude-sandbox';

/** The registry as an elevated installer may read it for Claude Code: HKLM only (its own HKCU is SYSTEM's, not a developer's). */
const hklmOnly = (r: RegistryApi): RegistryApi => ({ ...r, get: (hive, key, name) => (hive === 'HKLM' ? r.get(hive, key, name) : null), names: (hive, key) => (hive === 'HKLM' ? r.names(hive, key) : null) });

/** The doctor context the managed writers read machine-wide sources through (under the test root, with the env's facts). */
export function managedDoctorContext(env: ManagedWriterEnv): DoctorContext {
  // On Windows, the Windows table and reads (no link followed), and the HKLM policy registry key as Claude Code's MDM source.
  if (env.io) return createDoctorContext({ fs: env.fs, exec: env.exec, platform: env.platform, home: env.windows?.roots.programData ?? 'C:\\ProgramData', projectDir: null, uid: null, ...(env.windows ? { registry: hklmOnly(env.windows.registry) } : {}) });
  return createDoctorContext({ ...(env.root ? { systemRoot: env.root } : {}), fs: env.fs, exec: env.exec, platform: env.platform, home: '/', projectDir: null, uid: 0 });
}

/** The cache of server-managed settings in each account's Claude Code config directory (code.claude.com/docs/en/server-managed-settings). */
export function serverManagedCaches(env: ManagedWriterEnv): string[] {
  const loc = env.platform.configFiles['claude-code.settings.user'];
  const out: string[] = [];
  for (const a of env.accounts) {
    // CLAUDE_CONFIG_DIR is the account's own environment, which a root installer does not see: the default directory is read.
    const P = tablePathApi(env.platform);
    const settings = loc ? configFileCandidates({ ...loc, overrides: [] }, { home: a.home, env: {} })[0]! : P.join(a.home, '.claude', 'settings.json');
    // On Windows <profile>\.claude\remote-settings.json.
    const cache = P.join(P.dirname(settings), 'remote-settings.json');
    try { env.fs.lstat(sysPath(env, cache)); out.push(cache); } catch { /* none */ }
  }
  return out;
}

const json = (doc: JsonObject) => JSON.stringify(doc, null, 2);

/** The managed policy each account sees from the sources a machine installer can read (MDM and the files). */
function policies(env: ManagedWriterEnv): Array<{ account: string | null; policy: ClaudeManagedPolicy | null }> {
  const ctx = managedDoctorContext(env);
  const loc = env.platform.configFiles['claude-code.settings.managed'];
  const accounts = env.accounts.length ? env.accounts.map((a) => a.name) : [null];
  return accounts.map((account) => ({ account, policy: claudeManagedPolicy(ctx, loc ? loc.path : null, account) }));
}

/**
 * Whether the drop-in applies on this machine. `ours` is the drop-in's document (the planned one, or the one on disk);
 * the sources are read from disk, the drop-in's own contribution aside.
 */
export async function claudeCodeCoverage(env: ManagedWriterEnv, dropin: string, ours: JsonObject): Promise<ManagedCoverage> {
  const remote = serverManagedCaches(env);
  if (env.options?.claudeServerManaged || remote.length > 0) {
    const why = env.options?.claudeServerManaged ? 'you said this machine gets Claude Code server-managed settings (--claude-server-managed)' : `server-managed settings are cached on this machine (${remote.join(', ')})`;
    return {
      state: 'admin-step',
      reason: 'server-managed',
      detail: `${why}: they rank above every file on the machine, so under Claude Code's default "first-wins" the drop-in ${dropin} is ignored, and a machine installer cannot write server-managed settings. Claude Code is not covered by the drop-in until the admin step below is done.`,
      settings: ours,
      steps: [
        `Add these settings in the claude.ai admin console (Organization settings > Claude Code > Managed settings):\n${json(ours)}`,
        'Hooks delivered through server-managed settings show each user a security approval dialog before Claude Code applies them, and a user who rejects it exits Claude Code (code.claude.com/docs/en/server-managed-settings).',
        `Or set "managedSourcesBehavior": "merge" in those server-managed settings (Claude Code v2.1.242 or later), so Claude Code also applies ${dropin}, which this installer wrote. Under "merge", list entries from every lower source are added, so turn it on only where every lower source is an administrator's.`,
      ],
    };
  }
  for (const { account, policy } of policies(env)) {
    if (!policy) continue;
    const who = account ? ` (as the account ${account} sees it)` : '';
    const mdm = policy.sources.find((x) => x.kind === 'mdm' && x.policy);
    if (mdm && policy.behavior !== 'merge' && env.io) {
      // On Windows Claude Code's MDM source is the policy registry value, which Group Policy or Intune owns.
      return {
        state: 'admin-step',
        reason: 'mdm-profile',
        detail: `the Claude Code policy registry value ${mdm.path} delivers managed settings: it ranks above the managed settings files, so under the default "first-wins" the drop-in ${dropin} is ignored. The installer does not edit an administrator's registry policy (Group Policy or Intune would put it back at the next refresh), so Claude Code is not covered by the drop-in until the admin step below is done.`,
        settings: ours,
        steps: [
          `Add these keys to the settings JSON your Group Policy or Intune deploys as ${mdm.path}:\n${json(ours)}`,
          `Or add "managedSourcesBehavior": "merge" to it (Claude Code v2.1.242 or later), so Claude Code also applies ${dropin}, which this installer wrote. Under "merge", list entries from every lower source are added.`,
        ],
      };
    }
    if (mdm && policy.behavior !== 'merge') {
      return {
        state: 'admin-step',
        reason: 'mdm-profile',
        detail: `an MDM profile delivers Claude Code managed settings${who} (${mdm.path}): it ranks above the files, so under the default "first-wins" the drop-in ${dropin} is ignored. A machine installer cannot write a configuration profile, so Claude Code is not covered by the drop-in until the admin step below is done.`,
        settings: ours,
        steps: [
          `Add these keys to the com.anthropic.claudecode configuration profile (nested settings as dictionaries, lists as arrays):\n${json(ours)}`,
          `Or add "managedSourcesBehavior": "merge" to that profile (Claude Code v2.1.242 or later), so Claude Code also applies ${dropin}. Under "merge", list entries from every lower source are added.`,
        ],
      };
    }
    const selected = policy.sources.find((x) => x.policy);
    if (policy.policyHelper && selected) {
      return {
        state: 'admin-step',
        reason: 'policy-helper',
        detail: `the selected managed source${who} (${selected.path}) names a policyHelper, whose output becomes the only managed settings Claude Code applies, so ${dropin} is not applied`,
        settings: ours,
        steps: [`Make the policyHelper emit these settings in its managedSettings object, or remove the helper:\n${json(ours)}`],
      };
    }
    if (policy.disableAllHooks === true) {
      return {
        state: 'admin-step',
        reason: 'managed-disable-all-hooks',
        detail: `the managed settings${who} (${policy.path}) set disableAllHooks: true, which unloads every managed hook, Govern Agents' included`,
        steps: [`Remove "disableAllHooks": true from ${policy.path}.`],
      };
    }
  }
  return { state: 'covered', detail: `${dropin} is part of the highest managed source on this machine (the managed settings files${env.io ? '; no policy registry value delivers settings' : ''}), so Claude Code applies it to every account` };
}

export function managedClaudeCodeWriter(env: ManagedWriterEnv): ManagedWriter {
  const def = connector('claude-code');
  return createManagedJsonWriter({
    runtime: 'claude-code',
    label: 'Claude Code',
    install: def?.hookInstall,
    mcpBridge: def?.mcpBridgeInstall,
    coverage: async (e, spec, ours) => claudeCodeCoverage(e, managedFilePath(e, spec.file), ours ?? managedHookDocument(spec, e.binary, claudeSandboxOwnedKeys(e))),
    notes: (e, spec) => [
      `Claude Code before v${spec.minimumVersion?.version ?? '2.1.295'} ignores onFailure, so a hook that cannot start lets the call through there; governagents doctor reports each account's Claude Code version`,
      // The managed sandbox, what it costs and leaves out (the sources of the first account, as Claude Code reads them).
      // Not offered on Windows ().
      ...(e.io ? ['managed sandbox: not offered on Windows (Claude Code\'s managed sandbox and the command-path wrapper are macOS and Linux only), so network from Claude Code\'s shell commands is governed by the managed hooks only'] : claudeSandboxNotes(e, claudeSandboxState(e, spec), policies(e)[0]?.policy?.sources ?? [])),
      // How the entries start on Windows (the exec form; the Windows capture confirms it).
      ...(e.io ? ['on Windows the entries use Claude Code\'s exec form (command is the quoted machine-wide governagents.exe, args its words, no shell), with onFailure "block": a missing or failing hook blocks the call on Claude Code v2.1.295 and later (the Windows run of the 0.8 failure modes confirms it; live)'] : []),
    ],
    ownedKeys: (e) => claudeSandboxOwnedKeys(e),
    async verify(e, spec) {
      const dropin = managedFilePath(e, spec.file);
      if (serverManagedCaches(e).length > 0 || e.options?.claudeServerManaged) return [];
      const checks: VerifyCheck[] = [];
      const sandbox = installedSandboxEntry(e, spec);
      for (const { account, policy } of policies(e)) {
        const who = account ? ` for ${account}` : '';
        if (!policy || !policy.ourHooks) {
          checks.push({ id: `applied${account ? `:${account}` : ''}`, ok: false, detail: `the managed settings Claude Code applies${who} do not hold the Govern Agents hooks (${policy ? `applied: ${policy.path}; ${policy.behavior}` : 'no managed source found'}), so ${dropin} is not in force`, path: dropin });
          continue;
        }
        checks.push({ id: `applied${account ? `:${account}` : ''}`, ok: true, detail: `Claude Code applies ${policy.path}${who}, with the Govern Agents hooks`, path: dropin });
        if (policy.allowManagedHooksOnly !== true) checks.push({ id: `allow-managed-hooks-only${account ? `:${account}` : ''}`, ok: false, detail: `a later managed file sets allowManagedHooksOnly to ${String(policy.allowManagedHooksOnly)}${who}, so user and project hooks run beside Govern Agents'`, path: dropin });
        if (policy.errors.length) checks.push({ id: `managed-source-error${account ? `:${account}` : ''}`, ok: false, detail: `${policy.errors[0]}: Claude Code refuses to start on a managed document it cannot parse`, path: dropin });
        // Where the drop-in holds our sandbox block, what Claude Code applies must keep it and its one host.
        if (sandbox) checks.push(...claudeSandboxChecks(policy, sandbox, account, dropin));
      }
      return checks;
    },
  }, env);
}
