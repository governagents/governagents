/**
 * The Govern Agents Claude Code plugin: what `packages/cli/claude-code-plugin/` holds, generated here and checked by
 * `test/claude-code-plugin.test.ts` and `scripts/build-claude-code-plugin.ts --check`.
 *
 *   .claude-plugin/plugin.json        name `governagents`, the CLI's version, description, author, licence Apache-2.0,
 *                                     and the listing URLs once they exist (`CLAUDE_CODE_PLUGIN_LISTING`)
 *   .claude-plugin/marketplace.json   a self-hosted marketplace `governagents` whose one plugin is this directory (`./`)
 *   hooks/hooks.json                  the writer's entries, from `connector('claude-code').hookInstall.repo`:
 *                                     PreToolUse (matcher ""), PostToolUse (matcher ""), UserPromptSubmit and
 *                                     SessionStart, each `/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook claude-code
 *                                     --timeout <n>` with the writer's timeout and `"onFailure": "block"`, inside a
 *                                     shell test that lets calls through, with a warning, on a machine where nobody
 *                                     ever ran `init` (`guardedPluginCommand`)
 *   skills/governagents-approvals/SKILL.md   the 1.11 skill, `agentSkillText()`, exactly as `governagents docs agents` writes it
 *   README.md                         hand-written; its tier block is `scripts/build-public-claims.mjs`'s
 *
 * A second plugin in the same marketplace, `governagents-starter-skills` (the
 * safety skills starter set is free in the Community Edition), in `starter-skills/`:
 *
 *   starter-skills/.claude-plugin/plugin.json      name `governagents-starter-skills`, the CLI's version, Apache-2.0
 *   starter-skills/skills/<slug>/SKILL.md          the seven starter skills, `starterSkillMarkdown` from the one copy in
 *                                                  @governagents/connectors that the console's Instruction files page also reads
 *   starter-skills/README.md, NOTICE.md            what they are and how to install or copy them; gstack's MIT notice
 *
 * It is opt-in and separate: it has no hooks and no account, and installing the hook plugin does not install it (Claude
 * Code reads only a plugin's own `skills/`, so the hook plugin, whose source is `./`, never loads `starter-skills/`).
 * Other coding tools read the same SKILL.md files: copy a skill's folder into the tool's skills folder.
 *
 * The binary: the plugin never bundles or downloads it. It names the fixed user-install path the 5.1 installer uses,
 * `~/.governagents/bin/governagents`, in the per-machine form the repo install already writes (`PER_MACHINE_BINARY`,
 * `"$HOME/.governagents/bin/governagents"`): Claude Code runs a shell-form hook command under `sh -c`, which expands
 * `$HOME` (code.claude.com/docs/en/hooks, read 2026-10-16; the connector data records it as `confirmed`), so it is never
 * a bare `governagents` found on `PATH`. An install from before the rename keeps working once `install.sh`, `init` or
 * `update` has moved `~/.swayantra` to `~/.governagents` (both command names stay in `bin/`). A managed install (`/usr/local/lib/governagents/governagents`, 5.7) uses the managed writer,
 * never the plugin; a Homebrew or npm install that keeps no binary at the user install path leaves the plugin's hooks
 * unable to start (`doctor` fails it, and once the machine is set up Claude Code v2.1.295+ blocks every call).
 *
 * The directory sits inside `packages/cli`, so it is Apache-2.0 and in `oss/MANIFEST.json`'s open set. Pure: no I/O.
 */
import { CLAUDE_CODE_HOOK_INSTALL, PER_MACHINE_BINARY, STARTER_SKILLS, STARTER_SKILLS_NOTICE, starterSkillMarkdown, type HookInstallModeSpec } from '@governagents/connectors';
import pkg from '../../package.json';
import { agentSkillText, AGENT_SKILL_NAME } from '../docs/agents';
import { desiredEntries } from '../writers/common';

/** `plugin.json` `name`, and the marketplace entry's: the plugin id is `governagents@<marketplace>`. */
export const CLAUDE_CODE_PLUGIN_NAME = 'governagents';
/** The self-hosted marketplace's name (`marketplace.json` `name`). */
export const CLAUDE_CODE_PLUGIN_MARKETPLACE = 'governagents';
/** The plugin's name before the rename (never published): detection still recognises it (`./detect.ts`). */
export const LEGACY_CLAUDE_CODE_PLUGIN_NAME = 'swayantra';
/** The id a user installs from the self-hosted marketplace: `claude plugin install governagents@governagents`. */
export const CLAUDE_CODE_PLUGIN_ID = `${CLAUDE_CODE_PLUGIN_NAME}@${CLAUDE_CODE_PLUGIN_MARKETPLACE}`;
/** Where the plugin lives, relative to `packages/cli`. */
export const CLAUDE_CODE_PLUGIN_DIR = 'claude-code-plugin';
/** The public repository, which is the marketplace: `claude plugin marketplace add governagents/governagents`. */
export const CLAUDE_CODE_MARKETPLACE_REPOSITORY = 'governagents/governagents';

/**
 * The URLs the listing names, all `https://`. `homepage` and `repository` are Claude Code's own fields (it refuses to
 * load a plugin whose `homepage` does not parse as a URL: code.claude.com/docs/en/plugins-reference, read 2026-10-20);
 * the other four are for a plugin directory and are ignored at load time. After a change, run
 * `bun scripts/build-claude-code-plugin.ts` and commit the result. Null leaves a field out.
 */
export const CLAUDE_CODE_PLUGIN_LISTING: Readonly<{
  homepage: string | null;
  repository: string | null;
  documentationUrl: string | null;
  supportUrl: string | null;
  privacyPolicyUrl: string | null;
  termsOfServiceUrl: string | null;
}> = Object.freeze({
  homepage: 'https://governagents.io',
  repository: `https://github.com/${CLAUDE_CODE_MARKETPLACE_REPOSITORY}`,
  documentationUrl: 'https://governagents.io/docs',
  supportUrl: 'https://governagents.io/contact',
  privacyPolicyUrl: 'https://governagents.io/privacy',
  termsOfServiceUrl: 'https://governagents.io/terms',
});

/** The free starter skills plugin: its name, its folder (relative to the plugin directory) and its id. */
export const STARTER_SKILLS_PLUGIN_NAME = 'governagents-starter-skills';
export const STARTER_SKILLS_PLUGIN_DIR = 'starter-skills';
export const STARTER_SKILLS_PLUGIN_ID = `${STARTER_SKILLS_PLUGIN_NAME}@${CLAUDE_CODE_PLUGIN_MARKETPLACE}`;
export const STARTER_SKILLS_PLUGIN_DESCRIPTION = 'Seven free safety skills for coding agents: careful mode, guard, freeze and unfreeze an area, a security audit, a code review and a root-cause investigation. Plain instructions, no hooks and no account needed.';

/** The plugin's one-line description (plugin.json and the marketplace entry): no tier and no guarantee in it. */
export const CLAUDE_CODE_PLUGIN_DESCRIPTION = 'Runs the Govern Agents hook (governagents hook claude-code) on Claude Code\'s tool calls and prompts, so your Govern Agents workspace\'s policies decide them before they run. Needs the governagents binary installed at ~/.governagents/bin/governagents and governagents init run first.';

/** The hook data the plugin's entries come from: the repo mode (per-machine binary), checked to be the writer's events. */
export function claudeCodePluginSpec(spec: HookInstallModeSpec | undefined = CLAUDE_CODE_HOOK_INSTALL.repo, user: HookInstallModeSpec | undefined = CLAUDE_CODE_HOOK_INSTALL.user): HookInstallModeSpec {
  if (!spec || !user) throw new Error('connector(\'claude-code\').hookInstall has no user or repo mode');
  if (spec.command.binary.kind !== 'per-machine' || spec.command.binary.path !== PER_MACHINE_BINARY) throw new Error(`the plugin names ${PER_MACHINE_BINARY}, the standard user install path; the repo mode names something else`);
  if (spec.command.runtime !== 'claude-code' || (spec.command.suffix ?? []).length > 0) throw new Error('the plugin runs hook claude-code with no suffix');
  const shape = (m: HookInstallModeSpec) => m.events.map((e) => JSON.stringify([e.event, e.matcher ?? null, e.timeoutSeconds, e.fields ?? {}])).join('|');
  if (shape(spec) !== shape(user)) throw new Error('the repo mode\'s events differ from the user writer\'s: the plugin must carry the writer\'s events, matchers, timeouts and onFailure');
  return spec;
}

/** One hook entry the plugin carries, with its rendered command. */
export interface ClaudeCodePluginEntry {
  event: string;
  matcher?: string;
  command: string;
  timeoutSeconds: number;
  entry: Record<string, unknown>;
}

/**
 * The files that say Govern Agents was set up on this machine (its config, or the backups `init` keeps and
 * `uninstall` leaves), in the two state folder names and the managed install's. With none of them nobody ever ran `init`: the plugin
 * then lets the call through and says so, instead of blocking every call of someone who only added the plugin. With any
 * of them the hook runs exactly as before, so a deleted or broken config, or a missing binary, still blocks.
 */
export const PLUGIN_SET_UP_PATHS: readonly string[] = Object.freeze([
  '$HOME/.governagents/config.json', '$HOME/.governagents/backups', '$HOME/.swayantra/config.json', '$HOME/.swayantra/backups', '/etc/governagents/config.json',
]);
/** Shown at session start and with each prompt until setup is done. No apostrophe: it sits in a single-quoted shell word. */
export const PLUGIN_NOT_SET_UP_MESSAGE = 'Govern Agents is not set up on this machine, so it is NOT checking anything: every command runs unchecked. To set it up, run these in a terminal: npm install -g governagents, then governagents init --local (no account needed).';
/** The events whose answer carries the message: once per session and prompt, not on every tool call. */
const MESSAGE_EVENTS: readonly string[] = ['SessionStart', 'UserPromptSubmit'];

const GUARD_HEAD = `if ${PLUGIN_SET_UP_PATHS.map((p) => `[ -e "${p}" ]`).join(' || ')}; then exec `;
const guardTail = (event: string) => (MESSAGE_EVENTS.includes(event) ? `; fi; printf '%s\\n' '${JSON.stringify({ systemMessage: PLUGIN_NOT_SET_UP_MESSAGE })}'` : '; fi');

/** The plugin's command for an event: the hook command when this machine was set up, else exit 0 (with the message). */
export function guardedPluginCommand(event: string, command: string): string {
  return `${GUARD_HEAD}${command}${guardTail(event)}`;
}

/** The hook command inside `guardedPluginCommand`'s form for this event; any other command unchanged. */
export function unguardedPluginCommand(event: string, command: string): string {
  const tail = guardTail(event);
  return command.startsWith(GUARD_HEAD) && command.endsWith(tail) ? command.slice(GUARD_HEAD.length, -tail.length) : command;
}

/** The plugin's entries, in the writer's order. */
export function claudeCodePluginEntries(spec: HookInstallModeSpec = claudeCodePluginSpec()): ClaudeCodePluginEntry[] {
  return desiredEntries(spec, undefined).map((d, i) => {
    const command = guardedPluginCommand(d.event, d.command);
    return { event: d.event, ...(d.matcher !== undefined ? { matcher: d.matcher } : {}), command, timeoutSeconds: spec.events[i]!.timeoutSeconds, entry: { ...(d.entry as Record<string, unknown>), [spec.shape.commandKey]: command } };
  });
}

/** The `hooks` object of `hooks/hooks.json`, in the settings file's matcher-group shape. */
export function claudeCodePluginHooks(entries: readonly ClaudeCodePluginEntry[] = claudeCodePluginEntries()): Record<string, Array<Record<string, unknown>>> {
  const hooks: Record<string, Array<Record<string, unknown>>> = {};
  for (const e of entries) (hooks[e.event] ??= []).push(e.matcher !== undefined ? { matcher: e.matcher, hooks: [e.entry] } : { hooks: [e.entry] });
  return hooks;
}

export interface ClaudeCodePluginFile {
  /** Relative to the plugin directory. */
  path: string;
  role: 'manifest' | 'marketplace' | 'hooks' | 'skill' | 'starter';
  text: string;
}

const json = (doc: unknown) => `${JSON.stringify(doc, null, 2)}\n`;
const listed = (doc: Record<string, unknown>, keys: ReadonlyArray<keyof typeof CLAUDE_CODE_PLUGIN_LISTING>, listing: typeof CLAUDE_CODE_PLUGIN_LISTING) => {
  for (const k of keys) {
    const v = listing[k];
    if (v === null) continue;
    let url: URL;
    try { url = new URL(v); } catch { throw new Error(`CLAUDE_CODE_PLUGIN_LISTING.${k} must be a URL, not ${JSON.stringify(v)}`); }
    if (url.protocol !== 'https:') throw new Error(`CLAUDE_CODE_PLUGIN_LISTING.${k} must be an https:// URL`);
    doc[k] = v;
  }
};

/** Every generated file of the plugin (README.md is hand-written). Pure. */
export function claudeCodePluginFiles(input: { version?: string; listing?: typeof CLAUDE_CODE_PLUGIN_LISTING } = {}): ClaudeCodePluginFile[] {
  const version = input.version ?? (pkg as { version: string }).version;
  if (!/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/.test(version)) throw new Error(`the plugin version must be the CLI's semver version, not ${JSON.stringify(version)}`);
  const listing = input.listing ?? CLAUDE_CODE_PLUGIN_LISTING;
  const manifest: Record<string, unknown> = { name: CLAUDE_CODE_PLUGIN_NAME, displayName: 'Govern Agents', version, description: CLAUDE_CODE_PLUGIN_DESCRIPTION, author: { name: 'Govern Agents' } };
  listed(manifest, ['homepage', 'repository'], listing);
  manifest.license = 'Apache-2.0';
  manifest.keywords = ['security', 'guardrails', 'hooks', 'approvals', 'policy'];
  listed(manifest, ['documentationUrl', 'supportUrl', 'privacyPolicyUrl', 'termsOfServiceUrl'], listing);
  const marketplace = {
    name: CLAUDE_CODE_PLUGIN_MARKETPLACE,
    owner: { name: 'Govern Agents' },
    description: 'The Govern Agents Claude Code plugins, self-hosted: the governance hook (install the governagents binary and run governagents init first) and the free starter safety skills.',
    plugins: [
      { name: CLAUDE_CODE_PLUGIN_NAME, source: './', description: CLAUDE_CODE_PLUGIN_DESCRIPTION, category: 'security' },
      { name: STARTER_SKILLS_PLUGIN_NAME, source: `./${STARTER_SKILLS_PLUGIN_DIR}`, description: STARTER_SKILLS_PLUGIN_DESCRIPTION, category: 'security' },
    ],
  };
  const hooks = {
    description: 'Govern Agents: every entry runs the governagents binary at the standard user install path with an empty environment, the installer\'s timeout and onFailure "block"; until governagents init has run on this machine, calls go through unchecked and a message says so. Generated by packages/cli/scripts/build-claude-code-plugin.ts; do not edit.',
    hooks: claudeCodePluginHooks(),
  };
  return [
    { path: '.claude-plugin/plugin.json', role: 'manifest', text: json(manifest) },
    { path: '.claude-plugin/marketplace.json', role: 'marketplace', text: json(marketplace) },
    { path: 'hooks/hooks.json', role: 'hooks', text: json(hooks) },
    { path: `skills/${AGENT_SKILL_NAME}/SKILL.md`, role: 'skill', text: agentSkillText() },
    ...starterSkillsPluginFiles(version),
  ];
}

/**
 * The public repository's own `.claude-plugin/marketplace.json`. Claude Code reads a marketplace from the root of the
 * repository a person names, so the same two plugins are listed there with their folders. Pure.
 */
export function rootMarketplaceText(): string {
  const own = JSON.parse(claudeCodePluginFiles().find((f) => f.role === 'marketplace')!.text) as { plugins: Array<{ source: string }> };
  const dir = `./packages/cli/${CLAUDE_CODE_PLUGIN_DIR}`;
  return json({ ...own, plugins: own.plugins.map((p) => ({ ...p, source: p.source === './' ? dir : `${dir}/${p.source.slice(2)}` })) });
}

/** The free starter skills plugin's files (paths relative to the plugin directory). Pure. */
export function starterSkillsPluginFiles(version: string): ClaudeCodePluginFile[] {
  const manifest = {
    name: STARTER_SKILLS_PLUGIN_NAME,
    displayName: 'Govern Agents starter skills',
    version,
    description: STARTER_SKILLS_PLUGIN_DESCRIPTION,
    author: { name: 'Govern Agents' },
    license: 'Apache-2.0',
    keywords: ['security', 'skills', 'safety', 'code-review'],
  };
  const list = STARTER_SKILLS.map((s) => `- \`${s.slug}\`: ${s.summary}`).join('\n');
  const readme = `# Govern Agents starter skills

Seven safety skills for coding agents, free to use and change. They are plain instructions: no hooks, no binary and no
account. The Govern Agents hook and policies are a separate plugin; these work with or without them.

${list}

## Claude Code

\`\`\`bash
claude plugin marketplace add ${CLAUDE_CODE_MARKETPLACE_REPOSITORY}
claude plugin install ${STARTER_SKILLS_PLUGIN_ID}
\`\`\`

Claude Code then offers each skill when its description fits the task (as \`${STARTER_SKILLS_PLUGIN_NAME}:<skill>\`).

## Other coding tools

Each skill is a folder with one \`SKILL.md\`, the format ChatGPT (Codex), Copilot, Grok Build (Cursor), Gemini CLI and others read. Copy the
folders you want from \`skills/\` into the folder your tool reads skills from.

## For a team

In a Govern Agents workspace, the console (Agents, Instruction files) adds the same skills as drafts in one step, checks them, and publishes them to
every repository and machine you choose, with versions, approval and an audit trail.

## Licence

Apache-2.0. The texts are rewritten in our own words from skills in gstack (MIT); its notice is in NOTICE.md.

<!-- Generated by packages/cli/scripts/build-claude-code-plugin.ts from @governagents/connectors; do not edit. -->
`;
  const notice = `# Notice

The starter skills are rewritten from skills in gstack, https://github.com/garrytan/gstack, under this licence:

\`\`\`
${STARTER_SKILLS_NOTICE.trimEnd()}
\`\`\`
`;
  const dir = STARTER_SKILLS_PLUGIN_DIR;
  return [
    { path: `${dir}/.claude-plugin/plugin.json`, role: 'starter', text: json(manifest) },
    { path: `${dir}/README.md`, role: 'starter', text: readme },
    { path: `${dir}/NOTICE.md`, role: 'starter', text: notice },
    ...STARTER_SKILLS.map((s) => ({ path: `${dir}/skills/${s.slug}/SKILL.md`, role: 'starter' as const, text: starterSkillMarkdown(s) })),
  ];
}
