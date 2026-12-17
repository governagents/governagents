/**
 * Policies-as-code layout:
 *   <dir>/<slug>.cedar          the policy (file name = slug)
 *   <dir>/<slug>.test.json      cases: [{ name, principal?, action?, resource, context?, expected: "allow" | "deny" }],
 *                               or [{ name, command, runtime?, cwd?, workspaceRoot?, expected }]:
 *                               the command is classified locally, as the server's classify step does
 *   <dir>/bindings.json         { "<slug>": { "mode": "observe|warn|approve|enforce", "name"?: string, "description"?: string } }
 *
 * The floor packs (`coding-agent-critical`, `coding-agent-files-critical`) are
 * locked at enforce on the server; a `bindings.json` that
 * gives one another mode gets a warning here, and `policy plan` / `apply`
 * list that change as refused.
 */
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import * as path from 'node:path';
import { isFloorPackSlug, type EnforcementMode } from '@governagents/policy';

export interface PolicyTestCase {
  name: string;
  principal?: Record<string, unknown>;
  action?: string;
  /** `resource.attributes` are the resource's top-level attributes as Cedar sees them. */
  resource: Record<string, unknown> & { actionClass?: string; attributes?: Record<string, unknown> };
  context?: Record<string, unknown>;
  expected: 'allow' | 'deny';
  /**
   * A shell command a coding agent runs. The case is
   * classified locally (`classifyCommand`, `toResourceAttributes`) and evaluated on the
   * `coding-agent/shell` resource the server's classify step builds for a hook call, so a case
   * can be written as the command instead of its classifier fields. `resource` may then be
   * omitted; its fields still override the derived ones.
   */
  command?: string | string[];
  /** With `command`: the runtime that runs it (default `claude-code`). */
  runtime?: string;
  /** With `command`: the tool family (only `shell` today, the default). */
  family?: string;
  /** With `command`: the working directory and workspace root the hook would report (paths outside the workspace raise their own risk ids). */
  cwd?: string;
  workspaceRoot?: string;
}

export interface LocalPolicy {
  slug: string;
  name: string;
  description: string | null;
  cedar: string;
  file: string;
  tests: PolicyTestCase[];
  mode: EnforcementMode;
}

export interface LoadedPolicyDir { dir: string; policies: LocalPolicy[]; warnings: string[] }

const MODES: EnforcementMode[] = ['observe', 'warn', 'approve', 'enforce'];

export function loadPolicyDir(dir: string): LoadedPolicyDir {
  const abs = path.resolve(dir);
  if (!existsSync(abs)) throw new Error(`policy directory not found: ${abs}`);
  const warnings: string[] = [];
  const bindingsFile = path.join(abs, 'bindings.json');
  const bindings = existsSync(bindingsFile) ? (JSON.parse(readFileSync(bindingsFile, 'utf8')) as Record<string, { mode?: string; name?: string; description?: string }>) : {};
  const policies: LocalPolicy[] = [];
  for (const entry of readdirSync(abs).sort()) {
    if (!entry.endsWith('.cedar')) continue;
    const slug = entry.slice(0, -'.cedar'.length);
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(slug)) { warnings.push(`${entry}: file name is not a valid slug (lowercase, digits, dashes)`); continue; }
    const cedar = readFileSync(path.join(abs, entry), 'utf8');
    const testFile = path.join(abs, `${slug}.test.json`);
    let tests: PolicyTestCase[] = [];
    if (existsSync(testFile)) {
      const raw = JSON.parse(readFileSync(testFile, 'utf8')) as Array<Record<string, unknown>>;
      tests = raw.map((t, i) => {
        const expected = (t.expected ?? t.expect) as string;
        if (expected !== 'allow' && expected !== 'deny') throw new Error(`${slug}.test.json[${i}]: expected must be "allow" or "deny"`);
        // A `command` case needs no resource (it is the coding-agent shell resource).
        const command = t.command;
        const hasCommand = typeof command === 'string' || (Array.isArray(command) && command.length > 0 && command.every((x) => typeof x === 'string'));
        if (command !== undefined && !hasCommand) throw new Error(`${slug}.test.json[${i}]: command must be a string or an array of strings`);
        if (hasCommand && t.family !== undefined && t.family !== 'shell') throw new Error(`${slug}.test.json[${i}]: a command case is a shell command (family "shell")`);
        if (!hasCommand && (!t.resource || typeof t.resource !== 'object')) throw new Error(`${slug}.test.json[${i}]: resource is required`);
        const opt = (k: string) => (typeof t[k] === 'string' ? { [k]: t[k] as string } : {});
        return {
          name: String(t.name ?? `case ${i + 1}`),
          principal: t.principal as Record<string, unknown> | undefined,
          action: t.action as string | undefined,
          resource: (t.resource && typeof t.resource === 'object' ? t.resource : {}) as PolicyTestCase['resource'],
          context: t.context as Record<string, unknown> | undefined,
          expected,
          ...(hasCommand ? { command: command as string | string[], ...opt('runtime'), ...opt('family'), ...opt('cwd'), ...opt('workspaceRoot') } : {}),
        };
      });
    }
    const b = bindings[slug] ?? {};
    const mode = MODES.includes(b.mode as EnforcementMode) ? (b.mode as EnforcementMode) : 'enforce';
    if (b.mode && !MODES.includes(b.mode as EnforcementMode)) warnings.push(`bindings.json ${slug}: unknown mode ${b.mode}, using enforce`);
    // The server refuses a floor pack below enforce; this only says so before plan or apply.
    if (isFloorPackSlug(slug) && mode !== 'enforce') warnings.push(`bindings.json ${slug}: ${mode} is below the safety floor; ${slug} is locked at enforce, so plan and apply refuse it`);
    policies.push({ slug, name: b.name ?? slug.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()), description: b.description ?? null, cedar, file: entry, tests, mode });
  }
  for (const slug of Object.keys(bindings)) if (!policies.some((p) => p.slug === slug)) warnings.push(`bindings.json names ${slug} but there is no ${slug}.cedar`);
  return { dir: abs, policies, warnings };
}

/** Whitespace-insensitive equality for "did the policy change". */
export function normalizeCedar(cedar: string): string {
  return cedar.replace(/\/\/[^\n]*/g, '').replace(/\s+/g, ' ').trim();
}
