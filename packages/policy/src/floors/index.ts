/**
 * `@swayantra/policy/floors`: the offline floor compiler ("Offline floors per runtime, critical tier
 * only").
 *
 * `compileNativeFloor(runtime)` turns the critical-tier risk ids into the
 * runtime's own deny rules: Claude Code `permissions.deny` and the Cursor CLI
 * `permissions.deny`, Codex `prefix_rule`s and `deny_read` and Copilot
 * managed `permissions.deny` (2b.3). Native deny rules always beat a hook
 * allow, so only ids that are critical in the text the rule matches compile
 * (`./specs.ts` says which and why); an approve-tier rule would make remote
 * approval impossible.
 *
 * Consumers: This writes the Claude Code and Cursor CLI rules into user configs
 * (`~/.claude/settings.json`, the Cursor CLI config), the follow-up the Codex
 * rules file (`renderCodexRulesFile`), and managed configs (Claude Code
 * managed settings, `codexRequirementsFragment` for `requirements.toml`,
 * `copilotManagedSettingsFragment` for the Copilot managed-settings file, which
 * is a tenant opt-in). A user install's rules can be edited by the user (T5);
 * only a managed install makes them T2.
 *
 * `catalogVersion` names the rule set: `NATIVE_FLOOR_VERSION`, bumped by hand
 * whenever a compiled rule changes on any runtime (`test/floors.test.ts`
 * compares the rules with the committed snapshot
 * `test/fixtures/floors/compiled.json`), plus the tier map's hash, so a catalog
 * change shows in the version too. A writer records it with the rules it wrote,
 * and `doctor` can tell a stale floor.
 *
 * Cedar-free: it imports the catalog, the tier map's hash and the parser
 * (for `matchNativeRule`) only, so the CLI that writes the configs can embed
 * it (`test/import-boundary.test.ts`).
 */
import { RISK_IDS, type RiskId } from '../commands/catalog';
import { TIER_MAP_HASH } from '../commands/tier-map';
import { claudeCodeRule } from './claude-code';
import { codexRules } from './codex';
import { copilotRules } from './copilot';
import { cursorCliRule } from './cursor-cli';
import { FLOOR_SPECS, NATIVE_FLOOR_RUNTIMES, type FloorSpec, type NativeFloorRuntime } from './specs';

export * from './claude-code';
export * from './codex';
export * from './copilot';
export * from './cursor-cli';
export * from './match';
export * from './specs';

/**
 * Bump whenever any compiled rule changes; the snapshot test fails until it is bumped and the snapshot rewritten.
 * 2: Codex and Copilot (2b.3), and Copilot CLI's user configuration files (`~/.copilot/hooks/**`, `settings.json`,
 * `mcp-config.json`) on every runtime.
 * 3: Stage B part 2 of the rename. Every version 2 rule is kept as it was; the new rules name the CLI's new names
 * (`governagents`, `governagentsd`, `@governagents/cli`, `~/.governagents`, `/opt/governagents`), or two removal forms under both names: `yarn global remove` and pnpm's `-w`/`--workspace-root`.
 */
export const NATIVE_FLOOR_VERSION = 3;

/** The compiled floor's version: the rule-set version and the first 12 hex characters of the tier map's hash. */
export const NATIVE_FLOOR_CATALOG_VERSION = `swayantra-floors/${NATIVE_FLOOR_VERSION}+tiers.${TIER_MAP_HASH.slice(0, 12)}`;

export interface NativeFloorRule {
  /** The rule text, in the runtime's syntax. */
  rule: string;
  /** The critical-tier risk id it enforces. */
  riskId: RiskId;
}

export interface NativeFloorSkip {
  riskId: RiskId;
  /** The spec, as `program args` or the anchored path glob. */
  spec: string;
  reason: string;
}

export interface NativeFloor {
  runtime: NativeFloorRuntime;
  rules: NativeFloorRule[];
  catalogVersion: string;
  /**
   * Specs this runtime cannot express with what the caller gave (the Cursor CLI's home-directory paths without
   * `homeDir`). A spec the runtime's syntax cannot express at all (a glob inside a word on Codex or Copilot, a write
   * path on Codex) is not compiled and not listed here: `specAppliesTo` says which.
   */
  skipped: NativeFloorSkip[];
}

export interface CompileNativeFloorOptions {
  credentialDenyPaths?: readonly string[];
  /**
   * The developer's home directory (absolute, no glob characters). The Cursor
   * CLI reference does not document `~`, so its home-directory rules are
   * written as absolute paths; without this they are skipped. Claude Code,
   * Codex and Copilot write `~/` and ignore it.
   */
  homeDir?: string;
}

export function isNativeFloorRuntime(v: unknown): v is NativeFloorRuntime {
  return typeof v === 'string' && (NATIVE_FLOOR_RUNTIMES as readonly string[]).includes(v);
}

function describeSpec(spec: FloorSpec): string {
  if (spec.kind === 'command') return `${spec.program} ${spec.args ?? '*'}`;
  return `${spec.access} ${spec.anchor === 'home' ? '~/' : spec.anchor === 'root' ? '/' : '**/'}${spec.glob}`;
}

/**
 * The native deny rules for one runtime, from the critical tier only. Rules
 * come in `FLOOR_SPECS` order with duplicates removed, so the output is
 * stable and a writer's diff shows exactly what changed.
 */
export function compileNativeFloor(runtime: NativeFloorRuntime, options: CompileNativeFloorOptions = {}): NativeFloor {
  if (!isNativeFloorRuntime(runtime)) throw new Error(`no native floor compiler for ${String(runtime)} (the compilers are ${NATIVE_FLOOR_RUNTIMES.join(', ')})`);
  const home = options.homeDir;
  if (home !== undefined && (!home.startsWith('/') || /[*?[\]{}()\s]/.test(home) || home.length < 2)) {
    throw new Error('homeDir must be an absolute path with no glob characters, parentheses or whitespace');
  }
  const homeDir = home?.replace(/\/+$/, '');
  const rules: NativeFloorRule[] = [];
  const skipped: NativeFloorSkip[] = [];
  const seen = new Set<string>();
  const credentialSpecs: FloorSpec[] = (options.credentialDenyPaths ?? []).map((path) => ({
    kind: 'path', riskId: 'secrets.standing-credential', pin: 'critical', access: 'read',
    anchor: path.startsWith('~/') ? 'home' : path.startsWith('/') ? 'root' : 'project',
    glob: path.replace(/^(?:~\/|\/|\*\*\/)/, ''), examples: [],
  }));
  for (const spec of [...FLOOR_SPECS, ...credentialSpecs]) {
    let texts: string[];
    if (runtime === 'claude-code') {
      const rule = claudeCodeRule(spec);
      texts = rule === null ? [] : [rule];
    } else if (runtime === 'codex') {
      texts = codexRules(spec);
    } else if (runtime === 'copilot') {
      texts = copilotRules(spec);
    } else {
      const r = cursorCliRule(spec, homeDir);
      if (r && 'skipped' in r) {
        skipped.push({ riskId: spec.riskId, spec: describeSpec(spec), reason: r.skipped });
        continue;
      }
      texts = r?.rules ?? [];
    }
    for (const rule of texts) {
      if (seen.has(rule)) continue;
      seen.add(rule);
      rules.push({ rule, riskId: spec.riskId });
    }
  }
  return { runtime, rules, catalogVersion: NATIVE_FLOOR_CATALOG_VERSION, skipped };
}

/** The risk ids any runtime's floor enforces, in catalog order. */
export function nativeFloorRiskIds(): RiskId[] {
  const ids = new Set(FLOOR_SPECS.map((s) => s.riskId));
  return RISK_IDS.filter((id) => ids.has(id));
}
