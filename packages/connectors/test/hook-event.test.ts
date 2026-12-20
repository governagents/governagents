/**
 * HookEventV2 and HookDecisionV2:
 *   - the typed fixtures for the four dialect shapes (`hook-event-fixtures.ts`)
 *     compile against the contract, checked with the TypeScript compiler, and
 *     shapes the contract forbids do not;
 *   - the published enums are the spec's values;
 *   - a walk of the static imports from `src/hooks/index.ts` never reaches
 *     `@cedar-policy/cedar-wasm`, `packages/policy/src/cedar.ts` or either
 *     main entry, and the same walk from the main entry does reach Cedar, so
 *     the walk is not vacuous.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { CAPABILITY_RUNTIMES } from '../src/capabilities';
import {
  HOOK_DECISION_OUTCOMES,
  HOOK_DIALECTS,
  HOOK_EVENT_RUNTIMES,
  HOOK_PHASES,
  HOOK_SOURCES,
  TOOL_FAMILIES,
  isToolFamily,
} from '../src/hooks';
import { TOOL_FAMILIES as POLICY_TOOL_FAMILIES } from '@governagents/policy/contract';
import { HOOK_DECISION_FIXTURES, HOOK_EVENT_FIXTURES } from './hook-event-fixtures';

const PKG = join(import.meta.dir, '..');
const REPO = join(PKG, '..', '..');
const FIXTURES = join(import.meta.dir, 'hook-event-fixtures.ts');

const OPTIONS: ts.CompilerOptions = {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  lib: ['lib.es2022.d.ts'],
  types: [],
  strict: true,
  noImplicitAny: true,
  exactOptionalPropertyTypes: false,
  isolatedModules: true,
  skipLibCheck: true,
  // `src/capabilities.ts` imports its JSON record.
  resolveJsonModule: true,
  noEmit: true,
};

/** Compile real files plus in-memory ones (placed in this directory, so `../src/hooks` resolves) and return each file's error messages. */
function compile(real: string[], virtual: Record<string, string> = {}): Map<string, string[]> {
  const host = ts.createCompilerHost(OPTIONS, true);
  const paths = Object.fromEntries(Object.entries(virtual).map(([name, text]) => [join(import.meta.dir, name), text]));
  const getSourceFile = host.getSourceFile.bind(host);
  host.getSourceFile = (name, lang, onError, create) => (paths[name] !== undefined ? ts.createSourceFile(name, paths[name]!, lang) : getSourceFile(name, lang, onError, create));
  const fileExists = host.fileExists.bind(host);
  host.fileExists = (name) => paths[name] !== undefined || fileExists(name);
  const readFile = host.readFile.bind(host);
  host.readFile = (name) => paths[name] ?? readFile(name);
  const roots = [...real, ...Object.keys(paths)];
  const program = ts.createProgram(roots, OPTIONS, host);
  const out = new Map<string, string[]>();
  for (const root of roots) {
    const sf = program.getSourceFile(root);
    if (!sf) { out.set(root, ['not loaded']); continue; }
    out.set(root, ts.getPreEmitDiagnostics(program, sf).map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n')));
  }
  return out;
}

describe('the published enums', () => {
  it('are the spec\'s values', () => {
    expect([...HOOK_DIALECTS]).toEqual(['claude', 'cursor', 'copilot-camel', 'claude-compatible']);
    expect([...HOOK_SOURCES]).toEqual(['native', 'claude-import']);
    expect([...HOOK_PHASES]).toEqual(['session-start', 'prompt', 'pre', 'permission-request', 'post', 'other']);
    expect([...HOOK_DECISION_OUTCOMES]).toEqual(['allow', 'deny', 'wait', 'ask']);
  });

  it('name the same six runtimes as the capabilities record', () => {
    expect([...HOOK_EVENT_RUNTIMES]).toEqual([...CAPABILITY_RUNTIMES]);
  });

  it('re-export the tool families from @governagents/policy/contract', () => {
    expect(TOOL_FAMILIES).toBe(POLICY_TOOL_FAMILIES);
    expect(isToolFamily('shell')).toBe(true);
  });

  it('are published as the ./hooks subpath', () => {
    const pkg = JSON.parse(readFileSync(join(PKG, 'package.json'), 'utf8')) as { exports: Record<string, string> };
    expect(pkg.exports['./hooks']).toBe('./src/hooks/index.ts');
    expect(pkg.exports['.']).toBe('./src/index.ts');
  });
});

describe('the typed fixtures', () => {
  it('cover every dialect, hook source and phase, and every field holds a value of its type', () => {
    expect(new Set(HOOK_EVENT_FIXTURES.map((e) => e.dialect))).toEqual(new Set(HOOK_DIALECTS));
    expect(new Set(HOOK_EVENT_FIXTURES.map((e) => e.hookSource))).toEqual(new Set(HOOK_SOURCES));
    expect(new Set(HOOK_EVENT_FIXTURES.map((e) => e.phase))).toEqual(new Set(HOOK_PHASES));
    expect(new Set(HOOK_DECISION_FIXTURES.map((d) => d.outcome))).toEqual(new Set(HOOK_DECISION_OUTCOMES));
    for (const e of HOOK_EVENT_FIXTURES) {
      expect(HOOK_EVENT_RUNTIMES).toContain(e.runtime);
      expect(isToolFamily(e.family)).toBe(true);
      expect(typeof e.sessionId).toBe('string');
      expect(typeof e.cwd).toBe('string');
      expect(typeof e.known).toBe('boolean');
      for (const k of ['toolUseId', 'generationId', 'permissionMode', 'transcriptPath', 'runtimeVersion'] as const) expect(e[k] === null || typeof e[k] === 'string').toBe(true);
      expect(e.runtime === 'cursor' || e.generationId === null).toBe(true);
    }
    for (const d of HOOK_DECISION_FIXTURES) expect('replayed' in d).toBe(false);
  });

  it('compile against HookEventV2 and HookDecisionV2 with no diagnostic', () => {
    const result = compile([FIXTURES]);
    expect(result.get(FIXTURES)).toEqual([]);
  }, 30_000);

  it('a shape the contract forbids does not compile', () => {
    const header = "import type { HookDecisionV2, HookEventV2 } from '../src/hooks';\nimport { claudePreToolUse, allowDecision } from './hook-event-fixtures';\n";
    // Each case changes one thing, and the compiler must name that thing.
    const cases: Record<string, [source: string, error: RegExp]> = {
      'bad-dialect.virtual.ts': ["export const e: HookEventV2 = { ...claudePreToolUse, dialect: 'copilot' };", /'"copilot"' is not assignable/],
      'bad-source.virtual.ts': ["export const e: HookEventV2 = { ...claudePreToolUse, hookSource: 'cursor' };", /'"cursor"' is not assignable to type '"native" \| "claude-import"'/],
      'bad-phase.virtual.ts': ["export const e: HookEventV2 = { ...claudePreToolUse, phase: 'PreToolUse' };", /'"PreToolUse"' is not assignable/],
      'bad-family.virtual.ts': ["export const e: HookEventV2 = { ...claudePreToolUse, family: 'bash' };", /'"bash"' is not assignable/],
      'bad-runtime.virtual.ts': ["export const e: HookEventV2 = { ...claudePreToolUse, runtime: 'copilot-studio' };", /'"copilot-studio"' is not assignable/],
      'undefined-tool-use-id.virtual.ts': ['export const e: HookEventV2 = { ...claudePreToolUse, toolUseId: undefined };', /'undefined' is not assignable to type 'string \| null'/],
      'null-session.virtual.ts': ['export const e: HookEventV2 = { ...claudePreToolUse, sessionId: null };', /'null' is not assignable to type 'string'/],
      'missing-known.virtual.ts': ['const { known: _k, ...rest } = claudePreToolUse;\nexport const e: HookEventV2 = rest;', /Property 'known' is missing/],
      'numeric-raw-input.virtual.ts': ['export const e: HookEventV2 = { ...claudePreToolUse, rawInput: 42 };', /not assignable to type 'HookRawInput'/],
      'replayed-field.virtual.ts': ["export const d: HookDecisionV2 = { outcome: 'allow', reason: 'r', decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, replayed: true };", /'replayed' does not exist in type 'HookDecisionV2'/],
      'bad-outcome.virtual.ts': ["export const d: HookDecisionV2 = { ...allowDecision, outcome: 'block' };", /'"block"' is not assignable/],
      'missing-wait-seconds.virtual.ts': ['const { hookWaitSeconds: _w, ...rest } = allowDecision;\nexport const d: HookDecisionV2 = rest;', /Property 'hookWaitSeconds' is missing/],
    };
    // The control compiles cleanly, so each case's errors come from its one change, not from resolution.
    const control = 'export const e: HookEventV2 = { ...claudePreToolUse };\nexport const d: HookDecisionV2 = { ...allowDecision };';
    const result = compile([], Object.fromEntries([['control.virtual.ts', header + control], ...Object.entries(cases).map(([k, [v]]) => [k, header + v])]));
    expect(result.get(join(import.meta.dir, 'control.virtual.ts'))).toEqual([]);
    for (const [name, [, error]] of Object.entries(cases)) {
      const errors = result.get(join(import.meta.dir, name)) ?? [];
      if (errors.length === 0) throw new Error(`${name} compiled, but the contract forbids it`);
      expect(errors.join('\n')).toMatch(error);
    }
  }, 30_000);
});

interface Walk { files: Set<string>; external: Set<string>; unresolved: Set<string> }

/** Every module reachable through static imports and re-exports (type-only ones included, which is stricter), resolved as the bundler and tsc resolve them. */
function walkImports(entry: string): Walk {
  const files = new Set<string>();
  const external = new Set<string>();
  const unresolved = new Set<string>();
  const queue = [entry];
  while (queue.length) {
    const file = queue.pop()!;
    if (files.has(file)) continue;
    files.add(file);
    const info = ts.preProcessFile(readFileSync(file, 'utf8'), true, true);
    for (const { fileName: spec } of info.importedFiles) {
      const { resolvedModule } = ts.resolveModuleName(spec, file, OPTIONS, ts.sys);
      if (!resolvedModule) { unresolved.add(spec); continue; }
      // A workspace package resolves through its node_modules symlink to its real path under the repo
      // (tsc still flags it external); a third-party package stays under node_modules and ends the walk.
      const target = ts.sys.realpath ? ts.sys.realpath(resolvedModule.resolvedFileName) : resolvedModule.resolvedFileName;
      if (target.includes('/node_modules/') || !target.startsWith(REPO)) { external.add(spec); continue; }
      if (/\.(ts|tsx|mts)$/.test(target) && !target.endsWith('.d.ts')) queue.push(target);
    }
  }
  return { files: new Set([...files].map((f) => relative(REPO, f))), external, unresolved };
}

describe('the cedar-free import walk', () => {
  const reachesCedar = (w: Walk) => w.files.has('packages/policy/src/cedar.ts') || [...w.external].some((s) => s.startsWith('@cedar-policy/cedar-wasm'));

  it('from src/hooks/index.ts stays within the Cedar-free hook, header and policy command modules', () => {
    const w = walkImports(join(PKG, 'src', 'hooks', 'index.ts'));
    expect(reachesCedar(w)).toBe(false);
    expect(w.files.has('packages/policy/src/index.ts')).toBe(false);
    expect(w.files.has('packages/connectors/src/index.ts')).toBe(false);
    // 2.2: auto-approve.ts imports `isLowRisk` from `@governagents/policy/commands`, the classifier the compiled hook already
    // loads for its local verdicts; it reaches the commands directory, `verbs.ts` (the HTTP sub-classifier) and `unbash`.
    const commands = [...w.files].filter((f) => f.startsWith('packages/policy/src/commands/'));
    expect(commands).toContain('packages/policy/src/commands/index.ts');
    expect(commands).toContain('packages/policy/src/commands/catalog.ts');
    // Header mirroring is pure and adds no package dependency to the compiled hook.
    expect([...w.files].filter((f) => !f.startsWith('packages/policy/src/commands/')).sort()).toEqual([
      'packages/agent-identity/src/token-family.ts',
      'packages/connectors/src/auto-approve.ts',
      'packages/connectors/src/capabilities.ts',
      'packages/connectors/src/hooks/adapter.ts',
      'packages/connectors/src/hooks/capabilities.ts',
      'packages/connectors/src/hooks/claude.ts',
      // The Codex adapter (it reads the patch targets through @governagents/policy/commands).
      'packages/connectors/src/hooks/codex.ts',
      // The Copilot CLI adapter (hook modules and the capabilities record only).
      'packages/connectors/src/hooks/copilot.ts',
      'packages/connectors/src/hooks/cursor.ts',
      'packages/connectors/src/hooks/dialect.ts',
      // The execution-context digest's shape (pure, no imports).
      'packages/connectors/src/hooks/ecd.ts',
      'packages/connectors/src/hooks/event.ts',
      'packages/connectors/src/hooks/families.ts',
      'packages/connectors/src/hooks/index.ts',
      'packages/connectors/src/hooks/lease.ts',
      // The governagents mcp bridge's runtimes and default tool timeout (imports only the capabilities record).
      'packages/connectors/src/hooks/mcp-bridge.ts',
      'packages/connectors/src/hooks/output.ts',
      // 1.11: the pending-approval status line.
      'packages/connectors/src/hooks/pending.ts',
      'packages/connectors/src/hooks/remediation.ts',
      'packages/connectors/src/hooks/undo.ts',
      // The field allowlist and the wire shapes (imports only `./ecd` and `@governagents/policy/commands`).
      'packages/connectors/src/hooks/wire.ts',
      'packages/connectors/src/mcp-headers.ts',
      // The VS Code record's types and validator, which capabilities.ts loads with (pure, type-only imports).
      'packages/connectors/src/vscode-capabilities.ts',
      // 7.1.2: the AWS CLI to IAM table the credential intents in @governagents/policy/commands read (imports nothing).
      'packages/policy/src/aws-actions.ts',
      'packages/policy/src/contract.ts',
      'packages/policy/src/model.ts',
      'packages/policy/src/verbs.ts',
    ]);
    // `unbash` is the one third-party package the hook graph may import (`ALLOWED_THIRD_PARTY` in scripts/lint-hook-imports.mjs).
    expect([...w.external]).toEqual(['unbash']);
    expect([...w.unresolved]).toEqual([]);
  });

  it('from the main entry does reach cedar-wasm, so the walk sees what it must refuse', () => {
    const w = walkImports(join(PKG, 'src', 'index.ts'));
    expect(w.files.has('packages/policy/src/cedar.ts')).toBe(true);
    expect(reachesCedar(w)).toBe(true);
  });
});
