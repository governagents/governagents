/**
 * The recorded hook fixtures, as `runHookConformance` takes them.
 *
 * `loadRecordedFixtures(runtime)` reads `test/fixtures/<runtime>/<version>/`: the scrubbed stdin
 * payloads the live-agent harness captured (`fixtures/README.md`), named
 * `<event>-<n>.json` or `pascal.<Event>-<n>.json`. Other files there (the `templates.json`)
 * are not captures and are skipped.
 *
 * What each capture was recorded as, the tool family its event carries, is the reviewer's
 * statement in `test/fixtures/<runtime>/expected-families.json`, keyed `<version>/<file>`:
 *
 *   { "fixtures": { "0.162.1/PreToolUse-1.json": { "family": "shell", "phase": "pre" } } }
 *
 * It sits beside the version directories, not in them, because a capture run replaces a version
 * directory whole (`installFixtures` in `packages/agent-harness/src/record.ts`). The reviewer who
 * reads the new captures before committing them (README) writes their entries.
 *
 * The loader never fails silently. `problems` lists: a capture that is not JSON, a capture with
 * no reviewed family, a family entry for a capture that is not there, a capture the capabilities
 * record's `payloads` does not list, and a listed payload that is not on disk.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { CAPABILITIES, HOOK_PHASES, TOOL_FAMILIES, type CapabilitiesFile, type CapabilityRuntime, type HookPhase, type ToolFamily } from '../src/hooks';
import type { HookFixture } from '../src/conformance';

export const FIXTURES_ROOT = join(import.meta.dir, 'fixtures');
export const EXPECTED_FAMILIES_FILE = 'expected-families.json';
/**
 * The harness's capture names (`fixtureName` and `fixtureLabel` in packages/agent-harness): `<event>-<n>.json`, Copilot's
 * `pascal.<Event>-<n>.json`, and the VS Code leg's harness and hook-source labels, `local.<Event>-<n>.json` and
 * `agent-host.policy-d.<event>-<n>.json`.
 */
const CAPTURE_NAME = /^(?:[a-z][a-z-]*\.){0,2}[A-Za-z0-9_-]+-\d+\.json$/;

export interface RecordedFixtures {
  fixtures: HookFixture[];
  problems: string[];
}

interface ExpectedEntry { family: ToolFamily; phase?: HookPhase }

function readExpected(dir: string, problems: string[]): Record<string, ExpectedEntry> {
  const path = join(dir, EXPECTED_FAMILIES_FILE);
  if (!existsSync(path)) return {};
  let raw: unknown;
  try { raw = JSON.parse(readFileSync(path, 'utf8')); } catch { problems.push(`${path} is not JSON`); return {}; }
  const fixtures = raw && typeof raw === 'object' ? (raw as { fixtures?: unknown }).fixtures : undefined;
  if (!fixtures || typeof fixtures !== 'object') { problems.push(`${path} has no "fixtures" object`); return {}; }
  const out: Record<string, ExpectedEntry> = {};
  for (const [key, v] of Object.entries(fixtures as Record<string, unknown>)) {
    const e = v as Partial<ExpectedEntry> | null;
    if (!e || !(TOOL_FAMILIES as readonly string[]).includes(String(e.family))) { problems.push(`${EXPECTED_FAMILIES_FILE}: ${key} names no tool family`); continue; }
    if (e.phase !== undefined && !(HOOK_PHASES as readonly string[]).includes(e.phase)) { problems.push(`${EXPECTED_FAMILIES_FILE}: ${key} names an unknown phase ${String(e.phase)}`); continue; }
    out[key] = { family: e.family as ToolFamily, ...(e.phase ? { phase: e.phase } : {}) };
  }
  return out;
}

/** Every capture of one runtime, with its reviewed family, and every inconsistency between the files, the reviews and the record. */
export function loadRecordedFixtures(runtime: string, opts: { root?: string; capabilities?: CapabilitiesFile } = {}): RecordedFixtures {
  const root = opts.root ?? FIXTURES_ROOT;
  const record = opts.capabilities ?? CAPABILITIES;
  const problems: string[] = [];
  const fixtures: HookFixture[] = [];
  const dir = join(root, runtime);
  const expected = existsSync(dir) ? readExpected(dir, problems) : {};
  const seen = new Set<string>();
  if (existsSync(dir)) {
    for (const version of readdirSync(dir).sort()) {
      const vdir = join(dir, version);
      if (!statSync(vdir).isDirectory()) continue;
      for (const name of readdirSync(vdir).filter((f) => CAPTURE_NAME.test(f)).sort()) {
        const key = `${version}/${name}`;
        seen.add(key);
        let payload: unknown;
        try { payload = JSON.parse(readFileSync(join(vdir, name), 'utf8')); } catch { problems.push(`${runtime}/${key} is not JSON`); continue; }
        const want = expected[key];
        if (!want) { problems.push(`${runtime}/${key} has no reviewed family in ${runtime}/${EXPECTED_FAMILIES_FILE}`); continue; }
        fixtures.push({ id: `${runtime}/${key}`, payload, version, expect: want });
      }
    }
  }
  for (const key of Object.keys(expected)) if (!seen.has(key)) problems.push(`${runtime}/${EXPECTED_FAMILIES_FILE} names ${key}, which is not a capture on disk`);
  // The capabilities record's `payloads` and the directory must agree.
  const versions = record.runtimes[runtime as CapabilityRuntime]?.versions ?? {};
  const listed = new Set<string>();
  for (const [version, entry] of Object.entries(versions)) {
    for (const paths of Object.values(entry.payloads)) {
      for (const p of paths) {
        const m = p.match(/^test\/fixtures\/[^/]+\/([^/]+)\/([^/]+)$/);
        if (!m) continue;
        const key = `${m[1]}/${m[2]}`;
        listed.add(key);
        if (m[1] === version && !seen.has(key)) problems.push(`capabilities.json lists ${p}, which is not on disk`);
      }
    }
  }
  for (const key of seen) if (!listed.has(key)) problems.push(`${runtime}/${key} is not listed under payloads in capabilities.json`);
  return { fixtures, problems };
}
