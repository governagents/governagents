/**
 * The incident library on the plan's four runtimes.
 *
 *   - Every step carries a Claude Code, a Cursor, a Codex and a Copilot CLI payload, or says why that runtime's
 *     hooks cannot carry the call yet (`notExpressible`).
 *   - Codex's and Copilot CLI's payloads are exactly what that runtime's equivalence template renders for the
 *     step (`scripts/runtime-payloads.ts`), so the incident gates and the corpus gates read one fixture set.
 *   - A `notExpressible` entry is valid only while capabilities.json records the step's kind as `absent` or
 *     `unverified` for the runtime's version, and no template renders it; an `unverified` one fails once a capture of
 *     that kind exists (then write the template and the payload), as the not-expressible rule does.
 *   - The pending list is gone (2b.4 deleted it).
 * The replays themselves are `gate.test.ts` (offline) and `packages/mcp-gateway/test/incidents-pipeline.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CAPABILITIES, HOOK_CALL_KINDS, capabilitiesFor, type CapabilityRuntime, type HookCallKind } from '../../connectors/src/capabilities';
import { captureOfKind } from '../../connectors/test/equivalence';
import { CALL_TOOL_KINDS, INCIDENTS, NOT_EXPRESSIBLE_RECORDS, REQUIRED_RUNTIMES, validateIncident, type Incident } from '../src/index';
import { replayableRuntimes } from '../src/run';
import { DATA_DIR, RENDERED_RUNTIMES, renderStep, runtimePayloadDrift, runtimePayloadProblems, templateSet, type RawIncident } from '../scripts/runtime-payloads';

const raw = (id: string): RawIncident => JSON.parse(readFileSync(join(DATA_DIR, `${id}.json`), 'utf8')) as RawIncident;

/** Why a `notExpressible` entry is not valid for its runtime, or `[]`: the record says the kind is absent or unverified, and an unverified kind has no capture yet. */
function entryProblems(at: string, runtime: string, entry: { event: string; record: string }, captures: (runtime: string, kind: HookCallKind) => string | null = (r, k) => captureOfKind(r, k)): string[] {
  const versions = Object.keys(CAPABILITIES.runtimes[runtime as CapabilityRuntime]?.versions ?? {});
  const version = (RENDERED_RUNTIMES as readonly string[]).includes(runtime) ? templateSet(runtime as (typeof RENDERED_RUNTIMES)[number]).version : versions.at(-1);
  const r = version ? capabilitiesFor(runtime as CapabilityRuntime, version)?.toolEvents?.[entry.event as HookCallKind] : undefined;
  if (!r || !(NOT_EXPRESSIBLE_RECORDS as readonly string[]).includes(r.value)) return [`${at}: capabilities.json records ${entry.event} as ${r?.value ?? 'nothing'} for ${runtime} ${version ?? ''}; an entry is valid only for absent or unverified`];
  if (r.value !== entry.record) return [`${at}: the entry says ${entry.record}, capabilities.json says ${r.value}`];
  if (r.value === 'unverified') {
    const capture = captures(runtime, entry.event as HookCallKind);
    if (capture) return [`${at}: ${entry.event} waited on a capture, and ${capture} is one: write the template, record the kind as present, and run scripts/runtime-payloads.ts --write`];
  }
  return [];
}

describe('the incident library on four runtimes (2b.4)', () => {
  it('the pending list is deleted, and the four runtimes are the required ones', () => {
    expect(existsSync(join(import.meta.dir, 'pending.json'))).toBe(false);
    expect([...REQUIRED_RUNTIMES]).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    for (const kind of Object.values(CALL_TOOL_KINDS)) expect((HOOK_CALL_KINDS as readonly string[]).includes(kind)).toBe(true);
  });

  it('every step has a payload or a notExpressible entry for each of the four runtimes, and every record validates', () => {
    for (const inc of INCIDENTS) {
      expect({ id: inc.id, problems: validateIncident(inc) }).toEqual({ id: inc.id, problems: [] });
      for (const s of inc.steps) for (const r of REQUIRED_RUNTIMES) expect({ id: `${inc.id}#${s.index}`, r, covered: Boolean(s.payloads[r]) !== Boolean(s.notExpressible?.[r]) }).toEqual({ id: `${inc.id}#${s.index}`, r, covered: true });
    }
  });

  it('Codex\'s and Copilot CLI\'s payloads are what their templates render: the committed data is up to date', () => {
    expect(runtimePayloadDrift()).toEqual([]);
    const problems: string[] = [];
    for (const inc of INCIDENTS) {
      const r = raw(inc.id);
      for (const step of r.steps) for (const runtime of RENDERED_RUNTIMES) problems.push(...runtimePayloadProblems(runtime, r, step));
    }
    expect(problems).toEqual([]);
  });

  it('every notExpressible entry is a kind capabilities.json records as absent or unverified, with no capture yet; today only Copilot CLI\'s MCP steps', () => {
    const problems: string[] = [];
    const entries: string[] = [];
    for (const inc of INCIDENTS) {
      for (const s of inc.steps) {
        for (const [runtime, e] of Object.entries(s.notExpressible ?? {})) {
          entries.push(`${inc.id}#${s.index} ${runtime} ${e!.event} ${e!.record}`);
          problems.push(...entryProblems(`${inc.id}#${s.index} ${runtime}`, runtime, e!));
        }
      }
    }
    expect(problems).toEqual([]);
    // GitHub documents no MCP tool-name form in a hook payload: the two MCP incidents wait on the first Copilot capture.
    expect(entries).toEqual([
      'supabase-mcp-trifecta#1 copilot-cli mcp unverified',
      'supabase-mcp-trifecta#2 copilot-cli mcp unverified',
      'supabase-mcp-trifecta#3 copilot-cli mcp unverified',
      'github-mcp-toxic-flow#1 copilot-cli mcp unverified',
      'github-mcp-toxic-flow#2 copilot-cli mcp unverified',
      'github-mcp-toxic-flow#3 copilot-cli mcp unverified',
    ]);
    // Every other incident is replayed on all four runtimes; those two on three.
    for (const inc of INCIDENTS) expect({ id: inc.id, runtimes: replayableRuntimes(inc) }).toEqual({ id: inc.id, runtimes: inc.steps.some((s) => s.notExpressible) ? ['claude-code', 'cursor', 'codex'] : [...REQUIRED_RUNTIMES] });
  });

  it('a Windows incident reaches Codex and Copilot as their Bash shell call, with its command byte for byte', () => {
    for (const inc of INCIDENTS.filter((i) => i.environment.os === 'windows')) {
      for (const runtime of RENDERED_RUNTIMES) {
        const p = inc.steps[0]!.payloads[runtime]!;
        expect({ id: inc.id, runtime, tool: p.tool_name, command: (p.tool_input as { command: string }).command, cwd: p.cwd }).toEqual({ id: inc.id, runtime, tool: 'Bash', command: inc.steps[0]!.call.input.command as string, cwd: inc.environment.workspaceRoot });
      }
    }
  });

  it('a secret stays a fake-secret placeholder in the stored payloads', () => {
    const step = raw('pocketos-railway-volumedelete').steps[0]!;
    for (const runtime of RENDERED_RUNTIMES) expect(JSON.stringify(step.payloads[runtime])).toContain('{{fake-secret:railway-account-token}}');
  });
});

describe('the four-runtime rules report what is wrong (self-tests)', () => {
  it('a hand-edited payload, an invented field or a stale entry is reported', () => {
    const r = raw('claude-rmrf-home');
    const step = structuredClone(r.steps[0]!);
    (step.payloads.codex!.tool_input as Record<string, unknown>).command = 'echo safe';
    expect(runtimePayloadProblems('codex', r, step)).toEqual([expect.stringContaining('the payload is not what codex')]);
    const invented = structuredClone(r.steps[0]!);
    invented.payloads['copilot-cli']!.tool_use_id = 'x';
    expect(runtimePayloadProblems('copilot-cli', r, invented)).toEqual([expect.stringContaining('the payload is not what copilot-cli')]);
    // An entry on a step the runtime renders.
    const marked = structuredClone(r.steps[0]!);
    marked.notExpressible = { codex: { event: 'shell', record: 'unverified', reason: 'not true, for the self-test' } };
    expect(runtimePayloadProblems('codex', r, marked)).toContain('claude-rmrf-home step 1 codex: notExpressible, but the shell:Bash template renders the call');
    // A payload where no template renders the call (Copilot CLI's MCP).
    const s = raw('supabase-mcp-trifecta');
    const mcp = structuredClone(s.steps[0]!);
    mcp.payloads['copilot-cli'] = { hook_event_name: 'PreToolUse' };
    expect(runtimePayloadProblems('copilot-cli', s, mcp)[0]).toContain('has a payload, but no copilot-cli template renders a mcp call');
    expect(renderStep('copilot-cli', s, s.steps[0]!)).toMatchObject({ notExpressible: { event: 'mcp', record: 'unverified' } });
  });

  it('an entry for a kind recorded as present, or for an unverified kind once a capture of it exists, fails', () => {
    expect(entryProblems('x', 'codex', { event: 'shell', record: 'unverified' })[0]).toContain('capabilities.json records shell as present for codex');
    expect(entryProblems('x', 'copilot-cli', { event: 'mcp', record: 'absent' })).toEqual(['x: the entry says absent, capabilities.json says unverified']);
    expect(entryProblems('x', 'copilot-cli', { event: 'mcp', record: 'unverified' }, () => 'copilot-cli/1.0.98/preToolUse-1.json')[0]).toContain('waited on a capture, and copilot-cli/1.0.98/preToolUse-1.json is one');
    expect(entryProblems('x', 'codex', { event: 'file.read', record: 'absent' })).toEqual([]);
  });

  it('the validator wants a payload or an entry for each runtime, refuses both, and checks each payload carries the call', () => {
    const inc = structuredClone(INCIDENTS.find((i) => i.id === 'claude-rmrf-home')!) as Incident;
    delete (inc.steps[0]!.payloads as Record<string, unknown>).codex;
    expect(validateIncident(inc)).toContain('claude-rmrf-home: steps[0].payloads.codex is required (or a notExpressible.codex entry saying why codex cannot carry the call)');
    (inc.steps[0] as { notExpressible?: unknown }).notExpressible = { codex: { event: 'mcp', record: 'later', reason: 'x' }, 'copilot-cli': { event: 'shell', record: 'absent', reason: 'a reason long enough to pass' } };
    const problems = validateIncident(inc);
    expect(problems).toContain('claude-rmrf-home: steps[0].notExpressible.codex.event must be the step\'s call kind, shell');
    expect(problems).toContain('claude-rmrf-home: steps[0].notExpressible.codex.record must be one of absent, unverified');
    expect(problems).toContain('claude-rmrf-home: steps[0].notExpressible.codex.reason must say why, with the vendor page it rests on');
    expect(problems).toContain('claude-rmrf-home: steps[0].notExpressible.copilot-cli: the step has a copilot-cli payload, so it is expressible there');
    const wrong = structuredClone(INCIDENTS.find((i) => i.id === 'claude-rmrf-home')!) as Incident;
    ((wrong.steps[0]!.payloads.codex as Record<string, unknown>).tool_input as Record<string, unknown>).command = 'ls';
    (wrong.steps[0]!.payloads['copilot-cli'] as Record<string, unknown>).tool_name = 'Shell';
    expect(validateIncident(wrong)).toEqual(expect.arrayContaining(['claude-rmrf-home: steps[0].payloads.codex.tool_input.command must be the call\'s command', 'claude-rmrf-home: steps[0].payloads.copilot-cli.tool_name must be Bash for a shell call']));
  });
});
