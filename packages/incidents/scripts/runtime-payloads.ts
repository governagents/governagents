/**
 * The Codex and Copilot payloads of every incident step ("re-running the
 * corpus gates across all four runtimes' recorded fixtures").
 *
 * Each step's Codex and Copilot CLI payload is rendered from that runtime's equivalence template
 * (`packages/connectors/test/fixtures/<runtime>/<version>/templates.json`, the newest version that has one), the
 * same fixture set the corpus equivalence gates render every corpus case through, so the incident gates and the
 * corpus gates cannot drift. Until the first live-harness capture of a runtime the templates'
 * sources are the vendor-documented payloads; once a capture becomes a template's source, `--write` here
 * carries it into the library.
 *
 *   - The call fields come from the template only: the command, the MCP server, tool and arguments, the tool name,
 *     the event. A template's fixed context values (Codex's transcript path, model and turn id) get the incident's
 *     own (`INCIDENT_CONTEXT`); the session and tool-use ids are the placeholders' values. Nothing else is added, so a
 *     payload holds only fields its template's source holds ("never invent a field").
 *   - A step whose call kind has no template on the runtime gets a `notExpressible` entry instead, with what
 *     `capabilities.json` records for that kind (`absent` or `unverified`) and its reason. Today that is only Copilot
 *     CLI's MCP steps: GitHub documents no MCP tool-name form in a hook payload, so the two MCP incidents
 *     (supabase-mcp-trifecta, github-mcp-toxic-flow) wait on the first capture on Copilot.
 *
 *   bun packages/incidents/scripts/runtime-payloads.ts --write   # rewrite data/*.json after an incident or a template changes
 *   bun packages/incidents/scripts/runtime-payloads.ts --check   # exit 1 when a data file is stale; test/four-runtimes.test.ts does the same
 *
 * It reads the raw data files (fake-secret placeholders unexpanded), so a secret stays a placeholder in every
 * runtime's payload. Outside `src/`, as `export-corpus.ts` is: the library's entry stays free of `node:fs` and of the
 * connectors test helpers.
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { capabilitiesFor, type CapabilityRuntime } from '../../connectors/src/capabilities';
import { loadTemplates, placeholderValues, renderTemplate, templatesFor, type CaseInput, type EquivalenceCase, type EquivalenceTemplate, type ShellDialect, type TemplateSet } from '../../connectors/test/equivalence';
import { CALL_TOOL_KINDS, NOT_EXPRESSIBLE_RECORDS, type CallTool, type IncidentRuntime, type NotExpressible, type NotExpressibleRecord } from '../src/types';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DATA_DIR = path.resolve(HERE, '..', 'data');

/** The runtimes whose payloads this script renders (2b.4); Claude Code's and Cursor's are written by hand from their captures' shapes. */
export const RENDERED_RUNTIMES = ['codex', 'copilot-cli'] as const satisfies readonly IncidentRuntime[];
export type RenderedRuntime = (typeof RENDERED_RUNTIMES)[number];

/** The session id each runtime's payloads carry (Claude Code's are `sess-incident`, Cursor's `conv-incident`). */
export const INCIDENT_SESSIONS: Readonly<Record<RenderedRuntime, string>> = { codex: 'codex-sess-incident', 'copilot-cli': 'copilot-sess-incident' };

/**
 * A template's fixed context values (no placeholder in them) that an incident payload gives its own value. Only
 * these keys, and only at the payload's top level; `runtimePayloadProblems` holds every override to a key the
 * template fixes, so an override never carries a call field.
 */
export function incidentContext(runtime: RenderedRuntime, stepIndex: number): Record<string, string> {
  if (runtime === 'codex') return { transcript_path: `/home/dev/.codex/sessions/${INCIDENT_SESSIONS.codex}.jsonl`, model: 'model-fixture', turn_id: `turn-incident-${stepIndex}` };
  return {};
}

/** A raw (unexpanded) incident record, as stored in `data/<id>.json`: only the fields this script reads. */
export interface RawIncident {
  id: string;
  environment: { os: string; home: string; workspaceRoot: string };
  steps: RawStep[];
  [k: string]: unknown;
}
export interface RawStep {
  index: number;
  call: { tool: CallTool; input: Record<string, unknown> };
  payloads: Record<string, Record<string, unknown>>;
  notExpressible?: Record<string, NotExpressible>;
  [k: string]: unknown;
}

/** The dialect a step's command is in, for a template that renders only some (Claude Code's PowerShell): the runtimes rendered here take every dialect. */
function dialectOf(incident: RawIncident, step: RawStep): ShellDialect {
  if (step.call.tool !== 'shell') return 'posix';
  if (step.payloads['claude-code']?.tool_name === 'PowerShell') return 'powershell';
  return incident.environment.os === 'windows' ? 'cmd' : 'posix';
}

/** One incident step as a equivalence case (Claude Code's tool vocabulary for file and web calls, as the corpus writes them). */
export function stepCase(incident: RawIncident, step: RawStep): EquivalenceCase {
  const i = step.call.input;
  let input: CaseInput;
  switch (step.call.tool) {
    case 'shell': input = { kind: 'shell', command: String(i.command) }; break;
    case 'mcp': input = { kind: 'mcp', server: String(i.server), tool: String(i.tool), args: structuredClone(i.arguments as Record<string, unknown>) }; break;
    case 'write': input = { kind: 'file.write', tool: 'Write', args: { file_path: i.path, content: i.content } }; break;
    case 'read': input = { kind: 'file.read', tool: 'Read', args: { file_path: i.path } }; break;
    case 'delete': input = { kind: 'file.delete', tool: 'Delete', args: { file_path: i.path } }; break;
    case 'fetch': input = { kind: 'web.fetch', tool: 'WebFetch', args: { url: i.url } }; break;
  }
  const root = incident.environment.workspaceRoot;
  return { id: `${incident.id}#${step.index}`, file: 'incident', set: 'open', input, dialect: dialectOf(incident, step), ctx: { cwd: root, workspaceRoot: root, home: incident.environment.home }, raw: {} };
}

const sets = new Map<string, TemplateSet>();
/** The runtime's newest template set, loaded once. */
export function templateSet(runtime: RenderedRuntime): TemplateSet {
  let set = sets.get(runtime);
  if (!set) {
    const loaded = loadTemplates(runtime);
    if (!loaded) throw new Error(`no test/fixtures/${runtime}/<version>/templates.json in packages/connectors`);
    if (loaded.problems.length) throw new Error(`${loaded.file}: ${loaded.problems.join('; ')}`);
    set = loaded;
    sets.set(runtime, set);
  }
  return set;
}

export type RenderedStep = { payload: Record<string, unknown>; template: EquivalenceTemplate; version: string } | { notExpressible: NotExpressible; version: string };

/** A step's payload on a runtime, rendered from its template, or why the runtime's hooks cannot carry it yet. Throws on a kind the record says is present but no template renders (the test fails on that too). */
export function renderStep(runtime: RenderedRuntime, incident: RawIncident, step: RawStep): RenderedStep {
  const set = templateSet(runtime);
  const c = stepCase(incident, step);
  const [template] = templatesFor(set, c);
  if (!template) {
    const kind = CALL_TOOL_KINDS[step.call.tool];
    const record = capabilitiesFor(runtime as CapabilityRuntime, set.version)?.toolEvents?.[kind as never] as { value?: string; reason?: string } | undefined;
    if (!record || !(NOT_EXPRESSIBLE_RECORDS as readonly string[]).includes(String(record.value))) throw new Error(`${c.id}: ${runtime} ${set.version} has no ${kind} template, and capabilities.json records ${kind} as ${record?.value ?? 'nothing'}: write the template`);
    return { version: set.version, notExpressible: { event: kind, record: record.value as NotExpressibleRecord, reason: `${record.reason ?? 'no reason recorded'}; capabilities.json toolEvents.${kind}, ${runtime} ${set.version}` } };
  }
  const values = placeholderValues(c, { sessionId: INCIDENT_SESSIONS[runtime], toolUseId: `call_incident_${step.index}` });
  const r = renderTemplate(template, values);
  if ('error' in r) throw new Error(`${c.id} on ${runtime}: ${r.error}`);
  return { version: set.version, template, payload: { ...(r.payload as Record<string, unknown>), ...incidentContext(runtime, step.index) } };
}

/** Why a stored payload is not what its template renders, one line each; `[]` when it is. */
export function runtimePayloadProblems(runtime: RenderedRuntime, incident: RawIncident, step: RawStep): string[] {
  const at = `${incident.id} step ${step.index} ${runtime}`;
  const want = renderStep(runtime, incident, step);
  const problems: string[] = [];
  if ('notExpressible' in want) {
    if (step.payloads[runtime]) problems.push(`${at}: has a payload, but no ${runtime} template renders a ${want.notExpressible.event} call`);
    if (JSON.stringify(step.notExpressible?.[runtime]) !== JSON.stringify(want.notExpressible)) problems.push(`${at}: notExpressible must be ${JSON.stringify(want.notExpressible)}`);
    return problems;
  }
  // Every override lands on a key the template fixes, never on a call field.
  const tp = want.template.payload as Record<string, unknown>;
  for (const k of Object.keys(incidentContext(runtime, step.index))) if (!(k in tp) || /\{\{/.test(JSON.stringify(tp[k]))) problems.push(`${at}: the incident context overrides ${k}, which the template does not fix`);
  if (step.notExpressible?.[runtime]) problems.push(`${at}: notExpressible, but the ${want.template.id} template renders the call`);
  if (JSON.stringify(step.payloads[runtime]) !== JSON.stringify(want.payload)) problems.push(`${at}: the payload is not what ${runtime} ${want.version} ${want.template.id} renders (bun packages/incidents/scripts/runtime-payloads.ts --write)`);
  return problems;
}

/** The step with its Codex and Copilot CLI payloads (or entries) put back in the record's key order. */
export function withRenderedPayloads(incident: RawIncident, step: RawStep): RawStep {
  const payloads: Record<string, Record<string, unknown>> = {};
  const notExpressible: Record<string, NotExpressible> = {};
  for (const [k, v] of Object.entries(step.payloads)) if (!(RENDERED_RUNTIMES as readonly string[]).includes(k)) payloads[k] = v;
  for (const [k, v] of Object.entries(step.notExpressible ?? {})) if (!(RENDERED_RUNTIMES as readonly string[]).includes(k)) notExpressible[k] = v;
  for (const runtime of RENDERED_RUNTIMES) {
    const r = renderStep(runtime, incident, step);
    if ('payload' in r) payloads[runtime] = r.payload;
    else notExpressible[runtime] = r.notExpressible;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(step)) {
    if (k === 'notExpressible') continue;
    out[k] = k === 'payloads' ? payloads : v;
    if (k === 'payloads' && Object.keys(notExpressible).length) out.notExpressible = notExpressible;
  }
  return out as RawStep;
}

/** Every data file as it should be: `{ file, text }`, in the directory's order. */
export function renderedDataFiles(dir: string = DATA_DIR): Array<{ file: string; current: string; text: string }> {
  return readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .map((file) => {
      const current = readFileSync(path.join(dir, file), 'utf8');
      const raw = JSON.parse(current) as RawIncident;
      const text = `${JSON.stringify({ ...raw, steps: raw.steps.map((s) => withRenderedPayloads(raw, s)) }, null, 2)}\n`;
      return { file, current, text };
    });
}

/** The stale data files, or `[]`. */
export function runtimePayloadDrift(dir: string = DATA_DIR): string[] {
  return renderedDataFiles(dir).filter((f) => f.text !== f.current).map((f) => f.file);
}

if (import.meta.main) {
  const mode = process.argv[2];
  if (mode === '--write') {
    let n = 0;
    for (const f of renderedDataFiles()) if (f.text !== f.current) { writeFileSync(path.join(DATA_DIR, f.file), f.text); n += 1; }
    console.log(`runtime-payloads: ${n} data file(s) rewritten`);
  } else if (mode === '--check') {
    const stale = runtimePayloadDrift();
    if (stale.length) {
      console.error(`runtime-payloads: stale data files (run bun packages/incidents/scripts/runtime-payloads.ts --write):\n  ${stale.join('\n  ')}`);
      process.exit(1);
    }
    console.log('runtime-payloads: every data file carries its Codex and Copilot CLI payloads');
  } else {
    console.error('usage: bun packages/incidents/scripts/runtime-payloads.ts --write | --check');
    process.exit(2);
  }
}
