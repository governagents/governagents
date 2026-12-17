/**
 * Classifier output for file tools and for a shell command's file targets: the glue between `patches.ts`, `paths.ts`,
 * `production.ts` and the `ClassifierOutput`.
 *
 *   - `classifyFileToolCall` gives a Write, Edit, `apply_patch`, Read or
 *     delete call its full output: `op` from the family (`file.read`,
 *     `file.write`, `file.delete`), `file.*` from its targets, and
 *     `shell.opaque` in `command.riskIds` when a patch cannot be read.
 *     the classify step calls it for the file families
 *     (`classifyFileTool` in `./index` adds `classifierVersion`).
 *   - `applyShellTargets` fills `file.*` and `command.production` of a shell
 *     command's output from its normalised segments; `classifyCommand`
 *     calls it.
 *
 * The tier lists (`criticalRiskIds`, `approveRiskIds`) are 2.2's: `tierFor`
 * reads the risk ids together with the location flags and the production
 * signal set here. Until 2.2 lands they stay empty for path risk ids.
 *
 * Pure: imports only this directory and `../contract`.
 */
import { emptyClassifierOutput, type ClassifierOutput } from '../contract';
import { WHOLE_FILE_TOOLS } from './agent-definitions';
import type { RiskId } from './catalog';
import { opForFamily } from './contract';
import type { NormalisedCommand } from './normalise';
import type { CommandParseResult } from './parse';
import { classifyFileTargets, shellFileTargets, type FileTarget, type PathClassification, type PathContext, type PathReader } from './paths';
import { fileToolTargets, type FileToolInput, type FileToolTargets } from './patches';
import { commandProductionSignal, type ProductionMarkers, type ProductionSignal } from './production';

/** What the hook (or the server) knows about where a call runs, for the path and production classifiers. */
export interface TargetContext extends PathContext {
  /** A tenant's production markers (2b.2). */
  markers?: ProductionMarkers;
}

function fillFile(out: ClassifierOutput, files: PathClassification): void {
  out.file.riskIds = [...new Set([...out.file.riskIds, ...files.riskIds])].sort();
  out.file.pathClasses = [...new Set([...out.file.pathClasses, ...files.pathClasses])].sort();
  out.file.outsideWorkspace ||= files.outsideWorkspace;
  out.file.targetsRoot ||= files.targetsRoot;
  out.file.targetsHome ||= files.targetsHome;
  out.file.symlinkEscape ||= files.symlinkEscape;
}

function addCommandRisk(out: ClassifierOutput, id: string, tier: 'approve' | 'critical' | ''): void {
  if (!out.command.riskIds.includes(id)) out.command.riskIds = [...out.command.riskIds, id].sort();
  if (tier === 'approve' && !out.command.approveRiskIds.includes(id)) out.command.approveRiskIds = [...out.command.approveRiskIds, id].sort();
  if (tier === 'critical' && !out.command.criticalRiskIds.includes(id)) out.command.criticalRiskIds = [...out.command.criticalRiskIds, id].sort();
}

export interface FileToolClassification {
  output: ClassifierOutput;
  files: PathClassification;
  unreadable: string[];
}

/**
 * The classifier output of a file tool call (`file.read`, `file.write`,
 * `file.delete`, or a patch tool in any family). `reader` is the hook's, for
 * symlink and junction escapes. `classifierVersion` is left `""`; use
 * `classifyFileTool` from `@swayantra/policy/commands`, which sets it.
 */
export function classifyFileToolCall(input: FileToolInput, ctx: TargetContext = {}, reader?: PathReader): FileToolClassification {
  const out = emptyClassifierOutput();
  const t = fileToolTargets(input);
  const writesPatch = t.targets.some((x) => x.access !== 'read');
  out.op = opForFamily(input.family) || (writesPatch ? 'file.write' : '');
  if (out.op === 'shell.exec' && writesPatch) out.op = 'file.write'; // Codex reports `apply_patch` like a shell tool
  const whole = wholeFileTargets(input, t);
  const files = classifyFileTargets(whole.targets, ctx, reader);
  if (whole.patch) escalateMixedPatch(files);
  fillFile(out, files);
  if (t.unreadable.length) addCommandRisk(out, 'shell.opaque', 'approve');
  // A file tool's input is a path, not a command: it is understood when every target was read.
  out.command.parsed = t.unreadable.length === 0 && t.targets.length > 0;
  return { output: out, files, unreadable: t.unreadable };
}

/**
 * Mark the targets whose full resulting content the call carries (`FileTarget.wholeFile`),
 * by `WHOLE_FILE_TOOLS`: the Write tool's single `file_path` with a string `content`, and an `apply_patch` envelope's
 * Add File and Delete File targets when the whole patch was read. The classifier has no runtime, so it goes by the tool
 * name; the server checks the runtime and the hook's report. Every other target stays unmarked, so a change to
 * an agent definition through it raises `agent.definition-escalation` (`paths.ts`).
 */
function wholeFileTargets(input: FileToolInput, t: FileToolTargets): { targets: FileTarget[]; patch: boolean } {
  const row = WHOLE_FILE_TOOLS.find((r) => r.toolName === input.toolName);
  if (!row || t.unreadable.length) return { targets: t.targets, patch: false };
  const args = input.args ?? {};
  if (row.kind === 'write') {
    const path = args[row.pathField!];
    const one = t.targets.length === 1 ? t.targets[0]! : undefined;
    const marked = input.family === 'file.write' && typeof args[row.contentField!] === 'string' && typeof path === 'string' && one?.path === path && one.access === 'write';
    return { targets: marked ? [{ ...one!, wholeFile: true }] : t.targets, patch: false };
  }
  const ops = new Set<string>(row.patchOps);
  const marked = t.targets.map((x) => {
    const op = x.source === `${row.toolName} add` && x.access === 'write' ? 'add' : x.source === `${row.toolName} delete` && x.access === 'delete' ? 'delete' : '';
    return op && ops.has(op) ? { ...x, wholeFile: true } : x;
  });
  return { targets: marked, patch: true };
}

/**
 * The hook attaches a patch only when every target in it is an agent definition, so a patch that adds an
 * agent definition beside any other file can never be clean: its agent definitions escalate, as the server would.
 */
function escalateMixedPatch(files: PathClassification): void {
  const defs = files.targets.filter((x) => x.classes.includes('agent-definition'));
  if (!defs.length || defs.length === files.targets.length) return;
  const id: RiskId = 'agent.definition-escalation';
  for (const d of defs) if (!d.riskIds.includes(id)) d.riskIds = [...d.riskIds, id].sort();
  if (!files.riskIds.includes(id)) files.riskIds = [...files.riskIds, id].sort();
}

export interface ShellTargetClassification {
  files: PathClassification;
  production: ProductionSignal;
  unreadable: string[];
}

/**
 * Fill a shell command's `file.*` and `command.production` from its
 * normalised segments, and raise `shell.opaque` when a target cannot be read
 * (an `apply_patch` envelope that does not parse). Changes `out` in place and
 * returns the details.
 */
export function applyShellTargets(out: ClassifierOutput, n: NormalisedCommand, parsed: CommandParseResult | undefined, ctx: TargetContext = {}, reader?: PathReader): ShellTargetClassification {
  const t = shellFileTargets(n, parsed);
  const files = classifyFileTargets(t.targets, ctx, reader);
  fillFile(out, files);
  const production = commandProductionSignal(n, { ...(ctx.markers ? { markers: ctx.markers } : {}), ...(ctx.cwd ? { cwd: ctx.cwd } : {}) });
  out.command.production ||= production.production;
  if (t.unreadable.length) addCommandRisk(out, 'shell.opaque', 'approve');
  return { files, production, unreadable: t.unreadable };
}
