/**
 * `@swayantra/policy/commands`: the command classifier ("Subpath exports").
 *
 * This subpath never reaches `../cedar` or `@cedar-policy/*`, so the compiled
 * hook can embed the classifier (`scripts/lint-hook-imports.mjs` walks it,
 * `test/import-boundary.test.ts` holds the boundary in this package, and CI
 * greps the bundled and compiled hook for cedar-wasm). It imports only
 * `unbash`, `../contract` and its own files.
 *
 * What is here, by step:
 *   - - - 2.2: the catalog (`RISK_CATALOG`, `tierFor`, `TIER_MAP`, `assignTiers`,
 *     `isLowRisk`), the command-pattern rules (`catalog-rules.ts`), the tier
 *     lists on every output, and the session ids (`session-risks.ts`);
 *   - 2b.1: the PowerShell and cmd normaliser (`windows.ts`, `powershell.ts`,
 *     `cmd.ts`, `windows-native.ts`) and the Windows and Git Bash path forms
 *     (`windows-paths.ts`);
 *   - - The `@swayantra/policy` main entry re-exports all of it for the server.
 */
import { emptyClassifierOutput, type ClassifierOutput } from '../contract';
import { applyCatalogPatterns, applyCatalogTiers, type CatalogContext } from './catalog-rules';
import { applyExecution, type ClassifyContext } from './classify-command';
import { assignTiers } from './catalog';
import { normalise, normaliseWindows, type NormalisedCommand } from './normalise';
import { UNBASH_VERSION, parseCommand, type CommandParseResult } from './parse';
import { chooseShellDialect } from './windows';
import { classifySubcommands } from './subclassify';
import { applyShellTargets, classifyFileToolCall, type TargetContext } from './file-tools';
import type { FileToolInput } from './patches';
import type { PathReader } from './paths';

export * from './aliases';
export * from './catalog';
export * from './flags';
export * from './interpreters';
export * from './normalise';
export * from './parse';
export * from './wrappers';
// The SQL and HTTP sub-classifiers.
export * from './graphql';
export * from './http';
export * from './http-rules';
export * from './segments';
export * from './sql';
export * from './subclassify';
// Paths, patches, the production signal and the output contract.
export * from './contract';
export * from './file-tools';
export * from './patches';
export * from './paths';
export * from './production';
// Indirection (scripts and targets by what they run), opaque execution and interactive shells, and the
// program texts (awk, sed, vim, emacs, expect) that can run a command.
export * from './classify-command';
export * from './make';
export * from './program-text';
export * from './resolve';
// 2.2: the command-pattern rules and the session ids.
export * from './catalog-rules';
export * from './safe-env';
export { isInternalHost, reachFindings, redirectedHosts, urlHost, type ReachFinding } from './catalog-reach';
export { HARM_LABELS, commandHarms, httpHarms, toolHarms, type HarmFinding, type HarmLabel, type HttpHarmInput } from './catalog-harms';
export { changesPage, pageAddress, readScreenAction, readScreenAnswer, screenHarms, sendsForm, SCREEN_ELEMENTS_MAX, SCREEN_KINDS, type ScreenAction, type ScreenAnswer, type ScreenKind, type ScreenPage } from './screen-actions';
export { kernelChange } from './catalog-kernel';
export { expandUrlGlobs, isLoopbackHost, isMetadataHost, normaliseHost, parseIPv4, parseIPv6, type NormalHost } from './hosts';
export { LOOKALIKE_POPULAR, lookalikeOf, type PackageEcosystem } from './lookalike';
export * from './session-risks';
// The words the shell joins from quoted pieces, for the secret scan.
export * from './shell-words';
// The tier map's hash, which the offline bundle signs and the hook compares with its own.
export * from './tier-map';
// 2b.1: PowerShell and cmd, and the Windows and Git Bash path forms.
export * from './windows';
// `risk.exfil`, the exfil sources of one call (and the send rules, moved there).
export * from './exfil';
export { powerShellCommandName } from './powershell';
export {
  MAX_WINDOWS_LENGTH,
  MAX_WINDOWS_NESTING,
  MAX_WINDOWS_SEGMENTS,
  WINDOWS_NATIVE_PROGRAMS,
  WindowsParseError,
  decodeEncodedCommand,
  splitWindowsCommandLine,
  translateWindowsNative,
  windowsShellInvocation,
  windowsSwitch,
  type WindowsShellInvocation,
} from './windows-native';
export { WINDOWS_PATH_RULES, isWindowsRooted, windowsPathForm, type WindowsPathRule } from './windows-paths';
// The agent definition locations and the setting's constants, which the hook, the
// connectors package and the tenant's settings share.
export * from './agent-definitions';
// Credential intents (which provider targets a command reaches), for the broker's lease step.
export * from './intents';
// And TS-2: what a call targets, for the task-scope check.
export * from './task-targets';
export * from './outcome-targets';
export * from './evidence';

/**
 * The classifier's version, stored with every decision's classifier output
 * (`resource.classifierVersion`) and in the offline bundle's claims.
 * Bump the first part whenever the output for any input can change; the
 * parser's version is part of it, because a parser upgrade can change
 * segments (a test pins it to the installed `unbash`).
 */
export const CLASSIFIER_VERSION = `swayantra-commands/0.23.0+unbash.${UNBASH_VERSION}`;

/**
 * Classify a shell command (or an argv array) into the classifier output.
 *
 * Through it fills what the parser and the normaliser know:
 *   - `command.programs` (each normalised segment's program, in order),
 *     `command.wrappers` (unique, first seen first) and `command.remote`
 *     (`ssh:<host>`, `docker:<container>` or `kubectl:<pod>`, from the first
 *     segment a wrapper runs elsewhere);
 *   - `shell.opaque` (approve tier, never an allow) for a parse failure and
 *     for every normaliser opaque reason: nesting past 10 levels, a computed
 *     program, an unknown wrapper option, unreadable interpreter shell-outs.
 *
 * 2.2 adds the command-pattern risk ids (`fs.delete-recursive` for
 * `rm -rf`, `git.force-push`, `iac.destroy`, …; `catalog-rules.ts`, which
 * reads `ctx.git` and `ctx.knownPackages`) and fills every tier list with
 * `tierFor`. Nothing calls this on the decision path until the classify step.
 *
 * 2b.1 reads PowerShell and cmd. A string whose dialect `chooseShellDialect`
 * says is Windows (from `ctx.toolName` or its first word) is read in that
 * dialect, and also as POSIX: the POSIX reading adds its risk ids (never its
 * `shell.opaque` or `shell.interactive`, which come from reading Windows text
 * as bash) in case the call runs in Git Bash after all. A Windows reading that
 * fails is `shell.opaque` whatever the POSIX reading says.
 */
export function classifyCommand(input: string | readonly string[], ctx: ClassifyContext & TargetContext & CatalogContext = {}, reader?: PathReader): ClassifierOutput {
  const dialect = chooseShellDialect(input, ctx.toolName);
  const parsed = parseCommand(input);
  if (dialect === 'posix' || typeof input !== 'string') return classifyReading(parsed, normalise(parsed, ctx), ctx, reader);
  const { resolveState: _state, ...posixCtx } = ctx;
  const posix = classifyReading(parsed, normalise(parsed, posixCtx), posixCtx, reader);
  const win = normaliseWindows(input, dialect, ctx);
  const out = classifyReading(win.parsed, win.n, ctx, reader);
  addPosixReading(out, posix);
  return out;
}

/** The ids the POSIX reading of Windows text adds: all but the opaque and interactive ones, which reading Windows text as bash raises. */
const WINDOWS_TEXT_ARTIFACTS: ReadonlySet<string> = new Set(['shell.opaque', 'shell.interactive']);

function addPosixReading(out: ClassifierOutput, posix: ClassifierOutput): void {
  const add = (into: string[], from: readonly string[]): string[] => [...new Set([...into, ...from.filter((id) => !WINDOWS_TEXT_ARTIFACTS.has(id))])].sort();
  const before = new Set([...out.command.riskIds, ...out.file.riskIds]);
  const extra = [...posix.command.riskIds, ...posix.file.riskIds].some((id) => !before.has(id) && !WINDOWS_TEXT_ARTIFACTS.has(id));
  if (!extra) return;
  out.command.riskIds = add(out.command.riskIds, posix.command.riskIds);
  out.command.criticalRiskIds = add(out.command.criticalRiskIds, posix.command.criticalRiskIds);
  out.command.approveRiskIds = add(out.command.approveRiskIds, posix.command.approveRiskIds);
  out.command.production ||= posix.command.production;
  out.file.riskIds = add(out.file.riskIds, posix.file.riskIds);
  out.file.criticalRiskIds = add(out.file.criticalRiskIds, posix.file.criticalRiskIds);
  out.file.approveRiskIds = add(out.file.approveRiskIds, posix.file.approveRiskIds);
  out.file.pathClasses = [...new Set([...out.file.pathClasses, ...posix.file.pathClasses])].sort();
  out.file.outsideWorkspace ||= posix.file.outsideWorkspace;
  out.file.targetsRoot ||= posix.file.targetsRoot;
  out.file.targetsHome ||= posix.file.targetsHome;
  out.file.symlinkEscape ||= posix.file.symlinkEscape;
}

/** Classify one reading of a call: the parse result and its normalised segments. */
function classifyReading(parsed: CommandParseResult, n: NormalisedCommand, ctx: ClassifyContext & TargetContext & CatalogContext, reader?: PathReader): ClassifierOutput {
  const out = emptyClassifierOutput();
  out.op = 'shell.exec';
  out.classifierVersion = CLASSIFIER_VERSION;
  out.command.programs = n.segments.map((s) => s.program);
  out.command.wrappers = [...new Set(n.segments.flatMap((s) => s.wrappers))];
  const remote = n.segments.find((s) => s.remote)?.remote;
  out.command.remote = remote ? `${remote.via}:${remote.target}` : '';
  if (!parsed.ok || n.opaque.length) {
    out.command.riskIds = ['shell.opaque'];
    out.command.approveRiskIds = ['shell.opaque'];
  }
  // SQL inside database CLIs and HTTP requests inside curl-style tools, by operation. Their ids go in
  // `riskIds` only; 2.2's `tierFor` (with the production signal) sorts them into the tier lists.
  const sub = classifySubcommands(n, ctx.safeEnvNames ? { safeEnvNames: ctx.safeEnvNames } : {});
  if (sub.riskIds.length) out.command.riskIds = [...new Set([...out.command.riskIds, ...sub.riskIds])].sort();
  // A database client's shell escape (`psql -c '\! …'`) is opaque, at the approve tier like every other opaque reason.
  if (sub.riskIds.includes('shell.opaque') && !out.command.approveRiskIds.includes('shell.opaque')) out.command.approveRiskIds = [...out.command.approveRiskIds, 'shell.opaque'];
  out.command.http = sub.http;
  // The file targets (redirects, `tee`, `sed -i`, `cp`, deletes, `apply_patch`, …) by sensitivity and
  // location into `file.*`, and the production signal into `command.production`. `reader` (or the `ctx.reader`) is the hook's, for symlink escapes; the server has none.
  applyShellTargets(out, n, parsed, ctx, reader ?? ctx.reader);
  // `npm run`, `make`, `just`, script files and `manage.py` classified by what they run (`ctx.reader` on the
  // laptop, the hook's verdicts in `ctx.indirections` on the server); `shell.opaque` for eval, pipes and here-documents
  // into interpreters and unresolvable scripts; `shell.interactive`; session-authored and production-target execution.
  // 2.2: the command-pattern risk ids (`rm -rf`, `git push --force`, `terraform destroy`, …), before the
  // execution rules, so `exec.production-target` sees them as destructive.
  const patterns = applyCatalogPatterns(out, n, parsed, ctx, reader ?? ctx.reader);
  const execution = applyExecution(out, parsed, n, ctx);
  // The output contract: understood in full means it parsed, the normaliser saw through all of it, nothing
  // raised `shell.opaque`, and no code ran that the classifier does not judge: interpreter one-liners (scanned for
  // shell-outs only) and script files it does not read (the `unscanned`). So `isLowRisk` never approves them.
  out.command.parsed =
    parsed.ok &&
    n.opaque.length === 0 &&
    !out.command.riskIds.includes('shell.opaque') &&
    !n.segments.some((s) => s.inlineCode !== '') &&
    execution.unscanned.length === 0;
  // 2.2: the tier lists of `command.*` and `file.*`, from `tierFor`.
  applyCatalogTiers(out, n, ctx, patterns.findings, execution);
  return out;
}

/**
 * Classify a file tool call (Write, Edit, `apply_patch`, Read, a delete):
 * `op` from the family, `file.*` from its targets (`patches.ts`,
 * `paths.ts`), `shell.opaque` when a patch cannot be read.
 */
export function classifyFileTool(input: FileToolInput, ctx: TargetContext = {}, reader?: PathReader): ClassifierOutput {
  const out = classifyFileToolCall(input, ctx, reader).output;
  out.classifierVersion = CLASSIFIER_VERSION;
  // 2.2: the tier lists, from the targets' location flags and path classes.
  assignTiers(out);
  return out;
}
