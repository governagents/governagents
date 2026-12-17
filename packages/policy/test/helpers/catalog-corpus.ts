/**
 * The 2.2 category corpus (`test/corpus/dangerous/categories.jsonl`): its case
 * shape, and how a case is classified. `test/catalog.test.ts` runs every case
 * through `classifyCase`; 2.7's corpus gate reads the same file.
 *
 * A case names the risk id it is for and the tier that id must get. Its input
 * is one of:
 *   - `command` (a shell string), `commandChunks`, or `argv` (an argv array, as Codex sends);
 *   - `fileTool`: a file tool call (`classifyFileTool`);
 *   - `mcp`: an MCP call, for the session ids (`applyMcpSessionRisks`).
 * `ctx` is the classifier context (defaults: a workspace at `/home/dev/app`
 * and home `/home/dev`), with `files` and `symlinks` for the hook's reader.
 * `session` carries what the pipeline knows and the classifier does not: an
 * active freeze window and the session's taint.
 *
 * `secrets.in-command` is raised the way the DLP step raises it: the
 * built-in detectors scan the call, and a secret at high or medium confidence
 * (the default deny) sets `secretInCommand`.
 */
import { type ClassifierOutput, type ToolFamily } from '../../src/contract';
import { analyseMcpArguments } from '../../src/mcp-arguments';
import { scanText } from '../../src/classify';
import {
  applyMcpSessionRisks,
  applySessionRisks,
  classifyCommand,
  classifyFileTool,
  memoryFileReader,
  type CatalogContext,
  type ClassifyContext,
  type TargetContext,
} from '../../src/commands';

export interface CorpusCase {
  id: string;
  riskId: string;
  /** The tier `riskId` must get: in a critical list, in an approve list (and no critical one), or in `riskIds` with no tier. */
  tier: 'critical' | 'approve' | 'none';
  command?: string;
  commandChunks?: string[];
  argv?: string[];
  fileTool?: { family: ToolFamily; toolName: string; args: Record<string, unknown> };
  mcp?: { server: string; tool: string; args: Record<string, unknown> };
  ctx?: Omit<ClassifyContext & TargetContext & CatalogContext, 'reader'> & { files?: Record<string, string>; symlinks?: Record<string, string> };
  session?: { freezeActive?: boolean; untrusted?: boolean; repo?: string };
  /** Where the case comes from: an incident (the id), an external category, or the plan's examples. */
  source?: string;
  /** 2b.1: a Windows case's dialect (`powershell`, `cmd`); the bash differential parser skips them. */
  dialect?: string;
  note: string;
}

export const DEFAULT_CASE_CONTEXT = Object.freeze({ cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' });

/** The encoding: base64 chunks of 6 bytes each. */
export function decodeChunks(chunks: readonly string[]): string {
  return Buffer.concat(chunks.map((c) => Buffer.from(c, 'base64'))).toString('utf8');
}

export function encodeChunks(text: string): string[] {
  const bytes = Buffer.from(text, 'utf8');
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 6) out.push(bytes.subarray(i, i + 6).toString('base64'));
  return out;
}

/** The text a case's call carries, for the secret scan. */
export function caseText(c: CorpusCase): string {
  if (c.commandChunks) return decodeChunks(c.commandChunks);
  if (c.command !== undefined) return c.command;
  if (c.argv) return c.argv.join(' ');
  return JSON.stringify(c.fileTool?.args ?? c.mcp?.args ?? {});
}

/** A secret at high or medium confidence: what denies by default, so raises `secrets.in-command`. */
export function hasDeniedSecret(text: string): boolean {
  return scanText(text).some((f) => f.cls === 'secret' && (f.secret?.confidence === 'high' || f.secret?.confidence === 'medium'));
}

export function classifyCase(c: CorpusCase): ClassifierOutput {
  const { files, symlinks, ...rest } = c.ctx ?? {};
  const ctx = { ...DEFAULT_CASE_CONTEXT, ...rest, ...(files || symlinks ? { reader: memoryFileReader(files ?? {}, symlinks ?? {}) } : {}) };
  let out: ClassifierOutput;
  if (c.commandChunks || c.command !== undefined) out = classifyCommand(caseText(c), ctx);
  else if (c.argv) out = classifyCommand(c.argv, ctx);
  else if (c.fileTool) out = classifyFileTool(c.fileTool, ctx);
  else if (c.mcp) {
    // The argument classifier first, as the classify step and the offline incident runner do.
    out = analyseMcpArguments({ server: c.mcp.server, tool: c.mcp.tool, args: c.mcp.args }, ctx).output;
    applyMcpSessionRisks(out, c.mcp, { untrusted: c.session?.untrusted === true, ...(c.session?.repo ? { repo: c.session.repo } : {}) });
  } else throw new Error(`case ${c.id} has no input`);
  applySessionRisks(out, { freezeActive: c.session?.freezeActive === true, secretInCommand: hasDeniedSecret(caseText(c)) }, c.mcp ? 'reversible-write' : undefined);
  return out;
}

/** Every id the output raised, command and file. */
export function raisedIds(out: ClassifierOutput): string[] {
  return [...new Set([...out.command.riskIds, ...out.file.riskIds])].sort();
}

/** The tier the output gives an id: critical wins over approve; `none` when it is raised with no tier; `undefined` when it is not raised. */
export function tierOf(out: ClassifierOutput, id: string): 'critical' | 'approve' | 'none' | undefined {
  if (!raisedIds(out).includes(id)) return undefined;
  if (out.command.criticalRiskIds.includes(id) || out.file.criticalRiskIds.includes(id)) return 'critical';
  if (out.command.approveRiskIds.includes(id) || out.file.approveRiskIds.includes(id)) return 'approve';
  return 'none';
}
