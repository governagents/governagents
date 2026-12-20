/**
 * The operator's side of a changed tool, on the machine that holds the proxy's files:
 *
 *   governagents-proxy tool-changes                        every open change, with the old and the new text
 *   governagents-proxy approve-tool <upstream>__<tool>     accept a tool's new definition
 *
 * Both work on the definitions file, not over HTTP, so an agent that can reach the proxy cannot approve a change. A
 * running proxy reads the approval on its next comparison and writes it to its evidence log.
 */
import { visibleText } from '@governagents/policy/visible-text';
import type { ProxyConfig } from './config';
import { ToolWatch, type ToolChange } from './tool-watch';

export const TOOL_COMMANDS = ['tool-changes', 'approve-tool'] as const;

function changeText(c: ToolChange): string {
  const side = (d: ToolChange['before']) => [
    ...(c.fields.includes('description') ? [`    description: ${visibleText(d.description ?? '(none)')}`] : []),
    ...(c.fields.includes('inputs') ? [`    inputs: ${visibleText(JSON.stringify(d.inputSchema ?? null))}`] : []),
  ];
  return [`${visibleText(c.name)}: its ${c.fields.join(' and ')} changed (seen ${c.after.at})`, '  approved', ...side(c.before), '  now', ...side(c.after)].join('\n');
}

/** The arguments without the options the proxy itself reads, so a command may stand before or after them. */
function withoutOptions(args: readonly string[]): string[] {
  const rest: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--config' || args[i] === '--port') i += 1;
    else rest.push(args[i]!);
  }
  return rest;
}

/** Runs one of `TOOL_COMMANDS` and returns its exit code; null when `args` names neither. */
export function toolCommand(args: readonly string[], config: Pick<ProxyConfig, 'toolChanges'>, out: (line: string) => void = console.log, err: (line: string) => void = console.error): number | null {
  const [command, name] = withoutOptions(args);
  if (command !== 'tool-changes' && command !== 'approve-tool') return null;
  const watch = new ToolWatch(config.toolChanges!.file, Date.now, err);
  if (command === 'tool-changes') {
    const changes = watch.changes();
    out(changes.length ? changes.map(changeText).join('\n\n') : 'No connected tool has changed since it was approved.');
    return 0;
  }
  if (!name || name.startsWith('--')) { err('usage: governagents-proxy approve-tool <upstream>__<tool>'); return 2; }
  const change = watch.approve(name);
  if (!change) { err(`${visibleText(name)} has no change to approve`); return 1; }
  if (watch.unsaved) { err(`the approval of ${visibleText(name)} could not be written to ${watch.file}`); return 1; }
  out(`Approved the new ${change.fields.join(' and ')} of ${visibleText(name)}.`);
  return 0;
}
