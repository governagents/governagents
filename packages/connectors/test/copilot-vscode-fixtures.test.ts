/**
 * The `copilot-vscode` tool-name map in `src/hooks/families.ts`
 * against the VS Code leg's recorded fixtures (`fixtures/copilot-vscode/<VS Code version>-<Copilot
 * Chat version>/`). Every recorded tool name must map to a family, so an unmapped one fails this
 * test, and the map may hold only names a capture recorded: VS Code documents no tool name for
 * hook payloads (see the families file comment), so a name nobody captured would be invented.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { CAPABILITIES } from '../src/capabilities';
import { classifyTool, COPILOT_VSCODE_TOOL_FAMILIES, KNOWN_OTHER_TOOLS } from '../src/hooks';

const ROOT = join(import.meta.dir, 'fixtures', 'copilot-vscode');
/** Files in a fixture directory that are not captured payloads. */
const NOT_PAYLOADS = new Set(['templates.json', 'README.md']);

interface RecordedName { name: string; file: string }

/** Every tool name in the captured VS Code payloads under a fixtures root (`tool_name`, or a camelCase `toolName`). */
function recordedToolNames(root: string): RecordedName[] {
  if (!existsSync(root)) return [];
  const out: RecordedName[] = [];
  for (const dir of readdirSync(root).sort()) {
    const d = join(root, dir);
    if (!statSync(d).isDirectory()) continue;
    for (const f of readdirSync(d).sort()) {
      if (!f.endsWith('.json') || NOT_PAYLOADS.has(f)) continue;
      const p = JSON.parse(readFileSync(join(d, f), 'utf8')) as Record<string, unknown>;
      const name = p.tool_name ?? p.toolName;
      if (typeof name === 'string' && name !== '') out.push({ name, file: `${dir}/${f}` });
    }
  }
  return out;
}

/**
 * Recorded names the map does not know: each one is a VS Code tool that would fail closed. The Agent Host
 * runs the Copilot SDK, whose policy hooks get Copilot's payloads (`agent-host.*` files): those names may be
 * known to the Copilot CLI map instead.
 */
const unmappedToolNames = (names: RecordedName[]): RecordedName[] => names.filter((n) => !classifyTool('copilot-vscode', n.name).known && !(basename(n.file).startsWith('agent-host.') && classifyTool('copilot-cli', n.name).known));

/** Names in the map that no capture recorded. */
function unrecordedMapNames(names: RecordedName[]): string[] {
  const seen = new Set(names.map((n) => n.name));
  return [...Object.keys(COPILOT_VSCODE_TOOL_FAMILIES), ...KNOWN_OTHER_TOOLS['copilot-vscode']].filter((n) => !seen.has(n));
}

const recorded = recordedToolNames(ROOT);

describe('the copilot-vscode tool-name map against the recorded VS Code fixtures', () => {
  it('every recorded tool name maps to a family', () => {
    expect(unmappedToolNames(recorded).map((n) => `${n.name} (${n.file})`)).toEqual([]);
  });

  it('the map holds only names a capture recorded', () => {
    expect(unrecordedMapNames(recorded)).toEqual([]);
  });

  it('an unmapped name fails the check', () => {
    const root = mkdtempSync(join(tmpdir(), 'sy-vscode-fixtures-'));
    mkdirSync(join(root, '1.142.0-0.33.0'), { recursive: true });
    writeFileSync(join(root, '1.142.0-0.33.0', 'local.PreToolUse-1.json'), JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'swayantra_unrecorded_tool', tool_input: {}, tool_use_id: 'tool-1' }));
    writeFileSync(join(root, '1.142.0-0.33.0', 'templates.json'), JSON.stringify({ tool_name: 'not-a-payload' }));
    const names = recordedToolNames(root);
    expect(names).toEqual([{ name: 'swayantra_unrecorded_tool', file: '1.142.0-0.33.0/local.PreToolUse-1.json' }]);
    expect(unmappedToolNames(names).map((n) => n.name)).toEqual(['swayantra_unrecorded_tool']);
    // an Agent Host payload carries Copilot's names: known to the Copilot CLI map, it is not unmapped; unknown to both, it is
    expect(unmappedToolNames([{ name: 'bash', file: '1.142.0-0.33.0/agent-host.policy-d.preToolUse-1.json' }, { name: 'bash', file: '1.142.0-0.33.0/local.user.PreToolUse-1.json' }, { name: 'nope', file: '1.142.0-0.33.0/agent-host.policy-d.preToolUse-2.json' }]).map((n) => n.file)).toEqual(['1.142.0-0.33.0/local.user.PreToolUse-1.json', '1.142.0-0.33.0/agent-host.policy-d.preToolUse-2.json']);
  });

  it('files each capture under a recorded VS Code version and the Copilot Chat version', () => {
    const versions = Object.keys(CAPABILITIES.runtimes['copilot-vscode']!.versions);
    const dirs = existsSync(ROOT) ? readdirSync(ROOT).filter((d) => statSync(join(ROOT, d)).isDirectory()) : [];
    for (const d of dirs) {
      const files = readdirSync(join(ROOT, d));
      // A directory of documented templates only (no capture) is named by the VS Code version alone, the capabilities entry it reads.
      if (files.every((f) => NOT_PAYLOADS.has(f))) expect({ d, recorded: versions.includes(d) }).toEqual({ d, recorded: true });
      else expect({ d, filed: versions.some((v) => d.startsWith(`${v}-`)) }).toEqual({ d, filed: true });
    }
  });

  it.skipIf(recorded.length > 0)('until the first VS Code capture the map is empty, and every VS Code tool fails closed as unknown', () => {
    expect(COPILOT_VSCODE_TOOL_FAMILIES).toEqual({});
    expect(KNOWN_OTHER_TOOLS['copilot-vscode']).toEqual([]);
    // the documented chat references are not hook tool names until a capture shows them
    for (const name of ['runInTerminal', 'editFiles', 'createFile', 'run_in_terminal']) expect(classifyTool('copilot-vscode', name)).toEqual({ family: 'other', known: false, mcpServer: '', mcpTool: '' });
    expect(classifyTool('copilot-vscode', 'mcp__harness__echo').known).toBe(false);
  });
});
