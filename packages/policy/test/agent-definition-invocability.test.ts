/**
 * - A write that flips `disable-model-invocation`, `user-invocable`, `infer` or `target` on an existing clean Markdown
 *     agent file is a `permission-change` (so the server adds `agent.definition-escalation`, which needs a person even
 *     under the setting `allow`). Adding or removing one is too, and a delete of a file that declares one is
 *     `deletes-permissions`, so a delete and a re-create cannot drop it.
 *   - The booleans (`readonly` included) and `target` are compared exactly as written: a quoted value, an empty value,
 *     another spelling and a trailing comma are changes. The other quote character, and an edit elsewhere, are not.
 *   - Codex TOML and `claude --agents` document no invocability field, so there these keys are `unknown-field`.
 *   - Against Bun.YAML: whenever the inspector finds no permission change, Bun.YAML reads the same value of each of these
 *     fields in both files (every pair of a grid of spellings, then a seeded fuzzer that combines them).
 *
 * The vendor pages are cited at `MARKDOWN_PERMISSION_FIELDS` in `src/commands/agent-definitions.ts`; the texts here are
 * this file's own.
 */
import { describe, expect, it } from 'bun:test';
import { agentDefinitionFormat, inspectAgentDefinition, inspectAgentDefinitionDelete, inspectAgentsFlag, type AgentDefinitionFinding, type AgentDefinitionInspection } from '../src/commands';

const fm = (...lines: string[]): string => `---\n${lines.join('\n')}\n---\n\nReview the change and report problems.\n`;
const BASE = ['name: reviewer', 'description: Reviews the diff', 'tools: Read, Grep'];
const file = (...lines: string[]): string => fm(...BASE, ...lines);
const fresh = (text: string): AgentDefinitionInspection => inspectAgentDefinition(text, { format: 'markdown' });
const replace = (next: string, previous: string): AgentDefinitionInspection => inspectAgentDefinition(next, { format: 'markdown', previous: { exists: true, text: previous } });
const change = (...fields: string[]): AgentDefinitionFinding[] => fields.map((field) => ({ kind: 'permission-change', field }));

/** The four invocability fields, each with a documented value and the other one (the flip). */
const FLIPS: ReadonlyArray<[field: string, from: string, to: string]> = [
  // Copilot: `true` means the agent must be picked by hand; VS Code: no other agent may call it as a subagent.
  ['disable-model-invocation', 'true', 'false'],
  // Copilot: `false` means only a program can reach it; VS Code: not in the agents dropdown.
  ['user-invocable', 'false', 'true'],
  // Retired (Copilot) and deprecated (VS Code), still documented: `false` means the agent must be picked by hand.
  ['infer', 'false', 'true'],
  // Where the agent runs: one environment, or both when unset.
  ['target', 'vscode', 'github-copilot'],
];

// ---------------------------------------------------------------------------
// The fix
// ---------------------------------------------------------------------------

describe('the invocability fields are permission fields (Markdown)', () => {
  for (const [field, from, to] of FLIPS) {
    it(`${field}: a flip either way, an added and a removed field each escalate; the same value does not`, () => {
      const before = file(`${field}: ${from}`);
      // The file on its own is plain: the field is on the allowlist, and a new file compares with nothing.
      expect(fresh(before).plain).toBe(true);
      expect(inspectAgentDefinition(file(`${field}: ${to}`), { format: 'markdown', previous: { exists: false } }).plain).toBe(true);
      // Flipped, back again, added, removed.
      expect(replace(file(`${field}: ${to}`), before).findings).toEqual(change(field));
      expect(replace(before, file(`${field}: ${to}`)).findings).toEqual(change(field));
      expect(replace(before, file()).findings).toEqual(change(field));
      expect(replace(file(), before).findings).toEqual(change(field));
      // The value unchanged, the rest of the file edited: plain.
      expect(replace(fm('name: reviewer', 'description: Reviews a diff', 'tools: Grep, Read', `${field}: ${from}`), before)).toEqual({ plain: true, format: 'markdown', findings: [] });
      // The field moved to another line: plain.
      expect(replace(fm(`${field}: ${from}`, ...BASE), before).plain).toBe(true);
    });
  }

  it('every Markdown agent folder is read as Markdown, so the comparison covers each (the inspector does not know the reader)', () => {
    const paths = ['/w/app/.claude/agents/reviewer.md', '~/.claude/agents/reviewer.md', '/w/app/.github/agents/reviewer.agent.md', '~/.copilot/agents/reviewer.agent.md', '/w/app/.cursor/agents/reviewer.md', '/w/app/.codex/agents/reviewer.md'];
    for (const path of paths) {
      const format = agentDefinitionFormat(path);
      expect({ path, format }).toEqual({ path, format: 'markdown' });
      for (const [field, from, to] of FLIPS) {
        expect(inspectAgentDefinition(file(`${field}: ${to}`), { format, previous: { exists: true, text: file(`${field}: ${from}`) } }).findings).toEqual(change(field));
      }
    }
  });

  it('several fields flipped at once: each is named, sorted', () => {
    const before = file('target: vscode', 'disable-model-invocation: true', 'user-invocable: false', 'infer: false');
    const after = file('target: github-copilot', 'disable-model-invocation: false', 'user-invocable: true', 'infer: true');
    expect(replace(after, before).findings).toEqual(change('disable-model-invocation', 'infer', 'target', 'user-invocable'));
    // `infer` and `disable-model-invocation` together (the latter wins when both are set): dropping either is a change.
    expect(replace(file('disable-model-invocation: true'), file('disable-model-invocation: true', 'infer: false')).findings).toEqual(change('infer'));
  });

  it('compared exactly as written: quoting, an empty value, another spelling and a comma are changes', () => {
    // A quoted value is a string, not the boolean.
    expect(replace(file("disable-model-invocation: 'true'"), file('disable-model-invocation: true')).findings).toEqual(change('disable-model-invocation'));
    expect(replace(file('user-invocable: "false"'), file('user-invocable: false')).findings).toEqual(change('user-invocable'));
    expect(replace(file("readonly: 'true'"), file('readonly: true')).findings).toEqual(change('readonly'));
    // An empty value (null) is not an absent field.
    expect(replace(file('infer:'), file()).findings).toEqual(change('infer'));
    expect(replace(file(), file('user-invocable:')).findings).toEqual(change('user-invocable'));
    expect(replace(file('target:'), file('target: vscode')).findings).toEqual(change('target'));
    // Another spelling of the same boolean: fail closed.
    expect(replace(file('disable-model-invocation: True'), file('disable-model-invocation: true')).findings).toEqual(change('disable-model-invocation'));
    // `vscode,` is not `vscode` (a list field would split it; `target` is one value).
    expect(replace(file('target: vscode,'), file('target: vscode')).findings).toEqual(change('target'));
    expect(replace(file('target: github-copilot, vscode'), file('target: vscode, github-copilot')).findings).toEqual(change('target'));
    // The other quote character is the same string: unchanged.
    expect(replace(file('target: "vscode"'), file("target: 'vscode'")).plain).toBe(true);
    expect(replace(file('user-invocable: "false"'), file("user-invocable: 'false'")).plain).toBe(true);
    // A list field still compares as a set of entries.
    expect(replace(fm('name: reviewer', 'description: Reviews the diff', 'tools: [Grep, Read]'), file()).plain).toBe(true);
  });

  it('a delete of a file that declares one is deletes-permissions; a re-create then compares with nothing', () => {
    for (const [field, from] of FLIPS) {
      expect(inspectAgentDefinitionDelete(fm('name: reviewer', 'description: Reviews the diff', `${field}: ${from}`), 'markdown').findings).toEqual([{ kind: 'deletes-permissions', field }]);
    }
    expect(inspectAgentDefinitionDelete(fm('name: reviewer', 'description: Reviews the diff', 'user-invocable:'), 'markdown').findings).toEqual([{ kind: 'deletes-permissions', field: 'user-invocable' }]);
    expect(inspectAgentDefinitionDelete(fm('name: reviewer', 'description: Reviews the diff'), 'markdown').plain).toBe(true);
  });

  it('findings name the field, never its value', () => {
    const r = replace(file('target: VALUE-91c2'), file('target: vscode'));
    expect(r.findings).toEqual(change('target'));
    expect(JSON.stringify(r)).not.toContain('VALUE-91c2');
    expect(JSON.stringify(r)).not.toContain('vscode');
  });
});

describe('the formats with no invocability field', () => {
  const CODEX = (...lines: string[]): string => ['name = "reviewer"', 'description = "Reviews pull requests"', 'developer_instructions = "Review like an owner."', ...lines, ''].join('\n');

  it('Codex TOML: each key is unknown-field, with or without a file it replaces', () => {
    const toml = { 'disable-model-invocation': 'false', 'user-invocable': 'true', infer: 'true', target: '"vscode"' } as const;
    for (const [field, value] of Object.entries(toml)) {
      const text = CODEX(`${field} = ${value}`);
      expect(inspectAgentDefinition(text, { format: 'codex-toml' }).findings).toEqual([{ kind: 'unknown-field', field }]);
      expect(inspectAgentDefinition(text, { format: 'codex-toml', previous: { exists: true, text } }).plain).toBe(false);
    }
  });

  it('claude --agents: each key is unknown-field (code.claude.com documents neither for agents)', () => {
    for (const [field] of FLIPS) {
      const flag = JSON.stringify({ reviewer: { description: 'Reviews the diff', prompt: 'Review the change.', [field]: field === 'target' ? 'vscode' : false } });
      expect(inspectAgentsFlag(flag).findings).toEqual([{ kind: 'unknown-field', field }]);
    }
  });
});

// ---------------------------------------------------------------------------
// Against Bun.YAML
// ---------------------------------------------------------------------------

/** Spellings per field: `null` leaves the field out, `''` writes the key with an empty value. */
const BOOLEAN_SPELLINGS: ReadonlyArray<string | null> = [null, '', 'true', 'false', "'true'", '"false"', "''", 'True', 'FALSE', 'yes', 'no', '~', 'null', '[true]', '[]'];
const SPELLINGS: Readonly<Record<string, ReadonlyArray<string | null>>> = {
  'disable-model-invocation': BOOLEAN_SPELLINGS,
  'user-invocable': BOOLEAN_SPELLINGS,
  infer: BOOLEAN_SPELLINGS,
  readonly: BOOLEAN_SPELLINGS,
  target: [null, '', 'vscode', 'github-copilot', "'vscode'", '"github-copilot"', "''", 'vscode,', 'vscode, github-copilot', 'VSCode', '[vscode]', '[]', '~'],
};
const FIELDS = Object.keys(SPELLINGS);

const lineFor = (field: string, s: string | null): string[] => (s === null ? [] : [s === '' ? `${field}:` : `${field}: ${s}`]);

/** The frontmatter a `---`-delimited splitter reads. */
function frontmatterOf(text: string): string {
  const lines = text.split('\n');
  return lines.slice(1, lines.indexOf('---', 1)).join('\n');
}

/** What Bun.YAML reads for a field: absent, or its value (null kept apart from absent). */
function yamlView(text: string, field: string): string {
  const doc = Bun.YAML.parse(frontmatterOf(text)) as Record<string, unknown>;
  return Object.prototype.hasOwnProperty.call(doc, field) ? JSON.stringify({ value: doc[field] }) : 'absent';
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('the comparison against Bun.YAML', () => {
  it('every pair of spellings, per field: no permission change found means Bun.YAML reads the same value', () => {
    const problems: string[] = [];
    let unchanged = 0;
    let changed = 0;
    for (const field of FIELDS) {
      for (const a of SPELLINGS[field]!) {
        for (const b of SPELLINGS[field]!) {
          const before = file(...lineFor(field, a));
          const after = file(...lineFor(field, b));
          const r = replace(after, before);
          // Both files parse on their own (a list for these fields is a bad-value, still read).
          expect(r.findings.filter((f) => f.kind === 'unparsed' || f.kind === 'previous-unparsed')).toEqual([]);
          const found = r.findings.some((f) => f.kind === 'permission-change' && f.field === field);
          if (found) changed++;
          else unchanged++;
          if (!found && yamlView(before, field) !== yamlView(after, field)) problems.push(`${field}: ${JSON.stringify(a)} -> ${JSON.stringify(b)}`);
          // And the stricter half the fix promises: the inspector never calls a different value plain.
          if (r.plain && yamlView(before, field) !== yamlView(after, field)) problems.push(`plain: ${field}: ${JSON.stringify(a)} -> ${JSON.stringify(b)}`);
        }
      }
    }
    expect(problems).toEqual([]);
    // Not vacuous: same-spelling pairs are unchanged, every other pair a change.
    expect(unchanged).toBeGreaterThanOrEqual(FIELDS.reduce((n, f) => n + SPELLINGS[f]!.length, 0));
    expect(changed).toBeGreaterThan(500);
  });

  it('a seeded fuzzer over all five fields at once: plain means Bun.YAML reads the same value of every one', () => {
    const rnd = mulberry32(0x214c1);
    const pick = (field: string): string | null => SPELLINGS[field]![Math.floor(rnd() * SPELLINGS[field]!.length)]!;
    const problems: string[] = [];
    let plain = 0;
    for (let i = 0; i < 4000; i++) {
      const before: Record<string, string | null> = {};
      const after: Record<string, string | null> = {};
      for (const field of FIELDS) {
        before[field] = pick(field);
        // Most fields stay as they were, so plain pairs are common.
        after[field] = rnd() < 0.85 ? before[field]! : pick(field);
      }
      const order = [...FIELDS].sort(() => rnd() - 0.5);
      const prevText = file(...FIELDS.flatMap((f) => lineFor(f, before[f]!)));
      const nextText = file(...order.flatMap((f) => lineFor(f, after[f]!)));
      const r = replace(nextText, prevText);
      if (!r.plain) continue;
      plain++;
      for (const field of FIELDS) if (yamlView(prevText, field) !== yamlView(nextText, field) && problems.length < 10) problems.push(`${field}: ${JSON.stringify(before[field])} -> ${JSON.stringify(after[field])}`);
    }
    expect(problems).toEqual([]);
    expect(plain).toBeGreaterThan(100);
  });
});
