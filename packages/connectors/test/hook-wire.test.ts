/**
 * The hook's field allowlist and wire shapes (`src/hooks/wire.ts`).
 *
 *   - Every event a runtime's adapter governs (phase pre, post, prompt or permission-request)
 *     has a rule for that runtime, so nothing governed falls back to the raw payload; a
 *     runtime without an entry (Codex and Copilot until a later change add theirs) gets none.
 *   - No rule names a never-sent field (identity, transcript paths, scratch directories, models).
 *   - A documented payload cut down to its rule's fields reads the same through the adapter:
 *     the allowlist keeps every field the adapter reads (the transcript path aside).
 *   - The patch skeleton keeps exactly the targets the server's patch reader finds.
 *   - Wire hashes round-trip to hex; the home helpers.
 */
import { describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { patchTargetsFromText } from '@governagents/policy/commands';
import {
  CLAUDE_CODE_EVENT_PHASES,
  COPILOT_CLI_CAMEL_EVENT_PHASES,
  COPILOT_CLI_PASCAL_EVENT_PHASES,
  CURSOR_EVENT_PHASES,
  WIRE_ALLOWLISTS,
  copilotCliHooks,
  copilotVscodeHarness,
  copilotVscodeHooks,
  HOOK_ADAPTER_RUNTIMES,
  WIRE_GOVERNED_PHASES,
  WIRE_HOOK_FIELDS,
  WIRE_NEVER_SENT,
  claudeCodeHooksV2,
  cursorHooksV2,
  expandHome,
  homeRelative,
  isHomeAnchored,
  isWireContentSummary,
  mentionsHome,
  patchSkeleton,
  wireContentSummaries,
  wireHashHex,
  wireHashText,
  wireRuleFor,
  type HookAdapterV2,
  type HookEventV2,
} from '../src/hooks';
import { CLAUDE_CODE_DOCUMENTED, cursorImportedPreToolUse } from './claude-code-documented-payloads';
import { CURSOR_DOCUMENTED } from './cursor-documented-payloads';
import { COPILOT_CLI_DOCUMENTED } from './copilot-cli-documented-payloads';
import { COPILOT_VSCODE_DOCUMENTED } from './copilot-vscode-documented-payloads';

const governed = (phases: Readonly<Record<string, string>>) => Object.entries(phases).filter(([, p]) => WIRE_GOVERNED_PHASES.has(p as never)).map(([e]) => e);

/**
 * The payload with only the top-level fields its rule names (what the hook keeps before it minimises the tool input),
 * and `cwd` written from the adapter's working directory, as the hook writes it (Cursor falls back to `workspace_roots`).
 */
function cut(runtime: string, payload: Record<string, unknown>, event: HookEventV2): Record<string, unknown> {
  const rule = wireRuleFor(runtime, event.eventName, event.phase);
  expect(rule).not.toBeNull();
  const out = Object.fromEntries(Object.entries(payload).filter(([k]) => Object.prototype.hasOwnProperty.call(rule!.fields, k)));
  if (rule!.fields.cwd === 'cwd' && event.cwd) out.cwd = event.cwd;
  return out;
}

/** The fields of an event the server's decision reads. */
function decisionFields(e: HookEventV2) {
  return { runtime: e.runtime, dialect: e.dialect, hookSource: e.hookSource, eventName: e.eventName, phase: e.phase, toolUseId: e.toolUseId, generationId: e.generationId, sessionId: e.sessionId, cwd: e.cwd, permissionMode: e.permissionMode, runtimeVersion: e.runtimeVersion, family: e.family, toolName: e.toolName, known: e.known, rawInput: e.rawInput, mcpServer: e.mcpServer, mcpTool: e.mcpTool };
}

describe('the allowlist covers every governed event', () => {
  it('Claude Code: every governed event has a rule', () => {
    for (const name of governed(CLAUDE_CODE_EVENT_PHASES)) expect(WIRE_ALLOWLISTS['claude-code']!.events[name]).toBeDefined();
  });

  it('Cursor: every governed native event, and every governed event of an imported Claude Code hook, has a rule', () => {
    for (const name of [...governed(CURSOR_EVENT_PHASES), ...governed(CLAUDE_CODE_EVENT_PHASES)]) expect(WIRE_ALLOWLISTS.cursor!.events[name]).toBeDefined();
  });

  it('Copilot CLI: every governed event of both dialects has a rule, and PermissionRequest goes as its envelope', () => {
    for (const name of [...governed(COPILOT_CLI_PASCAL_EVENT_PHASES), ...governed(COPILOT_CLI_CAMEL_EVENT_PHASES)]) expect({ name, rule: Boolean(WIRE_ALLOWLISTS['copilot-cli']!.events[name]) }).toEqual({ name, rule: true });
    // The dialect is detected by `timestamp` (and the absence of `permission_mode`): the envelope keeps it.
    expect(WIRE_ALLOWLISTS['copilot-cli']!.envelope).toMatchObject({ timestamp: 'keep', cwd: 'cwd', hook_event_name: 'keep', session_id: 'keep', sessionId: 'keep' });
    expect(wireRuleFor('copilot-cli', 'PermissionRequest', 'other')).toEqual({ fields: WIRE_ALLOWLISTS['copilot-cli']!.envelope, shellInput: {} });
    // A camelCase post event names no event: its result goes as a hash, which is what marks it as a post on the server.
    expect(WIRE_ALLOWLISTS['copilot-cli']!.events.postToolUse!.fields.toolResult).toBe('hash');
    // Prompt text in a session start is never sent.
    for (const rules of Object.values(WIRE_ALLOWLISTS['copilot-cli']!.events)) for (const k of ['initial_prompt', 'initialPrompt', 'transcriptPath', 'tool_result']) expect(Object.keys(rules.fields)).not.toContain(k);
  });

  it('a runtime with no entry sends no governed event, and an ungoverned event goes as its envelope', () => {
    // Gave codex its entry (`codex-adapter.test.ts` covers it), copilot-cli, copilot-cloud-agent (Copilot CLI's
    // table: one payload format for both surfaces), copilot-vscode (the same table: VS Code's Local payloads use its field
    // names, and its Agent Host sends Copilot's); every runtime the route accepts has one.
    expect(WIRE_ALLOWLISTS['copilot-cloud-agent']).toEqual(WIRE_ALLOWLISTS['copilot-cli']);
    expect(WIRE_ALLOWLISTS['copilot-vscode']).toEqual(WIRE_ALLOWLISTS['copilot-cli']);
    for (const runtime of HOOK_ADAPTER_RUNTIMES) expect({ runtime, rules: Boolean(WIRE_ALLOWLISTS[runtime]) }).toEqual({ runtime, rules: true });
    for (const runtime of ['windsurf', 'nonsense']) {
      expect(wireRuleFor(runtime, 'PreToolUse', 'pre')).toBeNull();
      expect(wireRuleFor(runtime, 'Stop', 'other')).toBeNull();
    }
    expect(wireRuleFor('claude-code', 'SomeFutureEvent', 'pre')).toBeNull();
    expect(wireRuleFor('claude-code', 'Stop', 'other')).toEqual({ fields: WIRE_ALLOWLISTS['claude-code']!.envelope, shellInput: {} });
    // Prototype keys are not events.
    expect(wireRuleFor('claude-code', 'constructor', 'pre')).toBeNull();
    expect(wireRuleFor('__proto__', 'PreToolUse', 'pre')).toBeNull();
  });

  it('no rule names a never-sent field or one of the hook\'s own fields', () => {
    for (const [runtime, rules] of Object.entries(WIRE_ALLOWLISTS)) {
      const names = [...Object.keys(rules!.envelope), ...Object.values(rules!.events).flatMap((e) => Object.keys(e.fields))];
      for (const n of names) {
        expect({ runtime, field: n, neverSent: WIRE_NEVER_SENT.includes(n) }).toEqual({ runtime, field: n, neverSent: false });
        expect((WIRE_HOOK_FIELDS as readonly string[]).includes(n)).toBe(false);
      }
      for (const n of ['user', 'user_email', 'swayantra_agent', 'transcript_path', 'scratchpad_dir', 'model', 'workspace_roots', 'attachments']) expect(names).not.toContain(n);
    }
  });
});

describe('a payload cut to its rule reads the same through the adapter', () => {
  const check = (runtime: string, adapter: HookAdapterV2, label: string, payload: Record<string, unknown>) => {
    const full = adapter.toEvent(payload);
    if (!full) return;
    if (!WIRE_GOVERNED_PHASES.has(full.phase) && wireRuleFor(runtime, full.eventName, full.phase) === null) return;
    const small = adapter.toEvent(cut(runtime, payload, full));
    expect({ label, event: small ? decisionFields(small) : null }).toEqual({ label, event: decisionFields(full) });
    expect(small!.transcriptPath).toBeNull();
  };

  it('every documented Claude Code payload', () => {
    for (const [label, p] of Object.entries(CLAUDE_CODE_DOCUMENTED)) check('claude-code', claudeCodeHooksV2, label, p);
  });

  it('every documented Cursor payload, and an imported Claude Code payload', () => {
    for (const [label, p] of Object.entries(CURSOR_DOCUMENTED)) check('cursor', cursorHooksV2, label, p);
    check('cursor', cursorHooksV2, 'imported PreToolUse', cursorImportedPreToolUse);
  });

  it('every documented VS Code payload, on both harnesses: the tool_use_id that tells the Local harness apart is kept, the transcript path is not', () => {
    for (const [label, p] of Object.entries(COPILOT_VSCODE_DOCUMENTED)) check('copilot-vscode', copilotVscodeHooks, label, p);
    const local = COPILOT_VSCODE_DOCUMENTED['local.PreToolUse:doc_local_terminal']!;
    const full = copilotVscodeHooks.toEvent(local)!;
    const sent = cut('copilot-vscode', local, full);
    expect(sent).toMatchObject({ tool_use_id: 'vscode_tool_doc_1', timestamp: local.timestamp });
    expect(sent).not.toHaveProperty('transcript_path');
    expect(copilotVscodeHarness(sent)).toBe('local');
  });

  it('every documented Copilot CLI payload, in both dialects', () => {
    for (const [label, p] of Object.entries(COPILOT_CLI_DOCUMENTED)) check('copilot-cli', copilotCliHooks, label, p);
    // A payload from VS Code's Local harness, which calls `hook copilot-cli` through the same user file: its tool_use_id is kept.
    check('copilot-cli', copilotCliHooks, 'VS Code PreToolUse', { timestamp: '2026-10-16T00:00:00.000Z', cwd: '/w', session_id: 'v', hook_event_name: 'PreToolUse', transcript_path: '~/t.json', tool_name: 'Bash', tool_input: { command: 'ls' }, tool_use_id: 'vscode_tool_1' });
  });
});

describe('the patch skeleton', () => {
  const envelope = ['*** Begin Patch', '*** Add File: src/new.ts', '+export const k = "sk_live_not_a_real_key_000000";', '*** Update File: src/a.ts', '*** Move to: src/b.ts', '@@ function a()', '-old line', '+new line', '*** Delete File: .github/hooks/x.json', '*** End Patch'].join('\n');
  const diff = ['diff --git a/x.txt b/x.txt', 'index 0000000..1111111 100644', '--- a/x.txt', '+++ b/x.txt', '@@ -1 +1 @@', '-secret content', '+other content', 'diff --git a/old.sh b/new.sh', 'rename from old.sh', 'rename to new.sh', 'diff --git a/gone.txt b/gone.txt', 'deleted file mode 100644', '--- a/gone.txt', '+++ /dev/null'].join('\n');

  it('keeps the targets and drops the content lines', () => {
    for (const text of [envelope, diff]) {
      const s = patchSkeleton(text);
      expect(patchTargetsFromText(s)).toEqual(patchTargetsFromText(text));
      expect(s).not.toContain('sk_live_');
      expect(s).not.toContain('secret content');
      expect(s).not.toContain('new line');
    }
  });

  it('A removed `-- comment` and an added `++ x` line are content in both formats, never kept as headers', () => {
    const env = ['*** Begin Patch', '*** Update File: db/seed.sql', '@@', '--- customer: jane.doe@acme.example renewal (PRIVATE-REMOVED)', '+++ PRIVATE-ADDED-LINE', '*** Add File: notes.lua', '+-- PRIVATE-LUA-COMMENT', '*** End Patch', '*** Add File: after-the-end.txt', '--- PRIVATE-AFTER-END'].join('\n');
    const unified = ['diff --git a/db/seed.sql b/db/seed.sql', 'index 1111111..2222222 100644', '--- a/db/seed.sql', '+++ b/db/seed.sql', '@@ -1,3 +1,3 @@', ' select 1;', '--- customer: jane.doe@acme.example (PRIVATE-REMOVED)', '+++ PRIVATE-ADDED-LINE', ' select 2;', '\\ No newline at end of file', 'diff --git a/x.hs b/x.hs', '--- a/x.hs', '+++ b/x.hs', '@@ -1 +1,2 @@', '-- PRIVATE-HASKELL', '+-- kept', '+++ PRIVATE-ADDED-2'].join('\n');
    for (const text of [env, unified]) {
      const s = patchSkeleton(text);
      expect(patchTargetsFromText(s)).toEqual(patchTargetsFromText(text));
      for (const leak of ['PRIVATE', 'jane.doe']) expect({ leak, kept: s.includes(leak) }).toEqual({ leak, kept: false });
    }
    expect(patchSkeleton(env)).toBe('*** Begin Patch\n*** Update File: db/seed.sql\n*** Add File: notes.lua\n*** End Patch');
    expect(patchSkeleton(unified)).toBe('diff --git a/db/seed.sql b/db/seed.sql\n--- a/db/seed.sql\n+++ b/db/seed.sql\ndiff --git a/x.hs b/x.hs\n--- a/x.hs\n+++ b/x.hs');
    // The reader agrees: an in-hunk `--- x` is no header, so no phantom target.
    expect(patchTargetsFromText(unified).targets.map((t) => `${t.access}:${t.path}`)).toEqual(['write:db/seed.sql', 'write:x.hs']);
    // A hunk whose counts run out ends there: a header after it is read again (a short hunk never hides the next file).
    const short = ['--- a/a.txt', '+++ b/a.txt', '@@ -1,5 +1,5 @@', '-x', '+y', 'diff --git a/.git/hooks/pre-commit b/.git/hooks/pre-commit', '--- /dev/null', '+++ b/.git/hooks/pre-commit'].join('\n');
    expect(patchTargetsFromText(short).targets.map((t) => t.path)).toEqual(['a.txt', '.git/hooks/pre-commit']);
    expect(patchTargetsFromText(patchSkeleton(short))).toEqual(patchTargetsFromText(short));
  });

  it('An envelope with more files than the reader takes is refused from the skeleton too', () => {
    const many = ['*** Begin Patch', ...Array.from({ length: 257 }, (_, i) => `*** Add File: f${i}.txt`), '*** End Patch'].join('\n');
    expect(patchTargetsFromText(many)).toMatchObject({ ok: false, error: 'more than 256 files' });
    expect(patchTargetsFromText(patchSkeleton(many))).toEqual(patchTargetsFromText(many));
    const withContent = ['*** Begin Patch', ...Array.from({ length: 257 }, (_, i) => `*** Add File: f${i}.txt\n+line ${i}`), '*** End Patch'].join('\n');
    expect(patchTargetsFromText(patchSkeleton(withContent))).toEqual(patchTargetsFromText(withContent));
  });

  it('a malformed envelope stays malformed, and one over the size limit is refused as before', () => {
    const bad = '*** Begin Patch\n*** Frobnicate File: x\n*** End Patch';
    expect(patchTargetsFromText(patchSkeleton(bad)).ok).toBe(false);
    const noEnd = '*** Begin Patch\n*** Add File: x\n+y';
    expect(patchTargetsFromText(patchSkeleton(noEnd))).toEqual(patchTargetsFromText(noEnd));
    const huge = `*** Begin Patch\n*** Add File: x\n+${'y'.repeat(4_194_400)}\n*** End Patch`;
    expect(patchTargetsFromText(huge).ok).toBe(false);
    expect(patchTargetsFromText(patchSkeleton(huge)).ok).toBe(false);
  });
});

describe('wire hashes, summaries and the home directory', () => {
  it('a wire hash is base32 and decodes to the hex digest', () => {
    const d = createHash('sha256').update('content').digest();
    const text = wireHashText(new Uint8Array(d));
    expect(text).toMatch(/^[a-z2-7]{52}$/);
    expect(wireHashHex(text)).toBe(d.toString('hex'));
    expect(wireHashHex('not-a-hash')).toBeNull();
    expect(wireHashHex(d.toString('hex'))).toBeNull();
  });

  it('content summaries are recognised by their mark, hash and size, anywhere in a tool input', () => {
    const s = { swayantra_content: 1, sha256: wireHashText(new Uint8Array(32)), bytes: 3, fingerprints: [] };
    expect(isWireContentSummary(s)).toBe(true);
    expect(isWireContentSummary({ ...s, swayantra_content: 2 })).toBe(false);
    expect(isWireContentSummary({ ...s, bytes: -1 })).toBe(false);
    expect(isWireContentSummary({ ...s, sha256: 'x' })).toBe(false);
    expect(wireContentSummaries({ file_path: '/x', edits: [{ old_string: s, new_string: s }], content: s })).toHaveLength(3);
  });

  it('home-relative paths, expansion and mentions', () => {
    expect(homeRelative('/Users/dev/code/app', '/Users/dev')).toBe('~/code/app');
    expect(homeRelative('/Users/dev', '/Users/dev/')).toBe('~');
    expect(homeRelative('/Users/developer/x', '/Users/dev')).toBe('/Users/developer/x');
    expect(homeRelative('/workspace/x', '/Users/dev')).toBe('/workspace/x');
    expect(homeRelative('C:\\Users\\dev\\code', 'C:\\Users\\dev')).toBe('~\\code');
    expect(homeRelative('/x', '/')).toBe('/x');
    expect(expandHome('~/code/app', '/home/~')).toBe('/home/~/code/app');
    expect(expandHome('~', '/Users/dev/')).toBe('/Users/dev');
    expect(expandHome('/abs', '/Users/dev')).toBe('/abs');
    expect(isHomeAnchored('~/x')).toBe(true);
    expect(isHomeAnchored('~user/x')).toBe(false);
    expect(mentionsHome('cat /Users/dev/.env', '/Users/dev')).toBe(true);
    expect(mentionsHome('{"file_path":"/Users/dev"}', '/Users/dev')).toBe(true);
    expect(mentionsHome('ls /Users/developer', '/Users/dev')).toBe(false);
    expect(mentionsHome('ls ~/x', '/Users/dev')).toBe(false);
    expect(mentionsHome('anything', null)).toBe(false);
  });
});
