/**
 * Codex cloud evidence exports as GitHub and OpenAI document them,
 * for `codex-cloud-evidence.test.ts` and the app's import test. These are not recordings: no
 * sandbox Codex cloud environment has run yet (it needs the maintainers' accounts). Every
 * field name comes from the vendors' documentation, and every value is fake:
 *
 *   - The pull-request export is `{ pull_request, files, commits }`: GitHub's "Get a pull request",
 *     "List pull requests files" and "List commits on a pull request" responses
 *     (docs.github.com/en/rest/pulls/pulls, read 2026-10-16). A file carries `sha` (nullable),
 *     `filename`, `status` (added, removed, modified, renamed, copied, changed, unchanged),
 *     `additions`, `deletions`, `changes`, `blob_url`, `raw_url`, `contents_url`, `patch` and, for a
 *     rename, `previous_filename`.
 *   - The OTLP export is an OTLP/JSON `ExportLogsServiceRequest` whose log records carry Codex's
 *     attributes (the "otel" section of docs/config.md in github.com/openai/codex at rust-v0.46.0,
 *     and codex-rs/otel/src/otel_event_manager.rs): `event.name`, `event.timestamp`,
 *     `conversation.id`, `app.version`, `auth_mode`, `user.account_id`, `terminal.type`, `model`,
 *     `slug`, and on `codex.tool_decision` `tool_name`, `call_id`, `decision` and `source`. The tool
 *     names are fake too: the documentation does not list the values Codex sends.
 *
 * Secret-looking values are built at run time, so no scanner reads one in this file, and each is
 * placed where the parser must never copy it from: a patch, a raw URL, a title, a body, a commit
 * message, a tool result's arguments and output, a prompt.
 */

/** A GitHub token shape and an AWS key id shape, obviously fake. */
export const FAKE_GITHUB_TOKEN = ['ghp', 'Doc0'.repeat(9)].join('_');
export const FAKE_AWS_KEY_ID = ['AKIA', 'DOCFAKE000000000'].join('');
export const FAKE_PASSWORD = ['hunter', '2-doc-only'].join('');

const sha = (c: string) => c.repeat(40);
export const PR_REPO = 'acme-doc/app';
export const PR_NUMBER = 42;
export const PR_SESSION = `github-pr:${PR_REPO}#${PR_NUMBER}`;
export const PR_AUTHOR = 'codex-doc-user';

const fileUrls = (path: string, blob: string) => ({
  blob_url: `https://github.com/${PR_REPO}/blob/${blob}/${path}`,
  raw_url: `https://github.com/${PR_REPO}/raw/${blob}/${path}?token=${FAKE_GITHUB_TOKEN}`,
  contents_url: `https://api.github.com/repos/${PR_REPO}/contents/${path}?ref=${blob}`,
});

/** What the patches hold: file contents the import must never keep. */
export const PATCH_TEXT = {
  added: `@@ -0,0 +1,2 @@\n+AWS_ACCESS_KEY_ID=${FAKE_AWS_KEY_ID}\n+export const greeting = 'hello from the doc fixture';`,
  modified: '@@ -1 +1 @@\n-const port = 3000;\n+const port = 3001; // doc fixture change',
  removed: '@@ -1 +0,0 @@\n-the removed doc fixture line',
  renamed: '@@ -1 +1 @@\n-old name doc fixture\n+new name doc fixture',
};

export const CODEX_PR_EXPORT = {
  pull_request: {
    url: `https://api.github.com/repos/${PR_REPO}/pulls/${PR_NUMBER}`,
    id: 1000000042,
    number: PR_NUMBER,
    html_url: `https://github.com/${PR_REPO}/pull/${PR_NUMBER}`,
    state: 'open',
    title: `Fix the flaky test (token ${FAKE_GITHUB_TOKEN})`,
    body: `Codex wrote this change. password: ${FAKE_PASSWORD}`,
    user: { login: PR_AUTHOR, id: 1, type: 'User' },
    head: { ref: 'codex/fix-flaky-test', sha: sha('a'), repo: { full_name: PR_REPO } },
    base: { ref: 'main', sha: sha('b'), repo: { full_name: PR_REPO } },
    created_at: '2026-10-16T08:00:00Z',
    updated_at: '2026-10-16T08:30:00Z',
    merged_at: null,
  },
  files: [
    { sha: sha('c'), filename: 'src/greeting.ts', status: 'added', additions: 2, deletions: 0, changes: 2, ...fileUrls('src/greeting.ts', sha('c')), patch: PATCH_TEXT.added },
    { sha: sha('d'), filename: 'src/server.ts', status: 'modified', additions: 1, deletions: 1, changes: 2, ...fileUrls('src/server.ts', sha('d')), patch: PATCH_TEXT.modified },
    { sha: sha('e'), filename: 'tmp/old.txt', status: 'removed', additions: 0, deletions: 1, changes: 1, ...fileUrls('tmp/old.txt', sha('e')), patch: PATCH_TEXT.removed },
    { sha: sha('f'), filename: 'src/new-name.ts', previous_filename: 'src/old-name.ts', status: 'renamed', additions: 1, deletions: 1, changes: 2, ...fileUrls('src/new-name.ts', sha('f')), patch: PATCH_TEXT.renamed },
    { sha: sha('1'), filename: 'scripts/run.sh', status: 'changed', additions: 0, deletions: 0, changes: 0, ...fileUrls('scripts/run.sh', sha('1')) },
    // a binary file has no patch; a null sha is allowed by the schema
    { sha: null, filename: 'assets/logo.png', status: 'added', additions: 0, deletions: 0, changes: 0, ...fileUrls('assets/logo.png', sha('2')) },
    // unchanged: skipped
    { sha: sha('3'), filename: 'README.md', status: 'unchanged', additions: 0, deletions: 0, changes: 0, ...fileUrls('README.md', sha('3')) },
    // not files: skipped
    null,
    42,
    { filename: '', status: 'added' },
  ],
  commits: [
    { sha: sha('9'), commit: { message: `First pass (${FAKE_AWS_KEY_ID})`, author: { name: 'Doc Author', email: 'doc@example.invalid', date: '2026-10-16T08:10:00Z' }, committer: { name: 'Doc Author', email: 'doc@example.invalid', date: '2026-10-16T08:11:00Z' } }, author: { login: PR_AUTHOR } },
    { sha: sha('a'), commit: { message: 'Second pass', author: { name: 'Doc Author', email: 'doc@example.invalid', date: '2026-10-16T08:20:00Z' }, committer: { name: 'Doc Author', email: 'doc@example.invalid', date: '2026-10-16T08:21:00Z' } }, author: { login: PR_AUTHOR } },
  ],
};

/** The actions the pull-request export gives: [tool, path, status, blob SHA, previous path]. */
export const PR_EXPECTED: Array<[string, string, string, string | null, string | null]> = [
  ['file.write', 'src/greeting.ts', 'added', sha('c'), null],
  ['file.write', 'src/server.ts', 'modified', sha('d'), null],
  ['file.delete', 'tmp/old.txt', 'removed', sha('e'), null],
  ['file.write', 'src/new-name.ts', 'renamed', sha('f'), 'src/old-name.ts'],
  ['file.write', 'scripts/run.sh', 'changed', sha('1'), null],
  ['file.write', 'assets/logo.png', 'added', null, null],
];

const kv = (key: string, value: string) => ({ key, value: { stringValue: value } });
export const OTLP_CONVERSATION = 'conv-doc-1';
export const OTLP_ACCOUNT = 'acct-doc-1';
const COMMON = [
  kv('conversation.id', OTLP_CONVERSATION),
  kv('app.version', '0.0.0-doc'),
  kv('auth_mode', 'unknown'),
  kv('user.account_id', OTLP_ACCOUNT),
  kv('user.email', 'doc@example.invalid'),
  kv('terminal.type', 'doc-terminal'),
  kv('model', 'model-doc'),
  kv('slug', 'slug-doc'),
];
const decision = (n: number, tool: string, value: string, source: string) => ({
  timeUnixNano: String(1792137600 + n) + '000000000',
  observedTimeUnixNano: String(1792137600 + n) + '000000001',
  severityNumber: 9,
  severityText: 'INFO',
  attributes: [kv('event.name', 'codex.tool_decision'), kv('event.timestamp', new Date((1792137600 + n) * 1000).toISOString()), ...COMMON, kv('tool_name', tool), kv('call_id', `call_doc_c${n}`), kv('decision', value), kv('source', source)],
});

/** One OTLP/JSON logs export: five tool decisions, plus the events the import skips. */
export const CODEX_OTLP_EXPORT = {
  resourceLogs: [{
    resource: { attributes: [kv('service.name', 'codex_cli_rs'), kv('env', 'codex-cloud-sandbox')] },
    scopeLogs: [{
      scope: { name: 'codex_otel' },
      logRecords: [
        { timeUnixNano: '1792137590000000000', attributes: [kv('event.name', 'codex.conversation_starts'), ...COMMON] },
        { timeUnixNano: '1792137595000000000', attributes: [kv('event.name', 'codex.user_prompt'), ...COMMON, kv('prompt_length', '42'), kv('prompt', `deploy with ${FAKE_GITHUB_TOKEN}`)] },
        decision(1, 'shell', 'approved', 'config'),
        decision(2, 'apply_patch', 'approved_for_session', 'user'),
        decision(3, 'shell', 'denied', 'user'),
        decision(4, 'mcp__github__create_issue', 'abort', 'user'),
        decision(5, 'shell', 'maybe-later', 'config'),
        { timeUnixNano: '1792137601500000000', attributes: [kv('event.name', 'codex.tool_result'), ...COMMON, kv('tool_name', 'shell'), kv('call_id', 'call_doc_c1'), kv('arguments', `{"command":"echo ${FAKE_PASSWORD}"}`), kv('duration_ms', '12'), kv('success', 'true'), kv('output', `token ${FAKE_GITHUB_TOKEN}`)] },
        { timeUnixNano: '1792137602500000000', attributes: [kv('event.name', 'codex.api_request'), ...COMMON, kv('attempt', '1'), kv('http.response.status_code', '200')] },
        // a tool decision without a tool name: skipped
        { timeUnixNano: '1792137603000000000', attributes: [kv('event.name', 'codex.tool_decision'), ...COMMON, kv('decision', 'approved')] },
      ],
    }],
  }],
};

/** The actions the OTLP export gives: [server/tool, outcome, call id, decision, source]. */
export const OTLP_EXPECTED: Array<[string, string, string, string, string]> = [
  ['codex/shell', 'allowed', 'call_doc_c1', 'approved', 'config'],
  ['codex/apply_patch', 'allowed', 'call_doc_c2', 'approved_for_session', 'user'],
  ['codex/shell', 'denied', 'call_doc_c3', 'denied', 'user'],
  ['github/create_issue', 'denied', 'call_doc_c4', 'abort', 'user'],
  ['codex/shell', 'error', 'call_doc_c5', 'maybe-later', 'config'],
];
