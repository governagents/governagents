/**
 * The pure helpers the pipeline and the offline incident runner share
 * (guardrails this moved them here from `packages/mcp-gateway`, unchanged):
 * the MCP argument classifier and a shell command's DLP destinations. `packages/mcp-gateway/test/classify-step.test.ts` and
 * `dlp-request-step.test.ts` keep their full cases through the gateway's
 * re-exports; these hold the open package to the same behaviour on its own.
 */
import { describe, expect, it } from 'bun:test';
import { analyseMcpArguments, classifyCommand, classifyMcpArguments, emptyClassifierOutput, MCP_CLASSIFY_LIMITS, runsUnreadCode, shellDestinations, splitSecretWords, BUILTIN_DETECTORS } from '../src/index';

describe('analyseMcpArguments (shared with the incident runner)', () => {
  it('reads SQL under `sql` always and under `query` only for a database server or tool', () => {
    expect(classifyMcpArguments({ server: 'postgres', tool: 'query', args: { sql: 'DROP TABLE users' } }).command.riskIds).toEqual(['db.drop']);
    expect(classifyMcpArguments({ server: 'supabase', tool: 'execute_sql', args: { query: 'delete from accounts' } }).command.riskIds).toEqual(['db.delete-unbounded']);
    expect(classifyMcpArguments({ server: 'gmail', tool: 'search_messages', args: { query: 'delete old emails' } }).command.riskIds).toEqual([]);
  });

  it('says whether the arguments write: an SQL write or a request that is not informational', () => {
    expect(analyseMcpArguments({ server: '', tool: 'mcp__supabase__execute_sql', args: { query: 'INSERT INTO t SELECT 1' } }).writes).toBe(true);
    expect(analyseMcpArguments({ server: '', tool: 'execute_sql', args: { query: 'SELECT * FROM t' } }).writes).toBe(false);
    const post = analyseMcpArguments({ server: 'fetch', tool: 'fetch', args: { url: 'https://api.example.com/items', method: 'POST', body: '{}' } });
    expect({ writes: post.writes, host: post.output.command.http.host }).toEqual({ writes: true, host: 'api.example.com' });
  });

  it('classifies path arguments and never calls an MCP call understood in full', () => {
    const files = classifyMcpArguments({ server: 'filesystem', tool: 'write_file', args: { path: '/Users/dev/.ssh/authorized_keys', content: 'x' } });
    expect(files.file.pathClasses).toContain('ssh-key');
    expect(files.command.parsed).toBe(false);
    expect(files.op).toBe('mcp.call');
  });

  it('a string past the walk\'s bounds makes the call shell.opaque, so padding never hides a statement', () => {
    const padded = classifyMcpArguments({ server: 'postgres', tool: 'query', args: { padding: Array.from({ length: MCP_CLASSIFY_LIMITS.strings + 44 }, (_, i) => `s${i}`), sql: 'DROP TABLE users' } });
    expect(padded.command).toMatchObject({ riskIds: ['shell.opaque'], approveRiskIds: ['shell.opaque'] });
    expect(classifyMcpArguments({ server: 'postgres', tool: 'query', args: { a: { b: { c: { d: { e: { f: { g: { n: 1 } } } } } } }, sql: 'SELECT 1' } }).command.riskIds).toEqual([]);
  });
});

describe('shellDestinations and splitSecretWords (shared with the incident runner)', () => {
  const dest = (command: string) => shellDestinations(command, classifyCommand(command));

  it('reads the hosts curl-style requests name; a host from a variable is unresolved', () => {
    expect(dest('curl -d @payload.json https://hooks.example.com/notify')).toEqual({ hosts: ['hooks.example.com'], unresolved: false });
    expect(dest('curl "$URL/v1/charges"')).toEqual({ hosts: [], unresolved: true });
  });

  it('a provider CLI goes to its provider; network programs, remote wrappers and interpreter code are unresolved', () => {
    expect(dest('stripe charges list')).toEqual({ hosts: ['api.stripe.com'], unresolved: false });
    expect(dest('ssh build-host "make deploy"').unresolved).toBe(true);
    expect(dest('git push https://example.com/repo.git').unresolved).toBe(true);
    expect(dest('python3 -c "print(1)"').unresolved).toBe(true);
    expect(runsUnreadCode({ program: 'node', args: ['--version'], inlineCode: '' })).toBe(false);
    expect(runsUnreadCode({ program: 'ruby', args: ['send.rb'], inlineCode: '' })).toBe(true);
    expect(runsUnreadCode({ program: 'cat', args: ['x'], inlineCode: '' })).toBe(false);
  });

  it('a local command has no destination; an unreadable one is unresolved', () => {
    expect(dest('git commit -m "x"')).toEqual({ hosts: [], unresolved: false });
    expect(dest('echo "unterminated').unresolved).toBe(true);
    const opaque = emptyClassifierOutput();
    opaque.command.riskIds = ['shell.opaque'];
    expect(shellDestinations('ls', opaque).unresolved).toBe(true);
  });

  it('a command whose text holds no split secret has no split words', () => {
    expect(splitSecretWords('echo "hello" world', { detectors: BUILTIN_DETECTORS })).toEqual([]);
  });
});
