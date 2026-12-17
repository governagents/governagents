/**
 * Gateway coverage: `governagents llm setup <runtime>` points a runtime's model traffic at the LLM gateway. Forced
 * runtimes (Claude Code, Codex) get the managed keys printed; pointed ones are written in the developer's own files
 * (Gemini CLI, Copilot CLI) or printed for their settings screen (Copilot in VS Code, Cursor). Only our own entries
 * change. Fake configuration, key, transport and files; no network.
 */
import { describe, expect, it } from 'bun:test';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { llmMain, type LlmCommandDeps, type SetupFiles } from '../src/commands/llm';
import type { HookConfig } from '../src/hook/config';
import { applyEnvBlock, ENV_BLOCK_BEGIN, ENV_BLOCK_END, envConflicts, LEGACY_ENV_BLOCK_BEGIN, LEGACY_ENV_BLOCK_END, LLM_SETUP_RUNTIMES, llmSetupPlan } from '../src/llm/gateway-setup';

const keypair = generateAgentKeypair();
const config = { source: 'user', path: '/x', origin: 'https://cp.example', tenant: 'acme', agentId: '11111111-1111-4111-8111-111111111111', keyPath: '/k', pinnedHost: 'cp.example', bundlePublicKeys: [], caFile: null, proxy: null, osUser: 'dev' } as unknown as HookConfig;
const GATEWAY = 'https://cp.example/t/acme/llm';

function harness(initial: Record<string, string> = {}, models = ['claude-haiku-5-5', 'gpt-5-codex', 'gemini-3-pro']) {
  const store = new Map(Object.entries(initial));
  const modes = new Map<string, number | null>();
  const files: SetupFiles = { read: (p) => store.get(p) ?? null, write: (p, t, m) => { store.set(p, t); modes.set(p, m); } };
  const d = {
    out: [] as string[], err: [] as string[], calls: [] as Array<{ url: string; method: string; body: string }>,
    loadConfig: () => ({ ok: true as const, config }),
    readKey: () => ({ ok: true as const, pem: keypair.privateKeyPem }),
    git: () => '',
    stdout: (l: string) => { d.out.push(l); },
    stderr: (l: string) => { d.err.push(l); },
    files, home: '/home/dev', env: {},
    fetch: (async (url: string, init: RequestInit) => {
      d.calls.push({ url, method: String(init.method), body: String(init.body ?? '') });
      if (url.endsWith('/llm/model-keys')) return Response.json({ key: 'swyk_fresh_key' }, { status: 201 });
      if (url.endsWith('/llm/openai/v1/models')) return Response.json({ object: 'list', data: models.map((id) => ({ id, object: 'model' })) });
      return new Response('{}', { status: 404 });
    }) as unknown as LlmCommandDeps['fetch'],
  };
  return { d, store, modes };
}

describe('the .env block', () => {
  it('appends our block, replaces it on the next run, removes it, and keeps every other line', () => {
    const mine = '# mine\nOTHER=1\n';
    const once = applyEnvBlock(mine, { GOOGLE_GEMINI_BASE_URL: `${GATEWAY}/gemini`, GEMINI_API_KEY: 'swyk_a' });
    expect(once).toBe(`# mine\nOTHER=1\n\n${ENV_BLOCK_BEGIN}\nGOOGLE_GEMINI_BASE_URL=${GATEWAY}/gemini\nGEMINI_API_KEY=swyk_a\n${ENV_BLOCK_END}\n`);
    const twice = applyEnvBlock(once, { GOOGLE_GEMINI_BASE_URL: `${GATEWAY}/gemini`, GEMINI_API_KEY: 'swyk_b' });
    expect(twice.match(/BEGIN governagents/g)).toHaveLength(1);
    expect(twice).toContain('GEMINI_API_KEY=swyk_b');
    expect(applyEnvBlock(twice, null)).toBe(mine);
    expect(applyEnvBlock('', { A: 'value with space' })).toContain('A="value with space"');
    // a block written before the rename is replaced, not left beside the new one, and removed by remove
    const earlier = `${mine}\n${LEGACY_ENV_BLOCK_BEGIN}\nGEMINI_API_KEY=swyk_old\n${LEGACY_ENV_BLOCK_END}\n`;
    const replaced = applyEnvBlock(earlier, { GEMINI_API_KEY: 'swyk_c' });
    expect(replaced).toBe(`# mine\nOTHER=1\n\n${ENV_BLOCK_BEGIN}\nGEMINI_API_KEY=swyk_c\n${ENV_BLOCK_END}\n`);
    expect(applyEnvBlock(earlier, null)).toBe(mine);
  });
  it('reports the developer\'s own lines that set the same keys, without changing them', () => {
    const text = applyEnvBlock('export GEMINI_API_KEY=mine\n', { GEMINI_API_KEY: 'swyk', GOOGLE_GEMINI_BASE_URL: 'x' });
    expect(envConflicts(text, ['GEMINI_API_KEY', 'GOOGLE_GEMINI_BASE_URL'])).toEqual(['GEMINI_API_KEY']);
  });
});

describe('what each runtime gets', () => {
  const ctx = { gateway: GATEWAY, key: null, models: [], home: '/home/dev', env: {} };
  it('says honestly which can be forced and which can only be pointed', () => {
    expect(Object.fromEntries(LLM_SETUP_RUNTIMES.map((r) => [r, llmSetupPlan(r, ctx).enforcement]))).toEqual({ 'claude-code': 'forced', codex: 'forced', 'gemini-cli': 'pointed', 'copilot-cli': 'pointed', 'copilot-vscode': 'pointed', cursor: 'pointed' });
  });
  it('prints the documented managed keys for Claude Code and Codex, with a key helper instead of a stored key', () => {
    const claude = llmSetupPlan('claude-code', ctx).print.join('\n');
    expect(JSON.parse(claude.slice(claude.indexOf('{'), claude.lastIndexOf('}') + 1))).toEqual({ env: { ANTHROPIC_BASE_URL: `${GATEWAY}/anthropic`, CLAUDE_CODE_API_KEY_HELPER_TTL_MS: '3600000' }, apiKeyHelper: 'governagents llm key', allowedProviders: ['customEndpoint'] });
    const codex = llmSetupPlan('codex', ctx).print.join('\n');
    expect(codex).toContain(`base_url = "${GATEWAY}/openai/v1"`);
    expect(codex).toContain('[model_providers.governagents.auth]');
    expect(codex).toContain('args = ["llm", "key"]');
    expect(codex.indexOf('model_provider = "governagents"')).toBeLessThan(codex.indexOf('[model_providers.governagents]'));
  });
  it('prints the settings-screen values for Cursor and Copilot in VS Code, and says what is not routed', () => {
    expect(llmSetupPlan('cursor', ctx).print.join('\n')).toContain(`Override OpenAI Base URL: ${GATEWAY}/openai/v1`);
    expect(llmSetupPlan('cursor', ctx).notes.join(' ')).toContain('from its own servers');
    expect(llmSetupPlan('copilot-vscode', ctx).print.join('\n')).toContain(`URL ${GATEWAY}/anthropic`);
  });
});

describe('governagents llm setup', () => {
  it('without --write prints and writes nothing, and issues no key', async () => {
    const { d, store } = harness();
    expect(await llmMain(['setup', 'gemini-cli'], d)).toBe(0);
    expect(store.size).toBe(0);
    expect(d.calls).toHaveLength(0);
    expect(d.out.join('\n')).toContain('would write /home/dev/.gemini/.env');
  });
  it('gemini-cli --write: the base URL and a fresh key in ~/.gemini/.env (owner-only), and API-key sign-in selected', async () => {
    const { d, store, modes } = harness({ '/home/dev/.gemini/settings.json': JSON.stringify({ ui: { theme: 'dark' } }) });
    expect(await llmMain(['setup', 'gemini-cli', '--write', '--ttl-hours', '24'], d)).toBe(0);
    expect(JSON.parse(d.calls[0]!.body)).toEqual({ ttlSeconds: 86400 });
    expect(store.get('/home/dev/.gemini/.env')).toContain(`GOOGLE_GEMINI_BASE_URL=${GATEWAY}/gemini\nGEMINI_API_KEY=swyk_fresh_key`);
    expect(modes.get('/home/dev/.gemini/.env')).toBe(0o600);
    expect(JSON.parse(store.get('/home/dev/.gemini/settings.json')!)).toEqual({ ui: { theme: 'dark' }, security: { auth: { selectedType: 'gemini-api-key' } } });
    expect(await llmMain(['setup', 'gemini-cli', '--remove'], d)).toBe(0);
    expect(store.get('/home/dev/.gemini/.env')).toBe('');
    expect(JSON.parse(store.get('/home/dev/.gemini/settings.json')!)).toEqual({ ui: { theme: 'dark' }, security: { auth: {} } });
  });
  it('copilot-cli --write: our two providers and the listed Claude and OpenAI models beside the developer\'s own', async () => {
    const own = { providers: [{ name: 'mine', type: 'openai', baseUrl: 'https://my.example/v1' }], models: [{ id: 'my-model', provider: 'mine' }] };
    const { d, store, modes } = harness({ '/home/dev/.copilot/providers.json': JSON.stringify(own) });
    expect(await llmMain(['setup', 'copilot-cli', '--write'], d)).toBe(0);
    const doc = JSON.parse(store.get('/home/dev/.copilot/providers.json')!) as { providers: Array<Record<string, unknown>>; models: Array<Record<string, unknown>> };
    expect(doc.providers).toEqual([own.providers[0]!, { name: 'governagents-anthropic', type: 'anthropic', baseUrl: `${GATEWAY}/anthropic`, apiKey: 'swyk_fresh_key' }, { name: 'governagents-openai', type: 'openai', baseUrl: `${GATEWAY}/openai/v1`, wireApi: 'responses', apiKey: 'swyk_fresh_key' }]);
    expect(doc.models.map((m) => [m.id, m.provider])).toEqual([['my-model', 'mine'], ['claude-haiku-5-5', 'governagents-anthropic'], ['gpt-5-codex', 'governagents-openai']]);
    expect(modes.get('/home/dev/.copilot/providers.json')).toBe(0o600);
    // a second run replaces ours, never duplicates them
    await llmMain(['setup', 'copilot-cli', '--write'], d);
    expect((JSON.parse(store.get('/home/dev/.copilot/providers.json')!) as { providers: unknown[] }).providers).toHaveLength(3);
    await llmMain(['setup', 'copilot-cli', '--remove'], d);
    expect(JSON.parse(store.get('/home/dev/.copilot/providers.json')!)).toEqual(own);
  });
  it('copilot-cli: providers written under the earlier name (swayantra-*) are ours, replaced by a write and taken out by --remove', async () => {
    const own = { providers: [{ name: 'mine', type: 'openai', baseUrl: 'https://my.example/v1' }], models: [{ id: 'my-model', provider: 'mine' }] };
    const old = { providers: [...own.providers, { name: 'swayantra-anthropic', type: 'anthropic', baseUrl: `${GATEWAY}/anthropic`, apiKey: 'swyk_old' }, { name: 'swayantra-openai', type: 'openai', baseUrl: `${GATEWAY}/openai/v1`, apiKey: 'swyk_old' }], models: [...own.models, { id: 'claude-haiku-5-5', provider: 'swayantra-anthropic' }] };
    const { d, store } = harness({ '/home/dev/.copilot/providers.json': JSON.stringify(old) });
    expect(await llmMain(['setup', 'copilot-cli', '--write'], d)).toBe(0);
    const doc = JSON.parse(store.get('/home/dev/.copilot/providers.json')!) as { providers: Array<{ name: string }>; models: Array<{ provider: string }> };
    expect(doc.providers.map((p) => p.name)).toEqual(['mine', 'governagents-anthropic', 'governagents-openai']);
    expect(doc.models.every((m) => !m.provider.startsWith('swayantra-'))).toBe(true);
    store.set('/home/dev/.copilot/providers.json', JSON.stringify(old));
    await llmMain(['setup', 'copilot-cli', '--remove'], d);
    expect(JSON.parse(store.get('/home/dev/.copilot/providers.json')!)).toEqual(own);
  });
  it('honours COPILOT_PROVIDERS_CONFIG', async () => {
    const { d, store } = harness();
    d.env = { COPILOT_PROVIDERS_CONFIG: '/etc/team/providers.json' };
    await llmMain(['setup', 'copilot-cli', '--write'], d);
    expect(store.has('/etc/team/providers.json')).toBe(true);
  });
  it('writes nothing when no key can be had, or when the file is not a JSON object', async () => {
    const refused = harness();
    refused.d.fetch = (async () => Response.json({ error: 'denied-by-policy' }, { status: 403 })) as unknown as LlmCommandDeps['fetch'];
    expect(await llmMain(['setup', 'gemini-cli', '--write'], refused.d)).toBe(1);
    expect(refused.store.size).toBe(0);
    expect(refused.d.err.join('\n')).toContain('refused: denied-by-policy');
    const broken = harness({ '/home/dev/.copilot/providers.json': '[1,2]' });
    await expect(llmMain(['setup', 'copilot-cli', '--write'], broken.d)).rejects.toThrow('not a JSON object');
    expect(broken.store.get('/home/dev/.copilot/providers.json')).toBe('[1,2]');
  });
  it('forced and settings-screen runtimes are printed even with --write; an unknown runtime is a usage error', async () => {
    const { d, store } = harness();
    expect(await llmMain(['setup', 'claude-code', '--write'], d)).toBe(0);
    expect(store.size).toBe(0);
    expect(d.out.join('\n')).toContain('"apiKeyHelper": "governagents llm key"');
    expect(await llmMain(['setup', 'windsurf'], d)).toBe('usage');
  });
});
