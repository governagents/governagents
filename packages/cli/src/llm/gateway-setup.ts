/**
 * Gateway coverage: what each coding-agent runtime needs so its model traffic goes through the Govern Agents LLM gateway
 * (`governagents llm setup <runtime>`), from each vendor's own documentation, read 20 November 2026 (the sources and the
 * coverage table are in `docs/connectors/llm-gateway.md` and `@governagents/mcp-gateway` `LLM_GATEWAY_COVERAGE`).
 *
 * Two kinds of runtime, said plainly:
 *   - forced: an admin setting the developer cannot change points the runtime at the gateway (Claude Code's managed
 *     settings, Codex's managed configuration). Here the command prints what to put in that setting.
 *   - pointed: only a per-user setting exists. The developer (or this command, with `--write`) points the runtime
 *     at the gateway, and nothing stops them pointing it back. Gemini CLI (`~/.gemini/.env`), Copilot CLI
 *     (`~/.copilot/providers.json`) are written; Copilot in VS Code and Cursor are set in their own settings screens,
 *     so their values are printed.
 *
 * Writes touch only our own entries: a marked block in an `.env` file, our named providers and their models in a
 * JSON file, one auth selection. Files that carry the model key are written owner-only (0600). Pure: the caller
 * does the I/O.
 */

export const LLM_SETUP_RUNTIMES = ['claude-code', 'codex', 'gemini-cli', 'copilot-cli', 'copilot-vscode', 'cursor'] as const;
export type LlmSetupRuntime = (typeof LLM_SETUP_RUNTIMES)[number];
export const isLlmSetupRuntime = (v: unknown): v is LlmSetupRuntime => typeof v === 'string' && (LLM_SETUP_RUNTIMES as readonly string[]).includes(v);

export interface SetupContext {
  /** `<origin>/t/<slug>/llm`. */
  gateway: string;
  /** A model key (`swyk_…`) for the runtimes that store one; null when printing without one. */
  key: string | null;
  /** The models the key may ask for (`GET /openai/v1/models`), for runtimes that list them. */
  models: readonly string[];
  /** The developer's home directory and environment (`COPILOT_PROVIDERS_CONFIG`). */
  home: string;
  env: Record<string, string | undefined>;
}

export type FileEdit =
  | { kind: 'env-block'; path: string; values: Record<string, string>; mode: number }
  | { kind: 'json-merge'; path: string; apply: (doc: Record<string, unknown>) => Record<string, unknown>; remove: (doc: Record<string, unknown>) => Record<string, unknown>; mode: number | null };

export interface SetupPlan {
  runtime: LlmSetupRuntime;
  enforcement: 'forced' | 'pointed';
  edits: FileEdit[];
  /** What to set where the command cannot write it (an admin setting, a settings screen). */
  print: string[];
  notes: string[];
}

export const ENV_BLOCK_BEGIN = '# BEGIN governagents llm gateway (governagents llm setup; edit outside this block)';
export const ENV_BLOCK_END = '# END governagents llm gateway';
/** The block's markers as the CLI wrote them before the rename: still found, replaced and removed. */
export const LEGACY_ENV_BLOCK_BEGIN = '# BEGIN swayantra llm gateway (swayantra llm setup; edit outside this block)';
export const LEGACY_ENV_BLOCK_END = '# END swayantra llm gateway';
const KEY_PLACEHOLDER = '<model key: governagents llm key>';
/** The providers this command writes in Copilot CLI's providers.json, and the names it wrote before the rename (still replaced and removed). */
const GATEWAY_PROVIDERS = ['governagents-anthropic', 'governagents-openai'] as const;
const OWNED_PROVIDERS: readonly string[] = [...GATEWAY_PROVIDERS, 'swayantra-anthropic', 'swayantra-openai'];

const family = (m: string) => (/^(claude|anthropic\.)/i.test(m) ? 'anthropic' : /^(gpt|o\d|codex|chatgpt)/i.test(m) ? 'openai' : 'other');

/** The plan for one runtime. */
export function llmSetupPlan(runtime: LlmSetupRuntime, ctx: SetupContext): SetupPlan {
  const key = ctx.key ?? KEY_PLACEHOLDER;
  switch (runtime) {
    case 'claude-code':
      return {
        runtime, enforcement: 'forced', edits: [],
        print: [
          'Add to Claude Code\'s managed settings (managed-settings.json, the MDM profile or server-managed settings); user and project settings never override a managed value, and a managed `env` value overwrites the shell\'s:',
          JSON.stringify({ env: { ANTHROPIC_BASE_URL: `${ctx.gateway}/anthropic`, CLAUDE_CODE_API_KEY_HELPER_TTL_MS: '3600000' }, apiKeyHelper: 'governagents llm key', allowedProviders: ['customEndpoint'] }, null, 2),
          '`allowedProviders` (Claude Code v2.1.285+, managed only) admits only the endpoint the managed `env` pins; leave it out to point without refusing other providers.',
        ],
        notes: [
          'apiKeyHelper runs `governagents llm key`, which signs with this machine\'s agent key; no model key is stored on disk. Claude Code reruns it on the TTL above (default five minutes) and on a 401 or 403.',
          'When Claude Desktop or a self-hosted runner starts the session, its launch environment wins over the settings `env`.',
        ],
      };
    case 'codex':
      return {
        runtime, enforcement: 'forced', edits: [],
        print: [
          'Add to /etc/codex/requirements.toml (Windows: %ProgramData%\\OpenAI\\Codex\\requirements.toml; macOS MDM: com.openai.codex requirements_toml_base64). `model_provider` there overrides local and session configuration; the top-level keys go before the first table:',
          ['model_provider = "governagents"', '', '[model_providers.governagents]', 'name = "Govern Agents LLM gateway"', `base_url = "${ctx.gateway}/openai/v1"`, 'wire_api = "responses"', '', '[model_providers.governagents.auth]', 'command = "governagents"', 'args = ["llm", "key"]', 'refresh_interval_ms = 3600000'].join('\n'),
        ],
        notes: [
          'ChatGPT (Codex) runs `governagents llm key` for the key (no key on disk) and speaks only the Responses API. Providers with other ids stay defined but are not used while the requirement pins this one.',
          'Cloud tasks of ChatGPT (Codex) run in OpenAI\'s environment and are not routed.',
        ],
      };
    case 'gemini-cli': {
      const envPath = `${ctx.home}/.gemini/.env`;
      const settingsPath = `${ctx.home}/.gemini/settings.json`;
      return {
        runtime, enforcement: 'pointed',
        edits: [
          { kind: 'env-block', path: envPath, values: { GOOGLE_GEMINI_BASE_URL: `${ctx.gateway}/gemini`, GEMINI_API_KEY: key }, mode: 0o600 },
          {
            kind: 'json-merge', path: settingsPath, mode: null,
            // "Use Gemini API Key" is the documented choice with a base URL; with no saved choice the CLI picks a
            // `gateway` type that headless runs refuse (gemini-cli issue #27550).
            apply: (doc) => withPath(doc, ['security', 'auth', 'selectedType'], 'gemini-api-key'),
            remove: (doc) => (getPath(doc, ['security', 'auth', 'selectedType']) === 'gemini-api-key' ? withPath(doc, ['security', 'auth', 'selectedType'], undefined) : doc),
          },
        ],
        print: [],
        notes: [
          'Gemini CLI reads GOOGLE_GEMINI_BASE_URL only from the environment or a .env file: a variable already set in the shell, or a project .env, wins over ~/.gemini/.env.',
          'Sign-in with Google ignores the base URL. An admin can allow only API-key sign-in with `security.auth.enforcedType: "gemini-api-key"` in the system settings file; that does not force the gateway.',
          'The model key in ~/.gemini/.env expires; run `governagents llm setup gemini-cli --write` again to renew it.',
        ],
      };
    }
    case 'copilot-cli': {
      const path = ctx.env.COPILOT_PROVIDERS_CONFIG || `${ctx.home}/.copilot/providers.json`;
      const models = ctx.models.filter((m) => family(m) !== 'other');
      return {
        runtime, enforcement: 'pointed',
        edits: [{
          kind: 'json-merge', path, mode: 0o600,
          apply: (doc) => {
            const providers = arrayOf(doc.providers).filter((p) => !OWNED_PROVIDERS.includes(p.name as never));
            const listed = arrayOf(doc.models).filter((m) => !OWNED_PROVIDERS.includes(m.provider as never));
            providers.push({ name: GATEWAY_PROVIDERS[0], type: 'anthropic', baseUrl: `${ctx.gateway}/anthropic`, apiKey: key });
            providers.push({ name: GATEWAY_PROVIDERS[1], type: 'openai', baseUrl: `${ctx.gateway}/openai/v1`, wireApi: 'responses', apiKey: key });
            for (const m of models) listed.push({ id: m, provider: family(m) === 'anthropic' ? GATEWAY_PROVIDERS[0] : GATEWAY_PROVIDERS[1], name: `${m} (Govern Agents gateway)` });
            return { ...doc, providers, models: listed };
          },
          remove: (doc) => ({ ...doc, providers: arrayOf(doc.providers).filter((p) => !OWNED_PROVIDERS.includes(p.name as never)), models: arrayOf(doc.models).filter((m) => !OWNED_PROVIDERS.includes(m.provider as never)) }),
        }],
        print: models.length ? [] : ['No Claude or OpenAI model is listed for this key yet; add models to providers.json by hand or ask an admin to set the gateway\'s tiers.'],
        notes: [
          'A user setting: Copilot CLI\'s managed settings have no provider key, and an admin can block your own models (forceLoginOrgs) but not require them.',
          'Copilot-hosted models still go through GitHub. The model key in providers.json expires; run this again to renew it.',
        ],
      };
    }
    case 'copilot-vscode':
      return {
        runtime, enforcement: 'pointed', edits: [],
        print: [
          'In VS Code: Chat → Manage Language Models → Add Models → Custom Endpoint, then:',
          `  Anthropic models: API type "messages", URL ${ctx.gateway}/anthropic`,
          `  OpenAI models:    API type "responses", URL ${ctx.gateway}/openai/v1`,
          `  API key: ${ctx.key ? 'the key printed by `governagents llm key --ttl-hours 168`' : KEY_PLACEHOLDER}`,
          `  Models: ${ctx.models.length ? ctx.models.join(', ') : 'the model ids your admin allows'}`,
        ],
        notes: ['A user setting: GitHub\'s policy can turn bring-your-own-key off but cannot require it, and VS Code has no device policy for it. Inline suggestions and embeddings still go through GitHub.'],
      };
    case 'cursor':
      return {
        runtime, enforcement: 'pointed', edits: [],
        print: [
          'In Grok Build (Cursor): Settings → Models → API Keys:',
          `  OpenAI API key: ${ctx.key ? 'the key printed by `governagents llm key --ttl-hours 168`' : KEY_PLACEHOLDER}`,
          `  Override OpenAI Base URL: ${ctx.gateway}/openai/v1`,
        ],
        notes: [
          'Grok Build (Cursor) sends these requests from its own servers, not this machine, and the override also carries its own OpenAI-family models. Tab, its command line tool and cloud agents are not routed. Admins can turn own keys off but cannot require them.',
        ],
      };
  }
}

/* ------------------------------------------------------------------ pure file edits */

/** An `.env` text with our block replaced (or appended, or removed when `values` is null); other lines unchanged. */
export function applyEnvBlock(text: string, values: Record<string, string> | null): string {
  let kept = text.split('\n');
  // Our block under either name (a block written before the rename is replaced in place of a second one).
  for (const [open, close] of [[ENV_BLOCK_BEGIN, ENV_BLOCK_END], [LEGACY_ENV_BLOCK_BEGIN, LEGACY_ENV_BLOCK_END]] as const) {
    const begin = kept.indexOf(open);
    const end = begin >= 0 ? kept.indexOf(close, begin) : -1;
    if (begin >= 0 && end > begin) kept = [...kept.slice(0, begin), ...kept.slice(end + 1)];
  }
  while (kept.length && kept[kept.length - 1] === '') kept.pop();
  if (!values) return kept.length ? `${kept.join('\n')}\n` : '';
  const block = [ENV_BLOCK_BEGIN, ...Object.entries(values).map(([k, v]) => `${k}=${quoteEnv(v)}`), ENV_BLOCK_END];
  return `${[...kept, ...(kept.length ? [''] : []), ...block].join('\n')}\n`;
}

/** Keys our block sets that the file also sets elsewhere (the developer's own lines; reported, never changed). */
export function envConflicts(text: string, keys: readonly string[]): string[] {
  const outside = applyEnvBlock(text, null).split('\n');
  return keys.filter((k) => outside.some((l) => new RegExp(`^\\s*(export\\s+)?${k}\\s*=`).test(l)));
}

const quoteEnv = (v: string) => (/^[A-Za-z0-9_./:@<>+-]*$/.test(v) && !v.includes('#') ? v : `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const arrayOf = (v: unknown): Array<Record<string, unknown>> => (Array.isArray(v) ? v.filter(isObject) : []);

function getPath(doc: Record<string, unknown>, path: readonly string[]): unknown {
  let at: unknown = doc;
  for (const k of path) at = isObject(at) ? at[k] : undefined;
  return at;
}

/** A copy of `doc` with `path` set (undefined deletes it). */
function withPath(doc: Record<string, unknown>, path: readonly string[], value: unknown): Record<string, unknown> {
  const [head, ...rest] = path;
  if (!head) return doc;
  const out = { ...doc };
  if (rest.length === 0) {
    if (value === undefined) delete out[head];
    else out[head] = value;
    return out;
  }
  out[head] = withPath(isObject(doc[head]) ? (doc[head] as Record<string, unknown>) : {}, rest, value);
  return out;
}
