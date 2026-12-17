/**
 * Source presets for PaaS APIs ("Railway, Vercel, Supabase and Fly APIs
 * (inject-only)") and, since December 2026, for the company key of a model provider, which the LLM gateway
 * uses. A preset fills a `static` source: the API's host, the header the provider documents for its token, and
 * `inject-only` delivery, so the token is injected into one egress request (`governagents http`, `POST /egress`) or one
 * model request and never reaches the machine (residual `none`). A source written with `config.preset` is held to the preset: its
 * delivery stays inject-only, its hosts stay within the preset's and its header is the preset's.
 *
 * Hosts and headers, from each provider's documentation:
 *   - Railway (docs.railway.com/integrations/api): `https://backboard.railway.com/graphql/v2`; a project token in
 *     `Project-Access-Token`, an account or workspace token in `Authorization: Bearer`.
 *   - Vercel (vercel.com/docs/rest-api): every endpoint under `https://api.vercel.com`, `Authorization: Bearer`.
 *   - Supabase Management API (supabase.com/docs/reference/api/introduction): `https://api.supabase.com`,
 *     `Authorization: Bearer`.
 *   - Fly Machines API (fly.io/docs/machines/api/working-with-machines-api): public base URL
 *     `https://api.machines.dev`, `Authorization: Bearer`.
 *   - Anthropic (platform.claude.com/docs/en/api/overview): `https://api.anthropic.com`, the key in `x-api-key`.
 *   - OpenAI (developers.openai.com/api/reference/overview): `https://api.openai.com`, `Authorization: Bearer`.
 *   - Gemini API (aistudio.google.com/docs/api-key): `https://generativelanguage.googleapis.com`, the key in
 *     `x-goog-api-key`.
 *
 * Open package (Apache-2.0): no dependencies.
 */
import { RAILWAY_API_HOST, RAILWAY_PROJECT_TOKEN_HEADER } from './railway';

export interface SourcePreset {
  id: string;
  label: string;
  /** Presets are static secrets: the tenant's token, stored encrypted, injected per request. */
  provider: 'static';
  hosts: readonly string[];
  /** `authorization-bearer`: `Authorization: Bearer <token>`; `header`: the token as is in `headerName`. */
  inject: 'authorization-bearer' | 'header';
  headerName: string | null;
  delivery: 'inject-only';
  /** The provider page the host and header were taken from. */
  docs: string;
  /** What the secret is, shown in the console. */
  secretHint: string;
}

const preset = (p: SourcePreset): SourcePreset => Object.freeze({ ...p, hosts: Object.freeze([...p.hosts]) });

export const SOURCE_PRESETS: readonly SourcePreset[] = Object.freeze([
  preset({ id: 'anthropic-api', label: 'Anthropic API (company key)', provider: 'static', hosts: ['api.anthropic.com'], inject: 'header', headerName: 'x-api-key', delivery: 'inject-only', docs: 'https://platform.claude.com/docs/en/api/overview', secretHint: 'an Anthropic API key' }),
  preset({ id: 'openai-api', label: 'OpenAI API (company key)', provider: 'static', hosts: ['api.openai.com'], inject: 'authorization-bearer', headerName: null, delivery: 'inject-only', docs: 'https://developers.openai.com/api/reference/overview#authentication', secretHint: 'an OpenAI API key' }),
  preset({ id: 'gemini-api', label: 'Gemini API (company key)', provider: 'static', hosts: ['generativelanguage.googleapis.com'], inject: 'header', headerName: 'x-goog-api-key', delivery: 'inject-only', docs: 'https://aistudio.google.com/docs/api-key', secretHint: 'a Gemini API key' }),
  preset({ id: 'railway-api-project-token', label: 'Railway API (project token)', provider: 'static', hosts: [RAILWAY_API_HOST], inject: 'header', headerName: RAILWAY_PROJECT_TOKEN_HEADER, delivery: 'inject-only', docs: 'https://docs.railway.com/integrations/api', secretHint: 'a Railway project token (one environment of one project)' }),
  preset({ id: 'railway-api', label: 'Railway API (account or workspace token)', provider: 'static', hosts: [RAILWAY_API_HOST], inject: 'authorization-bearer', headerName: null, delivery: 'inject-only', docs: 'https://docs.railway.com/integrations/api', secretHint: 'a Railway account or workspace token' }),
  preset({ id: 'vercel-api', label: 'Vercel REST API', provider: 'static', hosts: ['api.vercel.com'], inject: 'authorization-bearer', headerName: null, delivery: 'inject-only', docs: 'https://vercel.com/docs/rest-api', secretHint: 'a Vercel access token' }),
  preset({ id: 'supabase-management-api', label: 'Supabase Management API', provider: 'static', hosts: ['api.supabase.com'], inject: 'authorization-bearer', headerName: null, delivery: 'inject-only', docs: 'https://supabase.com/docs/reference/api/introduction', secretHint: 'a Supabase personal access token' }),
  preset({ id: 'fly-machines-api', label: 'Fly Machines API', provider: 'static', hosts: ['api.machines.dev'], inject: 'authorization-bearer', headerName: null, delivery: 'inject-only', docs: 'https://fly.io/docs/machines/api/working-with-machines-api/', secretHint: 'a Fly.io API token' }),
]);

export function presetFor(id: unknown): SourcePreset | null {
  return SOURCE_PRESETS.find((p) => p.id === id) ?? null;
}

/** A source as a preset writes it; the caller adds the name and the token (`secrets.token`). */
export function presetSource(id: string, input: { name: string; token: string }): { name: string; provider: 'static'; hosts: string[]; config: { preset: string }; secrets: { token: string }; inject: SourcePreset['inject']; headerName: string | null; delivery: 'inject-only' } {
  const p = presetFor(id);
  if (!p) throw new Error(`unknown source preset ${id}`);
  return { name: input.name, provider: p.provider, hosts: [...p.hosts], config: { preset: p.id }, secrets: { token: input.token }, inject: p.inject, headerName: p.headerName, delivery: p.delivery };
}

/**
 * Whether a source naming `config.preset` keeps to it; the reason when not. `source` is the source as it will be
 * stored (after a patch). A source without `config.preset` is not checked.
 */
export function checkPresetSource(source: { provider: string; hosts: readonly string[]; config: Record<string, unknown>; inject: string; headerName: string | null; delivery: string }): { ok: true } | { ok: false; reason: string } {
  if (source.config.preset === undefined) return { ok: true };
  const p = presetFor(source.config.preset);
  if (!p) return { ok: false, reason: `unknown source preset ${String(source.config.preset)}` };
  if (source.provider !== p.provider) return { ok: false, reason: `preset ${p.id} is a ${p.provider} source` };
  if (source.delivery !== p.delivery) return { ok: false, reason: `preset ${p.id} is inject-only: its token never reaches the machine` };
  if (!source.hosts.length || !source.hosts.every((h) => p.hosts.includes(h.toLowerCase()))) return { ok: false, reason: `preset ${p.id} serves only ${p.hosts.join(', ')}` };
  const header = (source.headerName ?? '').toLowerCase();
  if (source.inject !== p.inject || (p.inject === 'header' && header !== (p.headerName ?? '').toLowerCase())) return { ok: false, reason: `preset ${p.id} injects ${p.inject === 'header' ? p.headerName : 'Authorization: Bearer'}` };
  const extra = Object.keys(source.config).filter((k) => k !== 'preset');
  if (extra.length) return { ok: false, reason: `preset ${p.id} takes no config.${extra.join(', config.')}` };
  return { ok: true };
}
