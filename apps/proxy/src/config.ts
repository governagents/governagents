/**
 * governagents-proxy configuration: one JSON file, no database.
 *
 * {
 *   "agents":    [{ "id": "…", "slug": "bot", "publicKey": "<base64url raw ed25519>", "riskTier": "standard" }],
 *   "token":     "optional static bearer for quick starts (GOVERNAGENTS_PROXY_TOKEN overrides)",
 *   "reloadToken": "optional; when set, POST /policies/reload needs it (GOVERNAGENTS_PROXY_RELOAD_TOKEN overrides)",
 *   "policies":  [{ "slug": "baseline", "pack": "allow-all-baseline", "mode": "enforce" },
 *                 { "slug": "mine", "file": "./policies/mine.cedar", "mode": "warn" }],
 *   "upstreams": [{ "name": "github", "url": "http://localhost:3001/mcp", "headers": { "authorization": "Bearer …" } }],
 *   "egress":    { "enabled": true, "maxRequestBodyBytes": 5242880, "maxResponseBytes": 5242880 },  // sizes optional
 *   "evidence":  { "file": "./evidence.jsonl", "signingKeyFile": "./anchor.pem", "keyId": "proxy-1" },
 *   "toolChanges": { "onChange": "warn", "checkMinutes": 5, "file": "./tool-definitions.json" },  // all optional
 *   "controlPlane": { "url": "https://app.governagents.example", "tenantSlug": "acme", "agentId": "…",
 *                     "privateKeyFile": "./agent.pem", "pullIntervalSeconds": 30, "pushIntervalSeconds": 15,
 *                     "bundlePublicKeys": ["<kid>:<base64url raw ed25519 key>"],    // hybrid mode
 *                     "maxBundleBytes": 8388608 }                                     // optional
 * }
 *
 * `controlPlane.bundlePublicKeys` is required in hybrid
 * mode: the control plane's bundle-signing keys, as `<kid>:<key>` (the
 * `entry` the bundle route and `scripts/provision-dedicated.mjs` print). The
 * proxy applies a pulled policy bundle only when it verifies against one of
 * them (`./hybrid.ts`); without a usable key it refuses to start.
 *
 * `controlPlane.maxBundleBytes` is the largest signed bundle the
 * proxy reads and verifies; default 8 MiB (`MAX_HYBRID_BUNDLE_BYTES`). A larger
 * one is refused unparsed (`too-large`) and the proxy keeps the policies it
 * holds. A value that is not a positive whole number gives the default.
 *
 * `egress.maxRequestBodyBytes` and `egress.maxResponseBytes`
 * are the egress size limits, 5 MiB each by default (`EGRESS_MAX_BODY_BYTES`,
 * `EGRESS_MAX_RESPONSE_BYTES` in `@governagents/policy`). A request
 * body over its limit is answered 400 naming the setting; a response over its
 * limit is returned cut to it and marked `truncated`. A value that is not a
 * positive whole number gives the default, with a warning on the console.
 *
 * `toolChanges` says what happens when an upstream tool changes its description or
 * inputs after it was first seen (`./tool-watch.ts`). `onChange: "warn"` (the
 * default) reports it and lets calls through; `"hold"` refuses calls to that tool
 * until an operator approves the change, and keeps showing agents the approved
 * text. `checkMinutes` is how often a tool in use is compared again (5 by
 * default, 0 on every call). `file` is where the approved definitions are kept,
 * beside the evidence log by default.
 *
 * `reloadToken` is optional. When it is
 * set, `POST /policies/reload` needs `Authorization: Bearer <reloadToken>` and
 * answers 401 without it. When it is not set, the reload works as before and
 * the proxy logs a warning on each reload. An empty string counts as not set.
 */
import { existsSync, readFileSync } from 'node:fs';
import * as path from 'node:path';
import { bundleSizeLimit, MAX_HYBRID_BUNDLE_BYTES, parseOfflineBundleKey, type OfflineBundleKey } from '@governagents/agent-identity';
import { EGRESS_MAX_BODY_BYTES, EGRESS_MAX_RESPONSE_BYTES, starterPack, type EnforcementMode } from '@governagents/policy';

export interface ProxyAgent { id: string; slug: string; publicKey: string; riskTier?: string; runtime?: string }
export interface ProxyPolicy { slug: string; mode: EnforcementMode; cedar: string }
export interface ProxyUpstream { name: string; url: string; headers?: Record<string, string> }

export interface ProxyConfig {
  agents: ProxyAgent[];
  token: string | null;
  /** Optional: when set, `POST /policies/reload` needs it as a bearer token. */
  reloadToken?: string | null;
  policies: ProxyPolicy[];
  upstreams: ProxyUpstream[];
  egress: { enabled: boolean; maxRequestBodyBytes: number; maxResponseBytes: number };
  evidence: { file: string; signingKeyPem: string | null; keyId: string };
  /** What to do when an upstream tool changes its description or inputs. Absent: warn, checked every 5 minutes. */
  toolChanges?: { onChange: 'warn' | 'hold'; checkMs: number; file: string };
  /** Hybrid mode: pull policies from, and push evidence to, a control plane. Null = standalone. */
  controlPlane: { url: string; tenantSlug: string; agentId: string; privateKeyPem: string; pullIntervalMs: number; pushIntervalMs: number; batchSize: number; bundlePublicKeys: OfflineBundleKey[]; maxBundleBytes: number } | null;
  /** Config directory, for relative paths. */
  dir: string;
}

const MODES: EnforcementMode[] = ['observe', 'warn', 'approve', 'enforce'];

/** A size from the config file: a positive whole number of bytes, else the default (with a warning when one was given). */
export function egressSize(name: string, value: unknown, fallback: number, warn: (line: string) => void = console.warn): number {
  if (value === undefined || value === null) return fallback;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return value;
  warn(`[governagents-proxy] egress.${name} must be a positive whole number of bytes; using the default ${fallback}`);
  return fallback;
}

export const TOOL_CHECK_MINUTES = 5;

/** The `toolChanges` block. A value that cannot be used gives the default with a warning, never a refusal to start. */
export function toolChangeSettings(raw: unknown, dir: string, evidenceFile: string, warn: (line: string) => void = console.warn): NonNullable<ProxyConfig['toolChanges']> {
  const t = (raw && typeof raw === 'object' ? raw : {}) as { onChange?: unknown; checkMinutes?: unknown; file?: unknown };
  let onChange: 'warn' | 'hold' = 'warn';
  if (t.onChange === 'hold') onChange = 'hold';
  else if (t.onChange !== undefined && t.onChange !== 'warn') warn('[governagents-proxy] toolChanges.onChange must be "warn" or "hold"; using "warn"');
  let minutes = TOOL_CHECK_MINUTES;
  if (typeof t.checkMinutes === 'number' && Number.isFinite(t.checkMinutes) && t.checkMinutes >= 0) minutes = t.checkMinutes;
  else if (t.checkMinutes !== undefined) warn(`[governagents-proxy] toolChanges.checkMinutes must be a number of minutes, 0 or more; using ${TOOL_CHECK_MINUTES}`);
  const file = typeof t.file === 'string' && t.file ? path.resolve(dir, t.file) : path.join(path.dirname(evidenceFile), 'tool-definitions.json');
  return { onChange, checkMs: minutes * 60_000, file };
}

/** The file to read: the one named, or `swayantra-proxy.json` beside it when only that earlier name is there. */
export function proxyConfigFile(file: string): string {
  if (path.basename(file) !== 'governagents-proxy.json' || existsSync(file)) return file;
  const earlier = path.join(path.dirname(file), 'swayantra-proxy.json');
  return existsSync(earlier) ? earlier : file;
}

export function loadProxyConfig(file: string, env: NodeJS.ProcessEnv = process.env): ProxyConfig {
  const dir = path.dirname(path.resolve(file));
  const raw = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
  const agents = (Array.isArray(raw.agents) ? raw.agents : []) as ProxyAgent[];
  for (const a of agents) if (!a.id || !a.slug || !a.publicKey) throw new Error('every agent needs id, slug and publicKey');
  const policies: ProxyPolicy[] = ((Array.isArray(raw.policies) ? raw.policies : []) as Array<{ slug: string; pack?: string; file?: string; cedar?: string; mode?: string }>).map((p) => {
    const cedar = p.cedar ?? (p.file ? readFileSync(path.resolve(dir, p.file), 'utf8') : p.pack ? starterPack(p.pack)?.cedar : undefined);
    if (!cedar) throw new Error(`policy ${p.slug}: give pack, file or cedar`);
    // Without a control plane there is nobody to approve: approve mode holds nothing, so it behaves as enforce and says so.
    const mode = MODES.includes(p.mode as EnforcementMode) ? (p.mode as EnforcementMode) : 'enforce';
    return { slug: p.slug, mode: mode === 'approve' ? 'enforce' : mode, cedar };
  });
  const evidence = (raw.evidence ?? {}) as { file?: string; signingKeyFile?: string; keyId?: string };
  const egress = (raw.egress ?? {}) as { enabled?: boolean; maxRequestBodyBytes?: unknown; maxResponseBytes?: unknown };
  const cp = (raw.controlPlane ?? null) as { url?: string; tenantSlug?: string; agentId?: string; privateKeyFile?: string; privateKeyPem?: string; pullIntervalSeconds?: number; pushIntervalSeconds?: number; batchSize?: number; bundlePublicKeys?: unknown; maxBundleBytes?: number } | null;
  let controlPlane: ProxyConfig['controlPlane'] = null;
  if (cp) {
    const url = env.GOVERNAGENTS_CONTROL_PLANE_URL ?? env.SWAYANTRA_CONTROL_PLANE_URL ?? cp.url;
    const privateKeyPem = cp.privateKeyPem ?? (cp.privateKeyFile ? readFileSync(path.resolve(dir, cp.privateKeyFile), 'utf8') : env.GOVERNAGENTS_PROXY_AGENT_KEY ?? env.SWAYANTRA_PROXY_AGENT_KEY);
    if (!url || !cp.tenantSlug || !cp.agentId || !privateKeyPem) throw new Error('controlPlane needs url, tenantSlug, agentId and privateKeyFile (or GOVERNAGENTS_PROXY_AGENT_KEY)');
    const entries = Array.isArray(cp.bundlePublicKeys) ? cp.bundlePublicKeys : [];
    const bundlePublicKeys = entries.map((e) => (typeof e === 'string' ? parseOfflineBundleKey(e) : null));
    if (bundlePublicKeys.length === 0 || bundlePublicKeys.some((k) => k === null)) throw new Error('controlPlane needs bundlePublicKeys: ["<kid>:<base64url raw Ed25519 key>"], the control plane\'s bundle-signing keys; the proxy applies only a policy bundle that verifies against one of them');
    controlPlane = { url, tenantSlug: cp.tenantSlug, agentId: cp.agentId, privateKeyPem, pullIntervalMs: Math.max(5, cp.pullIntervalSeconds ?? 30) * 1000, pushIntervalMs: Math.max(5, cp.pushIntervalSeconds ?? 15) * 1000, batchSize: Math.min(1000, Math.max(1, cp.batchSize ?? 500)), bundlePublicKeys: bundlePublicKeys as OfflineBundleKey[], maxBundleBytes: bundleSizeLimit(cp.maxBundleBytes, MAX_HYBRID_BUNDLE_BYTES) };
  }
  return {
    agents,
    token: env.GOVERNAGENTS_PROXY_TOKEN ?? env.SWAYANTRA_PROXY_TOKEN ?? (typeof raw.token === 'string' ? raw.token : null),
    reloadToken: env.GOVERNAGENTS_PROXY_RELOAD_TOKEN || env.SWAYANTRA_PROXY_RELOAD_TOKEN || (typeof raw.reloadToken === 'string' && raw.reloadToken ? raw.reloadToken : null),
    policies,
    upstreams: (Array.isArray(raw.upstreams) ? raw.upstreams : []) as ProxyUpstream[],
    egress: {
      enabled: egress.enabled !== false,
      maxRequestBodyBytes: egressSize('maxRequestBodyBytes', egress.maxRequestBodyBytes, EGRESS_MAX_BODY_BYTES),
      maxResponseBytes: egressSize('maxResponseBytes', egress.maxResponseBytes, EGRESS_MAX_RESPONSE_BYTES),
    },
    toolChanges: toolChangeSettings(raw.toolChanges, dir, path.resolve(dir, evidence.file ?? 'evidence.jsonl')),
    evidence: { file: path.resolve(dir, evidence.file ?? 'evidence.jsonl'), signingKeyPem: evidence.signingKeyFile ? readFileSync(path.resolve(dir, evidence.signingKeyFile), 'utf8') : null, keyId: evidence.keyId ?? 'proxy' },
    controlPlane,
    dir,
  };
}
