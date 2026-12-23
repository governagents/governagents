/**
 * `governagents claims <runtime>`: the coding tool runs it when its agent has finished a message
 * (`governagents init --check-claims`; `CLAIMS_HOOKS` in @governagents/connectors).
 *
 * It reads the message on this computer, finds the kinds of claim in it ("all tests pass"), and sends only those kinds
 * to the workspace, which compares them with what was recorded in the session. The message is not sent, unless the
 * workspace also turned on the AI reading: then its text goes too, with secrets taken out, and is not stored.
 *
 * It does nothing while the workspace's setting is off. It never refuses, never continues the agent's turn, and always
 * exits 0: whatever goes wrong is one line on stderr.
 */
import * as path from 'node:path';
import { CLAIMS_HOOKS } from '@governagents/connectors/claims-install';
import { BUILTIN_DETECTORS, redactForTransmission } from '@governagents/policy/classify';
import { readClaims, type ClaimType } from '@governagents/policy/claims';
import { configForRuntime, currentAccount, loadHookConfig, type ConfigResult, type HookConfig } from '../hook/config';
import { fileLocalProfileStore, runtimeLocalProfileFileName, type LocalProfile } from '../hook/local-profile';
import { profileDetectors } from '../hook/local-scan';
import { lookAtClaimedFiles, type ClaimedFiles } from './files';
import { gitPlace, type GitPlace } from './git';

/** The whole command, well inside the ten seconds the coding tool gives it. */
export const CLAIMS_BUDGET_MS = 5_000;
export const CLAIMS_TEXT_SENT_MAX = 12_000;

export interface ClaimsReport {
  v: 1;
  runtime: string;
  sessionId: string;
  turnId?: string;
  types: ClaimType[];
  files?: ClaimedFiles;
  commit?: { sha: string; repo: string | null };
  /** Only with the AI reading on. */
  text?: string;
}

export interface ClaimsDeps {
  stdin: () => Promise<string>;
  out: (text: string) => void;
  err: (line: string) => void;
  config: (runtime: string) => ConfigResult;
  profile: (config: HookConfig) => LocalProfile | null;
  send: (config: HookConfig, body: string, timeoutMs: number) => Promise<{ status: number }>;
  git: (cwd: string) => GitPlace | null;
  cwd: () => string;
}

const text = (v: unknown, max = 200): string | null => (typeof v === 'string' && v.length > 0 && v.length <= max ? v : null);

/** The message for the AI reading, with secrets and personal data masked; left out when it could not be read to the end. */
function withText(message: string, profile: LocalProfile): { text?: string } {
  const own = profileDetectors(profile);
  const clean = redactForTransmission(message.slice(-CLAIMS_TEXT_SENT_MAX), own.ok ? [...BUILTIN_DETECTORS, ...own.detectors] : BUILTIN_DETECTORS);
  return clean.ok && typeof clean.value === 'string' ? { text: clean.value } : {};
}

/** What to send for one message, or null when there is nothing to say. */
export function claimsReport(runtime: string, payload: Record<string, unknown>, profile: LocalProfile, deps: Pick<ClaimsDeps, 'git' | 'cwd'>): ClaimsReport | null {
  const hook = CLAIMS_HOOKS[runtime];
  const setting = profile.claims;
  const message = hook ? payload[hook.textField] : null;
  const sessionId = text(payload.session_id) ?? text(payload.conversation_id);
  if (!setting?.enabled || typeof message !== 'string' || !message.trim() || !sessionId) return null;
  const read = readClaims(message);
  if (!read.types.length && !setting.modelReading) return null;
  const roots = Array.isArray(payload.workspace_roots) ? payload.workspace_roots : [];
  const cwd = [payload.cwd, roots[0]].find((p): p is string => typeof p === 'string' && path.isAbsolute(p)) ?? deps.cwd();
  const place = deps.git(cwd);
  const files = read.files.length ? lookAtClaimedFiles(read.files, cwd, place?.root ?? cwd) : null;
  const turnId = text(payload.turn_id) ?? text(payload.generation_id);
  return {
    v: 1, runtime, sessionId, ...(turnId ? { turnId } : {}), types: read.types, ...(files ? { files } : {}), ...(place?.sha ? { commit: { sha: place.sha, repo: place.repo } } : {}),
    ...(setting.modelReading ? withText(message, profile) : {}),
  };
}

export async function claimsMain(args: string[], deps: ClaimsDeps = realClaimsDeps()): Promise<number> {
  const runtime = args[0] ?? '';
  const hook = CLAIMS_HOOKS[runtime];
  if (!hook) { deps.err(`governagents claims: nothing to read for "${runtime}" (it knows ${Object.keys(CLAIMS_HOOKS).join(', ')})`); return 0; }
  try {
    const raw: unknown = JSON.parse(await deps.stdin());
    const loaded = deps.config(runtime);
    if (loaded.ok && raw && typeof raw === 'object' && !Array.isArray(raw)) {
      const profile = deps.profile(loaded.config);
      const report = profile ? claimsReport(runtime, raw as Record<string, unknown>, profile, deps) : null;
      if (report) {
        const r = await deps.send(loaded.config, JSON.stringify(report), CLAIMS_BUDGET_MS);
        if (r.status < 200 || r.status > 299) deps.err(`governagents claims: the control plane answered ${r.status}, so this message was not checked`);
      }
    }
  } catch (e) {
    deps.err(`governagents claims: this message was not checked (${e instanceof Error ? e.message.split('\n')[0]!.slice(0, 200) : 'unknown error'})`);
  }
  if (hook.answer) deps.out(hook.answer);
  return 0;
}

/** The real computer. The hook's own modules read the configuration, the kept settings and the key. */
export function realClaimsDeps(): ClaimsDeps {
  return {
    stdin: () => new Response(Bun.stdin.stream()).text(),
    out: (t) => void process.stdout.write(`${t}\n`),
    err: (l) => void process.stderr.write(`${l}\n`),
    config: (runtime) => {
      const account = currentAccount();
      if (!account.ok) return account;
      const r = loadHookConfig(account.account);
      return r.ok ? { ...r, config: configForRuntime(r.config, runtime) } : r;
    },
    profile: (cfg) => (cfg.stateDir
      ? fileLocalProfileStore(cfg.stateDir, { uid: process.getuid?.(), ...(cfg.runtimeAgent ? { fileName: runtimeLocalProfileFileName(cfg.runtimeAgent) } : {}) }).read({ tenant: cfg.tenant, agentId: cfg.agentId })?.profile ?? null
      : null),
    send: async (cfg, body, timeoutMs) => {
      const { signedCall, defaultRulesDeps } = await import('../rules/sync');
      const d = defaultRulesDeps();
      return Promise.race([
        signedCall({ readKey: d.readKey, fs: d.fs }, cfg, 'POST', 'claims', body),
        new Promise<never>((_, reject) => { setTimeout(() => reject(new Error('the control plane did not answer in time')), timeoutMs).unref?.(); }),
      ]);
    },
    git: gitPlace,
    cwd: () => process.cwd(),
  };
}
