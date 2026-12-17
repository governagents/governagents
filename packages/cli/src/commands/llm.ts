/**
 * Features 8 and 9: two small commands that use this machine's agent identity (the hook
 * configuration `governagents init` wrote) and sign their requests like the hook does.
 *
 *   governagents llm key [--ttl-hours 8] [--models glob,glob]
 *       Prints a short-lived LLM gateway model key (`swyk_…`) on stdout and nothing else, so Claude Code's
 *       `apiKeyHelper` (or Codex's `env_key` wrapper) can call it. The key is issued by the control plane under
 *       policy (`POST /t/{slug}/llm/model-keys`); the provider key itself never reaches this machine. When capture of
 *       full prompts covers this agent, the notice goes to stderr.
 *
 *   governagents llm setup <claude-code|codex|gemini-cli|copilot-cli|copilot-vscode|cursor> [--write | --remove] [--ttl-hours 168]
 *       Points a runtime's model traffic at the LLM gateway (`../llm/gateway-setup.ts`). Without `--write` it prints
 *       what to set. Where only a per-user setting exists (Gemini CLI's ~/.gemini/.env, Copilot CLI's providers.json),
 *       `--write` sets this developer's own file, with a fresh model key; `--remove` takes our entries out. Where an
 *       admin setting can force it (Claude Code, Codex), it prints the managed keys. Copilot in VS Code and Cursor are
 *       set in their own settings screens, so it prints the values.
 *
 *   governagents push-check [--base origin/main] [--repo owner/name] [--max-diff-bytes 33554432]
 *       Scans the outgoing change (`git diff <base>...HEAD`) at `POST /t/{slug}/scan/code`: secrets, risky files,
 *       dependency changes, then the tiered AI review. Findings are printed to stderr and the push goes on (exit 0),
 *       unless the tenant chose a hold severity and a finding reaches it (exit 1, with the approval to wait for; run
 *       the same push again once a person approves it). A scan that cannot run never blocks the push (exit 0, with a
 *       warning). Install it as a git pre-push hook.
 *
 *       A large change is scanned up to the
 *       workspace's plan value (`scanDiffMaxBytes`, 8 MiB by default) and the run says it is partial; it is never
 *       refused and never skipped. The CLI sends at most `--max-diff-bytes` (32 MiB by default, under the control
 *       plane's request size), cut at a whole line, with the full size (`diffBytes`), so the run names what was left.
 */
import { execFileSync } from 'node:child_process';
import { rootCertificates } from 'node:tls';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname } from 'node:path';
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import { cliArgs } from '../cli-args';
import { currentAccount, loadHookConfig, readAgentKey, type ConfigResult, type HookConfig, type KeyResult } from '../hook/config';
import { hookFetch, type HookFetch } from '../hook/http-client';
import { oneLine } from '../hook/transport';
import { loadCliLimits, type CliReplyLimits } from '../cli-limits';
import { applyEnvBlock, envConflicts, isLlmSetupRuntime, llmSetupPlan, LLM_SETUP_RUNTIMES, type SetupPlan } from '../llm/gateway-setup';

export interface LlmCommandDeps {
  loadConfig(): ConfigResult;
  readKey(path: string): KeyResult;
  fetch?: HookFetch;
  git(args: string[]): string;
  stdout(line: string): void;
  stderr(line: string): void;
  /** `llm setup --write`: the developer's own files (a test passes a map). */
  files?: SetupFiles;
  home?: string;
  env?: Record<string, string | undefined>;
  /** The reply size (`operatingLimits.cliLlmReplyMaxBytes`); default: the kept `~/.swayantra/limits.json`, else 8 MiB. */
  limits?(config: HookConfig): CliReplyLimits;
}

export interface SetupFiles {
  read(path: string): string | null;
  /** Written through a temporary file and a rename; `mode` for files that carry the model key. */
  write(path: string, text: string, mode: number | null): void;
}

const realFiles: SetupFiles = {
  read: (path) => (existsSync(path) ? readFileSync(path, 'utf8') : null),
  write: (path, text, mode) => {
    mkdirSync(dirname(path), { recursive: true });
    const tmp = `${path}.swayantra-${process.pid}`;
    writeFileSync(tmp, text, mode === null ? undefined : { mode });
    if (mode !== null) chmodSync(tmp, mode);
    renameSync(tmp, path);
  },
};

const realDeps = (): LlmCommandDeps => ({
  loadConfig: () => { const account = currentAccount(); return account.ok ? loadHookConfig(account.account) : account; },
  readKey: readAgentKey,
  // Large enough to read a large change; push-check sends at most --max-diff-bytes of it.
  git: (args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 }),
  stdout: (line) => { process.stdout.write(`${line}\n`); },
  stderr: (line) => { process.stderr.write(`${line}\n`); },
});

const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

async function signedPost(deps: LlmCommandDeps, pathFor: (tenant: string) => string, body: string, extraHeaders: Record<string, string> = {}): Promise<{ status: number; json: unknown } | { error: string }> {
  const loaded = deps.loadConfig();
  if (!loaded.ok) return { error: loaded.reason };
  const config = loaded.config;
  const key = deps.readKey(config.keyPath);
  if (!key.ok) return { error: key.reason };
  const path = pathFor(config.tenant);
  let ca: string[] = [];
  if (config.caFile) ca = readFileSync(config.caFile, 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  try {
    const headers = signedHeaders({ agentId: config.agentId, method: 'POST', path, body, privateKeyPem: key.pem });
    const maxReply = (deps.limits ? deps.limits(config) : loadCliLimits(config.stateDir)).llmReplyMaxBytes;
    const reply = await (deps.fetch ?? hookFetch(config.proxy, { maxBodyBytes: maxReply }))(`${config.origin}${path}`, {
      method: 'POST', body, headers: { ...headers, ...(config.keyId ? { [HEADER_KEY_ID]: config.keyId } : {}), 'content-type': 'application/json', accept: 'application/json', ...extraHeaders },
      redirect: 'manual', signal: AbortSignal.timeout(120_000),
      ...(config.origin.startsWith('https:') ? { tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...ca] } } : {}),
    });
    return { status: reply.status, json: JSON.parse(await reply.text()) as unknown };
  } catch (err) {
    return { error: `the control plane could not be reached (${oneLine(err instanceof Error ? err.message : '')})` };
  }
}

/** A model key from the control plane (`POST /t/{slug}/llm/model-keys`), or why not. */
async function issueModelKey(deps: LlmCommandDeps, hours: number, models: string[], label: string): Promise<{ key: string } | null> {
  const body = JSON.stringify({ ...(Number.isFinite(hours) && hours > 0 ? { ttlSeconds: Math.round(hours * 3600) } : {}), ...(models.length ? { models } : {}) });
  const out = await signedPost(deps, (tenant) => `/t/${tenant}/llm/model-keys`, body);
  if ('error' in out) { deps.stderr(`governagents ${label}: ${out.error}`); return null; }
  if (out.status !== 201 || !object(out.json) || typeof out.json.key !== 'string') {
    const message = object(out.json) && typeof out.json.message === 'string' ? out.json.message : object(out.json) && typeof out.json.error === 'string' ? out.json.error : `HTTP ${out.status}`;
    deps.stderr(`governagents ${label}: refused: ${oneLine(message)}`);
    return null;
  }
  if (typeof out.json.captureNotice === 'string') deps.stderr(`governagents: ${oneLine(out.json.captureNotice)}`);
  return { key: out.json.key };
}

export async function llmMain(args: readonly string[], given?: LlmCommandDeps): Promise<number | 'usage'> {
  const deps = given ?? realDeps();
  const { opt, flag, positional } = cliArgs(args);
  if (positional[0] === 'setup') return llmSetupMain(positional[1], { write: flag('write'), remove: flag('remove'), hours: Number(opt('ttl-hours', '168')) }, deps);
  if (positional[0] !== 'key') return 'usage';
  const models = opt('models', '').split(',').map((m) => m.trim()).filter(Boolean);
  const issued = await issueModelKey(deps, Number(opt('ttl-hours', '8')), models, 'llm key');
  if (!issued) return 1;
  deps.stdout(issued.key);
  return 0;
}

/** The models a key may ask for (`GET …/llm/openai/v1/models`); empty when the list cannot be read (logged). */
async function listModels(deps: LlmCommandDeps, config: HookConfig, key: string): Promise<string[]> {
  try {
    const ca = config.caFile ? readFileSync(config.caFile, 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [] : [];
    const reply = await (deps.fetch ?? hookFetch(config.proxy, { maxBodyBytes: 1024 * 1024 }))(`${config.origin}/t/${config.tenant}/llm/openai/v1/models`, {
      method: 'GET', headers: { authorization: `Bearer ${key}`, accept: 'application/json' }, redirect: 'manual', signal: AbortSignal.timeout(30_000),
      ...(config.origin.startsWith('https:') ? { tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...ca] } } : {}),
    });
    const json = JSON.parse(await reply.text()) as unknown;
    return object(json) && Array.isArray(json.data) ? json.data.map((m) => (object(m) && typeof m.id === 'string' ? m.id : '')).filter(Boolean) : [];
  } catch (err) {
    deps.stderr(`governagents llm setup: the model list could not be read (${oneLine(err instanceof Error ? err.message : '')}); add models by hand`);
    return [];
  }
}

/**
 * `governagents llm setup <runtime>`: print, write (`--write`) or take out (`--remove`) the settings that point a
 * runtime at the LLM gateway. A write needs a model key; a failure to get one says why and writes nothing.
 */
async function llmSetupMain(runtime: string | undefined, o: { write: boolean; remove: boolean; hours: number }, deps: LlmCommandDeps): Promise<number | 'usage'> {
  if (!isLlmSetupRuntime(runtime)) {
    deps.stderr(`governagents llm setup: name a runtime: ${LLM_SETUP_RUNTIMES.join(', ')}`);
    return 'usage';
  }
  const loaded = deps.loadConfig();
  if (!loaded.ok) { deps.stderr(`governagents llm setup: ${loaded.reason}`); return 1; }
  const { origin, tenant } = loaded.config;
  const base = { gateway: `${origin}/t/${tenant}/llm`, home: deps.home ?? homedir(), env: deps.env ?? process.env };
  const preview = llmSetupPlan(runtime, { ...base, key: null, models: [] });
  const files = deps.files ?? realFiles;
  if (o.remove) {
    for (const edit of preview.edits) {
      const text = files.read(edit.path);
      if (text === null) continue;
      if (edit.kind === 'env-block') files.write(edit.path, applyEnvBlock(text, null), edit.mode);
      else files.write(edit.path, `${JSON.stringify(edit.remove(parseJsonObject(text)), null, 2)}\n`, edit.mode);
      deps.stdout(`removed our entries from ${edit.path}`);
    }
    return 0;
  }
  if (!o.write || preview.edits.length === 0) {
    printPlan(deps, preview);
    if (o.write) deps.stderr(`governagents llm setup: ${runtime} is set in ${preview.enforcement === 'forced' ? 'an admin setting' : 'its own settings screen'}; nothing to write here`);
    return 0;
  }
  const issued = await issueModelKey(deps, o.hours, [], 'llm setup');
  if (!issued) return 1;
  const plan = llmSetupPlan(runtime, { ...base, key: issued.key, models: await listModels(deps, loaded.config, issued.key) });
  for (const edit of plan.edits) {
    const text = files.read(edit.path) ?? '';
    if (edit.kind === 'env-block') {
      const clash = envConflicts(text, Object.keys(edit.values));
      if (clash.length) deps.stderr(`governagents llm setup: ${edit.path} also sets ${clash.join(', ')} outside our block; the later line wins, so check it`);
      files.write(edit.path, applyEnvBlock(text, edit.values), edit.mode);
    } else {
      files.write(edit.path, `${JSON.stringify(edit.apply(parseJsonObject(text)), null, 2)}\n`, edit.mode);
    }
    deps.stdout(`wrote ${edit.path}`);
  }
  printPlan(deps, { ...plan, edits: [] });
  return 0;
}

function parseJsonObject(text: string): Record<string, unknown> {
  if (!text.trim()) return {};
  const parsed = JSON.parse(text) as unknown;
  if (!object(parsed)) throw new Error('the file is not a JSON object; nothing was changed');
  return parsed;
}

function printPlan(deps: LlmCommandDeps, plan: SetupPlan): void {
  deps.stdout(`${plan.runtime}: ${plan.enforcement === 'forced' ? 'an admin setting can force it' : 'pointed by a per-user setting (cannot be forced)'}`);
  for (const e of plan.edits) deps.stdout(`  would write ${e.path} (run again with --write)`);
  for (const line of plan.print) deps.stdout(line);
  for (const note of plan.notes) deps.stderr(`note: ${note}`);
}

/** The most of a change push-check sends by default: under the control plane's request size, so a large change is scanned in part, never refused. */
export const PUSH_CHECK_SEND_MAX_BYTES = 32 * 1024 * 1024;

/** The first `maxBytes` of a change, ending at a whole line, and its full size. Pure. */
export function changeToSend(diff: string, maxBytes: number): { diff: string; bytes: number; cut: boolean } {
  const bytes = Buffer.byteLength(diff, 'utf8');
  if (bytes <= maxBytes) return { diff, bytes, cut: false };
  const head = Buffer.from(diff, 'utf8').subarray(0, maxBytes).toString('utf8').replace(/\uFFFD$/, '');
  const nl = head.lastIndexOf('\n');
  return { diff: nl > 0 ? head.slice(0, nl + 1) : head, bytes, cut: true };
}

export async function pushCheckMain(args: readonly string[], given?: LlmCommandDeps): Promise<number | 'usage'> {
  const deps = given ?? realDeps();
  const { opt } = cliArgs(args);
  const base = opt('base', 'origin/main');
  const maxSendRaw = opt('max-diff-bytes', String(PUSH_CHECK_SEND_MAX_BYTES));
  if (!/^[1-9][0-9]{0,15}$/.test(maxSendRaw) || !Number.isSafeInteger(Number(maxSendRaw))) return 'usage';
  const maxSend = Number(maxSendRaw);
  let diff: string;
  let repo = opt('repo', '');
  let ref = '';
  let commitSha = '';
  try {
    diff = deps.git(['diff', '--no-color', '--unified=3', `${base}...HEAD`]);
    ref = deps.git(['rev-parse', '--abbrev-ref', 'HEAD']).trim();
    // The commit being pushed: a proof certificate for it lists this scan.
    commitSha = deps.git(['rev-parse', 'HEAD']).trim();
    if (!repo) repo = deps.git(['config', '--get', 'remote.origin.url']).trim().replace(/^.*[:/]([^/]+\/[^/]+?)(\.git)?$/, '$1');
  } catch (err) {
    deps.stderr(`governagents push-check: could not read the change (${oneLine(err instanceof Error ? err.message : '')}); the push goes on`);
    return 0;
  }
  if (!diff.trim()) return 0;
  const send = changeToSend(diff, maxSend);
  if (send.cut) deps.stderr(`governagents push-check: the change is ${send.bytes} bytes; sending the first ${Buffer.byteLength(send.diff, 'utf8')} (--max-diff-bytes raises it); the scan will say it is partial`);
  const out = await signedPost(deps, (tenant) => `/t/${tenant}/scan/code`, JSON.stringify({ diff: send.diff, repo: repo || null, ref: ref ? `refs/heads/${ref}` : null, commitSha: commitSha || null, ...(send.cut ? { diffBytes: send.bytes } : {}) }), { 'x-swayantra-scan-trigger': 'cli' });
  if ('error' in out) { deps.stderr(`governagents push-check: ${out.error}; the push goes on`); return 0; }
  if (!object(out.json) || (out.status !== 200 && out.status !== 202)) { deps.stderr(`governagents push-check: the scan did not run (HTTP ${out.status}); the push goes on`); return 0; }
  const r = out.json;
  const findings = Array.isArray(r.findings) ? (r.findings as Array<Record<string, unknown>>).filter((f) => f.status !== 'dismissed') : [];
  for (const f of findings.slice(0, 30)) {
    const loc = object(f.location) ? `${String(f.location.file ?? f.location.package ?? '')}${f.location.line ? `:${String(f.location.line)}` : ''}` : '';
    deps.stderr(`  [${String(f.severity)}] ${oneLine(String(f.title))}${loc ? ` (${loc})` : ''}`);
  }
  // A partial scan (a plan size passed, a source or the review failing) says what it left out; the push goes on.
  if (r.status === 'partial' && Array.isArray(r.failures)) for (const f of (r.failures as unknown[]).filter((x): x is string => typeof x === 'string').slice(0, 5)) deps.stderr(`governagents push-check: partial scan: ${oneLine(f)}`);
  if (typeof r.notice === 'string') deps.stderr(`governagents push-check: ${r.notice}`);
  if (r.verdict === 'hold' && r.rejected === true) {
    deps.stderr('governagents push-check: a person said no to this push; change what was found, or talk to them before pushing again');
    return 1;
  }
  if (r.verdict === 'hold') {
    deps.stderr(`governagents push-check: held for a person${typeof r.approvalId === 'string' ? ` (approval ${r.approvalId})` : ''}; push again once it is approved`);
    return 1;
  }
  return 0;
}
