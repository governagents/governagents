/**
 * Gated excerpts (the shell row: "When the call is
 * gated, it also sends a capped, redacted excerpt of each resolved script body
 * and any Terraform plan summary").
 *
 * After the control plane answers `wait` for a shell command, the hook resolves
 * the command's scripts again with the same capped reader the local verdicts
 * used (`npm run`, `make`, `just`, `./x.sh`, `manage.py`; `./local-context.ts`)
 * and uploads, once per approval, the start of each body (at most
 * `WIRE_EXCERPT_LIMITS.scriptBytes`, secrets as their fingerprint tokens, the
 * file path with home as `~`) to `POST /t/{slug}/agent/approvals/{id}/excerpts`.
 * The server redacts them again and shows them only on the approver's
 * authenticated phone page (1.7); shared channels get risk ids only. The
 * upload runs beside the wait and never changes the answer.
 *
 * A Terraform plan summary is not produced: the hook would have to run
 * `terraform show` on the plan, which loads the provider plugins from the
 * repository before anyone approved anything. The route and the card accept
 * one (`terraformPlan`) for a hook that can produce it safely.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import * as path from 'node:path';
import { WIRE_EXCERPT_LIMITS, WIRE_FORMAT_VERSION, type HookEventV2, type WireApprovalExcerpts, type WireScriptExcerpt } from '@governagents/connectors/hooks';
import { fingerprintSecret, fingerprintToken, parseFingerprintTokens, redactText } from '@governagents/policy/classify';
import { analyseCommand, MAX_RESOLVE_BYTES, type ResolvedBody } from '@governagents/policy/commands';
import { findWorkspaceRoot, nodeLocalFs, readEnvSignals, readGitAliases, shellCommandOf, sizeCappedReader, type LocalFs } from './local-context';
import { decodeFingerprintKey, type LocalProfile } from './local-profile';
import { localScan, profileDetectors } from './local-scan';
import { homeRelative, homeSpellings } from './wire-payload';

export interface GatedExcerptOptions {
  home: string | null;
  fs?: LocalFs;
}

/** The scripts a shell command runs, resolved on the laptop (the same reader and context as its local verdicts). Never throws. */
export function resolvedBodiesFor(event: HookEventV2, opts: GatedExcerptOptions): ResolvedBody[] {
  try {
    if (event.family !== 'shell' || event.phase !== 'pre') return [];
    const fs = opts.fs ?? nodeLocalFs();
    const found = findWorkspaceRoot(fs, event.cwd);
    if (!found) return [];
    const command = shellCommandOf(event);
    if (command === null || (typeof command === 'string' && command.length > MAX_RESOLVE_BYTES * 4)) return [];
    const envSignals = readEnvSignals(fs, found.root);
    const analysis = analyseCommand(command, {
      cwd: path.resolve(event.cwd),
      workspaceRoot: found.root,
      ...(opts.home ? { home: opts.home } : {}),
      reader: sizeCappedReader(fs),
      gitAliases: readGitAliases(fs, opts.home, found.gitDir),
      ...(envSignals ? { envSignals } : {}),
    });
    const seen = new Set<string>();
    const out: ResolvedBody[] = [];
    for (const i of analysis.indirections) {
      for (const b of i.bodies) {
        const k = `${b.kind}\u0000${b.name}\u0000${b.sha256}`;
        if (seen.has(k)) continue;
        seen.add(k);
        out.push(b);
      }
    }
    return out;
  } catch {
    return [];
  }
}

const byteLen = (s: string) => Buffer.byteLength(s, 'utf8');

/** The first `max` UTF-8 bytes of `text`, never cutting a fingerprint token or a surrogate pair; and how many bytes were left out. */
function headBytes(text: string, max: number): { text: string; truncatedBytes: number } {
  const total = byteLen(text);
  if (total <= max) return { text, truncatedBytes: 0 };
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (byteLen(text.slice(0, mid)) <= max) lo = mid;
    else hi = mid - 1;
  }
  let cut = lo;
  const c = text.charCodeAt(cut - 1);
  if (cut > 0 && c >= 0xd800 && c <= 0xdbff) cut -= 1;
  for (const t of parseFingerprintTokens(text)) if (t.start < cut && t.end > cut) cut = t.start;
  const head = text.slice(0, cut);
  return { text: head, truncatedBytes: total - byteLen(head) };
}

/**
 * The upload body for a gated shell command, or null when it has no resolved script (nothing is
 * uploaded then). Each body is redacted on the whole text first (secrets as fingerprint tokens,
 * the local scan's rule), then cut; the finished body goes through the local scan once more and
 * is dropped if that fails. Never throws.
 */
export function gatedExcerptsFor(event: HookEventV2, profile: LocalProfile, opts: GatedExcerptOptions): WireApprovalExcerpts | null {
  try {
    const bodies = resolvedBodiesFor(event, opts).slice(0, WIRE_EXCERPT_LIMITS.scripts);
    if (bodies.length === 0) return null;
    const key = decodeFingerprintKey(profile.fingerprintKey.key);
    const compiled = profileDetectors(profile);
    if (!key || !compiled.ok) return null;
    // The home directory and its real path, each as `~` (a body read through a link names the real one).
    const homes = homeSpellings(opts.home);
    const tilde = (p: string): string => homes.reduce((acc, h) => (acc === p ? homeRelative(p, h) : acc), p);
    const scripts: WireScriptExcerpt[] = bodies.map((b) => {
      const redacted = redactText(b.body, compiled.detectors, { classes: new Set(['secret']), mask: (f, v) => fingerprintToken(f.detector, f.fingerprint ?? fingerprintSecret(key, f.detector, v)), unscanned: 'mask' }).text;
      const head = headBytes(redacted, WIRE_EXCERPT_LIMITS.scriptBytes);
      return {
        kind: b.kind,
        name: b.name.slice(0, WIRE_EXCERPT_LIMITS.nameChars),
        path: tilde(b.path).slice(0, WIRE_EXCERPT_LIMITS.pathChars),
        sha256: b.sha256,
        text: head.text,
        truncatedBytes: head.truncatedBytes,
      };
    });
    const body: WireApprovalExcerpts = { v: WIRE_FORMAT_VERSION, session_id: event.sessionId, scripts };
    // Once more through the local scan: a name or a path with a secret in it leaves as its token too.
    const scanned = localScan(body as unknown as Record<string, unknown>, profile);
    if (!scanned.ok) return null;
    const out = scanned.payload as unknown as WireApprovalExcerpts;
    return Buffer.byteLength(JSON.stringify(out), 'utf8') <= WIRE_EXCERPT_LIMITS.bodyBytes ? out : null;
  } catch {
    return null;
  }
}
