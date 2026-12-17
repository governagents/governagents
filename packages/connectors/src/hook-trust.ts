/**
 * Reading and finding a runtime's hook-trust record ("Trust"). Codex runs a user hook only after the one-time `/hooks` trust step, and records that
 * trust "against the hook's current hash" (learn.chatgpt.com/docs/hooks, read 2026-10-16) in a place
 * it does not document. `capabilities.json` `hookTrust.store` says, per version, where the harness
 * saw it (`HookTrustStoreRecord`). Two readers share the rules here, so they agree:
 *
 *   - `governagents doctor`'s `codex-hooks-trusted` check and the Codex writer `verify`
 *     (`packages/cli`), which read the record: `trustStoreFilePath`, `trustedHookNames`,
 *     `hookTrustName`;
 *   - the harness's trust-store diff (`packages/agent-harness`, `trust-diff`), which looks for where
 *     the record names our hook commands after a trust step: `findTrustNameCandidates`. Every
 *     candidate it returns reads back through `trustedHookNames` (test/hook-trust.test.ts).
 *
 * The forms are deliberately few (`HOOK_TRUST_MATCHES`: the command line, or the hex SHA-256 of it):
 * they are what a reader can check, not a claim about Codex. A record in another form leaves the
 * diff with no candidate, and the record stays `unverified` until a form for it is added here.
 *
 * Pure: hashing only, no I/O (`pnpm lint:oss`).
 */
import { createHash } from 'node:crypto';
import * as path from 'node:path';
import type { HookTrustMatch, HookTrustStoreEntries, HookTrustStoreFile } from './capabilities';

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** How a hook command is named in a trust record of the given form. */
export function hookTrustName(command: string, match: HookTrustMatch): string {
  return match === 'command' ? command : createHash('sha256').update(command, 'utf8').digest('hex');
}

/**
 * Where a trust record is on this machine: under the override directory when its variable is set to
 * an absolute path (a relative one would depend on the working directory), else under the home
 * directory. `home` must be absolute.
 */
export function trustStoreFilePath(file: HookTrustStoreFile, ctx: { home: string; env: Readonly<Record<string, string | undefined>> }): string {
  if (!path.isAbsolute(ctx.home)) throw new Error(`the home directory must be an absolute path, not ${JSON.stringify(ctx.home)}`);
  const over = file.env ? ctx.env[file.env.name] : undefined;
  if (file.env && over && path.isAbsolute(over)) return path.join(over, file.env.path);
  return path.join(ctx.home, file.path.slice(2));
}

/**
 * The names of the trusted hooks in a parsed trust record: the collection at `entries.key`, read as
 * its keys (a map) or string elements (a list), or, with `entries.field`, that field of each object
 * entry. Null when the key path does not lead to a collection (the record changed shape: not the
 * same as "nothing trusted").
 */
export function trustedHookNames(doc: unknown, entries: HookTrustStoreEntries): Set<string> | null {
  let node: unknown = doc;
  for (const k of entries.key) {
    if (!isObject(node) || !Object.prototype.hasOwnProperty.call(node, k)) return null;
    node = node[k];
  }
  const names = new Set<string>();
  if (Array.isArray(node)) {
    for (const e of node) {
      if (entries.field === undefined) { if (typeof e === 'string') names.add(e); }
      else if (isObject(e) && typeof e[entries.field] === 'string') names.add(e[entries.field] as string);
    }
    return names;
  }
  if (isObject(node)) {
    for (const [k, e] of Object.entries(node)) {
      if (entries.field === undefined) names.add(k);
      else if (isObject(e) && typeof e[entries.field] === 'string') names.add(e[entries.field] as string);
    }
    return names;
  }
  return null;
}

/** A place in a parsed record that names some of the commands, and which ones. */
export interface TrustNameCandidate {
  entries: HookTrustStoreEntries;
  /** The commands (as given) the place names. */
  covers: string[];
}

/**
 * Every place in a parsed record that names any of `commands`, in a form `trustedHookNames` reads:
 * a map key or a string list element of a collection, or a string field of an object entry of one.
 * A collection reached through a list index is skipped (a key path holds keys only). Grouped by
 * place and form, the ones covering most commands first. Pure.
 */
export function findTrustNameCandidates(doc: unknown, commands: readonly string[]): TrustNameCandidate[] {
  const wanted = new Map<string, { command: string; match: HookTrustMatch }>();
  for (const c of commands) for (const match of ['command', 'sha256-command'] as const) wanted.set(hookTrustName(c, match), { command: c, match });
  const found = new Map<string, { entries: HookTrustStoreEntries; covers: Set<string> }>();
  const note = (key: string[], match: HookTrustMatch, command: string, field?: string) => {
    const entries: HookTrustStoreEntries = { key, match, ...(field !== undefined ? { field } : {}) };
    const id = JSON.stringify(entries);
    const slot = found.get(id) ?? { entries, covers: new Set<string>() };
    slot.covers.add(command);
    found.set(id, slot);
  };
  // `key` is the path to `node`; `keyable` is false once the path went through a list index.
  const visit = (node: unknown, key: string[], keyable: boolean): void => {
    if (Array.isArray(node)) {
      for (const e of node) {
        if (keyable && typeof e === 'string') { const w = wanted.get(e); if (w) note(key, w.match, w.command); }
        if (keyable && isObject(e)) for (const [f, v] of Object.entries(e)) if (typeof v === 'string') { const w = wanted.get(v); if (w) note(key, w.match, w.command, f); }
        visit(e, key, false);
      }
      return;
    }
    if (!isObject(node)) return;
    for (const [k, v] of Object.entries(node)) {
      if (keyable) {
        const w = wanted.get(k);
        if (w) note(key, w.match, w.command);
        if (isObject(v)) for (const [f, x] of Object.entries(v)) if (typeof x === 'string') { const wx = wanted.get(x); if (wx) note(key, wx.match, wx.command, f); }
      }
      visit(v, [...key, k], keyable);
    }
  };
  visit(doc, [], true);
  return [...found.values()]
    .map((x) => ({ entries: x.entries, covers: commands.filter((c) => x.covers.has(c)) }))
    .sort((a, b) => b.covers.length - a.covers.length || a.entries.key.length - b.entries.key.length);
}
