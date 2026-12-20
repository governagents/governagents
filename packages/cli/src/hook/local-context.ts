/**
 * What the hook adds from the developer's machine ("indirection resolved, not
 * trusted", "local verdicts").
 *
 * Three fields go into the signed body beside the runtime's payload (the server splits them
 * off before its adapter and request hash see it, `packages/mcp-gateway/src/hook-local.ts`):
 *   - `workspace_root`: the repository root, found by walking up from the event's cwd to
 *     the first `.git` (a directory, or a worktree's `.git` file); the cwd when none;
 *   - `git_branch`: the branch `HEAD` names there; `""` when detached or unknown;
 *   - `swayantra_local_verdicts` (`HookLocalVerdicts`): what the embedded classifier
 *     (`@governagents/policy/commands`) found with file access the server does not have. For a
 *     shell command it resolves `npm`/`pnpm`/`yarn`/`bun run`, `make`, `just`, `./x.sh` and
 *     `manage.py` through a size-capped reader (`resolveIndirection`, at most
 *     `MAX_RESOLVE_BYTES` a file and `MAX_FILE_READS` a call), classifies the bodies with
 *     the same classifier, expands the developer's git aliases (`[alias]` in
 *     `~/.gitconfig`, `~/.config/git/config` and the repository's `config`), follows
 *     symlinks (`realpath`) for escapes, and reads the production signal of `.env` and
 *     `.env.local` (`PRODUCTION_ENV_VARS` names only; values are read here and never sent).
 *     For a file tool it follows the targets' symlinks. It sends the bodies' hashes and
 *     risk ids, never the bodies.
 *
 * 2b.2: with the local profile's `productionMarkers`, the scripts it resolves and `.env` are judged
 * with the tenant's production markers too (`localContextFor(event, { markers })`).
 *
 * Local verdicts only add to the server's classification. Anything that fails here sends
 * nothing (the field is left out, never guessed): the server then classifies with what it
 * sees, and an indirection it cannot resolve is `shell.opaque`, which gates. So a failure
 * here can never turn into an allow.
 *
 * This
 * module binds it to the real file system (`nodeLocalFs`) and `node:path`, so on Windows
 * the hook keeps `win32` path semantics, and keeps every export and signature it had.
 *
 * Import rule: this file is part of the hook graph (`scripts/lint-hook-imports.mjs`): it
 * imports only Node built-ins, `@governagents/policy/commands`, `@governagents/policy/hook-local`
 * and the connectors hooks subpath, never Cedar.
 */
import { readFileSync, realpathSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { isPairedPermissionRequest, type HookEventV2, type HookLocalVerdicts } from '@governagents/connectors/hooks';
import { MAX_RESOLVE_BYTES, type FileReader, type ProductionMarkers } from '@governagents/policy/commands';
import * as local from '@governagents/policy/hook-local';
import type { LocalFs, WorkspaceRoot } from '@governagents/policy/hook-local';

export type { LocalFs, WorkspaceRoot } from '@governagents/policy/hook-local';
export { MAX_CONFIG_BYTES, MAX_GIT_ALIASES, MAX_ROOT_WALK, parseDotenv, parseGitAliases, shellCommandOf } from '@governagents/policy/hook-local';

/**
 * The body fields this module sets; a copy the runtime's payload carried is replaced or removed. The agent
 * definition report (`swayantra_agent_definitions`, `./agent-definitions.ts`) joins the local context the same way.
 */
export const LOCAL_CONTEXT_FIELDS = ['workspace_root', 'git_branch', 'swayantra_local_verdicts', 'swayantra_agent_definitions', 'swayantra_run', 'swayantra_undo_copy'] as const;

/** The real file system, every call total (an error is `null`). */
export function nodeLocalFs(): LocalFs {
  return {
    readFile(p, maxBytes) {
      try {
        const st = statSync(p);
        if (!st.isFile() || st.size > maxBytes) return null;
        return readFileSync(p, 'utf8');
      } catch {
        return null;
      }
    },
    realpath(p) {
      try { return realpathSync(p); } catch { return null; }
    },
    kind(p) {
      try {
        const st = statSync(p);
        return st.isFile() ? 'file' : st.isDirectory() ? 'dir' : null;
      } catch {
        return null;
      }
    },
  };
}

/** The resolver's `FileReader` over `fs`, capped at `MAX_RESOLVE_BYTES` a file whatever the caller asks. */
export function sizeCappedReader(fs: LocalFs, cap: number = MAX_RESOLVE_BYTES): FileReader {
  return local.sizeCappedReader(fs, path, cap);
}

/** Walk up from `cwd` to the first `.git` directory or file. Null when `cwd` is not absolute. */
export function findWorkspaceRoot(fs: LocalFs, cwd: string): WorkspaceRoot | null {
  return local.findWorkspaceRoot(fs, cwd, path);
}

/** The branch `HEAD` names (`ref: refs/heads/<branch>`); `""` when detached, missing or unreadable. */
export function readGitBranch(fs: LocalFs, gitDir: string | null): string {
  return local.readGitBranch(fs, gitDir, path);
}

/** The developer's git aliases: global files first, then the repository's (which win). */
export function readGitAliases(fs: LocalFs, home: string | null, gitDir: string | null): Record<string, string> {
  return local.readGitAliases(fs, home, gitDir, path);
}

/**
 * The production signal of the workspace's `.env` and `.env.local` (`.env.local` wins): the
 * `PRODUCTION_ENV_VARS` they set, judged by `productionSignal` (2b.2: with the tenant's markers
 * when given). Only the variable names leave the machine (`.env:NODE_ENV`). Null when neither
 * file sets one.
 */
export function readEnvSignals(fs: LocalFs, root: string, markers?: ProductionMarkers): { production: boolean; sources: string[] } | null {
  return local.readEnvSignals(fs, root, path, markers);
}

export interface LocalContextOptions {
  credentialDenyPaths?: readonly string[];
  /** The OS account's home directory (the config's `stateDir` parent); null when unknown. */
  home: string | null;
  fs?: LocalFs;
  /** 2b.2: the tenant's production markers (the local profile's `productionMarkers`). */
  markers?: ProductionMarkers;
}

/** The local verdicts for one event, or null when there is nothing to add (no command, a family the hook does not read). */
export function localVerdictsFor(event: HookEventV2, ctx: { cwd: string; root: string; gitDir: string | null; home: string | null; fs: LocalFs; markers?: ProductionMarkers; credentialDenyPaths?: readonly string[] }): HookLocalVerdicts | null {
  return local.localVerdictsFor(event, { ...ctx, path });
}

/**
 * The fields to add to the body for one pre event: `workspace_root`, `git_branch` and
 * `swayantra_local_verdicts`, each left out when it cannot be found. Never throws.
 * A Codex PermissionRequest carries its PreToolUse's verdicts too, so the server's dry run classifies it the same way.
 */
export function localContextFor(event: HookEventV2, opts: LocalContextOptions): Record<string, unknown> {
  return local.localContextFor(event, { home: opts.home, fs: opts.fs ?? nodeLocalFs(), path, credentialDenyPaths: opts.credentialDenyPaths, verdictsAlsoFor: (e) => isPairedPermissionRequest(e as HookEventV2), ...(opts.markers ? { markers: opts.markers } : {}) });
}

/** The body to send: the payload without its own copies of the local fields, then the hook's. */
export function withLocalContext(payload: Record<string, unknown>, context: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) if (!(LOCAL_CONTEXT_FIELDS as readonly string[]).includes(k)) body[k] = v;
  return { ...body, ...context };
}
