/**
 * The body and reply sizes the CLI's helpers use; none is hard-coded.
 * They were constants: `governagents http` sent at most 5 MiB and read at most 8 MiB, `governagents llm` read 8 MiB, and
 * `governagents rules sync` and `governagents copy` read 4 MiB. They are now the operator's `operatingLimits` (`cliHttpRequestMaxBytes`,
 * `cliHttpReplyMaxBytes`, `cliLlmReplyMaxBytes`, `cliRulesSyncReplyMaxBytes`, `cliCopyReplyMaxBytes`), which the control
 * plane sends in `GET /cli/me` (`limits.cli`).
 *
 * The helpers sign with the agent key and may run where no CLI login exists, and they sit on an agent's command path,
 * so they never call `/cli/me` themselves. A command that does read `/cli/me` (`governagents init`, `governagents scan`)
 * keeps what it got in `<state dir>/limits.json` (`~/.swayantra/limits.json`), and the helpers read that file. No file,
 * an unreadable one, or a value that is not a positive whole number gives today's value for that key. Nothing here
 * throws. Open source (`packages/cli`): no control-plane code.
 *
 * The real file system reads and writes only an absolute path of this platform: a state directory that is not one
 * (a Windows profile path in a test on macOS, say) is never resolved against the working directory, so nothing lands
 * in a checkout. On Windows, init writes the file through the protected private files it writes its configuration with
 * (`privateFilesCliLimitsFs`).
 */
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { PrivateFiles } from './platform/host';

export interface CliReplyLimits {
  /** The largest body `governagents http` sends (the egress route's own limit still applies on the server). */
  httpRequestMaxBytes: number;
  /** The largest reply `governagents http` reads. */
  httpReplyMaxBytes: number;
  /** The largest reply `governagents llm` reads. */
  llmReplyMaxBytes: number;
  /** The largest reply `governagents rules sync` reads. */
  rulesSyncReplyMaxBytes: number;
  /** The largest reply `governagents copy` reads. */
  copyReplyMaxBytes: number;
}

/** Today's values, used whenever the control plane's are not known. */
export const CLI_REPLY_LIMIT_DEFAULTS: Readonly<CliReplyLimits> = Object.freeze({
  httpRequestMaxBytes: 5 * 1024 * 1024,
  httpReplyMaxBytes: 8 * 1024 * 1024,
  llmReplyMaxBytes: 8 * 1024 * 1024,
  rulesSyncReplyMaxBytes: 4 * 1024 * 1024,
  copyReplyMaxBytes: 4 * 1024 * 1024,
});
const KEYS = Object.keys(CLI_REPLY_LIMIT_DEFAULTS) as Array<keyof CliReplyLimits>;

/** The setting each value comes from, for messages. */
export const CLI_LIMIT_SETTINGS: Readonly<Record<keyof CliReplyLimits, string>> = Object.freeze({
  httpRequestMaxBytes: 'operatingLimits.cliHttpRequestMaxBytes',
  httpReplyMaxBytes: 'operatingLimits.cliHttpReplyMaxBytes',
  llmReplyMaxBytes: 'operatingLimits.cliLlmReplyMaxBytes',
  rulesSyncReplyMaxBytes: 'operatingLimits.cliRulesSyncReplyMaxBytes',
  copyReplyMaxBytes: 'operatingLimits.cliCopyReplyMaxBytes',
});

export const CLI_LIMITS_FILE = 'limits.json';

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Each value on its own: a positive safe whole number, else today's value. Pure. */
export function cliReplyLimitsFrom(raw: unknown): CliReplyLimits {
  const r = isRecord(raw) ? raw : {};
  const out = { ...CLI_REPLY_LIMIT_DEFAULTS };
  for (const k of KEYS) {
    const v = r[k];
    if (typeof v === 'number' && Number.isSafeInteger(v) && v > 0) out[k] = v;
  }
  return out;
}

/** The CLI limits from a `/cli/me` body's `limits` (`limits.cli`). Pure. */
export function cliReplyLimitsFromCliMe(limits: unknown): CliReplyLimits {
  return cliReplyLimitsFrom(isRecord(limits) ? limits.cli : undefined);
}

export interface CliLimitsFs {
  read(file: string): string | null;
  write(file: string, text: string): void;
}

/** The path rules a state directory uses: Windows' for a drive path (`C:\\…`), else this platform's. */
const pathFor = (dir: string) => (/^[A-Za-z]:[\\/]/.test(dir) ? path.win32 : path);

export const realCliLimitsFs: CliLimitsFs = {
  read: (file) => { if (!path.isAbsolute(file)) return null; try { return readFileSync(file, 'utf8'); } catch { return null; } },
  write: (file, text) => {
    // Never a path relative to the working directory (see the header).
    if (!path.isAbsolute(file)) throw new Error(`not an absolute path on this platform: ${file}`);
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.swayantra-${process.pid}`;
    writeFileSync(tmp, text, { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, file);
  },
};

/** The file through the private files init writes its Windows configuration with (protected DACL). */
export function privateFilesCliLimitsFs(files: Pick<PrivateFiles, 'path' | 'readText' | 'ensureDir' | 'atomicReplace'>): CliLimitsFs {
  return {
    read: (file) => files.readText(file),
    write: (file, text) => {
      const problem = files.ensureDir(files.path.dirname(file));
      if (problem) throw new Error(problem);
      if (!files.atomicReplace(file, text)) throw new Error(`could not write ${file}`);
    },
  };
}

/** The limits the helpers use: the kept file's, else today's values. Never throws. */
export function loadCliLimits(stateDir: string | undefined, fs: CliLimitsFs = realCliLimitsFs): CliReplyLimits {
  if (!stateDir) return { ...CLI_REPLY_LIMIT_DEFAULTS };
  try {
    const text = fs.read(pathFor(stateDir).join(stateDir, CLI_LIMITS_FILE));
    if (text === null) return { ...CLI_REPLY_LIMIT_DEFAULTS };
    const parsed: unknown = JSON.parse(text);
    return cliReplyLimitsFrom(isRecord(parsed) ? parsed.cli : undefined);
  } catch {
    return { ...CLI_REPLY_LIMIT_DEFAULTS };
  }
}

/** Keep the control plane's values for the helpers. Returns whether it was written; never throws. */
export function saveCliLimits(stateDir: string | undefined, limits: CliReplyLimits, fs: CliLimitsFs = realCliLimitsFs, now: Date = new Date()): boolean {
  if (!stateDir) return false;
  try {
    fs.write(pathFor(stateDir).join(stateDir, CLI_LIMITS_FILE), `${JSON.stringify({ v: 1, savedAt: now.toISOString(), cli: cliReplyLimitsFrom(limits) }, null, 2)}\n`);
    return true;
  } catch {
    return false;
  }
}
