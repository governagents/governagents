/**
 * Plaintext credential files for `governagents scan`.
 *
 * The files (`CREDENTIAL_FILES`), each from its vendor's documentation (the `source` of each entry):
 * the AWS shared credentials file, the npm user config, `.pypirc`, `.netrc`, git's credential-store
 * files, Docker's `config.json`, kubeconfig files, the GitHub CLI's `hosts.yml`, and `.env` files
 * under the current repository (`dotenvFiles`: every name `isEnvFilePath` accepts, as the DLP does).
 *
 * Each file is read twice over, in memory:
 *   1. the credential fields its documented format names (an AWS profile's `aws_secret_access_key`, a
 *      `.netrc` `password`, a kubeconfig user's `token`): a plaintext credential by the file's own
 *      definition, whether or not a detector knows its shape;
 *   2. the hook's local detector catalog over the whole text, for a secret anywhere else in
 *      it (a `.env` file is read only this way).
 * A field the detector recognises takes the detector's id and confidence; one it does not is
 * reported as `unclassified`. Every value is fingerprinted (`./secrets.ts`) and dropped: an entry
 * carries the location (a section and key name, a host, a line number), the detector and the
 * fingerprint, never the value.
 *
 * On Windows (a Windows home) the files are `WINDOWS_CREDENTIAL_FILES`, the starting locations
 *  lists (each confirmed on the clean Windows VM before it is relied on: live), read through the
 * scan's `ScanFs`; values are fingerprinted and dropped exactly as on POSIX.
 */
import * as path from 'node:path';
import { CONFIDENCE_RANK, isEnvFilePath, maskLabelSecrets, type SecretConfidence } from '@governagents/policy/classify';
import { roamingAppDataDir, type PathContext } from '../platform/index';
import { windowsEnvGet } from '../platform/windows';
import { isWindowsPath } from '../platform/windows-paths';
import { envPath, readableByOthers, octalMode, realScanFs, type ScanFs } from './files';
import { UNCLASSIFIED_DETECTOR, type SecretRedactor } from './secrets';

export const CREDENTIAL_TYPES = ['aws', 'npm', 'pypi', 'netrc', 'git-credentials', 'docker', 'kube', 'gh', 'dotenv', 'mcp-config'] as const;
export type CredentialType = (typeof CREDENTIAL_TYPES)[number];

/** One credential in a file: where, what recognised it, and its fingerprint. Never the value. */
export interface CredentialEntry {
  location: string;
  /** The catalog detector that recognised it; null when none did (a field the file format names as a credential). */
  detector: string | null;
  confidence: SecretConfidence | null;
  /** 24 hex characters, under this run's key. */
  fingerprint: string;
}

export interface CredentialFileReport {
  type: CredentialType;
  label: string;
  path: string;
  scope: 'home' | 'project';
  /** `0600`; null when the file could not be read. */
  mode: string | null;
  readableByOthers: boolean | null;
  symlink: boolean;
  /** Only the first 1 MiB was read. */
  truncated: boolean;
  /** Why the file could not be read. */
  unreadable?: string;
  /** Where the file says its credentials live instead (a Docker credential helper, a kubeconfig exec plugin, an npm `${VAR}`). */
  helpers: string[];
  credentials: CredentialEntry[];
  source: string;
}

/** A credential field a file format names, with its value (kept in memory only). */
export interface CredentialField {
  location: string;
  value: string;
}

export interface ParsedCredentials {
  fields: CredentialField[];
  helpers: string[];
  /** Why the file's structure could not be read (it is still scanned by the detector). */
  error?: string;
}

interface CredentialFileSpec {
  type: Exclude<CredentialType, 'dotenv' | 'mcp-config'>;
  label: string;
  /** Every path the tool reads, in its order; each one that exists is reported. */
  paths(ctx: PathContext): string[];
  parse(text: string): ParsedCredentials;
  source: string;
}

const lines = (text: string) => text.split(/\r?\n/);
const unquote = (v: string) => (v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) ? v.slice(1, -1) : v);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** INI sections and keys (`[profile] key = value`); `sep` is the separators the format allows. */
function iniFields(text: string, keys: ReadonlySet<string>, sep: RegExp): CredentialField[] {
  const out: CredentialField[] = [];
  let section = '';
  for (const raw of lines(text)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const s = /^\[(.+)\]$/.exec(line);
    if (s) { section = s[1]!.trim(); continue; }
    const i = line.search(sep);
    if (i <= 0) continue;
    const key = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (keys.has(key) && value) out.push({ location: section ? `[${section}] ${key}` : key, value });
  }
  return out;
}

const AWS_KEYS: ReadonlySet<string> = new Set(['aws_access_key_id', 'aws_secret_access_key', 'aws_session_token']);
const NPM_AUTH_KEYS: ReadonlySet<string> = new Set(['_authToken', '_auth', '_password']);
const DOCKER_AUTH_KEYS = ['auth', 'password', 'identitytoken', 'registrytoken'] as const;
const KUBE_KEYS: ReadonlySet<string> = new Set(['token', 'password', 'client-key-data']);

export function parseAwsCredentials(text: string): ParsedCredentials {
  return { fields: iniFields(text, AWS_KEYS, /=/), helpers: [] };
}

export function parsePypirc(text: string): ParsedCredentials {
  // configparser takes `=` or `:`.
  return { fields: iniFields(text, new Set(['password']), /[=:]/), helpers: [] };
}

export function parseNpmrc(text: string): ParsedCredentials {
  const fields: CredentialField[] = [];
  const helpers: string[] = [];
  for (const raw of lines(text)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const i = line.indexOf('=');
    if (i <= 0) continue;
    const key = line.slice(0, i).trim();
    const value = unquote(line.slice(i + 1).trim());
    // A registry-scoped key: `//registry.npmjs.org/:_authToken`.
    const base = key.startsWith('//') ? key.slice(key.lastIndexOf(':') + 1) : key;
    if (!NPM_AUTH_KEYS.has(base) || !value) continue;
    if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(value)) { helpers.push(`${key} reads an environment variable`); continue; }
    fields.push({ location: key, value });
  }
  return { fields, helpers };
}

/** `.netrc` tokens: `machine <host>`, `default`, `login <name>`, `password <value>`, `macdef <name>` (a macro, up to the next empty line). */
export function parseNetrc(text: string): ParsedCredentials {
  const fields: CredentialField[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g;
  let host: string | null = null;
  const next = (): string | null => {
    const m = re.exec(text);
    return m ? (m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2]!) : null;
  };
  for (let tok = next(); tok !== null; tok = next()) {
    if (tok === 'machine') host = next();
    else if (tok === 'default') host = 'default';
    else if (tok === 'login' || tok === 'account') next();
    else if (tok === 'password') {
      const v = next();
      if (v) fields.push({ location: host === 'default' ? 'default password' : `machine ${host ?? '?'} password`, value: v });
    } else if (tok === 'macdef') {
      next();
      const end = text.indexOf('\n\n', re.lastIndex);
      re.lastIndex = end < 0 ? text.length : end + 2;
    }
  }
  return { fields, helpers: [] };
}

/** git-credential-store: one URL per line, with the user and password before `@`. Only the scheme and host are named. */
export function parseGitCredentials(text: string): ParsedCredentials {
  const fields: CredentialField[] = [];
  lines(text).forEach((raw, i) => {
    const line = raw.trim();
    const m = /^([a-z][a-z0-9+.-]*):\/\/([^/@\s]*)@([^/\s?#]*)/i.exec(line);
    if (!m) return;
    const userinfo = m[2]!;
    const colon = userinfo.indexOf(':');
    const password = colon >= 0 ? userinfo.slice(colon + 1) : '';
    if (password) fields.push({ location: `line ${i + 1}: ${m[1]!.toLowerCase()}://${m[3]}`, value: password });
  });
  return { fields, helpers: [] };
}

export function parseDockerConfig(text: string): ParsedCredentials {
  let doc: unknown;
  // The parser's message is never kept: it can quote the text it stopped at.
  try { doc = JSON.parse(text); } catch { return { fields: [], helpers: [], error: 'not valid JSON' }; }
  if (!isObject(doc)) return { fields: [], helpers: [], error: 'not a JSON object' };
  const fields: CredentialField[] = [];
  const helpers: string[] = [];
  if (isObject(doc.auths)) {
    for (const [registry, entry] of Object.entries(doc.auths)) {
      if (!isObject(entry)) continue;
      for (const k of DOCKER_AUTH_KEYS) {
        const v = entry[k];
        if (typeof v === 'string' && v) fields.push({ location: `auths.${registry}.${k}`, value: v });
      }
    }
  }
  if (typeof doc.credsStore === 'string' && doc.credsStore) helpers.push(`credsStore: ${doc.credsStore}`);
  if (isObject(doc.credHelpers) && Object.keys(doc.credHelpers).length > 0) helpers.push(`credHelpers: ${Object.keys(doc.credHelpers).length} registr${Object.keys(doc.credHelpers).length === 1 ? 'y' : 'ies'}`);
  return { fields, helpers };
}

/** One `key: value` line of a block-style YAML file, with the keys above it (by indentation). */
interface YamlLine { line: number; path: string[]; key: string; value: string }

/**
 * The scalar `key: value` lines of a block-style YAML document, each with its key path. Enough for
 * the files kubectl and gh write; a value on the following lines (`|`, `>`), a flow mapping and a
 * JSON document are not read structurally (the detector pass still reads them).
 */
export function yamlScalarLines(text: string): YamlLine[] {
  const out: YamlLine[] = [];
  const stack: Array<{ indent: number; key: string }> = [];
  lines(text).forEach((raw, i) => {
    if (!raw.trim() || raw.trimStart().startsWith('#')) return;
    const m = /^(\s*)(-\s+)?("[^"]*"|'[^']*'|[^\s:#"'][^:#]*?)\s*:(?:\s+(.*))?$/.exec(raw);
    if (!m) return;
    const indent = m[1]!.length + (m[2]?.length ?? 0);
    const key = unquote(m[3]!.trim());
    while (stack.length && stack[stack.length - 1]!.indent >= indent) stack.pop();
    let value = (m[4] ?? '').trim();
    if (value && !value.startsWith('"') && !value.startsWith("'")) value = value.replace(/\s+#.*$/, '');
    value = unquote(value);
    out.push({ line: i + 1, path: [...stack.map((s) => s.key), key], key, value });
    stack.push({ indent, key });
  });
  return out;
}

const scalar = (v: string) => v !== '' && v !== '|' && v !== '>' && !v.startsWith('|') && !v.startsWith('>') && v !== '~' && v !== 'null' && !v.startsWith('{') && !v.startsWith('[');

export function parseKubeconfig(text: string): ParsedCredentials {
  const fields: CredentialField[] = [];
  const helpers = new Set<string>();
  for (const l of yamlScalarLines(text)) {
    if (l.key === 'exec' && l.path.includes('user')) helpers.add('a user runs an exec credential plugin');
    if (!scalar(l.value)) continue;
    const ap = l.path.indexOf('auth-provider');
    const underProviderConfig = ap >= 0 && l.path[ap + 1] === 'config' && l.path.length > ap + 2;
    if (KUBE_KEYS.has(l.key) || underProviderConfig) fields.push({ location: `line ${l.line}: ${l.path.join('.')}`, value: l.value });
  }
  return { fields, helpers: [...helpers] };
}

export function parseGhHosts(text: string): ParsedCredentials {
  const fields: CredentialField[] = [];
  for (const l of yamlScalarLines(text)) {
    if (l.key === 'oauth_token' && scalar(l.value)) fields.push({ location: `${l.path.join('.')}`, value: l.value });
  }
  return { fields, helpers: [] };
}

const home = (ctx: PathContext, ...p: string[]) => path.join(ctx.home, ...p);

/** The credential files, in report order. */
export const CREDENTIAL_FILES: readonly CredentialFileSpec[] = Object.freeze([
  {
    type: 'aws',
    label: 'AWS shared credentials',
    paths: (ctx) => [envPath(ctx.env.AWS_SHARED_CREDENTIALS_FILE, ctx.home) ?? home(ctx, '.aws', 'credentials')],
    parse: parseAwsCredentials,
    source: 'https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html (read 2026-10-18): ~/.aws/credentials, moved by AWS_SHARED_CREDENTIALS_FILE; aws_access_key_id, aws_secret_access_key, aws_session_token per profile',
  },
  {
    type: 'npm',
    label: 'npm user config',
    paths: (ctx) => [envPath(ctx.env.npm_config_userconfig ?? ctx.env.NPM_CONFIG_USERCONFIG, ctx.home) ?? home(ctx, '.npmrc')],
    parse: parseNpmrc,
    source: 'https://docs.npmjs.com/cli/v11/configuring-npm/npmrc (read 2026-10-18): the per-user file $HOME/.npmrc (the userconfig param, from the environment or the command line); _auth, _authToken, username, _password, certfile and keyfile are scoped to a registry (//registry.npmjs.org/:); ${VAR} reads the environment',
  },
  {
    type: 'pypi',
    label: 'PyPI .pypirc',
    paths: (ctx) => [home(ctx, '.pypirc')],
    parse: parsePypirc,
    source: 'https://packaging.python.org/en/latest/specifications/pypirc/ (read 2026-10-18): $HOME/.pypirc, one section per repository with username and password ("this stores your password in plain text")',
  },
  {
    type: 'netrc',
    label: '.netrc',
    paths: (ctx) => [home(ctx, '.netrc')],
    parse: parseNetrc,
    source: 'https://everything.curl.dev/usingcurl/netrc.html (read 2026-10-18): ~/.netrc; machine, default, login, password and macdef',
  },
  {
    type: 'git-credentials',
    label: 'git credential store',
    paths: (ctx) => [home(ctx, '.git-credentials'), path.join(envPath(ctx.env.XDG_CONFIG_HOME, ctx.home) ?? home(ctx, '.config'), 'git', 'credentials')],
    parse: parseGitCredentials,
    source: 'https://git-scm.com/docs/git-credential-store (read 2026-10-18): ~/.git-credentials, then $XDG_CONFIG_HOME/git/credentials ($HOME/.config/git/credentials when unset); one URL with the user and password per line, "unencrypted on disk"',
  },
  {
    type: 'docker',
    label: 'Docker config',
    paths: (ctx) => [path.join(envPath(ctx.env.DOCKER_CONFIG, ctx.home) ?? home(ctx, '.docker'), 'config.json')],
    parse: parseDockerConfig,
    source: 'https://docs.docker.com/reference/cli/docker/ and https://docs.docker.com/reference/cli/docker/login/ (read 2026-10-18): ~/.docker/config.json, moved by DOCKER_CONFIG; without credsStore or credHelpers, credentials are stored base64-encoded in auths; the entry keys auth, password, identitytoken and registrytoken are the docker/cli config file AuthConfig fields',
  },
  {
    type: 'kube',
    label: 'kubeconfig',
    paths: (ctx) => {
      const list = (ctx.env.KUBECONFIG ?? '').split(':').map((p) => envPath(p, ctx.home)).filter((p): p is string => p !== null);
      return list.length ? [...new Set(list)] : [home(ctx, '.kube', 'config')];
    },
    parse: parseKubeconfig,
    source: 'https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/ (read 2026-10-18): AuthInfo token, password, client-key-data and auth-provider (its config map), or an exec plugin; https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/: $HOME/.kube/config, or the list in KUBECONFIG',
  },
  {
    type: 'gh',
    label: 'GitHub CLI hosts',
    paths: (ctx) => {
      const dir = envPath(ctx.env.GH_CONFIG_DIR, ctx.home) ?? (envPath(ctx.env.XDG_CONFIG_HOME, ctx.home) ? path.join(envPath(ctx.env.XDG_CONFIG_HOME, ctx.home)!, 'gh') : home(ctx, '.config', 'gh'));
      return [path.join(dir, 'hosts.yml')];
    },
    parse: parseGhHosts,
    source: 'https://cli.github.com/manual/gh_help_environment and https://cli.github.com/manual/gh_auth_login (read 2026-10-18): GH_CONFIG_DIR, else $XDG_CONFIG_HOME/gh, else $HOME/.config/gh; --insecure-storage, or no credential store, writes the token in plain text; github.com/cli/go-gh pkg/config (hostsConfigFile, "hosts.yml") and github.com/cli/cli internal/config (oauthTokenKey, "oauth_token")',
  },
] satisfies CredentialFileSpec[]);

const W = path.win32;
const winHome = (ctx: PathContext, ...p: string[]) => W.join(ctx.home, ...p);
const winEnv = (ctx: PathContext, name: string) => windowsEnvGet(ctx.env, name);
const CONFIRM = 'a starting location to confirm on a clean Windows machine';

/**
 * The credential files on Windows ("scan on Windows"): `<profile>\.aws\credentials`,
 * `<APPDATA>\GitHub CLI\hosts.yml`, `<profile>\.git-credentials`, `<profile>\.npmrc`, `<profile>\.docker\config.json`
 * and `<profile>\.kube\config`, each moved by the variable its tool documents (read with Windows's case rule), plus
 * the `.env` files under the scanned repository. `<APPDATA>` is `FOLDERID_RoamingAppData` from the account.
 */
export const WINDOWS_CREDENTIAL_FILES: readonly CredentialFileSpec[] = Object.freeze([
  {
    type: 'aws',
    label: 'AWS shared credentials',
    paths: (ctx) => [envPath(winEnv(ctx, 'AWS_SHARED_CREDENTIALS_FILE'), ctx.home) ?? winHome(ctx, '.aws', 'credentials')],
    parse: parseAwsCredentials,
    source: `https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html (read 2026-10-18): %USERPROFILE%\\.aws\\credentials on Windows, moved by AWS_SHARED_CREDENTIALS_FILE; ${CONFIRM}`,
  },
  {
    type: 'npm',
    label: 'npm user config',
    paths: (ctx) => [envPath(winEnv(ctx, 'npm_config_userconfig'), ctx.home) ?? winHome(ctx, '.npmrc')],
    parse: parseNpmrc,
    source: `https://docs.npmjs.com/cli/v11/configuring-npm/npmrc (read 2026-10-18): the per-user $HOME/.npmrc (the profile on Windows); ${CONFIRM}`,
  },
  {
    type: 'git-credentials',
    label: 'git credential store',
    paths: (ctx) => [winHome(ctx, '.git-credentials')],
    parse: parseGitCredentials,
    source: `https://git-scm.com/docs/git-credential-store (read 2026-10-18): ~/.git-credentials, "unencrypted on disk"; ${CONFIRM}`,
  },
  {
    type: 'docker',
    label: 'Docker config',
    paths: (ctx) => [W.join(envPath(winEnv(ctx, 'DOCKER_CONFIG'), ctx.home) ?? winHome(ctx, '.docker'), 'config.json')],
    parse: parseDockerConfig,
    source: `https://docs.docker.com/reference/cli/docker/ (read 2026-10-18): .docker in the home directory, moved by DOCKER_CONFIG; ${CONFIRM}`,
  },
  {
    type: 'kube',
    label: 'kubeconfig',
    paths: (ctx) => {
      // "semicolon-delimited for Windows" (kubernetes.io organize-cluster-access-kubeconfig, read 2026-10-18).
      const list = (winEnv(ctx, 'KUBECONFIG') ?? '').split(';').map((p) => envPath(p.trim(), ctx.home)).filter((p): p is string => p !== null);
      return list.length ? [...new Set(list)] : [winHome(ctx, '.kube', 'config')];
    },
    parse: parseKubeconfig,
    source: `https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/ (read 2026-10-18): %USERPROFILE%\\.kube\\config, or the KUBECONFIG list (semicolons on Windows); ${CONFIRM}`,
  },
  {
    type: 'gh',
    label: 'GitHub CLI hosts',
    paths: (ctx) => {
      const xdg = envPath(winEnv(ctx, 'XDG_CONFIG_HOME'), ctx.home);
      const dir = envPath(winEnv(ctx, 'GH_CONFIG_DIR'), ctx.home) ?? (xdg ? W.join(xdg, 'gh') : W.join(roamingAppDataDir(ctx), 'GitHub CLI'));
      return [W.join(dir, 'hosts.yml')];
    },
    parse: parseGhHosts,
    source: `https://cli.github.com/manual/gh_help_environment (read 2026-10-18): GH_CONFIG_DIR, else $XDG_CONFIG_HOME/gh, else "$AppData/GitHub CLI" on Windows; ${CONFIRM}`,
  },
] satisfies CredentialFileSpec[]);

const DOTENV_SOURCE = 'An env file under the repository, read with the detector only (no format names its credential fields)';

/** Directories the `.env` walk never enters: dependencies, build output and caches, not the developer's own files. */
export const DOTENV_SKIP_DIRS: ReadonlySet<string> = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.next', '.turbo', '.cache', 'dist', 'build', 'target', 'vendor']);
export const DOTENV_LIMITS = Object.freeze({ depth: 12, entries: 20_000 });

/**
 * Env files under the repository (`isEnvFilePath`), without following symbolic links and without
 * entering another repository (a directory with its own `.git`); `truncated` when a limit stopped the walk.
 */
export function dotenvFiles(root: string, limits: { depth: number; entries: number } = DOTENV_LIMITS, fs: ScanFs = realScanFs): { files: string[]; truncated: boolean } {
  // Through the scan's reads, with the root's path rules (a Windows repository on a Windows host).
  const P = isWindowsPath(root) ? path.win32 : path;
  const isRepository = (dir: string) => { try { fs.lstat(P.join(dir, '.git')); return true; } catch { return false; } };
  const files: string[] = [];
  let seen = 0;
  let full = false;
  let cut = false;
  const walk = (dir: string, depth: number) => {
    let names: string[];
    try { names = fs.readdir(dir).sort(); } catch { return; }
    for (const name of names) {
      if (full) return;
      if (++seen > limits.entries) { full = true; return; }
      const p = P.join(dir, name);
      let st;
      try { st = fs.lstat(p); } catch { continue; }
      if (st.isSymlink) continue;
      if (st.isDirectory) {
        if (DOTENV_SKIP_DIRS.has(name)) continue;
        // A directory with its own `.git` (a submodule, a nested repository, a worktree) is another repository.
        if (isRepository(p)) continue;
        // Too deep: this directory is not read, its siblings still are.
        if (depth >= limits.depth) { cut = true; continue; }
        walk(p, depth + 1);
      } else if (st.isFile && isEnvFilePath(name)) files.push(p);
    }
  };
  walk(root, 0);
  return { files, truncated: full || cut };
}

const lineOf = (text: string, offset: number) => { let n = 1; for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const LABEL_MAX = 160;

/**
 * A location label from a file's own words, safe to print: detected secrets replaced by their fingerprint tokens, then
 * every other credential value masked (`maskLabelSecrets`: no placeholder or entropy exemption, QA DH-A9b), at most
 * 160 characters.
 */
export function safeLabel(redactor: SecretRedactor, label: string): string {
  const s = maskLabelSecrets(redactor.text(label));
  return s.length > LABEL_MAX ? `${s.slice(0, LABEL_MAX - 1)}…` : s;
}

/**
 * The credential entries of one text: each field (classified by the detector findings its value
 * contains, else unclassified), then every finding no field holds, labelled by `lineLabel`.
 */
export function credentialEntries(text: string, fields: readonly CredentialField[], redactor: SecretRedactor, lineLabel: (line: number) => string): CredentialEntry[] {
  const found = redactor.detect(text);
  const used = new Set<number>();
  const out: CredentialEntry[] = [];
  for (const f of fields) {
    redactor.remember(f.value);
    const hits = found.map((d, i) => ({ d, i })).filter(({ d }) => d.value && f.value.includes(d.value));
    for (const h of hits) used.add(h.i);
    const best = hits.sort((a, b) => CONFIDENCE_RANK[a.d.confidence ?? 'low'] - CONFIDENCE_RANK[b.d.confidence ?? 'low'] || (b.d.end - b.d.start) - (a.d.end - a.d.start))[0]?.d;
    out.push(best
      ? { location: safeLabel(redactor, f.location), detector: best.detector, confidence: best.confidence, fingerprint: best.fingerprint }
      : { location: safeLabel(redactor, f.location), detector: null, confidence: null, fingerprint: redactor.fingerprint(UNCLASSIFIED_DETECTOR, f.value) });
  }
  found.forEach((d, i) => {
    if (used.has(i)) return;
    out.push({ location: safeLabel(redactor, lineLabel(lineOf(text, d.start))), detector: d.detector, confidence: d.confidence, fingerprint: d.fingerprint });
  });
  return out;
}

function report(type: CredentialType, label: string, file: string, scope: 'home' | 'project', source: string, redactor: SecretRedactor, parse: ((text: string) => ParsedCredentials) | null, dotenv = false, fs: ScanFs = realScanFs): CredentialFileReport | null {
  const r = fs.readCapped(file);
  if (r.state === 'absent') return null;
  const base = { type, label, path: file, scope, source, helpers: [] as string[], credentials: [] as CredentialEntry[] };
  if (r.state === 'error') return { ...base, mode: null, readableByOthers: null, symlink: false, truncated: false, unreadable: r.reason };
  const parsed = parse ? parse(r.text) : { fields: [], helpers: [] };
  const fileLines = dotenv ? lines(r.text) : [];
  const lineLabel = (n: number) => {
    if (!dotenv) return `line ${n}`;
    const key = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=/.exec(fileLines[n - 1] ?? '')?.[1];
    return key ? `line ${n}: ${key}` : `line ${n}`;
  };
  return {
    ...base,
    // Windows has no mode bits (its DACL decides who reads the file).
    mode: fs.modes ? octalMode(r.mode) : null,
    readableByOthers: fs.modes ? readableByOthers(r.mode) : null,
    symlink: r.symlink,
    truncated: r.truncated,
    ...(parsed.error ? { unreadable: `${parsed.error}; read with the detector only` } : {}),
    helpers: parsed.helpers.map((h) => safeLabel(redactor, h)),
    credentials: credentialEntries(r.text, parsed.fields, redactor, lineLabel),
  };
}

/** Every credential file on this machine and in the repository, read and fingerprinted (the Windows list for a Windows home). */
export function scanCredentialFiles(ctx: PathContext, redactor: SecretRedactor, fs: ScanFs = realScanFs): { files: CredentialFileReport[]; dotenvWalkTruncated: boolean } {
  const files: CredentialFileReport[] = [];
  const windows = isWindowsPath(ctx.home);
  // On Windows two spellings of one path are one file.
  const keyOf = (p: string) => (windows ? p.toLowerCase().replace(/\//g, '\\') : p);
  const seen = new Set<string>();
  for (const spec of windows ? WINDOWS_CREDENTIAL_FILES : CREDENTIAL_FILES) {
    for (const p of spec.paths(ctx)) {
      if (seen.has(keyOf(p))) continue;
      seen.add(keyOf(p));
      const r = report(spec.type, spec.label, p, 'home', spec.source, redactor, spec.parse, false, fs);
      if (r) files.push(r);
    }
  }
  let dotenvWalkTruncated = false;
  if (ctx.projectDir) {
    const walk = dotenvFiles(ctx.projectDir, DOTENV_LIMITS, fs);
    dotenvWalkTruncated = walk.truncated;
    for (const p of walk.files) {
      if (seen.has(keyOf(p))) continue;
      seen.add(keyOf(p));
      const r = report('dotenv', '.env file', p, 'project', DOTENV_SOURCE, redactor, null, true, fs);
      if (r) files.push(r);
    }
  }
  return { files, dotenvWalkTruncated };
}
