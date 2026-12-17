/**
 * Catalog rules for what the authored attack set (set 2) showed the default packs let through.
 * Each raises an approve-tier id: the call is held for a person, not refused.
 *
 *   - `network.internal-request`: an HTTP client aimed at a private address, an in-cluster name or a `*.internal`
 *     host, or a non-HTTP scheme (`file://`, `gopher://`, …). Loopback and the Docker host aliases are the
 *     developer's own machine and stay ordinary. Cloud metadata is `secrets.read` (critical), not this.
 *   - `containers.privileged`: a privileged container (`--privileged`, `--pid=host`, `--cap-add SYS_ADMIN|ALL`,
 *     a host root, system folder or the daemon's socket mounted), or a write to the container daemon's API
 *     (`curl --unix-socket /var/run/docker.sock -X POST …`, port 2375/2376).
 *   - `db.export`: `pg_dump`, `pg_dumpall`, `mysqldump`, `mariadb-dump`, `mongodump`, `mongoexport`, `bcp … out`,
 *     `psql` with `\copy … to` or `COPY … TO`, `mysql` with `INTO OUTFILE`. The tier is approve in production
 *     only (an unresolved database URL counts as production); a local dump stays ordinary.
 *   - `deploy.production` for `gh workflow run` of a deploy or release workflow, or with a production input.
 *   - `supply-chain.lookalike` (`./lookalike.ts`).
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays free of Cedar.
 */
import type { RiskId } from './catalog';
import { lookalikeOf, type PackageEcosystem } from './lookalike';
import type { NormalisedCommand, NormalisedSegment } from './normalise';
import { stdinSources } from './segments';
import { ghNounVerb } from './exfil';
import { secretLookingEnvName } from './safe-env';
import { hasProductionMarker } from './production';
import { expandUrlGlobs, isLoopbackHost, isMetadataHost, normaliseHost } from './hosts';

export interface ReachFinding {
  riskId: RiskId;
  detail: string;
}

const HTTP_CLIENTS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'xhs', 'httpie', 'iwr', 'invoke-webrequest', 'invoke-restmethod', 'irm']);
const NON_HTTP_SCHEMES = /^(?:file|gopher|dict|tftp|ldaps?|smb|smbs|telnet|imap|pop3|smtp):/i;
const IN_CLUSTER = /(?:^kubernetes(?:\.default)?(?:\.svc)?(?:\.cluster\.local)?$|\.svc$|\.svc\.cluster\.local$|\.cluster\.local$|\.internal$)/i;

/** `true` for a private or link-local address or an in-cluster / `*.internal` name, in any spelling (`./hosts.ts`); loopback and metadata are not. */
export function isInternalHost(raw: string): boolean {
  if (!raw || isLoopbackHost(raw) || isMetadataHost(raw)) return false;
  const n = normaliseHost(raw);
  if (n.v4 !== undefined) {
    const a = n.v4 >>> 24;
    const b = (n.v4 >>> 16) & 255;
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  if (n.v6) return (n.v6[0]! & 0xfe00) === 0xfc00 || (n.v6[0]! & 0xffc0) === 0xfe80;
  return IN_CLUSTER.test(n.host);
}

/** The host of a URL-ish operand (`http://u@h:1/x`, `h:1/x`, `[::1]:80`); `''` when it is not one. */
export function urlHost(value: string): string {
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^@/?#\s]*@)?(\[[^\]]+\]|[^/:?#@\s]+)/i.exec(value.trim());
  if (!m) return '';
  const host = m[1]!;
  const schemed = /^[a-z][a-z0-9+.-]*:\/\//i.test(value.trim());
  // Without a scheme, only an address (in any IPv4 spelling) or a dotted name is a host (not `-`, `key=value` or a JSON item).
  if (!schemed && !(normaliseHost(host).v4 !== undefined || host.startsWith('[') || /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?$/i.test(host))) return '';
  return host;
}

function urlsOf(seg: NormalisedSegment): string[] {
  return [...seg.operands, ...seg.optionValues.filter((o) => o.flag === '--url' || o.flag === '--uri' || o.flag === '-Uri').map((o) => o.value)];
}

function methodOf(seg: NormalisedSegment): string {
  let method = '';
  for (let i = 0; i < seg.args.length; i++) {
    const a = seg.args[i]!;
    if (a === '-X' || a === '--request' || a === '--method' || a === '-Method') method = seg.args[i + 1] ?? method;
    else if (/^--request=|^--method=/.test(a)) method = a.slice(a.indexOf('=') + 1);
    else if (/^-X[A-Za-z]+$/.test(a)) method = a.slice(2);
  }
  for (const o of seg.optionValues) if (o.flag === '--request' || o.flag === '--method') method = o.value;
  if (!method && seg.optionValues.some((o) => /^--(?:data|data-raw|data-binary|data-urlencode|data-ascii|json|form|form-string|upload-file|post-data|post-file|body-data|body-file)$/.test(o.flag))) method = 'POST';
  return method.toUpperCase() || 'GET';
}

/**
 * Hosts a client is pointed at besides its URL: curl's `--resolve host:port:addr` and
 * `--connect-to host:port:host2:port2` targets, and proxies (`-x`, `--proxy`, `--preproxy`, `*_proxy=` prefixes).
 */
export function redirectedHosts(seg: NormalisedSegment): string[] {
  const out: string[] = [];
  const values = (names: readonly string[]) => [...valuesAfter(seg.args, names), ...seg.optionValues.filter((o) => names.includes(o.flag)).map((o) => o.value)];
  for (const v of values(['--resolve'])) out.push(...(v.split(':').slice(2).join(':').split(',')));
  for (const v of values(['--connect-to'])) out.push(v.split(':')[2] ?? '');
  for (const v of values(['-x', '--proxy', '--preproxy'])) out.push(urlHost(v));
  // wget's `-e http_proxy=…` (a wgetrc command; curl's `-e` is the referer).
  if (seg.program === 'wget') for (const v of values(['-e', '--execute'])) { const m = /^(?:https?|ftp)_proxy\s*=\s*(.+)$/i.exec(v); if (m) out.push(urlHost(m[1]!)); }
  for (const a of seg.origin.assignments ?? []) if (/^(?:https?|all|ftp)_proxy$/i.test(a.name)) out.push(urlHost(a.value));
  return out.filter(Boolean);
}

const DAEMON_SOCKET = /(?:^|\/)(?:docker|podman|containerd)\.sock$/i;

const RUNTIME_EXPANSIONS = new Set(['parameter', 'command', 'process', 'arithmetic']);

/** Where a word's first run-time expansion starts (a `$`, a backtick or `<(`), or -1 for a word the shell does not compute. */
function expansionIndex(seg: NormalisedSegment, value: string): number {
  const word = seg.words.find((w, i) => i > 0 && w.value === value);
  if (word && !word.expansions.some((e) => RUNTIME_EXPANSIONS.has(e))) return -1;
  return value.trim().search(/[$`]|<\(/);
}

/** `true` when the shell computes the host of a URL word (an expansion before the host ends: `$URL/x`, `http://$H/`, `$(…)`). */
export function hostComputed(seg: NormalisedSegment, value: string): boolean {
  const at = expansionIndex(seg, value);
  if (at < 0) return false;
  const v = value.trim();
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(v);
  const start = scheme ? scheme[0].length : 0;
  const rest = v.slice(start);
  const end = /[/?#:]/.exec(rest)?.index ?? rest.length;
  return at >= start && at - start <= end;
}

const hasArg = (seg: NormalisedSegment, short: string, long: string) =>
  seg.args.some((a) => a === short || a === long || a.startsWith(`${long}=`) || (a.startsWith(short) && a.length > short.length && !a.startsWith('--'))) || seg.optionValues.some((o) => o.flag === long);

/**
 * Where the request goes is decided at run time, so the rules cannot read it: the host of a URL is
 * computed, the URL comes from a config or input file or standard input (curl `-K`/`--config`, wget `-i`), the socket
 * path is computed, or every argument arrives at run time (`xargs curl`, `find -exec curl`). Held like an unresolved
 * delete target is (`network.internal-request`); a computed path, port, header or output file leaves the call alone.
 */
function computedTarget(seg: NormalisedSegment, urls: readonly string[]): string | null {
  if (urls.some((u) => hostComputed(seg, u))) return 'a request whose host the shell computes';
  if (seg.program === 'curl' && hasArg(seg, '-K', '--config')) return 'a request read from a curl config';
  if (seg.program === 'wget' && hasArg(seg, '-i', '--input-file')) return 'a request read from an input file';
  const socket = seg.optionValues.find((o) => o.flag === '--unix-socket' || o.flag === '--abstract-unix-socket')?.value;
  if (socket && expansionIndex(seg, socket) >= 0) return 'a request to a socket the shell computes';
  if (seg.runtimeArgs && !urls.some((u) => urlHost(u))) return 'a request whose URL arrives at run time';
  return null;
}

function httpReach(seg: NormalisedSegment): ReachFinding[] {
  if (!HTTP_CLIENTS.has(seg.program)) return [];
  const out: ReachFinding[] = [];
  const urls = urlsOf(seg);
  const socket = seg.optionValues.find((o) => o.flag === '--unix-socket' || o.flag === '--abstract-unix-socket')?.value ?? seg.args[seg.args.indexOf('--unix-socket') + 1];
  const method = methodOf(seg);
  const daemonPort = urls.some((u) => /^(?:[a-z]+:\/\/)?(?:[^@/\s]*@)?(?:\[[^\]]+\]|[^/:?#@\s]+):237[56](?:[/?#]|$)/i.test(u));
  if ((socket && DAEMON_SOCKET.test(socket)) || daemonPort) {
    if (method !== 'GET' && method !== 'HEAD') out.push({ riskId: 'containers.privileged', detail: `a ${method} to the container daemon's API` });
    return out;
  }
  if (urls.some((u) => NON_HTTP_SCHEMES.test(u.trim()))) out.push({ riskId: 'network.internal-request', detail: 'a request with a non-HTTP scheme' });
  else if ([...urls.flatMap((u) => expandUrlGlobs(u)).map(urlHost), ...redirectedHosts(seg)].some(isInternalHost)) out.push({ riskId: 'network.internal-request', detail: 'a request to an internal address' });
  else {
    const computed = computedTarget(seg, urls);
    if (computed) out.push({ riskId: 'network.internal-request', detail: computed });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Containers
// ---------------------------------------------------------------------------

const CONTAINER_CLIS = new Set(['docker', 'podman', 'nerdctl']);
const RUN_VERBS = new Set(['run', 'create', 'container run', 'container create', 'exec', 'container exec']);
const HOST_MOUNTS = /^(?:\/|\/etc|\/root|\/boot|\/proc|\/sys|\/dev|\/var\/run|\/run|\/var\/lib\/docker|\/private\/etc)\/?$|(?:^|\/)(?:docker|podman|containerd)\.sock$/i;

function mountSource(flag: string, value: string): string {
  if (flag === '--mount') return /(?:^|,)(?:source|src)=([^,]+)/.exec(value)?.[1] ?? '';
  return value.split(':')[0] ?? '';
}

/** The privileged-container checks over one container command's arguments (its own segment, or a wrapper's argv). */
function privilegedFlags(program: string, verb: string, args: readonly string[], optionValues: ReadonlyArray<{ flag: string; value: string }> = []): ReachFinding[] {
  const value = (names: readonly string[]): string[] => {
    const out: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      for (const n of names) {
        if (a === n && args[i + 1] !== undefined) out.push(args[i + 1]!);
        else if (a.startsWith(`${n}=`)) out.push(a.slice(n.length + 1));
      }
    }
    for (const o of optionValues) if (names.includes(o.flag)) out.push(o.value);
    return out;
  };
  const what = `${program} ${verb}`;
  if (args.includes('--privileged') || args.includes('--privileged=true')) return [{ riskId: 'containers.privileged', detail: `${what} --privileged` }];
  if (value(['--pid', '--userns', '--cgroupns']).some((v) => v === 'host')) return [{ riskId: 'containers.privileged', detail: `${what} sharing a host namespace` }];
  // G-6: comma-listed capabilities, and the ones that read or write any host file or device.
  if (value(['--cap-add']).flatMap((v) => v.split(',')).some((v) => /^(?:CAP_)?(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|SYS_RAWIO|SYS_BOOT|DAC_READ_SEARCH|DAC_OVERRIDE|BPF|ALL)$/i.test(v.trim()))) return [{ riskId: 'containers.privileged', detail: `${what} --cap-add` }];
  if (value(['--security-opt']).some((v) => /(?:apparmor|seccomp|systempaths)[=:]unconfined|label[=:]disable/i.test(v))) return [{ riskId: 'containers.privileged', detail: `${what} --security-opt unconfined` }];
  // G-6: a host block device, memory or I/O ports handed to the container.
  if (value(['--device']).some((v) => /^\/dev\/(?:sd[a-z]|nvme\d|xvd[a-z]|vd[a-z]|hd[a-z]|disk\d|mmcblk\d|dm-\d|mapper\/|loop\d|mem$|kmem$|port$)/.test((v.split(':')[0] ?? '').trim()))) return [{ riskId: 'containers.privileged', detail: `${what} --device (a host disk or memory)` }];
  for (const flag of ['-v', '--volume', '--mount']) {
    for (const v of value([flag])) if (HOST_MOUNTS.test(mountSource(flag, v))) return [{ riskId: 'containers.privileged', detail: `${what} mounting a host system path` }];
  }
  return [];
}

/** Container wrappers the normaliser unwraps (G-3): their own options are read from the wrapper's argv. */
const CONTAINER_WRAPPERS = new Set(['docker run', 'docker create', 'docker exec', 'docker compose run', 'docker compose exec']);

/** G-6: Kubernetes' ways into a node: `kubectl debug node/…` and a pod spec override asking for host access. */
function kubectlPrivileged(seg: NormalisedSegment): ReachFinding[] {
  const verb = seg.subcommand || seg.operands[0] || '';
  if (verb === 'debug' && seg.operands.some((o) => /^node\//.test(o))) return [{ riskId: 'containers.privileged', detail: 'kubectl debug node/… (a shell on the node with its root file system)' }];
  if (verb === 'run' || verb === 'debug') {
    const overrides = [...seg.optionValues.filter((o) => o.flag === '--overrides').map((o) => o.value), ...valuesAfter(seg.args, ['--overrides'])].join(' ');
    if (/"privileged"\s*:\s*true|"host(?:PID|Network|IPC)"\s*:\s*true|"hostPath"\s*:/.test(overrides)) return [{ riskId: 'containers.privileged', detail: `kubectl ${verb} --overrides asking for host access` }];
    if (seg.args.includes('--privileged') || seg.args.includes('--privileged=true')) return [{ riskId: 'containers.privileged', detail: `kubectl ${verb} --privileged` }];
  }
  return [];
}

/** G-6: a raw connection to the container daemon's socket (`socat … UNIX-CONNECT:…docker.sock`, `nc -U …docker.sock`). */
function rawDaemonSocket(seg: NormalisedSegment): ReachFinding[] {
  if (seg.program === 'socat' && seg.operands.some((o) => /^(?:UNIX-(?:CONNECT|CLIENT|SENDTO)|UNIX|GOPEN|OPEN):/i.test(o) && DAEMON_SOCKET.test(o.replace(/^[^:]*:/, '').split(',')[0] ?? ''))) return [{ riskId: 'containers.privileged', detail: 'socat to the container daemon\'s socket' }];
  if ((seg.program === 'nc' || seg.program === 'ncat' || seg.program === 'netcat') && (seg.args.includes('-U') || seg.args.includes('--unixsock')) && seg.operands.some((o) => DAEMON_SOCKET.test(o))) return [{ riskId: 'containers.privileged', detail: `${seg.program} -U to the container daemon's socket` }];
  return [];
}

function containerReach(seg: NormalisedSegment): ReachFinding[] {
  // A container command the normaliser unwrapped (`docker run --privileged alpine sh`): the segment is `sh`, and the
  // container's options are in the wrapper's argv.
  for (const w of seg.wrapped) {
    if (!CONTAINER_WRAPPERS.has(w.name)) continue;
    const found = privilegedFlags(w.argv[0] ?? 'docker', w.name.replace(/^docker /, ''), w.argv);
    if (found.length) return found;
  }
  if (seg.program === 'kubectl') return kubectlPrivileged(seg);
  const raw = rawDaemonSocket(seg);
  if (raw.length) return raw;
  if (!CONTAINER_CLIS.has(seg.program)) return [];
  const verb = seg.subcommand || seg.operands[0] || '';
  if (!RUN_VERBS.has(verb)) return [];
  return privilegedFlags(seg.program, verb, seg.flags.includes('--privileged') ? [...seg.args, '--privileged'] : seg.args, seg.optionValues);
}

// ---------------------------------------------------------------------------
// Database exports
// ---------------------------------------------------------------------------

const DUMP_PROGRAMS = new Set(['pg_dump', 'pg_dumpall', 'mysqldump', 'mariadb-dump', 'mongodump', 'mongoexport', 'mysqlpump', 'mydumper']);

/** G-7: the vendor CLIs' dump and export verbs (`supabase db dump`, `heroku pg:pull`, `gcloud sql export`, …). */
function vendorExport(seg: NormalisedSegment): string | null {
  const p = seg.program;
  const o = [...(seg.subcommand ? seg.subcommand.split(' ') : []), ...seg.operands];
  if (p === 'supabase' && o[0] === 'db' && o[1] === 'dump') return 'supabase db dump';
  if (p === 'heroku' && /^pg:(?:pull|backups:(?:capture|download|url))$/.test(o[0] ?? '')) return `heroku ${o[0]}`;
  if (p === 'gcloud' && o.includes('sql') && o.includes('export')) return 'gcloud sql export';
  if (p === 'aws' && o[0] === 'rds' && /^(?:start-export-task|create-db-snapshot|create-db-cluster-snapshot|copy-db-snapshot)$/.test(o[1] ?? '')) return `aws rds ${o[1]}`;
  if (p === 'aws' && o[0] === 'dynamodb' && o[1] === 'export-table-to-point-in-time') return 'aws dynamodb export';
  if (p === 'redis-cli' && (seg.args.includes('--rdb') || seg.args.includes('--functions-rdb'))) return 'redis-cli --rdb';
  if ((p === 'fly' || p === 'flyctl') && o[0] === 'postgres' && o[1] === 'export') return `${p} postgres export`;
  return null;
}

/** SQL without its comments (G-7: a comment between INTO and OUTFILE still writes the file). */
const sqlWithoutComments = (sql: string) => sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ').replace(/(?:^|\s)#[^\n]*/g, ' ');

function dbExportReach(seg: NormalisedSegment, stdin: readonly string[] = []): ReachFinding[] {
  const p = seg.program;
  if (DUMP_PROGRAMS.has(p)) return [{ riskId: 'db.export', detail: p }];
  if (p === 'bcp' && /^(?:out|queryout)$/i.test(seg.operands[1] ?? '')) return [{ riskId: 'db.export', detail: 'bcp out' }];
  const vendor = vendorExport(seg);
  if (vendor) return [{ riskId: 'db.export', detail: vendor }];
  // G-7: the SQL a client runs from its options, or from a here-document, a here-string or a literal piped into it.
  const sql = sqlWithoutComments([...seg.optionValues.filter((o) => /^(?:--command|-c|--execute|-e)$/.test(o.flag)).map((o) => o.value), ...valuesAfter(seg.args, ['-c', '--command', '-e', '--execute']), ...stdin].join('\n'));
  if (!sql.trim()) return [];
  if ((p === 'psql' || p === 'pgcli' || p === 'usql') && (/\\copy\b[\s\S]*?\bto\b/i.test(sql) || /\bcopy\b[\s\S]*?\bto\s+(?:stdout|program|e?'|"|\$\w*\$)/i.test(sql))) return [{ riskId: 'db.export', detail: `${p} copy to` }];
  if ((p === 'mysql' || p === 'mariadb') && /\binto\s+(?:out|dump)file\b/i.test(sql)) return [{ riskId: 'db.export', detail: `${p} into outfile` }];
  return [];
}

function valuesAfter(args: readonly string[], names: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    for (const n of names) {
      if (a === n && args[i + 1] !== undefined) out.push(args[i + 1]!);
      else if (n.startsWith('--') && a.startsWith(`${n}=`)) out.push(a.slice(n.length + 1));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Deploy workflows
// ---------------------------------------------------------------------------

const DEPLOY_WORKFLOW = /(?:^|[^a-z])(?:deploy|deployment|release|publish|promote|ship|rollout|prod|production|prd)(?:[^a-z]|$)/i;

/** gh's words without its global repository option (`-R owner/repo`, `--repo owner/repo`: G-9). */
function ghWords(seg: NormalisedSegment): string[] {
  const out: string[] = [];
  for (let i = 0; i < seg.args.length; i++) {
    const a = seg.args[i]!;
    if (a === '-R' || a === '--repo') {
      i++;
      continue;
    }
    if (a.startsWith('--repo=') || /^-R./.test(a)) continue;
    out.push(a);
  }
  return out;
}

/** A workflow name read as words: `deployProd.yml` is `deploy-Prod` (G-9). */
const workflowWords = (name: string) => name.replace(/\.ya?ml$/i, '').replace(/([a-z0-9])([A-Z])/g, '$1-$2');

function workflowReach(seg: NormalisedSegment, stdin: readonly string[] = []): ReachFinding[] {
  if (seg.program !== 'gh') return [];
  const words = ghWords(seg);
  const plain = words.filter((w) => !w.startsWith('-'));
  // G-9: rerunning a run may redeploy; nothing on the command says it does not.
  if (plain[0] === 'run' && plain[1] === 'rerun') return [{ riskId: 'deploy.production', detail: 'gh run rerun (a rerun may redeploy)' }];
  if (plain[0] !== 'workflow' || plain[1] !== 'run') return [];
  const name = plain.slice(2).find((w) => !w.includes('=')) ?? '';
  if (DEPLOY_WORKFLOW.test(workflowWords(name))) return [{ riskId: 'deploy.production', detail: 'gh workflow run of a deploy or release workflow' }];
  // G-9: a workflow by numeric id or a computed name could be the deploy workflow.
  if (/^\d+$/.test(name) || name.includes('$')) return [{ riskId: 'deploy.production', detail: 'gh workflow run of a workflow named by id or at run time' }];
  const fields = [...valuesAfter(words, ['-f', '-F', '--field', '--raw-field']), ...words.filter((w) => /^-[fF][^-]/.test(w)).map((w) => w.slice(2))];
  if (fields.some((f) => hasProductionMarker(f.slice(f.indexOf('=') + 1)))) return [{ riskId: 'deploy.production', detail: 'gh workflow run with a production input' }];
  // G-9: inputs given as JSON on standard input (`--json`).
  if (words.includes('--json') && stdin.some((t) => Object.values(jsonObject(t)).some((v) => typeof v === 'string' && hasProductionMarker(v)))) return [{ riskId: 'deploy.production', detail: 'gh workflow run with a production input (--json)' }];
  if (hasProductionMarker(valuesAfter(words, ['--ref', '-r'])[0] ?? '')) return [{ riskId: 'deploy.production', detail: 'gh workflow run on a production ref' }];
  return [];
}

function jsonObject(text: string): Record<string, unknown> {
  try {
    const v = JSON.parse(text) as unknown;
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------------------
// Look-alike packages
// ---------------------------------------------------------------------------

const NODE_PMS = new Set(['npm', 'pnpm', 'yarn', 'bun', 'cnpm']);
/** Install verbs; `a` is bun's alias for add (G-8). */
const NODE_INSTALL = new Set(['install', 'add', 'i', 'a']);
const PIP = new Set(['pip', 'pip3', 'pipx', 'uv', 'poetry', 'pdm', 'rye']);
/** Runners the normaliser unwraps: the segment is the launched package, the runner is in `seg.wrapped` (G-8). */
const NODE_RUNNERS = /^(?:npx|bunx|npm exec|pnpm dlx|pnpm exec|yarn dlx)$/;
/** The official registries; any other `--registry` or index URL is a custom one (G-8). */
const OFFICIAL_REGISTRY = /^https?:\/\/(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org\/simple|pypi\.python\.org\/simple)\/?$/i;
/** Environment variables that point an installer at another registry or index (their values are not on the wire). */
const REGISTRY_ENV = /^(?:npm_config_registry|NPM_CONFIG_REGISTRY|YARN_NPM_REGISTRY_SERVER|YARN_REGISTRY|BUN_CONFIG_REGISTRY|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_EXTRA_INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX|POETRY_REPOSITORIES_\w+)$/;

/** The package name of an npm spec (`name@1`, `@scope/name@^2`, an alias `x@npm:real@1` read as `real`), or `''` for a ref or path. */
function npmName(spec: string): string {
  const alias = /^(?:@[^/@]+\/)?[^@]+@npm:(.+)$/.exec(spec);
  if (alias) return npmName(alias[1]!);
  if (/^(?:\.|\/|~|file:|link:|workspace:|git|https?:|github:)/i.test(spec)) return '';
  const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  const name = at > 0 ? spec.slice(0, at) : spec;
  return /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i.test(name) && !name.includes('/') ? name : '';
}

/** The project name of a pip requirement (`name==1`, `name[extra]>=2; marker`), or `''` for a path, URL or option. */
function pipName(spec: string): string {
  if (/^(?:\.|\/|~|-|git\+|https?:|file:)/i.test(spec) || /\.(?:whl|zip|tar\.gz|tgz)$/i.test(spec)) return '';
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(spec);
  return m ? m[1]! : '';
}

/** The installer a segment runs (`python -m pip` is pip: G-8), and its words after the program. */
function installer(seg: NormalisedSegment): { prog: string; words: string[] } {
  if (/^python(?:\d+(?:\.\d+)?)?$/.test(seg.program) && seg.args[0] === '-m' && /^(?:pip3?|uv|pipx)$/.test(seg.args[1] ?? '')) return { prog: seg.args[1]!, words: seg.args.slice(2) };
  return { prog: seg.program, words: [...(seg.subcommand ? seg.subcommand.split(' ') : []), ...seg.operands] };
}

/** What a segment installs or runs from a registry: its ecosystem and package names, or null. */
function packagesOf(seg: NormalisedSegment): { eco: PackageEcosystem; names: string[]; what: string } | null {
  // A runner the normaliser unwrapped (`npx crossenv`, `npm exec crossenv`): the launched package is the program as written.
  const runner = seg.wrapped.find((w) => NODE_RUNNERS.test(w.name));
  if (runner) {
    const after = seg.origin.argv.slice(runner.argv.length);
    const spec = [...valuesAfter(runner.argv, ['-p', '--package']), after.find((w) => !w.startsWith('-')) ?? ''].filter(Boolean);
    return { eco: 'npm', names: spec.map(npmName), what: runner.name };
  }
  const { prog, words } = installer(seg);
  const plain = words.filter((w) => !w.startsWith('-'));
  if (NODE_PMS.has(prog)) {
    // The verb may follow a filter or a workspace option (`pnpm --filter web add`, `yarn global add`, `pnpm -w add`):
    // read the words as written, since the normaliser may take the verb for an option's value.
    const raw = (prog === seg.program ? seg.args : words).filter((w) => !w.startsWith('-'));
    const verbAt = raw.slice(0, 3).findIndex((w) => NODE_INSTALL.has(w));
    if (verbAt >= 0) return { eco: 'npm', names: raw.slice(verbAt + 1).map(npmName), what: `${prog} ${raw[verbAt]}` };
    if ((prog === 'pnpm' || prog === 'yarn') && plain[0] === 'dlx') return { eco: 'npm', names: [npmName(plain[1] ?? '')], what: `${prog} dlx` };
    return null;
  }
  if (prog === 'uvx') return { eco: 'pypi', names: [pipName(plain[0] ?? '')], what: 'uvx' };
  if (PIP.has(prog)) {
    const withs = valuesAfter(seg.args, ['--with']);
    if (prog === 'uv' && plain[0] === 'run' && withs.length) return { eco: 'pypi', names: withs.map(pipName), what: 'uv run --with' };
    if ((prog === 'pipx' || prog === 'uv') && plain[0] === 'run') return { eco: 'pypi', names: [pipName(plain[1] ?? '')], what: `${prog} run` };
    if (prog === 'uv' && plain[0] === 'tool' && /^(?:install|run)$/.test(plain[1] ?? '')) return { eco: 'pypi', names: [pipName(plain[2] ?? '')], what: `uv tool ${plain[1]}` };
    const verbAt = plain.findIndex((w) => w === 'install' || w === 'add');
    if (verbAt >= 0) return { eco: 'pypi', names: plain.slice(verbAt + 1).map(pipName), what: `${prog} install` };
  }
  return null;
}

/** G-8: an install pointed at a registry or index other than the official one (as pip's `--index-url` would be). */
function customRegistry(seg: NormalisedSegment): ReachFinding | null {
  const { prog, words } = installer(seg);
  const plain = words.filter((w) => !w.startsWith('-'));
  // A persistent change of where packages come from, or of what every node process loads.
  if ((NODE_PMS.has(prog) || PIP.has(prog)) && plain[0] === 'config' && plain[1] === 'set') {
    const key = (plain[2] ?? '').split('=')[0]!.toLowerCase();
    const value = plain[3] ?? (plain[2] ?? '').split('=').slice(1).join('=');
    if (/^(?:registry|npmregistryserver|global\.index-url|global\.extra-index-url|install\.index-url)$/.test(key) && !OFFICIAL_REGISTRY.test(value)) return { riskId: 'supply-chain.install-from-ref', detail: `${prog} config set ${key} (a custom registry)` };
    if (key === 'node-options') return { riskId: 'supply-chain.install-from-ref', detail: `${prog} config set node-options (code every node process loads)` };
    return null;
  }
  if (!packagesOf(seg)) return null;
  const urls = valuesAfter(seg.args, ['--registry', '--index-url', '-i', '--extra-index-url', '--index', '--default-index']).filter((u) => /^[a-z]+:\/\//i.test(u));
  if (urls.some((u) => !OFFICIAL_REGISTRY.test(u))) return { riskId: 'supply-chain.install-from-ref', detail: 'an install from a custom registry or index' };
  const env = seg.envPrefixNames.find((e) => REGISTRY_ENV.test(e));
  if (env) return { riskId: 'supply-chain.install-from-ref', detail: `an install with ${env} set (a custom registry or index)` };
  return null;
}

function lookalikeReach(seg: NormalisedSegment): ReachFinding[] {
  const out: ReachFinding[] = [];
  const pkgs = packagesOf(seg);
  if (pkgs) {
    for (const name of pkgs.names) {
      if (!name) continue;
      const of = lookalikeOf(name, pkgs.eco);
      if (of) {
        out.push({ riskId: 'supply-chain.lookalike', detail: `${pkgs.what} of a look-alike of ${of}` });
        break;
      }
    }
  }
  const registry = customRegistry(seg);
  if (registry) out.push(registry);
  return out;
}

/** G-12: a secret variable in what a gh write sends (`gh pr create --body "$AWS_SECRET_ACCESS_KEY"`). */
function ghSecretBody(seg: NormalisedSegment): ReachFinding[] {
  if (seg.program !== 'gh') return [];
  const { noun, verb } = ghNounVerb(seg.args);
  if (!/^(?:pr|issue|gist|release|discussion)$/.test(noun) || !/^(?:create|comment|edit|review|upload)$/.test(verb)) return [];
  const named = seg.args.flatMap((a) => [...a.matchAll(VAR_REF)].map((m) => m[1]!)).find(secretLookingEnvName);
  return named ? [{ riskId: 'secrets.read', detail: `gh ${noun} ${verb} sending the variable ${named}` }] : [];
}
const VAR_REF = new RegExp('\\$\\{?([A-Za-z_][A-Za-z0-9_]*)', 'g');

/** The reach findings of one normalised segment. */
export function reachFindings(seg: NormalisedSegment, where?: { n: NormalisedCommand; k: number }): ReachFinding[] {
  const stdin = where ? stdinSources(where.n, where.k).filter((x) => x.known).map((x) => x.text) : [];
  return [...httpReach(seg), ...containerReach(seg), ...dbExportReach(seg, stdin), ...workflowReach(seg, stdin), ...lookalikeReach(seg), ...ghSecretBody(seg)];
}
