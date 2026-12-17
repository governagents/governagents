import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, unlinkSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { isMap, isSeq, parseDocument } from 'yaml';
import { parseBrokerSideDoors, parseCredentialClientConfig, type BrokerSideDoors, type CredentialClientSource } from '@governagents/broker';
import { daemonApi, type DaemonApi } from '../daemon/control-plane';
import { atomicWriteFile, refuseRootIntoUserHome, withFileLock, WriterError } from './common';
import type { WriterFs } from './fs';
import type { WriterEnv } from './types';
import { stateFile } from '../platform/state-dir';
import { writeSideDoorConfigs } from './side-doors';
import { installGitCredentialConfig } from './git-credential';
import { writeDockerCredentialConfig, removeDockerCredentialConfig } from './docker-credential';

/**
 * The file calls the native configuration is written with: macOS and Linux as 7.3.2 built them (`node:fs`, mode 0600,
 * `withFileLock`); on Windows through the writer layer (`windowsWriterFs`: `LockFileEx`, the `atomicReplace` with the private DACL, private backups).
 */
interface NativeIo {
  join(...parts: string[]): string;
  isAbsolute(p: string): boolean;
  read(file: string): string | null;
  write(file: string, text: string): void;
  backup(file: string, text: string): void;
  unlink(file: string): void;
  lock(dir: string, name: string, fn: () => void, env: WriterEnv): Promise<void>;
  windows: boolean;
}
function nativeIo(env: WriterEnv): NativeIo {
  const w: WriterFs | null = env.fs?.os === 'win32' ? env.fs : null;
  if (!w) return {
    join, isAbsolute, read, windows: false,
    write: (file, text) => atomicWriteFile(file, text, { mode: 0o600 }),
    backup: (file, text) => atomicWriteFile(file, text, { mode: 0o600 }),
    unlink: (file) => unlinkSync(file),
    lock: (dir, name, fn, e) => withFileLock(dir, name, fn, e.lock),
  };
  return {
    join: (...parts) => w.path.join(...parts),
    isAbsolute: (p) => w.path.isAbsolute(p),
    windows: true,
    read(file) {
      const st = w.lstat(file);
      if (st === null) return null;
      if (st.kind !== 'file') throw new WriterError('unsupported', `${file}: expected a bounded regular file`);
      const bytes = w.readFile(file);
      if (bytes !== null && bytes.length > 4 * 1024 * 1024) throw new WriterError('unsupported', `${file}: expected a bounded regular file`);
      return bytes === null ? null : bytes.toString('utf8');
    },
    write: (file, text) => w.atomicWrite(file, text),
    backup(file, text) { w.ensurePrivateDir(w.path.dirname(file)); w.writeNewPrivate(file, Buffer.from(text, 'utf8')); },
    unlink: (file) => w.unlink(file),
    lock: (dir, name, fn, e) => w.lock(dir, name, fn, e.lock),
  };
}

const START = '# BEGIN Govern Agents AWS profiles\n', END = '# END Govern Agents AWS profiles\n';
const GROUPS = ['users', 'clusters', 'contexts'] as const;
type Group = typeof GROUPS[number];
interface OwnedEntry { group: Group; name: string; value: Record<string, unknown>; previous: Record<string, unknown> | null }
interface State {
  v: 1;
  awsBlock: string;
  kube: { entries: OwnedEntry[]; originalBackup: string | null; writtenHash: string } | null;
}
const hash = (s: string) => createHash('sha256').update(s).digest('hex');
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
function read(file: string): string | null {
  try {
    const s = lstatSync(file);
    if (!s.isFile() || s.isSymbolicLink() || s.size > 4 * 1024 * 1024) throw new WriterError('unsupported', `${file}: expected a bounded regular file`);
    return readFileSync(file, 'utf8');
  } catch (e) { if (e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT') return null; throw e; }
}
function stateOf(file: string, io?: { read(file: string): string | null }): State {
  const text = (io ?? { read }).read(file);
  if (text === null) return { v: 1, awsBlock: '', kube: null };
  const value: unknown = JSON.parse(text);
  if (!object(value) || value.v !== 1 || typeof value.awsBlock !== 'string'
    || (value.kube !== null && (!object(value.kube) || !Array.isArray(value.kube.entries)
      || typeof value.kube.writtenHash !== 'string' || !(value.kube.originalBackup === null || typeof value.kube.originalBackup === 'string')))) {
    throw new WriterError('unparsable', 'native credential ownership manifest is invalid');
  }
  if (value.kube === null) return { v: 1, awsBlock: value.awsBlock, kube: null };
  const kube = value.kube;
  if (!object(kube) || !Array.isArray(kube.entries) || typeof kube.writtenHash !== 'string'
    || !(kube.originalBackup === null || typeof kube.originalBackup === 'string')) throw new WriterError('unparsable', 'invalid kubeconfig ownership');
  const entries: OwnedEntry[] = kube.entries.map((entry: unknown) => {
    if (!object(entry) || !['users', 'clusters', 'contexts'].includes(String(entry.group)) || typeof entry.name !== 'string'
      || !object(entry.value) || !(entry.previous === null || object(entry.previous))) throw new WriterError('unparsable', 'invalid native credential ownership entry');
    const group = entry.group;
    if (group !== 'users' && group !== 'clusters' && group !== 'contexts') throw new WriterError('unparsable', 'invalid kubeconfig ownership group');
    return { group, name: entry.name, value: entry.value, previous: entry.previous };
  });
  return { v: 1, awsBlock: value.awsBlock, kube: { entries, originalBackup: kube.originalBackup, writtenHash: kube.writtenHash } };
}
function argvWord(s: string): string {
  if (!s || /["\\\r\n\0]/.test(s)) throw new WriterError('unsupported', 'AWS credential_process paths/source names must not contain quotes, backslashes or control characters');
  return `"${s}"`;
}
function awsText(before: string | null, old: string, sources: CredentialClientSource[], binary: string): { after: string | null; block: string } {
  // A Windows binary path is written with forward slashes, which the AWS CLI's parser and Windows both read.
  let rest = before ?? '';
  if (old) {
    if (!rest.includes(old) || rest.indexOf(old) !== rest.lastIndexOf(old)) throw new WriterError('conflict', 'AWS profile block edited or missing; left unchanged');
    rest = rest.replace(old, '');
  }
  if (rest.includes(START) || rest.includes(END)) throw new WriterError('conflict', 'unowned AWS profile markers; left unchanged');
  const profiles = sources.filter((s) => s.provider === 'aws-sts' && (s.delivery === 'returned' || s.delivery === 'proxied'));
  const existing = new Set([...rest.matchAll(/^\s*\[([^\]\r\n]+)\]\s*(?:[#;].*)?$/gm)].map((m) => m[1]!.trim()));
  const lines: string[] = [];
  for (const source of profiles) {
    const profile = source.targets.awsProfile;
    if (!profile || /[\[\]\r\n\0]/.test(profile) || profile !== `swayantra-${source.name}`) throw new WriterError('unsupported', 'invalid AWS profile display target');
    if (existing.has(`profile ${profile}`)) throw new WriterError('conflict', `AWS profile ${profile} already exists and is not owned`);
    if (source.delivery !== 'proxied') {
      lines.push(`[profile ${profile}]\ncredential_process = ${argvWord(binary)} aws-credentials --source ${argvWord(source.name)}\n`);
      continue;
    }
    // A proxied profile signs with dummy keys for the proxy, one path per source, never for AWS itself.
    if (!source.proxyEndpoint) throw new WriterError('unsupported', 'AWS proxy source requires a configured proxy endpoint');
    const url = new URL(source.proxyEndpoint);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new WriterError('unsupported', 'AWS proxy endpoint must be an HTTPS origin');
    const region = source.targets.awsRegion;
    if (region !== null && !/^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/.test(region)) throw new WriterError('unsupported', 'invalid AWS region display target');
    lines.push(`[profile ${profile}]\ncredential_process = ${argvWord(binary)} aws-credentials --source ${argvWord(source.name)} --proxy ${argvWord(url.origin)}\n`
      + `endpoint_url = ${url.origin}/aws/${encodeURIComponent(source.name)}\n${region ? `region = ${region}\n` : ''}s3 =\n    addressing_style = path\n`);
  }
  const block = lines.length ? (rest && !rest.endsWith('\n') ? '\n' : '') + START + lines.join('\n') + END : '';
  return { after: before === null && !block ? null : rest + block, block };
}
function kubeDoc(before: string | null) {
  const doc = parseDocument(before ?? 'apiVersion: v1\nkind: Config\n', { uniqueKeys: true });
  if (doc.errors.length || !isMap(doc.contents)) throw new WriterError('unparsable', 'kubeconfig must be an unambiguous YAML/JSON mapping');
  for (const group of GROUPS) {
    if (doc.has(group) && doc.get(group) !== null && !isSeq(doc.get(group, true))) throw new WriterError('unparsable', `kubeconfig ${group} must be a list`);
    if (!isSeq(doc.get(group, true))) doc.set(group, doc.createNode([]));
    const names = new Set<string>();
    const seq = doc.get(group, true);
    if (!isSeq(seq)) throw new WriterError('unparsable', 'invalid kubeconfig list');
    for (const entry of seq.items) {
      const name = isMap(entry) ? entry.get('name') : null;
      if (typeof name !== 'string' || names.has(name)) throw new WriterError('unparsable', `kubeconfig has an invalid or duplicate ${group} entry`);
      names.add(name);
    }
  }
  return doc;
}
function desiredKube(sources: CredentialClientSource[], binary: string): Array<Omit<OwnedEntry, 'previous'>> {
  const result: Array<Omit<OwnedEntry, 'previous'>> = [];
  const names = new Set<string>();
  for (const source of sources.filter((s) => (s.provider === 'kubernetes-token' && (s.delivery === 'returned' || s.delivery === 'proxied')) || (s.provider === 'eks' && s.delivery === 'proxied'))) {
    if (!source.targets.server || !source.targets.kubeContexts.length) throw new WriterError('unsupported', 'Kubernetes source is missing its public cluster/context targets');
    const server = new URL(source.targets.server);
    if (server.protocol !== 'https:' || server.username || server.password || server.search || server.hash) throw new WriterError('unsupported', 'invalid public Kubernetes server');
    // A proxied source talks to the proxy, one path per source, never to the cluster.
    let proxy: string | null = null;
    if (source.delivery === 'proxied') {
      if (!source.proxyEndpoint) throw new WriterError('unsupported', 'Kubernetes proxy source requires a configured proxy endpoint');
      const url = new URL(source.proxyEndpoint);
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new WriterError('unsupported', 'Kubernetes proxy endpoint must be an HTTPS origin');
      proxy = url.origin;
    }
    const name = `swayantra-${source.name}`;
    const add = (group: Group, name: string, value: Record<string, unknown>) => {
      const key = JSON.stringify([group, name]);
      if (names.has(key)) throw new WriterError('conflict', 'two Kubernetes sources claim the same context');
      names.add(key); result.push({ group, name, value });
    };
    add('users', name, { name, user: { exec: { apiVersion: 'client.authentication.k8s.io/v1', command: binary,
      args: ['kube-credentials', '--source', source.name, ...(proxy ? ['--proxy', proxy] : [])], interactiveMode: 'Never' } } });
    add('clusters', name, { name, cluster: proxy ? { server: `${proxy}/kubernetes/${encodeURIComponent(source.name)}` } : { server: source.targets.server,
      ...(source.targets.caPem ? { 'certificate-authority-data': Buffer.from(source.targets.caPem).toString('base64') } : {}) } });
    for (const context of source.targets.kubeContexts) {
      add('contexts', context, { name: context, context: { cluster: name, user: name, ...(source.targets.namespace ? { namespace: source.targets.namespace } : {}) } });
    }
  }
  return result;
}
function kubeText(before: string | null, old: State['kube'], desired: Array<Omit<OwnedEntry, 'previous'>>) {
  if (!old && !desired.length) return { after: before, entries: [] };
  const doc = kubeDoc(before);
  const entries: OwnedEntry[] = [];
  for (const prior of old?.entries ?? []) {
    const seq = doc.get(prior.group, true);
    if (!isSeq(seq)) throw new WriterError('conflict', 'owned kubeconfig list missing');
    const index = seq.items.findIndex((item) => isMap(item) && item.get('name') === prior.name);
    const item = seq.items[index];
    if (!isMap(item) || JSON.stringify(item.toJSON()) !== JSON.stringify(prior.value)) throw new WriterError('conflict', `owned kubeconfig ${prior.group}/${prior.name} was edited; left unchanged`);
    if (prior.previous) seq.set(index, doc.createNode(prior.previous));
    else seq.items.splice(index, 1);
  }
  for (const target of desired) {
    const seq = doc.get(target.group, true);
    if (!isSeq(seq)) throw new WriterError('unparsable', 'invalid kubeconfig list');
    const index = seq.items.findIndex((item) => isMap(item) && item.get('name') === target.name);
    const existing = seq.items[index];
    if (index >= 0 && target.group !== 'contexts') throw new WriterError('conflict', `kubeconfig ${target.group}/${target.name} already exists and is not owned`);
    const previous: unknown = isMap(existing) ? existing.toJSON() : null;
    if (previous !== null && !object(previous)) throw new WriterError('unparsable', 'invalid existing kubeconfig context');
    const value = target.group === 'contexts' && object(previous)
      ? { ...previous, ...target.value, context: { ...(object(previous.context) ? previous.context : {}), ...(object(target.value.context) ? target.value.context : {}) } }
      : target.value;
    if (index >= 0) seq.set(index, doc.createNode(value));
    else seq.add(doc.createNode(value));
    entries.push({ ...target, value, previous });
  }
  return { after: doc.toString(), entries };
}

export async function writeNativeCredentialConfigs(env: WriterEnv, binary: string, sources: CredentialClientSource[]): Promise<void> {
  refuseRootIntoUserHome(env);
  const io = nativeIo(env);
  if (env.mode !== 'user' || !io.isAbsolute(binary) || /[\r\n\0]/.test(binary)) throw new WriterError('unsupported', 'native credentials need a user install and absolute binary');
  const awsBinary = io.windows ? binary.replace(/\\/g, '/') : binary;
  const stateDir = stateFile(env.paths.home), manifest = io.join(stateDir, 'native-credentials.json');
  await io.lock(io.join(stateDir, 'locks'), 'native-credentials', () => {
    const old = stateOf(manifest, io), awsFile = io.join(env.paths.home, '.aws', 'config'), kubeFile = io.join(env.paths.home, '.kube', 'config');
    const awsBefore = io.read(awsFile), kubeBefore = io.read(kubeFile);
    const aws = awsText(awsBefore, old.awsBlock, sources, awsBinary);
    const kube = kubeText(kubeBefore, old.kube, desiredKube(sources, binary));
    for (const after of [aws.after, kube.after]) if (after !== null && Buffer.byteLength(after) > 4 * 1024 * 1024) throw new WriterError('unsupported', 'native configuration exceeds the file size bound');
    const restore = old.kube && !kube.entries.length && kubeBefore !== null && hash(kubeBefore) === old.kube.writtenHash;
    const original = restore && old.kube?.originalBackup ? io.read(old.kube.originalBackup) : null;
    if (restore && old.kube?.originalBackup && original === null) throw new WriterError('conflict', 'original kubeconfig backup is missing');
    let originalBackup = old.kube?.originalBackup ?? null;
    for (const [file, before, after] of [[awsFile, awsBefore, aws.after], [kubeFile, kubeBefore, kube.after]] as const) {
      if (after === before || after === null) continue;
      if (before !== null) {
        const backup = io.join(stateDir, 'backups', 'native-credentials', `${Date.now()}-${hash(file + before)}.config`);
        io.backup(backup, before);
        if (file === kubeFile && !old.kube) originalBackup = backup;
      }
      io.write(file, after);
    }
    const next: State = { v: 1, awsBlock: aws.block, kube: kube.entries.length ? { entries: kube.entries, originalBackup, writtenHash: hash(kube.after!) } : null };
    if (old.kube && !kube.entries.length) {
      if (restore) {
        if (old.kube.originalBackup === null) io.unlink(kubeFile);
        else {
          io.write(kubeFile, original!);
        }
      }
    }
    const text = JSON.stringify(next, null, 2) + '\n';
    if (io.read(manifest) !== text) io.write(manifest, text);
  }, env);
}

export async function syncNativeCredentialConfigs(env: WriterEnv, binary: string, runtimes: readonly string[], api: DaemonApi = daemonApi()): Promise<void> {
  const sources = new Map<string, CredentialClientSource>();
  let sideDoors: BrokerSideDoors | undefined;
  for (const runtime of runtimes) {
    const current = parseBrokerSideDoors(await api.request(runtime, 'GET', '/side-doors')).sideDoors;
    if (sideDoors && JSON.stringify(sideDoors) !== JSON.stringify(current)) throw new WriterError('conflict', 'inconsistent side-door settings between runtime agents');
    sideDoors = current;
    for (const source of parseCredentialClientConfig(await api.request(runtime, 'GET', '/client-config'))) {
      const prior = sources.get(source.name);
      if (prior && JSON.stringify(prior) !== JSON.stringify(source)) throw new WriterError('conflict', 'inconsistent source metadata between runtime agents');
      sources.set(source.name, source);
    }
  }
  await writeNativeCredentialConfigs(env, binary, [...sources.values()]);
  // The GitHub helper block carries the proxied routes too; this writes it on Windows through the layer.
  await installGitCredentialConfig(env, binary, [...sources.values()]);
  // The Docker helper is POSIX only (a hard-linked `docker-credential-swayantra` beside the binary, node:fs); it is not
  // written on Windows, where Docker would need a `docker-credential-swayantra.exe` on PATH (QA backlog).
  if (env.fs?.os !== 'win32') await writeDockerCredentialConfig(env, binary, [...sources.values()]);
  // The side-door restrictions (7.5.1) are not written on Windows: their native rules are POSIX paths and
  // no Windows form is documented or captured (QA backlog); doctor says so and claims no side-door isolation there.
  if (sideDoors && env.fs?.os !== 'win32') await writeSideDoorConfigs(env, runtimes, sideDoors);
}

export async function removeNativeCredentialConfigs(env: WriterEnv): Promise<void> {
  // The Docker helper is POSIX only (see syncNativeCredentialConfigs).
  if (env.fs?.os !== 'win32') await removeDockerCredentialConfig(env);
  const io = nativeIo(env);
  const manifest = stateFile(env.paths.home, 'native-credentials.json');
  if (io.read(manifest) === null) return;
  await writeNativeCredentialConfigs(env, env.binary ?? process.execPath, []);
  io.unlink(manifest);
}
