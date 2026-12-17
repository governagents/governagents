import { createHash } from 'node:crypto';
import { linkSync, lstatSync, readFileSync, unlinkSync } from 'node:fs';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { equivalentInstallBinaries } from '@governagents/connectors';
import type { CredentialClientSource } from '@governagents/broker';
import { atomicWriteFile, refuseRootIntoUserHome, withFileLock, WriterError } from './common';
import type { WriterEnv } from './types';
import { stateFile } from '../platform/state-dir';

const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const hash = (file: string) => createHash('sha256').update(readFileSync(file)).digest('hex');
function read(file: string): Record<string, unknown> | null {
  const info = lstatSync(file, { throwIfNoEntry: false });
  if (!info) return null;
  if (!info.isFile() || info.isSymbolicLink() || info.size > 4 * 1024 * 1024) throw new WriterError('unsupported', 'Docker config must be a bounded regular file');
  const value: unknown = JSON.parse(readFileSync(file, 'utf8'));
  if (!object(value)) throw new WriterError('unparsable', 'invalid Docker configuration');
  return value;
}
export interface DockerRoute { name: string; host: string; proxy: string }

/** The `credHelpers` value Docker runs as `docker-credential-<value>`: `governagents`; `swayantra`, the earlier name, is still ours. */
export const DOCKER_HELPER = 'governagents';
const OWNED_HELPERS: ReadonlySet<string> = new Set([DOCKER_HELPER, 'swayantra']);
/** The alias beside the binary that Docker finds on PATH (`bin/governagents.ts` `ALIASES` dispatches both names). */
const ALIAS_NAMES: readonly string[] = Object.freeze([`docker-credential-${DOCKER_HELPER}`, 'docker-credential-swayantra']);
/** Whether a recorded alias is one of ours beside `binary`: its folder, or the same user install under its name before the rename. */
const aliasBeside = (alias: string, binary: string): boolean =>
  ALIAS_NAMES.includes(basename(alias)) && (dirname(alias) === dirname(binary) || equivalentInstallBinaries(join(dirname(alias), 'governagents')).includes(binary));
export function dockerRoutes(value: unknown): DockerRoute[] {
  if (!Array.isArray(value)) throw new Error('invalid Docker helper routes');
  return value.map((item) => {
    if (!object(item) || typeof item.name !== 'string' || !item.name || item.name.length > 128
      || typeof item.host !== 'string' || !/^[a-z0-9.-]+(?::\d+)?$/.test(item.host) || typeof item.proxy !== 'string') throw new Error('invalid Docker helper route');
    const url = new URL(item.proxy);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/' || url.origin !== item.proxy) throw new Error('invalid Docker proxy origin');
    return { name: item.name, host: item.host, proxy: item.proxy };
  });
}
export function readDockerRoutes(home: string): DockerRoute[] {
  const value = read(stateFile(home, 'docker-credential.json'));
  if (!value) throw new Error('Docker proxy helper is not configured; run governagents init');
  return dockerRoutes(value.routes);
}

export async function writeDockerCredentialConfig(env: WriterEnv, binary: string, sources: readonly CredentialClientSource[]): Promise<void> {
  refuseRootIntoUserHome(env);
  if (env.mode !== 'user' || !isAbsolute(binary)) throw new WriterError('unsupported', 'Docker helper requires an absolute user-installed binary');
  const file = join(env.paths.home, '.docker/config.json'), manifest = stateFile(env.paths.home, 'docker-credential.json');
  await withFileLock(stateFile(env.paths.home, 'locks'), 'docker-credential', () => {
    const old = read(manifest), before = read(file);
    const config = { ...before };
    if (config.credHelpers !== undefined && !object(config.credHelpers)) throw new WriterError('unparsable', 'Docker credHelpers must be an object');
    const helpers = { ...(object(config.credHelpers) ? config.credHelpers : {}) };
    const prior = old ? dockerRoutes(old.routes) : [];
    for (const proxy of new Set(prior.map((item) => new URL(item.proxy).host))) {
      if (typeof helpers[proxy] !== 'string' || !OWNED_HELPERS.has(helpers[proxy] as string)) throw new WriterError('conflict', 'owned Docker helper was edited; left unchanged');
      delete helpers[proxy];
    }
    const routes = dockerRoutes(sources.filter((source) => ['ecr', 'ghcr'].includes(source.provider) && source.delivery === 'proxied')
      .flatMap((source) => source.targets.hosts.map((host) => ({ name: source.name, host, proxy: source.proxyEndpoint }))));
    for (const proxy of new Set(routes.map((item) => new URL(item.proxy).host))) {
      if (helpers[proxy] !== undefined) throw new WriterError('conflict', 'Docker proxy already has an unowned credential helper');
      helpers[proxy] = DOCKER_HELPER;
    }
    const alias = join(dirname(binary), ALIAS_NAMES[0]!);
    if (old && old.alias !== alias && !(typeof old.alias === 'string' && aliasBeside(old.alias, binary))) throw new WriterError('conflict', 'Docker helper binary moved; remove the old installation first');
    // The alias recorded under the earlier name (`docker-credential-swayantra`): replaced by the new one, removed once it is unedited.
    const oldAlias = old && typeof old.alias === 'string' && old.alias !== alias ? old.alias : null;
    const existingAlias = lstatSync(alias, { throwIfNoEntry: false });
    if (existingAlias && (!old || oldAlias !== null || !existingAlias.isFile() || existingAlias.isSymbolicLink() || hash(alias) !== old.aliasHash)) {
      throw new WriterError('conflict', 'Docker helper alias is unowned or edited');
    }
    const oldAliasEntry = oldAlias ? lstatSync(oldAlias, { throwIfNoEntry: false }) : undefined;
    const removeOldAlias = !!oldAliasEntry && oldAliasEntry.isFile() && !oldAliasEntry.isSymbolicLink() && hash(oldAlias!) === old!.aliasHash;
    if (!routes.length && !old) return;
    if (routes.length) {
      const installed = lstatSync(binary);
      if (!installed.isFile() || installed.isSymbolicLink()) throw new WriterError('unsupported', 'Docker helper requires a regular installed binary');
      if (existingAlias) unlinkSync(alias);
      linkSync(binary, alias);
    }
    if (before) atomicWriteFile(join(stateFile(env.paths.home, 'backups', 'docker-credential'), `${Date.now()}-${hash(file)}.json`), JSON.stringify(before, null, 2) + '\n', { mode: 0o600 });
    if (Object.keys(helpers).length) config.credHelpers = helpers;
    else delete config.credHelpers;
    atomicWriteFile(file, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
    if (routes.length) atomicWriteFile(manifest, JSON.stringify({ routes, alias, aliasHash: hash(alias) }, null, 2) + '\n', { mode: 0o600 });
    else { if (existingAlias) unlinkSync(alias); unlinkSync(manifest); }
    if (removeOldAlias) { try { unlinkSync(oldAlias!); } catch { /* gone: nothing names it any more */ } }
  }, env.lock);
}
export async function removeDockerCredentialConfig(env: WriterEnv): Promise<void> {
  const old = read(stateFile(env.paths.home, 'docker-credential.json'));
  if (!old) return;
  if (typeof old.alias !== 'string' || !isAbsolute(old.alias) || !ALIAS_NAMES.includes(basename(old.alias))) throw new WriterError('unparsable', 'invalid Docker ownership record');
  await writeDockerCredentialConfig(env, join(dirname(old.alias), basename(old.alias) === ALIAS_NAMES[0] ? 'governagents' : 'swayantra'), []);
}
