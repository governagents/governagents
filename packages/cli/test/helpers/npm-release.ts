/** A fake npm registry holding signed releases, for `governagents update` from an npm-only release. */
import { gzipSync } from 'node:zlib';
import { canonicalManifest, type ReleaseManifest } from '../../src/release/manifest';
import { NPM_DIST_TAGS_URL, npmWrapperTarballUrl } from '../../src/release/npm-source';
import { signManifestWith, type TestKey } from './release';

/** A gzipped ustar archive of `files`, laid out as `npm pack` writes one. */
export function tarball(files: Record<string, string | Buffer>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, content] of Object.entries(files)) {
    const body = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const h = Buffer.alloc(512);
    h.write(name, 0);
    h.write('000644 \0', 100);
    h.write(body.length.toString(8).padStart(11, '0') + ' ', 124);
    h.write('0', 156);
    h.write('ustar\0' + '00', 257);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

export const npmPlatformUrl = (target: string, version: string) => `https://registry.npmjs.org/@governagents/cli-${target}/-/cli-${target}-${version}.tgz`;

type Site = Map<string, { status: number; body: string | Buffer } | Error>;

/** npm's `latest` is this release: the tags, the wrapper with the signed manifest, and the platform package's files. */
export function serveNpm(site: Site, key: TestKey, mf: ReleaseManifest, target: string, files: Record<string, string | Buffer>, o: { signature?: string } = {}): void {
  site.set(NPM_DIST_TAGS_URL, { status: 200, body: JSON.stringify({ latest: mf.version }) });
  site.set(npmWrapperTarballUrl(mf.version), { status: 200, body: tarball({ 'package/package.json': '{}', 'package/manifest.json': `${canonicalManifest(mf)}\n`, 'package/manifest.json.sig': o.signature ?? signManifestWith(key.privateKey, mf) }) });
  site.set(npmPlatformUrl(target, mf.version), { status: 200, body: tarball({ 'package/package.json': '{}', ...files }) });
}
