/**
 * The running binary's sha256: the hash of `realpath(process.execPath)`, which `doctor` and
 * `governagents release verify` compare with the signed manifest (`checkInstalled` in `./manifest.ts`).
 *
 * For a compiled binary `process.execPath` is the binary itself, and `realpath` follows the
 * `swayantra-hook` alias or a package manager's symbolic link to the file that runs. Run from source
 * it is Bun, which no manifest lists: callers check `buildInfo().compiled` (`src/version.ts`) first.
 */
import { createHash } from 'node:crypto';
import { createReadStream, openSync, readSync, closeSync, fstatSync, realpathSync } from 'node:fs';

export interface FileHash {
  /** The resolved path that was hashed. */
  path: string;
  /** Lower-case hex. */
  sha256: string;
  size: number;
}

/** sha256 and size of a file, streamed (a release binary is tens of megabytes). */
export function hashFile(file: string): Promise<FileHash> {
  const resolved = realpathSync(file);
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    let size = 0;
    createReadStream(resolved)
      .on('data', (chunk) => { const b = typeof chunk === 'string' ? Buffer.from(chunk) : chunk; size += b.length; hash.update(b); })
      .on('error', reject)
      .on('end', () => resolve({ path: resolved, sha256: hash.digest('hex'), size }));
  });
}

/** The same, synchronously, from one open descriptor (the npm launcher hashes before it spawns). */
export function hashFileSync(file: string): FileHash {
  const resolved = realpathSync(file);
  const fd = openSync(resolved, 'r');
  try {
    const hash = createHash('sha256');
    const buf = Buffer.allocUnsafe(1 << 20);
    let size = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      hash.update(buf.subarray(0, n));
      size += n;
    }
    if (size !== fstatSync(fd).size) throw new Error(`${resolved} changed while it was hashed`);
    return { path: resolved, sha256: hash.digest('hex'), size };
  } finally {
    closeSync(fd);
  }
}

/** The running binary: `realpath(process.execPath)`. */
export function selfHash(execPath: string = process.execPath): Promise<FileHash> {
  return hashFile(execPath);
}
