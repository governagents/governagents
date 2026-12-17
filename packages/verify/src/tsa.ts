/**
 * `openssl ts -verify` on one RFC 3161 token against a CA bundle: the TSA's signature and certificate chain, which the
 * offline digest check (`verifyRfc3161Receipt`) does not prove. Used by evidence bundles and proof certificates.
 */
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

export function opensslVerifyTimestamp(input: { tokenBase64: unknown; digestHex: string; caFile: string; opensslBin?: string }): { ok: boolean; output: string } {
  if (typeof input.tokenBase64 !== 'string' || !input.tokenBase64) return { ok: false, output: 'RFC 3161 receipt is malformed' };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-verify-'));
  const tokenFile = path.join(dir, 'token.tst');
  try {
    fs.writeFileSync(tokenFile, Buffer.from(input.tokenBase64, 'base64'));
    const out = execFileSync(input.opensslBin ?? 'openssl', ['ts', '-verify', '-digest', input.digestHex, '-in', tokenFile, '-token_in', '-CAfile', input.caFile], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: /Verification: OK/.test(out), output: out.trim() };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message: string };
    return { ok: false, output: (e.stderr || e.stdout || e.message).toString().trim() };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
