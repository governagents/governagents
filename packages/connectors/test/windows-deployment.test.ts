/**
 * The Windows managed install's deployment payloads (`../src/windows-deployment.ts`), which the CLI's
 * `--print-mdm --os windows --out` and `GET /fleet/mdm-payloads` both serve: four files, pinned only by the CLI's
 * package build; every script printable ASCII; values a PowerShell single-quoted string cannot carry refused; the
 * install script checks the signature, then the hash, then runs the installer; no token in any of them.
 */
import { describe, expect, it } from 'bun:test';
import { deploymentUrl, fleetMdmPayloads, releasePinProblem, WINDOWS_DEPLOYMENT_FILES, WINDOWS_DEPLOYMENT_PAYLOAD_IDS, windowsDeploymentPayloads } from '../src/index';

const SHA = 'b'.repeat(64);
const PUBLISHER = 'CN=Govern Agents Test Publisher, O=Govern Agents, C=US';

describe('the Windows deployment payloads', () => {
  it('four files with their names; pinned, the scripts carry the pin, the workspace and the url', () => {
    const p = windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'https://app.example.test/', release: { sha256: SHA, publisher: PUBLISHER, version: '1.2.3' } });
    expect(p.map((x) => x.id)).toEqual([...WINDOWS_DEPLOYMENT_PAYLOAD_IDS]);
    expect(p.map((x) => x.filename)).toEqual(WINDOWS_DEPLOYMENT_PAYLOAD_IDS.map((id) => WINDOWS_DEPLOYMENT_FILES[id]));
    for (const x of p) {
      expect(x).toMatchObject({ runtime: 'swayantra', os: 'windows' });
      expect(x.content).toMatch(/^[\x09\x0a\x0d\x20-\x7e]*$/);
      expect(x.content).not.toMatch(/swyf_/);
    }
    for (const x of p.slice(0, 3)) {
      expect(x.content).toContain(`$Expected = '${SHA}'`);
      expect(x.content).toContain(`$Publisher = '${PUBLISHER}'`);
    }
    expect(p[0]!.content).toContain("$Url = 'https://app.example.test'");
    expect(p[3]!.content).toContain(`SHA-256 ${SHA}`);
    expect(p[3]!.content).toContain('never in SYSVOL');
    const lines = p[0]!.content.split('\n');
    const at = (s: string) => lines.findIndex((l) => l.includes(s));
    expect(at('Get-AuthenticodeSignature')).toBeLessThan(at('Get-FileHash'));
    expect(at('Get-FileHash')).toBeLessThan(at('& $exe @arguments'));
  });

  it('unpinned (the console): the scripts stop at their first check, the README says how to build the package', () => {
    const p = windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'http://127.0.0.1:8787' });
    expect(p[0]!.content).toContain("$Expected = ''");
    expect(p[0]!.content).toContain('carries no release pin');
    expect(p[3]!.content).toContain('They carry no release pin');
    expect(p[1]!.description).toContain('Without a pin it never detects.');
  });

  it('refuses a value a script cannot carry: a slug, a url, a pin', () => {
    expect(() => windowsDeploymentPayloads({ tenantSlug: 'Not A Slug', url: 'https://x.test' })).toThrow('slug');
    expect(deploymentUrl('http://app.example.test')).toMatchObject({ ok: false });
    expect(deploymentUrl('https://app.example.test/path')).toMatchObject({ ok: false, reason: 'the url must be an origin only' });
    expect(deploymentUrl('not a url')).toMatchObject({ ok: false });
    expect(deploymentUrl('http://localhost:3000')).toEqual({ ok: true, origin: 'http://localhost:3000' });
    expect(releasePinProblem({ sha256: 'xyz', publisher: PUBLISHER, version: null })).toContain('SHA-256');
    expect(releasePinProblem({ sha256: SHA, publisher: "CN=O'Brien", version: null })).toContain('no single quote');
    expect(releasePinProblem({ sha256: SHA, publisher: ' CN=x ', version: null })).toContain('outer spaces');
    expect(releasePinProblem({ sha256: SHA, publisher: PUBLISHER, version: "1.0'" })).toContain('version');
    expect(releasePinProblem({ sha256: SHA, publisher: PUBLISHER, version: null })).toBeNull();
    expect(() => windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'https://x.test', release: { sha256: SHA, publisher: "CN=O'Brien", version: null } })).toThrow('no single quote');
  });

  it('fleetMdmPayloads appends them for a workspace, with a note; without the option nothing changes', () => {
    const base = fleetMdmPayloads();
    const unpinned = fleetMdmPayloads({ windows: { tenantSlug: 'acme', url: 'https://app.example.test', release: null } });
    expect(unpinned.payloads.slice(0, base.payloads.length)).toEqual(base.payloads);
    expect(unpinned.payloads.slice(base.payloads.length).map((x) => x.id)).toEqual([...WINDOWS_DEPLOYMENT_PAYLOAD_IDS]);
    expect(unpinned.notes.at(-1)).toContain('carry no release pin here');
    const pinned = fleetMdmPayloads({ windows: { tenantSlug: 'acme', url: 'https://app.example.test', release: { sha256: SHA, publisher: PUBLISHER, version: null } } });
    expect(pinned.notes.at(-1)).toContain('pinned by its SHA-256 and Authenticode publisher');
    expect(pinned.payloads.at(-1)!.content).toContain(`SHA-256 ${SHA}`);
  });
});
