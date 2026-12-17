/**
 * The generated MDM payloads: golden payloads; the base64 TOML decodes to the requirements.toml the
 * managed Codex writer writes on a new machine; the Claude Code plist holds the drop-in's document and only Claude Code
 * managed settings (no `Chat*` VS Code policy key); `governagents install --managed --print-mdm` prints them without root,
 * a token or a request. A deliberate change rewrites the golden file: UPDATE_MDM_GOLDEN=1.
 *
 * `--print-mdm` includes the three VS Code payloads (the Linux policy.json keys, the com.microsoft.VSCode profile,
 * the Windows registry values as a .reg file and a list) for `--tenant <slug>`, or for the workspace the installer kept
 * VS Code coverage options for (with those options); without a workspace it prints the others and says how.
 *
 * The Windows deployment files (golden, pinned and unpinned); Install-GovernAgents.ps1 checks the signature
 * before it runs anything; `--print-mdm --os windows --out` writes the package folder with the pinned binary and the
 * fleet-token file only when it was passed; no payload carries a token; the console's copies carry no pin.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { claudeCodeManagedSettings, CODEX_MDM_REQUIREMENTS_KEY, fleetMdmPayloads, managedMdmPayloads, windowsDeploymentPayloads, type MdmJson } from '@governagents/connectors';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { installMain } from '../../src/commands/install';
import { mdmPayloads, printMdmLines, type PrintMdmWindowsDeps } from '../../src/managed/mdm';
import { VSCODE_COVERAGE_STATE_PATH } from '../../src/managed/vscode';
import { vscodeMdmPayloads } from '../../src/vscode/policy-payloads';
import { managedWriterFor } from '../../src/writers/managed/index';
import { parseToml, pruneEmptyTables } from '../../src/writers/toml-edit';
import { managedMachine, type ManagedMachine } from '../writers/managed/helpers';

const GOLDEN = path.join(import.meta.dir, '..', 'fixtures', 'mdm-payloads.golden.json');

/** A small reader for the XML property lists the generator writes (dict, array, string, integer, real, true, false). */
function readPlist(xml: string): MdmJson {
  const body = xml.replace(/^[\s\S]*?<plist version="1.0">\s*/, '').replace(/\s*<\/plist>\s*$/, '');
  const tokens = body.match(/<[^>]+>|[^<]+/g)!.map((t) => t.trim()).filter(Boolean);
  let i = 0;
  const text = (t: string) => t.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  const value = (): MdmJson => {
    const t = tokens[i++]!;
    if (t === '<true/>') return true;
    if (t === '<false/>') return false;
    if (t === '<array/>') return [];
    if (t === '<dict/>') return {};
    if (t === '<string>') { const v = tokens[i] === '</string>' ? '' : text(tokens[i++]!); i++; return v; }
    if (t === '<integer>' || t === '<real>') { const v = Number(tokens[i++]); i++; return v; }
    if (t === '<array>') { const out: MdmJson[] = []; while (tokens[i] !== '</array>') out.push(value()); i++; return out; }
    if (t === '<dict>') {
      const out: Record<string, MdmJson> = {};
      while (tokens[i] !== '</dict>') { expect(tokens[i]).toBe('<key>'); const k = text(tokens[i + 1]!); i += 3; out[k] = value(); }
      i++;
      return out;
    }
    throw new Error(`unexpected ${t}`);
  };
  const v = value();
  expect(i).toBe(tokens.length);
  return v;
}

const decode = (b64: string) => Buffer.from(b64.trim(), 'base64').toString('utf8');

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

describe('the MDM payloads', () => {
  it('golden payloads (each content by its sha256 and size, beside its metadata and the floor version)', () => {
    const all = mdmPayloads();
    const now = { ...all, payloads: all.payloads.map(({ content, ...meta }) => ({ ...meta, bytes: Buffer.byteLength(content), sha256: createHash('sha256').update(content).digest('hex') })) };
    if (process.env.UPDATE_MDM_GOLDEN === '1') writeFileSync(GOLDEN, `${JSON.stringify(now, null, 2)}\n`);
    expect(now).toEqual(JSON.parse(readFileSync(GOLDEN, 'utf8')));
    expect(now.payloads.map((p) => p.id)).toEqual(['claude-code.macos-plist', 'codex.requirements-toml-base64', 'codex.macos-plist']);
    // The plist's first lines, as Apple's DTD has them.
    expect(all.payloads[0]!.content.split('\n').slice(0, 4)).toEqual(['<?xml version="1.0" encoding="UTF-8"?>', '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">', '<plist version="1.0">', '<dict>']);
  });

  it('the base64 TOML decodes to the requirements.toml the managed Codex writer writes on a new machine', async () => {
    const p = mdmPayloads().payloads.find((x) => x.id === 'codex.requirements-toml-base64')!;
    expect(p.content.trim()).not.toContain('\n');
    const w = managedWriterFor('codex', m.env());
    await w.apply(await w.plan());
    const written = parseToml(m.read('/etc/codex/requirements.toml'));
    expect(pruneEmptyTables(parseToml(decode(p.content)))).toEqual(pruneEmptyTables(written));
    // With deny_read refused, the same holds without it.
    const noDeny = mdmPayloads({ codexDenyRead: false }).payloads.find((x) => x.id === 'codex.requirements-toml-base64')!;
    const m2 = managedMachine();
    try {
      const w2 = managedWriterFor('codex', m2.env({ options: { codexDenyRead: false } }));
      await w2.apply(await w2.plan());
      expect(pruneEmptyTables(parseToml(decode(noDeny.content)))).toEqual(pruneEmptyTables(parseToml(m2.read('/etc/codex/requirements.toml'))));
    } finally { m2.cleanup(); }
  });

  it('the Codex plist carries the same base64 under requirements_toml_base64', () => {
    const all = mdmPayloads().payloads;
    const b64 = all.find((x) => x.id === 'codex.requirements-toml-base64')!.content.trim();
    expect(readPlist(all.find((x) => x.id === 'codex.macos-plist')!.content)).toEqual({ [CODEX_MDM_REQUIREMENTS_KEY]: b64 });
  });

  it('the Claude Code plist is the drop-in\'s document, and only Claude Code managed settings (no Chat* VS Code key)', async () => {
    const p = mdmPayloads().payloads.find((x) => x.id === 'claude-code.macos-plist')!;
    expect(p.target).toEqual({ domain: 'com.anthropic.claudecode' });
    const doc = readPlist(p.content) as Record<string, MdmJson>;
    expect(doc).toEqual(claudeCodeManagedSettings());
    const w = managedWriterFor('claude-code', m.env());
    await w.apply(await w.plan());
    expect(doc).toEqual(JSON.parse(m.read('/etc/claude-code/managed-settings.d/50-governagents.json')));
    expect(Object.keys(doc).sort()).toEqual(['allowManagedHooksOnly', 'allowManagedPermissionRulesOnly', 'hooks', 'permissions']);
    const keys = (v: MdmJson): string[] => (Array.isArray(v) ? v.flatMap(keys) : v && typeof v === 'object' ? Object.entries(v).flatMap(([k, x]) => [k, ...keys(x)]) : []);
    expect(keys(doc).filter((k) => /^Chat/.test(k))).toEqual([]);
    expect(p.content).not.toMatch(/<key>Chat/);
  });
});

describe('governagents install --managed --print-mdm', () => {
  const noFetch = (() => { throw new Error('no request'); }) as unknown as typeof fetch;
  const quietOn = (root: string) => ({ root, euid: 501, platform: 'linux', fetch: noFetch });
  let quiet: ReturnType<typeof quietOn>;
  beforeEach(() => { quiet = quietOn(m.root); });

  it('prints every payload with a heading, without root, a token or a request; without a workspace, no VS Code payload and how to get them', async () => {
    const out: string[] = [];
    expect(await installMain(['--managed', '--print-mdm'], { ...quiet, out: (l) => out.push(l), err: () => {} })).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('== claude-code.macos-plist: com.anthropic.claudecode.plist');
    expect(text).toContain('== codex.requirements-toml-base64');
    const want = mdmPayloads();
    want.notes.push('The VS Code payloads are generated per workspace: pass --tenant <workspace slug> (on a machine the managed installer enrolled, its workspace is used), or download them from the console (Agents, Machines), which uses the workspace\'s current VS Code coverage options.');
    expect(text).toEqual(printMdmLines(want, null, false).join('\n'));
    expect(text).not.toContain('== vscode.');
  });

  it('With --tenant, the three VS Code payloads too (the defaults: both options off), each under its heading', async () => {
    const out: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', '--tenant', 'acme'], { ...quiet, out: (l) => out.push(l), err: () => {} })).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('== vscode.linux-policy-json: policy.json (Linux, /etc/vscode/policy.json)');
    expect(text).toContain('== vscode.macos-mobileconfig: governagents-vscode-acme.mobileconfig (macOS, com.microsoft.VSCode)');
    expect(text).toContain('== vscode.windows-reg: governagents-vscode.reg (Windows, HKLM\\Software\\Policies\\Microsoft\\VSCode)');
    expect(text).toContain('== vscode.windows-registry-values: governagents-vscode-registry.json (Windows, HKLM\\Software\\Policies\\Microsoft\\VSCode)');
    expect(text).toContain('this machine keeps no VS Code coverage options for the acme workspace');
    // Not opted in: no payload sets it (the registry list names it under notConfigured only).
    expect(text).not.toMatch(/"ChatAllowManagedHooksOnly"(: true|=dword)|<key>ChatAllowManagedHooksOnly<\/key>/);
    // One payload alone is its content, byte for byte, as the console serves it.
    const one: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', 'vscode.macos-mobileconfig', '--tenant', 'acme'], { ...quiet, out: (l) => one.push(l), err: () => {} })).toBe(0);
    const expected = vscodeMdmPayloads({ tenantSlug: 'acme', managedHooksOnly: false, controlledMcp: false, mcpUrl: null }).payloads.find((p) => p.id === 'vscode.macos-mobileconfig')!;
    expect(`${one.join('\n')}\n`).toBe(expected.content);
    const reg: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', 'vscode.windows-reg', '--tenant', 'acme'], { ...quiet, out: (l) => reg.push(l), err: () => {} })).toBe(0);
    expect(`${reg.join('\n')}\n`).toBe(vscodeMdmPayloads({ tenantSlug: 'acme', managedHooksOnly: false, controlledMcp: false, mcpUrl: null }).payloads.find((p) => p.id === 'vscode.windows-reg')!.content);
  });

  it('On a machine the installer enrolled, the kept workspace and options (ChatAllowManagedHooksOnly only because it opted in)', async () => {
    m.write(VSCODE_COVERAGE_STATE_PATH, `${JSON.stringify({ version: 1, tenant: 'acme', pinnedHost: 'app.example.test', receivedAt: '2026-10-19T10:00:00.000Z', managedHooksOnly: true, controlledMcp: false, mcpUrl: 'https://app.example.test/t/acme/mcp' })}\n`);
    const out: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', '--json'], { ...quiet, out: (l) => out.push(l), err: () => {} })).toBe(0);
    const all = JSON.parse(out[0]!) as ReturnType<typeof mdmPayloads>;
    expect(all.vscode).toMatchObject({ tenantSlug: 'acme', managedHooksOnly: true, controlledMcp: false });
    expect(JSON.parse(all.payloads.find((p) => p.id === 'vscode.linux-policy-json')!.content)).toMatchObject({ ChatAllowManagedHooksOnly: true });
    expect(all.notes.at(-1)).toContain('as the managed installer last received them (2026-10-19T10:00:00.000Z): managedHooksOnly on, controlledMcp off');
    // Another workspace named on the command line: the defaults, not acme's options.
    const other: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', 'vscode.linux-policy-json', '--tenant', 'globex'], { ...quiet, out: (l) => other.push(l), err: () => {} })).toBe(0);
    expect(JSON.parse(other.join('\n'))).not.toHaveProperty('ChatAllowManagedHooksOnly');
  });

  it('A VS Code payload without a workspace, or a --tenant that is not a slug, is refused with the reason', async () => {
    const err: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', 'vscode.linux-policy-json'], { ...quiet, out: () => {}, err: (l) => err.push(l) })).toBe(1);
    expect(err.join('\n')).toContain('vscode.linux-policy-json is generated per workspace: pass --tenant <workspace slug>');
    expect(await installMain(['--managed', '--print-mdm', '--tenant', 'Not A Slug'], { ...quiet, out: () => {}, err: (l) => err.push(l) })).toBe(1);
    expect(err.at(-1)).toContain('--tenant must be a workspace slug');
  });

  it('with an id, prints that payload\'s content alone; with --json, the payload as JSON; an unknown id is a usage error', async () => {
    const out: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', 'claude-code.macos-plist'], { ...quiet, out: (l) => out.push(l), err: () => {} })).toBe(0);
    expect(`${out.join('\n')}\n`).toBe(mdmPayloads().payloads[0]!.content);
    const json: string[] = [];
    expect(await installMain(['--managed', '--print-mdm', 'codex.requirements-toml-base64', '--json'], { ...quiet, out: (l) => json.push(l), err: () => {} })).toBe(0);
    expect(JSON.parse(json[0]!)).toMatchObject({ id: 'codex.requirements-toml-base64', target: { domain: 'com.openai.codex', key: 'requirements_toml_base64' } });
    expect(await installMain(['--managed', '--print-mdm', 'vscode.policy'], { ...quiet, out: () => {}, err: () => {} })).toBe('usage');
  });
});

describe('The Windows deployment files', () => {
  const noFetch = (() => { throw new Error('no request'); }) as unknown as typeof fetch;
  const PUBLISHER = 'CN=Govern Agents Test Publisher, O=Govern Agents, C=US';
  const EXE_BYTES = new Uint8Array(Buffer.from('MZ swayantra windows-x64 1.2.3'));
  const EXE_SHA = createHash('sha256').update(EXE_BYTES).digest('hex');
  const WIN_GOLDEN = path.join(import.meta.dir, '..', 'fixtures', 'windows-deployment.golden.json');
  const TOKEN = mintSwyToken('fleet');

  function printDeps(o: { publisher?: string | null; self?: string | null } = {}) {
    const files = new Map<string, Uint8Array>([['/dl/governagents-windows-x64.exe', EXE_BYTES], ['/dl/governagents-hook-windows-x64.exe', EXE_BYTES], ['/dl/token.txt', new Uint8Array(Buffer.from(`${TOKEN}\n`))]]);
    const written = new Map<string, { bytes: Uint8Array; secret: boolean }>();
    const deps: PrintMdmWindowsDeps = {
      publisher: o.publisher === undefined ? PUBLISHER : o.publisher,
      version: '1.2.3',
      selfBinary: o.self ?? null,
      readFile: (f) => { const b = files.get(f); if (!b) throw new Error(`ENOENT: ${f}`); return b; },
      emptyOrMissing: (dir) => ![...written.keys()].some((k) => k.startsWith(`${dir}/`)),
      writePackage: (dir, fs) => { for (const f of fs) written.set(`${dir}/${f.name}`, { bytes: f.bytes, secret: f.secret === true }); },
    };
    return { deps, written, files };
  }
  const run = async (args: string[], deps: PrintMdmWindowsDeps) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await installMain(['--managed', '--print-mdm', ...args], { root: m.root, euid: 501, platform: 'linux', fetch: noFetch, out: (l) => out.push(l), err: (l) => err.push(l), windowsPrint: deps });
    return { code, out, err };
  };
  it('refuses to emit a deployable package when the native companion was not supplied', async () => {
    const { deps, written, files } = printDeps();
    files.delete('/dl/governagents-hook-windows-x64.exe');
    const result = await run(['--os', 'windows', '--out', '/pkg', '--tenant', 'acme', '--url', 'https://app.example.test', '--binary', '/dl/governagents-windows-x64.exe'], deps);
    expect(result.code).toBe(1);
    expect(result.err.join('\n')).toContain('signed native hook launcher');
    expect(written.size).toBe(0);
  });

  it('golden payloads, pinned and unpinned; every script is printable ASCII and carries the workspace and the --url', () => {
    const pinned = windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'https://app.example.test', release: { sha256: EXE_SHA, publisher: PUBLISHER, version: '1.2.3' } });
    const unpinned = windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'https://app.example.test' });
    const summary = (ps: typeof pinned) => ps.map(({ content, ...meta }) => ({ ...meta, bytes: Buffer.byteLength(content), sha256: createHash('sha256').update(content).digest('hex') }));
    const now = { pinned: summary(pinned), unpinned: summary(unpinned) };
    if (process.env.UPDATE_MDM_GOLDEN === '1') writeFileSync(WIN_GOLDEN, `${JSON.stringify(now, null, 2)}\n`);
    expect(now).toEqual(JSON.parse(readFileSync(WIN_GOLDEN, 'utf8')));
    expect(pinned.map((p) => [p.id, p.filename, p.os, p.runtime])).toEqual([
      ['windows.install-ps1', 'Install-GovernAgents.ps1', 'windows', 'swayantra'], ['windows.detect-ps1', 'Detect-GovernAgents.ps1', 'windows', 'swayantra'],
      ['windows.uninstall-ps1', 'Uninstall-GovernAgents.ps1', 'windows', 'swayantra'], ['windows.readme', 'README.md', 'windows', 'swayantra'],
    ]);
    for (const p of [...pinned, ...unpinned]) expect(p.content).toMatch(/^[\x09\x0a\x0d\x20-\x7e]*$/);
    const install = pinned[0]!.content;
    expect(install).toContain("$Url = 'https://app.example.test'");
    expect(install).toContain("$Tenant = 'acme'");
    expect(install).toContain(`$Expected = '${EXE_SHA}'`);
    expect(install).toContain(`$Publisher = '${PUBLISHER}'`);
    expect(unpinned[0]!.content).toContain("$Expected = ''");
    // A value a single-quoted string cannot carry is refused, not written.
    expect(() => windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'https://app.example.test', release: { sha256: EXE_SHA, publisher: "CN=O'Brien", version: null } })).toThrow('no single quote');
    expect(() => windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'http://app.example.test' })).toThrow('https');
  });

  it('Install-GovernAgents.ps1 checks the signature before it runs anything, then the SHA-256; the token only as a file', () => {
    const [install, detect, uninstall] = windowsDeploymentPayloads({ tenantSlug: 'acme', url: 'https://app.example.test', release: { sha256: EXE_SHA, publisher: PUBLISHER, version: '1.2.3' } });
    const code = install!.content.split('\n').filter((l) => !l.startsWith('#'));
    const at = (re: RegExp) => code.findIndex((l) => re.test(l));
    const sig = at(/Get-AuthenticodeSignature -LiteralPath \$exe/);
    const valid = at(/SignatureStatus\]::Valid/);
    const publisher = at(/SignerCertificate\.Subject -cne \$Publisher/);
    const hash = at(/Get-FileHash -Algorithm SHA256 -LiteralPath \$exe/);
    const runs = at(/^& \$exe @arguments$/);
    expect(sig).toBeGreaterThan(0);
    expect(valid).toBeGreaterThan(sig);
    expect(publisher).toBeGreaterThan(valid);
    expect(hash).toBeGreaterThan(publisher);
    expect(runs).toBeGreaterThan(hash);
    // Nothing else runs anything (no other call operator, Start-Process or Invoke-Expression) before the checks.
    expect(code.filter((l) => /(^|\s)& |Start-Process|Invoke-Expression|\biex\b/.test(l))).toEqual(['& $exe @arguments']);
    expect(install!.content).toContain("$arguments += @('--fleet-token-file', $token)");
    expect(install!.content).not.toMatch(/swyf_/);
    // Detection: the installed binary, its signature and the pinned hash; Uninstall: the signature first.
    expect(detect!.content).toContain(`$Expected = '${EXE_SHA}'`);
    expect(detect!.content).toContain('$env:ProgramW6432');
    const u = uninstall!.content.split('\n');
    expect(u.findIndex((l) => l.includes('Get-AuthenticodeSignature'))).toBeLessThan(u.findIndex((l) => l === '& $installed uninstall --managed'));
  });

  it('--print-mdm --os windows --out writes the folder: the scripts, the pinned binary, and the token file only when passed', async () => {
    const { deps, written } = printDeps();
    const r = await run(['--os', 'windows', '--out', '/pkg', '--tenant', 'acme', '--url', 'https://app.example.test', '--binary', '/dl/governagents-windows-x64.exe'], deps);
    expect(r.err).toEqual([]);
    expect(r.code).toBe(0);
    expect([...written.keys()].sort()).toEqual(['/pkg/Detect-GovernAgents.ps1', '/pkg/Install-GovernAgents.ps1', '/pkg/README.md', '/pkg/Uninstall-GovernAgents.ps1', '/pkg/governagents-hook.exe', '/pkg/governagents-windows-x64.exe']);
    expect(written.get('/pkg/governagents-hook.exe')!.bytes).toEqual(EXE_BYTES);
    expect(written.get('/pkg/governagents-windows-x64.exe')!.bytes).toEqual(EXE_BYTES);
    expect(Buffer.from(written.get('/pkg/Install-GovernAgents.ps1')!.bytes).toString()).toContain(`$Expected = '${EXE_SHA}'`);
    for (const [, f] of written) expect(Buffer.from(f.bytes).toString()).not.toContain('swyf_');
    expect(r.out.join('\n')).toContain(EXE_SHA);
    // With the token file: one more file, the token's, owner-only; never printed.
    const t = printDeps();
    const r2 = await run(['--os', 'windows', '--out', '/pkg2', '--tenant', 'acme', '--url', 'https://app.example.test', '--binary', '/dl/governagents-windows-x64.exe', '--fleet-token-file', '/dl/token.txt'], t.deps);
    expect(r2.code).toBe(0);
    expect(t.written.get('/pkg2/fleet-token')).toEqual({ bytes: new Uint8Array(Buffer.from(`${TOKEN}\n`)), secret: true });
    expect([...t.written].filter(([k]) => k !== '/pkg2/fleet-token').every(([, f]) => !Buffer.from(f.bytes).toString().includes(TOKEN))).toBe(true);
    expect([...r2.out, ...r2.err].join('\n')).not.toContain(TOKEN);
    // A folder already holding files is not written into.
    const r3 = await run(['--os', 'windows', '--out', '/pkg2', '--tenant', 'acme', '--url', 'https://app.example.test', '--binary', '/dl/governagents-windows-x64.exe'], t.deps);
    expect(r3.code).toBe(1);
    expect(r3.err.at(-1)).toContain('not empty');
  });

  it('no package without a pinned publisher, a binary, the workspace and the url; unpinned print says why', async () => {
    const none = printDeps({ publisher: null });
    const r = await run(['--os', 'windows', '--out', '/pkg', '--tenant', 'acme', '--url', 'https://app.example.test', '--binary', '/dl/governagents-windows-x64.exe'], none.deps);
    expect(r.code).toBe(1);
    expect(r.err.at(-1)).toContain('no Windows code-signing publisher is pinned');
    expect(none.written.size).toBe(0);
    const nobin = await run(['--os', 'windows', '--out', '/pkg', '--tenant', 'acme', '--url', 'https://app.example.test'], printDeps().deps);
    expect(nobin.err.at(-1)).toContain('pass --binary');
    const noUrl = await run(['--os', 'windows', '--out', '/pkg', '--tenant', 'acme', '--binary', '/dl/governagents-windows-x64.exe'], printDeps().deps);
    expect(noUrl.err.at(-1)).toContain('--tenant <workspace slug> and --url <origin>');
    expect((await run(['--out', '/pkg', '--tenant', 'acme'], printDeps().deps)).err.at(-1)).toContain('pass --os windows');
    expect((await run(['--os', 'windows', '--fleet-token-file', '/dl/token.txt'], printDeps().deps)).err.at(-1)).toContain('goes with --out');
    // Printed (no --out) with no publisher: the scripts unpinned, and a note says why; only Windows payloads with --os windows.
    const p = await run(['--os', 'windows', '--tenant', 'acme', '--url', 'https://app.example.test', '--json'], none.deps);
    expect(p.code).toBe(0);
    const all = JSON.parse(p.out[0]!) as ReturnType<typeof mdmPayloads>;
    expect(new Set(all.payloads.map((x) => x.os))).toEqual(new Set(['windows']));
    expect(all.payloads.find((x) => x.id === 'windows.install-ps1')!.content).toContain("$Expected = ''");
    expect(all.notes.join('\n')).toContain('not pinned: no Windows code-signing publisher is pinned in this build');
    // On a Windows host the running binary is the default.
    const self = printDeps({ self: '/dl/governagents-windows-x64.exe' });
    expect((await run(['--os', 'windows', '--out', '/pkg3', '--tenant', 'acme', '--url', 'https://app.example.test'], self.deps)).code).toBe(0);
    expect(Buffer.from(self.written.get('/pkg3/Install-GovernAgents.ps1')!.bytes).toString()).toContain("$Version = '1.2.3'");
  });

  it('the console download (fleetMdmPayloads with windows) has the four files, never a token, and no pin', () => {
    const all = fleetMdmPayloads({ vscode: { tenantSlug: 'acme', managedHooksOnly: false, controlledMcp: false, mcpUrl: null }, windows: { tenantSlug: 'acme', url: 'https://app.example.test', release: null } });
    expect(all.payloads.filter((p) => p.runtime === 'swayantra').map((p) => p.id)).toEqual(['windows.install-ps1', 'windows.detect-ps1', 'windows.uninstall-ps1', 'windows.readme']);
    expect(JSON.stringify(all)).not.toContain('swyf_');
    expect(all.notes.at(-1)).toContain('carry no release pin here');
    // Without the option, the earlier list is unchanged (the golden file holds).
    expect(fleetMdmPayloads()).toEqual(managedMdmPayloads());
  });
});
