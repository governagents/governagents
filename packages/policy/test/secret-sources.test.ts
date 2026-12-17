/**
 * Every secret rule comes from an allowed MIT source or is clean-room
 * (assumption 9). Every provider names as
 * missing has a rule, every vendored source has its LICENSE file and a notice
 * entry, and no ported rule enters the catalog before this feature.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ALLOWED_SOURCES,
  buildCatalog,
  compileRuleFiles,
  FORBIDDEN_SOURCES,
  PATHS,
  PORTING_SIGN_OFF,
  portingProblems,
  vendoredSources,
  type Manifest,
} from '../scripts/port-secret-rules';
import type { SecretRuleFile } from '../src/secrets/rule';

const manifest = JSON.parse(readFileSync(PATHS.manifest, 'utf8')) as Manifest;
const MIT = ['betterleaks', 'gitleaks', 'secretlint'];

describe('manifest sources', () => {
  it('allows only the MIT set and clean-room', () => {
    expect(Object.keys(ALLOWED_SOURCES).sort()).toEqual(['clean-room', ...MIT].sort());
    for (const s of MIT) expect(ALLOWED_SOURCES[s as keyof typeof ALLOWED_SOURCES]).toBe('MIT');
  });

  for (const r of manifest.rules) {
    it(`${r.id}: ${r.source} with its licence and provenance`, () => {
      expect(r.source in ALLOWED_SOURCES).toBe(true);
      expect(FORBIDDEN_SOURCES).not.toContain(r.source);
      expect(r.licence).toBe(ALLOWED_SOURCES[r.source]);
      if (r.source === 'clean-room') {
        expect(r.upstreamId).toBeNull();
        expect(r.sourceCommit).toBeNull();
      } else {
        expect(r.upstreamId).toBeTruthy();
        expect(r.sourceCommit).toMatch(/^[0-9a-f]{7,40}$/);
      }
      // Filled: every rule carries a confidence, a class and a provider host set.
      expect(['high', 'medium', 'low']).toContain(r.confidence);
      expect(['live', 'sandbox', 'public', 'elevated']).toContain(r.secretClass);
      expect(Array.isArray(r.providerHosts)).toBe(true);
    });
  }

  it('covers every clean-room gap the plan lists (catalog)', () => {
    const gaps: Record<string, string[]> = {
      'Railway token next to RAILWAY_TOKEN, RAILWAY_API_TOKEN or Project-Access-Token': ['secret.railway-token'],
      'Heroku HRKU-': ['secret.heroku-api-key'],
      'Fly FlyV1 fm2_': ['secret.fly-macaroon'],
      github_pat_: ['secret.github-fine-grained-pat'],
      'Supabase sbp_ and sb_secret_': ['secret.supabase-access-token', 'secret.supabase-secret-key'],
      'Vercel vcp_, vci_, vca_, vcr_, vck_': ['secret.vercel-personal-token', 'secret.vercel-integration-token', 'secret.vercel-app-access-token', 'secret.vercel-app-refresh-token', 'secret.vercel-api-key'],
      'DB URLs with passwords': ['secret.database-url-password'],
      'env assignments ending in TOKEN, SECRET, PASSWORD or API_KEY': ['secret.env-assignment'],
      '--token, --password and curl -u': ['secret.cli-credential-flag', 'secret.curl-user'],
      'Authorization: Basic': ['secret.basic-auth'],
    };
    const cleanRoom = new Set(manifest.rules.filter((r) => r.source === 'clean-room').map((r) => r.id));
    for (const [gap, ids] of Object.entries(gaps)) for (const id of ids) expect({ gap, id, present: cleanRoom.has(id) }).toEqual({ gap, id, present: true });
  });
});

/** A synthetic rule has no SECRET_CLASS_TABLE row, so it carries its confidence, class and host set inline. */
const META = { confidence: 'low', secretClass: 'live', providerHosts: [] as string[] } as const;

describe('the pipeline refuses bad provenance', () => {
  const rule = { id: 'secret.x', description: 'x', regex: 'x', keywords: ['x'], ...META, providerHosts: [] as string[] };
  const file = (over: Partial<SecretRuleFile>): SecretRuleFile => ({ source: 'clean-room', licence: 'Apache-2.0', sourceCommit: null, rules: [rule], ...over });
  const errors = (f: SecretRuleFile) => compileRuleFiles([f]).errors.join('\n');

  it('a forbidden source (TruffleHog is AGPL; Destructive Command Guard bars our use)', () => {
    expect(errors(file({ source: 'trufflehog' as 'gitleaks', licence: 'AGPL-3.0' }))).toMatch(/source trufflehog: forbidden/);
    expect(errors(file({ source: 'Destructive-Command-Guard' as 'gitleaks' }))).toMatch(/forbidden/);
  });
  it('an unknown source', () => {
    expect(errors(file({ source: 'somewhere' as 'gitleaks' }))).toMatch(/not an allowed source/);
  });
  it('the wrong licence for a source', () => {
    expect(errors(file({ source: 'gitleaks', licence: 'Apache-2.0', sourceCommit: 'abc1234', rules: [{ ...rule, upstreamId: 'x' }] }))).toMatch(/licence Apache-2.0 must be MIT/);
    expect(errors(file({ licence: 'MIT' }))).toMatch(/licence MIT must be Apache-2.0/);
  });
  it('a ported source without its commit, or a ported rule without its upstream id', () => {
    expect(errors(file({ source: 'gitleaks', licence: 'MIT', rules: [{ ...rule, upstreamId: 'x' }] }))).toMatch(/needs the upstream commit/);
    expect(errors(file({ source: 'gitleaks', licence: 'MIT', sourceCommit: 'abc1234' }))).toMatch(/needs its upstream id/);
  });
  it('clean-room rules claiming upstream provenance', () => {
    expect(errors(file({ sourceCommit: 'abc1234' }))).toMatch(/clean-room rules have no source commit/);
    expect(errors(file({ rules: [{ ...rule, upstreamId: 'generic-api-key' }] }))).toMatch(/a clean-room rule has no upstream id/);
  });
  it('a well-formed ported file compiles', () => {
    const { rules, errors: errs } = compileRuleFiles([file({ source: 'gitleaks', licence: 'MIT', sourceCommit: 'abc1234', rules: [{ ...rule, upstreamId: 'x' }] })]);
    expect(errs).toEqual([]);
    expect(rules[0]).toMatchObject({ source: 'gitleaks', licence: 'MIT', sourceCommit: 'abc1234', upstreamId: 'x' });
  });
});

describe('the pipeline refuses malformed rules', () => {
  const base = { id: 'secret.x', description: 'x', regex: 'k=(v)', keywords: ['k='], ...META, providerHosts: [] as string[] };
  const errors = (over: Record<string, unknown>) => compileRuleFiles([{ source: 'clean-room', licence: 'Apache-2.0', sourceCommit: null, rules: [{ ...base, ...over } as never] }]).errors.join('\n');

  it('names each problem', () => {
    expect(errors({ id: 'Secret X' })).toMatch(/id must look like/);
    expect(errors({ description: ' ' })).toMatch(/description is required/);
    expect(errors({ keywords: ['K='] })).toMatch(/non-empty lowercase/);
    expect(errors({ keywords: ['k', 'k'] })).toMatch(/duplicate keywords/);
    expect(errors({ stopwords: ['X'] })).toMatch(/stopword/);
    expect(errors({ entropy: 9 })).toMatch(/entropy must be between 0 and 8/);
    expect(errors({ validate: 'luhn' })).toMatch(/unknown validator luhn/);
    expect(errors({ secretGroup: 2 })).toMatch(/secretGroup 2 but the pattern has 1 groups/);
    expect(errors({ regex: '(?=x)' })).toMatch(/regex: lookaround/);
    expect(errors({ allow: ['(?<=x)'] })).toMatch(/allow 0: lookaround/);
  });
  it('a duplicate id', () => {
    const { errors: errs } = compileRuleFiles([{ source: 'clean-room', licence: 'Apache-2.0', sourceCommit: null, rules: [base, base] }]);
    expect(errs.join('\n')).toMatch(/duplicate id/);
  });
});

describe('provider coverage ("no detector for")', () => {
  // Every provider names as missing, with the rules that cover it.
  const PROVIDERS: Record<string, string[]> = {
    OpenAI: ['secret.openai-api-key'],
    Anthropic: ['secret.anthropic-api-key'],
    'Hugging Face': ['secret.huggingface-access-token'],
    npm: ['secret.npm-access-token', 'secret.npmrc-auth'],
    PyPI: ['secret.pypi-api-token'],
    GitLab: ['secret.gitlab-token', 'secret.gitlab-session-cookie'],
    github_pat_: ['secret.github-fine-grained-pat'],
    Vercel: ['secret.vercel-personal-token', 'secret.vercel-integration-token', 'secret.vercel-app-access-token', 'secret.vercel-app-refresh-token', 'secret.vercel-api-key'],
    Netlify: ['secret.netlify-token', 'secret.netlify-auth-token'],
    Heroku: ['secret.heroku-api-key'],
    Fly: ['secret.fly-macaroon'],
    Railway: ['secret.railway-token'],
    Supabase: ['secret.supabase-access-token', 'secret.supabase-secret-key'],
    Azure: ['secret.azure-account-key', 'secret.azure-shared-access-key', 'secret.azure-sas-signature'],
    'AWS secret keys': ['secret.aws-secret-access-key', 'secret.aws-session-token'],
    'DB URLs': ['secret.database-url-password'],
  };
  const ids = new Set(manifest.rules.map((r) => r.id));

  it('names all sixteen providers', () => {
    expect(Object.keys(PROVIDERS)).toHaveLength(16);
  });
  for (const [provider, rules] of Object.entries(PROVIDERS)) {
    it(`${provider} has at least one rule, and every rule listed for it is in the catalog`, () => {
      expect(rules.length).toBeGreaterThan(0);
      for (const id of rules) expect({ provider, id, present: ids.has(id) }).toEqual({ provider, id, present: true });
    });
  }
  it('every provider rule cites the vendor documentation it follows', () => {
    const byId = new Map(manifest.rules.map((r) => [r.id, r]));
    for (const id of Object.values(PROVIDERS).flat()) {
      expect({ id, references: (byId.get(id)?.references.length ?? 0) > 0 }).toEqual({ id, references: true });
    }
  });
});

describe('vendored sources and notices', () => {
  const notices = existsSync(PATHS.notices) ? readFileSync(PATHS.notices, 'utf8') : '';

  it('THIRD_PARTY_NOTICES.md exists', () => {
    expect(notices.length).toBeGreaterThan(0);
  });

  for (const source of vendoredSources()) {
    it(`${source}: an allowed MIT source with its LICENSE file and a notice entry`, () => {
      expect(MIT).toContain(source);
      const licence = join(PATHS.vendor, source, 'LICENSE');
      expect(existsSync(licence)).toBe(true);
      expect(readFileSync(licence, 'utf8')).toMatch(/\bMIT License\b|Permission is hereby granted, free of charge/);
      expect(notices).toMatch(new RegExp(`^## ${source}\\b`, 'mi'));
    });
  }

  it('every ported source in the manifest is vendored', () => {
    const vendored = new Set(vendoredSources());
    for (const s of new Set(manifest.rules.filter((r) => r.source !== 'clean-room').map((r) => r.source))) expect({ s, vendored: vendored.has(s) }).toEqual({ s, vendored: true });
  });

  it('vendoredSources lists only directories, sorted, and nothing when the folder is missing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vendor-'));
    try {
      expect(vendoredSources(join(dir, 'missing'))).toEqual([]);
      mkdirSync(join(dir, 'secretlint'));
      mkdirSync(join(dir, 'gitleaks'));
      expect(vendoredSources(dir)).toEqual(['gitleaks', 'secretlint']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('maintainer gates ported rules', () => {
  const ported: SecretRuleFile = { source: 'gitleaks', licence: 'MIT', sourceCommit: 'abc1234', rules: [{ id: 'secret.x', description: 'x', regex: 'x', keywords: ['x'], upstreamId: 'x', ...META, providerHosts: [] }] };
  const clean: SecretRuleFile = { source: 'clean-room', licence: 'Apache-2.0', sourceCommit: null, rules: [] };

  it('while this is not yes, the catalog is clean-room only and nothing is vendored', () => {
    if (PORTING_SIGN_OFF.state === 'yes') return;
    expect(manifest.rules.every((r) => r.source === 'clean-room')).toBe(true);
    expect(vendoredSources()).toEqual([]);
  });

  it('refuses a ported file unless this is recorded as yes, with who and when', () => {
    expect(portingProblems([clean], { ...PORTING_SIGN_OFF, state: 'open' })).toEqual([]);
    expect(portingProblems([clean, ported], { decision: 8, state: 'open', recordedBy: null, recordedOn: null }).join('\n')).toMatch(/ported rules \(gitleaks\) need the porting decision recorded as yes; it is open/);
    expect(portingProblems([ported], { decision: 8, state: 'no', recordedBy: 'maintainer', recordedOn: '2026-11-02' }).join('\n')).toMatch(/it is no/);
    expect(portingProblems([ported], { decision: 8, state: 'yes', recordedBy: null, recordedOn: null }).join('\n')).toMatch(/does not say who recorded it and when/);
    expect(portingProblems([ported], { decision: 8, state: 'yes', recordedBy: 'maintainer', recordedOn: '2026-11-02' })).toEqual([]);
  });

  it('buildCatalog refuses the ported file before probing anything', () => {
    const out = buildCatalog([ported], { previous: null, signOff: { decision: 8, state: 'open', recordedBy: null, recordedOn: null } });
    expect(out.ok).toBe(false);
    expect(out.probes).toEqual([]);
    expect(out.problems.join('\n')).toMatch(/the porting decision/);
  });
});
