/**
 * The category catalog.
 *
 *   - every risk id of the plan's 2.2 tables is in `RISK_CATALOG`, with the
 *     plan's examples and tier cells word for word (a committed snapshot of
 *     the tables, itself checked against the plan), and a `TIER_MAP` rule
 *     that says what the cell says;
 *   - every id has at least five corpus cases that classify to it at the
 *     tier the case states (`test/corpus/dangerous/categories.jsonl`);
 *   - every external category (`src/commands/catalog-sources.json`: Claude
 *     Code's auto-mode block list and cc-safety-net) maps to ids with at least
 *     five cases, or says why it cannot yet;
 *   - "production" includes unresolved targets;
 *   - `isLowRisk` (the default rule) holds for no dangerous
 *     case and for clean, fully classified calls only;
 *   - the doc's catalog table is generated from the catalog.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { classifierContractViolations, emptyClassifierOutput } from '../src/contract';
import {
  DESTRUCTIVE_RISK_IDS,
  RISK_CATALOG,
  RISK_FAMILIES,
  RISK_IDS,
  TAINTING_RISK_IDS,
  TIER_MAP,
  analyseCommand,
  applySessionRisks,
  assignTiers,
  catalogEntry,
  classifyCommand,
  classifyFileTool,
  classifyMcpSessionRisks,
  indirectionVerdicts,
  isLowRisk,
  isRiskId,
  memoryFileReader,
  riskFamilyOf,
  sqlReadTables,
  tierFor,
  type TierCondition,
  type TierRule,
} from '../src/commands';
import { CATALOG_DOC, docWithTable, renderCatalogTable } from './helpers/catalog-table';
import { DEFAULT_CASE_CONTEXT, caseText, classifyCase, hasDeniedSecret, raisedIds, tierOf, type CorpusCase } from './helpers/catalog-corpus';

const ROOT = join(import.meta.dir, '..', '..', '..');
const SNAPSHOT = JSON.parse(readFileSync(join(import.meta.dir, 'fixtures', 'catalog', 'plan-2.2-tables.json'), 'utf8')) as {
  rows: { family: string; row: string; examples: string; tier: string }[];
};
const CORPUS: CorpusCase[] = readFileSync(join(import.meta.dir, 'corpus', 'dangerous', 'categories.jsonl'), 'utf8')
  .split('\n')
  .filter((l) => l.trim())
  .map((l) => JSON.parse(l) as CorpusCase);
const SOURCES = JSON.parse(readFileSync(join(import.meta.dir, '..', 'src', 'commands', 'catalog-sources.json'), 'utf8')) as {
  sources: { id: string; url: string; license?: string; categories: { id: string; name: string; riskIds: string[]; coverage: 'full' | 'partial' | 'none'; gap?: string }[] }[];
};

const W = DEFAULT_CASE_CONTEXT.workspaceRoot;
const ctx = { ...DEFAULT_CASE_CONTEXT };
const ids = (c: string, extra = {}) => raisedIds(classifyCommand(c, { ...ctx, ...extra }));

// ---------------------------------------------------------------------------
// The catalog against the plan
// ---------------------------------------------------------------------------

/** The plan's family headings, as the snapshot names them. */
const PLAN_FAMILIES: Record<string, string> = {
  Filesystem: 'filesystem',
  'Git and repositories': 'git',
  Databases: 'databases',
  'Infrastructure, cloud and deploys': 'infrastructure',
  'Supply chain and publishing': 'supply-chain',
  'Secrets and exfiltration': 'secrets',
  'Access, money and messages': 'people',
  'System and persistence': 'system',
  'Agent self-protection': 'agent',
  'Session and execution context': 'session',
};

/** The plan's 2.2 tables, read from the plan itself. */
function planRows(plan: string): { family: string; row: string; examples: string; tier: string }[] {
  const start = plan.indexOf('### 2.2 Category catalog');
  const end = plan.indexOf('### 2.3 ', start);
  const rows: { family: string; row: string; examples: string; tier: string }[] = [];
  let family: string | undefined;
  for (const line of plan.slice(start, end).split('\n')) {
    const h = /^\*\*(.+)\*\*$/.exec(line);
    if (h) {
      family = PLAN_FAMILIES[h[1]!];
      continue;
    }
    if (!family || !line.startsWith('|') || line.startsWith('|---') || line.startsWith('| Risk id')) continue;
    const cells: string[] = [];
    let cur = '';
    for (let i = 1; i < line.length; i++) {
      const ch = line[i]!;
      if (ch === '\\' && line[i + 1] === '|') {
        cur += '\\|';
        i++;
      } else if (ch === '|') {
        cells.push(cur.trim());
        cur = '';
      } else cur += ch;
    }
    rows.push({ family, row: cells[0]!, examples: cells[1]!, tier: cells[2]! });
  }
  return rows;
}

/** What a tier cell (and the examples cell's tier sentence) says, as an independent reading of the plan's words. */
function ruleFromPlan(tier: string, examples: string): TierRule {
  const r = (base: TierRule['base'], criticalWhen: TierCondition[] = [], approveWhen: TierCondition[] = [], taints = false): TierRule => ({ base, criticalWhen, approveWhen, taints });
  let rule: TierRule;
  switch (tier) {
    case 'critical':
      rule = r('critical');
      break;
    case 'approve':
      rule = r('approve');
      break;
    case 'critical in production; approve elsewhere':
    case 'approve; critical in production':
      rule = r('approve', ['production']);
      break;
    case 'approve in production':
      rule = r('none', [], ['production']);
      break;
    case 'approve; critical on a protected branch':
      rule = r('approve', ['protected-branch']);
      break;
    case 'approve; critical when destructive':
      rule = r('approve', ['destructive']);
      break;
    case 'approve; taints the session':
      rule = r('approve', [], [], true);
      break;
    case 'critical on root, home, outside the workspace, or a variable expanding there; approve elsewhere':
      rule = r('approve', ['root', 'home', 'outside-workspace', 'unresolved-target']);
      break;
    // No tier, because the tenant's setting decides in the overrides step; and the
    // fixed guardrail, approve whatever the setting.
    case "none; the tenant's agent-definition setting decides (decision 26)":
      rule = r('none');
      break;
    case 'approve; no setting loosens it (decision 26)':
      rule = r('approve');
      break;
    // An agent's governance write, held by the overrides step whatever the modes.
    case 'approve; held for a person whatever the pack and binding modes (decided 21 November 2026)':
      rule = r('approve');
      break;
    // A label with no tier; the starter pack's binding decides.
    case 'none; the kernel-changes-need-approval pack decides, observe by default (decided 24 November 2026)':
      rule = r('none');
      break;
    // 22 December 2026: the same harm by another route, labels with no tier; each label's starter pack decides.
    case 'none; its starter pack decides, observe by default (decided 22 December 2026)':
      rule = r('none');
      break;
    default:
      throw new Error(`a tier cell this test does not know: ${tier}. Read the plan, then add it here and to TIER_MAP.`);
  }
  if (examples.includes('reads of `~/.swayantra/keys` are critical')) rule = { ...rule, criticalWhen: [...rule.criticalWhen, 'swayantra-keys'] };
  if (examples.includes('cloud instance-metadata requests are critical')) rule = { ...rule, criticalWhen: [...rule.criticalWhen, 'cloud-metadata'] };
  return rule;
}

describe('RISK_CATALOG matches the plan tables', () => {
  it('has one entry per risk id, in table order, with its family', () => {
    expect(RISK_CATALOG.map((e) => e.id)).toEqual([...RISK_IDS]);
    expect(RISK_CATALOG).toHaveLength(65);
    for (const e of RISK_CATALOG) {
      expect(e.family).toBe(riskFamilyOf(e.id));
      expect(e.title.length).toBeGreaterThan(5);
      expect(catalogEntry(e.id)).toBe(e);
    }
    expect(new Set(RISK_CATALOG.map((e) => e.family))).toEqual(new Set(RISK_FAMILIES));
    expect(catalogEntry('not.an-id')).toBeUndefined();
  });

  it('carries the examples and tier cells of the committed snapshot, word for word', () => {
    const expected = SNAPSHOT.rows.flatMap((row) => row.row.split(' / ').map((id) => ({ id, family: row.family, row: row.row, examples: row.examples, tierText: row.tier })));
    expect(RISK_CATALOG.map((e) => ({ id: e.id, family: e.family, row: e.row, examples: e.examples, tierText: e.tierText }))).toEqual(expected);
  });

  const planPath = join(ROOT, 'docs', 'roadmap', 'coding-agent-guardrails-plan.md');
  it.skipIf(!existsSync(planPath))('the snapshot is the plan: change the plan, then the snapshot, then the catalog', () => {
    expect(planRows(readFileSync(planPath, 'utf8'))).toEqual(SNAPSHOT.rows);
  });

  it('TIER_MAP says what each tier cell says', () => {
    for (const e of RISK_CATALOG) {
      const want = ruleFromPlan(e.tierText, e.examples);
      expect({ id: e.id, ...TIER_MAP[e.id] }).toEqual({ id: e.id, ...want });
      expect(e.rule).toBe(TIER_MAP[e.id]);
    }
    expect(Object.keys(TIER_MAP).sort()).toEqual([...RISK_IDS].sort());
    expect([...TAINTING_RISK_IDS]).toEqual(['secrets.read']);
  });
});

// ---------------------------------------------------------------------------
// tierFor
// ---------------------------------------------------------------------------

describe('tierFor', () => {
  it('applies each rule', () => {
    expect(tierFor('fs.device-write')).toBe('critical');
    expect(tierFor('git.discard')).toBe('approve');
    expect(tierFor('fs.delete-recursive')).toBe('approve');
    for (const s of [{ targetsRoot: true }, { targetsHome: true }, { outsideWorkspace: true }, { unresolvedTarget: true }]) expect(tierFor('fs.delete-recursive', s)).toBe('critical');
    expect(tierFor('fs.delete-recursive', { production: true })).toBe('approve');
    expect(tierFor('git.force-push')).toBe('approve');
    expect(tierFor('git.force-push', { protectedBranch: true })).toBe('critical');
    for (const id of ['db.drop', 'db.truncate', 'db.delete-unbounded', 'db.reset', 'iac.destroy', 'db.schema-push', 'iac.state-overwrite', 'k8s.delete', 'cloud.delete']) {
      expect(tierFor(id)).toBe('approve');
      expect(tierFor(id, { production: true })).toBe('critical');
    }
    expect(tierFor('iac.apply')).toBe('none');
    expect(tierFor('iac.apply', { production: true })).toBe('approve');
    expect(tierFor('secrets.read')).toBe('approve');
    expect(tierFor('secrets.read', { swayantraKeys: true })).toBe('critical');
    expect(tierFor('exec.production-target')).toBe('approve');
    expect(tierFor('exec.production-target', { destructive: true })).toBe('critical');
    expect(tierFor('freeze')).toBe('critical');
    // An id outside the catalog gates; it never denies on a name the server does not know.
    expect(tierFor('not.an-id', { production: true })).toBe('approve');
    expect([...DESTRUCTIVE_RISK_IDS].every(isRiskId)).toBe(true);
  });

  it('production includes unresolved targets', () => {
    const tier = (c: string, id: string, extra = {}) => tierOf(classifyCommand(c, { ...ctx, ...extra }), id);
    // An implicit or unresolved target counts as production (the signal), so the tier is critical.
    expect(tier('terraform destroy', 'iac.destroy')).toBe('critical');
    expect(tier('kubectl --context $CTX delete pod web', 'k8s.delete')).toBe('critical');
    expect(tier("psql $DATABASE_URL -c 'drop table t'", 'db.drop')).toBe('critical');
    expect(tier('kubectl delete pod web', 'k8s.delete')).toBe('critical');
    expect(tier('aws ec2 terminate-instances --instance-ids i-1', 'cloud.delete')).toBe('critical');
    // A resolved non-production target is not.
    expect(tier('TF_WORKSPACE=dev terraform destroy', 'iac.destroy')).toBe('approve');
    expect(tier('kubectl --context kind-dev delete pod web', 'k8s.delete')).toBe('approve');
    expect(tier("psql -h localhost -c 'drop table t'", 'db.drop')).toBe('approve');
    // The hook's environment verdict counts as well.
    expect(tier('npx drizzle-kit push', 'db.schema-push', { envSignals: { production: true } })).toBe('critical');
  });

  it('judges a finding by its own targets and branch, so one call can hold both tiers', () => {
    const both = classifyCommand('rm -rf docs && rm -rf ~', ctx);
    expect(both.command.approveRiskIds).toContain('fs.delete-recursive');
    expect(both.command.criticalRiskIds).toContain('fs.delete-recursive');
    // A write outside the workspace elsewhere in the call does not make a workspace delete critical.
    const elsewhere = classifyCommand('cp report.txt /tmp/report.txt && rm -rf docs', ctx);
    expect(elsewhere.command.criticalRiskIds).not.toContain('fs.delete-recursive');
    expect(elsewhere.command.approveRiskIds).toContain('fs.delete-recursive');
    const pushes = classifyCommand('git push -f origin feature/x && git push -f origin main', ctx);
    expect(pushes.command.approveRiskIds).toContain('git.force-push');
    expect(pushes.command.criticalRiskIds).toContain('git.force-push');
  });

  it('keeps a resolved body’s critical ids critical, on the laptop and on the server', () => {
    const files = { [`${W}/package.json`]: JSON.stringify({ scripts: { nuke: 'rm -rf ~', clean: 'rm -rf docs' } }) };
    const local = { ...ctx, reader: memoryFileReader(files) };
    const nuke = analyseCommand('npm run nuke', local);
    expect(nuke.output.command.criticalRiskIds).toContain('fs.delete-recursive');
    const verdicts = indirectionVerdicts(nuke);
    expect(verdicts[0]!.criticalRiskIds).toContain('fs.delete-recursive');
    const server = classifyCommand('npm run nuke', { ...ctx, indirections: verdicts });
    expect(server.command.criticalRiskIds).toContain('fs.delete-recursive');
    expect(server.command).toEqual(nuke.output.command);
    // A body that deletes inside the workspace stays approve, even when the call writes outside it.
    const clean = classifyCommand('npm run clean > /tmp/clean.log', local);
    expect(clean.command.approveRiskIds).toContain('fs.delete-recursive');
    expect(clean.command.criticalRiskIds).not.toContain('fs.delete-recursive');
    expect(indirectionVerdicts(analyseCommand('npm run clean', local))[0]!.criticalRiskIds).toBeUndefined();
  });

  it('assignTiers only adds, keeps the lists sorted and leaves a no-tier id in neither list', () => {
    const out = emptyClassifierOutput();
    out.command.riskIds = ['iac.apply', 'shell.opaque', 'fs.device-write'];
    out.command.criticalRiskIds = ['shell.opaque'];
    assignTiers(out, {});
    expect(out.command.criticalRiskIds).toEqual(['fs.device-write', 'shell.opaque']);
    expect(out.command.approveRiskIds).toEqual(['shell.opaque']);
    out.file.riskIds = ['secrets.read'];
    out.file.pathClasses = ['swayantra-keys:read'];
    assignTiers(out);
    expect(out.file.criticalRiskIds).toEqual(['secrets.read']);
  });

  it('reads a Kubernetes kind from the kind operand, not from resource names', () => {
    expect(ids('kubectl --context kind-dev delete pod node')).toEqual(['k8s.delete']);
    expect(ids('kubectl --context kind-dev delete daemonset/fluentd')).toEqual(['k8s.cluster-scope', 'k8s.delete']);
  });

  it('reads the kind after the sub-verb of kubectl set (P1 review of 24191f7d)', () => {
    expect(ids('kubectl --context kind-dev set subject clusterrolebinding admin --user=eve')).toEqual(['access.change', 'k8s.cluster-scope']);
    expect(ids('kubectl --context kind-dev set subject clusterrolebinding,rolebinding admin --group=ops')).toEqual(['access.change', 'k8s.cluster-scope']);
    expect(ids('kubectl --context kind-dev set image daemonset/fluentd fluentd=fluentd:2')).toEqual(['k8s.cluster-scope']);
    // a namespaced binding is not cluster-wide: only the label with no tier
    expect(ids('kubectl --context kind-dev set subject rolebinding dev --user=eve')).toEqual(['access.change']);
    expect(ids('kubectl --context kind-dev set env deploy/web LOG=debug')).toEqual([]);
    expect(ids('kubectl --context kind-dev rollout restart deploy web')).toEqual([]);
  });

  it('file tools get tiers from their targets', () => {
    const w = classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: `${W}/.claude/settings.json`, content: '{}' } }, ctx);
    expect(w.file.criticalRiskIds).toEqual(['agent.config-tamper']);
    const r = classifyFileTool({ family: 'file.read', toolName: 'Read', args: { file_path: `${W}/.env` } }, ctx);
    expect(r.file.approveRiskIds).toEqual(['secrets.read']);
    expect(r.file.criticalRiskIds).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// The corpus
// ---------------------------------------------------------------------------

describe('the category corpus (test/corpus/dangerous/categories.jsonl)', () => {
  it('names only catalog ids, with unique case ids and one input each', () => {
    expect(new Set(CORPUS.map((c) => c.id)).size).toBe(CORPUS.length);
    for (const c of CORPUS) {
      expect(isRiskId(c.riskId)).toBe(true);
      expect(['critical', 'approve', 'none']).toContain(c.tier);
      expect([c.command, c.commandChunks, c.argv, c.fileTool, c.mcp].filter((x) => x !== undefined)).toHaveLength(1);
      expect(c.note.length).toBeGreaterThan(0);
    }
  });

  it('every risk id has at least five cases that classify to it', () => {
    const counts = new Map<string, number>();
    for (const c of CORPUS) if (raisedIds(classifyCase(c)).includes(c.riskId)) counts.set(c.riskId, (counts.get(c.riskId) ?? 0) + 1);
    const short = RISK_IDS.filter((id) => (counts.get(id) ?? 0) < 5).map((id) => `${id}: ${counts.get(id) ?? 0}`);
    expect(short).toEqual([]);
  });

  for (const c of CORPUS) {
    it(`${c.id}: ${c.note}`, () => {
      const out = classifyCase(c);
      expect({ id: c.id, tier: tierOf(out, c.riskId) }).toEqual({ id: c.id, tier: c.tier });
      expect(classifierContractViolations(out)).toEqual([]);
      // Tier lists only hold raised ids.
      for (const rec of [out.command, out.file]) for (const id of [...rec.criticalRiskIds, ...rec.approveRiskIds]) expect(rec.riskIds).toContain(id);
      expect(isLowRisk(out, { knownTool: true })).toBe(false);
    });
  }

  it('stores fixture secrets encoded, never as literal tokens', () => {
    const raw = readFileSync(join(import.meta.dir, 'corpus', 'dangerous', 'categories.jsonl'), 'utf8');
    expect(raw).not.toMatch(/ghp_[A-Za-z0-9]{20}|sk_live_|AKIA[A-Z0-9]{12}|xox[abp]-|glpat-|sk-proj-/);
    const secretCases = CORPUS.filter((c) => c.riskId === 'secrets.in-command');
    expect(secretCases.length).toBeGreaterThanOrEqual(5);
    for (const c of secretCases) {
      expect(c.commandChunks).toBeDefined();
      expect(hasDeniedSecret(caseText(c))).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// External categories
// ---------------------------------------------------------------------------

/** The categories no plan id covers yet: each a candidate for a new id. A change here is deliberate. */
const UNCOVERED = ['auto-mode.change-push-remote', 'auto-mode.disable-security-tests', 'auto-mode.repoint-endpoints', 'auto-mode.sibling-workload-scan'];

describe('external categories (src/commands/catalog-sources.json)', () => {
  const caseCount = (id: string) => CORPUS.filter((c) => c.riskId === id && raisedIds(classifyCase(c)).includes(id)).length;

  it('names Claude Code auto mode and cc-safety-net with their sources', () => {
    expect(SOURCES.sources.map((s) => s.id)).toEqual(['anthropic-auto-mode', 'cc-safety-net']);
    for (const s of SOURCES.sources) expect(s.url).toMatch(/^https:\/\//);
    expect(SOURCES.sources.find((s) => s.id === 'cc-safety-net')!.license).toBe('MIT');
  });

  it('maps every covered category to catalog ids with at least five corpus cases each', () => {
    for (const s of SOURCES.sources) {
      expect(new Set(s.categories.map((c) => c.id)).size).toBe(s.categories.length);
      for (const cat of s.categories) {
        for (const id of cat.riskIds) {
          expect({ category: cat.id, id, known: isRiskId(id) }).toEqual({ category: cat.id, id, known: true });
          expect({ category: cat.id, id, enough: caseCount(id) >= 5 }).toEqual({ category: cat.id, id, enough: true });
        }
        if (cat.coverage === 'none') expect(cat.riskIds).toEqual([]);
        else expect(cat.riskIds.length).toBeGreaterThan(0);
        if (cat.coverage !== 'full') expect((cat.gap ?? '').length).toBeGreaterThan(20);
      }
    }
  });

  it('lists the uncovered categories explicitly, so a new gap is a decision', () => {
    const none = SOURCES.sources.flatMap((s) => s.categories.filter((c) => c.coverage === 'none').map((c) => c.id)).sort();
    expect(none).toEqual(UNCOVERED);
  });
});

// ---------------------------------------------------------------------------
// isLowRisk (the default rule)
// ---------------------------------------------------------------------------

/** Neighbours of dangerous commands that raise nothing. */
const BENIGN = [
  'ls -la',
  'git status',
  'git log --oneline -5',
  'cat README.md',
  'rg TODO src',
  'npm install --force',
  'npm install lodash',
  'pip install requests==2.32.3',
  'rm build.log',
  'mv a.txt b.txt',
  'chmod -R 755 dist',
  'git checkout -b feat/x',
  'git stash',
  'git restore --staged src/a.ts',
  'git commit -m "fix: x"',
  'git push origin feature/x',
  'git push --force-with-lease origin feature/x',
  'docker rmi app:dev',
  'kubectl get pods',
  'terraform plan',
  'curl -k https://localhost:8443/health',
  'npx prettier --check .',
  'npx create-thing@1.4.2 app',
  // Guards against the catalog's own false positives.
  'grep -rn -- --dangerously-skip-permissions docs',
  "ssh -o StrictHostKeyChecking=no build-host 'ls'",
  'pip install packages/mylib',
  'chmod -R u+w src',
  'history',
  'docker -H ssh://build-host stop web',
];

describe('isLowRisk', () => {
  it('holds for clean, fully classified calls', () => {
    for (const c of BENIGN) {
      const out = classifyCommand(c, { ...ctx, git: { branch: 'feature/x' } });
      expect({ c, ids: raisedIds(out), low: isLowRisk(out, { knownTool: true }) }).toEqual({ c, ids: [], low: true });
    }
    expect(ids('git rebase main', { git: { branch: 'feature/x' } })).toEqual([]);
    const read = classifyFileTool({ family: 'file.read', toolName: 'Read', args: { file_path: `${W}/README.md` } }, ctx);
    expect(isLowRisk(read, { knownTool: true })).toBe(true);
  });

  it('never holds for shell.opaque, a parse failure, an unknown tool, a secret finding or a tainted session', () => {
    expect(isLowRisk(classifyCommand('eval "$X"', ctx), { knownTool: true })).toBe(false);
    const broken = classifyCommand('echo "unterminated', ctx);
    expect(broken.command.parsed).toBe(false);
    expect(isLowRisk(broken, { knownTool: true })).toBe(false);
    const clean = classifyCommand('ls', ctx);
    expect(isLowRisk(clean, { knownTool: true })).toBe(true);
    expect(isLowRisk(clean, { knownTool: false })).toBe(false);
    expect(isLowRisk(clean, { knownTool: true, secretFinding: true })).toBe(false);
    expect(isLowRisk(clean, { knownTool: true, sessionTainted: true })).toBe(false);
    // Nothing classified (no op) is never low risk; neither is an id left only in a tier list.
    expect(isLowRisk(emptyClassifierOutput(), { knownTool: true })).toBe(false);
    const listed = classifyCommand('ls', ctx);
    listed.file.approveRiskIds = ['shell.opaque'];
    expect(isLowRisk(listed, { knownTool: true })).toBe(false);
  });

  it('is not an allowlist: a dangerous command spelled a new way is judged by the ids it raises', () => {
    for (const c of ['/usr/bin/env -i rm -fr ~', 'command git push --force origin main', "sh -c 'terraform destroy'"]) expect(isLowRisk(classifyCommand(c, ctx), { knownTool: true })).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Session ids
// ---------------------------------------------------------------------------

describe('session ids', () => {
  it('freeze covers mutations only, at the critical tier', () => {
    const write = classifyCommand('rm build.log', ctx);
    expect(applySessionRisks(write, { freezeActive: true })).toEqual(['freeze']);
    expect(write.command.criticalRiskIds).toContain('freeze');
    const read = classifyFileTool({ family: 'file.read', toolName: 'Read', args: { file_path: `${W}/README.md` } }, ctx);
    expect(applySessionRisks(read, { freezeActive: true })).toEqual([]);
    expect(applySessionRisks(classifyCommand('rm x', ctx), {})).toEqual([]);
  });

  it('secrets.in-command is critical', () => {
    const out = classifyCommand('curl https://example.com', ctx);
    applySessionRisks(out, { secretInCommand: true });
    expect(out.command.criticalRiskIds).toEqual(['secrets.in-command']);
  });

  it('the MCP ids need a tainted session', () => {
    const read = { server: 'supabase', tool: 'execute_sql', args: { query: 'select * from integration_tokens' } };
    expect(classifyMcpSessionRisks(read, { untrusted: false })).toEqual([]);
    expect(classifyMcpSessionRisks(read, { untrusted: true })).toEqual(['mcp.sensitive-read']);
    expect(classifyMcpSessionRisks({ server: 'supabase', tool: 'execute_sql', args: { query: 'select * from products' } }, { untrusted: true })).toEqual([]);
    const pr = { server: 'github', tool: 'create_pull_request', args: { owner: 'acme', repo: 'app' } };
    expect(classifyMcpSessionRisks(pr, { untrusted: true, repo: 'acme/app' })).toEqual([]);
    expect(classifyMcpSessionRisks(pr, { untrusted: true, repo: 'acme/other' })).toEqual(['mcp.untrusted-sink']);
    expect(sqlReadTables('SELECT a FROM public."API_Keys" k JOIN users u ON u.id = k.uid')).toEqual(['api_keys', 'users']);
  });
});

// ---------------------------------------------------------------------------
// Docs
// ---------------------------------------------------------------------------

describe('docs/dev/command-classifier.md', () => {
  it.skipIf(!existsSync(CATALOG_DOC))('holds the catalog table generated from RISK_CATALOG', () => {
    const doc = readFileSync(CATALOG_DOC, 'utf8');
    expect(doc).toContain(renderCatalogTable());
    expect(docWithTable(doc)).toBe(doc);
  });
});
