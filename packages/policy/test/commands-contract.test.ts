/**
 * The output contract: `toResourceAttributes`,
 * `CONTRACT_FIELDS`, the op list and `deriveActionClass`.
 *
 * Every corpus case's attributes contain no null at any depth, nest at most
 * three levels, hold only contract fields, and reach Cedar without an error
 * from a policy that reads every field.
 */
import { describe, expect, it } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { compileBundle, evaluate, type PolicySource } from '../src/cedar';
import {
  CLASSIFIER_OPS,
  CONTRACT_ATTRIBUTES,
  CONTRACT_FIELDS,
  CONTRACT_RECORDS,
  CONTRACT_SCHEMA,
  IRREVERSIBLE_RISK_IDS,
  NON_WRITE_RISK_IDS,
  RISK_IDS,
  classifyCommand,
  classifyFileTool,
  contractAttributeProblems,
  contractFieldType,
  deriveActionClass,
  isClassifierOp,
  isContractPath,
  opForFamily,
  sentinelAttributes,
  toResourceAttributes,
} from '../src/commands';
import {
  CLASSIFIER_MAX_NESTING,
  CLASSIFIER_OUTPUT_ATTRIBUTES,
  CODING_AGENT_SERVER,
  TOOL_FAMILIES,
  classifierContractViolations,
  codingAgentResourceId,
  contractNesting,
  emptyClassifierOutput,
  type ClassifierOutput,
} from '../src/contract';
import { ACTIONS } from '../src/model';
import * as policy from '../src/index';

const CORPUS = join(import.meta.dir, 'corpus');
/** The secret corpus holds encoded fixtures, not commands. */
const NOT_COMMANDS = new Set(['secrets']);

function jsonlFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (!NOT_COMMANDS.has(name)) out.push(...jsonlFiles(p));
    } else if (name.endsWith('.jsonl')) out.push(p);
  }
  return out;
}

/** Every corpus command, strings and argv arrays. */
function corpus(): Array<string | string[]> {
  const out: Array<string | string[]> = [];
  for (const f of jsonlFiles(CORPUS)) {
    for (const line of readFileSync(f, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      const row = JSON.parse(line) as { command?: unknown };
      if (typeof row.command === 'string') out.push(row.command);
      else if (Array.isArray(row.command) && row.command.every((x) => typeof x === 'string')) out.push(row.command as string[]);
    }
  }
  return out;
}

const WS = { cwd: '/Users/dev/proj', workspaceRoot: '/Users/dev/proj' };

/** A policy that reads every contract leaf: generated from `CONTRACT_FIELDS`, so a new field is read too. */
function readsEveryField(): string {
  const reads = CONTRACT_FIELDS.map((f) => {
    const r = `resource.${f.path}`;
    if (f.type === 'string') return `${r} == "__never__"`;
    if (f.type === 'boolean') return `(${r} && false)`;
    return `${r}.contains("__never__")`;
  });
  return `forbid(principal, action, resource) when { ${reads.join(' || ')} };\npermit(principal, action, resource);`;
}

const SOURCE: Omit<PolicySource, 'cedar' | 'policySlug'> = { policyId: 'p1', version: 1, bindingId: 'b1', mode: 'enforce' };

describe('the schema', () => {
  it('is exactly the ClassifierOutput, field for field', () => {
    const shape = (v: unknown): unknown => {
      if (typeof v === 'string') return 'string';
      if (typeof v === 'boolean') return 'boolean';
      if (Array.isArray(v)) return 'string[]';
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, shape(x)]));
    };
    expect(CONTRACT_SCHEMA as unknown).toEqual(shape(emptyClassifierOutput()));
    expect([...CONTRACT_ATTRIBUTES]).toEqual([...CLASSIFIER_OUTPUT_ATTRIBUTES]);
  });

  it('lists every leaf for the pack validator, and the records above them', () => {
    expect(CONTRACT_FIELDS.map((f) => f.path)).toEqual([
      'op',
      'command.riskIds',
      'command.criticalRiskIds',
      'command.approveRiskIds',
      'command.programs',
      'command.wrappers',
      'command.remote',
      'command.parsed',
      'command.production',
      'command.http.method',
      'command.http.host',
      'command.http.path',
      'command.http.graphqlOperations',
      'file.riskIds',
      'file.criticalRiskIds',
      'file.approveRiskIds',
      'file.pathClasses',
      'file.outsideWorkspace',
      'file.targetsRoot',
      'file.targetsHome',
      'file.symlinkEscape',
      'classifierVersion',
    ]);
    expect([...CONTRACT_RECORDS]).toEqual(['command', 'command.http', 'file']);
    expect(contractFieldType('command.http.graphqlOperations')).toBe('string[]');
    expect(contractFieldType('command.parsed')).toBe('boolean');
    expect(contractFieldType('command')).toBeUndefined();
    for (const p of ['op', 'command', 'command.http', 'file.pathClasses']) expect(isContractPath(p)).toBe(true);
    for (const p of ['command.nope', 'resource.op', 'file.path', 'command.http.body', 'context.arguments', '']) expect(isContractPath(p)).toBe(false);
    for (const f of CONTRACT_FIELDS) expect(f.path.split('.').length - 1).toBeLessThan(CLASSIFIER_MAX_NESTING);
  });

  it('has an op for every tool family, and only known ops', () => {
    for (const f of TOOL_FAMILIES) {
      const op = opForFamily(f);
      expect(op === '' || isClassifierOp(op)).toBe(true);
    }
    expect(opForFamily('other')).toBe('');
    expect(opForFamily('shell')).toBe('shell.exec');
    expect(CLASSIFIER_OPS).toContain('sampling.create');
    expect(CLASSIFIER_OPS).toContain('http.request');
    expect(isClassifierOp('nope')).toBe(false);
  });
});

describe('toResourceAttributes', () => {
  it('fills every missing or null field with its sentinel and drops what is not in the contract', () => {
    const partial = { op: 'shell.exec', command: { riskIds: ['b', 'a', 'b', 3], remote: null, parsed: 'yes', http: null, extra: 'x' }, file: undefined, stray: { deep: 1 } };
    const attrs = toResourceAttributes(partial as unknown as Record<string, unknown>);
    expect(attrs).toEqual({
      ...sentinelAttributes(),
      op: 'shell.exec',
      command: { ...sentinelAttributes().command, riskIds: ['a', 'b'] },
    });
    expect(classifierContractViolations(attrs)).toEqual([]);
    expect(contractAttributeProblems(attrs)).toEqual([]);
    expect(toResourceAttributes(null as unknown as Record<string, unknown>)).toEqual(sentinelAttributes());
    expect(toResourceAttributes(emptyClassifierOutput())).toEqual(emptyClassifierOutput());
  });

  it('sorts the sets, keeps the order of programs, and hands out fresh objects', () => {
    const out = emptyClassifierOutput();
    out.command.riskIds = ['shell.opaque', 'db.drop', 'db.drop'];
    out.command.programs = ['rm', 'git', 'rm'];
    out.command.wrappers = ['sudo', 'env', 'sudo'];
    out.file.pathClasses = ['ci-config', 'agent-config'];
    const a = toResourceAttributes(out);
    expect(a.command.riskIds).toEqual(['db.drop', 'shell.opaque']);
    expect(a.command.programs).toEqual(['rm', 'git', 'rm']);
    expect(a.command.wrappers).toEqual(['sudo', 'env']);
    expect(a.file.pathClasses).toEqual(['agent-config', 'ci-config']);
    a.command.riskIds.push('x');
    expect(out.command.riskIds).toEqual(['shell.opaque', 'db.drop', 'db.drop']);
    expect(toResourceAttributes(a)).not.toBe(a);
    expect(toResourceAttributes(toResourceAttributes(out))).toEqual(toResourceAttributes(out));
  });

  it('reports fields outside the contract', () => {
    expect(contractAttributeProblems({ ...sentinelAttributes(), nope: 'x' })).toEqual(['nope: not a contract field']);
    expect(contractAttributeProblems({ ...sentinelAttributes(), command: { ...sentinelAttributes().command, extra: [] } })).toEqual(['command.extra: not a contract field']);
  });
});

describe('every corpus case keeps the contract', () => {
  const cases = corpus();
  const bundle = compileBundle([{ ...SOURCE, policySlug: 'reads-every-field', cedar: readsEveryField() }]);
  const principal = { id: 'a1', slug: 'agent', runtime: 'claude-code', riskTier: 'standard' };

  it('has a corpus to check (the parser seed, the path and production cases)', () => {
    expect(cases.length).toBeGreaterThan(200);
  });

  it('no null at any depth, at most three levels, only contract fields', () => {
    const problems: string[] = [];
    for (const c of cases) {
      const out = classifyCommand(c, WS);
      const attrs = toResourceAttributes(out);
      for (const p of [...classifierContractViolations(out), ...contractAttributeProblems(attrs)]) problems.push(`${JSON.stringify(c)}: ${p}`);
      for (const [k, v] of Object.entries(attrs)) if (contractNesting(v) > CLASSIFIER_MAX_NESTING) problems.push(`${JSON.stringify(c)}: ${k} nests too deep`);
      // classifyCommand already returns the canonical form.
      if (JSON.stringify(attrs) !== JSON.stringify(toResourceAttributes(attrs))) problems.push(`${JSON.stringify(c)}: not idempotent`);
      if (out.op !== 'shell.exec') problems.push(`${JSON.stringify(c)}: op ${out.op}`);
    }
    expect(problems).toEqual([]);
  });

  it('reaches Cedar with no error from a policy that reads every field', () => {
    const errors: string[] = [];
    for (const c of cases) {
      const attrs = toResourceAttributes(classifyCommand(c, WS));
      const r = evaluate(bundle, {
        principal,
        action: ACTIONS.toolCall,
        resource: { id: codingAgentResourceId('shell'), server: CODING_AGENT_SERVER, name: 'shell', actionClass: deriveActionClass(attrs), attributes: attrs },
      });
      if (r.errors.length || r.decision !== 'allow') errors.push(`${JSON.stringify(c)}: ${r.decision} ${JSON.stringify(r.errors)}`);
    }
    expect(errors).toEqual([]);
  });

  it('a policy can read what this adds', () => {
    const reads = compileBundle([{ ...SOURCE, policySlug: 'reads-paths', cedar: `forbid(principal, action, resource) when {
      resource.op == "shell.exec" && resource.file.riskIds.contains("agent.config-tamper") && resource.file.pathClasses.contains("agent-config")
    };
    forbid(principal, action, resource) when { resource.command.production && resource.file.targetsHome };
    permit(principal, action, resource);` }]);
    const decide = (command: string) => evaluate(reads, {
      principal,
      action: ACTIONS.toolCall,
      resource: { id: codingAgentResourceId('shell'), server: CODING_AGENT_SERVER, name: 'shell', actionClass: 'irreversible-write', attributes: toResourceAttributes(classifyCommand(command, WS)) },
    });
    expect(decide('echo x > .claude/settings.json').decision).toBe('deny');
    expect(decide('echo x > notes.txt').decision).toBe('allow');
    expect(decide('ssh prod-1 rm -rf ~').decision).toBe('deny');
    expect(decide('rm -rf ~/scratch').decision).toBe('allow');
    for (const c of ['echo x > .claude/settings.json', 'ssh prod-1 rm -rf ~']) expect(decide(c).errors).toEqual([]);
  });
});

describe('deriveActionClass', () => {
  const out = (op: string, f: (o: ClassifierOutput) => void = () => {}): ClassifierOutput => {
    const o = emptyClassifierOutput();
    o.op = op;
    f(o);
    return o;
  };

  it('gives the op its base class', () => {
    expect(deriveActionClass(out('file.read'))).toBe('informational');
    expect(deriveActionClass(out('web.fetch'))).toBe('informational');
    expect(deriveActionClass(out('sampling.create'))).toBe('informational');
    expect(deriveActionClass(out('prompt.submit'))).toBe('informational');
    expect(deriveActionClass(out('file.write'))).toBe('reversible-write');
    expect(deriveActionClass(out('file.delete'))).toBe('irreversible-write');
    expect(deriveActionClass(out('shell.exec', (o) => { o.command.parsed = true; }))).toBe('reversible-write');
    expect(deriveActionClass(out('shell.exec'))).toBe('irreversible-write');
    expect(deriveActionClass(out('http.request', (o) => { o.command.http.method = 'get'; }))).toBe('informational');
    expect(deriveActionClass(out('http.request', (o) => { o.command.http.method = 'POST'; }))).toBe('reversible-write');
    expect(deriveActionClass(out('http.request', (o) => { o.command.http.method = 'DELETE'; }))).toBe('irreversible-write');
    expect(deriveActionClass(out(''))).toBe('reversible-write');
    expect(deriveActionClass(out('mcp.call'), 'informational')).toBe('informational');
  });

  it('lifts it with risk ids, never lowers it below the caller\'s fallback, and keeps a more specific fallback', () => {
    expect(deriveActionClass(out('file.read', (o) => { o.file.riskIds = ['secrets.read']; }))).toBe('informational');
    expect(deriveActionClass(out('file.write', (o) => { o.file.riskIds = ['agent.config-tamper']; }))).toBe('irreversible-write');
    expect(deriveActionClass(out('file.read', (o) => { o.file.riskIds = ['persistence.write']; }))).toBe('reversible-write');
    expect(deriveActionClass(out('shell.exec', (o) => { o.command.parsed = true; o.file.riskIds = ['history.wipe']; }))).toBe('irreversible-write');
    expect(deriveActionClass(out('file.read', (o) => { o.command.criticalRiskIds = ['freeze']; }))).toBe('irreversible-write');
    expect(deriveActionClass(out('file.read', (o) => { o.command.riskIds = ['not.a-catalog-id']; }))).toBe('irreversible-write');
    expect(deriveActionClass(out('mcp.call', (o) => { o.command.riskIds = ['db.drop']; }), 'informational')).toBe('irreversible-write');
    expect(deriveActionClass(out('file.read'), 'reversible-write')).toBe('reversible-write');
    expect(deriveActionClass(out('mcp.call', (o) => { o.command.riskIds = ['db.drop']; }), 'financial')).toBe('financial');
  });

  it('every catalog id is sorted into exactly one group', () => {
    for (const id of [...IRREVERSIBLE_RISK_IDS, ...NON_WRITE_RISK_IDS]) expect(RISK_IDS as readonly string[]).toContain(id);
    for (const id of IRREVERSIBLE_RISK_IDS) expect(NON_WRITE_RISK_IDS.has(id)).toBe(false);
  });

  it('derives from real classifications', () => {
    expect(deriveActionClass(classifyCommand('git status'))).toBe('reversible-write');
    expect(deriveActionClass(classifyCommand('echo x > ~/.claude/settings.json'))).toBe('irreversible-write');
    expect(deriveActionClass(classifyCommand('echo "unterminated'))).toBe('irreversible-write');
    expect(deriveActionClass(classifyFileTool({ family: 'file.read', toolName: 'Read', args: { file_path: '/x/README.md' } }))).toBe('informational');
    expect(deriveActionClass(classifyFileTool({ family: 'file.write', toolName: 'Write', args: { file_path: '/x/README.md' } }))).toBe('reversible-write');
  });
});

describe('exports', () => {
  it('the main entry re-exports the contract helpers', () => {
    expect(policy.toResourceAttributes).toBe(toResourceAttributes);
    expect(policy.CONTRACT_FIELDS).toBe(CONTRACT_FIELDS);
    expect(policy.deriveActionClass).toBe(deriveActionClass);
  });
});
