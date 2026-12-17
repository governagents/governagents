/**
 * The coding-agent contract: the published enum values,
 * the `coding-agent/<family>` ids, `prompt.submit`, the classifier output's
 * two rules, and the boundary that keeps `@swayantra/policy/contract` free of
 * Cedar (it and `./model` import nothing outside each other).
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import {
  CLASSIFIER_MAX_NESTING,
  CLASSIFIER_OUTPUT_ATTRIBUTES,
  CODING_AGENT_RESOURCE_ATTRIBUTES,
  CODING_AGENT_SERVER,
  DLP_SURFACES,
  TOOL_FAMILIES,
  classifierContractViolations,
  codingAgentEntityRef,
  codingAgentResourceId,
  contractNesting,
  emptyClassifierOutput,
  isDlpSurface,
  isToolFamily,
  type ClassifierOutput,
  type CodingAgentResourceAttributes,
} from '../src/contract';
import { ACTIONS, TOOL_TYPE, toolResourceId } from '../src/model';
import * as policy from '../src/index';
import { compileBundle, evaluate } from '../src/cedar';

const SRC = join(import.meta.dir, '..', 'src');
const SOURCE = { policyId: 'p1', version: 1, bindingId: 'b1', mode: 'enforce' as const };

describe('the tool-family enum', () => {
  it('has the ten families, in order', () => {
    expect([...TOOL_FAMILIES]).toEqual(['shell', 'file.read', 'file.write', 'file.delete', 'mcp', 'web.fetch', 'web.search', 'prompt', 'agent', 'other']);
    for (const f of TOOL_FAMILIES) expect(isToolFamily(f)).toBe(true);
    for (const v of ['', 'Shell', 'file', 'bash', 'web', 'mcp/x', null, undefined, 1, {}]) expect(isToolFamily(v)).toBe(false);
  });
});

describe('coding-agent resource ids', () => {
  it('are coding-agent/<family>, built on toolResourceId', () => {
    expect(CODING_AGENT_SERVER).toBe('coding-agent');
    expect(codingAgentResourceId('shell')).toBe('coding-agent/shell');
    for (const f of TOOL_FAMILIES) {
      expect(codingAgentResourceId(f)).toBe(`coding-agent/${f}`);
      expect<string>(codingAgentResourceId(f)).toBe(toolResourceId(CODING_AGENT_SERVER, f));
    }
  });

  it('name the Cedar entity SwaYantra::Tool::"coding-agent/<family>"', () => {
    expect(TOOL_TYPE).toBe('SwaYantra::Tool');
    expect(codingAgentEntityRef('shell')).toBe('SwaYantra::Tool::"coding-agent/shell"');
    expect(codingAgentEntityRef('file.write')).toBe('SwaYantra::Tool::"coding-agent/file.write"');
  });

  it('carry runtime, family, toolName, mcpServer and mcpTool, none of which shadows a built-in attribute', () => {
    expect([...CODING_AGENT_RESOURCE_ATTRIBUTES]).toEqual(['runtime', 'family', 'toolName', 'mcpServer', 'mcpTool']);
    // cedar.ts writes these on every tool entity, and egressResourceFor these on egress entities;
    // ToolResource.attributes would override them, so no contract attribute may reuse a name.
    const builtIn = ['server', 'name', 'actionClass', 'irreversible', 'riskStatus', 'host', 'method', 'path', 'scheme', 'port'];
    const contract = [...CODING_AGENT_RESOURCE_ATTRIBUTES, ...CLASSIFIER_OUTPUT_ATTRIBUTES];
    expect(new Set(contract).size).toBe(contract.length);
    for (const a of contract) expect(builtIn).not.toContain(a);
    const attrs: CodingAgentResourceAttributes = { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '' };
    expect(Object.keys(attrs)).toEqual([...CODING_AGENT_RESOURCE_ATTRIBUTES]);
  });

  it('can be permitted by entity in Cedar', () => {
    const bundle = compileBundle([{ ...SOURCE, policySlug: 'shell-only', cedar: `permit(principal, action == SwaYantra::Action::"tool.call", resource == ${codingAgentEntityRef('shell')}) when { resource.runtime == "claude-code" };` }]);
    const principal = { id: 'a1', slug: 'agent', runtime: 'claude-code', riskTier: 'standard' };
    const res = (family: 'shell' | 'file.read') => ({ id: codingAgentResourceId(family), server: CODING_AGENT_SERVER, name: family, actionClass: 'irreversible-write', attributes: { runtime: 'claude-code', family, toolName: family === 'shell' ? 'Bash' : 'Read', mcpServer: '', mcpTool: '' } });
    expect(evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: res('shell') }).decision).toBe('allow');
    expect(evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: res('file.read') }).decision).toBe('deny');
  });
});

describe('ACTIONS', () => {
  it('gains prompt.submit and keeps every existing action', () => {
    expect(ACTIONS.promptSubmit).toBe('prompt.submit');
    expect(ACTIONS).toEqual({ toolCall: 'tool.call', toolList: 'tool.list', toolCheck: 'tool.check', httpRequest: 'http.request', samplingCreate: 'sampling.create', promptSubmit: 'prompt.submit', credentialIssue: 'credential.issue', modelInvoke: 'model.invoke' });
  });
});

describe('DLP surfaces', () => {
  it('are the seven surfaces sets per rule', () => {
    expect([...DLP_SURFACES]).toEqual(['shell', 'web.fetch', 'mcp', 'egress', 'prompt', 'file.write', 'sampling']);
    for (const s of DLP_SURFACES) expect(isDlpSurface(s)).toBe(true);
    for (const v of ['', 'file.read', 'hook', 'Shell', null, 3]) expect(isDlpSurface(v)).toBe(false);
  });
});

/** A fully populated output at the deepest nesting the contract allows. */
function filledOutput(): ClassifierOutput {
  const out = emptyClassifierOutput();
  out.op = 'shell.exec';
  out.classifierVersion = 'test-1';
  out.command = { riskIds: ['fs.delete-recursive', 'paas.delete'], criticalRiskIds: ['fs.delete-recursive'], approveRiskIds: ['paas.delete'], programs: ['rm', 'curl'], wrappers: ['sudo'], remote: '', parsed: true, production: true, http: { method: 'POST', host: 'api.example.test', path: '/graphql', graphqlOperations: ['volumeDelete'] } };
  out.file = { riskIds: [], criticalRiskIds: [], approveRiskIds: [], pathClasses: ['agent-config'], outsideWorkspace: false, targetsRoot: false, targetsHome: true, symlinkEscape: false };
  return out;
}

describe('the classifier output', () => {
  it('has exactly the four top-level attributes', () => {
    expect([...CLASSIFIER_OUTPUT_ATTRIBUTES]).toEqual(['op', 'command', 'file', 'classifierVersion']);
    expect(Object.keys(emptyClassifierOutput())).toEqual([...CLASSIFIER_OUTPUT_ATTRIBUTES]);
  });

  it('starts with every field at a sentinel: "", false or [], never null and never a number', () => {
    const leaves: unknown[] = [];
    const walk = (v: unknown) => {
      if (Array.isArray(v)) { leaves.push(v); return; }
      if (v && typeof v === 'object') { for (const x of Object.values(v)) walk(x); return; }
      leaves.push(v);
    };
    walk(emptyClassifierOutput());
    expect(leaves.length).toBeGreaterThan(10);
    for (const l of leaves) expect(l === '' || l === false || (Array.isArray(l) && l.length === 0)).toBe(true);
    expect(classifierContractViolations(emptyClassifierOutput())).toEqual([]);
  });

  it('hands out a fresh object each time', () => {
    const a = emptyClassifierOutput();
    a.command.riskIds.push('x');
    a.file.pathClasses.push('secret');
    expect(emptyClassifierOutput().command.riskIds).toEqual([]);
    expect(emptyClassifierOutput().file.pathClasses).toEqual([]);
  });

  it('nests at most three levels, counted from the attribute', () => {
    expect(CLASSIFIER_MAX_NESTING).toBe(3);
    expect(contractNesting('x')).toBe(0);
    expect(contractNesting([])).toBe(1);
    expect(contractNesting({ a: [] })).toBe(2);
    expect(contractNesting(emptyClassifierOutput().command)).toBe(3);
    expect(contractNesting(emptyClassifierOutput().file)).toBe(2);
    expect(classifierContractViolations(filledOutput())).toEqual([]);
  });

  it('reports a null, an undefined and a fourth level', () => {
    const bad = filledOutput() as unknown as Record<string, Record<string, unknown>>;
    bad.command!.remote = null;
    bad.file!.pathClasses = [undefined];
    bad.command!.http = { method: '', host: '', path: '', graphqlOperations: [[]] };
    expect(classifierContractViolations(bad)).toEqual([
      'command.remote: null (use "", false or [])',
      'file.pathClasses[0]: undefined (use "", false or [])',
      'command: nested 4 levels (at most 3)',
    ]);
    expect(classifierContractViolations({ op: null })).toEqual(['op: null (use "", false or [])']);
  });

  it('reaches Cedar unflattened at its deepest level, one level under the toCedarValue cap', () => {
    const principal = { id: 'a1', slug: 'agent', runtime: 'claude-code', riskTier: 'standard' };
    const resource = (attributes: Record<string, unknown>) => ({ id: codingAgentResourceId('shell'), server: CODING_AGENT_SERVER, name: 'shell', actionClass: 'irreversible-write', attributes });
    const deepest = compileBundle([{ ...SOURCE, policySlug: 'reads-contract', cedar: `permit(principal, action, resource) when {
      resource.command.http.graphqlOperations.contains("volumeDelete") && resource.command.criticalRiskIds.contains("fs.delete-recursive") &&
      resource.command.production && resource.file.targetsHome && resource.file.pathClasses.contains("agent-config") &&
      resource.op == "shell.exec" && resource.classifierVersion == "test-1"
    };` }]);
    const filled = evaluate(deepest, { principal, action: ACTIONS.toolCall, resource: resource({ ...filledOutput() }) });
    expect(filled.errors).toEqual([]);
    expect(filled.decision).toBe('allow');

    // Every field of the sentinel output can be read without a missing-attribute error.
    const readsAll = compileBundle([{ ...SOURCE, policySlug: 'reads-sentinels', cedar: `forbid(principal, action, resource) when {
      resource.op != "" || resource.classifierVersion != "" || resource.command.riskIds.contains("x") || resource.command.criticalRiskIds.contains("x") ||
      resource.command.approveRiskIds.contains("x") || resource.command.programs.contains("x") || resource.command.wrappers.contains("x") ||
      resource.command.remote != "" || resource.command.parsed || resource.command.production || resource.command.http.method != "" ||
      resource.command.http.host != "" || resource.command.http.path != "" || resource.command.http.graphqlOperations.contains("x") ||
      resource.file.riskIds.contains("x") || resource.file.criticalRiskIds.contains("x") || resource.file.approveRiskIds.contains("x") ||
      resource.file.pathClasses.contains("x") || resource.file.outsideWorkspace || resource.file.targetsRoot || resource.file.targetsHome || resource.file.symlinkEscape
    };
    permit(principal, action, resource);` }]);
    const sentinels = evaluate(readsAll, { principal, action: ACTIONS.toolCall, resource: resource({ ...emptyClassifierOutput() }) });
    expect(sentinels.errors).toEqual([]);
    expect(sentinels.decision).toBe('allow');

    // The cap keeps four levels (one more than the contract allows) and stringifies the fifth,
    // so a read through it errors and matches nothing.
    const atCap = compileBundle([{ ...SOURCE, policySlug: 'at-cap', cedar: 'permit(principal, action, resource) when { resource.deep.l2.l3.l4.x == "y" };' }]);
    const at = evaluate(atCap, { principal, action: ACTIONS.toolCall, resource: resource({ deep: { l2: { l3: { l4: { x: 'y' } } } } }) });
    expect(contractNesting({ l2: { l3: { l4: { x: 'y' } } } })).toBe(CLASSIFIER_MAX_NESTING + 1);
    expect(at.errors).toEqual([]);
    expect(at.decision).toBe('allow');
    const pastCap = compileBundle([{ ...SOURCE, policySlug: 'past-cap', cedar: 'permit(principal, action, resource) when { resource.deep.l2.l3.l4.l5.x == "y" };' }]);
    const past = evaluate(pastCap, { principal, action: ACTIONS.toolCall, resource: resource({ deep: { l2: { l3: { l4: { l5: { x: 'y' } } } } } }) });
    expect(past.decision).toBe('deny');
    expect(past.errors.length).toBeGreaterThan(0);
  });
});

describe('the Cedar-free boundary', () => {
  const importsOf = (file: string) => {
    const info = ts.preProcessFile(readFileSync(join(SRC, file), 'utf8'), true, true);
    return info.importedFiles.map((f) => f.fileName);
  };

  it('src/contract.ts imports only ./model', () => {
    const imports = importsOf('contract.ts');
    expect(imports.length).toBeGreaterThan(0);
    for (const i of imports) expect(i).toBe('./model');
  });

  it('src/model.ts imports nothing outside ./contract', () => {
    for (const i of importsOf('model.ts')) expect(i).toBe('./contract');
  });

  it('the scan sees imports (it flags cedar.ts, which loads cedar-wasm)', () => {
    expect(importsOf('cedar.ts').some((i) => i.startsWith('@cedar-policy/cedar-wasm'))).toBe(true);
  });

  it('is published as the ./contract subpath and re-exported from the main entry', () => {
    const pkg = JSON.parse(readFileSync(join(SRC, '..', 'package.json'), 'utf8')) as { exports: Record<string, string> };
    expect(pkg.exports['./contract']).toBe('./src/contract.ts');
    expect(policy.TOOL_FAMILIES).toBe(TOOL_FAMILIES);
    expect(policy.codingAgentResourceId).toBe(codingAgentResourceId);
    expect(policy.DLP_SURFACES).toBe(DLP_SURFACES);
  });
});
