/**
 * The pack contract validator (`src/pack-contract.ts`). A pack
 * may read the classifier contract (`CONTRACT_FIELDS`) and the entity model,
 * nothing else; CI fails on any other read.
 */
import { describe, expect, it } from 'bun:test';
import {
  CODING_AGENT_PACKS,
  CODING_AGENT_PACK_SLUGS,
  CONTRACT_FIELDS,
  CONTRACT_RESOURCE_PATHS,
  MODEL_CONTEXT_PATHS,
  MODEL_RESOURCE_ATTRIBUTES,
  LLM_MODEL_RESOURCE_ATTRIBUTES,
  FLOOR_PACK_SLUGS,
  STARTER_PACKS,
  codingAgentConnectorPack,
  codingAgentPackCedar,
  floorPackCedar,
  isAllowedPackPath,
  packReads,
  validateFloorPack,
  validatePackAgainstContract,
} from '../src/index';

const forbid = (cond: string) => `forbid(principal, action, resource) when { ${cond} };`;

describe('validatePackAgainstContract', () => {
  it('passes every coding-agent pack and the connector set', () => {
    for (const p of [...CODING_AGENT_PACKS, codingAgentConnectorPack()]) expect({ slug: p.slug, problems: validatePackAgainstContract(p.cedar) }).toEqual({ slug: p.slug, problems: [] });
  });

  it('A model\'s attributes are in the entity model, and a model rule outside them is still refused', () => {
    for (const a of LLM_MODEL_RESOURCE_ATTRIBUTES) expect(isAllowedPackPath(`resource.${a}`)).toBe(true);
    expect(validatePackAgainstContract('forbid(principal, action == SwaYantra::Action::"model.invoke", resource is SwaYantra::Model) unless { resource.region == "eu" && resource.tier != "strong" };')).toEqual([]);
    expect(validatePackAgainstContract('forbid(principal, action == SwaYantra::Action::"model.invoke", resource is SwaYantra::Model) when { resource.costPerToken > 10 };')).toEqual(['statement 0: resource.costPerToken is not a classifier contract field or an entity-model attribute']);
  });

  it('passes every starter pack: the entity model it accepts is the one the packs use', () => {
    for (const p of STARTER_PACKS) expect({ slug: p.slug, problems: validatePackAgainstContract(p.cedar) }).toEqual({ slug: p.slug, problems: [] });
  });

  it('rejects a seeded pack that reads resource.command.nope, naming the statement and the path', () => {
    const text = `permit(principal, action, resource);\n${forbid('resource.command.nope == "x"')}`;
    expect(validatePackAgainstContract(text)).toEqual(['statement 1: resource.command.nope is not a classifier contract field or an entity-model attribute']);
  });

  it('rejects other reads outside the contract and the model, however they are written', () => {
    const cases: Array<[string, string]> = [
      ['resource["command"]["nope"] == "x"', 'resource.command.nope'],
      ['resource has command.nope', 'resource.command.nope'],
      ['resource.command.http.body == "x"', 'resource.command.http.body'],
      ['resource.file.pathClass.contains("x")', 'resource.file.pathClass'],
      ['resource.riskIds.contains("x")', 'resource.riskIds'],
      ['resource.server.length == 1', 'resource.server.length'],
      // Made context.risk.{private,untrusted,exfil,sources} model paths; any other field is still outside it
      ['context.risk.judge', 'context.risk.judge'],
      ['context.delegation.scope == "x"', 'context.delegation.scope'],
    ];
    for (const [cond, path] of cases) {
      const problems = validatePackAgainstContract(forbid(cond));
      expect({ cond, hit: problems.some((p) => p.includes(` ${path} `)) }).toEqual({ cond, hit: true });
    }
    expect(validatePackAgainstContract(forbid('resource.hasTag("x")'))).toEqual(['statement 0: resource.hasTag() reads an entity tag, which is outside the entity model']);
    expect(validatePackAgainstContract(forbid('context.getTag("x") == "y"'))).toEqual(['statement 0: context.getTag() reads an entity tag, which is outside the entity model']);
  });

  it('accepts every contract leaf and record, the entity model, and any path under context.arguments', () => {
    for (const f of CONTRACT_FIELDS) expect(validatePackAgainstContract(forbid(f.type === 'boolean' ? `resource.${f.path}` : f.type === 'string' ? `resource.${f.path} == ""` : `resource.${f.path}.contains("x")`))).toEqual([]);
    expect(CONTRACT_RESOURCE_PATHS).toContain('resource.command.criticalRiskIds');
    expect(validatePackAgainstContract(forbid('resource.command.http has method && resource has file'))).toEqual([]);
    for (const a of MODEL_RESOURCE_ATTRIBUTES) expect(isAllowedPackPath(`resource.${a}`)).toBe(true);
    for (const c of MODEL_CONTEXT_PATHS) expect(isAllowedPackPath(`context.${c}`)).toBe(true);
    expect(validatePackAgainstContract(forbid('context.arguments has command && context.arguments.command like "*x*" && context.arguments.nested.deep == 1'))).toEqual([]);
    // a model attribute is a leaf: nothing is read under it
    expect(isAllowedPackPath('resource.runtime.x')).toBe(false);
    // the principal is not checked here, and a string that looks like a path is not a read
    expect(validatePackAgainstContract(forbid('principal.riskTier == "resource.command.nope"'))).toEqual([]);
  });

  it('reports a pack that does not parse, and lists what each statement reads', () => {
    expect(validatePackAgainstContract('forbid(principal action resource;')[0]).toMatch(/^does not parse: /);
    const { reads, errors } = packReads(`${forbid('resource.command.criticalRiskIds.contains("x")')}\n${forbid('context.approved')}`);
    expect(errors).toEqual([]);
    expect(reads.map((r) => `${r.statement}:${r.via}:${r.path}`)).toEqual(['0:attr:resource.command.criticalRiskIds', '0:attr:resource.command', '1:attr:context.approved']);
  });
});

describe('validateFloorPack', () => {
  it('passes both floor packs as the current catalog generates them', () => {
    for (const slug of FLOOR_PACK_SLUGS) expect({ slug, problems: validateFloorPack(floorPackCedar(slug)) }).toEqual({ slug, problems: [] });
  });

  it('fails a seeded floor forbid with !context.approved in when, and one with unless { context.approved }, naming the statement', () => {
    const inWhen = '@riskId("fs.rm-home")\nforbid(principal, action, resource) when { resource.command.criticalRiskIds.contains("fs.rm-home") && !context.approved };';
    expect(validateFloorPack(inWhen)).toEqual(['statement 0 (@riskId("fs.rm-home")): a floor forbid reads context.approved in its when clause, so an approval could lift the deny']);
    const inUnless = `${floorPackCedar('coding-agent-critical')}\n\nforbid(principal, action, resource) when { resource.command.criticalRiskIds.contains("x") } unless { context.approved };`;
    const problems = validateFloorPack(inUnless);
    expect(problems.length).toBe(1);
    expect(problems[0]).toMatch(/^statement \d+: a floor forbid reads context\.approved in its unless clause/);
    // a `has` test reads it too, however it is written
    expect(validateFloorPack('forbid(principal, action, resource) when { context has approved && context["approved"] == false };')[0]).toContain('in its when clause');
  });

  it('fails an approve-tier pack (its forbids end in unless { context.approved }); ignores permits; reports text that does not parse', () => {
    for (const slug of CODING_AGENT_PACK_SLUGS) {
      const problems = validateFloorPack(codingAgentPackCedar(slug));
      expect({ slug, fails: problems.length > 0 }).toEqual({ slug, fails: slug === 'coding-agent-needs-approval' || slug === 'coding-agent-files' });
    }
    expect(validateFloorPack('permit(principal, action, resource) when { context.approved };')).toEqual([]);
    expect(validateFloorPack('forbid(principal action resource;')[0]).toMatch(/^does not parse: /);
  });
});
