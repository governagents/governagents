/**
 * `statementResourceScope` reads a Cedar statement's
 * resource scope (the offline bundle's custom-policy families use it).
 */
import { describe, expect, it } from 'bun:test';
import { statementResourceScope } from '../src/index';

describe('statementResourceScope', () => {
  it('reads ==, in, is and an unconstrained resource, ignoring comments, annotations and conditions', () => {
    expect(statementResourceScope('permit(principal, action, resource == SwaYantra::Tool::"coding-agent/shell") when { context.approved };')).toEqual({ kind: 'entity', type: 'SwaYantra::Tool', id: 'coding-agent/shell' });
    expect(statementResourceScope('// note\n@id("x")\nforbid(principal, action, resource == SwaYantra::Tool::"claude-code/Bash");')).toEqual({ kind: 'entity', type: 'SwaYantra::Tool', id: 'claude-code/Bash' });
    expect(statementResourceScope('forbid(principal, action, resource in SwaYantra::Tool::"github/x");')).toEqual({ kind: 'in', type: 'SwaYantra::Tool', id: 'github/x' });
    expect(statementResourceScope('permit(principal, action, resource is SwaYantra::Egress);')).toEqual({ kind: 'type', type: 'SwaYantra::Egress' });
    expect(statementResourceScope('permit(principal, action, resource is SwaYantra::Egress in SwaYantra::Egress::"a");')).toEqual({ kind: 'type', type: 'SwaYantra::Egress' });
    expect(statementResourceScope('permit(principal, action, resource) when { resource.server == "coding-agent" };')).toEqual({ kind: 'any' });
  });

  it('reports a template slot or text that is not one statement as unknown, without throwing', () => {
    expect(statementResourceScope('permit(principal, action, resource == ?resource);')).toEqual({ kind: 'unknown' });
    expect(statementResourceScope('not cedar')).toEqual({ kind: 'unknown' });
    expect(statementResourceScope('')).toEqual({ kind: 'unknown' });
  });
});
