import { describe, expect, it } from 'bun:test';
import { decodeMcpHeaderValue, encodeMcpHeaderValue, mcpHeaderParameters, mcpParameterHeaders, validateMcpParameterHeaders } from '../src/mcp-headers';

const schema = { type: 'object', properties: {
  region: { type: 'string', 'x-mcp-header': 'Region' },
  nested: { type: 'object', properties: { count: { type: 'integer', 'x-mcp-header': 'Count' }, enabled: { type: 'boolean', 'x-mcp-header': 'Enabled' } } },
} };
describe('MCP 2026-07-28 header parameters', () => {
  it('extracts exact nested property paths and mirrors primitive values without altering arguments', () => {
    const args = { region: 'us-west1', nested: { count: -7, enabled: false } };
    expect(mcpParameterHeaders(schema, args)).toEqual({ 'mcp-param-region': 'us-west1', 'mcp-param-count': '-7', 'mcp-param-enabled': 'false' });
    expect(args.nested.count).toBe(-7);
    expect(mcpParameterHeaders(schema, { region: null })).toEqual({});
    expect(mcpParameterHeaders(schema, {})).toEqual({});
    expect(mcpParameterHeaders(schema, Object.create({ region: 'inherited' }))).toEqual({});
    for (const value of [1.5, Number.MAX_SAFE_INTEGER + 1, Infinity, '42']) expect(() => mcpParameterHeaders(schema, { nested: { count: value } })).toThrow();
    expect(() => mcpParameterHeaders(schema, { nested: { enabled: 'false' } })).toThrow();
  });
  it('uses UTF-8 base64 for control characters, Unicode, edge whitespace and literal sentinels', () => {
    for (const value of ['Hello, 世界', ' padded ', 'line1\nline2', '=?base64?literal?=', '\t', '\0']) {
      const encoded = encodeMcpHeaderValue(value);
      expect(encoded.startsWith('=?base64?')).toBe(true);
      expect(decodeMcpHeaderValue(encoded)).toBe(value);
    }
    for (const value of ['', 'us-west1', 'a\tb']) expect(encodeMcpHeaderValue(value)).toBe(value);
    for (const value of ['=?base64?/w==?=', '=?base64?A===?=', '=?base64?Zh==?=', 'raw\nline', '世界', ' padded ']) expect(decodeMcpHeaderValue(value)).toBeNull();
  });
  it('validates missing, mismatched and unexpected recognized headers; forwards unknowns separately', () => {
    const args = { region: 'Hello, 世界', nested: { count: 0, enabled: true } };
    const headers = mcpParameterHeaders(schema, args);
    expect(() => validateMcpParameterHeaders(schema, args, { ...headers, 'Mcp-Param-Unknown': 'opaque' })).not.toThrow();
    expect(() => validateMcpParameterHeaders(schema, args, {})).toThrow();
    expect(() => validateMcpParameterHeaders(schema, args, { ...headers, 'mcp-param-count': '01' })).toThrow();
    expect(() => validateMcpParameterHeaders(schema, {}, { 'mcp-param-region': 'extra' })).toThrow();
    expect(() => validateMcpParameterHeaders(schema, args, Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toUpperCase(), v])))).not.toThrow();
  });
  it('rejects invalid annotations rather than stripping or silently ignoring them', () => {
    for (const annotation of ['', 'a b', 'bad\r\nname', 42]) {
      expect(() => mcpHeaderParameters({ type: 'object', properties: { v: { type: 'string', 'x-mcp-header': annotation } } })).toThrow();
    }
    for (const type of ['number', 'object', 'array', ['string', 'null']]) {
      expect(() => mcpHeaderParameters({ type: 'object', properties: { v: { type, 'x-mcp-header': 'V' } } })).toThrow();
    }
    expect(() => mcpHeaderParameters({ type: 'object', properties: { a: { type: 'string', 'x-mcp-header': 'A' }, b: { type: 'string', 'x-mcp-header': 'a' } } })).toThrow();
    const annotation = { type: 'string', 'x-mcp-header': 'V' };
    for (const keyword of ['items', 'prefixItems', '$defs', 'definitions', 'oneOf', 'anyOf', 'allOf', 'not', 'if', 'then', 'else', 'additionalProperties']) {
      expect(() => mcpHeaderParameters({ type: 'object', [keyword]: annotation })).toThrow();
    }
    expect(() => mcpHeaderParameters(annotation)).toThrow();
    expect(() => mcpHeaderParameters({ type: 'object', properties: { v: { ...annotation, $ref: '#/$defs/v' } } })).toThrow();
  });
  it('does not interpret literal defaults, examples or enum values as schema annotations', () => {
    const literal = { 'x-mcp-header': 'not a schema annotation' };
    expect(mcpHeaderParameters({ ...schema, default: literal, examples: [literal], enum: [literal], const: literal })).toHaveLength(3);
  });
});
