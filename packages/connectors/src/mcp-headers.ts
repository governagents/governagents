type ObjectValue = Record<string, unknown>;
const object = (value: unknown): value is ObjectValue => !!value && typeof value === 'object' && !Array.isArray(value);
const own = (value: ObjectValue, key: string) => Object.prototype.hasOwnProperty.call(value, key);
const sentinel = (value: string) => value.startsWith('=?base64?') && value.endsWith('?=');

export class McpHeaderError extends Error {
  constructor(readonly reason: string) { super(reason); this.name = 'McpHeaderError'; }
}
export interface McpHeaderParameter { name: string; path: string[]; type: 'string' | 'integer' | 'boolean' }

export function encodeMcpHeaderValue(value: string): string {
  return /^[\x09\x20-\x7e]*$/.test(value) && value.trim() === value && !sentinel(value)
    ? value : `=?base64?${Buffer.from(value, 'utf8').toString('base64')}?=`;
}

export function decodeMcpHeaderValue(value: string): string | null {
  if (!/^[\x09\x20-\x7e]*$/.test(value)) return null;
  if (!sentinel(value)) return value.trim() === value ? value : null;
  const encoded = value.slice('=?base64?'.length, -2);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) return null;
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.toString('base64') !== encoded) return null;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; }
}

export function mcpHeaderParameters(schema: unknown): McpHeaderParameter[] {
  const parameters: McpHeaderParameter[] = [];
  const names = new Set<string>();
  function visit(value: unknown, path: string[], reachable: boolean) {
    if (Array.isArray(value)) { for (const item of value) visit(item, path, false); return; }
    if (!object(value)) return;
    if (own(value, 'x-mcp-header')) {
      const name = value['x-mcp-header'];
      if (!reachable || path.length === 0) throw new McpHeaderError('x-mcp-header must be reachable only through properties, never arrays, references or composition');
      if (typeof name !== 'string' || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) throw new McpHeaderError('x-mcp-header requires a nonempty HTTP field-name token');
      if (names.has(name.toLowerCase())) throw new McpHeaderError('x-mcp-header names must be case-insensitively unique');
      if (value.type !== 'string' && value.type !== 'integer' && value.type !== 'boolean') throw new McpHeaderError('x-mcp-header requires string, integer or boolean type');
      if (own(value, '$ref') || ['allOf', 'anyOf', 'oneOf', 'not', 'if', 'then', 'else'].some((key) => own(value, key))) throw new McpHeaderError('x-mcp-header with references or composition is ambiguous and refused');
      names.add(name.toLowerCase());
      parameters.push({ name, path, type: value.type });
    }
    for (const [key, child] of Object.entries(value)) {
      if (key === 'properties' && object(child)) {
        for (const [property, definition] of Object.entries(child)) visit(definition, [...path, property], reachable && !own(value, '$ref') && !['allOf', 'anyOf', 'oneOf', 'not', 'if', 'then', 'else'].some((keyword) => own(value, keyword)));
      } else if (!['x-mcp-header', 'default', 'examples', 'enum', 'const'].includes(key)) visit(child, path, false);
    }
  }
  visit(schema, [], true);
  return parameters;
}

function parameterValue(args: unknown, parameter: McpHeaderParameter): string | null {
  let value: unknown = args;
  for (const key of parameter.path) {
    if (!object(value) || !own(value, key)) return null;
    value = value[key];
  }
  if (value === undefined || value === null) return null;
  if ((parameter.type === 'integer' && (typeof value !== 'number' || !Number.isSafeInteger(value)))
    || (parameter.type !== 'integer' && typeof value !== parameter.type)) throw new McpHeaderError(`Mcp-Param-${parameter.name} argument does not match its declared primitive type`);
  return String(value);
}

export function mcpParameterHeaders(schema: unknown, args: unknown): Record<string, string> {
  return Object.fromEntries(mcpHeaderParameters(schema).flatMap((parameter) => {
    const value = parameterValue(args, parameter);
    return value === null ? [] : [[`mcp-param-${parameter.name.toLowerCase()}`, encodeMcpHeaderValue(value)]];
  }));
}

export function validateMcpParameterHeaders(schema: unknown, args: unknown, headers: Record<string, string>) {
  const actual = Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]));
  for (const parameter of mcpHeaderParameters(schema)) {
    const name = `mcp-param-${parameter.name.toLowerCase()}`;
    const expected = parameterValue(args, parameter);
    const present = own(actual, name);
    if (expected === null ? present : !present || decodeMcpHeaderValue(actual[name]!) !== expected) throw new McpHeaderError(`${name} header is missing or does not match the body; refresh tools/list before retrying`);
  }
}
