/** JSON values in UTF-16 code-unit key order; no locale or platform collation. */
export function canonicalJsonV2(value: unknown): string {
  const text = JSON.stringify(value);
  if (text === undefined) throw new TypeError('Canonical JSON requires a JSON-serializable value');
  const sort = (item: unknown): unknown => {
    if (Array.isArray(item)) return item.map(sort);
    if (item === null || typeof item !== 'object') return item;
    const record = item as Record<string, unknown>;
    return Object.fromEntries(Object.keys(record).sort().map((key) => [key, sort(record[key])]));
  };
  return JSON.stringify(sort(JSON.parse(text)));
}
