/**
 * Request and response header names: `x-governagents-*` and the earlier `x-swayantra-*`.
 *
 * Headers are read and written under their `x-swayantra-*` names throughout the code. A server runs
 * `headerNamesMiddleware` first, so that either name works in both directions:
 *
 *   - on a request, `x-governagents-X` fills `x-swayantra-X` (the new name wins when both are set) and an old-name-only
 *     header also gets its new name;
 *   - on the response, every header under one prefix is also sent under the other, so an older client that reads
 *     `x-swayantra-outcome` and a newer one that reads `x-governagents-outcome` both find it.
 *
 * Header names are not part of the signed canonical string (`canonicalRequest`), so a signature is valid under
 * either name. An old name is reported once per process and header through `warn`; it is never a refusal, and a
 * failure in this step leaves the request as it came. No dependencies, so the app and the open proxy share it.
 */

export const NEW_HEADER_PREFIX = 'x-governagents-';
export const OLD_HEADER_PREFIX = 'x-swayantra-';

/** The `x-governagents-*` name for an `x-swayantra-*` one; any other name comes back unchanged. */
export function newHeaderName(name: string): string {
  const lower = name.toLowerCase();
  return lower.startsWith(OLD_HEADER_PREFIX) ? NEW_HEADER_PREFIX + lower.slice(OLD_HEADER_PREFIX.length) : lower;
}

/** The `x-swayantra-*` name for an `x-governagents-*` one; any other name comes back unchanged. */
export function oldHeaderName(name: string): string {
  const lower = name.toLowerCase();
  return lower.startsWith(NEW_HEADER_PREFIX) ? OLD_HEADER_PREFIX + lower.slice(NEW_HEADER_PREFIX.length) : lower;
}

export interface HeaderNameAliasResult {
  /** Old names that came without their new name. */
  readonly oldNamesUsed: string[];
  /** Names sent under both prefixes with different values; the new name's value was kept. */
  readonly conflicts: string[];
}

function namesWith(headers: Headers, prefix: string): string[] {
  const names: string[] = [];
  headers.forEach((_value, key) => {
    if (key.startsWith(prefix)) names.push(key);
  });
  return names;
}

/**
 * Request side: makes every `x-governagents-X` readable as `x-swayantra-X` (the new value wins) and every
 * `x-swayantra-X` sent alone readable as `x-governagents-X`. Changes `headers` in place.
 */
export function aliasRequestHeaderNames(headers: Headers): HeaderNameAliasResult {
  const oldNamesUsed: string[] = [];
  const conflicts: string[] = [];
  for (const key of namesWith(headers, NEW_HEADER_PREFIX)) {
    const value = headers.get(key)!;
    const oldKey = oldHeaderName(key);
    const oldValue = headers.get(oldKey);
    if (oldValue !== null && oldValue !== value) conflicts.push(key);
    if (oldValue !== value) headers.set(oldKey, value);
  }
  for (const key of namesWith(headers, OLD_HEADER_PREFIX)) {
    const newKey = newHeaderName(key);
    if (!headers.has(newKey)) {
      headers.set(newKey, headers.get(key)!);
      oldNamesUsed.push(key);
    }
  }
  return { oldNamesUsed: oldNamesUsed.sort(), conflicts: conflicts.sort() };
}

/**
 * Response side: every header under one prefix is also set under the other, without overwriting a name the handler set
 * itself. Changes `headers` in place; throws only if `headers` cannot be changed.
 */
export function mirrorResponseHeaderNames(headers: Headers): void {
  for (const key of namesWith(headers, OLD_HEADER_PREFIX)) {
    const newKey = newHeaderName(key);
    if (!headers.has(newKey)) headers.set(newKey, headers.get(key)!);
  }
  for (const key of namesWith(headers, NEW_HEADER_PREFIX)) {
    const oldKey = oldHeaderName(key);
    if (!headers.has(oldKey)) headers.set(oldKey, headers.get(key)!);
  }
}

/** The parts of a Hono context this step uses (typed here so the package keeps no dependency on Hono). */
export interface HeaderNamesContext {
  req: { raw: Request };
  res: Response;
}

/**
 * A middleware for any server: runs `aliasRequestHeaderNames` before the handler and `mirrorResponseHeaderNames` after
 * it. An old name is reported once per process and header through `warn`. A failure (for example headers that cannot
 * be changed) is reported through `warn` and the request goes on as it came.
 */
export function headerNamesMiddleware(warn: (line: string) => void = (line) => console.warn(line)) {
  const reported = new Set<string>();
  const note = (line: string) => {
    try {
      warn(line);
    } catch {
      // A failing logger never stops a request.
    }
  };
  return async (c: HeaderNamesContext, next: () => Promise<void>): Promise<void> => {
    try {
      const { oldNamesUsed } = aliasRequestHeaderNames(c.req.raw.headers);
      for (const name of oldNamesUsed) {
        if (reported.has(name) || reported.size >= 200) continue;
        reported.add(name);
        note(`[governagents] note: a request used the earlier header name ${name}; it still works, and ${newHeaderName(name)} works too`);
      }
    } catch (err) {
      note(`[governagents] header names: request headers left as sent (${err instanceof Error ? err.message : String(err)})`);
    }
    await next();
    const res = c.res;
    if (!res || res.status === 101) return;
    let found = false;
    res.headers.forEach((_value, key) => {
      if (key.startsWith(OLD_HEADER_PREFIX) || key.startsWith(NEW_HEADER_PREFIX)) found = true;
    });
    if (!found) return;
    try {
      mirrorResponseHeaderNames(res.headers);
    } catch {
      // A response whose headers cannot be changed (for example one passed through from fetch) is copied once.
      try {
        const copy = new Response(res.body, res);
        mirrorResponseHeaderNames(copy.headers);
        c.res = copy;
      } catch (err) {
        note(`[governagents] header names: response sent with its own header names (${err instanceof Error ? err.message : String(err)})`);
      }
    }
  };
}
