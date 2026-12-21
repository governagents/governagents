/** A thin tenant API client: bearer API token (policies.read / policies.write scopes). */
export interface ApiClientOptions { url: string; tenant: string; token: string; fetchImpl?: typeof fetch }

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly body: unknown) { super(message); }
}

export class ApiClient {
  private readonly fetchImpl: typeof fetch;
  constructor(private readonly opts: ApiClientOptions) {
    if (!opts.url || !opts.tenant || !opts.token) throw new Error('GOVERNAGENTS_URL, GOVERNAGENTS_TENANT and GOVERNAGENTS_API_TOKEN are required');
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }
  get base(): string { return `${this.opts.url.replace(/\/$/, '')}/t/${this.opts.tenant}/api/v1`; }
  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await this.fetchImpl(`${this.base}${path}`, { method, headers: { authorization: `Bearer ${this.opts.token}`, accept: 'application/json', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json: unknown = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = text; }
    if (!res.ok) throw new ApiError(`${method} ${path} → HTTP ${res.status}${(json as { detail?: string })?.detail ? `: ${(json as { detail: string }).detail}` : ''}`, res.status, json);
    return json as T;
  }
  get<T>(path: string) { return this.request<T>('GET', path); }
  post<T>(path: string, body?: unknown) { return this.request<T>('POST', path, body ?? {}); }
  patch<T>(path: string, body: unknown) { return this.request<T>('PATCH', path, body); }
}

export function clientFromEnv(env: NodeJS.ProcessEnv = process.env, fetchImpl?: typeof fetch): ApiClient {
  return new ApiClient({ url: env.SWAYANTRA_URL ?? '', tenant: env.SWAYANTRA_TENANT ?? '', token: env.SWAYANTRA_API_TOKEN ?? '', fetchImpl });
}
