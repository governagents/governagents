export interface BrokerSideDoors {
  enabled: boolean;
  denyPaths: string[];
  codexEnvExcludes: string[];
  claudeSandboxCredentials: 'deny' | 'mask';
  claudeEnvScrub: boolean;
}
export interface BrokerSideDoorsView { sideDoors: BrokerSideDoors; nonceMaxSeconds: number }
export const DEFAULT_CREDENTIAL_DENY_PATHS = ['~/.aws/credentials', '~/.config/gh/hosts.yml', '**/.env'] as const;
export const DEFAULT_CREDENTIAL_ENV_EXCLUDES = ['AWS_*', 'GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN', 'RAILWAY_*', 'DATABASE_URL', 'PGPASSWORD'] as const;

export function defaultBrokerSideDoors(): BrokerSideDoors {
  return { enabled: false, denyPaths: [...DEFAULT_CREDENTIAL_DENY_PATHS], codexEnvExcludes: [...DEFAULT_CREDENTIAL_ENV_EXCLUDES], claudeSandboxCredentials: 'deny', claudeEnvScrub: true };
}
const record = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export function parseBrokerSideDoors(value: unknown): BrokerSideDoorsView {
  if (!record(value) || Object.keys(value).some((key) => !['sideDoors', 'nonceMaxSeconds'].includes(key))
    || !record(value.sideDoors) || !Number.isInteger(value.nonceMaxSeconds) || Number(value.nonceMaxSeconds) < 1 || Number(value.nonceMaxSeconds) > 86_400) throw new Error('invalid broker side-door settings');
  const v = value.sideDoors;
  if (Object.keys(v).some((key) => !['enabled', 'denyPaths', 'codexEnvExcludes', 'claudeSandboxCredentials', 'claudeEnvScrub'].includes(key))
    || typeof v.enabled !== 'boolean' || typeof v.claudeEnvScrub !== 'boolean' || !['deny', 'mask'].includes(String(v.claudeSandboxCredentials))
    || !Array.isArray(v.denyPaths) || v.denyPaths.length > 100 || !v.denyPaths.every((p) => typeof p === 'string' && /^(?:~\/|\/|\*\*\/).+/.test(p) && p.length <= 1024 && !/[\u0000-\u001f\u007f()[\]{}\\!]/.test(p) && !p.split('/').includes('..'))
    || !Array.isArray(v.codexEnvExcludes) || v.codexEnvExcludes.length > 100 || !v.codexEnvExcludes.every((p) => typeof p === 'string' && /^[A-Za-z_*?][A-Za-z0-9_*?]{0,127}$/.test(p))) throw new Error('invalid broker side-door settings');
  if (v.claudeSandboxCredentials !== 'deny' && v.claudeSandboxCredentials !== 'mask') throw new Error('invalid broker credential mode');
  return { nonceMaxSeconds: Number(value.nonceMaxSeconds), sideDoors: { enabled: v.enabled, denyPaths: [...new Set(v.denyPaths)], codexEnvExcludes: [...new Set(v.codexEnvExcludes)], claudeSandboxCredentials: v.claudeSandboxCredentials, claudeEnvScrub: v.claudeEnvScrub } };
}
