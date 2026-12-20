#!/usr/bin/env bun
import { loadProxyConfig, proxyConfigFile } from './config';
import { createProxy } from './server';
import { toolCommand } from './tool-commands';

const args = process.argv.slice(2);
const flag = (name: string, fallback: string) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] ? args[i + 1]! : fallback; };
const configFile = proxyConfigFile(flag('--config', process.env.GOVERNAGENTS_PROXY_CONFIG ?? process.env.SWAYANTRA_PROXY_CONFIG ?? './governagents-proxy.json'));
const port = Number(flag('--port', process.env.PORT ?? '8788'));
const config = loadProxyConfig(configFile);
// `tool-changes` and `approve-tool` work on the proxy's files and end here; anything else starts the proxy.
const commandExit = toolCommand(args, config);
if (commandExit !== null) process.exit(commandExit);
const { app, evidence, setPolicies, attachHybridStatus } = createProxy(config);
console.log(`[governagents-proxy] ${config.agents.length} agent(s), ${config.policies.length} policy(ies), ${config.upstreams.length} upstream(s); evidence → ${config.evidence.file}`);
if (config.controlPlane) {
  const { HybridLink } = await import('./hybrid');
  const link = new HybridLink(config.controlPlane, { evidence, applyPolicies: setPolicies, cursorFile: `${config.evidence.file}.cursor`, bundleStateFile: `${config.evidence.file}.bundle` });
  attachHybridStatus(() => link.publicStatus());
  await link.start();
  console.log(`[governagents-proxy] hybrid mode: signed policies from ${config.controlPlane.url} (tenant ${config.controlPlane.tenantSlug}, ${config.controlPlane.bundlePublicKeys.length} pinned bundle key(s)), evidence pushed every ${config.controlPlane.pushIntervalMs / 1000}s; ${link.status.lastError ?? `${link.status.policies} policy(ies) applied from bundle ${link.status.bundleSeq}`}${link.status.bundleStale ? `; bundle ${link.status.bundleSeq} is past its expiry and stays in force, marked stale` : ''}${link.status.policySource === 'configuration-file' ? '; the configuration file\'s policies are in force' : ''}`);
}
console.log(`[governagents-proxy] listening on http://0.0.0.0:${port}  (POST /mcp, POST /egress, GET /evidence/bundle)`);
// Bun's own request size (128 MiB by default) grows with a larger egress.maxRequestBodyBytes (base64 and the JSON around it).
const maxRequestBodySize = Math.max(128 * 1024 * 1024, Math.ceil((config.egress.maxRequestBodyBytes * 4) / 3) + 1024 * 1024);
export default { port, fetch: app.fetch, maxRequestBodySize };
