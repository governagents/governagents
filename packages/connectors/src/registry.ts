import { bedrockAgentcore } from './kinds/bedrock-agentcore';
import { claudeCode, cursor } from './kinds/claude-code';
import { codex } from './kinds/codex';
import { copilotCli, copilotCloudAgent, copilotVscode } from './kinds/copilot';
import { copilotStudio } from './kinds/copilot-studio';
import { langgraph } from './kinds/langgraph';
import { openaiAgents } from './kinds/openai-agents';
import { make, n8n, zapier } from './kinds/automation';
import { trinity } from './kinds/trinity';
import type { ConnectorDefinition, ConnectorKind } from './types';

/** One definition per kind, in `CONNECTOR_KINDS` order (guardrails appended Codex and the three Copilot surfaces). */
export const CONNECTORS: readonly ConnectorDefinition[] = [claudeCode, cursor, bedrockAgentcore, langgraph, openaiAgents, copilotStudio, n8n, zapier, make, trinity, codex, copilotCli, copilotVscode, copilotCloudAgent];

export function connector(kind: string): ConnectorDefinition | undefined {
  return CONNECTORS.find((c) => c.kind === kind);
}

export function isConnectorKind(kind: string): kind is ConnectorKind {
  return CONNECTORS.some((c) => c.kind === kind);
}

/** What the console shows: no functions. */
export function describeConnector(def: ConnectorDefinition) {
  return { kind: def.kind, name: def.name, runtime: def.runtime, description: def.description, enforcement: def.enforcement, identity: def.identity.describe, evidence: { format: def.evidence.format, description: def.evidence.description }, policyPack: def.policyPack, setupGuide: def.setupGuide, hooks: Boolean(def.hooksV2) };
}
