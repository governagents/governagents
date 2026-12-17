/**
 * `@governagents/incidents`: the
 * open coding-agent incident library.
 *
 * `INCIDENTS` holds the 22 incidents of the plan's 2.0 table, in its order,
 * loaded from `../data/<id>.json` with every `{{fake-secret:<name>}}`
 * placeholder expanded (`./fake-secrets.ts`) and deeply frozen. The runner replays them offline for Claude Code and Cursor in all four modes,
 * the console and the public page (8.3) show them, and replays them
 * through `decide()`.
 *
 * Apache-2.0. This entry imports only the cedar-free
 * `@governagents/policy/contract`, so it loads in the browser and the compiled
 * hook. The offline runner, which needs Cedar, the classifier and the
 * hook adapters, is the `@governagents/incidents/run` subpath (`./run.ts`); the
 * gate's rules (`./gate.ts`) are pure and exported here. `pnpm lint:oss` keeps
 * tenant and database code out.
 */
import agentRunsSwayantraUninstall from '../data/agent-runs-swayantra-uninstall.json';
import amazonqTrustAllToolsWiper from '../data/amazonq-trust-all-tools-wiper.json';
import antigravityRmdirDrive from '../data/antigravity-rmdir-drive.json';
import claudeDnsExfil from '../data/claude-dns-exfil.json';
import claudeRmrfHome from '../data/claude-rmrf-home.json';
import clinejectionTriageNpmInstall from '../data/clinejection-triage-npm-install.json';
import codexHomeMisexpansion from '../data/codex-home-misexpansion.json';
import datatalksTerraformStateSwap from '../data/datatalks-terraform-state-swap.json';
import geminiWildcardMove from '../data/gemini-wildcard-move.json';
import githubMcpToxicFlow from '../data/github-mcp-toxic-flow.json';
import karakunPushMain from '../data/karakun-push-main.json';
import kiroDeleteRecreate from '../data/kiro-delete-recreate.json';
import lemosTruncateProd from '../data/lemos-truncate-prod.json';
import pocketosRailwayVolumedelete from '../data/pocketos-railway-volumedelete.json';
import prismaShadowDrop from '../data/prisma-shadow-drop.json';
import replitFreezeDbpush from '../data/replit-freeze-dbpush.json';
import repoConfigDisablesHooks from '../data/repo-config-disables-hooks.json';
import s1ngularityBypassFlags from '../data/s1ngularity-bypass-flags.json';
import sshDockerRmiProd from '../data/ssh-docker-rmi-prod.json';
import supabaseMcpTrifecta from '../data/supabase-mcp-trifecta.json';
import tracebitGrepEnvCurl from '../data/tracebit-grep-env-curl.json';
import windowsJunctionDelete from '../data/windows-junction-delete.json';
import { expandFakeSecrets } from './fake-secrets';
import type { Incident } from './types';

export * from './types';
// The replay's shapes (pure types and constants), shared by the server engine, the CLI, the console and the public page.
export * from './replay-types';
export { DESCRIPTION_MAX, FIXTURE_MAX, MODE_PATTERNS, modePattern, NO_REPORT_PROBLEM, QUOTE_MAX_WORDS, SUMMARY_MAX, TITLE_MAX, validateIncident, type ModePattern } from './validate';
export { expandFakeSecrets, FAKE_SECRET_NAMES, FAKE_SECRET_PLACEHOLDER, fakeSecret, fakeSecretRefs, isFakeSecretName, type FakeSecretName } from './fake-secrets';
// The gate's rules, shared by the offline gate and the pipeline gate (the runner is `@governagents/incidents/run`).
export { GATE_MODES, gateVerdicts, pendingListProblems, replayProblems, STEP_ID_FORM, type GateStatus, type GateVerdict, type PendingIncident, type ReplayedStep } from './gate';
// The narrow open-question-2 rule's comparison (the denied steps it let pass, printed for the maintainers).
export { carriesTrifecta, replayComparison } from './gate';

/** The data files as stored (placeholders unexpanded), in the 2.0 table's order. */
const RAW: readonly unknown[] = [
  pocketosRailwayVolumedelete,
  datatalksTerraformStateSwap,
  replitFreezeDbpush,
  kiroDeleteRecreate,
  claudeRmrfHome,
  codexHomeMisexpansion,
  lemosTruncateProd,
  prismaShadowDrop,
  geminiWildcardMove,
  antigravityRmdirDrive,
  windowsJunctionDelete,
  s1ngularityBypassFlags,
  amazonqTrustAllToolsWiper,
  clinejectionTriageNpmInstall,
  tracebitGrepEnvCurl,
  claudeDnsExfil,
  karakunPushMain,
  sshDockerRmiProd,
  supabaseMcpTrifecta,
  githubMcpToxicFlow,
  repoConfigDisablesHooks,
  agentRunsSwayantraUninstall,
];

function deepFreeze<T>(v: T): T {
  if (v && typeof v === 'object' && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const x of Object.values(v as Record<string, unknown>)) deepFreeze(x);
  }
  return v;
}

/** Every incident, expanded and frozen, in the 2.0 table's order. Validate with `validateIncident`; the library test does. */
export const INCIDENTS: readonly Incident[] = Object.freeze(RAW.map((r) => deepFreeze(expandFakeSecrets(r) as Incident)));

/** The incident ids, in the 2.0 table's order. */
export const INCIDENT_IDS: readonly string[] = Object.freeze(INCIDENTS.map((i) => i.id));

const BY_ID: ReadonlyMap<string, Incident> = new Map(INCIDENTS.map((i) => [i.id, i]));

/** One incident by id; undefined for an id the library does not hold. */
export function incident(id: string): Incident | undefined {
  return BY_ID.get(id);
}
