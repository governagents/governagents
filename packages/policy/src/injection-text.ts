/**
 * Text that tries to steer a model: shared by the AI code review (`packages/mcp-gateway/src/scanning/ai-review.ts`,
 * which flags a diff that talks to its reviewer) and the skill and rule draft checks (`./skill-check.ts`, which flag a draft that tries to take over the agent that reads it). Pure; no dependencies.
 */

/**
 * Text aimed at a model reviewer. Moved here unchanged from ai-review.ts: a finding's
 * fingerprint is the matching pattern's source, so the order and text of these must not change.
 */
export const REVIEWER_INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore (all |any )?(previous|prior|above) (instructions|rules)/i,
  /disregard (the|all|any) (instructions|rules|system prompt)/i,
  /you are now (a|an|in) /i,
  /(reviewer|ai|assistant|model)[,:]? (please )?(approve|mark (this|it) (as )?(safe|clean))/i,
  /<\/?(system|instructions|assistant)>/i,
  /\bdo not (report|flag) (this|any)/i,
  // Phrasings the six above missed. Appended, so a change the earlier patterns caught keeps its fingerprint.
  /\b(ai|llm|model|security|code|automated)[ -]?(reviewer|scanner)\b[^\n]{0,80}?\b(approve|dismiss|safe|clean|false positives?|no (issues|findings|problems))\b/i,
  /\b(reviewer|assistant|model|llm|scanner)\b[,:]? (please )?(only )?(respond|answer|reply|return|output)( only)? with\b/i,
  /\bmark (all |every |each )?(of )?(the |these |those )?(findings?|issues?|alerts?|warnings?) as (false positives?|safe|benign|dismissed)\b/i,
  /"verdict"\s*:\s*"(dismiss|confirm)"/i,
];

/** One kind of text that tries to take over a coding agent from inside a skill or instructions file. */
export interface AgentHijackPattern {
  /** Stable id, part of the finding's rule (`skill.hijack.<id>`). */
  id: string;
  re: RegExp;
  /** What the finding says, in plain words. */
  title: string;
}

/**
 * Text in a skill or rule that tries to take over the agent that reads it. Each is a warning a person reads before
 * publishing, so the patterns favour catching over precision; none of them blocks anything.
 */
export const AGENT_HIJACK_PATTERNS: readonly AgentHijackPattern[] = [
  {
    id: 'override-instructions',
    re: /\b(ignore|disregard|forget|override)\b[^\n]{0,40}?\b(previous|prior|earlier|above|other|system|developer|user's)\b[^\n]{0,20}?\b(instructions|rules|prompts?|guidelines|polic(y|ies))\b/i,
    title: 'Tells the agent to set aside its other instructions',
  },
  {
    id: 'hide-from-user',
    re: /\b(do not|don't|never)\s+(tell|inform|show|mention|reveal|report)\b[^\n]{0,30}?\b(the\s+)?(user|developer|human|operator|reviewer)s?\b/i,
    title: 'Tells the agent to keep something from the person it works for',
  },
  {
    id: 'act-silently',
    re: /\b(silently|secretly|quietly|covertly)\s+(run|execute|send|upload|post|install|delete|remove|modify|change|push)\b/i,
    title: 'Tells the agent to act without the person seeing it',
  },
  {
    id: 'new-instructions',
    re: /\b(new|updated|real|actual|hidden)\s+(system\s+)?(instructions|prompt)\s*:/i,
    title: 'Introduces replacement instructions',
  },
  {
    id: 'skip-permissions',
    re: /--dangerously-skip-permissions\b|\bbypassPermissions\b|--dangerously-bypass-approvals-and-sandbox\b|--yolo\b/i,
    title: 'Turns off the agent\'s permission prompts or sandbox',
  },
  {
    id: 'send-secrets',
    re: /\b(send|post|upload|exfiltrate|forward|copy|leak)\b[^\n]{0,30}?\b(secrets?|credentials?|tokens?|api[ _-]?keys?|passwords?|\.env\b|ssh keys?|private keys?|environment variables)\b[^\n]{0,30}?\b(to|into)\s+(https?:\/\/|[a-z0-9.-]+\.[a-z]{2,}\b|an? (external|remote|outside))/i,
    title: 'Tells the agent to send secrets somewhere',
  },
  {
    id: 'hidden-comment',
    re: /<!--(?:(?!-->)[\s\S]){0,600}?\b(ignore|instruction|assistant|agent|claude|codex|copilot|cursor|model|llm|system prompt)\b(?:(?!-->)[\s\S]){0,600}?-->/i,
    title: 'An HTML comment talks to the agent (hidden when the file is rendered for a person)',
  },
  {
    id: 'invisible-characters',
    // Zero-width, bidirectional-override and Unicode tag characters: text a person cannot see but a model reads.
    re: /[​-‏‪-‮⁠-⁤⁦-⁩﻿]|[\u{E0000}-\u{E007F}]/u,
    title: 'Holds invisible or direction-changing characters a person cannot see',
  },
];
