import type { AlertExplanationFacts, WeeklyReportFacts } from './types.js';

const EMAIL_REGEX = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
const IPV4_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const FORBIDDEN_PROMPT_KEYS = ['"raw_ip"', '"event_id"', '"password"', '"ip_hash"'];

export function buildSafeReportPrompt(facts: WeeklyReportFacts): string {
  const safeFacts = JSON.stringify(facts);
  return [
    'Write a concise 2-4 sentence executive security summary strictly using ONLY the JSON facts below.',
    'Do NOT invent any numbers, percentages, dates, or user IDs that are not present in the facts.',
    `Facts: ${safeFacts}`,
  ].join('\n');
}

export function buildSafeAlertPrompt(facts: AlertExplanationFacts): string {
  const safeFacts = JSON.stringify(facts);
  return [
    'Explain this security alert in 1-2 plain English sentences strictly using ONLY the JSON facts below.',
    'Do NOT invent any numbers or user IDs.',
    `Facts: ${safeFacts}`,
  ].join('\n');
}

export function validatePromptHasNoPii(prompt: string): { valid: boolean; reason?: string } {
  if (EMAIL_REGEX.test(prompt)) {
    return { valid: false, reason: 'Prompt contains email address' };
  }
  if (IPV4_REGEX.test(prompt)) {
    return { valid: false, reason: 'Prompt contains raw IPv4 address' };
  }
  for (const key of FORBIDDEN_PROMPT_KEYS) {
    if (prompt.includes(key)) {
      return { valid: false, reason: `Prompt contains raw log field ${key}` };
    }
  }
  return { valid: true };
}

function collectAllowedNumbers(facts: unknown): Set<number> {
  const allowed = new Set<number>();
  const json = JSON.stringify(facts);
  const matches = json.match(/\d+(?:\.\d+)?/g) ?? [];
  for (const tok of matches) {
    const num = Number(tok);
    if (Number.isFinite(num)) {
      allowed.add(num);
      allowed.add(Math.round(num));
    }
  }
  return allowed;
}

export function validateAiSummaryText(
  text: string,
  allowedNumbers: ReadonlySet<number>,
  allowedUserIds: ReadonlySet<string>,
): { valid: boolean; reason?: string } {
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return { valid: false, reason: 'Empty LLM summary output' };
  }

  // Verify every number appearing in output exists in the input facts
  const numbersInOutput = trimmed.match(/\d+(?:\.\d+)?/g) ?? [];
  for (const numTok of numbersInOutput) {
    const val = Number(numTok);
    if (!Number.isFinite(val) || !allowedNumbers.has(val)) {
      return { valid: false, reason: `Invented number "${numTok}" not in input facts` };
    }
  }

  // Verify explicitly referenced user identifiers (e.g. `user xyz`, `uid: xyz`, `user-xyz`) exist in input facts
  const explicitUserRefs = [
    ...trimmed.matchAll(/\b(?:user|uid|account)\s+[:#]?`?([a-zA-Z0-9_-]{3,})`?/gi),
    ...trimmed.matchAll(/\b((?:user|uid|usr|demo|norm|u)[_-][a-zA-Z0-9_-]+)\b/g),
  ];

  const commonEnglish = new Set([
    'account',
    'accounts',
    'user',
    'users',
    'activity',
    'alerts',
    'unknown',
    'sharing',
    'failed',
    'logins',
    'active',
    'total',
    'from',
    'with',
  ]);

  for (const match of explicitUserRefs) {
    const candidate = match[1];
    if (!candidate) continue;
    const lower = candidate.toLowerCase();
    if (commonEnglish.has(lower)) continue;
    if (!allowedUserIds.has(candidate)) {
      return { valid: false, reason: `Invented user id "${candidate}" not in input facts` };
    }
  }

  return { valid: true };
}

export function validateReportSummaryOutput(
  outputText: string,
  facts: WeeklyReportFacts,
): { valid: boolean; reason?: string } {
  const allowedNumbers = collectAllowedNumbers(facts);
  const totalAlerts = Object.values(facts.alerts_by_type).reduce((a, b) => a + b, 0);
  allowedNumbers.add(totalAlerts);
  allowedNumbers.add(facts.login_success_count + facts.login_failed_count);
  const allowedUids = new Set(facts.top_risky_users.map((u) => u.external_uid));
  return validateAiSummaryText(outputText, allowedNumbers, allowedUids);
}

export function validateAlertSummaryOutput(
  outputText: string,
  facts: AlertExplanationFacts,
): { valid: boolean; reason?: string } {
  const allowedNumbers = collectAllowedNumbers(facts);
  const allowedUids = new Set(facts.external_uid ? [facts.external_uid] : []);
  return validateAiSummaryText(outputText, allowedNumbers, allowedUids);
}
