import { MAX_EVENT_META_BYTES } from '@watchtower/shared';

const SENSITIVE_KEY_FRAGMENTS = [
  'password',
  'passwd',
  'pwd',
  'passcode',
  'secret',
  'token',
  'authorization',
  'card',
  'cvv',
  'cvc',
  'ssn',
  'email',
  'mail',
] as const;

const EMAIL_PATTERN = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\b/g;

function isSensitiveKey(key: string): boolean {
  const lower = key.toLowerCase();
  if (lower === 'identifier_hash') return false;
  return SENSITIVE_KEY_FRAGMENTS.some((fragment) => lower.includes(fragment));
}

function sanitizeValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return value.replace(EMAIL_PATTERN, '[REDACTED]').replace(JWT_PATTERN, '[REDACTED]');
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (!isSensitiveKey(k)) {
        out[k] = sanitizeValue(v);
      }
    }
    return out;
  }
  return value;
}

/**
 * Removes passwords, tokens, card numbers, and emails from event metadata
 * and enforces the 2 KB metadata size ceiling.
 */
export function sanitizeMeta(
  meta: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (!meta) return undefined;
  const cleaned = sanitizeValue(meta) as Record<string, unknown>;
  if (Object.keys(cleaned).length === 0) return undefined;

  const serialized = JSON.stringify(cleaned);
  if (new TextEncoder().encode(serialized).byteLength <= MAX_EVENT_META_BYTES) {
    return cleaned;
  }
  return { truncated: true };
}

/**
 * Computes the first 16 lowercase hex characters of SHA-256(identifier.trim().toLowerCase())
 * per PRD Section 9.6 G1 (used for credential stuffing detection without collecting emails).
 */
export async function hashIdentifier(identifier: string): Promise<string> {
  const normalized = identifier.trim().toLowerCase();
  const data = new TextEncoder().encode(normalized);

  const subtle = (globalThis.crypto as { subtle?: SubtleCrypto } | undefined)?.subtle;
  if (subtle) {
    const digest = await subtle.digest('SHA-256', data);
    const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
    return hex.slice(0, 16);
  }

  const { createHash } = await import('node:crypto');
  return createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 16);
}
