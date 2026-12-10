import crypto from 'node:crypto';
import type { ApiKeyKind } from '@watchtower/shared';

const ENCRYPTION_PREFIX = 'v1';

export function parseEncryptionKey(hexKey: string): Buffer {
  const normalized = hexKey.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(normalized)) {
    throw new Error('APP_ENCRYPTION_KEY must be a 64-character hex string (32 bytes)');
  }
  return Buffer.from(normalized, 'hex');
}

export function encryptSecret(plaintext: string, key: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${ENCRYPTION_PREFIX}:${iv.toString('base64')}:${authTag.toString('base64')}:${encrypted.toString('base64')}`;
}

export function decryptSecret(payload: string, key: Buffer): string {
  const parts = payload.split(':');
  if (parts.length !== 4 || parts[0] !== ENCRYPTION_PREFIX) {
    throw new Error('Invalid encrypted secret format');
  }
  const [, ivB64, tagB64, dataB64] = parts;
  if (!ivB64 || !tagB64 || !dataB64) {
    throw new Error('Invalid encrypted secret payload');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataB64, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function generateProjectHmacSecret(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function hmacIp(ip: string, projectHmacSecret: string): string {
  return crypto.createHmac('sha256', projectHmacSecret).update(ip).digest('hex');
}

export function hashApiKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

export function generateApiKey(kind: ApiKeyKind): {
  rawKey: string;
  keyHash: string;
  prefix: string;
} {
  const token = crypto.randomBytes(24).toString('base64url');
  const rawKey = `${kind}_${token}`;
  return {
    rawKey,
    keyHash: hashApiKey(rawKey),
    prefix: rawKey.slice(0, 12),
  };
}
