import { SignJWT, jwtVerify } from 'jose';
import type { AdminRole } from '@watchtower/shared';

export const SESSION_COOKIE_NAME = 'watchtower_session';

export interface AdminSessionClaims {
  sub: string;
  email: string;
  role: AdminRole;
  project_ids: string[];
}

function getSecretKey(jwtSecret: string): Uint8Array {
  return new TextEncoder().encode(jwtSecret);
}

export async function signAdminSessionJwt(
  claims: AdminSessionClaims,
  jwtSecret: string,
  expiresIn = '7d',
): Promise<string> {
  return new SignJWT({
    email: claims.email,
    role: claims.role,
    project_ids: claims.project_ids,
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(claims.sub)
    .setIssuedAt()
    .setExpirationTime(expiresIn)
    .sign(getSecretKey(jwtSecret));
}

export async function verifyAdminSessionJwt(
  token: string,
  jwtSecret: string,
): Promise<AdminSessionClaims | null> {
  try {
    const { payload } = await jwtVerify(token, getSecretKey(jwtSecret));
    if (
      typeof payload.sub !== 'string' ||
      typeof payload['email'] !== 'string' ||
      (payload['role'] !== 'owner' && payload['role'] !== 'viewer') ||
      !Array.isArray(payload['project_ids'])
    ) {
      return null;
    }
    const projectIds = payload['project_ids'].filter((id): id is string => typeof id === 'string');
    return {
      sub: payload.sub,
      email: payload['email'],
      role: payload['role'],
      project_ids: projectIds,
    };
  } catch {
    return null;
  }
}

export function parseCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim();
    if (k === name) {
      const val = part.slice(eqIdx + 1).trim();
      return decodeURIComponent(val);
    }
  }
  return null;
}
