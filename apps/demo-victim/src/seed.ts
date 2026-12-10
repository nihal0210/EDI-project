import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { cert, getApps, initializeApp, type App } from 'firebase-admin/app';
import { getAuth, type Auth } from 'firebase-admin/auth';

export interface DemoUserSeed {
  uid: string;
  email: string;
  password: string;
  displayName: string;
}

export const DEFAULT_DEMO_USERS: readonly DemoUserSeed[] = [
  { uid: 'alice', email: 'alice@demo.test', password: 'demo-password-123', displayName: 'Alice' },
  { uid: 'bob', email: 'bob@demo.test', password: 'demo-password-123', displayName: 'Bob' },
  { uid: 'carol', email: 'carol@demo.test', password: 'demo-password-123', displayName: 'Carol' },
  { uid: 'dave', email: 'dave@demo.test', password: 'demo-password-123', displayName: 'Dave' },
  { uid: 'eve', email: 'eve@demo.test', password: 'demo-password-123', displayName: 'Eve' },
];

export function initDemoAdminApp(options: { projectId: string; serviceAccountPath?: string }): App {
  const existing = getApps().find((a) => a.name === 'demo-seed');
  if (existing) return existing;

  if (options.serviceAccountPath && fs.existsSync(options.serviceAccountPath)) {
    const raw = JSON.parse(fs.readFileSync(options.serviceAccountPath, 'utf8')) as Record<
      string,
      string
    >;
    return initializeApp({ credential: cert(raw), projectId: options.projectId }, 'demo-seed');
  }

  return initializeApp({ projectId: options.projectId }, 'demo-seed');
}

export async function seedDemoUsers(
  auth: Auth,
  users: readonly DemoUserSeed[] = DEFAULT_DEMO_USERS,
): Promise<string[]> {
  const createdOrVerified: string[] = [];

  for (const user of users) {
    try {
      await auth.getUser(user.uid);
      await auth.updateUser(user.uid, {
        email: user.email,
        password: user.password,
        displayName: user.displayName,
      });
    } catch {
      await auth.createUser({
        uid: user.uid,
        email: user.email,
        password: user.password,
        displayName: user.displayName,
      });
    }
    createdOrVerified.push(user.uid);
  }

  return createdOrVerified;
}

async function runCli(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../../.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }

  const projectId = process.env['FIREBASE_WEB_CONFIG_PROJECT_ID'] ?? 'watchtower-demo-victim';
  const app = initDemoAdminApp({
    projectId,
    serviceAccountPath: process.env['FIREBASE_SERVICE_ACCOUNT_PATH'],
  });
  const auth = getAuth(app);
  const uids = await seedDemoUsers(auth);
  console.log(`Seeded ${String(uids.length)} demo users in Firebase Auth: ${uids.join(', ')}`);
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  runCli().catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  });
}
