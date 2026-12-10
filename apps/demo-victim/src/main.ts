import { init } from '@watchtower/sdk';
import { createDemoAuthController } from './authController.js';
import { initDemoFirebase } from './firebase.js';

const env = (import.meta as { env?: Record<string, string | undefined> }).env ?? {};

const { auth } = initDemoFirebase({
  firebaseOptions: {
    apiKey: env['VITE_FIREBASE_API_KEY'] ?? 'demo-api-key',
    authDomain: env['VITE_FIREBASE_AUTH_DOMAIN'] ?? 'localhost',
    projectId: env['VITE_FIREBASE_PROJECT_ID'] ?? 'watchtower-demo-victim',
  },
  authEmulatorHost: env['VITE_FIREBASE_AUTH_EMULATOR_HOST'] ?? '127.0.0.1:9099',
  firestoreEmulatorHost: env['VITE_FIREBASE_FIRESTORE_EMULATOR_HOST'] ?? '127.0.0.1:8080',
});

const wtClient = init({
  apiUrl: env['VITE_WATCHTOWER_URL'] ?? 'http://localhost:3000',
  apiKey: env['VITE_WATCHTOWER_PK'] ?? '',
});

const controller = createDemoAuthController(auth, wtClient);

const appRoot = document.getElementById('app');
if (appRoot) {
  appRoot.innerHTML = `
    <div class="card">
      <h2>Account Access</h2>
      <div>
        <input id="email" type="email" placeholder="alice@demo.test" value="alice@demo.test" />
        <input id="password" type="password" placeholder="Password" value="demo-password-123" />
      </div>
      <div>
        <button id="btn-login">Log In</button>
        <button id="btn-signup" class="secondary">Sign Up</button>
        <button id="btn-logout" class="secondary">Log Out</button>
      </div>
      <p id="auth-status" class="status">Not signed in</p>
      <p id="wt-meta" class="status">Device: ${wtClient.deviceId} | Session: ${wtClient.sessionId}</p>
    </div>
  `;

  const emailEl = document.getElementById('email') as HTMLInputElement;
  const passEl = document.getElementById('password') as HTMLInputElement;
  const statusEl = document.getElementById('auth-status') as HTMLElement;

  auth.onAuthStateChanged((user) => {
    statusEl.textContent = user ? `Signed in as ${user.uid}` : 'Not signed in';
  });

  document.getElementById('btn-login')?.addEventListener('click', () => {
    void controller.signIn(emailEl.value, passEl.value).catch((err: unknown) => {
      statusEl.textContent = `Login failed: ${err instanceof Error ? err.message : String(err)}`;
    });
  });

  document.getElementById('btn-signup')?.addEventListener('click', () => {
    void controller.signUp(emailEl.value, passEl.value).catch((err: unknown) => {
      statusEl.textContent = `Signup failed: ${err instanceof Error ? err.message : String(err)}`;
    });
  });

  document.getElementById('btn-logout')?.addEventListener('click', () => {
    void controller.logOut();
  });
}
