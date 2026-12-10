import { init } from '@watchtower/sdk';
import { createDemoAuthController } from './authController.js';
import { loadCourseCatalog, requestCourseSegment } from './coursePlayer.js';
import { initDemoFirebase } from './firebase.js';

const env = (import.meta as { env?: Record<string, string | undefined> }).env ?? {};
const contentServerUrl = env['VITE_CONTENT_SERVER_URL'] ?? 'http://localhost:3100';

const { auth, firestore } = initDemoFirebase({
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

    <div class="card">
      <h2>Course Player</h2>
      <div id="course-list">Loading courses...</div>
      <video id="demo-video" controls width="480" height="270"></video>
      <div>
        <button id="btn-play">Play course42/video1</button>
        <button id="btn-stop" class="secondary">Stop Playback</button>
        <button id="btn-segment" class="secondary">Fetch Segment 1</button>
      </div>
      <p id="player-status" class="status">Idle</p>
    </div>

    <div class="card">
      <h2>Sensitive Documents (R4 Test)</h2>
      <button id="btn-config" class="secondary">Open config/settings</button>
      <button id="btn-finance" class="secondary">Open finance/report</button>
      <p id="doc-status" class="status"></p>
    </div>
  `;

  const emailEl = document.getElementById('email') as HTMLInputElement;
  const passEl = document.getElementById('password') as HTMLInputElement;
  const statusEl = document.getElementById('auth-status') as HTMLElement;
  const playerStatusEl = document.getElementById('player-status') as HTMLElement;
  const docStatusEl = document.getElementById('doc-status') as HTMLElement;
  const courseListEl = document.getElementById('course-list') as HTMLElement;

  let lastRegisteredUid: string | null = null;
  auth.onAuthStateChanged((user) => {
    statusEl.textContent = user ? `Signed in as ${user.uid}` : 'Not signed in';
    if (user && lastRegisteredUid !== user.uid) {
      lastRegisteredUid = user.uid;
      wtClient.registerDevice({ app: 'demo-victim' });
    }
  });

  void loadCourseCatalog(firestore).then((courses) => {
    courseListEl.innerHTML = courses
      .map((c) => `<div><strong>${c.title}</strong> (${c.courseId}/${c.videoId})</div>`)
      .join('');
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

  document.getElementById('btn-play')?.addEventListener('click', () => {
    wtClient.trackContent('course42/video1', 'play', { duration_seconds: 180 });
    playerStatusEl.textContent = 'Playing course42/video1 (30s heartbeat active)';
  });

  document.getElementById('btn-stop')?.addEventListener('click', () => {
    wtClient.trackContent('course42/video1', 'stop');
    playerStatusEl.textContent = 'Stopped';
  });

  document.getElementById('btn-segment')?.addEventListener('click', () => {
    void requestCourseSegment({
      contentServerUrl,
      auth,
      wtClient,
      courseId: 'course42',
      videoId: 'video1',
      segmentNumber: 1,
    })
      .then((bytes) => {
        playerStatusEl.textContent = `Loaded segment 1 (${String(bytes)} bytes)`;
      })
      .catch((err: unknown) => {
        playerStatusEl.textContent = err instanceof Error ? err.message : String(err);
      });
  });

  document.getElementById('btn-config')?.addEventListener('click', () => {
    wtClient.track('resource_access', { resource: 'config/settings', status: 'ok' });
    docStatusEl.textContent = 'Accessed config/settings';
  });

  document.getElementById('btn-finance')?.addEventListener('click', () => {
    wtClient.track('resource_access', { resource: 'finance/report', status: 'ok' });
    docStatusEl.textContent = 'Accessed finance/report';
  });
}
