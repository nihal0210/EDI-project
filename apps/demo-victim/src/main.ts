import { init } from '@watchtower/sdk';
import { createDemoAuthController } from './authController.js';
import { loadCourseCatalog, requestCourseSegment, type CourseItem } from './coursePlayer.js';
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

const UID_MAP_STORAGE_KEY = 'cloudlearn_email_uid_map';
const DEFAULT_UID_MAP: Record<string, string> = {
  'alice@demo.test': 'alice',
  'bob@demo.test': 'bob',
  'carol@demo.test': 'carol',
  'dave@demo.test': 'dave',
  'eve@demo.test': 'eve',
};

function readUidMap(): Record<string, string> {
  try {
    const raw = window.localStorage.getItem(UID_MAP_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_UID_MAP };
    const parsed = JSON.parse(raw) as Record<string, string>;
    return { ...DEFAULT_UID_MAP, ...parsed };
  } catch {
    return { ...DEFAULT_UID_MAP };
  }
}

function saveUidMapping(email: string, effectiveUid: string, firebaseUid?: string): void {
  const current = readUidMap();
  const key = email.trim().toLowerCase();
  if (key && effectiveUid) current[key] = effectiveUid;
  if (firebaseUid && effectiveUid) current[`fb:${firebaseUid}`] = effectiveUid;
  try {
    window.localStorage.setItem(UID_MAP_STORAGE_KEY, JSON.stringify(current));
  } catch {
    // Ignore storage errors
  }
}

function resolveKnownUid(email: string, firebaseUid?: string): string | undefined {
  const map = readUidMap();
  const byEmail = email.trim().toLowerCase();
  if (byEmail && map[byEmail]) return map[byEmail];
  if (firebaseUid && map[`fb:${firebaseUid}`]) return map[`fb:${firebaseUid}`];
  return undefined;
}

const controller = createDemoAuthController(auth, wtClient, {
  resolveExternalUid: resolveKnownUid,
  onResolvedUid: saveUidMapping,
});

type PortalTab = 'home' | 'courses' | 'lessons' | 'billing' | 'settings' | 'audit';

interface LessonEntry {
  resource: string;
  title: string;
  summary: string;
  duration: string;
}

const LESSONS: readonly LessonEntry[] = [
  {
    resource: 'course88/lesson-01',
    title: 'Lesson 01 — Authentication Flows & Session Tokens',
    summary: 'How modern web apps authenticate users, rotate session tokens, and prevent fixation.',
    duration: '8 min read',
  },
  {
    resource: 'course88/lesson-02',
    title: 'Lesson 02 — Role-Based Access & Protected Routes',
    summary:
      'Separating normal customer views from administrative configuration and financial ledgers.',
    duration: '10 min read',
  },
  {
    resource: 'course88/lesson-03',
    title: 'Lesson 03 — Detecting Credential Stuffing & Brute Force',
    summary:
      'Rate limiting failed login attempts and spotting distributed password-spraying patterns.',
    duration: '9 min read',
  },
  {
    resource: 'course88/lesson-04',
    title: 'Lesson 04 — Streaming Media & Segment Protection',
    summary:
      'Issuing signed short-lived playback tokens and monitoring abnormal download velocity.',
    duration: '12 min read',
  },
  {
    resource: 'course88/lesson-05',
    title: 'Lesson 05 — Device Fingerprinting & Impossible Travel',
    summary:
      'Correlating ASN, geolocation, and user-agent signatures across concurrent active sessions.',
    duration: '11 min read',
  },
  {
    resource: 'course88/lesson-06',
    title: 'Lesson 06 — Incident Triage & Time-Travel Auditing',
    summary:
      'Replaying user activity chronologically to trace root cause during a security review.',
    duration: '7 min read',
  },
];

const EYE_OPEN_SVG = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`;
const EYE_OFF_SVG = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>`;

let authMode: 'login' | 'signup' = 'login';
let showPassword = false;
let authMessage = '';
let authIsError = false;
let failedAttemptsCount = 0;
let isAuthSubmitting = false;
let profileStatusMessage = '';
let profileIsError = false;

let activeTab: PortalTab = 'home';
let activeResource = 'dashboard/home';
let courses: CourseItem[] = [];
let selectedCourseIdx = 0;
let selectedLessonIdx = 0;
let billingSubPage: 'billing/invoices' | 'finance/report' | 'customer/records' = 'billing/invoices';
let settingsSubPage: 'account/profile' | 'config/settings' | 'account/security' = 'account/profile';
let auditSubPage: 'audit/logs' | 'secret/keys' = 'audit/logs';
let playerStatusText = 'Ready — select a course and press Play';
let isPlayingStream = false;
let streamTimerHandle: number | null = null;
let streamSeconds = 0;
let visitedHistory: Array<{ time: string; resource: string }> = [];
let lastRegisteredUid: string | null = null;

function recordVisitedPage(resource: string): void {
  activeResource = resource;
  visitedHistory = [
    { time: new Date().toLocaleTimeString(), resource },
    ...visitedHistory.slice(0, 24),
  ];
  wtClient.track('resource_access', { resource, status: 'ok' });
  void wtClient.flush();
}

async function fetchSensitiveFileIfAvailable(
  resource: 'config/settings' | 'finance/report',
): Promise<void> {
  const user = auth.currentUser;
  if (!user) return;
  try {
    const token = await user.getIdToken();
    await fetch(`${contentServerUrl}/files/${resource}`, {
      headers: {
        authorization: `Bearer ${token}`,
        'x-session-id': wtClient.sessionId,
        'x-device-id': wtClient.deviceId,
      },
    });
  } catch {
    // Content server is optional; SDK resource_access event still tracks the visit
  }
}

function stopCanvasStream(): void {
  if (streamTimerHandle !== null) {
    window.clearInterval(streamTimerHandle);
    streamTimerHandle = null;
  }
  isPlayingStream = false;
}

function attachPlayableCanvasStream(videoEl: HTMLVideoElement, course: CourseItem): void {
  stopCanvasStream();
  const canvas = document.createElement('canvas');
  canvas.width = 640;
  canvas.height = 360;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  streamSeconds = 0;
  isPlayingStream = true;

  const drawFrame = () => {
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.fillStyle = '#134e4a';
    ctx.fillRect(0, 0, canvas.width, 54);
    ctx.fillStyle = '#5eead4';
    ctx.font = 'bold 18px system-ui, sans-serif';
    ctx.fillText(`CloudLearn Academy · ${course.courseId}/${course.videoId}`, 24, 34);

    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 26px system-ui, sans-serif';
    ctx.fillText(course.title, 24, 140);

    const mins = String(Math.floor(streamSeconds / 60)).padStart(2, '0');
    const secs = String(streamSeconds % 60).padStart(2, '0');
    ctx.fillStyle = '#94a3b8';
    ctx.font = '18px ui-monospace, monospace';
    ctx.fillText(`STREAMING LESSON · ${mins}:${secs} / 03:00`, 24, 185);

    const barWidth = Math.min(592, Math.max(16, ((streamSeconds % 60) / 60) * 592));
    ctx.fillStyle = '#1e293b';
    ctx.fillRect(24, 290, 592, 10);
    ctx.fillStyle = '#14b8a6';
    ctx.fillRect(24, 290, barWidth, 10);
  };

  drawFrame();
  if (typeof canvas.captureStream === 'function') {
    const stream = canvas.captureStream(15);
    videoEl.srcObject = stream;
    void videoEl.play().catch(() => {
      // Autoplay fallback
    });
  }

  streamTimerHandle = window.setInterval(() => {
    streamSeconds += 1;
    drawFrame();
  }, 1000);
}

function renderAuthView(appRoot: HTMLElement): void {
  stopCanvasStream();
  appRoot.innerHTML = `
    <header class="navbar">
      <div class="brand">
        <span class="brand-dot">CL</span>
        <span>CloudLearn Academy</span>
      </div>
      <span class="muted">Member &amp; Course Portal</span>
    </header>
    <main class="container auth-wrap">
      <div class="card">
        <div class="tabs">
          <button id="tab-login" type="button" class="tab-btn ${authMode === 'login' ? 'active' : ''}">Sign In</button>
          <button id="tab-signup" type="button" class="tab-btn ${authMode === 'signup' ? 'active' : ''}">Create Account</button>
        </div>

        <h2 style="margin: 0 0 0.35rem; font-size: 1.25rem;">
          ${authMode === 'login' ? 'Welcome back' : 'Create your account'}
        </h2>
        <p class="muted" style="margin: 0 0 1.25rem;">
          ${
            authMode === 'login'
              ? 'Sign in with a registered email or any demo account to access courses and files.'
              : 'Register a new account — you can sign out and log back in with it anytime.'
          }
        </p>

        <form id="auth-form">
          ${
            authMode === 'signup'
              ? `<div class="field">
                   <label for="signup-uid">User ID / Username</label>
                   <input id="signup-uid" class="control" type="text" placeholder="e.g. nihal or examiner1" autocomplete="nickname" />
                 </div>`
              : ''
          }
          <div class="field">
            <label for="email">Email Address</label>
            <input id="email" class="control" type="email" required placeholder="alice@demo.test" autocomplete="username" />
          </div>
          <div class="field">
            <label for="password">Password</label>
            <div class="input-wrap">
              <input
                id="password"
                class="control with-eye"
                type="${showPassword ? 'text' : 'password'}"
                required
                minlength="6"
                placeholder="Enter password (min 6 chars)"
                autocomplete="${authMode === 'login' ? 'current-password' : 'new-password'}"
              />
              <button
                id="btn-toggle-eye"
                type="button"
                class="eye-btn"
                aria-label="${showPassword ? 'Hide password' : 'Show password'}"
              >
                ${showPassword ? EYE_OFF_SVG : EYE_OPEN_SVG}
              </button>
            </div>
          </div>

          <button id="btn-submit-auth" type="submit" class="btn btn-primary btn-full" ${isAuthSubmitting ? 'disabled' : ''}>
            ${
              isAuthSubmitting
                ? authMode === 'login'
                  ? 'Signing in...'
                  : 'Creating account...'
                : authMode === 'login'
                  ? 'Sign In'
                  : 'Create Account & Sign In'
            }
          </button>
        </form>

        <div id="auth-feedback" class="status-banner ${authIsError ? 'error' : authMessage ? 'ok' : ''}" style="${authMessage ? '' : 'display:none;'}"></div>

        <div style="margin-top: 1.15rem; padding-top: 1rem; border-top: 1px solid #334155;">
          <div class="muted">Quick fill seeded accounts (password: <code>demo-password-123</code>):</div>
          <div class="quick-pills">
            <button type="button" class="pill" data-fill-email="alice@demo.test">alice@demo.test</button>
            <button type="button" class="pill" data-fill-email="bob@demo.test">bob@demo.test</button>
            <button type="button" class="pill" data-fill-email="carol@demo.test">carol@demo.test</button>
            <button type="button" class="pill" data-fill-email="dave@demo.test">dave@demo.test</button>
            <button type="button" class="pill" data-fill-email="eve@demo.test">eve@demo.test</button>
          </div>
        </div>
      </div>
    </main>
  `;

  const signupUidEl = document.getElementById('signup-uid') as HTMLInputElement | null;
  const emailEl = document.getElementById('email') as HTMLInputElement;
  const passEl = document.getElementById('password') as HTMLInputElement;
  const feedbackEl = document.getElementById('auth-feedback') as HTMLElement;
  if (authMessage) {
    feedbackEl.textContent = authMessage;
  }

  let uidManuallyEdited = false;
  signupUidEl?.addEventListener('input', () => {
    uidManuallyEdited = signupUidEl.value.trim().length > 0;
  });
  emailEl.addEventListener('input', () => {
    if (signupUidEl && !uidManuallyEdited) {
      const prefix = emailEl.value.split('@')[0] ?? '';
      signupUidEl.value = prefix.replace(/[^a-zA-Z0-9_-]+/g, '_').toLowerCase();
    }
  });

  document.getElementById('tab-login')?.addEventListener('click', () => {
    authMode = 'login';
    authMessage = '';
    authIsError = false;
    renderAuthView(appRoot);
  });

  document.getElementById('tab-signup')?.addEventListener('click', () => {
    authMode = 'signup';
    authMessage = '';
    authIsError = false;
    renderAuthView(appRoot);
  });

  document.getElementById('btn-toggle-eye')?.addEventListener('click', () => {
    const savedEmail = emailEl.value;
    const savedPass = passEl.value;
    const savedUid = signupUidEl?.value ?? '';
    showPassword = !showPassword;
    renderAuthView(appRoot);
    (document.getElementById('email') as HTMLInputElement).value = savedEmail;
    (document.getElementById('password') as HTMLInputElement).value = savedPass;
    const nextUidEl = document.getElementById('signup-uid') as HTMLInputElement | null;
    if (nextUidEl) nextUidEl.value = savedUid;
  });

  document.querySelectorAll<HTMLButtonElement>('[data-fill-email]').forEach((btn) => {
    btn.addEventListener('click', () => {
      authMode = 'login';
      const targetEmail = btn.dataset['fillEmail'] ?? '';
      renderAuthView(appRoot);
      (document.getElementById('email') as HTMLInputElement).value = targetEmail;
      (document.getElementById('password') as HTMLInputElement).value = 'demo-password-123';
    });
  });

  document.getElementById('auth-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    if (isAuthSubmitting) return;
    const email = emailEl.value.trim();
    const password = passEl.value;
    isAuthSubmitting = true;
    const submitBtn = document.getElementById('btn-submit-auth') as HTMLButtonElement | null;
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = authMode === 'login' ? 'Signing in...' : 'Creating account...';
    }
    if (authMode === 'signup') {
      const preferredUid = signupUidEl?.value ?? '';
      void controller
        .signUp(email, password, preferredUid)
        .then(() => {
          isAuthSubmitting = false;
          authMode = 'login';
          failedAttemptsCount = 0;
          authMessage = '';
          authIsError = false;
        })
        .catch((err: unknown) => {
          isAuthSubmitting = false;
          authIsError = true;
          authMessage = `Registration failed: ${err instanceof Error ? err.message : String(err)}`;
          renderAuthView(appRoot);
          (document.getElementById('email') as HTMLInputElement).value = email;
        });
    } else {
      void controller
        .signIn(email, password)
        .then(() => {
          isAuthSubmitting = false;
          failedAttemptsCount = 0;
          authMessage = '';
          authIsError = false;
        })
        .catch((err: unknown) => {
          isAuthSubmitting = false;
          failedAttemptsCount += 1;
          authIsError = true;
          const baseMsg = err instanceof Error ? err.message : String(err);
          authMessage =
            failedAttemptsCount >= 3
              ? `Sign in failed (${String(failedAttemptsCount)} attempts): ${baseMsg} — Security alert threshold reached.`
              : `Sign in failed (attempt ${String(failedAttemptsCount)}): ${baseMsg}`;
          renderAuthView(appRoot);
          (document.getElementById('email') as HTMLInputElement).value = email;
        });
    }
  });
}

function renderTabBody(container: HTMLElement, userEmail: string, userUid: string): void {
  const activeCourse = courses[selectedCourseIdx] ?? {
    courseId: 'course42',
    videoId: 'video1',
    title: 'Web Security Fundamentals',
    durationSeconds: 180,
  };
  const activeLesson = LESSONS[selectedLessonIdx] ?? LESSONS[0];

  if (activeTab === 'home') {
    container.innerHTML = `
      <div class="card">
        <h2 style="margin: 0 0 0.4rem;">Member Dashboard</h2>
        <p class="muted" style="margin: 0 0 1rem;">
          Logged in as <strong id="home-email"></strong> (<span class="uid-badge" id="home-uid"></span>).
          Every page and action you take here is tracked live.
        </p>
        <div class="grid-3">
          <button type="button" class="list-item" data-jump-tab="courses">
            <div style="font-weight: 600;">Courses &amp; Video</div>
            <div class="muted" style="margin-top: 0.25rem;">Stream lessons &amp; media segments</div>
          </button>
          <button type="button" class="list-item" data-jump-tab="lessons">
            <div style="font-weight: 600;">Curriculum Lessons</div>
            <div class="muted" style="margin-top: 0.25rem;">Browse 6 multi-page study modules</div>
          </button>
          <button type="button" class="list-item" data-jump-tab="billing">
            <div style="font-weight: 600;">Billing &amp; Finance</div>
            <div class="muted" style="margin-top: 0.25rem;">Invoices, financial report &amp; records</div>
          </button>
          <button type="button" class="list-item" data-jump-tab="settings">
            <div style="font-weight: 600;">Account &amp; Config</div>
            <div class="muted" style="margin-top: 0.25rem;">Profile, system config/settings</div>
          </button>
          <button type="button" class="list-item" data-jump-tab="audit">
            <div style="font-weight: 600;">Audit &amp; Secrets</div>
            <div class="muted" style="margin-top: 0.25rem;">Internal audit/logs &amp; secret/keys</div>
          </button>
        </div>
      </div>

      <div class="card">
        <h3 style="margin: 0 0 0.75rem; font-size: 1rem;">Visited Pages (Current Session)</h3>
        <table>
          <thead><tr><th>Time</th><th>Resource / Page</th></tr></thead>
          <tbody id="visited-tbody"></tbody>
        </table>
      </div>
    `;
    const emailNode = document.getElementById('home-email');
    const uidNode = document.getElementById('home-uid');
    if (emailNode) emailNode.textContent = userEmail;
    if (uidNode) uidNode.textContent = userUid;

    const tbody = document.getElementById('visited-tbody');
    if (tbody) {
      for (const entry of visitedHistory) {
        const tr = document.createElement('tr');
        const tdTime = document.createElement('td');
        tdTime.textContent = entry.time;
        const tdRes = document.createElement('td');
        tdRes.style.fontFamily = 'ui-monospace, monospace';
        tdRes.textContent = entry.resource;
        tr.append(tdTime, tdRes);
        tbody.append(tr);
      }
    }

    container.querySelectorAll<HTMLButtonElement>('[data-jump-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.dataset['jumpTab'] as PortalTab;
        navigateToTab(target);
      });
    });
    return;
  }

  if (activeTab === 'courses') {
    container.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <h3 style="margin: 0 0 0.75rem;">Course Catalog</h3>
          <div style="display: flex; flex-direction: column; gap: 0.6rem;" id="course-catalog-list"></div>
        </div>
        <div class="card">
          <h3 style="margin: 0 0 0.25rem;" id="player-title"></h3>
          <div class="muted" style="margin-bottom: 0.75rem;" id="player-res"></div>
          <video id="demo-video" controls width="540" height="300"></video>
          <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.85rem;">
            <button id="btn-play" type="button" class="btn btn-primary">Play Course Video</button>
            <button id="btn-stop" type="button" class="btn btn-secondary">Stop</button>
            <button id="btn-segment" type="button" class="btn btn-secondary">Fetch Protected Segment 1</button>
          </div>
          <div id="player-status" class="status-banner">${playerStatusText}</div>
        </div>
      </div>
    `;
    const titleEl = document.getElementById('player-title');
    const resEl = document.getElementById('player-res');
    if (titleEl) titleEl.textContent = activeCourse.title;
    if (resEl) resEl.textContent = `${activeCourse.courseId}/${activeCourse.videoId}`;

    const listEl = document.getElementById('course-catalog-list');
    if (listEl) {
      courses.forEach((c, idx) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `list-item ${idx === selectedCourseIdx ? 'active' : ''}`;
        const strong = document.createElement('div');
        strong.style.fontWeight = '600';
        strong.textContent = c.title;
        const sub = document.createElement('div');
        sub.className = 'muted';
        sub.style.marginTop = '0.2rem';
        sub.textContent = `${c.courseId}/${c.videoId} · ${String(c.durationSeconds)}s`;
        btn.append(strong, sub);
        btn.addEventListener('click', () => {
          selectedCourseIdx = idx;
          recordVisitedPage(`${c.courseId}/${c.videoId}`);
          renderPortalApp();
        });
        listEl.append(btn);
      });
    }

    const videoEl = document.getElementById('demo-video') as HTMLVideoElement;
    if (isPlayingStream) {
      attachPlayableCanvasStream(videoEl, activeCourse);
    }

    document.getElementById('btn-play')?.addEventListener('click', () => {
      const resource = `${activeCourse.courseId}/${activeCourse.videoId}`;
      attachPlayableCanvasStream(videoEl, activeCourse);
      wtClient.trackContent(resource, 'play', { duration_seconds: activeCourse.durationSeconds });
      void wtClient.flush();
      playerStatusText = `Playing ${resource} (30s heartbeat active)`;
      const st = document.getElementById('player-status');
      if (st) st.textContent = playerStatusText;
    });

    document.getElementById('btn-stop')?.addEventListener('click', () => {
      const resource = `${activeCourse.courseId}/${activeCourse.videoId}`;
      stopCanvasStream();
      videoEl.srcObject = null;
      wtClient.trackContent(resource, 'stop');
      void wtClient.flush();
      playerStatusText = `Stopped ${resource}`;
      const st = document.getElementById('player-status');
      if (st) st.textContent = playerStatusText;
    });

    document.getElementById('btn-segment')?.addEventListener('click', () => {
      void requestCourseSegment({
        contentServerUrl,
        auth,
        wtClient,
        courseId: activeCourse.courseId,
        videoId: activeCourse.videoId,
        segmentNumber: 1,
      })
        .then((bytes) => {
          playerStatusText = `Loaded protected segment 1 (${String(bytes)} bytes) for ${activeCourse.courseId}/${activeCourse.videoId}`;
          const st = document.getElementById('player-status');
          if (st) st.textContent = playerStatusText;
        })
        .catch((err: unknown) => {
          playerStatusText = err instanceof Error ? err.message : String(err);
          const st = document.getElementById('player-status');
          if (st) st.textContent = playerStatusText;
        });
    });
    return;
  }

  if (activeTab === 'lessons') {
    container.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <h3 style="margin: 0 0 0.75rem;">Study Modules</h3>
          <div id="lesson-list" style="display: flex; flex-direction: column; gap: 0.5rem;"></div>
        </div>
        <div class="card">
          <div class="uid-badge" style="display: inline-block; margin-bottom: 0.6rem;" id="lesson-badge"></div>
          <h2 style="margin: 0 0 0.5rem; font-size: 1.15rem;" id="lesson-title"></h2>
          <p class="muted" style="line-height: 1.6;" id="lesson-summary"></p>
          <div class="status-banner ok" id="lesson-duration"></div>
        </div>
      </div>
    `;
    const lessonListEl = document.getElementById('lesson-list');
    if (lessonListEl) {
      LESSONS.forEach((lesson, idx) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `list-item ${idx === selectedLessonIdx ? 'active' : ''}`;
        const t = document.createElement('div');
        t.style.fontWeight = '600';
        t.textContent = lesson.title;
        const r = document.createElement('div');
        r.className = 'muted';
        r.textContent = `${lesson.resource} · ${lesson.duration}`;
        btn.append(t, r);
        btn.addEventListener('click', () => {
          selectedLessonIdx = idx;
          recordVisitedPage(lesson.resource);
          renderPortalApp();
        });
        lessonListEl.append(btn);
      });
    }
    if (activeLesson) {
      const badgeEl = document.getElementById('lesson-badge');
      const titleEl = document.getElementById('lesson-title');
      const sumEl = document.getElementById('lesson-summary');
      const durEl = document.getElementById('lesson-duration');
      if (badgeEl) badgeEl.textContent = activeLesson.resource;
      if (titleEl) titleEl.textContent = activeLesson.title;
      if (sumEl) sumEl.textContent = activeLesson.summary;
      if (durEl) durEl.textContent = `${activeLesson.duration} · Access logged for this module`;
    }
    return;
  }

  if (activeTab === 'billing') {
    container.innerHTML = `
      <div class="card">
        <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem;">
          <button type="button" class="btn ${billingSubPage === 'billing/invoices' ? 'btn-primary' : 'btn-secondary'}" data-billing="billing/invoices">Invoices</button>
          <button type="button" class="btn ${billingSubPage === 'finance/report' ? 'btn-primary' : 'btn-secondary'}" data-billing="finance/report">Financial Report</button>
          <button type="button" class="btn ${billingSubPage === 'customer/records' ? 'btn-primary' : 'btn-secondary'}" data-billing="customer/records">Customer Directory</button>
        </div>
        ${
          billingSubPage === 'billing/invoices'
            ? `<h3 style="margin:0 0 0.75rem;">Subscription Invoices</h3>
               <table><thead><tr><th>Invoice</th><th>Date</th><th>Plan</th><th>Amount</th><th>Status</th></tr></thead>
               <tbody><tr><td>INV-2026-041</td><td>2026-12-01</td><td>Pro Annual</td><td>$199.00</td><td>Paid</td></tr>
               <tr><td>INV-2026-030</td><td>2026-11-01</td><td>Pro Annual</td><td>$199.00</td><td>Paid</td></tr></tbody></table>`
            : billingSubPage === 'finance/report'
              ? `<h3 style="margin:0 0 0.5rem;">Confidential Q4 Financial Summary (<code>finance/report</code>)</h3>
                 <p class="muted">Internal revenue &amp; payout export — accessing this page flags sensitive resource access in Watchtower.</p>
                 <table><thead><tr><th>Region</th><th>MRR</th><th>Net Margin</th></tr></thead>
                 <tbody><tr><td>North America</td><td>$48,200</td><td>71%</td></tr><tr><td>EMEA</td><td>$31,400</td><td>68%</td></tr></tbody></table>`
              : `<h3 style="margin:0 0 0.5rem;">Customer Account Directory (<code>customer/records</code>)</h3>
                 <p class="muted">Sensitive organization roster preview.</p>
                 <table><thead><tr><th>Org ID</th><th>Seats</th><th>Tier</th></tr></thead>
                 <tbody><tr><td>ORG-104</td><td>45</td><td>Enterprise</td></tr><tr><td>ORG-209</td><td>12</td><td>Team</td></tr></tbody></table>`
        }
      </div>
    `;
    container.querySelectorAll<HTMLButtonElement>('[data-billing]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset['billing'] as typeof billingSubPage;
        billingSubPage = next;
        recordVisitedPage(next);
        if (next === 'finance/report') void fetchSensitiveFileIfAvailable('finance/report');
        renderPortalApp();
      });
    });
    return;
  }

  if (activeTab === 'settings') {
    container.innerHTML = `
      <div class="card">
        <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem;">
          <button type="button" class="btn ${settingsSubPage === 'account/profile' ? 'btn-primary' : 'btn-secondary'}" data-settings="account/profile">Profile</button>
          <button type="button" class="btn ${settingsSubPage === 'config/settings' ? 'btn-primary' : 'btn-secondary'}" data-settings="config/settings">System Configuration</button>
          <button type="button" class="btn ${settingsSubPage === 'account/security' ? 'btn-primary' : 'btn-secondary'}" data-settings="account/security">Session Security</button>
        </div>
        ${
          settingsSubPage === 'account/profile'
            ? `<h3 style="margin:0 0 0.5rem;">Account Profile</h3>
               <p class="muted" style="margin:0 0 1rem;">Email: <strong id="set-email"></strong> · Current User ID: <span class="uid-badge" id="set-uid"></span></p>
               <form id="profile-uid-form" style="max-width: 380px;">
                 <div class="field">
                   <label for="input-update-uid">Update User ID / Username</label>
                   <input id="input-update-uid" class="control" type="text" required minlength="2" maxlength="32" />
                 </div>
                 <button id="btn-save-uid" type="submit" class="btn btn-primary">Update User ID</button>
               </form>
               <div id="profile-feedback" class="status-banner ${profileIsError ? 'error' : profileStatusMessage ? 'ok' : ''}" style="${profileStatusMessage ? '' : 'display:none;'}"></div>`
            : settingsSubPage === 'config/settings'
              ? `<h3 style="margin:0 0 0.5rem;">Platform System Configuration (<code>config/settings</code>)</h3>
                 <p class="muted">Sensitive configuration route — opening this after failed logins triggers Watchtower's R4 Compromise Chain detector.</p>
                 <div class="status-banner ok">Webhook Endpoint: enabled · Token TTL: 3600s · Export Lock: strict</div>`
              : `<h3 style="margin:0 0 0.5rem;">Session &amp; Device Fingerprint</h3>
                 <div class="status-banner">Device ID: ${wtClient.deviceId}<br/>Session ID: ${wtClient.sessionId}</div>`
        }
      </div>
    `;
    const eEl = document.getElementById('set-email');
    const uEl = document.getElementById('set-uid');
    const updateUidInput = document.getElementById('input-update-uid') as HTMLInputElement | null;
    const profileFb = document.getElementById('profile-feedback');
    if (eEl) eEl.textContent = userEmail;
    if (uEl) uEl.textContent = userUid;
    if (updateUidInput) updateUidInput.value = userUid;
    if (profileFb && profileStatusMessage) profileFb.textContent = profileStatusMessage;

    document.getElementById('profile-uid-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const nextUid = updateUidInput?.value ?? '';
      void controller
        .updateUserId(nextUid)
        .then((savedUid) => {
          lastRegisteredUid = savedUid;
          profileIsError = false;
          profileStatusMessage = `User ID updated to "${savedUid}". Future events and Watchtower graph entries will show this ID.`;
          renderPortalApp();
        })
        .catch((err: unknown) => {
          profileIsError = true;
          profileStatusMessage = err instanceof Error ? err.message : String(err);
          renderPortalApp();
        });
    });

    container.querySelectorAll<HTMLButtonElement>('[data-settings]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset['settings'] as typeof settingsSubPage;
        settingsSubPage = next;
        recordVisitedPage(next);
        if (next === 'config/settings') void fetchSensitiveFileIfAvailable('config/settings');
        renderPortalApp();
      });
    });
    return;
  }

  container.innerHTML = `
    <div class="card">
      <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem;">
        <button type="button" class="btn ${auditSubPage === 'audit/logs' ? 'btn-primary' : 'btn-secondary'}" data-audit="audit/logs">Audit Logs</button>
        <button type="button" class="btn ${auditSubPage === 'secret/keys' ? 'btn-primary' : 'btn-secondary'}" data-audit="secret/keys">API Credentials</button>
      </div>
      ${
        auditSubPage === 'audit/logs'
          ? `<h3 style="margin:0 0 0.5rem;">Admin Audit Trail (<code>audit/logs</code>)</h3>
             <table><thead><tr><th>Actor</th><th>Action</th><th>Resource</th></tr></thead>
             <tbody><tr><td>system</td><td>policy.checked</td><td>course42/video1</td></tr>
             <tr><td id="audit-actor"></td><td>route.viewed</td><td>audit/logs</td></tr></tbody></table>`
          : `<h3 style="margin:0 0 0.5rem;">Service Secret Vault (<code>secret/keys</code>)</h3>
             <p class="muted">Simulated protected credential vault page — high-sensitivity resource path.</p>
             <div class="status-banner error">Vault keys masked in UI · Access attempt recorded</div>`
      }
    </div>
  `;
  const actorEl = document.getElementById('audit-actor');
  if (actorEl) actorEl.textContent = userUid;

  container.querySelectorAll<HTMLButtonElement>('[data-audit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset['audit'] as typeof auditSubPage;
      auditSubPage = next;
      recordVisitedPage(next);
      renderPortalApp();
    });
  });
}

function navigateToTab(tab: PortalTab): void {
  activeTab = tab;
  if (tab === 'home') recordVisitedPage('dashboard/home');
  else if (tab === 'courses') {
    const c = courses[selectedCourseIdx] ?? { courseId: 'course42', videoId: 'video1' };
    recordVisitedPage(`${c.courseId}/${c.videoId}`);
  } else if (tab === 'lessons') {
    const l = LESSONS[selectedLessonIdx] ?? LESSONS[0];
    if (l) recordVisitedPage(l.resource);
  } else if (tab === 'billing') {
    recordVisitedPage(billingSubPage);
    if (billingSubPage === 'finance/report') void fetchSensitiveFileIfAvailable('finance/report');
  } else if (tab === 'settings') {
    recordVisitedPage(settingsSubPage);
    if (settingsSubPage === 'config/settings')
      void fetchSensitiveFileIfAvailable('config/settings');
  } else {
    recordVisitedPage(auditSubPage);
  }
  renderPortalApp();
}

function renderPortalApp(): void {
  const appRoot = document.getElementById('app');
  if (!appRoot) return;

  const user = auth.currentUser;
  if (!user) {
    renderAuthView(appRoot);
    return;
  }

  const effectiveUid = controller.getEffectiveUid(user) ?? user.uid;
  const userEmail = user.email ?? `${effectiveUid}@demo.test`;

  appRoot.innerHTML = `
    <header class="navbar">
      <div class="brand">
        <span class="brand-dot">CL</span>
        <span>CloudLearn Academy</span>
      </div>
      <nav class="nav-links">
        <button type="button" class="nav-btn ${activeTab === 'home' ? 'active' : ''}" data-nav="home">Home</button>
        <button type="button" class="nav-btn ${activeTab === 'courses' ? 'active' : ''}" data-nav="courses">Courses &amp; Video</button>
        <button type="button" class="nav-btn ${activeTab === 'lessons' ? 'active' : ''}" data-nav="lessons">Lessons</button>
        <button type="button" class="nav-btn ${activeTab === 'billing' ? 'active' : ''}" data-nav="billing">Billing &amp; Finance</button>
        <button type="button" class="nav-btn ${activeTab === 'settings' ? 'active' : ''}" data-nav="settings">Settings</button>
        <button type="button" class="nav-btn ${activeTab === 'audit' ? 'active' : ''}" data-nav="audit">Audit &amp; Secrets</button>
      </nav>
      <div class="user-pill">
        <span id="nav-email"></span>
        <span class="uid-badge" id="nav-uid"></span>
        <button id="btn-logout" type="button" class="btn btn-danger" style="padding: 0.4rem 0.75rem;">Sign Out</button>
      </div>
    </header>
    <main class="container">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.85rem;">
        <span class="muted">Active page: <code id="active-route-label"></code></span>
      </div>
      <div id="portal-body"></div>
    </main>
  `;

  const navEmail = document.getElementById('nav-email');
  const navUid = document.getElementById('nav-uid');
  const routeLabel = document.getElementById('active-route-label');
  if (navEmail) navEmail.textContent = userEmail;
  if (navUid) navUid.textContent = effectiveUid;
  if (routeLabel) routeLabel.textContent = activeResource;

  appRoot.querySelectorAll<HTMLButtonElement>('[data-nav]').forEach((btn) => {
    btn.addEventListener('click', () => {
      navigateToTab(btn.dataset['nav'] as PortalTab);
    });
  });

  document.getElementById('btn-logout')?.addEventListener('click', () => {
    stopCanvasStream();
    visitedHistory = [];
    activeTab = 'home';
    activeResource = 'dashboard/home';
    authMode = 'login';
    profileStatusMessage = '';
    profileIsError = false;
    void controller.logOut();
  });

  const bodyEl = document.getElementById('portal-body');
  if (bodyEl) {
    renderTabBody(bodyEl, userEmail, effectiveUid);
  }
}

auth.onAuthStateChanged((user) => {
  if (user) {
    const effectiveUid = controller.getEffectiveUid(user) ?? user.uid;
    if (user.email) {
      saveUidMapping(user.email, effectiveUid, user.uid);
    }
    if (lastRegisteredUid !== effectiveUid) {
      lastRegisteredUid = effectiveUid;
      wtClient.identify(effectiveUid);
      wtClient.registerDevice({ app: 'cloudlearn-portal' });
      visitedHistory = [{ time: new Date().toLocaleTimeString(), resource: 'dashboard/home' }];
      wtClient.track('resource_access', { resource: 'dashboard/home', status: 'ok' });
      void wtClient.flush();
    }
  } else {
    lastRegisteredUid = null;
  }
  renderPortalApp();
});

void loadCourseCatalog(firestore).then((loaded) => {
  courses = loaded;
  if (auth.currentUser && activeTab === 'courses') {
    renderPortalApp();
  }
});

renderPortalApp();
