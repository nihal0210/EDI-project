# Watchtower 15-Minute Integration Guide

This guide walks a developer from an empty PostgreSQL database to receiving live Firebase Auth events, graph updates, risk scores, and Decision API responses in under 15 minutes.

## Prerequisites

- Node.js 20+ or 22 LTS and npm
- Docker Desktop (for PostgreSQL 16, Redis 7, and optional FastAPI ML service)
- Firebase CLI (`firebase-tools`) for local emulator testing

## 1. Start Infrastructure and Apply Migrations (~2 minutes)

```bash
cp .env.example .env
npm install
npm run dev:infra
npm run migrate:up -w @watchtower/infra
```

## 2. Start the Watchtower API and Dashboard (~1 minute)

```bash
# Terminal 1: API + BullMQ worker + WebSocket server (default port 3000)
npx tsx apps/api/src/server.ts

# Terminal 2: Admin Dashboard (default port 5173)
npm run dev -w @watchtower/dashboard
```

Open `http://localhost:5173` and sign in with the seeded admin credentials (`ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env`, default `admin@watchtower.local` / `WatchtowerAdmin!123`).

## 3. Create a Project and Copy Keys (~2 minutes)

1. Click **New Project** in the dashboard header (or use the auto-seeded default project).
2. Open the **Onboarding & Keys** tab to copy your publishable key (`pk_...`) and secret key (`sk_...`).
3. Keep the `sk_` key strictly on your backend (`apps/demo-victim/.env` or server environment) and use `pk_` in browser code.

## 4. Install and Initialize the SDK (~5 minutes)

```ts
import { initializeApp } from 'firebase/app';
import { getAuth, signInWithEmailAndPassword } from 'firebase/auth';
import { WatchtowerClient } from '@watchtower/sdk';

const firebaseApp = initializeApp({/* your Firebase web config */});
const auth = getAuth(firebaseApp);

const watchtower = new WatchtowerClient({
  apiUrl: 'http://localhost:3000',
  apiKey: 'pk_your_publishable_key',
  firebaseAuth: auth, // auto-captures login_success and logout
});

// Capture failed logins without passwords or full emails:
await watchtower.wrapFirebaseSignIn(
  (email, password) => signInWithEmailAndPassword(auth, email, password),
  email,
  password,
);

// Track video/content playback + 30s visibility-aware heartbeats:
watchtower.trackContent('course42/video1', 'play');
```

## 5. Run the Demo Victim App Against Firebase Emulator (~3 minutes)

```bash
# Seed demo users (alice, bob, carol, dave, eve @ demo.test) and launch Firebase Emulators
npm run seed -w @watchtower/demo-victim
npx firebase emulators:start --only auth,firestore,hosting --project watchtower-demo-victim
```

As soon as you sign in on the demo app, the dashboard **Onboarding & Keys** tab flips to **Connected**, and the **Graph Explorer** renders the `USER`, `SESSION`, `DEVICE`, and `IP` nodes.

## 6. Query the Decision API and Verify Signed Webhooks (~2 minutes)

```bash
curl -s http://localhost:3000/v1/users/alice/risk \
  -H "Authorization: Bearer sk_your_secret_key"
```

Example response:

```json
{
  "score": 85,
  "status": "CRITICAL",
  "as_of": "2026-12-10T10:05:00.000Z",
  "reasons": [
    {
      "signal": "compromise_chain",
      "detector": "rule_r4",
      "probability": 0.85,
      "decayed_probability": 0.85,
      "summary": "Failed login followed by login success and access to sensitive resource config/settings within 180s"
    }
  ],
  "suggested_action": "limit",
  "sharing_score": null,
  "active_devices": 1
}
```

Watchtower never blocks users automatically. Your host backend inspects `suggested_action` (`none`, `warn`, `challenge`, `limit`) or receives HMAC-SHA256-signed webhooks (`X-Watchtower-Signature`) and decides how to respond.
