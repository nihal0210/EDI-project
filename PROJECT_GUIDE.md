# Watchtower — Complete Project Guide & Technical Reference

> **Purpose:** This document is the single, complete reference for **Watchtower** — covering what problem it solves, how the system works end to end, every module in the monorepo, detection algorithms and math formulas, API contracts, local and demo workflows, and how to present it cleanly to teammates or examiners.

---

## 1. What Watchtower Is

**Watchtower** is a plug-in security monitoring, behavioral analytics, and threat-detection platform for applications with user authentication and protected content (built first for Firebase web/course apps, and compatible with any web or backend application).

### The Problem It Solves

Modern SaaS, e-learning, and streaming platforms face threats that traditional server logs fail to connect:

- **Account Takeover (ATO):** Brute-force login guessing followed immediately by accessing sensitive routes or changing settings.
- **Account / Password Sharing:** One paid subscription shared across multiple distant cities, networks, and devices simultaneously.
- **Content Scraping & Automation:** Scripts (`curl`, `python-requests`, headless browsers) downloading lessons or fetching media faster than human playback speed.

Traditional logs scatter authentication events, device metadata, IP addresses, and file/video accesses across separate tools. Watchtower consolidates them into **one normalized event stream**, builds a **live temporal relationship graph**, runs **multi-layer rule + behavioral + graph + ML detection**, and computes an **explainable 0–100 risk score per user**.

### Core Design Principles

1. **Alert-Only by Default:** Watchtower scores, explains, and recommends (`none`, `warn`, `challenge`, `limit`) via its Dashboard, Webhooks, and Decision API. It never silently blocks users unless the project admin explicitly enables **Firebase Write-Back** and provides service-account credentials.
2. **Real Data Only:** The dashboard renders strictly from live PostgreSQL/API/WebSocket responses — never hardcoded mock telemetry.
3. **Privacy-First Telemetry:** Passwords, tokens, and payment data are never collected. Raw client IPs are HMAC-SHA256 hashed (`ip_hash`) per project; storing raw IPs is disabled by default (`store_raw_ip = false`) and auto-purged after retention expiry.
4. **Reproducible Time-Travel:** Every detection score and graph snapshot is strictly evaluated using UTC **event timestamps** (`as_of`), guaranteeing the graph prefix property (`T1 <= T2 => Graph(T1) ⊆ Graph(T2)`).

---

## 2. Repository Structure (Monorepo)

Managed via npm workspaces (`package.json`):

| Workspace / Folder      | Role                                                                                                                                                                               | Key Entry Points                                                              |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `apps/api`              | Fastify REST + WebSocket server: ingestion, Geo/UA enrichment, pipeline worker, graph service, detection engine, risk fusion, alerts, reports, Firebase write-back                 | `apps/api/src/server.ts`, `apps/api/src/app.ts`                               |
| `apps/dashboard`        | React + Vite + Tailwind + Recharts admin UI (Overview, Temporal Activity Graph, Time-Travel Replay, Investigation Drawer, Alerts, Content Protection, PDF Reports, Keys, Settings) | `apps/dashboard/src/App.tsx`, `apps/dashboard/src/components/GraphCanvas.tsx` |
| `apps/demo-victim`      | Realistic Firebase Auth + Firestore demo course site ("Demo Academy") + Node `content-server` for protected video segments and sensitive files                                     | `apps/demo-victim/src/main.ts`, `apps/demo-victim/content-server/server.ts`   |
| `packages/shared`       | Shared TypeScript types, Zod schemas, Common Event Schema, default project settings, constants                                                                                     | `packages/shared/src/`                                                        |
| `packages/sdk`          | Browser/Node SDK (`init`, `identify`, `track`, `heartbeat`, `trackContent`, `shutdown`), batching, backoff retries, IndexedDB offline queue                                        | `packages/sdk/src/client.ts`                                                  |
| `packages/firebase-ext` | Firebase Cloud Functions triggers & server-side event forwarder                                                                                                                    | `packages/firebase-ext/src/functions.ts`                                      |
| `packages/summaries`    | Summary provider interface (`template` default deterministic engine + optional `claude`/`gemini` structured-fact narrators)                                                        | `packages/summaries/src/`                                                     |
| `services/ml`           | Python 3.11+ FastAPI microservice running Isolation Forest + First-Order Markov Sequence models                                                                                    | `services/ml/app.py`, `services/ml/models.py`, `services/ml/features.py`      |
| `tools/simulator`       | Seeded synthetic attack & normal-day traffic generator + precision/recall evaluation harness                                                                                       | `tools/simulator/src/cli.ts`, `tools/simulator/src/eval.ts`                   |
| `infra`                 | Docker Compose (PostgreSQL 16, Redis 7, Python ML) & numbered `.up.sql`/`.down.sql` migrations                                                                                     | `infra/docker-compose.yml`, `infra/migrations/`                               |

---

## 3. End-to-End Architecture & Data Flow

```text
+-------------------------------------------------------------------+
| HOST APPLICATION (e.g., Demo Academy / Firebase App / Backend)     |
|                                                                   |
|  [Browser: @watchtower/sdk]        [Server: sk_ key / firebase-ext]|
|   - Auto Firebase Auth listeners    - Auth triggers & grants      |
|   - Device ID + Session ID          - Protected segment_request   |
|   - 30s playback heartbeats         - Sensitive resource_access   |
|   - Batched + offline retry queue                                 |
+-------------------------------+-----------------------------------+
                                | HTTPS POST /v1/events (Bearer pk_ or sk_)
                                v
+-------------------------------------------------------------------+
| WATCHTOWER API (Fastify - port 3000)                              |
|  1. Auth & Origin Check (pk_ checks allowed_origins; sk_ server)  |
|  2. Rate Limiter + Payload Validation (1-100 events, max 256 KB)  |
|  3. Deduplication (unique event_id per project)                   |
|  4. Enrichment: GeoResolver (country/city/lat/lon/ASN/ISP),       |
|     UA parser (browser/OS/device_class), HMAC-SHA256 ip_hash      |
|  5. Store event in PostgreSQL (monthly partitioned events table)  |
+-------------------------------+-----------------------------------+
                                |
          +---------------------+---------------------+
          | Async Queue (BullMQ / Redis - port 6379)  |
          v                                           v
+-----------------------------+     +-------------------------------+
| GRAPH & ENTITY UPDATER      |     | DETECTION & SCORING ENGINE    |
|  - Upserts USER, SESSION,   |     |  - Rules R1-R5                |
|    DEVICE, IP, RESOURCE,    |     |  - Baselines B1-B5            |
|    and root SERVER node     |     |  - Account Sharing (5-feat)   |
|  - Upserts directed edges   |     |  - Scraping S1-S5             |
|    with first/last/count    |     |  - Graph Analytics G1-G3      |
+--------------+--------------+     |  - ML /score/session (8000)   |
               |                    |  - Exponential Risk Fusion    |
               |                    +---------------+---------------+
               |                                    |
               +------------------+-----------------+
                                  v
+-------------------------------------------------------------------+
| RESPONSE & REAL-TIME DELIVERY                                     |
|  - Alerts persisted -> Signed HMAC Webhooks (with retry backoff)  |
|  - WebSocket Hub (/ws): pushes graph_update, risk_update, alerts  |
|  - Decision API (<100ms): GET /v1/users/:uid/risk & /devices      |
|  - Optional Write-Back: Firebase custom claims & session revoke   |
+---------------------------------+---------------------------------+
                                  | WS Live + REST (/api/*)
                                  v
+-------------------------------------------------------------------+
| ADMIN DASHBOARD (React + Vite - port 5173)                        |
|  Overview | Graph Explorer & Replay | Alerts | Content | Reports  |
+-------------------------------------------------------------------+
```

---

## 4. Common Event Schema & Connectors

Every telemetry source normalizes into the **Common Event Schema** (`packages/shared`):

- **Required fields:** `event_id` (UUID, deduplicated per project), `type`, `timestamp` (UTC ISO-8601), `source` (`sdk` | `extension` | `rest`).
- **Context fields:** `external_uid`, `session_id`, `device_id`, `resource`, `status` (`ok` | `failed` | `denied`), `error_code`, `meta` (max 2 KB JSON), `sdk_version`.
- **Supported Event Types:**
  `login_success`, `login_failed`, `logout`, `signup`, `content_play`, `heartbeat`, `content_stop`, `resource_access`, `segment_request`, `device_registered`.
- **Server-enriched fields (never trusted from client body):** `project_id`, `received_at`, `ip_hash`, `geo_country`, `geo_city`, `geo_lat`, `geo_lon`, `asn`, `isp`, `ua_browser`, `ua_os`, `ua_device_class`. _(In dev mode only, `X-Debug-IP` allows `tools/simulator` to simulate multi-city locations.)_

### Client SDK Highlights (`@watchtower/sdk`)

- Generates a persistent `device_id` and per-tab `session_id`.
- Automatically attaches listeners to Firebase Auth (`onAuthStateChanged`, failed sign-ins with `identifier_hash` + `error_code`, never passwords).
- Emits `heartbeat` every 30 seconds while video/content is actively playing and visible.
- Buffers events (up to 20 or every 3 seconds), persists failed uploads in IndexedDB for offline retry, and never throws errors into the host app.

---

## 5. Detection Engine, Risk Scoring & ML Layer

All thresholds are loaded dynamically from per-project `settings` in PostgreSQL (editable in the **Settings & Webhooks** UI and auto-tunable via false-positive feedback), never hardcoded inside detectors. Every emitted signal has a suppression window (`suppress_seconds`) so duplicate alerts do not flood the admin.

### 5.1 Rule Detectors (`apps/api/src/detection/rules.ts`)

| ID     | Signal Type              | Default Trigger Condition                                                   | Window | Base `p` |
| ------ | ------------------------ | --------------------------------------------------------------------------- | ------ | -------- |
| **R1** | `repeated_failed_logins` | >= 5 `login_failed` events for one user                                     | 120 s  | 0.60     |
| **R2** | `concurrent_sessions`    | >= 2 distinct sessions created by `login_success` for one user              | 15 s   | 0.30     |
| **R3** | `multiple_source_ips`    | >= 3 distinct `ip_hash` values for one user (logs Shannon entropy)          | 300 s  | 0.55     |
| **R4** | `compromise_chain`       | Sequential `login_failed` -> `login_success` -> sensitive `resource_access` | 180 s  | 0.85     |
| **R5** | `request_burst`          | >= 15 non-heartbeat events from one user                                    | 30 s   | 0.35     |

_(Default sensitive resource keywords: `config`, `secret`, `finance`, `audit`, `customer`.)_

### 5.2 Behavioral Baselines (`apps/api/src/detection/baselines.ts`)

Tracks per-user history (24-hour histogram with exponential decay, known countries, known devices, ASNs, median + MAD event rate). Activates once history threshold is met (or falls back to project baseline):

- **B1 (`new_country`, `p = 0.45`):** Login from a country never seen in user baseline.
- **B2 (`new_device`, `p = 0.15`):** Unseen `device_key` for a user with >= 2 prior known devices.
- **B3 (`impossible_travel`, `p = 0.80`):** Two geolocated events >= 300 km apart with implied speed > 800 km/h (Haversine formula).
- **B4 (`unusual_hour`, `p = 0.10`):** Activity in an hour bucket representing < 2% of user history.
- **B5 (`rate_anomaly`):** Modified z-score `(x - median) / (1.4826 * MAD) > 3.5` with >= 10 events/minute (`p = min(0.6, 0.2 + 0.1 * (z - 3.5))`).

### 5.3 Flagship Account Sharing Detector (`apps/api/src/detection/accountSharing.ts`)

Runs on `heartbeat`, `content_play`, and `login_success`. Combines 5 normalized features (`[0, 1]`):

- **`f_sim_far` (`w = 0.70`):** Active heartbeats within 60s across different devices >= 100 km apart or different countries (`1.0`), same city/different ASN (`0.5`), same city & ASN (`0.0` so household sharing isn't falsely flagged).
- **`f_devices` (`w = 0.25`):** Distinct devices in last 30 days (`clamp((count - 3) / 5, 0, 1)`).
- **`f_offhome` (`w = 0.30`):** Share of 14-day sessions outside top 2 `(ASN, city)` pairs.
- **`f_churn` (`w = 0.20`):** New devices in last 7 days divided by 4 (capped at 1).
- **`f_clusters` (`w = 0.15`):** Jensen-Shannon divergence > 0.5 between home-network and off-home time-of-day histograms.

$$
\text{sharing\_score} = 1 - \prod_i (1 - w_i \cdot f_i)
$$

Emits `account_sharing_suspected` when `sharing_score >= 0.5` (suppressed 6h unless score rises by >= 0.2). Optional `device_limit` emits `device_limit_exceeded` (`p = 0.30`).

### 5.4 Flagship Content Scraping Detector (`apps/api/src/detection/scraping.ts`)

- **S1 (`faster_than_realtime`, `p = 0.65`):** Media seconds requested / elapsed wall-clock seconds > 3.0 across two consecutive 60s windows.
- **S2 (`sequential_sweep`, `p = 0.60`):** >= 30 distinct resources under the same path prefix in 10 minutes.
- **S3 (`automation_user_agent`, `p = 0.70`):** Client UA matches automation signatures (`curl`, `wget`, `python-requests`, `headless`, `ffmpeg`, `yt-dlp`).
- **S4 (`seek_sweep`, `p = 0.40`):** Playback position jumps covering full duration in < 20% of real duration.
- **S5 (`download_volume`, `p = 0.55`):** 10-minute byte volume > 5x user's 95th percentile and > 200 MB.

### 5.5 Graph Analytics (`apps/api/src/detection/graphAnalytics.ts`)

- **G1 (`credential_stuffing`):** Single `ip_hash` failing login across >= 5 distinct account identifiers (`identifier_hash`) within 10 minutes (`p = 0.75` on IP, `0.30` on targeted users).
- **G2 (`fan_out`, `p = 0.40`):** Single user touching >= 20 distinct resources within 5 minutes.
- **G3 (`blast_radius`):** When a user becomes `CRITICAL`, computes all reachable devices, IPs, and resources within 2 hops (last 24h) and attaches them as alert evidence.

### 5.6 Python ML Microservice (`services/ml`)

Containerized FastAPI service on port `8000` (`GET /health`, `POST /train`, `POST /score/session`) persisted per project via `ModelRegistry`:

1. **Isolation Forest:** Trained per project on session vectors (event count, distinct resources, distinct IPs, duration, failed ratio, time-of-day sin/cos, bytes, inter-event gaps). Fires `ml_anomaly` at percentile rank >= 0.97 (`p = 0.30 + 0.30 * (rank - 0.97) / 0.03`).
2. **First-Order Markov Sequence Model:** Add-one Laplace smoothed transition matrix over session event-type/resource-class sequences. Fires `sequence_surprise` (`p = 0.35`) when mean negative log probability exceeds the training 99th percentile.
3. **Graceful Degradation:** If the ML container is down or untrained, Watchtower API logs `ml_status: "unavailable"` in snapshot evidence and continues rule + baseline + graph detection seamlessly.

### 5.7 Explainable Risk Fusion (`apps/api/src/detection/risk.ts`)

All active signals created `<= asOf` and `< 6 hours` old decay exponentially (default half-life `H = 60 min`) and combine probabilistically:

$$
q_i = p_i \cdot 2^{-\text{age\_minutes}_i / H}, \qquad \text{combined} = 1 - \prod_i (1 - q_i), \qquad \text{score} = \text{round}(100 \times \text{combined})
$$

- **ACTIVE (`0–29`):** Teal (`#14b8a6`) → Suggested action: `none`
- **SUSPICIOUS (`30–69`):** Amber (`#f59e0b`) → Suggested action: `warn` (`30–49`) or `challenge` (`50–69`)
- **CRITICAL (`70–100`):** Crimson (`#dc2626`) → Suggested action: `limit` / manual review

A background ticker re-evaluates users with non-zero risk every 60 seconds so natural score decay updates live even without new events.

---

## 6. Temporal Activity Graph & Time-Travel Replay

- **Entity Types:** `SERVER` (project root), `USER`, `SESSION`, `DEVICE`, `IP`, `RESOURCE`.
- **Directed Relations:** `MONITORS` (`SERVER -> USER`), `HAS_SESSION` (`USER -> SESSION`), `USES_DEVICE` (`USER -> DEVICE`), `BOUND_TO_IP` (`SESSION -> IP`), `OBSERVED_AT` (`USER -> IP`), `ACCESSED` (`SESSION/USER -> RESOURCE`).
- **Temporal Graph Engine (`apps/api/src/graph/service.ts`):** Supports point-in-time `getGraphAt(projectId, at)` (enforces strict prefix property and `GRAPH_NODE_CAP = 300`) and neighborhood filtering (`getGraph` with `min_risk`, `user`, `entity_types`, `expand`, `depth`).
- **Admin UI Tree View (`apps/dashboard/src/components/GraphCanvas.tsx`):**
  - Top-down hierarchical tree (`SRV` root → horizontally spaced user nodes with initials, risk ring, alert badges, and `N evts ▼` pills).
  - Full-path **red** (`CRITICAL`) and **amber** (`SUSPICIOUS`) curved Bezier highlighting from `SRV` through the user and expanded session/device/location/resource cards.
  - Clicking any user or `N evts ▼` pill expands their grouped activity branch and opens an interactive activity dropdown linked directly to **Investigate Activity**.
  - **Time-Travel Replay:** Timeline scrubber (`1x`, `10x`, `100x` Play) lets admins rewind to before an attack and watch entities, edges, and risk spikes unfold chronologically.

---

## 7. Database Schema (`infra/migrations`)

Three reversible SQL migration pairs (`001_initial`, `002_core_schema`, `003_firebase_writeback`):

- **Core / Tenancy:** `projects`, `api_keys` (hashed `pk_`/`sk_`), `admin_users` (Argon2 hashes), `platform_audit_log`
- **Entities:** `monitored_users`, `devices`, `sessions`, `ip_entities`, `resources`, `graph_edges`
- **Telemetry & Detection:** `events` (monthly partitioned by `ts`), `signals`, `risk_snapshots`, `alerts`, `baselines`
- **Response & Reporting:** `webhook_endpoints`, `webhook_deliveries`, `reports`

---

## 8. API Reference Summary

### Public Ingestion & Advisory APIs (`/v1/*`)

- `POST /v1/events` (`Bearer pk_...` or `sk_...`) — ingest 1–100 events; returns `{ accepted, duplicates, rejected }`.
- `GET /v1/users/:external_uid/risk` (`Bearer sk_...`) — sub-100ms advisory decision `{ score, status, reasons, suggested_action, sharing_score, active_devices }`.
- `GET /v1/users/:external_uid/devices` (`Bearer sk_...`) — known devices, geo/ASN summary, active status.
- `GET /v1/health` — live status of API, PostgreSQL, Redis, and ML service.

### Dashboard Admin API (`/api/*`, httpOnly JWT cookie) & WebSocket (`/ws`)

- Auth & Projects: `POST /api/auth/login`, `/logout`, `GET /api/auth/me`, `GET/POST /api/projects`, `/api/projects/:id/keys`, `/api/projects/:id/settings`.
- Telemetry & Investigation: `GET /api/overview`, `GET /api/graph`, `GET /api/users`, `GET /api/users/:id`, `GET/PATCH /api/alerts/:id`.
- Response & Reports: `GET/POST /api/webhooks`, `/api/webhooks/:id/test`, `GET/POST /api/reports/generate` (+ PDF download), `POST /api/actions/revoke-sessions`, `POST /api/actions/disable-user`.
- WebSocket `/ws`: emits project-scoped `graph_update`, `risk_update`, `alert_created`, `alert_updated`.
- Signed Webhooks: `X-Watchtower-Timestamp` + `X-Watchtower-Signature` (HMAC-SHA256) with 5-attempt exponential retry schedule.

---

## 9. Local Environment, Ports & Useful Commands

### Service Ports

| Service                    | Port            | Purpose                                                     |
| -------------------------- | --------------- | ----------------------------------------------------------- |
| Watchtower Admin Dashboard | `5173`          | React admin console (`http://localhost:5173`)               |
| Watchtower API             | `3000`          | Fastify API + WebSocket (`http://localhost:3000/v1/health`) |
| Demo Victim Course App     | `5174`          | "Demo Academy" Firebase test site (`http://localhost:5174`) |
| Demo Content Server        | `3100`          | Protected video segment & sensitive file server             |
| Firebase Auth Emulator     | `9099`          | Local Firebase Auth (`127.0.0.1:9099`)                      |
| Python ML Service          | `8000`          | FastAPI Isolation Forest + Markov scorer                    |
| PostgreSQL 16 / Redis 7    | `5433` / `6379` | Database & BullMQ/window store (via Docker)                 |

### Essential Commands (from repo root)

```powershell
# 1. Start infrastructure (Postgres, Redis, Python ML)
npm run dev:infra

# 2. Start Watchtower API & Admin Dashboard
npx tsx apps/api/src/server.ts
npm run dev -w @watchtower/dashboard

# 3. Start Demo Victim Site + Content Server + Firebase Auth Emulator
Set-Location apps/demo-victim
npx firebase emulators:start --only auth --project watchtower-demo-victim
# (In separate terminals from repo root:)
npm run content-server -w @watchtower/demo-victim
npm run dev -w @watchtower/demo-victim

# 4. Seed Demo Victim Auth users (alice, bob, carol, dave, eve / demo-password-123)
$env:FIREBASE_AUTH_EMULATOR_HOST="127.0.0.1:9099"
npm run seed -w @watchtower/demo-victim

# 5. Run Traffic Simulator (e.g., normal_day, compromise_chain, account_sharing, sequential_sweep)
npm run sim -w @watchtower/simulator -- --scenario compromise_chain --key <PK_KEY> --url http://localhost:3000 --seed 2

# 6. Full verification suite (ESLint strict, Prettier, tsc, all unit tests)
npm run verify

# 7. Integration tests (live Postgres/Redis/ML) & Playwright E2E
npm run test:integration -w @watchtower/api
npm run test:e2e
```

---

## 10. Quick 5-Minute Team / Examiner Demonstration Script

1. **Setup Side-by-Side:** Put **Demo Academy** (`http://localhost:5174`) on the left and **Watchtower Graph Explorer** (`http://localhost:5173`, signed in as `admin@watchtower.local` / `WatchtowerAdmin!2026`, `WS Live` green badge visible) on the right.
2. **Onboarding & Architecture (`Onboarding & Keys`):** Show `pk_` / `sk_` key separation, Allowed Origins CORS protection, and explain how telemetry flows SDK → API → Postgres/Redis/ML → WebSocket.
3. **Visual Threat Triage (`Graph Explorer`):** Show the **Temporal Activity Graph** (`SRV` root → users). Point out how flagged `CRITICAL` branches glow red from root to child resources while normal users stay subtle slate. Click a flagged user (`N evts ▼`) to expand their Sessions/Devices/Locations/Resources and click **Investigate Activity** to read plain-English risk reasons.
4. **Live Attack Demonstration:** On the left (`:5174`), sign in as a seeded user (e.g., `bob@demo.test` / `demo-password-123`), click **Fetch Segment 1**, then open **config/settings** and **finance/report** (or submit 5+ failed logins, or run `tools/simulator`). Watch Watchtower update risk score and graph paths live over WebSocket without reloading.
5. **Time-Travel Replay:** Scrub the bottom **Time-Travel Replay** slider backwards before the attack (confirming no future data leaks) and click **Play (`10x`)** to replay the compromise sequence step by step.
6. **Governance & Reports:** Briefly open **Alerts** (state triage & false-positive threshold feedback), **Content Protection** (scraping/fan-out tracking), **Settings & Webhooks** (privacy `store_raw_ip`, tunable thresholds, optional Firebase write-back), and **Reports** (PDF security report export).
