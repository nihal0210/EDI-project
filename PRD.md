# Watchtower: Product Requirements and Development Playbook

Version 1.0, 10 December 2026. Audience: the AI coding agent (Antigravity) and the project owner. Plug-in security and user-behaviour monitoring platform for Firebase and other apps with logins.

## 0. How the AI agent must use this document

This document is the single source of truth. The owner is a student who relies on the agent to follow the process below exactly.

**The failure to avoid:** building a good-looking dashboard over fake data and skipping the engine underneath. This project is judged on the detection pipeline, the graph and the integration, so the engine is built and proven first and the interface last.

### 0.1 Rules

1. Read this whole document before writing any code.
2. Work in the phase order of Section 14. Do not start a phase until the previous phase passed all its checks.
3. Every phase follows one loop: **Build, test in isolation, integrate, regression test, report.** No step may be skipped.
4. Every module is its own package with its own README, its own automated tests, and a sandbox script (npm run sandbox, or python -m sandbox) that proves the module works alone on real inputs.
5. No stubs, no TODO placeholders, no hardcoded results, no fake data in application code. Test fixtures live only in test folders and the simulator.
6. The dashboard reads only from the real API. It never contains mock data.
7. Never say a test passed unless it was run. Paste the real command and a short real output summary in the phase report.
8. When a phase finishes, re-run ALL earlier tests (npm run test:all). A regression blocks the phase.
9. If something is ambiguous or impossible, stop and ask the human. Do not invent a silent workaround. If the decision is in Section 3, follow Section 3.
10. TypeScript strict mode, pinned dependency versions, one lockfile, ESLint and Prettier clean.
11. Secrets live only in .env files. Commit .env.example listing every variable (Section 18). Never commit real keys.
12. Commit at the end of each passing phase and tag it phase-N.
13. Every external dependency (database, Redis, geo database, AI provider, Firebase) is used through an interface that also has a test implementation, so each module can be tested alone.

### 0.2 Phase report format

After each phase output exactly these items:

- Phase number and name
- What was built (files and modules)
- Tests run: command, number passed, number failed
- Sandbox proof: what was run and what it showed
- Integration check: what was connected and the result
- Regression: result of test:all
- Acceptance criteria: each one marked PASS or FAIL with evidence
- Known issues and anything that needs the human

### 0.3 Master prompt (paste once at the start)

Read PRD.md fully. You are building the project phase by phase. Start with Phase 0 only. Follow the Section 0 rules. When the phase is complete, output the phase report and stop. Wait for me to say 'continue' before starting the next phase.

### 0.4 Phase prompt (paste for each later phase)

Continue with Phase N from PRD.md. Build it, test the new module in isolation, integrate it with the previous phases, run all earlier tests, then output the phase report and stop.

## 1. Product overview

**Working name:** Watchtower (rename freely).

**One sentence:** a plug-in security and behaviour-insight platform that connects to any app with user logins, starting with Firebase apps, shows the admin a live graph of users, devices, IP addresses and content, detects account takeover, account sharing and content scraping, and sends alerts that the host app can act on.

**The problem.** Apps that sell content or hold user data (online courses, streaming, SaaS) have no easy way to see how accounts are really used. Evidence of an attack or of password sharing is scattered across authentication logs, file access logs and application logs, in different formats. Small teams cannot afford enterprise security tools.

**The solution.** Three parts: (1) connectors that sit inside the host app and send events, (2) a backend that stores, correlates, scores and alerts, (3) an admin dashboard. The shape is similar to Sentry or Datadog: a small agent in the host app and a separate platform that does the real work.

**Alert-only principle.** The platform never blocks users or content on its own. It reports, scores and recommends, and the host app decides. The only optional write-back to the host is a Firebase custom claim and a one-click session revoke, both off by default and enabled explicitly by the project admin.

**Roles.** Platform admin (logs into our dashboard, usually the person who built the host app). Host developer (installs the SDK or extension). End user (the monitored person using the host app; never sees our product).

## 2. Goals, non-goals and scope

### 2.1 Goals

- G1. Integrate with a Firebase app in under 15 minutes using the SDK, with the extension as a second connector.
- G2. Normalize events from any source into one schema and store them reliably (no duplicates, no losses on retry).
- G3. Maintain a temporal graph of users, sessions, devices, IPs and resources, and replay it at any past time.
- G4. Detect: brute force, compromise chain, request bursts, impossible travel, new device or country, credential stuffing, account sharing, content scraping.
- G5. Produce an explainable risk score per user. Every score lists the reasons behind it.
- G6. Notify the host app through signed webhooks and a decision API. Show everything in a live dashboard with reports.
- G7. Measure detection quality honestly: rules-only versus hybrid, on simulated attacks and one public dataset.

### 2.2 Non-goals

- Blocking content or users ourselves. No DRM. No video encryption.
- Detecting screen recording in web browsers (not possible). Mobile screen-capture flags are an optional extra only.
- Antivirus, firewall or network intrusion detection.
- Collecting passwords, tokens or card data. Never.
- Multi-region production hosting. Local and single-server deployment is enough.

### 2.3 Scope

| Tier | Features |
| --- | --- |
| MVP (must ship) | SDK, ingestion, storage, graph, rules R1 to R5, risk engine, dashboard (overview, graph explorer, replay, alerts, investigation panel), webhooks, decision API, heartbeats, device registry, sharing and scraping detectors, simulator, demo victim app |
| Core extras | Behaviour baselines, impossible travel, new device or country, credential-stuffing graph rule, insight reports, LLM summaries |
| Stretch | Isolation Forest and sequence model, Firebase Extension packaging, custom-claim write-back, Slack or email alerts, mobile capture flag |

If time runs short, cut from the bottom of this table upward. Never cut the testing phases.

## 3. Decisions log (fixed choices, do not change without asking)

| Topic | Decision |
| --- | --- |
| Languages | TypeScript everywhere, except the ML service (Python 3.11+) |
| Runtime | Node.js 20 or 22 LTS |
| API framework | Fastify with zod validation |
| Database | PostgreSQL 15+ (time-partitioned events table) |
| Cache and windows | Redis 7 |
| Local environment | docker compose runs Postgres, Redis and the ML service. The whole platform must run on a laptop. |
| Queue | BullMQ on Redis |
| Realtime | WebSocket using the ws library |
| Dashboard | React, Vite, TypeScript, Tailwind, Cytoscape.js for the graph, Recharts for charts |
| ML service | Python, FastAPI, scikit-learn |
| Geo lookup | A GeoResolver interface with two implementations: MaxMindResolver (GeoLite2 City and ASN files) and FixtureResolver (test table mapping test IPs to cities) |
| IP privacy | Always store ip\_hash (HMAC-SHA256 with a per-project secret), country, city, rounded latitude and longitude (2 decimals), ASN and ISP name. Store the raw IP only if the project setting store\_raw\_ip is true (default false) and delete it after raw\_ip\_retention\_days (default 30). |
| User identity | Store the external\_uid exactly as the host sends it (a Firebase uid is already pseudonymous). Email and display name are stored only if the host sends them and the project setting store\_user\_profile is true. The admin needs to recognise users, so uids are not hashed. |
| Ingest keys | Two key types per project: pk\_ (publishable, ingest events only, restricted to allowed origins) and sk\_ (secret, server-side: decision API and server events). Keys are stored hashed. |
| Dashboard login | Email and password (argon2), session in an httpOnly cookie signed as a JWT. Independent of Firebase. |
| Time | All timestamps are UTC ISO-8601. Detection always uses event time, never arrival time, but also records received\_at. |
| LLM | A SummaryProvider interface with providers: template (no AI, always works, default), claude, gemini. Chosen by LLM\_PROVIDER. The AI only receives structured facts, never raw logs with personal data. |
| Risk status bands | ACTIVE below 30 (teal), SUSPICIOUS 30 to 69 (amber), CRITICAL 70 to 100 (crimson) |

## 4. Users and main use cases

- UC1. A developer integrates the SDK into a Firebase app and sees the first event arrive in the dashboard within a minute.
- UC2. An admin watches a live graph and sees node colours change as risk changes.
- UC3. Someone guesses passwords on an account, then logs in and opens a sensitive file. The admin gets a CRITICAL alert with reasons.
- UC4. A paid course account is used from two distant cities at the same time. The admin and the host app are told: suspected account sharing.
- UC5. A script downloads a whole course far faster than real-time playback. Scraping is flagged.
- UC6. The admin clicks a user and sees timeline, devices, locations, reasons and related entities.
- UC7. The admin drags a timeline slider and sees the graph exactly as it was at an earlier time.
- UC8. The admin receives a weekly insight report (activity, peak hours, geography, devices, risky users).
- UC9. The host app receives a signed webhook and decides to warn, challenge or limit the user.
- UC10. The admin marks an alert as a false positive and the project's sensitivity adjusts.

## 5. System architecture

Flow: connector (SDK, Firebase Extension, or REST) sends events to the ingestion API. Ingestion validates, deduplicates and enriches, then stores the event. A processing step links graph entities, updates live windows, runs the detectors, and passes signals to the risk engine. The risk engine writes the user score and alerts, and the response layer sends WebSocket updates to the dashboard and signed webhooks to the host.

### 5.1 Repository layout (monorepo, npm workspaces)

- packages/shared: types, zod schemas, constants, event type list
- packages/sdk: browser and Node client library
- packages/firebase-ext: Firebase Extension source and Cloud Functions
- apps/api: ingestion, enrichment, graph, detection, risk, response, admin API, WebSocket
- apps/dashboard: React admin UI
- services/ml: Python scoring service
- apps/demo-victim: the Firebase demo course site
- tools/simulator: normal-traffic and attack generator with labels
- infra: docker-compose.yml, database migrations, seed scripts
- docs: architecture notes, privacy notes, user guide
- PRD.md: this document

### 5.2 Environments

| Name | Purpose | Cost |
| --- | --- | --- |
| local | docker compose backend plus Firebase Emulator Suite plus demo app | free |
| firebase-spark | a real Firebase project on the no-cost plan for Auth, Firestore and Hosting, used for the real-IP demo | free |
| firebase-blaze | only if Cloud Functions or the Extension must be deployed for real (see Section 17) | needs a billing account |

## 6. Functional requirements

Each requirement has an ID that tests and the phase report refer to.

**Connectors**

- FR-CON-1. The SDK exposes init, identify, track, heartbeat, trackContent, and shutdown.
- FR-CON-2. The SDK auto-captures Firebase Auth login success, logout and login failure (with the error code, never the password).
- FR-CON-3. The SDK batches events (up to 20 or every 3 seconds), retries with backoff, queues offline in IndexedDB, and never throws into the host app.
- FR-CON-4. The SDK creates a device\_id (persisted) and a session\_id (new per tab or app launch).
- FR-CON-5. The SDK sends a heartbeat every 30 seconds while content is playing and the tab is visible.
- FR-CON-6. The REST API accepts the same events from any backend using an sk\_ key.
- FR-CON-7. The Firebase Extension forwards server-side auth events and content-grant events using a server key.

**Ingestion and storage**

- FR-ING-1. POST /v1/events accepts 1 to 100 events and validates each against the schema in Section 7.
- FR-ING-2. Duplicate event\_id values are ignored with a success status (idempotent).
- FR-ING-3. The client IP is taken from the request (trusted proxy header only when configured), never from the body, except the debug override in FR-ING-6.
- FR-ING-4. Each event is enriched with geo, ASN, user agent (browser, OS, device class) and ip\_hash.
- FR-ING-5. Invalid events are rejected individually and reported in the response without failing the batch.
- FR-ING-6. In development mode only, header X-Debug-IP overrides the IP. This is how the simulator fakes different cities. It must be impossible to enable in production mode.
- FR-ING-7. Rate limits per key. Payload size limit 256 KB.
- FR-STO-1. All entities and events carry project\_id and every query filters by it (tenant isolation).
- FR-STO-2. Events are partitioned by month. Retention per project (default 90 days) is enforced by a daily job.

**Graph**

- FR-GRA-1. Entity types: SERVER, USER, SESSION, DEVICE, IP, RESOURCE. Relation types: MONITORS, HAS\_SESSION, USES\_DEVICE, BOUND\_TO\_IP, OBSERVED\_AT, ACCESSED.
- FR-GRA-2. Edges store first\_seen and last\_seen and a count, plus the event ids that created them. Parallel edges are allowed.
- FR-GRA-3. getGraphAt(project, time T) returns only entities and edges whose first\_seen is at or before T, and alerts created at or before T. No later data may appear.
- FR-GRA-4. getGraph supports filters: user, time range, minimum risk, and neighbourhood expansion with a depth limit and a node cap of 300.

**Detection and risk**

- FR-DET-1. Detectors are plug-in modules with one interface (Section 9.1) and are tested independently.
- FR-DET-2. All thresholds come from a per-project settings table with defaults from Section 9. No threshold is hardcoded in detector code.
- FR-DET-3. A detector never raises the same signal twice within its suppression window.
- FR-RSK-1. Risk is computed from active signals using the fusion formula in Section 9.7.
- FR-RSK-2. Every risk value stores the list of contributing signals with their weights (reasons).
- FR-RSK-3. Status changes are pushed to the dashboard in under 1 second after the event is processed.

**Response**

- FR-RSP-1. Webhooks are signed and retried (Section 10.4).
- FR-RSP-2. The decision API returns score, status, reasons and a suggested action, and never blocks anything itself.
- FR-RSP-3. Optional: set a Firebase custom claim and revoke refresh tokens through the Admin SDK, only if the project enabled write-back and supplied credentials.

**Dashboard, reports, admin**

- FR-DSH-1 to FR-DSH-8: the pages in Section 11.
- FR-RPT-1. A weekly report job computes the metrics in Section 11.7 and renders a summary using the SummaryProvider.
- FR-ADM-1. Create projects, rotate keys, edit thresholds, configure webhooks, set retention and privacy options.

## 7. Event schema

### 7.1 Fields (one row per event, called the Common Event Schema)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| event\_id | string (uuid) | yes | generated by the connector, used for deduplication |
| type | enum | yes | see 7.2 |
| timestamp | ISO-8601 UTC | yes | when it happened, according to the connector. Rejected if more than 24 hours in the future. |
| external\_uid | string | for user events | the host user id |
| session\_id | string | yes for SDK events |  |
| device\_id | string | yes for SDK events |  |
| resource | string | for content and access events | for example course42/video7 |
| status | enum | no | ok, failed, denied |
| error\_code | string | no | for failed logins, for example auth/wrong-password |
| meta | object | no | position in seconds, bytes, segment number, and similar. Max 2 KB. |
| source | enum | yes | sdk, extension, rest |
| sdk\_version | string | no |  |

Fields filled by the platform, never by the connector: project\_id, received\_at, ip\_hash, geo\_country, geo\_city, geo\_lat, geo\_lon, asn, isp, ua\_browser, ua\_os, ua\_device\_class.

### 7.2 Event types

| Type | Meaning | Main source |
| --- | --- | --- |
| login\_success | a user signed in | sdk and extension |
| login\_failed | a sign-in attempt failed | sdk (error codes), extension if available |
| logout | a user signed out | sdk |
| signup | new account created | sdk and extension |
| content\_play | playback of a resource started | sdk or host server |
| heartbeat | content still playing (every 30 s) | sdk |
| content\_stop | playback ended | sdk |
| resource\_access | a file or record was read or downloaded | host server, sdk helper |
| segment\_request | one chunk of streamed content was requested | host server |
| device\_registered | first time a device\_id is seen for a user | derived by the platform |

### 7.3 Where each connector gets its data

| Data | SDK | Extension or server |
| --- | --- | --- |
| Login or logout | Firebase Auth state listener | auth triggers |
| Failed login | error codes from the sign-in call | only if Identity Platform logs or blocking functions are enabled |
| Session | created by the SDK | not available |
| Device | persisted device\_id | not available |
| IP address | read by our server from the request | the Google server IP, which is wrong. Use the SDK request, or the IP from a blocking function if enabled. |
| Content played | trackContent calls | content-grant function that issues signed URLs |

Important limitation to document: an attacker who calls Firebase Auth directly never touches the SDK. Server-side sources catch what the SDK cannot.

## 8. Data model (PostgreSQL)

All tables include project\_id and created\_at. Primary keys are uuid unless noted.

| Table | Key columns |
| --- | --- |
| projects | id, name, settings (jsonb: thresholds, privacy, webhooks on or off, writeback on or off), hmac\_secret\_encrypted, created\_at |
| api\_keys | id, project\_id, kind (pk or sk), key\_hash, prefix, allowed\_origins, revoked\_at |
| admin\_users | id, email, password\_hash, role (owner, viewer), project\_ids |
| monitored\_users | id, project\_id, external\_uid, email (nullable), first\_seen, last\_seen, current\_risk, current\_status |
| devices | id, project\_id, device\_key, user\_id, first\_seen, last\_seen, ua\_browser, ua\_os, ua\_device\_class |
| sessions | id, project\_id, session\_key, user\_id, device\_id, started\_at, last\_heartbeat\_at, ended\_at |
| ip\_entities | id, project\_id, ip\_hash, country, city, lat, lon, asn, isp, first\_seen, last\_seen |
| resources | id, project\_id, name, sensitivity (normal, sensitive), first\_seen |
| events | id, project\_id, event\_id (unique per project), type, ts, received\_at, user\_id, session\_id, device\_id, ip\_id, resource\_id, status, error\_code, meta (jsonb), source. Partitioned by month on ts. Index on (project\_id, user\_id, ts). |
| graph\_edges | id, project\_id, relation, src\_type, src\_id, dst\_type, dst\_id, first\_seen, last\_seen, count |
| signals | id, project\_id, user\_id, detector, signal\_type, probability (0 to 1), created\_at, expires\_at, evidence (jsonb) |
| risk\_snapshots | id, project\_id, user\_id, ts, score, status, reasons (jsonb) |
| alerts | id, project\_id, user\_id, rule\_or\_detector, severity, title, reasons (jsonb), state (open, investigating, resolved, false\_positive), created\_at, updated\_at |
| baselines | id, project\_id, user\_id, feature\_name, stats (jsonb), updated\_at |
| webhook\_endpoints | id, project\_id, url, secret\_encrypted, event\_types, active |
| webhook\_deliveries | id, endpoint\_id, alert\_id, attempt, status\_code, next\_retry\_at, delivered\_at |
| reports | id, project\_id, period\_start, period\_end, metrics (jsonb), summary\_text, created\_at |
| platform\_audit\_log | id, admin\_user\_id, action, detail, created\_at |

Postgres migrations are numbered SQL files in infra/migrations. Each migration must run cleanly on an empty database and on the previous version.

## 9. Detection specifications

All numbers below are defaults stored in the per-project settings and can be edited in the dashboard. Detector code reads them from settings and never hardcodes them.

### 9.1 Detector interface

Each detector receives the new event plus a read-only context (window queries, baselines, graph lookups, current time) and returns zero or more signals. A signal has: detector name, signal\_type, probability p between 0 and 1, evidence (jsonb), and suppress\_seconds. Detectors are pure with respect to the context, so every detector can be unit-tested with fixture events and a fixed clock.

### 9.2 Rules

| ID | Signal type | Condition | Window | p | Suppress |
| --- | --- | --- | --- | --- | --- |
| R1 | repeated\_failed\_logins | 5 or more login\_failed for one user | 120 s | 0.60 | 120 s |
| R2 | concurrent\_sessions | 2 or more distinct sessions created by login\_success for one user | 15 s | 0.30 | 60 s |
| R3 | multiple\_source\_ips | 3 or more distinct ip\_hash values for one user | 300 s | 0.55 | 300 s |
| R4 | compromise\_chain | in order: login\_failed, then login\_success, then resource\_access to a sensitive resource, same user | 180 s from the first to the last | 0.85 | 180 s |
| R5 | request\_burst | 15 or more events from one user, heartbeats excluded | 30 s | 0.35 | 60 s |

A resource is sensitive if its name contains any keyword from the project list (default: config, secret, finance, audit, customer) or it is marked sensitive in the resources table. R3 also records the Shannon entropy of the address distribution in the evidence.

### 9.3 Behaviour baselines and context signals

A baseline per user keeps: a 24-bin hour-of-day histogram with exponential forgetting, the set of countries, device keys and ASNs seen, and the median and median absolute deviation (MAD) of events per active minute. Baseline signals start only after the user has at least 20 events on at least 3 distinct days. Before that the project-wide baseline is used instead.

| ID | Signal type | Condition | p |
| --- | --- | --- | --- |
| B1 | new\_country | login\_success from a country not in the baseline | 0.45 |
| B2 | new\_device | a device key not in the baseline, for a user with at least 2 known devices | 0.15 |
| B3 | impossible\_travel | two located events of one user at least 300 km apart whose implied speed (haversine distance divided by elapsed hours) exceeds 800 km/h | 0.80 |
| B4 | unusual\_hour | activity in an hour bin holding under 2 percent of the user's history, with at least 30 events of history | 0.10 |
| B5 | rate\_anomaly | robust z-score (value minus median, divided by 1.4826 times MAD) above 3.5 with at least 10 events in the minute | min(0.6, 0.2 + 0.1 times (z minus 3.5)) |

### 9.4 Account sharing detector (flagship)

Runs on heartbeat, content\_play and login\_success events. It computes five features, each between 0 and 1:

- **f\_sim\_far** (simultaneous and far apart): look at sessions with a heartbeat in the last 60 seconds on different devices. Value 1.0 if two of them are at least 100 km apart or in different countries. Value 0.5 if they are in the same city but on different ASNs. Value 0 if they share city and ASN (a normal household).
- **f\_devices**: distinct devices in the last 30 days, scaled as clamp((count minus 3) divided by 5, 0, 1).
- **f\_offhome**: share of the user's sessions in the last 14 days that are not in the user's top 2 (ASN, city) pairs, scaled as clamp((share minus 0.2) divided by 0.6, 0, 1). Needs at least 10 sessions, otherwise 0.
- **f\_churn**: new devices in the last 7 days divided by 4, capped at 1.
- **f\_clusters** (stretch): 1 if the hour-of-day histograms of home-network sessions and other sessions have a Jensen-Shannon distance above 0.5, else 0.

Weights: w\_sim\_far 0.70, w\_devices 0.25, w\_offhome 0.30, w\_churn 0.20, w\_clusters 0.15.

sharing\_score = 1 minus the product over i of (1 minus w\_i times f\_i).

The detector emits account\_sharing\_suspected when sharing\_score is at least 0.5, with p equal to sharing\_score and all feature values and the involved devices and sessions in the evidence. Suppress for 6 hours per user, but emit again if the score rises by 0.2 or more. Two devices playing different files from the same home network must score 0 on f\_sim\_far. The project may also set device\_limit (default none); exceeding it emits device\_limit\_exceeded with p 0.30.

### 9.5 Content scraping detector (flagship)

| ID | Signal type | Condition | p |
| --- | --- | --- | --- |
| S1 | faster\_than\_realtime | media seconds requested (from meta.segment\_seconds) divided by wall-clock seconds exceeds 3.0 in 2 consecutive 60 s windows for one session and resource | 0.65 |
| S2 | sequential\_sweep | 30 or more distinct resources under the same top-level path accessed by one user in 10 minutes | 0.60 |
| S3 | automation\_user\_agent | user agent matches curl, wget, python-requests, headless, ffmpeg or yt-dlp (list is configurable). Not applied to source extension. | 0.70 |
| S4 | seek\_sweep (stretch) | position jumps cover the whole duration in under 20 percent of the duration | 0.40 |
| S5 | download\_volume | bytes in 10 minutes above 5 times the user's own 95th percentile and above 200 MB | 0.55 |

### 9.6 Graph analytics

- **G1 credential\_stuffing:** one ip\_hash has login\_failed events for 5 or more distinct identifiers within 10 minutes. The SDK sends meta.identifier\_hash (first 16 hex characters of SHA-256 of the lowercased identifier typed) because a failed login for a missing account has no uid. Signal p 0.75 on the IP entity and p 0.30 on each targeted known user.
- **G2 fan\_out:** one user touches 20 or more distinct resources in 5 minutes, p 0.40.
- **G3 blast\_radius:** when a user turns CRITICAL, compute the resources, devices and IPs reachable within 2 hops in the last 24 hours and attach them to the alert evidence. This is evidence, not a signal.

### 9.7 ML layer (stretch, in services/ml)

- **Isolation Forest** trained per project on session feature vectors: event count, distinct resources, distinct IPs, duration, failed ratio, hour sine and cosine, total bytes, mean gap between events. Retrain nightly on the last 14 days. The anomaly value is the percentile rank of the session against training sessions. Signal ml\_anomaly fires at rank 0.97 or higher with p = 0.30 + 0.30 times (rank minus 0.97) divided by 0.03.
- **Sequence model:** first-order Markov chain over event types combined with resource class, add-one smoothing. Surprise is the mean negative log probability of a session's transitions. Signal sequence\_surprise fires above the 99th percentile of training sessions with p 0.35.
- Endpoints: POST /score/session, POST /train, GET /health. If the service is down the platform keeps working, skips these signals and records that fact in the evidence of the next risk snapshot.

### 9.8 Risk fusion (exact formula)

For user u at time t, the active signals are those created at or before t and not older than 6 hours. For each, with age a in minutes and half-life H (default 60 minutes, setting risk\_half\_life\_minutes):

- decayed probability q = p times 2 to the power of (minus a divided by H)
- combined = 1 minus the product of (1 minus q) over all active signals
- score = round(100 times combined), with halves rounded up

Status bands are in Section 3. The reasons list is the signals sorted by q, highest first, each with its q and a one-line evidence summary. The score is a pure function of signals and the clock, so it is unit-tested with fixed clocks. A scheduled job re-evaluates every user with a non-zero score every 60 seconds so decay shows without new events.

Test values the implementation must reproduce: a fresh R4 alone gives 85 (CRITICAL); a fresh R1 alone gives 60 (SUSPICIOUS); fresh R1 plus R3 gives 82 (CRITICAL); an R4 signal 60 minutes old gives 43 (SUSPICIOUS); with no signals the score is 0.

### 9.9 Suggested actions

| Score | Suggested action in the decision API |
| --- | --- |
| below 30 | none |
| 30 to 49 | warn |
| 50 to 69 | challenge (ask the user to re-authenticate) |
| 70 and above | limit or manual review |

For account\_sharing\_suspected the suggestion is graded by repetition within 7 days: first time warn, second time challenge, third time limit.

## 10. API contracts

### 10.1 Ingestion

POST /v1/events with header Authorization: Bearer pk\_... or sk\_.... The body is an object with an events array of 1 to 100 events. The response is 200 with accepted (count), duplicates (count) and rejected (list of index and reason). 401 for a bad key, 413 for oversized payload, 429 when rate limited. Events in a batch are processed in timestamp order.

### 10.2 Decision API (sk\_ keys only)

| Endpoint | Returns |
| --- | --- |
| GET /v1/users/{external\_uid}/risk | score, status, as\_of, reasons (signal, probability, summary), suggested\_action, sharing\_score, active\_devices |
| GET /v1/users/{external\_uid}/devices | devices with first and last seen, browser, OS, last city and ASN, active now flag |
| GET /v1/health | service status, database and Redis status, ML service status |

The decision API is advisory. Responses must be served in under 100 ms from stored data.

### 10.3 Dashboard API (cookie session)

| Endpoint | Purpose |
| --- | --- |
| POST /api/auth/login, POST /api/auth/logout | admin session |
| GET /api/projects, POST /api/projects | list and create projects |
| POST /api/projects/{id}/keys, DELETE /api/keys/{id} | create and revoke keys |
| GET and PUT /api/projects/{id}/settings | thresholds, privacy options, retention |
| GET /api/overview | summary numbers and series |
| GET /api/graph?at=&user=&min\_risk=&expand=&depth= | graph at a time with filters (FR-GRA-3 and FR-GRA-4) |
| GET /api/users, GET /api/users/{id} | user list and investigation data |
| GET /api/alerts, PATCH /api/alerts/{id} | list, change state, mark false positive |
| GET and POST /api/webhooks, POST /api/webhooks/{id}/test | endpoint management and test delivery |
| GET /api/reports, POST /api/reports/generate | reports |
| POST /api/actions/revoke-sessions, POST /api/actions/disable-user | optional write-back, only if enabled |

### 10.4 Webhooks

POST to the host URL with headers X-Watchtower-Timestamp (unix seconds) and X-Watchtower-Signature (hex HMAC-SHA256 of the timestamp, a dot, and the raw body, using the endpoint secret). The receiver must reject timestamps older than 5 minutes. The body contains: id, type, created\_at, project\_id, user (external\_uid), alert (id, severity, title), risk (score, status), reasons, suggested\_action. Types: account\_sharing\_suspected, scraping\_suspected, device\_limit\_exceeded, high\_risk\_login, risk\_status\_changed. Delivery succeeds on any 2xx. Retries: up to 5 attempts at 10 seconds, 1 minute, 5 minutes, 30 minutes and 2 hours. Every attempt is stored in webhook\_deliveries.

### 10.5 WebSocket

Connect to /ws with the admin session. Messages: graph\_update (new or changed nodes and edges), risk\_update (user, score, status), alert\_created, alert\_updated. Messages are scoped to the admin's project.

## 11. Dashboard specification

Colours: ACTIVE teal #14b8a6, SUSPICIOUS amber #f59e0b, CRITICAL crimson #dc2626. Node shapes: user circle, session small circle, device rounded square, IP diamond, resource square, server hexagon. Light and dark mode. Every number on every page comes from the real API.

- **11.1 Login and projects:** admin login, project switcher, create project.
- **11.2 Onboarding wizard:** shows the keys, a copy-paste SDK snippet, and a live status line that changes to Connected when the first event arrives.
- **11.3 Overview:** active users now, events per minute, open alerts by severity, risk distribution, login success rate, top 5 risky users.
- **11.4 Graph explorer:** by default shows only users with status SUSPICIOUS or CRITICAL and their neighbours, capped at 300 nodes. Click a node to expand its neighbours. Filters: user, time range, minimum risk, entity type. Search box for a uid. Edge labels show the relation and count.
- **11.5 Replay:** a time slider plus play, pause and speed (1x, 10x, 100x). Moving the slider calls getGraphAt and redraws. A visible banner shows the replay time and that later events are hidden.
- **11.6 Investigation panel:** opens from any user node or alert. Shows risk score with the reasons list, a timeline of events, devices with cities, locations on a small map, related IPs and resources, the blast radius, and buttons: mark false positive, resolve, and (if enabled) revoke sessions.
- **11.7 Reports:** weekly metrics: active users, new users, logins and failure rate, peak hours (heatmap by hour and weekday), top countries, device mix, new-device trend, alerts by type, top risky users, content most accessed. A summary paragraph is written by the SummaryProvider from these numbers only. Export as PDF.
- **11.8 Alerts:** table with severity, user, type, time, state; filters; bulk state change.
- **11.9 Content protection:** sharing suspects with their sharing\_score and the feature breakdown, scraping alerts, device lists per user, and a device limit setting.
- **11.10 Settings:** keys, thresholds, privacy options (store\_raw\_ip, store\_user\_profile, retention), webhooks, LLM provider, write-back.

## 12. Firebase test environment (the demo victim app)

A real app is needed to prove the integration, so we build a small fake course website on Firebase and monitor it.

### 12.1 Create the Firebase project (human task, no billing)

1. In the Firebase console create a project named watchtower-demo-victim and stay on the Spark (no-cost) plan. Do not add a billing account.
2. Enable Authentication with the email and password provider.
3. Create a Firestore database in test mode for development.
4. Enable Hosting.
5. Register a web app and copy its config values into apps/demo-victim/.env.

### 12.2 What the demo app contains

- Sign up, log in and log out screens using Firebase Auth.
- A course catalogue (stored in Firestore) and a course page with an HTML5 video player. Use three short sample videos placed in the Hosting public folder, or a local content server, so no paid storage is needed.
- A page that displays a fake file named config/settings and another named finance/report. These are the sensitive resources used to trigger R4.
- The Watchtower SDK installed exactly as a real customer would install it (init plus the automatic auth hooks plus trackContent in the player).
- A small Node content server (apps/demo-victim/content-server) that verifies the Firebase ID token with the Firebase Admin SDK, serves video in numbered segments, and reports each segment as a segment\_request event through the REST connector with an sk\_ key. This is what exercises the server-side path and the scraping detectors.
- A seed script that creates five test users (alice, bob, carol, dave, eve at demo.test) in the emulator or the real project.

### 12.3 Two ways to run it

| Mode | How | Use |
| --- | --- | --- |
| Emulator (default, free) | firebase emulators:start --only auth,firestore,hosting,functions. SDK and content server point at the emulators through environment variables. | all automated tests and daily development |
| Real Spark project | the app deployed to Hosting and using the real Auth and Firestore | real-device demo and real IP and geo behaviour |

### 12.4 Testing real devices and locations

The emulator and the simulator use the debug IP override and the FixtureResolver. For one honest real-world test, log into the same account on a laptop on Wi-Fi and a phone on mobile data. The two connections have different IPs and ASNs, which exercises f\_sim\_far for real. The phone must be able to reach the backend, so use the laptop's LAN address or a free tunnel tool, and record in the report which one was used.

### 12.5 Extension and Cloud Functions

Cloud Functions and Extensions need the Blaze plan when deployed for real (Section 17). Build and test them in the Functions emulator, which is free. Deploy only if the owner chooses to enable billing. The acceptance checks for the extension phase use the emulator.

## 13. Simulator and evaluation harness

The simulator sends events through the real ingestion API (never directly into the database), using X-Debug-IP, and writes a labels file so detection can be scored.

- Command: npm run sim -- --scenario NAME --key pk\_or\_sk --speed 1|10|100 --seed N --labels out.jsonl
- Deterministic: the same seed produces the same events.
- Fixture cities with fixture IPs and ASNs: Pune, Mumbai, Delhi, Bengaluru, London, New York.
- Scenarios: normal\_day (many users, realistic hours, one or two devices, one home city), brute\_force, compromise\_chain, rapid\_logins, multi\_ip, burst, impossible\_travel, new\_country, credential\_stuffing, account\_sharing, device\_hopping, scraping\_realtime\_exceeded, sequential\_sweep, bot\_user\_agent.
- Hard negatives that must NOT alert at CRITICAL: benign\_two\_devices\_home (phone and laptop on the same home network, different files), benign\_travel (one user moves cities over a day, plausible speed), benign\_forgotten\_password (two failures then success).
- Labels file: one line per attack or negative instance with scenario, user, start, end and expected signal type.
- Evaluation script: an alert matches an attack if it is for the same user, of the expected type, and created between start and end plus 2 minutes. It reports true positives, false positives and false negatives per detector, plus precision, recall and F1, plus detection delay and per-event processing latency.

## 14. Phase-by-phase development plan

For every phase the agent follows Section 0: build, test the new module in isolation (its own sandbox), integrate with earlier phases, run all earlier tests, report. A phase is finished only when every acceptance item is PASS.

### 14.0 Phase 0: Project foundation

- **Build:** monorepo with npm workspaces (Section 5.1), TypeScript strict config, ESLint, Prettier, a test runner (Vitest), docker-compose.yml for Postgres, Redis and a placeholder ML container, .env.example, and these scripts: npm run verify (lint, typecheck, all tests), npm run test:all, npm run sandbox -w NAME, npm run dev:infra.
- **Test in isolation:** docker compose up reports healthy services; a migration runner applies and reverts migration 001 on an empty database; a trivial test in every package proves the runner works.
- **Integrate:** none yet.
- **Acceptance:** npm run verify passes on a fresh clone; docker services healthy; migration up and down both work.

### 14.1 Phase 1: Shared schema and database layer

- **Build:** packages/shared with zod schemas for the event (Section 7), enums, and settings defaults (Section 9). All migrations for the tables in Section 8, including monthly partitioning of events. A repository layer (one class per table group) behind interfaces.
- **Test in isolation:** valid and invalid event fixtures (missing field, bad type, future timestamp over 24 hours, oversized meta); insert and read for every table; tenant isolation test (data written for project A is never returned for project B in any repository method); partition creation for a new month; unique event\_id per project.
- **Sandbox:** a script inserts 1,000 fixture events and prints counts per type.
- **Acceptance:** all schema and repository tests pass; the tenant isolation test covers every repository method.

### 14.2 Phase 2: Ingestion API

- **Build:** Fastify app with POST /v1/events. API key creation with pk\_ and sk\_ prefixes, keys stored hashed, origin check for pk\_. Deduplication by event\_id. Rate limit and payload limit. Enrichment: GeoResolver interface with FixtureResolver and MaxMindResolver, user agent parsing, ip\_hash using the per-project HMAC secret. X-Debug-IP only when NODE\_ENV is development. GET /v1/health.
- **Test in isolation:** send valid, invalid, duplicate and mixed batches with a script and with automated tests; the same batch sent twice stores events once; ip\_hash is identical for the same IP within a project and different across projects; raw IP is not stored unless the setting is on; X-Debug-IP is ignored in production mode (start the app in production mode in a test); revoked key gives 401; rate limit gives 429; FixtureResolver returns the expected city and ASN.
- **Sandbox:** npm run sandbox -w api posts 50 events with curl-like requests and prints the stored rows.
- **Integrate:** confirm rows land in the Phase 1 tables through the repository layer.
- **Acceptance:** every ingestion test passes; a manual curl request produces a stored, enriched event.

### 14.3 Phase 3: SDK and the demo victim app (first real integration)

- **Build:** packages/sdk (FR-CON-1 to FR-CON-4): init, identify, track, automatic Firebase Auth hooks, device\_id and session\_id, batching, retry with backoff, offline queue, silent failure. apps/demo-victim with sign up, log in, log out and the seed script, running against the Firebase Emulator Suite (Section 12). Create the Firebase project from Section 12.1 now (human task).
- **Test in isolation (SDK only, no Firebase):** batching at 20 events or 3 seconds; retry when the server returns 500; offline queue flushes when the network returns; SDK never throws when the server is down; payload scan test proves no password, token or full email is ever sent; failed login sends the error code and identifier\_hash only.
- **Integrate:** run the demo app in the emulator, log in as a seeded user, and see login\_success, logout and a login\_failed with an error code stored in Postgres with a device\_id and session\_id.
- **Regression:** run test:all.
- **Acceptance:** real login, logout and failed login in the demo app each produce the correct stored event; SDK tests pass; payload scan test passes.

### 14.4 Phase 4: Processing pipeline and temporal graph

- **Build:** a BullMQ worker that takes each stored event and upserts users, sessions, devices, IP entities and resources, then creates or updates graph\_edges (FR-GRA-1 and FR-GRA-2). getGraphAt(project, T) and getGraph with filters and expansion (FR-GRA-3 and FR-GRA-4). The worker must be idempotent: reprocessing an event changes nothing.
- **Test in isolation:** hand-written event sequences give the exact expected nodes and edges; processing the same events twice gives identical results; a property test over random event streams checks the prefix property: for T1 less than or equal to T2 the graph at T1 is a subset of the graph at T2, and the graph at T contains nothing created by an event after T; the node cap of 300 is respected; a late-arriving event (timestamp earlier than events already processed) appears in replays run afterwards and not in earlier output, and this behaviour is written in the docs.
- **Sandbox:** load a fixture file and print the graph at three different times.
- **Integrate:** log in through the demo app and check that the user, session, device and IP nodes and edges appear.
- **Regression:** test:all.
- **Acceptance:** prefix property test passes; demo logins create the expected graph; replay at an earlier time hides later events.

### 14.5 Phase 5: Detection engine, rules and risk

- **Build:** the detector interface (9.1), the window and context helpers, rules R1 to R5 (9.2), signal storage with suppression, the risk engine (9.8), alert creation with reasons, and the 60-second decay tick. Settings are read from the project settings table. The simulator is started in this phase for the scenarios needed here and extended later (Section 13).
- **Test in isolation:** for every rule: a positive case, a case just below the threshold (4 failures, not 5), a case exactly at the threshold, a case just outside the window, and a suppression case. Risk engine: the five test values in 9.8 with a fixed clock; decay over time; many signals never exceed 100; status bands at the exact edges (29, 30, 69, 70). Changing a threshold in settings changes behaviour without a code change.
- **Sandbox:** npm run sandbox -w api reads a fixture event file and prints signals, risk values and alerts.
- **Integrate:** run the simulator scenarios brute\_force and compromise\_chain through the real ingestion API and confirm alerts with correct reasons appear; run normal\_day and confirm no CRITICAL alert.
- **Regression:** test:all.
- **Acceptance:** all rule and risk tests pass; the two attack scenarios alert and normal\_day does not.

### 14.6 Phase 6: Realtime and response layer

- **Build:** WebSocket server (10.5), webhook endpoints with signing, retries and delivery log (10.4), decision API (10.2), suggested-action mapping (9.9).
- **Test in isolation:** a test receiver verifies the HMAC signature and rejects a wrong secret and an old timestamp; a receiver that returns 500 causes the 5 scheduled retries (use a fake clock); a 2xx stops retries; every attempt is logged; the decision API returns the documented fields in under 100 ms; WebSocket delivers risk\_update and alert\_created for the right project only.
- **Sandbox:** a tiny webhook receiver script prints verified payloads.
- **Integrate:** run compromise\_chain and see the signed webhook arrive, the decision API show CRITICAL with reasons, and a WebSocket client receive the update.
- **Regression:** test:all.
- **Acceptance:** all response-layer tests pass; one end-to-end attack produces webhook, API answer and WebSocket message consistently.

### 14.7 Phase 7: Dashboard core

- **Build:** pages 11.1 to 11.6 and 11.8 (login, onboarding wizard, overview, graph explorer, replay, investigation panel, alerts) using only the real API and WebSocket. Admin authentication and project switching.
- **Test in isolation:** component tests for node colours and shapes; API contract tests that fail if a response shape changes; no mock data in the build (a lint rule or test greps for it).
- **Integrate (end-to-end with Playwright):** log in as admin; the onboarding wizard shows Connected after the demo app sends an event; run brute\_force and see the node go amber or crimson within 2 seconds without refreshing; open the investigation panel and see reasons; move the replay slider back and see later nodes disappear; mark an alert as a false positive and see its state change.
- **Regression:** test:all and the Playwright suite.
- **Acceptance:** the Playwright scenario passes in full; all numbers on screen match the database.

### 14.8 Phase 8: Content protection (flagship)

- **Build:** SDK heartbeat and trackContent (FR-CON-5), device registry and the device\_registered event, the demo course player and the content server with segment\_request events (Section 12.2), the account sharing detector (9.4), the scraping detector (9.5), the device\_limit setting, dashboard page 11.9, and the webhook types account\_sharing\_suspected and scraping\_suspected.
- **Test in isolation:** feature-by-feature unit tests for f\_sim\_far, f\_devices, f\_offhome and f\_churn with exact expected values; the weighted formula against hand-computed examples; hard negatives score 0 on f\_sim\_far (same home network, different files) and do not alert; each scraping rule with positive, boundary and negative cases; the automation user agent list is configurable.
- **Integrate:** (a) real test: log in on laptop and phone, play two videos at the same time, and see a sharing alert only if the networks differ; (b) simulator scenarios account\_sharing, device\_hopping, scraping\_realtime\_exceeded, sequential\_sweep, bot\_user\_agent alert correctly; (c) benign\_two\_devices\_home and benign\_travel do not alert at CRITICAL; (d) a webhook for each flagship type reaches the test receiver.
- **Regression:** test:all and Playwright.
- **Acceptance:** all flagship scenarios pass, with the hard negatives clean.

### 14.9 Phase 9: Behaviour baselines and graph analytics

- **Build:** baseline store and update logic (9.3), project-wide fallback baseline, signals B1 to B5, G1 to G3 (9.6).
- **Test in isolation:** impossible travel with real numbers (Pune to London in 30 minutes fires; Pune to Mumbai in 3 hours does not); haversine unit tests; baselines activate only after 20 events on 3 days; cold start uses the project-wide baseline; robust z-score cases including a MAD of zero (must not divide by zero); credential\_stuffing fires for one IP and 5 identifiers and not for 4.
- **Integrate:** simulator scenarios impossible\_travel, new\_country, credential\_stuffing; normal\_day with benign\_travel stays clean; show reasons in the investigation panel.
- **Regression:** test:all and Playwright.
- **Acceptance:** all baseline and graph tests pass; the false-positive rate on normal\_day for these detectors is recorded.

### 14.10 Phase 10: Reports and AI summaries

- **Build:** the SummaryProvider interface with providers template, claude and gemini (selected by LLM\_PROVIDER); the weekly metrics job (11.7); report storage; PDF export; a per-alert plain-language summary shown in the investigation panel.
- **Test the AI as its own module before using it anywhere (sandbox):** npm run sandbox -w summaries sends a fixed facts object to the configured provider and prints the answer. Automated tests: (1) the template provider always returns non-empty text from the facts; (2) with a valid key the real provider returns text within the timeout (this test is skipped with a visible message if no key is set); (3) a validator checks that every number and every user id in the AI output appears in the input facts, otherwise the output is discarded and the template summary is used; (4) a missing or invalid key, a timeout and a rate-limit error each fall back to the template summary without breaking the report; (5) the prompt contains no raw IPs, emails or event logs, only the structured facts.
- **Test metrics:** generate a report from the normal\_day dataset and compare each metric with values computed by an independent SQL query.
- **Integrate:** the report page shows metrics, charts and the summary; export works.
- **Regression:** test:all and Playwright.
- **Acceptance:** provider tests pass with fallbacks proven; report metrics match independent queries.

### 14.11 Phase 11 (stretch): ML service

- **Build:** services/ml (FastAPI): feature extraction, Isolation Forest, sequence model, train and score endpoints, nightly training job, signals ml\_anomaly and sequence\_surprise.
- **Test in isolation:** train on simulated normal\_day data and score attack sessions; the anomaly rank of attack sessions is higher than that of normal sessions on average; model files load after a restart; the service returns health status.
- **Integrate:** stop the ML container and confirm the platform keeps working and records that ML was unavailable; start it and confirm signals resume.
- **Acceptance:** tests pass; graceful degradation proven.

### 14.12 Phase 12 (stretch): Firebase Extension and write-back

- **Build:** packages/firebase-ext with an extension.yaml and Cloud Functions for auth and content-grant events, configured with the Watchtower URL and an sk\_ key. Optional write-back: set a custom claim and revoke refresh tokens through the Admin SDK, controlled by a project setting and credentials the host provides.
- **Test in isolation:** in the Functions and Auth emulators, creating and deleting users and issuing content grants produce the expected events; with write-back off, the endpoints return a clear error and nothing changes; with it on, the emulator user gets the custom claim and tokens are revoked.
- **Integrate:** both connectors (SDK and extension) feed the same user and the graph shows one user with events from both sources.
- **Acceptance:** emulator tests pass. Real deployment is optional (Section 17).

### 14.13 Phase 13: Evaluation

- **Build:** the evaluation harness (Section 13) and a benchmark script.
- **Run:** all simulator scenarios with at least 3 different seeds, 70 percent or more benign traffic. Compare configurations: rules only (R1 to R5), rules plus baselines and graph, full hybrid (with ML if built). Report per detector: true positives, false positives, false negatives, precision, recall, F1, detection delay.
- **Performance:** events per second sustained on the ingestion path, per-event processing latency (mean and 99th percentile), replay time for a graph of 10,000 events, decision API latency. Record the machine specification.
- **Public dataset:** convert a small slice of one public authentication dataset (for example the Los Alamos authentication data or the CERT insider threat data) into the event schema with a converter script and report what the detectors found. If the dataset cannot be downloaded, say so in the report and do not substitute invented numbers.
- **Honesty rules:** report false positives plainly; state that simulated attacks follow the detector design; never tune thresholds on the test seeds, use separate seeds for tuning and for reporting.
- **Acceptance:** an evaluation report file with tables, produced by the scripts, with the commands to reproduce it.

### 14.14 Phase 14: Hardening, documentation and demo

- **Build and check:** key hashing verified; tenant isolation re-run; rate limits; a privacy job that deletes raw IPs after retention and events after project retention (test with a fake clock); dependency audit; error handling for database and Redis outages (ingestion returns 503 and the SDK retries); logging without personal data; README per package; a user guide for integrating in 15 minutes; a privacy note; a 10-minute demo script with the exact commands.
- **Final integration test:** from an empty database, follow the user guide as a new developer would, using a freshly created project and the demo app, and record the time taken.
- **Acceptance:** the final checklist in Section 19 is fully ticked.

## 15. Test strategy summary

| Level | What it proves | Command |
| --- | --- | --- |
| Unit | single functions and detectors with fixed clocks and fixtures | npm run test |
| Module sandbox | a module works alone on real input (including the AI provider) | npm run sandbox -w NAME |
| Integration | two or more modules together against real Postgres and Redis | npm run test:integration |
| End to end | browser, SDK, demo app, backend, dashboard | npm run test:e2e |
| Scenario | simulator attacks and negatives scored against labels | npm run eval |
| Everything | all of the above plus lint and typecheck | npm run verify |

Rules: tests use fixed clocks and fixed seeds so they never depend on the real time; detectors and the risk engine need at least 90 percent line coverage and the risk fusion function 100 percent; a bug found later gets a test first and then the fix; no test is deleted or skipped to make a phase pass, and a skipped test needs a visible reason.

## 16. Security and privacy of the platform itself

- Keys are shown once at creation and stored only as hashes. pk\_ keys can only ingest and are checked against allowed origins. sk\_ keys are never put in browser code.
- Every query is scoped by project\_id. The tenant isolation test is part of verify.
- Passwords for dashboard admins use argon2. Cookies are httpOnly, secure outside development, SameSite strict.
- Webhook secrets and the per-project HMAC secret are encrypted at rest with a key from the environment.
- No passwords, tokens, card data or full email addresses are ever collected by the SDK. Payload scan tests enforce this.
- IPs are hashed by default and raw IPs are optional with automatic deletion. A privacy note in docs tells host developers that they must inform their own users that device and approximate location data are processed.
- The AI provider receives only structured, aggregated facts.
- Logs never contain emails, IPs or tokens.

## 17. Cost and free-tier plan

The goal is that building and demonstrating this project costs nothing. The Firebase facts below come from the Firebase pricing pages checked on 10 December 2026; prices and rules change, so re-check before relying on them.

| Item | Free? | Notes |
| --- | --- | --- |
| Firebase Spark plan | Yes | No payment details needed. Auth (email and password), Firestore (daily free quota, for example 50K reads and 20K writes per day) and Hosting have no-cost usage limits. |
| Firebase Emulator Suite | Yes | Runs on the laptop. All automated tests use it. |
| Cloud Functions and Firebase Extensions (real deployment) | Not on Spark | Cloud Functions needs the Blaze pay-as-you-go plan, which needs a linked billing account with a payment method. Blaze includes no-cost monthly quotas (for example 2 million function invocations per month) and eligible new users may get a 300 dollar credit, so a small demo usually costs little or nothing, but that is not guaranteed. Cloud Storage and Extensions are also listed with the paid products, so the free path avoids them. |
| PostgreSQL, Redis, ML service | Yes | Run locally in Docker. |
| MaxMind GeoLite2 | Free with a free account | Needs sign-up and a licence key. FixtureResolver is used in tests so tests never need it. |
| Node, React, Cytoscape, Recharts, scikit-learn | Yes | Open source. |
| AI summaries | Template provider is free | The claude provider uses a paid API. The gemini provider may have a free tier; check current limits. The platform must work fully with LLM\_PROVIDER set to template. |
| Hosting this platform 24/7 for real customers | Not free in general | Out of scope. The project is demonstrated from a laptop. |

Summary: everything required for the MVP and the demo can run at no cost using the emulator, the Spark project and local Docker. The two things that are not guaranteed free are deploying real Cloud Functions or the Extension, and paid AI providers. Both are optional.

## 18. Environment variables (.env.example must list all)

| Variable | Purpose |
| --- | --- |
| NODE\_ENV | development, test or production. Controls the debug IP override. |
| DATABASE\_URL, REDIS\_URL | connections to Postgres and Redis |
| APP\_ENCRYPTION\_KEY | 32-byte key for encrypting stored secrets |
| SESSION\_JWT\_SECRET | signs dashboard sessions |
| GEO\_PROVIDER | fixture or maxmind |
| MAXMIND\_DB\_PATH | path to the GeoLite2 City and ASN files |
| LLM\_PROVIDER | template, claude or gemini |
| ANTHROPIC\_API\_KEY, GEMINI\_API\_KEY | only for those providers |
| ML\_SERVICE\_URL | address of the ML service |
| WATCHTOWER\_URL, WATCHTOWER\_PK, WATCHTOWER\_SK | used by the demo app and content server |
| FIREBASE\_AUTH\_EMULATOR\_HOST, FIRESTORE\_EMULATOR\_HOST | emulator addresses |
| FIREBASE\_WEB\_CONFIG\_\* | web app config values for the demo app |
| FIREBASE\_SERVICE\_ACCOUNT\_PATH | only for the optional write-back |

## 19. Definition of done for the whole project

- [ ] npm run verify passes from a fresh clone and an empty database.
- [ ] A new developer can integrate the demo app using only the user guide in under 15 minutes.
- [ ] Live graph, replay and investigation panel work on real data from the demo app.
- [ ] Rules, baselines, account sharing and scraping detectors all pass their scenarios, and every hard negative stays clean.
- [ ] Webhooks are signed, retried and logged; the decision API answers in under 100 ms.
- [ ] AI summaries work with the fallback proven; the platform works with LLM\_PROVIDER set to template.
- [ ] Evaluation report generated by scripts, with false positives reported.
- [ ] Privacy and tenant isolation tests pass; no secrets in the repository.
- [ ] README, user guide, privacy note and demo script exist.
- [ ] Known limitations are written down (the Section 7.3 limitation, geo accuracy, VPNs, simulated data, no web screen-recording detection).

## 20. Tasks only the human can do

1. Create the Firebase project watchtower-demo-victim on the Spark plan and register a web app (Section 12.1).
2. Install Docker, Node.js LTS, Python 3.11 and the Firebase CLI.
3. Optional: create a free MaxMind account and download the GeoLite2 City and ASN files.
4. Optional: create an API key for the chosen AI provider and put it in .env.
5. For the real two-device test: a phone on mobile data and a laptop on Wi-Fi.
6. Optional: decide whether to enable Blaze billing for real Cloud Functions deployment.
7. Review each phase report and reply continue only when satisfied.
