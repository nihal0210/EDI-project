# Watchtower

Plug-in security and user-behaviour insight platform for Firebase and other applications with logins.

## Monorepo Layout

- `packages/shared` (`@watchtower/shared`): Shared types, Zod schemas, constants, and event type definitions
- `packages/sdk` (`@watchtower/sdk`): Browser and Node client SDK with batching, retry/backoff, IndexedDB offline queue, and Firebase Auth hooks
- `packages/firebase-ext` (`@watchtower/firebase-ext`): Firebase Extension (`extension.yaml`) and Cloud Functions (`onUserCreate`, `onUserDelete`, `issueContentGrant`)
- `packages/summaries` (`@watchtower/summaries`): Report summary providers (`template`, `claude`, `gemini`, `groq`) with fact-grounding validation
- `apps/api` (`@watchtower/api`): Fastify ingestion, enrichment, BullMQ pipeline, temporal graph, detection/risk engine, webhooks, WebSocket, write-back, and admin API
- `apps/dashboard` (`@watchtower/dashboard`): React + Vite + Cytoscape.js + Recharts admin dashboard
- `apps/demo-victim` (`@watchtower/demo-victim`): Demo Firebase course site and segmented content server
- `tools/simulator` (`@watchtower/simulator`): Deterministic traffic/attack simulator, label evaluator, and LANL/CERT dataset converters
- `infra` (`@watchtower/infra`): Docker Compose, PostgreSQL migrations, and migration runner
- `services/ml`: Python FastAPI Isolation Forest and Markov sequence scoring service
- `docs`: Architecture notes, 15-minute user guide, privacy & limitations note, demo script, and evaluation report

## Quick Start

1. Copy `.env.example` to `.env` and fill in local values.
2. Install dependencies: `npm install`
3. Start Postgres, Redis, and ML container: `npm run dev:infra`
4. Run database migrations: `npm run migrate:up -w @watchtower/infra`
5. Verify lint, formatting, typecheck, and unit tests: `npm run verify`
6. Run PostgreSQL/Redis integration tests: `npm run test:integration -w @watchtower/api -- --no-file-parallelism`
7. Run Dashboard E2E tests: `npm run test:e2e`
8. Run multi-seed evaluation & latency benchmarks: `npm run eval`

## Documentation

- [15-Minute Integration Guide](docs/user-guide.md)
- [Architecture & Temporal Graph Notes](docs/architecture.md)
- [Privacy, Security & Known Limitations](docs/privacy.md)
- [10-Minute Demo Script](docs/demo-script.md)
- [Phase 13 Evaluation Report](docs/evaluation-report.md)
