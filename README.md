# Watchtower

Plug-in security and user-behaviour insight platform for Firebase and other applications with logins.

## Monorepo Layout

- `packages/shared` (`@watchtower/shared`): Shared types, Zod schemas, constants, and event type definitions
- `packages/sdk` (`@watchtower/sdk`): Browser and Node client SDK
- `packages/firebase-ext` (`@watchtower/firebase-ext`): Firebase Extension and Cloud Functions
- `apps/api` (`@watchtower/api`): Ingestion, enrichment, temporal graph, detection, risk, response, and admin API
- `apps/dashboard` (`@watchtower/dashboard`): React + Vite + Cytoscape.js admin dashboard
- `apps/demo-victim` (`@watchtower/demo-victim`): Demo Firebase course site
- `tools/simulator` (`@watchtower/simulator`): Traffic and attack simulator
- `infra` (`@watchtower/infra`): Docker Compose, PostgreSQL migrations, and seed scripts
- `services/ml`: Python FastAPI ML scoring service
- `docs`: Architecture notes, privacy notes, and user guide

## Quick Start

1. Copy `.env.example` to `.env` and fill in local values.
2. Install dependencies: `npm install`
3. Start Postgres, Redis, and ML container: `npm run dev:infra`
4. Run database migrations: `npm run migrate:up -w @watchtower/infra`
5. Verify everything: `npm run verify`
6. Run a package sandbox: `npm run sandbox -w @watchtower/shared` (or `python -m sandbox` inside `services/ml`)
