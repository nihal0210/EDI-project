# `@watchtower/firebase-ext`

Firebase Extension and Cloud Functions connector forwarding server-side Auth (`signup`, `logout`) and content-grant (`resource_access`, `content_play`) events to Watchtower using an `sk_` server key.

## Contents

- `extension.yaml`: Firebase Extensions `v1beta` manifest defining `LOCATION`, `WATCHTOWER_URL`, `WATCHTOWER_SK`, `SENSITIVE_GRANT_PREFIXES`, and resources (`onUserCreate`, `onUserDelete`, `issueContentGrant`).
- `src/forwarder.ts`: Pure event builders and `WatchtowerExtensionForwarder` client (validates against `@watchtower/shared` schema, strips PII, deterministic `event_id` for idempotent retries).
- `src/functions.ts`: Firebase Cloud Functions v1 triggers (`onUserCreate`, `onUserDelete`, `issueContentGrant`).

## Scripts

- `npm run build -w @watchtower/firebase-ext` — bundle Cloud Functions to `dist/functions.cjs`
- `npm test -w @watchtower/firebase-ext` — run unit tests in isolation
- `npm run sandbox -w @watchtower/firebase-ext` — run isolated extension forwarder demo
- `npm run test:integration -w @watchtower/firebase-ext` — run Firebase Auth + Functions Emulator + Watchtower API + Postgres integration suite
- `npm run typecheck -w @watchtower/firebase-ext`
