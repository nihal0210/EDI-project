# Watchtower Architecture Notes

Watchtower is a plug-in security and behaviour-insight platform structured as an npm workspaces monorepo.

## Flow

1. **Connectors** (`packages/sdk`, `packages/firebase-ext`, or host REST clients) send events to the ingestion API.
2. **Ingestion** (`apps/api`) validates events against `packages/shared` schemas, deduplicates by `(project_id, event_id)`, enriches with Geo/ASN/UA and `ip_hash`, and stores them in partitioned PostgreSQL tables.
3. **Processing & Graph** (`apps/api` BullMQ workers on Redis) links users, sessions, devices, IPs, and resources in a temporal graph supporting point-in-time replay (`getGraphAt`).
4. **Detection & Risk** (`apps/api` + optional `services/ml`) evaluates rules, baselines, account sharing, scraping, and graph analytics to compute explainable user risk scores.
5. **Response & Dashboard** (`apps/api` WebSocket + webhooks + decision API, and `apps/dashboard` React UI) surfaces live updates and alerts to platform admins and host apps.
