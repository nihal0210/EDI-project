# Watchtower Architecture Notes

Watchtower is a plug-in security and behaviour-insight platform structured as an npm workspaces monorepo.

## Flow

1. **Connectors** (`packages/sdk`, `packages/firebase-ext`, or host REST clients) send events to the ingestion API.
2. **Ingestion** (`apps/api`) validates events against `packages/shared` schemas, deduplicates by `(project_id, event_id)`, enriches with Geo/ASN/UA and `ip_hash`, and stores them in partitioned PostgreSQL tables.
3. **Processing & Graph** (`apps/api` BullMQ workers on Redis) links users, sessions, devices, IPs, and resources in a temporal graph supporting point-in-time replay (`getGraphAt`).
4. **Detection & Risk** (`apps/api` + optional `services/ml`) evaluates rules, baselines, account sharing, scraping, and graph analytics to compute explainable user risk scores.
5. **Response & Dashboard** (`apps/api` WebSocket + webhooks + decision API, and `apps/dashboard` React UI) surfaces live updates and alerts to platform admins and host apps.

## Temporal Graph & Replay Semantics

- **Entity & Edge Model (`FR-GRA-1`, `FR-GRA-2`):** Every processed event idempotently upserts graph edges (`MONITORS`, `HAS_SESSION`, `USES_DEVICE`, `BOUND_TO_IP`, `OBSERVED_AT`, `ACCESSED`) across `SERVER`, `USER`, `SESSION`, `DEVICE`, `IP`, and `RESOURCE` nodes. Each edge tracks `first_seen`, `last_seen`, `count`, and the deduplicated `event_ids` array so reprocessing an event is a no-op.
- **Point-in-time Replay (`getGraphAt(project, T)`):** Returns only entities and edges whose `first_seen <= T` (and `started_at <= T` for sessions), alerts with `created_at <= T`, and the latest risk snapshot per user at or before `T`, deterministically sorted and capped at 300 nodes (`GRAPH_NODE_CAP`). This guarantees the prefix property (`T1 <= T2 => G(T1) ⊆ G(T2)`).
- **Late-Arriving Events:** Because `first_seen` on entities and edges uses event time (`MIN(first_seen, event.ts)`), a late-arriving event whose `timestamp` is earlier than already-processed events will **not** appear in replays executed before it arrived, and **will** appear in any subsequent replay `getGraphAt(project, T)` where `T >= lateEvent.ts`.
