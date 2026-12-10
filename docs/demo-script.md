# Watchtower 10-Minute Live Demo Script

Run this end-to-end demonstration locally with Docker, the API server, the React dashboard, and the simulator.

## 0. Start Infrastructure & Migrate (Before Demo)

```bash
npm run dev:infra
npm run migrate:up -w @watchtower/infra
```

Start the API + worker (`Terminal 1`) and Dashboard (`Terminal 2`):

```bash
# Terminal 1
npx tsx apps/api/src/server.ts

# Terminal 2
npm run dev -w @watchtower/dashboard
```

## Minute 1–2: Dashboard Login & Onboarding

1. Open `http://localhost:5173` and log in (`admin@watchtower.local` / `WatchtowerAdmin!123`).
2. Open **Onboarding & Keys**, copy `WATCHTOWER_PK` and `WATCHTOWER_SK`, and note the live status indicator (`Waiting for first event...` -> flips to `Connected` on first event).

## Minute 3–4: Normal Traffic Baseline & Live Graph

```bash
npm run sim -- --scenario normal_day --key "$WATCHTOWER_PK" --speed 100 --seed 11 --labels tmp-normal.jsonl
```

- Show **Overview**: active users, events/min, login success rate, and risk distribution (`ACTIVE` teal `#14b8a6`).
- Open **Graph Explorer** and expand a user to show `USER -> SESSION -> DEVICE -> IP -> RESOURCE` edges.

## Minute 5–6: Account Takeover (`compromise_chain`) & Investigation Panel

```bash
npm run sim -- --scenario compromise_chain --key "$WATCHTOWER_PK" --speed 100 --seed 12 --labels tmp-cc.jsonl
```

1. Watch the targeted user node turn **CRITICAL** (`#dc2626`, score `85`) in real time over WebSocket without refreshing.
2. Click the user node to open the **Investigation Panel**: show the `compromise_chain` reason, 2-hop blast radius, event timeline, and plain-language alert summary.
3. Query the Decision API:
   ```bash
   curl -s http://localhost:3000/v1/users/sim-alice/risk -H "Authorization: Bearer $WATCHTOWER_SK"
   ```

## Minute 7–8: Temporal Graph Replay & False-Positive Feedback

1. In **Graph Explorer**, drag the **Replay** slider back before the attack timestamp and confirm the later `compromise_chain` edge and `CRITICAL` state disappear (`FR-GRA-3`).
2. Click **Mark False Positive** on an alert in the Investigation Panel and verify the project's threshold adjusts in **Settings & Webhooks**.

## Minute 9: Flagship Content Protection (`account_sharing` & `sequential_sweep`)

```bash
npm run sim -- --scenario account_sharing --key "$WATCHTOWER_PK" --speed 100 --seed 13
npm run sim -- --scenario sequential_sweep --key "$WATCHTOWER_PK" --speed 100 --seed 14
```

- Open **Content Protection** to inspect the `account_sharing_suspected` feature breakdown (`f_sim_far`, `f_devices`, `f_offhome`, `f_churn`) and scraping alerts.
- Optionally run `benign_two_devices_home` to show household sharing stays at `0` on `f_sim_far` and does not raise a `CRITICAL` alert.

## Minute 10: Weekly Insight Reports & Evaluation Proof

1. Open **Reports**, click **Generate Weekly Report**, inspect the heatmap/charts and deterministic summary, and click **Export PDF**.
2. Show reproducible precision/recall/latency tables in [evaluation-report.md](file:///C:/Users/Nihal/.gemini/antigravity/scratch/watchtower/docs/evaluation-report.md).
