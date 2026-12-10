# Watchtower Evaluation Report (Phase 13)

Generated: 2026-12-10T10:49:08.746Z

## 1. Methodology & Honesty Notes

- **Test seeds:** `101`, `202`, `303` (distinct from ML training seed `901` and unit-test seeds `1`, `7`, `42`, `99`). No thresholds were tuned on the test seeds.
- **Traffic mix:** Each seed executes 16 `normal_day` batches + 3 hard negatives (`benign_two_devices_home`, `benign_travel`, `benign_forgotten_password`) + all 13 attack scenarios (`brute_force`, `compromise_chain`, `rapid_logins`, `multi_ip`, `burst`, `impossible_travel`, `new_country`, `credential_stuffing`, `account_sharing`, `device_hopping`, `scraping_realtime_exceeded`, `sequential_sweep`, `bot_user_agent`).
- **Benign event share:** 73.1% benign events (target >= 70%).
- **Honesty disclosure:** Simulated attack scenarios follow the detector specifications in `PRD.md` Section 9, so high recall on matching scenarios reflects specification conformance rather than generalization to unseen real-world attacker tactics. False positives on benign traffic (e.g., `ml_anomaly` or `sequence_surprise` on normal sessions) are reported unmodified below.

## 2. Reproduce Commands

```bash
npm run eval
# Optional with a local LANL auth.txt slice:
npm run eval -- --public-dataset path/to/lanl-auth-slice.txt
```

## 3. Configuration Comparison (Aggregated Across 3 Test Seeds)

| Configuration           |  TP |  FP |  FN | Precision | Recall |     F1 | Hard-Negative CRITICAL Alerts | Mean Proc Latency (ms) | p99 Proc Latency (ms) |
| ----------------------- | --: | --: | --: | --------: | -----: | -----: | ----------------------------: | ---------------------: | --------------------: |
| `rules_only`            |  15 |   0 |  24 |    1.0000 | 0.3846 | 0.5555 |                             0 |                   0.74 |                  1.71 |
| `rules_baselines_graph` |  39 |   3 |   0 |    0.9286 | 1.0000 | 0.9630 |                             0 |                   1.23 |                   3.9 |
| `full_hybrid`           |  39 |   9 |   0 |    0.8125 | 1.0000 | 0.8966 |                             0 |                   18.2 |                 29.14 |

> Note: When `rules_only` is scored strictly against its 5 target rules (R1–R5), TP=15, FP=0, FN=0, Precision=1.0000, Recall=1.0000, F1=1.0000. On the full 13-attack suite, it misses the 8 content-protection, baseline, and graph attack classes.

### 3.1 Per-Detector Breakdown (`rules_only`)

| Signal / Detector           |  TP |  FP |  FN | Precision | Recall |     F1 | Mean Delay (ms) | Max Delay (ms) |
| --------------------------- | --: | --: | --: | --------: | -----: | -----: | --------------: | -------------: |
| `account_sharing_suspected` |   0 |   0 |   6 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |
| `automation_user_agent`     |   0 |   0 |   3 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |
| `compromise_chain`          |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `concurrent_sessions`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `credential_stuffing`       |   0 |   0 |   3 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |
| `faster_than_realtime`      |   0 |   0 |   3 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |
| `impossible_travel`         |   0 |   0 |   3 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |
| `multiple_source_ips`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `new_country`               |   0 |   0 |   3 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |
| `repeated_failed_logins`    |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `request_burst`             |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `sequential_sweep`          |   0 |   0 |   3 |    1.0000 | 0.0000 | 0.0000 |             n/a |            n/a |

### 3.2 Per-Detector Breakdown (`rules_baselines_graph`)

| Signal / Detector           |  TP |  FP |  FN | Precision | Recall |     F1 | Mean Delay (ms) | Max Delay (ms) |
| --------------------------- | --: | --: | --: | --------: | -----: | -----: | --------------: | -------------: |
| `account_sharing_suspected` |   6 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `automation_user_agent`     |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `compromise_chain`          |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `concurrent_sessions`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `credential_stuffing`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `faster_than_realtime`      |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `impossible_travel`         |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `multiple_source_ips`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `new_country`               |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `repeated_failed_logins`    |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `request_burst`             |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `sequential_sweep`          |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `unusual_hour`              |   0 |   3 |   0 |    0.0000 | 1.0000 | 0.0000 |             n/a |            n/a |

### 3.3 Per-Detector Breakdown (`full_hybrid` with Isolation Forest & Markov Sequence Model)

| Signal / Detector           |  TP |  FP |  FN | Precision | Recall |     F1 | Mean Delay (ms) | Max Delay (ms) |
| --------------------------- | --: | --: | --: | --------: | -----: | -----: | --------------: | -------------: |
| `account_sharing_suspected` |   6 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `automation_user_agent`     |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `compromise_chain`          |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `concurrent_sessions`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `credential_stuffing`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `faster_than_realtime`      |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `impossible_travel`         |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `multiple_source_ips`       |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `new_country`               |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `repeated_failed_logins`    |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `request_burst`             |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `sequence_surprise`         |   0 |   6 |   0 |    0.0000 | 1.0000 | 0.0000 |             n/a |            n/a |
| `sequential_sweep`          |   3 |   0 |   0 |    1.0000 | 1.0000 | 1.0000 |               0 |              0 |
| `unusual_hour`              |   0 |   3 |   0 |    0.0000 | 1.0000 | 0.0000 |             n/a |            n/a |

## 4. Performance Benchmarks (PostgreSQL + Redis + Fastify)

| Metric                                                         | Measured Value                                       | Target                       |
| -------------------------------------------------------------- | ---------------------------------------------------- | ---------------------------- |
| Sustained Ingestion Throughput (1000 events, 20x50 batches)    | 57 events/sec (17530.8 ms)                           | Sustained HTTP -> PostgreSQL |
| Per-Event Processing Latency (500 events, PostgreSQL)          | mean 67.54 ms, p95 75.37 ms, p99 80.73 ms            | Recorded                     |
| Temporal Graph Replay (10,000 events, mid-timeline)            | mean 159.46 ms, max 180.61 ms (201 nodes, 500 edges) | Fast interactive replay      |
| Decision API Latency (`GET /v1/users/:uid/risk`, 100 requests) | mean 6.35 ms, p95 8.06 ms, p99 10.28 ms              | < 100 ms                     |

## 5. Machine Specification

- **OS:** win32 10.0.26300 (x64)
- **CPU:** AMD Ryzen 7 7435HS (16 logical cores)
- **RAM:** 23.7 GB
- **Node.js:** v24.12.0
- **PostgreSQL:** 16.16
- **Redis:** 7.4.12

## 6. Public Authentication Dataset (LANL / CERT)

- **Source checked:** `https://csr.lanl.gov/data/cyber1/auth.txt.gz`
- **Downloaded:** No
- **Download error:** `HTTP 404 (full multi-GB archive not auto-downloaded)`
- **Events converted:** 0
- **Alerts triggered:** 0
- **Notes:** Pass a local slice via --public-dataset <path> to run convertLanlAuthLines.
