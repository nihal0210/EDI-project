"""Isolation, ranking, persistence, and restart tests for Isolation Forest + Markov sequence model."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import random
import tempfile
import unittest

from fastapi.testclient import TestClient

from app import create_app


def make_normal_sessions(count: int = 40, seed: int = 42) -> list[list[dict[str, object]]]:
    rng = random.Random(seed)
    base = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    sessions: list[list[dict[str, object]]] = []
    for i in range(count):
        t0 = base + timedelta(days=i // 4, hours=(i % 4) * 3, minutes=rng.randint(0, 20))
        gap = rng.randint(15, 45)
        n_views = rng.randint(1, 3)
        events: list[dict[str, object]] = [
            {
                "type": "login_success",
                "timestamp": t0.isoformat(),
                "ip_hash": "ip-home-1" if i % 5 != 0 else "ip-home-2",
                "status": "ok",
            }
        ]
        for k in range(n_views):
            events.append(
                {
                    "type": "content_play" if k == 0 else "heartbeat",
                    "timestamp": (t0 + timedelta(seconds=gap * (k + 1))).isoformat(),
                    "resource": f"course1/video{(i + k) % 3 + 1}",
                    "ip_hash": "ip-home-1",
                    "status": "ok",
                    "meta": {"bytes": rng.randint(60_000, 180_000)},
                }
            )
        events.append(
            {
                "type": "logout",
                "timestamp": (t0 + timedelta(seconds=gap * (n_views + 1))).isoformat(),
                "ip_hash": "ip-home-1",
                "status": "ok",
            }
        )
        sessions.append(events)
    return sessions


def make_attack_sessions() -> list[list[dict[str, object]]]:
    base = datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)
    return [
        # Attack 1: Compromise chain + multi-IP + massive bytes
        [
            {"type": "login_failed", "timestamp": base.isoformat(), "ip_hash": "ip-x1", "status": "failed"},
            {
                "type": "login_failed",
                "timestamp": (base + timedelta(seconds=1)).isoformat(),
                "ip_hash": "ip-x2",
                "status": "failed",
            },
            {
                "type": "login_success",
                "timestamp": (base + timedelta(seconds=2)).isoformat(),
                "ip_hash": "ip-x3",
                "status": "ok",
            },
            {
                "type": "resource_access",
                "timestamp": (base + timedelta(seconds=3)).isoformat(),
                "resource": "config/secrets",
                "ip_hash": "ip-x4",
                "status": "ok",
                "meta": {"bytes": 500_000_000},
            },
        ],
        # Attack 2: Automated sequential sweep across 25 resources rapidly
        [
            {
                "type": "segment_request",
                "timestamp": (base + timedelta(seconds=k)).isoformat(),
                "resource": f"course9/vid{k}",
                "ip_hash": f"ip-bot-{k % 4}",
                "status": "ok",
                "meta": {"bytes": 25_000_000},
            }
            for k in range(25)
        ],
        # Attack 3: Repeated brute-force failures across midnight hours
        [
            {
                "type": "login_failed",
                "timestamp": (base + timedelta(seconds=k * 2)).isoformat(),
                "ip_hash": f"ip-bf-{k % 3}",
                "status": "failed",
            }
            for k in range(12)
        ],
    ]


class MlModelsTest(unittest.TestCase):
    def test_attack_sessions_outrank_normal_sessions_and_models_reload_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            normal_train = make_normal_sessions(40, seed=42)
            normal_eval = make_normal_sessions(10, seed=99)
            attacks = make_attack_sessions()

            app1 = create_app(model_dir=tmpdir)
            client1 = TestClient(app1)

            train_resp = client1.post(
                "/train", json={"project_id": "proj-ml-1", "sessions": normal_train}
            )
            self.assertEqual(train_resp.status_code, 200)
            self.assertEqual(train_resp.json()["sessions_trained"], 40)

            normal_ranks = [
                client1.post(
                    "/score/session", json={"project_id": "proj-ml-1", "events": sess}
                ).json()["anomaly_rank"]
                for sess in normal_eval
            ]
            attack_scores = [
                client1.post(
                    "/score/session", json={"project_id": "proj-ml-1", "events": sess}
                ).json()
                for sess in attacks
            ]
            attack_ranks = [item["anomaly_rank"] for item in attack_scores]

            avg_normal = sum(normal_ranks) / len(normal_ranks)
            avg_attack = sum(attack_ranks) / len(attack_ranks)
            self.assertGreater(avg_attack, avg_normal)
            self.assertTrue(any(item["ml_anomaly_triggered"] for item in attack_scores))
            self.assertTrue(any(item["sequence_surprise_triggered"] for item in attack_scores))

            # Simulate service restart with a brand-new FastAPI instance reading the same model_dir
            app2 = create_app(model_dir=tmpdir)
            client2 = TestClient(app2)
            health2 = client2.get("/health").json()
            self.assertEqual(health2["models_loaded"], 1)
            self.assertIn("proj-ml-1", health2["loaded_projects"])

            reloaded_score = client2.post(
                "/score/session", json={"project_id": "proj-ml-1", "events": attacks[0]}
            ).json()
            self.assertEqual(reloaded_score["anomaly_rank"], attack_scores[0]["anomaly_rank"])
            self.assertEqual(
                reloaded_score["sequence_surprise"], attack_scores[0]["sequence_surprise"]
            )

    def test_in_progress_normal_prefix_does_not_trigger_sequence_surprise(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            normal_train = make_normal_sessions(40, seed=42)
            normal_eval = make_normal_sessions(5, seed=99)
            app = create_app(model_dir=tmpdir)
            client = TestClient(app)

            train_resp = client.post(
                "/train", json={"project_id": "proj-prefix", "sessions": normal_train}
            )
            self.assertEqual(train_resp.status_code, 200)

            for sess in normal_eval:
                for k in range(1, len(sess) + 1):
                    prefix_score = client.post(
                        "/score/session",
                        json={"project_id": "proj-prefix", "events": sess[:k]},
                    ).json()
                    self.assertFalse(
                        prefix_score["sequence_surprise_triggered"],
                        f"False positive sequence_surprise on normal prefix length {k}: {prefix_score}",
                    )


if __name__ == "__main__":
    unittest.main()
