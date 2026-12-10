"""Standalone sandbox proof for services/ml using FastAPI TestClient."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import tempfile

from fastapi.testclient import TestClient

from app import create_app


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        app = create_app(model_dir=tmpdir)
        client = TestClient(app)

        base = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
        normal_sessions = [
            [
                {
                    "type": "login_success",
                    "timestamp": (base + timedelta(minutes=i * 10)).isoformat(),
                    "ip_hash": "ip-home",
                    "status": "ok",
                },
                {
                    "type": "resource_access",
                    "timestamp": (base + timedelta(minutes=i * 10, seconds=30)).isoformat(),
                    "resource": "course1/lesson1",
                    "ip_hash": "ip-home",
                    "status": "ok",
                },
            ]
            for i in range(15)
        ]

        train_resp = client.post(
            "/train",
            json={"project_id": "proj-sandbox", "sessions": normal_sessions},
        )
        score_resp = client.post(
            "/score/session",
            json={
                "project_id": "proj-sandbox",
                "events": [
                    {
                        "type": "login_failed",
                        "timestamp": base.isoformat(),
                        "ip_hash": "ip-bad-1",
                        "status": "failed",
                    },
                    {
                        "type": "login_failed",
                        "timestamp": (base + timedelta(seconds=1)).isoformat(),
                        "ip_hash": "ip-bad-2",
                        "status": "failed",
                    },
                    {
                        "type": "resource_access",
                        "timestamp": (base + timedelta(seconds=2)).isoformat(),
                        "resource": "config/settings",
                        "ip_hash": "ip-bad-2",
                        "status": "ok",
                        "meta": {"bytes": 50_000_000},
                    },
                ],
            },
        )
        health_resp = client.get("/health")
        print(
            json.dumps(
                {
                    "health": health_resp.json(),
                    "train": train_resp.json(),
                    "attack_score": score_resp.json(),
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
