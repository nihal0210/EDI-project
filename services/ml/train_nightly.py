"""Nightly ML training job pulling last 14 days of sessions per project from PostgreSQL."""

from __future__ import annotations

from collections import defaultdict
import os
from pathlib import Path
import tempfile
from typing import Any

import psycopg2

from models import ModelRegistry


def run_nightly_training(database_url: str, model_dir: str | Path) -> dict[str, int]:
    """Query last 14 days of session events from Postgres and retrain project models."""
    registry = ModelRegistry(model_dir)
    trained_counts: dict[str, int] = {}

    conn = psycopg2.connect(database_url)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id::text FROM projects")
            project_ids = [row[0] for row in cur.fetchall()]

            for project_id in project_ids:
                cur.execute(
                    """
                    SELECT e.session_id::text, e.type, e.ts, r.name, ip.ip_hash, e.status, e.meta
                    FROM events e
                    LEFT JOIN resources r ON e.resource_id = r.id
                    LEFT JOIN ip_entities ip ON e.ip_id = ip.id
                    WHERE e.project_id = %s
                      AND e.session_id IS NOT NULL
                      AND e.ts >= NOW() - INTERVAL '14 days'
                    ORDER BY e.ts ASC
                    """,
                    (project_id,),
                )
                sessions_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for sess_id, ev_type, ts, res_name, ip_hash, status, meta in cur.fetchall():
                    sessions_map[sess_id].append(
                        {
                            "type": ev_type,
                            "timestamp": ts.isoformat(),
                            "resource": res_name,
                            "ip_hash": ip_hash,
                            "status": status,
                            "meta": meta or {},
                        }
                    )
                session_lists = list(sessions_map.values())
                if len(session_lists) >= 5:
                    bundle = registry.train_and_save(project_id, session_lists)
                    trained_counts[project_id] = bundle.sessions_trained
    finally:
        conn.close()

    return trained_counts


if __name__ == "__main__":
    db_url = os.environ["DATABASE_URL"]
    mdir = os.environ.get("MODEL_DIR", str(Path(tempfile.gettempdir()) / "watchtower-ml-models"))
    summary = run_nightly_training(db_url, mdir)
    print(f"Trained nightly ML bundles: {summary}")
