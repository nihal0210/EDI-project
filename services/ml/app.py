"""FastAPI ML anomaly & Markov sequence scoring service (PRD Section 9.7 & 14.11)."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import uvicorn

from models import ModelRegistry, score_session_with_bundle


class TrainRequest(BaseModel):
    project_id: str = Field(min_length=1)
    sessions: list[list[dict[str, Any]]]


class ScoreSessionRequest(BaseModel):
    project_id: str = Field(min_length=1)
    events: list[dict[str, Any]]


def build_health_payload(registry: ModelRegistry | None = None) -> dict[str, Any]:
    """Return service health status and loaded model metadata."""
    loaded = registry.loaded_projects() if registry else []
    return {
        "status": "ok",
        "service": "watchtower-ml",
        "models_loaded": len(loaded),
        "loaded_projects": loaded,
    }


def create_app(model_dir: str | Path | None = None) -> FastAPI:
    """Create configured FastAPI app with disk-persisted ModelRegistry."""
    resolved_dir = Path(
        model_dir
        or os.environ.get("MODEL_DIR", str(Path(tempfile.gettempdir()) / "watchtower-ml-models"))
    )
    registry = ModelRegistry(resolved_dir)

    app = FastAPI(title="Watchtower ML Service", version="0.1.0")
    app.state.registry = registry

    @app.get("/health")
    def health() -> dict[str, Any]:
        return build_health_payload(registry)

    @app.post("/train")
    def train(req: TrainRequest) -> dict[str, Any]:
        try:
            bundle = registry.train_and_save(req.project_id, req.sessions)
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        return {
            "status": "trained",
            "project_id": bundle.project_id,
            "sessions_trained": bundle.sessions_trained,
            "train_p99_surprise": round(bundle.markov.p99_surprise, 6),
        }

    @app.post("/score/session")
    def score_session(req: ScoreSessionRequest) -> dict[str, Any]:
        bundle = registry.get(req.project_id)
        if bundle is None or not req.events:
            return {
                "trained": bundle is not None,
                "anomaly_rank": 0.0,
                "sequence_surprise": 0.0,
                "p99_surprise": bundle.markov.p99_surprise if bundle else 0.0,
                "ml_anomaly_triggered": False,
                "sequence_surprise_triggered": False,
                "signals": [],
            }
        return score_session_with_bundle(bundle, req.events)

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
