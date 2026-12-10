"""Unit tests for Watchtower FastAPI ML service /health endpoint."""

from __future__ import annotations

import tempfile
import unittest

from fastapi.testclient import TestClient

from app import build_health_payload, create_app
from models import ModelRegistry


class MlHealthTest(unittest.TestCase):
    def test_health_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            registry = ModelRegistry(tmpdir)
            payload = build_health_payload(registry)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(payload["service"], "watchtower-ml")
            self.assertEqual(payload["models_loaded"], 0)

    def test_health_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            app = create_app(model_dir=tmpdir)
            client = TestClient(app)
            resp = client.get("/health")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["status"], "ok")
            self.assertEqual(body["service"], "watchtower-ml")


if __name__ == "__main__":
    unittest.main()
