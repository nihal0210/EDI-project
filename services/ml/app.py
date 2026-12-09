"""Placeholder ML health service for Phase 0 infrastructure verification."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from typing import Any


def build_health_payload() -> dict[str, Any]:
    """Return the service health status payload."""
    return {
        "status": "ok",
        "service": "watchtower-ml",
        "mode": "placeholder",
    }


class HealthHandler(BaseHTTPRequestHandler):
    """Minimal HTTP handler exposing GET /health."""

    def do_GET(self) -> None:
        if self.path == "/health":
            body = json.dumps(build_health_payload()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        # Suppress default stderr logging during tests
        return


def create_server(host: str = "0.0.0.0", port: int = 8000) -> HTTPServer:
    """Create the HTTPServer bound to host and port."""
    return HTTPServer((host, port), HealthHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    server = create_server(port=port)
    print(f"watchtower-ml placeholder listening on port {port}")
    server.serve_forever()
