"""Standalone sandbox proof for services/ml."""

import json
import threading
import urllib.request

from app import create_server


def main() -> None:
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            print(f"ML sandbox /health -> {resp.status} {json.dumps(payload)}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
