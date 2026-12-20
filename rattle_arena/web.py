"""Zero-dependency HTTP server for the rattle-arena interactive demo."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .contracts import lint_contract_text
from .receipts import verify_receipt
from .scenarios import list_scenarios, run_scenario

DOCS_INDEX = Path(__file__).resolve().parent.parent / "docs" / "index.html"


def _send_json(handler: BaseHTTPRequestHandler, status: int, data: Any) -> None:
    body = json.dumps(data).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def make_handler() -> type[BaseHTTPRequestHandler]:
    class ArenaHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                if not DOCS_INDEX.is_file():
                    _send_json(self, 404, {"error": "docs/index.html missing"})
                    return
                body = DOCS_INDEX.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/api/scenarios":
                _send_json(self, 200, {"scenarios": list_scenarios()})
                return
            if path == "/api/health":
                _send_json(self, 200, {"ok": True, "tool": "rattle-arena"})
                return
            _send_json(self, 404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(min(length, 131_072))
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except json.JSONDecodeError:
                _send_json(self, 400, {"error": "invalid JSON"})
                return

            if path == "/api/run":
                sid = str(body.get("scenario_id", "money-transfer"))
                mode = str(body.get("mode", "verified"))
                trials = max(20, min(2000, int(body.get("trials", 300))))
                try:
                    _send_json(self, 200, run_scenario(sid, mode=mode, trials=trials))
                except ValueError as exc:
                    _send_json(self, 400, {"error": str(exc)})
                return

            if path == "/api/lint":
                text = str(body.get("contract_text", ""))
                filename = str(body.get("filename", "contract.md"))
                _send_json(self, 200, lint_contract_text(text, filename=filename))
                return

            if path == "/api/receipt/verify":
                receipt = body.get("receipt")
                if not isinstance(receipt, dict):
                    _send_json(self, 400, {"error": "receipt object required"})
                    return
                _send_json(self, 200, verify_receipt(receipt, signing_key=str(body.get("signing_key", ""))))
                return

            _send_json(self, 404, {"error": "not found"})

    return ArenaHandler


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), make_handler())
    print(f"rattle-arena serving at http://{host}:{port}/ (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
