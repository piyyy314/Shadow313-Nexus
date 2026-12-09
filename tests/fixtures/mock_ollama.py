"""Mock Ollama HTTP API for Docker host-gateway integration tests."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXPECTED_MODEL = "matarmohamad313/shadow313-nexus:latest"
RESPONSE_TEXT = "Mock Ollama generation successful"


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/tags":
            self._send_json(404, {"error": "not found"})
            return
        self._send_json(
            200,
            {"models": [{"name": EXPECTED_MODEL}]},
        )

    def do_POST(self):
        if self.path != "/api/chat":
            self._send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            request = json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid JSON"})
            return
        if request.get("model") != EXPECTED_MODEL:
            self._send_json(404, {"error": "configured model not found"})
            return
        self._send_json(
            200,
            {"message": {"content": RESPONSE_TEXT}},
        )

    def log_message(self, _format, *_args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 11434), Handler).serve_forever()
