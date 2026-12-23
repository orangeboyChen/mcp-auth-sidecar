from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json


class MCPFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        if (
            self.path != "/mcp"
            or self.headers.get("Authorization")
            or self.headers.get("Cookie")
            or self.headers.get("Forwarded")
            or self.headers.get("X-Forwarded-For")
            or self.headers.get("MCP-Protocol-Version") != "2026-07-28"
        ):
            self.send_error(400)
            return
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(raw)
        if request.get("method") != "tools/call":
            self.send_error(400)
            return
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": request["id"], "result": {"ok": True}}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Mcp-Session-Id", "smoke-session")
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 3000), MCPFixture).serve_forever()
