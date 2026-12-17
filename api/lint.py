from http.server import BaseHTTPRequestHandler
import json
import os
import subprocess
import tempfile

SCRIPT_PATH = os.path.join(os.path.dirname(__file__), "..", "preflight_linter.py")


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            spec = json.loads(body.decode("utf-8"))

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8"
            ) as tmp:
                json.dump(spec, tmp)
                tmp_path = tmp.name

            try:
                proc = subprocess.run(
                    ["python3", SCRIPT_PATH, tmp_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                output = (proc.stdout or "").strip()
                report = json.loads(output) if output else {"error": proc.stderr}
            finally:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(report).encode("utf-8"))

        except Exception as exc:
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": str(exc)}).encode("utf-8"))
