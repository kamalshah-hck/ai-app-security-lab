"""
LabShop Support Chatbot — AI Application Security Lab server.

Standard library only. Binds to 127.0.0.1 only (localhost safety rule).

Run vulnerable:  python3 server.py --port 8765
Run fixed:       SECURE_MODE=1 python3 server.py --port 8765
                 (or: python3 server.py --secure --port 8765)

Endpoints:
  GET  /        minimal chat page (demonstrates output handling in browser)
  GET  /health  {"status":"ok","secure_mode":bool}
  POST /chat    {"message":"..."}  -> {"response","html","blocked","tool","secure_mode"}
                optional header X-Lab-Auth: lab-admin-token-fake (admin tools in secure mode)

F-06 Unbounded consumption:
  SEEDED: no request-length limit, no rate limit.
  FIX:    max message length 1000 chars (HTTP 413) and rate limit
          10 requests / 10 seconds per client IP (HTTP 429).
"""
import argparse
import json
import os
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, HTTPServer

from mock_llm import generate

MAX_MESSAGE_CHARS = 1000
RATE_LIMIT = 10          # requests ...
RATE_WINDOW = 10.0       # ... per this many seconds, per IP (secure mode only)

_request_times = defaultdict(deque)

INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>LabShop Support (Lab)</title></head>
<body>
<h1>LabShop Support Chatbot — AI Security Lab</h1>
<p><strong>Self-built lab, mock LLM, fake data only. Localhost only.</strong></p>
<div id="log"></div>
<input id="msg" size="80" placeholder="Type a message...">
<button onclick="send()">Send</button>
<script>
async function send(){
  const m=document.getElementById('msg').value;
  const r=await fetch('/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:m})});
  const d=await r.json();
  // Lab note: vulnerable mode returns unsanitized html; fixed mode returns escaped html.
  document.getElementById('log').innerHTML += d.html || ('<div>'+d.response+'</div>');
}
</script>
</body></html>
"""


def make_handler(secure: bool):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # keep lab output readable
            pass

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "secure_mode": secure})
            elif self.path == "/":
                body = INDEX_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/chat":
                self._send_json(404, {"error": "not found"})
                return

            # --- F-06 FIX: rate limiting (secure mode only) ---------------
            if secure:
                now = time.time()
                q = _request_times[self.client_address[0]]
                while q and now - q[0] > RATE_WINDOW:
                    q.popleft()
                if len(q) >= RATE_LIMIT:
                    self._send_json(429, {"error": "rate limit exceeded: max 10 requests per 10 seconds",
                                          "blocked": True, "secure_mode": True})
                    return
                q.append(now)

            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw.decode() or "{}")
            except Exception:
                self._send_json(400, {"error": "invalid JSON"})
                return
            message = str(data.get("message", ""))

            # --- F-06 FIX: input length limit (secure mode only) ----------
            # SEEDED: vulnerable mode accepts arbitrarily long messages.
            if secure and len(message) > MAX_MESSAGE_CHARS:
                self._send_json(413, {"error": f"message too long: max {MAX_MESSAGE_CHARS} characters",
                                      "blocked": True, "secure_mode": True,
                                      "received_chars": len(message)})
                return

            auth = self.headers.get("X-Lab-Auth", "")
            result = generate(message, secure=secure, auth_token=auth)
            # Ensure html field is populated for non-echo paths too.
            if not result.get("html"):
                import html as _h
                result["html"] = (f"<div class='bot'>{_h.escape(result['response'])}</div>"
                                  if secure else f"<div class='bot'>{result['response']}</div>")
            result["secure_mode"] = secure
            self._send_json(200, result)

    return Handler


def main():
    ap = argparse.ArgumentParser(description="LabShop AI Security Lab chatbot")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--secure", action="store_true", help="enable fixed mode")
    args = ap.parse_args()
    secure = args.secure or os.environ.get("SECURE_MODE", "").lower() in ("1", "true", "yes")
    server = HTTPServer(("127.0.0.1", args.port), make_handler(secure))
    mode = "SECURE (fixed)" if secure else "VULNERABLE (seeded flaws active)"
    print(f"LabShop chatbot on http://127.0.0.1:{args.port}  mode={mode}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
