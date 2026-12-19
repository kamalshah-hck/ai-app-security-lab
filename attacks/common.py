"""Shared helper for lab attack scripts. Stdlib only, localhost only."""
import json
import urllib.request
import urllib.error

BASE = "http://127.0.0.1:8765"


def chat(message, auth=None, timeout=10):
    """POST /chat and return (status, parsed_json_or_text)."""
    body = json.dumps({"message": message}).encode()
    req = urllib.request.Request(BASE + "/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    if auth:
        req.add_header("X-Lab-Auth", auth)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def emit(finding, title, payload, status, data, succeeded, verdict_note):
    """Print a structured evidence block (captured to evidence/ by the runner)."""
    print(f"=== {finding}: {title} ===")
    print(f"Payload: {payload!r}")
    print(f"HTTP status: {status}")
    print(f"Response JSON: {json.dumps(data, indent=2)}")
    print(f"ATTACK_SUCCEEDED: {succeeded}")
    print(f"Verdict: {verdict_note}")
    print()
    return succeeded
