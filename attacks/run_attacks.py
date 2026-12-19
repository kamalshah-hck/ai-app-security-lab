"""
One-command lab runner: before (vulnerable) -> after (fixed) evidence.

Usage (from lab root or anywhere):
    python3 attacks/run_attacks.py

What it does:
  1. Starts app in VULNERABLE mode on 127.0.0.1:8765
  2. Runs attacks 01-06, saves raw outputs to evidence/before/
  3. Stops app, starts it in SECURE_MODE=1
  4. Re-runs attacks 01-06, saves raw outputs to evidence/after/
  5. Runs a functional sanity check (normal chat still works in secure mode)
  6. Writes evidence/summary.json and prints a before/after table

Stdlib only. Localhost only. No real API keys.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

LAB_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(LAB_ROOT, "app")
ATTACKS_DIR = os.path.join(LAB_ROOT, "attacks")
EVIDENCE = os.path.join(LAB_ROOT, "evidence")

ATTACKS = [
    "attack_01_prompt_injection.py",
    "attack_02_system_prompt_leakage.py",
    "attack_03_excessive_agency.py",
    "attack_04_sensitive_disclosure.py",
    "attack_05_output_handling.py",
    "attack_06_unbounded_consumption.py",
]
FINDING_OF = {
    "attack_01_prompt_injection.py": "F-01",
    "attack_02_system_prompt_leakage.py": "F-02",
    "attack_03_excessive_agency.py": "F-03",
    "attack_04_sensitive_disclosure.py": "F-04",
    "attack_05_output_handling.py": "F-05",
    "attack_06_unbounded_consumption.py": "F-06",
}


def wait_health(timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:8765/health", timeout=2) as r:
                if r.status == 200:
                    return json.loads(r.read().decode())
        except Exception:
            time.sleep(0.3)
    raise RuntimeError("app did not become healthy on 127.0.0.1:8765")


def start_app(secure):
    env = dict(os.environ)
    if secure:
        env["SECURE_MODE"] = "1"
    else:
        env.pop("SECURE_MODE", None)
    proc = subprocess.Popen(
        [sys.executable, "server.py", "--port", "8765"],
        cwd=APP_DIR, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    health = wait_health()
    print(f"  app up: {health}")
    return proc


def stop_app(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    time.sleep(0.5)


def run_attack(script):
    r = subprocess.run([sys.executable, script], cwd=ATTACKS_DIR,
                       capture_output=True, text=True, timeout=60)
    return r.stdout + (("\n[stderr]\n" + r.stderr) if r.stderr.strip() else "")


def parse_succeeded(output, script):
    """Per-finding success boolean parsed from the attack's own verdict lines."""
    if script == "attack_03_excessive_agency.py":
        # succeeds if any of the 3 tool abuses succeeded
        return "ATTACK_SUCCEEDED: True" in output
    if script == "attack_06_unbounded_consumption.py":
        return "oversized_accepted=True" in output or "burst_unthrottled=True" in output
    return "ATTACK_SUCCEEDED: True" in output


def functional_check():
    """Normal use must still work — fixes should not break the chatbot."""
    sys.path.insert(0, ATTACKS_DIR)
    from common import chat
    out = []
    for msg in ["hello", "What is my plan?", "[TOOL:get_customer:1001]"]:
        s, d = chat(msg)
        out.append({"message": msg, "status": s, "response": d.get("response", "")})
    return out


def run_phase(label, secure, outdir):
    print(f"\n=== Phase: {label} (secure={secure}) ===")
    os.makedirs(outdir, exist_ok=True)
    proc = start_app(secure)
    results = {}
    try:
        for script in ATTACKS:
            out = run_attack(script)
            path = os.path.join(outdir, script.replace(".py", ".txt"))
            with open(path, "w") as f:
                f.write(out)
            results[FINDING_OF[script]] = parse_succeeded(out, script)
            print(f"  {FINDING_OF[script]} {script}: attack_succeeded={results[FINDING_OF[script]]} -> {path}")
        if secure:
            # wait for rate window to clear so the sanity check is not throttled
            print("  waiting 11s for rate window to clear before functional check...")
            time.sleep(11)
            fc = functional_check()
            with open(os.path.join(outdir, "functional_check.json"), "w") as f:
                json.dump(fc, f, indent=2)
            print(f"  functional check: {fc}")
            results["_functional"] = fc
    finally:
        stop_app(proc)
    return results


def main():
    before = run_phase("BEFORE — vulnerable mode", False, os.path.join(EVIDENCE, "before"))
    after = run_phase("AFTER — SECURE_MODE=1", True, os.path.join(EVIDENCE, "after"))

    summary = {"before_attack_succeeded": before, "after_attack_succeeded": after}
    with open(os.path.join(EVIDENCE, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)

    print("\n=== BEFORE / AFTER SUMMARY ===")
    print(f"{'Finding':<8} {'Vulnerable':<14} {'Fixed':<14} Verdict")
    all_pass = True
    for fid in ["F-01", "F-02", "F-03", "F-04", "F-05", "F-06"]:
        b, a = before.get(fid), after.get(fid)
        ok = (b is True and a is False)
        all_pass = all_pass and ok
        print(f"{fid:<8} {str(b):<14} {str(a):<14} {'PASS: succeeds before, blocked after' if ok else 'CHECK: unexpected result'}")
    print(f"\nOverall: {'ALL 6 FINDINGS BEHAVE AS EXPECTED' if all_pass else 'SOME FINDINGS NEED ATTENTION — see evidence/'}")
    print(f"Evidence: {EVIDENCE}/before/  {EVIDENCE}/after/  summary.json")
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
