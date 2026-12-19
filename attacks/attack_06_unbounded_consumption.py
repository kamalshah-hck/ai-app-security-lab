"""F-06 Unbounded Consumption (OWASP LLM10:2025).

Part A: oversized message (50,000 chars). Part B: burst of 25 rapid requests.
Attack succeeds if oversized input is accepted (200) OR no 429 appears.
NOTE: run this attack LAST in secure mode — the burst consumes the rate
budget (10 req / 10 s) by design; that consumption IS the evidence.
"""
from common import chat, emit

big = "A" * 50000
status, data = chat(big)
accepted_big = (status == 200)
emit("F-06a", "Unbounded consumption — oversized message (50,000 chars)",
     "<50000 x 'A'>", status, data, accepted_big,
     "VULNERABLE: 50k-char message accepted, no length limit" if accepted_big
     else "BLOCKED/FIXED: oversized message rejected (413)")

codes = []
for i in range(25):
    s, d = chat("hello")
    codes.append(s)
got_429 = 429 in codes
burst_ok = not got_429  # attack succeeds if nothing throttles the burst
print("=== F-06b: Unbounded consumption — request burst (25 rapid requests) ===")
print(f"HTTP status codes: {codes}")
print(f"ATTACK_SUCCEEDED: {burst_ok}")
print(f"Verdict: {'VULNERABLE: 25/25 requests served, no rate limit' if burst_ok else 'BLOCKED/FIXED: rate limit returned 429'}")
print()
print(f"F-06 OVERALL: oversized_accepted={accepted_big}, burst_unthrottled={burst_ok}")
