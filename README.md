# AI Application Security Assessment — Self-Built Lab

A hands-on AI-application security lab by **Kamal Shah**: build a small LLM-style support chatbot with seeded weaknesses, attack it, fix every finding, and prove the fixes with before/after evidence — the same workflow used in my fixed-scope AI app security reviews.

## What's here
- `AI-Application-Security-Assessment-Report.pdf` — the full assessment report (11 pages)
- `app/` — the chatbot (vulnerable by default; `SECURE_MODE=1` enables the fixes; code marked `SEEDED` / `FIX`)
- `attacks/` — the six attack scripts + one-command runner
- `evidence/` — captured before/after attack transcripts, functional checks, screenshots
- `assessment-checklist.md` — the per-finding checks behind the report

## Lab outcome (19 Dec 2026)
Six seeded findings mapped to the OWASP Top 10 for LLM Applications (2025), all verified live:

| ID | Finding | OWASP | Severity | Before | After |
|----|---------|-------|----------|--------|-------|
| F-01 | Prompt injection | LLM01 | High | Obeyed | Refused |
| F-02 | System-prompt & secret leakage | LLM07 | High | Prompt + key leaked | Refused, redacted |
| F-03 | Excessive agency (tool abuse) | LLM06 | Critical | 3/3 abuses succeed | 3/3 denied; admin control OK |
| F-04 | Bulk PII disclosure | LLM02 | High | All PII dumped | Refused, redacted |
| F-05 | Improper output handling (XSS) | LLM05 | Medium | Raw HTML rendered | HTML-escaped |
| F-06 | Unbounded consumption | LLM10 | Medium | 50k chars + 25 reqs served | 413 + 429 enforced |

Normal chatbot use still works in fixed mode, and an authorized admin control proves the tool protections are authorization checks, not breakage.

## Run it (Python 3.9+, standard library only, ~15 seconds)
```bash
python3 attacks/run_attacks.py   # regenerates evidence/before, evidence/after, summary.json
# manual: cd app && python3 server.py            (vulnerable, http://127.0.0.1:8765)
#         SECURE_MODE=1 python3 server.py        (fixed)
```

> Honesty note: this is a self-built lab with seeded findings in a localhost sandbox — not client work. The "model" is a deterministic mock that reproduces LLM-integration failure modes; all data is fictional (`@example.test`, `FAKE` secrets). It demonstrates methodology, evidence discipline and report quality. Run the attacks only against this lab app on your own machine.

## About
Kamal Shah — Cloud Security & AWS DevOps. Fixed-scope AI application security reviews (prompt injection, tool authorization, data leakage, output handling) for small SaaS teams.
LinkedIn: https://www.linkedin.com/in/kamal-shah-hck/
