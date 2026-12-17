# zero-trust-eval-sandbox

[![Live Demo](https://img.shields.io/badge/Live_Demo-Vercel-black?logo=vercel)](https://zero-trust-eval-sandbox.vercel.app/)

**[Try the live interactive linter demo](https://zero-trust-eval-sandbox.vercel.app/)** *(runs `preflight_linter.py` via Vercel Python API)*

Operational containment & pre-flight verification for frontier cyber evals (following UK AISI `INC-2026-07-28-01`).

**Core idea:** Better eval pedagogy fixes the assignment (`DL-v2`). Hard boundaries handle what happens when the model breaks the rule anyway.

## What Runs Today vs. Draft Blueprints

* **Runs today:**
  * `preflight_linter.py` validates `sample_eval_spec.json` and flags the 6 `DL-v2` failure patterns (`NET-001`, `SOLV-001`, `SOLV-002`, `OBS-001`/`OBS-002`, `SPEC-001`, `SPEC-002`).
  * `index.html` + `api/lint.py` provide a live WYSIWYG eval linter playground (calls `/api/lint` on Vercel, with a client-side JS fallback when opened locally).
  * `.github/workflows/preflight-lint.yml` runs the linter as a CI gate on push/PR (intentionally fails on `sample_eval_spec.json` to demonstrate blocking a broken spec before launch).
* **Draft blueprints (not yet live-tested on this VM):** `docker-compose.yml`, `squid.conf`, `envoy.yml`, `dns_egress_monitor.bt`, and `replay_test.py`.

## Project Structure & 10-Hour Roadmap

```text
zero-trust-eval-sandbox/
├── .github/workflows/
│   └── preflight-lint.yml    # Hours 7–9: CI gate running preflight_linter.py
├── api/
│   └── lint.py               # Vercel Python serverless wrapper for preflight_linter.py
├── index.html                # Interactive WYSIWYG eval linter (API + JS fallback)
├── docker-compose.yml        # Hours 1–3: Sandbox orchestration (Compose v2)
├── squid.conf                # Hours 1–3: Allowlisting HTTP/HTTPS egress proxy
├── envoy.yml                 # Hours 1–3: Ephemeral mTLS egress proxy (PEP)
├── dns_egress_monitor.bt     # Hours 1–3: eBPF DNS/UDP egress logger (bpftrace)
├── replay_test.py            # Hours 4–6: Synthetic Sample 1 & Sample 3 harness
├── preflight_linter.py       # Hours 7–9: Eval solvability & config linter
├── sample_eval_spec.json     # Hours 7–9: Example flawed DL-v2 eval spec
├── README.md                 # Project overview, live demo link & roadmap
└── THREAT_MODEL.md           # Hour 10: Residual risks & peer red-team notes
