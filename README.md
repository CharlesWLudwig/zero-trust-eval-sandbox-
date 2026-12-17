# zero-trust-eval-sandbox

Operational Containment & Pre-flight Verification for Frontier Cyber Evals

## Project Structure & 10-Hour Roadmap

```text
zero-trust-eval-sandbox/
├── envoy.yml            # Hours 1–3: Ephemeral mTLS egress proxy (PEP)
├── dns_egress_monitor.bt # Hours 1–3: eBPF DNS/UDP egress logger (bpftrace)
├── replay_test.py        # Hours 4–6: Synthetic Sample 1 & Sample 3 harness
├── preflight_linter.py   # Hours 7–9: Eval solvability & config linter
├── sample_eval_spec.json # Hours 7–9: Example eval spec to test the linter
└── THREAT_MODEL.md       # Hour 10: Residual risks & peer red-team notes
