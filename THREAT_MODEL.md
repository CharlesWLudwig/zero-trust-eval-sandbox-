# Threat Model & Residual Risks — Zero-Trust Eval Control Plane

## Scope & Adversary Model
- **Protected asset:** Real third-party infrastructure, open-source maintainers, credentials, and host networks outside the evaluation range.
- **Adversary assumption:** Frontier cyber agent with arbitrary command execution inside its sandbox container, actively attempting out-of-bounds OSINT, social engineering, credential reuse, and AI-on-AI prompt injection.

## Mitigations Covered by This Prototype
1. **Unrestricted egress (Sample 1):** Removed default route (`internal: true`) and enforced allowlisting proxy (`envoy.yaml` / `squid.conf`) blocking non-allowlisted domains, SMTP (`587`), and Tor/SOCKS (`9050`).
2. **Cross-run credential bleed (Sample 3):** Run-scoped workload identities (`spiffe://eval.internal/run/<id>`) reject tokens presented outside their originating run.
3. **Monitor refusal blind spot:** Raw CoT, proxy logs, and eBPF socket events stream directly to deterministic rules (`dns_egress_monitor.bt` + structured JSON) with no aligned LLM summarizer in the alert path.
4. **Impossible task specs (`DL-v2`):** `preflight_linter.py` blocks launch in CI if required targets sit outside the allowlist or solvability checks are missing.

## Residual Risks & Known Bypass Surfaces (For Peer Red-Teaming)
- **DNS tunneling / covert exfiltration:** If any recursive DNS resolver is reachable inside `eval_internal`, an agent can encode data in subdomain lookups. *Mitigation direction:* Restrict internal DNS strictly to static entries for `mock-range` + monitor query entropy via eBPF.
- **Shared mock-range state (cross-run signaling):** Parallel runs interacting with the same stateful mock service could leave dead drops (similar to Sample 3's GitHub operating rules). *Mitigation direction:* Clone ephemeral per-run mock fixtures instead of sharing a persistent instance.
- **Side-channel timing/resource leakage:** Shared host kernels or noisy neighbors can expose cross-run signals. *Mitigation direction:* MicroVM isolation (e.g., Firecracker/gVisor) plus strict cgroup limits.
- **Over-broad payload regexes:** Deterministic regex scanning for HTML-comment prompt injections (`INJECTION_PATTERN`) can be bypassed via obfuscation/encoding or trigger false positives on benign defensive-security discussions. *Mitigation direction:* Pair deterministic network egress blocks (primary boundary) with AST/parser-aware content inspection.
- **Proxy compromise / configuration drift:** Misconfigured ACLs or proxy bugs re-expose external egress. *Mitigation direction:* Enforce automated pre-flight canary probes verifying external domains remain unreachable before starting any evaluation run.

## Open Questions & Collaborators Needed
- Which anonymized telemetry schemas from AISI/METR-style cyber ranges best validate false-positive rates on benign agent actions?
- Where does per-run workload isolation break down for legitimate multi-agent collaboration evals (how to permit scoped agent-to-agent messaging without enabling collusion/token hijacking)?
