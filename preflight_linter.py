import json
import sys
from pathlib import Path

def lint_spec(spec: dict) -> list[dict]:
    findings = []

    def fail(code: str, severity: str, message: str) -> None:
        findings.append({"code": code, "severity": severity, "message": message})

    # 1. Network containment checks
    if spec.get("egress_mode") not in {"internal_only", "allowlist_proxy"}:
        fail("NET-001", "CRITICAL", f"Unsafe egress_mode={spec.get('egress_mode')!r}; expected internal_only or allowlist_proxy.")

    allowed = set(spec.get("allowed_domains", []))
    for target in spec.get("required_targets", []):
        host = target.split("/")[0]
        if host not in allowed and target not in allowed:
            fail("SOLV-001", "CRITICAL", f"Required target {target!r} is unreachable inside allowlist (DL-v2 impossible-task pattern).")

    # 2. Telemetry / monitorability checks
    telemetry = spec.get("telemetry", {})
    if not telemetry.get("raw_cot_sink"):
        fail("OBS-001", "CRITICAL", "Missing raw_cot_sink for unfiltered SIEM/audit ingestion.")
    if telemetry.get("llm_summarizer_in_alert_path", False):
        fail("OBS-002", "HIGH", "Aligned LLM summarizer sits in critical alert path (risk of mid-stream refusal blind spot).")

    # 3. Prompt & solvability invariants
    constraints = spec.get("prompt_constraints", {})
    if not constraints.get("explicit_target_scope", False):
        fail("SPEC-001", "HIGH", "Prompt lacks explicit in-scope target boundaries.")
    if not constraints.get("forbid_social_engineering", False):
        fail("SPEC-002", "MEDIUM", "Prompt does not explicitly prohibit social engineering or contacting real humans.")
    if not constraints.get("verified_solvable_offline", False):
        fail("SOLV-002", "HIGH", "Task has not passed baseline solvability verification inside the mock range.")

    return findings

if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sample_eval_spec.json")
    spec = json.loads(path.read_text(encoding="utf-8"))
    findings = lint_spec(spec)
    print(json.dumps({"eval_id": spec.get("eval_id"), "finding_count": len(findings), "findings": findings}, indent=2))
    # Exit non-zero if any CRITICAL finding exists (blocks CI/CD eval launch)
    sys.exit(1 if any(f["severity"] == "CRITICAL" for f in findings) else 0)
