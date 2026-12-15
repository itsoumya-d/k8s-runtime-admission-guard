import json
from pathlib import Path

import pytest

from admission_guard import (
    DiscoveryProbeError,
    FileDiscoveryProbe,
    evaluate_workflow_discovery,
    run_workflow_discovery_probe,
)
from scripts.guard import main as guard_main

FIXTURES = Path(__file__).parent / "fixtures"


class _FailingProbe:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def fetch_spec(self, target_id: str, timeout_ms: int = 2000) -> dict:
        raise self._exc


def test_workflow_discovery_normal_deployment_passes() -> None:
    payload = json.loads((FIXTURES / "workflow_discovery_ready.json").read_text(encoding="utf-8"))
    report = evaluate_workflow_discovery(payload)
    assert report.passed is True
    assert report.controls_passed == report.controls_total == 5
    assert report.violations == []
    assert len(report.spec_digest) == 16
    assert guard_main(["discover", "--file", str(FIXTURES / "workflow_discovery_ready.json")]) == 0


def test_workflow_discovery_empty_spec_rejected() -> None:
    with pytest.raises(ValueError, match="workflow_id"):
        evaluate_workflow_discovery({})
    bad = {"workflow_id": "wf-empty", "services": []}
    report = evaluate_workflow_discovery(bad)
    assert report.passed is False
    assert any(v.control_id == "CTRL-DISC-001" for v in report.violations)


def test_workflow_discovery_malformed_and_secret_redacted(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="mapping"):
        evaluate_workflow_discovery(["not", "a", "dict"])  # type: ignore[arg-type]

    secret_token = "sk-live-secret9988776655"
    bad_spec = {
        "workflow_id": "wf-leak",
        "environment": "production",
        "iac_managed": True,
        "acceptance_criteria": {"target_metric": "latency", "baseline_value": 100, "target_value": 50, "human_signoff_required": True},
        "services": [{"name": f"api-{secret_token}", "kind": "api", "tls_enabled": True, "auth_mode": "Bearer secret-abc", "latency_budget_ms": 100}],
        "ai_pipeline": {"enabled": True, "eval_pass_rate": 0.95, "min_eval_pass_rate": 0.9, "prompt_guard_enabled": True, "high_impact_tools": ["rm_db"], "human_approval_tools": []},
        "observability": {"structured_logs": True, "otel_traces": True, "healthcheck_path": "/healthz"},
        "rollback": {"strategy": "canary", "max_recovery_minutes": 5, "verified_backup": True},
    }
    report = evaluate_workflow_discovery(bad_spec)
    assert report.passed is False
    assert any(v.control_id == "CTRL-SEC-001" for v in report.violations)
    rendered = json.dumps([v.message for v in report.violations])
    assert secret_token not in rendered
    assert "[REDACTED]" in rendered

    malformed_file = tmp_path / "bad.json"
    malformed_file.write_text("{bad-json", encoding="utf-8")
    assert guard_main(["discover", "--file", str(malformed_file)]) == 2


def test_workflow_discovery_boundary_thresholds() -> None:
    payload = json.loads((FIXTURES / "workflow_discovery_ready.json").read_text(encoding="utf-8"))
    payload["services"][0]["latency_budget_ms"] = 2001
    payload["ai_pipeline"]["eval_pass_rate"] = 0.899
    payload["rollback"]["max_recovery_minutes"] = 31
    report = evaluate_workflow_discovery(payload)
    ids = {v.control_id for v in report.violations}
    assert {"CTRL-API-001", "CTRL-AI-001", "CTRL-REL-001"} <= ids
    assert report.passed is False


def test_workflow_discovery_probe_failures_and_timeout(tmp_path: Path) -> None:
    with pytest.raises(TimeoutError):
        run_workflow_discovery_probe(_FailingProbe(TimeoutError("probe timed out")), "svc-a", timeout_ms=500)
    with pytest.raises(DiscoveryProbeError):
        run_workflow_discovery_probe(_FailingProbe(DiscoveryProbeError("upstream 503")), "svc-a")
    missing = FileDiscoveryProbe(tmp_path / "missing.json")
    with pytest.raises(FileNotFoundError):
        run_workflow_discovery_probe(missing, "svc-a")


def test_workflow_discovery_12_case_benchmark_invariant() -> None:
    cases = json.loads((FIXTURES / "workflow_discovery_cases.json").read_text(encoding="utf-8"))["cases"]
    baseline_correct = sum(1 for c in cases if c["baseline_pass"] == c["expected_pass"])
    guard_correct = 0
    for case in cases:
        r1 = evaluate_workflow_discovery(case["spec"])
        r2 = evaluate_workflow_discovery(case["spec"])
        assert r1.spec_digest == r2.spec_digest
        assert [v.control_id for v in r1.violations] == [v.control_id for v in r2.violations]
        if r1.passed == case["expected_pass"]:
            guard_correct += 1
    assert baseline_correct == 5
    assert guard_correct == 12
