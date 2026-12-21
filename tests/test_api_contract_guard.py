"""Tests for frontend-backend API contract, security, and scalability admission guard."""

import json
from pathlib import Path
import pytest

from admission_guard import (
    ApiContractError,
    ApiContractPolicy,
    evaluate_api_contract_cases,
    validate_api_contract,
)
from scripts.guard import main as guard_main


def _valid_contract() -> dict:
    return {
        "endpoint": "/v1/orders",
        "frontend_method": "GET",
        "backend_method": "GET",
        "frontend_fields": {"id": "string", "total_cents": "int"},
        "backend_fields": {"id": "string", "total_cents": "int", "currency": "string"},
        "cors_origins": ["https://app.example.com"],
        "allow_credentials": True,
        "auth_required": True,
        "rate_limit_rps": 100,
        "p95_latency_ms": 140.0,
        "payload_kb": 128.0,
        "is_list_endpoint": True,
        "paginated": True,
    }


def test_normal_aligned_contract_passes() -> None:
    result = validate_api_contract(_valid_contract())
    assert result.allowed is True and result.risk_score == 0 and result.findings == []


def test_empty_and_malformed_contract_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty dictionary"):
        validate_api_contract({})
    bad_method = _valid_contract()
    bad_method["frontend_method"] = "TRACE"
    with pytest.raises(ValueError, match="HTTP methods"):
        validate_api_contract(bad_method)
    bad_latency = _valid_contract()
    bad_latency["p95_latency_ms"] = True
    with pytest.raises(ValueError, match="p95_latency_ms"):
        validate_api_contract(bad_latency)


def test_boundary_p95_latency_and_cors_credentials() -> None:
    policy = ApiContractPolicy(max_p95_ms=250.0)
    at_limit = _valid_contract()
    at_limit["p95_latency_ms"] = 250.0
    assert validate_api_contract(at_limit, policy=policy).allowed is True

    over_limit = _valid_contract()
    over_limit["p95_latency_ms"] = 250.1
    over_res = validate_api_contract(over_limit, policy=policy)
    assert over_res.allowed is False
    assert any(f.rule_id == "API-PERF-001" for f in over_res.findings)

    wildcard_cors = _valid_contract()
    wildcard_cors["cors_origins"] = ["*"]
    wildcard_cors["allow_credentials"] = True
    cors_res = validate_api_contract(wildcard_cors)
    assert cors_res.allowed is False
    assert any(f.rule_id == "API-SEC-001" for f in cors_res.findings)


def test_frontend_backend_schema_mismatch_and_unbounded_list_denied() -> None:
    broken = _valid_contract()
    broken["frontend_fields"] = {"id": "string", "amount": "int", "missing_key": "string"}
    broken["backend_fields"] = {"id": "string", "amount": "string"}
    broken["paginated"] = False

    res = validate_api_contract(broken)
    assert res.allowed is False
    rules = [f.rule_id for f in res.findings]
    assert rules.count("API-CTR-002") == 2
    assert "API-PERF-001" in rules


def test_schema_loader_failure_and_missing_spec_raise_clear_error(tmp_path: Path) -> None:
    def failing_loader() -> dict:
        raise TimeoutError("schema registry timed out")

    with pytest.raises(ApiContractError, match="schema loader failed: schema registry timed out"):
        validate_api_contract(_valid_contract(), schema_loader=failing_loader)

    missing_file = tmp_path / "does_not_exist.json"
    with pytest.raises(ApiContractError, match="failed to read spec file"):
        validate_api_contract(_valid_contract(), spec_path=missing_file)


def test_monotonic_risk_property_on_adding_violations() -> None:
    base = _valid_contract()
    r0 = validate_api_contract(base)

    one_bad = _valid_contract()
    one_bad["auth_required"] = False
    r1 = validate_api_contract(one_bad)

    two_bad = dict(one_bad)
    two_bad["cors_origins"] = ["*"]
    two_bad["allow_credentials"] = True
    r2 = validate_api_contract(two_bad)

    assert r0.risk_score < r1.risk_score <= r2.risk_score
    assert r0.allowed is True and r1.allowed is False and r2.allowed is False


def test_eval_benchmark_and_cli_contract_command(tmp_path: Path) -> None:
    valid_path = tmp_path / "valid.json"
    invalid_path = tmp_path / "invalid.json"
    valid_path.write_text(json.dumps(_valid_contract()), encoding="utf-8")
    bad = _valid_contract()
    bad["rate_limit_rps"] = 0
    invalid_path.write_text(json.dumps(bad), encoding="utf-8")

    assert guard_main(["contract", "--file", str(valid_path)]) == 0
    assert guard_main(["contract", "--file", str(invalid_path)]) == 1

    cases = [
        {"expected_allowed": True, "contract": _valid_contract()},
        {"expected_allowed": False, "contract": bad},
    ]
    report = evaluate_api_contract_cases(cases)
    assert report["passed"] is True
    assert report["gated_accuracy"] == 1.0
    assert report["baseline_accuracy"] < report["gated_accuracy"]
