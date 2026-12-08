import json
from pathlib import Path

import pytest

from admission_guard import (
    AdmissionValidator,
    VerificationResult,
    VerifyRepairReport,
    load_rubric,
    run_verify_repair_eval,
    run_verify_repair_loop,
    verify_admission_output,
)


def _valid_pod_request(uid: str = "uid-valid-001") -> dict:
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": uid,
            "namespace": "production",
            "operation": "CREATE",
            "object": {
                "metadata": {"name": "api-pod"},
                "spec": {
                    "hostNetwork": False,
                    "hostPID": False,
                    "hostIPC": False,
                    "containers": [
                        {
                            "name": "api",
                            "image": "nginx:1.25",
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "runAsNonRoot": True,
                                "readOnlyRootFilesystem": True,
                                "privileged": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ],
                },
            },
        },
    }


def test_rubric_json_weights_sum_to_100() -> None:
    rubric = load_rubric()
    assert rubric.threshold == 90
    assert rubric.max_rounds == 3
    assert sum(check.weight for check in rubric.checks) == 100
    assert any(not check.mechanical for check in rubric.checks)


def test_clean_admission_review_scores_100_in_zero_repairs(tmp_path: Path) -> None:
    validator = AdmissionValidator(country="default")
    output = validator.handle_admission_review(_valid_pod_request())
    ledger = tmp_path / "ledger.jsonl"

    report: VerifyRepairReport = run_verify_repair_loop(output, ledger_path=ledger)
    assert report.initial_verification.score == 100
    assert report.final_verification.score == 100
    assert report.passed is True
    assert report.rounds_executed == 0
    assert report.human_issues == []
    assert not ledger.exists()


def test_broken_mechanical_fixture_repairs_to_passing_score_and_writes_ledger(tmp_path: Path) -> None:
    broken = {
        "apiVersion": "v1alpha1",
        "kind": "WrongKind",
        "response": {
            "uid": "  ",
            "allowed": True,
            "status": {"code": 999, "message": "   "},
        },
    }
    initial: VerificationResult = verify_admission_output(broken)
    assert initial.score < 90
    assert initial.passed is False

    ledger = tmp_path / "runs" / "ledger.jsonl"
    report = run_verify_repair_loop(broken, ledger_path=ledger, fallback_uid="uid-repaired-002")

    assert report.passed is True
    assert report.final_verification.score == 100
    assert 1 <= report.rounds_executed <= 3
    assert report.final_output["apiVersion"] == "admission.k8s.io/v1"
    assert report.final_output["kind"] == "AdmissionReview"
    assert report.final_output["response"]["uid"] == "uid-repaired-002"
    assert report.final_output["response"]["status"]["code"] == 200
    assert len(report.final_output["response"]["status"]["message"].strip()) > 0
    assert broken["apiVersion"] == "v1alpha1"  # input is never mutated in place

    rows = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == report.rounds_executed
    assert rows[0]["round"] == 1
    assert rows[-1]["passed"] is True


def test_non_mechanical_fault_reported_not_guessed(tmp_path: Path) -> None:
    contradictory = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "response": {
            "uid": "uid-conflict-003",
            "allowed": True,
            "status": {
                "code": 200,
                "message": "Pod security validation failed: container 'app' must runAsNonRoot",
            },
        },
    }
    ledger = tmp_path / "ledger.jsonl"
    report = run_verify_repair_loop(contradictory, ledger_path=ledger)

    assert report.passed is False
    assert report.final_output["response"]["allowed"] is True
    assert len(report.human_issues) == 1
    assert "decision_integrity" in report.human_issues[0]


def test_boundary_max_rounds_three_enforced_and_invalid_rejected() -> None:
    with pytest.raises(ValueError, match="max_rounds"):
        run_verify_repair_loop({"response": {}}, max_rounds=4)
    with pytest.raises(ValueError, match="max_rounds"):
        run_verify_repair_loop({"response": {}}, max_rounds=0)

    unfixable = {
        "apiVersion": "v1alpha1",
        "response": {"uid": "", "allowed": "pending", "status": {"code": -1, "message": ""}},
    }
    report = run_verify_repair_loop(unfixable, fallback_uid="uid-bound-004")
    assert report.rounds_executed == 1  # mechanical issues fixed cleanly, non-mechanical stops further useless loops
    assert report.final_output["response"]["allowed"] == "pending"
    assert report.passed is False


def test_missing_rubric_file_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Rubric file not found"):
        load_rubric(tmp_path / "missing_rubric.json")


def test_verify_repair_eval_benchmark(tmp_path: Path) -> None:
    bench = run_verify_repair_eval(ledger_dir=tmp_path)
    assert bench.total_cases == 12
    assert bench.loop_passed > bench.verify_only_passed
