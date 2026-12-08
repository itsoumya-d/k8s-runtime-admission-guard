"""Rubric-driven verification, bounded mechanical repair, and JSONL ledger audit for AdmissionReview outputs."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_DEFAULT_RUBRIC_PATH = Path(__file__).with_name("rubric.json")


@dataclass(frozen=True)
class RubricCheck:
    id: str
    description: str
    weight: int
    mechanical: bool
    field: str


@dataclass(frozen=True)
class VerificationRubric:
    version: str
    threshold: int
    max_rounds: int
    checks: Tuple[RubricCheck, ...]


@dataclass(frozen=True)
class VerificationResult:
    score: int
    threshold: int
    passed: bool
    passed_checks: List[str]
    mechanical_failures: List[str]
    human_issues: List[str]


@dataclass(frozen=True)
class VerifyRepairReport:
    initial_verification: VerificationResult
    final_verification: VerificationResult
    final_output: Dict[str, Any]
    rounds_executed: int
    passed: bool
    actions_taken: List[str]
    human_issues: List[str]
    ledger_path: Optional[str]


@dataclass(frozen=True)
class VerifyRepairEvalSummary:
    total_cases: int
    verify_only_passed: int
    loop_passed: int


def load_rubric(rubric_path: Optional[Path] = None) -> VerificationRubric:
    """Load and validate a 0-100 scoring rubric from JSON data."""
    target = rubric_path or _DEFAULT_RUBRIC_PATH
    if not target.exists():
        raise ValueError(f"Rubric file not found: {target}")
    raw = json.loads(target.read_text(encoding="utf-8"))
    checks = tuple(
        RubricCheck(
            id=str(item["id"]),
            description=str(item["description"]),
            weight=int(item["weight"]),
            mechanical=bool(item["mechanical"]),
            field=str(item["field"]),
        )
        for item in raw.get("checks", [])
    )
    total_weight = sum(c.weight for c in checks)
    if total_weight != 100:
        raise ValueError(f"Rubric weights must sum to 100, got {total_weight}")
    return VerificationRubric(
        version=str(raw.get("version", "1.0")),
        threshold=int(raw.get("threshold", 90)),
        max_rounds=int(raw.get("max_rounds", 3)),
        checks=checks,
    )


def _evaluate_check(check_id: str, output: Dict[str, Any]) -> bool:
    resp = output.get("response") if isinstance(output.get("response"), dict) else {}
    status = resp.get("status") if isinstance(resp.get("status"), dict) else {}
    msg = status.get("message") if isinstance(status.get("message"), str) else ""
    code = status.get("code")
    allowed = resp.get("allowed")

    if check_id == "api_version_v1":
        return output.get("apiVersion") == "admission.k8s.io/v1"
    if check_id == "kind_admission_review":
        return output.get("kind") == "AdmissionReview"
    if check_id == "response_uid_format":
        uid = resp.get("uid")
        return isinstance(uid, str) and bool(uid.strip())
    if check_id == "status_code_range":
        return isinstance(code, int) and not isinstance(code, bool) and 200 <= code <= 599
    if check_id == "status_message_present":
        return bool(msg.strip())
    if check_id == "decision_integrity":
        if not isinstance(allowed, bool):
            return False
        low = msg.lower()
        if allowed is True and ("failed" in low or "rejected" in low):
            return False
        if allowed is False and "passed restricted security standards" in low:
            return False
        return True
    return False


def verify_admission_output(
    review_output: Dict[str, Any],
    rubric: Optional[VerificationRubric] = None,
) -> VerificationResult:
    """Score an AdmissionReview output dict from 0 to 100 against the data rubric."""
    if not isinstance(review_output, dict):
        raise ValueError("review_output must be a dict")
    active_rubric = rubric or load_rubric()
    score = 0
    passed_checks: List[str] = []
    mechanical_failures: List[str] = []
    human_issues: List[str] = []

    for check in active_rubric.checks:
        if _evaluate_check(check.id, review_output):
            score += check.weight
            passed_checks.append(check.id)
        elif check.mechanical:
            mechanical_failures.append(check.id)
        else:
            human_issues.append(f"{check.id}: {check.description}")

    return VerificationResult(
        score=score,
        threshold=active_rubric.threshold,
        passed=score >= active_rubric.threshold and not human_issues,
        passed_checks=passed_checks,
        mechanical_failures=mechanical_failures,
        human_issues=human_issues,
    )


def repair_admission_output(
    review_output: Dict[str, Any],
    verification: VerificationResult,
    fallback_uid: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Repair only mechanical schema/format/range defects on a deep copy; never guess semantics."""
    updated = copy.deepcopy(review_output)
    actions: List[str] = []
    resp = updated.setdefault("response", {})
    if not isinstance(resp, dict):
        resp = {}
        updated["response"] = resp
    status = resp.setdefault("status", {})
    if not isinstance(status, dict):
        status = {}
        resp["status"] = status

    for failure in verification.mechanical_failures:
        if failure == "api_version_v1":
            updated["apiVersion"] = "admission.k8s.io/v1"
            actions.append("set apiVersion='admission.k8s.io/v1'")
        elif failure == "kind_admission_review":
            updated["kind"] = "AdmissionReview"
            actions.append("set kind='AdmissionReview'")
        elif failure == "response_uid_format":
            uid_val = (fallback_uid or "").strip() or "repaired-uid"
            resp["uid"] = uid_val
            actions.append(f"set response.uid='{uid_val}'")
        elif failure == "status_code_range":
            allowed = resp.get("allowed")
            new_code = 200 if allowed is True else 403
            status["code"] = new_code
            actions.append(f"clamped response.status.code={new_code}")
        elif failure == "status_message_present":
            allowed = resp.get("allowed")
            new_msg = "Admission review completed" if allowed is not False else "Admission request denied"
            status["message"] = new_msg
            actions.append("populated response.status.message")
    return updated, actions


def _append_ledger_line(
    ledger_path: Path,
    round_num: int,
    before: VerificationResult,
    after: VerificationResult,
    actions: List[str],
) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "round": round_num,
        "score_before": before.score,
        "score_after": after.score,
        "passed": after.passed,
        "actions": actions,
        "human_issues": after.human_issues,
    }
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def run_verify_repair_loop(
    review_output: Dict[str, Any],
    ledger_path: Optional[Path] = None,
    rubric: Optional[VerificationRubric] = None,
    fallback_uid: Optional[str] = None,
    max_rounds: int = 3,
) -> VerifyRepairReport:
    """Verify output, mechanically repair up to max_rounds (<= 3), log JSONL ledger, escalate non-mechanical."""
    if max_rounds < 1 or max_rounds > 3:
        raise ValueError("max_rounds must be between 1 and 3")
    active_rubric = rubric or load_rubric()
    initial = verify_admission_output(review_output, active_rubric)
    current_output = copy.deepcopy(review_output)
    current_eval = initial
    all_actions: List[str] = []
    rounds_executed = 0

    while not current_eval.passed and rounds_executed < max_rounds and current_eval.mechanical_failures:
        before_eval = current_eval
        rounds_executed += 1
        repaired_output, actions = repair_admission_output(current_output, current_eval, fallback_uid=fallback_uid)
        if not actions:
            break
        current_output = repaired_output
        current_eval = verify_admission_output(current_output, active_rubric)
        all_actions.extend(actions)
        if ledger_path is not None:
            _append_ledger_line(ledger_path, rounds_executed, before_eval, current_eval, actions)

    return VerifyRepairReport(
        initial_verification=initial,
        final_verification=current_eval,
        final_output=current_output,
        rounds_executed=rounds_executed,
        passed=current_eval.passed,
        actions_taken=all_actions,
        human_issues=current_eval.human_issues,
        ledger_path=str(ledger_path) if ledger_path is not None else None,
    )


def run_verify_repair_eval(ledger_dir: Optional[Path] = None) -> VerifyRepairEvalSummary:
    """Measure verify-only vs verify-and-repair expected outcomes across 12 fixed AdmissionReview cases."""
    ok_base = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "response": {"uid": "eval-ok", "allowed": True, "status": {"code": 200, "message": "Pod passed Restricted security standards"}},
    }
    cases: List[Tuple[Dict[str, Any], bool]] = [
        (copy.deepcopy(ok_base), True),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "ok-2", "allowed": False, "status": {"code": 403, "message": "Denied"}}}, True),
        ({"apiVersion": "v1beta1", "kind": "AdmissionReview", "response": {"uid": "m-1", "allowed": True, "status": {"code": 200, "message": "Allowed"}}}, True),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "BadKind", "response": {"uid": "m-2", "allowed": True, "status": {"code": 200, "message": "Allowed"}}}, True),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "", "allowed": True, "status": {"code": 200, "message": "Allowed"}}}, True),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "m-4", "allowed": False, "status": {"code": 999, "message": "Denied"}}}, True),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "m-5", "allowed": True, "status": {"code": 200, "message": "   "}}}, True),
        ({"apiVersion": "v1alpha1", "kind": "Unknown", "response": {"uid": "", "allowed": True, "status": {"code": -1, "message": ""}}}, True),
        ({"kind": "Unknown", "response": {"uid": "m-7", "allowed": False, "status": {"code": 0, "message": ""}}}, True),
        ({"apiVersion": "v1", "kind": "AdmissionReview", "response": {"uid": "  ", "allowed": False, "status": {"code": 700, "message": "Blocked"}}}, True),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "h-1", "allowed": True, "status": {"code": 200, "message": "Pod security validation failed"}}}, False),
        ({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "h-2", "allowed": "unknown", "status": {"code": 200, "message": "Check"}}}, False),
    ]
    verify_only_ok = sum(1 for item, want in cases if verify_admission_output(item).passed == want)
    loop_ok = 0
    for idx, (item, want) in enumerate(cases):
        lp = (ledger_dir / f"eval_{idx}.jsonl") if ledger_dir is not None else None
        if run_verify_repair_loop(item, ledger_path=lp, fallback_uid=f"eval-uid-{idx}").passed == want:
            loop_ok += 1
    return VerifyRepairEvalSummary(total_cases=len(cases), verify_only_passed=verify_only_ok, loop_passed=loop_ok)
