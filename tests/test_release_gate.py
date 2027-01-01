"""Tests for incremental change review and release gate."""

from __future__ import annotations

import pytest

from admission_guard import (
    ReleaseGateError,
    ReleaseGatePolicy,
    evaluate_release_increment,
    evaluate_release_increments,
)


def _healthy_increment(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "increment_id": "inc-api-v2",
        "p95_latency_ms": 140.0,
        "bundle_kb": 180.0,
        "a11y_violations": 0,
        "min_contrast_ratio": 4.8,
        "high_vulns": 0,
        "secrets_found": 0,
        "test_coverage_pct": 88.0,
        "code_review_approvals": 2,
        "rollback_ready": True,
    }
    base.update(overrides)
    return base


def test_normal_increment_passes_all_nine_checks() -> None:
    res = evaluate_release_increment(_healthy_increment())
    assert res.allowed is True
    assert res.checks_total == 9
    assert res.checks_passed == 9
    assert res.checks_failed == 0
    assert res.findings == ()
    assert len(res.decision_digest) == 16


def test_empty_manifest_and_empty_batch_rejected() -> None:
    with pytest.raises(ReleaseGateError):
        evaluate_release_increment({})
    with pytest.raises(ReleaseGateError):
        evaluate_release_increments([])


def test_malformed_types_and_out_of_range_coverage_rejected() -> None:
    with pytest.raises(ReleaseGateError):
        evaluate_release_increment(_healthy_increment(increment_id="   "))
    with pytest.raises(ReleaseGateError):
        evaluate_release_increment(_healthy_increment(test_coverage_pct=105.0))
    with pytest.raises(ReleaseGateError):
        evaluate_release_increment(_healthy_increment(a11y_violations=True))
    with pytest.raises(ReleaseGateError):
        evaluate_release_increment(_healthy_increment(rollback_ready="yes"))


def test_boundary_values_for_contrast_latency_and_security() -> None:
    exact = evaluate_release_increment(
        _healthy_increment(p95_latency_ms=200.0, bundle_kb=250.0, min_contrast_ratio=4.5, test_coverage_pct=80.0, code_review_approvals=1)
    )
    assert exact.allowed is True
    just_over = evaluate_release_increment(
        _healthy_increment(p95_latency_ms=200.1, min_contrast_ratio=4.49, high_vulns=1, secrets_found=1)
    )
    assert just_over.allowed is False
    ids = {f.rule_id for f in just_over.findings}
    assert {"PERF-LAT-001", "A11Y-CON-001", "SEC-VULN-001", "SEC-SEC-001"}.issubset(ids)


def test_evidence_loader_failure_raises_typed_error() -> None:
    def broken_loader(_inc_id: str) -> dict[str, object]:
        raise TimeoutError("metrics backend timed out")

    with pytest.raises(ReleaseGateError, match="metrics backend timed out"):
        evaluate_release_increment(_healthy_increment(), evidence_loader=broken_loader)

    with pytest.raises(ReleaseGateError, match="must return a dict"):
        evaluate_release_increment(_healthy_increment(), evidence_loader=lambda _id: "bad")  # type: ignore[arg-type,return-value]


def test_property_check_conservation_and_digest_determinism() -> None:
    inc = _healthy_increment(a11y_violations=2, rollback_ready=False)
    r1 = evaluate_release_increment(inc, ReleaseGatePolicy())
    r2 = evaluate_release_increment(inc, ReleaseGatePolicy())
    assert r1.checks_total == r1.checks_passed + r1.checks_failed
    assert r1.decision_digest == r2.decision_digest
    assert r1.allowed is False


def test_batch_blocks_failing_increments_while_allowing_healthy_ones() -> None:
    batch = [
        _healthy_increment(increment_id="inc-1"),
        _healthy_increment(increment_id="inc-2", high_vulns=1),
        _healthy_increment(increment_id="inc-3", a11y_violations=1),
        _healthy_increment(increment_id="inc-4", p95_latency_ms=420.0),
        _healthy_increment(increment_id="inc-5", code_review_approvals=0),
        _healthy_increment(increment_id="inc-6", rollback_ready=False),
    ]
    summary = evaluate_release_increments(batch)
    assert summary["total"] == 6
    assert summary["allowed"] == 1
    assert summary["blocked"] == 5
