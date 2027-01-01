"""Incremental change review and release gate for performance, accessibility, security, and reliability."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable


class ReleaseGateError(ValueError):
    """Raised when a release increment manifest or evidence source is invalid or unreachable."""


@dataclass(frozen=True)
class ReleaseGatePolicy:
    max_p95_latency_ms: float = 200.0
    max_bundle_kb: float = 250.0
    max_a11y_violations: int = 0
    min_contrast_ratio: float = 4.5
    max_high_vulns: int = 0
    max_secrets_found: int = 0
    min_coverage_pct: float = 80.0
    min_approvals: int = 1
    require_rollback_ready: bool = True


@dataclass(frozen=True)
class GateFinding:
    rule_id: str
    category: str
    message: str


@dataclass(frozen=True)
class ReleaseGateResult:
    increment_id: str
    allowed: bool
    checks_total: int
    checks_passed: int
    checks_failed: int
    findings: tuple[GateFinding, ...]
    decision_digest: str


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _require_num(data: dict[str, Any], key: str, *, non_negative: bool = True) -> float:
    val = data.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ReleaseGateError(f"Field '{key}' must be a finite number.")
    fval = float(val)
    if fval != fval or fval in (float("inf"), float("-inf")):
        raise ReleaseGateError(f"Field '{key}' must be a finite number.")
    if non_negative and fval < 0:
        raise ReleaseGateError(f"Field '{key}' must be >= 0.")
    return fval


def _require_int(data: dict[str, Any], key: str) -> int:
    val = data.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ReleaseGateError(f"Field '{key}' must be a non-negative integer.")
    return val


def evaluate_release_increment(
    increment: dict[str, Any],
    policy: ReleaseGatePolicy | None = None,
    *,
    evidence_loader: Callable[[str], dict[str, Any]] | None = None,
) -> ReleaseGateResult:
    """Evaluates a single change increment across performance, a11y, security, reliability, and review gates."""
    if not isinstance(increment, dict) or not increment:
        raise ReleaseGateError("Increment manifest must be a non-empty dict.")
    inc_id = increment.get("increment_id")
    if not isinstance(inc_id, str) or not inc_id.strip():
        raise ReleaseGateError("Field 'increment_id' must be a non-empty string.")
    inc_id = inc_id.strip()

    merged = dict(increment)
    if evidence_loader is not None:
        try:
            extra = evidence_loader(inc_id)
        except Exception as exc:
            raise ReleaseGateError(f"Failed to load evidence for '{inc_id}': {exc}") from exc
        if not isinstance(extra, dict):
            raise ReleaseGateError(f"Evidence loader for '{inc_id}' must return a dict.")
        merged.update(extra)

    pol = policy or ReleaseGatePolicy()
    p95 = _require_num(merged, "p95_latency_ms")
    bundle_kb = _require_num(merged, "bundle_kb")
    a11y = _require_int(merged, "a11y_violations")
    contrast = _require_num(merged, "min_contrast_ratio")
    high_vulns = _require_int(merged, "high_vulns")
    secrets = _require_int(merged, "secrets_found")
    coverage = _require_num(merged, "test_coverage_pct")
    if coverage > 100.0:
        raise ReleaseGateError("Field 'test_coverage_pct' must be <= 100.")
    approvals = _require_int(merged, "code_review_approvals")
    rollback = merged.get("rollback_ready")
    if not isinstance(rollback, bool):
        raise ReleaseGateError("Field 'rollback_ready' must be a boolean.")

    checks: list[tuple[bool, GateFinding]] = [
        (p95 <= pol.max_p95_latency_ms, GateFinding("PERF-LAT-001", "performance", f"p95 {p95}ms > {pol.max_p95_latency_ms}ms")),
        (bundle_kb <= pol.max_bundle_kb, GateFinding("PERF-BND-001", "performance", f"bundle {bundle_kb}KB > {pol.max_bundle_kb}KB")),
        (a11y <= pol.max_a11y_violations, GateFinding("A11Y-VIO-001", "accessibility", f"a11y violations {a11y} > {pol.max_a11y_violations}")),
        (contrast >= pol.min_contrast_ratio, GateFinding("A11Y-CON-001", "accessibility", f"contrast {contrast} < {pol.min_contrast_ratio}")),
        (high_vulns <= pol.max_high_vulns, GateFinding("SEC-VULN-001", "security", f"high vulns {high_vulns} > {pol.max_high_vulns}")),
        (secrets <= pol.max_secrets_found, GateFinding("SEC-SEC-001", "security", f"secrets found {secrets} > {pol.max_secrets_found}")),
        (coverage >= pol.min_coverage_pct, GateFinding("REL-COV-001", "reliability", f"coverage {coverage}% < {pol.min_coverage_pct}%")),
        (approvals >= pol.min_approvals, GateFinding("REV-APP-001", "review", f"approvals {approvals} < {pol.min_approvals}")),
        ((not pol.require_rollback_ready) or rollback, GateFinding("REL-RBK-001", "reliability", "rollback_ready must be true")),
    ]

    findings = tuple(f for ok, f in checks if not ok)
    total = len(checks)
    failed = len(findings)
    passed = total - failed
    allowed = failed == 0
    digest = _digest(
        {
            "increment_id": inc_id,
            "allowed": allowed,
            "rules": [f.rule_id for f in findings],
            "checks_total": total,
        }
    )
    return ReleaseGateResult(
        increment_id=inc_id,
        allowed=allowed,
        checks_total=total,
        checks_passed=passed,
        checks_failed=failed,
        findings=findings,
        decision_digest=digest,
    )


def evaluate_release_increments(
    increments: list[dict[str, Any]],
    policy: ReleaseGatePolicy | None = None,
) -> dict[str, Any]:
    """Evaluates a batch of release increments and returns aggregate summary counts."""
    if not isinstance(increments, list) or not increments:
        raise ReleaseGateError("Increments must be a non-empty list.")
    results = [evaluate_release_increment(inc, policy) for inc in increments]
    allowed_count = sum(1 for r in results if r.allowed)
    return {
        "total": len(results),
        "allowed": allowed_count,
        "blocked": len(results) - allowed_count,
        "results": results,
    }
