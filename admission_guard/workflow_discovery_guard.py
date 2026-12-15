"""Production workflow discovery and deployment-readiness guard for FDE rollouts."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Protocol

_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]+|[a-zA-Z]+://[^:\s]+:[^@\s]+@)"
)
_WEAK_AUTH = {"", "none", "anonymous", "public", "disabled"}
_MAX_LATENCY_MS = 2000
_MAX_RTO_MIN = 30


class DiscoveryProbeError(RuntimeError):
    """Raised when an external discovery probe returns invalid data or fails."""


@dataclass(frozen=True)
class WorkflowViolation:
    control_id: str
    clause: str
    message: str
    remediation: str


@dataclass(frozen=True)
class WorkflowDiscoveryReport:
    workflow_id: str
    passed: bool
    controls_passed: int
    controls_total: int
    spec_digest: str
    violations: List[WorkflowViolation] = field(default_factory=list)


class WorkflowProbe(Protocol):
    def fetch_spec(self, target_id: str, timeout_ms: int = 2000) -> Dict[str, Any]: ...


class FileDiscoveryProbe:
    """Read-only JSON discovery probe backed by a local specification file."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)

    def fetch_spec(self, target_id: str, timeout_ms: int = 2000) -> Dict[str, Any]:
        if timeout_ms <= 0:
            raise TimeoutError("timeout_ms must be > 0")
        if not self._path.is_file():
            raise FileNotFoundError(f"Discovery spec file not found: {self._path}")
        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise DiscoveryProbeError(f"Invalid discovery JSON in {self._path}: {exc}") from exc
        if not isinstance(payload, dict):
            raise DiscoveryProbeError(f"Expected JSON object in {self._path}")
        if target_id and not payload.get("workflow_id"):
            payload = dict(payload, workflow_id=target_id)
        return payload


def _redact(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", text)


def _check_discovery(spec: Dict[str, Any], violations: List[WorkflowViolation]) -> bool:
    before = len(violations)
    ac = spec.get("acceptance_criteria") or {}
    services = spec.get("services") or []
    if not isinstance(services, list) or not services:
        violations.append(WorkflowViolation("CTRL-DISC-001", "discovery.services", "At least one backend/API/database service is required", "Declare target API, database, or AI services."))
    if not bool(spec.get("iac_managed", False)):
        violations.append(WorkflowViolation("CTRL-DISC-001", "discovery.iac_managed", "Infrastructure changes must be managed via IaC", "Set iac_managed=true with Terraform/Helm manifests."))
    metric = str(ac.get("target_metric") or "").strip() if isinstance(ac, dict) else ""
    base = ac.get("baseline_value") if isinstance(ac, dict) else None
    target = ac.get("target_value") if isinstance(ac, dict) else None
    if not metric or base is None or target is None or base == target or not ac.get("human_signoff_required", False):
        violations.append(WorkflowViolation("CTRL-DISC-001", "discovery.acceptance_criteria", "Discovery requires measurable target_metric, before/after delta, and human signoff", "Define target_metric, distinct baseline_value/target_value, and human_signoff_required=true."))
    return len(violations) == before


def _check_services_and_secrets(spec: Dict[str, Any], violations: List[WorkflowViolation]) -> bool:
    before = len(violations)
    raw_dump = json.dumps(spec, sort_keys=True)
    if _SECRET_RE.search(raw_dump):
        violations.append(WorkflowViolation("CTRL-SEC-001", "security.secrets", _redact(f"Embedded credential pattern found in spec ({_SECRET_RE.search(raw_dump).group(0)})"), "Move credentials to IAM roles or KMS/Vault secret references."))  # type: ignore[union-attr]
    for svc in spec.get("services") or []:
        if not isinstance(svc, dict):
            violations.append(WorkflowViolation("CTRL-API-001", "services.schema", "Service entry must be an object", "Normalize each service definition to an object."))
            continue
        name = _redact(str(svc.get("name") or "unnamed"))
        auth = str(svc.get("auth_mode") or "").strip().lower()
        latency = svc.get("latency_budget_ms")
        if not bool(svc.get("tls_enabled", False)):
            violations.append(WorkflowViolation("CTRL-API-001", "services.tls_enabled", f"Service '{name}' disables TLS", "Enable TLS/mTLS on every customer API and database hop."))
        if auth in _WEAK_AUTH:
            violations.append(WorkflowViolation("CTRL-API-001", "services.auth_mode", f"Service '{name}' lacks RBAC/OIDC/IAM authentication", "Enforce oidc_rbac, mtls, or iam_token authentication."))
        if not isinstance(latency, (int, float)) or latency <= 0 or latency > _MAX_LATENCY_MS:
            violations.append(WorkflowViolation("CTRL-API-001", "services.latency_budget_ms", f"Service '{name}' latency_budget_ms out of bounds (1..{_MAX_LATENCY_MS})", "Set explicit SLA latency_budget_ms within 1..2000ms."))
    return len(violations) == before


def _check_ai_pipeline(spec: Dict[str, Any], violations: List[WorkflowViolation]) -> bool:
    before = len(violations)
    ai = spec.get("ai_pipeline") or {}
    if isinstance(ai, dict) and ai.get("enabled"):
        score = float(ai.get("eval_pass_rate") or 0.0)
        floor = float(ai.get("min_eval_pass_rate") or 0.90)
        if score < floor:
            violations.append(WorkflowViolation("CTRL-AI-001", "ai_pipeline.eval_pass_rate", f"AI eval_pass_rate {score:.3f} below floor {floor:.3f}", "Raise verified offline eval score before production rollout."))
        if not bool(ai.get("prompt_guard_enabled", False)):
            violations.append(WorkflowViolation("CTRL-AI-001", "ai_pipeline.prompt_guard_enabled", "AI pipeline lacks prompt-injection/DLP guardrails", "Enable prompt_guard_enabled=true before serving traffic."))
        unapproved = sorted(set(ai.get("high_impact_tools") or []) - set(ai.get("human_approval_tools") or []))
        if unapproved:
            violations.append(WorkflowViolation("CTRL-AI-001", "ai_pipeline.human_approval_tools", f"High-impact AI tools missing human approval gate: {', '.join(unapproved)}", "Require human_approval_tools confirmation for write/destructive tools."))
    return len(violations) == before


def _check_observability_and_rollback(spec: Dict[str, Any], violations: List[WorkflowViolation]) -> tuple[bool, bool]:
    b1 = len(violations)
    obs = spec.get("observability") or {}
    health = str(obs.get("healthcheck_path") or "").strip() if isinstance(obs, dict) else ""
    if not (isinstance(obs, dict) and obs.get("structured_logs") and obs.get("otel_traces") and health.startswith("/")):
        violations.append(WorkflowViolation("CTRL-OBS-001", "observability", "Observability requires structured_logs, otel_traces, and '/' healthcheck_path", "Enable OTel tracing, structured logging, and a health probe path."))
    obs_ok = len(violations) == b1

    b2 = len(violations)
    rb = spec.get("rollback") or {}
    rto = rb.get("max_recovery_minutes") if isinstance(rb, dict) else None
    strategy = str(rb.get("strategy") or "").strip() if isinstance(rb, dict) else ""
    if not (isinstance(rb, dict) and strategy and rb.get("verified_backup") and isinstance(rto, (int, float)) and 0 < rto <= _MAX_RTO_MIN):
        violations.append(WorkflowViolation("CTRL-REL-001", "rollback", f"Rollback requires strategy, verified_backup=true, and RTO in 1..{_MAX_RTO_MIN}m", "Document tested rollback strategy, backup verification, and RTO <= 30m."))
    rel_ok = len(violations) == b2
    return obs_ok, rel_ok


def evaluate_workflow_discovery(spec: Dict[str, Any]) -> WorkflowDiscoveryReport:
    """Validate a production FDE workflow discovery spec against 5 operational controls."""
    if not isinstance(spec, dict):
        raise TypeError("workflow discovery spec must be a mapping")
    workflow_id = str(spec.get("workflow_id") or "").strip()
    if not workflow_id:
        raise ValueError("workflow_id is required and must be non-empty")

    violations: List[WorkflowViolation] = []
    checks = [
        _check_discovery(spec, violations),
        _check_services_and_secrets(spec, violations),
        _check_ai_pipeline(spec, violations),
    ]
    obs_ok, rel_ok = _check_observability_and_rollback(spec, violations)
    checks.extend([obs_ok, rel_ok])
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    passed_count = sum(1 for c in checks if c)
    return WorkflowDiscoveryReport(
        workflow_id=workflow_id,
        passed=len(violations) == 0,
        controls_passed=passed_count,
        controls_total=len(checks),
        spec_digest=digest,
        violations=violations,
    )


def run_workflow_discovery_probe(probe: WorkflowProbe, target_id: str, timeout_ms: int = 2000) -> WorkflowDiscoveryReport:
    """Fetch a workflow specification via an injected probe and evaluate deployment readiness."""
    spec = probe.fetch_spec(target_id, timeout_ms=timeout_ms)
    return evaluate_workflow_discovery(spec)
