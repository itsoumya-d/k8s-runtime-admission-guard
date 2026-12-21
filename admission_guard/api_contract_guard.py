"""Frontend-backend API contract, security, and scalability admission guard."""

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_WEIGHTS: Dict[str, int] = {"MEDIUM": 20, "HIGH": 40, "CRITICAL": 70}


class ApiContractError(RuntimeError):
    """Raised when an external schema loader or contract file fails."""


@dataclass(frozen=True)
class ContractFinding:
    rule_id: str
    severity: str
    message: str


@dataclass(frozen=True)
class ApiContractPolicy:
    max_p95_ms: float = 250.0
    max_payload_kb: float = 512.0
    require_auth_by_default: bool = True
    require_rate_limit: bool = True
    require_pagination_for_lists: bool = True


@dataclass
class ApiContractResult:
    allowed: bool
    risk_score: int
    endpoint: str
    findings: List[ContractFinding]
    summary: str


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _load_backend_fields(
    contract: Dict[str, Any],
    schema_loader: Optional[Callable[[], Dict[str, Any]]],
    spec_path: Optional[Path],
) -> Dict[str, str]:
    if schema_loader is not None:
        try:
            loaded = schema_loader()
        except Exception as exc:
            raise ApiContractError(f"schema loader failed: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ApiContractError("schema loader must return a dictionary")
        raw = loaded.get("backend_fields", loaded)
    elif spec_path is not None:
        try:
            parsed = json.loads(Path(spec_path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise ApiContractError(f"failed to read spec file: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ApiContractError(f"invalid spec JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ApiContractError("spec file must contain a JSON object")
        raw = parsed.get("backend_fields", parsed)
    else:
        raw = contract.get("backend_fields")

    if not isinstance(raw, dict):
        raise ValueError("backend_fields must be a JSON object mapping field -> type")
    return {str(k): str(v) for k, v in raw.items()}


def validate_api_contract(
    contract: Dict[str, Any],
    policy: Optional[ApiContractPolicy] = None,
    schema_loader: Optional[Callable[[], Dict[str, Any]]] = None,
    spec_path: Optional[Path] = None,
) -> ApiContractResult:
    """Validate frontend-to-backend schema compatibility, security, and latency budgets."""
    if not isinstance(contract, dict) or not contract:
        raise ValueError("contract must be a non-empty dictionary")

    cfg = policy or ApiContractPolicy()
    endpoint = str(contract.get("endpoint") or "").strip()
    if not endpoint:
        raise ValueError("endpoint must be a non-empty route path")

    fe_method = str(contract.get("frontend_method") or contract.get("method") or "").upper()
    be_method = str(contract.get("backend_method") or contract.get("method") or "").upper()
    if fe_method not in ALLOWED_METHODS or be_method not in ALLOWED_METHODS:
        raise ValueError(f"HTTP methods must be one of {sorted(ALLOWED_METHODS)}")

    frontend_fields = contract.get("frontend_fields")
    if not isinstance(frontend_fields, dict):
        raise ValueError("frontend_fields must be a dictionary")
    backend_fields = _load_backend_fields(contract, schema_loader, spec_path)

    p95_ms = contract.get("p95_latency_ms")
    payload_kb = contract.get("payload_kb", 64.0)
    if not _is_number(p95_ms) or float(p95_ms) < 0:
        raise ValueError("p95_latency_ms must be a non-negative number")
    if not _is_number(payload_kb) or float(payload_kb) < 0:
        raise ValueError("payload_kb must be a non-negative number")

    findings: List[ContractFinding] = []
    if not endpoint.startswith("/") or fe_method != be_method:
        findings.append(
            ContractFinding(
                "API-CTR-001",
                "HIGH",
                f"Route or method mismatch: {fe_method} {endpoint} vs backend {be_method}",
            )
        )

    for key, fe_type in frontend_fields.items():
        if key not in backend_fields:
            findings.append(ContractFinding("API-CTR-002", "HIGH", f"Missing backend field: {key}"))
        elif str(fe_type) != backend_fields[key]:
            findings.append(
                ContractFinding(
                    "API-CTR-002",
                    "HIGH",
                    f"Type mismatch on '{key}': frontend expects {fe_type}, backend returns {backend_fields[key]}",
                )
            )

    cors_origins = contract.get("cors_origins", [])
    if not isinstance(cors_origins, list):
        raise ValueError("cors_origins must be a list of origin strings")
    if "*" in cors_origins and bool(contract.get("allow_credentials")):
        findings.append(
            ContractFinding("API-SEC-001", "CRITICAL", "Wildcard CORS '*' cannot be combined with allow_credentials")
        )

    is_public = bool(contract.get("is_public", False))
    if cfg.require_auth_by_default and not is_public and not bool(contract.get("auth_required", False)):
        findings.append(ContractFinding("API-SEC-002", "HIGH", "Non-public endpoint lacks authentication enforcement"))

    rate_limit = contract.get("rate_limit_rps")
    if cfg.require_rate_limit and (not _is_number(rate_limit) or float(rate_limit) <= 0):
        findings.append(ContractFinding("API-SEC-002", "HIGH", "Missing positive rate_limit_rps for ingress protection"))

    if float(p95_ms) > cfg.max_p95_ms:
        findings.append(
            ContractFinding("API-PERF-001", "HIGH", f"p95 latency {p95_ms}ms exceeds {cfg.max_p95_ms}ms SLA")
        )
    if float(payload_kb) > cfg.max_payload_kb:
        findings.append(
            ContractFinding("API-PERF-001", "HIGH", f"payload {payload_kb}KB exceeds {cfg.max_payload_kb}KB cap")
        )
    if cfg.require_pagination_for_lists and bool(contract.get("is_list_endpoint")) and not bool(contract.get("paginated")):
        findings.append(ContractFinding("API-PERF-001", "HIGH", "List endpoint must enforce bounded pagination"))

    risk_score = min(100, sum(_WEIGHTS.get(f.severity, 20) for f in findings))
    allowed = len(findings) == 0
    summary = (
        f"Admitted {be_method} {endpoint} (0 violations)"
        if allowed
        else f"Rejected {be_method} {endpoint}: {len(findings)} violation(s) (risk {risk_score}/100)"
    )
    return ApiContractResult(
        allowed=allowed,
        risk_score=risk_score,
        endpoint=endpoint,
        findings=findings,
        summary=summary,
    )


def evaluate_api_contract_cases(
    cases: List[Dict[str, Any]],
    policy: Optional[ApiContractPolicy] = None,
) -> Dict[str, Any]:
    """Benchmark naive route-presence baseline against contract/security/latency admission guard."""
    if not cases:
        raise ValueError("cases must not be empty")
    baseline_correct = 0
    gated_correct = 0
    for idx, case in enumerate(cases, start=1):
        expected = bool(case["expected_allowed"])
        contract = case["contract"]
        naive_allowed = isinstance(contract.get("endpoint"), str) and contract["endpoint"].startswith("/")
        res = validate_api_contract(contract, policy=policy)
        if naive_allowed == expected:
            baseline_correct += 1
        if res.allowed == expected:
            gated_correct += 1
    total = len(cases)
    return {
        "total": total,
        "baseline_correct": baseline_correct,
        "baseline_accuracy": round(baseline_correct / total, 4),
        "gated_correct": gated_correct,
        "gated_accuracy": round(gated_correct / total, 4),
        "passed": gated_correct == total,
    }


if __name__ == "__main__":
    _base = {"frontend_fields": {"id": "string"}, "backend_fields": {"id": "string"}, "auth_required": True, "rate_limit_rps": 50, "p95_latency_ms": 90}
    sample_cases = [
        {"expected_allowed": True, "contract": {**_base, "endpoint": "/v1/orders", "method": "GET", "is_list_endpoint": True, "paginated": True}},
        {"expected_allowed": False, "contract": {**_base, "endpoint": "/v1/orders", "frontend_method": "POST", "backend_method": "GET"}},
        {"expected_allowed": False, "contract": {**_base, "endpoint": "/v1/profile", "method": "GET", "frontend_fields": {"bal": "int"}, "backend_fields": {"bal": "string"}}},
        {"expected_allowed": False, "contract": {**_base, "endpoint": "/v1/session", "method": "POST", "cors_origins": ["*"], "allow_credentials": True}},
        {"expected_allowed": False, "contract": {**_base, "endpoint": "/v1/feed", "method": "GET", "p95_latency_ms": 480, "is_list_endpoint": True, "paginated": False}},
        {"expected_allowed": True, "contract": {"endpoint": "/v1/health", "method": "GET", "frontend_fields": {"ok": "bool"}, "backend_fields": {"ok": "bool"}, "is_public": True, "rate_limit_rps": 200, "p95_latency_ms": 20}},
    ]
    print(json.dumps(evaluate_api_contract_cases(sample_cases), indent=2))
