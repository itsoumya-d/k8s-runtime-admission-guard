"""Pipeline lineage, schema-drift, and batch reconciliation control guard."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple


TOTAL_CONTROLS = 5


class ConnectorError(RuntimeError):
    """Raised when an upstream ingestion source fails or times out."""


class SourceConnector(Protocol):
    """Pluggable connector interface for loading upstream batch contracts."""

    def fetch_batch(self, source_id: str, timeout_ms: int) -> Mapping[str, Any]:
        """Load raw batch metadata for reconciliation within timeout_ms."""


class FileBatchConnector:
    """Offline JSON-file connector for deterministic batch validation and CI."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def fetch_batch(self, source_id: str, timeout_ms: int) -> Mapping[str, Any]:
        if timeout_ms <= 0:
            raise TimeoutError(f"connector timed out for '{source_id}' after {timeout_ms}ms")
        if not self.path.is_file():
            raise FileNotFoundError(f"batch contract file not found: {self.path}")
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError(f"expected JSON object in {self.path}")
        payload.setdefault("source_system", source_id)
        return payload


@dataclass(frozen=True)
class LineageViolation:
    control_id: str
    clause: str
    message: str
    remediation: str


@dataclass(frozen=True)
class ReconciliationReport:
    batch_id: str
    passed: bool
    controls_passed: int
    controls_total: int
    lineage_digest: str
    violations: Tuple[LineageViolation, ...]


def _require_non_empty_str(payload: Mapping[str, Any], key: str) -> str:
    val = payload.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"'{key}' must be a non-empty string")
    return val.strip()


def _require_non_negative_int(payload: Mapping[str, Any], key: str) -> int:
    val = payload.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"'{key}' must be a non-negative integer")
    return val


def _validate_edges(edges: Any) -> List[Tuple[str, str]]:
    if not isinstance(edges, list) or not edges:
        raise ValueError("'lineage_edges' must be a non-empty list of [src, dst] pairs")
    parsed: List[Tuple[str, str]] = []
    for item in edges:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"malformed lineage edge {item!r}: expected [src, dst]")
        src, dst = item[0], item[1]
        if not isinstance(src, str) or not src.strip() or not isinstance(dst, str) or not dst.strip():
            raise ValueError(f"malformed lineage edge endpoints: {item!r}")
        parsed.append((src.strip(), dst.strip()))
    return parsed


def _is_reachable_acyclic(
    edges: Sequence[Tuple[str, str]],
    source: str,
    target: str,
) -> Tuple[bool, bool]:
    """Returns (target_reachable_from_source, has_cycle)."""
    adj: Dict[str, List[str]] = {}
    for src, dst in edges:
        adj.setdefault(src, []).append(dst)

    state: Dict[str, int] = {}
    has_cycle = False

    def dfs(node: str) -> None:
        nonlocal has_cycle
        state[node] = 1
        for nxt in adj.get(node, ()):
            st = state.get(nxt, 0)
            if st == 1:
                has_cycle = True
            elif st == 0:
                dfs(nxt)
        state[node] = 2

    for node in list(adj):
        if state.get(node, 0) == 0:
            dfs(node)

    seen = {source}
    stack = [source]
    while stack:
        cur = stack.pop()
        if cur == target:
            return True, has_cycle
        for nxt in adj.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return False, has_cycle


def _compute_lineage_digest(
    batch_id: str,
    source: str,
    target: str,
    edges: Sequence[Tuple[str, str]],
    expected_columns: Sequence[str],
) -> str:
    canonical = {
        "batch_id": batch_id,
        "source_system": source,
        "target_model": target,
        "edges": sorted(edges),
        "expected_columns": sorted(expected_columns),
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def reconcile_pipeline_batch(payload: Mapping[str, Any]) -> ReconciliationReport:
    """Validate lineage reachability, row/amount reconciliation, schema drift, and null rates."""
    if not isinstance(payload, Mapping):
        raise TypeError(f"payload must be a mapping, got {type(payload).__name__}")
    if not payload:
        raise ValueError("batch contract payload cannot be empty")

    batch_id = _require_non_empty_str(payload, "batch_id")
    source_system = _require_non_empty_str(payload, "source_system")
    target_model = _require_non_empty_str(payload, "target_model")
    edges = _validate_edges(payload.get("lineage_edges"))

    source_rows = _require_non_negative_int(payload, "source_rows")
    target_rows = _require_non_negative_int(payload, "target_rows")
    source_amount = _require_non_negative_int(payload, "source_amount_cents")
    target_amount = _require_non_negative_int(payload, "target_amount_cents")

    raw_expected = payload.get("expected_columns")
    raw_actual = payload.get("actual_columns")
    if not isinstance(raw_expected, list) or not raw_expected or not all(
        isinstance(c, str) and c.strip() for c in raw_expected
    ):
        raise ValueError("'expected_columns' must be a non-empty list of column names")
    if not isinstance(raw_actual, list) or not all(isinstance(c, str) and c.strip() for c in raw_actual):
        raise ValueError("'actual_columns' must be a list of column names")
    expected_cols = [c.strip() for c in raw_expected]
    actual_cols = {c.strip() for c in raw_actual}

    null_rate = payload.get("null_rate", 0.0)
    max_null_rate = payload.get("max_null_rate", 0.05)
    for label, val in (("null_rate", null_rate), ("max_null_rate", max_null_rate)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not (0.0 <= float(val) <= 1.0):
            raise ValueError(f"'{label}' must be within [0.0, 1.0]")

    violations: List[LineageViolation] = []
    reachable, has_cycle = _is_reachable_acyclic(edges, source_system, target_model)
    if has_cycle or not reachable:
        violations.append(
            LineageViolation(
                control_id="CTRL-LIN-001",
                clause="Lineage reachability & DAG acyclicity",
                message=f"target '{target_model}' unreachable from '{source_system}' or cycle detected",
                remediation="Repair lineage_edges so a directed acyclic path connects source to semantic target.",
            )
        )

    if source_rows != target_rows:
        violations.append(
            LineageViolation(
                control_id="CTRL-REC-ROW",
                clause="Source-to-target row reconciliation",
                message=f"row mismatch: source={source_rows}, target={target_rows}",
                remediation="Re-run deterministic ingestion batch or inspect dead-letter rows.",
            )
        )

    if source_amount != target_amount:
        violations.append(
            LineageViolation(
                control_id="CTRL-REC-AMT",
                clause="Source-to-target monetary reconciliation",
                message=f"amount_cents mismatch: source={source_amount}, target={target_amount}",
                remediation="Reconcile ledger sums across staging and semantic tables before BI publish.",
            )
        )

    missing_cols = sorted(set(expected_cols) - actual_cols)
    if missing_cols:
        violations.append(
            LineageViolation(
                control_id="CTRL-SCH-001",
                clause="Semantic schema contract integrity",
                message=f"missing required columns: {', '.join(missing_cols)}",
                remediation="Align upstream projection or schema migration before promoting dataset.",
            )
        )

    if float(null_rate) > float(max_null_rate):
        violations.append(
            LineageViolation(
                control_id="CTRL-QUA-001",
                clause="Null-rate quality ceiling",
                message=f"null_rate {float(null_rate):.4f} exceeds max_null_rate {float(max_null_rate):.4f}",
                remediation="Quarantine malformed source records and inspect upstream API/SQL extractor.",
            )
        )

    digest = _compute_lineage_digest(batch_id, source_system, target_model, edges, expected_cols)
    passed = len(violations) == 0
    controls_passed = TOTAL_CONTROLS - len(violations)
    return ReconciliationReport(
        batch_id=batch_id,
        passed=passed,
        controls_passed=controls_passed,
        controls_total=TOTAL_CONTROLS,
        lineage_digest=digest,
        violations=tuple(violations),
    )


def reconcile_from_connector(
    connector: SourceConnector,
    source_id: str,
    timeout_ms: int = 2000,
) -> ReconciliationReport:
    """Fetch a batch contract from SourceConnector and evaluate governance controls."""
    if not isinstance(source_id, str) or not source_id.strip():
        raise ValueError("source_id cannot be empty")
    try:
        payload = connector.fetch_batch(source_id.strip(), timeout_ms)
    except (TimeoutError, FileNotFoundError, ValueError):
        raise
    except Exception as exc:
        raise ConnectorError(f"upstream connector '{source_id}' failed: {exc}") from exc
    return reconcile_pipeline_batch(payload)
