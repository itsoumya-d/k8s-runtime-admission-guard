"""Tests for pipeline lineage, schema drift, and batch reconciliation guard."""

from pathlib import Path
import pytest

from admission_guard import (
    ConnectorError,
    FileBatchConnector,
    reconcile_from_connector,
    reconcile_pipeline_batch,
)


def _sample_batch() -> dict:
    return {
        "batch_id": "batch-001",
        "source_system": "orders_db",
        "target_model": "semantic_revenue_mart",
        "lineage_edges": [
            ["orders_db", "bronze_orders"],
            ["bronze_orders", "silver_orders"],
            ["silver_orders", "semantic_revenue_mart"],
        ],
        "source_rows": 500,
        "target_rows": 500,
        "source_amount_cents": 250_000,
        "target_amount_cents": 250_000,
        "expected_columns": ["order_id", "amount_cents", "created_at"],
        "actual_columns": ["order_id", "amount_cents", "created_at"],
        "null_rate": 0.01,
        "max_null_rate": 0.05,
    }


def test_normal_lakehouse_batch_reconciliation_passes() -> None:
    report = reconcile_pipeline_batch(_sample_batch())
    assert report.passed is True
    assert report.controls_passed == 5
    assert report.controls_total == 5
    assert len(report.lineage_digest) == 16
    assert report.violations == ()


def test_empty_source_target_or_lineage_rejected() -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        reconcile_pipeline_batch({})

    bad = _sample_batch()
    bad["source_system"] = "   "
    with pytest.raises(ValueError, match="source_system"):
        reconcile_pipeline_batch(bad)

    bad_edges = _sample_batch()
    bad_edges["lineage_edges"] = []
    with pytest.raises(ValueError, match="lineage_edges"):
        reconcile_pipeline_batch(bad_edges)


def test_malformed_schema_or_negative_rows_rejected() -> None:
    bad_edge = _sample_batch()
    bad_edge["lineage_edges"] = [["only_one_node"]]
    with pytest.raises(ValueError, match="malformed lineage edge"):
        reconcile_pipeline_batch(bad_edge)

    neg_rows = _sample_batch()
    neg_rows["target_rows"] = -5
    with pytest.raises(ValueError, match="target_rows"):
        reconcile_pipeline_batch(neg_rows)

    with pytest.raises(TypeError, match="mapping"):
        reconcile_pipeline_batch(["not", "a", "dict"])  # type: ignore[arg-type]


def test_boundary_null_rate_and_row_reconciliation() -> None:
    at_limit = _sample_batch()
    at_limit["null_rate"] = 0.05
    at_limit["max_null_rate"] = 0.05
    assert reconcile_pipeline_batch(at_limit).passed is True

    just_over = _sample_batch()
    just_over["null_rate"] = 0.0501
    just_over["max_null_rate"] = 0.05
    rep = reconcile_pipeline_batch(just_over)
    assert rep.passed is False
    assert [v.control_id for v in rep.violations] == ["CTRL-QUA-001"]

    row_off_by_one = _sample_batch()
    row_off_by_one["target_rows"] = 499
    rep_row = reconcile_pipeline_batch(row_off_by_one)
    assert rep_row.passed is False
    assert [v.control_id for v in rep_row.violations] == ["CTRL-REC-ROW"]


def test_failing_connector_timeout_and_missing_file_raise_clear_errors() -> None:
    class BrokenSdkConnector:
        def fetch_batch(self, source_id: str, timeout_ms: int):
            raise ConnectionError("upstream gateway 503")

    missing = FileBatchConnector(Path("tests/fixtures/does_not_exist.json"))
    with pytest.raises(FileNotFoundError, match="does_not_exist.json"):
        reconcile_from_connector(missing, "booking_api", timeout_ms=1000)

    fixture_conn = FileBatchConnector(Path("tests/fixtures/lineage_batch.json"))
    with pytest.raises(TimeoutError, match="timed out"):
        reconcile_from_connector(fixture_conn, "booking_api", timeout_ms=0)

    with pytest.raises(ConnectorError, match="upstream connector"):
        reconcile_from_connector(BrokenSdkConnector(), "booking_api", timeout_ms=1000)


def test_property_lineage_digest_order_invariant_and_monotonic_controls() -> None:
    a = _sample_batch()
    b = _sample_batch()
    b["lineage_edges"] = list(reversed(b["lineage_edges"]))
    b["expected_columns"] = list(reversed(b["expected_columns"]))

    rep_a = reconcile_pipeline_batch(a)
    rep_b = reconcile_pipeline_batch(b)
    assert rep_a.lineage_digest == rep_b.lineage_digest

    degraded = _sample_batch()
    degraded["actual_columns"] = ["order_id"]
    degraded["target_amount_cents"] = 249_900
    rep_deg = reconcile_pipeline_batch(degraded)
    assert rep_deg.controls_passed < rep_a.controls_passed


def test_before_after_governance_controls_measurement() -> None:
    broken = _sample_batch()
    broken["lineage_edges"] = [["orders_db", "bronze_orders"]]
    broken["target_rows"] = 490
    broken["target_amount_cents"] = 240_000
    broken["actual_columns"] = ["order_id"]
    broken["null_rate"] = 0.12
    before = reconcile_pipeline_batch(broken)
    assert before.controls_passed == 0
    assert not before.passed

    fixture = FileBatchConnector(Path("tests/fixtures/lineage_batch.json"))
    after = reconcile_from_connector(fixture, "booking_api", timeout_ms=1000)
    assert after.controls_passed == 5
    assert after.passed is True
