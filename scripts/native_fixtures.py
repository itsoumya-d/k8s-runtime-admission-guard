"""Runs the original `reconcile_pipeline_batch` of this repo and writes fixtures/reconcilepipelinebatch.json.

The Go core in go/reconcilepipelinebatch must give the same answer for every case.
"""

import dataclasses
import enum
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from admission_guard.lineage_reconcile import reconcile_pipeline_batch  # noqa: E402

# Each case: ("short_name", [first argument, second argument, ...]).
CASES = [
    (
        "all_controls_pass",
        [
            {
                "batch_id": "b-001",
                "source_system": "erp",
                "target_model": "finance_mart",
                "lineage_edges": [["erp", "staging"], ["staging", "finance_mart"]],
                "source_rows": 1000,
                "target_rows": 1000,
                "source_amount_cents": 500000,
                "target_amount_cents": 500000,
                "expected_columns": ["id", "amount_cents", "updated_at"],
                "actual_columns": ["id", "amount_cents", "updated_at", "extra_col"],
                "null_rate": 0.01,
                "max_null_rate": 0.05,
            }
        ],
    ),
    (
        "row_count_mismatch",
        [
            {
                "batch_id": "b-002",
                "source_system": "crm",
                "target_model": "sales_mart",
                "lineage_edges": [["crm", "sales_mart"]],
                "source_rows": 250,
                "target_rows": 248,
                "source_amount_cents": 99000,
                "target_amount_cents": 99000,
                "expected_columns": ["account_id", "revenue_cents"],
                "actual_columns": ["account_id", "revenue_cents"],
            }
        ],
    ),
    (
        "amount_and_schema_drift",
        [
            {
                "batch_id": "b-003",
                "source_system": "billing",
                "target_model": "ledger_mart",
                "lineage_edges": [["billing", "raw"], ["raw", "ledger_mart"]],
                "source_rows": 100,
                "target_rows": 100,
                "source_amount_cents": 120050,
                "target_amount_cents": 120049,
                "expected_columns": ["txn_id", "currency", "amount_cents"],
                "actual_columns": ["txn_id"],
                "null_rate": 0.02,
                "max_null_rate": 0.05,
            }
        ],
    ),
    (
        "cycle_detected_in_lineage",
        [
            {
                "batch_id": "b-004",
                "source_system": "s1",
                "target_model": "m1",
                "lineage_edges": [["s1", "t1"], ["t1", "s1"], ["t1", "m1"]],
                "source_rows": 10,
                "target_rows": 10,
                "source_amount_cents": 100,
                "target_amount_cents": 100,
                "expected_columns": ["id"],
                "actual_columns": ["id"],
                "null_rate": 0.0,
                "max_null_rate": 0.05,
            }
        ],
    ),
    (
        "unreachable_target_and_high_null_rate",
        [
            {
                "batch_id": "b-005",
                "source_system": "src_a",
                "target_model": "dst_b",
                "lineage_edges": [["src_a", "mid"], ["other", "dst_b"]],
                "source_rows": 50,
                "target_rows": 50,
                "source_amount_cents": 5000,
                "target_amount_cents": 5000,
                "expected_columns": ["id", "status"],
                "actual_columns": ["id", "status"],
                "null_rate": 0.1234,
                "max_null_rate": 0.05,
            }
        ],
    ),
    (
        "all_five_controls_fail",
        [
            {
                "batch_id": "b-006",
                "source_system": "alpha",
                "target_model": "omega",
                "lineage_edges": [["alpha", "beta"]],
                "source_rows": 40,
                "target_rows": 35,
                "source_amount_cents": 4000,
                "target_amount_cents": 3500,
                "expected_columns": ["a", "b"],
                "actual_columns": [],
                "null_rate": 0.5,
                "max_null_rate": 0.1,
            }
        ],
    ),
    ("empty_payload", [{}]),
    (
        "zero_rows_amounts_and_null_rate",
        [
            {
                "batch_id": "b-zero",
                "source_system": "src",
                "target_model": "dst",
                "lineage_edges": [["src", "dst"]],
                "source_rows": 0,
                "target_rows": 0,
                "source_amount_cents": 0,
                "target_amount_cents": 0,
                "expected_columns": ["id"],
                "actual_columns": ["id"],
                "null_rate": 0.0,
                "max_null_rate": 0.0,
            }
        ],
    ),
    (
        "limit_exact_max_null_rate_boundary",
        [
            {
                "batch_id": "b-limit",
                "source_system": "src",
                "target_model": "dst",
                "lineage_edges": [["src", "dst"]],
                "source_rows": 999999999,
                "target_rows": 999999999,
                "source_amount_cents": 9007199254740991,
                "target_amount_cents": 9007199254740991,
                "expected_columns": ["col_a", "col_b"],
                "actual_columns": ["col_a", "col_b"],
                "null_rate": 1.0,
                "max_null_rate": 1.0,
            }
        ],
    ),
    (
        "negative_source_rows",
        [
            {
                "batch_id": "b-neg",
                "source_system": "src",
                "target_model": "dst",
                "lineage_edges": [["src", "dst"]],
                "source_rows": -1,
                "target_rows": 0,
                "source_amount_cents": 0,
                "target_amount_cents": 0,
                "expected_columns": ["id"],
                "actual_columns": ["id"],
            }
        ],
    ),
    (
        "unicode_identifiers_trimmed",
        [
            {
                "batch_id": "  batch-tāmaki-日本語  ",
                "source_system": "  src-λ  ",
                "target_model": "  mart-Ω  ",
                "lineage_edges": [[" src-λ ", " mart-Ω "]],
                "source_rows": 12,
                "target_rows": 12,
                "source_amount_cents": 1200,
                "target_amount_cents": 1200,
                "expected_columns": [" id ", " café "],
                "actual_columns": ["id", "café"],
                "null_rate": 0.0,
                "max_null_rate": 0.05,
            }
        ],
    ),
    (
        "duplicate_edges_and_columns",
        [
            {
                "batch_id": "b-dup",
                "source_system": "src",
                "target_model": "dst",
                "lineage_edges": [["src", "dst"], ["src", "dst"]],
                "source_rows": 5,
                "target_rows": 5,
                "source_amount_cents": 500,
                "target_amount_cents": 500,
                "expected_columns": ["id", "id", "name"],
                "actual_columns": ["id", "name", "name"],
                "null_rate": 0.01,
                "max_null_rate": 0.05,
            }
        ],
    ),
]


def call(args):
    """Calls the original function with the arguments of one case."""
    return reconcile_pipeline_batch(*args)


def plain(value):
    """Turns a result into plain JSON data."""
    if dataclasses.is_dataclass(value):
        return plain(dataclasses.asdict(value))
    if isinstance(value, enum.Enum):
        return plain(value.value)
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(plain(v) for v in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def main():
    cases = []
    for name, args in CASES:
        case = {"name": name, "args": plain(args)}
        try:
            case["expected"] = plain(call(args))
        except Exception as error:
            case["error"] = type(error).__name__
        cases.append(case)
    data = {"unit": "reconcilepipelinebatch", "source": "admission_guard/lineage_reconcile.py:reconcile_pipeline_batch", "cases": cases}
    out = ROOT / "fixtures" / "reconcilepipelinebatch.json"
    out.parent.mkdir(exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    out.write_text(text + "\n", encoding="utf-8")
    print(f"{len(cases)} cases written to fixtures/reconcilepipelinebatch.json")


if __name__ == "__main__":
    main()
