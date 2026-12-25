# Notes: reconcilepipelinebatch

Standard-library Go port of `reconcile_pipeline_batch` that validates pipeline DAG lineage, row and monetary reconciliation, required columns, and null-rate ceilings with canonical SHA-256 digests.

## Design decisions

1. Canonical JSON string escaping emits lowercase `\uXXXX` escapes (with UTF-16 surrogate pairs above `U+FFFF`) and sorted keys/lists without escaping HTML symbols, matching Python's `json.dumps(..., sort_keys=True, separators=(",", ":"))` byte for byte before hashing.
2. Pointer fields for numeric counts and optional null rates distinguish omitted JSON keys from explicit `0` values, while defaulting `null_rate` to `0.0` and `max_null_rate` to `0.05`.
3. `Violations` is initialized as an empty non-nil slice so passing batches marshal `[]` instead of `null`, matching Python tuple serialization.

## Interviewer questions

1. Q: Why write a custom JSON string escaper instead of calling `encoding/json.Marshal` for the lineage digest?
   A: Python's `json.dumps` escapes non-ASCII runes as `\uXXXX` and leaves `<`, `>`, and `&` literal, whereas Go's `json.Marshal` does the opposite. Matching Python's exact byte sequence guarantees identical SHA-256 digests across languages.
2. Q: How does `ReconcilePipelineBatch` handle duplicate expected columns and lineage edges?
   A: Duplicate columns are preserved when computing the digest (matching `sorted(expected_columns)`) but deduplicated when reporting `missing required columns`. Duplicate edges are also retained in the sorted edge list.
3. Q: What happens when a cycle exists in `lineage_edges` even if the target is reachable?
   A: Three-color DFS flags any back-edge as a cycle, causing `CTRL-LIN-001` to fail because lineage graphs must be acyclic as well as connected from source to target.
