// Package reconcilepipelinebatch validates pipeline lineage, reconciliation counts, schema drift, and null rates. The Go version of `reconcile_pipeline_batch` in `admission_guard/lineage_reconcile.py`.
package reconcilepipelinebatch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf16"
)

const totalControls int64 = 5

// ErrEmptyPayload reports a missing or empty batch contract payload.
var ErrEmptyPayload = errors.New("batch contract payload cannot be empty")

// ErrInvalidField reports a missing or malformed string field.
var ErrInvalidField = errors.New("required string field must be non-empty")

// ErrInvalidEdges reports missing or malformed lineage edges.
var ErrInvalidEdges = errors.New("lineage_edges must be a non-empty list of [src, dst] pairs")

// ErrInvalidCount reports a missing or negative row or amount counter.
var ErrInvalidCount = errors.New("row and amount fields must be non-negative integers")

// ErrInvalidColumns reports missing or malformed expected_columns or actual_columns.
var ErrInvalidColumns = errors.New("column lists must contain non-empty strings")

// ErrInvalidRate reports a null_rate or max_null_rate outside [0.0, 1.0].
var ErrInvalidRate = errors.New("null rates must be finite numbers within [0.0, 1.0]")

// BatchPayload captures the pipeline batch contract fields to reconcile.
type BatchPayload struct {
	// BatchID identifies the batch being validated.
	BatchID string `json:"batch_id"`
	// SourceSystem identifies the upstream ingestion source node.
	SourceSystem string `json:"source_system"`
	// TargetModel identifies the downstream semantic model node.
	TargetModel string `json:"target_model"`
	// LineageEdges lists directed [source, target] lineage pairs.
	LineageEdges [][]string `json:"lineage_edges"`
	// SourceRows is the row count reported by the source system.
	SourceRows *int64 `json:"source_rows"`
	// TargetRows is the row count loaded into the target model.
	TargetRows *int64 `json:"target_rows"`
	// SourceAmountCents is the monetary total in cents at the source.
	SourceAmountCents *int64 `json:"source_amount_cents"`
	// TargetAmountCents is the monetary total in cents at the target.
	TargetAmountCents *int64 `json:"target_amount_cents"`
	// ExpectedColumns lists required column names for the target schema.
	ExpectedColumns []string `json:"expected_columns"`
	// ActualColumns lists observed column names in the target schema.
	ActualColumns []string `json:"actual_columns"`
	// NullRate is the observed null fraction (defaults to 0.0 when nil).
	NullRate *float64 `json:"null_rate"`
	// MaxNullRate is the maximum allowed null fraction (defaults to 0.05 when nil).
	MaxNullRate *float64 `json:"max_null_rate"`
}

// LineageViolation describes one failed reconciliation control.
type LineageViolation struct {
	// ControlID is the stable control identifier.
	ControlID string `json:"control_id"`
	// Clause summarizes the governance rule violated.
	Clause string `json:"clause"`
	// Message explains the observed discrepancy.
	Message string `json:"message"`
	// Remediation provides the recommended fix action.
	Remediation string `json:"remediation"`
}

// ReconciliationReport holds the outcome, digest, and violations for one batch.
type ReconciliationReport struct {
	// BatchID is the trimmed identifier of the evaluated batch.
	BatchID string `json:"batch_id"`
	// Passed is true when all five controls succeeded.
	Passed bool `json:"passed"`
	// ControlsPassed counts how many controls passed.
	ControlsPassed int64 `json:"controls_passed"`
	// ControlsTotal is the total number of controls evaluated.
	ControlsTotal int64 `json:"controls_total"`
	// LineageDigest is the first 16 hex chars of the canonical SHA-256 digest.
	LineageDigest string `json:"lineage_digest"`
	// Violations lists all failed controls in check order.
	Violations []LineageViolation `json:"violations"`
}

func requireNonEmpty(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", ErrInvalidField
	}
	return trimmed, nil
}

func requireNonNegInt(ptr *int64) (int64, error) {
	if ptr == nil || *ptr < 0 {
		return 0, ErrInvalidCount
	}
	return *ptr, nil
}

func validateEdges(raw [][]string) ([][2]string, error) {
	if len(raw) == 0 {
		return nil, ErrInvalidEdges
	}
	parsed := make([][2]string, 0, len(raw))
	for _, edge := range raw {
		if len(edge) != 2 {
			return nil, ErrInvalidEdges
		}
		src := strings.TrimSpace(edge[0])
		dst := strings.TrimSpace(edge[1])
		if src == "" || dst == "" {
			return nil, ErrInvalidEdges
		}
		parsed = append(parsed, [2]string{src, dst})
	}
	return parsed, nil
}

func isReachableAcyclic(edges [][2]string, source, target string) (bool, bool) {
	adj := make(map[string][]string)
	order := make([]string, 0)
	seenNode := make(map[string]bool)
	for _, edge := range edges {
		if !seenNode[edge[0]] {
			seenNode[edge[0]] = true
			order = append(order, edge[0])
		}
		adj[edge[0]] = append(adj[edge[0]], edge[1])
	}

	state := make(map[string]int)
	hasCycle := false

	var dfs func(node string)
	dfs = func(node string) {
		state[node] = 1
		for _, nxt := range adj[node] {
			switch state[nxt] {
			case 1:
				hasCycle = true
			case 0:
				dfs(nxt)
			}
		}
		state[node] = 2
	}

	for _, node := range order {
		if state[node] == 0 {
			dfs(node)
		}
	}

	seen := map[string]bool{source: true}
	stack := []string{source}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == target {
			return true, hasCycle
		}
		for _, nxt := range adj[cur] {
			if !seen[nxt] {
				seen[nxt] = true
				stack = append(stack, nxt)
			}
		}
	}
	return false, hasCycle
}

func writePythonJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else if r <= 0x7f {
				b.WriteRune(r)
			} else if r <= 0xffff {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, r1, r2)
			}
		}
	}
	b.WriteByte('"')
}

func computeLineageDigest(batchID, source, target string, edges [][2]string, expectedCols []string) string {
	sortedEdges := make([][2]string, len(edges))
	copy(sortedEdges, edges)
	sort.Slice(sortedEdges, func(i, j int) bool {
		if sortedEdges[i][0] != sortedEdges[j][0] {
			return sortedEdges[i][0] < sortedEdges[j][0]
		}
		return sortedEdges[i][1] < sortedEdges[j][1]
	})

	sortedCols := make([]string, len(expectedCols))
	copy(sortedCols, expectedCols)
	sort.Strings(sortedCols)

	var b strings.Builder
	b.WriteString(`{"batch_id":`)
	writePythonJSONString(&b, batchID)
	b.WriteString(`,"edges":[`)
	for i, edge := range sortedEdges {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		writePythonJSONString(&b, edge[0])
		b.WriteByte(',')
		writePythonJSONString(&b, edge[1])
		b.WriteByte(']')
	}
	b.WriteString(`],"expected_columns":[`)
	for i, col := range sortedCols {
		if i > 0 {
			b.WriteByte(',')
		}
		writePythonJSONString(&b, col)
	}
	b.WriteString(`],"source_system":`)
	writePythonJSONString(&b, source)
	b.WriteString(`,"target_model":`)
	writePythonJSONString(&b, target)
	b.WriteByte('}')

	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:16]
}

// ReconcilePipelineBatch validates lineage reachability, row and amount reconciliation, schema drift, and null rates.
func ReconcilePipelineBatch(payload *BatchPayload) (ReconciliationReport, error) {
	if payload == nil {
		return ReconciliationReport{}, ErrEmptyPayload
	}

	batchID, err := requireNonEmpty(payload.BatchID)
	if err != nil {
		return ReconciliationReport{}, err
	}
	sourceSystem, err := requireNonEmpty(payload.SourceSystem)
	if err != nil {
		return ReconciliationReport{}, err
	}
	targetModel, err := requireNonEmpty(payload.TargetModel)
	if err != nil {
		return ReconciliationReport{}, err
	}
	edges, err := validateEdges(payload.LineageEdges)
	if err != nil {
		return ReconciliationReport{}, err
	}

	sourceRows, err := requireNonNegInt(payload.SourceRows)
	if err != nil {
		return ReconciliationReport{}, err
	}
	targetRows, err := requireNonNegInt(payload.TargetRows)
	if err != nil {
		return ReconciliationReport{}, err
	}
	sourceAmount, err := requireNonNegInt(payload.SourceAmountCents)
	if err != nil {
		return ReconciliationReport{}, err
	}
	targetAmount, err := requireNonNegInt(payload.TargetAmountCents)
	if err != nil {
		return ReconciliationReport{}, err
	}

	if len(payload.ExpectedColumns) == 0 {
		return ReconciliationReport{}, ErrInvalidColumns
	}
	expectedCols := make([]string, 0, len(payload.ExpectedColumns))
	for _, col := range payload.ExpectedColumns {
		trimmed := strings.TrimSpace(col)
		if trimmed == "" {
			return ReconciliationReport{}, ErrInvalidColumns
		}
		expectedCols = append(expectedCols, trimmed)
	}
	if payload.ActualColumns == nil {
		return ReconciliationReport{}, ErrInvalidColumns
	}
	actualSet := make(map[string]bool, len(payload.ActualColumns))
	for _, col := range payload.ActualColumns {
		trimmed := strings.TrimSpace(col)
		if trimmed == "" {
			return ReconciliationReport{}, ErrInvalidColumns
		}
		actualSet[trimmed] = true
	}

	nullRate := 0.0
	if payload.NullRate != nil {
		nullRate = *payload.NullRate
	}
	maxNullRate := 0.05
	if payload.MaxNullRate != nil {
		maxNullRate = *payload.MaxNullRate
	}
	for _, rate := range []float64{nullRate, maxNullRate} {
		if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0.0 || rate > 1.0 {
			return ReconciliationReport{}, ErrInvalidRate
		}
	}

	violations := []LineageViolation{}
	reachable, hasCycle := isReachableAcyclic(edges, sourceSystem, targetModel)
	if hasCycle || !reachable {
		violations = append(violations, LineageViolation{
			ControlID:   "CTRL-LIN-001",
			Clause:      "Lineage reachability & DAG acyclicity",
			Message:     fmt.Sprintf("target '%s' unreachable from '%s' or cycle detected", targetModel, sourceSystem),
			Remediation: "Repair lineage_edges so a directed acyclic path connects source to semantic target.",
		})
	}
	if sourceRows != targetRows {
		violations = append(violations, LineageViolation{
			ControlID:   "CTRL-REC-ROW",
			Clause:      "Source-to-target row reconciliation",
			Message:     fmt.Sprintf("row mismatch: source=%d, target=%d", sourceRows, targetRows),
			Remediation: "Re-run deterministic ingestion batch or inspect dead-letter rows.",
		})
	}
	if sourceAmount != targetAmount {
		violations = append(violations, LineageViolation{
			ControlID:   "CTRL-REC-AMT",
			Clause:      "Source-to-target monetary reconciliation",
			Message:     fmt.Sprintf("amount_cents mismatch: source=%d, target=%d", sourceAmount, targetAmount),
			Remediation: "Reconcile ledger sums across staging and semantic tables before BI publish.",
		})
	}

	missingSet := make(map[string]bool)
	missingCols := make([]string, 0)
	for _, col := range expectedCols {
		if !actualSet[col] && !missingSet[col] {
			missingSet[col] = true
			missingCols = append(missingCols, col)
		}
	}
	sort.Strings(missingCols)
	if len(missingCols) > 0 {
		violations = append(violations, LineageViolation{
			ControlID:   "CTRL-SCH-001",
			Clause:      "Semantic schema contract integrity",
			Message:     fmt.Sprintf("missing required columns: %s", strings.Join(missingCols, ", ")),
			Remediation: "Align upstream projection or schema migration before promoting dataset.",
		})
	}

	if nullRate > maxNullRate {
		violations = append(violations, LineageViolation{
			ControlID:   "CTRL-QUA-001",
			Clause:      "Null-rate quality ceiling",
			Message:     fmt.Sprintf("null_rate %.4f exceeds max_null_rate %.4f", nullRate, maxNullRate),
			Remediation: "Quarantine malformed source records and inspect upstream API/SQL extractor.",
		})
	}

	digest := computeLineageDigest(batchID, sourceSystem, targetModel, edges, expectedCols)
	controlsPassed := totalControls - int64(len(violations))
	return ReconciliationReport{
		BatchID:        batchID,
		Passed:         len(violations) == 0,
		ControlsPassed: controlsPassed,
		ControlsTotal:  totalControls,
		LineageDigest:  digest,
		Violations:     violations,
	}, nil
}
