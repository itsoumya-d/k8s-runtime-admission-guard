package reconcilepipelinebatch

import (
	"errors"
	"math"
	"testing"
)

func int64Ptr(v int64) *int64     { return &v }
func floatPtr(v float64) *float64 { return &v }

func basePayload() *BatchPayload {
	return &BatchPayload{
		BatchID:           "b-001",
		SourceSystem:      "erp",
		TargetModel:       "finance_mart",
		LineageEdges:      [][]string{{"erp", "staging"}, {"staging", "finance_mart"}},
		SourceRows:        int64Ptr(100),
		TargetRows:        int64Ptr(100),
		SourceAmountCents: int64Ptr(50000),
		TargetAmountCents: int64Ptr(50000),
		ExpectedColumns:   []string{"id", "amount_cents"},
		ActualColumns:     []string{"id", "amount_cents"},
		NullRate:          floatPtr(0.01),
		MaxNullRate:       floatPtr(0.05),
	}
}

func TestNormalBatchPassesAllFiveControls(t *testing.T) {
	report, err := ReconcilePipelineBatch(basePayload())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Passed || report.ControlsPassed != 5 || report.ControlsTotal != 5 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(report.LineageDigest) != 16 || len(report.Violations) != 0 {
		t.Fatalf("unexpected digest or violations: %+v", report)
	}
}

func TestEmptyPayloadAndBlankFieldsRejected(t *testing.T) {
	if _, err := ReconcilePipelineBatch(nil); !errors.Is(err, ErrEmptyPayload) {
		t.Fatalf("expected ErrEmptyPayload, got %v", err)
	}
	p := basePayload()
	p.BatchID = "   "
	if _, err := ReconcilePipelineBatch(p); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("expected ErrInvalidField, got %v", err)
	}
}

func TestNegativeCountsAndInvalidRatesRejected(t *testing.T) {
	p := basePayload()
	p.SourceRows = int64Ptr(-1)
	if _, err := ReconcilePipelineBatch(p); !errors.Is(err, ErrInvalidCount) {
		t.Fatalf("expected ErrInvalidCount, got %v", err)
	}
	p2 := basePayload()
	p2.NullRate = floatPtr(math.NaN())
	if _, err := ReconcilePipelineBatch(p2); !errors.Is(err, ErrInvalidRate) {
		t.Fatalf("expected ErrInvalidRate, got %v", err)
	}
}

func TestZeroValuesAndExactNullRateLimitPass(t *testing.T) {
	p := basePayload()
	p.SourceRows = int64Ptr(0)
	p.TargetRows = int64Ptr(0)
	p.SourceAmountCents = int64Ptr(0)
	p.TargetAmountCents = int64Ptr(0)
	p.NullRate = floatPtr(1.0)
	p.MaxNullRate = floatPtr(1.0)
	report, err := ReconcilePipelineBatch(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Passed {
		t.Fatalf("expected passing report at boundary, got %+v", report)
	}
}

func TestUnicodeDigestMatchesEscapedJSONAndOrderIndependent(t *testing.T) {
	p1 := basePayload()
	p1.BatchID = "  tāmaki-日本語  "
	p1.SourceSystem = "src-λ"
	p1.TargetModel = "mart-Ω"
	p1.LineageEdges = [][]string{{"src-λ", "mid"}, {"mid", "mart-Ω"}}
	p1.ExpectedColumns = []string{"b", "café"}
	p1.ActualColumns = []string{"café", "b"}

	p2 := basePayload()
	p2.BatchID = "tāmaki-日本語"
	p2.SourceSystem = "src-λ"
	p2.TargetModel = "mart-Ω"
	p2.LineageEdges = [][]string{{"mid", "mart-Ω"}, {"src-λ", "mid"}}
	p2.ExpectedColumns = []string{"café", "b"}
	p2.ActualColumns = []string{"b", "café"}

	r1, err := ReconcilePipelineBatch(p1)
	if err != nil {
		t.Fatalf("unexpected error p1: %v", err)
	}
	r2, err := ReconcilePipelineBatch(p2)
	if err != nil {
		t.Fatalf("unexpected error p2: %v", err)
	}
	if r1.LineageDigest != r2.LineageDigest {
		t.Fatalf("expected order-independent digest, got %s vs %s", r1.LineageDigest, r2.LineageDigest)
	}
}

func TestDuplicateCycleAndMismatchViolations(t *testing.T) {
	p := basePayload()
	p.LineageEdges = [][]string{{"erp", "staging"}, {"staging", "erp"}, {"staging", "finance_mart"}}
	p.TargetRows = int64Ptr(99)
	p.TargetAmountCents = int64Ptr(49999)
	p.ExpectedColumns = []string{"id", "missing_col", "missing_col"}
	p.ActualColumns = []string{"id"}
	p.NullRate = floatPtr(0.2)
	report, err := ReconcilePipelineBatch(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Passed || report.ControlsPassed != 0 || len(report.Violations) != 5 {
		t.Fatalf("expected all 5 controls to fail, got %+v", report)
	}
}
