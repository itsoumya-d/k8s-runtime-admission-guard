"""Tests for speech/audio dataset QC, filtering, and domain-lexicon evaluation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from admission_guard.speech_dataset_qc import (
    DatasetQcError,
    DatasetQcPolicy,
    evaluate_audio_dataset,
    load_domain_lexicon,
)


def _rec(clip_id: str, transcript: str, duration_s: float = 4.2, snr_db: float = 22.0, sample_rate_hz: int = 16000, hypothesis: str | None = None) -> dict:
    row = {
        "clip_id": clip_id,
        "transcript": transcript,
        "duration_s": duration_s,
        "snr_db": snr_db,
        "sample_rate_hz": sample_rate_hz,
    }
    if hypothesis is not None:
        row["hypothesis"] = hypothesis
    return row


def test_normal_batch_accepts_clean_and_filters_defects() -> None:
    batch = [
        _rec("c1", "Review Kubernetes   pod security policies", duration_s=5.0, snr_db=24.0),
        _rec("c2", "Too short", duration_s=0.2, snr_db=24.0),
        _rec("c3", "Very noisy audio sample", duration_s=4.0, snr_db=4.0),
        _rec("c4", "[inaudible] [noise] ok", duration_s=3.5, snr_db=20.0),
        _rec("c5", "Unsupported sample rate clip", duration_s=3.5, snr_db=20.0, sample_rate_hz=11025),
        _rec("c6", "Review Kubernetes pod security policies", duration_s=5.0, snr_db=24.0),
    ]
    report = evaluate_audio_dataset(batch)
    assert report.rows_in == 6
    assert report.rows_accepted == 1
    assert report.rows_rejected == 5
    assert report.duplicate_count == 1
    by_id = {r.clip_id: r for r in report.results}
    assert by_id["c1"].accepted is True
    assert by_id["c1"].normalized_transcript == "Review Kubernetes pod security policies"
    assert any(f.rule_id == "QC-DUR-001" for f in by_id["c2"].findings)
    assert any(f.rule_id == "QC-SNR-001" for f in by_id["c3"].findings)
    assert any(f.rule_id == "QC-TXT-002" for f in by_id["c4"].findings)
    assert any(f.rule_id == "QC-SR-001" for f in by_id["c5"].findings)
    assert any(f.rule_id == "QC-DUP-001" for f in by_id["c6"].findings)


def test_domain_lexicon_eval_measures_recall_and_labels(tmp_path: Path) -> None:
    lex_file = tmp_path / "lexicon.json"
    lex_file.write_text(json.dumps(["pdpa", "zero-trust", "Kubernetes"]), encoding="utf-8")
    batch = [
        _rec("d1", "Check PDPA compliance in Kubernetes clusters", hypothesis="Check PDPA compliance in Kubernetes clusters"),
        _rec("d2", "Enforce zero-trust policy under PDPA", hypothesis="Enforce zero trust policy"),
    ]
    report = evaluate_audio_dataset(
        batch,
        policy=DatasetQcPolicy(min_lexicon_recall=0.8),
        lexicon_path=lex_file,
    )
    assert report.rows_accepted == 1
    assert report.rows_rejected == 1
    assert report.mean_lexicon_recall == 0.5
    assert report.results[0].label == "clean_domain"
    assert report.results[0].lexicon_recall == 1.0
    assert any(f.rule_id == "QC-LEX-001" for f in report.results[1].findings)


def test_empty_batch_returns_zero_counts() -> None:
    report = evaluate_audio_dataset([])
    assert report.rows_in == 0
    assert report.rows_accepted == 0
    assert report.rows_rejected == 0
    assert report.duplicate_count == 0
    assert report.mean_lexicon_recall is None
    assert report.p95_ms == 0.0


def test_malformed_record_rejected_without_crashing() -> None:
    batch = ["not-a-dict", {"clip_id": "bad1", "transcript": "hi"}, _rec("ok1", "Clean utterance here")]
    report = evaluate_audio_dataset(batch)
    assert report.rows_in == 3
    assert report.rows_accepted == 1
    assert report.rows_rejected == 2
    assert report.results[0].findings[0].rule_id == "QC-SCHEMA-001"
    assert report.results[1].findings[0].rule_id == "QC-SCHEMA-001"
    assert report.results[2].accepted is True


def test_boundary_duration_and_snr_exact_thresholds() -> None:
    policy = DatasetQcPolicy(min_duration_s=0.5, max_duration_s=30.0, min_snr_db=10.0)
    batch = [
        _rec("min_ok", "Exact lower boundary utterance", duration_s=0.5, snr_db=10.0),
        _rec("max_ok", "Exact upper boundary utterance", duration_s=30.0, snr_db=10.0),
        _rec("dur_low", "Just below duration floor", duration_s=0.499, snr_db=10.0),
        _rec("snr_low", "Just below snr floor", duration_s=2.0, snr_db=9.999),
    ]
    report = evaluate_audio_dataset(batch, policy=policy)
    by_id = {r.clip_id: r for r in report.results}
    assert by_id["min_ok"].accepted is True
    assert by_id["max_ok"].accepted is True
    assert by_id["dur_low"].accepted is False
    assert by_id["snr_low"].accepted is False


def test_missing_lexicon_file_or_loader_failure_raises_error(tmp_path: Path) -> None:
    with pytest.raises(DatasetQcError, match="not found"):
        load_domain_lexicon(tmp_path / "missing.json")

    def boom() -> list:
        raise TimeoutError("object store timed out")

    with pytest.raises(DatasetQcError, match="manifest loader failed"):
        evaluate_audio_dataset([], manifest_loader=boom)


def test_row_accounting_and_latency_budget_property() -> None:
    batch = [
        _rec(f"clip-{i}", f"Domain utterance number {i} for model evaluation", duration_s=1.0 + (i % 10), snr_db=15.0 if i % 5 else 3.0)
        for i in range(500)
    ]
    report = evaluate_audio_dataset(batch, domain_terms={"utterance", "evaluation"})
    assert report.rows_in == 500
    assert report.rows_in == report.rows_accepted + report.rows_rejected
    assert report.rows_accepted == 400
    assert report.rows_rejected == 100
    assert report.p95_ms < 5.0


def test_idempotent_repeated_runs() -> None:
    batch = [_rec("a", "Consistent input clip one"), _rec("b", "Noisy clip two", snr_db=2.0)]
    first = evaluate_audio_dataset(batch, domain_terms={"clip"})
    second = evaluate_audio_dataset(batch, domain_terms={"clip"})
    assert (first.rows_in, first.rows_accepted, first.rows_rejected, first.mean_lexicon_recall) == (
        second.rows_in,
        second.rows_accepted,
        second.rows_rejected,
        second.mean_lexicon_recall,
    )
    assert [(r.clip_id, r.accepted, r.label, r.lexicon_recall) for r in first.results] == [
        (r.clip_id, r.accepted, r.label, r.lexicon_recall) for r in second.results
    ]
