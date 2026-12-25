"""Deterministic speech/audio dataset QC, filtering, and domain-lexicon evaluation."""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

_WS_RE = re.compile(r"\s+")
_ALPHA_RE = re.compile(r"[a-zA-Z0-9]")
_NOISE_TOKEN_RE = re.compile(r"\[(?:inaudible|noise|crosstalk)\]|<unk>", re.IGNORECASE)


class DatasetQcError(RuntimeError):
    """Raised when dataset manifest loading or domain-lexicon configuration fails."""


@dataclass(frozen=True)
class DatasetQcPolicy:
    """Thresholds controlling audio/transcript filtering and quality gates."""

    min_duration_s: float = 0.5
    max_duration_s: float = 30.0
    min_snr_db: float = 10.0
    allowed_sample_rates_hz: frozenset[int] = frozenset({8000, 16000, 22050, 24000, 44100, 48000})
    max_noise_token_ratio: float = 0.2
    min_lexicon_recall: float = 0.0
    deduplicate: bool = True


@dataclass(frozen=True)
class DatasetFinding:
    """One deterministic quality violation attached to a dataset record."""

    rule_id: str
    message: str


@dataclass(frozen=True)
class DatasetRecordResult:
    """Decision, cleaned transcript, and lexicon metrics for one record."""

    clip_id: str
    accepted: bool
    normalized_transcript: str
    label: str
    lexicon_recall: float | None
    latency_ms: float
    findings: list[DatasetFinding] = field(default_factory=list)


@dataclass(frozen=True)
class DatasetQcReport:
    """Batch summary enforcing row accounting and recording latency budget."""

    rows_in: int
    rows_accepted: int
    rows_rejected: int
    duplicate_count: int
    mean_lexicon_recall: float | None
    p95_ms: float
    results: list[DatasetRecordResult]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_transcript(text: str) -> str:
    """Collapse whitespace and trim a transcript string deterministically."""
    return _WS_RE.sub(" ", text).strip()


def load_domain_lexicon(path: Path) -> frozenset[str]:
    """Load a JSON list of domain terms for keyword-recall evaluation."""
    if not path.is_file():
        raise DatasetQcError(f"domain lexicon file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DatasetQcError(f"invalid domain lexicon JSON ({path}): {exc}") from exc
    if not isinstance(raw, list) or not all(isinstance(t, str) and t.strip() for t in raw):
        raise DatasetQcError("domain lexicon must be a JSON list of non-empty strings")
    return frozenset(normalize_transcript(term).lower() for term in raw)


def _lexicon_recall(reference: str, hypothesis: str, lexicon: frozenset[str]) -> float | None:
    if not lexicon:
        return None
    ref_low = reference.lower()
    hyp_low = hypothesis.lower()
    expected = [term for term in lexicon if term in ref_low]
    if not expected:
        return None
    matched = sum(1 for term in expected if term in hyp_low)
    return round(matched / len(expected), 4)


def _percentile_95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
    return round(ordered[idx], 4)


def _is_valid_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def evaluate_audio_dataset(
    records: list[Any],
    *,
    policy: DatasetQcPolicy | None = None,
    domain_terms: frozenset[str] | set[str] | None = None,
    lexicon_path: Path | None = None,
    manifest_loader: Callable[[], list[Any]] | None = None,
) -> DatasetQcReport:
    """Clean, filter, deduplicate, label, and score a batch of audio/transcript records."""
    cfg = policy or DatasetQcPolicy()
    if lexicon_path is not None and domain_terms is not None:
        raise DatasetQcError("provide at most one of lexicon_path or domain_terms")
    lexicon = (
        load_domain_lexicon(lexicon_path)
        if lexicon_path is not None
        else frozenset(normalize_transcript(t).lower() for t in (domain_terms or ()) if t.strip())
    )

    if manifest_loader is not None:
        try:
            loaded = manifest_loader()
        except DatasetQcError:
            raise
        except Exception as exc:
            raise DatasetQcError(f"manifest loader failed: {exc}") from exc
        if not isinstance(loaded, list):
            raise DatasetQcError("manifest loader must return a list of records")
        batch = loaded
    else:
        if not isinstance(records, list):
            raise DatasetQcError("records must be a list")
        batch = records

    seen_hashes: set[str] = set()
    results: list[DatasetRecordResult] = []
    latencies_ms: list[float] = []
    recalls: list[float] = []
    duplicate_count = 0

    for item in batch:
        t0 = time.perf_counter()
        findings: list[DatasetFinding] = []
        if not isinstance(item, dict):
            elapsed = round((time.perf_counter() - t0) * 1000.0, 4)
            latencies_ms.append(elapsed)
            results.append(DatasetRecordResult("", False, "", "rejected", None, elapsed, [DatasetFinding("QC-SCHEMA-001", "record must be a JSON object")]))
            continue

        clip_id = str(item.get("clip_id", "")).strip()
        transcript_raw = item.get("transcript")
        duration_s = item.get("duration_s")
        snr_db = item.get("snr_db")
        sample_rate = item.get("sample_rate_hz")
        hypothesis_raw = item.get("hypothesis")

        if not clip_id or not isinstance(transcript_raw, str) or not _is_valid_number(duration_s) or not _is_valid_number(snr_db) or not isinstance(sample_rate, int) or isinstance(sample_rate, bool):
            elapsed = round((time.perf_counter() - t0) * 1000.0, 4)
            latencies_ms.append(elapsed)
            results.append(DatasetRecordResult(clip_id, False, "", "rejected", None, elapsed, [DatasetFinding("QC-SCHEMA-001", "missing or invalid required fields")]))
            continue

        norm = normalize_transcript(transcript_raw)
        if not norm or not _ALPHA_RE.search(norm):
            findings.append(DatasetFinding("QC-TXT-001", "transcript is empty or has no alphanumeric text"))
        else:
            tokens = norm.split()
            noise_hits = sum(1 for tok in tokens if _NOISE_TOKEN_RE.search(tok))
            if tokens and (noise_hits / len(tokens)) > cfg.max_noise_token_ratio:
                findings.append(DatasetFinding("QC-TXT-002", f"noise token ratio {noise_hits / len(tokens):.2f} exceeds {cfg.max_noise_token_ratio:.2f}"))

        dur = float(duration_s)
        if dur < cfg.min_duration_s or dur > cfg.max_duration_s:
            findings.append(DatasetFinding("QC-DUR-001", f"duration {dur}s outside [{cfg.min_duration_s}, {cfg.max_duration_s}]"))

        snr = float(snr_db)
        if snr < cfg.min_snr_db:
            findings.append(DatasetFinding("QC-SNR-001", f"snr {snr} dB below minimum {cfg.min_snr_db} dB"))

        if sample_rate not in cfg.allowed_sample_rates_hz:
            findings.append(DatasetFinding("QC-SR-001", f"unsupported sample rate {sample_rate} Hz"))

        if cfg.deduplicate and norm:
            digest = hashlib.sha256(f"{norm.lower()}|{round(dur, 2)}".encode("utf-8")).hexdigest()
            if digest in seen_hashes:
                duplicate_count += 1
                findings.append(DatasetFinding("QC-DUP-001", "duplicate audio/transcript entry"))
            else:
                seen_hashes.add(digest)

        recall: float | None = None
        if lexicon and norm:
            hyp = normalize_transcript(hypothesis_raw) if isinstance(hypothesis_raw, str) else norm
            recall = _lexicon_recall(norm, hyp, lexicon)
            if recall is not None:
                recalls.append(recall)
                if recall < cfg.min_lexicon_recall:
                    findings.append(DatasetFinding("QC-LEX-001", f"lexicon recall {recall:.2f} below {cfg.min_lexicon_recall:.2f}"))

        accepted = len(findings) == 0
        label = "clean_domain" if (accepted and recall is not None and recall >= 1.0) else ("clean" if accepted else "rejected")
        elapsed = round((time.perf_counter() - t0) * 1000.0, 4)
        latencies_ms.append(elapsed)
        results.append(DatasetRecordResult(clip_id, accepted, norm, label, recall, elapsed, findings))

    rows_in = len(batch)
    rows_accepted = sum(1 for r in results if r.accepted)
    rows_rejected = rows_in - rows_accepted
    mean_recall = round(sum(recalls) / len(recalls), 4) if recalls else None
    return DatasetQcReport(
        rows_in=rows_in,
        rows_accepted=rows_accepted,
        rows_rejected=rows_rejected,
        duplicate_count=duplicate_count,
        mean_lexicon_recall=mean_recall,
        p95_ms=_percentile_95(latencies_ms),
        results=results,
    )
