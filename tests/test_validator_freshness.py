import json
import warnings
from pathlib import Path

import pytest

from admission_guard import AdmissionValidator


def _restricted_review(uid: str = "uid-1", annotations: dict | None = None) -> dict:
    obj: dict = {
        "spec": {
            "containers": [
                {
                    "name": "app",
                    "image": "repo/app:v1",
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ]
        }
    }
    if annotations is not None:
        obj["metadata"] = {"annotations": annotations}
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {"uid": uid, "namespace": "prod", "operation": "CREATE", "object": obj},
    }


def test_validator_warns_at_runtime_when_pack_is_stale(tmp_path: Path):
    watch_latest = tmp_path / "latest.json"
    watch_latest.write_text(
        json.dumps({"packs": {"nz": {"latest_change_date": "2026-12-06"}}}),
        encoding="utf-8",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        validator = AdmissionValidator(country="nz", timezone="Pacific/Auckland", watch_path=watch_latest)

    assert validator.pack_freshness.stale is True
    assert validator.pack_freshness.latest_source_change == "2026-12-06"
    assert any("older than" in str(w.message) for w in caught)


def test_validator_fresh_boundary_emits_no_stale_warning(tmp_path: Path):
    watch_latest = tmp_path / "latest.json"
    watch_latest.write_text(
        json.dumps({"packs": {"nz": {"latest_change_date": "2026-12-04"}}}),
        encoding="utf-8",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        validator = AdmissionValidator(country="nz", timezone="Pacific/Auckland", watch_path=watch_latest)

    assert validator.pack_freshness.stale is False
    assert validator.pack_freshness.warning is None
    assert caught == []


def test_validator_missing_watch_file_graceful_fallback(tmp_path: Path):
    missing = tmp_path / "missing" / "latest.json"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        validator = AdmissionValidator(country="default", watch_path=missing)

    assert validator.pack_freshness.stale is False
    assert validator.pack_freshness.warning is not None
    assert any("No watch data found" in str(w.message) for w in caught)

    resp = validator.handle_admission_review(_restricted_review("uid-missing-watch"))
    assert resp["response"]["allowed"] is True


def test_validator_invalid_timezone_raises_clear_error(tmp_path: Path):
    watch_latest = tmp_path / "latest.json"
    watch_latest.write_text(json.dumps({"packs": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid time zone"):
        AdmissionValidator(country="nz", timezone="Invalid/ZoneName", watch_path=watch_latest)


def test_validator_reads_country_and_timezone_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    watch_latest = tmp_path / "latest.json"
    watch_latest.write_text(
        json.dumps({"packs": {"nz": {"latest_change_date": "2026-12-06"}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("ADMISSION_GUARD_COUNTRY", "nz")
    monkeypatch.setenv("ADMISSION_GUARD_TIMEZONE", "Pacific/Auckland")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        validator = AdmissionValidator(watch_path=watch_latest)

    assert validator.country == "nz"
    assert validator.timezone == "Pacific/Auckland"
    assert validator.pack_freshness.stale is True
    assert len(caught) == 1


def test_validator_decision_invariant_under_stale_warning(tmp_path: Path):
    stale_latest = tmp_path / "stale.json"
    stale_latest.write_text(json.dumps({"packs": {"nz": {"latest_change_date": "2026-12-06"}}}), encoding="utf-8")
    fresh_latest = tmp_path / "fresh.json"
    fresh_latest.write_text(json.dumps({"packs": {"nz": {"latest_change_date": "2026-12-04"}}}), encoding="utf-8")

    nz_annotations = {
        "nz.privacy/storage-safeguards": "true",
        "nz.privacy/breach-notify-hours": "72",
        "nz.privacy/retention-bounded": "true",
        "nz.privacy/cross-border-disclosure": "comparable-safeguards",
    }
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        stale_v = AdmissionValidator(country="nz", watch_path=stale_latest)
        fresh_v = AdmissionValidator(country="nz", watch_path=fresh_latest)

    allowed_stale = stale_v.handle_admission_review(_restricted_review("u1", nz_annotations))
    allowed_fresh = fresh_v.handle_admission_review(_restricted_review("u1", nz_annotations))
    assert allowed_stale == allowed_fresh
    assert allowed_stale["response"]["allowed"] is True

    denied_stale = stale_v.handle_admission_review(_restricted_review("u2", {}))
    denied_fresh = fresh_v.handle_admission_review(_restricted_review("u2", {}))
    assert denied_stale == denied_fresh
    assert denied_stale["response"]["allowed"] is False
