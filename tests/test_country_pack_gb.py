import json
from pathlib import Path
import pytest

from admission_guard import AdmissionValidator, list_countries, load_country_pack

ROOT = Path(__file__).resolve().parent.parent


def make_review(uid: str, namespace: str, spec: dict, annotations: dict | None = None) -> dict:
    obj: dict = {"spec": spec}
    if annotations is not None:
        obj["metadata"] = {"annotations": annotations}
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {"uid": uid, "namespace": namespace, "operation": "CREATE", "object": obj},
    }


def base_restricted_spec() -> dict:
    return {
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


def test_gb_listed_and_pack_schema_valid():
    # source_url: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/security/a-guide-to-data-security/
    # source_url: https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/
    # source_url: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/a-brief-guide-to-international-transfers/
    assert "gb" in list_countries()
    pack = load_country_pack("gb")
    assert pack["country"] == "gb"
    assert pack["checked_on"] == "2026-12-04"
    assert len(pack["rules"]) >= 3
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    locked_urls = {entry["url"] for entry in lock["sources"]}
    for rule in pack["rules"]:
        assert {"id", "what_it_decides", "values", "source_url", "checked_on"} <= set(rule)
        assert rule["checked_on"] == "2026-12-04"
        assert "ico.org.uk" in rule["source_url"]
        assert rule["source_url"] in locked_urls


def test_gb_compliant_workload_allowed():
    # source_url: https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/
    # source_url: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/a-brief-guide-to-international-transfers/
    validator = AdmissionValidator(country="gb")
    annotations = {
        "gb.ukgdpr/security-measures": "true",
        "gb.ukgdpr/breach-notify-hours": "72",
        "gb.ukgdpr/restricted-transfer-mechanism": "safeguards",
        "gb.ukgdpr/high-risk-subject-notify": "true",
    }
    res = validator.handle_admission_review(
        make_review("uid-gb-ok", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is True
    assert res["response"]["status"]["code"] == 200


def test_gb_case_study_1_over_72h_breach_sla_denied():
    # source_url: https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breach-examples/ (Case study 1: Failure to redact personal data - report to ICO within 72h and notify subjects)
    validator = AdmissionValidator(country="gb")
    annotations = {
        "gb.ukgdpr/security-measures": "true",
        "gb.ukgdpr/breach-notify-hours": "73",
        "gb.ukgdpr/restricted-transfer-mechanism": "adequacy",
        "gb.ukgdpr/high-risk-subject-notify": "false",
    }
    res = validator.handle_admission_review(
        make_review("uid-gb-73h", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "GB-UKGDPR-DBN-72H" in res["response"]["status"]["message"]
    assert "GB-UKGDPR-SUBJ-001" in res["response"]["status"]["message"]


def test_gb_unlawful_restricted_transfer_denied():
    # source_url: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/a-brief-guide-to-international-transfers/
    validator = AdmissionValidator(country="gb")
    annotations = {
        "gb.ukgdpr/security-measures": "true",
        "gb.ukgdpr/breach-notify-hours": "48",
        "gb.ukgdpr/restricted-transfer-mechanism": "none",
        "gb.ukgdpr/high-risk-subject-notify": "true",
    }
    res = validator.handle_admission_review(
        make_review("uid-gb-trf", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "GB-UKGDPR-TRF-001" in res["response"]["status"]["message"]


def test_gb_unknown_country_raises_value_error():
    with pytest.raises(ValueError, match="Unsupported country pack"):
        AdmissionValidator(country="xx")
