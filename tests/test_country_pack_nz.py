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


def test_nz_listed_and_pack_schema_valid():
    # source_url: https://www.privacy.org.nz/privacy-principles/5/
    # source_url: https://www.privacy.org.nz/privacy-principles/9/
    # source_url: https://www.privacy.org.nz/privacy-principles/12/
    assert "nz" in list_countries()
    pack = load_country_pack("nz")
    assert pack["country"] == "nz"
    assert pack["checked_on"] == "2026-12-04"
    assert len(pack["rules"]) >= 3
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    locked_urls = {entry["url"] for entry in lock["sources"]}
    for rule in pack["rules"]:
        assert {"id", "what_it_decides", "values", "source_url", "checked_on"} <= set(rule)
        assert rule["checked_on"] == "2026-12-04"
        assert "privacy.org.nz" in rule["source_url"]
        assert rule["source_url"] in locked_urls


def test_nz_compliant_workload_allowed():
    # source_url: https://www.privacy.org.nz/privacy-principles/5/
    # source_url: https://www.privacy.org.nz/privacy-principles/9/
    # source_url: https://www.privacy.org.nz/privacy-principles/12/
    validator = AdmissionValidator(country="nz")
    annotations = {
        "nz.privacy/storage-safeguards": "true",
        "nz.privacy/breach-notify-hours": "72",
        "nz.privacy/retention-bounded": "true",
        "nz.privacy/cross-border-disclosure": "comparable-safeguards",
    }
    res = validator.handle_admission_review(
        make_review("uid-nz-ok", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is True
    assert res["response"]["status"]["code"] == 200


def test_nz_ipp5_breach_over_72h_denied():
    # source_url: https://www.privacy.org.nz/privacy-principles/5/ (serious breach notification within 72 hours)
    validator = AdmissionValidator(country="nz")
    annotations = {
        "nz.privacy/storage-safeguards": "true",
        "nz.privacy/breach-notify-hours": "96",
        "nz.privacy/retention-bounded": "true",
        "nz.privacy/cross-border-disclosure": "prescribed-scheme",
    }
    res = validator.handle_admission_review(
        make_review("uid-nz-72h", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NZ-PRIVACY-IPP5-72H" in res["response"]["status"]["message"]


def test_nz_ipp5_missing_safeguards_denied():
    # source_url: https://www.privacy.org.nz/privacy-principles/5/ (reasonable safeguards against loss/disclosure)
    validator = AdmissionValidator(country="nz")
    annotations = {
        "nz.privacy/breach-notify-hours": "48",
        "nz.privacy/retention-bounded": "true",
        "nz.privacy/cross-border-disclosure": "comparable-safeguards",
    }
    res = validator.handle_admission_review(
        make_review("uid-nz-ipp5", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NZ-PRIVACY-IPP5-SAFE" in res["response"]["status"]["message"]


def test_nz_ipp9_unbounded_retention_denied():
    # source_url: https://www.privacy.org.nz/privacy-principles/9/ (must not keep longer than required)
    validator = AdmissionValidator(country="nz")
    annotations = {
        "nz.privacy/storage-safeguards": "true",
        "nz.privacy/breach-notify-hours": "72",
        "nz.privacy/retention-bounded": "false",
        "nz.privacy/cross-border-disclosure": "informed-consent",
    }
    res = validator.handle_admission_review(
        make_review("uid-nz-ipp9", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NZ-PRIVACY-IPP9-RET" in res["response"]["status"]["message"]


def test_nz_ipp12_unverified_cross_border_denied_and_unknown_country_raises():
    # source_url: https://www.privacy.org.nz/privacy-principles/12/ (disclosure outside New Zealand)
    validator = AdmissionValidator(country="nz")
    annotations = {
        "nz.privacy/storage-safeguards": "true",
        "nz.privacy/breach-notify-hours": "24",
        "nz.privacy/retention-bounded": "true",
        "nz.privacy/cross-border-disclosure": "unverified",
    }
    res = validator.handle_admission_review(
        make_review("uid-nz-ipp12", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NZ-PRIVACY-IPP12-TRF" in res["response"]["status"]["message"]

    with pytest.raises(ValueError, match="Unsupported country pack"):
        AdmissionValidator(country="zz")
