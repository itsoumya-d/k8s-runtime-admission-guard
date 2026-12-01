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


def test_default_pack_loaded_and_backward_compatible():
    # source_url: https://kubernetes.io/docs/concepts/security/pod-security-standards/
    validator = AdmissionValidator()
    assert validator.country == "default"
    assert "default" in list_countries()
    assert "at" in list_countries()
    res = validator.handle_admission_review(make_review("uid-def", "prod", base_restricted_spec()))
    assert res["response"]["allowed"] is True


def test_unknown_country_raises_clear_error():
    with pytest.raises(ValueError, match="Unsupported country pack 'xx'"):
        AdmissionValidator(country="xx")


def test_at_compliant_workload_allowed():
    # source_url: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679
    # source_url: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022L2555
    # source_url: https://www.data-protection-authority.gv.at/data-protection-laws/relevant-data-protection-laws
    # source_url: https://www.nis.gv.at/
    validator = AdmissionValidator(country="at")
    annotations = {
        "at.dsg/encryption-at-rest": "true",
        "at.dsg/breach-notify-hours": "72",
        "at.nisg/incident-warning-hours": "24",
        "at.nisg/backup-policy": "verified",
    }
    res = validator.handle_admission_review(
        make_review("uid-at-ok", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is True
    assert res["response"]["status"]["code"] == 200


def test_at_nis2_early_warning_over_24h_denied():
    # source_url: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022L2555 (Article 23(4)(a): 24 hours)
    validator = AdmissionValidator(country="at")
    annotations = {
        "at.dsg/encryption-at-rest": "true",
        "at.dsg/breach-notify-hours": "72",
        "at.nisg/incident-warning-hours": "48",
        "at.nisg/backup-policy": "verified",
    }
    res = validator.handle_admission_review(
        make_review("uid-at-nis2", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "AT-NIS2-REP-24H" in res["response"]["status"]["message"]


def test_at_gdpr_breach_window_over_72h_and_unencrypted_denied():
    # source_url: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679 (Article 32 & Article 33(1): 72 hours)
    # source_url: https://www.data-protection-authority.gv.at/data-protection-laws/relevant-data-protection-laws
    validator = AdmissionValidator(country="at")
    annotations = {
        "at.dsg/encryption-at-rest": "false",
        "at.dsg/breach-notify-hours": "96",
        "at.nisg/incident-warning-hours": "24",
        "at.nisg/backup-policy": "verified",
    }
    res = validator.handle_admission_review(
        make_review("uid-at-dsg", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    msg = res["response"]["status"]["message"]
    assert "AT-DSG-SEC-001" in msg
    assert "AT-DSG-REP-72H" in msg


def test_at_rules_and_sources_lock_integrity():
    pack = load_country_pack("at")
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    locked_urls = {entry["url"] for entry in lock["sources"]}
    assert len(pack["rules"]) >= 3
    for rule in pack["rules"]:
        assert rule["checked_on"] == "2026-12-01"
        assert rule["source_url"] in locked_urls
