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


def test_nl_listed_and_pack_schema_valid():
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2/registreren
    assert "nl" in list_countries()
    pack = load_country_pack("nl")
    assert pack["country"] == "nl"
    assert pack["checked_on"] == "2026-12-25"
    assert len(pack["rules"]) == 4
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    locked_urls = {entry["url"] for entry in lock["sources"]}
    for rule in pack["rules"]:
        assert {"id", "what_it_decides", "values", "source_url", "checked_on"} <= set(rule)
        assert rule["checked_on"] == "2026-12-25"
        assert "ncsc.nl" in rule["source_url"]
        assert rule["source_url"] in locked_urls


def test_nl_compliant_workload_allowed():
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2/registreren
    validator = AdmissionValidator(country="nl")
    annotations = {
        "nl.cbw/incident-report-hours": "24",
        "nl.cbw/duty-of-care": "verified",
        "nl.cbw/entity-registered": "true",
        "nl.avg/retention-limited": "true",
    }
    res = validator.handle_admission_review(
        make_review("uid-nl-ok", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is True
    assert res["response"]["status"]["code"] == 200


def test_nl_over_24h_cbw_reporting_denied():
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2 (meldplicht: binnen 24 uur melden)
    validator = AdmissionValidator(country="nl")
    annotations = {
        "nl.cbw/incident-report-hours": "25",
        "nl.cbw/duty-of-care": "enforced",
        "nl.cbw/entity-registered": "true",
        "nl.avg/retention-limited": "true",
    }
    res = validator.handle_admission_review(
        make_review("uid-nl-25h", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NL-CBW-REP-24H" in res["response"]["status"]["message"]


def test_nl_missing_registration_and_duty_of_care_denied():
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2 (zorgplicht)
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2/registreren (registratieplicht)
    validator = AdmissionValidator(country="nl")
    annotations = {
        "nl.cbw/incident-report-hours": "12",
        "nl.cbw/duty-of-care": "missing",
        "nl.cbw/entity-registered": "false",
        "nl.avg/retention-limited": "true",
    }
    res = validator.handle_admission_review(
        make_review("uid-nl-reg", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NL-CBW-CARE-001" in res["response"]["status"]["message"]
    assert "NL-CBW-REG-001" in res["response"]["status"]["message"]


def test_nl_unbounded_avg_retention_denied():
    # source_url: https://www.ncsc.nl/cyberbeveiligingswet-nis2/registreren (AVG: niet langer dan noodzakelijk)
    validator = AdmissionValidator(country="nl")
    annotations = {
        "nl.cbw/incident-report-hours": "24",
        "nl.cbw/duty-of-care": "enforced",
        "nl.cbw/entity-registered": "true",
        "nl.avg/retention-limited": "false",
    }
    res = validator.handle_admission_review(
        make_review("uid-nl-avg", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "NL-AVG-RET-001" in res["response"]["status"]["message"]


def test_nl_unknown_country_raises_value_error():
    with pytest.raises(ValueError, match="Unsupported country pack"):
        AdmissionValidator(country="zz")
