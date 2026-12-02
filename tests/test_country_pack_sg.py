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


def test_sg_listed_and_pack_schema_valid():
    # source_url: https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16-
    # source_url: https://www.pdpc.gov.sg/required-to-notify-the-pdpc
    # source_url: https://www.csa.gov.sg/legislation/forms/
    assert "sg" in list_countries()
    pack = load_country_pack("sg")
    assert pack["country"] == "sg"
    assert pack["checked_on"] == "2026-12-02"
    assert len(pack["rules"]) >= 3
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    locked_urls = {entry["url"] for entry in lock["sources"]}
    for rule in pack["rules"]:
        assert {"id", "what_it_decides", "values", "source_url", "checked_on"} <= set(rule)
        assert rule["checked_on"] == "2026-12-02"
        assert ".gov.sg" in rule["source_url"]
        assert rule["source_url"] in locked_urls


def test_sg_compliant_workload_allowed():
    # source_url: https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16-
    # source_url: https://www.pdpc.gov.sg/required-to-notify-the-pdpc
    # source_url: https://www.csa.gov.sg/legislation/forms/
    validator = AdmissionValidator(country="sg")
    annotations = {
        "sg.pdpa/security-arrangements": "true",
        "sg.pdpa/cross-border-transfer": "verified",
        "sg.pdpa/breach-notify-hours": "72",
        "sg.csa/incident-initial-hours": "2",
        "sg.csa/incident-supplementary-hours": "72",
    }
    res = validator.handle_admission_review(
        make_review("uid-sg-ok", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is True
    assert res["response"]["status"]["code"] == 200


def test_sg_csa_initial_notification_over_2h_denied():
    # source_url: https://www.csa.gov.sg/legislation/forms/ (Section 14(1), para 3.2: 2 hours from awareness)
    validator = AdmissionValidator(country="sg")
    annotations = {
        "sg.pdpa/security-arrangements": "true",
        "sg.pdpa/cross-border-transfer": "exempt",
        "sg.pdpa/breach-notify-hours": "72",
        "sg.csa/incident-initial-hours": "4",
        "sg.csa/incident-supplementary-hours": "72",
    }
    res = validator.handle_admission_review(
        make_review("uid-sg-csa-2h", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "SG-CSA-INC-2H" in res["response"]["status"]["message"]


def test_sg_csa_supplementary_over_72h_denied():
    # source_url: https://www.csa.gov.sg/legislation/forms/ (Section 14(1), para 3.3: 72 hours supplementary submission)
    validator = AdmissionValidator(country="sg")
    annotations = {
        "sg.pdpa/security-arrangements": "true",
        "sg.pdpa/cross-border-transfer": "verified",
        "sg.pdpa/breach-notify-hours": "48",
        "sg.csa/incident-initial-hours": "2",
        "sg.csa/incident-supplementary-hours": "96",
    }
    res = validator.handle_admission_review(
        make_review("uid-sg-csa-72h", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "SG-CSA-SUPP-72H" in res["response"]["status"]["message"]


def test_sg_pdpa_breach_notify_over_72h_and_unprotected_denied():
    # source_url: https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16- (Section 24 protection obligation)
    # source_url: https://www.pdpc.gov.sg/required-to-notify-the-pdpc (no later than 3 calendar days = 72 hours)
    validator = AdmissionValidator(country="sg")
    annotations = {
        "sg.pdpa/security-arrangements": "false",
        "sg.pdpa/cross-border-transfer": "verified",
        "sg.pdpa/breach-notify-hours": "96",
        "sg.csa/incident-initial-hours": "2",
        "sg.csa/incident-supplementary-hours": "72",
    }
    res = validator.handle_admission_review(
        make_review("uid-sg-pdpa", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    msg = res["response"]["status"]["message"]
    assert "SG-PDPA-SEC-001" in msg
    assert "SG-PDPA-DBN-72H" in msg


def test_sg_pdpa_transfer_invalid_value_denied():
    # source_url: https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16- (Section 26 cross-border transfer obligation)
    validator = AdmissionValidator(country="sg")
    annotations = {
        "sg.pdpa/security-arrangements": "true",
        "sg.pdpa/cross-border-transfer": "unverified",
        "sg.pdpa/breach-notify-hours": "24",
        "sg.csa/incident-initial-hours": "1",
        "sg.csa/incident-supplementary-hours": "48",
    }
    res = validator.handle_admission_review(
        make_review("uid-sg-transfer", "prod", base_restricted_spec(), annotations=annotations)
    )
    assert res["response"]["allowed"] is False
    assert "SG-PDPA-TRF-001" in res["response"]["status"]["message"]


def test_default_and_at_remain_unchanged():
    # source_url: https://kubernetes.io/docs/concepts/security/pod-security-standards/
    default_validator = AdmissionValidator()
    assert default_validator.country == "default"
    assert default_validator.handle_admission_review(
        make_review("uid-def-ok", "prod", base_restricted_spec())
    )["response"]["allowed"] is True

    with pytest.raises(ValueError, match="Unsupported country pack 'zz'"):
        AdmissionValidator(country="zz")
