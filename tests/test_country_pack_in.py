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


def _compliant_annotations() -> dict[str, str]:
    return {
        "in.certin/ntp-sync": "nic",
        "in.certin/incident-notify-hours": "6",
        "in.certin/ict-logs-180d-india": "true",
        "in.dpdp/reasonable-safeguards": "true",
        "in.dpdp/board-breach-notify-hours": "72",
    }


def test_in_listed_and_pack_schema_valid():
    # source_url: https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
    # source_url: https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf
    assert "in" in list_countries()
    pack = load_country_pack("in")
    assert pack["country"] == "in"
    assert pack["checked_on"] == "2026-12-18"
    assert len(pack["rules"]) == 5
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    locked_urls = {entry["url"] for entry in lock["sources"]}
    for rule in pack["rules"]:
        assert {"id", "what_it_decides", "values", "source_url", "checked_on"} <= set(rule)
        assert rule["checked_on"] == "2026-12-18"
        assert rule["source_url"] in locked_urls


def test_in_compliant_workload_allowed():
    # source_url: https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
    # source_url: https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf
    validator = AdmissionValidator(country="in")
    res = validator.handle_admission_review(
        make_review("uid-in-ok", "prod", base_restricted_spec(), annotations=_compliant_annotations())
    )
    assert res["response"]["allowed"] is True
    assert res["response"]["status"]["code"] == 200


def test_in_certin_incident_over_6h_denied():
    # source_url: https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf (Clause (ii): 6 hours)
    validator = AdmissionValidator(country="in")
    ann = _compliant_annotations() | {"in.certin/incident-notify-hours": "8"}
    res = validator.handle_admission_review(
        make_review("uid-in-certin-6h", "prod", base_restricted_spec(), annotations=ann)
    )
    assert res["response"]["allowed"] is False
    assert res["response"]["status"]["code"] == 403
    assert "IN-CERTIN-INC-6H" in res["response"]["status"]["message"]


def test_in_certin_logs_and_ntp_violations_denied():
    # source_url: https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf (Clauses (i) NIC/NPL NTP & (iv) 180-day logs in India)
    validator = AdmissionValidator(country="in")
    ann = _compliant_annotations() | {
        "in.certin/ntp-sync": "untrusted-ntp",
        "in.certin/ict-logs-180d-india": "false",
    }
    res = validator.handle_admission_review(
        make_review("uid-in-certin-logs", "prod", base_restricted_spec(), annotations=ann)
    )
    assert res["response"]["allowed"] is False
    msg = res["response"]["status"]["message"]
    assert "IN-CERTIN-NTP-001" in msg
    assert "IN-CERTIN-LOG-180D" in msg


def test_in_dpdp_board_breach_over_72h_and_safeguards_denied():
    # source_url: https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf (Rule 6 & Rule 7(2)(b): 72 hours)
    # source_url: https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2190014
    validator = AdmissionValidator(country="in")
    ann = _compliant_annotations() | {
        "in.dpdp/reasonable-safeguards": "false",
        "in.dpdp/board-breach-notify-hours": "96",
    }
    res = validator.handle_admission_review(
        make_review("uid-in-dpdp", "prod", base_restricted_spec(), annotations=ann)
    )
    assert res["response"]["allowed"] is False
    msg = res["response"]["status"]["message"]
    assert "IN-DPDP-SEC-001" in msg
    assert "IN-DPDP-DBN-72H" in msg


def test_default_and_unknown_country_unchanged():
    # source_url: https://kubernetes.io/docs/concepts/security/pod-security-standards/
    default_validator = AdmissionValidator()
    assert default_validator.country == "default"
    assert default_validator.handle_admission_review(
        make_review("uid-def-ok", "prod", base_restricted_spec())
    )["response"]["allowed"] is True

    with pytest.raises(ValueError, match="Unsupported country pack 'zz'"):
        AdmissionValidator(country="zz")
