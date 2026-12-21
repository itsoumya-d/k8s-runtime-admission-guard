#!/usr/bin/env python3
"""Thin CLI wrapper over admission_guard for agent skills and CI runs."""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from admission_guard import (  # noqa: E402
    AdmissionValidator,
    DlpTransferGuard,
    FileBatchConnector,
    FileDiscoveryProbe,
    get_pack_freshness,
    list_countries,
    load_country_pack,
    reconcile_from_connector,
    run_verify_repair_loop,
    run_workflow_discovery_probe,
)


def _fail(msg: str, next_hint: str, code: int = 2) -> int:
    print(f"{msg} Next: {next_hint}", file=sys.stderr)
    return code


def _load_json(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"JSON file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _extract_pod_spec(payload: Dict[str, Any]) -> tuple[Dict[str, Any], str]:
    if "request" in payload and isinstance(payload["request"], dict):
        req = payload["request"]
        obj = req.get("object") or {}
        spec = dict(obj.get("spec") or {})
        ns = str(req.get("namespace") or "default")
        return spec, ns
    if "spec" in payload and isinstance(payload["spec"], dict):
        return dict(payload["spec"]), str(payload.get("namespace") or "default")
    return dict(payload), "default"


def cmd_packs(_args: argparse.Namespace) -> int:
    """List installed compliance packs and their current watch freshness."""
    rows: List[Dict[str, Any]] = []
    for country in list_countries():
        pack = load_country_pack(country)
        fresh = get_pack_freshness(country)
        rows.append(
            {
                "country": country,
                "name": pack.get("name", ""),
                "checked_on": pack.get("checked_on", ""),
                "rules": len(pack.get("rules") or []),
                "stale": fresh.stale,
            }
        )
    print(json.dumps({"packs": rows}, indent=2))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate an AdmissionReview JSON file against Restricted PSS + country pack."""
    try:
        payload = _load_json(args.file)
    except Exception as exc:
        return _fail(str(exc), "pass --file pointing to a valid AdmissionReview JSON object.")
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            validator = AdmissionValidator(country=args.country)
            response = validator.handle_admission_review(payload)
    except ValueError as exc:
        return _fail(str(exc), f"choose --country from {', '.join(list_countries())}.")

    if caught:
        response["freshness_warnings"] = [str(w.message) for w in caught]
    print(json.dumps(response, indent=2))
    allowed = bool((response.get("response") or {}).get("allowed"))
    return 0 if allowed else 1


def cmd_dlp(args: argparse.Namespace) -> int:
    """Run DlpTransferGuard checks against a PodSpec or AdmissionReview JSON file."""
    try:
        payload = _load_json(args.file)
    except Exception as exc:
        return _fail(str(exc), "pass --file pointing to a valid PodSpec or AdmissionReview JSON file.")

    pod_spec, ns = _extract_pod_spec(payload)
    namespace = args.namespace or ns
    result = DlpTransferGuard().validate_workload(pod_spec, namespace=namespace)
    out = {
        "allowed": result.allowed,
        "namespace": namespace,
        "risk_score": result.risk_score,
        "message": result.message,
        "violations": [
            {
                "rule_id": v.rule_id,
                "target": v.target,
                "severity": v.severity.value,
                "message": v.message,
            }
            for v in result.violations
        ],
    }
    print(json.dumps(out, indent=2))
    return 0 if result.allowed else 1


def cmd_verify_repair(args: argparse.Namespace) -> int:
    """Score and mechanically repair an AdmissionReview response JSON file."""
    try:
        payload = _load_json(args.file)
    except Exception as exc:
        return _fail(str(exc), "pass --file pointing to a valid AdmissionReview response JSON file.")

    report = run_verify_repair_loop(
        payload,
        ledger_path=args.ledger_path,
        fallback_uid=args.fallback_uid,
    )
    out = {
        "initial_score": report.initial_verification.score,
        "final_score": report.final_verification.score,
        "passed": report.passed,
        "rounds_executed": report.rounds_executed,
        "actions_taken": report.actions_taken,
        "human_issues": report.human_issues,
        "final_output": report.final_output,
    }
    print(json.dumps(out, indent=2))
    return 0 if report.passed else 1


def cmd_reconcile(args: argparse.Namespace) -> int:
    """Audit pipeline lineage, row/amount reconciliation, schema drift, and null rates."""
    try:
        rep = reconcile_from_connector(FileBatchConnector(args.file), args.source_id, timeout_ms=args.timeout_ms)
    except Exception as exc:
        return _fail(str(exc), "pass --file pointing to a valid batch reconciliation contract JSON.")

    out = {
        "batch_id": rep.batch_id,
        "passed": rep.passed,
        "controls_passed": rep.controls_passed,
        "controls_total": rep.controls_total,
        "lineage_digest": rep.lineage_digest,
        "violations": [
            {
                "control_id": v.control_id,
                "clause": v.clause,
                "message": v.message,
                "remediation": v.remediation,
            }
            for v in rep.violations
        ],
    }
    print(json.dumps(out, indent=2))
    return 0 if rep.passed else 1


def cmd_discover(args: argparse.Namespace) -> int:
    """Verify FDE discovery metrics, service security, AI evals, observability, and rollback."""
    try:
        rep = run_workflow_discovery_probe(FileDiscoveryProbe(args.file), args.target_id, timeout_ms=args.timeout_ms)
    except Exception as exc:
        return _fail(str(exc), "pass --file pointing to a valid workflow discovery JSON contract.")

    out = {
        "workflow_id": rep.workflow_id,
        "passed": rep.passed,
        "controls_passed": rep.controls_passed,
        "controls_total": rep.controls_total,
        "spec_digest": rep.spec_digest,
        "violations": [
            {"control_id": v.control_id, "clause": v.clause, "message": v.message, "remediation": v.remediation}
            for v in rep.violations
        ],
    }
    print(json.dumps(out, indent=2))
    return 0 if rep.passed else 1


def cmd_guard_llm(args: argparse.Namespace) -> int:
    try:
        payload = json.loads(args.file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 2
    from admission_guard.llm_content_guard import ContentGuardError, guard_llm_content

    try:
        res = guard_llm_content(
            payload.get("text", ""),
            role=payload.get("role", args.role),
        )
    except (ContentGuardError, TypeError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 2
    out = {
        "allowed": res.allowed,
        "risk_score": res.risk_score,
        "summary": res.summary,
        "sanitized_text": res.sanitized_text,
        "findings": [
            {
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity,
                "redacted": f.redacted,
            }
            for f in res.findings
        ],
    }
    print(json.dumps(out, indent=2))
    return 0 if res.allowed else 1


def cmd_contract(args: argparse.Namespace) -> int:
    try:
        payload = _load_json(args.file)
    except Exception as exc:
        return _fail(str(exc), "pass --file pointing to an API contract JSON object.")
    from admission_guard import ApiContractError, validate_api_contract

    try:
        res = validate_api_contract(payload)
    except (ApiContractError, ValueError) as exc:
        return _fail(str(exc), "fix contract fields/types or spec loader inputs.")
    print(json.dumps({
        "allowed": res.allowed,
        "risk_score": res.risk_score,
        "summary": res.summary,
        "findings": [{"rule_id": f.rule_id, "severity": f.severity, "message": f.message} for f in res.findings],
    }, indent=2))
    return 0 if res.allowed else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guard",
        description="Read-only CLI checks for Kubernetes Runtime Admission Guard.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_packs = sub.add_parser("packs", help="List available compliance packs and freshness")
    p_packs.set_defaults(func=cmd_packs)

    p_val = sub.add_parser("validate", help="Validate an AdmissionReview JSON file")
    p_val.add_argument("--file", type=Path, required=True, help="Path to AdmissionReview JSON")
    p_val.add_argument("--country", default="default", help="Compliance pack code (default, at, gb, nz, sg)")
    p_val.set_defaults(func=cmd_validate)

    p_dlp = sub.add_parser("dlp", help="Check a PodSpec or AdmissionReview for DLP transfer violations")
    p_dlp.add_argument("--file", type=Path, required=True, help="Path to PodSpec or AdmissionReview JSON")
    p_dlp.add_argument("--namespace", default=None, help="Override target namespace")
    p_dlp.set_defaults(func=cmd_dlp)

    p_rep = sub.add_parser("verify-repair", help="Verify and repair an AdmissionReview output JSON")
    p_rep.add_argument("--file", type=Path, required=True, help="Path to AdmissionReview response JSON")
    p_rep.add_argument("--fallback-uid", default="guard-repair-uid", help="Fallback UID if missing")
    p_rep.add_argument(
        "--ledger-path",
        type=Path,
        default=None,
        help="Optional JSONL ledger path (writes a file; ask approval first)",
    )
    p_rep.set_defaults(func=cmd_verify_repair)

    p_rec = sub.add_parser("reconcile", help="Audit a data-pipeline batch contract for lineage and reconciliation")
    p_rec.add_argument("--file", type=Path, required=True, help="Path to batch contract JSON")
    p_rec.add_argument("--source-id", default="booking_api", help="Source system identifier")
    p_rec.add_argument("--timeout-ms", type=int, default=2000, help="Connector timeout threshold in ms")
    p_rec.set_defaults(func=cmd_reconcile)

    p_disc = sub.add_parser("discover", help="Validate workflow discovery, security, AI guardrails, and rollback")
    p_disc.add_argument("--file", type=Path, required=True, help="Path to workflow discovery JSON")
    p_disc.add_argument("--target-id", default="", help="Fallback workflow_id if omitted in JSON")
    p_disc.add_argument("--timeout-ms", type=int, default=2000, help="Probe timeout threshold in ms")
    p_disc.set_defaults(func=cmd_discover)

    p_llm = sub.add_parser("guard-llm", help="Screen LLM prompt or response JSON for PII, injection, and leakage")
    p_llm.add_argument("--file", type=Path, required=True, help="Path to JSON containing text and optional role")
    p_llm.add_argument("--role", default="user", help="Fallback message role (user, assistant, system, tool)")
    p_llm.set_defaults(func=cmd_guard_llm)

    p_ctr = sub.add_parser("contract", help="Validate frontend-backend API contract, CORS/auth, and latency budgets")
    p_ctr.add_argument("--file", type=Path, required=True, help="Path to API contract JSON")
    p_ctr.set_defaults(func=cmd_contract)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
