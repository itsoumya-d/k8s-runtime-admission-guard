"""Admission guard for isolated Kubernetes key-signing and custody workloads."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_FORBIDDEN_ENV_RE = re.compile(r"(PRIVATE_KEY|MNEMONIC|SEED_PHRASE|WALLET_SECRET|MASTER_KEY)", re.IGNORECASE)
VALID_TIERS = ("hot", "warm", "cold")


class SigningWorkloadError(ValueError):
    """Raised when workload specs, policy values, or KMS checks are invalid."""


@dataclass(frozen=True)
class SigningWorkloadPolicy:
    allowed_namespaces: Tuple[str, ...] = ("custody-signing", "wallet-ops")
    allowed_registries: Tuple[str, ...] = ("dkr.ecr.ap-southeast-1.amazonaws.com/", "ghcr.io/custody/")
    allowed_egress_cidrs: Tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12")
    min_approvals: int = 2
    require_digest_pin: bool = True
    require_hsm_enclave: bool = True
    allowed_tiers: Tuple[str, ...] = VALID_TIERS


@dataclass(frozen=True)
class SigningGuardFinding:
    rule_id: str
    severity: str
    message: str


@dataclass(frozen=True)
class SigningGuardResult:
    workload_name: str
    tier: str
    admitted: bool
    findings: Tuple[SigningGuardFinding, ...]


KmsChecker = Callable[[str], Dict[str, object]]


def _validate_policy(policy: SigningWorkloadPolicy) -> None:
    if not isinstance(policy, SigningWorkloadPolicy):
        raise SigningWorkloadError("policy must be a SigningWorkloadPolicy.")
    if not policy.allowed_namespaces or not policy.allowed_registries:
        raise SigningWorkloadError("policy requires non-empty allowed_namespaces and allowed_registries.")
    if isinstance(policy.min_approvals, bool) or not isinstance(policy.min_approvals, int) or policy.min_approvals < 1:
        raise SigningWorkloadError("min_approvals must be a positive int.")
    for cidr in policy.allowed_egress_cidrs:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise SigningWorkloadError(f"invalid allowlist CIDR '{cidr}': {exc}") from exc


def _validate_spec(spec: object) -> Dict[str, object]:
    if not isinstance(spec, dict) or not spec:
        raise SigningWorkloadError("workload spec must be a non-empty dict.")
    for key in ("name", "namespace", "tier"):
        val = spec.get(key)
        if not isinstance(val, str) or not val.strip():
            raise SigningWorkloadError(f"spec.{key} must be a non-empty string.")
    if spec["tier"] not in VALID_TIERS:
        raise SigningWorkloadError(f"spec.tier must be one of {VALID_TIERS}.")
    containers = spec.get("containers")
    if not isinstance(containers, list) or not containers or not all(isinstance(c, dict) for c in containers):
        raise SigningWorkloadError("spec.containers must be a non-empty list of objects.")
    for list_key in ("egress_cidrs", "approvers", "host_path_volumes"):
        if list_key in spec and not isinstance(spec[list_key], list):
            raise SigningWorkloadError(f"spec.{list_key} must be a list.")
    return spec


def _cidr_allowed(target: str, allowlist: Tuple[str, ...]) -> bool:
    net = ipaddress.ip_network(target, strict=False)
    return any(net.subnet_of(ipaddress.ip_network(a, strict=False)) for a in allowlist if net.version == ipaddress.ip_network(a, strict=False).version)


def evaluate_signing_workload(
    spec: Dict[str, object],
    policy: Optional[SigningWorkloadPolicy] = None,
    kms_checker: Optional[KmsChecker] = None,
) -> SigningGuardResult:
    """Validate a Kubernetes signing/custody pod spec against hardening controls."""
    pol = policy or SigningWorkloadPolicy()
    _validate_policy(pol)
    data = _validate_spec(spec)
    name = str(data["name"]).strip()
    ns = str(data["namespace"]).strip()
    tier = str(data["tier"]).strip()
    findings: List[SigningGuardFinding] = []

    if ns not in pol.allowed_namespaces:
        findings.append(SigningGuardFinding("namespace_isolation", "HIGH", f"Namespace '{ns}' not allowed."))
    for host_flag in ("hostNetwork", "hostPID", "hostIPC"):
        if data.get(host_flag) is True:
            findings.append(SigningGuardFinding("host_isolation", "CRITICAL", f"{host_flag}=true is forbidden."))
    if data.get("host_path_volumes"):
        findings.append(SigningGuardFinding("hostpath_forbidden", "CRITICAL", "hostPath volumes are forbidden."))

    for c in data["containers"]:  # type: ignore[union-attr]
        cname = str(c.get("name") or "").strip()
        img = str(c.get("image") or "").strip()
        if not cname or not img:
            raise SigningWorkloadError("each container requires non-empty name and image.")
        if not any(img.startswith(reg) for reg in pol.allowed_registries):
            findings.append(SigningGuardFinding("registry_allowlist", "HIGH", f"{cname}: image registry not allowed."))
        if pol.require_digest_pin and not _DIGEST_RE.search(img):
            findings.append(SigningGuardFinding("image_digest_pin", "HIGH", f"{cname}: image must pin @sha256 digest."))
        sec = c.get("securityContext")
        if not isinstance(sec, dict):
            findings.append(SigningGuardFinding("container_hardening", "CRITICAL", f"{cname}: missing securityContext."))
        else:
            if sec.get("privileged") is True or sec.get("allowPrivilegeEscalation") is not False:
                findings.append(SigningGuardFinding("privilege_escalation", "CRITICAL", f"{cname}: privilege escalation enabled."))
            if sec.get("readOnlyRootFilesystem") is not True or sec.get("runAsNonRoot") is not True:
                findings.append(SigningGuardFinding("rootfs_nonroot", "HIGH", f"{cname}: require readOnlyRootFilesystem and runAsNonRoot."))
            caps = sec.get("capabilities") if isinstance(sec.get("capabilities"), dict) else {}
            if "ALL" not in (caps.get("drop") or []):
                findings.append(SigningGuardFinding("drop_all_caps", "HIGH", f"{cname}: capabilities.drop must include ALL."))
        for env in c.get("env") or []:
            if isinstance(env, dict) and _FORBIDDEN_ENV_RE.search(str(env.get("name") or "")) and "value" in env:
                findings.append(SigningGuardFinding("plaintext_secret_env", "CRITICAL", f"{cname}: plaintext key env '{env.get('name')}'."))

    approvers = {str(a).strip() for a in (data.get("approvers") or []) if str(a).strip()}
    if len(approvers) < pol.min_approvals:
        findings.append(SigningGuardFinding("separation_of_duties", "HIGH", f"Need >= {pol.min_approvals} distinct approvers, got {len(approvers)}."))

    key_ref = str(data.get("kms_key_arn") or "").strip()
    enclave = bool(data.get("enclave_attestation"))
    if pol.require_hsm_enclave and not (key_ref or enclave):
        findings.append(SigningGuardFinding("hsm_enclave_required", "CRITICAL", "Missing kms_key_arn or enclave_attestation."))
    if kms_checker is not None and key_ref:
        try:
            payload = kms_checker(key_ref)
        except Exception as exc:
            raise SigningWorkloadError(f"KMS check failed for '{key_ref}': {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("active"), bool):
            raise SigningWorkloadError(f"KMS checker returned malformed payload for '{key_ref}'.")
        if not payload["active"]:
            findings.append(SigningGuardFinding("kms_key_inactive", "CRITICAL", f"KMS key '{key_ref}' is not active."))

    egress = [str(e).strip() for e in (data.get("egress_cidrs") or [])]
    if tier == "cold" and egress:
        findings.append(SigningGuardFinding("cold_tier_airgap", "CRITICAL", "Cold-tier signing workloads cannot define egress."))
    for cidr in egress:
        try:
            ok = _cidr_allowed(cidr, pol.allowed_egress_cidrs)
        except ValueError as exc:
            raise SigningWorkloadError(f"invalid egress CIDR '{cidr}': {exc}") from exc
        if not ok:
            findings.append(SigningGuardFinding("egress_allowlist", "HIGH", f"Egress CIDR '{cidr}' outside allowlist."))

    return SigningGuardResult(workload_name=name, tier=tier, admitted=not findings, findings=tuple(findings))


def _eval_cases() -> List[Tuple[Dict[str, object], bool]]:
    pin = "dkr.ecr.ap-southeast-1.amazonaws.com/signer@sha256:" + ("a" * 64)
    sec = {"privileged": False, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}}
    def mk(**kw: object) -> Dict[str, object]:
        base: Dict[str, object] = {
            "name": "tx-signer", "namespace": "custody-signing", "tier": "warm",
            "hostNetwork": False, "hostPID": False, "hostIPC": False,
            "host_path_volumes": [], "approvers": ["ops-a", "sec-b"],
            "kms_key_arn": "arn:aws:kms:ap-southeast-1:123456789012:key/abc",
            "egress_cidrs": ["10.1.0.0/16"],
            "containers": [{"name": "signer", "image": pin, "securityContext": sec, "env": []}],
        }
        base.update(kw)
        return base
    return [
        (mk(), True),
        (mk(tier="cold", egress_cidrs=[]), True),
        (mk(namespace="default"), False),
        (mk(hostNetwork=True), False),
        (mk(host_path_volumes=["/var/run/hsm"]), False),
        (mk(containers=[{"name": "signer", "image": "dkr.ecr.ap-southeast-1.amazonaws.com/signer:latest", "securityContext": sec}]), False),
        (mk(containers=[{"name": "signer", "image": "docker.io/evil/signer@sha256:" + "b" * 64, "securityContext": sec}]), False),
        (mk(containers=[{"name": "signer", "image": pin, "securityContext": {**sec, "readOnlyRootFilesystem": False}}]), False),
        (mk(containers=[{"name": "signer", "image": pin, "securityContext": sec, "env": [{"name": "PRIVATE_KEY", "value": "0x123"}]}]), False),
        (mk(approvers=["ops-a", "ops-a"]), False),
        (mk(kms_key_arn="", enclave_attestation=False), False),
        (mk(tier="cold", egress_cidrs=["10.1.0.0/16"]), False),
    ]


def run_signing_eval_suite() -> Dict[str, int]:
    """Compare a naive image-and-namespace baseline against evaluate_signing_workload."""
    cases = _eval_cases()
    baseline_ok = sum(1 for spec, exp in cases if bool(spec.get("namespace") and spec.get("containers")) == exp)
    guard_ok = sum(1 for spec, exp in cases if evaluate_signing_workload(spec).admitted == exp)
    return {"total": len(cases), "baseline_correct": baseline_ok, "guard_correct": guard_ok}


if __name__ == "__main__":
    print(json.dumps(run_signing_eval_suite(), indent=2))
