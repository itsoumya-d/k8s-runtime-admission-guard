"""Data Loss Prevention (DLP) and Secure Transfer Admission Guard."""

from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any, Dict, List, Optional, Set


class DlpSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class DlpViolation:
    rule_id: str
    target: str
    severity: DlpSeverity
    message: str


@dataclass
class DlpPolicyConfig:
    allowed_volume_types: Set[str] = field(
        default_factory=lambda: {"emptyDir", "configMap", "secret", "projected", "persistentVolumeClaim"}
    )
    max_memory_limit_mb: int = 4096
    min_memory_limit_mb: int = 128
    forbid_plaintext_env_patterns: List[str] = field(
        default_factory=lambda: [r"(?i)password", r"(?i)secret", r"(?i)token", r"(?i)key", r"(?i)auth"]
    )
    exempt_namespaces: Set[str] = field(
        default_factory=lambda: {"kube-system", "kube-public", "kube-node-lease"}
    )


@dataclass
class DlpValidationResult:
    allowed: bool
    violations: List[DlpViolation]
    risk_score: int
    message: str


class DlpTransferGuard:
    """Evaluates Kubernetes pod and transfer workload manifests for DLP and exfiltration vectors."""

    def __init__(self, config: Optional[DlpPolicyConfig] = None):
        self.config = config or DlpPolicyConfig()

    def _parse_memory_mb(self, mem_str: str) -> Optional[int]:
        if not mem_str or not isinstance(mem_str, str):
            return None
        mem = mem_str.strip()
        if mem.endswith("Mi"):
            try:
                return int(mem[:-2])
            except ValueError:
                return None
        if mem.endswith("Gi"):
            try:
                return int(mem[:-2]) * 1024
            except ValueError:
                return None
        if mem.endswith("M"):
            try:
                return int(mem[:-1])
            except ValueError:
                return None
        if mem.endswith("G"):
            try:
                return int(mem[:-1]) * 1000
            except ValueError:
                return None
        return None

    def validate_workload(self, pod_spec: Dict[str, Any], namespace: str = "default") -> DlpValidationResult:
        """Validates workload specification against secure transfer and DLP compliance rules."""
        if not isinstance(pod_spec, dict):
            raise TypeError(f"pod_spec must be a dictionary, got {type(pod_spec).__name__}")
        if not pod_spec:
            raise ValueError("pod_spec cannot be empty")

        if namespace in self.config.exempt_namespaces:
            return DlpValidationResult(
                allowed=True,
                violations=[],
                risk_score=0,
                message=f"Namespace '{namespace}' is exempt from DLP admission policies",
            )

        violations: List[DlpViolation] = []

        # 1. Inspect volumes for unauthorized or exfiltration-prone types (e.g. hostPath)
        volumes = pod_spec.get("volumes", [])
        if not isinstance(volumes, list):
            raise ValueError("volumes field must be a list")

        for vol in volumes:
            if not isinstance(vol, dict):
                continue
            vol_name = vol.get("name", "unnamed")
            vol_types = set(vol.keys()) - {"name"}
            for vt in vol_types:
                if vt == "hostPath":
                    violations.append(
                        DlpViolation(
                            rule_id="DLP-VOL-001",
                            target=f"volume:{vol_name}",
                            severity=DlpSeverity.CRITICAL,
                            message=f"Volume '{vol_name}' mounts hostPath which exposes host data to exfiltration risk",
                        )
                    )
                elif vt not in self.config.allowed_volume_types:
                    violations.append(
                        DlpViolation(
                            rule_id="DLP-VOL-002",
                            target=f"volume:{vol_name}",
                            severity=DlpSeverity.HIGH,
                            message=f"Volume '{vol_name}' uses disallowed volume type '{vt}'",
                        )
                    )

        # 2. Inspect containers for plaintext sensitive environment variables & buffer limits
        containers = pod_spec.get("containers", [])
        if not isinstance(containers, list):
            raise ValueError("containers field must be a list")
        if not containers:
            violations.append(
                DlpViolation(
                    rule_id="DLP-SPEC-001",
                    target="spec.containers",
                    severity=DlpSeverity.HIGH,
                    message="Workload specifies no containers",
                )
            )

        for container in containers:
            if not isinstance(container, dict):
                continue
            c_name = container.get("name", "unnamed")
            env_vars = container.get("env", [])
            if isinstance(env_vars, list):
                for ev in env_vars:
                    if not isinstance(ev, dict):
                        continue
                    env_name = ev.get("name", "")
                    value = ev.get("value")
                    value_from = ev.get("valueFrom")
                    if value is not None and not value_from:
                        for pattern in self.config.forbid_plaintext_env_patterns:
                            if re.search(pattern, env_name):
                                violations.append(
                                    DlpViolation(
                                        rule_id="DLP-ENV-001",
                                        target=f"container:{c_name}:env:{env_name}",
                                        severity=DlpSeverity.HIGH,
                                        message=f"Sensitive env var '{env_name}' is hardcoded in plaintext; use secretKeyRef",
                                    )
                                )
                                break

            # Resource buffer bounds
            resources = container.get("resources", {})
            limits = resources.get("limits", {}) if isinstance(resources, dict) else {}
            mem_limit_str = limits.get("memory") if isinstance(limits, dict) else None
            if mem_limit_str:
                mb = self._parse_memory_mb(str(mem_limit_str))
                if mb is not None:
                    if mb > self.config.max_memory_limit_mb:
                        violations.append(
                            DlpViolation(
                                rule_id="DLP-RES-001",
                                target=f"container:{c_name}",
                                severity=DlpSeverity.MEDIUM,
                                message=f"Memory limit {mb}Mi exceeds DLP inspection ceiling {self.config.max_memory_limit_mb}Mi",
                            )
                        )
                    elif mb < self.config.min_memory_limit_mb:
                        violations.append(
                            DlpViolation(
                                rule_id="DLP-RES-002",
                                target=f"container:{c_name}",
                                severity=DlpSeverity.MEDIUM,
                                message=f"Memory limit {mb}Mi is below minimum required for inline inspection {self.config.min_memory_limit_mb}Mi",
                            )
                        )

        weights = {
            DlpSeverity.LOW: 5,
            DlpSeverity.MEDIUM: 15,
            DlpSeverity.HIGH: 30,
            DlpSeverity.CRITICAL: 50,
        }
        total_risk = sum(weights.get(v.severity, 10) for v in violations)
        allowed = len(violations) == 0

        summary = (
            "DLP admission validation passed"
            if allowed
            else f"DLP admission rejected with {len(violations)} violation(s)"
        )

        return DlpValidationResult(
            allowed=allowed,
            violations=violations,
            risk_score=total_risk,
            message=summary,
        )
