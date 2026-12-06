import os
import warnings
from pathlib import Path
from typing import List, Dict, Any, Set, Optional
from .country_packs import get_pack_freshness, load_country_pack
from .models import (
    PodSpec,
    ContainerSpec,
    AdmissionReviewRequest,
    AdmissionReviewResponse,
)


class AdmissionValidator:
    """Validating Admission Controller for Kubernetes Pod Security Standards (Restricted)."""

    def __init__(
        self,
        exempt_namespaces: Optional[Set[str]] = None,
        country: Optional[str] = None,
        timezone: Optional[str] = None,
        watch_path: Optional[Path] = None,
    ):
        self.exempt_namespaces: Set[str] = exempt_namespaces or {
            "kube-system",
            "kube-public",
            "kube-node-lease",
        }
        chosen_country = country if country is not None else os.environ.get("ADMISSION_GUARD_COUNTRY", "default")
        self.country = chosen_country.strip().lower() if isinstance(chosen_country, str) else ""
        self.timezone = timezone if timezone is not None else (
            os.environ.get("ADMISSION_GUARD_TIMEZONE") or os.environ.get("TZ") or None
        )
        self.pack = load_country_pack(self.country)
        self.pack_freshness = get_pack_freshness(
            self.country,
            tz_name=self.timezone,
            watch_path=watch_path,
        )
        if self.pack_freshness.warning:
            warnings.warn(self.pack_freshness.warning, UserWarning, stacklevel=2)

    def evaluate_container_security(self, container: ContainerSpec) -> List[str]:
        violations: List[str] = []
        sec = container.security_context

        if not sec:
            violations.append(f"container '{container.name}' is missing securityContext")
            return violations

        if sec.privileged:
            violations.append(f"container '{container.name}' must not run as privileged")

        if sec.allow_privilege_escalation is not False:
            violations.append(
                f"container '{container.name}' must explicitly set allowPrivilegeEscalation: false"
            )

        if sec.run_as_non_root is not True:
            violations.append(
                f"container '{container.name}' must explicitly set runAsNonRoot: true"
            )

        if sec.read_only_root_filesystem is not True:
            violations.append(
                f"container '{container.name}' must set readOnlyRootFilesystem: true"
            )

        caps = sec.capabilities
        if not caps or "ALL" not in [c.upper() for c in caps.drop]:
            violations.append(
                f"container '{container.name}' must drop 'ALL' capabilities"
            )

        return violations

    def evaluate_pod_security(self, spec: PodSpec) -> List[str]:
        violations: List[str] = []

        if spec.host_network:
            violations.append("pod must not share host network namespace (hostNetwork: true)")
        if spec.host_pid:
            violations.append("pod must not share host PID namespace (hostPID: true)")
        if spec.host_ipc:
            violations.append("pod must not share host IPC namespace (hostIPC: true)")

        for c in spec.containers:
            violations.extend(self.evaluate_container_security(c))
        for c in spec.init_containers:
            violations.extend(self.evaluate_container_security(c))

        if self.country != "default":
            violations.extend(self._evaluate_country_rules(spec))

        return violations

    def _evaluate_country_rules(self, spec: PodSpec) -> List[str]:
        violations: List[str] = []
        annotations = spec.annotations or {}
        for rule in self.pack.get("rules", []):
            rid = rule.get("id", "UNKNOWN")
            vals = rule.get("values") or {}
            key = vals.get("annotation_key")
            if not key:
                continue
            raw = annotations.get(key)
            if "required_value" in vals:
                if raw != vals["required_value"]:
                    violations.append(
                        f"[{rid}] annotation '{key}' must equal '{vals['required_value']}' ({rule.get('source_url')})"
                    )
            elif "allowed_values" in vals:
                if raw not in vals["allowed_values"]:
                    violations.append(
                        f"[{rid}] annotation '{key}' must be one of {vals['allowed_values']} ({rule.get('source_url')})"
                    )
            elif "max_hours" in vals:
                try:
                    hours = int(str(raw))
                except (TypeError, ValueError):
                    violations.append(
                        f"[{rid}] annotation '{key}' must be an integer <= {vals['max_hours']} hours ({rule.get('source_url')})"
                    )
                    continue
                if hours <= 0 or hours > int(vals["max_hours"]):
                    violations.append(
                        f"[{rid}] annotation '{key}'={hours}h exceeds maximum {vals['max_hours']}h ({rule.get('source_url')})"
                    )
        return violations

    def handle_admission_review(self, review_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Process v1.AdmissionReview request dict and return response dict."""
        req_raw = review_dict.get("request", {})
        req = AdmissionReviewRequest(
            uid=req_raw.get("uid", ""),
            namespace=req_raw.get("namespace", "default"),
            operation=req_raw.get("operation", "CREATE"),
            object=req_raw.get("object", {}),
        )

        # Namespace exemptions
        if req.namespace in self.exempt_namespaces:
            return self._build_response(req.uid, allowed=True, message="Exempt system namespace")

        spec_raw = dict(req.object.get("spec", {}))
        metadata = req.object.get("metadata") or {}
        if isinstance(metadata, dict) and "annotations" in metadata and "annotations" not in spec_raw:
            spec_raw["annotations"] = metadata.get("annotations") or {}
        try:
            pod_spec = PodSpec.model_validate(spec_raw)
        except Exception as e:
            return self._build_response(
                req.uid, allowed=False, status_code=400, message=f"Invalid PodSpec schema: {str(e)}"
            )

        violations = self.evaluate_pod_security(pod_spec)
        if violations:
            msg = f"Pod security validation failed: {'; '.join(violations)}"
            return self._build_response(req.uid, allowed=False, status_code=403, message=msg)

        return self._build_response(req.uid, allowed=True, message="Pod passed Restricted security standards")

    def _build_response(
        self, uid: str, allowed: bool, status_code: int = 200, message: Optional[str] = None
    ) -> Dict[str, Any]:
        resp = AdmissionReviewResponse(
            uid=uid,
            allowed=allowed,
            status_code=status_code,
            message=message,
        )
        return {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": {
                "uid": resp.uid,
                "allowed": resp.allowed,
                "status": {
                    "code": resp.status_code,
                    "message": resp.message or "",
                },
            },
        }
