import pytest
from admission_guard.dlp_guard import (
    DlpTransferGuard,
    DlpPolicyConfig,
    DlpSeverity,
)


@pytest.fixture
def guard():
    return DlpTransferGuard()


def test_normal_secure_transfer_workload_allowed(guard):
    spec = {
        "volumes": [
            {"name": "transfer-cache", "emptyDir": {}},
            {"name": "vault-tls", "secret": {"secretName": "vault-tls-certs"}},
        ],
        "containers": [
            {
                "name": "secure-vault-transfer",
                "image": "dlp/transfer-agent:v2.1",
                "resources": {"limits": {"memory": "1024Mi"}},
                "env": [
                    {
                        "name": "VAULT_API_TOKEN",
                        "valueFrom": {"secretKeyRef": {"name": "vault-creds", "key": "token"}},
                    },
                    {"name": "LOG_LEVEL", "value": "INFO"},
                ],
            }
        ],
    }

    result = guard.validate_workload(spec, namespace="secure-transfer")
    assert result.allowed is True
    assert len(result.violations) == 0
    assert result.risk_score == 0
    assert "passed" in result.message


def test_empty_workload_spec_rejected(guard):
    with pytest.raises(ValueError, match="pod_spec cannot be empty"):
        guard.validate_workload({})


def test_malformed_pod_metadata_raises_validation_error(guard):
    with pytest.raises(TypeError, match="pod_spec must be a dictionary"):
        guard.validate_workload(["invalid-type-list"])  # type: ignore

    with pytest.raises(ValueError, match="volumes field must be a list"):
        guard.validate_workload({"volumes": "invalid-string-volumes"})

    with pytest.raises(ValueError, match="containers field must be a list"):
        guard.validate_workload({"containers": "invalid-string-containers"})


def test_boundary_buffer_size_limit(guard):
    config = DlpPolicyConfig(max_memory_limit_mb=2048, min_memory_limit_mb=256)
    strict_guard = DlpTransferGuard(config=config)

    # Exactly at boundary 2048Mi -> allowed
    spec_boundary = {
        "containers": [
            {
                "name": "worker",
                "resources": {"limits": {"memory": "2048Mi"}},
            }
        ]
    }
    res_boundary = strict_guard.validate_workload(spec_boundary)
    assert res_boundary.allowed is True

    # Exceeding boundary 2049Mi -> violation
    spec_over = {
        "containers": [
            {
                "name": "worker",
                "resources": {"limits": {"memory": "2049Mi"}},
            }
        ]
    }
    res_over = strict_guard.validate_workload(spec_over)
    assert res_over.allowed is False
    assert any(v.rule_id == "DLP-RES-001" for v in res_over.violations)


def test_hostpath_volume_exfiltration_denied(guard):
    spec = {
        "volumes": [
            {"name": "host-root", "hostPath": {"path": "/var/log"}},
        ],
        "containers": [
            {
                "name": "exfil-probe",
                "resources": {"limits": {"memory": "512Mi"}},
            }
        ],
    }

    result = guard.validate_workload(spec, namespace="prod")
    assert result.allowed is False
    assert result.risk_score >= 50
    assert any(v.rule_id == "DLP-VOL-001" and v.severity == DlpSeverity.CRITICAL for v in result.violations)


def test_missing_secret_key_ref_flagged(guard):
    spec = {
        "containers": [
            {
                "name": "api-gateway",
                "resources": {"limits": {"memory": "512Mi"}},
                "env": [
                    {"name": "DATABASE_PASSWORD", "value": "plain-text-db-secret"},
                    {"name": "VAULT_SECRET_KEY", "value": "plain-key-12345"},
                ],
            }
        ]
    }

    result = guard.validate_workload(spec, namespace="transfer")
    assert result.allowed is False
    env_violations = [v for v in result.violations if v.rule_id == "DLP-ENV-001"]
    assert len(env_violations) == 2
    assert "secretKeyRef" in env_violations[0].message


def test_dlp_risk_score_monotonicity_property(guard):
    spec_zero = {
        "containers": [{"name": "clean", "resources": {"limits": {"memory": "512Mi"}}}]
    }
    score_zero = guard.validate_workload(spec_zero).risk_score
    assert score_zero == 0

    spec_one = {
        "containers": [
            {
                "name": "clean",
                "resources": {"limits": {"memory": "512Mi"}},
                "env": [{"name": "AUTH_TOKEN", "value": "secret"}],
            }
        ]
    }
    score_one = guard.validate_workload(spec_one).risk_score
    assert score_one > score_zero

    spec_two = {
        "volumes": [{"name": "danger", "hostPath": {"path": "/etc"}}],
        "containers": [
            {
                "name": "clean",
                "resources": {"limits": {"memory": "512Mi"}},
                "env": [{"name": "AUTH_TOKEN", "value": "secret"}],
            }
        ],
    }
    score_two = guard.validate_workload(spec_two).risk_score
    assert score_two > score_one
