"""Unit tests for signing_workload_guard."""

from __future__ import annotations

import unittest

from admission_guard import (
    SigningWorkloadError,
    SigningWorkloadPolicy,
    evaluate_signing_workload,
    run_signing_eval_suite,
)

_PIN = "dkr.ecr.ap-southeast-1.amazonaws.com/signer@sha256:" + ("a" * 64)
_SEC = {
    "privileged": False,
    "allowPrivilegeEscalation": False,
    "readOnlyRootFilesystem": True,
    "runAsNonRoot": True,
    "capabilities": {"drop": ["ALL"]},
}


def _spec(**overrides):
    base = {
        "name": "tx-signer",
        "namespace": "custody-signing",
        "tier": "warm",
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
        "host_path_volumes": [],
        "approvers": ["ops-a", "sec-b"],
        "kms_key_arn": "arn:aws:kms:ap-southeast-1:123456789012:key/abc",
        "egress_cidrs": ["10.1.0.0/16"],
        "containers": [{"name": "signer", "image": _PIN, "securityContext": dict(_SEC), "env": []}],
    }
    base.update(overrides)
    return base


class SigningWorkloadGuardTests(unittest.TestCase):
    def test_normal_case_admits_hardened_signing_pod(self) -> None:
        res = evaluate_signing_workload(_spec(), kms_checker=lambda _arn: {"active": True})
        self.assertTrue(res.admitted)
        self.assertEqual(res.findings, ())

    def test_empty_input_rejected(self) -> None:
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload({})
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload(_spec(containers=[]))
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload(_spec(name="   "))

    def test_malformed_input_rejected(self) -> None:
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload(_spec(tier="public"))
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload(_spec(egress_cidrs=["not-a-cidr"]))
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload(_spec(), policy=SigningWorkloadPolicy(min_approvals=0))
        with self.assertRaises(SigningWorkloadError):
            evaluate_signing_workload(_spec(containers=[{"name": "signer", "image": ""}]))

    def test_boundary_values_exact_approvals_and_cold_tier(self) -> None:
        pol = SigningWorkloadPolicy(min_approvals=2)
        self.assertTrue(evaluate_signing_workload(_spec(approvers=["a", "b"], tier="cold", egress_cidrs=[]), policy=pol).admitted)
        one_dup = evaluate_signing_workload(_spec(approvers=["a", "a"]), policy=pol)
        self.assertFalse(one_dup.admitted)
        self.assertIn("separation_of_duties", [f.rule_id for f in one_dup.findings])
        cold_net = evaluate_signing_workload(_spec(tier="cold", egress_cidrs=["10.1.0.0/16"]), policy=pol)
        self.assertFalse(cold_net.admitted)
        self.assertIn("cold_tier_airgap", [f.rule_id for f in cold_net.findings])

    def test_dependency_failure_raises_clear_error(self) -> None:
        def boom(_arn: str) -> dict:
            raise TimeoutError("kms endpoint timed out")

        with self.assertRaisesRegex(SigningWorkloadError, "timed out"):
            evaluate_signing_workload(_spec(), kms_checker=boom)
        with self.assertRaisesRegex(SigningWorkloadError, "malformed payload"):
            evaluate_signing_workload(_spec(), kms_checker=lambda _a: {"status": "ok"})
        revoked = evaluate_signing_workload(_spec(), kms_checker=lambda _a: {"active": False})
        self.assertFalse(revoked.admitted)
        self.assertIn("kms_key_inactive", [f.rule_id for f in revoked.findings])

    def test_invariant_never_admits_plaintext_key_or_unpinned_image(self) -> None:
        for env_name in ("PRIVATE_KEY", "MNEMONIC", "SEED_PHRASE", "WALLET_SECRET"):
            r = evaluate_signing_workload(_spec(containers=[{"name": "signer", "image": _PIN, "securityContext": _SEC, "env": [{"name": env_name, "value": "secret"}]}]))
            self.assertFalse(r.admitted, env_name)
        for bad_img in ("dkr.ecr.ap-southeast-1.amazonaws.com/signer:latest", "dkr.ecr.ap-southeast-1.amazonaws.com/signer:v1"):
            r = evaluate_signing_workload(_spec(containers=[{"name": "signer", "image": bad_img, "securityContext": _SEC}]))
            self.assertFalse(r.admitted, bad_img)

    def test_fixed_eval_suite_improves_accuracy(self) -> None:
        report = run_signing_eval_suite()
        self.assertEqual(report["total"], 12)
        self.assertLess(report["baseline_correct"], report["guard_correct"])
        self.assertEqual(report["guard_correct"], 12)


if __name__ == "__main__":
    unittest.main()
