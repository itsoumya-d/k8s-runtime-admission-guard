# Kubernetes Runtime Admission Guard

Python library, CLI, and Go parity core that validates Kubernetes Pod specifications and `AdmissionReview` requests against the Pod Security Standards (Restricted profile), DLP transfer rules, and regional compliance packs (`default`, `at`, `gb`, `in`, `nl`, `nz`, `sg`). It does not include a webhook server.

## Verified Status & Numbers

- **Verify-and-repair admission loop (`admission_guard.verify_repair`):** **`4 / 12`** (verify-only baseline) -> **`12 / 12`** cases passed (`python3 -c "from admission_guard.verify_repair import run_verify_repair_eval; print(run_verify_repair_eval())"`)
- **Automated tests:** **`120` Python tests passing** (`6.84s`, `pytest -q`) + **`7 / 7` Go tests passing** with `-race` (`go/reconcilepipelinebatch`, parity against `fixtures/reconcilepipelinebatch.json`).
- **Rule pack coverage:** **`7` packs** (`default`, `at`, `gb`, `in`, `nl`, `nz`, `sg`), upstream references pinned in `sources.lock.json` and monitored daily.
- **Latest `main` CI run:** [`52653651661`](https://github.com/itsoumya-d/k8s-runtime-admission-guard/actions/runs/52653651661) (green).

## Run Locally

```bash
python3 -m pip install -e ".[test]"
pytest -q
python3 -c "from admission_guard.verify_repair import run_verify_repair_eval; print(run_verify_repair_eval())"
cd go && go test -race ./...
```

## Key Security Policies Enforced
- **Privilege Escalation Prevention**: Rejects pods running with `allowPrivilegeEscalation: true`.
- **Root User Execution Denial**: Blocks containers running as `root` (`runAsNonRoot: true` required).
- **Read-Only Root Filesystem**: Enforces `readOnlyRootFilesystem: true` to prevent runtime container tampering.
- **Linux Capability Drops**: Demands `ALL` capabilities dropped, allowing only designated unprivileged overrides.
- **Host Namespace Isolation**: Prevents `hostPID`, `hostIPC`, and `hostNetwork` access.

## Secure Transfer DLP Guard

`DlpTransferGuard` (`admission_guard/dlp_guard.py`) enforces Data Loss Prevention (DLP) and secure transfer policies on Kubernetes workload manifests before deployment to high-security clusters.

### Enforced Protections
- **Host Data Exfiltration Prevention**: Rejects pods mounting `hostPath` volumes (`DLP-VOL-001`) with critical severity.
- **Plaintext Secret Injection Defense**: Flags environment variables whose names suggest a secret (password, secret, token, key, auth) when they carry a literal value instead of a `valueFrom` reference such as `secretKeyRef` (`DLP-ENV-001`).
- **Inspection Buffer Bounds**: Enforces memory limit ceilings and floors so inline streaming transfer scanners have predictable memory allocation without risking OOMKills (`DLP-RES-001`, `DLP-RES-002`).
- **Deterministic Risk Scoring**: Generates monotonic aggregate risk scores for security telemetry and policy audit logging.

### Runnable Example

```python
from admission_guard import DlpTransferGuard, DlpPolicyConfig

guard = DlpTransferGuard()

workload_spec = {
    "volumes": [{"name": "buffer", "emptyDir": {}}],
    "containers": [
        {
            "name": "secure-vault-service",
            "image": "vault/transfer:v1.0",
            "resources": {"limits": {"memory": "1024Mi"}},
            "env": [
                {
                    "name": "VAULT_TOKEN",
                    "valueFrom": {"secretKeyRef": {"name": "vault-creds", "key": "token"}},
                }
            ],
        }
    ],
}

result = guard.validate_workload(workload_spec, namespace="secure-transfer")
if not result.allowed:
    print(f"Rejected: {result.message}")
    for violation in result.violations:
        print(f" - [{violation.severity}] {violation.rule_id}: {violation.message}")
else:
    print("Workload passed DLP secure transfer admission checks.")
```

### Limits
- Manifest-level admission policy engine; runtime network packet egress filtering should be paired with Kubernetes NetworkPolicies or an eBPF service mesh.

## Country Compliance Packs

Rules as of 2026-12-25.

| Country | Pack Path | Governing Frameworks |
|---|---|---|
| `default` | `packs/default/rules.json` | Kubernetes Pod Security Standards (Restricted) |
| `at` (Austria) | `packs/at/rules.json` | DSG / GDPR Art. 32 & 33 (DSB), NISG 2026 / NIS2 Art. 21 & 23 (BCS) |
| `gb` (United Kingdom) | `packs/gb/rules.json` | UK GDPR & DPA 2018 Security, 72h Breach Notification, Transfers (ICO) |
| `in` (India) | `packs/in/rules.json` | IT Act s.70B(6) Directions (CERT-In) & DPDP Rules 2025 Rules 6–7 (MeitY) |
| `nl` (Netherlands) | `packs/nl/rules.json` | Cyberbeveiligingswet / NIS2 (`zorgplicht`, `meldplicht` 24h, `registratieplicht`) & AVG storage limitation (NCSC-NL) |
| `nz` (New Zealand) | `packs/nz/rules.json` | Privacy Act 2020 IPP 5, IPP 9 & IPP 12 (OPC NZ) |
| `sg` (Singapore) | `packs/sg/rules.json` | PDPA 2012 Part 6 & Part 6A (PDPC), Cybersecurity Act 2018 s.14(1) (CSA) |

Pass `country` explicitly to `AdmissionValidator(country="at")`, `AdmissionValidator(country="gb")`, `AdmissionValidator(country="in")`, `AdmissionValidator(country="nl")`, `AdmissionValidator(country="nz")`, or `AdmissionValidator(country="sg")`. Unknown country codes raise a `ValueError` rather than falling back silently. All verified official source URLs and check dates are pinned in `sources.lock.json`.

Measured NZ control coverage (`pytest tests/test_country_pack_nz.py -v`): `0/4` NZ controls before -> `4/4` NZ controls (`6/6` tests passing in ~0.2 s) after.
Measured GB control coverage (`pytest tests/test_country_pack_gb.py -v`): `0/3` UK worked-example checks before -> `3/3` UK worked-example checks (`5/5` tests passing in ~0.2 s) after.
Measured IN control coverage (`pytest tests/test_country_pack_in.py -v`): `0/5` India controls before -> `5/5` controls (`6/6` tests passing in ~0.2 s) after.
Measured NL control coverage (`pytest tests/test_country_pack_nl.py -v`): `0/4` Netherlands controls before -> `4/4` controls (`6/6` tests passing in ~0.2 s) after.

### How it stays current

`scripts/watch.py` watches every source in `sources.lock.json`, one per pack (`pack` field: `default`, `at`, `gb`, `nz`, `sg`). A GitHub Actions workflow runs it daily at 06:00 UTC (and on manual dispatch): it fetches each official page, strips the markup, and hashes the normalized text. The first run baselines each source — hash pinned in `sources.lock.json`, stripped text snapshot under `watch/text/<pack>/`, no report. When a hash changes, it writes one dated report `watch/<pack>/<YYYY-MM-DD>.json` (url, authority, old/new hash, changed lines), updates that snapshot and `watch/latest.json`, and the workflow commits only those watch files plus lock hashes and opens a `Source changed: ...` issue for a human to review. A page that is down, slow or blocked is caught per source, listed as `FAILED <url>: <error>`, and retried tomorrow — the watch run itself exits 0 and never turns red for a dead page. **The watcher never edits a rule**: `packs/*/rules.json` changes only when a human approves them after reviewing the dated report.

At runtime, `AdmissionValidator(country=..., timezone=...)` (or `ADMISSION_GUARD_COUNTRY` and `ADMISSION_GUARD_TIMEZONE`/`TZ` environment settings, defaulting to the system time zone) automatically runs `get_pack_freshness(country, tz_name=...)` against `watch/latest.json`. When the latest watched source change for that country is newer than the pack's `checked_on` date, it emits a `UserWarning` (`self.pack_freshness.stale=True`) without blocking admission decisions (missing watch data warns instead of raising).

Measured offline first result (`python3 scripts/watch.py --fixture-dir tests/fixtures/watch/pages` baseline + one-line-change runs): **0.17 s total, exactly one dated report written**; unchanged pages write nothing. Runtime validator freshness coverage (`pytest -v tests/test_validator_freshness.py`): **0/6 before -> 6/6 wired checks green**. See `tests/test_daily_watch.py` and `tests/test_validator_freshness.py`.

### Not covered yet
- New Zealand Information Security Manual (NZISM) cryptographic key-derivation floors and Health Information Privacy Code sector rules beyond Privacy Act 2020 IPP 5, 9, and 12.
- Sector-specific Austrian NISG entity size/revenue qualification thresholds (consolidated RIS statutory text unavailable due to automated traffic gating at verification time).
- Financial-sector DORA/FMA technical sub-ordinances for Austrian credit institutions.
- UK NIS Regulations 2018 (SI 2018/506) essential-service operator thresholds and FCA/PRA operational resilience incident rules (source pages did not return full static text at verification time).
- MAS Technology Risk Management (TRM) 1-hour financial institution notification rules (MAS incident portal page did not resolve directly during verification).
- PDPA First/Second Schedule consent exceptions and Cybersecurity (Amendment) Act 2024 Part 3A sector schedules beyond CII incident reporting.
- India DPDP Rules 2025 Third Schedule class-specific 48h pre-erasure notices, Consent Manager Indian-incorporation rules, and RBI/SEBI/DoT 5-year subscriber KYC rules under CERT-In Clauses (v)–(vi).
- Netherlands Autoriteit Persoonsgegevens 72-hour personal data breach reporting portal rules and UAVG sector-specific exemptions (`autoriteitpersoonsgegevens.nl` returned HTTP 403 to automated verification on `2026-12-25`, so those rules were left out rather than guessed).

Not legal or tax advice - check the official source.

## Output Verification & Repair Loop

`admission_guard/verify_repair.py` scores every `AdmissionReview` output from `0` to `100` against `admission_guard/rubric.json` (pass threshold: `90`, `max_rounds: 3`), repairs only mechanical schema/format/range defects while writing one JSONL line per round to a caller ledger, and escalates non-mechanical policy conflicts (`decision_integrity`) for human review without guessing `response.allowed`.

### Rubric (`admission_guard/rubric.json`)

| Check ID | Field | Weight | Repairable Mechanically |
|---|---|---|---|
| `api_version_v1` | `apiVersion` | 15 | Yes |
| `kind_admission_review` | `kind` | 15 | Yes |
| `response_uid_format` | `response.uid` | 15 | Yes |
| `status_code_range` | `response.status.code` | 20 | Yes |
| `status_message_present` | `response.status.message` | 15 | Yes |
| `decision_integrity` | `response.allowed` | 20 | No (human review) |

### Before / After Example & Benchmark

```bash
python3 -c 'from admission_guard import run_verify_repair_eval, run_verify_repair_loop; rep = run_verify_repair_loop({"apiVersion": "v1alpha1", "kind": "WrongKind", "response": {"uid": "", "allowed": True, "status": {"code": 999, "message": ""}}}, fallback_uid="uid-demo"); print(f"before={rep.initial_verification.score}/100 after={rep.final_verification.score}/100 rounds={rep.rounds_executed}"); print(run_verify_repair_eval())'
# before=20/100 after=100/100 rounds=1
# VerifyRepairEvalSummary(total_cases=12, verify_only_passed=4, loop_passed=12)
```

### Limits (Not Covered Yet)
- Evaluates `AdmissionReview` response contracts only; semantic policy decisions (`allowed: bool` vs violation text) are never synthesized automatically and always require human inspection.

## Use it from an agent

Install the skill (`skills/k8s-runtime-admission-guard/SKILL.md`) for Claude Code, Codex, or Cursor:
```bash
git clone https://github.com/itsoumya-d/k8s-runtime-admission-guard.git && cd k8s-runtime-admission-guard
python3 -m pip install -e ".[test]"
mkdir -p ~/.claude/skills && ln -sfn "$(pwd)/skills/k8s-runtime-admission-guard" ~/.claude/skills/k8s-runtime-admission-guard
```
First prompt to give:
`Use k8s-runtime-admission-guard to verify packs, validate tests/fixtures/skill/admission_review.json with --country nz, run the DLP check, and stop before any file-modifying command.`

Measured on this laptop: `4` manual README/inline-Python commands before -> `1` CLI command per check after (`0.242 s` `guard.py validate`, `0.112 s` `guard.py dlp`, `0.115 s` `guard.py verify-repair`). Note: `scripts/guard.py` handles AdmissionReview/DLP/pack checks locally; cluster webhook TLS termination and live API-server `ValidatingWebhookConfiguration` deployment remain outside this CLI scope.

## Pipeline Lineage & Batch Reconciliation Guard

`admission_guard.lineage_reconcile` (`python3 scripts/guard.py reconcile --file <json>`) checks 5 governance controls across batch ETL/ELT runs: acyclic source-to-target lineage reachability (`CTRL-LIN-001`), row-count reconciliation (`CTRL-REC-ROW`), integer monetary reconciliation (`CTRL-REC-AMT`), semantic column drift (`CTRL-SCH-001`), and null-rate bounds (`CTRL-QUA-001`), returning typed errors (`TimeoutError`, `FileNotFoundError`, `ConnectorError`) when upstream connectors fail.

### Runnable Example & Measured Result

```bash
pytest -v tests/test_lineage_reconcile.py
python3 scripts/guard.py reconcile --file tests/fixtures/lineage_batch.json
```

Measured with `pytest -v tests/test_lineage_reconcile.py`: **`0/5` governance controls checked before -> `5/5` controls checked (`7/7` tests passing)** on `tests/fixtures/lineage_batch.json` (`passed: true`, deterministic 16-char `lineage_digest`).

### Limits
- Validates metadata contracts and reconciliation totals in memory or JSON fixtures; executing SQL/PySpark transforms against remote warehouse engines is outside this offline guard.

## Customer Workflow & Deployment Readiness Guard

`admission_guard.workflow_discovery_guard` (`python3 scripts/guard.py discover --file <json>`) audits five operational readiness controls before deploying a backend, API, database, or AI workflow into production: discovery acceptance metrics and IaC governance (`CTRL-DISC-001`), API/DB TLS, RBAC, latency SLA, and embedded secret redaction (`CTRL-API-001` / `CTRL-SEC-001`), AI eval score floors, prompt-injection guards, and human-in-the-loop write approvals (`CTRL-AI-001`), OTel traces/logs/health probes (`CTRL-OBS-001`), and verified rollback/RTO bounds (`CTRL-REL-001`).

### Runnable Example & Measured Result

```bash
python3 scripts/guard.py discover --file tests/fixtures/workflow_discovery_ready.json
pytest -v tests/test_workflow_discovery_guard.py
```

Measured on `tests/fixtures/workflow_discovery_cases.json`: **`5/12` schema-only baseline -> `12/12` guarded readiness checks (`6/6` tests passing)** (`1` CLI command from clean clone to exit code `0`/`1`/`2`).

### Limits
- Evaluates declarative workflow, SLA, and eval JSON contracts via `WorkflowProbe` offline; live cluster synthetic traffic probing and remote secret-manager rotation remain external.

## Intake Commit Gate Integration (govpass)

Together with [`govpass`](https://github.com/itsoumya-d/govpass), `python3 scripts/guard.py validate` gates automated applicant intake determinations behind Kubernetes Pod security and jurisdiction policy checks (`6/12` baseline -> `12/12` combined gate).

Run from `govpass`: `K8S_ADMISSION_GUARD_REPO=/path/to/k8s-runtime-admission-guard node integrations/k8s-runtime-admission-guard/example.mjs`

## LLM Content Guard (PII, Prompt Injection & Data Leakage)

`admission_guard.llm_content_guard` (`python3 scripts/guard.py guard-llm --file <json>`) screens LLM prompts, assistant replies, and tool outputs offline with zero external dependencies: it redacts email, SSN, payment card, and phone PII (`PII-*`), blocks instruction-override, guardrail-bypass, and system-prompt exfiltration attempts (`INJ-*`), and blocks plus masks leaked API keys, AWS keys, Bearer tokens, and private key headers (`LEAK-*`). Custom rules can be loaded via `rules_path` or `policy_loader` with explicit `ContentGuardError` failures.

### Runnable Example & Measured Result

```bash
python3 -c 'import json; from pathlib import Path; from admission_guard import evaluate_llm_content_cases; print(evaluate_llm_content_cases(json.loads(Path("tests/fixtures/llm_content_eval.json").read_text()))["accuracy"])'
pytest -v tests/test_llm_content_guard.py
```

Measured on `tests/fixtures/llm_content_eval.json`: **`0/12` (no LLM content guard) -> `12/12` (`1.0` accuracy, `8/8` tests passing)**.

### Limits
- Uses deterministic regex rules offline; paraphrased multi-turn prompt injections, non-Latin PII scripts, and context-dependent semantic leakage require model-based evaluation outside this stdlib guard.

## Frontend-Backend API Contract & Scalability Guard

`admission_guard.api_contract_guard` (`python3 scripts/guard.py contract --file <json>`) validates full-stack frontend-to-backend HTTP/schema contracts (`API-CTR-001`, `API-CTR-002`), wildcard CORS-with-credentials / auth / rate-limit controls (`API-SEC-001`, `API-SEC-002`), and p95 latency, payload size, and list pagination budgets (`API-PERF-001`) offline before workload admission.

### Runnable Example & Measured Result

```bash
python3 -m admission_guard.api_contract_guard
pytest -v tests/test_api_contract_guard.py
```

Measured across the 6-case suite in `evaluate_api_contract_cases`: route-presence baseline scores **2 / 6 (0.333)** -> contract/security/latency admission guard scores **6 / 6 (1.000)** (`7 / 7` tests passing).

### Limits
- Evaluates declared frontend/backend schemas, auth/CORS flags, and latency/payload budgets offline; live HTTP probing and runtime APM tracing remain external.

## Integration: `ui-pattern-indexer`

Together, [`ui-pattern-indexer`](https://github.com/itsoumya-d/ui-pattern-indexer) and `k8s-runtime-admission-guard` validate indexed UI route patterns against backend field schemas, CORS/auth/rate-limit controls, and latency/pagination budgets via `python3 scripts/guard.py contract --file <json>`.
Run from `ui-pattern-indexer`: `GUARD_REPO_PATH=/path/to/k8s-runtime-admission-guard node integrations/k8s-runtime-admission-guard/example.mjs` (`6 / 6` fixture routes matched: `2` admitted, `4` rejected).

## Speech & Audio Dataset QC & Domain-Lexicon Gate

`admission_guard.speech_dataset_qc` (`evaluate_audio_dataset`, `load_domain_lexicon`, `DatasetQcPolicy`) cleans, filters, deduplicates, labels, and evaluates speech/audio training manifests offline with zero external dependencies: it enforces duration bounds (`QC-DUR-001`), SNR floors (`QC-SNR-001`), allowed sample rates (`QC-SR-001`), transcript noise-token ratios (`QC-TXT-001`/`QC-TXT-002`), SHA-256 deduplication (`QC-DUP-001`), and keyword/domain-lexicon recall (`QC-LEX-001`).

### Runnable Example & Measured Result

```bash
python3 -c 'from admission_guard import evaluate_audio_dataset; b=[{"clip_id":f"c{i}","transcript":f"Utterance {i} evaluation","duration_s":2.0,"snr_db":20.0 if i%5 else 3.0,"sample_rate_hz":16000} for i in range(500)]; r=evaluate_audio_dataset(b, domain_terms={"utterance","evaluation"}); print(r.rows_in, r.rows_accepted, r.rows_rejected, r.p95_ms)'
pytest -v tests/test_speech_dataset_qc.py
```

Measured on 500 synthetic records (with 100 low-SNR defects): **no QC gate (`500` accepted) -> `400` accepted / `100` rejected (`rows_in = rows_accepted + rows_rejected`, `p95_ms = 0.0045 ms/record`), `8/8` tests passing in `0.20 s`**.

### Limits
- Operates on structured manifest metadata and text transcripts offline; acoustic SNR estimation, raw waveform decoding, and distributed Spark/Ray scheduling remain external.

## Native core (Go)

`go/reconcilepipelinebatch` is the Go version of `reconcile_pipeline_batch` in `admission_guard/lineage_reconcile.py`. It validates pipeline lineage DAG reachability and acyclicity, row and monetary reconciliation, required schema columns, and null-rate ceilings with matching canonical SHA-256 digests.

Why native: It runs with only the Go standard library without a Python runtime, rejects missing or malformed fields explicitly with sentinel errors, and keeps byte-for-byte digest parity with Python.

Run its tests: `cd go && go test -race ./...`

Parity: the Go code and the original give the same answer on all 12 cases of `fixtures/reconcilepipelinebatch.json`, which `scripts/native_fixtures.py` writes by running the original.

## Isolated Signing Workload Guard (`signing_workload_guard`)

`admission_guard.signing_workload_guard` (`SigningWorkloadPolicy`, `SigningGuardResult`, `SigningWorkloadError`, `evaluate_signing_workload`, `run_signing_eval_suite`) checks Kubernetes key-signing and custody pod specs for namespace isolation, `hostNetwork`/`hostPID`/`hostIPC` and `hostPath` bans, `@sha256` image-digest pinning on allowlisted registries, non-root read-only container hardening with `capabilities.drop=["ALL"]`, plaintext key env-var bans, distinct multi-party approvals, KMS/enclave attestation (with optional injected `kms_checker`), and cold-tier egress airgap rules.

Run: `python3 -m admission_guard.signing_workload_guard` and `python3 -m pytest tests/test_signing_workload_guard.py -v` (`7 / 7` passing in `0.84 s`).

Measured on the 12-case deterministic suite (`run_signing_eval_suite`): naive namespace-and-container baseline `2 / 12` -> hardened guard **`12 / 12`**. Limits: validates declarative specs and injected KMS checks offline; does not talk to live Kubernetes API servers, HSM devices, or AWS KMS endpoints.

## Incremental Change Review & Release Gate (`release_gate`)

`admission_guard.release_gate` (`evaluate_release_increment`, `evaluate_release_increments`, `ReleaseGatePolicy`, `ReleaseGateError`) evaluates each release increment across `9` deterministic gates covering performance (`p95_latency_ms`, `bundle_kb`), accessibility (`a11y_violations`, WCAG `min_contrast_ratio >= 4.5`), security (`high_vulns`, `secrets_found`), reliability/testing (`test_coverage_pct`, `rollback_ready`), and code-review approvals (`code_review_approvals`), with exact conservation (`checks_total == checks_passed + checks_failed`) and a canonical 16-char SHA-256 `decision_digest`.

Run: `pytest -v tests/test_release_gate.py` (`0/7` checks before -> `7/7` passing; on a 6-increment batch with 5 defects, `1` allowed / `5` blocked). Limits: evaluates declared metrics and optional `evidence_loader` callbacks offline rather than polling live CI/APM servers directly.
