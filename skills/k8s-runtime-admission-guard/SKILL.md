---
name: k8s-runtime-admission-guard
description: Validate Kubernetes AdmissionReview pod specs against Restricted Pod Security Standards, DLP transfer rules, country compliance packs, and output verify-repair rubrics from Claude Code, Codex, or Cursor.
---

# Kubernetes Runtime Admission Guard Skill

## When to use

Use this skill whenever an agent or platform engineer needs to verify a Kubernetes Pod manifest or `AdmissionReview` payload against Pod Security Standards (Restricted profile), Data Loss Prevention (DLP) secret/volume checks, regional compliance packs (`default`, `at`, `gb`, `nz`, `sg`), or AdmissionReview response formatting and repair without manually reading source files or composing Python snippets. Steps 1–5 are strictly read-only; stop for approval from the user before running any command that writes or edits files (such as Step 6 `scripts/watch.py` or passing `--ledger-path`).

## Steps

1. **Verify test environment is healthy**
   Run `pytest -q` before evaluating manifests:
   ```bash
   pytest -q
   ```
   Good result: exits `0` with all tests passing (zero failures or skipped assertions).

2. **Inspect available country packs and staleness status**
   Run `python3 scripts/guard.py packs` to list all compliance packs and check whether any pack's `checked_on` date lags recent watched upstream changes:
   ```bash
   python3 scripts/guard.py packs
   ```
   Good result: exits `0` and prints JSON containing a `"packs"` array with `default`, `at`, `gb`, `nz`, and `sg` entries and `rules > 0`.

3. **Validate an AdmissionReview payload against PSS Restricted and country rules**
   Run `python3 scripts/guard.py validate --file tests/fixtures/skill/admission_review.json --country nz` (or substitute `--country default|at|gb|nz|sg`):
   ```bash
   python3 scripts/guard.py validate --file tests/fixtures/skill/admission_review.json --country nz
   ```
   Good result: exits `0` with `"allowed": true` and `"code": 200` (exit `1` means the pod violated policy; fix the violations printed in `"message"` before retrying; exit `2` indicates invalid arguments or unknown `--country`).

4. **Check Data Loss Prevention (DLP) transfer controls**
   Run `python3 scripts/guard.py dlp --file tests/fixtures/skill/admission_review.json` to verify the workload contains no `hostPath` mounts, plaintext credential environment variables, or unbounded inspection buffers:
   ```bash
   python3 scripts/guard.py dlp --file tests/fixtures/skill/admission_review.json
   ```
   Good result: exits `0` with `"allowed": true` and `"risk_score": 0` (exit `1` lists critical/high DLP rules to fix such as `DLP-VOL-001` or `DLP-ENV-001`).

5. **Score and dry-run repair on AdmissionReview response JSON**
   Run `python3 scripts/guard.py verify-repair --file tests/fixtures/skill/malformed_review.json` against `admission_guard/rubric.json` (pass threshold `90/100`) in read-only mode (omit `--ledger-path` unless file writes are approved):
   ```bash
   python3 scripts/guard.py verify-repair --file tests/fixtures/skill/malformed_review.json
   ```
   Good result: exits `0` with `"final_score": 100`, `"passed": true`, and empty `"human_issues"` (if `"human_issues"` is non-empty, escalate `decision_integrity` to a human reviewer).

6. **Check upstream regulatory source hashes (write operation — stop for approval first)**
   Run `python3 scripts/watch.py --fixture-dir tests/fixtures/watch/pages` (updates `sources.lock.json` and `watch/` files on disk, so stop for approval from the user before running live or mutating `sources.lock.json`):
   ```bash
   python3 scripts/watch.py --fixture-dir tests/fixtures/watch/pages
   ```
   Good result: exits `0` printing `checked=... baselined=... changed=... failed=0`; when real upstream hashes change, review the generated `watch/<pack>/<YYYY-MM-DD>.json` report before approving any pack rule edit.
