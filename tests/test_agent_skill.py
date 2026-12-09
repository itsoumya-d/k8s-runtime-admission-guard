import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_PATH = ROOT / "skills" / "k8s-runtime-admission-guard" / "SKILL.md"
README_PATH = ROOT / "README.md"
ADMISSION_FIXTURE = ROOT / "tests" / "fixtures" / "skill" / "admission_review.json"
MALFORMED_FIXTURE = ROOT / "tests" / "fixtures" / "skill" / "malformed_review.json"


def _run(cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def test_skill_markdown_contract():
    text = SKILL_PATH.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    assert "k8s-runtime-admission-guard" in text
    assert "## When to use" in text
    steps = re.findall(r"^\d+\.\s+\*\*.+?\*\*", text, flags=re.M)
    assert len(steps) >= 5
    for cmd in (
        "pytest -q",
        "python3 scripts/guard.py packs",
        "python3 scripts/guard.py validate --file tests/fixtures/skill/admission_review.json --country nz",
        "python3 scripts/guard.py dlp --file tests/fixtures/skill/admission_review.json",
        "python3 scripts/guard.py verify-repair --file tests/fixtures/skill/malformed_review.json",
        "python3 scripts/watch.py --fixture-dir tests/fixtures/watch/pages",
    ):
        assert f"`{cmd}`" in text, f"Missing exact skill command: {cmd}"
    assert "stop for approval" in text.lower()
    readme = README_PATH.read_text(encoding="utf-8")
    assert "## Use it from an agent" in readme


def test_skill_steps_end_to_end(tmp_path):
    r_packs = _run([sys.executable, "scripts/guard.py", "packs"])
    assert r_packs.returncode == 0, r_packs.stderr
    packs = json.loads(r_packs.stdout)
    assert any(p["country"] == "nz" for p in packs["packs"])

    r_val = _run([
        sys.executable, "scripts/guard.py", "validate",
        "--file", str(ADMISSION_FIXTURE), "--country", "nz",
    ])
    assert r_val.returncode == 0, r_val.stderr
    val_out = json.loads(r_val.stdout)
    assert val_out["response"]["allowed"] is True
    assert val_out["response"]["status"]["code"] == 200

    r_dlp = _run([sys.executable, "scripts/guard.py", "dlp", "--file", str(ADMISSION_FIXTURE)])
    assert r_dlp.returncode == 0, r_dlp.stderr
    dlp_out = json.loads(r_dlp.stdout)
    assert dlp_out["allowed"] is True
    assert dlp_out["risk_score"] == 0

    r_rep = _run([
        sys.executable, "scripts/guard.py", "verify-repair",
        "--file", str(MALFORMED_FIXTURE), "--fallback-uid", "skill-rep-001",
    ])
    assert r_rep.returncode == 0, r_rep.stderr
    rep_out = json.loads(r_rep.stdout)
    assert rep_out["initial_score"] == 20
    assert rep_out["final_score"] == 100
    assert rep_out["passed"] is True
    assert rep_out["rounds_executed"] == 1

    # Run watcher against an isolated copy so repository lock/watch files stay clean
    iso_root = tmp_path / "watch_repo"
    (iso_root / "watch").mkdir(parents=True)
    lock_copy = iso_root / "sources.lock.json"
    shutil.copy2(ROOT / "sources.lock.json", lock_copy)
    r_watch = _run([
        sys.executable, "scripts/watch.py",
        "--lock", str(lock_copy),
        "--root", str(iso_root),
        "--fixture-dir", str(ROOT / "tests" / "fixtures" / "watch" / "pages"),
        "--today", "2026-12-06",
    ])
    assert r_watch.returncode == 0, r_watch.stderr
    assert "changed=" in r_watch.stdout


def test_guard_rejects_violations_and_bad_inputs(tmp_path):
    bad_pod = json.loads(ADMISSION_FIXTURE.read_text(encoding="utf-8"))
    bad_pod["request"]["object"]["spec"]["hostNetwork"] = True
    bad_pod["request"]["object"]["spec"]["volumes"] = [{"name": "host", "hostPath": {"path": "/etc"}}]
    bad_path = tmp_path / "bad_pod.json"
    bad_path.write_text(json.dumps(bad_pod), encoding="utf-8")

    r_deny = _run([sys.executable, "scripts/guard.py", "validate", "--file", str(bad_path), "--country", "nz"])
    assert r_deny.returncode == 1
    assert json.loads(r_deny.stdout)["response"]["allowed"] is False

    r_dlp_deny = _run([sys.executable, "scripts/guard.py", "dlp", "--file", str(bad_path)])
    assert r_dlp_deny.returncode == 1
    assert json.loads(r_dlp_deny.stdout)["allowed"] is False

    r_bad_country = _run([sys.executable, "scripts/guard.py", "validate", "--file", str(ADMISSION_FIXTURE), "--country", "xx"])
    assert r_bad_country.returncode == 2
    assert "Next:" in r_bad_country.stderr

    r_missing = _run([sys.executable, "scripts/guard.py", "validate", "--file", str(tmp_path / "missing.json")])
    assert r_missing.returncode == 2
    assert "Next:" in r_missing.stderr
