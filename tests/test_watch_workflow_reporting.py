"""Offline tests for watch.yml issue-reporting integration and CLI outputs."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PDPC_URL = "https://www.pdpc.gov.sg/required-to-notify-the-pdpc"


def _load_watch():
    script = ROOT / "scripts" / "watch.py"
    spec = importlib.util.spec_from_file_location("daily_watch_reporting", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _lock_data():
    return {
        "checked_on": "2026-12-04",
        "sources": [
            {
                "url": PDPC_URL,
                "authority": "PDPC",
                "scope": "Part 6A",
                "checked_on": "2026-12-02",
                "pack": "sg",
                "hash": None,
            }
        ],
    }


def test_find_dated_reports_discovers_pack_level_json_ignoring_text_dir(tmp_path):
    watch = _load_watch()
    watch_dir = tmp_path / "watch"
    (watch_dir / "sg").mkdir(parents=True)
    (watch_dir / "nz").mkdir(parents=True)
    (watch_dir / "text" / "sg").mkdir(parents=True)

    sg_report = watch_dir / "sg" / "2026-12-06.json"
    nz_report = watch_dir / "nz" / "2026-12-06.json"
    other_day = watch_dir / "nz" / "2026-12-05.json"
    text_noise = watch_dir / "text" / "sg" / "2026-12-06.json"
    for p in (sg_report, nz_report, other_day, text_noise):
        p.write_text("{}", encoding="utf-8")

    found = watch.find_dated_reports(watch_dir, "2026-12-06")
    assert found == [nz_report, sg_report]


def test_cli_github_output_writes_changed_today_and_packs(tmp_path):
    lock_path = tmp_path / "sources.lock.json"
    lock_path.write_text(json.dumps(_lock_data(), indent=2) + "\n", encoding="utf-8")
    fixture_dir = ROOT / "tests" / "fixtures" / "watch" / "pages"
    gh_out_1 = tmp_path / "out1.txt"
    gh_out_2 = tmp_path / "out2.txt"

    def run(today, gh_out):
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "watch.py"),
                "--lock",
                str(lock_path),
                "--root",
                str(tmp_path),
                "--fixture-dir",
                str(fixture_dir),
                "--today",
                today,
                "--github-output",
                str(gh_out),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    res1 = run("2026-12-05", gh_out_1)
    assert res1.returncode == 0, res1.stderr
    assert "changed_today=0" in gh_out_1.read_text(encoding="utf-8")
    assert "changed_packs=" in gh_out_1.read_text(encoding="utf-8")

    res2 = run("2026-12-06", gh_out_2)
    assert res2.returncode == 0, res2.stderr
    out2_lines = gh_out_2.read_text(encoding="utf-8").splitlines()
    assert "changed_today=1" in out2_lines
    assert "changed_packs=sg" in out2_lines


def test_cli_fail_on_error_returns_nonzero_when_source_fails_and_zero_by_default(tmp_path):
    lock = _lock_data()
    lock["sources"][0]["url"] = "https://example.invalid/missing-page"
    lock_path = tmp_path / "sources.lock.json"
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    fixture_dir = ROOT / "tests" / "fixtures" / "watch" / "pages"

    base_cmd = [
        sys.executable,
        str(ROOT / "scripts" / "watch.py"),
        "--lock",
        str(lock_path),
        "--root",
        str(tmp_path),
        "--fixture-dir",
        str(fixture_dir),
        "--today",
        "2026-12-06",
    ]
    res_default = subprocess.run(base_cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert res_default.returncode == 0
    assert "failed=1" in res_default.stdout

    res_strict = subprocess.run(
        base_cmd + ["--fail-on-error"], cwd=str(ROOT), capture_output=True, text=True, check=False
    )
    assert res_strict.returncode == 1
    assert "failed=1" in res_strict.stdout


def test_watch_workflow_avoids_depth_three_bug_and_guards_watch_dir():
    workflow = (ROOT / ".github" / "workflows" / "watch.yml").read_text(encoding="utf-8")
    assert "-mindepth 3" not in workflow
    assert "--github-output" in workflow
    assert "GITHUB_OUTPUT" in workflow
    assert "[ -d watch ]" in workflow


def test_strip_html_ignores_svg_and_noscript_noise():
    watch = _load_watch()
    a = watch.strip_html("<p>Policy v1</p><svg><path d='M0 0'/></svg><noscript>Enable JS</noscript>")
    b = watch.strip_html("<p>Policy v1</p>")
    assert a == ["Policy v1"]
    assert watch.text_hash(a) == watch.text_hash(b)


def test_cli_github_output_invalid_today_fails_cleanly_without_writing_output(tmp_path):
    lock_path = tmp_path / "sources.lock.json"
    lock_path.write_text(json.dumps(_lock_data(), indent=2) + "\n", encoding="utf-8")
    gh_out = tmp_path / "gh_out.txt"

    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "watch.py"),
            "--lock",
            str(lock_path),
            "--root",
            str(tmp_path),
            "--today",
            "not-a-date",
            "--github-output",
            str(gh_out),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert not gh_out.exists()
