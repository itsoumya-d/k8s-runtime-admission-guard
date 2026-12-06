"""Offline tests for the daily source watch (scripts/watch.py) and pack freshness."""
import importlib.util
import json
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from admission_guard.country_packs import get_pack_freshness, load_country_pack

ROOT = Path(__file__).resolve().parent.parent
PDPC_URL = "https://www.pdpc.gov.sg/required-to-notify-the-pdpc"

PAGE_V1 = (
    "<html><head><title>Required to notify PDPC</title></head><body>"
    "<h1>Required to notify PDPC</h1>"
    "<p>Notify PDPC within 3 calendar days after assessing a notifiable data breach.</p>"
    "<p>Under Part 6A of the PDPA.</p></body></html>"
)
PAGE_V2 = PAGE_V1.replace("3 calendar days", "2 calendar days")


def _load_watch():
    script = ROOT / "scripts" / "watch.py"
    assert script.exists(), "scripts/watch.py is missing"
    spec = importlib.util.spec_from_file_location("daily_watch", script)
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


def _tree_bytes(root: Path):
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_changed_fixture_writes_exactly_one_dated_file(tmp_path):
    watch = _load_watch()
    lock = _lock_data()

    first = watch.run_watch(lock, lambda url: PAGE_V1, "2026-12-05", tmp_path)
    assert first["baselined"] == 1 and first["changed"] == 0 and first["failed"] == []
    assert lock["sources"][0]["hash"]
    assert lock["sources"][0]["checked_on"] == "2026-12-05"
    assert list((tmp_path / "watch" / "sg").glob("*.json")) == []

    second = watch.run_watch(lock, lambda url: PAGE_V2, "2026-12-06", tmp_path)
    assert second["changed"] == 1 and second["baselined"] == 0 and second["failed"] == []

    dated = list((tmp_path / "watch" / "sg").glob("*.json"))
    assert [p.name for p in dated] == ["2026-12-06.json"]
    report = json.loads(dated[0].read_text(encoding="utf-8"))
    assert report["pack"] == "sg" and report["date"] == "2026-12-06"
    change = report["changes"][0]
    assert change["url"] == PDPC_URL
    assert change["old_hash"] != change["new_hash"]
    assert any("2 calendar days" in line for line in change["changed_lines"])
    assert any("3 calendar days" in line for line in change["changed_lines"])

    latest = json.loads((tmp_path / "watch" / "latest.json").read_text(encoding="utf-8"))
    assert latest["packs"]["sg"]["latest_change_date"] == "2026-12-06"
    assert not (tmp_path / "packs").exists()


def test_unchanged_fixture_writes_nothing(tmp_path):
    watch = _load_watch()
    lock = _lock_data()
    watch.run_watch(lock, lambda url: PAGE_V1, "2026-12-05", tmp_path)
    before = _tree_bytes(tmp_path)

    summary = watch.run_watch(lock, lambda url: PAGE_V1, "2026-12-06", tmp_path)
    assert summary["changed"] == 0 and summary["baselined"] == 0 and summary["failed"] == []
    assert _tree_bytes(tmp_path) == before


def test_fetch_failure_reported_not_raised(tmp_path):
    watch = _load_watch()
    lock = _lock_data()
    lock["sources"][0]["hash"] = "abc123"

    def boom(url):
        raise OSError("network down")

    summary = watch.run_watch(lock, boom, "2026-12-06", tmp_path)
    assert summary["failed"] == [{"url": PDPC_URL, "error": "network down"}]
    assert summary["changed"] == 0
    assert lock["sources"][0]["hash"] == "abc123"
    assert list(tmp_path.rglob("*.json")) == []


def test_strip_html_hash_ignores_markup_only_changes():
    watch = _load_watch()
    lines_a = watch.strip_html("<p> A   B </p><!-- note --><script>var x = 1;</script><p>C</p>")
    lines_b = watch.strip_html("<div>A B</div><p>C</p>")
    assert lines_a == ["A B", "C"]
    assert watch.text_hash(lines_a) == watch.text_hash(lines_b)
    assert watch.text_hash(lines_a) != watch.text_hash(["A B", "D"])


def test_pack_freshness_warns_when_source_newer_than_rules(tmp_path):
    rules_checked_on = load_country_pack("sg")["checked_on"]
    base = date.fromisoformat(rules_checked_on)

    def write_latest(change_date):
        path = tmp_path / "latest.json"
        path.write_text(json.dumps({
            "generated_on": "2026-12-06",
            "packs": {"sg": {"latest_change_date": change_date, "sources": {}}},
        }), encoding="utf-8")
        return path

    stale = get_pack_freshness(
        "sg",
        watch_path=write_latest((base + timedelta(days=1)).isoformat()),
    )
    assert stale.stale is True
    assert stale.latest_source_change == (base + timedelta(days=1)).isoformat()
    assert stale.rules_checked_on == rules_checked_on
    assert stale.warning is not None
    assert stale.latest_source_change in stale.warning
    assert rules_checked_on in stale.warning

    fresh = get_pack_freshness(
        "sg",
        watch_path=write_latest((base - timedelta(days=1)).isoformat()),
    )
    assert fresh.stale is False
    assert fresh.warning is None


def test_pack_freshness_timezone_boundary(tmp_path):
    missing = tmp_path / "latest.json"
    now = datetime(2026, 12, 2, 23, 30, tzinfo=timezone.utc)

    singapore = get_pack_freshness("sg", now=now, tz_name="Asia/Singapore", watch_path=missing)
    assert singapore.today_in_tz == "2026-12-03"

    utc = get_pack_freshness("sg", now=now, tz_name="UTC", watch_path=missing)
    assert utc.today_in_tz == "2026-12-02"

    with pytest.raises(ValueError, match="IANA"):
        get_pack_freshness("sg", now=now, tz_name="Mars/Olympus", watch_path=missing)


def test_cli_fixture_mode_first_result(tmp_path):
    lock_path = tmp_path / "sources.lock.json"
    lock_path.write_text(json.dumps(_lock_data(), indent=2) + "\n", encoding="utf-8")
    fixture_dir = ROOT / "tests" / "fixtures" / "watch" / "pages"

    def run(today):
        return subprocess.run(
            [
                sys.executable, str(ROOT / "scripts" / "watch.py"),
                "--lock", str(lock_path),
                "--root", str(tmp_path),
                "--fixture-dir", str(fixture_dir),
                "--today", today,
            ],
            cwd=str(ROOT), capture_output=True, text=True, check=False,
        )

    first = run("2026-12-05")
    assert first.returncode == 0, first.stderr
    assert "checked=1" in first.stdout
    assert "baselined=1" in first.stdout
    assert list((tmp_path / "watch" / "sg").glob("*.json")) == []

    second = run("2026-12-06")
    assert second.returncode == 0, second.stderr
    assert "changed=1" in second.stdout
    dated = list((tmp_path / "watch" / "sg").glob("*.json"))
    assert [p.name for p in dated] == ["2026-12-06.json"]
    assert json.loads(lock_path.read_text(encoding="utf-8"))["sources"][0]["hash"]
