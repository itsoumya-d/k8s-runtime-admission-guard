import json
import urllib.error
import warnings
from pathlib import Path

import pytest

from admission_guard import AdmissionValidator
from admission_guard.watch_status import check_pack_freshness, resolve_timezone
from scripts.watch import main as watch_main
from scripts.watch import run_watch, strip_markup

FIXTURE_HTML = Path(__file__).resolve().parent / "fixtures" / "watch_source.html"


def _write_lock(path: Path, sources: list[dict[str, str]]) -> None:
    path.write_text(json.dumps({"checked_on": "2026-12-04", "sources": sources}, indent=2), encoding="utf-8")


def test_watch_unchanged_then_one_line_change_writes_one_dated_file(tmp_path: Path):
    lock_path = tmp_path / "sources.lock.json"
    watch_dir = tmp_path / "watch"
    url = "https://www.privacy.org.nz/privacy-principles/5/"
    _write_lock(
        lock_path,
        [{"url": url, "authority": "OPC NZ", "scope": "IPP 5", "checked_on": "2026-12-04"}],
    )
    baseline_html = FIXTURE_HTML.read_text(encoding="utf-8")

    first = run_watch(lock_path, watch_dir, fetcher=lambda _: baseline_html, today="2026-12-05")
    assert first["checked"] == 1
    assert first["unchanged"] + first["changed"] + first["failed"] == first["checked"]
    assert len(list(watch_dir.glob("nz/*.json"))) == 0

    second = run_watch(lock_path, watch_dir, fetcher=lambda _: baseline_html, today="2026-12-06")
    assert second["unchanged"] == 1
    assert second["changed"] == 0
    assert len(list(watch_dir.glob("nz/*.json"))) == 0

    modified_html = baseline_html.replace("within 72 hours.", "within 48 hours.")
    third = run_watch(lock_path, watch_dir, fetcher=lambda _: modified_html, today="2026-12-06")
    assert third["changed"] == 1
    assert third["checked"] == third["unchanged"] + third["changed"] + third["failed"]
    dated_files = list(watch_dir.glob("nz/2026-12-06*.json"))
    assert len(dated_files) == 1
    record = json.loads(dated_files[0].read_text(encoding="utf-8"))
    assert record["url"] == url
    assert record["old_hash"] != record["new_hash"]
    assert any("48 hours" in line for line in record["changed_lines"])


def test_watch_empty_sources_list(tmp_path: Path):
    lock_path = tmp_path / "sources.lock.json"
    watch_dir = tmp_path / "watch"
    _write_lock(lock_path, [])

    summary = run_watch(lock_path, watch_dir, fetcher=lambda _: "", today="2026-12-06")
    assert summary["checked"] == 0
    assert summary["changed"] == 0
    assert summary["failed"] == 0
    assert (watch_dir / "latest.json").is_file()


def test_watch_malformed_lock_or_markup_handled(tmp_path: Path):
    bad_lock = tmp_path / "sources.lock.json"
    bad_lock.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        run_watch(bad_lock, tmp_path / "watch", fetcher=lambda _: "", today="2026-12-06")

    stripped = strip_markup("<div><script>ignore()</script><p>Hello   <b>Rule</b></p></div>")
    assert "ignore()" not in stripped
    assert "Hello Rule" in stripped


def test_watch_boundary_same_timestamp_and_timezone_setting(tmp_path: Path):
    tz = resolve_timezone("Pacific/Auckland")
    assert getattr(tz, "key", str(tz)) == "Pacific/Auckland"

    latest = tmp_path / "latest.json"
    latest.write_text(
        json.dumps(
            {
                "updated_at": "2026-12-06T06:00:00+00:00",
                "topics": {
                    "nz": {
                        "last_checked": "2026-12-06",
                        "last_changed": "2026-12-04",
                        "sources": {},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    notices = check_pack_freshness("nz", "2026-12-04", latest, tz_name="Pacific/Auckland")
    assert notices == []


def test_watch_fetch_failure_never_exits_nonzero(tmp_path: Path):
    lock_path = tmp_path / "sources.lock.json"
    watch_dir = tmp_path / "watch"
    url = "https://www.nis.gv.at/"
    _write_lock(lock_path, [{"url": url, "authority": "BCS", "scope": "NISG", "checked_on": "2026-12-01"}])

    def broken_fetcher(_: str) -> str:
        raise urllib.error.URLError("connection timed out")

    summary = run_watch(lock_path, watch_dir, fetcher=broken_fetcher, today="2026-12-06")
    assert summary["failed"] == 1
    assert summary["checked"] == 1
    assert summary["failures"][0]["url"] == url

    exit_code = watch_main(
        ["--lock", str(lock_path), "--watch-dir", str(watch_dir), "--no-network"]
    )
    assert exit_code == 0


def test_runtime_warns_when_pack_older_than_latest_change(tmp_path: Path):
    latest = tmp_path / "latest.json"
    latest.write_text(
        json.dumps(
            {
                "updated_at": "2026-12-06T06:00:00+00:00",
                "topics": {
                    "nz": {
                        "last_checked": "2026-12-06",
                        "last_changed": "2026-12-06",
                        "sources": {
                            "https://www.privacy.org.nz/privacy-principles/5/": {
                                "hash": "abc",
                                "last_changed": "2026-12-06",
                                "report_file": "nz/2026-12-06.json",
                            }
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        validator = AdmissionValidator(country="nz", timezone="Pacific/Auckland", watch_latest_path=latest)

    assert len(validator.freshness_warnings) == 1
    assert "stale" in validator.freshness_warnings[0].lower()
    assert any("stale" in str(w.message).lower() for w in caught)


def test_idempotency_source_count_invariant(tmp_path: Path):
    lock_path = tmp_path / "sources.lock.json"
    watch_dir = tmp_path / "watch"
    _write_lock(
        lock_path,
        [
            {"url": "https://www.privacy.org.nz/privacy-principles/5/", "authority": "OPC", "scope": "IPP5", "checked_on": "2026-12-04"},
            {"url": "https://www.privacy.org.nz/privacy-principles/9/", "authority": "OPC", "scope": "IPP9", "checked_on": "2026-12-04"},
        ],
    )
    html_text = FIXTURE_HTML.read_text(encoding="utf-8")
    r1 = run_watch(lock_path, watch_dir, fetcher=lambda _: html_text, today="2026-12-06")
    latest_before = json.loads((watch_dir / "latest.json").read_text(encoding="utf-8"))
    r2 = run_watch(lock_path, watch_dir, fetcher=lambda _: html_text, today="2026-12-06")
    latest_after = json.loads((watch_dir / "latest.json").read_text(encoding="utf-8"))

    assert r1["checked"] == 2
    assert r2["unchanged"] == 2
    assert r2["checked"] == r2["unchanged"] + r2["changed"] + r2["failed"]
    assert latest_before["topics"] == latest_after["topics"]
