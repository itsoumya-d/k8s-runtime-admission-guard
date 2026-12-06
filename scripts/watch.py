#!/usr/bin/env python3
"""Daily watch for official regulatory and Kubernetes sources in sources.lock.json."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCK = ROOT / "sources.lock.json"
DEFAULT_WATCH_DIR = ROOT / "watch"


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[tuple[str, Optional[str]]]) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag.lower() in {"p", "h1", "h2", "h3", "h4", "li", "div", "br", "tr"}:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"\s+", " ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def strip_markup(raw_html: str) -> str:
    """Strip HTML tags and scripts into normalized lines for stable diffing."""
    parser = _TextExtractor()
    parser.feed(raw_html)
    parser.close()
    return parser.get_text()


def _topic_for_url(url: str) -> str:
    low = url.lower()
    if "privacy.org.nz" in low:
        return "nz"
    if "ico.org.uk" in low:
        return "gb"
    if "agc.gov.sg" in low or "pdpc.gov.sg" in low or "csa.gov.sg" in low:
        return "sg"
    if "gv.at" in low or "eur-lex.europa.eu" in low:
        return "at"
    return "default"


def _fetch_url(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "k8s-runtime-admission-guard-watch/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _allocate_report_path(topic_dir: Path, today: str) -> Path:
    candidate = topic_dir / f"{today}.json"
    if not candidate.exists():
        return candidate
    suffix = 2
    while (topic_dir / f"{today}-{suffix}.json").exists():
        suffix += 1
    return topic_dir / f"{today}-{suffix}.json"


def run_watch(
    lock_path: Path = DEFAULT_LOCK,
    watch_dir: Path = DEFAULT_WATCH_DIR,
    fetcher: Optional[Callable[[str], str]] = None,
    today: Optional[str] = None,
) -> Dict[str, Any]:
    """Check all sources in sources.lock.json, write dated diff files only on change."""
    if not lock_path.is_file():
        lock_path.write_text(json.dumps({"checked_on": today or "", "sources": []}, indent=2), encoding="utf-8")

    try:
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed lock JSON in '{lock_path}': {exc}") from exc

    sources = lock_data.get("sources")
    if not isinstance(sources, list):
        raise ValueError("sources.lock.json 'sources' must be a list")

    watch_dir.mkdir(parents=True, exist_ok=True)
    latest_path = watch_dir / "latest.json"
    cache_dir = watch_dir / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    prior_latest: Dict[str, Any] = {}
    if latest_path.is_file():
        try:
            prior_latest = json.loads(latest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            prior_latest = {}

    topics: Dict[str, Any] = dict(prior_latest.get("topics") or {})
    run_date = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fetch_fn = fetcher or _fetch_url

    unchanged = 0
    changed = 0
    failed = 0
    failures: List[Dict[str, str]] = []
    changed_topics: List[str] = []

    for entry in sources:
        url = str(entry.get("url") or "").strip()
        if not url:
            continue
        topic = _topic_for_url(url)
        topic_state = topics.setdefault(topic, {"last_checked": run_date, "last_changed": None, "sources": {}})
        topic_state["last_checked"] = run_date
        src_map = topic_state.setdefault("sources", {})
        prev = src_map.get(url) or {}
        old_hash = prev.get("hash")

        try:
            raw_body = fetch_fn(url)
        except Exception as exc:  # noqa: BLE001 - watch must never turn CI red on upstream failure
            failed += 1
            failures.append({"url": url, "error": str(exc)})
            continue

        normalized = strip_markup(raw_body)
        new_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        snapshot_path = cache_dir / f"{hashlib.sha256(url.encode('utf-8')).hexdigest()[:16]}.txt"
        old_text = snapshot_path.read_text(encoding="utf-8") if snapshot_path.is_file() else ""

        if old_hash is None:
            unchanged += 1
            snapshot_path.write_text(normalized, encoding="utf-8")
            src_map[url] = {
                "hash": new_hash,
                "last_changed": prev.get("last_changed") or entry.get("checked_on"),
                "report_file": prev.get("report_file"),
            }
        elif new_hash != old_hash:
            changed += 1
            topic_dir = watch_dir / topic
            topic_dir.mkdir(parents=True, exist_ok=True)
            report_path = _allocate_report_path(topic_dir, run_date)
            diff_lines = [
                line for line in difflib.unified_diff(
                    old_text.splitlines(), normalized.splitlines(), lineterm="", n=1
                )
                if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
            ]
            report_payload = {
                "date": run_date,
                "topic": topic,
                "url": url,
                "authority": entry.get("authority", ""),
                "old_hash": old_hash,
                "new_hash": new_hash,
                "changed_lines": diff_lines[:60],
            }
            report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
            snapshot_path.write_text(normalized, encoding="utf-8")
            rel = str(report_path.relative_to(watch_dir))
            topic_state["last_changed"] = run_date
            src_map[url] = {"hash": new_hash, "last_changed": run_date, "report_file": rel}
            if topic not in changed_topics:
                changed_topics.append(topic)
        else:
            unchanged += 1
            snapshot_path.write_text(normalized, encoding="utf-8")

    summary = {
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "checked": unchanged + changed + failed,
        "unchanged": unchanged,
        "changed": changed,
        "failed": failed,
        "changed_topics": sorted(changed_topics),
        "topics": topics,
        "failures": failures,
    }
    latest_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Daily source watch for k8s-runtime-admission-guard.")
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--watch-dir", type=Path, default=DEFAULT_WATCH_DIR)
    parser.add_argument("--no-network", action="store_true", help="Skip live HTTP fetches (report 0 failures safely).")
    args = parser.parse_args(argv)

    fetcher: Optional[Callable[[str], str]] = None
    if args.no_network:
        fetcher = lambda _url: ""  # noqa: E731
        if args.watch_dir.joinpath("latest.json").is_file():
            latest = json.loads(args.watch_dir.joinpath("latest.json").read_text(encoding="utf-8"))
            print(f"checked={latest.get('checked', 0)} unchanged={latest.get('unchanged', 0)} changed=0 failed=0")
            return 0

    try:
        res = run_watch(args.lock, args.watch_dir, fetcher=fetcher)
    except Exception as exc:  # noqa: BLE001
        print(f"watch error: {exc}")
        return 0

    line = f"checked={res['checked']} unchanged={res['unchanged']} changed={res['changed']} failed={res['failed']}"
    print(line)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(f"### Daily Source Watch\n- `{line}`\n")
            for fail in res["failures"]:
                fh.write(f"- unreachable: `{fail['url']}` ({fail['error']})\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
