#!/usr/bin/env python3
"""Daily watch over the official sources behind the country packs.

For every source in sources.lock.json this fetches the page, strips the
markup, and hashes the text. The first run baselines each source (hash +
text snapshot, no report). Later runs that find a new hash write one dated
report per pack under watch/<pack>/<YYYY-MM-DD>.json with the changed
lines, and update watch/latest.json. A source that cannot be fetched is
reported in the summary and retried tomorrow: this script exits 0 for
per-source failures, and never edits packs/*/rules.json -- a human reviews
every change first.

Offline fixture mode (used by the tests):
    python3 scripts/watch.py --fixture-dir tests/fixtures/watch/pages \
        --today 2026-12-05
serves <sha256(url)[:16]>.html, or <sha256(url)[:16]>.changed.html when
--today reaches --changed-from (default 2026-12-06).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
import urllib.request
from datetime import date, datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable, Dict, List, Optional

ROOT_DEFAULT = Path(__file__).resolve().parent.parent
USER_AGENT = "k8s-runtime-admission-guard-watch/1.0"


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript", "svg"):
            self._skip_depth += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data):
        if self._skip_depth == 0:
            self.parts.append(data)


def strip_html(html_text: str) -> List[str]:
    """Reduce HTML to normalized text lines (markup-only changes vanish)."""
    parser = _TextExtractor()
    parser.feed(html_text or "")
    lines: List[str] = []
    for part in parser.parts:
        normalized = " ".join(part.split())
        if normalized:
            lines.append(normalized)
    return lines


def text_hash(lines: List[str]) -> str:
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def source_id(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def fetch_url(url: str, timeout: float = 15.0) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        return response.read().decode(charset, errors="replace")


def _latest_entry(latest: Dict, pack: str) -> Dict:
    packs = latest.get("packs")
    if not isinstance(packs, dict):
        packs = {}
        latest["packs"] = packs
    entry = packs.get(pack)
    if not isinstance(entry, dict):
        entry = {"latest_change_date": None, "sources": {}}
        packs[pack] = entry
    if not isinstance(entry.get("sources"), dict):
        entry["sources"] = {}
    return entry


def run_watch(
    lock: Dict,
    fetch_fn: Callable[[str], str],
    today: str,
    root: Path,
) -> Dict:
    """Run one watch pass over lock["sources"] under root/watch/.

    Mutates lock entries (hash/checked_on) on baseline/change; the caller
    persists the lock file. Returns a summary dict with checked,
    baselined, changed, failed ([{url, error}]) and changed_urls.
    """
    root = Path(root)
    watch_dir = root / "watch"
    latest_path = watch_dir / "latest.json"
    if latest_path.is_file():
        try:
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            if not isinstance(latest, dict):
                latest = {"generated_on": None, "packs": {}}
        except Exception:
            latest = {"generated_on": None, "packs": {}}
    else:
        latest = {"generated_on": None, "packs": {}}

    summary: Dict = {
        "checked": 0,
        "baselined": 0,
        "changed": 0,
        "failed": [],
        "changed_urls": [],
    }
    touched = False

    for source in lock.get("sources", []):
        summary["checked"] += 1
        url = str(source.get("url") or "")
        if not url:
            summary["failed"].append({"url": url, "error": "source has no url"})
            continue
        pack = str(source.get("pack") or "default").strip().lower() or "default"
        text_path = watch_dir / "text" / pack / f"{source_id(url)}.txt"

        try:
            html_text = fetch_fn(url)
        except Exception as exc:
            summary["failed"].append({"url": url, "error": str(exc)})
            continue

        lines = strip_html(html_text)
        new_hash = text_hash(lines)
        old_hash = source.get("hash")

        if not old_hash:
            text_path.parent.mkdir(parents=True, exist_ok=True)
            text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            source["hash"] = new_hash
            source["checked_on"] = today
            entry = _latest_entry(latest, pack)
            previous = entry["sources"].get(url)
            entry["sources"][url] = {
                "hash": new_hash,
                "last_changed": previous.get("last_changed") if isinstance(previous, dict) else None,
            }
            summary["baselined"] += 1
            touched = True
            continue

        if old_hash == new_hash:
            continue

        old_lines = text_path.read_text(encoding="utf-8").splitlines() if text_path.is_file() else []
        changed_lines = list(
            difflib.unified_diff(old_lines, lines, fromfile="previous", tofile="current", lineterm="")
        )
        dated_path = watch_dir / pack / f"{today}.json"
        dated_path.parent.mkdir(parents=True, exist_ok=True)
        changes: List[Dict] = []
        if dated_path.is_file():
            try:
                existing = json.loads(dated_path.read_text(encoding="utf-8"))
                if isinstance(existing.get("changes"), list):
                    changes = existing["changes"]
            except Exception:
                changes = []
        change = {
            "url": url,
            "authority": source.get("authority", ""),
            "old_hash": old_hash,
            "new_hash": new_hash,
            "changed_lines": changed_lines,
        }
        changes = [c for c in changes if isinstance(c, dict) and c.get("url") != url] + [change]
        dated_path.write_text(
            json.dumps({"pack": pack, "date": today, "changes": changes}, indent=2) + "\n",
            encoding="utf-8",
        )

        text_path.parent.mkdir(parents=True, exist_ok=True)
        text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        source["hash"] = new_hash
        source["checked_on"] = today

        entry = _latest_entry(latest, pack)
        entry["latest_change_date"] = today
        entry["sources"][url] = {"hash": new_hash, "last_changed": today}

        summary["changed"] += 1
        summary["changed_urls"].append(url)
        touched = True

    if touched:
        lock["checked_on"] = today
        latest["generated_on"] = today
        latest_path.parent.mkdir(parents=True, exist_ok=True)
        latest_path.write_text(json.dumps(latest, indent=2) + "\n", encoding="utf-8")

    return summary


def _fixture_fetch(fixture_dir: Path, today: str, changed_from: str) -> Callable[[str], str]:
    def fetch(url: str) -> str:
        sid = source_id(url)
        changed_path = fixture_dir / f"{sid}.changed.html"
        base_path = fixture_dir / f"{sid}.html"
        if today >= changed_from and changed_path.is_file():
            return changed_path.read_text(encoding="utf-8")
        if base_path.is_file():
            return base_path.read_text(encoding="utf-8")
        raise FileNotFoundError(f"fixture not found for {url} in {fixture_dir} (expected {sid}.html)")

    return fetch


def find_dated_reports(watch_dir: Path, today: str) -> List[Path]:
    """Return sorted watch/<pack>/<today>.json files (excluding watch/text/)."""
    watch_dir = Path(watch_dir)
    if not watch_dir.is_dir():
        return []
    return sorted(
        p for p in watch_dir.glob(f"*/{today}.json") if p.is_file() and p.parent.name != "text"
    )


def write_github_output(output_path: Path, watch_dir: Path, today: str) -> None:
    """Append changed_today and changed_packs outputs for GitHub Actions."""
    reports = find_dated_reports(watch_dir, today)
    packs = sorted({p.parent.name for p in reports})
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as fh:
        fh.write(f"changed_today={len(reports)}\n")
        fh.write(f"changed_packs={','.join(packs)}\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="watch",
        description="Check pack official sources for changes (never edits rules).",
    )
    parser.add_argument("--lock", type=Path, default=ROOT_DEFAULT / "sources.lock.json")
    parser.add_argument("--root", type=Path, default=ROOT_DEFAULT)
    parser.add_argument("--today", default=None, help="YYYY-MM-DD (default: today, UTC)")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--fixture-dir", type=Path, default=None, help="Offline fixture pages directory")
    parser.add_argument("--changed-from", default="2026-12-06", help="Fixture mode: serve .changed.html from this date")
    parser.add_argument("--github-output", type=Path, default=None, help="Write changed_today and changed_packs to $GITHUB_OUTPUT")
    parser.add_argument("--fail-on-error", action="store_true", help="Exit non-zero when any source fetch fails")
    args = parser.parse_args(argv)

    today = args.today or datetime.now(timezone.utc).date().isoformat()
    try:
        date.fromisoformat(today)
    except ValueError:
        print(f"Invalid --today '{today}'. Next: pass a YYYY-MM-DD date such as 2026-12-06.", file=sys.stderr)
        return 2

    if not args.lock.is_file():
        print(
            f"Lock file not found: {args.lock}. Next: create sources.lock.json with a 'sources' list "
            "of {url, authority, scope, pack} entries and rerun.",
            file=sys.stderr,
        )
        return 2
    try:
        lock = json.loads(args.lock.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Lock file {args.lock} is not valid JSON ({exc}). Next: fix the JSON and rerun.", file=sys.stderr)
        return 2
    if not isinstance(lock, dict) or not isinstance(lock.get("sources"), list):
        print(
            f"Lock file {args.lock} must be a JSON object with a 'sources' list. "
            "Next: fix the lock file and rerun.",
            file=sys.stderr,
        )
        return 2

    if args.fixture_dir is not None:
        fetch_fn = _fixture_fetch(args.fixture_dir, today, args.changed_from)
    else:
        fetch_fn = lambda url: fetch_url(url, timeout=args.timeout)  # noqa: E731

    summary = run_watch(lock, fetch_fn, today, args.root)

    if summary["baselined"] + summary["changed"] > 0:
        args.lock.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

    if args.github_output is not None:
        write_github_output(args.github_output, args.root / "watch", today)

    print(
        f"checked={summary['checked']} baselined={summary['baselined']} "
        f"changed={summary['changed']} failed={len(summary['failed'])}"
    )
    for failure in summary["failed"]:
        print(f"FAILED {failure['url']}: {failure['error']}")
    return 1 if (args.fail_on_error and summary["failed"]) else 0


if __name__ == "__main__":
    sys.exit(main())
