"""Runtime country timezone resolution and watch/latest.json freshness checks."""

from __future__ import annotations

import json
import os
import warnings
from datetime import datetime, tzinfo
from pathlib import Path
from typing import List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_WATCH_LATEST = Path(__file__).resolve().parent.parent / "watch" / "latest.json"


def resolve_timezone(tz_name: Optional[str] = None) -> tzinfo:
    """Resolve explicit/env IANA timezone, falling back to system local timezone."""
    candidate = (tz_name or os.environ.get("ADMISSION_GUARD_TIMEZONE") or os.environ.get("TZ") or "").strip()
    if candidate:
        try:
            return ZoneInfo(candidate)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown timezone '{candidate}'") from exc
    local_tz = datetime.now().astimezone().tzinfo
    return local_tz or ZoneInfo("UTC")


def check_pack_freshness(
    country: str,
    pack_checked_on: str,
    watch_latest_path: Optional[Path] = None,
    tz_name: Optional[str] = None,
) -> List[str]:
    """Warn if watch/latest.json shows a source changed more recently than pack_checked_on."""
    tz = resolve_timezone(tz_name)
    target_path = watch_latest_path if watch_latest_path is not None else DEFAULT_WATCH_LATEST
    if not target_path.is_file():
        return []

    try:
        latest = json.loads(target_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Unable to read watch metadata '{target_path}': {exc}"
        warnings.warn(msg, UserWarning, stacklevel=2)
        return [msg]

    topic_info = (latest.get("topics") or {}).get(country.strip().lower())
    if not isinstance(topic_info, dict):
        return []

    last_changed = topic_info.get("last_changed")
    if not last_changed or not pack_checked_on:
        return []

    if str(last_changed) > str(pack_checked_on):
        now_local = datetime.now(tz).isoformat(timespec="seconds")
        msg = (
            f"Rule pack '{country}' (checked_on={pack_checked_on}) may be stale: "
            f"upstream source change detected on {last_changed} (evaluated at {now_local})."
        )
        warnings.warn(msg, UserWarning, stacklevel=2)
        return [msg]
    return []
