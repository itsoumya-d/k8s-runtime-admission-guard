"""Loader for country-specific runtime compliance rule packs."""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

PACKS_DIR = Path(__file__).resolve().parent.parent / "packs"


def list_countries() -> List[str]:
    """Return sorted available country/profile codes under packs/."""
    if not PACKS_DIR.is_dir():
        return []
    return sorted(
        p.name for p in PACKS_DIR.iterdir() if p.is_dir() and (p / "rules.json").is_file()
    )


def load_country_pack(country: str = "default") -> Dict[str, Any]:
    """Load rules.json for the explicitly chosen country pack."""
    if not isinstance(country, str) or not country.strip():
        raise ValueError("country must be a non-empty string")
    code = country.strip().lower()
    available = list_countries()
    pack_path = PACKS_DIR / code / "rules.json"
    if code not in available or not pack_path.is_file():
        raise ValueError(
            f"Unsupported country pack '{country}'. Available packs: {', '.join(available)}"
        )
    return json.loads(pack_path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class PackFreshness:
    country: str
    rules_checked_on: str
    latest_source_change: Optional[str]
    stale: bool
    warning: Optional[str]
    today_in_tz: str


def get_pack_freshness(
    country: str = "default",
    *,
    now: Optional[datetime] = None,
    tz_name: Optional[str] = None,
    watch_path: Optional[Path] = None,
) -> PackFreshness:
    """Report whether a pack's rules predate the latest watched source change.

    The country is chosen explicitly (same validation as load_country_pack)
    and "today" is resolved in tz_name (an IANA name such as
    "Asia/Singapore") or, by default, the system time zone. A missing or
    unreadable watch/latest.json yields a warning, not an exception, so an
    admission check can log it and continue.
    """
    pack = load_country_pack(country)
    code = str(country).strip().lower()
    rules_checked_on = str(pack.get("checked_on") or "")

    if tz_name:
        try:
            tz = ZoneInfo(tz_name)
        except Exception:
            raise ValueError(
                f"Invalid time zone '{tz_name}'. Next: use an IANA time zone name such as 'Asia/Singapore'."
            ) from None
    else:
        tz = datetime.now().astimezone().tzinfo or timezone.utc
    current = now or datetime.now(tz)
    if current.tzinfo is None:
        current = current.replace(tzinfo=tz)
    today_in_tz = current.astimezone(tz).date().isoformat()

    latest_path = Path(watch_path) if watch_path is not None else PACKS_DIR.parent / "watch" / "latest.json"
    latest_change: Optional[str] = None
    warning: Optional[str] = None
    if not latest_path.is_file():
        warning = (
            f"No watch data found at {latest_path}. "
            "Next: run python3 scripts/watch.py to baseline the sources."
        )
    else:
        try:
            data = json.loads(latest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            warning = (
                f"Watch data at {latest_path} is unreadable ({exc}). "
                "Next: rerun python3 scripts/watch.py to regenerate it."
            )
        else:
            packs = data.get("packs") if isinstance(data, dict) else None
            entry = packs.get(code) if isinstance(packs, dict) else None
            if isinstance(entry, dict) and entry.get("latest_change_date"):
                latest_change = str(entry["latest_change_date"])

    stale = bool(latest_change and rules_checked_on and latest_change > rules_checked_on)
    if stale:
        warning = (
            f"Pack '{code}' rules checked on {rules_checked_on} are older than the latest "
            f"source change on {latest_change}. Next: review the dated report in watch/{code}/ "
            f"and update packs/{code}/rules.json if needed."
        )

    return PackFreshness(
        country=code,
        rules_checked_on=rules_checked_on,
        latest_source_change=latest_change,
        stale=stale,
        warning=warning,
        today_in_tz=today_in_tz,
    )
