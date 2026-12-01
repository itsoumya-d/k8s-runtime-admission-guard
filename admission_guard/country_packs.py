"""Loader for country-specific runtime compliance rule packs."""

import json
from pathlib import Path
from typing import Any, Dict, List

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
