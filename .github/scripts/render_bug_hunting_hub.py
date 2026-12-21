#!/usr/bin/env python3
"""Render the Bug Hunting hub after each article has its final, unique cover asset."""
from __future__ import annotations

import html
import json
import re
from datetime import datetime
from pathlib import Path

ROOT = Path.cwd()
ARCHIVE_PATH = ROOT / "archive.json"
HUB_PAGES = (ROOT / "services.html", ROOT / "bug-hunting" / "index.html")

GROUPS = {
    "WEB_API": {
        "label": "WEB & API",
        "marker": "<!-- HACKLOGS_HUB_CARDS_WEB_API -->",
        "count_marker": "<!-- HACKLOGS_HUB_COUNT_WEB_API -->",
    },
    "IDENTITY": {
        "label": "IDENTITY & SESSIONS",
        "marker": "<!-- HACKLOGS_HUB_CARDS_IDENTITY -->",
        "count_marker": "<!-- HACKLOGS_HUB_COUNT_IDENTITY -->",
    },
    "CLOUD": {
        "label": "CLOUD SECURITY",
        "marker": "<!-- HACKLOGS_HUB_CARDS_CLOUD -->",
        "count_marker": "<!-- HACKLOGS_HUB_COUNT_CLOUD -->",
    },
    "MOBILE": {
        "label": "MOBILE SECURITY",
        "marker": "<!-- HACKLOGS_HUB_CARDS_MOBILE -->",
        "count_marker": "<!-- HACKLOGS_HUB_COUNT_MOBILE -->",
    },
}

def group_for(item: dict) -> str:
    explicit = str(item.get("hub_section") or "").strip().lower()
    category = str(item.get("category") or "").strip().lower()
    if explicit in {"identity", "identity & sessions", "identity-sessions"}:
        return "IDENTITY"
    if any(token in category for token in ("identity", "session", "oauth")):
        return "IDENTITY"
    if any(token in category for token in ("cloud", "aws", "azure", "gcp")):
        return "CLOUD"
    if any(token in category for token in ("mobile", "android")):
        return "MOBILE"
    return "WEB_API"

def local_asset(value: str, title: str) -> str:
    value = str(value or "").strip()
    if not value.startswith("/") or value.startswith("//") or ".." in Path(value).parts:
        raise SystemExit(f"ERROR: Missing/unsafe final cover path for '{title}': {value!r}")
    asset_path = (ROOT / value.lstrip("/")).resolve()
    if ROOT.resolve() not in asset_path.parents or not asset_path.is_file():
        raise SystemExit(f"ERROR: Final unique cover asset is not present for '{title}': {value}")
    return value

def render_card(item: dict, label: str) -> str:
    title = str(item.get("title") or "Untitled research note").strip()
    url = str(item.get("url") or "").strip()
    if not url.startswith("/") or url.startswith("//") or ".." in Path(url).parts:
        raise SystemExit(f"ERROR: Unsafe article URL for '{title}': {url!r}")
    cover = local_asset(item.get("cover_image"), title)
    date_raw = str(item.get("date") or "").strip()
    try:
        date_label = datetime.fromisoformat(date_raw.replace("Z", "+00:00")).strftime("%d %b %Y").upper()
    except (ValueError, TypeError):
        date_label = "FIELD REPORT"
    description = str(item.get("description") or "Open this research note for its methodology, evidence and remediation guidance.").strip()
    return (
        f'<a class="hl-hub-research-card" href="{html.escape(url, quote=True)}">'
        f'<span class="hl-hub-art"><img src="{html.escape(cover, quote=True)}" alt="" loading="lazy" decoding="async"></span>'
        '<span class="hl-hub-card-copy">'
        f'<span class="hl-hub-card-meta"><b>{html.escape(label)}</b>'
        f'<time datetime="{html.escape(date_raw, quote=True)}">{date_label}</time></span>'
        f'<span class="hl-hub-card-title">{html.escape(title)}</span>'
        f'<span class="hl-hub-card-description">{html.escape(description)}</span>'
        '<span class="hl-hub-card-link">READ RESEARCH <span aria-hidden="true">↗</span></span>'
        '</span></a>'
    )

def main() -> None:
    if not ARCHIVE_PATH.is_file():
        raise SystemExit("ERROR: archive.json is missing; cannot render Bug Hunting hub.")
    archive = json.loads(ARCHIVE_PATH.read_text(encoding="utf-8"))
    writeups = [item for item in archive if item.get("content_type") == "writeup"]
    if not writeups:
        raise SystemExit("ERROR: No published writeups available for Bug Hunting hub.")

    grouped = {key: [] for key in GROUPS}
    for item in writeups:
        grouped[group_for(item)].append(item)

    for page_path in HUB_PAGES:
        if not page_path.is_file():
            raise SystemExit(f"ERROR: Bug Hunting hub page is missing: {page_path}")
        page = page_path.read_text(encoding="utf-8")

        for key, config in GROUPS.items():
            marker = config["marker"]
            if page.count(marker) != 1:
                raise SystemExit(f"ERROR: Expected exactly one {marker} placeholder in {page_path}")
            cards = "\n".join(render_card(item, config["label"]) for item in grouped[key])
            if not cards:
                cards = '<div class="hl-no-results">No published research in this path yet.</div>'
            page = page.replace(marker, cards, 1)

            count_marker = config["count_marker"]
            if page.count(count_marker) != 1:
                raise SystemExit(f"ERROR: Expected exactly one {count_marker} placeholder in {page_path}")
            page = page.replace(count_marker, str(len(grouped[key])), 1)

        stats = (
            ("<!-- HACKLOGS_HUB_TOTAL_ENTRIES -->", len(archive)),
            ("<!-- HACKLOGS_HUB_WRITEUP_COUNT -->", len(writeups)),
        )
        for marker, count in stats:
            if page.count(marker) != 1:
                raise SystemExit(f"ERROR: Expected exactly one {marker} placeholder in {page_path}")
            page = page.replace(marker, str(count), 1)

        rendered_cards = re.findall(r'<a class="hl-hub-research-card" href="([^"]+)">', page)
        if len(rendered_cards) != len(writeups):
            raise SystemExit(f"ERROR: {page_path} rendered {len(rendered_cards)} cards for {len(writeups)} published writeups")
        for item in writeups:
            if str(item.get("url") or "") not in rendered_cards:
                raise SystemExit(f"ERROR: {page_path} missing writeup link: {item.get('title')}")
        page_path.write_text(page, encoding="utf-8")

    print(
        "SUCCESS: Bug Hunting hub rendered "
        f"{len(writeups)} writeups with final unique article artwork "
        f"(web/api={len(grouped['WEB_API'])}, identity={len(grouped['IDENTITY'])}, "
        f"cloud={len(grouped['CLOUD'])}, mobile={len(grouped['MOBILE'])})."
    )

if __name__ == "__main__":
    main()
