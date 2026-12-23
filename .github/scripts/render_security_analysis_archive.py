#!/usr/bin/env python3
"""Render the dedicated /security-analysis/ archive from the finalized report archive.

Runs after generate_report_covers.py so all cards use their immutable,
topic-specific cover assets rather than mutable CMS upload filenames.
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime
from pathlib import Path

ROOT = Path.cwd()
ARCHIVE = ROOT / "archive.json"
SOURCE_PAGE = ROOT / "security-analysis.html"
CLEAN_PAGE = ROOT / "security-analysis" / "index.html"
BASE = "https://hacklogs.com"


def excerpt(value: str, limit: int = 180) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) <= limit:
        return text
    head = text[:limit].strip()
    end = max(head.rfind(". "), head.rfind("! "), head.rfind("? "))
    if end >= int(limit * 0.55):
        return head[:end + 1]
    return (re.sub(r"\s+\S*$", "", head).rstrip(" ,;:—-") or head) + "…"


def render_card(item: dict) -> str:
    title = html.escape(str(item.get("title") or "Security analysis"))
    description = html.escape(excerpt(item.get("description") or "Evidence-led technical analysis from HackLogs."))
    href = str(item.get("url") or "")
    cover = str(item.get("cover_image") or "")
    if not href.startswith("/security-analysis/") or ".." in Path(href).parts:
        raise SystemExit(f"ERROR: Security Analysis card has a non-canonical route: {href}")
    if not cover.startswith("/assets/covers/") or ".." in Path(cover).parts:
        raise SystemExit(f"ERROR: Security Analysis card has no fingerprinted cover asset: {cover}")
    date_value = str(item.get("date") or "")
    try:
        date_label = datetime.fromisoformat(date_value.replace("Z", "+00:00")).strftime("%d %b %Y").upper()
    except (ValueError, TypeError):
        date_label = "DATE NOT LISTED"
    severity = html.escape(str(item.get("severity") or "Analysis").upper())
    safe_href = html.escape(href, quote=True)
    safe_cover = html.escape(cover, quote=True)
    return (
        f'<a class="hl-work-card" href="{safe_href}">'
        f'<div class="hl-work-art"><img src="{safe_cover}" alt="" loading="lazy" decoding="async"></div>'
        '<div class="hl-work-copy">'
        f'<div class="hl-work-meta"><span>{html.escape(date_label)}</span><b>{severity}</b></div>'
        f'<h3>{title}</h3><p>{description}</p>'
        '<div class="hl-work-foot"><span>SECURITY ANALYSIS</span><span>OPEN REPORT ↗</span></div>'
        '</div></a>'
    )


def update_page(path: Path, cards_html: str, payload: str, count: int) -> None:
    if not path.is_file():
        raise SystemExit(f"ERROR: Security Analysis archive page was not generated: {path.relative_to(ROOT)}")
    source = path.read_text(encoding="utf-8")
    grid_placeholder = '<div class="hl-work-grid" id="reports"><!-- HACKLOGS_INTELLIGENCE_CARDS --></div>'
    if grid_placeholder not in source:
        raise SystemExit(f"ERROR: Security Analysis grid placeholder is missing in {path.relative_to(ROOT)}")
    source = source.replace(
        grid_placeholder,
        '<div class="hl-work-grid" id="reports">' + cards_html + '</div>',
        1,
    )
    data_placeholder = '<script id="hacklogs-intelligence-data" type="application/json">[]</script>'
    if data_placeholder not in source:
        raise SystemExit(f"ERROR: Security Analysis data placeholder is missing in {path.relative_to(ROOT)}")
    source = source.replace(
        data_placeholder,
        '<script id="hacklogs-intelligence-data" type="application/json">' + payload + '</script>',
        1,
    )
    count_placeholder = '<span class="count" id="count" role="status" aria-live="polite">Loading reports…</span>'
    if count_placeholder not in source:
        raise SystemExit(f"ERROR: Security Analysis count placeholder is missing in {path.relative_to(ROOT)}")
    source = source.replace(
        count_placeholder,
        f'<span class="count" id="count" role="status" aria-live="polite">{count} analyses</span>',
        1,
    )
    source = source.replace(
        "No CVE explainers match this search.",
        "No security analyses match this search.",
    )
    path.write_text(source, encoding="utf-8")


def main() -> None:
    if not ARCHIVE.is_file():
        raise SystemExit("ERROR: archive.json is missing before Security Analysis archive rendering")
    archive = json.loads(ARCHIVE.read_text(encoding="utf-8"))
    reports = [
        item for item in archive
        if item.get("content_type") == "intelligence"
        and not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(item.get("cve_id") or "").strip(), re.IGNORECASE)
    ]
    reports.sort(key=lambda item: str(item.get("date") or ""), reverse=True)
    if not reports:
        raise SystemExit("ERROR: No non-CVE Security Analysis reports found for /security-analysis/")

    payload_items = []
    cards = []
    for item in reports:
        payload_items.append({
            "id": "SECURITY ANALYSIS",
            "title": item.get("title") or "Security analysis",
            "description": item.get("description") or "",
            "severity": item.get("severity") or "Analysis",
            "cvss": "",
            "date": item.get("date") or "",
            "url": item.get("url") or "",
            "cover_image": item.get("cover_image") or "",
        })
        cards.append(render_card(item))

    payload = json.dumps(payload_items, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    rendered = "\n".join(cards)
    update_page(SOURCE_PAGE, rendered, payload, len(reports))
    update_page(CLEAN_PAGE, rendered, payload, len(reports))
    print(
        f"SUCCESS: Rendered /security-analysis/ with {len(reports)} non-CVE reports, "
        "fingerprinted covers, embedded data and server-rendered cards."
    )


if __name__ == "__main__":
    main()
