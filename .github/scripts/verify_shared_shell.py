#!/usr/bin/env python3
"""Verify the published shared HackLogs header, footer and stylesheet order."""
from __future__ import annotations

import re
import sys
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit("ERROR: " + message)


def main() -> None:
    if len(sys.argv) != 4:
        fail("usage: verify_shared_shell.py HTML_PATH COMMIT_SHA ROUTE")

    html_path, commit, route = sys.argv[1:]
    source = Path(html_path).read_text(encoding="utf-8")

    header_match = re.search(
        r'<header\b[^>]*class=["\'][^"\']*\bsite-header\b[^"\']*["\'][^>]*>[\s\S]*?</header\s*>',
        source,
        re.IGNORECASE,
    )
    footer_match = re.search(
        r'<footer\b[^>]*class=["\'][^"\']*\bsite-footer\b[^"\']*["\'][^>]*>[\s\S]*?</footer\s*>',
        source,
        re.IGNORECASE,
    )
    head_match = re.search(
        r'<head\b[^>]*>([\s\S]*?)</head\s*>',
        source,
        re.IGNORECASE,
    )
    if not header_match or not footer_match or not head_match:
        fail(f"{route} is missing its shared header, footer or document head")

    header, footer = header_match.group(0), footer_match.group(0)
    nav_match = re.search(
        r'<nav\b[^>]*class=["\'][^"\']*\bsite-nav\b[^"\']*["\'][^>]*>([\s\S]*?)</nav\s*>',
        header,
        re.IGNORECASE,
    )
    if not nav_match:
        fail(f"{route} is missing the primary navigation")

    nav_links = re.findall(
        r'<a\b[^>]*class=["\'][^"\']*\bsite-nav-link\b[^"\']*["\']',
        nav_match.group(1),
        re.IGNORECASE,
    )
    if len(nav_links) != 6:
        fail(f"{route} must have six top-level nav links; found {len(nav_links)}")

    has_contact_cta = (
        'href="/contact.html"' in header
        and re.search(
            r'class=["\'][^"\']*\bsite-nav-cta\b[^"\']*["\']',
            header,
            re.IGNORECASE,
        )
    )
    if not has_contact_cta:
        fail(f"{route} is missing Contact inside the header")
    if "linkedin.com/in/prabhakar-sharmaps/" in header:
        fail(f"{route} has the unwanted LinkedIn header button")
    if "linkedin.com/in/prabhakar-sharmaps/" not in footer:
        fail(f"{route} has lost the LinkedIn footer link")

    expected_shell = f"/assets/hacklogs-shell.css?v={commit[:12]}"
    stylesheet_hrefs = []
    for tag in re.findall(r'<link\b[^>]*>', head_match.group(1), re.IGNORECASE):
        if not re.search(r'\brel=["\']stylesheet["\']', tag, re.IGNORECASE):
            continue
        href = re.search(r'\bhref=["\']([^"\']+)["\']', tag, re.IGNORECASE)
        if href:
            stylesheet_hrefs.append(href.group(1))

    if stylesheet_hrefs.count(expected_shell) != 1:
        fail(f"{route} must load {expected_shell} exactly once")
    if not stylesheet_hrefs or stylesheet_hrefs[-1] != expected_shell:
        fail(f"{route} must load hacklogs-shell.css as its final stylesheet")

    print(
        f"Verified six-link header, Contact CTA in header, LinkedIn in footer, "
        f"and final shared shell stylesheet: {route}"
    )


if __name__ == "__main__":
    main()
