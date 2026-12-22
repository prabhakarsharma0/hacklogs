#!/usr/bin/env python3
"""Build-time integrity checks for the public HackLogs static site."""
from __future__ import annotations

from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit
import html
import json
import re
import subprocess
import xml.etree.ElementTree as ET

ROOT = Path.cwd()
BASE = "https://hacklogs.com/"


def normalize_style_ids(page: Path) -> bool:
    """Remove duplicate style blocks and give non-identical style IDs unique names."""
    source = page.read_text(encoding="utf-8")
    style_re = re.compile(r"(<style\b[^>]*>)([\s\S]*?)(</style\s*>)", re.IGNORECASE)
    seen: dict[str, set[str]] = {}
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        opening, css, closing = match.groups()
        id_match = re.search(r'\bid\s*=\s*"([^"]+)"', opening, re.IGNORECASE)
        if not id_match:
            return match.group(0)
        original_id = id_match.group(1)
        normalized_css = re.sub(r"\s+", " ", css).strip()
        known = seen.setdefault(original_id, set())
        if normalized_css in known:
            changed = True
            return ""
        duplicate_number = len(known) + 1
        known.add(normalized_css)
        if duplicate_number > 1:
            replacement = f'id="{original_id}-{duplicate_number}"'
            opening = opening[:id_match.start()] + replacement + opening[id_match.end():]
            changed = True
        return opening + css + closing

    result = style_re.sub(replace, source)
    if changed:
        page.write_text(result, encoding="utf-8")
    return changed


def audit_css_source(source: str, label: str) -> None:
    """Reject unterminated CSS comments/strings and unbalanced rule blocks."""
    depth = 0
    in_comment = False
    quote: str | None = None
    escaped = False

    index = 0
    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""

        if in_comment:
            if char == "*" and following == "/":
                in_comment = False
                index += 2
                continue
            index += 1
            continue

        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue

        if char == "/" and following == "*":
            in_comment = True
            index += 2
            continue
        if char == "*" and following == "/":
            raise SystemExit(f"ERROR: Unexpected CSS comment terminator in {label} at character {index}")
        if char in {"'", '"'}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                raise SystemExit(f"ERROR: Unexpected CSS closing brace in {label} at character {index}")
        index += 1

    if in_comment:
        raise SystemExit(f"ERROR: Unterminated CSS comment in {label}")
    if quote:
        raise SystemExit(f"ERROR: Unterminated CSS string in {label}")
    if depth:
        raise SystemExit(f"ERROR: Unbalanced CSS rule braces in {label} (balance {depth})")


def audit_css_integrity() -> None:
    """Validate standalone stylesheets and every inline style block before deploy."""
    checked = 0
    for stylesheet in ROOT.rglob("*.css"):
        if ".git" in stylesheet.parts:
            continue
        audit_css_source(
            stylesheet.read_text(encoding="utf-8", errors="replace"),
            stylesheet.relative_to(ROOT).as_posix(),
        )
        checked += 1

    style_pattern = re.compile(r"<style\b[^>]*>([\s\S]*?)</style\s*>", re.IGNORECASE)
    for page in ROOT.rglob("*.html"):
        if ".git" in page.parts:
            continue
        source = page.read_text(encoding="utf-8", errors="replace")
        for number, match in enumerate(style_pattern.finditer(source), start=1):
            audit_css_source(match.group(1), f"{page.relative_to(ROOT).as_posix()} inline style #{number}")
            checked += 1

    print(f"OK: CSS syntax integrity checked in {checked} stylesheet and inline-style blocks.")


def audit_html_style_placement() -> None:
    """Keep CSS in <head>; style tags after </body>/<html> are invalid document structure."""
    style_pattern = re.compile(r"<style\b[^>]*>[\s\S]*?</style\s*>", re.IGNORECASE)
    checked = 0
    for page in ROOT.rglob("*.html"):
        if "admin" in page.parts or "partials" in page.parts:
            continue
        html_source = page.read_text(encoding="utf-8", errors="replace")
        # A <style> element inside inline SVG is valid SVG presentation CSS,
        # not a document-level stylesheet misplaced in <body>.
        document_source = re.sub(
            r"<svg\b[\s\S]*?</svg\s*>",
            "",
            html_source,
            flags=re.IGNORECASE,
        )
        head = re.search(r"<head\b[^>]*>([\s\S]*?)</head\s*>", document_source, re.IGNORECASE)
        if not head:
            if style_pattern.search(document_source):
                raise SystemExit(f"ERROR: Inline CSS exists without a document head in {page.relative_to(ROOT)}")
            continue
        for match in style_pattern.finditer(document_source):
            if match.start() < head.start() or match.end() > head.end():
                raise SystemExit(
                    f"ERROR: Inline <style> must stay inside <head> in {page.relative_to(ROOT)}"
                )
            checked += 1
    print(f"OK: {checked} inline style blocks are placed inside their document heads.")


def audit_page_layout_contract() -> None:
    """Guard the responsive widths and shared chrome of landing, article, archive and tools pages."""
    chrome = (ROOT / "assets" / "hacklogs-chrome.css").read_text(encoding="utf-8")
    if "header.shell" in chrome:
        raise SystemExit("ERROR: Legacy header.shell CSS returned after the shared site-header migration")
    if ".site-header{" not in chrome or ".site-header-inner{" not in chrome:
        raise SystemExit("ERROR: Canonical shared header styles are missing")
    homepage = (ROOT / "index.html").read_text(encoding="utf-8")
    article = (ROOT / "post.html").read_text(encoding="utf-8")
    cve = (ROOT / "security-intelligence.html").read_text(encoding="utf-8")
    tools_page = (ROOT / "tools" / "index.html").read_text(encoding="utf-8")
    about = (ROOT / "about.html").read_text(encoding="utf-8")
    shell_css = (ROOT / "assets" / "hacklogs-shell.css").read_text(encoding="utf-8")
    shared_header = subprocess.check_output(["git", "show", "HEAD:partials/site-header.html"], text=True)
    shared_footer = subprocess.check_output(["git", "show", "HEAD:partials/site-footer.html"], text=True)
    workflow_source = (ROOT / ".github" / "workflows" / "static.yml").read_text(encoding="utf-8")

    for required in (
        ".site-header-inner{",
        "header#site-header .site-header-inner{",
        "grid-template-columns:max-content minmax(0,1fr)!important",
        "FINAL CANONICAL CHROME",
        "width:calc(100% - 96px)!important;",
        "scroll-padding-top:96px!important",
        "mask-image:linear-gradient(90deg,transparent 0,#000 52px",
        "header#site-header .site-nav>a.site-nav-cta",
        "-webkit-text-fill-color:#10170b!important",
        "header#site-header .site-brand{",
        "justify-self:start!important",
        "justify-self:end!important",
        "header#site-header .site-nav a.site-mega-cta",
        "-webkit-text-fill-color:#10170b!important",
        ".site-footer .footer-inner{",
        "grid-template-columns:minmax(0,1.4fr) minmax(150px,1fr)",
        "text-align:left!important",
        ".site-footer .footer-main:before{display:none!important;content:none!important}",
        "main a.hl-btn:not(.secondary)",
        "main button:not(.search-clear)",
        "main .hl-page-banner p{",
    ):
        if required not in shell_css:
            raise SystemExit(f"ERROR: Global shell stylesheet is missing {required!r}")
    if 'class="site-header"' not in shared_header or 'class="site-menu-toggle"' not in shared_header:
        raise SystemExit("ERROR: Canonical shared header partial is incomplete")
    if 'class="site-footer"' not in shared_footer or "footer-connect" not in shared_footer:
        raise SystemExit("ERROR: Canonical shared footer partial is incomplete")
    if "shell_css_href" not in workflow_source or "global shell last" not in workflow_source:
        raise SystemExit("ERROR: Build must load the global shell stylesheet after page-specific styles")
    if 'class="hl-page-banner"' not in about or "class=\"hl-about-intro\"" not in about:
        raise SystemExit("ERROR: About page must use the shared page banner and intro rhythm")
    if "hl-two-col" in about or "hl-visual" in about:
        raise SystemExit("ERROR: About page retains the old split-hero layout")

    if not re.search(r'<html\b[^>]*\bclass=["\'][^"\']*\bhacklogs-home\b', homepage, re.IGNORECASE):
        raise SystemExit("ERROR: Homepage must retain its distinct hacklogs-home page identity")
    if "body.hacklogs-home main .shell" not in chrome or "--hl-landing-max:1680px" not in chrome:
        raise SystemExit("ERROR: Homepage is missing its wide landing-page container contract")
    if re.search(r"body\s+\.shell\s*\{[^}]*\bwidth\s*:", homepage, re.IGNORECASE | re.DOTALL):
        raise SystemExit("ERROR: Homepage contains a global body .shell width override")

    if 'class="wrap"' not in article or 'class="article-layout"' not in article:
        raise SystemExit("ERROR: Writeup template lost its independent article layout structure")
    for required in (
        "main.wrap:has(.article-layout)",
        "--hl-article-max:1600px",
        "--hl-reading-max:820px",
        "grid-template-columns:minmax(0,820px) 230px!important",
        "@media(max-width:800px)",
        ".article-layout{display:block!important}",
        ".toc-sidebar{display:none!important}",
        ".mobile-toc{display:block!important}",
    ):
        if required not in chrome:
            raise SystemExit(f"ERROR: Writeup layout contract is missing {required!r}")
    article_head = re.search(r"<head\b[^>]*>([\s\S]*?)</head\s*>", article, re.IGNORECASE)
    if (
        not article_head
        or not re.search(
            r'<style\b[^>]*id=["\']hacklogs-mobile-article-reading-fix["\']',
            article_head.group(1),
            re.IGNORECASE,
        )
    ):
        raise SystemExit("ERROR: Writeup mobile reading styles are not in the document head")

    if (
        'id="reports"' not in cve
        or 'class="hl-work-grid" id="reports"' not in cve
        or 'class="hl-work-grid" id="writeup-grid"' not in (ROOT / "writeups.html").read_text(encoding="utf-8")
        or "/* Shared portfolio archive components — used by Writeups and CVE Explained. */" not in (ROOT / "assets" / "hacklogs-shared-pages.css").read_text(encoding="utf-8")
        or "body:has(#reports) main.wrap" in chrome
    ):
        raise SystemExit("ERROR: Writeups and CVE Explained must use the same shared archive layout contract")

    shared_visual_css = (ROOT / "assets" / "hacklogs-readable.css").read_text(encoding="utf-8")
    if (
        'class="shell hero hl-shared-hero"' not in homepage
        or 'class="shell hero hl-shared-hero"' not in cve
        or 'class="ticker hl-shared-ticker"' not in homepage
        or 'class="ticker hl-shared-ticker"' not in cve
        or 'class="shell archive hl-shared-archive' not in homepage
        or 'class="shell archive hl-shared-archive"' not in cve
        or 'class="hacklogs-cve-page"' not in cve
        or "hacklogs-cve-page.css" in cve
        or ".hl-shared-hero{" not in shared_visual_css
        or ".hl-shared-ticker{" not in shared_visual_css
        or ".hl-shared-archive{" not in shared_visual_css
        or ".hl-shared-archive .archive-head h2{" not in shared_visual_css
        or "body.hacklogs-cve-page .hl-shared-hero{" not in shared_visual_css
        or "body.hacklogs-cve-page .hl-shared-hero h1{" not in shared_visual_css
        or "body.hacklogs-cve-page .hl-shared-archive{" not in shared_visual_css
    ):
        raise SystemExit("ERROR: Homepage and CVE Explained must use the same hero, ticker and archive component system with production cascade protection")

    # The build must place the shared readability pass after chrome.css on both pages.
    for page_name, page_source in (("index.html", homepage), ("security-intelligence.html", cve)):
        stylesheet_hrefs = []
        for link_tag in re.findall(r"<link[^>]*>", page_source, re.IGNORECASE):
            if not re.search(r"""rel=["']stylesheet["']""", link_tag, re.IGNORECASE):
                continue
            href_match = re.search(r"""href=["']([^"']+)["']""", link_tag, re.IGNORECASE)
            if href_match:
                stylesheet_hrefs.append(href_match.group(1))
        chrome_positions = [i for i, href in enumerate(stylesheet_hrefs) if "hacklogs-chrome.css" in href]
        readability_positions = [i for i, href in enumerate(stylesheet_hrefs) if "hacklogs-readable.css" in href]
        if not chrome_positions or not readability_positions or max(readability_positions) <= max(chrome_positions):
            raise SystemExit(
                f"ERROR: {page_name} must load hacklogs-readable.css after hacklogs-chrome.css so readable component sizes win the cascade"
            )

    for readable_token in (
        "font-size:19px!important",
        "font-size:16px!important",
        "min-height:52px!important",
        "font:700 15.5px/1.35 Inter,Arial,sans-serif!important",
        "font:400 18px/1.72 Inter,Arial,sans-serif!important",
        "font-size:15.5px!important",
    ):
        if readable_token not in shared_visual_css:
            raise SystemExit(f"ERROR: Shared page readability rule is missing: {readable_token}")

    if not re.search(r'<main\b[^>]*\bclass=["\'][^"\']*\bshell\b[^"\']*\btools-main\b', tools_page, re.IGNORECASE):
        raise SystemExit("ERROR: Tools hub must retain its own .tools-main shell")
    if "--hl-tools-max:1600px" not in chrome or ".tools-main,.jwt-main,.bola-main" not in chrome:
        raise SystemExit("ERROR: Tools pages are missing their independent workspace width")
    if re.search(r"body\s+\.shell\s*\{[^}]*\bwidth\s*:", tools_page, re.IGNORECASE | re.DOTALL):
        raise SystemExit("ERROR: Tools hub contains a global body .shell width override")
    tools_styles = re.findall(r"<style\b[^>]*>([\s\S]*?)</style\s*>", tools_page, re.IGNORECASE)
    if not tools_styles or len(tools_styles[0]) > 6000:
        raise SystemExit("ERROR: Tools hub contains copied/redundant homepage CSS instead of its focused base styles")
    for dead_home_selector in (".archive", ".report", ".signal-row", ".ticker-track", ".hunt-console"):
        if dead_home_selector in tools_styles[0]:
            raise SystemExit(f"ERROR: Copied homepage selector {dead_home_selector} remains in the Tools base stylesheet")

    if not re.search(r"<main\b", about, re.IGNORECASE) or not re.search(r"<article\b", about, re.IGNORECASE):
        raise SystemExit("ERROR: Editorial/legal pages lost their reading-page structure")

    shared_pages_css = (ROOT / "assets" / "hacklogs-shared-pages.css").read_text(encoding="utf-8")
    if len(shared_pages_css) > 10000:
        raise SystemExit("ERROR: Shared editorial/archive component stylesheet exceeds its focused 10 KB budget")
    if ".hl-work-grid" not in shared_pages_css or ".hl-work-card" not in shared_pages_css:
        raise SystemExit("ERROR: Shared Writeups/CVE archive card components are missing from the common stylesheet")
    for copied_selector in (".hero{", ".archive{", ".ticker-track", ".hunt-console", "header.shell"):
        if copied_selector in shared_pages_css:
            raise SystemExit(f"ERROR: Shared editorial stylesheet contains non-editorial selector {copied_selector}")
    for relative in (
        "about.html", "contact.html", "copyright.html", "disclaimer.html",
        "editorial-policy.html", "non-affiliation.html", "privacy-policy.html", "terms.html",
    ):
        page_source = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        if "HACKLOGS GLOBAL READABILITY + CONSISTENT HEADER" in page_source:
            raise SystemExit(f"ERROR: Duplicated shared editorial typography remains in {relative}")
    if "width:min(960px,calc(100% - 64px))" not in chrome or "max-width:820px!important" not in chrome:
        raise SystemExit("ERROR: Static editorial/legal pages are missing their separate reading-width contract")

    print("OK: Page layouts remain distinct while every page uses one shared header, footer, button palette and readable text scale.")


def audit_shared_shell_output(pages: list[Path]) -> int:
    """Verify the shared shell is present, canonical and the final stylesheet on every published page."""
    build_version = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True
    ).strip()[:12]
    expected_shell_href = f"/assets/hacklogs-shell.css?v={build_version}"
    checked = 0

    for page in pages:
        source = page.read_text(encoding="utf-8", errors="replace")
        if re.search(r'<meta\b[^>]*\bhttp-equiv=["\']refresh["\']', source, re.IGNORECASE):
            continue
        if re.fullmatch(r"google[0-9a-f]+\.html", page.name, re.IGNORECASE):
            continue

        header_matches = list(re.finditer(
            r'<header\b[^>]*class=["\'][^"\']*\bsite-header\b[^"\']*["\'][^>]*>[\s\S]*?</header\s*>',
            source,
            re.IGNORECASE,
        ))
        footer_matches = list(re.finditer(
            r'<footer\b[^>]*class=["\'][^"\']*\bsite-footer\b[^"\']*["\'][^>]*>[\s\S]*?</footer\s*>',
            source,
            re.IGNORECASE,
        ))
        if len(header_matches) != 1 or len(footer_matches) != 1:
            raise SystemExit(
                f"ERROR: {page.relative_to(ROOT)} must contain one shared header and footer "
                f"(header={len(header_matches)}, footer={len(footer_matches)})"
            )

        header = header_matches[0].group(0)
        footer = footer_matches[0].group(0)
        nav_match = re.search(
            r'<nav\b[^>]*class=["\'][^"\']*\bsite-nav\b[^"\']*["\'][^>]*>([\s\S]*?)</nav\s*>',
            header,
            re.IGNORECASE,
        )
        if not nav_match:
            raise SystemExit(f"ERROR: {page.relative_to(ROOT)} has no canonical primary navigation")
        nav_links = re.findall(
            r'<a\b[^>]*class=["\'][^"\']*\bsite-nav-link\b[^"\']*["\']',
            nav_match.group(1),
            re.IGNORECASE,
        )
        if len(nav_links) != 6:
            raise SystemExit(
                f"ERROR: {page.relative_to(ROOT)} primary navigation must contain six links; found {len(nav_links)}"
            )
        has_contact_cta = (
            'href="/contact/"' in header
            and re.search(r'class=["\'][^"\']*\bsite-nav-cta\b[^"\']*["\']', header, re.IGNORECASE)
        )
        if not has_contact_cta:
            raise SystemExit(f"ERROR: {page.relative_to(ROOT)} is missing the Contact CTA inside the header")
        if "linkedin.com/in/prabhakar-sharmaps/" in header:
            raise SystemExit(f"ERROR: {page.relative_to(ROOT)} has an unwanted LinkedIn link inside the header")
        if "linkedin.com/in/prabhakar-sharmaps/" not in footer:
            raise SystemExit(f"ERROR: {page.relative_to(ROOT)} is missing the LinkedIn link from the footer")

        head_match = re.search(r'<head\b[^>]*>([\s\S]*?)</head\s*>', source, re.IGNORECASE)
        if not head_match:
            raise SystemExit(f"ERROR: {page.relative_to(ROOT)} has no document head")
        stylesheet_hrefs = []
        for link_tag in re.findall(r'<link\b[^>]*>', head_match.group(1), re.IGNORECASE):
            if not re.search(r'\brel=["\']stylesheet["\']', link_tag, re.IGNORECASE):
                continue
            href_match = re.search(r'\bhref=["\']([^"\']+)["\']', link_tag, re.IGNORECASE)
            if href_match:
                stylesheet_hrefs.append(html.unescape(href_match.group(1)))
        if stylesheet_hrefs.count(expected_shell_href) != 1:
            raise SystemExit(
                f"ERROR: {page.relative_to(ROOT)} must load exactly one versioned shared shell stylesheet "
                f"({expected_shell_href})"
            )
        if not stylesheet_hrefs or stylesheet_hrefs[-1] != expected_shell_href:
            raise SystemExit(
                f"ERROR: {page.relative_to(ROOT)} must load hacklogs-shell.css after every other stylesheet"
            )
        checked += 1

    if checked == 0:
        raise SystemExit("ERROR: No published shared-shell pages were verified")
    print(
        f"OK: Shared header/footer, six-link navigation and final shared shell stylesheet verified "
        f"on {checked} published pages."
    )
    return checked


class PageAudit(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: Counter[str] = Counter()
        self.links: list[str] = []
        self.assets: list[tuple[str, str]] = []
        self.empty_hrefs: list[str] = []
        self.images_without_alt: list[str] = []
        self.inputs_without_label: list[str] = []
        self.buttons_without_name: list[str] = []
        self.labels_for: set[str] = set()
        self.stack: list[str] = []
        self.button_stack: list[dict[str, str]] = []
        self.reports_container_depth: int | None = None
        self.report_cards = 0

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = dict(attrs_list)
        node_id = attrs.get("id")
        if node_id:
            self.ids[node_id] += 1
        if tag == "div" and attrs.get("id") == "reports":
            self.reports_container_depth = len(self.stack)
        if tag == "a":
            classes = (attrs.get("class") or "").split()
            if self.reports_container_depth is not None and ({"card", "hl-work-card"} & set(classes)):
                self.report_cards += 1
            href = (attrs.get("href") or "").strip()
            if not href:
                self.empty_hrefs.append(str(attrs))
            else:
                self.links.append(href)
        if tag == "label" and attrs.get("for"):
            self.labels_for.add(str(attrs["for"]))
        if tag in {"script", "img", "iframe", "source"} and attrs.get("src"):
            self.assets.append((tag, str(attrs["src"])))
        if tag == "link" and attrs.get("href"):
            rel = {part.lower() for part in (attrs.get("rel") or "").split()}
            if rel.intersection({"stylesheet", "icon", "preload", "modulepreload"}):
                self.assets.append((tag, str(attrs["href"])))
        if tag == "img" and "alt" not in attrs:
            self.images_without_alt.append(str(attrs.get("src") or "image"))
        if tag in {"input", "textarea", "select"}:
            node_name = str(attrs.get("id") or attrs.get("name") or tag)
            accessible = bool(
                attrs.get("aria-label")
                or attrs.get("aria-labelledby")
                or attrs.get("title")
                or (attrs.get("id") and attrs.get("id") in self.labels_for)
                or "label" in self.stack
            )
            if not accessible:
                self.inputs_without_label.append(node_name)
        if tag == "button":
            self.button_stack.append({
                "text": "",
                "named": "true" if (attrs.get("aria-label") or attrs.get("title")) else "false",
            })
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self.button_stack:
            self.button_stack[-1]["text"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "div" and self.reports_container_depth is not None and len(self.stack) == self.reports_container_depth + 1:
            self.reports_container_depth = None
        if tag == "button" and self.button_stack:
            button = self.button_stack.pop()
            if button["named"] != "true" and not button["text"].strip():
                self.buttons_without_name.append("unnamed button")
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index] == tag:
                del self.stack[index:]
                break


def resolve_site_file(page: Path, raw_url: str) -> tuple[Path | None, str | None]:
    absolute = urljoin(BASE + page.relative_to(ROOT).as_posix(), raw_url)
    parsed = urlsplit(absolute)
    if parsed.scheme not in {"http", "https"}:
        return None, None
    if parsed.netloc.lower() not in {"hacklogs.com", "www.hacklogs.com"}:
        return None, None
    path = unquote(parsed.path).lstrip("/")
    if not path:
        candidate = ROOT / "index.html"
    else:
        candidate = ROOT / path
        if candidate.is_dir():
            candidate = candidate / "index.html"
        elif not candidate.exists() and not Path(path).suffix:
            choices = (ROOT / (path + ".html"), ROOT / path / "index.html")
            candidate = next((choice for choice in choices if choice.exists()), candidate)
    return candidate, parsed.fragment or None



def audit_shared_footer(pages: list[Path]) -> int:
    """Require one generated footer and one stylesheet, with no legacy page-specific footer CSS."""
    chrome_css = ROOT / "assets" / "hacklogs-chrome.css"
    shell_css = ROOT / "assets" / "hacklogs-shell.css"
    if not chrome_css.is_file() or not shell_css.is_file():
        raise SystemExit("ERROR: Shared chrome or shell stylesheet is missing")

    def has_footer_selector(css_source: str) -> bool:
        css_source = re.sub(r"/\*[\s\S]*?\*/", "", css_source)
        for match in re.finditer(r"([^{}]+)\{", css_source):
            prelude = match.group(1).strip()
            if not prelude or prelude.startswith("@"):
                continue
            for selector in prelude.split(","):
                selector = selector.strip().lower()
                if (
                    re.search(r"(^|[\s>+~])footer(?=$|[\s.#:[>+~])", selector)
                    or re.search(r"\.site-footer(?:-[a-z0-9_-]+)?\b", selector)
                    or re.search(r"\.footer(?:-(?:inner|main|column|logo|tag|legal|bottom|links))?\b", selector)
                    or re.search(r"#footer(?:-[a-z0-9_-]+)?\b", selector)
                ):
                    return True
        return False

    css = shell_css.read_text(encoding="utf-8")
    marker = "/* Shared footer: one grid, one type scale and one responsive layout on all pages. */"
    if css.count(marker) != 1:
        raise SystemExit("ERROR: Shared footer CSS must have exactly one canonical block")
    legacy_shell_css = css.split(marker, 1)[0]
    if has_footer_selector(legacy_shell_css):
        raise SystemExit("ERROR: Legacy footer CSS remains before the canonical shared footer block")

    footer_rule = re.search(r"\.site-footer\s*\{([^}]*)\}", css.split(marker, 1)[1], re.IGNORECASE | re.DOTALL)
    if (
        not footer_rule
        or not re.search(r"display\s*:\s*block\s*!important", footer_rule.group(1), re.IGNORECASE)
        or not re.search(r"font\s*:\s*400\s+16px/1\.6\s+Inter,Arial,sans-serif\s*!important", footer_rule.group(1), re.IGNORECASE)
    ):
        raise SystemExit("ERROR: Canonical shared footer layout/typography reset is incomplete")

    for css_file in ROOT.rglob("*.css"):
        relative_css = css_file.relative_to(ROOT).as_posix()
        immutable_chrome_copy = bool(re.fullmatch(r"assets/hacklogs-chrome-[0-9a-f]{12}\.css", relative_css))
        immutable_shell_copy = bool(re.fullmatch(r"assets/hacklogs-shell-[0-9a-f]{12}\.css", relative_css))
        if css_file in {chrome_css, shell_css} or immutable_chrome_copy or immutable_shell_copy:
            continue
        if has_footer_selector(css_file.read_text(encoding="utf-8", errors="replace")):
            raise SystemExit(f"ERROR: Footer CSS must live in the canonical shell stylesheet or its immutable build copy ({relative_css})")

    footer_pattern = re.compile(
        r'<footer\b[^>]*\bclass=["\'][^"\']*\bsite-footer\b[^"\']*["\'][^>]*>[\s\S]*?</footer>',
        re.IGNORECASE,
    )
    all_footer_pattern = re.compile(r"<footer\b[\s\S]*?</footer>", re.IGNORECASE)
    try:
        build_asset_version = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True
        ).strip()[:12]
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"ERROR: Cannot determine build commit for shared asset audit: {exc}")
    if not re.fullmatch(r"[0-9a-f]{12}", build_asset_version):
        raise SystemExit("ERROR: Build commit is not available for shared asset versioning")

    chrome_href = re.escape(f"/assets/hacklogs-chrome.css?v={build_asset_version}")
    shell_href = re.escape(f"/assets/hacklogs-shell.css?v={build_asset_version}")
    navigation_href = re.escape(f"/assets/hacklogs-navigation.js?v={build_asset_version}")
    all_chrome_link_pattern = re.compile(
        r'<link\b(?=[^>]*\brel=["\']stylesheet["\'])(?=[^>]*\bhref=["\']/assets/hacklogs-chrome(?:-[0-9a-f]{12})?\.css(?:\?[^"\']*)?["\'])[^>]*>',
        re.IGNORECASE,
    )
    all_chrome_preload_pattern = re.compile(
        r'<link\b(?=[^>]*\brel=["\']preload["\'])(?=[^>]*\bas=["\']style["\'])(?=[^>]*\bhref=["\']/assets/hacklogs-chrome(?:-[0-9a-f]{12})?\.css(?:\?[^"\']*)?["\'])[^>]*>',
        re.IGNORECASE,
    )
    chrome_preload_pattern = re.compile(
        r'<link\b(?=[^>]*\brel=["\']preload["\'])(?=[^>]*\bas=["\']style["\'])(?=[^>]*\bhref=["\']'
        + chrome_href + r'["\'])[^>]*>',
        re.IGNORECASE,
    )
    chrome_link_pattern = re.compile(
        r'<link\b(?=[^>]*\brel=["\']stylesheet["\'])(?=[^>]*\bhref=["\']'
        + chrome_href + r'["\'])[^>]*>',
        re.IGNORECASE,
    )
    shell_link_pattern = re.compile(
        r'<link\b(?=[^>]*\brel=["\']stylesheet["\'])(?=[^>]*\bhref=["\']'
        + shell_href + r'["\'])[^>]*>',
        re.IGNORECASE,
    )
    all_shell_link_pattern = re.compile(
        r'<link\b(?=[^>]*\brel=["\']stylesheet["\'])(?=[^>]*\bhref=["\']/assets/hacklogs-shell(?:-[0-9a-f]{12})?\.css(?:\?[^"\']*)?["\'])[^>]*>',
        re.IGNORECASE,
    )
    all_nav_loader_pattern = re.compile(
        r'<script\b(?=[^>]*\bsrc=["\']/assets/hacklogs-navigation(?:-[0-9a-f]{12})?\.js(?:\?[^"\']*)?["\'])[^>]*>\s*</script>',
        re.IGNORECASE,
    )

    canonical_markup: str | None = None
    canonical_header: str | None = None
    header_pattern = re.compile(r'<header\b[^>]*class=["\'][^"\']*\bsite-header\b[^"\']*["\'][^>]*>[\s\S]*?</header>', re.IGNORECASE)
    nav_loader_pattern = re.compile(
        r'<script\b(?=[^>]*\bsrc=["\']' + navigation_href + r'["\'])[^>]*>\s*</script>',
        re.IGNORECASE,
    )
    audited = 0
    for page in pages:
        relative = page.relative_to(ROOT).as_posix()
        source = page.read_text(encoding="utf-8", errors="replace")

        # Redirect-only aliases and Google Search Console verification are not content pages.
        if re.search(r'<meta\b[^>]*\bhttp-equiv=["\']refresh["\']', source, re.IGNORECASE):
            continue
        if re.fullmatch(r"google[0-9a-f]+\.html", page.name, re.IGNORECASE):
            continue

        for inline_css in re.findall(r"<style\b[^>]*>([\s\S]*?)</style\s*>", source, re.IGNORECASE):
            if has_footer_selector(inline_css):
                raise SystemExit(f"ERROR: Legacy inline footer CSS remains in {relative}")

        footers = all_footer_pattern.findall(source)
        shared_footers = footer_pattern.findall(source)
        if len(footers) != 1 or len(shared_footers) != 1:
            raise SystemExit(
                f"ERROR: {relative} must contain exactly one canonical shared footer "
                f"(found {len(footers)} footer tags, {len(shared_footers)} shared footers)"
            )

        headers = header_pattern.findall(source)
        if len(headers) != 1:
            raise SystemExit(f"ERROR: {relative} must contain exactly one shared site header (found {len(headers)})")
        normalized_header = re.sub(r"\s+", " ", headers[0]).strip()
        if canonical_header is None:
            canonical_header = normalized_header
        elif normalized_header != canonical_header:
            raise SystemExit(f"ERROR: Shared navigation markup differs in {relative}")
        if len(nav_loader_pattern.findall(source)) != 1:
            raise SystemExit(f"ERROR: {relative} must load one shared navigation controller")

        normalized_markup = re.sub(r"\s+", " ", shared_footers[0]).strip()
        if canonical_markup is None:
            canonical_markup = normalized_markup
        elif normalized_markup != canonical_markup:
            raise SystemExit(f"ERROR: Footer markup differs from the canonical footer in {relative}")

        all_chrome_links = all_chrome_link_pattern.findall(source)
        chrome_links = chrome_link_pattern.findall(source)
        if len(all_chrome_links) != 1 or len(chrome_links) != 1:
            raise SystemExit(
                f"ERROR: {relative} must load exactly one current shared chrome stylesheet "
                f"and no stale/duplicate stylesheet references "
                f"(found {len(all_chrome_links)} total, {len(chrome_links)} current)"
            )
        all_shell_links = all_shell_link_pattern.findall(source)
        shell_links = shell_link_pattern.findall(source)
        if len(all_shell_links) != 1 or len(shell_links) != 1:
            raise SystemExit(
                f"ERROR: {relative} must load exactly one current final shared shell stylesheet "
                f"(found {len(all_shell_links)} total, {len(shell_links)} current)"
            )
        stylesheet_links = re.findall(
            r'<link\b(?=[^>]*\brel=["\']stylesheet["\'])[^>]*>',
            source,
            re.IGNORECASE,
        )
        if not stylesheet_links or shell_links[0] != stylesheet_links[-1]:
            raise SystemExit(f"ERROR: {relative} must load hacklogs-shell.css after every other stylesheet")
        all_chrome_preloads = all_chrome_preload_pattern.findall(source)
        chrome_preloads = chrome_preload_pattern.findall(source)
        if len(all_chrome_preloads) != 1 or len(chrome_preloads) != 1:
            raise SystemExit(
                f"ERROR: {relative} must preload exactly one current shared chrome stylesheet "
                f"and no stale/duplicate preload references "
                f"(found {len(all_chrome_preloads)} total, {len(chrome_preloads)} current)"
            )
        all_nav_loaders = all_nav_loader_pattern.findall(source)
        nav_loaders = nav_loader_pattern.findall(source)
        if len(all_nav_loaders) != 1 or len(nav_loaders) != 1:
            raise SystemExit(
                f"ERROR: {relative} must load exactly one current navigation controller "
                f"and no stale/duplicate script references "
                f"(found {len(all_nav_loaders)} total, {len(nav_loaders)} current)"
            )
        audited += 1

    if not audited:
        raise SystemExit("ERROR: Shared footer audit did not find any public content pages")
    return audited

def audit_homepage_typography() -> None:
    """Require homepage selectors to use the body scope and retain the larger readable type scale."""
    homepage = (ROOT / "index.html").read_text(encoding="utf-8", errors="replace")
    body_open = re.search(r"<body\b[^>]*>", homepage, re.IGNORECASE)
    if not body_open or not re.search(r"""\bclass=["'][^"']*\bhacklogs-home\b""", body_open.group(0), re.IGNORECASE):
        raise SystemExit("ERROR: Homepage must keep the hacklogs-home class on its body element")

    css_paths = (
        ROOT / "assets" / "hacklogs-readable.css",
        ROOT / "assets" / "hacklogs-squareup-layout.css",
        ROOT / "assets" / "hacklogs-chrome.css",
    )
    for css_path in css_paths:
        if not css_path.is_file():
            raise SystemExit(f"ERROR: Homepage stylesheet is missing: {css_path.name}")
        source = css_path.read_text(encoding="utf-8", errors="replace")
        if "html.hacklogs-home" in source:
            raise SystemExit(
                f"ERROR: {css_path.name} contains legacy html.hacklogs-home selectors; "
                "the homepage typography contract must use body.hacklogs-home selectors"
            )

    chrome = (ROOT / "assets" / "hacklogs-chrome.css").read_text(encoding="utf-8")
    readable = (ROOT / "assets" / "hacklogs-readable.css").read_text(encoding="utf-8")
    if "html:has(body.hacklogs-home)" not in chrome:
        raise SystemExit("ERROR: Homepage root scroll rules must target the root via its body class")
    if "body.hacklogs-home main .shell" not in chrome:
        raise SystemExit("ERROR: Homepage page-width rules must use the body-scoped page identity")
    required_rules = (
        "body.hacklogs-home .hl-shared-hero .hero-copy>p",
        "font-size:20px!important",
        "body.hacklogs-home .archive .report h3",
        "font:760 26px/1.28 Inter,Arial,sans-serif!important",
        "body.hacklogs-home .archive .report p",
        "font:400 18px/1.75 Inter,Arial,sans-serif!important",
        "body.hacklogs-home #research-tools .hl-service-grid .hl-service-tile p",
        "font:400 18px/1.72 Inter,Arial,sans-serif!important",
        "body.hacklogs-home .hl-faq-grid details p",
        "font:400 17px/1.75 Inter,Arial,sans-serif!important",
    )
    for rule in required_rules:
        if rule not in readable:
            raise SystemExit(f"ERROR: Final homepage readable type rule is missing: {rule}")
    shell = (ROOT / "assets" / "hacklogs-shell.css").read_text(encoding="utf-8")
    for footer_rule in (
        ".site-footer .footer-main p",
        ".site-footer .footer-column a",
        ".site-footer .footer-legal",
        ".site-footer .footer-bottom",
    ):
        if footer_rule not in shell:
            raise SystemExit(f"ERROR: Shared footer typography must remain in canonical shell.css: {footer_rule}")

    tool_section_match = re.search(
        r"""<section\b(?=[^>]*\bid=["']research-tools["'])[^>]*>([\s\S]*?)</section>""",
        homepage,
        re.IGNORECASE,
    )
    if not tool_section_match:
        raise SystemExit("ERROR: Homepage research workbench section is missing")
    tool_cards = re.findall(
        r"""<a\b(?=[^>]*\bclass=["'][^"']*\bhl-service-tile\b[^"']*["'])\b([^>]*)>([\s\S]*?)</a\s*>""",
        tool_section_match.group(1),
        re.IGNORECASE,
    )
    expected_tools = {
        "jwt": "/tools/jwt-decoder/",
        "headers": "/tools/security-headers-checker/",
        "idor": "/tools/idor-bola-mapper/",
        "lineage": "/tools/account-lineage/",
    }
    rendered_tools = {}
    for attributes, card_html in tool_cards:
        key_match = re.search(r"""\bdata-tool-card=["']([^"']+)["']""", attributes, re.IGNORECASE)
        href_match = re.search(r"""\bhref=["']([^"']+)["']""", attributes, re.IGNORECASE)
        if not key_match or not href_match:
            raise SystemExit("ERROR: Research workbench card is missing its stable key or tool destination")
        key = key_match.group(1)
        if key in rendered_tools:
            raise SystemExit(f"ERROR: Duplicate research workbench card: {key}")
        if not re.search(r"<h4\b", card_html, re.IGNORECASE) or not re.search(r"<p\b", card_html, re.IGNORECASE):
            raise SystemExit(f"ERROR: Research workbench card is missing its title or description: {key}")
        if "hl-service-kicker" not in card_html or "hl-service-link" not in card_html:
            raise SystemExit(f"ERROR: Research workbench card is missing its category label or OPEN TOOL affordance: {key}")
        rendered_tools[key] = href_match.group(1)
    if rendered_tools != expected_tools:
        raise SystemExit(f"ERROR: Research workbench card destinations changed: {rendered_tools!r}")
    for style_rule in (
        "body.hacklogs-home #research-tools .hl-service-grid .hl-service-tile",
        "body.hacklogs-home #research-tools .hl-service-card-top",
        "body.hacklogs-home #research-tools .hl-service-kicker",
        "body.hacklogs-home #research-tools .hl-service-link",
        "font:760 25px/1.25 Inter,Arial,sans-serif!important",
        "font:400 18px/1.72 Inter,Arial,sans-serif!important",
        "min-height:292px!important",
        "grid-template-columns:repeat(4,minmax(0,1fr))!important",
        "@media(max-width:1100px)",
        "@media(max-width:680px)",
    ):
        if style_rule not in readable:
            raise SystemExit(f"ERROR: Premium workbench card styling is missing: {style_rule}")
    if 'class="hl-tools-all-link" href="/tools/"' not in homepage:
        raise SystemExit("ERROR: View all security tools link is missing from the workbench")

    # The public Tools hub must remain legible: every card has a clear diagram,
    # supporting copy and a high-contrast OPEN TOOL action.
    tools_hub = (ROOT / "tools" / "index.html").read_text(encoding="utf-8")
    if 'class="hacklogs-tools-page"' not in tools_hub:
        raise SystemExit("ERROR: Tools hub page scope class is missing")
    if tools_hub.count('class="tool-card"') != 4:
        raise SystemExit("ERROR: Tools hub must render exactly four utility cards")
    if tools_hub.count('class="tool-card-diagram"') != 4 or tools_hub.count('class="tool-card-action"') != 4:
        raise SystemExit("ERROR: Each utility needs one explanatory diagram and one visible action label")
    for label in ("HTTP RESPONSE HEADER REVIEW", "JSON WEB TOKEN / LOCAL DECODE", "OBJECT-LEVEL AUTHORIZATION CHECK", "ACCOUNT IDENTITY LIFECYCLE"):
        if label not in tools_hub:
            raise SystemExit(f"ERROR: Tools hub diagram is missing its purpose label: {label}")
    for required in (
        "body.hacklogs-tools-page .tool-card-content p",
        "font:400 18px/1.72 Inter,Arial,sans-serif!important",
        "body.hacklogs-tools-page .tool-card-action{",
        "background:#caff00!important",
        "color:#101710!important",
        "font:850 14px/1.25 Inter,Arial,sans-serif!important",
        "body.hacklogs-tools-page .diagram-label",
        "@media(max-width:760px)",
    ):
        if required not in chrome:
            raise SystemExit(f"ERROR: Tools hub readability/CTA styling is missing: {required}")

    print("OK: Homepage selectors, final desktop/mobile typography and canonical footer rules are present.")


def audit_cta_contrast(pages: list[Path]) -> int:
    """Require every site CTA link to have readable text, a real destination and explicit contrast."""
    css_path = ROOT / "assets" / "hacklogs-squareup-layout.css"
    if not css_path.is_file():
        raise SystemExit("ERROR: Shared layout stylesheet is missing for CTA visibility audit")
    css = css_path.read_text(encoding="utf-8")

    primary = re.search(
        r"main\s+a\.hl-btn:not\(\.secondary\)\s*,\s*"
        r"main\s+a\.cta:not\(\.cta-secondary\)\s*\{([^}]*)\}",
        css,
        re.IGNORECASE | re.DOTALL,
    )
    secondary = re.search(
        r"main\s+a\.hl-btn\.secondary\s*,\s*"
        r"main\s+a\.cta-secondary\s*\{([^}]*)\}",
        css,
        re.IGNORECASE | re.DOTALL,
    )
    if not primary or not secondary:
        raise SystemExit("ERROR: Primary and secondary CTA contrast rules are missing")

    def declaration(block: str, name: str) -> str | None:
        match = re.search(r"\b" + re.escape(name) + r"\s*:\s*(#[0-9a-f]{3,8})\b", block, re.IGNORECASE)
        return match.group(1) if match else None

    def luminance(value: str) -> float:
        raw = value.lstrip("#")
        if len(raw) == 3:
            raw = "".join(char * 2 for char in raw)
        if len(raw) == 8:
            raw = raw[:6]
        if len(raw) != 6:
            raise SystemExit(f"ERROR: CTA colour is not a six-digit hex value: {value}")
        channels = [int(raw[index:index + 2], 16) / 255 for index in (0, 2, 4)]
        linear = [channel / 12.92 if channel <= .04045 else ((channel + .055) / 1.055) ** 2.4 for channel in channels]
        return .2126 * linear[0] + .7152 * linear[1] + .0722 * linear[2]

    def contrast(foreground: str, background: str) -> float:
        first, second = sorted((luminance(foreground), luminance(background)), reverse=True)
        return (first + .05) / (second + .05)

    primary_fg, primary_bg = declaration(primary.group(1), "color"), declaration(primary.group(1), "background")
    secondary_fg, secondary_bg = declaration(secondary.group(1), "color"), declaration(secondary.group(1), "background")
    if not primary_fg or not primary_bg or contrast(primary_fg, primary_bg) < 4.5:
        raise SystemExit("ERROR: Primary CTA text/background contrast must be at least 4.5:1")
    if not secondary_fg or not secondary_bg or contrast(secondary_fg, secondary_bg) < 4.5:
        raise SystemExit("ERROR: Secondary CTA text/background contrast must be at least 4.5:1")
    for required in (
        "min-height:50px!important",
        "font:800 16px/1.35 Inter,Arial,sans-serif!important",
        "min-height:48px!important",
        "outline:3px solid #ffffff!important",
        "visibility:visible!important",
    ):
        if required not in css:
            raise SystemExit(f"ERROR: CTA visibility/touch-target rule is missing: {required}")

    cta_pattern = re.compile(
        r"<a\b(?=[^>]*\bclass=[\"'][^\"']*\b(?:hl-btn|cta|cta-secondary)\b[^\"']*[\"'])"
        r"([^>]*)>([\s\S]*?)</a\s*>",
        re.IGNORECASE,
    )
    audited = 0
    for page in pages:
        source = page.read_text(encoding="utf-8", errors="replace")
        for match in cta_pattern.finditer(source):
            attributes, body = match.groups()
            href = re.search(r"\bhref=[\"']([^\"']*)[\"']", attributes, re.IGNORECASE)
            label = re.search(r"\baria-label=[\"']([^\"']+)[\"']", attributes, re.IGNORECASE)
            visible_text = html.unescape(re.sub(r"<[^>]+>", " ", body))
            visible_text = re.sub(r"\s+", " ", visible_text).strip()
            if not href or not href.group(1).strip() or href.group(1).strip() == "#":
                raise SystemExit(f"ERROR: CTA has no real destination in {page.relative_to(ROOT)}")
            if not visible_text and not label:
                raise SystemExit(f"ERROR: CTA has no accessible text in {page.relative_to(ROOT)}: {href.group(1)}")
            audited += 1

    if audited == 0:
        raise SystemExit("ERROR: No primary/secondary CTA links were found during the site audit")
    print(
        f"OK: {audited} site-wide CTA links have visible labels and valid destinations; "
        f"primary contrast {contrast(primary_fg, primary_bg):.1f}:1, "
        f"secondary contrast {contrast(secondary_fg, secondary_bg):.1f}:1."
    )
    return audited


def render_homepage_highlights() -> None:
    """Validate build-time homepage content after topic-specific covers are generated."""
    archive = json.loads((ROOT / "archive.json").read_text(encoding="utf-8"))
    intelligence = json.loads((ROOT / "intelligence.json").read_text(encoding="utf-8"))
    if not isinstance(archive, list) or not isinstance(intelligence, list):
        raise SystemExit("ERROR: Homepage archive/Intelligence JSON is not an array")

    intelligence_ids = [str(item.get("id") or "").upper() for item in intelligence]
    if any(not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id) for cve_id in intelligence_ids):
        raise SystemExit("ERROR: CVE Explained data contains an entry without a well-formed CVE ID")
    if len(intelligence_ids) != len(set(intelligence_ids)):
        raise SystemExit("ERROR: CVE Explained data contains duplicate CVE identifiers")

    archive_cve_items = [
        item for item in archive
        if item.get("content_type") == "intelligence"
        and str(item.get("category") or "").casefold() == "security intelligence"
    ]
    archive_cve_ids = [str(item.get("cve_id") or "").strip().upper() for item in archive_cve_items]
    if (
        any(not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id) for cve_id in archive_cve_ids)
        or len(archive_cve_ids) != len(set(archive_cve_ids))
        or set(archive_cve_ids) != set(intelligence_ids)
    ):
        raise SystemExit("ERROR: Homepage CVE Explained category is not aligned to unique, well-formed CVE reports")

    latest_writeup = max(
        (item for item in archive if item.get("content_type") != "intelligence"),
        key=lambda item: str(item.get("date") or ""),
        default=None,
    )
    if latest_writeup is None:
        raise SystemExit("ERROR: No published writeup is available for homepage hero validation")

    homepage = ROOT / "index.html"
    source = homepage.read_text(encoding="utf-8")
    if '<article class="hero-research-card">' not in source or "LATEST PUBLISHED WRITEUP" not in source:
        raise SystemExit("ERROR: Latest published writeup hero was not rendered")
    if "<!-- HACKLOGS_HERO_RESEARCH -->" in source:
        raise SystemExit("ERROR: Homepage hero placeholder was not replaced after cover generation")

    hero_fields = (
        str(latest_writeup.get("title") or ""),
        str(latest_writeup.get("url") or ""),
        str(latest_writeup.get("cover_image") or ""),
    )
    if any(not value or html.escape(value, quote=True) not in source for value in hero_fields):
        raise SystemExit("ERROR: Homepage hero does not match the latest writeup metadata and cover asset")

    cves = []
    seen_cve_ids = set()
    for item in intelligence:
        cve_id = str(item.get("id") or "").upper()
        if re.match(r"^CVE-\d{4}-", cve_id) and cve_id not in seen_cve_ids:
            cves.append(item)
            seen_cve_ids.add(cve_id)
    expected_cards = min(6, len(cves))
    actual_cards = source.count('<a class="home-cve-card"')
    if actual_cards != expected_cards:
        raise SystemExit(
            f"ERROR: Homepage has {actual_cards} CVE preview cards; expected {expected_cards} from published CVE-ID reports"
        )
    if "<!-- HACKLOGS_HOME_CVE_CARDS -->" in source:
        raise SystemExit("ERROR: Homepage CVE preview placeholder was not replaced after cover generation")
    archive_renderer = (ROOT / "index.html").read_text(encoding="utf-8")
    if "const isCveCard=item.content_type==='intelligence'&&/^CVE-\\d{4}-\\d{4,}$/" not in archive_renderer:
        raise SystemExit("ERROR: Dynamic archive cards must map CVE reports to the CVE Explained display label")
    build_workflow = (ROOT / ".github" / "workflows" / "static.yml").read_text(encoding="utf-8")
    if 'category_label = "CVE Explained" if is_cve_card else category' not in build_workflow:
        raise SystemExit("ERROR: Server-rendered archive cards must use the same CVE Explained display label")
    for item in cves[:6]:
        for field in ("id", "title", "url", "cover_image"):
            value = str(item.get(field) or "")
            if not value or html.escape(value, quote=True) not in source:
                raise SystemExit(
                    f"ERROR: Homepage CVE preview is missing {field} from published report {item.get('id')}"
                )

    print(
        f"OK: Homepage hero uses the latest published writeup; {actual_cards} CVE preview cards use real CVE-ID records and generated covers."
    )

def audit_consent_asset_versions(pages: list[Path]) -> None:
    """Ensure every public page references exactly one consent asset at this build's cache key."""
    try:
        build_asset_version = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, cwd=ROOT
        ).strip()[:12]
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"ERROR: Could not determine consent asset build version: {error}")

    expected_css = f"/assets/hacklogs-consent.css?v={build_asset_version}"
    expected_js = f"/assets/hacklogs-consent.js?v={build_asset_version}"
    for page in pages:
        source = page.read_text(encoding="utf-8", errors="replace")
        if re.search(r'<meta\b[^>]*\bhttp-equiv=["\']refresh["\']', source, re.IGNORECASE):
            continue
        if page.name.endswith("-preview.html") or re.fullmatch(r"google[0-9a-f]+\.html", page.name, re.IGNORECASE):
            continue
        css_refs = re.findall(
            r'<link\b(?=[^>]*\bhref=["\']([^"\']*hacklogs-consent\.css(?:\?[^"\']*)?)["\'])[^>]*>',
            source,
            re.IGNORECASE,
        )
        js_refs = re.findall(
            r'<script\b(?=[^>]*\bsrc=["\']([^"\']*hacklogs-consent\.js(?:\?[^"\']*)?)["\'])[^>]*>\s*</script>',
            source,
            re.IGNORECASE,
        )
        if css_refs != [expected_css]:
            raise SystemExit(
                f"ERROR: {page.relative_to(ROOT)} must reference exactly one current consent stylesheet ({expected_css}); found {css_refs}"
            )
        if js_refs != [expected_js]:
            raise SystemExit(
                f"ERROR: {page.relative_to(ROOT)} must reference exactly one current consent script ({expected_js}); found {js_refs}"
            )
    print(f"OK: {len(pages)} public pages reference consent assets with build cache key {build_asset_version}.")


def audit_mobile_nav_scroll_lock() -> None:
    """The mobile menu must block background gestures without changing document layout."""
    navigation = (ROOT / "assets" / "hacklogs-navigation.js").read_text(encoding="utf-8")
    chrome = (ROOT / "assets" / "hacklogs-chrome.css").read_text(encoding="utf-8")

    forbidden_navigation = (
        'body.style.position = "fixed"',
        'body.style.paddingTop =',
        'header.classList.add("site-nav-lock")',
        'html.style.overflow = "hidden"',
        'body.style.overflow = "hidden"',
        'document.documentElement.style.overflow = "hidden"',
    )
    for token in forbidden_navigation:
        if token in navigation:
            raise SystemExit(
                f"ERROR: Mobile navigation can shift the page because it mutates document layout: {token}"
            )

    for token in (
        "let pageScrollLocked = false;",
        'document.addEventListener("touchmove", preventBackgroundScroll',
        'document.addEventListener("wheel", preventBackgroundScroll',
        "if (nav.contains(event.target)) return;",
        "if (event.cancelable) event.preventDefault();",
    ):
        if token not in navigation:
            raise SystemExit(f"ERROR: Mobile navigation gesture protection is missing: {token}")

    if ".site-header.site-nav-lock{" in chrome or ".site-header.site-nav-lock {" in chrome:
        raise SystemExit("ERROR: Mobile navigation still switches the shared header to fixed positioning")
    backdrop = re.search(
        r"\.site-nav-backdrop\s*\{([^}]*)\}",
        chrome,
        re.IGNORECASE | re.DOTALL,
    )
    if not backdrop or "position:fixed!important" not in backdrop.group(1).replace(" ", ""):
        raise SystemExit("ERROR: Mobile navigation backdrop must remain fixed to the viewport")

    print("OK: Mobile navigation blocks background gestures without mutating body/header geometry.")




def main() -> None:
    # Markdown source files and the recovery filename manifest belong in the
    # Git repository/CMS, not in the public Pages artifact. Clean article HTML,
    # archive JSON and RSS have already been generated before this audit runs.
    leaked_source_paths = [
        path for path in ("content", "writeups.json", ".cloudflare", "functions", "workers")
        if (ROOT / path).exists()
    ]
    if leaked_source_paths:
        raise SystemExit(
            "ERROR: CMS/server/Worker source files leaked into the public Pages artifact: "
            + ", ".join(leaked_source_paths)
        )
    render_homepage_highlights()

    normalized = 0
    for page in ROOT.rglob("*.html"):
        if "admin" in page.parts or "partials" in page.parts:
            continue
        if normalize_style_ids(page):
            normalized += 1
    print(f"OK: Repeated style IDs cleaned on {normalized} HTML pages.")
    audit_css_integrity()
    audit_html_style_placement()
    audit_page_layout_contract()
    audit_mobile_nav_scroll_lock()

    pages = [p for p in ROOT.rglob("*.html") if "admin" not in p.parts and "partials" not in p.parts]
    audit_consent_asset_versions(pages)
    audit_shared_shell_output(pages)
    parsed: dict[Path, PageAudit] = {}
    for page in pages:
        page_source = page.read_text(encoding="utf-8", errors="replace")
        if re.search(
            r'<style\b[^>]*\bid=["\']hacklogs-shared-header-v2["\']',
            page_source,
            re.IGNORECASE,
        ):
            raise SystemExit(
                f"ERROR: Obsolete duplicated legacy header CSS block remains in {page.relative_to(ROOT)}"
            )
        audit = PageAudit()
        audit.feed(page_source)
        parsed[page] = audit
        duplicates = [node_id for node_id, count in audit.ids.items() if count > 1]
        if duplicates:
            raise SystemExit(f"ERROR: Duplicate HTML IDs in {page.relative_to(ROOT)}: {duplicates[:8]}")
        if audit.empty_hrefs:
            raise SystemExit(f"ERROR: Empty href in {page.relative_to(ROOT)}")
        if audit.images_without_alt:
            raise SystemExit(f"ERROR: Images missing alt in {page.relative_to(ROOT)}: {audit.images_without_alt[:5]}")
        if audit.inputs_without_label:
            raise SystemExit(f"ERROR: Inputs without accessible labels in {page.relative_to(ROOT)}: {audit.inputs_without_label[:5]}")
        if audit.buttons_without_name:
            raise SystemExit(f"ERROR: Unnamed buttons in {page.relative_to(ROOT)}")

    shared_footer_pages = audit_shared_footer(pages)
    audit_homepage_typography()
    audit_cta_contrast(pages)

    article_template = ROOT / "post.html"
    if article_template.is_file():
        template_source = article_template.read_text(encoding="utf-8", errors="replace")
        cover_style_match = re.search(
            r'<style\b[^>]*\bid=["\']hacklogs-shared-cover-art["\'][^>]*>([\s\S]*?)</style\s*>',
            template_source,
            re.IGNORECASE,
        )
        wide_layout_match = re.search(
            r'<style\b[^>]*\bid=["\']hacklogs-wide-article-layout-v1["\'][^>]*>([\s\S]*?)</style\s*>',
            template_source,
            re.IGNORECASE,
        )
        if (
            not cover_style_match
            or "max-width:1120px" not in cover_style_match.group(1)
            or "max-width:860px" in cover_style_match.group(1)
            or not wide_layout_match
            or "1440px" not in wide_layout_match.group(1)
            or ".article-cover" in wide_layout_match.group(1)
        ):
            raise SystemExit(
                "ERROR: Article cover sizing must have one 1120px rule; "
                "the wide layout block must only control the page wrapper."
            )

    broken_links: list[tuple[str, str]] = []
    broken_assets: list[tuple[str, str]] = []
    for page, audit in parsed.items():
        for raw_url in audit.links:
            if raw_url.startswith(("mailto:", "tel:", "javascript:", "data:")) or raw_url == "#":
                continue
            target, fragment = resolve_site_file(page, raw_url)
            if target is None:
                continue
            if not target.exists():
                broken_links.append((page.relative_to(ROOT).as_posix(), raw_url))
                continue
            if fragment:
                target_audit = parsed.get(target)
                if target_audit and fragment not in target_audit.ids:
                    broken_links.append((page.relative_to(ROOT).as_posix(), raw_url))
        for tag, raw_url in audit.assets:
            target, _ = resolve_site_file(page, raw_url)
            if target is not None and not target.exists():
                broken_assets.append((page.relative_to(ROOT).as_posix(), f"{tag}:{raw_url}"))

    if broken_links:
        raise SystemExit(f"ERROR: Broken internal links ({len(broken_links)}): {broken_links[:12]}")
    if broken_assets:
        raise SystemExit(f"ERROR: Missing local assets ({len(broken_assets)}): {broken_assets[:12]}")

    archive = json.loads((ROOT / "archive.json").read_text(encoding="utf-8"))
    intelligence = json.loads((ROOT / "intelligence.json").read_text(encoding="utf-8"))
    short_pages = []
    cover_paths = []
    cover_topics = []
    article_routes = {
        str(item.get("url") or "")
        for item in archive
        if re.fullmatch(r"/[a-z0-9-]+/", str(item.get("url") or ""))
    }
    # The RSA analysis has no directly related second report yet; its curated
    # CVE Explained archive link is an acceptable discovery destination.
    article_routes.add("/security-intelligence.html")
    related_link_pages = 0
    for item in archive:
        destination = str(item.get("url") or "")
        if not re.fullmatch(r"/[a-z0-9-]+/", destination):
            raise SystemExit(f"ERROR: Archive entry does not use a clean root-level URL: {item.get('title')} — {destination}")
        target, _ = resolve_site_file(ROOT / "index.html", destination)
        if target is None or not target.is_file():
            raise SystemExit(f"ERROR: Missing clean article route: {destination}")

        # Require a contextual link inside the report body, not just shared navigation.
        article_html = target.read_text(encoding="utf-8")
        body_start = re.search(
            r'<div\b(?=[^>]*\bid=["\']body["\'])[^>]*>',
            article_html,
            re.IGNORECASE,
        )
        body_end = article_html.find("<!-- Desktop TOC -->", body_start.end()) if body_start else -1
        if not body_start or body_end < 0:
            raise SystemExit(f"ERROR: Could not locate the rendered article body for {destination}")
        article_body_html = article_html[body_start.end():body_end]
        body_hrefs = re.findall(
            r'\bhref=["\']([^"\']+)["\']',
            article_body_html,
            re.IGNORECASE,
        )
        related_routes = set()
        for href in body_hrefs:
            parsed_href = urlsplit(href)
            if parsed_href.netloc and parsed_href.netloc.lower() not in {"hacklogs.com", "www.hacklogs.com"}:
                continue
            route = unquote(parsed_href.path or "/")
            if route in article_routes and route != destination:
                related_routes.add(route)
        if not related_routes:
            raise SystemExit(
                f"ERROR: Article {destination} must link contextually to another HackLogs report or the CVE Explained archive"
            )
        related_link_pages += 1
        short_pages.append(target)
        cover = str(item.get("cover_image") or "")
        cover_file = ROOT / cover.lstrip("/")
        topic = str(item.get("cover_topic") or "")
        if not topic or topic == "research":
            raise SystemExit(f"ERROR: Generic or missing cover topic for {item.get('title')}")

        legacy_svg = re.fullmatch(r"/assets/covers/[a-z0-9-]+-[a-f0-9]{10}\.svg", cover)
        uploaded_image = (cover.startswith("/images/uploads/") and Path(cover).suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"} and ".." not in Path(cover).parts)
        if not (legacy_svg or uploaded_image):
            raise SystemExit(f"ERROR: Cover path is neither a versioned legacy SVG nor a CMS-uploaded original image: {item.get('title')} — {cover}")
        if not cover_file.is_file():
            raise SystemExit(f"ERROR: Missing topic-specific cover image for {item.get('title')}: {cover}")

        if legacy_svg:
            svg = cover_file.read_text(encoding="utf-8")
            topic_marker = re.search(r'data-topic="([a-z0-9-]+)"', svg)
            if not topic_marker or topic_marker.group(1) != topic:
                raise SystemExit(f"ERROR: Cover artwork topic does not match archive metadata for {item.get('title')}")
            title_markup = re.search(r'<text x="0" y="76"[^>]*>([\s\S]*?)</text>', svg)
            if not title_markup:
                raise SystemExit(f"ERROR: Cover title text is missing for {item.get('title')}")
            rendered_title = html.unescape(re.sub(r'<[^>]+>', ' ', title_markup.group(1)))
            rendered_title = re.sub(r'\s+', ' ', rendered_title).strip()
            expected_title = re.sub(r'\s+', ' ', str(item.get('title') or '')).strip()
            if rendered_title != expected_title:
                raise SystemExit(
                    f"ERROR: Cover title is clipped or does not match the full article title: "
                    f"{item.get('title')} (rendered: {rendered_title})"
                )
        elif not topic.startswith("uploaded-"):
            raise SystemExit(f"ERROR: CMS-uploaded original cover is missing its per-report identity for {item.get('title')}")
        cover_topics.append(topic)
        cover_paths.append(cover)
    if len(set(cover_paths)) != len(archive):
        raise SystemExit("ERROR: Every report must have its own unique cover image")

    homepage_html = (ROOT / "index.html").read_text(encoding="utf-8")
    # The hero is intentionally full-bleed on desktop. On narrow screens it must
    # stop at the layout viewport instead of extending past the body's scroll area.
    chrome_css = (ROOT / "assets" / "hacklogs-chrome.css").read_text(encoding="utf-8")
    full_bleed_hero = re.search(
        r"body\.hacklogs-home main>section\.hero\.shell\s*\{([^}]*)\}",
        chrome_css,
        re.IGNORECASE,
    )
    mobile_hero = re.search(
        r"@media\s*\(\s*max-width\s*:\s*800px\s*\)\s*\{\s*body\.hacklogs-home main>section\.hero\.shell\s*\{([^}]*)\}",
        chrome_css,
        re.IGNORECASE,
    )
    if not full_bleed_hero or not re.search(r"width\s*:\s*100vw\s*!important", full_bleed_hero.group(1), re.IGNORECASE):
        raise SystemExit("ERROR: Desktop homepage hero must retain its full-bleed viewport layout")
    if not mobile_hero or mobile_hero.start() < full_bleed_hero.start():
        raise SystemExit("ERROR: Mobile hero overflow override must follow the desktop full-bleed rule")
    mobile_hero_rules = mobile_hero.group(1)
    for required_rule in (
        r"width\s*:\s*100%\s*!important",
        r"max-width\s*:\s*100%\s*!important",
        r"margin-left\s*:\s*0\s*!important",
        r"margin-right\s*:\s*0\s*!important",
    ):
        if not re.search(required_rule, mobile_hero_rules, re.IGNORECASE):
            raise SystemExit("ERROR: Mobile hero must stay within the parent width with zero horizontal margins")
    # Category totals must partition the complete archive; no published report may
    # disappear between navigation counts and the homepage filter bar.
    def homepage_category(label: str) -> str:
        value = str(label or "").casefold()
        if "security intelligence" in value or re.search(r"\bintel\b", value): return "intel"
        if "security analysis" in value: return "analysis"
        if re.search(r"mobile|android|apk", value): return "mobile"
        if re.search(r"cloud|aws|azure|gcp", value): return "cloud"
        if re.search(r"web|api|identity|authentication", value): return "web"
        return "other"
    category_counts = {key: sum(1 for item in archive if homepage_category(item.get("category")) == key)
                       for key in ("web", "mobile", "cloud", "analysis", "intel")}
    if sum(category_counts.values()) != len(archive):
        raise SystemExit(f"ERROR: Homepage filters cover {sum(category_counts.values())} of {len(archive)} archive reports")
    expected_labels = {
        "all": f"ALL / {len(archive):02d}",
        "web": f"WEB / {category_counts['web']:02d}",
        "mobile": f"MOBILE / {category_counts['mobile']:02d}",
        "cloud": f"CLOUD / {category_counts['cloud']:02d}",
        "analysis": f"ANALYSIS / {category_counts['analysis']:02d}",
        "intel": f"CVE EXPLAINED / {category_counts['intel']:02d}",
    }
    for label in expected_labels.values():
        if label not in homepage_html:
            raise SystemExit(f"ERROR: Homepage archive count is missing or out of sync: {label}")
    navigation_js = (ROOT / "assets" / "hacklogs-navigation.js").read_text(encoding="utf-8")
    static_workflow = (ROOT / ".github" / "workflows" / "static.yml").read_text(encoding="utf-8")
    if "analysis:0" not in navigation_js or 'data-category-count="analysis"' not in homepage_html:
        raise SystemExit("ERROR: Security Analysis must appear in the mega-menu and its dynamic count logic")
    if 'archive.filter(item=>item.content_type!=="intelligence").forEach' in navigation_js:
        raise SystemExit("ERROR: Mega-menu writeup category counts must include every archive category")
    if "analysis" not in static_workflow or "analysis" not in homepage_html:
        raise SystemExit("ERROR: Static and client archive pipelines must both include Analysis")
    if "new Date(s)" in homepage_html or "formatDate=s=>" not in homepage_html:
        raise SystemExit("ERROR: Homepage card dates must use timezone-independent frontmatter date labels")
    if "formatNavDate" not in navigation_js:
        raise SystemExit("ERROR: Mega-menu dates must use the frontmatter date prefix")
    # Editorial and motion contracts: menu dates stay human-readable, and the ticker
    # has one canonical, left-to-right CSS implementation shared by both archive pages.
    navigation_js = (ROOT / "assets" / "hacklogs-navigation.js").read_text(encoding="utf-8")
    motion_css = (ROOT / "assets" / "hacklogs-motion.css").read_text(encoding="utf-8")
    layout_css = (ROOT / "assets" / "hacklogs-squareup-layout.css").read_text(encoding="utf-8")
    readability_css = (ROOT / "assets" / "hacklogs-readable.css").read_text(encoding="utf-8")
    if "formatNavDate" not in navigation_js or 'count===0?"Coming soon"' not in navigation_js:
        raise SystemExit("ERROR: Mega-menu must format frontmatter dates and avoid empty zero-count severity labels")
    ticker_sets = re.findall(
        r'<div class="ticker-set" aria-hidden="true">([\s\S]*?)</div>',
        homepage_html,
        re.IGNORECASE,
    )
    if len(ticker_sets) != 4 or ticker_sets[0] != ticker_sets[2] or ticker_sets[1] != ticker_sets[3] or ticker_sets[0] == ticker_sets[1]:
        raise SystemExit("ERROR: Homepage field-notes ticker must loop two distinct message sets twice")
    if (
        readability_css.count("@keyframes hl-field-notes-loop") != 1
        or "animation:hl-field-notes-loop 32s linear infinite!important" not in readability_css
        or "animation-duration:60s!important" not in readability_css
        or "animation-iteration-count:infinite!important" not in readability_css
        or "hl-shared-ticker-loop" in readability_css
        or ".ticker-track" in motion_css
        or ".ticker-track" in layout_css
    ):
        raise SystemExit("ERROR: Field-notes ticker must have one canonical loop and no legacy CSS overrides")
    if 'alt="" loading="lazy" decoding="async"' not in homepage_html:
        raise SystemExit("ERROR: Homepage archive cover images must not expose decorative cover alt text")
    if 'item.researchStatus.trim().toLowerCase()!==item.catLabel.trim().toLowerCase()?' not in homepage_html:
        raise SystemExit("ERROR: Homepage must suppress duplicate category/status labels")
    if "status_markup = \"\" if status_raw.strip().casefold() == category.strip().casefold()" not in (ROOT / ".github" / "workflows" / "static.yml").read_text(encoding="utf-8"):
        raise SystemExit("ERROR: Static homepage cards must suppress duplicate category/status labels")
    intel_page_source = (ROOT / "security-intelligence.html").read_text(encoding="utf-8")
    writeups_page_source = (ROOT / "writeups.html").read_text(encoding="utf-8")
    if (
        "function cardMarkup" not in intel_page_source
        or "formatDate" not in intel_page_source
        or "OPEN REPORT ↗" not in intel_page_source
        or "report.cover_image" not in intel_page_source
        or "coverSvg(" in intel_page_source
        or 'id="intelligence-search"' not in intel_page_source
        or "buildFilters()" not in intel_page_source
    ):
        raise SystemExit("ERROR: CVE Explained cards must use source covers, searchable content and dynamic non-empty severity filters")
    if 'alt=""' not in intel_page_source or "formatReportDate" not in writeups_page_source or 'alt=""' not in writeups_page_source:
        raise SystemExit("ERROR: Archive cover art must use decorative alt text and human-readable publish dates")
    if 'class="hl-work-grid" id="reports"' not in intel_page_source or 'class="hl-work-card"' not in intel_page_source:
        raise SystemExit("ERROR: CVE Explained must use the same image-first card component as Writeups")
    homepage_cve_css = (ROOT / "assets" / "hacklogs-readable.css").read_text(encoding="utf-8")
    for shared_card_rule in (
        ".hacklogs-home .home-cve-section .home-cve-card,",
        ".hl-work-card{",
        ".home-cve-cover img,",
        ".hl-work-art img{",
        "font:700 22px/1.3 Inter,Arial,sans-serif!important",
        "font:400 16px/1.75 Inter,Arial,sans-serif!important",
        "grid-template-columns:repeat(2,minmax(0,1fr))!important",
    ):
        if shared_card_rule not in homepage_cve_css:
            raise SystemExit(f"ERROR: Homepage and CVE archive card design token is missing: {shared_card_rule}")
    for archive_page_source in (homepage_html, intel_page_source):
        if "hacklogs-readable.css" not in archive_page_source:
            raise SystemExit("ERROR: Homepage and CVE archive must load the same archive typography stylesheet")
    if "OPEN REPORT ↗" not in writeups_page_source:
        raise SystemExit("ERROR: Writeup archive cards must use the standard Open report action")
    if "x.cover_image||coverSvg(" not in writeups_page_source:
        raise SystemExit("ERROR: Writeup archive cards must prefer each report's original topic-specific cover asset")
    if "archive_excerpt" not in (ROOT / ".github" / "workflows" / "static.yml").read_text(encoding="utf-8"):
        raise SystemExit("ERROR: Build must use sentence-safe excerpts for no-JavaScript archive cards")
    if '.report .report-art > img.report-cover-image' not in homepage_html or 'object-fit:contain' not in homepage_html:
        raise SystemExit("ERROR: Homepage archive cards do not preserve the full cover image")

    # The homepage hero and CVE panel must be grounded in published reports, not mock data.
    if 'class="hero-research-card"' not in homepage_html or 'LATEST PUBLISHED WRITEUP' not in homepage_html:
        raise SystemExit("ERROR: Homepage hero is missing its server-rendered latest writeup")
    if any(marker in homepage_html for marker in ("HACKLOGS_HERO_RESEARCH", "HACKLOGS_HOME_CVE_CARDS")):
        raise SystemExit("ERROR: Homepage still contains an unrendered research/CVE placeholder")
    for fake_marker in ("LIVE WORKSPACE", "target.example", "/api/v1/users", "SCROLL TO INVESTIGATE", "Est. 2024"):
        if fake_marker.casefold() in homepage_html.casefold():
            raise SystemExit(f"ERROR: Homepage still contains a retired/fabricated hero element: {fake_marker}")
    cve_ids = {
        str(item.get("id") or "").upper()
        for item in intelligence
        if re.match(r"^CVE-\d{4}-", str(item.get("id") or ""), re.IGNORECASE)
    }
    expected_home_cve_cards = min(6, len(cve_ids))
    homepage_cve_cards = homepage_html.count('class="home-cve-card"')
    if homepage_cve_cards != expected_home_cve_cards:
        raise SystemExit(
            f"ERROR: Homepage has {homepage_cve_cards} CVE preview cards for {expected_home_cve_cards} published CVE-ID reports"
        )
    # The two duplicate homepage standards sections were intentionally removed.
    # Keep them out of the landing page; methodology and editorial guidance remain
    # available through the dedicated Process and Editorial Policy pages.
    if "Hunt. Verify." in homepage_html or 'id="featured"' in homepage_html:
        raise SystemExit("ERROR: Retired homepage research-standard panel has returned")
    if "grid-template-columns:minmax(0,1fr)!important" not in homepage_html or ".step:before{display:none!important}" not in homepage_html:
        raise SystemExit("ERROR: Homepage field method must use the numbered vertical-list layout")
    if "hacklogs-consent.js" not in homepage_html or 'id="archive-ad"' in homepage_html:
        raise SystemExit("ERROR: Homepage must use the consent-gated shared ad placement, not the retired archive slot")
    if "REPORTS · PAGE " not in homepage_html:
        raise SystemExit("ERROR: Homepage pagination label must remain dynamically count-based")
    intel_html = (ROOT / "security-intelligence.html").read_text(encoding="utf-8")
    intel_audit = PageAudit()
    intel_audit.feed(intel_html)
    if intel_audit.report_cards != len(intelligence):
        raise SystemExit(f"ERROR: {intel_audit.report_cards} server-rendered CVE Explained cards for {len(intelligence)} reports")
    if any(not item.get("cover_image") or not item.get("cover_topic") for item in intelligence):
        raise SystemExit("ERROR: One or more CVE Explained records are missing their topic-specific cover metadata")
    cve_img_paths = []
    for image_tag in re.findall(r"<img\b[^>]*>", intel_html, re.IGNORECASE):
        image_src = re.search(r'\bsrc="([^"]+)"', image_tag, re.IGNORECASE)
        if image_src and image_src.group(1).startswith("/assets/covers/"):
            cve_img_paths.append(image_src.group(1))
    expected_covers = [str(item.get("cover_image") or "") for item in intelligence]
    if len(cve_img_paths) != len(intelligence) or set(cve_img_paths) != set(expected_covers):
        raise SystemExit("ERROR: CVE archive cards must server-render each report's own generated cover image")
    if any(not (ROOT / path.lstrip("/")).is_file() for path in cve_img_paths):
        raise SystemExit("ERROR: One or more CVE archive card cover files are missing")
    if 'data-filter="Medium"' in intel_html or 'data-filter="Low"' in intel_html:
        raise SystemExit("ERROR: CVE archive must not expose empty severity filters; options are data-driven")
    data = re.search(r'<script\s+id="hacklogs-intelligence-data"\s+type="application/json">([\s\S]*?)</script>', intel_html, re.IGNORECASE)
    if not data or len(json.loads(data.group(1))) != len(intelligence):
        raise SystemExit("ERROR: Server-rendered Intelligence data is missing or out of sync")

    # Shared theme tokens must be active declarations, not swallowed by a malformed CSS comment.
    shared_chrome = (ROOT / "assets" / "hacklogs-chrome.css").read_text(encoding="utf-8")
    root_match = re.search(r":root\s*\{([^}]*)\}", shared_chrome, re.IGNORECASE | re.DOTALL)
    root_tokens = root_match.group(1) if root_match else ""
    for declaration in ("--acid:#C8FF62", "--line:#293A43", "--mono:"):
        if declaration not in root_tokens.replace(" ", ""):
            raise SystemExit(f"ERROR: Shared theme token {declaration} is missing from the active :root block")
    comment_free_css = re.sub(r"/\*[\s\S]*?\*/", "", shared_chrome)
    if "/*" in comment_free_css or "*/" in comment_free_css:
        raise SystemExit("ERROR: Unbalanced CSS comment found in hacklogs-chrome.css")

    tools = [
        "tools/index.html",
        "tools/jwt-decoder/index.html",
        "tools/security-headers-checker/index.html",
        "tools/idor-bola-mapper/index.html",
        "tools/account-lineage/index.html",
    ]
    consent_script = (ROOT / "assets" / "hacklogs-consent.js").read_text(encoding="utf-8")
    ads_script = (ROOT / "assets" / "hacklogs-ads.js").read_text(encoding="utf-8")
    ad_styles = (ROOT / "assets" / "hacklogs-chrome.css").read_text(encoding="utf-8")
    if "function enableAds()" not in consent_script or 'document.querySelector("[data-hl-ad-slot]")' not in consent_script:
        raise SystemExit("ERROR: Consent manager must activate only explicitly marked, consent-gated ad slots")
    for required in (
        'section.dataset.hlAdFormat === "rectangle"',
        "31d3cca5fe260d26f77c77d14196fd90",
        "079de4a3033a22360eed61baedb9ff3c",
        "089a57b15cb49772909e5fa111cbeabf",
    ):
        if required not in ads_script:
            raise SystemExit(f"ERROR: Ad loader is missing a supplied creative format/key: {required}")
    for required in (
        "width:728px!important",
        "height:90px!important",
        "width:320px!important",
        "height:50px!important",
        ".site-bottom-ad.is-visible{display:block!important}",
    ):
        if required not in ad_styles:
            raise SystemExit(f"ERROR: Shared responsive ad sizing is missing: {required}")
    if "window.setTimeout(() => fail(state), 25000)" not in ads_script:
        raise SystemExit("ERROR: Ad loader should allow slow responsive creatives to arrive before hiding an empty slot")
    if 'class="hl-cta hl-research-cta"' not in homepage_html or "hl-research-cta-action" not in homepage_html:
        raise SystemExit("ERROR: Homepage research invitation CTA must use its structured action panel")
    if "body.hacklogs-home #home-contact .hl-research-cta" not in (ROOT / "assets" / "hacklogs-readable.css").read_text(encoding="utf-8"):
        raise SystemExit("ERROR: Homepage research invitation CTA styling is missing")
    for name in tools:
        source = (ROOT / name).read_text(encoding="utf-8")
        if source.count("assets/hacklogs-consent.js") != 1:
            raise SystemExit(f"ERROR: Expected one site-wide consent manager on {name}")
        if source.count("data-hl-ad-slot") != 1 or "data-hl-ad-format=\"banner\"" not in source:
            raise SystemExit(f"ERROR: Tool page must contain exactly one consent-gated responsive banner slot: {name}")
        if "bauval.org/" in source or "auctionr.org" in source:
            raise SystemExit(f"ERROR: Third-party ad provider must load only after visitor consent: {name}")

    lineage_page = ROOT / "tools" / "account-lineage" / "index.html"
    lineage_source = lineage_page.read_text(encoding="utf-8")
    for required in (
        'rel="canonical" href="https://hacklogs.com/tools/account-lineage/"',
        'id="har-files"',
        'id="raw-request"',
        'id="manual-form"',
        'id="export-json"',
        'AccountLineageEngine',
    ):
        if required not in lineage_source:
            raise SystemExit(f"ERROR: AccountLineage page is missing required feature/SEO marker: {required}")
    for forbidden in ("localStorage", "XMLHttpRequest", "navigator.sendBeacon", "fetch("):
        if forbidden in lineage_source:
            raise SystemExit(f"ERROR: AccountLineage must not persist or transmit captured input ({forbidden})")

    for required in (
        'class="al-hero"',
        'class="al-hero-art"',
        '@keyframes alFlowDash',
        'prefers-reduced-motion:reduce',
        'class="al-flow-line main"',
    ):
        if required not in lineage_source:
            raise SystemExit(f"ERROR: AccountLineage shared visual system is missing: {required}")
    if "--al-bg" in lineage_source or "radial-gradient(ellipse at 78% 8%" in lineage_source:
        raise SystemExit("ERROR: AccountLineage still contains its retired standalone theme overrides")

    # Each tool page must ship a topic-specific motion illustration with an accessible
    # reduced-motion fallback. This catches missing markup, renamed keyframes and regressions.
    motion_contracts = {
        "tools/index.html": (
            'class="tools-console"',
            'class="tools-workflow-diagram"',
            'class="tool-card-diagram"',
            'class="tool-card-action"',
            "prefers-reduced-motion",
        ),
        "tools/jwt-decoder/index.html": (
            'class="jwt-motion"',
            'class="jwt-motion-scan"',
            "@keyframes jwtTokenTravel",
            "@keyframes jwtScanPass",
            "animation-duration:6s!important",
            "animation-duration:8s!important",
            "prefers-reduced-motion:reduce",
        ),
        "tools/security-headers-checker/index.html": (
            'class="shc-motion"',
            'class="shc-motion-scan"',
            'position:relative;isolation:isolate;overflow:hidden',
            "@keyframes shcHeaderPulse",
            "@keyframes shcScanPass{0%{top:0}100%{top:calc(100% - 3px)}}",
            "animation-duration:6s!important",
            "animation-duration:8s!important",
            "prefers-reduced-motion:reduce",
        ),
        "tools/idor-bola-mapper/index.html": (
            'class="bola-motion"',
            'class="bola-motion-links"',
            '<div class="bola-motion-path">',
            ".bola-motion-links{position:absolute;left:21%;right:21%;top:50%;height:1px;z-index:0",
            'position:relative;z-index:1;display:grid;',
            "@keyframes bolaObjectTravel",
            "@keyframes bolaScanPass",
            "animation-duration:5s!important",
            "animation-duration:9s!important",
            "prefers-reduced-motion:reduce",
        ),
        "tools/account-lineage/index.html": (
            'class="al-hero-art"',
            'class="al-motion-sweep"',
            "@keyframes alSweepPass",
            "@keyframes alFlowDash",
            "animation-duration:10s!important",
            "animation-duration:8s!important",
            "prefers-reduced-motion:reduce",
        ),
    }
    for relative, markers in motion_contracts.items():
        motion_source = (ROOT / relative).read_text(encoding="utf-8")
        if "data-enable-motion" in motion_source or "MOTION SOFTENED FOR ACCESSIBILITY" in motion_source:
            raise SystemExit(f"ERROR: Detached motion opt-in UI remains in {relative}")
        for marker in markers:
            if marker not in motion_source:
                raise SystemExit(f"ERROR: Tool motion contract missing {marker!r} in {relative}")

    def meta_content_value(source: str, attribute: str, key: str) -> str | None:
        pattern = re.compile(
            rf"""<meta\b(?=[^>]*\b{re.escape(attribute)}=["']{re.escape(key)}["'])(?=[^>]*\bcontent=["']([^"']*)["'])[^>]*>""",
            re.IGNORECASE,
        )
        match = pattern.search(source)
        return html.unescape(match.group(1)).strip() if match else None

    def audit_social_metadata(
        source: str,
        label: str,
        expected_url: str,
        expected_type: str,
        expected_image: str | None = "https://hacklogs.com/assets/hacklogs-og-new.jpg",
    ) -> None:
        canonical_match = re.search(
            r"""<link\b(?=[^>]*\brel=["']canonical["'])(?=[^>]*\bhref=["']([^"']+)["'])[^>]*>""",
            source,
            re.IGNORECASE,
        )
        canonical = html.unescape(canonical_match.group(1)).strip() if canonical_match else None
        if canonical != expected_url:
            raise SystemExit(f"ERROR: {label} canonical URL is missing or incorrect: {canonical}")

        description = meta_content_value(source, "name", "description")
        if not description or not 25 <= len(description) <= 160:
            raise SystemExit(f"ERROR: {label} meta description must contain 25–160 characters")

        title_match = re.search(r"""<title\b[^>]*>([\s\S]*?)</title>""", source, re.IGNORECASE)
        title = html.unescape(re.sub(r"<[^>]+>", "", title_match.group(1))).strip() if title_match else None
        if not title:
            raise SystemExit(f"ERROR: {label} is missing its HTML title")

        required = (
            ("property", "og:type", expected_type),
            ("property", "og:title", title),
            ("property", "og:description", description),
            ("property", "og:url", expected_url),
            ("name", "twitter:card", "summary_large_image"),
            ("name", "twitter:title", title),
            ("name", "twitter:description", description),
        )
        for attribute, key, expected_value in required:
            actual_value = meta_content_value(source, attribute, key)
            if actual_value != expected_value:
                raise SystemExit(f"ERROR: {label} has missing or inconsistent {key}: {actual_value!r}")

        social_image = meta_content_value(source, "property", "og:image")
        if not social_image:
            raise SystemExit(f"ERROR: {label} is missing its Open Graph image")
        if expected_image is not None:
            if social_image != expected_image:
                raise SystemExit(f"ERROR: {label} has an unexpected social image: {social_image!r}")
        else:
            parsed_image = urlsplit(social_image)
            if (
                parsed_image.scheme != "https"
                or parsed_image.netloc.lower() != "hacklogs.com"
                or not parsed_image.path.startswith("/assets/social-covers/")
                or parsed_image.query
                or parsed_image.fragment
            ):
                raise SystemExit(f"ERROR: {label} social cover must be a clean, same-origin HTTPS social-covers asset")
            local_image = ROOT / parsed_image.path.lstrip("/")
            if not local_image.is_file():
                raise SystemExit(f"ERROR: {label} social cover asset is missing: {parsed_image.path}")

        twitter_image = meta_content_value(source, "name", "twitter:image")
        if twitter_image != social_image:
            raise SystemExit(f"ERROR: {label} Twitter image does not match its Open Graph image: {twitter_image!r}")

    # Main landing pages and both research archives must have complete, self-canonical share cards.
    static_social_pages = {
        "index.html": "https://hacklogs.com/",
        "writeups.html": "https://hacklogs.com/writeups/",
        "security-intelligence.html": "https://hacklogs.com/cve-explained/",
    }
    for relative, expected_url in static_social_pages.items():
        source = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        audit_social_metadata(source, relative, expected_url, "website")

    seo_titles_checked = 0
    for page in short_pages:
        source = page.read_text(encoding="utf-8")
        title_match = re.search(r"<title\b[^>]*>([\s\S]*?)</title>", source, re.IGNORECASE)
        if not title_match:
            raise SystemExit(f"ERROR: Missing HTML title in {page.relative_to(ROOT)}")
        page_title = html.unescape(re.sub(r"<[^>]+>", "", title_match.group(1))).strip()
        if len(page_title) > 59:
            raise SystemExit(f"ERROR: SEO title is {len(page_title)} chars (maximum 59): {page.relative_to(ROOT)} — {page_title}")
        if not page_title.endswith("| HackLogs"):
            raise SystemExit(f"ERROR: SEO title is missing the HackLogs brand suffix: {page.relative_to(ROOT)}")
        audit_social_metadata(
            source,
            str(page.relative_to(ROOT)),
            f"https://hacklogs.com/{page.parent.name}/",
            "article",
            expected_image=None,
        )
        schema_blocks = re.findall(
            r'<script\b(?=[^>]*type=["\']application/ld\+json["\'])[^>]*>([\s\S]*?)</script>',
            source,
            re.IGNORECASE,
        )
        if len(schema_blocks) != 1:
            raise SystemExit(f"ERROR: {page.relative_to(ROOT)} must contain exactly one JSON-LD graph")
        try:
            structured_data = json.loads(schema_blocks[0])
        except json.JSONDecodeError as exc:
            raise SystemExit(f"ERROR: Invalid JSON-LD in {page.relative_to(ROOT)}: {exc}")
        graph = structured_data.get("@graph") if isinstance(structured_data, dict) else None
        if structured_data.get("@context") != "https://schema.org" or not isinstance(graph, list):
            raise SystemExit(f"ERROR: JSON-LD must expose a schema.org @graph in {page.relative_to(ROOT)}")
        article_schema = next((node for node in graph if node.get("@type") == "BlogPosting"), None)
        breadcrumb_schema = next((node for node in graph if node.get("@type") == "BreadcrumbList"), None)
        expected_article_url = f"https://hacklogs.com/{page.parent.name}/"
        expected_image = meta_content_value(source, "property", "og:image")
        title_h1_match = re.search(
            r'<h1\b[^>]*\bid=["\']title["\'][^>]*>([\s\S]*?)</h1\s*>',
            source,
            re.IGNORECASE,
        )
        visible_title = html.unescape(re.sub(r"<[^>]+>", "", title_h1_match.group(1))).strip() if title_h1_match else ""
        is_intelligence_page = bool(
            re.search(
                r"""window\.HACKLOGS_CONTENT_FOLDER\s*=\s*["']content/intelligence["']\s*;""",
                source,
            )
        )
        expected_parent = "CVE Explained" if is_intelligence_page else "Writeups"
        expected_parent_url = (
            "https://hacklogs.com/cve-explained/"
            if is_intelligence_page
            else "https://hacklogs.com/writeups/"
        )
        expected_breadcrumbs = [
            ("Home", "https://hacklogs.com/"),
            (expected_parent, expected_parent_url),
            (visible_title, expected_article_url),
        ]
        actual_breadcrumbs = []
        if breadcrumb_schema and isinstance(breadcrumb_schema.get("itemListElement"), list):
            for node in breadcrumb_schema["itemListElement"]:
                actual_breadcrumbs.append((
                    node.get("name"),
                    node.get("item"),
                ))
        visible_breadcrumb_match = re.search(
            r'<nav\b(?=[^>]*\bclass=["\'][^"\']*\barticle-breadcrumb\b[^"\']*["\'])[^>]*>([\s\S]*?)</nav\s*>',
            source,
            re.IGNORECASE,
        )
        visible_breadcrumb = visible_breadcrumb_match.group(1) if visible_breadcrumb_match else ""
        visible_breadcrumb_links = re.findall(
            r'<a\b[^>]*\bhref=["\']([^"\']+)["\'][^>]*>([\s\S]*?)</a>',
            visible_breadcrumb,
            re.IGNORECASE,
        )
        normalized_visible_links = [
            (html.unescape(label).strip(), urljoin(expected_article_url, html.unescape(href).strip()))
            for href, label in visible_breadcrumb_links
        ]
        expected_visible_links = [
            ("Home", "https://hacklogs.com/"),
            (expected_parent, expected_parent_url),
        ]
        breadcrumb_text = html.unescape(re.sub(r"<[^>]+>", "", visible_breadcrumb)).strip()
        schema_checks = {
            "article_node": bool(article_schema),
            "breadcrumb_node": bool(breadcrumb_schema),
            "graph_has_exactly_two_nodes": len(graph) == 2,
            "headline_matches_h1": bool(article_schema and article_schema.get("headline") == visible_title and visible_title),
            "description_matches_meta": bool(article_schema and article_schema.get("description") == meta_content_value(source, "name", "description")),
            "canonical_url_matches": bool(article_schema and article_schema.get("url") == expected_article_url),
            "main_entity_matches": bool(article_schema and (article_schema.get("mainEntityOfPage") or {}).get("@id") == expected_article_url),
            "image_matches_social_image": bool(article_schema and article_schema.get("image") == expected_image),
            "author_type_is_person": bool(article_schema and (article_schema.get("author") or {}).get("@type") == "Person"),
            "author_name_matches_byline": bool(article_schema and (article_schema.get("author") or {}).get("name") == "Prabhakar Sharma"),
            "author_url_matches": bool(article_schema and (article_schema.get("author") or {}).get("url") == "https://www.linkedin.com/in/prabhakar-sharmaps/"),
            "publisher_matches": bool(article_schema and (article_schema.get("publisher") or {}).get("name") == "HackLogs"),
            "published_and_modified_dates_present": bool(article_schema and article_schema.get("datePublished") and article_schema.get("dateModified")),
            "breadcrumb_id_matches": bool(breadcrumb_schema and breadcrumb_schema.get("@id") == expected_article_url + "#breadcrumb"),
            "breadcrumb_items_match": actual_breadcrumbs == expected_breadcrumbs,
            "visible_breadcrumb_links_match": normalized_visible_links == expected_visible_links,
            "visible_current_page_matches": bool(visible_title and visible_title in breadcrumb_text),
            "visible_author_byline_exists": "By Prabhakar Sharma" in source,
        }
        if not all(schema_checks.values()):
            raise SystemExit(
                f"ERROR: BlogPosting/BreadcrumbList structured data or visible byline/breadcrumb "
                f"is incomplete or inconsistent in {page.relative_to(ROOT)} "
                f"(headline={article_schema.get('headline') if article_schema else None!r}; "
                f"visible_title={visible_title!r}; expected_parent={expected_parent!r}; "
                f"breadcrumbs={actual_breadcrumbs!r}; expected_breadcrumbs={expected_breadcrumbs!r}; "
                f"failed_checks={[key for key, passed in schema_checks.items() if not passed]!r}; "
                f"article_node={article_schema!r}; breadcrumb_id={(breadcrumb_schema or {}).get('@id')!r}; "
                f"breadcrumb_text={breadcrumb_text!r})"
            )
        seo_titles_checked += 1
        if "window.HACKLOGS_STATIC_ARTICLE =" not in source:
            raise SystemExit(f"ERROR: Static article metadata missing from {page.relative_to(ROOT)}")
        if '<div class="article" id="body"></div>' in source or '<article id="content" hidden>' in source:
            raise SystemExit(f"ERROR: Article body is not prerendered and visible in {page.relative_to(ROOT)}")
        if '<div id="loading" class="status"><strong>Loading writeup...' in source:
            raise SystemExit(f"ERROR: Legacy loading-only article shell remains in {page.relative_to(ROOT)}")
        h1_tags = re.findall(r"<h1\b", source, re.IGNORECASE)
        title_h1 = re.search(r'<h1\b[^>]*\bid="title"', source, re.IGNORECASE)
        if len(h1_tags) != 1 or not title_h1:
            raise SystemExit(
                f"ERROR: Article must contain exactly one H1 (the page title); "
                f"found {len(h1_tags)} in {page.relative_to(ROOT)}"
            )
        if "assets/hacklogs-consent.js" not in source or 'id="content"' not in source:
            raise SystemExit(f"ERROR: Article is missing the consent-gated ad controller/content anchor in {page.relative_to(ROOT)}")
        if 'data-hl-ad-format="rectangle"' not in source or source.count("data-hl-ad-slot") != 1:
            raise SystemExit(f"ERROR: Article must contain exactly one contextual 300x250 ad slot in {page.relative_to(ROOT)}")
        if any(legacy in source for legacy in ('id="desktop-banner"', 'id="mobile-banner"', 'class="native-ad-box"', "bauval.org/")):
            raise SystemExit(f"ERROR: Legacy direct article ad placement remains in {page.relative_to(ROOT)}")

    for page in ROOT.rglob("*"):
        if page.is_file() and page.suffix.lower() in {".html", ".js", ".css"}:
            body = page.read_text(encoding="utf-8", errors="ignore").lower()
            for banned in ("auctionr.org", "abscloud.org"):
                if banned in body:
                    raise SystemExit(f"ERROR: Disallowed popunder/smartlink code {banned} in {page.relative_to(ROOT)}")

    sitemap = ET.parse(ROOT / "sitemap.xml").getroot()
    sitemap_urls = [n.text.strip() for n in sitemap.iter() if n.tag.endswith("loc") and n.text]
    if not sitemap_urls or any("pages.dev" in u or "/post.html?file=" in u for u in sitemap_urls):
        raise SystemExit("ERROR: Sitemap contains empty or legacy URLs")

    # Every sitemap entry must be a crawlable, self-canonical, indexable URL.
    # Redirect aliases, generic loaders and 404 pages must never enter the sitemap.
    for sitemap_url in sitemap_urls:
        parsed_url = urlsplit(sitemap_url)
        if (
            parsed_url.scheme != "https"
            or parsed_url.netloc.lower() != "hacklogs.com"
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise SystemExit(f"ERROR: Non-canonical URL in sitemap: {sitemap_url}")

        target, _ = resolve_site_file(ROOT / "index.html", sitemap_url)
        if target is None or not target.is_file():
            raise SystemExit(f"ERROR: Sitemap URL has no local HTML page: {sitemap_url}")

        page_source = target.read_text(encoding="utf-8", errors="replace")
        canonical_match = re.search(
            r'<link\b(?=[^>]*\brel=["\']canonical["\'])(?=[^>]*\bhref=["\']([^"\']+)["\'])[^>]*>',
            page_source,
            re.IGNORECASE,
        )
        if not canonical_match:
            raise SystemExit(f"ERROR: Sitemap page is missing a canonical link: {sitemap_url}")

        canonical_url = urljoin(sitemap_url, html.unescape(canonical_match.group(1)))
        if canonical_url != sitemap_url:
            raise SystemExit(
                f"ERROR: Sitemap URL is not self-canonical: {sitemap_url} -> {canonical_url}"
            )

        robots_tags = re.findall(
            r'<meta\b(?=[^>]*\bname=["\'](?:robots|googlebot)["\'])(?=[^>]*\bcontent=["\']([^"\']*)["\'])[^>]*>',
            page_source,
            re.IGNORECASE,
        )
        if any(re.search(r"\bnoindex\b", value, re.IGNORECASE) for value in robots_tags):
            raise SystemExit(f"ERROR: Sitemap page contains a noindex directive: {sitemap_url}")
    feed = ET.parse(ROOT / "feed.xml").getroot()
    feed_items = [n for n in feed.iter() if n.tag.endswith("item")]
    if len(feed_items) != len(archive):
        raise SystemExit(f"ERROR: RSS has {len(feed_items)} items for {len(archive)} archive entries")

    feed_page = ROOT / "feed" / "index.html"
    if not feed_page.is_file():
        raise SystemExit("ERROR: Human-readable RSS page is missing at /feed/")
    feed_html = feed_page.read_text(encoding="utf-8")
    feed_entry_count = feed_html.count('<article class="feed-entry">')
    if feed_entry_count != len(feed_items):
        raise SystemExit(f"ERROR: Readable feed page has {feed_entry_count} entries for {len(feed_items)} RSS items")
    if 'href="https://hacklogs.com/feed/"' not in feed_html or 'href="/feed.xml"' not in feed_html:
        raise SystemExit("ERROR: Readable feed page is missing its canonical URL or raw RSS subscription link")
    if "Follow HackLogs in your RSS reader" not in feed_html:
        raise SystemExit("ERROR: Readable feed page is missing RSS subscription instructions")
    required_feed_layout = (
        "html,body{width:100%;margin:0!important;padding:0!important;min-height:100%}",
        ".feed-page{width:min(980px,calc(100% - 40px));max-width:980px!important;margin:0 auto!important;box-sizing:border-box;",
    )
    if any(rule not in feed_html for rule in required_feed_layout):
        raise SystemExit("ERROR: RSS page must reset the browser body margin and center its responsive content wrapper")

    footer_template = ROOT / "partials" / "site-footer.html"
    if footer_template.exists():
        footer_source = footer_template.read_text(encoding="utf-8")
        if 'href="/feed/"' not in footer_source or 'href="/feed.xml"' in footer_source:
            raise SystemExit("ERROR: Shared footer RSS link must point to the readable /feed/ page")
        policy_block = re.search(
            r'<nav class="footer-column footer-policies"[\s\S]*?</nav>',
            footer_source,
            re.IGNORECASE,
        )
        policy_links = policy_block.group(0).count("<a ") if policy_block else 0
        if policy_links != 4:
            raise SystemExit(f"ERROR: Shared footer should expose exactly four primary policy links; found {len(policy_links)}")

    header_template = ROOT / "partials" / "site-header.html"
    if header_template.exists():
        header_source = header_template.read_text(encoding="utf-8")
        primary_nav = re.search(
            r'<nav class="site-nav"[^>]*>([\s\S]*?)</nav>',
            header_source,
            re.IGNORECASE,
        )
        primary_links = re.findall(
            r'<a class="site-nav-link(?:\s[^"]*)?"',
            primary_nav.group(1),
            re.IGNORECASE,
        ) if primary_nav else []
        if len(primary_links) != 6:
            raise SystemExit(f"ERROR: Primary navigation should expose six top-level links; found {len(primary_links)}")
        if 'class="site-nav-cta"' not in header_source or 'href="/contact/"' not in header_source:
            raise SystemExit("ERROR: Shared header must expose the high-contrast Contact CTA")
        if 'linkedin.com/in/prabhakar-sharmaps/' in header_source:
            raise SystemExit("ERROR: LinkedIn must not appear as an extra top-level header button")
        if 'href="/contact/"' not in footer_source or 'linkedin.com/in/prabhakar-sharmaps/' not in footer_source:
            raise SystemExit("ERROR: Contact and LinkedIn must remain accessible in the shared footer")

    for retired_selector in (".hunt-console", ".hunt-target", ".signal-row", ".field-signal", ".intel-panel"):
        if retired_selector in homepage_html or retired_selector in shared_chrome:
            raise SystemExit(f"ERROR: Retired homepage template selector remains: {retired_selector}")

    article_template = (ROOT / "post.html").read_text(encoding="utf-8")
    for required_article_rule in ("minmax(0, 72ch)", "max-width: 72ch", "table-scroll", "overflow-x:auto!important", "display:table!important"):
        if required_article_rule not in article_template:
            raise SystemExit(f"ERROR: Article reading/table layout is missing {required_article_rule}")

    print(
        "SITE AUDIT PASSED: "
        f"{len(pages)} public HTML pages, {shared_footer_pages} pages with identical shared footers, {len(archive)} short article routes, "
        f"{related_link_pages} reports with contextual internal links, "
        f"{seo_titles_checked} SEO titles checked (maximum 59 characters), "
        f"{len(intelligence)} CVE Explained reports, {len(tools)} tool ad slots, "
        f"{len(sitemap_urls)} sitemap URLs, {len(feed_items)} RSS items, and {len(set(cover_paths))} unique report covers across {len(set(cover_topics))} dedicated visual topics. "
        "All generated article routes contain build-time rendered, visible article content. "
        "No legacy page-specific footer CSS, broken internal links/assets, duplicate IDs, unlabelled inputs, unnamed buttons, "
        "or forbidden popunder/smartlink code."
    )


if __name__ == "__main__":
    main()
