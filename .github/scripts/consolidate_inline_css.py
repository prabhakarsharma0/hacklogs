#!/usr/bin/env python3
"""Move every document-level inline stylesheet into the single HackLogs CSS bundle.

Each source page gets a scope class on <html>, so old page-specific selectors
cannot leak into other routes after their CSS is combined.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit

import tinycss2

ROOT = Path.cwd()
BUNDLE = ROOT / "assets" / "hacklogs.css"
STYLE_RE = re.compile(r"<style\b([^>]*)>([\s\S]*?)</style\s*>", re.IGNORECASE)
BODY_RE = re.compile(r"<body\b[^>]*>", re.IGNORECASE)
HTML_RE = re.compile(r"<html\b[^>]*>", re.IGNORECASE)
CANONICAL_RE = re.compile(
    r'<link\b(?=[^>]*\brel=["\']canonical["\'])[^>]*\bhref=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
ARTICLE_BODY_RE = re.compile(
    r'<body\b(?=[^>]*\bid=["\']article-top["\'])(?=[^>]*\bclass=["\'][^"\']*hacklogs-article-page)',
    re.IGNORECASE,
)
GROUP_AT_RULES = {
    "media", "supports", "container", "layer", "document",
    "starting-style", "scope",
}


def page_scope(source: str, page: Path) -> str:
    if ARTICLE_BODY_RE.search(source):
        return "hl-inline-article"

    canonical = CANONICAL_RE.search(source)
    if canonical:
        path = urlsplit(canonical.group(1)).path.strip("/")
        key = path.replace("/", "-") if path else "home"
    elif page.as_posix() == "index.html":
        key = "home"
    elif page.name == "index.html":
        key = "-".join(page.parent.parts)
    else:
        key = page.with_suffix("").as_posix().replace("/", "-")

    key = re.sub(r"[^a-z0-9_-]+", "-", key.lower()).strip("-_") or "page"
    return "hl-inline-" + key[:72]


def add_scope_to_html(source: str, scope: str, page: Path) -> str:
    match = HTML_RE.search(source)
    if not match:
        raise SystemExit(f"ERROR: Missing <html> element in {page}")

    opening = match.group(0)
    class_match = re.search(r'\bclass\s*=\s*(["\'])(.*?)\1', opening, re.IGNORECASE)
    if class_match:
        classes = class_match.group(2).split()
        if scope not in classes:
            classes.append(scope)
        replacement = (
            opening[:class_match.start(2)]
            + " ".join(classes)
            + opening[class_match.end(2):]
        )
    else:
        replacement = opening[:-1] + f' class="{scope}">'
    return source[:match.start()] + replacement + source[match.end():]


def split_selector_groups(tokens):
    groups = []
    current = []
    for token in tokens:
        if token.type == "literal" and token.value == ",":
            groups.append(current)
            current = []
        else:
            current.append(token)
    groups.append(current)
    return groups


def scope_selector(selector: str, scope: str) -> str:
    selector = selector.strip()
    root = f"html:where(.{scope})"

    if re.match(r"^html(?=$|[\s.#:[>+~])", selector, re.IGNORECASE):
        return re.sub(r"^html", root, selector, count=1, flags=re.IGNORECASE)
    if re.match(r"^:root(?=$|[\s.#:[>+~])", selector, re.IGNORECASE):
        return re.sub(r"^:root", f":root:where(.{scope})", selector, count=1, flags=re.IGNORECASE)
    if re.match(r"^body(?=$|[\s.#:[>+~])", selector, re.IGNORECASE):
        return f":where(html.{scope}) " + selector
    if selector == "*":
        return f"{root}, :where(html.{scope}) *"
    return f":where(html.{scope}) " + selector


def rename_keyframes(css: str, scope: str) -> str:
    names = set(re.findall(
        r"@(?:-webkit-)?keyframes\s+([A-Za-z_][\w-]*)",
        css,
        flags=re.IGNORECASE,
    ))
    for name in names:
        renamed = f"{scope}-{name}"
        css = re.sub(
            r"(@(?:-webkit-)?keyframes\s+)" + re.escape(name) + r"(?=\s|\{)",
            lambda m: m.group(1) + renamed,
            css,
            flags=re.IGNORECASE,
        )
        animation_property = re.compile(
            r"((?:-webkit-)?animation(?:-name)?\s*:\s*)([^;{}]+)",
            re.IGNORECASE,
        )
        css = animation_property.sub(
            lambda m: m.group(1) + re.sub(
                r"(?<![\w-])" + re.escape(name) + r"(?![\w-])",
                renamed,
                m.group(2),
            ),
            css,
        )
    return css


def scope_stylesheet(css: str, scope: str, page: Path) -> str:
    css = rename_keyframes(css, scope)
    rules = tinycss2.parse_stylesheet(css, skip_whitespace=False, skip_comments=False)

    parse_errors = [r for r in rules if r.type == "error"]
    if parse_errors:
        raise SystemExit(f"ERROR: Cannot parse inline CSS in {page}: {parse_errors[0].message}")

    def render_rule_list(rule_list, in_keyframes=False):
        output = []
        for rule in rule_list:
            if rule.type == "qualified-rule":
                selector_tokens = split_selector_groups(rule.prelude)
                selectors = [
                    scope_selector(tinycss2.serialize(group), scope)
                    for group in selector_tokens
                ]
                selector_text = ", ".join(selectors)
                output.append(
                    selector_text + "{" + tinycss2.serialize(rule.content) + "}"
                )
                continue

            if rule.type == "at-rule" and rule.content is not None:
                name = rule.lower_at_keyword
                if name in GROUP_AT_RULES:
                    nested = tinycss2.parse_rule_list(
                        rule.content, skip_whitespace=False, skip_comments=False
                    )
                    output.append(
                        "@" + rule.at_keyword
                        + tinycss2.serialize(rule.prelude)
                        + "{"
                        + render_rule_list(nested, in_keyframes=in_keyframes)
                        + "}"
                    )
                    continue

            # Keyframes, font-face, imports and declaration-only at-rules stay global.
            output.append(tinycss2.serialize([rule]))

        return "".join(output)

    return render_rule_list(rules)


def main() -> None:
    if not BUNDLE.is_file():
        raise SystemExit("ERROR: assets/hacklogs.css is missing")

    bundle_source = BUNDLE.read_text(encoding="utf-8")
    collected = []
    seen = set()
    pages_changed = 0
    style_blocks_removed = 0
    css_chars_moved = 0

    for page in sorted(ROOT.rglob("*.html")):
        relative = page.relative_to(ROOT)
        if any(part in {".git", ".github", "admin", "partials", "content"} for part in relative.parts):
            continue
        if page.name.endswith("-preview.html"):
            continue

        source = page.read_text(encoding="utf-8")
        if re.search(r'<meta\b[^>]*\bhttp-equiv=["\']refresh["\']', source, re.IGNORECASE):
            continue

        matches = list(STYLE_RE.finditer(source))
        if not matches:
            continue

        scope = page_scope(source, relative)
        source = add_scope_to_html(source, scope, relative)

        # Recalculate matches after the opening html tag changed.
        page_styles = []
        def remove_style(match):
            nonlocal_style = match.group(2).strip()
            if nonlocal_style:
                page_styles.append(nonlocal_style)
            return ""

        source, removed = STYLE_RE.subn(remove_style, source)
        if removed != len(matches):
            raise SystemExit(f"ERROR: Could not remove all inline styles from {relative}")

        for css in page_styles:
            digest = hashlib.sha256((scope + "\0" + css).encode("utf-8")).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            transformed = scope_stylesheet(css, scope, relative)
            collected.append(
                f"\n/* Consolidated page styles: {relative.as_posix()} [{scope}] */\n"
                + transformed
                + "\n"
            )
            css_chars_moved += len(css)
            style_blocks_removed += 1

        page.write_text(source, encoding="utf-8")
        pages_changed += 1

    if collected:
        marker = "/* CONSOLIDATED PAGE STYLES — generated during the Pages build. */\n"
        bundle_source = marker + "".join(collected) + "\n" + bundle_source
        BUNDLE.write_text(bundle_source, encoding="utf-8")

    # A final guard: no document-level style elements may remain in public HTML.
    remaining = []
    for page in ROOT.rglob("*.html"):
        relative = page.relative_to(ROOT)
        if any(part in {".git", ".github", "admin", "partials", "content"} for part in relative.parts):
            continue
        if page.name.endswith("-preview.html"):
            continue
        source = page.read_text(encoding="utf-8")
        if STYLE_RE.search(source):
            remaining.append(relative.as_posix())
    if remaining:
        raise SystemExit("ERROR: Inline style elements remain: " + ", ".join(remaining[:12]))

    print(
        "SUCCESS: Consolidated "
        f"{style_blocks_removed} unique inline style blocks ({css_chars_moved} CSS characters) "
        f"from {pages_changed} HTML pages into assets/hacklogs.css; no inline <style> elements remain."
    )


if __name__ == "__main__":
    main()
