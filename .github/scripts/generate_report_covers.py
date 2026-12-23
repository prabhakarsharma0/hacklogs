#!/usr/bin/env python3
"""Generate a distinct, topic-specific cover asset for each HackLogs article and CVE."""
from __future__ import annotations
import hashlib, html, io, json, random, re
from PIL import Image, ImageOps
import cairocffi as cairo
import cairosvg
from pathlib import Path
from datetime import datetime, timezone
import subprocess
from urllib.parse import urlsplit

ROOT = Path.cwd()
BASE = "https://hacklogs.com"
# These 28 pre-existing reports keep their already-published generated SVG covers.
# Every new CMS report must provide its own uploaded, article-specific raster artwork.
LEGACY_GENERATED_COVER_FILES = {
    "cve-2026-118148-the-ad-bug-that-gives-system-access.md",
    "cve-2026-1357-unauthenticated-arbitrary-file-upload-remote-code-execution.md",
    "cve-2026-142748-nemesiis-—-critical-microsoft-iis-vulnerability-explained.md",
    "cve-2026-147577-fortinets-fortimanager-auth-bypass.md",
    "cve-2026-20961-syncjacking-the-entra-bug-that-turns-small-write-access-into-admin.md",
    "django4shell-the-geodjango-bug-that-writes-files-and-runs-code.md",
    "instagram-whatsapp-facebook-went-down-—-what-happened.md",
    "nemesiis-the-three-gadget-chain-behind-the-9-8-iis-rce.md",
    "the-day-the-internet-thought-rsa-2048-was-broken-and-what-actually-happened.md",
    "ai-hulud-the-hidden-risk-in-ai-agent-configs.md",
    "client-side-path-traversal-cspt-the-bug-that-turns-your-browser-into-the-attacker.md",
    "dirty-stream-the-android-bug-that-lets-any-app-overwrite-your-file.md",
    "double-take-oauth-one-parameter-two-callbacks.md",
    "how-hackers-abuse-team-invitations.md",
    "how-ssrf-attacks-steal-cloud-credentials.md",
    "how-to-find-real-bugs-in-android-apps-without-a-decompiler.md",
    "how-to-hack-forgot-password-pages.md",
    "how-to-hack-jwt-tokens-and-cookies-how-login-really-works-and-where-it-breaks.md",
    "http-like-a-bug-hunter-—-hand-written-requests-hidden-headers-and-a-bug-i-built-myself.md",
    "i-hacked-an-application…-and-what-i-found-was-worse-than-expected.md",
    "mcp-oauth-token-theft-the-hidden-trust-gap.md",
    "owasp-mastg-v2-the-mobile-bug-hunters-still-miss.md",
    "server-side-parameter-pollution-sspp-the-bug-hiding-in-duplicate-parameters.md",
    "the-dotless-i-that-stole-accounts-unicode-normalization-ato-explained.md",
    "the-open-url-bug-how-a-simple-prefix-check-leaks-your-entire-cloud-infrastructure.md",
    "the-two-keys-that-broke-the-cloud-polymorphic-api-key-confusion.md",
    "the-xss-that-waited-how-customer-data-executed-inside-the-admin-panel.md",
    "why-account-merging-breaks-security.md",
}
COVER_ASSET_VERSION = "20261223-fingerprinted-uploaded-covers-4"

def topic(item):
    value = " ".join(str(item.get(k) or "") for k in ("title", "description", "category", "id", "cve_id")).lower()
    rules = [
        # Narrow article-specific concepts come first; generic terms stay at the end.
        (r"(?=.*\bmcp\b)(?=.*\boauth\b)|model context protocol", "mcp-oauth"),
        (r"double.take|duplicate parameters?.{0,80}oauth|oauth.{0,80}duplicate parameters?|callback parser mismatch", "oauth-callback"),
        (r"ai hulud|malicious ai agent config|agent config.*credential|credential.*agent config", "agent-supply-chain"),
        (r"meta outage|instagram|whatsapp|facebook|platform outage|service disruption|availability incident", "outage"),
        (r"kestra|webhook|workflow orchestrat", "webhook"),
        (r"fortinet|fortimanager|fortianalyzer|authentication bypass|auth bypass|admin interface", "auth-bypass"),
        (r"three.gadget|gadget chain|gadget-chain|deserialization chain", "iis-chain"),
        (r"mastg|mobile application security", "mobile-test"),
        (r"android app security testing|without a decompiler|apk inspection|exported component|hardcoded secrets", "android-audit"),
        (r"cspt|path traversal|directory traversal", "path"),
        (r"dirty stream|android file|android app", "android"),
        (r"team invitation|invite|membership", "invite"),
        (r"ssrf|cloud metadata|cloud credential", "cloud"),
        (r"password reset|forgot password|recovery", "recovery"),
        (r"parameter pollution|sspp|duplicate parameter", "parameters"),
        (r"polymorphic api key|api key confusion|key confusion", "api-key"),
        (r"cross.site scripting|\bxss\b|admin panel", "xss"),
        (r"account merging|account merge", "merge"),
        (r"syncjacking|entra", "entra"),
        (r"unicode|dotless|normalization|account takeover", "identity"),
        (r"active directory|\bad bug\b|system access", "directory"),
        (r"file upload|arbitrary upload", "upload"),
        (r"django|geodjango", "django"),
        (r"nemesiis|microsoft iis|\biis\b", "iis"),
        (r"rsa|cryptograph|\b2048\b", "crypto"),
        (r"sql injection|hacked an application", "database"),
        (r"jwt|token|cookie|session", "token"),
        (r"http|request smuggling|header", "http"),
    ]
    for pattern, kind in rules:
        if re.search(pattern, value):
            if re.search(r"\boauth\b", value) and kind not in {"mcp-oauth", "oauth-callback"}:
                raise SystemExit(
                    "ERROR: OAuth report needs a dedicated cover rule and motif; "
                    "do not fall back to a generic token or HTTP illustration."
                )
            return kind
    if re.search(r"\boauth\b", value):
        raise SystemExit(
            "ERROR: OAuth report needs its own topic rule and visual motif; "
            "generic OAuth artwork reuse is disabled."
        )
    title = str(item.get("title") or "Untitled report")
    raise SystemExit(
        f"ERROR: No dedicated cover concept matches '{title}'. "
        "Add a topic rule and a matching visual motif; generic recoloured artwork is disabled."
    )

def fit_title(title, max_width=500):
    # Measure using the same Cairo/Arial family used by the SVG renderer.
    # Character-count wrapping is unreliable for mixed-width titles such as CVE IDs.
    surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, 1, 1)
    context = cairo.Context(surface)
    context.select_font_face("Arial", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
    words = re.sub(r"\s+", " ", title).strip().split()
    if not words:
        words = ["Security research"]

    for font_size in (64, 62, 60, 58, 56, 54, 52, 50, 48, 46, 44, 42, 40, 38):
        context.set_font_size(font_size)
        lines = []
        current = ""
        for word in words:
            candidate = f"{current} {word}".strip()
            if not current or context.text_extents(candidate)[4] <= max_width:
                current = candidate
            else:
                lines.append(current)
                current = word
        if current:
            lines.append(current)
        if len(lines) <= 5 and all(context.text_extents(line)[4] <= max_width for line in lines):
            return lines, font_size, max(38, round(font_size * 1.12))

    # Keep the complete title even in an unusually long future headline.
    return lines, font_size, max(36, round(font_size * 1.1))


def create_svg(item, slug):
    title_raw = re.sub(r"\s+", " ", str(item.get("title") or "Security research")).strip()
    title_lines, title_font_size, title_line_height = fit_title(title_raw)
    title_svg = "".join(
        f'<tspan x="0" dy="{0 if index == 0 else title_line_height}">{html.escape(line)}</tspan>'
        for index, line in enumerate(title_lines)
    )
    title_last_baseline = 76 + (len(title_lines) - 1) * title_line_height
    category_y = max(274, title_last_baseline + 42)
    category = html.escape(str(item.get("category") or "Bug Hunting").upper()[:26])
    kind = topic(item)
    visual_identity = "|".join((slug, title_raw, str(item.get("description") or ""), kind))
    digest = hashlib.sha256(visual_identity.encode("utf-8")).digest()
    seed = int.from_bytes(digest[:4], "big")
    rng = random.Random(seed)
    colors = ["#C8FF62","#8FE3C0","#FF9B54","#5BCFE6"]
    accent, secondary = colors[seed % 4], colors[(seed // 7 + 1) % 4]
    motifs = {
      "webhook": f'<g><rect x="645" y="170" width="250" height="270" rx="22" fill="#14272D" stroke="{accent}" stroke-width="6"/><text x="770" y="215" text-anchor="middle" fill="#A5BBC0" font-size="18" font-family="monospace">PUBLIC WEBHOOK</text><path d="M690 255h160m-160 48h125m-125 48h142" stroke="#8FA8AC" stroke-width="9" stroke-linecap="round"/><path d="M895 305h65m-18-18 18 18-18 18" stroke="{accent}" stroke-width="10" fill="none"/><rect x="965" y="145" width="210" height="115" rx="14" fill="#182C32" stroke="{secondary}" stroke-width="5"/><rect x="965" y="350" width="210" height="115" rx="14" fill="#182C32" stroke="#FF9B54" stroke-width="5"/><text x="1070" y="185" text-anchor="middle" fill="#EDF5F5" font-size="17" font-family="monospace">404 RESPONSE</text><text x="1070" y="220" text-anchor="middle" fill="{secondary}" font-size="15" font-family="monospace">FLOW NOT FOUND</text><text x="1070" y="390" text-anchor="middle" fill="#EDF5F5" font-size="17" font-family="monospace">404 RESPONSE</text><text x="1070" y="425" text-anchor="middle" fill="#FF9B54" font-size="15" font-family="monospace">WEBHOOK NOT FOUND</text></g>',
      "outage": f'<g><rect x="650" y="105" width="165" height="105" rx="18" fill="#14272D" stroke="{accent}" stroke-width="6"/><rect x="925" y="105" width="165" height="105" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="6"/><rect x="650" y="420" width="165" height="105" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="6"/><text x="732" y="172" text-anchor="middle" fill="#EDF5F5" font-size="44" font-weight="700" font-family="Arial">IG</text><text x="1007" y="172" text-anchor="middle" fill="#EDF5F5" font-size="44" font-weight="700" font-family="Arial">FB</text><text x="732" y="487" text-anchor="middle" fill="#EDF5F5" font-size="44" font-weight="700" font-family="Arial">WA</text><path d="M815 157L900 275L925 157M815 472L900 350L925 157" stroke="#718C91" stroke-width="8" stroke-dasharray="12 14" fill="none"/><circle cx="900" cy="312" r="112" fill="#14272D" stroke="#FF9B54" stroke-width="8"/><path d="M900 235v105m0 48v5" stroke="#FF9B54" stroke-width="19" stroke-linecap="round"/><path d="M830 312h-28m224 0h-28" stroke="{accent}" stroke-width="8" stroke-linecap="round"/><text x="900" y="555" text-anchor="middle" fill="#A5BBC0" font-size="16" letter-spacing="3" font-family="monospace">MULTI-SERVICE OUTAGE</text></g>',
      "mcp-oauth": f'<g><rect x="640" y="225" width="170" height="205" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="6"/><text x="725" y="270" text-anchor="middle" fill="#EDF5F5" font-size="18" font-family="monospace">MCP SERVER</text><rect x="670" y="300" width="110" height="24" rx="5" fill="#20343A"/><rect x="670" y="340" width="110" height="24" rx="5" fill="#20343A"/><rect x="670" y="380" width="110" height="24" rx="5" fill="#20343A"/><circle cx="688" cy="312" r="5" fill="{accent}"/><circle cx="688" cy="352" r="5" fill="{accent}"/><circle cx="688" cy="392" r="5" fill="{accent}"/><path d="M810 325h44m-16-16 16 16-16 16" stroke="{accent}" stroke-width="8" fill="none"/><path d="M870 130h130l48 48v300H870Z" fill="#14272D" stroke="{accent}" stroke-width="6"/><path d="M1000 130v50h48" stroke="{accent}" stroke-width="5" fill="none"/><text x="958" y="220" text-anchor="middle" fill="#EDF5F5" font-size="18" font-family="monospace">RESOURCE</text><text x="958" y="248" text-anchor="middle" fill="{secondary}" font-size="20" font-family="monospace">METADATA</text><path d="M900 290h115m-115 34h80m-80 34h105" stroke="#8FA8AC" stroke-width="7" stroke-linecap="round"/><rect x="895" y="385" width="150" height="38" rx="7" fill="#20343A" stroke="#FF9B54" stroke-width="3"/><text x="970" y="410" text-anchor="middle" fill="#FFCFAC" font-size="16" font-family="monospace">issuer</text><path d="M1048 405C1080 405 1060 185 1090 185M1048 405h42" stroke="#FF9B54" stroke-width="7" stroke-dasharray="9 9" fill="none"/><circle cx="1100" cy="180" r="58" fill="#14272D" stroke="{accent}" stroke-width="7"/><path d="M1100 140l31 13v26c0 27-31 44-31 44s-31-17-31-44v-26Z" fill="#20343A" stroke="{accent}" stroke-width="4"/><path d="M1085 179l11 11 21-25" stroke="{accent}" stroke-width="7" stroke-linecap="round" fill="none"/><text x="1100" y="258" text-anchor="middle" fill="{accent}" font-size="15" font-family="monospace">TRUSTED</text><circle cx="1100" cy="445" r="68" fill="#14272D" stroke="#FF9B54" stroke-width="7" stroke-dasharray="10 7"/><rect x="1065" y="415" width="70" height="56" rx="8" fill="#20343A" stroke="#FF9B54" stroke-width="4"/><path d="M1082 415v-14a18 18 0 0 1 36 0v14m-42 12 48 48m0-48-48 48" stroke="#FF9B54" stroke-width="7" fill="none" stroke-linecap="round"/><text x="1100" y="538" text-anchor="middle" fill="#FF9B54" font-size="15" font-family="monospace">UNTRUSTED</text></g>',
      "agent-supply-chain": f'<g><path d="M640 210h135l34 35h45v190H640Z" fill="#14272D" stroke="{secondary}" stroke-width="6"/><path d="M640 245h214" stroke="{secondary}" stroke-width="5"/><text x="745" y="285" text-anchor="middle" fill="#EDF5F5" font-size="20" font-family="monospace">REPOSITORY</text><path d="M680 325h130m-130 38h95m-95 38h115" stroke="#A5BBC0" stroke-width="8" stroke-linecap="round"/><circle cx="700" cy="325" r="6" fill="{accent}"/><circle cx="700" cy="363" r="6" fill="{accent}"/><circle cx="700" cy="401" r="6" fill="{accent}"/><path d="M855 335h54m-18-18 18 18-18 18" stroke="{accent}" stroke-width="9" fill="none"/><path d="M960 135l92 52v105c0 74-92 122-92 122s-92-48-92-122V187Z" fill="#14272D" stroke="{accent}" stroke-width="7"/><circle cx="960" cy="255" r="42" fill="#20343A" stroke="{secondary}" stroke-width="5"/><path d="M940 255h40m-20-20v40" stroke="{secondary}" stroke-width="8" stroke-linecap="round"/><text x="960" y="325" text-anchor="middle" fill="#EDF5F5" font-size="17" font-family="monospace">AI AGENT</text><path d="M1054 285h55m-18-18 18 18-18 18" stroke="#FF9B54" stroke-width="9" fill="none"/><path d="M1110 170h65v235h-65Z" fill="#14272D" stroke="#FF9B54" stroke-width="6"/><path d="M1125 225h35m-35 35h35m-35 35h25" stroke="#A5BBC0" stroke-width="7" stroke-linecap="round"/><path d="M1124 355l18 18 32-38" fill="none" stroke="#FF9B54" stroke-width="9" stroke-linecap="round"/><text x="1142" y="445" text-anchor="middle" fill="#FF9B54" font-size="15" font-family="monospace">SECRETS</text><path d="M1045 455C1080 520 1125 505 1140 465" stroke="#FF9B54" stroke-width="7" stroke-dasharray="9 9" fill="none"/></g>',
      "oauth-callback": f'<g><rect x="640" y="150" width="195" height="330" rx="20" fill="#14272D" stroke="{accent}" stroke-width="6"/><text x="737" y="195" text-anchor="middle" fill="#EDF5F5" font-size="20" font-family="monospace">CLIENT</text><rect x="665" y="225" width="145" height="52" rx="8" fill="#20343A"/><text x="737" y="258" text-anchor="middle" fill="#A5BBC0" font-size="16" font-family="monospace">AUTH CODE</text><path d="M835 315h85m-22-22 22 22-22 22" stroke="{accent}" stroke-width="9" fill="none"/><rect x="930" y="120" width="245" height="130" rx="15" fill="#14272D" stroke="{secondary}" stroke-width="5"/><rect x="930" y="350" width="245" height="130" rx="15" fill="#14272D" stroke="#FF9B54" stroke-width="5"/><text x="1052" y="165" text-anchor="middle" fill="#EDF5F5" font-size="17" font-family="monospace">CALLBACK A</text><text x="1052" y="205" text-anchor="middle" fill="{secondary}" font-size="15" font-family="monospace">VALIDATED URI</text><text x="1052" y="395" text-anchor="middle" fill="#EDF5F5" font-size="17" font-family="monospace">CALLBACK B</text><text x="1052" y="435" text-anchor="middle" fill="#FF9B54" font-size="15" font-family="monospace">USED URI</text><path d="M835 315C900 315 875 185 930 185M835 315C900 315 875 415 930 415" stroke="#8FA8AC" stroke-width="7" fill="none" stroke-dasharray="10 10"/><path d="M900 285l30 30-30 30" stroke="#FF9B54" stroke-width="9" fill="none"/></g>',
      "iis-chain": f'<g><rect x="635" y="155" width="150" height="120" rx="15" fill="#14272D" stroke="{accent}" stroke-width="6"/><rect x="855" y="155" width="150" height="120" rx="15" fill="#14272D" stroke="{secondary}" stroke-width="6"/><rect x="1070" y="155" width="100" height="120" rx="15" fill="#14272D" stroke="#FF9B54" stroke-width="6"/><text x="710" y="205" text-anchor="middle" fill="#EDF5F5" font-size="20" font-family="monospace">GADGET 1</text><text x="930" y="205" text-anchor="middle" fill="#EDF5F5" font-size="20" font-family="monospace">GADGET 2</text><text x="1120" y="205" text-anchor="middle" fill="#EDF5F5" font-size="18" font-family="monospace">RCE</text><path d="M785 215h70m-18-18 18 18-18 18M1005 215h65m-18-18 18 18-18 18" stroke="{accent}" stroke-width="9" fill="none"/><path d="M690 355h420" stroke="#81999D" stroke-width="7" stroke-dasharray="12 12"/><rect x="750" y="325" width="300" height="100" rx="15" fill="#182C32" stroke="{secondary}" stroke-width="5"/><text x="900" y="365" text-anchor="middle" fill="#EDF5F5" font-size="19" font-family="monospace">DESERIALIZATION</text><text x="900" y="397" text-anchor="middle" fill="#A5BBC0" font-size="16" font-family="monospace">CHAINED EXECUTION</text></g>',
      "android-audit": f'<g><rect x="650" y="145" width="210" height="290" rx="15" fill="#14272D" stroke="{accent}" stroke-width="6"/><text x="755" y="190" text-anchor="middle" fill="#EDF5F5" font-size="21" font-family="monospace">APK</text><path d="M690 225h130m-130 42h95m-95 42h115m-115 42h80" stroke="#A5BBC0" stroke-width="9" stroke-linecap="round"/><path d="M860 285h75m-18-18 18 18-18 18" stroke="{secondary}" stroke-width="9" fill="none"/><rect x="945" y="130" width="230" height="115" rx="14" fill="#14272D" stroke="{secondary}" stroke-width="5"/><rect x="945" y="330" width="230" height="115" rx="14" fill="#14272D" stroke="#FF9B54" stroke-width="5"/><text x="1060" y="175" text-anchor="middle" fill="#EDF5F5" font-size="18" font-family="monospace">MANIFEST</text><text x="1060" y="210" text-anchor="middle" fill="{secondary}" font-size="15" font-family="monospace">EXPORTED ACTIVITY</text><text x="1060" y="375" text-anchor="middle" fill="#EDF5F5" font-size="18" font-family="monospace">CODE SCAN</text><text x="1060" y="410" text-anchor="middle" fill="#FF9B54" font-size="15" font-family="monospace">HARDCODED SECRETS</text></g>',
      "auth-bypass": f'<g><rect x="640" y="195" width="210" height="230" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="6"/><text x="745" y="240" text-anchor="middle" fill="#EDF5F5" font-size="18" font-family="monospace">ADMIN API</text><path d="M680 280h125m-125 45h90m-90 45h110" stroke="#8FA8AC" stroke-width="9" stroke-linecap="round"/><path d="M850 310h100m-22-22 22 22-22 22" stroke="{accent}" stroke-width="10" fill="none"/><path d="M1020 120l130 55v105c0 105-130 170-130 170S890 385 890 280V175Z" fill="#14272D" stroke="#FF9B54" stroke-width="8"/><rect x="970" y="245" width="100" height="85" rx="15" fill="#20343A" stroke="{accent}" stroke-width="6"/><path d="M990 245v-28a30 30 0 0 1 60 0v28" stroke="#A5BBC0" stroke-width="10" fill="none"/><path d="M990 280l60 60m0-60-60 60" stroke="#FF9B54" stroke-width="12" stroke-linecap="round"/></g>',
      "path": f'<g><path d="M650 210h160l30 34h170v190H650Z" fill="#14272D" stroke="{accent}" stroke-width="6"/><path d="M700 285h250M700 330h180M700 375h210" stroke="#A5BBC0" stroke-width="9" stroke-linecap="round"/><path d="M995 125l70 70-70 70m70-70H920" fill="none" stroke="{secondary}" stroke-width="11"/></g>',
      "android": f'<g transform="rotate({rng.randint(-8,8)} 900 315)"><rect x="780" y="95" width="210" height="400" rx="36" fill="#101A20" stroke="{accent}" stroke-width="7"/><rect x="800" y="137" width="170" height="305" rx="15" fill="#1A2D32"/><path d="M850 190q35-55 70 0M850 225h70M850 270h70M850 315h70" fill="none" stroke="{secondary}" stroke-width="8" stroke-linecap="round"/><circle cx="885" cy="465" r="9" fill="{accent}"/></g>',
      "invite": f'<g><circle cx="750" cy="240" r="55" fill="#20343A" stroke="{accent}" stroke-width="6"/><circle cx="1030" cy="240" r="55" fill="#20343A" stroke="{secondary}" stroke-width="6"/><circle cx="890" cy="425" r="55" fill="#20343A" stroke="{accent}" stroke-width="6"/><path d="M805 240h170M780 290l75 90m150-90-75 90" stroke="#9AB2B7" stroke-width="8"/><path d="M855 425l25 26 55-65" stroke="{accent}" stroke-width="12" fill="none" stroke-linecap="round"/></g>',
      "cloud": f'<g><path d="M720 360c-75-20-75-120 5-150 25-100 175-100 210-20 95-5 130 110 50 165Z" fill="#162A31" stroke="{accent}" stroke-width="7"/><rect x="830" y="340" width="250" height="125" rx="15" fill="#10191F" stroke="{secondary}" stroke-width="6"/><path d="M870 385h160m-160 36h100" stroke="#A5BBC0" stroke-width="9" stroke-linecap="round"/><path d="M1030 205l65 65-65 65" fill="none" stroke="{accent}" stroke-width="9"/></g>',
      "recovery": f'<g><path d="M820 240v-65a90 90 0 0 1 180 0v65" stroke="{accent}" stroke-width="14" fill="none"/><rect x="775" y="230" width="270" height="200" rx="25" fill="#14272D" stroke="{secondary}" stroke-width="6"/><circle cx="910" cy="305" r="27" fill="{accent}"/><path d="M910 332v48" stroke="{accent}" stroke-width="13"/><path d="M1030 110q120 65 40 170" fill="none" stroke="#8FA8AC" stroke-width="8" stroke-dasharray="12 14"/></g>',
      "token": f'<g><rect x="650" y="220" width="125" height="170" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="5"/><rect x="805" y="220" width="125" height="170" rx="18" fill="#14272D" stroke="{accent}" stroke-width="5"/><rect x="960" y="220" width="125" height="170" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="5"/><path d="M672 270h80m-80 38h54m101-38h80m-80 38h54m101-38h80m-80 38h54" stroke="#A5BBC0" stroke-width="8" stroke-linecap="round"/><path d="M775 300h30m-11-12 11 12-11 12m155-12h11" stroke="{accent}" stroke-width="7" fill="none"/></g>',
      "http": f'<g><rect x="650" y="170" width="420" height="280" rx="20" fill="#14272D" stroke="{secondary}" stroke-width="6"/><path d="M650 225h420" stroke="#60777D" stroke-width="5"/><circle cx="687" cy="198" r="8" fill="{accent}"/><circle cx="715" cy="198" r="8" fill="{secondary}"/><path d="M700 275h205m-205 50h320m-320 50h245" stroke="#A5BBC0" stroke-width="9" stroke-linecap="round"/><path d="M1005 250v135m-20-20 20 20 20-20" fill="none" stroke="{accent}" stroke-width="10"/></g>',
      "database": f'<g><ellipse cx="870" cy="185" rx="145" ry="55" fill="#20343A" stroke="{accent}" stroke-width="6"/><path d="M725 185v225c0 75 290 75 290 0V185" fill="#14272D" stroke="{secondary}" stroke-width="6"/><path d="M725 270c0 72 290 72 290 0m-290 70c0 72 290 72 290 0" fill="none" stroke="#87A2A8" stroke-width="6"/><path d="M1035 245l70 70-70 70m70-70h-85" fill="none" stroke="{accent}" stroke-width="10"/></g>',
      "mobile-test": f'<g><rect x="790" y="105" width="220" height="400" rx="34" fill="#101A20" stroke="{accent}" stroke-width="7"/><rect x="812" y="150" width="176" height="300" rx="12" fill="#1A2D32"/><path d="M845 210h110m-110 55h75m-75 55h110m-110 55h60" stroke="#9FB7BC" stroke-width="9" stroke-linecap="round"/><circle cx="950" cy="378" r="20" fill="{accent}"/><path d="M940 378l8 9 17-22" stroke="#0D171B" stroke-width="6" fill="none"/></g>',
      "parameters": f'<g><rect x="650" y="205" width="400" height="90" rx="15" fill="#14272D" stroke="{secondary}" stroke-width="5"/><rect x="650" y="335" width="400" height="90" rx="15" fill="#14272D" stroke="{accent}" stroke-width="5"/><path d="M700 250h195m-195 130h140" stroke="#A5BBC0" stroke-width="10" stroke-linecap="round"/><path d="M850 295v38m-18-18 18 18 18-18" stroke="{accent}" stroke-width="9" fill="none"/><circle cx="1000" cy="250" r="15" fill="{accent}"/><circle cx="1000" cy="380" r="15" fill="{secondary}"/></g>',
      "identity": f'<g><circle cx="890" cy="300" r="145" fill="#14272D" stroke="{accent}" stroke-width="6"/><circle cx="890" cy="300" r="95" fill="none" stroke="{secondary}" stroke-width="5" stroke-dasharray="12 13"/><text x="890" y="345" fill="#EDF5F5" text-anchor="middle" font-size="112" font-family="Arial" font-weight="700">İ</text><path d="M1040 150l55-55m-55 205 55 55" stroke="{secondary}" stroke-width="9"/></g>',
      "api-key": f'<g><circle cx="790" cy="300" r="80" fill="#14272D" stroke="{accent}" stroke-width="9"/><circle cx="790" cy="300" r="26" fill="none" stroke="{secondary}" stroke-width="9"/><path d="M870 300h220v42h-50v40h-45v-40H870" stroke="{accent}" stroke-width="12" fill="none" stroke-linejoin="round"/><path d="M1010 150l75 75m-75 0 75-75" stroke="{secondary}" stroke-width="9"/></g>',
      "xss": f'<g><rect x="650" y="165" width="430" height="280" rx="18" fill="#14272D" stroke="{secondary}" stroke-width="6"/><path d="M650 225h430" stroke="#60777D" stroke-width="5"/><rect x="700" y="275" width="310" height="115" rx="13" fill="#1B3036" stroke="{accent}" stroke-width="4"/><path d="M750 315h120m-120 38h80" stroke="#A5BBC0" stroke-width="9" stroke-linecap="round"/><path d="M935 290l60 70m0-70-60 70" stroke="#FF9B54" stroke-width="12" stroke-linecap="round"/></g>',
      "merge": f'<g><circle cx="760" cy="245" r="58" fill="#20343A" stroke="{secondary}" stroke-width="6"/><circle cx="1030" cy="245" r="58" fill="#20343A" stroke="{accent}" stroke-width="6"/><path d="M680 440c0-105 160-105 160 0m110 0c0-105 160-105 160 0" stroke="#9CB3B8" stroke-width="9" fill="none"/><path d="M825 305h140m-24-24 24 24-24 24" stroke="{accent}" stroke-width="10" fill="none"/></g>',
      "directory": f'<g><rect x="690" y="150" width="390" height="85" rx="14" fill="#14272D" stroke="{accent}" stroke-width="5"/><rect x="650" y="375" width="180" height="85" rx="14" fill="#14272D" stroke="{secondary}" stroke-width="5"/><rect x="910" y="375" width="180" height="85" rx="14" fill="#14272D" stroke="{secondary}" stroke-width="5"/><path d="M885 235v70H740v70m145-70h255v70" stroke="{accent}" stroke-width="8" fill="none"/><path d="M840 185h100" stroke="#A5BBC0" stroke-width="10" stroke-linecap="round"/></g>',
      "upload": f'<g><path d="M770 120h170l90 90v265H770Z" fill="#14272D" stroke="{accent}" stroke-width="6"/><path d="M940 120v90h90" stroke="{secondary}" stroke-width="6" fill="none"/><path d="M850 390V260m-48 48 48-48 48 48" fill="none" stroke="{accent}" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/><path d="M1040 300l58 60-58 60" stroke="#FF9B54" stroke-width="10" fill="none"/></g>',
      "iis": f'<g><rect x="680" y="130" width="400" height="85" rx="14" fill="#14272D" stroke="{accent}" stroke-width="5"/><rect x="680" y="270" width="400" height="85" rx="14" fill="#14272D" stroke="{secondary}" stroke-width="5"/><rect x="680" y="410" width="400" height="85" rx="14" fill="#14272D" stroke="{accent}" stroke-width="5"/><path d="M730 170h180m-180 140h240m-240 140h150" stroke="#A5BBC0" stroke-width="10" stroke-linecap="round"/><path d="M880 215v55m-18-18 18 18 18-18m0 85v55m-18-18 18 18 18-18" stroke="{accent}" stroke-width="9" fill="none"/></g>',
      "entra": f'<g><path d="M710 330c-65-20-60-120 10-140 32-100 180-105 215-20 95 0 125 115 50 165" fill="#14272D" stroke="{accent}" stroke-width="6"/><circle cx="825" cy="300" r="45" fill="#20343A" stroke="{secondary}" stroke-width="5"/><circle cx="1010" cy="300" r="45" fill="#20343A" stroke="{secondary}" stroke-width="5"/><path d="M870 300h90m-20-20 20 20-20 20" stroke="{accent}" stroke-width="10" fill="none"/></g>',
      "django": f'<g><path d="M700 170l175-55 190 75-20 220-180 85-180-90Z" fill="#14272D" stroke="{accent}" stroke-width="5"/><path d="M745 220l280 165M730 390l300-170" stroke="#87A2A8" stroke-width="5" fill="none"/><path d="M865 270c0-48 72-48 72 0 0 50-36 80-36 80s-36-30-36-80Z" fill="{secondary}" stroke="{accent}" stroke-width="4"/><circle cx="901" cy="270" r="10" fill="#0D171B"/></g>',
      "crypto": f'<g><circle cx="890" cy="310" r="155" fill="none" stroke="{secondary}" stroke-width="6" stroke-dasharray="16 14"/><circle cx="890" cy="310" r="102" fill="#14272D" stroke="{accent}" stroke-width="7"/><rect x="820" y="275" width="140" height="90" rx="16" fill="#1D3238" stroke="{secondary}" stroke-width="5"/><circle cx="890" cy="310" r="14" fill="{accent}"/><path d="M890 326v24M890 105v55m0 300v55" stroke="{accent}" stroke-width="9"/></g>',
      "research": f'<g><circle cx="890" cy="310" r="150" fill="none" stroke="{accent}" stroke-width="6"/><circle cx="890" cy="310" r="102" fill="none" stroke="{secondary}" stroke-width="5" stroke-dasharray="13 14"/><circle cx="890" cy="310" r="48" fill="#1A2D32" stroke="{accent}" stroke-width="5"/><path d="M890 110v105m0 190v105M690 310h105m190 0h105" stroke="#A5BBC0" stroke-width="7"/></g>',
    }
    motif = motifs[kind]
    particles = []
    for _ in range(22):
        x, y = rng.randint(460,1160), rng.randint(35,590)
        particles.append(f'<circle cx="{x}" cy="{y}" r="{rng.randint(2,6)}" fill="{colors[rng.randrange(4)]}" opacity=".28"/>')
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" data-topic="{kind}" role="img" aria-label="{html.escape(title_raw, quote=True)} cover artwork">
<defs><linearGradient id="bg{seed}" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#172A30"/><stop offset=".55" stop-color="#0B1419"/><stop offset="1" stop-color="#111E23"/></linearGradient><pattern id="grid{seed}" width="34" height="34" patternUnits="userSpaceOnUse"><path d="M34 0H0V34" fill="none" stroke="#8FE3C0" stroke-opacity=".08"/></pattern><radialGradient id="glow{seed}"><stop stop-color="{accent}" stop-opacity=".23"/><stop offset="1" stop-color="{accent}" stop-opacity="0"/></radialGradient></defs>
<rect width="1200" height="630" fill="url(#bg{seed})"/><rect width="1200" height="630" fill="url(#grid{seed})"/><ellipse cx="{875+rng.randint(-30,30)}" cy="{315+rng.randint(-30,30)}" rx="405" ry="315" fill="url(#glow{seed})"/>
<path d="M38 38h55M38 38v55M1162 38h-55m55 0v55M38 592h55m-55 0v-55m1124 55h-55m55 0v-55" stroke="{accent}" stroke-opacity=".65" stroke-width="3" fill="none"/>
{''.join(particles)}<g>{motif}</g>
<g transform="translate(72 112)"><text x="0" y="0" fill="{secondary}" font-family="monospace" font-size="21" font-weight="700" letter-spacing="3.5">HACKLOGS / {kind.upper()}</text><path d="M0 24h500" stroke="{secondary}" stroke-opacity=".5" stroke-width="2"/><text x="0" y="76" fill="#EDF5F5" font-family="Arial,Helvetica,sans-serif" font-size="{title_font_size}" font-weight="800" letter-spacing="-1.2">{title_svg}</text><text x="0" y="{category_y}" fill="#A5BBC0" font-family="monospace" font-size="21" letter-spacing="1.6">{category}</text><rect x="0" y="{category_y + 36}" width="12" height="12" rx="3" fill="{accent}"/><text x="26" y="{category_y + 50}" fill="#8FA8AC" font-family="monospace" font-size="18" letter-spacing="1.5">RECON · VALIDATE · DISCLOSE</text></g>
<text x="1148" y="590" text-anchor="end" fill="#8FA8AC" font-family="monospace" font-size="15" letter-spacing="2.5">HL / {seed:08X}</text></svg>'''

def route_slug(url):
    parts = [p for p in urlsplit(str(url or "")).path.split("/") if p]
    if parts and parts[0] in {"s","r"}:
        parts = parts[1:]
    return parts[-1] if parts else ""

def validate_topic_assignments():
    """Protect current report illustrations from broad topic collisions."""
    examples = [
        ({"title": "MCP OAuth Token Theft: The Hidden Trust Gap", "description": "MCP OAuth issuer validation", "category": "Web Security"}, "mcp-oauth"),
        ({"title": "Double-Take OAuth: One Parameter, Two Callbacks", "description": "OAuth callback parser mismatches with duplicate parameters", "category": "Web Security"}, "oauth-callback"),
        ({"title": "AI Hulud: The Hidden Risk in AI Agent Configs", "description": "Stolen GitHub tokens and malicious agent configs", "category": "Cloud Security"}, "agent-supply-chain"),
    ]
    for sample, expected in examples:
        actual = topic(sample)
        if actual != expected:
            raise SystemExit("ERROR: Cover topic regression: expected " + expected + ", received " + actual)

def image_difference_hash(image):
    """64-bit dHash focused on the artwork, so text and colour changes do not mask reuse."""
    width, height = image.size
    artwork = image.crop((
        int(width * 0.30),
        int(height * 0.05),
        width,
        int(height * 0.95),
    ))
    artwork = ImageOps.autocontrast(artwork.convert("L"))
    sample = ImageOps.fit(
        artwork,
        (9, 8),
        method=Image.Resampling.LANCZOS,
        centering=(0.5, 0.5),
    )
    pixels = list(sample.getdata())
    value = 0
    for y in range(8):
        row = y * 9
        for x in range(8):
            value = (value << 1) | int(pixels[row + x] > pixels[row + x + 1])
    return value


def resolve_uploaded_cover(item):
    """Resolve a CMS-uploaded original cover and reject unsafe or missing files."""
    source_file = str(item.get("source_file") or "").strip()
    raw = str(item.get("cover_image") or "").strip()
    if not raw:
        if source_file in LEGACY_GENERATED_COVER_FILES:
            return None, None
        raise SystemExit(
            f"ERROR: New report '{item.get('title')}' has no Original Cover Artwork. "
            "Upload a fresh topic-specific PNG/JPG/WebP in the CMS; reusing or recolouring "
            "an older report cover is not an allowed fallback."
        )

    relative = raw.lstrip("/")
    if not relative.startswith("images/uploads/"):
        raise SystemExit(
            f"ERROR: Cover for '{item.get('title')}' must be a CMS upload under "
            "'images/uploads/', not an external URL or a generated legacy asset."
        )
    suffix = Path(relative).suffix.lower()
    if suffix not in {".png", ".jpg", ".jpeg", ".webp"}:
        raise SystemExit(
            f"ERROR: Unsupported cover format for '{item.get('title')}': {suffix}. "
            "Use PNG, JPG or WebP."
        )
    image_path = (ROOT / relative).resolve()
    uploads_root = (ROOT / "images" / "uploads").resolve()
    if uploads_root not in image_path.parents or not image_path.is_file():
        raise SystemExit(
            f"ERROR: Uploaded cover file is missing or outside images/uploads: {raw}"
        )
    return image_path, "/" + relative


def main():
    validate_topic_assignments()
    archive_file, intel_file = ROOT/"archive.json", ROOT/"intelligence.json"
    archive = json.loads(archive_file.read_text(encoding="utf-8"))
    intelligence = json.loads(intel_file.read_text(encoding="utf-8"))
    if not archive:
        raise SystemExit("ERROR: No archive records found for cover generation")
    cover_map, cover_topic_map, seen = {}, {}, set()
    topic_owners, uploaded_path_owners, uploaded_hash_owners = {}, {}, {}
    resolved_uploads = {}
    existing_visual_signatures = []
    pending_uploaded_signatures = []
    for candidate in archive:
        source_file = str(candidate.get("source_file") or "").strip()
        if not source_file:
            raise SystemExit(
                f"ERROR: Source filename is missing for report '{candidate.get('title')}'."
            )
        uploaded_path, uploaded_url = resolve_uploaded_cover(candidate)
        candidate_title = str(candidate.get("title") or source_file)
        if uploaded_path:
            digest = hashlib.sha256(uploaded_path.read_bytes()).hexdigest()
            prior_path = uploaded_path_owners.get(uploaded_url)
            if prior_path:
                raise SystemExit(
                    f"ERROR: Cover image '{uploaded_url}' is reused by "
                    f"'{prior_path}' and '{candidate_title}'. Every report needs its own artwork."
                )
            prior_hash = uploaded_hash_owners.get(digest)
            if prior_hash:
                raise SystemExit(
                    f"ERROR: Cover artwork for '{candidate_title}' is byte-for-byte identical "
                    f"to '{prior_hash}'. Upload a genuinely new, topic-specific image."
                )
            try:
                with Image.open(uploaded_path) as uploaded_image:
                    signature = image_difference_hash(uploaded_image)
            except Exception as exc:
                raise SystemExit(f"ERROR: Cover image for '{candidate_title}' is not a readable image: {exc}")
            pending_uploaded_signatures.append((signature, candidate_title))
            uploaded_path_owners[uploaded_url] = candidate_title
            uploaded_hash_owners[digest] = candidate_title
            resolved_uploads[source_file] = (uploaded_path, uploaded_url, digest)
        else:
            candidate_kind = topic(candidate)
            previous_title = topic_owners.get(candidate_kind)
            if previous_title:
                raise SystemExit(
                    f"ERROR: Legacy cover concept '{candidate_kind}' is reused by "
                    f"'{previous_title}' and '{candidate_title}'."
                )
            topic_owners[candidate_kind] = candidate_title
            legacy_slug = route_slug(candidate.get("url"))
            legacy_svg = create_svg(candidate, legacy_slug)
            legacy_png = cairosvg.svg2png(bytestring=legacy_svg.encode("utf-8"), output_width=256, output_height=134)
            with Image.open(io.BytesIO(legacy_png)) as legacy_image:
                existing_visual_signatures.append((image_difference_hash(legacy_image), candidate_title))

    # Compare new uploads against every existing cover (regardless of archive order)
    # and against earlier uploads. This rejects same-composition colour swaps.
    for signature, candidate_title in pending_uploaded_signatures:
        for previous_signature, previous_title in existing_visual_signatures:
            if (signature ^ previous_signature).bit_count() <= 4:
                raise SystemExit(
                    f"ERROR: Cover artwork for '{candidate_title}' is visually too similar to "
                    f"'{previous_title}'. Recolouring or lightly editing an older composition is not enough."
                )
        existing_visual_signatures.append((signature, candidate_title))

    cover_dir = ROOT/"assets"/"covers"
    cover_dir.mkdir(parents=True, exist_ok=True)

    for item in archive:
        slug = route_slug(item.get("url"))
        if not slug or slug in seen:
            raise SystemExit(f"ERROR: Missing or duplicate clean article slug: {slug}")
        seen.add(slug)
        source_file = str(item.get("source_file") or "").strip()
        uploaded = resolved_uploads.get(source_file)
        title_raw = re.sub(r"\s+", " ", str(item.get("title") or "Security research")).strip()
        social_dir = ROOT/"assets"/"social-covers"
        social_dir.mkdir(parents=True, exist_ok=True)

        if uploaded:
            uploaded_path, uploaded_url, image_digest = uploaded
            kind = "uploaded-" + slug
            visual_identity = "|".join((slug, title_raw, str(item.get("description") or ""), kind, image_digest))
            fingerprint = hashlib.sha256((COVER_ASSET_VERSION + "|" + visual_identity).encode("utf-8")).hexdigest()[:10]

            # Never serve a mutable CMS upload filename directly. The CMS path remains
            # the source of truth, while public pages use a content-fingerprinted PNG.
            # This prevents stale Cloudflare/Edge cache entries when a cover is replaced
            # in Decap CMS using the same original filename.
            image_path = f"/assets/covers/{slug}-{fingerprint}.png"
            public_cover_path = ROOT / image_path.lstrip("/")
            public_cover_path.parent.mkdir(parents=True, exist_ok=True)
            social_path = social_dir/f"{slug}-{fingerprint}.png"
            try:
                with Image.open(uploaded_path) as original:
                    normalized = ImageOps.fit(
                        original.convert("RGB"),
                        (1200, 630),
                        method=Image.Resampling.LANCZOS,
                        centering=(0.5, 0.5),
                    )
                    normalized.save(public_cover_path, format="PNG", optimize=True)
                    normalized.save(social_path, format="PNG", optimize=True)
            except Exception as exc:
                raise SystemExit(
                    f"ERROR: Could not process cover image for '{title_raw}': {exc}"
                )
        else:
            kind = topic(item)
            visual_identity = "|".join((slug, title_raw, str(item.get("description") or ""), kind))
            fingerprint = hashlib.sha256((COVER_ASSET_VERSION + "|" + visual_identity).encode("utf-8")).hexdigest()[:10]
            image_path = f"/assets/covers/{slug}-{fingerprint}.svg"
            svg_content = create_svg(item, slug)
            (cover_dir/f"{slug}-{fingerprint}.svg").write_text(svg_content, encoding="utf-8")
            social_path = social_dir/f"{slug}-{fingerprint}.png"
            png_bytes = cairosvg.svg2png(bytestring=svg_content.encode("utf-8"), output_width=1200, output_height=630)
            social_path.write_bytes(png_bytes)

        item["cover_image"] = image_path
        item["cover_topic"] = kind
        cover_map[str(item.get("url") or "")] = image_path
        cover_topic_map[str(item.get("url") or "")] = kind

        route_parts = [part for part in urlsplit(str(item.get("url") or "")).path.split("/") if part]
        if len(route_parts) < 2 or route_parts[0] not in {"writeups", "cve-explained", "security-analysis"}:
            raise SystemExit(f"ERROR: Article has an invalid category-based canonical URL: {item.get('url')}")
        page = ROOT.joinpath(*route_parts) / "index.html"
        if not page.is_file():
            raise SystemExit(f"ERROR: Article page is missing for canonical route {item.get('url')}")
        source = page.read_text(encoding="utf-8")
        # Publish a visible breadcrumb and schema parent that match the canonical route category.
        parent_routes = {
            "writeups": ("Writeups", "/writeups/"),
            "cve-explained": ("CVE Explained", "/cve-explained/"),
            "security-analysis": ("Security Analysis", "/security-analysis/"),
        }
        parent_name, parent_path = parent_routes[route_parts[0]]
        parent_url = BASE + parent_path
        breadcrumb_markup = (
            '<nav class="article-breadcrumb" aria-label="Breadcrumb">'
            '<a href="/">Home</a><span aria-hidden="true">/</span>'
            f'<a href="{html.escape(parent_url, quote=True)}">{html.escape(parent_name)}</a>'
            '<span aria-hidden="true">/</span>'
            f'<span aria-current="page">{html.escape(title_raw)}</span>'
            '</nav>'
        )
        breadcrumb_pattern = re.compile(
            r'<nav\b(?=[^>]*\bclass=["\'][^"\']*\barticle-breadcrumb\b[^"\']*["\'])[^>]*>[\s\S]*?</nav\s*>',
            re.I,
        )
        source, breadcrumb_count = breadcrumb_pattern.subn(breadcrumb_markup, source, count=1)
        if breadcrumb_count != 1:
            raise SystemExit(f"ERROR: Article breadcrumb block is missing or duplicated for {slug}")
        # Keep the topic-specific SVG as the on-page article cover, but do not use SVG for social previews.
        # LinkedIn's crawler may not render SVG Open Graph images consistently. Use the 1200x630 PNG social preview.
        social_image = BASE + f"/assets/social-covers/{slug}-{fingerprint}.png"

        def set_meta_content(source_html, selector, value):
            attribute, key = selector
            pattern = re.compile(
                r'(<meta\b(?=[^>]*\b' + attribute + r'=["\']' +
                re.escape(key) + r'["\'])[^>]*\bcontent=["\'])[^"\']*(["\'][^>]*>)',
                re.I,
            )
            source_html, count = pattern.subn(
                lambda match: match.group(1) + html.escape(value, quote=True) + match.group(2),
                source_html,
                count=1,
            )
            if count == 0:
                tag = f'<meta {attribute}="{html.escape(key, quote=True)}" content="{html.escape(value, quote=True)}">'
                source_html, inserted = re.subn(
                    r'</head\s*>',
                    tag + "\n</head>",
                    source_html,
                    count=1,
                    flags=re.I,
                )
                if inserted != 1:
                    raise SystemExit(f"ERROR: Could not add social metadata tag {key} for {slug}")
            return source_html

        for selector, value in (
            (("property", "og:image"), social_image),
            (("property", "og:image:secure_url"), social_image),
            (("property", "og:image:type"), "image/png"),
            (("property", "og:image:width"), "1200"),
            (("property", "og:image:height"), "630"),
            (("property", "og:image:alt"), str(item.get("title") or "HackLogs security research") + " — HackLogs share image"),
            (("name", "twitter:card"), "summary_large_image"),
            (("name", "twitter:image"), social_image),
        ):
            source = set_meta_content(source, selector, value)
        source = re.sub(r'<script>window\.HACKLOGS_COVER_IMAGE\s*=.*?</script>\s*', "", source, flags=re.I|re.S)
        variable = "<script>window.HACKLOGS_COVER_IMAGE = " + json.dumps(image_path) + ";</script>"
        source, n = re.subn(r"</head\s*>", variable+"\n</head>", source, count=1, flags=re.I)
        if n != 1:
            raise SystemExit(f"ERROR: Could not inject cover metadata into {slug}")
        # Emit BlogPosting + BreadcrumbList JSON-LD for every published report.
        # Social image is the article-specific 1200x630 PNG shared by Open Graph/Twitter.
        published = str(item.get("date") or "").strip()
        published_dt = None
        if published:
            try:
                published_dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
                if published_dt.tzinfo is None:
                    published_dt = published_dt.replace(tzinfo=timezone.utc)
                published = published_dt.isoformat()
            except ValueError:
                published = ""
                published_dt = None

        source_file = str(item.get("source_file") or item.get("file") or "").strip()
        if source_file:
            candidates = (
                ROOT / source_file,
                ROOT / "content" / "writeups" / source_file,
                ROOT / "content" / "intelligence" / source_file,
            )
            resolved_source = next((candidate for candidate in candidates if candidate.is_file()), None)
            if resolved_source:
                source_file = resolved_source.relative_to(ROOT).as_posix()
        modified_dt = None
        if source_file:
            try:
                modified_raw = subprocess.check_output(
                    ["git", "log", "-1", "--format=%cI", "--", source_file],
                    cwd=ROOT,
                    text=True,
                    stderr=subprocess.DEVNULL,
                ).strip()
                if modified_raw:
                    modified_dt = datetime.fromisoformat(modified_raw.replace("Z", "+00:00"))
                    if modified_dt.tzinfo is None:
                        modified_dt = modified_dt.replace(tzinfo=timezone.utc)
            except (subprocess.CalledProcessError, ValueError):
                modified_dt = None
        if published_dt and (modified_dt is None or modified_dt < published_dt):
            modified_dt = published_dt

        description_match = re.search(
            r"""<meta\b(?=[^>]*\bname=["']description["'])(?=[^>]*\bcontent=["']([^"']*)["'])[^>]*>""",
            source,
            re.I,
        )
        page_description = html.unescape(description_match.group(1)).strip() if description_match else str(item.get("description") or "").strip()
        article_url = BASE.rstrip("/") + "/" + str(item.get("url") or "").lstrip("/")
        article_node = {
            "@type": "BlogPosting",
            "@id": article_url + "#blogposting",
            "headline": title_raw,
            "description": page_description,
            "url": article_url,
            "mainEntityOfPage": {"@type": "WebPage", "@id": article_url},
            "image": social_image,
            "author": {
                "@type": "Person",
                "name": "Prabhakar Sharma",
                "url": "https://www.linkedin.com/in/prabhakar-sharmaps/",
            },
            "publisher": {"@type": "Organization", "name": "HackLogs", "url": BASE},
            "inLanguage": "en",
            "isAccessibleForFree": True,
        }
        if published:
            article_node["datePublished"] = published
        if modified_dt:
            article_node["dateModified"] = modified_dt.isoformat()
        if item.get("category"):
            article_node["articleSection"] = str(item["category"]).strip()

        breadcrumb_node = {
            "@type": "BreadcrumbList",
            "@id": article_url + "#breadcrumb",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": "Home", "item": BASE + "/"},
                {"@type": "ListItem", "position": 2, "name": parent_name, "item": parent_url},
                {"@type": "ListItem", "position": 3, "name": title_raw, "item": article_url},
            ],
        }
        structured_data = {
            "@context": "https://schema.org",
            "@graph": [article_node, breadcrumb_node],
        }
        schema_script = (
            '<script type="application/ld+json">'
            + json.dumps(structured_data, ensure_ascii=False, separators=(",", ":")).replace("</", "<" + chr(92) + "/")
            + "</script>"
        )
        source = re.sub(
            r'<script\b[^>]*type=["\']application/ld\+json["\'][^>]*>[\s\S]*?</script>',
            "",
            source,
            flags=re.I,
        )
        source, schema_count = re.subn(r"</head\s*>", schema_script + "\n</head>", source, count=1, flags=re.I)
        if schema_count != 1:
            raise SystemExit(f"ERROR: Could not inject TechArticle structured data into {slug}")

        page.write_text(source, encoding="utf-8")

    for item in intelligence:
        image_path = cover_map.get(str(item.get("url") or ""))
        if not image_path:
            raise SystemExit(f"ERROR: CVE report has no matching archive cover: {item.get('title')}")
        item["cover_image"] = image_path
        item["cover_topic"] = cover_topic_map.get(str(item.get("url") or ""))
        if not item["cover_topic"]:
            raise SystemExit(f"ERROR: CVE Explained report has no dedicated cover topic: {item.get('title')}")

    archive_json = json.dumps(archive, ensure_ascii=False, separators=(",",":")).replace("</","<\\/")
    archive_file.write_text(json.dumps(archive, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    intel_file.write_text(json.dumps(intelligence, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")

    home_path = ROOT/"index.html"
    home = home_path.read_text(encoding="utf-8")
    home, n = re.subn(r'(<script\s+id="hacklogs-archive-data"\s+type="application/json">)[\s\S]*?(</script>)', lambda m:m.group(1)+archive_json+m.group(2), home, count=1, flags=re.I)
    if n != 1:
        raise SystemExit("ERROR: Homepage archive JSON placeholder not found")
    intel_json = json.dumps(intelligence, ensure_ascii=False, separators=(",",":")).replace("</","<\\/")
    home, n = re.subn(r'(<script\s+id="hacklogs-intelligence-data"\s+type="application/json">)[\s\S]*?(</script>)', lambda m:m.group(1)+intel_json+m.group(2), home, count=1, flags=re.I)
    if n != 1:
        raise SystemExit("ERROR: Homepage CVE Explained embedded data placeholder not found")
    art_re = re.compile(r'(<div class="report-art"[^>]*>)[\s\S]*?(</div>)', re.I)
    def replace_home_cover(match):
        item = next(home_cover_items, None)
        if item is None:
            return match.group(0)
        title = html.escape(str(item.get("title") or "Security report") + " — topic-specific cover artwork", quote=True)
        image = '<img class="report-cover-image" src="' + html.escape(item["cover_image"], quote=True) + '" alt="' + title + '" loading="lazy" decoding="async">'
        return match.group(1) + image + match.group(2)

    home_cover_items = iter(archive[:6])
    home, replaced = art_re.subn(replace_home_cover, home, count=min(6, len(archive)))
    if replaced != min(6, len(archive)):
        raise SystemExit("ERROR: Could not replace every static homepage report cover")

    # These homepage features require cover_image values, which only exist after
    # the cover-generation loop above. Render them here, never before this step.
    hero_marker = "<!-- HACKLOGS_HERO_RESEARCH -->"
    if hero_marker not in home:
        raise SystemExit("ERROR: Homepage latest-research placeholder is missing")
    hero_item = next(
        (item for item in archive if item.get("content_type") == "writeup"),
        archive[0] if archive else None,
    )
    if hero_item is None:
        raise SystemExit("ERROR: No published writeup is available for the homepage hero")

    def safe_local_asset(value, label):
        value = str(value or "").strip()
        if not value.startswith("/") or value.startswith("//") or ".." in Path(value).parts:
            raise SystemExit(f"ERROR: {label} must use a safe same-origin asset path: {value!r}")
        return html.escape(value, quote=True)

    hero_title = html.escape(str(hero_item.get("title") or "Latest research"))
    hero_description = html.escape(
        re.sub(r"\s+", " ", str(hero_item.get("description") or "Open the latest published HackLogs research."))[:220]
    )
    hero_category = html.escape(str(hero_item.get("category") or "Research").upper())
    hero_date_raw = str(hero_item.get("date") or "")
    try:
        hero_date_label = datetime.fromisoformat(hero_date_raw.replace("Z", "+00:00")).strftime("%d %b %Y").upper()
    except (ValueError, TypeError):
        hero_date_label = "LATEST RESEARCH"
    hero_date = html.escape(hero_date_label)
    hero_href_raw = str(hero_item.get("url") or "")
    if not hero_href_raw.startswith("/") or hero_href_raw.startswith("//"):
        raise SystemExit("ERROR: Homepage hero writeup must link to a same-origin article URL")
    hero_href = html.escape(hero_href_raw, quote=True)
    hero_cover = safe_local_asset(hero_item.get("cover_image"), "Homepage hero cover")
    hero_markup = (
        '<article class="hero-research-card">'
        '<div class="hero-research-cover">'
        f'<img src="{hero_cover}" alt="Cover artwork for {hero_title}" loading="eager" decoding="async">'
        '</div><div class="hero-research-body">'
        f'<div class="hero-research-meta"><span>LATEST PUBLISHED WRITEUP</span><time>{hero_date}</time></div>'
        f'<span class="hero-research-category">{hero_category}</span>'
        f'<h2><a href="{hero_href}">{hero_title}</a></h2>'
        f'<p>{hero_description}</p>'
        f'<a class="hero-research-link" href="{hero_href}">READ THE WRITEUP <b>↗</b></a>'
        '</div></article>'
    )
    home = home.replace(hero_marker, hero_markup, 1)

    # Only real CVE identifiers belong in this preview; general security-intelligence
    # posts remain in the full archive but are not mislabeled as CVEs.
    cve_marker = "<!-- HACKLOGS_HOME_CVE_CARDS -->"
    if cve_marker not in home:
        raise SystemExit("ERROR: Homepage CVE preview placeholder is missing")
    cve_items = []
    seen_cve_ids = set()
    for item in intelligence:
        cve_id = str(item.get("id") or "").upper()
        if re.match(r"^CVE-\d{4}-", cve_id) and cve_id not in seen_cve_ids:
            cve_items.append(item)
            seen_cve_ids.add(cve_id)
        if len(cve_items) == 6:
            break
    if not cve_items:
        raise SystemExit("ERROR: No published CVE-ID reports are available for the homepage preview")
    cve_markup = []
    for item in cve_items:
        title = html.escape(str(item.get("title") or "CVE report"))
        description = html.escape(
            re.sub(r"\s+", " ", str(item.get("description") or "Read the technical analysis and mitigation guidance."))[:190]
        )
        cve_id = html.escape(str(item.get("id") or "CVE report"))
        severity = html.escape(str(item.get("severity") or "Analysis").upper())
        date_raw = str(item.get("date") or "")
        try:
            date_label = datetime.fromisoformat(date_raw.replace("Z", "+00:00")).strftime("%d %b %Y").upper()
        except (ValueError, TypeError):
            date_label = "CVE EXPLAINER"
        date_label = html.escape(date_label)
        href_raw = str(item.get("url") or "")
        if not href_raw.startswith("/") or href_raw.startswith("//"):
            raise SystemExit(f"ERROR: CVE preview item must link to a same-origin article URL: {cve_id}")
        href = html.escape(href_raw, quote=True)
        cover = safe_local_asset(item.get("cover_image"), f"Homepage CVE cover for {cve_id}")
        cve_markup.append(
            f'<a class="home-cve-card" href="{href}">'
            f'<div class="home-cve-cover"><img src="{cover}" alt="Cover artwork for {cve_id}" loading="lazy" decoding="async"></div>'
            '<div class="home-cve-card-body">'
            f'<div class="home-cve-meta"><span>{cve_id}</span><span class="severity">{severity}</span></div>'
            f'<h3>{title}</h3><p>{description}</p>'
            f'<span class="home-cve-read">{date_label} · READ THE REPORT ↗</span>'
            '</div></a>'
        )
    home = home.replace(cve_marker, "".join(cve_markup), 1)
    home_path.write_text(home, encoding="utf-8")
    print(f"SUCCESS: Rendered latest writeup hero and {len(cve_markup)} real CVE-ID homepage cards with generated cover assets.")

    intel_path = ROOT / "security-intelligence.html"
    intel_html = intel_path.read_text(encoding="utf-8")
    cards = []

    def cve_excerpt(value, limit=180):
        text_value = re.sub(r"\s+", " ", str(value or "CVE impact and mitigation analysis")).strip()
        if len(text_value) <= limit:
            return text_value
        head = text_value[:limit].strip()
        sentence_end = max(head.rfind(". "), head.rfind("! "), head.rfind("? "))
        if sentence_end >= int(limit * 0.55):
            return head[:sentence_end + 1]
        return (re.sub(r"\s+\S*$", "", head).rstrip(" ,;:—-") or head) + "…"

    for item in intelligence:
        title_raw = str(item.get("title") or "CVE report")
        title = html.escape(title_raw)
        description = html.escape(cve_excerpt(item.get("description")))
        report_id_raw = str(item.get("id") or "SECURITY ANALYSIS")
        report_id = html.escape(report_id_raw)
        severity_raw = str(item.get("severity") or "Analysis")
        cvss_raw = str(item.get("cvss") or "").strip()
        date_raw = str(item.get("date") or "")
        try:
            date_label = datetime.fromisoformat(date_raw.replace("Z", "+00:00")).strftime("%d %b %Y").upper()
        except (ValueError, TypeError):
            date_label = "DATE NOT LISTED"
        date_label = html.escape(date_label)
        url_raw = str(item.get("url") or "")
        if not url_raw.startswith("/") or url_raw.startswith("//"):
            raise SystemExit(f"ERROR: CVE report must use a same-origin canonical article route: {report_id_raw}")
        url = html.escape(url_raw, quote=True)
        image_raw = str(item.get("cover_image") or "")
        image = safe_local_asset(image_raw, f"CVE Explained cover for {report_id_raw}")
        severity_label = html.escape(severity_raw.upper() + (f" · CVSS {cvss_raw}" if cvss_raw else ""))
        footer_label = report_id if re.fullmatch(r"CVE-\d{4}-\d{4,}", report_id_raw, re.IGNORECASE) else "SECURITY ANALYSIS"
        cards.append(
            f'<a class="hl-work-card" href="{url}">'
            f'<div class="hl-work-art"><img src="{image}" alt="" loading="lazy" decoding="async"></div>'
            f'<div class="hl-work-copy">'
            f'<div class="hl-work-meta"><span>{date_label}</span><b>{severity_label}</b></div>'
            f'<h3>{title}</h3><p>{description}</p>'
            f'<div class="hl-work-foot"><span>{footer_label}</span><span>OPEN REPORT ↗</span></div>'
            f'</div></a>'
        )

    grid_placeholder = '<div class="hl-work-grid" id="reports"><!-- HACKLOGS_INTELLIGENCE_CARDS --></div>'
    if grid_placeholder not in intel_html:
        raise SystemExit("ERROR: CVE Explained shared archive-card placeholder is missing")
    intel_html = intel_html.replace(
        grid_placeholder,
        '<div class="hl-work-grid" id="reports">' + "".join(cards) + '</div>',
        1,
    )

    intel_json = json.dumps(intelligence, ensure_ascii=False, separators=(",", ":")).replace("</", "<" + chr(92) + "/")
    intel_html, data_count = re.subn(
        r'(<script\s+id="hacklogs-intelligence-data"\s+type="application/json">)[\s\S]*?(</script>)',
        lambda match: match.group(1) + intel_json + match.group(2),
        intel_html,
        count=1,
        flags=re.I,
    )
    if data_count != 1:
        raise SystemExit("ERROR: CVE Explained embedded report data was not found")
    if len(cards) != len(intelligence):
        raise SystemExit("ERROR: CVE Explained card count does not match the report manifest")
    intel_path.write_text(intel_html, encoding="utf-8")

    # The clean /cve-explained/ route is copied earlier in the build, before
    # this script injects the final card markup and cover URLs. Mirror the fully
    # rendered CVE page into that route after generation so it cannot stay stale.
    clean_intel_path = ROOT / "cve-explained" / "index.html"
    if not clean_intel_path.is_file():
        raise SystemExit("ERROR: Clean /cve-explained/ route was not created before CVE card rendering")
    clean_intel_url = BASE.rstrip("/") + "/cve-explained/"
    clean_intel_html = intel_html

    canonical_pattern = re.compile(
        r'(<link\b(?=[^>]*\brel=["\']canonical["\'])[^>]*\bhref=["\'])[^"\']*(["\'][^>]*>)',
        re.I,
    )
    clean_intel_html, canonical_count = canonical_pattern.subn(
        lambda match: match.group(1) + html.escape(clean_intel_url, quote=True) + match.group(2),
        clean_intel_html,
        count=1,
    )
    if canonical_count != 1:
        raise SystemExit("ERROR: Could not set clean canonical URL on /cve-explained/")

    og_url_pattern = re.compile(
        r'(<meta\b(?=[^>]*\bproperty=["\']og:url["\'])[^>]*\bcontent=["\'])[^"\']*(["\'][^>]*>)',
        re.I,
    )
    clean_intel_html, og_url_count = og_url_pattern.subn(
        lambda match: match.group(1) + html.escape(clean_intel_url, quote=True) + match.group(2),
        clean_intel_html,
        count=1,
    )
    if og_url_count != 1:
        raise SystemExit("ERROR: Could not set clean Open Graph URL on /cve-explained/")

    clean_grid_start = clean_intel_html.find('<div class="hl-work-grid" id="reports">')
    clean_grid_end = clean_intel_html.find('<nav class="hl-archive-pagination"', clean_grid_start)
    if clean_grid_start < 0 or clean_grid_end < 0:
        raise SystemExit("ERROR: Clean /cve-explained/ report grid boundaries are missing")
    clean_grid_markup = clean_intel_html[clean_grid_start:clean_grid_end]
    clean_card_count = clean_grid_markup.count('<a class="hl-work-card" href=')
    if clean_card_count != len(intelligence):
        raise SystemExit(
            f"ERROR: Clean /cve-explained/ page has {clean_card_count} CVE cards; expected {len(intelligence)}"
        )
    embedded_match = re.search(
        r'<script\s+id="hacklogs-intelligence-data"\s+type="application/json">([\s\S]*?)</script>',
        clean_intel_html,
        re.I,
    )
    if not embedded_match:
        raise SystemExit("ERROR: Clean /cve-explained/ page is missing its embedded CVE data")
    try:
        clean_embedded_data = json.loads(embedded_match.group(1))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ERROR: Clean /cve-explained/ embedded CVE data is invalid: {exc}")
    if len(clean_embedded_data) != len(intelligence):
        raise SystemExit("ERROR: Clean /cve-explained/ embedded data count does not match CVE cards")
    clean_intel_path.write_text(clean_intel_html, encoding="utf-8")
    print(f"SUCCESS: Synced {clean_card_count} CVE cards and embedded report data to /cve-explained/.")

    if len({item["cover_image"] for item in archive}) != len(archive):
        raise SystemExit("ERROR: Report cover assets are not unique")
    topics = sorted({item["cover_topic"] for item in archive})
    topic_list = ", ".join(topics)
    print(f"SUCCESS: Generated {len(archive)} unique report covers ({len(resolved_uploads)} original CMS uploads and {len(archive) - len(resolved_uploads)} preserved legacy covers) with separate 1200x630 social previews.")

if __name__ == "__main__":
    main()

