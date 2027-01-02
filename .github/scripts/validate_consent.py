from pathlib import Path
import re
import sys

ROOT = Path(".")
errors = []
checked = 0
unified_css_path = ROOT / "assets/hacklogs.css"
if not unified_css_path.is_file():
    errors.append("assets/hacklogs.css: unified stylesheet is missing")

for page in sorted(ROOT.rglob("*.html")):
    if any(part in {"admin", "partials", ".git"} for part in page.parts):
        continue
    if page.name.endswith("-preview.html") or re.fullmatch(r"google[0-9a-f]+\.html", page.name, re.I):
        continue
    html = page.read_text(encoding="utf-8")
    if re.search(r'<meta\b[^>]*\bhttp-equiv=["\']refresh["\']', html, re.I):
        continue
    checked += 1
    if not re.search(r'src=["\']/assets/hacklogs-consent\.js(?:\?[^"\']*)?["\']', html, re.I):
        errors.append(f"{page}: consent manager script missing")
    if "googletagmanager.com/gtag/js" in html:
        errors.append(f"{page}: direct Google tag still present")
    scripts = re.findall(r"<script\b[^>]*>[\s\S]*?</script>", html, re.I)
    if any("bauval.org" in script for script in scripts):
        errors.append(f"{page}: direct ad-provider script still present")

home = (ROOT / "index.html").read_text(encoding="utf-8")
if re.search(r"OUR RESEARCH DOMAINS|THE HACKLOGS STANDARD", home, re.I):
    errors.append("index.html: retired homepage sections remain")
if re.search(r'id=["\']archive-ad["\']', home, re.I):
    errors.append("index.html: retired archive ad container remains")

consent = (ROOT / "assets/hacklogs-consent.js").read_text(encoding="utf-8")
consent_css = (ROOT / "assets/hacklogs.css").read_text(encoding="utf-8")
chrome_css = (ROOT / "assets/hacklogs.css").read_text(encoding="utf-8")
ads = (ROOT / "assets/hacklogs-ads.js").read_text(encoding="utf-8")
motion = (ROOT / "assets/hacklogs-motion.js").read_text(encoding="utf-8")
motion_css = (ROOT / "assets/hacklogs.css").read_text(encoding="utf-8")
for needle in (
    "Reject optional", "Accept all", "Cookie settings",
    "analytics_storage", "ad_user_data", "ad_personalization",
    "function ensureFooterSettingsLink", "function ensureAdSlot",
):
    if needle not in consent:
        errors.append(f"hacklogs-consent.js: missing expected feature {needle!r}")
if "https://bauval.org/22/" not in ads or "setConsent" not in ads:
    errors.append("hacklogs-ads.js: consent-gated provider loader missing")
for selector in (".hl-consent-banner", ".hl-consent-dialog", ".hl-consent-switch"):
    if selector not in consent_css:
        errors.append(f"hacklogs.css: missing required UI selector {selector}")
if ".site-footer .footer-cookie-settings" not in chrome_css:
    errors.append("hacklogs.css: footer cookie settings must use the canonical shared footer stylesheet")
if "window.HackLogsAds?.setConsent?.(!!(consent && consent.ads))" not in consent:
    errors.append("hacklogs-consent.js: delayed advertising loader must re-check the latest consent")
if "function configureAnalyticsIfAllowed" not in consent or "gaScriptLoaded" not in consent:
    errors.append("hacklogs-consent.js: delayed analytics loading must re-check the latest consent")
if "initNativeReveals" not in motion:
    errors.append("hacklogs-motion.js: native scroll reveal fallback missing")
if (
    motion_css.count("@keyframes hl-field-notes-loop") != 1
    or "animation:hl-field-notes-loop 32s linear infinite!important" not in motion_css
    or "animation-duration:60s!important" not in motion_css
    or "animation-iteration-count:infinite!important" not in motion_css
    or "hl-shared-ticker-loop" in motion_css
):
    errors.append("homepage CSS: canonical continuous ticker animation missing")

if errors:
    print("\n".join("ERROR: " + e for e in errors))
    sys.exit(1)

print(f"PASS: consent coverage checked on {checked} public HTML pages.")
print("PASS: no direct GA or ad-provider scripts remain in public HTML.")
print("PASS: consent UI styles, independent preferences, delayed-load revocation guards, ad gating and motion fallbacks are present.")
