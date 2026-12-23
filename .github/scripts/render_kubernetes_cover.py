#!/usr/bin/env python3
"""Render the original 1200x630 Kubernetes redirect-trust article cover."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "images" / "uploads" / "kubernetes-control-plane-token-leak.jpg"
OUTPUT.parent.mkdir(parents=True, exist_ok=True)

W, H = 1200, 630
BG_TOP = (8, 15, 19)
BG_BOTTOM = (13, 27, 31)
PANEL = (16, 31, 38)
PANEL_ALT = (18, 39, 43)
INK = (237, 245, 245)
MUTED = (151, 174, 180)
LIME = (200, 255, 98)
MINT = (143, 227, 192)
AMBER = (255, 174, 111)
RED = (255, 117, 95)
LINE = (48, 73, 78)

image = Image.new("RGB", (W, H), BG_TOP)
pixels = image.load()
for y in range(H):
    t = y / max(1, H - 1)
    color = tuple(int(BG_TOP[i] * (1 - t) + BG_BOTTOM[i] * t) for i in range(3))
    for x in range(W):
        pixels[x, y] = color

draw = ImageDraw.Draw(image, "RGB")

font_candidates = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
]
def font(size: int, bold: bool = False):
    preferred = font_candidates[1 if bold else 0]
    try:
        return ImageFont.truetype(preferred, size)
    except OSError:
        try:
            return ImageFont.truetype(font_candidates[2], size)
        except OSError:
            return ImageFont.load_default()

def label(x, y, text, size=13, color=MUTED, bold=False):
    draw.text((x, y), text, font=font(size, bold), fill=color)

def panel(box, fill=PANEL, outline=LINE, radius=16, width=2):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)

def arrow(points, color=LIME, width=4):
    draw.line(points, fill=color, width=width, joint="curve")
    x1, y1 = points[-2]
    x2, y2 = points[-1]
    if x2 >= x1:
        head = [(x2, y2), (x2 - 12, y2 - 7), (x2 - 12, y2 + 7)]
    else:
        head = [(x2, y2), (x2 + 12, y2 - 7), (x2 + 12, y2 + 7)]
    draw.polygon(head, fill=color)

# Quiet technical grid and corner traces.
for x in range(32, W, 32):
    draw.line((x, 0, x, H), fill=(15, 29, 33), width=1)
for y in range(32, H, 32):
    draw.line((0, y, W, y), fill=(15, 29, 33), width=1)
draw.rectangle((0, 0, W, 8), fill=LIME)
draw.line((60, 88, 1140, 88), fill=LINE, width=2)

# Brand and article headline.
panel((60, 28, 102, 70), fill=(19, 36, 39), outline=LIME, radius=10, width=2)
label(72, 35, "H", 25, LIME, True)
label(118, 30, "HACKLOGS", 18, INK, True)
label(119, 54, "BUG BOUNTY FIELD DESK", 9, MUTED, True)
label(60, 111, "KUBERNETES", 44, INK, True)
label(60, 160, "REDIRECT TRUST GAP", 44, LIME, True)
label(63, 218, "WHEN METADATA LOOKUPS EXPOSE A CONTROL-PLANE IDENTITY", 15, MUTED, True)
panel((965, 112, 1140, 165), fill=(28, 35, 29), outline=(89, 120, 60), radius=10, width=2)
label(987, 126, "CVE-2026-126533", 15, LIME, True)

# Four-stage flow cards.
y0, y1 = 315, 494
cards = [
    (60, 245, PANEL, LINE),
    (345, 255, PANEL_ALT, (67, 112, 92)),
    (650, 205, (39, 28, 27), (129, 72, 59)),
    (900, 240, PANEL, (135, 77, 58)),
]
for x, width, fill, outline in cards:
    panel((x, y0, x + width, y1), fill=fill, outline=outline, radius=15, width=2)

# Stage 1: untrusted object metadata.
label(80, 335, "01  /  INPUT", 11, LIME, True)
label(80, 367, "OWNER REFERENCE", 18, INK, True)
panel((80, 405, 270, 455), fill=(10, 21, 25), outline=LINE, radius=8, width=1)
label(95, 414, "metadata.ownerReferences", 11, MINT, True)
label(95, 434, "name  →  path segment", 11, MUTED)

# Stage 2: privileged metadata client.
label(365, 335, "02  /  LOOKUP", 11, MINT, True)
label(365, 367, "METADATA CLIENT", 18, INK, True)
panel((365, 405, 580, 455), fill=(9, 23, 26), outline=(62, 112, 91), radius=8, width=1)
label(380, 414, "kube-controller-manager", 11, MINT, True)
label(380, 434, "generic-garbage-collector", 10, MUTED)

# Stage 3: redirect boundary.
label(670, 335, "03  /  RESPONSE", 11, AMBER, True)
label(670, 367, "HTTP REDIRECT", 17, INK, True)
panel((674, 405, 820, 455), fill=(55, 29, 27), outline=RED, radius=8, width=2)
label(709, 408, "302", 31, RED, True)
label(742, 437, "FOUND", 9, AMBER, True)

# Stage 4: untrusted destination and credential boundary.
label(920, 335, "04  /  DESTINATION", 11, RED, True)
label(920, 367, "UNTRUSTED ENDPOINT", 16, INK, True)
panel((920, 405, 1118, 455), fill=(29, 22, 22), outline=RED, radius=8, width=1)
label(936, 414, "Authorization:", 11, AMBER, True)
label(936, 434, "Bearer token boundary", 10, MUTED)

# Flow arrows and a visual warning at the redirect hop.
arrow([(305, 405), (337, 405)], LIME, 4)
arrow([(605, 405), (642, 405)], MINT, 4)
arrow([(860, 405), (892, 405)], RED, 4)

# Identity strip.
panel((60, 523, 1140, 587), fill=(12, 23, 28), outline=LINE, radius=12, width=1)
label(82, 541, "PRIVILEGED IDENTITY", 11, MUTED, True)
label(267, 538, "system:serviceaccount:kube-system:generic-garbage-collector", 15, INK, True)
draw.ellipse((1047, 545, 1063, 561), fill=RED)
draw.line((1055, 532, 1055, 539), fill=RED, width=3)
label(1080, 541, "LEAK", 12, RED, True)
label(62, 601, "CLOUD SECURITY  •  RESEARCH NOTE  •  RECON / VALIDATE / DISCLOSE", 10, MUTED, True)

image.save(OUTPUT, format="JPEG", quality=91, optimize=True, progressive=True, subsampling=0)
print(f"Rendered topic-specific cover: {OUTPUT} ({OUTPUT.stat().st_size} bytes)")
