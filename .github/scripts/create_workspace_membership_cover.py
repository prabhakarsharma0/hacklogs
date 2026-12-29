#!/usr/bin/env python3
"""Generate the original HackLogs workspace-membership research cover."""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 1200, 630


def load_font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    candidates = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        ]
    )
    for candidate in candidates:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size=size)
    return ImageFont.load_default()


def draw_background() -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), (7, 13, 11))
    pixels = image.load()
    for y in range(HEIGHT):
        for x in range(WIDTH):
            lift = int(5 * (x / WIDTH) + 3 * (y / HEIGHT))
            pixels[x, y] = (7 + lift // 3, 13 + lift // 2, 11 + lift // 2)
    return image


def draw_cover(output: Path) -> None:
    image = draw_background()
    draw = ImageDraw.Draw(image, "RGBA")

    lime = (197, 255, 84, 255)
    lime_dim = (94, 135, 61, 255)
    amber = (241, 181, 62, 255)
    white = (231, 238, 232, 255)
    muted = (139, 158, 146, 255)
    panel = (16, 29, 24, 255)
    panel_soft = (22, 39, 31, 255)

    for x in range(32, WIDTH, 48):
        draw.line((x, 100, x, HEIGHT - 54), fill=(125, 163, 111, 20), width=1)
    for y in range(100, HEIGHT - 54, 48):
        draw.line((32, y, WIDTH - 32, y), fill=(125, 163, 111, 20), width=1)
    draw.rectangle((28, 28, WIDTH - 28, HEIGHT - 28), outline=(91, 130, 75, 100), width=2)
    draw.line((28, 92, WIDTH - 28, 92), fill=(91, 130, 75, 65), width=2)

    mono_bold = load_font(17, True)
    small = load_font(14, False)
    title = load_font(48, True)
    subtitle = load_font(19, False)

    draw.text((64, 52), "HACKLOGS  /  ACCESS CONTROL RESEARCH", font=mono_bold, fill=lime)
    draw.text((66, 165), "MEMBER", font=title, fill=white)
    draw.text((66, 220), "REMOVED.", font=title, fill=white)
    draw.text((66, 296), "SESSION STILL", font=title, fill=lime)
    draw.text((66, 351), "VALID?", font=title, fill=lime)
    draw.rounded_rectangle((68, 432, 470, 436), radius=2, fill=lime_dim)
    draw.text((68, 458), "Test role changes, stale tokens", font=subtitle, fill=muted)
    draw.text((68, 488), "and workspace revocation boundaries.", font=subtitle, fill=muted)

    x1, y1, x2, y2 = 590, 142, 818, 360
    draw.rounded_rectangle((x1 + 8, y1 + 10, x2 + 8, y2 + 10), radius=20, fill=(0, 0, 0, 65))
    draw.rounded_rectangle((x1, y1, x2, y2), radius=20, fill=panel, outline=lime, width=3)
    draw.rounded_rectangle((x1 + 16, y1 + 16, x2 - 16, y1 + 48), radius=7, fill=(35, 57, 31, 255))
    draw.ellipse((x1 + 29, y1 + 28, x1 + 39, y1 + 38), fill=lime)
    draw.text((x1 + 50, y1 + 22), "MEMBER / ACTIVE", font=small, fill=lime)
    draw.ellipse((x1 + 50, y1 + 78, x1 + 112, y1 + 140), fill=(188, 211, 194, 255))
    draw.rounded_rectangle((x1 + 34, y1 + 145, x1 + 128, y1 + 194), radius=23, fill=(74, 110, 79, 255))
    draw.rounded_rectangle((x1 + 148, y1 + 96, x2 - 24, y1 + 110), radius=7, fill=(105, 130, 113, 255))
    draw.rounded_rectangle((x1 + 148, y1 + 124, x2 - 45, y1 + 136), radius=6, fill=(69, 93, 77, 255))
    draw.rounded_rectangle((x1 + 18, y2 - 42, x2 - 18, y2 - 16), radius=6, fill=(47, 82, 31, 255))
    draw.text((x1 + 114, y2 - 39), "EDITOR ROLE", font=small, fill=(222, 255, 181, 255), anchor="mm")

    draw.text((858, 190), "REVOKE", font=small, fill=lime, anchor="mm")
    draw.line((831, 246, 890, 246), fill=lime, width=4)
    draw.polygon(((890, 246), (876, 236), (876, 256)), fill=lime)

    rx1, ry1, rx2, ry2 = 902, 142, 1137, 360
    draw.rounded_rectangle((rx1 + 7, ry1 + 10, rx2 + 7, ry2 + 10), radius=20, fill=(0, 0, 0, 65))
    draw.rounded_rectangle((rx1, ry1, rx2, ry2), radius=20, fill=panel, outline=(103, 121, 111, 255), width=2)
    draw.rounded_rectangle((rx1 + 16, ry1 + 16, rx2 - 16, ry1 + 48), radius=7, fill=(37, 46, 41, 255))
    draw.ellipse((rx1 + 29, ry1 + 28, rx1 + 39, ry1 + 38), fill=amber)
    draw.text((rx1 + 50, ry1 + 22), "MEMBER / REMOVED", font=small, fill=muted)
    draw.ellipse((rx1 + 78, ry1 + 79, rx1 + 136, ry1 + 137), fill=(91, 104, 96, 255))
    draw.rounded_rectangle((rx1 + 59, ry1 + 143, rx1 + 155, ry1 + 193), radius=22, fill=(57, 69, 61, 255))
    draw.line((rx1 + 90, ry1 + 91, rx1 + 124, ry1 + 125), fill=amber, width=5)
    draw.line((rx1 + 124, ry1 + 91, rx1 + 90, ry1 + 125), fill=amber, width=5)
    draw.rounded_rectangle((rx1 + 18, ry2 - 42, rx2 - 18, ry2 - 16), radius=6, fill=(45, 54, 48, 255))
    draw.text((rx1 + 117, ry2 - 39), "ACCESS REMOVED", font=small, fill=white, anchor="mm")

    draw.text((858, 405), "OLD CREDENTIAL", font=small, fill=amber, anchor="mm")
    for start in range(678, 1080, 24):
        draw.line((start, 430, start + 13, 430), fill=amber, width=3)
    draw.ellipse((838, 410, 878, 450), outline=amber, width=3)
    draw.ellipse((850, 422, 866, 438), outline=amber, width=3)
    draw.line((877, 430, 898, 430), fill=amber, width=3)
    draw.line((891, 430, 891, 440), fill=amber, width=3)
    draw.rounded_rectangle((1046, 456, 1122, 518), radius=7, fill=panel_soft, outline=lime, width=2)
    draw.line((1060, 476, 1108, 476), fill=lime, width=3)
    draw.line((1060, 488, 1100, 488), fill=lime, width=3)
    draw.line((1060, 500, 1090, 500), fill=lime, width=3)

    draw.text((600, 570), "IDENTITY   /   MEMBERSHIP   /   AUTHORIZATION", font=mono_bold, fill=muted, anchor="mm")

    output.parent.mkdir(parents=True, exist_ok=True)
    image.save(output, format="PNG", optimize=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("images/uploads/workspace-membership-revocation-cover.png"))
    args = parser.parse_args()
    draw_cover(args.output)
    with Image.open(args.output) as check:
        if check.size != (WIDTH, HEIGHT):
            raise SystemExit(f"Bad cover dimensions: {check.size}")
    print(f"Generated workspace membership cover: {args.output} ({WIDTH}x{HEIGHT})")


if __name__ == "__main__":
    main()
