#!/usr/bin/env python3
"""Draws the app icon (resources/icon.png, 256x256) from the Bulldozer artwork.

The artwork is the Android fork's launcher foreground (the orange bulldozer on
its grey shield, transparent), kept at resources/icon-foreground.png, on the
same dark navy (#0F1220) as Android. Needs Pillow: pip install pillow.
"""
from pathlib import Path
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parent.parent
foreground = Image.open(root / "resources" / "icon-foreground.png").convert("RGBA")

size = 256
icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))
tile = Image.new("RGBA", (size, size), (0, 0, 0, 0))
ImageDraw.Draw(tile).rounded_rectangle([0, 0, size - 1, size - 1], radius=51, fill=(15, 18, 32, 255))
icon.alpha_composite(tile)

# The foreground's artwork spans ~55% of its canvas; scale so it spans ~80% of
# the icon, as in the Android launcher icon.
scaled = foreground.resize((372, 372), Image.LANCZOS)
icon.alpha_composite(scaled, (-58, -58))

icon.save(root / "resources" / "icon.png")
print("resources/icon.png written")
