#!/usr/bin/env python3
"""Render the FELIX-764 square Telegram logo without external SVG delegates."""
from PIL import Image, ImageDraw, ImageFilter, ImageFont
import math

SIZE = 1024
image = Image.new("RGB", (SIZE, SIZE), "#060708")
draw = ImageDraw.Draw(image)
draw.rounded_rectangle((24, 24, 1000, 1000), 238, fill="#0d0f12", outline="#2b2d33", width=16)
cx, cy = 512, 453
for radius, color, width in ((286, "#292d34", 28), (210, "#3a3e46", 16), (132, "#b81435", 18)):
    draw.ellipse((cx-radius, cy-radius, cx+radius, cy+radius), outline=color, width=width)
for angle in range(0, 360, 10):
    if angle % 20 == 0:
        a = math.radians(angle)
        p1 = (cx + int(196*math.cos(a)), cy + int(196*math.sin(a)))
        p2 = (cx + int(218*math.cos(a)), cy + int(218*math.sin(a)))
        draw.line((p1, p2), fill="#777c86", width=8)
for x1, y1, x2, y2 in ((512,138,512,179),(512,727,512,768),(197,453,238,453),(786,453,827,453)):
    draw.line((x1,y1,x2,y2), fill="#747984", width=18)
glow = Image.new("RGBA", image.size, (0,0,0,0))
gd = ImageDraw.Draw(glow)
gd.pieslice((237,178,787,728), 318, 360, fill=(242,24,61,185))
blurred = glow.filter(ImageFilter.GaussianBlur(18))
image = Image.alpha_composite(image.convert("RGBA"), blurred)
image = Image.alpha_composite(image, glow)
draw = ImageDraw.Draw(image)
draw.line((512,453,690,291), fill="#ff5a75", width=18)
draw.ellipse((475,416,549,490), fill="#f5f6f8", outline="#f2183d", width=15)
for x, y, radius in ((408,380,15),(635,528,12),(454,615,10)):
    draw.ellipse((x-radius,y-radius,x+radius,y+radius), fill="#f2183d")
font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
font = ImageFont.truetype(font_path, 86)
parts = (("FELIX", "#f5f6f8"), ("-", "#777c86"), ("764", "#f2183d"))
widths = [draw.textlength(text, font=font) for text, _ in parts]
x = (SIZE - sum(widths) - 34) / 2
for index, ((text, color), width) in enumerate(zip(parts, widths)):
    draw.text((x, 812), text, font=font, fill=color)
    x += width + (17 if index < 2 else 0)
image.convert("RGB").save("felix-764-logo.png", "PNG", optimize=True)
