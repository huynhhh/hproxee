"""Draws the logo and writes every icon size. Run after changing the design: needs Pillow."""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "assets"


def logo(size, tile=True):
    n = 1024
    im = Image.new("RGBA", (n, n))
    d = ImageDraw.Draw(im)
    if tile:
        d.rounded_rectangle((32, 32, n - 32, n - 32), 210, fill=(29, 78, 216))
    white, light = (255, 255, 255), (147, 197, 253)
    # One path in, two ways out: the rules decide.
    d.line((190, 512, 512, 512), fill=white, width=84)
    d.line((512, 512, 760, 300), fill=white, width=84)
    d.line((512, 512, 760, 724), fill=light, width=84)
    for x, y, r, c in ((190, 512, 74, white), (512, 512, 104, white), (790, 276, 92, white), (790, 748, 92, light)):
        d.ellipse((x - r, y - r, x + r, y + r), fill=c)
    d.ellipse((462, 462, 562, 562), fill=(29, 78, 216))
    return im.resize((size, size), Image.LANCZOS)


OUT.mkdir(exist_ok=True)
logo(256).save(OUT / "hproxee.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 256)])
logo(300).save(OUT / "store-listing-300.png")
msix = OUT / "msix"
msix.mkdir(exist_ok=True)
for name, base in (("StoreLogo", 50), ("Square44x44Logo", 44), ("Square150x150Logo", 150)):
    for scale in (100, 200):
        size = base * scale // 100
        if base == 150:  # Tiles want empty space around the logo.
            im = Image.new("RGBA", (size, size))
            inner = size * 2 // 3
            im.paste(logo(inner), ((size - inner) // 2,) * 2)
        else:
            im = logo(size)
        im.save(msix / f"{name}.scale-{scale}.png")
for size in (16, 24, 32, 48, 256):
    for form in ("", "_altform-unplated"):
        logo(size).save(msix / f"Square44x44Logo.targetsize-{size}{form}.png")
