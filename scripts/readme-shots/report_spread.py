"""Three pages of an exported report side by side, for the README.

    python scripts/readme-shots/report_spread.py report.pdf img/for-readme/report.png [3 5 7]

Pages are counted from 1. The defaults are the executive summary, the survey
map and the findings of a single-survey report.
"""
import sys

import pymupdf
from PIL import Image

PAGE_W, GAP, BG = 480, 40, (13, 17, 23)


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    src, out = sys.argv[1], sys.argv[2]
    numbers = [int(n) for n in sys.argv[3:]] or [3, 5, 7]
    doc = pymupdf.open(src)
    pages = []
    for n in numbers:
        pm = doc[n - 1].get_pixmap(dpi=200)
        im = Image.frombytes("RGB", (pm.width, pm.height), pm.samples)
        pages.append(im.resize((PAGE_W, round(im.height * PAGE_W / im.width)), Image.LANCZOS))
    height = max(p.height for p in pages)
    sheet = Image.new("RGB", (len(pages) * PAGE_W + (len(pages) + 1) * GAP, height + 2 * GAP), BG)
    for k, p in enumerate(pages):
        sheet.paste(p, (GAP + k * (PAGE_W + GAP), GAP))
    sheet.save(out, optimize=True)
    print(f"{out}: {sheet.width}x{sheet.height}")


if __name__ == "__main__":
    main()
