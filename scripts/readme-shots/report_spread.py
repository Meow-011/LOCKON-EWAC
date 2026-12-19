"""Three pages of an exported report side by side, for the README.

    python scripts/readme-shots/report_spread.py report.pdf img/for-readme/report.png [3 5 7]

Pages are counted from 1. The defaults are the executive summary, the survey
map and the findings of a single-survey report.

Before it renders anything, check-text.mjs reads the text of those pages, and
nothing is rendered if it finds a joined Wi-Fi network's name, this computer's
name, the user's name or one of this machine's addresses. Text drawn inside a
picture, such as the survey map, is not text to it: look at the image.
"""
import subprocess
import sys
from pathlib import Path

import pymupdf
from PIL import Image

PAGE_W, GAP, BG = 480, 40, (13, 17, 23)
CHECK = Path(__file__).resolve().parent / "check-text.mjs"


def check_text(text: str) -> None:
    """Stop, with nothing rendered, unless check-text.mjs finds nothing private in `text`."""
    try:
        done = subprocess.run(["node", str(CHECK)], input=text.encode("utf-8"), capture_output=True)
    except OSError as e:
        sys.exit(f"Nothing was rendered: node, which checks the pages, did not run ({e}).")
    if done.returncode == 1:
        sys.exit(f"Nothing was rendered: {done.stdout.decode('utf-8', 'replace').strip()} on those pages.")
    if done.returncode != 0:
        sys.exit("Nothing was rendered: the pages could not be checked. "
                 + done.stderr.decode("utf-8", "replace").strip())


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    src, out = sys.argv[1], sys.argv[2]
    numbers = [int(n) for n in sys.argv[3:]] or [3, 5, 7]
    doc = pymupdf.open(src)
    check_text("\n".join(doc[n - 1].get_text() for n in numbers))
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
