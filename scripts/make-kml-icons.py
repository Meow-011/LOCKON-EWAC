#!/usr/bin/env python3
"""Draw the placemark icons the KMZ export carries.

    python scripts/make-kml-icons.py

Why this exists, rather than the hrefs that were here before.

The KML export pointed its `IconStyle` hrefs at Google's map-shape images, which
made the document depend on a third party at the moment a client opened it. The
fix is to carry the artwork inside the KMZ -- and the artwork then has to be
something this project is entitled to put inside a file it hands to a client.
Google's map files are not that. These are drawn here instead, so the licence
question has no answer to look up.

What is drawn: the four mark shapes the app's maps use (`src/lib/apMarks.ts`),
each filled and hollow. Shape is the kind of the worst finding -- diamond a
possible rogue, triangle an open network, square WPS, circle anything else --
and hollow is the second candidate of a mirror-ambiguous position, as on the
app's maps. The KMZ used to draw every access point as a circle and the second
candidate as a diamond, which on the app's maps means "possible rogue".

All are drawn white, because KML's `<IconStyle><color>` multiplies: a white
source takes the severity colour exactly, and anything tinted would shift it.
The dark edge stays dark under any colour, which keeps a pale mark visible on
a pale satellite image.

Deterministic on purpose. Re-running this must produce the same bytes, or every
rebuild shows the binary files as changed; so there is no antialiasing seeded
from anything, and the supersampling factor is fixed.
"""
import os
from PIL import Image, ImageDraw

OUT = os.path.join('src', 'assets', 'kml')
SIZE = 64
# Drawn at 8x and reduced, which is how the edges get smooth without a
# library-dependent antialiasing mode.
SCALE = 8
BIG = SIZE * SCALE
WHITE = (255, 255, 255, 255)
EDGE = (0, 0, 0, 170)

os.makedirs(OUT, exist_ok=True)


def save(img, name):
    img = img.resize((SIZE, SIZE), Image.LANCZOS)
    path = os.path.join(OUT, name)
    # optimize=True and a fixed compress_level keep the output byte-stable.
    img.save(path, 'PNG', optimize=True, compress_level=9)
    print(f"  {path}  {os.path.getsize(path)} bytes")


def outline(shape):
    """The shape's corners, or None for the circle. Inset so a stroke is not clipped."""
    m = SCALE * 7
    if shape == 'triangle':
        return [(BIG // 2, m), (BIG - m, BIG - m - SCALE * 4), (m, BIG - m - SCALE * 4)]
    if shape == 'square':
        s = SCALE * 11
        return [(s, s), (BIG - s, s), (BIG - s, BIG - s), (s, BIG - s)]
    if shape == 'diamond':
        return [(BIG // 2, m), (BIG - m, BIG // 2), (BIG // 2, BIG - m), (m, BIG // 2)]
    return None


def closed(pts):
    """The outline drawn once round and on to the second corner.

    A polyline's `joint` rounds the corners between segments but not the one
    where it starts and ends, which left a notch at the first corner.
    """
    return pts + [pts[0], pts[1]]


def draw(shape, hollow):
    img = Image.new('RGBA', (BIG, BIG), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pts = outline(shape)
    pad = SCALE * 9
    box = [pad, pad, BIG - pad, BIG - pad]
    if hollow:
        # A thick white stroke between two thin dark ones: reads as an outline
        # in the mark's colour on any background.
        if pts is None:
            d.ellipse(box, outline=EDGE, width=SCALE * 9)
            inner = [pad + SCALE * 2, pad + SCALE * 2, BIG - pad - SCALE * 2, BIG - pad - SCALE * 2]
            d.ellipse(inner, outline=WHITE, width=SCALE * 5)
        else:
            d.line(closed(pts), fill=EDGE, width=SCALE * 9, joint='curve')
            d.line(closed(pts), fill=WHITE, width=SCALE * 5, joint='curve')
    else:
        if pts is None:
            d.ellipse(box, fill=WHITE, outline=EDGE, width=SCALE * 3)
        else:
            d.polygon(pts, fill=WHITE)
            # `outline` on a polygon is one pixel wide whatever the scale, so the
            # edge is drawn as lines to get a stroke that survives the reduction.
            d.line(closed(pts), fill=EDGE, width=SCALE * 3, joint='curve')
    return img


def group():
    """A dashed ring: access points heard from one spot and placed nowhere.

    The app's maps draw these as a dashed circle (`unresolvedGroups.ts`). It
    stands for several radios, so it takes none of their shapes.
    """
    img = Image.new('RGBA', (BIG, BIG), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = SCALE * 6
    box = [pad, pad, BIG - pad, BIG - pad]
    # A faint fill so the ring reads as an area, not a gap in the map.
    d.ellipse(box, fill=(255, 255, 255, 60))
    dashes = 12
    for i in range(dashes):
        start = i * 360 / dashes
        d.arc(box, start, start + 360 / dashes * 0.6, fill=EDGE, width=SCALE * 9)
        d.arc([b + (SCALE * 2 if j < 2 else -SCALE * 2) for j, b in enumerate(box)], start, start + 360 / dashes * 0.6, fill=WHITE, width=SCALE * 5)
    return img


for shape in ('circle', 'triangle', 'square', 'diamond'):
    save(draw(shape, False), f'mark-{shape}.png')
    save(draw(shape, True), f'mark-{shape}-hollow.png')
save(group(), 'mark-group.png')

print('[kml-icons] done - commit these, and `npm run check:kmz` resolves them')
