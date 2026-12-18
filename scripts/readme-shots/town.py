"""Port Kestrel: a made-up harbour town for LOCKON's README screenshots.

    python scripts/readme-shots/town.py

Writes, into .readme-shots/ at the top of the repository (ignored by git):
  tiles/{z}/{x}/{y}.mvt  the town as raw vector tiles, for serve-town-tiles.mjs,
                         and tiles/ocean.mvt for everywhere else
  basemap.pmtiles        the same tiles (z10-15) as an offline archive, the app's
                         fallback when the tiles above are not being served
  preview_scenario.py    the simulator's origin, route and access points
  plan.png               a flat drawing of the plan, to check it before the app

The tiles follow the Protomaps schema, which is what CARTO's dark-matter and
positron styles read, so the app draws the town in its own map styles.

The town sits in the open North Pacific, far from any land, so no real place is
under it. Geometry is built in metres east/north of ORIGIN with the same flat
conversion the engine's simulator uses, so the route lies on the drawn roads.
The access points and their names are made up.
"""
import gzip
import math
import random
from pathlib import Path

import mapbox_vector_tile
import numpy as np
import shapely
from shapely import affinity
from shapely.geometry import LineString, Point, Polygon, box
from shapely.ops import unary_union

from pmtiles.tile import Compression, TileType, zxy_to_tileid
from pmtiles.writer import Writer

HERE = Path(__file__).resolve().parents[2] / ".readme-shots"
HERE.mkdir(exist_ok=True)
ORIGIN = (19.8421, -141.2367)          # open ocean, ~1,600 km east of Hawaii
M_PER_DEG_LAT = 110540.0
M_PER_DEG_LON = 111320.0 * math.cos(math.radians(ORIGIN[0]))
R = 6378137.0
EXT = 4200                              # half-size of the drawn area, metres
rng = random.Random(7)


# --- Shape of the land -------------------------------------------------------
def coast(x):
    return -430 + 45 * math.sin(x / 230) + 170 * math.exp(-((x - 650) / 240) ** 2)


def harbour_y(x):
    return coast(x) + 85


def river_x(y):
    return -200 + 70 * math.sin(y / 300)


XS = list(range(-EXT, EXT + 1, 10))
above_coast = Polygon([(x, coast(x)) for x in XS] + [(EXT, EXT), (-EXT, EXT)])
_blob = Polygon([(100 + r * math.cos(t), 700 + r * math.sin(t)) for t, r in (
    (t, 2300 + 250 * math.sin(3 * t + 1) + 150 * math.sin(5 * t + 2) + 90 * math.sin(9 * t))
    for t in (i * 2 * math.pi / 720 for i in range(720)))])
land = _blob.intersection(above_coast)
sea = box(-EXT, -EXT, EXT, EXT).difference(land)
river_line = LineString([(river_x(y), y) for y in range(-560, EXT + 1, 10)]).intersection(
    land.buffer(-260).union(box(-600, -700, 200, 0)))
river = river_line.buffer(24, cap_style="flat")
park = box(536, 366, 754, 574)
pond = affinity.scale(Point(690, 500).buffer(1), 38, 22)
INLAND = land.buffer(-40).union(box(-EXT, -EXT, EXT, 0).intersection(land.buffer(400)).difference(sea.buffer(30)))
above_harbour = Polygon([(x, harbour_y(x)) for x in XS] + [(EXT, EXT), (-EXT, EXT)])

# --- Features: (layer, local geometry, properties, min zoom) -----------------
features = []


def add(layer, geom, props, minz=10):
    features.append((layer, geom, props, minz))


def named(name, **props):
    if name:
        props["name"] = name
        props["name:en"] = name
    return props


add("earth", land, {"kind": "earth"})
add("water", sea, {"kind": "ocean"})
add("water", river, {"kind": "river"})
add("water", river_line, named("Wren River", kind="river"), 13)
add("water", Point(560, -560), named("Kestrel Bay", kind="sea"), 12)
add("water", pond, named("Lantern Pond", kind="lake"), 14)
add("water", Point(690, 500), named("Lantern Pond", kind="lake"), 15)

roads = []          # (LineString, props, minz, half-width for building clearance)


def road(line, kind, detail, name=None, minz=12, half=8):
    line = line.intersection(INLAND)
    if line.is_empty:
        return
    roads.append((line, named(name, kind=kind, kind_detail=detail, min_zoom=minz), minz, half))


harbour = LineString([(x, harbour_y(x)) for x in XS])
road(harbour, "major_road", "primary", "Harbour Road", 10, 13)
station_ave = LineString([(420, harbour_y(420))] + [(420, y) for y in range(-200, EXT + 1, 50)])
road(station_ave, "major_road", "secondary", "Station Avenue", 11, 12)
road(LineString([(-EXT, 250), (EXT, 250)]), "major_road", "secondary", "Market Street", 11, 12)
road(LineString([(-1400, 980), (1600, 980)]), "major_road", "tertiary", "Ridge Road", 12, 11)
road(LineString([(-EXT, 1090), (EXT, 1090)]), "rail", "rail", None, 11, 8)

river_clear = river_line.buffer(40, cap_style="flat")
east = (box(-400, -900, 1260, 980).intersection(above_harbour)).difference(river_clear)
east = max(getattr(east, "geoms", [east]), key=lambda g: g.area)
west = (box(-1250, -900, -100, 980).intersection(above_harbour)).difference(river_clear)
west = max(getattr(west, "geoms", [west]), key=lambda g: g.area)
park_clear = box(531, 361, 759, 579)

EW_NAMES = {-190: "Pier Lane", -80: "Dock Street", 30: "Quay Street", 140: "Rope Walk", 360: "Chapel Street", 470: "Orchard Row",
            580: "Mill Lane", 690: "Bell Street", 800: "Kiln Street", 890: "Hill Street"}
NS_NAMES = {-40: "River Walk", 80: "Tannery Lane", 200: "Weaver Street", 310: "Cooper Street",
            530: "Garden Row", 640: "Lantern Way", 760: "Elm Street", 880: "Foundry Road",
            1000: "Mast Street", 1120: "Sail Lane"}
for y, name in EW_NAMES.items():
    line = LineString([(-500, y), (1300, y)]).intersection(east).difference(park_clear)
    road(line, "minor_road", "residential", name, 13)
for x, name in NS_NAMES.items():
    line = LineString([(x, -900), (x, 1000)]).intersection(east).difference(park_clear)
    road(line, "minor_road", "residential", name, 13)

OLD_EW = {-250: "Net Lane", -140: "Salt Street", -30: "Anchor Lane", 80: "Cobble Row",
          190: "Lamp Street", 360: "Glass Lane", 470: "Copper Street", 580: "Abbey Lane",
          690: "Well Street", 800: "Gate Street", 900: "Tower Lane"}
OLD_NS = {-1180: "Pilgrim Way", -1060: "Friar Lane", -940: "Candle Street",
          -820: "Old Market Lane", -700: "Wool Street", -580: "Bakers Row", -460: "Ferry Lane",
          -340: "Bridge Lane"}
pivot = (-700, 300)
for y, name in OLD_EW.items():
    line = affinity.rotate(LineString([(-1700, y), (300, y)]), 12, origin=pivot)
    road(line.intersection(west), "minor_road", "residential", name, 13)
for x, name in OLD_NS.items():
    line = affinity.rotate(LineString([(x, -900), (x, 1200)]), 12, origin=pivot)
    road(line.intersection(west), "minor_road", "residential", name, 13)

road(LineString([(x, harbour_y(x) + 120) for x in range(430, 881, 10)]).intersection(east),
     "minor_road", "residential", "Bay Crescent", 13)

# Paths in the park, and a riverside walk on the west bank.
loop = LineString(affinity.scale(Point(645, 470).buffer(1, quad_segs=24), 92, 82).exterior.coords)
road(loop, "path", "footway", None, 14, 3)
road(LineString([(536, 366), (600, 420), (690, 470), (754, 574)]), "path", "footway", None, 14, 3)
road(LineString([(river_x(y) - 45, y) for y in range(-330, 960, 10)]), "path", "footway",
     "Towpath", 14, 3)

# Bridges: where a road crosses the river, that piece is a bridge.
split = []
for line, props, minz, half in roads:
    if props["kind"] in ("path",) or not line.intersects(river):
        split.append((line, props, minz, half))
        continue
    span = river.buffer(6)
    on = line.intersection(span)
    off = line.difference(span)
    split.append((off, props, minz, half))
    split.append((on, {**props, "is_bridge": True}, minz, half))
roads = split
for line, props, minz, half in roads:
    add("roads", line, props, minz)

# --- Land use ------------------------------------------------------------------
add("landuse", park, named("Lantern Park", kind="park"), 13)
woods = land.buffer(-90).difference(box(-1350, -900, 1350, 1180)).difference(river.buffer(30))
add("landuse", woods, {"kind": "forest"}, 10)
school = box(1006, 476, 1114, 574)
add("landuse", school, {"kind": "school"}, 13)
hospital = box(886, 36, 994, 134)
add("landuse", hospital, {"kind": "hospital"}, 13)
beach = Polygon([(x, coast(x)) for x in range(460, 841, 10)]
                + [(x, coast(x) + 22) for x in range(840, 459, -10)])
add("landuse", beach, {"kind": "beach"}, 13)
piers = [box(596, coast(604) - 130, 612, coast(604) + 4), box(716, coast(724) - 150, 732, coast(724) + 4),
         box(556, coast(604) - 128, 732, coast(604) - 116)]
for p in piers:
    add("landuse", p, {"kind": "pedestrian"}, 13)

# --- Buildings -------------------------------------------------------------------
clear = unary_union([line.buffer(half, cap_style="flat") for line, _p, _z, half in roads
                     if not line.is_empty]
                    + [river.buffer(10), park.buffer(4), beach, sea.buffer(18)])
blocks = unary_union([east, west]).difference(clear)
blocks = [b for b in getattr(blocks, "geoms", [blocks]) if b.area > 500]


def strip_lots(minx, maxx, y0, y1):
    out, x = [], minx
    while x < maxx - 6:
        w = rng.uniform(11, 24)
        if rng.random() > 0.08:
            out.append(box(x, y0, min(x + w, maxx), y1))
        x += w + rng.choice([0, 0, 1.2, 2.5, 4])
    return out


def fill_block(block):
    mrr = block.minimum_rotated_rectangle
    c = list(mrr.exterior.coords)
    edges = [(c[i], c[i + 1]) for i in range(4)]
    (x1, y1), (x2, y2) = max(edges, key=lambda e: math.dist(*e))
    ang = math.degrees(math.atan2(y2 - y1, x2 - x1))
    o = block.centroid
    b = affinity.rotate(block, -ang, origin=o)
    inset = b.buffer(-2.5, join_style="mitre")
    if inset.is_empty:
        return []
    minx, miny, maxx, maxy = inset.bounds
    depth = rng.uniform(12, 18)
    lots = []
    if maxy - miny < 2 * depth + 6:
        lots += strip_lots(minx, maxx, miny, maxy)
    else:
        lots += strip_lots(minx, maxx, miny, miny + depth)
        lots += strip_lots(minx, maxx, maxy - depth, maxy)
        if maxx - minx >= 2 * depth + 6:
            for x0, x1 in ((minx, minx + depth), (maxx - depth, maxx)):
                y = miny + depth + 1.5
                while y < maxy - depth - 8:
                    h = rng.uniform(11, 22)
                    if rng.random() > 0.08:
                        lots.append(box(x0, y, x1, min(y + h, maxy - depth - 1.5)))
                    y += h + rng.choice([0, 1.2, 2.5])
        if maxx - minx > 2 * depth + 34 and maxy - miny > 2 * depth + 34 and rng.random() < 0.55:
            cx, cy = (minx + maxx) / 2, (miny + maxy) / 2
            lots.append(box(cx - rng.uniform(10, 18), cy - rng.uniform(7, 12),
                            cx + rng.uniform(10, 18), cy + rng.uniform(7, 12)))
    out = []
    for r in lots:
        part = r.intersection(inset)
        if part.area > 45 and part.area / r.area > 0.55:
            out.append(affinity.rotate(part, ang, origin=o))
    return out


buildings = []
for block in blocks:
    if block.intersects(school) or block.intersects(hospital):
        continue
    buildings += fill_block(block)
buildings += [box(1020, 520, 1100, 560), box(1020, 490, 1050, 515),            # school
              Polygon([(900, 50), (980, 50), (980, 120), (955, 120), (955, 75), (900, 75)]),  # clinic
              box(385, 1105, 455, 1130)]                                         # station
for b in buildings:
    add("buildings", b, {"kind": "building", "height": round(rng.uniform(6, 18), 1)}, 13)

for name, (x, y) in {"OLD TOWN": (-760, 430), "HARBOURSIDE": (60, -190),
                     "MILL QUARTER": (980, 760)}.items():
    add("places", Point(x, y), named(name.title(), kind="neighbourhood", kind_detail="suburb", min_zoom=13), 12)
add("pois", Point(645, 520), named("Lantern Park", kind="park"), 15)
add("places", Point(260, 760), named("Port Kestrel", kind="locality", kind_detail="town", min_zoom=8), 10)


# --- Tiles -------------------------------------------------------------------------
def to_lonlat(arr):
    lon = ORIGIN[1] + arr[:, 0] / M_PER_DEG_LON
    lat = ORIGIN[0] + arr[:, 1] / M_PER_DEG_LAT
    return lon, lat


def to_merc(arr):
    lon, lat = to_lonlat(arr)
    x = np.radians(lon) * R
    y = R * np.log(np.tan(np.pi / 4 + np.radians(lat) / 2))
    return np.column_stack([x, y])


merc = [(layer, shapely.transform(g, to_merc), p, z) for layer, g, p, z in features if not g.is_empty]
tree = shapely.STRtree([g for _l, g, _p, _z in merc])
LAYER_ORDER = ["earth", "water", "landuse", "roads", "buildings", "pois", "places"]
WORLD = 2 * math.pi * R


def tile_range(z):
    n = 2 ** z
    size = WORLD / n
    (x0, y0), (x1, y1) = to_merc(np.array([[-3300, -2400], [3500, 3600]]))
    tx0 = int((x0 + WORLD / 2) // size)
    tx1 = int((x1 + WORLD / 2) // size)
    ty0 = int((WORLD / 2 - y1) // size)
    ty1 = int((WORLD / 2 - y0) // size)
    return range(tx0, tx1 + 1), range(ty0, ty1 + 1), size


tiles = {}
RAW = HERE / "tiles"
for z in range(10, 16):
    txs, tys, size = tile_range(z)
    for tx in txs:
        for ty in tys:
            minx = -WORLD / 2 + tx * size
            maxy = WORLD / 2 - ty * size
            bounds = (minx, maxy - size, minx + size, maxy)
            pad = size * 64 / 4096
            clip = box(bounds[0] - pad, bounds[1] - pad, bounds[2] + pad, bounds[3] + pad)
            layers = {k: [] for k in LAYER_ORDER}
            for i in tree.query(clip):
                layer, g, p, mz = merc[i]
                if z < mz:
                    continue
                part = g.intersection(clip)
                if part.is_empty:
                    continue
                if part.geom_type in ("Polygon", "MultiPolygon") and z < 14:
                    part = part.simplify(size / 4096 * 0.5)
                layers[layer].append({"geometry": part, "properties": p})
            payload = [{"name": k, "features": v} for k, v in layers.items() if v]
            if not payload:
                continue
            data = mapbox_vector_tile.encode(payload, default_options={
                "quantize_bounds": bounds, "extents": 4096})
            tiles[zxy_to_tileid(z, tx, ty)] = gzip.compress(data, mtime=0)  # same bytes every run
            (RAW / str(z) / str(tx)).mkdir(parents=True, exist_ok=True)
            (RAW / str(z) / str(tx) / f"{ty}.mvt").write_bytes(data)

(RAW / "ocean.mvt").write_bytes(mapbox_vector_tile.encode(
    [{"name": "water", "features": [{"geometry": box(-80, -80, 4176, 4176), "properties": {"kind": "ocean"}}]}],
    default_options={"extents": 4096}))

(lo0, la0), (lo1, la1) = [(float(a), float(b)) for a, b in zip(*to_lonlat(np.array([[-EXT, -EXT], [EXT, EXT]])))]
with open(HERE / "basemap.pmtiles", "wb") as f:
    w = Writer(f)
    for tid in sorted(tiles):
        w.write_tile(tid, tiles[tid])
    clon, clat = to_lonlat(np.array([[300.0, 200.0]]))
    w.finalize({
        "tile_type": TileType.MVT, "tile_compression": Compression.GZIP,
        "min_lon_e7": int(lo0 * 1e7), "min_lat_e7": int(la0 * 1e7),
        "max_lon_e7": int(lo1 * 1e7), "max_lat_e7": int(la1 * 1e7),
        "center_zoom": 15, "center_lon_e7": int(float(clon[0]) * 1e7),
        "center_lat_e7": int(float(clat[0]) * 1e7),
    }, {"name": "Port Kestrel (fictional)", "description": "Made-up town for LOCKON screenshots",
        "vector_layers": [{"id": k, "fields": {}} for k in LAYER_ORDER]})

# --- The survey: a route along the roads, and the access points ------------------
route = [(x, round(harbour_y(x), 1)) for x in range(-460, 421, 20)]
route += [(420, 250), (80, 250), (80, 580), (880, 580), (880, 140)]


def hy(x, dy):
    return (x, round(harbour_y(x) + dy, 1))


APS = [
    # bssid, ssid, encryption, MHz, vendor, (east, north), note
    ("50:C7:BF:4A:21:07", "HARBOUR-CAFE", "OPEN", 2437, "Tp-Link Technologies Co.,Ltd.", hy(-420, 45), "cafe, open"),
    ("00:E0:FC:5E:48:21", "HOME-4821", "WPA2", 2412, "Huawei Technologies Co.,Ltd", hy(-300, 62), "home"),
    ("00:14:6C:72:19:C4", "RIVERSIDE-INN", "WPA2", 5180, "Netgear", hy(-110, 50), "guest house"),
    ("24:A4:3C:0F:33:90", "MARINA-FREE", "OPEN", 2462, "Ubiquiti Networks Inc.", hy(60, -45), "marina, open"),
    ("00:14:6C:72:3A:11", "PIER-OFFICE", "WPA", 2452, "Netgear", hy(180, 55), "WPA1 office"),
    ("50:C7:BF:4A:90:5E", "BOATHOUSE_5G", "WPA2", 5240, "Tp-Link Technologies Co.,Ltd.", hy(300, -50), "neighbour"),
    ("00:1B:D4:7C:10:01", "KESTREL-CORP", "WPA2", 2437, "Cisco Systems, Inc", (470, -120), "corporate 2.4 GHz"),
    ("00:1B:D4:7C:10:02", "KESTREL-CORP", "WPA3", 5180, "Cisco Systems, Inc", (476, -112), "corporate 5 GHz"),
    ("00:1B:D4:7C:10:03", "KESTREL-GUEST", "OPEN", 2412, "Cisco Systems, Inc", (466, -126), "guest, open"),
    ("00:1B:D4:7C:20:01", "KESTREL-CORP", "WPA2", 2462, "Cisco Systems, Inc", (482, 62), "corporate 2.4 GHz"),
    ("00:1B:D4:7C:20:02", "KESTREL-CORP", "WPA3", 5200, "Cisco Systems, Inc", (488, 68), "corporate 5 GHz"),
    ("00:1B:78:31:5D:07", "PRINT-ROOM", "WEP", 2462, "Hewlett Packard", (362, 104), "WEP printer"),
    ("DA:7E:11:C0:FF:EE", "KESTREL-CORP", "OPEN", 2437, "Randomized (Local)", (340, -10), "planted rogue"),
    ("00:13:49:22:81:6B", "BAKERY", "WPA2", 2437, "Zyxel Communications Corporation", (300, 296), "shop"),
    ("00:1B:D4:7C:30:04", "", "WPA2", 5220, "Cisco Systems, Inc", (180, 204), "hidden"),
    ("44:19:B6:2E:71:40", "CCTV-NVR", "WPA2", 2422, "Hangzhou Hikvision Digital Technology Co.,Ltd.", (124, 300), "camera NVR"),
    ("00:0B:86:91:4C:20", "LIBRARY-PUBLIC", "OPEN", 2437, "Aruba Networks", (30, 420), "library, open"),
    ("50:C7:BF:4A:C5:12", "Mill_St_5G", "WPA2", 5745, "Tp-Link Technologies Co.,Ltd.", (130, 486), "home"),
    ("00:0B:86:91:60:01", "SCHOOL-STAFF", "WPA2", 2437, "Aruba Networks", (250, 628), "school 2.4 GHz"),
    ("00:0B:86:91:60:02", "SCHOOL-STAFF", "WPA3", 5260, "Aruba Networks", (256, 636), "school 5 GHz"),
    ("00:E0:FC:5E:11:77", "HOME-1177", "WPA2", 2412, "Huawei Technologies Co.,Ltd", (450, 530), "home"),
    ("00:14:6C:72:88:0D", "PARK-KIOSK", "WPA", 2437, "Netgear", (650, 530), "WPA1 kiosk"),
    ("00:1B:78:31:7A:5C", "DIRECT-5C-Printer", "WPA2", 2462, "Hewlett Packard", (820, 632), "printer"),
    ("00:1B:D4:7C:40:01", "CLINIC-STAFF", "WPA2", 5180, "Cisco Systems, Inc", (940, 100), "clinic"),
    ("00:14:6C:72:33:60", "HOME-3360", "WPA2", 2437, "Netgear", (832, 300), "home"),
    ("24:A4:3C:0F:51:A2", "TAXI-DEPOT", "WPA2", 2437, "Ubiquiti Networks Inc.", (936, 224), "depot"),
]

with open(HERE / "preview_scenario.py", "w", encoding="utf-8") as f:
    f.write('"""Port Kestrel, a made-up town for README screenshots. Generated by town.py."""\n')
    f.write(f"ORIGIN = {ORIGIN!r}\n")
    f.write(f"ROUTE = {route!r}\n")
    f.write("APS = [\n")
    for b, s, e, mhz, v, (x, y), note in APS:
        f.write(f"    ({b!r}, {s!r}, {e!r}, {mhz}, {v!r}, {float(x)}, {float(y)}, {note!r}),\n")
    f.write("]\n")

length = sum(math.dist(a, b) for a, b in zip(route, route[1:]))

# --- A flat drawing of the plan, to look at before starting the app -------------
from PIL import Image, ImageDraw  # noqa: E402

S, X0, Y0, W, H = 0.25, -2700, -1900, 5600, 5000
img = Image.new("RGB", (int(W * S), int(H * S)), (20, 40, 70))
d = ImageDraw.Draw(img)


def px(x, y):
    return ((x - X0) * S, (Y0 + H - y) * S)


def poly(g, fill):
    for p in getattr(g, "geoms", [g]):
        if p.geom_type == "Polygon":
            d.polygon([px(*c) for c in p.exterior.coords], fill=fill)


def line(g, fill, width):
    for p in getattr(g, "geoms", [g]):
        if p.geom_type == "LineString" and len(p.coords) > 1:
            d.line([px(*c) for c in p.coords], fill=fill, width=width)


poly(land, (30, 30, 30)); poly(river, (20, 40, 70)); poly(park, (30, 70, 40)); poly(pond, (20, 40, 70))
poly(beach, (90, 80, 50))
for b in buildings:
    poly(b, (70, 70, 75))
for l, p, _z, _h in roads:
    line(l, (150, 150, 150) if p["kind"] != "path" else (90, 110, 90), 4 if p["kind"] == "major_road" else 2)
line(LineString(route), (80, 170, 255), 3)
for *_, (x, y), _n in APS:
    cx, cy = px(x, y)
    d.ellipse([cx - 4, cy - 4, cx + 4, cy + 4], fill=(230, 80, 80))
img.save(HERE / "plan.png")
print(f"tiles {len(tiles)}, buildings {len(buildings)}, route {length:.0f} m "
      f"({length / 8.3 / 60:.1f} min at 30 km/h), aps {len(APS)}")
