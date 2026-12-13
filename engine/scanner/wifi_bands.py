"""LOCKON EWAC — which Wi-Fi bands the adapter can tune, as far as Windows says.

Why this exists.

The coverage section prints access points per band, and across every survey so
far the 6 GHz count has been zero. Zero is two different statements: "no 6 GHz
networks along this route", and "this adapter cannot hear 6 GHz at all". The
report said to read the count alongside the capability probe, and the probe
said nothing about bands.

What Windows offers, read-only:

  * `netsh wlan show drivers` on Windows 11 lists the driver's supported bands
    with their frequency ranges ("6 GHz [ 5955 MHz - 7115 MHz]"). That is the
    driver's own statement, per band, and the only source here that can say
    "6 GHz supported". The frequency ranges are parsed rather than the label
    before them, which is localized.
  * The same output's "Radio types supported" (802.11a/b/g/n/ac/ax/be), also on
    Windows 10. The PHY names say less than they seem to: 802.11b/g exist only
    on 2.4 GHz and 802.11a/ac only on 5 GHz, so those bands can be inferred;
    802.11n works on either. 6 GHz needs 802.11ax or later, so an adapter that
    lists neither ax nor be cannot tune it. But 802.11ax does not mean 6 GHz:
    most Wi-Fi 6 adapters are not 6E. So from PHY names alone 6 GHz is either
    "not supported" (no ax/be) or "unknown" -- never "supported".
  * The WLAN API's `WlanGetInterfaceCapability` returns the same PHY list and
    no bands, so it would add nothing the PHY names above do not.

Each band is reported as supported / not_supported / unknown, with the source
of that answer. Unknown is an answer: it is what the report prints when Windows
did not say.
"""
import re

BANDS = ("2.4 GHz", "5 GHz", "6 GHz")

#: Each band's span in MHz, for classifying a driver's frequency range.
_SPANS = {"2.4 GHz": (2400, 2500), "5 GHz": (5150, 5925), "6 GHz": (5925, 7125)}

_RANGE_RE = re.compile(r"\b(\d{4,5})\s*MHz\s*-\s*(\d{4,5})\s*MHz", re.IGNORECASE)
#: Longer names first, so "802.11ac" is not read as "802.11a". 802.11w (frame
#: protection) and the like are not PHYs and are not matched.
_PHY_RE = re.compile(r"\b802\.11(be|ax|ac|a|b|g|n)\b", re.IGNORECASE)

SOURCE_BAND_LIST = "driver band list (netsh wlan show drivers)"
SOURCE_RADIO_TYPES = "driver radio types (netsh wlan show drivers)"


def split_adapters(text: str) -> list:
    """`netsh wlan show drivers` output as one block of lines per adapter.

    Each adapter starts at an unindented "Interface name: ..." line (whatever
    the label says in this Windows's language) and runs to the next. A block
    with no indented field is not an adapter -- it is a message such as "The
    Wireless AutoConfig Service is not running" -- and is dropped.
    """
    blocks, current = [], None
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        if not line[:1].isspace():
            current = {"header": line.strip(), "lines": []}
            blocks.append(current)
        elif current is not None:
            current["lines"].append(line)
    return [b for b in blocks if any(":" in l for l in b["lines"])]


def _values(block) -> list:
    """Every `label : value` value in a block, the header's included."""
    out = []
    for line in [block["header"], *block["lines"]]:
        if ":" in line:
            out.append(line.split(":", 1)[1].strip())
    return out


def parse_adapter(block) -> dict:
    """Bands and PHY names stated in one adapter's block."""
    phys, ranges = set(), []
    for line in block["lines"]:
        ranges.extend((int(lo), int(hi)) for lo, hi in _RANGE_RE.findall(line))
        phys.update(m.lower() for m in _PHY_RE.findall(line))
    header = block["header"]
    return {
        "name": header.split(":", 1)[1].strip() if ":" in header else header,
        "values": _values(block),
        "phys": phys,
        "ranges": ranges,
    }


def _overlaps(lo, hi, band):
    b_lo, b_hi = _SPANS[band]
    return lo < b_hi and hi > b_lo


def band_support(adapter: dict) -> dict:
    """Per band: {"state", "source"[, "note"]} for one parsed adapter."""
    ranges, phys = adapter.get("ranges") or [], adapter.get("phys") or set()
    if ranges:
        return {band: {"state": "supported" if any(_overlaps(lo, hi, band) for lo, hi in ranges)
                       else "not_supported",
                       "source": SOURCE_BAND_LIST}
                for band in BANDS}

    out = {}
    if not phys:
        for band in BANDS:
            out[band] = {"state": "unknown", "source": "none",
                         "note": "The driver stated neither its bands nor its radio types."}
        return out
    out["2.4 GHz"] = ({"state": "supported", "source": SOURCE_RADIO_TYPES}
                      if phys & {"b", "g"} else
                      {"state": "unknown", "source": SOURCE_RADIO_TYPES,
                       "note": "No 2.4 GHz-only radio type (802.11b/g) is listed."})
    out["5 GHz"] = ({"state": "supported", "source": SOURCE_RADIO_TYPES}
                    if phys & {"a", "ac"} else
                    {"state": "unknown", "source": SOURCE_RADIO_TYPES,
                     "note": "No 5 GHz-only radio type (802.11a/ac) is listed."})
    if phys & {"ax", "be"}:
        out["6 GHz"] = {"state": "unknown", "source": SOURCE_RADIO_TYPES,
                        "note": ("802.11ax/be is listed, but that does not mean 6 GHz: most "
                                 "Wi-Fi 6 adapters cannot tune it, and this Windows did not "
                                 "list the driver's bands.")}
    else:
        out["6 GHz"] = {"state": "not_supported", "source": SOURCE_RADIO_TYPES,
                        "note": "6 GHz needs 802.11ax (Wi-Fi 6E) or later; none is listed."}
    return out


def describe(text, adapter_name=None) -> dict:
    """The capability probe's `wifi_bands` from `netsh wlan show drivers` output.

    `adapter_name` is the adapter the survey runs on (PyWiFi's name, which is
    the driver description). With several adapters and none named, a band is
    stated only where every adapter agrees; otherwise it is unknown, because
    which of them a survey used is not known here.
    """
    if text is None:
        return {"adapter": adapter_name, "source": "none",
                "error": "netsh wlan show drivers could not be run",
                "bands": {b: {"state": "unknown", "source": "none"} for b in BANDS}}
    adapters = [parse_adapter(b) for b in split_adapters(text)]
    if not adapters:
        return {"adapter": adapter_name, "source": "none",
                "error": "no wireless adapter was listed",
                "bands": {b: {"state": "unknown", "source": "none"} for b in BANDS}}

    chosen = None
    if adapter_name:
        wanted = adapter_name.strip().lower()
        chosen = next((a for a in adapters
                       if wanted in (v.lower() for v in a["values"])), None)
    if chosen is None and len(adapters) == 1:
        chosen = adapters[0]

    if chosen is not None:
        bands = band_support(chosen)
        return {"adapter": adapter_name or chosen["name"],
                "source": _source_of(bands), "bands": bands}

    each = [band_support(a) for a in adapters]
    bands = {}
    for band in BANDS:
        states = {e[band]["state"] for e in each}
        if len(states) == 1:
            bands[band] = dict(each[0][band])
        else:
            bands[band] = {"state": "unknown", "source": "none",
                           "note": "The adapters on this machine differ, and none was selected."}
    return {"adapter": None, "source": _source_of(bands), "bands": bands,
            "adapter_count": len(adapters)}


def _source_of(bands):
    sources = {b["source"] for b in bands.values()}
    return SOURCE_BAND_LIST if SOURCE_BAND_LIST in sources else (
        SOURCE_RADIO_TYPES if SOURCE_RADIO_TYPES in sources else "none")
