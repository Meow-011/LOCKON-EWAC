"""Tests that a non-ASCII network name survives the scanner.

    python engine/tests/test_ssid_encoding.py
    python -m pytest engine/tests/test_ssid_encoding.py

Why this exists.

A Thai network called `ฟุฟุฟ` appeared in the report as `à¸Ÿà¸¸à¸Ÿà¸¸à¸Ÿ`.

An 802.11 SSID is 32 raw octets with no declared encoding, and in practice
everything non-ASCII is UTF-8. pywifi builds the string one byte at a time
(`pywifi/_wifiutil_win.py`):

    ssid += "%c" % networks[i].dot11Ssid.ucSSID[j]

`"%c" % n` is `chr(n)`, which is Latin-1 decoding. The three octets `E0 B8 9F`
— UTF-8 for `ฟ` — therefore arrive as three separate characters, and every
non-ASCII SSID is mangled: Thai, Chinese, Japanese, Cyrillic, and any Latin
name carrying an accent.

Two reasons that is worse than an ugly table:

  * the SSID is how the report names the network, so the document identifies
    the wrong thing to whoever has to act on it; and
  * it goes into the CSV and the map exports in that state.

The monitor-mode WPS scan (`wps_detect.py`, since removed) read the same
field straight off the beacon with `decode('utf-8')` and got it right,
which is what settles the question of which encoding to assume.

A name that is not UTF-8 (TIS-620, GBK) is kept one character per octet, on
the PyWiFi path and the WLAN API path alike: the WLAN API path decoded it with
`errors="replace"`, and two different Thai names came out as one string of
U+FFFD.

No radio is used: the octets are constructed here and pushed through the same
transformation pywifi performs.
"""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import wlan_api  # noqa: E402
from scanner.wifi import pywifi_ssid  # noqa: E402


def as_pywifi_sees_it(name: str) -> str:
    """Exactly what `"%c" % byte` does to a UTF-8 SSID, byte by byte."""
    return as_pywifi_sees_octets(name.encode("utf-8"))


def as_pywifi_sees_octets(octets: bytes) -> str:
    return "".join("%c" % b for b in octets)


def repair_ssid(ssid: str) -> str:
    """The name the PyWiFi path gives `ssid`, without `pywifi_ssid`'s flag."""
    return pywifi_ssid(ssid)[0]


# ── The premise ─────────────────────────────────────────────────────────────

def test_the_premise_pywifi_mangles_a_thai_name():
    # If this ever stops being true, the repair below is operating on something
    # that no longer needs it, and that should be visible rather than assumed.
    mangled = as_pywifi_sees_it("ฟุฟุฟ")
    assert mangled != "ฟุฟุฟ"
    assert mangled.startswith("à¸"), repr(mangled)
    # And this is the string that was on screen.
    assert "à¸\u009f" in mangled


# ── The repair ──────────────────────────────────────────────────────────────

def test_a_thai_name_is_recovered_exactly():
    assert pywifi_ssid(as_pywifi_sees_it("ฟุฟุฟ")) == ("ฟุฟุฟ", True)


def test_names_in_several_scripts_are_recovered():
    for name in (
        "ฟุฟุฟ",                 # Thai — the one that was reported
        "บ้านคุณแม่",             # Thai with tone marks and a long vowel
        "カフェ",                  # Japanese
        "办公室网络",               # Chinese
        "Сеть",                   # Cyrillic
        "Café Wi-Fi",             # Latin with an accent
        "Büro-Gast",              # German umlaut
        "MAISON—ÉTAGE 3",         # em dash and an accent
        "🛰 Satellite",            # outside the BMP
    ):
        assert repair_ssid(as_pywifi_sees_it(name)) == name, name


def test_an_ascii_name_is_returned_unchanged():
    for name in ("CORP-WIFI", "Guest", "eduroam", "TP-Link_5G", "", "A  B"):
        assert pywifi_ssid(name) == (name, True), repr(name)
    # Spaces at the ends are trimmed, as the scanner always did, and a hidden
    # network's NULs are no name.
    assert pywifi_ssid("  spaced  ") == ("spaced", True)
    assert pywifi_ssid("\x00\x00\x00") == ("", True)


def test_an_ascii_name_is_not_even_re_encoded():
    # The fast path matters: this runs once per access point per scan cycle,
    # and the overwhelming majority of SSIDs are ASCII.
    name = "CORP-WIFI"
    assert repair_ssid(name) is name


# ── What it must not do ─────────────────────────────────────────────────────

def test_octets_that_are_not_utf8_are_left_alone():
    """A guess at another codepage would be inventing a name.

    An SSID in, say, cp874 or Shift-JIS is not UTF-8 underneath, so the decode
    fails. Keeping pywifi's version is honest: it is wrong, but it is the bytes
    that were actually broadcast, and a plausible-looking name conjured from
    the wrong codepage is worse than a visibly odd one.
    """
    thai_cp874 = "".join("%c" % b for b in "ฟุฟ".encode("cp874"))
    assert pywifi_ssid(thai_cp874) == (thai_cp874, False)


def test_a_lone_high_byte_is_left_alone():
    # A single 0xFF is not the start of any UTF-8 sequence.
    assert repair_ssid("ÿ") == "ÿ"
    assert repair_ssid("plainÿ") == "plainÿ"


def test_a_truncated_sequence_is_left_alone():
    # 32 octets is the SSID limit, so a multi-byte character can be cut in half
    # by the radio itself. Half a character is not decodable and must not throw.
    full = as_pywifi_sees_it("ฟุฟุฟ")
    for cut in range(1, len(full)):
        truncated = full[:cut]
        result = repair_ssid(truncated)
        assert isinstance(result, str)
        # Either it decoded cleanly, or the original came back untouched.
        assert result == truncated or result.encode("utf-8") == truncated.encode("latin-1")


def test_a_string_already_above_latin1_is_left_alone():
    """Not everything reaching this function came from pywifi.

    A name that already contains characters above U+00FF cannot have come from
    the byte-by-byte path, and `encode('latin-1')` on it would raise. It is
    returned as it is rather than being put through a transformation that was
    never meant for it.
    """
    for name in ("ฟุฟุฟ", "カフェ", "Сеть"):
        assert repair_ssid(name) == name, name


def test_repairing_twice_changes_nothing():
    # The call site is one place today, but an SSID that has already been
    # repaired must not be mangled by a second pass.
    once = repair_ssid(as_pywifi_sees_it("ฟุฟุฟ"))
    assert repair_ssid(once) == once == "ฟุฟุฟ"


def test_it_never_raises_on_anything_a_radio_could_produce():
    import random
    random.seed(20260929)
    for _ in range(300):
        raw = bytes(random.randrange(256) for _ in range(random.randrange(0, 33)))
        candidate = "".join("%c" % b for b in raw)
        result = repair_ssid(candidate)
        assert isinstance(result, str)


# ── The same octets, the same name, on every path ───────────────────────────
#
# The first adapter is read through PyWiFi or the WLAN API, a second one
# through the WLAN API only. The WLAN API path decoded with errors="replace",
# so two Thai names in TIS-620 came out as one string of U+FFFD and the
# rogue-AP scorer compared them as each other's twins. Made-up names.

TIS_620 = ("ร้านข้าว", "ร้านซ่อม")
GBK = ("花店", "网吧")


def _both_paths(octets):
    """(PyWiFi path, WLAN API path): the name and whether it was UTF-8."""
    row = wlan_api.row_from_bss(bytes(6), octets, 7, 2_437_000, 0x01, b"")
    return pywifi_ssid(as_pywifi_sees_octets(octets)), (row["ssid"], not row["_ssid_not_utf8"])


def test_names_in_another_code_page_stay_apart_on_both_paths():
    for names, codec in ((TIS_620, "tis-620"), (GBK, "gbk")):
        octets = [n.encode(codec) for n in names]
        # What the WLAN API path made of them: one name.
        assert octets[0].decode("utf-8", "replace") == octets[1].decode("utf-8", "replace"), codec
        got = [_both_paths(o) for o in octets]
        for o, (pywifi, api) in zip(octets, got):
            assert pywifi == api == (o.decode("latin-1"), False), (codec, pywifi, api)
        assert got[0][1] != got[1][1], codec


def test_the_same_octets_get_the_same_name_on_both_paths_and_can_be_read_back():
    import random
    random.seed(20261219)
    samples = [n.encode(c) for ns, c in ((TIS_620, "tis-620"), (GBK, "gbk")) for n in ns]
    samples += ["ฟุฟุฟ".encode(), "Café".encode(), "Café".encode("latin-1"), b"", b"\x00\x00",
                b" Office ", b"Caf\xc3\xa9\x00\xff\xfe", b"\xa0Cafe\xb0\xa0", b"\x85x"]
    samples += [bytes(random.randrange(256) for _ in range(random.randrange(0, 33))) for _ in range(500)]
    for octets in samples:
        pywifi, api = _both_paths(octets)
        assert pywifi == api == wlan_api.ssid_name(octets), (octets, pywifi, api)
        # Lossless: the octets before the first NUL, trimmed, are the name's.
        name, utf8 = api
        kept = octets.split(b"\x00", 1)[0]
        expected = kept.decode("utf-8").strip().encode("utf-8") if utf8 else kept.strip()
        assert name.encode("utf-8" if utf8 else "latin-1") == expected, (octets, name)


def test_only_ascii_whitespace_is_trimmed_from_a_name_that_is_not_utf8():
    """Octets 0x85 and 0xA0 are spaces to `str.strip()`, and letters or halves
    of letters in the code pages such names are written in: GBK B0 A0 is one
    character. Trimmed as text, "Cafe" and that character lost its last octet."""
    assert wlan_api.ssid_name(b"Cafe\xb0\xa0") == ("Cafe\xb0\xa0", False)
    assert wlan_api.ssid_name(b"Cafe\xb0\xa0") != wlan_api.ssid_name(b"Cafe\xb0")
    assert wlan_api.ssid_name(b"\x85x ") == ("\x85x", False)
    assert pywifi_ssid(as_pywifi_sees_octets(b" Cafe\xb0\xa0\t")) == ("Cafe\xb0\xa0", False)
    # A UTF-8 name is trimmed of Unicode spaces, as it always was.
    assert wlan_api.ssid_name("\u3000Office\u00a0".encode("utf-8")) == ("Office", True)


def test_a_name_ends_at_its_first_nul_before_it_is_decoded():
    """What follows the NUL is padding. Decoded first, an octet there that is
    not UTF-8 made the whole name one character per octet: "CafÃ©"."""
    octets = b"Caf\xc3\xa9\x00\xff\xfe"
    assert wlan_api.ssid_name(octets) == ("Café", True)
    assert pywifi_ssid(as_pywifi_sees_octets(octets)) == ("Café", True)


class _Profile:
    def __init__(self, bssid, ssid):
        self.bssid, self.ssid, self.signal, self.freq = bssid, ssid, -60, 2437000
        self.akm, self.auth = [4], 0


def _scanned(profiles, rows, guid=None):
    """`get_results()` of a scanner whose PyWiFi and WLAN API are scripted."""
    from scanner import wifi
    s = object.__new__(wifi.WiFiScanner)
    s.tracker, s.last_error, s.running = wifi.ApTracker(), None, True
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    s._heard_at, s.stale_skipped = {}, 0
    s.iface = types.SimpleNamespace(scan_results=lambda: profiles, name=lambda: "Wi-Fi",
                                    _raw_obj={"guid": guid} if guid else None)
    saved = wifi.wlan_api.scan_networks, wifi.netsh_wlan.scan_networks
    wifi.wlan_api.scan_networks = lambda guid=None: rows
    wifi.netsh_wlan.scan_networks = lambda: {}
    try:
        return {r["bssid"]: r for r in s.get_results()}
    finally:
        wifi.wlan_api.scan_networks, wifi.netsh_wlan.scan_networks = saved


def test_the_scanner_marks_a_name_that_is_not_utf8_on_both_paths():
    """The mark is what keeps the name apart in the rogue-AP scorer. It is
    underscored, so the survey does not publish it."""
    thai = TIS_620[0].encode("tis-620")
    a, b = "00:00:5E:00:53:01", "00:00:5E:00:53:02"
    pywifi = _scanned([_Profile(a + ":", as_pywifi_sees_octets(thai)), _Profile(b + ":", "Office")], {})
    rows = {a: wlan_api.row_from_bss(bytes.fromhex("00005E005301"), thai, 7, 2_437_000, 0x01, b"", rssi=-60),
            b: wlan_api.row_from_bss(bytes.fromhex("00005E005302"), b"Office", 7, 2_437_000, 0x01, b"", rssi=-60)}
    api = _scanned([], rows, guid="{00000000-0000-0000-0000-000000000001}")
    for out in (pywifi, api):
        assert out[a]["ssid"] == thai.decode("latin-1") and out[a]["_ssid_not_utf8"] is True, out
        assert out[b]["ssid"] == "Office" and "_ssid_not_utf8" not in out[b], out


def test_the_scanner_publishes_the_octets_of_a_name_that_is_not_utf8_on_both_paths():
    """A join names the network by them (`wlan_join.ssid_octets`): the listed
    name, encoded, is another network. Not underscored, so the survey sends
    them; a UTF-8 name has none, so its record is as it was."""
    a, b, c = "00:00:5E:00:53:01", "00:00:5E:00:53:02", "00:00:5E:00:53:03"
    thai, gbk = TIS_620[1].encode("tis-620"), GBK[0].encode("gbk")
    pywifi = _scanned([_Profile(a + ":", as_pywifi_sees_octets(thai)),
                       _Profile(b + ":", as_pywifi_sees_octets(gbk)),
                       _Profile(c + ":", as_pywifi_sees_octets("ร้านข้าว".encode("utf-8")))], {})
    rows = {a: wlan_api.row_from_bss(bytes.fromhex("00005E005301"), thai, 7, 2_437_000, 0x01, b"", rssi=-60),
            b: wlan_api.row_from_bss(bytes.fromhex("00005E005302"), gbk, 7, 2_437_000, 0x01, b"", rssi=-60),
            c: wlan_api.row_from_bss(bytes.fromhex("00005E005303"), "ร้านข้าว".encode("utf-8"), 7,
                                     2_437_000, 0x01, b"", rssi=-60)}
    api = _scanned([], rows, guid="{00000000-0000-0000-0000-000000000001}")
    for out in (pywifi, api):
        published = {bssid: {k: v for k, v in ap.items() if not k.startswith("_")} for bssid, ap in out.items()}
        assert published[a]["ssid_hex"] == thai.hex().upper(), published
        assert published[b]["ssid_hex"] == gbk.hex().upper(), published
        assert "ssid_hex" not in published[c] and published[c]["ssid"] == "ร้านข้าว", published
    assert wlan_api.ssid_hex(b" \xb7\xb4 \x00tail") == "20B7B420", "the octets on the air, up to the first NUL"
    assert wlan_api.ssid_hex("Office".encode("utf-8")) is None and wlan_api.ssid_hex(b"") is None


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name)
            print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name)
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
