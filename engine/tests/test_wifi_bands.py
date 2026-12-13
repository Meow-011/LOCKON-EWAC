"""The adapter's bands are reported as Windows states them, and no further.

    python engine/tests/test_wifi_bands.py
    python -m pytest engine/tests/test_wifi_bands.py

Needs no adapter: `netsh wlan show drivers` output is given as text.

Why this exists.

Every survey so far counted zero access points on 6 GHz, and the report printed
"0 on 6 GHz" with nothing beside it. Zero means one thing if the adapter can
tune 6 GHz and another if it cannot. The capability probe now says which, per
band, with its source -- and must never claim 6 GHz from 802.11ax alone, since
most Wi-Fi 6 adapters are not 6E.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import capability  # noqa: E402
from scanner import wifi_bands  # noqa: E402

#: A Wi-Fi 7 adapter on Windows 11: bands listed, 6 GHz among them.
WIFI7_WIN11 = """
Interface name: Wi-Fi

    Driver                    : Example Wi-Fi 7 Adapter
    Vendor                    : Example Corporation
    Type                      : Native Wi-Fi Driver
    Radio types supported     : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax 802.11be
    FIPS 140 mode supported   : Yes
    802.11w Management Frame Protection supported : Yes
    Hosted network supported  : No
    Authentication and cipher supported in infrastructure mode:
                                Open             None
                                WPA2-Personal    CCMP
                                WPA3-Personal    GCMP-256
    Number of supported bands : 3
                                2.4 GHz [ 2412 MHz - 2472 MHz]
                                5 GHz [ 5180 MHz - 5885 MHz]
                                6 GHz [ 5955 MHz - 7115 MHz]
    Wireless Display Supported: Yes (Graphics Driver: Yes, Wi-Fi Driver: Yes)
"""

#: A Wi-Fi 6 (not 6E) adapter on Windows 11: bands listed, no 6 GHz.
WIFI6_WIN11 = """
Interface name: Wi-Fi

    Driver                    : Example Wi-Fi 6 Adapter
    Radio types supported     : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
    Number of supported bands : 2
                                2.4 GHz [ 2412 MHz - 2472 MHz]
                                5 GHz [ 5180 MHz - 5825 MHz]
"""

#: The same Wi-Fi 6 adapter on a Windows that does not list bands.
WIFI6_NO_BANDS = """
Interface name: Wi-Fi

    Driver                    : Example Wi-Fi 6 Adapter
    Radio types supported     : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
    802.11w Management Frame Protection supported : Yes
"""

#: An old 2.4 GHz-only 802.11n dongle, no band list.
N_ONLY = """
Interface name: Wi-Fi 2

    Driver                    : Example USB N150
    Radio types supported     : 802.11b 802.11g 802.11n
"""

#: Labels in another language; the PHY names and frequency ranges are not.
LOCALIZED = """
Schnittstellenname: WLAN

    Treiber                   : Example Wi-Fi 6E Adapter
    Unterstützte Funktypen    : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
    Anzahl unterstützter Bänder : 3
                                2,4 GHz [ 2412 MHz - 2472 MHz]
                                5 GHz [ 5180 MHz - 5885 MHz]
                                6 GHz [ 5955 MHz - 7115 MHz]
"""


def _state(result, band):
    return result["bands"][band]["state"]


def test_a_wifi7_adapter_with_a_band_list_supports_6ghz_on_the_drivers_word():
    r = wifi_bands.describe(WIFI7_WIN11)
    assert [_state(r, b) for b in wifi_bands.BANDS] == ["supported"] * 3
    assert r["bands"]["6 GHz"]["source"] == wifi_bands.SOURCE_BAND_LIST
    assert r["source"] == wifi_bands.SOURCE_BAND_LIST


def test_a_wifi6_adapter_whose_band_list_has_no_6ghz_does_not_support_it():
    r = wifi_bands.describe(WIFI6_WIN11)
    assert _state(r, "6 GHz") == "not_supported"
    assert _state(r, "2.4 GHz") == "supported" and _state(r, "5 GHz") == "supported"


def test_80211ax_alone_never_claims_6ghz():
    r = wifi_bands.describe(WIFI6_NO_BANDS)
    assert _state(r, "6 GHz") == "unknown"
    assert "does not mean 6 GHz" in r["bands"]["6 GHz"]["note"]
    # b/g are 2.4 GHz-only and a/ac 5 GHz-only, so those two can be inferred.
    assert _state(r, "2.4 GHz") == "supported" and _state(r, "5 GHz") == "supported"
    assert r["source"] == wifi_bands.SOURCE_RADIO_TYPES


def test_an_adapter_without_80211ax_cannot_tune_6ghz():
    r = wifi_bands.describe(N_ONLY)
    assert _state(r, "6 GHz") == "not_supported"
    assert _state(r, "2.4 GHz") == "supported"
    assert _state(r, "5 GHz") == "unknown", "802.11n alone works on either band"


def test_localized_labels_still_yield_the_bands():
    r = wifi_bands.describe(LOCALIZED)
    assert [_state(r, b) for b in wifi_bands.BANDS] == ["supported"] * 3


def test_80211w_is_not_a_radio_type():
    adapter = wifi_bands.parse_adapter(wifi_bands.split_adapters(WIFI6_NO_BANDS)[0])
    assert adapter["phys"] == {"a", "b", "g", "n", "ac", "ax"}


def test_unparseable_output_is_unknown_on_every_band():
    for text in ("", "garbage\nmore garbage", "The Wireless AutoConfig Service (wlansvc) is not running.",
                 "Interface name: Wi-Fi\n\n    Driver : Something\n", None):
        r = wifi_bands.describe(text)
        assert [_state(r, b) for b in wifi_bands.BANDS] == ["unknown"] * 3, text
    assert "error" in wifi_bands.describe(None)


def test_the_selected_adapter_is_the_one_described():
    both = WIFI7_WIN11 + N_ONLY
    r = wifi_bands.describe(both, "Example USB N150")
    assert _state(r, "6 GHz") == "not_supported" and r["adapter"] == "Example USB N150"
    r = wifi_bands.describe(both, "Example Wi-Fi 7 Adapter")
    assert _state(r, "6 GHz") == "supported"


def test_with_adapters_that_disagree_and_none_selected_6ghz_is_unknown():
    r = wifi_bands.describe(WIFI7_WIN11 + N_ONLY)
    assert _state(r, "6 GHz") == "unknown" and r["adapter"] is None
    assert _state(r, "2.4 GHz") == "supported", "where they agree, the answer stands"
    assert r["adapter_count"] == 2


def test_the_probe_carries_the_bands_and_never_raises():
    r = capability.check_wifi_bands("Example Wi-Fi 6 Adapter", text=WIFI6_WIN11)
    assert _state(r, "6 GHz") == "not_supported"
    r = capability.check_wifi_bands(None, text=12345)        # not text at all
    assert [_state(r, b) for b in wifi_bands.BANDS] == ["unknown"] * 3


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn(); print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name); print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name); print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
