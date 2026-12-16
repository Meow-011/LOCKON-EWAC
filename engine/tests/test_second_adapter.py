"""A second Wi-Fi adapter's readings join the survey on the first adapter's scale.

    python engine/tests/test_second_adapter.py
    python -m pytest engine/tests/test_second_adapter.py

Needs no adapter: readings are given as dicts, and the clock is a variable.

Why this exists.

Two adapters report the same beacon at different strengths, and by a different
amount on each band (see `scanner/adapter_cal.py` for what the bench measured). The localizer turns signal into distance and pins an access point
at its peak, so the second adapter's readings are published only once that
difference has been measured, band by band, from moments both heard the same
access point; until then they are held back, and never for good.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import adapter_cal  # noqa: E402
from scanner.adapter_cal import RssiCalibrator  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _ref(bssid, rssi, heard_at, band="5G"):
    return {"bssid": bssid, "rssi": rssi, "heard_at": heard_at, "band": band}


def _calibrate(cal, n, offset, band="5G", start=1000.0):
    """`n` moments where both adapters heard an AP, the second `offset` dB hotter."""
    for i in range(n):
        b = f"AA:00:00:00:00:{i:02X}"
        cal.note_reference([_ref(b, -70, start + i, band)])
        cal.adjust(b, band, -70 + offset, start + i + 0.5)


def test_readings_are_held_back_until_the_band_is_calibrated():
    cal = RssiCalibrator(clock=Clock())
    assert cal.adjust("BB:00:00:00:00:01", "5G", -60, 1.0) is None
    _calibrate(cal, adapter_cal.MIN_PAIRS - 1, 17)
    assert cal.adjust("BB:00:00:00:00:02", "5G", -60, 2.0) is None, "one pair short"
    _calibrate(cal, 1, 17, start=2000.0)
    assert cal.adjust("BB:00:00:00:00:03", "5G", -60, 3.0) == -77


def test_each_band_has_its_own_offset():
    cal = RssiCalibrator(clock=Clock())
    _calibrate(cal, adapter_cal.MIN_PAIRS, 17, band="5G")
    _calibrate(cal, adapter_cal.MIN_PAIRS, 5, band="2.4G", start=5000.0)
    assert cal.adjust("CC:00:00:00:00:01", "5G", -50, 1.0) == -67
    assert cal.adjust("CC:00:00:00:00:02", "2.4G", -50, 1.0) == -55
    assert cal.describe() == {"5G": (-17, adapter_cal.MIN_PAIRS), "2.4G": (-5, adapter_cal.MIN_PAIRS)}


def test_the_offset_is_the_median_so_one_odd_pair_does_not_move_it():
    cal = RssiCalibrator(clock=Clock())
    _calibrate(cal, adapter_cal.MIN_PAIRS, 10)
    cal.note_reference([_ref("DD:00:00:00:00:01", -90, 9000.0)])
    cal.adjust("DD:00:00:00:00:01", "5G", -40, 9000.2)      # 50 dB apart: a reflection, not the scale
    assert cal.offset("5G") == -10


def test_readings_heard_apart_in_time_or_band_are_not_a_pair():
    cal = RssiCalibrator(clock=Clock())
    for i in range(adapter_cal.MIN_PAIRS * 2):
        b = f"EE:00:00:00:00:{i:02X}"
        cal.note_reference([_ref(b, -70, 100.0 + i * 10)])
        cal.adjust(b, "5G", -50, 100.0 + i * 10 + adapter_cal.PAIR_WINDOW_S + 0.5)   # too late
        cal.note_reference([_ref(b, -70, 900.0 + i, band="2.4G")])
        cal.adjust(b, "5G", -50, 900.0 + i)                                       # other band
    assert cal.offset("5G") is None and cal.offset("2.4G") is None


def test_the_second_adapter_may_hear_first():
    cal = RssiCalibrator(clock=Clock())
    for i in range(adapter_cal.MIN_PAIRS):
        b = f"FF:00:00:00:00:{i:02X}"
        assert cal.adjust(b, "5G", -60, 50.0 + i) is None
        cal.note_reference([_ref(b, -66, 50.0 + i + 1.0)])
    assert cal.offset("5G") == -6


def test_a_reading_is_used_in_one_pair_only():
    cal = RssiCalibrator(clock=Clock())
    cal.note_reference([_ref("AB:00:00:00:00:01", -70, 10.0)])
    cal.adjust("AB:00:00:00:00:01", "5G", -60, 10.5)
    cal.adjust("AB:00:00:00:00:01", "5G", -61, 11.0)          # the reference reading is spent
    assert cal.describe() == {} and len(cal._diffs["5G"]) == 1


def test_a_band_never_paired_is_published_raw_after_the_wait_and_says_so():
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    assert cal.adjust("AC:00:00:00:00:01", "6G", -60, 1.0) is None
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("AC:00:00:00:00:02", "6G", -60, 2.0) == -60
    assert cal.uncalibrated == {"6G"}
    _calibrate(cal, adapter_cal.MIN_PAIRS, 4, band="6G")
    assert cal.adjust("AC:00:00:00:00:03", "6G", -60, 3.0) == -64
    assert cal.uncalibrated == set()


def test_readings_without_a_receive_time_or_band_pair_with_nothing():
    cal = RssiCalibrator(clock=Clock())
    cal.note_reference([{"bssid": "AD:00:00:00:00:01", "rssi": -70, "heard_at": None, "band": "5G"},
                        {"bssid": "AD:00:00:00:00:02", "rssi": -70, "heard_at": 5.0, "band": None},
                        {"bssid": "AD:00:00:00:00:03", "rssi": None, "heard_at": 5.0, "band": "5G"}])
    assert cal._reference == {}


def _scanner_with_rows(rows, adjust):
    try:
        from scanner import wifi
    except ImportError:          # no pywifi on this machine
        return None
    from scanner.ap_track import ApTracker
    s = object.__new__(wifi.WiFiScanner)
    s.iface, s.running = object(), True
    s.tracker, s._heard_at, s.stale_skipped = ApTracker(), {}, 0
    s._enrichment_source = "wlanapi"
    s._iface_guid = lambda: "{00000000-0000-0000-0000-000000000001}"
    s.adjust_reading, s.direct_only = adjust, True
    return s


def test_the_scanner_publishes_the_adjusted_signal_and_drops_what_is_held_back():
    rows = {
        "AA:BB:CC:00:00:01": {"rssi": -50, "frequency": 5180000, "heard_at": 10.0, "ssid": "A"},
        "AA:BB:CC:00:00:02": {"rssi": -60, "frequency": 2412000, "heard_at": 10.0, "ssid": "B"},
    }
    seen = []

    def adjust(bssid, band, rssi, heard_at):
        seen.append((bssid, band, rssi, heard_at))
        return None if band == "2.4G" else rssi - 17

    s = _scanner_with_rows(rows, adjust)
    if s is None:
        return
    out = s._readings_from_wlanapi(rows)
    assert [(r["bssid"], r["rssi"]) for r in out] == [("AA:BB:CC:00:00:01", -67)]
    assert sorted(seen) == [("AA:BB:CC:00:00:01", "5G", -50, 10.0), ("AA:BB:CC:00:00:02", "2.4G", -60, 10.0)]
    assert s._readings_from_wlanapi(rows) == [], "a held-back reading is not offered again"


def test_a_second_adapter_without_wlan_api_readings_publishes_nothing():
    s = _scanner_with_rows({}, lambda *a: a[2])
    if s is None:
        return
    s.adapter_missing = False
    s._netsh_enrichment = lambda: {}
    s.iface = type("I", (), {"scan_results": lambda self: [object()], "name": lambda self: "x"})()
    assert s.get_results() == []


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
