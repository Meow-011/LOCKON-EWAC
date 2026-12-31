"""A second Wi-Fi adapter's readings join the survey on the first adapter's scale.

    python engine/tests/test_second_adapter.py
    python -m pytest engine/tests/test_second_adapter.py

Needs no adapter: readings are given as dicts, and the clock is a variable.

Why this exists.

Two adapters report the same beacon at different strengths, and by a different
amount on each band (see `scanner/adapter_cal.py` for what the bench measured). The localizer turns signal into distance and pins an access point
at its peak, so the second adapter's readings are published only once that
difference has been measured, band by band, from moments both heard the same
access point; until then they are held back, and never for good. The one
exception is a reading on no known band, for which no difference can be
measured: it is never published.
"""
import os
import sys
import threading
import time
import types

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


def test_a_band_short_of_min_pairs_goes_in_on_the_pairs_it_has_after_the_wait():
    """Seven pairs showing the second adapter 17 dB hotter were thrown away at
    the end of the wait: its readings went in 17 dB hot beside the first
    adapter's, and moved onto that scale at once when the eighth pair came."""
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    _calibrate(cal, adapter_cal.MIN_PAIRS - 1, 17)
    assert cal.adjust("00:00:5E:00:53:01", "5G", -60, 1.0) is None, "held back while the wait runs"
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("00:00:5E:00:53:02", "5G", -60, 2.0) == -77
    assert cal.uncalibrated_bands() == {"5G"} and cal.pairs("5G") == adapter_cal.MIN_PAIRS - 1
    assert cal.describe() == {"5G": (-17, adapter_cal.MIN_PAIRS - 1)}
    _calibrate(cal, 1, 17, start=2000.0)          # the eighth: no change of scale
    assert cal.adjust("00:00:5E:00:53:03", "5G", -60, 3.0) == -77
    assert cal.uncalibrated_bands() == set()
    # One pair is enough to go in on, and each later one refines it.
    cal = RssiCalibrator(clock=clock)
    clock.t = 0.0
    _calibrate(cal, 1, 10, band="2.4G")
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("00:00:5E:00:53:11", "2.4G", -60, 4.0) == -70
    _calibrate(cal, 2, 4, band="2.4G", start=3000.0)
    assert cal.adjust("00:00:5E:00:53:12", "2.4G", -60, 5.0) == -64, "the median of 10, 4 and 4"
    assert cal.pairs("2.4G") == 3 and cal.uncalibrated_bands() == {"2.4G"}


def test_a_band_with_no_pairs_goes_in_as_read_until_one_comes():
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    assert cal.adjust("00:00:5E:00:53:21", "5G", -60, 1.0) is None
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("00:00:5E:00:53:22", "5G", -60, 2.0) == -60
    assert cal.pairs("5G") == 0 and cal.describe() == {}
    _calibrate(cal, 1, 6, start=4000.0)
    assert cal.adjust("00:00:5E:00:53:23", "5G", -60, 3.0) == -66
    assert cal.newly_uncalibrated() == ["5G"], "said once, as it went in"


def test_a_band_that_went_in_short_waits_again_and_then_goes_in_on_what_it_has():
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    _calibrate(cal, 2, 6)
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("00:00:5E:00:53:31", "5G", -60, 1.0) == -66
    cal.restart_wait()
    assert cal.adjust("00:00:5E:00:53:32", "5G", -60, 2.0) is None, "waits again"
    assert cal.uncalibrated_bands() == set() and cal.describe() == {}
    clock.t += adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("00:00:5E:00:53:33", "5G", -60, 3.0) == -66


def test_an_adapter_plugged_in_mid_survey_is_held_back_for_the_whole_wait():
    """The calibrator is made at START. The wait was counted from then, so an
    adapter plugged in ten minutes later published on its own scale at once."""
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    clock.t = 600.0
    assert cal.adjust("BA:00:00:00:00:01", "5G", -50, 600.0) is None
    clock.t = 600.0 + adapter_cal.CALIBRATION_WAIT_S - 1
    assert cal.adjust("BA:00:00:00:00:02", "5G", -50, 601.0) is None, "held back for the wait"
    clock.t = 600.0 + adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("BA:00:00:00:00:03", "5G", -50, 602.0) == -50
    assert cal.uncalibrated_bands() == {"5G"}


def test_each_band_waits_from_its_own_first_reading():
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    assert cal.adjust("BB:00:00:00:00:01", "5G", -50, 1.0) is None
    clock.t = 25.0
    assert cal.adjust("BB:00:00:00:00:02", "6G", -50, 2.0) is None
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("BB:00:00:00:00:03", "5G", -50, 3.0) == -50
    assert cal.adjust("BB:00:00:00:00:04", "6G", -50, 3.0) is None, "6 GHz was first heard at 25 s"
    clock.t = 25.0 + adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("BB:00:00:00:00:05", "6G", -50, 4.0) == -50
    bands = cal.uncalibrated_bands()
    bands.clear()
    assert cal.uncalibrated_bands() == {"5G", "6G"}, "a copy, not the calibrator's own set"


def test_the_wait_starts_again_only_for_bands_not_yet_calibrated():
    """`restart_wait`, when an adapter is plugged in again or carries on after the
    first one was missing: the time it could not pair is no part of the wait.
    A band published uncalibrated is said once all the same."""
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    _calibrate(cal, adapter_cal.MIN_PAIRS, 17, band="5G")
    assert cal.adjust("BD:00:00:00:00:01", "6G", -60, 1.0) is None
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("BD:00:00:00:00:02", "6G", -60, 2.0) == -60
    assert cal.newly_uncalibrated() == ["6G"] and cal.newly_uncalibrated() == []
    cal.restart_wait()
    assert cal.adjust("BD:00:00:00:00:03", "6G", -60, 3.0) is None, "6 GHz waits again"
    assert cal.adjust("BD:00:00:00:00:04", "5G", -60, 3.0) == -77, "5 GHz keeps its offset"
    clock.t += adapter_cal.CALIBRATION_WAIT_S
    assert cal.adjust("BD:00:00:00:00:05", "6G", -60, 4.0) == -60
    assert cal.newly_uncalibrated() == [], "said once"


def test_a_reading_outside_the_known_bands_is_held_back_and_not_reported():
    """A frequency outside 2.4, 5 and 6 GHz has no band, and no offset can ever
    be measured for it. It waited, then went in on the second adapter's own
    scale as a band of None, which the uncalibrated report could not sort."""
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    assert cal.adjust("AE:00:00:00:00:01", None, -60, 1.0) is None
    assert cal.adjust("AE:00:00:00:00:02", "5G", -60, 1.0) is None
    clock.t = adapter_cal.CALIBRATION_WAIT_S + 1
    assert cal.adjust("AE:00:00:00:00:01", None, -60, 2.0) is None, "never on its own scale"
    assert cal.adjust("AE:00:00:00:00:02", "5G", -60, 2.0) == -60
    assert cal.uncalibrated_bands() == {"5G"}
    assert cal.newly_uncalibrated() == ["5G"]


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


def test_a_second_adapter_s_reading_with_no_receive_time_is_not_published():
    """It pairs with nothing and is never the same reading read again, so a
    driver leaving the receive time at zero had one cached reading published
    every cycle. The first adapter's are published as before."""
    rows = {
        "00:00:5E:00:53:01": {"rssi": -50, "frequency": 5180000, "heard_at": None, "ssid": "A"},
        "00:00:5E:00:53:02": {"rssi": -60, "frequency": 5180000, "heard_at": 10.0, "ssid": "B"},
    }
    seen = []
    s = _scanner_with_rows(rows, lambda bssid, band, rssi, heard_at: seen.append(bssid) or rssi)
    if s is None:
        return
    assert [r["bssid"] for r in s._readings_from_wlanapi(rows)] == ["00:00:5E:00:53:02"]
    assert s._readings_from_wlanapi(rows) == [], "nor offered again on the next cycle"
    assert seen == ["00:00:5E:00:53:02"], "never given to the calibrator"
    s.direct_only, s.adjust_reading = False, None
    assert [r["bssid"] for r in s._readings_from_wlanapi(rows)] == ["00:00:5E:00:53:01"]


def test_a_second_adapter_without_wlan_api_readings_publishes_nothing():
    s = _scanner_with_rows({}, lambda *a: a[2])
    if s is None:
        return
    s.adapter_missing = False
    s._netsh_enrichment = lambda: {}
    s.iface = type("I", (), {"scan_results": lambda self: [object()], "name": lambda self: "x"})()
    assert s.get_results() == []


def test_a_missing_first_adapter_is_not_seen_as_back_while_it_is_read_again():
    """`_netsh_enrichment` cleared `adapter_missing` before asking the WLAN API.
    A second adapter's loop reads the flag from its own thread, so for as long
    as the call took a missing first adapter looked back, and the second one
    scanned and published while the survey said nothing was being recorded."""
    try:
        from scanner import wifi
    except ImportError:          # no pywifi on this machine
        return
    s = object.__new__(wifi.WiFiScanner)
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    s.adapter_missing = True
    seen = []

    def gone(guid=None):
        seen.append(s.adapter_missing)          # what the other thread reads meanwhile
        raise wifi.wlan_api.AdapterMissing(guid)

    def back(guid=None):
        seen.append(s.adapter_missing)
        return {"00:00:5E:00:53:01": {"rssi": -50}}

    saved = wifi.wlan_api.scan_networks
    try:
        wifi.wlan_api.scan_networks = gone
        assert s._netsh_enrichment() == {} and s.adapter_missing is True
        wifi.wlan_api.scan_networks = back
        assert s._netsh_enrichment() and s.adapter_missing is False
    finally:
        wifi.wlan_api.scan_networks = saved
    assert seen == [True, True], seen


# ── The survey's side: which adapter is extra, what is said, what is published ──

USB = "{0000AAAA-0000-0000-0000-00000000B0B0}"
BUILT_IN = "{0000AAAA-0000-0000-0000-00000000A1A1}"


def _survey(first_guid):
    """A survey handler with no hardware: `first_guid[0]` is the first adapter's GUID."""
    try:
        from ipc.handler import IPCHandler
    except ImportError:          # no pywifi on this machine
        return None
    h = object.__new__(IPCHandler)
    h.emitted = []
    h.emit = lambda event, data=None: h.emitted.append((event, data or {}))
    h.scanning, h._scan_run = True, 1
    h.wifi = types.SimpleNamespace(_iface_guid=lambda: first_guid[0], iface=None,
                                   tracker=None, adapter_missing=False)
    return h


class _FakeScanner:
    made = []

    def __init__(self, name):
        self.name, self.iface, self.fallback_from = name, object(), None
        self.scans, self.stopped = 0, False
        _FakeScanner.made.append(self)

    def _iface_guid(self):
        return USB

    def start(self):
        pass

    def stop(self):
        self.stopped = True

    def trigger_scan(self):
        self.scans += 1
        return 0

    def get_results(self):
        return []


class _NoNotices:
    def __init__(self, guid):
        pass

    def open(self):
        return False


def _with_fake_adapter(fn, scanner=None):
    """Run `fn` with the extra adapter's scanner (`_FakeScanner` unless given)
    and scan notices replaced."""
    from scanner import wifi, wlan_api
    saved = wifi.WiFiScanner, wlan_api.ScanNotifier
    wifi.WiFiScanner, wlan_api.ScanNotifier = scanner or _FakeScanner, _NoNotices
    _FakeScanner.made = []
    try:
        return fn()
    finally:
        wifi.WiFiScanner, wlan_api.ScanNotifier = saved


def _hearing(clock, pulled_out_after=None, bands=("6G",)):
    """A scanner that hears one access point per band in `bands` on every scan
    (None: a frequency outside them all), through the calibrator as the WLAN
    API path does; pulled out after `pulled_out_after` scans when given."""
    class Hearing(_FakeScanner):
        def get_results(self):
            if pulled_out_after is not None and self.scans > pulled_out_after:
                self.adapter_missing = True
                return []
            heard = []
            for i, band in enumerate(bands):
                bssid = f"BC:00:00:00:00:{i:02X}"
                rssi = self.adjust_reading(bssid, band, -60, clock.t)
                if rssi is not None:
                    heard.append({"bssid": bssid, "rssi": rssi, "band": band})
            return heard
    return Hearing


def _session(h, cal, scanner, clock, waits, on_wait=None):
    """One start of an extra adapter's scans: every wait moves `clock` on 5 s
    (a scan cycle has two), and the survey ends after `waits` of them unless
    the adapter is pulled out first. `on_wait(n)` runs at the nth wait."""
    count = [0]

    def wait(stop, seconds):
        count[0] += 1
        clock.t += 5.0
        if on_wait:
            on_wait(count[0])
        if count[0] >= waits:
            h.scanning = False

    h._run_wait = wait
    h.scanning = True
    _with_fake_adapter(lambda: h._extra_adapter_loop("USB adapter", 1, threading.Event(), cal), scanner)


def test_no_adapter_is_scanned_as_extra_while_there_is_no_first_one():
    """A survey started with no adapter: the one plugged in became extra (no
    first GUID to tell it from) and, once the first loop took it, was scanned
    twice for the rest of the survey."""
    first = [None]
    h = _survey(first)
    if h is None:
        return
    from scanner import wlan_api
    started = threading.Event()
    h._extra_adapter_loop = lambda *a: started.set()
    polls = []

    def wait(stop, seconds):
        polls.append(seconds)
        if len(polls) == 1:
            first[0] = USB          # the first loop has found it meanwhile
        elif len(polls) == 2:
            h.scanning = False

    h._run_wait = wait
    saved = wlan_api.current_connections
    wlan_api.current_connections = lambda: [{"guid": USB, "description": "USB adapter"}]
    try:
        h._extra_adapters_loop(1, threading.Event(), RssiCalibrator())
    finally:
        wlan_api.current_connections = saved
    assert not started.wait(0.2), "the first adapter was also started as an extra one"
    assert len(polls) == 2


def test_an_extra_adapter_that_becomes_the_first_one_stops_its_own_scan():
    first = [BUILT_IN]
    h = _survey(first)
    if h is None:
        return
    waits = []

    def wait(stop, seconds):
        waits.append(seconds)
        first[0] = USB              # the first loop now scans the USB adapter
        if len(waits) > 5:
            h.scanning = False      # only if it never stopped

    h._run_wait = wait
    _with_fake_adapter(lambda: h._extra_adapter_loop("USB adapter", 1, threading.Event(), RssiCalibrator()))
    scanner = _FakeScanner.made[0]
    assert h.scanning, "it ran until the survey ended"
    assert scanner.scans == 1 and scanner.stopped, (scanner.scans, scanner.stopped)


def test_a_band_published_uncalibrated_is_said_once_a_survey():
    """Once per band per survey. Remembered by each start of the adapter's
    scans, it was said again every time the adapter was plugged back in."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    h.wifi.iface = types.SimpleNamespace(name=lambda: "Built-in")
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    published = []
    h._publish_aps_locked = lambda results, *a: published.append(clock.t)
    _session(h, cal, _hearing(clock, pulled_out_after=6), clock, waits=30)
    assert published, "the band went uncalibrated before the adapter was pulled out"
    _session(h, cal, _hearing(clock), clock, waits=16)
    said = [d for e, d in h.emitted if e == "extra_adapter" and d.get("state") == "uncalibrated"]
    assert len(said) == 1 and said[0]["band"] == "6G", said
    assert "6 GHz" in said[0]["message"] and "Built-in" in said[0]["message"], said


def test_a_band_that_went_in_on_a_few_pairs_says_how_many_and_is_adjusted():
    """With a few pairs the notice said the adapters had "not heard the same
    networks at the same moments", and the readings went in unadjusted."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    h.wifi.iface = types.SimpleNamespace(name=lambda: "Built-in")
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    _calibrate(cal, 3, 5, band="6G", start=100.0)          # three moments, 5 dB hotter
    published = []
    h._publish_aps_locked = lambda results, *a: published.extend(r["rssi"] for r in results)
    _session(h, cal, _hearing(clock), clock, waits=16)
    said = [d for e, d in h.emitted if e == "extra_adapter" and d.get("state") == "uncalibrated"]
    assert len(said) == 1 and said[0]["pairs"] == 3, said
    assert "only 3 times" in said[0]["message"] and "from those 3" in said[0]["message"], said
    assert "have not heard" not in said[0]["message"], said
    assert published and set(published) == {-65}, published


def test_the_notice_is_worded_by_the_number_of_pairs():
    h = _survey([BUILT_IN])
    if h is None:
        return
    for pairs in (0, 1, 7):
        h._say_uncalibrated("USB adapter", "Built-in", "5G", pairs)
    none, one, seven = [d for _, d in h.emitted]
    assert none["pairs"] == 0 and "have not heard the same 5 GHz networks" in none["message"], none
    assert "own signal scale until they do" in none["message"], none
    assert "only 1 time," in one["message"] and "from that one" in one["message"], one
    assert "only 7 times" in seven["message"] and "Built-in's signal scale" in seven["message"], seven
    assert all(d["state"] == "uncalibrated" and d["band"] == "5G" for d in (none, one, seven))


def test_an_adapter_plugged_in_again_waits_again():
    """The wait is time both adapters scan side by side. Pulled out ten seconds
    into it and plugged back in ten minutes later, the second adapter published
    on its own scale at once: its wait had run out while it was out."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    published = []
    h._publish_aps_locked = lambda results, *a: published.append(clock.t)
    _session(h, cal, _hearing(clock, pulled_out_after=2), clock, waits=10)
    assert not published and any(d.get("state") == "lost" for _, d in h.emitted), h.emitted
    clock.t += 600.0
    back = clock.t
    _session(h, cal, _hearing(clock), clock, waits=14)
    assert published, "never published"
    assert published[0] >= back + adapter_cal.CALIBRATION_WAIT_S, (back, published)


def test_after_the_first_adapter_was_missing_the_wait_starts_again():
    """Paused while the first adapter was gone, the second came back to a wait
    that had run out meanwhile and published on its own scale at once."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    published, back = [], []
    h._publish_aps_locked = lambda results, *a: published.append(clock.t)

    def first_adapter(n):
        if n == 2:
            h.wifi.adapter_missing = True        # pulled out after one cycle ...
        elif n == 3:
            clock.t += 600.0                     # ... for ten minutes
            h.wifi.adapter_missing = False
            back.append(clock.t)

    _session(h, cal, _hearing(clock), clock, waits=16, on_wait=first_adapter)
    assert published and back, (published, back)
    assert published[0] >= back[0] + adapter_cal.CALIBRATION_WAIT_S, (back, published)


def test_a_reading_with_no_band_does_not_end_the_adapter_s_scans():
    """A band of None beside "5G" in the bands to report made sorting them
    raise, which ended the adapter's scans at the end of the wait; restarted by
    the watch every 10 s, it said "Also scanning" each time."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    clock = Clock()
    cal = RssiCalibrator(clock=clock)
    published = []
    h._publish_aps_locked = lambda results, *a: published.extend(r["band"] for r in results)
    _session(h, cal, _hearing(clock, bands=("5G", None)), clock, waits=16)
    said = [d["band"] for e, d in h.emitted if e == "extra_adapter" and d.get("state") == "uncalibrated"]
    assert said == ["5G"], said
    assert _FakeScanner.made[0].scans == 8, "the adapter's scans ended early"
    assert published and set(published) == {"5G"}, published


def test_a_batch_from_an_ended_run_is_not_published():
    h = _survey([BUILT_IN])
    if h is None:
        return
    published = []
    h._publish_aps_locked = lambda results, *a: published.append(results)
    h._publish_aps([{"bssid": "AA"}], None, None, simulated=False, run=1)
    h._scan_run = 2                 # Stop, then Start: run 1 has ended
    h._publish_aps([{"bssid": "BB"}], None, None, simulated=False, run=1)
    h._scan_run, h.scanning = 1, False
    h._publish_aps([{"bssid": "CC"}], None, None, simulated=False, run=1)
    assert published == [[{"bssid": "AA"}]], published


def _stoppable(h):
    """What Stop and a dying Wi-Fi loop reach, on a handler from `_survey`."""
    h.simulating, h.simulator, h.sim_tracker = False, None, None
    h.wifi_thread = h.gps_thread = None
    h._scan_stop = threading.Event()
    h.wifi.stop = lambda: None
    h.wifi.get_discovered_aps = lambda: {}
    h.gps = types.SimpleNamespace(stop=lambda: None)
    return h


def _publishing_slowly(h, seconds=0.3):
    """Another loop's batch in `_publish_aps`, holding the lock for `seconds`.
    Returns its thread once the lock is held."""
    inside = threading.Event()

    def publish(results, *a):
        inside.set()
        time.sleep(seconds)
        h.emit("aps_batch", {"aps": results})

    h._publish_aps_locked = publish
    t = threading.Thread(target=h._publish_aps, args=([{"bssid": "AA:00:00:00:00:01"}], None, None),
                         kwargs={"simulated": False, "run": 1})
    t.start()
    assert inside.wait(2), "the batch never started"
    return t


def _ending(h):
    return [e for e, _ in h.emitted if e in ("aps_batch", "scan_stopped")]


def test_stop_says_scan_stopped_after_the_batch_being_published():
    """Stop joined only the first Wi-Fi loop and the GPS loop. A second
    adapter's batch being published when Stop came went out after
    `scan_stopped`, which the app takes for the end of the survey."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    _stoppable(h)
    t = _publishing_slowly(h)
    h._handle_stop_scan({})
    t.join(2)
    assert _ending(h) == ["aps_batch", "scan_stopped"], _ending(h)


def test_a_survey_that_aborts_says_scan_stopped_after_the_batch_being_published():
    """The same on the way out of a Wi-Fi loop that died."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    _stoppable(h)
    t = _publishing_slowly(h)

    def dies(run, stop):
        raise RuntimeError("the driver went away")

    h._wifi_loop_inner = dies
    h._wifi_loop(1, h._scan_stop)
    t.join(2)
    assert _ending(h) == ["aps_batch", "scan_stopped"], _ending(h)


class _WatchedLock:
    """The publish lock, saying when a thread has had to wait for it."""

    def __init__(self):
        self._lock = threading.Lock()
        self.waited = threading.Event()

    def __enter__(self):
        if not self._lock.acquire(blocking=False):
            self.waited.set()
            self._lock.acquire()
        return self

    def __exit__(self, *exc):
        self._lock.release()


def test_an_extra_adapter_whose_run_ends_while_it_waits_to_publish_publishes_nothing():
    """It saw its run live, read its results, and waited for the lock while the
    first adapter's batch went out; Stop came meanwhile. Published once it had
    the lock, its batch followed `scan_stopped`, or went into the next run."""
    h = _survey([BUILT_IN])
    if h is None:
        return
    _stoppable(h)
    h._publish_lock = _WatchedLock()
    h._run_wait = lambda stop, seconds: None
    stopping, first_inside = threading.Event(), threading.Event()
    h.gps = types.SimpleNamespace(stop=stopping.set)     # Stop has cleared `scanning`
    published = []

    def publish(results, *a):
        published.append(results[0]["bssid"])
        if results[0]["bssid"] == "FIRST":
            first_inside.set()
            stopping.wait(2)
            time.sleep(0.1)

    h._publish_aps_locked = publish

    class Hears(_FakeScanner):
        def get_results(self):
            return [{"bssid": "EXTRA"}]

    first = threading.Thread(target=h._publish_aps, args=([{"bssid": "FIRST"}], None, None),
                             kwargs={"simulated": False, "run": 1})
    first.start()
    assert first_inside.wait(2), "the first adapter's batch never started"
    extra = threading.Thread(target=_with_fake_adapter, args=(
        lambda: h._extra_adapter_loop("USB adapter", 1, h._scan_stop, RssiCalibrator()), Hears))
    extra.start()
    assert h._publish_lock.waited.wait(2), "the extra adapter never got to the lock"
    h._handle_stop_scan({})
    extra.join(2)
    first.join(2)
    assert not extra.is_alive() and published == ["FIRST"], published


# ── Whether the extra adapter covers for a first one that stopped ───────────

class _Says(_NoNotices):
    """Notices from a driver that sends them, unless `silent`."""
    silent = False

    def __init__(self, guid):
        self.heard = self.failed = 0

    def open(self):
        return True

    def arm(self):
        pass

    def wait(self, timeout, stop=None):
        if _Says.silent:
            return False
        self.heard += 1
        return True

    def close(self):
        pass


def _cover(script, notices=True, on_cycle=None):
    """(state, how long ago) of each `cover` told over `script`, one entry a
    cycle: what WlanScan returns, whether the scan ends, what is heard."""
    h = _survey([BUILT_IN])
    if h is None:
        return None
    from ipc import survey
    from scanner import wlan_api
    clock, cal = Clock(), RssiCalibrator(clock=lambda: 0.0)
    _calibrate(cal, 8, 0, band="2.4G", start=100.0)
    h._publish_aps_locked = lambda *a: None
    steps = iter(script)

    class Radio(_FakeScanner):
        def trigger_scan(self):
            step = next(steps, None)
            if step is None:
                h.scanning, step = False, (0, True, 0)
            if on_cycle:
                on_cycle(h, cal, self)
            rc, ends, self.hears = step
            _Says.silent = not ends
            return rc

        def get_results(self):
            clock.t += 3.0
            return [{"bssid": "00:00:5E:00:53:01"}] * self.hears

    h._run_wait = lambda stop, seconds: None
    saved = survey.ScanHealth, survey.time, wlan_api.ScanNotifier
    survey.ScanHealth = lambda: saved[0](clock=clock)
    survey.time = types.SimpleNamespace(monotonic=clock, time=time.time)
    try:
        from scanner import wifi
        scanner_class, wifi.WiFiScanner = wifi.WiFiScanner, Radio
        wlan_api.ScanNotifier = _Says if notices else _NoNotices
        try:
            h._extra_adapter_loop("USB adapter", 1, threading.Event(), cal)
        finally:
            wifi.WiFiScanner = scanner_class
    finally:
        survey.ScanHealth, survey.time, wlan_api.ScanNotifier = saved
    return [(d["scanning"], d["seconds"]) for e, d in h.emitted if d.get("state") == "cover"]


HEARS, EMPTY, REFUSES, SILENT = (0, True, 1), (0, True, 0), (5023, False, 0), (0, False, 0)


def test_an_extra_adapter_completing_scans_on_an_empty_road_covers_for_the_first():
    told = _cover([HEARS] + [EMPTY] * 30)
    if told is None:
        return
    assert told == [("yes", 0.0)], told


def test_an_extra_adapter_that_stops_too_covers_no_longer_dated_from_its_last_scan():
    told = _cover([HEARS] + [EMPTY] * 5 + [REFUSES] * 10)
    if told is None:
        return
    assert told[0] == ("yes", 0.0) and told[1][0] == "no" and 15 <= told[1][1] <= 21, told
    # A driver with no notices cannot say, on the same road.
    told = _cover([HEARS] + [SILENT] * 10, notices=False)
    assert [t[0] for t in told] == ["yes", "unsure"], told


def test_an_extra_adapter_whose_readings_are_not_recorded_covers_nothing():
    # Nothing it heard has gone in yet.
    told = _cover([EMPTY] * 10)
    if told is None:
        return
    assert told == [], told

    # A band is being held back for calibration: what it hears there is dropped.
    def holds(h, cal, scanner):
        cal._waiting_since["5G"] = 0.0
    assert _cover([HEARS] * 5, on_cycle=holds) == []

    # The first adapter was pulled out: the survey records nothing until it is back.
    ends = [0]

    def on_cycle(h, cal, scanner):
        ends[0] += 1
        if ends[0] == 4:
            h.wifi.adapter_missing = True
            wait = [0]

            def paused(stop, seconds):
                wait[0] += 1
                h.scanning = wait[0] < 3
            h._run_wait = paused
    told = _cover([HEARS] * 10, on_cycle=on_cycle)
    assert [t[0] for t in told] == ["yes", "no"], told


def test_the_first_adapters_stall_says_when_the_other_carries_on():
    h = _survey([BUILT_IN])
    if h is None:
        return
    from scanner.scan_health import CycleOutcome, ScanHealth
    h._cover_said = "yes"
    health = ScanHealth(1, 0.0)
    h._note_scan_health(health, CycleOutcome(request_rc=5023))
    h._note_scan_health(health, CycleOutcome(request_rc=0, fresh=1))
    (_, stalled), (_, resumed) = h.emitted
    assert "carries on" in stalled["message"] and "nothing is being heard" not in stalled["message"], stalled
    assert resumed["message"] == "The first Wi-Fi adapter is scanning again.", resumed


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
