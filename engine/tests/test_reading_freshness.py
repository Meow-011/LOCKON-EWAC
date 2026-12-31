"""A reading is published once, at the position it was heard.

    python engine/tests/test_reading_freshness.py
    python -m pytest engine/tests/test_reading_freshness.py

Needs no adapter and no GPS: the scan results and the fixes are scripted.

Why this exists.

Windows keeps each access point's last beacon between scans and returns it,
unchanged, every time it is asked -- same RSSI, older each time. The scan loop
asked every cycle and stamped what came back with the fix it had just taken. On
one driven survey half the logged readings repeated the previous one exactly,
432 of them after the car had moved more than 5 m (median 17 m). Each repeat
was a new sighting at a new position: positions were pulled along the direction
of travel, and one measurement counted several times.

The WLAN API states when each entry was last heard. These tests hold the two
uses of that: a reading not heard again since the last cycle is not published
again, and a reading is placed at the fix from when it was heard, or nowhere.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import wlan_api  # noqa: E402
from ipc.handler import IPCHandler  # noqa: E402


def test_a_filetime_becomes_unix_seconds_and_unset_is_none():
    assert wlan_api.filetime_to_unix(0) is None
    # 2026-01-01T00:00:00Z
    assert abs(wlan_api.filetime_to_unix(134116992000000000) - 1767225600.0) < 1e-6


# ── Not published twice ────────────────────────────────────────────────────

class _Profile:
    def __init__(self, bssid, signal):
        self.bssid, self.ssid, self.signal, self.freq = bssid, "Office", signal, 2437000
        self.akm, self.auth = [4], 0


class _Iface:
    def __init__(self, profiles):
        self.profiles = profiles

    def scan_results(self):
        return self.profiles


def _scanner(rows_by_cycle):
    """A WiFiScanner with PyWiFi and the WLAN API replaced by scripts."""
    try:
        from scanner import wifi
    except ImportError:
        return None, None
    s = object.__new__(wifi.WiFiScanner)
    s.tracker = wifi.ApTracker()
    s.last_error = None
    s.running = True
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    s._heard_at, s.stale_skipped = {}, 0
    cycles = iter(rows_by_cycle)
    return s, (wifi, cycles)


def _run(s, ctx, profiles):
    wifi, cycles = ctx
    rows = next(cycles)
    s.iface = _Iface(profiles)
    orig = wifi.wlan_api.scan_networks
    wifi.wlan_api.scan_networks = lambda guid=None: rows
    try:
        return s.get_results()
    finally:
        wifi.wlan_api.scan_networks = orig


def _row(heard_at):
    return {"encryption": "WPA2", "is_vulnerable": False, "auth_type": "WPA2-Personal",
            "cipher": "CCMP", "heard_at": heard_at}


def test_a_reading_the_os_has_not_heard_again_is_not_published_again():
    A, B = "00:00:5E:00:53:01", "00:00:5E:00:53:02"
    s, ctx = _scanner([
        {A: _row(100.0), B: _row(100.2)},
        {A: _row(100.0), B: _row(101.9)},   # A read again; B re-heard
        {A: _row(103.0), B: _row(101.9)},   # A re-heard; B read again
    ])
    if s is None:
        return  # the scanner module needs PyWiFi to import
    profiles = [_Profile(A + ":", -60), _Profile(B + ":", -70)]
    first = _run(s, ctx, profiles)
    assert len(first) == 2 and s.stale_skipped == 0
    second = _run(s, ctx, profiles)
    assert [r["bssid"].rstrip(":") for r in second] == [B] and s.stale_skipped == 1
    assert second[0]["heard_at"] == 101.9
    third = _run(s, ctx, profiles)
    assert [r["bssid"].rstrip(":") for r in third] == [A]


def test_a_beacon_heard_before_start_is_not_a_reading_of_the_survey():
    """Windows lists the last beacon of every access point it heard lately, and
    a newly started engine knew none of them: the first scan published them all,
    minutes old, as heard by the survey (review of v2.1.4)."""
    A, B = "00:00:5E:00:53:01", "00:00:5E:00:53:02"
    s, ctx = _scanner([
        {A: _row(900.0), B: _row(1000.5)},   # START at 1000: A was heard 100 s before
        {A: _row(900.0), B: _row(1000.5)},
        {A: _row(700.0), B: _row(701.0)},    # both re-heard, after the clock went back 5 min
    ])
    if s is None:
        return
    s.reset_tracker()
    s.skip_heard_before = 1000.0
    profiles = [_Profile(A, -60), _Profile(B, -70)]
    first = _run(s, ctx, profiles)
    assert [r["bssid"] for r in first] == [B] and s.stale_skipped == 1
    assert _run(s, ctx, profiles) == [], "still the beacon from before START"
    assert len(_run(s, ctx, profiles)) == 2, "a clock set back must not silence the survey"


def test_without_a_receive_time_every_reading_is_published_as_before():
    A = "00:00:5E:00:53:01"
    row = {"encryption": "WPA2", "is_vulnerable": False}
    s, ctx = _scanner([{A: dict(row)}, {A: dict(row)}])
    if s is None:
        return
    assert len(_run(s, ctx, [_Profile(A, -60)])) == 1
    assert len(_run(s, ctx, [_Profile(A, -60)])) == 1


# ── Read from the WLAN API when it has everything ──────────────────────────
#
# PyWiFi's scan_results() took 0.5-0.7 s a call against 0.03 s for the WLAN API
# reading the same cache, and listed the same BSSIDs with the same values.

class _GuidIface:
    """An adapter with a GUID whose PyWiFi read must not be needed."""

    _raw_obj = {"guid": "{DA6F1DBB-0EE2-484D-B30E-730B54EA35E6}"}

    def __init__(self):
        self.asked = 0

    def scan_results(self):
        self.asked += 1
        return [_Profile("00:00:5E:00:53:99:", -80)]


def _full_row(heard_at, rssi=-55, ssid="Office", freq=2437000):
    return dict(_row(heard_at), rssi=rssi, ssid=ssid, frequency=freq,
                radio_type="802.11ax", connected_stations=3, channel_utilization_pct=12)


def _direct(s, ctx, iface):
    wifi, cycles = ctx
    rows = next(cycles)
    s.iface = iface
    orig = wifi.wlan_api.scan_networks
    wifi.wlan_api.scan_networks = lambda guid=None: rows
    try:
        return s.get_results()
    finally:
        wifi.wlan_api.scan_networks = orig


def test_readings_come_from_the_wlan_api_without_asking_pywifi():
    A, B = "00:00:5E:00:53:01", "00:00:5E:00:53:02"
    s, ctx = _scanner([
        {A: _full_row(100.0), B: _full_row(100.2, ssid="\x00\x00\x00", rssi=-71, freq=5180000)},
        {A: _full_row(100.0), B: _full_row(101.9, rssi=-70, freq=5180000)},
    ])
    if s is None:
        return
    iface = _GuidIface()
    first = _direct(s, ctx, iface)
    assert iface.asked == 0, "PyWiFi was asked although the WLAN API had every reading"
    by = {r["bssid"]: r for r in first}
    assert set(by) == {A, B}, by
    assert by[A]["ssid"] == "Office" and by[A]["rssi"] == -55 and by[A]["encryption"] == "WPA2"
    assert by[A]["cipher"] == "CCMP" and by[A]["heard_at"] == 100.0
    assert by[B]["ssid"] == "", "a hidden network's NULs are not a name"
    assert by[B]["band"] == "5G" and by[B]["channel"] == 36, by[B]
    assert s.security_source == "wlanapi"
    second = _direct(s, ctx, iface)
    assert [r["bssid"] for r in second] == [B] and s.stale_skipped == 1


def test_pywifi_is_still_read_when_a_row_lacks_what_a_reading_needs():
    A = "00:00:5E:00:53:01"
    s, ctx = _scanner([{A: _row(100.0)}])          # no signal, no frequency
    if s is None:
        return
    iface = _GuidIface()
    _direct(s, ctx, iface)
    assert iface.asked == 1


def test_pywifi_is_still_read_when_the_adapter_has_no_guid():
    # The API then merged every adapter's cache: not this adapter's readings.
    A = "00:00:5E:00:53:01"
    s, ctx = _scanner([{A: _full_row(100.0)}])
    if s is None:
        return
    iface = _Iface([_Profile(A + ":", -60)])
    _direct(s, ctx, iface)
    assert s.iface is iface and s._iface_guid() is None


def test_a_bss_row_carries_its_frequency_in_khz():
    row = wlan_api.row_from_bss(bytes(6), b"Office", 7, 5180000, 0, b"")
    assert row["frequency"] == 5180000 and row["band"] == "5 GHz"
    assert wlan_api.row_from_bss(bytes(6), b"x", 7, 0, 0, b"")["frequency"] is None


# ── Placed where it was heard ──────────────────────────────────────────────

def _handler():
    h = object.__new__(IPCHandler)
    h.emitted = []
    h.emit = lambda event, data=None: h.emitted.append((event, data))
    h._ap_cache = {}
    return h


def test_a_reading_is_placed_between_the_fixes_either_side_of_when_it_was_heard():
    h = _handler()
    h._record_fix(13.0, 100.0, when=10.0)
    h._record_fix(13.001, 100.0, when=11.0)
    lat, lon = h._position_at(10.25)
    assert abs(lat - 13.00025) < 1e-9 and lon == 100.0


def _drive_with_clock_step(step, speed=11.0, stepped_at=100):
    """Metres each reading is placed from where it was heard, driving north with
    a fix a second and the clock set back `step` seconds partway; None: no position."""
    h, per_m, off = _handler(), 1 / 111320.0, []
    for t in range(240):
        wall = 1_800_000_000.0 + t - (step if t >= stepped_at else 0)
        h._record_fix(19.8421 + speed * t * per_m, -141.2367, when=wall)
        if t >= stepped_at + 4 and t % 3 == 0:          # heard a second and a half ago
            placed = h._position_at(wall - 1.5)
            off.append(placed and (placed[0] - 19.8421) / per_m - speed * (t - 1.5))
    return off


def test_a_clock_set_back_does_not_place_readings_where_the_car_was_then():
    """Finding 9 of the review of v2.1.4: the fixes held from before the step
    carry times that come round again, and readings were placed at them: 167 m
    back for a 30 s step at 40 km/h."""
    for step in (0, 3.4, 10.4, 30.4, 60.4):
        off = _drive_with_clock_step(step)
        assert off and all(m is not None and abs(m) < 1 for m in off), (step, off[:5])


def test_a_fix_recorded_one_behind_the_newest_does_not_empty_the_history():
    # The Wi-Fi loop records the receiver's latest fix beside the GPS loop.
    h = _handler()
    for t, lat in ((10.0, 13.0), (11.0, 13.001), (10.0, 13.0), (12.0, 13.002)):
        h._record_fix(lat, 100.0, when=t)
    assert len(h._fix_history()) == 4
    assert abs(h._position_at(11.5)[0] - 13.0015) < 1e-9


def test_a_reading_with_no_fix_near_it_gets_no_position_rather_than_a_wrong_one():
    h = _handler()
    h._record_fix(13.0, 100.0, when=10.0)
    h._record_fix(13.1, 100.0, when=30.0)   # a gap: the fixes do not bracket it
    assert h._position_at(20.0) is None
    assert h._position_at(10.9) == (13.0, 100.0)  # one side, close enough
    assert _handler()._position_at(5.0) is None


def test_publish_stamps_a_late_reading_at_where_it_was_heard():
    h = _handler()
    now = time.time()
    h._record_fix(13.000, 100.0, when=now - 4.0)
    h._record_fix(13.001, 100.0, when=now - 3.0)
    h._record_fix(13.004, 100.0, when=now)
    old = {"bssid": "AA", "heard_at": now - 3.5}
    fresh = {"bssid": "BB", "heard_at": now - 0.2}
    unplaceable = {"bssid": "CC", "heard_at": now - 60}
    legacy = {"bssid": "DD"}
    h._publish_aps([old, fresh, unplaceable, legacy], 13.004, 100.0, simulated=False)
    assert abs(old["latitude"] - 13.0005) < 1e-9
    # Interpolated like any other: 2.8 s into the 3 s between the last two fixes.
    assert abs(fresh["latitude"] - (13.001 + 0.003 * 2.8 / 3.0)) < 1e-9
    assert unplaceable["latitude"] is None and unplaceable["longitude"] is None
    assert legacy["latitude"] == 13.004
    assert h.emitted[-1][0] == "aps_batch"


def test_a_fresh_reading_in_a_dropout_is_not_placed_at_the_last_fix():
    """The cycle's fix can be up to eight seconds old (`get_position`).

    A reading heard just now, with the last fix six seconds behind it, used to
    take that fix because it was "fresh". It is placed by the fix history like
    every other reading, so it gets no position rather than a stale one.
    """
    h = _handler()
    now = time.time()
    h._record_fix(13.0, 100.0, when=now - 6.0)
    fresh = {"bssid": "AA", "heard_at": now - 0.2}
    h._publish_aps([fresh], 13.0, 100.0, simulated=False)
    assert fresh["latitude"] is None and fresh["longitude"] is None


def test_a_fresh_reading_with_a_current_fix_is_placed():
    h = _handler()
    now = time.time()
    h._record_fix(13.0, 100.0, when=now - 0.8)
    fresh = {"bssid": "AA", "heard_at": now - 0.1}
    h._publish_aps([fresh], 13.0, 100.0, simulated=False)
    assert (fresh["latitude"], fresh["longitude"]) == (13.0, 100.0)


def test_the_simulator_is_stamped_as_before():
    h = _handler()
    ap = {"bssid": "AA", "heard_at": time.time() - 60}
    h._publish_aps([ap], 13.5, 100.5, simulated=True)
    assert (ap["latitude"], ap["longitude"]) == (13.5, 100.5)


def test_a_fix_is_recorded_at_when_it_was_taken_not_when_it_was_read():
    """The scan loop reads the latest fix, which may be seconds old.

    Recorded as "now", a fix from before a GPS dropout stood in for the whole
    dropout, and every reading heard in it was placed at that one point.
    """
    from datetime import datetime, timedelta
    h = _handler()
    taken = datetime.now() - timedelta(seconds=6)
    fix = {"latitude": 13.0, "longitude": 100.0, "timestamp": taken.isoformat()}
    assert abs(h._fix_time(fix) - taken.timestamp()) < 1e-6
    h._record_fix(13.0, 100.0, when=h._fix_time(fix))
    now = time.time()
    # A reading heard a moment ago, mid-dropout: the only fix is six seconds old.
    assert h._position_at(now - 0.5) is None
    assert h._fix_time({}) is None and h._fix_time({"timestamp": "garbage"}) is None


# ── The fix it was placed from, and its speed in km/h (migration 024) ───────

def test_a_placed_reading_carries_the_fix_it_was_placed_from():
    """Stored with the HDOP of the fix that placed it, not the UI's latest.

    The frontend wrote every reading with whatever fix the store held when the
    batch arrived, up to a scan cycle away from the one the engine placed it
    from. The engine now says which fix that was.
    """
    h = _handler()
    now = time.time()
    h._record_fix(13.000, 100.0, when=now - 3.0, quality={"hdop": 0.9, "satellites": 11, "speed_kmh": 30.0})
    h._record_fix(13.001, 100.0, when=now - 2.0, quality={"hdop": 3.5, "satellites": 5, "speed_kmh": 32.0})
    near_first = {"bssid": "AA", "heard_at": now - 2.8}
    unplaced = {"bssid": "BB", "heard_at": now - 60}
    legacy = {"bssid": "CC"}
    h._publish_aps([near_first, unplaced, legacy], 13.001, 100.0, simulated=False)
    assert near_first["fix_at"] == now - 3.0
    assert near_first["fix_hdop"] == 0.9 and near_first["fix_satellites"] == 11
    assert near_first["fix_speed_kmh"] == 30.0
    # No position, so no fix to name; and a reading with no time names none.
    assert "fix_at" not in unplaced and "fix_at" not in legacy


def test_a_fix_with_no_quality_recorded_still_names_its_time():
    h = _handler()
    h._record_fix(13.0, 100.0, when=10.0)
    near = h._fix_near(10.5)
    assert near["fix_at"] == 10.0 and near["fix_hdop"] is None
    assert h._fix_near(30.0) == {} and h._fix_near(None) == {}


def test_two_fixes_at_one_instant_do_not_break_the_lookup():
    # Entries hold a dict, which does not order: sorting whole tuples raised
    # TypeError the moment two fixes shared a time and a position.
    h = _handler()
    h._record_fix(13.0, 100.0, when=10.0, quality={"hdop": 1.0})
    h._record_fix(13.0, 100.0, when=10.0, quality={"hdop": 2.0})
    assert h._position_at(10.0) == (13.0, 100.0)
    assert h._fix_near(10.0)["fix_at"] == 10.0


def test_speed_is_sent_in_km_h_converted_from_the_receivers_knots():
    """NMEA RMC speed over ground is knots; the simulator's speed is km/h.

    Stored unlabelled, a real survey's speeds read 1.85 times too fast as km/h.
    """
    assert IPCHandler._speed_kmh({"speed": 10.0}) == 18.52
    assert IPCHandler._speed_kmh({"speed": 40.0}, simulated=True) == 40.0
    assert IPCHandler._speed_kmh({"speed": None}) is None
    assert IPCHandler._speed_kmh({}) is None
    assert IPCHandler._speed_kmh({"speed": float("nan")}) is None
    assert IPCHandler._speed_kmh({"speed": True}) is None
    q = IPCHandler._fix_quality({"hdop": 1.1, "satellites": 8, "speed": 5.0})
    assert q == {"hdop": 1.1, "satellites": 8, "speed_kmh": 9.26}


def test_the_interval_of_a_running_scan_can_be_changed_and_stays_bounded():
    h = _handler()
    h.scan_interval = 3.0
    h._handle_set_scan_interval({"scan_interval": 2.0})
    assert h.scan_interval == 2.0
    h._handle_set_scan_interval({"scan_interval": -1})
    assert h.scan_interval == 0.5
    h._handle_set_scan_interval({})
    assert h.scan_interval == 0.5, "a missing value keeps the current one"


# ── Read when the scan is done ─────────────────────────────────────────────
#
# The loop asked for a scan, slept the interval, read, then slept another half
# second: about 4 s a cycle at the default 3 s on the December 2026 surveys,
# while the BE200 finishes a scan in 2.2-3.3 s. It now reads on the adapter's
# scan-complete notice, and keeps the interval as the gap between scan requests.

import threading  # noqa: E402

from ipc import survey  # noqa: E402


class _Radio:
    """PyWiFi stand-in: a scan 'finishes' `scan_s` after it is asked for."""

    def __init__(self, notifier=None, scan_s=0.05):
        self.notifier, self.scan_s = notifier, scan_s
        self.asked, self.read = [], []
        self.last_error = None

    def has_interface(self):
        return True

    def trigger_scan(self):
        self.asked.append(time.monotonic())
        if self.notifier is not None and self.scan_s is not None:
            threading.Timer(self.scan_s, self.notifier.notice,
                            args=(wlan_api._WLAN_NOTIFICATION_SOURCE_ACM,
                                  wlan_api._ACM_SCAN_COMPLETE, None)).start()

    def get_results(self):
        self.read.append(time.monotonic())
        return []


def _cycles(radio, notifier, interval, scans=4, stop_after=None):
    h = _handler()
    h.wifi = radio
    h.gps = type("G", (), {"get_position": lambda self: None})()
    h._validate_gps = lambda *a, **k: (None, None)
    h.scanning, h.simulating, h._scan_run, h.scan_interval = True, False, 1, interval
    stop = threading.Event()
    loop = threading.Thread(target=h._wifi_cycles, args=(1, stop, notifier), daemon=True)
    started = time.monotonic()
    loop.start()
    deadline = started + (stop_after if stop_after is not None else 10)
    while len(radio.asked) < scans and time.monotonic() < deadline:
        time.sleep(0.01)
    if stop_after is not None:
        while time.monotonic() < deadline:
            time.sleep(0.01)
    stop.set()
    h.scanning = False
    stopped = time.monotonic()
    loop.join(2)
    return loop, time.monotonic() - stopped


def _gaps(times):
    return [b - a for a, b in zip(times, times[1:])]


def test_results_are_read_as_soon_as_the_scan_is_done():
    n = wlan_api.ScanNotifier()
    radio = _Radio(n, scan_s=0.05)
    _cycles(radio, n, interval=0.4)
    waits = [r - a for a, r in zip(radio.asked, radio.read)]
    assert waits and all(w < 0.3 for w in waits), waits


def test_the_interval_is_the_gap_between_scan_requests():
    n = wlan_api.ScanNotifier()
    radio = _Radio(n, scan_s=0.05)
    _cycles(radio, n, interval=0.4)
    gaps = _gaps(radio.asked)
    # No more often than the interval, and no half second on top of it.
    assert gaps and all(0.38 <= g < 0.7 for g in gaps), gaps


def test_a_scan_longer_than_the_interval_is_not_asked_for_again_before_it_ends():
    # Once the adapter has been seen to send notices; before that the wait is
    # the interval, as it always was (the test below).
    n = wlan_api.ScanNotifier()
    n.heard = 1
    radio = _Radio(n, scan_s=0.4)
    _cycles(radio, n, interval=0.05)
    gaps = _gaps(radio.asked)
    assert gaps and all(g >= 0.38 for g in gaps), gaps
    assert all(g < 0.8 for g in gaps), gaps      # and at once after it does


def test_without_notices_the_loop_reads_on_the_interval_without_the_extra_half_second():
    radio = _Radio(None)
    _cycles(radio, None, interval=0.3)
    waits = [r - a for a, r in zip(radio.asked, radio.read)]
    assert waits and all(w >= 0.28 for w in waits), waits
    gaps = _gaps(radio.asked)
    assert gaps and all(g < 0.6 for g in gaps), gaps


def test_an_adapter_that_never_sends_a_notice_costs_no_more_than_the_interval():
    n = wlan_api.ScanNotifier()                    # opened, but the driver says nothing
    radio = _Radio(n, scan_s=None)
    _cycles(radio, n, interval=0.3)
    waits = [r - a for a, r in zip(radio.asked, radio.read)]
    assert waits and all(w < 0.6 for w in waits), waits
    assert n.heard == 0


def test_stop_wakes_a_loop_waiting_for_a_scan_to_end():
    n = wlan_api.ScanNotifier()
    n.heard = 1                                    # notices work: it waits up to 4 s
    radio = _Radio(n, scan_s=None)
    loop, took = _cycles(radio, n, interval=3.0, scans=1, stop_after=0.3)
    assert not loop.is_alive() and took < 1.0, took
    assert survey.SCAN_COMPLETE_TIMEOUT_S == 4.0


def test_only_a_scan_ending_on_the_scanned_adapter_counts():
    guid = "da6f1dbb-0ee2-484d-b30e-730b54ea35e6"
    n = wlan_api.ScanNotifier("{" + guid.upper() + "}")
    acm = wlan_api._WLAN_NOTIFICATION_SOURCE_ACM
    n.notice(acm, wlan_api._ACM_SCAN_COMPLETE, "00000000-0000-0000-0000-000000000000")
    n.notice(acm, 21, guid)                        # some other ACM notice
    n.notice(0x10, wlan_api._ACM_SCAN_COMPLETE, guid)  # another source
    assert n.heard == 0 and not n.wait(0.05)
    n.notice(acm, wlan_api._ACM_SCAN_FAIL, guid)
    assert n.heard == 1 and n.failed == 1 and n.wait(0.05)
    n.arm()
    assert not n.wait(0.05), "arm() forgets the earlier scan's notice"


def test_a_survey_started_with_no_adapter_hears_only_the_one_it_finds():
    """Opened with no adapter to name, the notifier heard every adapter, and
    kept doing so once one was found: with a second adapter beside it, the
    first loop's wait ended on that adapter's scans and counted its failed
    scans as its own."""
    found = "{0000aaaa-0000-0000-0000-00000000a1a1}"
    other = "{0000aaaa-0000-0000-0000-00000000b0b0}"
    acm = wlan_api._WLAN_NOTIFICATION_SOURCE_ACM
    n = wlan_api.ScanNotifier()
    n.notice(acm, wlan_api._ACM_SCAN_FAIL, other)
    assert n.heard == 1, "with no adapter named, every adapter's notice counts"
    radio = _Radio(n, scan_s=None)
    radio.has_interface = lambda: False
    radio._iface_guid = lambda: found
    h = _handler()
    h.wifi = radio
    h.gps = type("G", (), {"get_position": lambda self: None})()
    h._validate_gps = lambda *a, **k: (None, None)
    h.scanning, h.simulating, h._scan_run, h.scan_interval = True, False, 1, 0.05
    h._find_wifi_interface = lambda: True
    h._run_wait = lambda stop, seconds: setattr(h, "scanning", False)
    h._wifi_cycles(1, threading.Event(), n)
    assert radio.asked, "the adapter found was scanned"
    assert n.heard == 0 and n.failed == 0, "the other adapter's notice was forgotten"
    n.notice(acm, wlan_api._ACM_SCAN_FAIL, other)
    assert n.heard == 0 and n.failed == 0 and not n.wait(0.05)
    n.notice(acm, wlan_api._ACM_SCAN_COMPLETE, found.upper())
    assert n.heard == 1 and n.wait(0.05)


def test_no_notifier_where_the_wlan_api_cannot_be_loaded():
    saved = wlan_api._load
    wlan_api._load = lambda: None
    try:
        assert wlan_api.ScanNotifier().open() is False
    finally:
        wlan_api._load = saved
    wlan_api.ScanNotifier().close()                # closing one never opened is harmless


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
