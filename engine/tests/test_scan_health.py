"""A radio that stopped scanning is reported, and an empty street is not.

    python engine/tests/test_scan_health.py
    python -m pytest engine/tests/test_scan_health.py

Needs no adapter: WlanScan, the scan-complete notices and the readings are
scripted.

Why this exists.

A survey publishes what each scan newly heard, and a cycle that heard nothing
publishes nothing -- which is also exactly what a radio in airplane mode, or
one that did not come back properly after resume, looks like. PyWiFi throws
WlanScan's return code away, the loop counted no missed scan-complete notices,
and the count of readings that were only the OS's cached copy was never read.
These tests hold the distinction `scanner.scan_health` draws: a scan that did
not happen is a stall after enough of them; a scan that completed and heard
nothing new is a result.
"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import scan_health, wlan_api  # noqa: E402
from scanner.scan_health import CycleOutcome, ScanHealth  # noqa: E402
from ipc import survey  # noqa: E402
from ipc.handler import IPCHandler  # noqa: E402

RADIO_OFF = 0x80342002


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _health(cycles=5, seconds=15.0):
    clock = _Clock()
    return ScanHealth(cycles, seconds, clock=clock), clock


def _feed(h, clock, outcome, n, step=3.0):
    """`n` cycles of `outcome`, `step` seconds apart; the transitions they caused."""
    out = []
    for _ in range(n):
        change = h.record(outcome)
        if change:
            out.append(change)
        clock.t += step
    return out


# ── WlanScan's return code ──────────────────────────────────────────────────

class _Ctrl:
    _handle = object()

    def __init__(self, rc):
        self.rc, self.calls = rc, 0

    def _wlan_scan(self, handle, guid_ref):
        self.calls += 1
        return self.rc


class _PyIface:
    def __init__(self, rc):
        self._wifi_ctrl = _Ctrl(rc)
        import ctypes
        self._raw_obj = {"guid": ctypes.c_ulong(7), "name": "Test adapter"}
        self.public_scans = 0

    def scan(self):
        self.public_scans += 1


def _scanner(iface):
    try:
        from scanner import wifi
    except ImportError:          # no pywifi on this machine
        return None
    s = object.__new__(wifi.WiFiScanner)
    s.iface, s.running, s.last_scan_rc = iface, True, None
    return s


def test_a_refused_wlanscan_is_surfaced_not_discarded():
    # PyWiFi's restype typo returns the DWORD as a signed int: radio-off arrives negative.
    signed = RADIO_OFF - (1 << 32)
    iface = _PyIface(signed)
    s = _scanner(iface)
    if s is None:
        return
    assert s.trigger_scan() == RADIO_OFF
    assert s.last_scan_rc == RADIO_OFF and iface._wifi_ctrl.calls == 1
    assert iface.public_scans == 0, "the request is made once, through PyWiFi's own helper"


def test_an_accepted_wlanscan_is_zero():
    iface = _PyIface(0)
    s = _scanner(iface)
    if s is None:
        return
    assert s.trigger_scan() == 0 and s.last_scan_rc == 0


def test_without_pywifis_internals_the_public_scan_runs_and_the_code_is_unknown():
    class Bare:
        scans = 0

        def scan(self):
            Bare.scans += 1
    s = _scanner(Bare())
    if s is None:
        return
    assert s.trigger_scan() is None and s.last_scan_rc is None
    assert Bare.scans == 1


def test_a_stopped_scanner_asks_for_nothing():
    iface = _PyIface(0)
    s = _scanner(iface)
    if s is None:
        return
    s.running = False
    assert s.trigger_scan() is None and iface._wifi_ctrl.calls == 0


def test_scan_error_codes_are_named_and_keep_their_number():
    text = scan_health.describe_scan_error(RADIO_OFF - (1 << 32))
    assert "radio is off" in text and "0x80342002" in text
    assert "busy" in scan_health.describe_scan_error(170) and "170" in scan_health.describe_scan_error(170)
    assert scan_health.describe_scan_error(1234) == "WlanScan error 1234"


# ── What a cycle says about the radio ──────────────────────────────────────

def test_each_cycle_is_judged_on_whether_the_scan_happened():
    v = lambda **k: CycleOutcome(**k).verdict()  # noqa: E731
    assert v(request_rc=5023) == ("bad", "scan_request_refused")
    assert v(request_rc=0, failed=True) == ("bad", "scan_failed")
    assert v(request_rc=0, completed=False) == ("bad", "scan_not_completed")
    # Completed and nothing new: an empty street, not a stall.
    assert v(request_rc=0, completed=True, fresh=0, stale=12) == ("good", None)
    assert v(completed=None, fresh=3) == ("good", None)
    # No word on completion and nothing newly heard: an empty road or a dead
    # radio, and nothing in the cycle says which.
    assert v(completed=None, stale=12) == ("unsure", "no_fresh_readings")
    assert v(request_rc=0, completed=None) == ("unsure", "nothing_listed")
    # Fresh readings outrank a refusal: the radio is hearing (Windows scans on
    # its own, and a handle gone stale after resume refuses every request).
    assert v(request_rc=6, fresh=2) == ("good", None)
    assert "stop and start" in scan_health.describe_scan_error(6)


# ── Stall and recovery ─────────────────────────────────────────────────────

def test_repeated_refusals_become_one_stall_warning_after_n_cycles_and_15_s():
    h, clock = _health()
    changes = _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 4, step=5.0)
    assert changes == [], "four cycles is not yet a stall, however long they took"
    changes = _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 1)
    assert len(changes) == 1 and changes[0][0] == "stalled"
    p = changes[0][1]
    assert p["reason"] == "scan_request_refused" and p["error_code"] == "0x80342002"
    assert p["cycles"] == 5 and p["seconds"] == 20.0 and p["refused_requests"] == 5
    assert "airplane mode" in p["message"] and "not evidence" in p["message"]
    assert p["recoverable"] is True
    # Said once, not every cycle.
    assert _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 10) == []


def test_at_the_default_interval_the_warning_comes_on_the_sixth_cycle():
    # A refused request is not waited on, so cycles run at the 3 s interval:
    # five of them span 12 s, under the floor; the sixth reaches 15 s.
    h, clock = _health()
    assert _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 5) == []
    changes = _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 1)
    assert [c[0] for c in changes] == ["stalled"] and changes[0][1]["seconds"] == 15.0


def test_fast_cycles_need_the_time_floor_too():
    h, clock = _health()
    # 0.5 s interval: five refusals in 2 s is a busy driver, not a stall.
    assert _feed(h, clock, CycleOutcome(request_rc=170), 20, step=0.5) == []
    changes = _feed(h, clock, CycleOutcome(request_rc=170), 12, step=0.5)
    assert [c[0] for c in changes] == ["stalled"]


def test_missed_scan_complete_notices_become_a_stall():
    h, clock = _health()
    changes = _feed(h, clock, CycleOutcome(request_rc=0, completed=False), 6, step=4.0)
    assert [c[0] for c in changes] == ["stalled"]
    assert changes[0][1]["reason"] == "scan_not_completed"
    assert changes[0][1]["notice_timeouts"] == 5


def test_failed_scans_become_a_stall():
    h, clock = _health()
    changes = _feed(h, clock, CycleOutcome(request_rc=0, completed=True, failed=True), 6)
    assert [c[0] for c in changes] == ["stalled"]
    assert changes[0][1]["reason"] == "scan_failed"


def test_a_frozen_cache_without_notices_is_said_as_not_known():
    # A driver that sends no notices: the OS keeps listing access points, and
    # has re-heard none of them.
    h, clock = _health()
    changes = _feed(h, clock, CycleOutcome(request_rc=0, completed=None, stale=40), 6)
    assert [c[0] for c in changes] == ["stalled"]
    p = changes[0][1]
    assert p["reason"] == "no_fresh_readings" and p["certain"] is False
    assert p["message"].startswith("It is not known whether") and "airplane mode" in p["message"]


OLD, NONE = CycleOutcome(request_rc=0, stale=5), CycleOutcome(request_rc=0)
HEARD, REFUSED = CycleOutcome(request_rc=0, fresh=2), CycleOutcome(request_rc=RADIO_OFF)


def _told(h, clock, *stretches):
    """(what, certain) for each change over `stretches` of (outcome, cycles)."""
    return [(what, p.get("certain")) for outcome, n in stretches for what, p in _feed(h, clock, outcome, n)]


def test_leaving_town_without_notices_is_never_a_certain_stall():
    # A minute of old rows, then none at all for 19 minutes, then a network.
    h, clock = _health()
    start = clock.t
    told = _told(h, clock, (HEARD, 1), (OLD, 20), (NONE, 380))
    assert told == [("stalled", False)], told
    changes = _feed(h, clock, HEARD, 1)
    assert [c[0] for c in changes] == ["resumed"] and h.state is None
    assert "was not scanning" not in changes[0][1]["message"], "not claimed afterwards either"
    assert changes[0][1]["stalled_seconds"] == clock.t - 3 - (start + 3)


def test_a_radio_that_died_silently_is_not_taken_for_an_empty_road():
    # No notices, no error, and Windows dropped its list at once: this read as
    # scanning, and the road after it as surveyed.
    h, clock = _health()
    assert _told(h, clock, (HEARD, 5), (NONE, 6)) == [("stalled", False)]
    assert _told(h, clock, (HEARD, 1), (NONE, 5)) == [("resumed", None)], "a short quiet says nothing"


def test_a_refusal_outranks_not_knowing_and_accepted_requests_end_it():
    h, clock = _health()
    assert _told(h, clock, (HEARD, 1), (NONE, 10)) == [("stalled", False)]
    changes = _feed(h, clock, REFUSED, 8)
    assert [(c[0], c[1]["certain"], c[1]["seconds"]) for c in changes] == [("stalled", True, 15.0)], "from the first refusal"
    # Switched on again on an empty road: no longer known to be off.
    changes = _feed(h, clock, NONE, 8)
    assert [(c[0], c[1]["certain"], c[1]["seconds"]) for c in changes] == [("stalled", False, 15.0)]
    assert _told(h, clock, (HEARD, 1)) == [("resumed", None)]


def test_refusals_minutes_apart_are_not_one_stall():
    # Three, twenty quiet minutes, three more: dated from the first, all of it was an outage.
    h, clock = _health()
    assert _told(h, clock, (REFUSED, 3), (NONE, 400), (REFUSED, 3)) == [("stalled", False)]


def test_with_notices_an_empty_road_after_town_says_nothing():
    h, clock = _health()
    done = lambda stale: CycleOutcome(request_rc=0, completed=True, stale=stale)  # noqa: E731
    assert _told(h, clock, (HEARD, 1), (done(5), 20), (done(0), 380)) == []


def test_an_empty_area_with_completed_scans_is_never_a_stall():
    h, clock = _health()
    assert _feed(h, clock, CycleOutcome(request_rc=0, completed=True), 100) == []
    assert _feed(h, clock, CycleOutcome(request_rc=0, completed=True, stale=30), 100) == []
    assert not h.stalled


def test_a_completed_scan_resets_a_streak_that_had_not_yet_stalled():
    h, clock = _health()
    _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 4)
    _feed(h, clock, CycleOutcome(request_rc=0, completed=True), 1)
    assert _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 4) == []


def test_fresh_readings_after_a_stall_are_reported_as_recovery_once():
    h, clock = _health()
    _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 6)
    assert h.stalled
    changes = _feed(h, clock, CycleOutcome(request_rc=0, completed=True, fresh=9), 3)
    assert [c[0] for c in changes] == ["resumed"]
    p = changes[0][1]
    assert p["fresh"] == 9 and p["stalled_cycles"] == 6 and p["stalled_seconds"] >= 15
    assert not h.stalled and h.last_rc is None


def test_a_later_stall_does_not_carry_the_earlier_error_code():
    h, clock = _health()
    _feed(h, clock, CycleOutcome(request_rc=RADIO_OFF), 6)
    _feed(h, clock, CycleOutcome(request_rc=0, fresh=1), 1)
    changes = _feed(h, clock, CycleOutcome(request_rc=0, completed=False), 6, step=4.0)
    assert changes[0][1]["error_code"] is None
    assert changes[0][1]["refused_requests"] == 0


# ── In the survey loop ──────────────────────────────────────────────────────

class _Radio:
    """PyWiFi stand-in driven by a script of (rc, results, stale, last_error)."""

    def __init__(self, script, notifier=None):
        self.script, self.notifier = list(script), notifier
        self.i = 0
        self.last_error = None
        self.stale_skipped = 0

    def has_interface(self):
        return True

    def _step(self):
        return self.script[min(self.i, len(self.script) - 1)]

    def trigger_scan(self):
        rc = self._step()[0]
        if rc == 0 and self.notifier is not None:
            self.notifier.notice(wlan_api._WLAN_NOTIFICATION_SOURCE_ACM,
                                 wlan_api._ACM_SCAN_COMPLETE, None)
        return rc

    def get_results(self):
        _, results, stale, error = self._step()
        self.i += 1
        self.stale_skipped, self.last_error = stale, error
        return list(results)


def _run_loop(radio, notifier=None, cycles=12):
    h = object.__new__(IPCHandler)
    h.emitted = []
    h.emit = lambda event, data=None: h.emitted.append((event, data))
    h._ap_cache = {}
    h._publish_aps = lambda results, lat, lon, simulated, run=None: h.emitted.append(("aps_batch", results))
    h.wifi = radio
    h.gps = type("G", (), {"get_position": lambda self: None})()
    h._validate_gps = lambda *a, **k: (None, None)
    h.scanning, h.simulating, h._scan_run, h.scan_interval = True, False, 1, 0.5
    stop = threading.Event()
    saved = survey.ScanHealth
    # Three cycles and no time floor, so the loop runs at test speed; the
    # thresholds themselves are held by the tests above.
    survey.ScanHealth = lambda: saved(3, 0.0)
    # From __dict__, so the staticmethod itself is put back: read off the class it
    # is a plain function, and restored as one it became a method, and every later
    # test's loop got `self` as its stop event and ended at its first wait.
    saved_wait = survey.SurveyMixin.__dict__["_run_wait"]
    survey.SurveyMixin._run_wait = staticmethod(lambda stop, seconds: None)
    try:
        loop = threading.Thread(target=h._wifi_cycles, args=(1, stop, notifier), daemon=True)
        loop.start()
        deadline = time.monotonic() + 5
        while radio.i < cycles and time.monotonic() < deadline:
            time.sleep(0.005)
        h.scanning = False
        stop.set()
        loop.join(2)
    finally:
        survey.ScanHealth = saved
        survey.SurveyMixin._run_wait = saved_wait
    return [e for e, _ in h.emitted], h.emitted


AP = {"bssid": "00:00:5E:00:53:01"}


def test_the_loop_warns_when_the_radio_is_off_and_keeps_recording_after():
    radio = _Radio([(RADIO_OFF, [], 0, None)] * 5 + [(0, [AP], 0, None)] * 3)
    names, emitted = _run_loop(radio, cycles=8)
    assert names.count("scan_stalled") == 1 and names.count("scan_resumed") == 1
    assert names.index("scan_stalled") < names.index("scan_resumed") < names.index("aps_batch")
    payload = dict(emitted)["scan_stalled"]
    assert payload["error_code"] == "0x80342002"
    assert "scan_stopped" not in names, "a stall is a warning; the survey carries on"


def test_the_loop_never_warns_about_an_empty_street():
    n = wlan_api.ScanNotifier()
    n.heard = 1                     # notices work, and every scan completes
    radio = _Radio([(0, [], 5, None)], notifier=n)
    names, _ = _run_loop(radio, notifier=n, cycles=12)
    assert "scan_stalled" not in names


def test_a_lost_adapter_is_scan_errors_to_report_not_a_stall():
    radio = _Radio([(0, [], 0, "the adapter this survey runs on is no longer connected")])
    names, _ = _run_loop(radio, cycles=12)
    assert "scan_error" in names and "scan_stalled" not in names


def test_a_stall_says_why_in_words_of_its_own_for_the_record():
    radio = _Radio([(RADIO_OFF, [], 0, None)] * 5)
    _, emitted = _run_loop(radio, cycles=5)
    why = dict(emitted)["scan_stalled"]["why"]
    assert why.startswith("Windows refused the scan request: the radio is off"), why


def test_an_adapter_fault_ends_a_run_of_bad_scans_it_interrupts():
    """Bad cycles before the fault and after it are not one run: the stall was
    dated from the first of them, over the stretch the fault already covers."""
    lost = (0, [], 0, "the adapter this survey runs on is no longer connected")
    radio = _Radio([(RADIO_OFF, [], 0, None)] * 2 + [lost] * 2 + [(RADIO_OFF, [], 0, None)] * 2
                   + [(0, [AP], 0, None)] * 2)
    names, _ = _run_loop(radio, cycles=8)
    assert "scan_stalled" not in names, names
    assert names.count("scan_error") == 2, "the fault and its end"


# ── Hidden networks and the dedup are untouched ────────────────────────────

def test_a_hidden_network_and_a_repeated_reading_are_handled_as_before():
    try:
        from scanner import wifi
    except ImportError:
        return
    s = object.__new__(wifi.WiFiScanner)
    s.tracker, s.last_error, s.running = wifi.ApTracker(), None, True
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    s._heard_at, s.stale_skipped = {}, 0

    class Iface:
        _raw_obj = {"guid": "{da6f1dbb-0ee2-484d-b30e-730b54ea35e6}"}

        def name(self):
            return "Test adapter"

        def scan_results(self):
            return []
    s.iface = Iface()
    hidden = "00:00:5E:00:53:0A"
    row = {"ssid": "\x00\x00\x00", "rssi": -60, "frequency": 2437000, "heard_at": 50.0,
           "encryption": "WPA2", "is_vulnerable": False}
    saved = wifi.wlan_api.scan_networks
    wifi.wlan_api.scan_networks = lambda guid=None: {hidden: dict(row)}
    try:
        first = s.get_results()
        fresh_count = s.stale_skipped
        again = s.get_results()
    finally:
        wifi.wlan_api.scan_networks = saved
    assert len(first) == 1 and first[0]["ssid"] == "" and fresh_count == 0
    assert again == [], "the same reading is not published twice"
    assert s.stale_skipped == 1, "and is counted as stale for the stall check"


def test_the_stale_count_is_this_cycles_even_when_the_cycle_ends_early():
    try:
        from scanner import wifi
    except ImportError:
        return
    s = object.__new__(wifi.WiFiScanner)
    s.iface, s.running, s.last_error, s.stale_skipped = None, True, None, 7
    assert s.get_results() == [] and s.stale_skipped == 0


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
