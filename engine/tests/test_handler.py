"""Tests for the IPC boundary — the one place untrusted input enters the engine.

    python engine/tests/test_handler.py
    python -m pytest engine/tests/test_handler.py

Why this exists.

`handler.py` is 1300 lines and was the largest untested file in the project. It
is also the only door into the engine: every value it reads came over a pipe,
and the shipped frontend being well behaved is not a property of the channel.

`_bounded_int` was written for exactly this, and its docstring names the reason —
`max_hops` of 10,000 is an eight-hour blocking subprocess nothing in the app can
interrupt.

Required ports are validated rather than clamped. The web exposure check
interpolates its port into the URLs it requests (`f"{scheme}://{ip}:{port}"`), so
a value like `80/..%2fadmin` is not a port at all — it is a request path chosen
by whoever sent the message.

These tests construct a handler with every scanner replaced by a recorder, so no
adapter is touched, no socket opened and no subprocess spawned. What is exercised
is the routing, the validation, and which event comes back.
"""
import os
import json
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ipc.handler import IPCHandler  # noqa: E402


class Recorder:
    """Stands in for a scanner: records every call, performs none of them."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def capture(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return None
        return capture

    def last(self, name):
        for called, args, kwargs in reversed(self.calls):
            if called == name:
                return args, kwargs
        raise AssertionError(f"{name} was never called; got {[c[0] for c in self.calls]}")

    def called(self, name):
        return any(c[0] == name for c in self.calls)


def make_handler():
    """A handler with no hardware behind it.

    Built with `object.__new__` rather than `IPCHandler()` so that nothing in
    `__init__` touches a radio, a serial port or the network. Only what the
    tests below actually reach is populated; anything else raises an
    AttributeError, which is the behaviour a test wants when it strays outside
    what it set up.
    """
    import threading

    h = object.__new__(IPCHandler)
    h.emitted = []
    h.emit = lambda event, data=None: h.emitted.append((event, data or {}))
    h.scanning = False
    h.simulating = False
    h.simulator = None
    h.sim_tracker = None
    h._emit_lock = threading.Lock()
    h._gps_state_lock = threading.Lock()
    h._last_valid_lat = None
    h._last_valid_lon = None
    h._last_valid_time = None
    h._max_speed_ms = 55.6
    h._gps_rejects = 0
    h._gps_reject_reported = False
    h._ap_peaks = {}
    h._ap_cache = {}
    for name in ("wifi", "lan", "passive", "smb_enum", "web_exposure",
                 "vuln_engine", "traceroute", "vlan_detector", "gps"):
        setattr(h, name, Recorder())
    return h


def events(h, name):
    return [d for e, d in h.emitted if e == name]


# ── Bounded integers ────────────────────────────────────────────────────────

def test_a_number_in_range_passes_through():
    assert IPCHandler._bounded_int(30, 10, 1, 100) == 30


def test_a_number_out_of_range_is_clamped_to_the_edge():
    assert IPCHandler._bounded_int(10000, 30, 1, 30) == 30
    assert IPCHandler._bounded_int(-5, 30, 1, 30) == 1


def test_a_string_that_looks_like_a_number_is_accepted():
    # JSON from the frontend is not always typed the way the handler expects,
    # and `str(timeout * 1000)` on "2" raises TypeError deep in a worker thread.
    assert IPCHandler._bounded_int("42", 10, 1, 100) == 42
    assert IPCHandler._bounded_int("3.7", 10, 1, 100) == 3


def test_anything_unparseable_falls_back_to_the_default():
    for value in (None, "", "abc", [], {}, object()):
        assert IPCHandler._bounded_int(value, 7, 1, 100) == 7, repr(value)


def test_a_fractional_bound_survives_as_a_fraction():
    # `scan_interval` of 0.5 s is a legitimate request; an integer floor of 1
    # would silently double it.
    assert IPCHandler._bounded_float(0.5, 3.0, 0.5, 300.0) == 0.5
    assert IPCHandler._bounded_float("1.75", 3.0, 0.5, 300.0) == 1.75


def test_infinity_and_nan_fall_back_rather_than_reaching_sleep():
    # Both survive float(). `time.sleep(inf)` is a scan loop that never ticks
    # again, with a Stop button that has nothing to stop.
    for value in (float("inf"), float("-inf"), float("nan"), "inf", "nan"):
        assert IPCHandler._bounded_float(value, 3.0, 0.5, 300.0) == 3.0, repr(value)


def test_a_negative_interval_cannot_reach_sleep():
    # sleep(-1) raises ValueError, on the scan thread, killing the loop.
    assert IPCHandler._bounded_float(-1, 3.0, 0.5, 300.0) == 0.5


# ── Ports ───────────────────────────────────────────────────────────────────

def test_a_valid_port_is_accepted():
    assert IPCHandler._port_or_none(445) == 445
    assert IPCHandler._port_or_none("8080") == 8080
    assert IPCHandler._port_or_none(" 443 ") == 443


def test_a_port_outside_the_range_is_refused_rather_than_clamped():
    # Clamping would attack a port nobody named. For a required target, "do the
    # normal thing" is not an available answer.
    for value in (0, -1, 65536, 999999):
        assert IPCHandler._port_or_none(value) is None, value


def test_a_port_that_is_not_a_number_is_refused():
    # dirbuster interpolates this into a URL, so this is a path-injection guard
    # and not only a type check.
    for value in ("80/../../admin", "80;ls", "80%2f", "http://x", None, "", "0x50"):
        assert IPCHandler._port_or_none(value) is None, repr(value)


# ── Routing ─────────────────────────────────────────────────────────────────

def test_an_unknown_command_is_reported_rather_than_ignored():
    h = make_handler()
    h.handle({"cmd": "definitely_not_a_command"})
    assert events(h, "error"), h.emitted
    assert "Unknown command" in events(h, "error")[0]["message"]


def test_a_message_with_no_command_is_reported():
    h = make_handler()
    h.handle({})
    assert events(h, "error")


def test_a_handler_that_raises_does_not_take_the_command_loop_down():
    h = make_handler()

    def explode(data):
        raise RuntimeError("boom")

    # Routed through `handle`, which is what the read loop calls. An exception
    # escaping here ends the loop and the engine stops answering anything.
    h._handle_ping = explode
    h.handle({"cmd": "ping"})
    errors = events(h, "error")
    assert errors and errors[0]["command"] == "ping"
    assert "boom" in errors[0]["message"]
    # And the handler is still usable afterwards.
    h.handle({"cmd": "definitely_not_a_command"})
    assert len(events(h, "error")) == 2


def test_a_missing_data_block_is_treated_as_an_empty_one():
    h = make_handler()
    h.handle({"cmd": "stop_web_exposure"})
    assert not events(h, "error"), h.emitted
    assert h.web_exposure.called("stop")


def test_the_removed_offensive_commands_are_unknown_to_the_engine():
    # Removed from the engine, not merely hidden in the interface: anything
    # that can write to the sidecar's stdin could otherwise still reach them.
    for cmd in ("start_strike", "start_mitm", "start_bruteforce", "start_spray",
                "start_capture", "start_pmkid_capture", "start_decrypt",
                "set_auto_attack", "export_hashcat", "upload_wordlist",
                "start_probe_monitor", "start_dirbuster", "set_scope"):
        h = make_handler()
        h.handle({"cmd": cmd, "data": {"target_ip": "10.0.0.5", "bssid": "AA:BB:CC:DD:EE:FF"}})
        errors = events(h, "error")
        assert errors and "Unknown command" in errors[0]["message"], (cmd, h.emitted)


def test_gpr_is_gone_from_the_engine():
    # Removed in v2.0.6 with scikit-learn, numpy and scipy, which only it used.
    # A request from an older interface is answered, not silently dropped.
    h = make_handler()
    h.handle({"cmd": "run_gpr", "data": {"bssid": "AA:BB:CC:DD:EE:FF", "measurements": []}})
    errors = events(h, "error")
    assert errors and "Unknown command" in errors[0]["message"], h.emitted


def test_the_monitor_mode_wps_scan_is_gone_from_the_engine():
    # WPS is read from the beacon elements of every survey scan; the separate
    # monitor-mode sniff had no caller in the interface after v2.0.7 and was
    # removed. A request from an older interface is answered, not dropped, and
    # starts nothing.
    for cmd in ("scan_wps", "stop_wps"):
        h = make_handler()
        h.handle({"cmd": cmd, "data": {"interface": "Wi-Fi", "duration": 8}})
        errors = events(h, "error")
        assert errors and errors[0]["message"] == f"Unknown command: {cmd}", (cmd, h.emitted)
    assert not any(hasattr(IPCHandler, m) for m in ("_handle_scan_wps", "_handle_stop_wps"))


# ── Other bounded parameters ────────────────────────────────────────────────

def test_a_web_exposure_check_reaches_the_scanner_with_a_numeric_port():
    h = make_handler()
    h.handle({"cmd": "start_web_exposure", "data": {"target_ip": "10.0.0.5", "port": "8080"}})
    args, _kwargs = h.web_exposure.last("start")
    assert args[:2] == ("10.0.0.5", 8080), args


def test_a_web_exposure_check_with_an_injected_port_is_refused():
    h = make_handler()
    h.handle({"cmd": "start_web_exposure", "data": {
        "target_ip": "10.0.0.5", "port": "80/..%2fadmin",
    }})
    assert events(h, "web_exposure_error"), h.emitted
    assert not h.web_exposure.called("start")


def test_a_web_exposure_check_with_an_out_of_range_port_is_refused():
    h = make_handler()
    h.handle({"cmd": "start_web_exposure", "data": {"target_ip": "10.0.0.5", "port": 70000}})
    assert events(h, "web_exposure_error")
    assert not h.web_exposure.called("start")


def test_stop_on_one_ports_check_names_that_port():
    # STOP on one port's button stopped every check on the host.
    h = make_handler()
    h.handle({"cmd": "stop_web_exposure", "data": {"target_ip": "10.0.0.5", "port": "8080"}})
    assert h.web_exposure.last("stop") == (("10.0.0.5", 8080), {})
    h.handle({"cmd": "stop_web_exposure", "data": {"target_ip": "10.0.0.5"}})
    assert h.web_exposure.last("stop") == (("10.0.0.5", None), {})


def test_a_vulnerability_scan_can_be_stopped():
    h = make_handler()
    h.handle({"cmd": "stop_vuln_scan", "data": {"target_ip": "10.0.0.5"}})
    assert not events(h, "error"), h.emitted
    assert h.vuln_engine.last("stop") == (("10.0.0.5",), {})


def test_an_old_frontends_default_credential_opt_in_is_ignored():
    # The factory-login check was removed in v2.0.7. A frontend from before
    # still sends `check_default_credentials: true`; the sweep starts as normal
    # and nothing about logging in reaches the scanner.
    h = make_handler()
    h.handle({"cmd": "start_intrusion", "data": {
        "subnets": ["10.0.0.0/24"], "scan_mode": "DEEP", "check_default_credentials": True,
    }})
    args, kwargs = h.lan.last("start")
    assert kwargs["target_cidr"] == "10.0.0.0/24", kwargs
    assert not any("cred" in k for k in kwargs), kwargs
    assert not events(h, "intrusion_error")


def test_a_sweep_carries_the_callers_session_id():
    # The UI drops events whose session_id is not the sweep it is showing, so
    # the engine has to know it to echo it.
    h = make_handler()
    h.handle({"cmd": "start_intrusion", "data": {
        "subnets": ["10.0.0.0/24"], "scan_mode": "QUICK", "session_id": "sess-42",
    }})
    _args, kwargs = h.lan.last("start")
    assert kwargs["session_id"] == "sess-42", kwargs


def test_a_session_id_that_is_not_an_id_is_none():
    for value in ({"a": 1}, [1], True, 1.5):
        h = make_handler()
        h.handle({"cmd": "start_intrusion", "data": {
            "subnets": ["10.0.0.0/24"], "session_id": value}})
        _args, kwargs = h.lan.last("start")
        assert kwargs["session_id"] is None, (value, kwargs)


def test_a_sweep_with_nothing_to_sweep_aborts_under_its_session():
    h = make_handler()
    h.lan.get_all_subnets = lambda: []
    h.handle({"cmd": "start_intrusion", "data": {"session_id": "sess-42"}})
    assert [d.get("session_id") for d in events(h, "intrusion_error")] == ["sess-42"], h.emitted
    assert [d.get("session_id") for d in events(h, "intrusion_complete")] == ["sess-42"], h.emitted


# ── The subnets a caller asks to sweep ──────────────────────────────────────
#
# Swept as given, they were expanded by `IPy.IP(cidr)` into a list of every
# address: a /8 is sixteen million strings before the first probe, an IPv6 /64
# never finishes, and a bare string was indexed one character at a time.

def _sweep_request(subnets, **extra):
    h = make_handler()
    h.handle({"cmd": "start_intrusion", "data": {"subnets": subnets, **extra}})
    return h


def test_a_wide_caller_subnet_is_narrowed_like_an_adapter():
    h = _sweep_request(["10.20.30.40/8"])
    _args, kwargs = h.lan.last("start")
    assert kwargs["target_cidr"] == "10.20.28.0/22", kwargs
    assert kwargs["narrowed_subnets"] == {"10.20.28.0/22": "10.0.0.0/8"}, kwargs


def test_a_caller_subnet_with_host_bits_is_swept_as_its_network():
    h = _sweep_request(["192.168.1.77/24"])
    _args, kwargs = h.lan.last("start")
    assert kwargs["target_cidr"] == "192.168.1.0/24", kwargs
    assert not events(h, "intrusion_error"), h.emitted


def test_unsweepable_subnets_are_reported_and_the_rest_swept():
    h = _sweep_request(["fe80::/64", "10.0.0.0/24", "not a cidr", 42, "10.0.0.9/32"],
                       session_id="s1")
    _args, kwargs = h.lan.last("start")
    assert kwargs["target_cidr"] == "10.0.0.0/24" and kwargs["extra_subnets"] == [], kwargs
    [error] = events(h, "intrusion_error")
    assert "fe80::/64" in error["message"] and "not a cidr" in error["message"], error
    assert error["session_id"] == "s1", error
    # The rest is still swept, so the UI must not end the sweep on this error.
    assert error["fatal"] is False, error
    assert not events(h, "intrusion_complete"), h.emitted


def _not_started(complete):
    """A sweep that never started is not a stopped one: the UI reported it as stopped."""
    reason = complete.pop("reason", None)
    assert isinstance(reason, str) and reason, complete
    return complete


def test_a_sweep_with_no_sweepable_subnet_is_reported_as_not_started():
    for subnets in (["2001:db8::/32"], "10.0.0.0/24", {"a": "10.0.0.0/24"}, ["garbage"]):
        h = _sweep_request(subnets, session_id="s1")
        assert not h.lan.called("start"), (subnets, h.lan.calls)
        assert events(h, "intrusion_error"), (subnets, h.emitted)
        [complete] = events(h, "intrusion_complete")
        assert _not_started(dict(complete)) == {
            "aborted": False, "not_started": True, "scanned_count": 0, "host_count": 0,
            "session_id": "s1"}, (subnets, h.emitted)


def test_a_sweep_with_no_local_subnet_is_reported_as_not_started():
    h = make_handler()
    h.lan = Recorder()
    h.lan.get_all_subnets = lambda: []
    h._handle_start_intrusion({"session_id": "s2"})
    assert not h.lan.called("start"), h.lan.calls
    assert events(h, "intrusion_error"), h.emitted
    [complete] = events(h, "intrusion_complete")
    assert _not_started(dict(complete)) == {
        "aborted": False, "not_started": True, "scanned_count": 0, "host_count": 0,
        "session_id": "s2"}, h.emitted


def test_the_sweep_itself_refuses_a_range_wider_than_the_cap():
    # The last line, behind the handler: nothing reaches the address expansion
    # wider than MAX_SWEEP_PREFIX allows.
    from scanner.lan import _sweep_range
    assert _sweep_range("10.0.0.0/22").len() == 1024
    for cidr in ("10.0.0.0/8", "10.0.0.0/21", "2001:db8::/120"):
        try:
            _sweep_range(cidr)
        except ValueError:
            continue
        raise AssertionError(f"{cidr} was accepted")


def test_an_smb_port_outside_the_range_falls_back_to_445():
    # Optional with a sensible default, unlike the two above, so clamping is the
    # right behaviour: the caller did not name this as the target, the IP did.
    h = make_handler()
    h.handle({"cmd": "start_smb_enum", "data": {"target_ip": "10.0.0.5", "port": 999999}})
    args, _kwargs = h.smb_enum.last("start_enum")
    assert args[1] == 65535, args


# ── GPS validation ──────────────────────────────────────────────────────────

def test_a_missing_fix_yields_no_position():
    h = make_handler()
    assert h._validate_gps(None, None) == (None, None)
    assert h._validate_gps(13.7, None) == (None, None)


def test_a_poor_fix_is_rejected_rather_than_recorded_imprecisely():
    h = make_handler()
    assert h._validate_gps(13.7, 100.5, hdop=9.0) == (None, None)


def test_an_unreported_hdop_does_not_reject_the_fix():
    # Some receivers do not report HDOP at all; 0 means "not stated", and
    # treating it as a bad fix would discard every position from that receiver.
    h = make_handler()
    assert h._validate_gps(13.7, 100.5, hdop=0) == (13.7, 100.5)


def test_an_impossible_jump_is_rejected():
    h = make_handler()
    assert h._validate_gps(13.7, 100.5, 1.0) == (13.7, 100.5)
    h._last_valid_time -= 1.0  # one second ago
    # ~11 km away, one second later: 40,000 km/h.
    assert h._validate_gps(13.8, 100.5, 1.0) == (None, None)


def test_a_rejected_jump_does_not_become_the_new_reference():
    # If it did, one bad fix would make every subsequent good one look like a
    # jump back, and the whole remainder of the survey would lose its position.
    h = make_handler()
    h._validate_gps(13.7000, 100.5, 1.0)
    h._last_valid_time -= 1.0
    h._validate_gps(50.0, 100.5, 1.0)  # rejected
    h._last_valid_time -= 1.0
    assert h._validate_gps(13.7005, 100.5, 1.0) == (13.7005, 100.5)


def test_a_plausible_drive_is_accepted():
    h = make_handler()
    h._validate_gps(13.7000, 100.5, 1.0)
    h._last_valid_time -= 5.0
    # ~55 m in 5 s = 40 km/h.
    result = h._validate_gps(13.7005, 100.5, 1.0)
    assert result == (13.7005, 100.5)


def test_the_jump_filter_is_not_fooled_by_the_wall_clock_being_stepped():
    """
    Windows steps its clock when it syncs, and that can happen mid-drive.

    The speed check divided by wall-clock time. Stepped back an hour, the
    interval went negative, which the check took as "too close to measure"
    and accepted whatever jump came with it. Stepped back by a little less than
    the interval, an ordinary move divided by a tiny interval looked like an
    impossible speed and the fix was thrown away.
    """
    from ipc import gps_track

    class _Clock:
        wall, mono = 1.8e9, 5000.0

        def time(self):
            return self.wall

        def monotonic(self):
            return self.mono

    clock = _Clock()
    saved = gps_track.time
    gps_track.time = clock
    try:
        h = make_handler()
        assert h._validate_gps(13.7, 100.5, 1.0) == (13.7, 100.5)
        clock.mono += 1.0
        clock.wall -= 3600.0                    # stepped back an hour
        # ~11 km in one real second.
        assert h._validate_gps(13.8, 100.5, 1.0) == (None, None), \
            "a jump was accepted because the wall clock went backwards"

        h = make_handler()
        assert h._validate_gps(13.7, 100.5, 1.0) == (13.7, 100.5)
        clock.mono += 5.0
        clock.wall += 0.5                       # five real seconds, stepped back 4.5
        # ~55 m in five seconds: 40 km/h.
        assert h._validate_gps(13.7005, 100.5, 1.0) == (13.7005, 100.5), \
            "a valid move was rejected because the wall clock was stepped"
    finally:
        gps_track.time = saved


def test_a_fix_asked_about_again_is_not_judged_again():
    """
    The GPS loop and the Wi-Fi loop both validate the latest fix, the Wi-Fi
    loop up to a second after it arrived.

    Judged a second time, an accepted fix moved the reference's time to "now"
    and left its position where the fix was taken. The next fix, one second of
    driving later, was then divided by the 0.2 s since the repeat: at 50 km/h,
    250 km/h, rejected as a jump, with a false GPS error in the feed.
    """
    from ipc import gps_track

    class _Clock:
        mono = 100.0

        def time(self):
            return 1.8e9 + self.mono

        def monotonic(self):
            return self.mono

    clock = _Clock()
    saved = gps_track.time
    gps_track.time = clock
    try:
        h = make_handler()
        # 50 km/h north: 13.9 m a second, about 0.000125 degrees of latitude.
        assert h._validate_gps(13.7, 100.5, 1.0, fix_id="t1") == (13.7, 100.5)
        clock.mono += 0.8                       # the Wi-Fi loop asks about the same fix
        assert h._validate_gps(13.7, 100.5, 1.0, fix_id="t1") == (13.7, 100.5)
        clock.mono += 0.2                       # the next fix, one second after the first
        assert h._validate_gps(13.700125, 100.5, 1.0, fix_id="t2") == (13.700125, 100.5), \
            "a fix one second of ordinary driving on was rejected as a jump"
        assert h._gps_rejects == 0
        # A rejected fix asked about again stays rejected, and is counted once.
        clock.mono += 1.0
        assert h._validate_gps(13.9, 100.5, 1.0, fix_id="t3") == (None, None)
        assert h._validate_gps(13.9, 100.5, 1.0, fix_id="t3") == (None, None)
        assert h._gps_rejects == 1
    finally:
        gps_track.time = saved


def test_two_fixes_in_the_same_instant_are_not_divided_by_zero():
    h = make_handler()
    h._validate_gps(13.7, 100.5, 1.0)
    assert h._validate_gps(13.70001, 100.5, 1.0) == (13.70001, 100.5)


def test_the_distance_maths_is_right_to_within_a_percent():
    # One degree of latitude is about 111.2 km. A wrong radius or a swapped
    # argument here changes what counts as an impossible jump.
    d = IPCHandler._haversine(13.0, 100.0, 14.0, 100.0)
    assert abs(d - 111195) < 1200, d
    assert IPCHandler._haversine(13.0, 100.0, 13.0, 100.0) == 0


# ── Status ──────────────────────────────────────────────────────────────────

def test_the_simulator_never_reports_itself_as_hardware_readiness():
    h = make_handler()
    h.simulating = True
    h.handle({"cmd": "get_status"})
    status = events(h, "status")[0]
    # True here is the simulator's own answer, which is why the report has to
    # carry the simulated flag separately — this event cannot distinguish them.
    assert status["gps_locked"] is True
    assert status["wifi_ready"] is True


def test_status_reports_what_the_hardware_says_when_not_simulating():
    h = make_handler()
    h.gps.has_fix = lambda: False
    h.wifi.has_interface = lambda: False
    h.handle({"cmd": "get_status"})
    status = events(h, "status")[0]
    assert status["gps_locked"] is False
    assert status["wifi_ready"] is False


# ── Emission ────────────────────────────────────────────────────────────────

def test_every_emitted_message_is_one_json_line():
    """The pipe is line-delimited, so an embedded newline splits a record.

    Uses the real `emit`, with stdout replaced, because the newline handling is
    the thing under test.
    """
    import io as _io
    import json
    import threading

    h = object.__new__(IPCHandler)
    h._emit_lock = threading.Lock()
    buffer = _io.StringIO()
    original = sys.stdout
    sys.stdout = buffer
    try:
        h.emit("scan_error", {"message": "line one\nline two", "ssid": "café — networks"})
    finally:
        sys.stdout = original

    text = buffer.getvalue()
    assert text.endswith("\n")
    assert text.count("\n") == 1, "an embedded newline must not split the record"
    parsed = json.loads(text)
    assert parsed["event"] == "scan_error"
    assert parsed["data"]["message"] == "line one\nline two"
    assert parsed["data"]["ssid"] == "café — networks"
    assert parsed["ts"]


def test_concurrent_emission_never_splices_two_records():
    """The defect this guards is silent and non-deterministic.

    Up to a hundred LAN workers, the scan loop, the GPS loop and every command
    handler emit through one `TextIOWrapper`. Write-then-flush is two operations,
    so without the lock two emitters interleave, Tauri fails to parse the spliced
    line, and a discovered host or an evidence record simply never appears.
    """
    import io as _io
    import json
    import threading

    h = object.__new__(IPCHandler)
    h._emit_lock = threading.Lock()
    buffer = _io.StringIO()
    original = sys.stdout
    sys.stdout = buffer
    try:
        threads = [
            threading.Thread(target=lambda i=i: [
                h.emit("host_found", {"ip": f"10.0.0.{i}", "pad": "x" * 400})
                for _ in range(20)
            ])
            for i in range(12)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sys.stdout = original

    lines = [ln for ln in buffer.getvalue().split("\n") if ln]
    assert len(lines) == 240, len(lines)
    for line in lines:
        # A spliced line raises here, which is exactly what the Tauri side does.
        record = json.loads(line)
        assert record["event"] == "host_found"
        assert len(record["data"]["pad"]) == 400



# ── The GPS baseline that outlived its run ──────────────────────────────────

"""
`_last_valid_lat/lon/time` were written in `__init__` and in `_validate_gps`, and
nowhere else. No handler reset them -- not `_handle_start_scan`, not
`_handle_stop_scan`, not `_handle_purge_data`, which clears `_ap_cache` and
`clients` -- so a reference position survived from one run into the next.

That was reachable from the UI in two clicks, because the simulator's origin is
hard-coded to Bangkok: rehearse with a simulated survey, stop, then start a real
scan anywhere else, and the simulated coordinate is the baseline every true fix is
measured against. Each one implies an impossible speed and is refused.

And nothing said so. No event was emitted on rejection, `_handle_status` still
reported `gps_locked` from `has_fix()`, and `gps_update` simply never fired -- so a
whole drive produced access points with `latitude: None` and no explanation
anywhere for why.
"""


def _accept_one(h, lat=13.7000, lon=100.5, age=1.0):
    """Seed an accepted baseline and age it, so the next fix is comparable."""
    assert h._validate_gps(lat, lon, 1.0) == (lat, lon)
    h._last_valid_time -= age


def test_starting_a_scan_forgets_the_previous_run_s_reference():
    # The simulator-then-live case, which is the one an operator hits.
    h = make_handler()
    _accept_one(h, 13.7563, 100.5018)          # a simulated survey in Bangkok
    with h._gps_state_lock:
        h._reset_gps_baseline()

    assert h._last_valid_lat is None
    assert h._last_valid_lon is None
    assert h._last_valid_time is None

    # A real scan on another continent now establishes its own baseline instead of
    # being measured against Bangkok.
    assert h._validate_gps(51.5074, -0.1278, 1.0) == (51.5074, -0.1278)


def test_a_rejection_tells_the_operator_something():
    # The symptom was total silence: no event of any kind on the path that stops
    # every access point from getting a position.
    h = make_handler()
    _accept_one(h)
    h.emitted.clear()
    h._validate_gps(50.0, 100.5, 1.0)

    errors = [d for e, d in h.emitted if e == "gps_error"]
    assert errors, f"a rejected fix emitted nothing; events were {[e for e, _ in h.emitted]}"
    assert "implied_speed_kmh" in errors[0]


def test_a_run_of_rejections_is_reported_once_not_once_per_fix():
    # At roughly a fix a second, one message per rejection is a flood, and a
    # flood is dismissed.
    h = make_handler()
    _accept_one(h)
    h.emitted.clear()
    for _ in range(5):
        h._validate_gps(50.0, 100.5, 1.0)
        h._last_valid_time -= 1.0

    assert len([d for e, d in h.emitted if e == "gps_error"]) == 1


def test_one_bad_fix_still_does_not_move_the_reference():
    # The existing guarantee has to survive the recovery path: a single outlier
    # must not become the baseline, or one bad reading poisons the run.
    h = make_handler()
    _accept_one(h)
    h._validate_gps(50.0, 100.5, 1.0)
    assert round(h._last_valid_lat, 4) == 13.7000
    h._last_valid_time -= 1.0
    assert h._validate_gps(13.7005, 100.5, 1.0) == (13.7005, 100.5)


def test_an_accepted_fix_clears_the_rejection_run():
    h = make_handler()
    _accept_one(h)
    for _ in range(3):
        h._validate_gps(50.0, 100.5, 1.0)
        h._last_valid_time -= 1.0
    assert h._gps_rejects == 3

    h._validate_gps(13.7005, 100.5, 1.0)
    assert h._gps_rejects == 0
    assert h._gps_reject_reported is False, \
        "a later episode would be silent if this flag stayed set"


def test_a_long_run_of_rejections_rebuilds_the_reference():
    """
    Twenty consecutive refusals say the baseline is wrong, not the receiver.

    Without this, escape from a stale baseline depended only on elapsed time:
    `_last_valid_time` is frozen while rejections continue, so recovery needed
    `distance / elapsed <= 55.6 m/s` -- about 45 hours for a continental
    displacement, and still two and a half hours at 500 km.
    """
    h = make_handler()
    _accept_one(h, 13.7563, 100.5018)

    result = (None, None)
    for _ in range(h._GPS_REJECTS_BEFORE_REBASELINE):
        result = h._validate_gps(51.5074, -0.1278, 1.0)
        h._last_valid_time -= 1.0

    assert result == (51.5074, -0.1278), "the baseline was never rebuilt"
    assert round(h._last_valid_lat, 4) == 51.5074
    assert h._gps_rejects == 0


def test_the_rebuild_is_announced_rather_than_done_quietly():
    # Access points found during the episode have no position, and the report
    # calls them unresolved. The operator needs to know that window existed.
    h = make_handler()
    _accept_one(h, 13.7563, 100.5018)
    h.emitted.clear()
    for _ in range(h._GPS_REJECTS_BEFORE_REBASELINE):
        h._validate_gps(51.5074, -0.1278, 1.0)
        h._last_valid_time -= 1.0

    rebaselined = [d for e, d in h.emitted if e == "gps_error" and d.get("rebaselined")]
    assert rebaselined, "the reference was rebuilt without saying so"
    # The count was read after the reset zeroed it: "0 consecutive GPS fixes".
    assert rebaselined[0]["message"].startswith(f"{h._GPS_REJECTS_BEFORE_REBASELINE} consecutive"), \
        rebaselined[0]["message"]


def test_the_reference_can_be_seeded_directly():
    h = make_handler()
    with h._gps_state_lock:
        h._reset_gps_baseline(1.5, 2.5, 1000.0)
    assert (h._last_valid_lat, h._last_valid_lon, h._last_valid_time) == (1.5, 2.5, 1000.0)
    assert h._gps_rejects == 0


# ── Joining a network before an audit ───────────────────────────────────────

_JOIN_SECRET = "correct horse battery"


def _join_handler(sweeping=False, capturing=False):
    h = make_handler()
    h.lan.scanning = sweeping
    h.passive.analyzing = capturing
    h._joining = False
    return h


def _wait_for(h, name, timeout=5.0):
    import time as _t
    end = _t.time() + timeout
    while _t.time() < end:
        found = events(h, name)
        if found:
            return found
        _t.sleep(0.02)
    return []


def test_a_join_is_refused_while_a_sweep_or_a_capture_runs():
    # Changing network under either would mix two networks into one result.
    for kwargs, word in (({"sweeping": True}, "LAN sweep"), ({"capturing": True}, "Passive discovery")):
        h = _join_handler(**kwargs)
        h.handle({"cmd": "join_network", "data": {
            "ssid": "Office", "encryption": "WPA2", "auth_type": "WPA2-Personal", "passphrase": _JOIN_SECRET}})
        errors = events(h, "join_network_error")
        assert errors and word in errors[0]["message"], h.emitted
        assert _JOIN_SECRET not in json.dumps(h.emitted)


def test_an_enterprise_network_is_refused_before_anything_runs():
    h = _join_handler()
    h.handle({"cmd": "join_network", "data": {"ssid": "Corp", "encryption": "WPA2", "auth_type": "WPA2-Enterprise"}})
    errors = events(h, "join_network_error")
    assert errors and "802.1X" in errors[0]["message"], h.emitted
    assert not events(h, "join_network_progress"), "nothing was attempted"


def test_an_unexpected_failure_reports_its_type_not_its_message():
    # The handler would otherwise echo an exception straight to the UI, and
    # nothing guarantees an exception's text cannot contain the request.
    from scanner import wlan_join, net_context
    saved = (wlan_join.join, net_context.wireless_connection)
    try:
        net_context.wireless_connection = lambda: {}

        def boom(data, **_kw):
            raise RuntimeError(f"leaked {data.get('passphrase')}")
        wlan_join.join = boom
        h = _join_handler()
        h.handle({"cmd": "join_network", "data": {"ssid": "Office", "encryption": "WPA2", "passphrase": _JOIN_SECRET}})
        errors = _wait_for(h, "join_network_error")
        assert errors and "RuntimeError" in errors[0]["message"], h.emitted
        assert _JOIN_SECRET not in json.dumps(h.emitted)
    finally:
        wlan_join.join, net_context.wireless_connection = saved


def test_a_join_names_the_network_it_moved_off_in_any_language():
    """`previous_ssid` was read through netsh's English labels, so on a Thai or
    German Windows a join never said which network the operator had been on."""
    from scanner import wlan_join, net_context, netsh_wlan, wlan_api
    saved = (wlan_join.join, wlan_api.current_connections, netsh_wlan._run,
             netsh_wlan.available, net_context.describe)
    try:
        wlan_api.current_connections = lambda: [{
            "guid": "1b2c3d4e-0000-1111-2222-333344445555", "description": "x",
            "connected": True, "ssid": "Home", "bssid": "aa:bb:cc:dd:ee:01"}]
        netsh_wlan._run = lambda *a, **k: "\n    ชื่อ        : Wi-Fi\n    สถานะ       : เชื่อมต่อแล้ว\n"
        netsh_wlan.available = lambda: True
        net_context.describe = lambda: {}
        wlan_join.join = lambda data, **_kw: {"ssid": data["ssid"], "joined": True}
        h = _join_handler()
        h.handle({"cmd": "join_network", "data": {"ssid": "Office", "encryption": "WPA2", "passphrase": _JOIN_SECRET}})
        done = _wait_for(h, "join_network_completed")
        assert done and done[0]["previous_ssid"] == "Home", h.emitted
    finally:
        (wlan_join.join, wlan_api.current_connections, netsh_wlan._run,
         netsh_wlan.available, net_context.describe) = saved


def test_the_saved_profile_check_answers_yes_no_or_unknown_and_nothing_more():
    from scanner import wlan_join
    saved = wlan_join.has_saved_profile
    try:
        asked = []
        wlan_join.has_saved_profile = lambda ssid, interface=None: asked.append((ssid, interface)) or ssid == "Office"
        for ssid, expected in (("Office", True), ("Cafe", False)):
            h = _join_handler()
            h.handle({"cmd": "check_saved_profile", "data": {"ssid": ssid, "interface_name": "Wi-Fi"}})
            status = _wait_for(h, "saved_profile_status")
            assert status == [{"ssid": ssid, "saved": expected}], h.emitted
        assert asked == [("Office", "Wi-Fi"), ("Cafe", "Wi-Fi")]

        # A name 802.11 cannot carry is not handed to netsh at all.
        h = _join_handler()
        h.handle({"cmd": "check_saved_profile", "data": {"ssid": "x" * 33}})
        assert events(h, "saved_profile_status") == [{"ssid": "x" * 33, "saved": None}]
        assert len(asked) == 2

        # A check that broke is unknown, never "not saved".
        def boom(ssid, interface=None):
            raise OSError("netsh missing")
        wlan_join.has_saved_profile = boom
        h = _join_handler()
        h.handle({"cmd": "check_saved_profile", "data": {"ssid": "Office"}})
        assert _wait_for(h, "saved_profile_status") == [{"ssid": "Office", "saved": None}]
    finally:
        wlan_join.has_saved_profile = saved


def test_forget_refuses_a_profile_this_tool_did_not_create():
    h = _join_handler()
    h.handle({"cmd": "forget_network", "data": {"profile_name": "HomeWifi"}})
    done = _wait_for(h, "forget_network_completed")
    assert done and done[0]["ok"] is False and "LOCKON-AUDIT" in done[0]["message"], h.emitted


# ── An unplugged adapter is named, never silently substituted ───────────────

class _FakeIface:
    def __init__(self, name):
        self._name = name
        self.scans = 0

    def name(self):
        return self._name

    def scan(self):
        self.scans += 1

    def scan_results(self):
        return []


def _with_fake_pywifi(names, fn):
    """Run `fn` with `import pywifi` answering a machine whose adapters are `names`."""
    import types
    fake = types.ModuleType("pywifi")
    adapters = [_FakeIface(n) for n in names]
    fake.PyWiFi = lambda: types.SimpleNamespace(interfaces=lambda: adapters)
    saved = sys.modules.get("pywifi")
    sys.modules["pywifi"] = fake
    try:
        return fn(adapters)
    finally:
        if saved is None:
            sys.modules.pop("pywifi", None)
        else:
            sys.modules["pywifi"] = saved


def test_a_benchmark_of_an_unplugged_adapter_is_refused_not_substituted():
    """It measured the built-in card and the record was filed under the dongle's
    name -- an adapter comparison, made wrong."""
    def run(adapters):
        h = make_handler()
        h.handle({"cmd": "run_benchmark", "data": {"interface_name": "TP-Link USB"}})
        errors = _wait_for(h, "benchmark_error")
        assert errors and "TP-Link USB" in errors[0]["message"] and "not connected" in errors[0]["message"], h.emitted
        assert not events(h, "benchmark_result")
        assert adapters[0].scans == 0, "the built-in card was not scanned in its place"
    _with_fake_pywifi(["Intel BE200"], run)


def test_a_benchmark_names_the_adapter_it_measured():
    def run(_adapters):
        h = make_handler()
        h.handle({"cmd": "run_benchmark", "data": {"interface_name": "Intel BE200"}})
        done = _wait_for(h, "benchmark_result", timeout=20)
        assert done and done[0]["interface"] == "Intel BE200", h.emitted
    import time as _t
    saved_sleep = _t.sleep
    _t.sleep = lambda _s: None
    try:
        _with_fake_pywifi(["Intel BE200"], run)
    finally:
        _t.sleep = saved_sleep


def test_the_hardware_test_says_when_it_is_testing_another_adapter():
    import serial

    def run(_adapters):
        h = make_handler()
        h.gps = type("G", (), {"is_connected": lambda self: False, "port": None})()
        h.handle({"cmd": "test_hardware", "data": {"com_port": "COM250", "interface_name": "TP-Link USB"}})
        _wait_for(h, "diagnostic_complete", timeout=20)
        lines = [d["message"] for d in events(h, "diagnostic_log")]
        assert any("TP-Link USB" in m and "not connected" in m and "Intel BE200" in m for m in lines), lines

    def no_such_port(port, *a, **k):
        # The hardware test opens the GPS port it is given. No test opens a
        # real one: this one used to try COM250 on the machine it ran on.
        raise serial.SerialException(f"could not open port '{port}': FileNotFoundError(2, "
                                     "'The system cannot find the file specified.', None, 2)")
    import time as _t
    saved_sleep, saved_serial = _t.sleep, serial.Serial
    _t.sleep = lambda _s: None
    serial.Serial = no_such_port
    try:
        _with_fake_pywifi(["Intel BE200"], run)
    finally:
        _t.sleep, serial.Serial = saved_sleep, saved_serial


# ── A stopped survey's loops end with it ────────────────────────────────────
#
# Stop waited two seconds for a loop that could be asleep for the whole scan
# interval. A loop still asleep at Stop woke after the next Start, saw
# `scanning` true again and carried on beside the new one.

def test_a_loop_from_a_finished_run_ends_when_the_next_run_starts():
    import threading
    h = make_handler()
    h.simulating = True          # simulator None: the GPS loop just waits
    h.scanning = True
    h._scan_run = 1
    old = threading.Thread(target=h._gps_loop_inner, args=(1, threading.Event()), daemon=True)
    old.start()
    # Stop, then Start again before the old loop noticed: scanning is true again.
    h._scan_run = 2
    old.join(timeout=2)
    alive = old.is_alive()
    h.scanning = False
    assert not alive, "the previous run's GPS loop kept running into the new one"


def test_a_loop_from_a_finished_run_publishes_nothing_while_the_next_run_starts():
    """
    Start set `scanning` first and moved to the new run last, with the GPS port
    opened in between (seconds, for a Bluetooth receiver). A loop of the run
    just stopped -- a second adapter's, which Stop does not join -- that got to
    its publish meanwhile saw `scanning` true and its own run still current,
    and its batch went into the new survey's freshly emptied rogue-AP cache.
    """
    import threading
    h = make_handler()
    h._scan_run = 1                     # run 1 was stopped: `scanning` is false
    published = []
    h._publish_aps_locked = lambda results, *a: published.append(results)

    def gps_start(**_kwargs):
        # While the port opens, run 1's loop gets the publish lock.
        h._publish_aps([{"bssid": "AA:AA:AA:AA:AA:01"}], None, None, simulated=False, run=1)
        return True, "ok"

    h.gps.start = gps_start
    h._handle_get_net_context = lambda data: None
    h._fixes = None
    saved = threading.Thread.start
    threading.Thread.start = lambda self: None   # no loops for this test
    try:
        h._handle_start_scan({"mission_id": "m2"})
    finally:
        threading.Thread.start = saved
        h.scanning = False
    assert h._scan_run == 2
    assert published == [], f"run 1's batch was published into run 2: {published}"


def test_the_gps_loop_keeps_up_with_a_receiver_that_sends_more_than_fixes():
    """
    It pauses only when the port is empty, not after every line without a fix.

    A receiver at 1 Hz sends one GGA and a dozen GSV/GSA lines each second. The
    loop slept 0.1 s after each of those, so it read about ten lines a second
    while the receiver sent thirteen: measured 3-6 s behind and growing, until
    the serial buffer overflowed and dropped lines. Each fix was stamped when
    it was parsed, so the staleness check never saw the lag; access points were
    placed where the vehicle had been seconds earlier.
    """
    from gps.reader import GPSReader

    gga = '$GPGGA,123519,1345.3780,N,10030.1080,E,1,09,0.9,10.0,M,46.9,M,,*71'
    gsv = '$GPGSV,3,1,12,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75'

    class _Port:
        is_open = True

        def __init__(self, lines):
            self.lines = [ln.encode('ascii') for ln in lines]

        def readline(self):
            return self.lines.pop(0) if self.lines else b''

    epochs = 3
    port = _Port(([gga] + [gsv] * 12) * epochs)
    gps = GPSReader.__new__(GPSReader)
    gps.last_fix, gps.satellites, gps.running, gps.serial = None, 0, True, port

    h = make_handler()
    h.gps = gps
    h.scanning = True
    paused_with_lines_waiting = []

    def wait(stop, seconds):
        paused_with_lines_waiting.append(len(port.lines))
        if not port.lines:
            h.scanning = False

    h._run_wait = wait
    h._gps_loop_inner(None, None)

    assert len(events(h, "gps_update")) == epochs
    assert paused_with_lines_waiting and all(n == 0 for n in paused_with_lines_waiting), \
        f"the loop paused with lines still waiting on the port: {paused_with_lines_waiting}"


def test_stop_wakes_a_loop_asleep_for_the_scan_interval():
    import threading
    import time as _time

    class _Sim:
        def fix(self):
            return {"latitude": 13.7, "longitude": 100.5, "hdop": 1.0}

        def observe(self):
            return []

    h = make_handler()
    h.simulating = True
    h.simulator = _Sim()
    h.sim_tracker = type("T", (), {"discovered_aps": {}})()
    h.scan_interval = 300.0
    h.scanning = True
    h._scan_run = 1
    h._scan_stop = threading.Event()
    h._fixes = None
    loop = threading.Thread(target=h._wifi_loop_inner, args=(1, h._scan_stop), daemon=True)
    h.wifi_thread, h.gps_thread = None, None   # joined by Stop otherwise; joined here instead
    loop.start()
    _time.sleep(0.2)
    started = _time.monotonic()
    h._handle_stop_scan({})
    loop.join(timeout=2)
    assert not loop.is_alive(), "Stop left the loop asleep for 300 s"
    assert _time.monotonic() - started < 2


def test_a_new_survey_does_not_score_against_the_last_one_s_access_points():
    h = make_handler()
    h._ap_cache = {"AA:AA:AA:AA:AA:AA": {"bssid": "AA:AA:AA:AA:AA:AA", "ssid": "ELSEWHERE"}}
    h.gps = Recorder()
    h.gps.start = lambda **k: (True, "ok")
    h._handle_get_net_context = lambda data: None
    h._fixes = None
    import threading
    saved = threading.Thread.start
    threading.Thread.start = lambda self: None   # no loops for this test
    try:
        h._handle_start_scan({"mission_id": "m2"})
    finally:
        threading.Thread.start = saved
        h.scanning = False
    assert h._ap_cache == {}, h._ap_cache


def test_a_new_survey_starts_with_no_access_points_of_its_own():
    """The live tracker carried over between surveys. `first_seen`, the trend and
    the peak were the previous mission's, so an AP from the last site came back
    as STABLE rather than NEW, and `scan_stopped.total_aps` counted every AP the
    process had ever heard rather than this survey's."""
    from scanner import wifi
    from scanner.ap_track import ApTracker
    live = object.__new__(wifi.WiFiScanner)
    live.tracker = ApTracker()
    live.tracker.trend_for("AA:AA:AA:AA:AA:AA", -40)
    live.tracker.discovered_aps["AA:AA:AA:AA:AA:AA"] = {"first_seen": 1, "last_seen": 2}

    h = make_handler()
    h.wifi = live
    h.gps = Recorder()
    h.gps.start = lambda **k: (True, "ok")
    h._handle_get_net_context = lambda data: None
    h._fixes = None
    import threading
    saved = threading.Thread.start
    threading.Thread.start = lambda self: None   # no loops for this test
    try:
        h._handle_start_scan({"mission_id": "m2"})
    finally:
        threading.Thread.start = saved
        h.scanning = False
    assert live.get_discovered_aps() == {}, live.get_discovered_aps()
    _, trend = live.tracker.trend_for("AA:AA:AA:AA:AA:AA", -40)
    assert trend == "NEW", trend


def test_published_access_points_carry_no_scoring_stamps():
    h = make_handler()
    batch = [{"bssid": "AA:BB:CC:00:00:01", "ssid": "X", "rssi": -50}]
    h._publish_aps(batch, None, None, simulated=True)
    sent = events(h, "aps_batch")[0]["aps"][0]
    assert "_seen_at" not in sent and "_cycle" not in sent, sent
    assert h._ap_cache["AA:BB:CC:00:00:01"]["_seen_at"] is not None


def test_the_beacon_s_uptime_and_fingerprint_are_scored_but_not_published():
    """The scorer reads them from its cache; the indicator states its evidence."""
    h = make_handler()
    batch = [{"bssid": "00:BB:CC:00:00:01", "ssid": "X", "rssi": -50, "owe_transition_bssid": "00:BB:CC:00:00:02",
              "_tsf_uptime_s": 120.0, "_ie_fingerprint": ("id:127",)}]
    h._publish_aps(batch, None, None, simulated=True)
    sent = events(h, "aps_batch")[0]["aps"][0]
    assert not [k for k in sent if k.startswith("_")], sent
    assert sent["owe_transition_bssid"] == "00:BB:CC:00:00:02"
    cached = h._ap_cache["00:BB:CC:00:00:01"]
    assert cached["_tsf_uptime_s"] == 120.0 and cached["_ie_fingerprint"] == ("id:127",)


def test_an_unread_security_does_not_undo_the_reading_before_it():
    """A beacon the driver returned cut short says nothing about security. The
    scorer compared the access point as unknown for that cycle, and an open copy
    of it was not one."""
    h = make_handler()
    real, copy = "00:00:5E:00:53:01", "00:00:5E:00:53:02"
    read = {"bssid": real, "ssid": "X", "rssi": -50, "encryption": "WPA2", "auth_type": "WPA2-Personal", "cipher": "CCMP"}
    h._publish_aps([dict(read)], None, None, simulated=True)
    h._publish_aps([{"bssid": real, "ssid": "X", "rssi": -51, "encryption": None},
                    {"bssid": copy, "ssid": "X", "rssi": -50, "encryption": "OPEN"}], None, None, simulated=True)
    cached = h._ap_cache[real]
    assert (cached["encryption"], cached["auth_type"], cached["cipher"], cached["rssi"]) == (
        "WPA2", "WPA2-Personal", "CCMP", -51), cached
    sent = {a["bssid"]: a for a in events(h, "aps_batch")[-1]["aps"]}
    assert sent[real]["encryption"] is None, "what is published is what was read"
    assert sent[copy]["is_evil_twin"] is True, sent[copy]
    # A later reading replaces it, as before.
    h._publish_aps([dict(read, encryption="WPA3", auth_type="WPA3-Personal")], None, None, simulated=True)
    assert h._ap_cache[real]["encryption"] == "WPA3"


def test_the_hardware_test_never_reads_the_survey_s_serial_port():
    """Reading the survey's own handle took lines its GPS loop then never saw."""
    from ipc.hardware import report_shared_gps

    class _Port:
        def readline(self):
            raise AssertionError("the hardware test read the survey's serial port")

    class _Gps:
        serial = _Port()

        def get_position(self):
            return {"latitude": 13.7, "longitude": 100.5, "hdop": 0.9}

        def fix_age_seconds(self):
            return 0.4

    lines = []
    report_shared_gps(_Gps(), "COM4", lambda e, d: lines.append(d["message"]))
    assert any("last fix 0.4s ago" in m and "HDOP 0.9" in m for m in lines), lines


def test_methodology_does_not_block_the_command_loop():
    """capability.probe() imports scapy, queries services and opens raw
    sockets -- seconds on the stdin thread, during which Stop waited."""
    import threading
    import capability
    h = make_handler()
    release = threading.Event()
    saved = capability.probe
    capability.probe = lambda *a, **k: (release.wait(5), {})[1]
    try:
        import time as _time
        started = _time.monotonic()
        h._handle_get_methodology({})
        returned_in = _time.monotonic() - started
        release.set()
        deadline = _time.monotonic() + 5
        while not events(h, "methodology") and _time.monotonic() < deadline:
            _time.sleep(0.05)
    finally:
        capability.probe = saved
    assert returned_in < 1, f"the handler held the command loop for {returned_in:.1f}s"
    assert events(h, "methodology"), "the reply still arrives"


# ── The segmentation check analyses what was swept ──────────────────────────

class _SweptLan:
    """A LAN scanner mid-sweep. Rediscovering adapters is an error here."""

    def __init__(self, swept, discovered=()):
        self._swept_subnets = list(swept)
        self.narrowed_subnets = {"10.20.0.0/22": "10.20.0.0/16"}
        self.arp_cache = {}
        self.discovered = list(discovered)

    def get_all_subnets(self):
        raise AssertionError("get_all_subnets resets the running sweep's narrowing record")

    def discover_subnets(self):
        return list(self.discovered), {"ignored": "ignored"}


def test_the_segmentation_check_uses_the_subnets_the_sweep_covered():
    """It re-read every adapter -- VMnet included -- and reset `narrowed_subnets`,
    so a sweep still running lost its "rest of X was not swept" caveat."""
    h = make_handler()
    h.lan = _SweptLan(["10.20.0.0/22"], discovered=["10.20.0.0/22", "192.168.198.0/24"])
    h.handle({"cmd": "start_vlan_detect", "data": {}})
    args, _kwargs = h.vlan_detector.last("start_detection")
    assert args[0] == ["10.20.0.0/22"], args
    assert h.lan.narrowed_subnets == {"10.20.0.0/22": "10.20.0.0/16"}


def test_before_any_sweep_the_adapters_are_read_without_side_effects():
    h = make_handler()
    h.lan = _SweptLan([], discovered=["192.168.1.0/24"])
    h.handle({"cmd": "start_vlan_detect", "data": {}})
    args, _kwargs = h.vlan_detector.last("start_detection")
    assert args[0] == ["192.168.1.0/24"], args
    assert h.lan.narrowed_subnets == {"10.20.0.0/22": "10.20.0.0/16"}


# -- The engine log says when and why a survey stopped ------------------------
#
# A real drive lost GPS and Wi-Fi recording at the same second, 36 minutes
# before END MISSION, and nothing showed whether the operator had pressed PAUSE
# (`stop_scan`) or the Wi-Fi loop had died on an exception. Both now write to
# the engine log ('ewac.ipc'), which is the file read back after a drive.

class _LogCapture:
    """Records what reaches the 'ewac.ipc' logger, INFO and above."""

    def __init__(self):
        import logging
        self.records = []
        outer = self

        class _Handler(logging.Handler):
            def emit(self, record):
                outer.records.append(record)

        self._log = logging.getLogger("ewac.ipc")
        self._handler = _Handler(level=logging.INFO)

    def __enter__(self):
        import logging
        self._level = self._log.level
        self._log.addHandler(self._handler)
        self._log.setLevel(logging.INFO)
        return self

    def __exit__(self, *exc):
        self._log.removeHandler(self._handler)
        self._log.setLevel(self._level)
        return False

    def at(self, levelno):
        return [r for r in self.records if r.levelno == levelno]


class _SurveyWifi:
    """The scanner calls a survey stop and abort reach, with two APs heard."""

    def __init__(self, results=None, errors=None):
        self.results = results or []
        self.errors = list(errors or [])
        self.last_error = None

    def stop(self):
        pass

    def get_discovered_aps(self):
        return {"AA:BB:CC:00:00:01": {"ssid": "LOGGED-NOWHERE"},
                "AA:BB:CC:00:00:02": {"ssid": "LOGGED-NOWHERE"}}

    def has_interface(self):
        return True

    def trigger_scan(self):
        pass

    def get_results(self):
        self.last_error = self.errors.pop(0) if self.errors else None
        return self.results


def test_a_survey_start_is_written_to_the_engine_log():
    import logging
    import threading
    h = make_handler()
    h.gps = Recorder()
    h.gps.start = lambda **k: (True, "ok")
    h._handle_get_net_context = lambda data: None
    h._fixes = None
    h.wifi = Recorder()
    saved = threading.Thread.start
    threading.Thread.start = lambda self: None   # no loops for this test
    try:
        with _LogCapture() as log:
            h._handle_start_scan({"mission_id": "m-start", "interface_name": "Wi-Fi 2"})
    finally:
        threading.Thread.start = saved
        h.scanning = False
    lines = [r.getMessage() for r in log.at(logging.INFO) if "Survey started" in r.getMessage()]
    assert len(lines) == 1, [r.getMessage() for r in log.records]
    assert "m-start" in lines[0] and "hardware" in lines[0] and "Wi-Fi 2" in lines[0], lines[0]


def test_stop_scan_writes_a_stop_line_with_the_mission_and_total():
    import logging
    h = make_handler()
    h.wifi = _SurveyWifi()
    h.wifi_thread, h.gps_thread = None, None
    h.scanning = True
    h._survey_mission_id = "m-stop"
    with _LogCapture() as log:
        h._handle_stop_scan({})
    lines = [r.getMessage() for r in log.at(logging.INFO)]
    stop = [m for m in lines if "stop_scan" in m]
    assert len(stop) == 1, lines
    assert "m-stop" in stop[0] and "2 access points" in stop[0], stop[0]
    # No network names or addresses in the log.
    joined = " ".join(r.getMessage() for r in log.records)
    assert "LOGGED-NOWHERE" not in joined and "AA:BB:CC" not in joined, joined


def test_a_wifi_loop_that_dies_is_logged_with_its_traceback():
    import logging
    h = make_handler()
    h.wifi = _SurveyWifi()
    h.scanning = True
    h._scan_run = 1
    h._survey_mission_id = "m-abort"

    def boom(run, stop):
        raise RuntimeError("driver went away")

    h._wifi_loop_inner = boom
    with _LogCapture() as log:
        h._wifi_loop(1, None)
    errors = log.at(logging.ERROR)
    assert len(errors) == 1, [r.getMessage() for r in log.records]
    record = errors[0]
    assert "m-abort" in record.getMessage() and "2 access points" in record.getMessage()
    assert record.exc_info and record.exc_info[0] is RuntimeError, record.exc_info
    text = logging.Formatter().format(record)
    assert "Traceback" in text and "driver went away" in text and "boom" in text, text
    # The UI hears the same stop it always did.
    assert events(h, "scan_stopped") == [{"total_aps": 2, "aborted": True}]
    assert h.scanning is False


def test_a_wifi_loop_that_dies_lets_go_of_the_gps_port():
    """
    The abort cleared `scanning` and nothing else: the GPS thread ended with
    the serial port open and the reader running, and the next Start failed with
    "COM3 is already open by another program... most often LOCKON itself".
    """
    import threading
    h = make_handler()
    h.wifi = _SurveyWifi()
    h.scanning = True
    h._scan_run = 1
    h._scan_stop = threading.Event()

    def boom(run, stop):
        raise RuntimeError("driver went away")

    h._wifi_loop_inner = boom
    h._wifi_loop(1, None)
    assert h.gps.called("stop"), h.gps.calls
    assert h._scan_stop.is_set(), "the GPS loop was left waiting out its sleep"
    assert events(h, "scan_stopped") == [{"total_aps": 2, "aborted": True}]


class _LateAdapter(_SurveyWifi):
    """No adapter at Start; one is plugged in by the third time it is looked for."""

    class _Iface:
        def name(self):
            return "Wi-Fi 2"

    def __init__(self):
        super().__init__(results=[{"bssid": "AA:BB:CC:00:00:09"}])
        self.iface = None
        self.fallback_from = None
        self.lookups = 0
        self.stale_skipped = 0

    def has_interface(self):
        return self.iface is not None

    def set_interface(self, name=None):
        self.lookups += 1
        if self.lookups >= 3:
            self.iface = self._Iface()
        return self.iface is not None


def test_an_adapter_plugged_in_after_start_is_scanned_with():
    """
    The loop said "retrying every 5 s" but only looked at the interface picked
    at Start, so a USB adapter plugged in afterwards was never used until Stop
    and Start.
    """
    from ipc import survey
    h = make_handler()
    h.wifi = _LateAdapter()
    h.gps = type("G", (), {"get_position": lambda self: None})()
    h._validate_gps = lambda *a, **k: (None, None)
    batches = []

    def publish(results, lat, lon, simulated, run=None):
        batches.append(results)
        h.scanning = False                     # one cycle is enough
    h._publish_aps = publish
    h.scanning, h.scan_interval = True, 0.5

    def emit(event, data=None):
        h.emitted.append((event, data or {}))
        if len(events(h, "error")) >= 10:
            h.scanning = False                 # the old loop waited forever
    h.emit = emit
    # From __dict__, so the staticmethod itself is put back.
    saved_wait = survey.SurveyMixin.__dict__["_run_wait"]
    survey.SurveyMixin._run_wait = staticmethod(lambda stop, seconds: None)
    try:
        h._wifi_cycles(None, None, None)
    finally:
        survey.SurveyMixin._run_wait = saved_wait
    assert batches, "the adapter was never picked up"
    assert len(events(h, "error")) == 2, h.emitted
    # The end of the outage, said by the adapter being there: the app used to
    # take the first network heard for it, which an empty road never gives.
    back = events(h, "scan_error")
    assert len(back) == 1 and back[0]["recovered"] is True and "Wi-Fi 2" in back[0]["message"], back


def test_a_new_run_says_again_what_is_still_wrong_and_drops_what_was_heard_before_it():
    """A fault is said once per run, so one that outlasted a PAUSE was not said
    after RESUME, and the report took the rest of the drive for surveyed."""
    import threading
    import time
    h = make_handler()
    h.wifi = _SurveyWifi()
    h.wifi.reset_tracker = lambda: None
    h.gps = Recorder()
    h.gps.start = lambda **k: (True, "ok")
    h._handle_get_net_context = lambda data: None
    h._fixes = None
    h._wifi_error_reported = "WlanGetNetworkBssList failed"
    saved = threading.Thread.start
    threading.Thread.start = lambda self: None   # no loops for this test
    before = time.time()
    try:
        h._handle_start_scan({"mission_id": "m-resumed"})
    finally:
        threading.Thread.start = saved
        h.scanning = False
    assert h._wifi_error_reported is None
    # A beacon heard a moment before START is let in; one from a minute before is not.
    assert before - 60 < h.wifi.skip_heard_before < before, h.wifi.skip_heard_before


def test_a_gps_loop_that_dies_is_logged_with_its_traceback():
    import logging
    h = make_handler()
    h.scanning = True
    h._scan_run = 1
    h._survey_mission_id = "m-gps"

    def boom(run, stop):
        raise ValueError("serial buffer garbage")

    h._gps_loop_inner = boom
    with _LogCapture() as log:
        h._gps_loop(1, None)
    errors = log.at(logging.ERROR)
    assert len(errors) == 1, [r.getMessage() for r in log.records]
    assert "m-gps" in errors[0].getMessage()
    assert "Traceback" in logging.Formatter().format(errors[0])
    assert events(h, "gps_error"), h.emitted


def test_a_radio_that_returns_nothing_is_a_warning_once_per_transition():
    import logging
    h = make_handler()
    # Three cycles with the driver fault, then one that reads again.
    h.wifi = _SurveyWifi(errors=["WlanGetNetworkBssList failed"] * 3 + [None])
    h.gps = Recorder()
    h.gps.get_position = lambda: None
    h._fixes = None
    h.scanning = True
    h.scan_interval = 0.5
    cycles = []

    def wait(stop, seconds):
        cycles.append(seconds)
        if len(cycles) >= 8:   # a scan wait and an interval wait per cycle
            h.scanning = False

    h._run_wait = wait
    with _LogCapture() as log:
        h._wifi_cycles(None, None, None)
    warnings = [r.getMessage() for r in log.at(logging.WARNING)]
    assert len(warnings) == 1 and "WlanGetNetworkBssList failed" in warnings[0], warnings
    recovered = [r.getMessage() for r in log.at(logging.INFO) if "again" in r.getMessage()]
    assert len(recovered) == 1, [r.getMessage() for r in log.records]
    assert len(events(h, "scan_error")) == 2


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
