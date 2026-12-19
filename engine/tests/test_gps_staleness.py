"""Tests that a dead GPS receiver stops producing coordinates.

    python engine/tests/test_gps_staleness.py
    python -m pytest engine/tests/test_gps_staleness.py

Why this exists.

`get_position()` returned `self.last_fix` unconditionally and nothing ever aged
it out. When a receiver was unplugged or lost power mid-drive:

  * `is_connected()` kept returning True. It checks that the serial handle is
    open, and that stays open after the hardware goes away.
  * `get_position()` kept handing back the last coordinate the receiver managed
    to send.
  * `_validate_gps`, the outlier filter, saw two identical positions — zero
    distance over any interval, so zero implied speed — and accepted them.
    Rejecting a jump is what it is for; a frozen position is the one thing it
    cannot catch.

So every access point found for the remainder of the drive was recorded at the
spot where the GPS died, the map drew them stacked there, the report printed
those coordinates with error radii derived from them, and the GPS indicator
stayed green throughout.

`timestamp` was already written onto every fix. It was simply never read.

These tests drive `GPSReader` directly with planted fixes, so they need no
serial port and no hardware.
"""
import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gps.reader import GPSReader, STALE_FIX_SECONDS  # noqa: E402


def _reader(fix=None):
    """A reader with a planted fix and no serial port."""
    r = GPSReader.__new__(GPSReader)
    r.last_fix = fix
    return r


def _fix(age_seconds=0.0, **over):
    stamped = datetime.now() - timedelta(seconds=age_seconds)
    return {
        "latitude": 13.7563,
        "longitude": 100.5018,
        "hdop": 1.2,
        "satellites": 9,
        "timestamp": stamped.isoformat(),
        **over,
    }


# ── A fresh fix is usable ──────────────────────────────────────────────────

def test_a_fresh_fix_is_returned():
    r = _reader(_fix(age_seconds=0.5))
    pos = r.get_position()
    assert pos is not None
    assert pos["latitude"] == 13.7563
    assert r.has_fix() is True
    assert r.is_stale() is False


def test_a_fix_just_inside_the_window_is_still_usable():
    r = _reader(_fix(age_seconds=STALE_FIX_SECONDS - 1.0))
    assert r.get_position() is not None
    assert r.is_stale() is False


# ── A stale fix is not a fix ───────────────────────────────────────────────

def test_a_fix_past_the_window_is_withheld():
    # The regression. This is the state a receiver is in for the rest of a drive
    # after it is unplugged.
    r = _reader(_fix(age_seconds=STALE_FIX_SECONDS + 5))
    assert r.get_position() is None
    assert r.is_stale() is True


def test_has_fix_agrees_with_get_position():
    # A caller that checks has_fix() and then reads get_position() must not be
    # told yes and handed None.
    for age in (0.0, STALE_FIX_SECONDS - 0.5, STALE_FIX_SECONDS + 30):
        r = _reader(_fix(age_seconds=age))
        assert r.has_fix() == (r.get_position() is not None), f"disagreed at age {age}"


def test_an_hour_old_fix_is_never_offered():
    # The concrete scenario: the receiver died an hour ago and the drive
    # continued. Every AP found since then must carry no position rather than
    # this one.
    r = _reader(_fix(age_seconds=3600))
    assert r.get_position() is None
    assert round(r.fix_age_seconds()) >= 3599


# ── Absence and unusable timestamps fail toward "no position" ──────────────

def test_no_fix_at_all():
    r = _reader(None)
    assert r.get_position() is None
    assert r.has_fix() is False
    assert r.is_stale() is False, "never having had a fix is not staleness"
    assert r.fix_age_seconds() == float("inf")


def test_an_empty_fix_dict_is_not_a_fix():
    r = _reader({})
    assert r.get_position() is None
    assert r.has_fix() is False


def test_a_fix_with_no_timestamp_is_treated_as_infinitely_old():
    # Failing this way costs a coordinate. Failing the other way writes a wrong
    # one into the archive.
    r = _reader({"latitude": 13.7, "longitude": 100.5})
    assert r.fix_age_seconds() == float("inf")
    assert r.get_position() is None
    assert r.is_stale() is True


def test_an_unparseable_timestamp_is_treated_as_infinitely_old():
    r = _reader(_fix(timestamp="not-a-date"))
    assert r.fix_age_seconds() == float("inf")
    assert r.get_position() is None


# ── A wall-clock step does not revive a dead receiver ──────────────────────
#
# Age was `datetime.now() - timestamp`. Windows steps the wall clock when it
# syncs; stepped back, the last fix of a receiver that had since died had a
# negative age, clamped to zero, and read as current until the clock caught up.

GGA_FIX = '$GPGGA,123519,1345.3780,N,10030.1080,E,1,09,0.9,10.0,M,46.9,M,,*71'


class _FakeSerial:
    is_open = True

    def readline(self):
        return GGA_FIX.encode('ascii')


def test_a_clock_stepped_back_does_not_make_a_dead_receivers_fix_current():
    import time as _time
    import types
    from gps import reader as reader_module

    r = GPSReader.__new__(GPSReader)
    r.last_fix = None
    r.satellites = 0
    r.running = True
    r.serial = _FakeSerial()
    assert r.update() is True and r.get_position() is not None

    # The receiver dies; 20 s pass; meanwhile the wall clock is stepped back an hour.
    real_datetime, real_time = reader_module.datetime, reader_module.time

    class _SteppedBack(datetime):
        @classmethod
        def now(cls, tz=None):
            return real_datetime.now(tz) - timedelta(hours=1)

    later = _time.monotonic() + 20
    reader_module.datetime = _SteppedBack
    reader_module.time = types.SimpleNamespace(monotonic=lambda: later, time=_time.time)
    try:
        age = r.fix_age_seconds()
        position = r.get_position()
        stale = r.is_stale()
    finally:
        reader_module.datetime, reader_module.time = real_datetime, real_time
    assert age >= 19, f"a 20 s old fix read as {age:.1f} s old"
    assert position is None
    assert stale is True


def test_the_fix_keeps_its_wall_clock_timestamp_and_nothing_else_leaks():
    r = GPSReader.__new__(GPSReader)
    r.last_fix = None
    r.satellites = 0
    r.running = True
    r.serial = _FakeSerial()
    assert r.update() is True
    fix = r.get_position()
    datetime.fromisoformat(fix["timestamp"])
    # The dict is emitted to the UI as is (`gps_update`).
    assert not any("monotonic" in k or "clock" in k for k in fix), fix


def test_a_timestamp_in_the_future_is_not_negative_age():
    # A receiver or a clock adjustment can produce this; age must not go below
    # zero and accidentally look fresh forever.
    r = _reader(_fix(age_seconds=-30))
    assert r.fix_age_seconds() >= 0.0
    assert r.get_position() is not None


# ── A receiver unplugged mid-run ───────────────────────────────────────────
#
# After a USB or Bluetooth receiver goes away, pyserial's handle stays `is_open`
# and every readline() raises SerialException. update() caught that with the
# parse errors and returned False ("a line with no fix"), the GPS loop pauses
# only on None, and is_connected() stayed true: the loop called readline() in a
# tight loop at 100% of a core for the rest of the drive.

class _DeadPort:
    """pyserial after the receiver is unplugged: still open, every read raises."""
    is_open = True

    def __init__(self):
        self.reads = 0

    def readline(self):
        import serial
        self.reads += 1
        raise serial.SerialException(
            "ClearCommError failed (PermissionError(13, 'The device does not recognize the command.', None, 22))")

    def close(self):
        self.is_open = False


class _NoPorts:
    """No serial port is listed and none opens, for a test that runs the search.

    After a failed start or a lost receiver the search looks at every port
    listed (v2.0.19), so a test that let it list this machine's ports tried
    to open them: two Bluetooth serial links held the GPS loop past its join.
    """

    def __enter__(self):
        import serial
        from gps import reader as reader_module

        def refuse(*a, **k):
            raise serial.SerialException("a test opens no real serial port")

        self.module = reader_module
        self.saved = (reader_module.serial.Serial, reader_module._list_ports)
        reader_module.serial.Serial = refuse
        reader_module._list_ports = lambda: []
        return self

    def __exit__(self, *exc):
        self.module.serial.Serial, self.module._list_ports = self.saved


def _dead_reader():
    r = GPSReader()
    r.port, r.running, r.serial = "COM250", True, _DeadPort()
    return r


def test_a_failed_read_is_nothing_to_read_not_a_line_without_a_fix():
    r = _dead_reader()
    assert r.update() is None, "a read that raised was reported as a line that was read"


def test_a_garbled_line_is_still_a_line_without_a_fix():
    class _Garbled:
        is_open = True

        def readline(self):
            return b'$GPGGA,this,is,not,nmea*00'

    r = GPSReader()
    r.running, r.serial = True, _Garbled()
    assert r.update() is False


def test_a_port_that_keeps_failing_is_dropped_and_reported():
    r = _dead_reader()
    for _ in range(10):
        r.update()
    assert not r.is_connected(), "a port whose every read fails still reads as connected"
    assert r.last_error and "COM250" in r.last_error, r.last_error


def test_a_dropped_port_is_reopened_when_the_receiver_comes_back():
    import serial
    from gps import reader as reader_module
    r = _dead_reader()
    for _ in range(10):
        r.update()
    assert not r.is_connected()

    opened = []

    class _Back:
        is_open = True

        def readline(self):
            return GGA_FIX.encode('ascii')

    clock = [1000.0]
    saved = (reader_module.serial.Serial, reader_module._now, reader_module._list_ports)
    reader_module._now = lambda: clock[0]
    reader_module._list_ports = lambda: []
    r._next_reopen_at = clock[0]              # dropped on the real clock above
    try:
        def gone(*a, **k):
            raise serial.SerialException("could not open port 'COM250': FileNotFoundError")
        reader_module.serial.Serial = gone
        assert r.reconnect() is False and not r.is_connected()

        def back(port, baudrate, timeout=None):
            opened.append(port)
            return _Back()
        reader_module.serial.Serial = back
        # Not looked for again before the retry wait has run out.
        assert r.reconnect() is False and opened == []
        clock[0] += reader_module.RETRY_FIRST_SECONDS
        assert r.reconnect() is True
    finally:
        reader_module.serial.Serial, reader_module._now, reader_module._list_ports = saved
    assert opened == ["COM250"] and r.is_connected()
    assert r.update() is True and r.last_error is None


def test_a_port_that_never_opened_is_tried_again():
    # It used to be reported at Start and never tried again, so a receiver
    # plugged in after Start gave no positions until Stop and Start.
    from gps import reader as reader_module
    opened = []
    saved = (reader_module.serial.Serial, reader_module._list_ports)
    reader_module._list_ports = lambda: []
    reader_module.serial.Serial = lambda port, baudrate, timeout=None: (opened.append(port), _FakeSerial())[1]
    try:
        r = GPSReader()
        r.port, r.running, r.serial = "COM250", True, None
        assert r.reconnect() is True
    finally:
        reader_module.serial.Serial, reader_module._list_ports = saved
    assert opened == ["COM250"] and r.is_connected()


def test_the_gps_loop_does_not_spin_on_an_unplugged_receiver():
    import threading
    import time as _time
    from ipc.gps_track import GpsTrackMixin

    class _H(GpsTrackMixin):
        scanning = True
        simulating = False

        def __init__(self):
            self.gps = _dead_reader()
            self.events = []

        def emit(self, e, d=None):
            self.events.append((e, d))

        def _run_live(self, run):
            return self.scanning

        @staticmethod
        def _run_wait(stop, s):
            stop.wait(s)

    h = _H()
    h.gps.last_fix = _fix(age_seconds=60)   # the last fix before the unplug
    port = h.gps.serial
    stop = threading.Event()
    with _NoPorts():
        t = threading.Thread(target=h._gps_loop_inner, args=(None, stop), daemon=True)
        t.start()
        _time.sleep(1.0)
        h.scanning = False
        stop.set()
        t.join(3)
    assert not t.is_alive()
    # One read every 0.1 s at most, until the port is dropped.
    assert port.reads <= 15, f"readline() called {port.reads} times in one second"
    # The operator is still told, once, after the reader has closed the port.
    stale = [d for e, d in h.events if e == "gps_error" and d.get("stale")]
    assert len(stale) == 1, h.events


def _loop_handler(reader):
    from ipc.gps_track import GpsTrackMixin

    class _H(GpsTrackMixin):
        scanning = True
        simulating = False

        def __init__(self):
            self.gps = reader
            self.events = []

        def emit(self, e, d=None):
            self.events.append((e, d))

        def _run_live(self, run):
            return self.scanning

        @staticmethod
        def _run_wait(stop, s):
            stop.wait(s)

    return _H()


def _run_loop(h, seconds):
    import threading
    import time as _time
    stop = threading.Event()
    t = threading.Thread(target=h._gps_loop_inner, args=(None, stop), daemon=True)
    t.start()
    _time.sleep(seconds)
    h.scanning = False
    stop.set()
    t.join(3)
    assert not t.is_alive()


def test_a_port_that_never_opened_is_not_said_to_have_stopped_sending():
    """
    The previous survey's last fix survived `start()`. When the next survey's port
    failed to open, the GPS loop found that fix stale and reported "No GPS fix for
    900.0s -- the receiver has stopped sending" about a receiver never opened.
    """
    import serial
    from gps import reader as reader_module
    r = GPSReader()
    r.last_fix = _fix(age_seconds=900)       # the last survey's

    def gone(*a, **k):
        raise serial.SerialException("could not open port 'COM250': FileNotFoundError")

    with _NoPorts():
        reader_module.serial.Serial = gone
        ok, _ = r.start("COM250", 9600)
        assert ok is False
        assert r.last_fix is None and r.get_position() is None and not r.is_stale()
        h = _loop_handler(r)
        h._gps_stale_reported = True          # said in the last survey
        _run_loop(h, 0.3)
    said = [d.get("message", "") for e, d in h.events if e == "gps_error"]
    assert not any("stopped sending" in m or "recovered" in m for m in said), said


# ── A port that opens but never reads ──────────────────────────────────────
#
# Reopened at once after every drop, a port that opens but whose every read
# fails went reopen, three failed reads, close, reopen: about three times a
# second, with two log lines each time, for as long as the survey ran.

def _drive(r, seconds, clock, step=0.1):
    """The GPS loop's calls on the reader, `seconds` of them, on a fake clock."""
    for _ in range(int(seconds / step)):
        if r.is_connected():
            r.update()
        else:
            r.reconnect()
        clock[0] += step


def test_a_port_that_opens_but_never_reads_is_reopened_less_and_less_often():
    import logging
    import serial
    from gps import reader as reader_module

    opens = []
    clock = [1000.0]

    class _Flaky:
        is_open = True

        def readline(self):
            raise serial.SerialException("ClearCommError failed")

        def close(self):
            self.is_open = False

    logs = []

    class _Capture(logging.Handler):
        def emit(self, record):
            if record.levelno > logging.DEBUG:
                logs.append(record.getMessage())

    log = logging.getLogger("ewac.gps")
    handler, level = _Capture(), log.level
    log.addHandler(handler)
    log.setLevel(logging.DEBUG)
    saved = (reader_module.serial.Serial, getattr(reader_module, "_now", None))
    reader_module.serial.Serial = lambda port, baudrate, timeout=None: (opens.append(clock[0]), _Flaky())[1]
    reader_module._now = lambda: clock[0]
    try:
        r = GPSReader()
        assert r.start("COM250", 9600)[0] is True
        _drive(r, 120, clock)
        opened_in_two_minutes, logged = len(opens), len(logs)
        _drive(r, 120, clock)
    finally:
        reader_module.serial.Serial, reader_module._now = saved
        log.removeHandler(handler)
        log.setLevel(level)
    assert opened_in_two_minutes <= 8, f"{opened_in_two_minutes} opens in two minutes"
    gaps = [b - a for a, b in zip(opens, opens[1:])]
    assert gaps == sorted(gaps), gaps
    assert gaps[-1] <= reader_module.REOPEN_BACKOFF_MAX_SECONDS + 3, gaps
    # Once per step of the wait, and then nothing more at its ceiling.
    assert logged <= 7, logs
    assert len(logs) == logged, logs[logged:]


def test_a_port_that_stayed_up_is_reopened_at_once_when_it_drops():
    import serial
    from gps import reader as reader_module
    clock = [1000.0]
    state = {"dead": False}
    opens = []

    class _Port:
        is_open = True

        def readline(self):
            if state["dead"]:
                raise serial.SerialException("ClearCommError failed")
            return b''

        def close(self):
            self.is_open = False

    saved = (reader_module.serial.Serial, getattr(reader_module, "_now", None))
    reader_module.serial.Serial = lambda port, baudrate, timeout=None: (opens.append(clock[0]), _Port())[1]
    reader_module._now = lambda: clock[0]
    try:
        r = GPSReader()
        r.start("COM250", 9600)
        _drive(r, 60, clock)                  # a minute of a working port
        state["dead"] = True
        for _ in range(reader_module.READ_FAILURES_BEFORE_DROP):
            r.update()
        assert not r.is_connected()
        state["dead"] = False
        assert r.reconnect() is True, "a port that had been up for a minute waited to be reopened"
    finally:
        reader_module.serial.Serial, reader_module._now = saved
    assert len(opens) == 2


# ── The window itself ──────────────────────────────────────────────────────

def test_the_window_is_short_enough_to_bound_the_error_and_long_enough_to_survive_a_hiccup():
    # A consumer receiver emits GGA/RMC about once a second. The window has to
    # clear a momentary stall without letting a moving vehicle travel far.
    assert 2.0 <= STALE_FIX_SECONDS <= 30.0, STALE_FIX_SECONDS
    # At 50 km/h, how far wrong can a coordinate be before it is refused?
    metres = (50_000 / 3600) * STALE_FIX_SECONDS
    assert metres < 250, f"a fix may be up to {metres:.0f} m out of date"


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
