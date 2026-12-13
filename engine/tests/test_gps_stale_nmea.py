"""Tests that a fix the receiver stamped minutes ago is not taken as current.

    python engine/tests/test_gps_stale_nmea.py
    python -m pytest engine/tests/test_gps_stale_nmea.py

Why this exists.

On 13 December a survey's laptop slept for 22 minutes with the lid closed. The
GPS receiver kept sending and Windows kept buffering. Three seconds after wake
the reader parsed a fix from that buffer as though it had just arrived: it was
recorded 529 m from the last fix before the sleep and 694 m from the next one,
nine seconds later (278 km/h), with the HDOP and satellite count of before the
sleep, and the readings of that moment were placed there. The sentence carried
its own UTC time all along; nothing read it.

These tests drive `GPSReader.update()` with synthetic NMEA and a settable clock:
a stale burst after a gap, a PC clock minutes out, a clock stepped mid-survey,
sentences with no time, midnight, a receiver with the week-rollover date fault,
and the serial buffer flushed after the reader was not running.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gps.reader as reader_mod  # noqa: E402
from gps.reader import (  # noqa: E402
    GPSReader, NMEA_RELEARN_SECONDS, READ_GAP_FLUSH_SECONDS, STALE_FIX_SECONDS,
    STALE_NMEA_SECONDS,
)

#: 2026-12-13 12:14:07 UTC, the moment of the stale fix in the field.
WAKE = 1797164047.0
DAY = 86400.0


class Clock:
    """Stands in for the `time` module inside the reader: one settable clock."""

    def __init__(self, t):
        self.t = t

    def time(self):
        return self.t

    def monotonic(self):
        return self.t - 1.7e9

    def advance(self, seconds):
        self.t += seconds


class FakeSerial:
    """A port that reads back queued lines and records flushes."""

    is_open = True

    def __init__(self, clock=None, read_takes=0.0):
        self.lines = []
        self.flushes = 0
        self.clock = clock
        self.read_takes = read_takes

    def readline(self):
        if self.clock is not None and self.read_takes:
            self.clock.advance(self.read_takes)
        return self.lines.pop(0).encode("ascii") if self.lines else b""

    def reset_input_buffer(self):
        self.flushes += 1
        self.lines = []


def _checksum(body):
    c = 0
    for ch in body:
        c ^= ord(ch)
    return f"{c:02X}"


def _hhmmss(unix):
    s = unix % DAY
    h, rem = divmod(int(s), 3600)
    m, sec = divmod(rem, 60)
    frac = s - int(s)
    return f"{h:02d}{m:02d}{sec:02d}.{int(round(frac * 100)) % 100:02d}"


def gga(unix, lat="1345.3780", hdop="0.6", sats="24", time_field=None):
    t = _hhmmss(unix) if time_field is None else time_field
    body = f"GPGGA,{t},{lat},N,10030.1080,E,1,{sats},{hdop},10.0,M,46.9,M,,"
    return f"${body}*{_checksum(body)}"


def rmc(unix, date="131226", lat="1345.3780"):
    body = f"GPRMC,{_hhmmss(unix)},A,{lat},N,10030.1080,E,0.3,084.4,{date},003.1,W"
    return f"${body}*{_checksum(body)}"


def _reader(clock, port=None):
    r = GPSReader.__new__(GPSReader)
    r.last_fix = None
    r.satellites = 0
    r.running = True
    r.port = "COM7"
    r.serial = port or FakeSerial()
    return r


class _Patched:
    """Runs a test with the reader's clocks pointed at `clock`."""

    def __init__(self, clock):
        self.clock = clock

    def __enter__(self):
        self.saved = (reader_mod.time, reader_mod._utc_now)
        reader_mod.time = self.clock
        reader_mod._utc_now = self.clock.time
        return self.clock

    def __exit__(self, *exc):
        reader_mod.time, reader_mod._utc_now = self.saved
        return False


def _feed(r, line):
    """One sentence through `update()`, judged by its time alone: the flush
    after a gap in reading (tested at the end) would otherwise empty the port
    first wherever a test moves the clock."""
    r.serial.lines.append(line)
    r._last_read_end = None
    return r.update()


# ── Fresh fixes are used, and teach the offset ─────────────────────────────

def test_a_fresh_fix_is_used():
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        assert _feed(r, gga(WAKE - 0.4)) is True
        assert r.last_fix["hdop"] == 0.6


def test_a_steady_stream_is_used_fix_after_fix():
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        for i in range(30):
            assert _feed(r, gga(clock.t - 0.3)) is True, i
            assert _feed(r, rmc(clock.t - 0.3)) is True, i
            clock.advance(1.0)


# ── The field case: a backlog read on wake ─────────────────────────────────

def test_the_backlog_read_on_wake_is_dropped_and_the_live_fix_is_used():
    """Before the sleep the stream is live. The laptop sleeps 22 minutes; the
    buffer holds fixes from just after the lid closed. They come out at once on
    wake, twenty-odd minutes behind; none is used. The live fix after them is."""
    went = WAKE - 1333
    with _Patched(Clock(went - 20)) as clock:
        r = _reader(clock)
        for _ in range(20):
            assert _feed(r, gga(clock.t - 0.3)) is True
            clock.advance(1.0)
        before = dict(r.last_fix)

        clock.t = WAKE
        for k in range(8):           # the backlog: one burst, a second per epoch
            assert _feed(r, gga(went + 60 + k, lat="1345.6600")) is False, k
            assert _feed(r, rmc(went + 60 + k, lat="1345.6600")) is False, k
        assert r.last_fix["latitude"] == before["latitude"], "a buffered fix became the position"

        live = gga(WAKE - 0.2, lat="1345.2900", hdop="1.5", sats="6")
        assert _feed(r, live) is True
        assert r.last_fix["hdop"] == 1.5 and r.last_fix["satellites"] == 6


def test_a_fix_just_inside_the_allowance_is_used_and_just_outside_is_not():
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        assert _feed(r, gga(clock.t)) is True
        assert _feed(r, gga(clock.t - (STALE_NMEA_SECONDS - 0.5))) is True
        assert _feed(r, gga(clock.t - (STALE_NMEA_SECONDS + 1.0))) is False


def test_the_allowance_is_tighter_than_the_age_check():
    # A fix kept here must not be one the age check would refuse anyway, and a
    # second of delivery plus a slow epoch has to fit inside it.
    assert 2.0 <= STALE_NMEA_SECONDS < STALE_FIX_SECONDS


# ── The PC clock is not trusted to be right ────────────────────────────────

def test_a_pc_clock_minutes_out_does_not_refuse_every_fix():
    for skew in (-420.0, 420.0, -3 * 3600.0):
        with _Patched(Clock(WAKE)) as clock:
            r = _reader(clock)
            for i in range(10):
                assert _feed(r, gga(clock.t + skew - 0.3)) is True, (skew, i)
                clock.advance(1.0)


def test_with_a_skewed_clock_a_backlog_is_still_dropped():
    skew = -420.0
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        for _ in range(5):
            assert _feed(r, gga(clock.t + skew - 0.3)) is True
            clock.advance(1.0)
        assert _feed(r, gga(clock.t + skew - 60)) is False


def test_a_clock_stepped_forward_mid_survey_is_learned_again():
    """Windows syncs the clock, often on wake. Stepped 2 minutes forward, every
    live fix reads 2 minutes behind; that run is consistent, unlike a backlog,
    and after NMEA_RELEARN_SECONDS it is believed."""
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        for _ in range(5):
            assert _feed(r, gga(clock.t - 0.3)) is True
            clock.advance(1.0)
        receiver = clock.t
        clock.advance(120.0)         # the step
        results = []
        for _ in range(int(NMEA_RELEARN_SECONDS) + 3):
            results.append(_feed(r, gga(receiver - 0.3)))
            receiver += 1.0
            clock.advance(1.0)
        assert results[0] is False, "the first fix after the step should wait"
        assert results[-1] is True, results
        assert results.count(False) <= int(NMEA_RELEARN_SECONDS) + 1, results


def test_a_clock_stepped_back_is_learned_at_once():
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        assert _feed(r, gga(clock.t - 0.3)) is True
        clock.advance(-90.0)
        assert _feed(r, gga(clock.t + 90.0 + 0.7)) is True


# ── What has no time, midnight, and a bad date ─────────────────────────────

def test_a_sentence_with_no_time_keeps_the_old_behaviour():
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        assert _feed(r, gga(clock.t - 0.3)) is True
        clock.advance(600)
        assert _feed(r, gga(0, time_field="")) is True


def test_midnight_is_not_a_day_out():
    midnight = 1797206400.0           # 2026-12-14 00:00:00 UTC
    with _Patched(Clock(midnight - 1.5)) as clock:
        r = _reader(clock)
        assert _feed(r, gga(clock.t - 0.3)) is True        # 23:59:58.2
        clock.advance(2.0)                                  # system 00:00:00.5
        assert _feed(r, gga(midnight - 0.1)) is True        # 23:59:59.9
        assert _feed(r, gga(midnight + 0.2)) is True        # 00:00:00.2
        clock.advance(30.0)
        assert _feed(r, gga(midnight - 25.0)) is False      # 23:59:35, a backlog


def test_a_receiver_with_the_week_rollover_date_is_judged_by_its_time():
    """Its RMC date is 1024 weeks out and its time is right: the date is not read."""
    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock)
        for _ in range(5):
            assert _feed(r, rmc(clock.t - 0.3, date="290507")) is True
            assert _feed(r, gga(clock.t - 0.3)) is True
            clock.advance(1.0)


# ── The serial buffer after the reader was not running ─────────────────────

def test_the_buffer_is_flushed_when_reads_resume_after_a_gap():
    with _Patched(Clock(WAKE)) as clock:
        port = FakeSerial()
        r = _reader(clock, port)
        assert _feed(r, gga(clock.t - 0.3)) is True
        assert port.flushes == 0
        clock.advance(READ_GAP_FLUSH_SECONDS + 1320)
        port.lines = [gga(clock.t - 1300), gga(clock.t - 1299)]
        r.update()
        assert port.flushes == 1, "nothing was flushed after the gap"
        assert port.lines == []


def test_a_read_that_spanned_the_gap_is_not_parsed():
    with _Patched(Clock(WAKE)) as clock:
        port = FakeSerial(clock=clock, read_takes=0.0)
        r = _reader(clock, port)
        assert _feed(r, gga(clock.t - 0.3)) is True
        port.read_takes = 1320.0      # asleep inside readline()
        port.lines = [gga(clock.t - 0.3, lat="1345.9999")]
        assert r.update() is None
        assert port.flushes == 1
        assert r.last_fix["latitude"] != 13 + 45.9999 / 60


def test_ordinary_reads_never_flush():
    with _Patched(Clock(WAKE)) as clock:
        port = FakeSerial(clock=clock, read_takes=0.9)
        r = _reader(clock, port)
        for _ in range(20):
            port.lines.append(gga(clock.t - 0.3))
            r.update()
            clock.advance(0.1)
        assert port.flushes == 0


def test_a_port_without_a_flush_is_left_alone():
    class Bare:
        is_open = True

        def readline(self):
            return gga(WAKE).encode("ascii")

    with _Patched(Clock(WAKE)) as clock:
        r = _reader(clock, Bare())
        r._last_read_end = (clock.time() - 60, clock.monotonic() - 60)
        assert r.update() is True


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
