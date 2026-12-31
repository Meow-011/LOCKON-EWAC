"""Tests that a GPS receiver which moves ports, or arrives late, is found again.

    python engine/tests/test_gps_recovery.py
    python -m pytest engine/tests/test_gps_recovery.py

Why this exists.

`GPSReader.reconnect()` only ever reopened the COM name the survey started
with, and only for a port that had opened and then been dropped. Windows gives
a USB receiver a different COM number in a different USB socket, so a receiver
pulled out and plugged back into the socket beside it mid-drive was never found
again; and one plugged in a minute after Start was never looked for at all. In
both cases the survey ran on with no positions until Stop and Start.

The reader now remembers the receiver's identity (USB VID/PID, serial number,
hwid, description) when its port opens, and looks for it by that identity on
any COM name, then by its old name, then -- only when no serial number names it
-- on a newly connected port that sends checksummed NMEA.

v2.1.0: and on the ports already listed, once each, when the configured port
was not listed at Start or the receiver was lost. A receiver that Windows had
moved from COM4 to COM7 before the survey started was never opened, because
COM7 was "already plugged in", and the whole survey had no positions. Those
ports are opened with DTR and RTS low and are only read.

v2.1.1, from the review of v2.1.0: a receiver found by that search was held
unread while the other ports were read, and its backlog was then taken as
current, 292 m behind the rig at 50 km/h, with the live fixes after it refused
as jumps; two ports sending NMEA were said only in the log and never read
again; STOP did not end a search; a port that opens and sends no NMEA (COM3,
the default, is often a laptop's own AMT port) was never looked past; and the
ports were read in name order, COM10 before COM3, Bluetooth links among them.

v2.1.3, from the review of v2.1.2: a receiver on the port in Settings that
first sent 12 s after it opened lost to another port sending NMEA, a WWAN
modem's GNSS, because the port being looked past was not read while the search
ran; and a STOP at the moment a search took the receiver left that port open
after Stop.

v2.1.4, from the review of v2.1.3: a failing receiver's third read in a row,
dropping its port while STOP closed it, made STOP fail with "'NoneType' object
has no attribute 'close'"; the drop and STOP could close the one handle at
once; and the port, read twice by `is_connected()`, could be gone by the
second read.

Every test here runs against a fake port listing and fake ports on a fake
clock: no serial port is opened.
"""
import math
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import serial  # noqa: E402

from gps import reader as reader_module  # noqa: E402
from gps.reader import GPSReader  # noqa: E402


def _nmea(body):
    """`body` as a sentence with its checksum."""
    check = 0
    for ch in body:
        check ^= ord(ch)
    return f"${body}*{check:02X}"


GGA = _nmea("GPGGA,123519,1345.3780,N,10030.1080,E,1,09,0.9,10.0,M,46.9,M,,")
GSV = _nmea("GPGSV,3,1,11,03,03,111,00,04,15,270,00,06,01,010,00,13,06,292,00")
GPS_STREAM = [GGA, GSV]

# A USB receiver with a serial number, one without, and other devices.
PL2303 = dict(vid=0x067B, pid=0x23A3)
UBLOX = dict(vid=0x1546, pid=0x01A7)
ARDUINO = dict(vid=0x2341, pid=0x0043)
FTDI = dict(vid=0x0403, pid=0x6001)
CP2102 = dict(vid=0x10C4, pid=0xEA60)
# A laptop's WWAN modem, whose GNSS port sends NMEA too.
WWAN_GNSS = dict(vid=0x1199, pid=0x9071)

# Ports with no USB identity, as Windows names their hardware (made-up instances).
BLUETOOTH = dict(hwid="BTHENUM\\{00001101-0000-1000-8000-00805F9B34FB}_LOCALMFG&0000\\7&0&0&000000000000_00000000")
BUILT_IN = dict(hwid="ACPI\\PNP0501\\1")
AMT_SOL = dict(hwid="PCI\\VEN_8086&DEV_0000&SUBSYS_00000000&REV_00\\3&0&0&B3")
# What opening a Bluetooth link to a device that is away does: seconds, then this.
BT_AWAY = dict(open_delay=8.0,
               open_error="OSError(22, 'The semaphore timeout period has expired.', None, 121)")

# The fake clock's start, the UTC time it stands for, and a drive east from
# Port Kestrel at 50 km/h, for the receiver that sends what it measures.
CLOCK_ZERO = 1000.0
UTC_ZERO = 1_797_000_000.0
KESTREL = (19.8421, -141.2367)
SPEED_MS = 50 / 3.6
M_PER_DEG_LON = 111_320 * math.cos(math.radians(KESTREL[0]))


def _track(t):
    """Where the rig is `t` seconds after the fake clock's start."""
    return KESTREL[0], KESTREL[1] + SPEED_MS * t / M_PER_DEG_LON


def _gga_at(utc, lat, lon):
    """A GGA for a fix measured at `utc` (Unix seconds) at `lat`, `lon`."""
    s = utc % 86400
    la, lo = abs(lat), abs(lon)
    return _nmea(f"GPGGA,{int(s // 3600):02d}{int(s // 60) % 60:02d}{s % 60:05.2f},"
                 f"{int(la):02d}{(la - int(la)) * 60:07.4f},{'N' if lat >= 0 else 'S'},"
                 f"{int(lo):03d}{(lo - int(lo)) * 60:07.4f},{'E' if lon >= 0 else 'W'},"
                 "1,09,0.9,10.0,M,46.9,M,,")


class _Live:
    """What a receiver sends: a GGA for where the rig is (`_track`) and a GSV,
    at each whole second of the fake clock, from `starts_at` seconds after the
    clock's start (a receiver still starting sends nothing). Its port holds
    them until read."""

    def __init__(self, starts_at=0.0):
        self.starts_at = starts_at


class _Info:
    """What `serial.tools.list_ports.comports()` lists for one port."""

    def __init__(self, device, vid=None, pid=None, serial_number=None, description="USB Serial", hwid=None):
        self.device = device
        self.vid, self.pid = vid, pid
        self.serial_number = serial_number
        self.description = f"{description} ({device})"
        self.hwid = hwid or f"USB VID:PID={vid or 0:04X}:{pid or 0:04X} SER={serial_number or ''}"


class _World:
    """The machine's serial ports: what is listed, what each one sends."""

    def __init__(self):
        self.clock = [CLOCK_ZERO]
        self.devices = {}      # name -> (_Info, lines it sends, or a _Live receiver)
        self.opening = {}      # name -> (seconds an open takes, the error it ends in, if any)
        self.held = set()      # listed, but open in another program
        self.attempts = []     # every open tried, by name, in order
        self.opens = []        # every successful open, by name
        self.opened_at = {}    # name -> the fake clock when it last opened
        self.lines = {}        # name -> (DTR, RTS) as it was last opened
        self.writes = []       # anything written to any port: there must be none
        self.flushes = []      # every input buffer thrown away, by name
        self.handles = []      # every port handed out
        self.on_read = None    # called with the port's name before each read
        self.on_flush = None   # ... before each flush of its input buffer
        self.on_close = None   # ... before an open port is closed

    def plug(self, device, lines, open_delay=0.0, open_error=None, **info):
        self.devices[device.upper()] = (_Info(device, **info),
                                        lines if isinstance(lines, _Live) else list(lines))
        self.opening[device.upper()] = (open_delay, open_error)

    def unplug(self, device):
        self.devices.pop(device.upper(), None)

    def listed(self):
        return [info for info, _ in self.devices.values()]

    def Serial(self, port=None, baudrate=9600, timeout=None):
        # pyserial: given a port, opened at once with DTR and RTS raised; given
        # none, nothing is opened until `open()`.
        handle = _Port(self, timeout)
        if port is not None:
            handle.port = port
            handle.open()
        return handle


class _Port:
    """A fake port. Reads fail once its device is unplugged, as pyserial's do."""

    def __init__(self, world, timeout=None):
        self.world = world
        self.port = self.name = self.device = None
        self.is_open = False
        self.timeout = timeout
        self.dtr = self.rts = True
        self.i = 0
        self.held_lines = []   # what a _Live receiver sent and nobody has read
        self.sent_to = None    # the fake clock up to which it has sent

    def open(self):
        name = str(self.port).upper()
        self.world.attempts.append(name)
        if name not in self.world.devices:
            raise serial.SerialException(f"could not open port '{self.port}': FileNotFoundError")
        delay, error = self.world.opening.get(name, (0.0, None))
        self.world.clock[0] += delay
        if error:
            raise serial.SerialException(f"could not open port '{self.port}': {error}")
        if name in self.world.held:
            raise serial.SerialException(
                f"could not open port '{self.port}': PermissionError(13, 'Access is denied.', None, 5)")
        self.world.opens.append(name)
        self.world.opened_at[name] = self.world.clock[0]
        self.world.lines[name] = (self.dtr, self.rts)
        self.world.handles.append(self)
        self.name, self.device, self.is_open = name, self.world.devices[name], True
        self.sent_to = self.world.clock[0]

    def write(self, data):
        self.world.writes.append((self.name, data))
        return len(data)

    def readline(self):
        if self.world.on_read is not None:
            self.world.on_read(self.name)
        if isinstance(self.device[1], _Live):
            if self.world.devices.get(self.name) is not self.device:
                raise serial.SerialException("ClearCommError failed")
            self._receive()
            if not self.held_lines:
                # Nothing waiting: the read lasts until the next second's sentences.
                self.world.clock[0] = math.floor(self.world.clock[0]) + 1.0001
                self._receive()
                if not self.held_lines:
                    return b""          # still starting: the read timed out
            return (self.held_lines.pop(0) + "\r\n").encode("ascii")
        self.world.clock[0] += 0.2
        if self.world.devices.get(self.name) is not self.device:
            raise serial.SerialException("ClearCommError failed")
        lines = self.device[1]
        if not lines:
            return b""
        line = lines[self.i % len(lines)]
        self.i += 1
        return (line + "\r\n").encode("ascii")

    def _receive(self):
        """What a _Live receiver has sent since `sent_to`, into the port's buffer."""
        starts_at = self.device[1].starts_at
        second = math.floor(self.sent_to) + 1
        while second <= self.world.clock[0]:
            if second - CLOCK_ZERO >= starts_at:
                lat, lon = _track(second - CLOCK_ZERO)
                self.held_lines += [_gga_at(UTC_ZERO + second - CLOCK_ZERO, lat, lon), GSV]
            second += 1
        self.sent_to = max(self.sent_to, self.world.clock[0])

    def _readable(self):
        if not self.is_open:
            raise serial.PortNotOpenError()
        if self.world.devices.get(self.name) is not self.device:
            raise serial.SerialException("ClearCommError failed")

    @property
    def in_waiting(self):
        """Bytes received and not read: what a _Live receiver's port holds. A
        port given as a list of lines hands one out at each read and holds none."""
        self._readable()
        if not isinstance(self.device[1], _Live):
            return 0
        self._receive()
        return sum(len(line) + 2 for line in self.held_lines)

    def read(self, size=1):
        """Up to `size` of the bytes waiting, at once: the fake clock does not move."""
        self._readable()
        if not isinstance(self.device[1], _Live):
            return b""
        self._receive()
        data = "".join(line + "\r\n" for line in self.held_lines).encode("ascii")
        out, rest = data[:size], data[size:]
        # What is left starts where the read stopped, mid-sentence if need be.
        self.held_lines = rest.decode("ascii").split("\r\n")[:-1]
        return out

    def reset_input_buffer(self):
        if self.world.on_flush is not None:
            self.world.on_flush(self.name)
        self.world.flushes.append(self.name)
        if isinstance(self.device[1], _Live):
            self._receive()
            self.held_lines = []

    def close(self):
        if self.is_open and self.world.on_close is not None:
            self.world.on_close(self.name)
        self.is_open = False


class _Patched:
    """Point the reader at a `_World` for the length of a `with` block; with
    `utc`, its UTC clock too, so a `_Live` receiver's fixes are judged by the
    fake clock (`_fix_is_current`)."""

    def __init__(self, world, utc=False):
        self.world = world
        self.utc = utc

    def __enter__(self):
        self.saved = (reader_module.serial.Serial, reader_module._now, reader_module._list_ports,
                      reader_module._utc_now)
        reader_module.serial.Serial = self.world.Serial
        reader_module._now = lambda: self.world.clock[0]
        reader_module._list_ports = self.world.listed
        if self.utc:
            reader_module._utc_now = lambda: UTC_ZERO + self.world.clock[0] - CLOCK_ZERO
        return self.world

    def __exit__(self, *exc):
        (reader_module.serial.Serial, reader_module._now, reader_module._list_ports,
         reader_module._utc_now) = self.saved
        return False


def _lose(r):
    """Read until the reader drops the port of an unplugged receiver."""
    for _ in range(reader_module.READ_FAILURES_BEFORE_DROP):
        r.update()
    assert not r.is_connected()


def _search(r, world, seconds, step=0.1):
    """The GPS loop's calls while the receiver is not open, on the fake clock."""
    for _ in range(int(seconds / step)):
        if r.is_connected():
            return True
        r.reconnect()
        world.clock[0] += step
    return r.is_connected()


def _kinds(r):
    return [(n["kind"], n.get("port"), n.get("how")) for n in r.take_notices()]


def _run(r, world, seconds, step=0.1):
    """The GPS loop's calls on the reader for `seconds` of the fake clock:
    `reconnect()` while no port is open; `search_if_silent()`, then `update()`,
    while one is; a pause of `step` whenever there was nothing to do."""
    end = world.clock[0] + seconds
    while world.clock[0] < end:
        if not r.is_connected():
            if not r.reconnect():
                world.clock[0] += step
        elif not r.search_if_silent() and r.update() is None:
            world.clock[0] += step


# ── Unplugged and plugged back in ──────────────────────────────────────────

def test_a_receiver_back_in_the_same_socket_is_reopened_on_the_same_port():
    world = _World()
    world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM4")[0] is True
        assert r.update() is True
        world.unplug("COM4")
        _lose(r)
        assert _kinds(r) == [("lost", "COM4", None)]
        assert _search(r, world, 3) is False
        world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
        assert _search(r, world, 10) is True
    assert r.port == "COM4" and r.update() is True
    assert _kinds(r) == [("reconnected", "COM4", "identity")]


def test_a_receiver_without_a_serial_number_back_on_the_same_port_is_reopened_by_name():
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True               # it was working
        world.unplug("COM4")
        _lose(r)
        world.plug("COM4", GPS_STREAM, **UBLOX)
        assert _search(r, world, 10) is True
    assert r.port == "COM4"
    assert _kinds(r)[-1] == ("reconnected", "COM4", "same_port")


def test_a_receiver_moved_to_another_socket_is_found_by_its_identity():
    """Back on COM7, and COM4 now belongs to something else, which is not opened."""
    world = _World()
    world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True               # it was working
        world.unplug("COM4")
        _lose(r)
        opens_before = len(world.opens)
        world.plug("COM4", ["hello"], serial_number="9999", **ARDUINO)
        world.plug("COM7", GPS_STREAM, serial_number="AB12CD", **PL2303)
        assert _search(r, world, 10) is True
        assert r.update() is True
    assert r.port == "COM7" and r.configured_port == "COM4"
    assert world.opens[opens_before:] == ["COM7"], world.opens
    notice = [n for n in r.take_notices() if n["kind"] == "reconnected"][0]
    assert notice["previous_port"] == "COM4" and notice["how"] == "identity", notice
    assert r.identity["device"] == "COM7" and r.identity["serial_number"] == "AB12CD"


def test_an_identity_without_a_serial_number_matches_a_new_port_of_the_same_model_that_talks_nmea():
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True               # it was working
        world.unplug("COM4")
        _lose(r)
        world.plug("COM9", GPS_STREAM, **ARDUINO)    # NMEA, but not this model
        world.plug("COM6", GPS_STREAM, **UBLOX)
        assert _search(r, world, 10) is True
    assert r.port == "COM6"
    assert "COM9" not in world.opens, world.opens
    assert _kinds(r)[-1] == ("reconnected", "COM6", "nmea")


def test_a_receiver_known_by_its_serial_number_is_not_replaced_by_another_one():
    """A second receiver plugged in is not taken for the first one."""
    world = _World()
    world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True               # it was working
        world.unplug("COM4")
        _lose(r)
        world.plug("COM8", GPS_STREAM, serial_number="ZZ99", **PL2303)
        assert _search(r, world, 20) is False
    assert "COM8" not in world.opens


# ── Plugged in after Start ─────────────────────────────────────────────────

def test_a_receiver_plugged_in_after_start_on_the_configured_port_is_found():
    world = _World()
    with _Patched(world):
        r = GPSReader()
        ok, message = r.start("COM4")
        assert ok is False and "COM4" in message
        assert _search(r, world, 4) is False
        world.plug("COM4", GPS_STREAM, **UBLOX)
        assert _search(r, world, 10) is True
        assert r.update() is True
    assert _kinds(r) == [("found", "COM4", "same_port")]
    assert r.last_error is None


def test_a_receiver_plugged_in_after_start_on_another_port_is_found_by_its_nmea():
    world = _World()
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        world.plug("COM11", GPS_STREAM, **UBLOX)
        assert _search(r, world, 10) is True
    assert r.port == "COM11"
    assert _kinds(r) == [("found", "COM11", "nmea")]


def test_a_receiver_opened_in_an_earlier_survey_is_found_on_its_new_port_at_the_next_start():
    world = _World()
    world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        r.stop()
        world.unplug("COM4")
        world.plug("COM7", GPS_STREAM, serial_number="AB12CD", **PL2303)
        assert r.start("COM4")[0] is False      # the setting still says COM4
        assert _search(r, world, 2) is True
    assert r.port == "COM7"
    assert _kinds(r) == [("found", "COM7", "identity")]


# ── What is never taken for the GPS ────────────────────────────────────────

def test_an_unrelated_serial_device_is_not_taken_for_the_gps():
    world = _World()
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        world.plug("COM8", ["READY", "temp=21.5", "$not,nmea*00"], **ARDUINO)
        assert _search(r, world, 30) is False
        world.plug("COM9", [], **ARDUINO)           # silent
        assert _search(r, world, 30) is False
    assert not r.is_connected()
    assert world.handles and not any(h.is_open for h in world.handles), "a probed port was left open"
    # Opened once each to look, never again while it stays plugged in.
    assert world.opens.count("COM8") == 1 and world.opens.count("COM9") == 1, world.opens
    assert r.take_notices() == []


def test_a_device_plugged_in_before_start_is_left_alone_while_the_configured_port_is_listed():
    """COM4 is there but held by another program: the receiver is most likely on
    it, so the ports listed beside it are not opened."""
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    world.held.add("COM4")
    world.plug("COM3", GPS_STREAM, **ARDUINO)       # even one that talks NMEA
    with _Patched(world):
        r = GPSReader()
        ok, message = r.start("COM4")
        assert ok is False and "already open by another program" in message
        assert "on COM4 and on any port connected from now on" in message, message
        assert _search(r, world, 20) is False
    assert "COM3" not in world.opens


# ── Already plugged in under another name ──────────────────────────────────

def test_a_receiver_already_on_another_port_at_start_is_found_there():
    """The review's case: Settings says COM4, Windows lists the receiver as COM7
    from before Start, and it has no USB serial number to be known by."""
    world = _World()
    world.plug("COM5", [], **ARDUINO)               # something else, silent
    world.plug("COM7", GPS_STREAM, **UBLOX)         # the receiver
    with _Patched(world):
        r = GPSReader()
        ok, message = r.start("COM4")
        assert ok is False and message.startswith("COM4 does not exist."), message
        assert "Looking for the receiver on every serial port" in message, message
        assert "SCAN PORTS" not in message, "the survey looks by itself; there is nothing to click"
        assert _search(r, world, 10) is True
        assert r.update() is True
    assert r.port == "COM7" and r.configured_port == "COM4"
    assert _kinds(r) == [("found", "COM7", "nmea")]
    # Each looked at once, with DTR and RTS low, and only read.
    assert world.opens.count("COM5") == 1 and world.opens.count("COM7") == 1, world.opens
    assert world.lines["COM5"] == (False, False) and world.lines["COM7"] == (False, False), world.lines
    assert world.writes == []
    assert not [h for h in world.handles if h.name == "COM5" and h.is_open], "the probed port was left open"


def test_the_ports_listed_at_start_are_looked_at_once_each_not_at_every_search():
    world = _World()
    world.plug("COM5", [], **ARDUINO)                           # silent
    world.plug("COM6", ["READY", "temp=21.5", "$not,nmea*00"], **ARDUINO)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert _search(r, world, 60) is False
    assert world.opens.count("COM5") == 1 and world.opens.count("COM6") == 1, world.opens
    assert all(world.lines[n] == (False, False) for n in ("COM5", "COM6")), world.lines
    assert world.writes == []
    assert world.handles and not any(h.is_open for h in world.handles), "a probed port was left open"
    assert r.take_notices() == []


def test_two_listed_ports_sending_nmea_are_left_for_the_operator():
    world = _World()
    world.plug("COM7", GPS_STREAM, **UBLOX)
    world.plug("COM8", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert _search(r, world, 20) is False
    # Never taken while both send. Read again at each search (v2.1.1), so the
    # one left is taken once the other is gone, and each time quietly, closed
    # after, and never written to.
    assert world.opens.count("COM7") == world.opens.count("COM8") >= 2, world.opens
    assert not any(h.is_open for h in world.handles)
    assert world.lines["COM7"] == world.lines["COM8"] == (False, False) and world.writes == []
    assert r.take_notices() == [{"kind": "ambiguous", "ports": ["COM7", "COM8"]}]


def test_two_ports_sending_nmea_are_named_to_the_operator_with_what_to_do():
    """Finding 4 of the review of v2.1.0: the only word of it was in the log,
    and the operator, told at Start that positions begin as soon as the
    receiver answers, drove with none."""
    world = _World()
    world.plug("COM10", GPS_STREAM, **PL2303)
    world.plug("COM3", GPS_STREAM, **BUILT_IN)          # a computer's own GNSS
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert _search(r, world, 30) is False
    notices = r.take_notices()
    assert notices == [{"kind": "ambiguous", "ports": ["COM3", "COM10"]}], notices
    h = _handler(_Notices(*notices))
    h._say_gps_notices()
    (said,) = [d for e, d in h.events if e == "gps_error"]
    # A warning (the UI shows it and unlocks the GPS indicator), not news.
    assert said["waiting"] is True and said["ports"] == ["COM3", "COM10"], said
    assert "recovered" not in said and "reconnected" not in said and "port" not in said
    message = said["message"]
    assert "COM3 and COM10" in message and "neither is used" in message, message
    assert "Choose the receiver's port in Settings, then PAUSE and RESUME" in message, message
    assert "unplug the other one" in message, message


def test_when_one_of_two_nmea_ports_is_unplugged_the_other_is_taken():
    """Finding 4 too: both went into `_probed`, so the one left was never read
    again while it stayed listed. Two minutes after the other was unplugged it
    had been opened no more times."""
    world = _World()
    world.plug("COM3", GPS_STREAM, **BUILT_IN)
    world.plug("COM7", GPS_STREAM, **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert _search(r, world, 20) is False
        world.unplug("COM3")
        assert _search(r, world, 10) is True
        assert any(r.update() for _ in range(2))
    assert r.port == "COM7"
    assert _kinds(r) == [("ambiguous", None, None), ("found", "COM7", "nmea")]


def test_a_port_that_stops_sending_nmea_leaves_the_other_one_taken():
    world = _World()
    world.plug("COM3", GPS_STREAM, **BUILT_IN)
    world.plug("COM7", GPS_STREAM, **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert _search(r, world, 20) is False
        world.devices["COM3"][1].clear()                 # its GNSS turned off: silent
        assert _search(r, world, 10) is True
    assert r.port == "COM7"
    assert _kinds(r)[-1] == ("found", "COM7", "nmea")


def test_a_receiver_back_in_the_next_socket_before_its_loss_is_noticed_is_found():
    """Pulled out and pushed into the next socket within the three failed reads
    that drop a port: COM7 was listed by then, and was never opened."""
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True               # it was working
        world.unplug("COM4")
        world.plug("COM7", GPS_STREAM, **UBLOX)
        _lose(r)
        assert _search(r, world, 10) is True
        assert r.update() is True
    assert r.port == "COM7"
    assert _kinds(r)[-1] == ("reconnected", "COM7", "nmea")
    assert world.lines["COM7"] == (False, False) and world.writes == []


def test_a_second_survey_with_the_old_port_in_settings_finds_the_receiver():
    """No serial number, so the identity cannot name it: the same engine process
    started again on the old setting found nothing."""
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True
        r.stop()
        world.unplug("COM4")
        world.plug("COM7", GPS_STREAM, **UBLOX)
        assert r.start("COM4")[0] is False
        assert _search(r, world, 10) is True
    assert r.port == "COM7" and _kinds(r) == [("found", "COM7", "nmea")]


def test_listed_ports_are_not_probed_for_a_receiver_known_by_its_serial_number():
    """The identity names it, so a second receiver of the same model already
    plugged in is not opened to see whether it is the one."""
    world = _World()
    world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        r.stop()
        world.unplug("COM4")
        world.plug("COM8", GPS_STREAM, serial_number="ZZ99", **PL2303)
        assert r.start("COM4")[0] is False
        assert _search(r, world, 20) is False
    assert "COM8" not in world.opens


def test_a_missing_port_is_described_without_sending_the_operator_to_scan():
    error = serial.SerialException("could not open port 'COM4': FileNotFoundError(2, 'The system cannot find "
                                   "the file specified.', None, 2)")
    assert reader_module.is_missing_port_error(error)
    assert not reader_module.is_missing_port_error(PermissionError(13, "Access is denied."))
    text = reader_module.describe_serial_error("COM4", error)
    assert text.startswith("COM4 does not exist.") and "SCAN PORTS" not in text, text


def test_two_new_ports_sending_nmea_at_once_are_left_for_the_operator():
    world = _World()
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        world.plug("COM8", GPS_STREAM, **UBLOX)
        world.plug("COM9", GPS_STREAM, **UBLOX)
        assert _search(r, world, 20) is False
    assert world.opens.count("COM8") == world.opens.count("COM9") >= 2, world.opens
    assert not any(h.is_open for h in world.handles)
    assert r.take_notices() == [{"kind": "ambiguous", "ports": ["COM8", "COM9"]}]


def test_only_whole_sentences_with_a_correct_checksum_count_as_nmea():
    assert reader_module._is_nmea(GGA) and reader_module._is_nmea(GSV)
    assert not reader_module._is_nmea(GGA[:-2] + "00")
    assert not reader_module._is_nmea(GGA[5:])           # a partial first line
    assert not reader_module._is_nmea("hello world")
    assert not reader_module._is_nmea("")


def test_a_windows_instance_id_is_not_taken_for_a_serial_number():
    info = _Info("COM5", serial_number="6&2EA6E1B4&0&1", **UBLOX)
    assert reader_module._identity_of(info)["serial_number"] is None


# ── How often it looks ─────────────────────────────────────────────────────

def test_a_missing_receiver_is_looked_for_after_one_second_then_less_often_up_to_five():
    world = _World()
    attempts = []

    def counting(port, baudrate, timeout=None):
        attempts.append(world.clock[0])
        raise serial.SerialException(f"could not open port '{port}': FileNotFoundError")

    with _Patched(world):
        reader_module.serial.Serial = counting
        r = GPSReader()
        r.start("COM4")
        attempts.clear()
        _search(r, world, 60, step=0.25)
    gaps = [round(b - a, 1) for a, b in zip(attempts, attempts[1:])]
    assert gaps[:4] == [1.0, 2.0, 4.0, 5.0], gaps
    assert max(gaps) <= reader_module.RETRY_MAX_SECONDS + 0.1, gaps
    assert 10 <= len(attempts) <= 16, len(attempts)


def test_the_wait_starts_again_after_the_receiver_is_found():
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True               # it was working
        world.unplug("COM4")
        _lose(r)
        _search(r, world, 30)                       # the wait reaches its ceiling
        world.plug("COM4", GPS_STREAM, **UBLOX)
        assert _search(r, world, 6) is True
        world.unplug("COM4")
        r.update()
        world.clock[0] += reader_module.REOPEN_SETTLE_SECONDS   # it had stayed up
        r.update()
        r.update()
        assert not r.is_connected()
        world.plug("COM4", GPS_STREAM, **UBLOX)
        # Looked for at once, not five seconds on.
        assert r.reconnect() is True


def test_a_search_stopped_halfway_leaves_no_port_open():
    world = _World()
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        world.plug("COM4", GPS_STREAM, **UBLOX)

        def stopped_while_opening(port, baudrate, timeout=None):
            handle = world.Serial(port, baudrate, timeout)
            r.stop()                                # Stop pressed meanwhile
            return handle
        reader_module.serial.Serial = stopped_while_opening
        assert r.reconnect() is False
    assert r.serial is None
    assert world.handles and not any(h.is_open for h in world.handles)


def test_a_search_from_a_stopped_run_does_not_take_the_port_of_the_next_one():
    """
    Stop and Resume within the two seconds Stop waits for the GPS thread: the old
    thread, still in its search, saw `running` true again (the new run's) and
    put the handle it found in place of the one the new run had opened.
    """
    world = _World()
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        world.plug("COM4", GPS_STREAM, **UBLOX)

        def resumed_while_opening(port, baudrate, timeout=None):
            handle = world.Serial(port, baudrate, timeout)
            reader_module.serial.Serial = world.Serial
            r.stop()                                # Stop pressed meanwhile
            assert r.start("COM4")[0] is True       # and Resume straight after
            return handle
        reader_module.serial.Serial = resumed_while_opening
        old_search = r.reconnect()
    new_handle = world.handles[-1]
    assert old_search is False
    assert r.serial is new_handle and new_handle.is_open
    assert not world.handles[0].is_open, "the old run's handle was left open"


# ── A receiver found by the search starts from what it sends next ──────────

def test_a_receiver_found_by_the_search_starts_from_what_it_sends_once_taken():
    """
    Finding 1 of the review of v2.1.0. Settings has COM9, which is not listed.
    The receiver is on COM10, with no USB serial number, beside a laptop's AMT
    port, a Bluetooth link that answers nothing and two links to a device that
    is away. It was read first and then held open, unread, while the rest were
    read: 22 s. Its backlog was then read as current, since the clock offset
    that would have dated it is learned from a survey's first fix: at 50 km/h
    the first fix read was 292 m behind the rig.
    """
    world = _World()
    world.plug("COM10", _Live(), **PL2303)
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM4", [], **BLUETOOTH)
    world.plug("COM5", [], **BLUETOOTH, **BT_AWAY)
    world.plug("COM6", [], **BLUETOOTH, **BT_AWAY)
    with _Patched(world, utc=True):
        r = GPSReader()
        assert r.start("COM9")[0] is False
        assert r.reconnect() is True
        held = world.clock[0] - world.opened_at["COM10"]
        assert r.port == "COM10" and held >= 15, (r.port, held)
        while r.update() is not True:
            pass
        fix = r.get_position()
        behind_m = (_track(world.clock[0] - CLOCK_ZERO)[1] - fix["longitude"]) * M_PER_DEG_LON
    assert behind_m < SPEED_MS + 1, f"the first fix read was {behind_m:.0f} m behind the rig"
    assert world.flushes == ["COM10"], world.flushes
    assert world.writes == [] and world.lines["COM10"] == (False, False)


# ── STOP ends a search ─────────────────────────────────────────────────────

def test_stop_ends_a_search_at_the_port_being_read():
    """
    Finding 5 of the review of v2.1.0: STOP while a silent port was read, and
    every port after it was still opened once Stop had returned (it waits two
    seconds for the GPS thread), Bluetooth links among them: 16.5 s more.
    """
    world = _World()
    world.plug("COM3", [], **BUILT_IN)
    world.plug("COM7", [], **BUILT_IN)
    world.plug("COM5", [], **BLUETOOTH, **BT_AWAY)
    world.plug("COM6", [], **BLUETOOTH, **BT_AWAY)
    with _Patched(world):
        r = GPSReader()
        r.start("COM9")
        world.attempts.clear()
        world.on_read = lambda name: r.stop()          # STOP while COM3 is read
        began = world.clock[0]
        assert r.reconnect() is False
        ran_on = world.clock[0] - began
    assert world.attempts == ["COM9", "COM3"], world.attempts
    assert ran_on < 1.0, f"the search ran on {ran_on:.1f} s after STOP"
    assert not any(h.is_open for h in world.handles)


def test_a_stopped_search_opens_no_port():
    world = _World()
    world.plug("COM7", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM9")
        r.stop()
        world.attempts.clear()
        assert r._probe("COM7") is None
        assert r.reconnect() is False
    assert world.attempts == [], world.attempts


def test_a_search_from_a_stopped_run_ends_when_the_next_run_starts():
    """STOP and RESUME while the old run's search reads a port: `running` is
    true again, the new run's, and the old search read on through the rest."""
    world = _World()
    world.plug("COM3", [], **BUILT_IN)
    world.plug("COM7", [], **BUILT_IN)
    world.plug("COM5", [], **BLUETOOTH, **BT_AWAY)
    with _Patched(world):
        r = GPSReader()
        r.start("COM9")
        resumed = []

        def stop_and_resume(name):
            if not resumed:
                resumed.append(name)
                r.stop()
                assert r.start("COM9")[0] is False     # RESUME, Settings unchanged

        world.on_read = stop_and_resume
        world.attempts.clear()
        assert r.reconnect() is False
    # The old search's COM9 and COM3, then the new run's Start: nothing more.
    assert world.attempts == ["COM9", "COM3", "COM9"], world.attempts
    assert r._probed == set(), "the old search wrote into the new run's record"
    assert not any(h.is_open for h in world.handles)


def test_a_stop_as_the_search_takes_the_receiver_leaves_no_port_open():
    """
    Finding 2 of the review of v2.1.2. The take checked once that the survey
    was running, then threw away the found port's backlog, closed the silent
    port, and only then put the handle in place. A STOP in between closed
    nothing, since the silent port was closed already, and the port taken
    stayed open after Stop: RESUME on it failed with "already open by another
    program ... most often LOCKON itself" until the dropped handle was collected.
    STOP is forced here from the found port's flush, as the review forced it.
    """
    world = _World()
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM7", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM3")[0] is True
        stopped = []

        def stop_during_the_take(name):
            if name == "COM7" and r.running:
                stopped.append(name)
                r.stop()                            # what _halt_survey does
        world.on_flush = stop_during_the_take
        _run(r, world, 30)
        world.on_flush = None
        assert stopped == ["COM7"], stopped
        assert r.running is False and not r.is_connected() and r.serial is None
        assert not any(h.is_open for h in world.handles), \
            f"open after STOP: {[h.name for h in world.handles if h.is_open]}"
        # Nor is a receiver announced that the stopped survey did not keep.
        assert [n["kind"] for n in r.take_notices()] == ["silent"]
        assert r.start("COM7")[0] is True           # RESUME, on the port found


def test_a_stop_sent_while_the_search_takes_the_receiver_waits_and_then_closes_it():
    """
    The same window, with STOP sent from another thread, as the IPC thread
    sends it, while the take closes the silent port. stop() and the take run
    one at a time (`_port_lock`): STOP waits until the receiver's port is in
    place, then closes it.
    """
    world = _World()
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM7", GPS_STREAM, **UBLOX)
    stoppers, held_off = [], []
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM3")[0] is True

        def stop_from_the_ipc_thread(name):
            if name == "COM3" and r.running and not stoppers:
                stopper = threading.Thread(target=r.stop, daemon=True)
                stoppers.append(stopper)
                stopper.start()
                stopper.join(0.5)
                held_off.append(stopper.is_alive())
        world.on_close = stop_from_the_ipc_thread
        _run(r, world, 15)
        world.on_close = None
        assert stoppers, "the silent port was never closed for the receiver's"
        stoppers[0].join(5)
        assert not stoppers[0].is_alive(), "STOP never returned"
    assert held_off == [True], "STOP ran in the middle of the take"
    assert r.running is False and not r.is_connected()
    assert not any(h.is_open for h in world.handles), \
        f"open after STOP: {[h.name for h in world.handles if h.is_open]}"


def test_a_failing_receivers_third_read_during_stop_does_not_fail_stop():
    """
    Finding 5 of the review of v2.1.3. STOP checked that the port was open,
    then closed it; the GPS thread drops a port whose third read in a row has
    failed (an unplugged receiver), and took no lock to do it. A drop between
    STOP's check and its close left STOP closing None: "Command 'stop_scan'
    failed: 'NoneType' object has no attribute 'close'", raised before the GPS
    thread was joined and before the app heard that the survey had stopped.
    The third read is let fail here from the port's own `is_open`, read by
    STOP, as the review forced it.
    """
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM4")[0] is True
        assert r.update() is True
        world.unplug("COM4")
        for _ in range(reader_module.READ_FAILURES_BEFORE_DROP - 1):
            assert r.update() is None
        assert r.is_connected(), "dropped before its third failed read"

        port = r.serial
        reading, go, stopping, errors = threading.Event(), threading.Event(), [], []

        class _Racing(type(port)):
            @property
            def is_open(self):
                value = self.__dict__["_open"]
                if stopping and threading.current_thread() is stopping[0] and value:
                    stopping.clear()
                    go.set()                    # the third read fails now ...
                    gps.join(0.5)               # ... and drops the port, unless held off
                return value

            @is_open.setter
            def is_open(self, value):
                self.__dict__["_open"] = value

        port.__dict__["_open"] = port.__dict__.pop("is_open")
        port.__class__ = _Racing

        def third_read(name):
            reading.set()
            go.wait(5)

        def gps_thread():
            try:
                r.update()
            except Exception as e:  # noqa: BLE001
                errors.append(f"GPS thread: {type(e).__name__}: {e}")

        world.on_read = third_read
        gps = threading.Thread(target=gps_thread, daemon=True)
        gps.start()
        assert reading.wait(5), "the GPS thread never read"
        stopping.append(threading.current_thread())
        try:
            r.stop()                            # what _halt_survey does
        except Exception as e:  # noqa: BLE001
            errors.append(f"STOP: {type(e).__name__}: {e}")
        go.set()
        gps.join(5)
        world.on_read = None
        assert not gps.is_alive(), "the GPS thread never finished"
        assert errors == [], errors
        assert r.running is False and r.serial is None
        assert not any(h.is_open for h in world.handles), \
            f"open after STOP: {[h.name for h in world.handles if h.is_open]}"
        world.plug("COM4", GPS_STREAM, **UBLOX)
        assert r.start("COM4")[0] is True       # RESUME
        r.stop()


def test_a_stop_while_a_failing_port_is_dropped_waits_and_finds_nothing_left():
    """
    The other order: the GPS thread is closing the port whose third read in a
    row failed when STOP comes from the IPC thread. Nothing kept the two apart,
    so both closed the one handle at once. The drop closes and clears the port
    under `_port_lock` now, as STOP does: STOP waits the moment the close
    lasts, then finds no port, and the port is closed once.
    """
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)
    stoppers, held_off, closes, errors = [], [], [], []
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM4")[0] is True
        assert r.update() is True
        world.unplug("COM4")

        def stop():
            try:
                r.stop()
            except Exception as e:  # noqa: BLE001
                errors.append(f"{type(e).__name__}: {e}")

        def stop_from_the_ipc_thread(name):
            closes.append(name)
            if not stoppers:
                stopper = threading.Thread(target=stop, daemon=True)
                stoppers.append(stopper)
                stopper.start()
                stopper.join(0.5)
                held_off.append(stopper.is_alive())
        world.on_close = stop_from_the_ipc_thread
        for _ in range(reader_module.READ_FAILURES_BEFORE_DROP):
            assert r.update() is None
        world.on_close = None
        assert stoppers, "the failing port was never closed"
        stoppers[0].join(5)
        assert not stoppers[0].is_alive(), "STOP never returned"
    assert errors == [], errors
    assert held_off == [True], "STOP closed the port while the drop was closing it"
    assert closes == ["COM4"], f"the port was closed {len(closes)} times"
    assert r.running is False and r.serial is None
    assert not any(h.is_open for h in world.handles)


def test_a_stop_between_two_reads_of_the_port_raises_nothing():
    """
    `is_connected()` read the port twice (`serial is not None and
    serial.is_open`), and `update()` read it once more for the line. STOP on
    the IPC thread, or the GPS thread dropping a failing port, can set it to
    None between two reads: the hardware test, which asks from a thread of its
    own whether the survey holds the port, could fail with "'NoneType' object
    has no attribute 'is_open'". Each reads the port once now. STOP is forced
    here right after one read.
    """
    world = _World()
    world.plug("COM4", GPS_STREAM, **UBLOX)

    class _Reader(GPSReader):
        stop_after_read = False

        @property
        def serial(self):
            handle = self.__dict__.get("_serial")
            if self.stop_after_read:
                self.stop_after_read = False
                self.stop()                     # as from the IPC thread, just after this read
            return handle

        @serial.setter
        def serial(self, value):
            self.__dict__["_serial"] = value

    with _Patched(world):
        r = _Reader()
        assert r.start("COM4")[0] is True and r.is_connected()
        r.stop_after_read = True
        assert r.is_connected() is False
        assert r.start("COM4")[0] is True
        r.stop_after_read = True
        assert r.update() is None
    assert r.running is False and r.serial is None
    assert not any(h.is_open for h in world.handles)


# ── A port that opens and sends no NMEA ────────────────────────────────────

def test_a_configured_port_that_sends_no_nmea_is_looked_past():
    """
    Idea 1 of the review of v2.1.0. Settings has COM3, the default, which here
    is the laptop's own AMT serial-over-LAN port: it opens and sends nothing.
    The receiver is on COM7. The survey ran its whole length with no
    positions, and nothing said why.
    """
    world = _World()
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM7", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM3")[0] is True
        _run(r, world, reader_module.SILENT_PORT_SECONDS - 1)
        assert r.port == "COM3" and "COM7" not in world.attempts, "looked elsewhere before its time"
        _run(r, world, 3)
        assert r.port == "COM7" and r.is_connected()
        assert any(r.update() for _ in range(2))
    notices = r.take_notices()
    assert [(n["kind"], n["port"]) for n in notices] == [("silent", "COM3"), ("found", "COM7")], notices
    assert notices[1]["silent_port"] == "COM3" and notices[1]["how"] == "nmea", notices
    assert not any(h.is_open for h in world.handles if h.name == "COM3"), "the silent port was left open"
    assert world.lines["COM7"] == (False, False) and world.writes == []
    assert r.configured_port == "COM3"


def test_a_silent_port_stays_in_use_when_no_other_port_sends_nmea():
    world = _World()
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM5", [], **ARDUINO)                                       # silent
    world.plug("COM6", ["READY", "temp=21.5", "$not,nmea*00"], **ARDUINO)   # talks, not NMEA
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM3")[0] is True
        _run(r, world, 120)
        assert r.port == "COM3" and r.is_connected()
    # Each read once, quietly, never written to; the operator told once.
    assert world.opens.count("COM5") == 1 and world.opens.count("COM6") == 1, world.opens
    assert world.lines["COM5"] == world.lines["COM6"] == (False, False) and world.writes == []
    assert _kinds(r) == [("silent", "COM3", None)]
    # Read on from what it sends after the search, not from what it held meanwhile.
    assert "COM3" in world.flushes, world.flushes


def test_a_port_that_sends_nmea_is_not_looked_past_even_with_no_fix_yet():
    world = _World()
    world.plug("COM3", [GSV], **UBLOX)                  # the receiver, still acquiring
    world.plug("COM7", GPS_STREAM, **PL2303)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM3")[0] is True
        _run(r, world, 60)
    assert r.port == "COM3" and "COM7" not in world.attempts, world.attempts
    assert r.take_notices() == []


def test_the_silent_ports_own_usb_identity_does_not_end_the_search():
    """Settings names an Arduino's port. Its USB identity, serial number and
    all, was taken as the receiver's when it opened, and a serial number ends
    the search before any port is read for NMEA."""
    world = _World()
    world.plug("COM5", [], serial_number="ARD0042", **ARDUINO)
    world.plug("COM7", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM5")[0] is True
        _run(r, world, 15)
    assert r.port == "COM7", r.port
    assert r.identity["device"] == "COM7"


def test_two_receivers_past_a_silent_port_are_named_and_it_stays_open():
    world = _World()
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM7", GPS_STREAM, **UBLOX)
    world.plug("COM8", GPS_STREAM, **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM3")
        _run(r, world, 30)
        assert r.port == "COM3" and r.is_connected()
    assert [(n["kind"], n.get("ports")) for n in r.take_notices()] == [
        ("silent", None), ("ambiguous", ["COM7", "COM8"])]


def test_a_port_said_to_send_nothing_that_starts_to_is_kept_and_said():
    """A receiver slower than ten seconds to start: it is the receiver after
    all, the search past it ends, and the operator hears that it sends now."""
    world = _World()
    world.plug("COM3", [], **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM3")
        _run(r, world, 12)
        world.devices["COM3"][1].extend(GPS_STREAM)       # it starts to send
        _run(r, world, 3)
        world.plug("COM8", GPS_STREAM, **PL2303)          # no longer looked for
        _run(r, world, 10)
    assert r.port == "COM3" and "COM8" not in world.attempts
    assert r.identity["device"] == "COM3" and r.identity["vid"] == UBLOX["vid"], r.identity
    notices = r.take_notices()
    assert [(n["kind"], n["port"]) for n in notices] == [("silent", "COM3"), ("found", "COM3")], notices
    h = _handler(_Notices(*notices))
    h._say_gps_notices()
    said = [d for e, d in h.events if e == "gps_error"]
    assert said[1]["message"] == ("GPS data (NMEA) is arriving on COM3 now: it is the receiver's port "
                                  "after all, and the other ports are no longer searched."), said
    assert said[1]["port"] == said[1]["previous_port"] == "COM3"      # Settings stays as it is


def _late_receiver_world(configured):
    """Settings has COM5. Beside it: a laptop's AMT port, two Bluetooth links
    whose devices are away (8 s each to fail), and a WWAN modem whose GNSS port
    sends NMEA from the start."""
    world = _World()
    world.plug("COM5", configured, **UBLOX)
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM20", [], **BLUETOOTH, **BT_AWAY)
    world.plug("COM21", [], **BLUETOOTH, **BT_AWAY)
    world.plug("COM4", _Live(), **WWAN_GNSS)
    return world


def test_a_receiver_that_starts_late_on_the_configured_port_keeps_it_past_another_nmea_port():
    """
    Finding 1 of the review of v2.1.2. The receiver is on COM5, the port in
    Settings, and sends its first sentence 12 s after the port opens. At 10 s
    the search past the silent port began, and COM5 was not read while it ran
    (about 20 s here). It saw one port sending NMEA, the modem's, took it and
    closed COM5: the feed said COM5 "sent no GPS data", and COM4 became the GPS
    port in Settings. What COM5 received meanwhile is read before the take now,
    without waiting; it holds NMEA, so COM5 is kept and Settings stays as it is.
    """
    world = _late_receiver_world(_Live(starts_at=12))
    with _Patched(world, utc=True):
        r = GPSReader()
        assert r.start("COM5")[0] is True
        _run(r, world, 60)
        assert r.port == "COM5" and r.is_connected()
        assert any(r.update() for _ in range(3)), "no fix read from COM5"
    assert "COM4" in world.opens, "the search never found the modem's port"
    assert not any(h.is_open for h in world.handles if h.name == "COM4"), "the port found was left open"
    notices = r.take_notices()
    assert [(n["kind"], n["port"]) for n in notices] == [("silent", "COM5"), ("found", "COM5")], notices
    assert notices[1]["previous_port"] == notices[1]["silent_port"] == "COM5", notices
    assert r.configured_port == "COM5" and r.identity["device"] == "COM5", r.identity
    assert world.writes == []
    h = _handler(_Notices(*notices))
    h._say_gps_notices()
    said = [d for e, d in h.events if e == "gps_error"]
    assert said[1]["message"].startswith("GPS data (NMEA) is arriving on COM5 now: it is the receiver's "
                                         "port after all"), said
    assert said[1]["port"] == said[1]["previous_port"] == "COM5"      # Settings stays as it is


def test_with_the_configured_port_still_silent_the_search_takes_the_nmea_port_it_found():
    world = _late_receiver_world([])
    with _Patched(world, utc=True):
        r = GPSReader()
        assert r.start("COM5")[0] is True
        _run(r, world, 60)
        assert r.port == "COM4" and r.is_connected()
        assert any(r.update() for _ in range(3)), "no fix read from COM4"
    notices = r.take_notices()
    assert [(n["kind"], n["port"]) for n in notices] == [("silent", "COM5"), ("found", "COM4")], notices
    assert notices[1]["silent_port"] == "COM5" and notices[1]["how"] == "nmea", notices
    assert not any(h.is_open for h in world.handles if h.name == "COM5"), "the silent port was left open"


def test_the_waiting_input_is_read_without_waiting_and_needs_a_whole_checksummed_sentence():
    class Waiting:
        def __init__(self, data, fails=False):
            self.data, self.fails, self.asked = data, fails, []

        @property
        def in_waiting(self):
            if self.fails:
                raise serial.SerialException("ClearCommError failed")
            return len(self.data)

        def read(self, size=1):
            self.asked.append((size, len(self.data)))
            out, self.data = self.data[:size], self.data[size:]
            return out

    holds = reader_module._holds_nmea
    cut = GGA[7:]                       # the end of a sentence sent before the buffer starts
    port = Waiting(f"{cut}\r\n{GSV}\r\n".encode("ascii"))
    waiting = len(port.data)
    assert holds(port) is True
    assert port.asked == [(waiting, waiting)], port.asked         # what was waiting, and no more
    for data in (f"{cut}\r\n{GGA[:20]}".encode("ascii"),                  # no whole sentence
                 (GGA[:-2] + "00\r\n").encode("ascii"),                   # a wrong checksum
                 b"\x00\xffU\xaa garbage\r\n" * 50):
        assert holds(Waiting(data)) is False, data
    empty = Waiting(b"")
    assert holds(empty) is False and empty.asked == [], "read with nothing waiting: it would wait"
    assert holds(Waiting(b"", fails=True)) is False and holds(None) is False
    flood = Waiting(b"x" * (2 * reader_module.WAITING_INPUT_MAX_BYTES))
    assert holds(flood) is False
    assert flood.asked == [(reader_module.WAITING_INPUT_MAX_BYTES, 2 * reader_module.WAITING_INPUT_MAX_BYTES)]


# ── Likely receivers first ─────────────────────────────────────────────────

def test_likely_receivers_are_read_first_and_bluetooth_links_last():
    """Idea 2 of the review of v2.1.0: USB receivers and the USB-serial chips
    most receivers use first, Bluetooth links last. They were read in name
    order, COM10 before COM3."""
    world = _World()
    world.plug("COM1", [], **BUILT_IN)
    world.plug("COM4", [], **BLUETOOTH)
    world.plug("COM9", [], **ARDUINO)
    world.plug("COM12", [], **FTDI)
    world.plug("COM10", [], **PL2303)
    world.plug("COM2", [], **CP2102)
    world.plug("COM11", [], **UBLOX)
    with _Patched(world):
        r = GPSReader()
        r.start("COM20")
        world.attempts.clear()
        assert r.reconnect() is False
    assert world.attempts == ["COM20", "COM2", "COM10", "COM11", "COM12", "COM9", "COM1", "COM4"], \
        world.attempts


def test_a_likely_receiver_answering_first_does_not_end_the_search():
    """Every candidate is still read, so a second port sending NMEA, here a
    Bluetooth receiver read last, is seen, and neither is taken."""
    world = _World()
    world.plug("COM11", GPS_STREAM, **UBLOX)
    world.plug("COM4", GPS_STREAM, **BLUETOOTH)
    with _Patched(world):
        r = GPSReader()
        r.start("COM20")
        assert r.reconnect() is False
    assert r.take_notices() == [{"kind": "ambiguous", "ports": ["COM4", "COM11"]}]


# ── The GPS loop: what is said, and the jump check across a gap ────────────

def _handler(reader):
    from ipc.gps_track import GpsTrackMixin

    class _H(GpsTrackMixin):
        scanning = True
        simulating = False
        _max_speed_ms = 200 / 3.6

        def __init__(self):
            self.gps = reader
            self.events = []
            self._gps_state_lock = threading.Lock()
            self._reset_gps_baseline()

        def emit(self, e, d=None):
            self.events.append((e, d))

        def _run_live(self, run):
            return self.scanning

        @staticmethod
        def _run_wait(stop, s):
            stop.wait(s)

    return _H()


class _Notices:
    """A reader that only reports notices."""

    def __init__(self, *notices):
        self.notices = list(notices)

    def take_notices(self):
        out, self.notices = self.notices, []
        return out


def test_a_lost_receiver_is_a_warning_and_a_found_one_is_news():
    h = _handler(_Notices(
        {"kind": "lost", "port": "COM4"},
        {"kind": "reconnected", "port": "COM7", "previous_port": "COM4", "how": "identity"},
    ))
    h._say_gps_notices()
    lost, back = [d for e, d in h.events if e == "gps_error"]
    # The UI unlocks the GPS indicator for a plain warning ...
    assert lost["waiting"] is True and lost["port"] == "COM4" and "COM4" in lost["message"]
    # What the search does: its own port, then every other one (each listed
    # port once, any new one as it appears).
    assert "Looking for it on COM4 and on every other serial port" in lost["message"], lost["message"]
    assert "recovered" not in lost and "stale" not in lost
    # ... and shows `recovered` as news without touching it.
    assert back["recovered"] is True and back["reconnected"] is True
    assert back["port"] == "COM7" and back["previous_port"] == "COM4"
    assert "COM7" in back["message"] and "COM4" in back["message"]


def test_a_reconnect_after_a_gap_starts_the_jump_check_again():
    """Woken 5 km away, with the monotonic clock having counted no sleep."""
    h = _handler(_Notices({"kind": "reconnected", "port": "COM4", "previous_port": "COM4"}))
    assert h._validate_gps(13.7563, 100.5018, 1.0, fix_id="before") == (13.7563, 100.5018)
    time.sleep(0.15)
    h._say_gps_notices()
    far = (13.8013, 100.5018)                       # 5 km north, 0.15 s on
    assert h._validate_gps(*far, 1.0, fix_id="after") == far
    jumps = [d for e, d in h.events if e == "gps_error" and "implied_speed_kmh" in d]
    assert jumps == [], jumps
    # Still one judgement per fix after the reset.
    assert h._validate_gps(*far, 1.0, fix_id="after") == far
    assert h._last_valid_lat == far[0]


def test_without_a_reconnect_the_same_fix_is_still_rejected_as_a_jump():
    h = _handler(_Notices())
    h._validate_gps(13.7563, 100.5018, 1.0, fix_id="before")
    time.sleep(0.15)
    h._say_gps_notices()
    assert h._validate_gps(13.8013, 100.5018, 1.0, fix_id="after") == (None, None)


def test_the_gps_loop_resumes_the_track_on_the_new_port():
    world = _World()
    world.plug("COM4", GPS_STREAM, serial_number="AB12CD", **PL2303)
    with _Patched(world):
        r = GPSReader()
        r.start("COM4")
        assert r.update() is True
        world.clock[0] += reader_module.REOPEN_SETTLE_SECONDS     # it had stayed up
        world.unplug("COM4")
        world.plug("COM7", GPS_STREAM, serial_number="AB12CD", **PL2303)
        h = _handler(r)
        stop = threading.Event()
        t = threading.Thread(target=h._gps_loop_inner, args=(None, stop), daemon=True)
        t.start()
        deadline = time.time() + 3
        while time.time() < deadline and not any(e == "gps_update" for e, _ in h.events):
            time.sleep(0.05)
        h.scanning = False
        stop.set()
        t.join(3)
    assert not t.is_alive()
    said = [d for e, d in h.events if e == "gps_error"]
    assert [d.get("waiting") for d in said][:1] == [True], said
    assert any(d.get("reconnected") and d["port"] == "COM7" for d in said), said
    assert any(e == "gps_update" for e, _ in h.events), h.events


def test_the_gps_loop_says_a_silent_port_and_moves_the_track_to_the_receiver():
    world = _World()
    world.plug("COM3", [], **AMT_SOL)
    world.plug("COM7", GPS_STREAM, **UBLOX)
    with _Patched(world):
        r = GPSReader()
        assert r.start("COM3")[0] is True
        h = _handler(r)
        emit = h.emit

        def emit_and_stop(event, data=None):
            emit(event, data)
            if event == "gps_update":
                h.scanning = False

        def wait(stop, seconds):                        # the fake clock, not a sleep
            world.clock[0] += seconds

        h.emit, h._run_wait = emit_and_stop, wait
        t = threading.Thread(target=h._gps_loop_inner, args=(None, None), daemon=True)
        t.start()
        t.join(10)
        h.scanning = False
        t.join(3)
    assert not t.is_alive()
    said = [d for e, d in h.events if e == "gps_error"]
    assert said[0]["silent"] is True and said[0]["waiting"] is True and said[0]["port"] == "COM3", said
    assert said[0]["message"].startswith("COM3 is open but has sent no GPS data (NMEA) in 10 seconds"), said
    # News that names the new port, which the UI makes the GPS port in Settings.
    assert said[1]["reconnected"] is True and said[1]["port"] == "COM7", said
    assert said[1]["message"].startswith("GPS receiver found on COM7; COM3 sent no GPS data."), said
    assert any(e == "gps_update" for e, _ in h.events), h.events


class _MonotonicClock:
    """Stands in for `time` in `ipc.gps_track`: the jump check's clock, set by the test."""

    def __init__(self):
        self.t = 5000.0

    def monotonic(self):
        return self.t

    def time(self):
        return 1.8e9 + self.t


def test_fixes_read_together_move_the_jump_check_reference():
    """
    Finding 1 of the review of v2.1.0, the jump check's half: 23 s of backlog
    read in one instant, then live fixes a second apart, at 50 km/h. Fixes
    judged under 0.1 s apart were accepted unchecked and the reference left on
    the burst's oldest, so 7 live fixes were refused as jumps, under a message
    blaming a moved rig or a simulated survey.
    """
    from ipc import gps_track
    clock = _MonotonicClock()
    saved = gps_track.time
    gps_track.time = clock
    try:
        h = _handler(_Notices())
        for i in range(23):
            fix = _track(i - 22)
            assert h._validate_gps(*fix, 0.9, fix_id=f"held{i}") == fix, i
        for k in range(1, 10):
            clock.t += 1.0
            fix = _track(k)
            assert h._validate_gps(*fix, 0.9, fix_id=f"live{k}") == fix, f"live fix {k} was refused"
    finally:
        gps_track.time = saved
    assert [d for e, d in h.events if e == "gps_error"] == [], h.events


def test_a_jump_read_together_with_a_good_fix_is_still_refused():
    """Judged as a second apart rather than waved through: 5 km in one
    instant is refused, and the reference stays on the good fix."""
    from ipc import gps_track
    clock = _MonotonicClock()
    saved = gps_track.time
    gps_track.time = clock
    try:
        h = _handler(_Notices())
        here = _track(0)
        assert h._validate_gps(*here, 0.9, fix_id="a") == here
        far = (here[0] + 0.045, here[1])                # 5 km north, in the same instant
        assert h._validate_gps(*far, 0.9, fix_id="b") == (None, None)
        clock.t += 1.0
        assert h._validate_gps(*_track(1), 0.9, fix_id="c") == _track(1)
    finally:
        gps_track.time = saved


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
