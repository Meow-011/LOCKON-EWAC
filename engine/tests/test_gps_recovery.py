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

v2.0.19: and on the ports already listed, once each, when the configured port
was not listed at Start or the receiver was lost. A receiver that Windows had
moved from COM4 to COM7 before the survey started was never opened, because
COM7 was "already plugged in", and the whole survey had no positions. Those
ports are opened with DTR and RTS low and are only read.

Every test here runs against a fake port listing and fake ports on a fake
clock: no serial port is opened.
"""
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


class _Info:
    """What `serial.tools.list_ports.comports()` lists for one port."""

    def __init__(self, device, vid=None, pid=None, serial_number=None, description="USB Serial"):
        self.device = device
        self.vid, self.pid = vid, pid
        self.serial_number = serial_number
        self.description = f"{description} ({device})"
        self.hwid = f"USB VID:PID={vid or 0:04X}:{pid or 0:04X} SER={serial_number or ''}"


class _World:
    """The machine's serial ports: what is listed, what each one sends."""

    def __init__(self):
        self.clock = [1000.0]
        self.devices = {}      # name -> (_Info, lines it sends)
        self.held = set()      # listed, but open in another program
        self.opens = []        # every successful open, by name
        self.lines = {}        # name -> (DTR, RTS) as it was last opened
        self.writes = []       # anything written to any port: there must be none
        self.handles = []      # every port handed out

    def plug(self, device, lines, **info):
        self.devices[device.upper()] = (_Info(device, **info), list(lines))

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

    def open(self):
        name = str(self.port).upper()
        if name not in self.world.devices:
            raise serial.SerialException(f"could not open port '{self.port}': FileNotFoundError")
        if name in self.world.held:
            raise serial.SerialException(
                f"could not open port '{self.port}': PermissionError(13, 'Access is denied.', None, 5)")
        self.world.opens.append(name)
        self.world.lines[name] = (self.dtr, self.rts)
        self.world.handles.append(self)
        self.name, self.device, self.is_open = name, self.world.devices[name], True

    def write(self, data):
        self.world.writes.append((self.name, data))
        return len(data)

    def readline(self):
        self.world.clock[0] += 0.2
        if self.world.devices.get(self.name) is not self.device:
            raise serial.SerialException("ClearCommError failed")
        lines = self.device[1]
        if not lines:
            return b""
        line = lines[self.i % len(lines)]
        self.i += 1
        return (line + "\r\n").encode("ascii")

    def close(self):
        self.is_open = False


class _Patched:
    """Point the reader at a `_World` for the length of a `with` block."""

    def __init__(self, world):
        self.world = world

    def __enter__(self):
        self.saved = (reader_module.serial.Serial, reader_module._now, reader_module._list_ports)
        reader_module.serial.Serial = self.world.Serial
        reader_module._now = lambda: self.world.clock[0]
        reader_module._list_ports = self.world.listed
        return self.world

    def __exit__(self, *exc):
        reader_module.serial.Serial, reader_module._now, reader_module._list_ports = self.saved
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
    return [(n["kind"], n["port"], n.get("how")) for n in r.take_notices()]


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
    assert world.opens.count("COM7") == 1 and world.opens.count("COM8") == 1, world.opens
    assert not any(h.is_open for h in world.handles)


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
    assert world.opens.count("COM8") == 1 and world.opens.count("COM9") == 1, world.opens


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
