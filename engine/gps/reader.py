"""LOCKON EWAC — GPS Reader Module (PySerial / NMEA)

Reads NMEA 0183 sentences from a USB GPS Receiver.
"""
import logging
import re
import threading
import time
import serial
import serial.tools.list_ports
import pynmea2
from datetime import datetime

logger = logging.getLogger("ewac.gps")

#: How old a fix may be and still be used to place a sighting, in seconds.
#:
#: A consumer-grade receiver emits GGA and RMC roughly once a second, so
#: anything past a few seconds means the stream has stopped — the device was
#: unplugged, lost power, or the port died. `is_connected()` cannot see any of
#: that: it checks that the serial handle is open, which stays true after the
#: hardware goes away.
#:
#: Eight seconds is chosen to be past any plausible hiccup (a slow fix under
#: cover, a momentary buffer stall) while being far short of the distance a
#: moving vehicle covers. At 50 km/h eight seconds is about 110 m, which is the
#: most a coordinate can be wrong by before this refuses it — and refusing is
#: the right trade, because the alternative was stamping every access point for
#: the rest of the drive with the spot where the receiver died.
STALE_FIX_SECONDS = 8.0

#: Consecutive failed reads after which the port is taken as gone and closed.
#: After a USB or Bluetooth receiver is unplugged, pyserial's handle stays open
#: and every readline() raises; one failure can be a glitch, a run of them is
#: the device no longer being there.
READ_FAILURES_BEFORE_DROP = 3

#: A port dropped within this many seconds of being opened has not come back:
#: it opens, and every read fails. Without a wait the loop reopened it about
#: three times a second, logging each time. Each such drop doubles the wait
#: before the next reopen, from REOPEN_BACKOFF_FIRST_SECONDS up to
#: REOPEN_BACKOFF_MAX_SECONDS; a port that stays up longer than this starts over.
REOPEN_SETTLE_SECONDS = 10.0
REOPEN_BACKOFF_FIRST_SECONDS = 2.0
REOPEN_BACKOFF_MAX_SECONDS = 30.0

#: A receiver that is not there -- not plugged in yet when the survey started,
#: or unplugged and not back -- is looked for again after RETRY_FIRST_SECONDS,
#: the wait doubling to RETRY_MAX_SECONDS. A port that never opened used to be
#: given up on at Start, and a dropped one was only ever retried under its old
#: COM name, so a receiver plugged in late, or back into a different USB socket
#: (where Windows gives it a different number), produced no positions until
#: Stop and Start.
RETRY_FIRST_SECONDS = 1.0
RETRY_MAX_SECONDS = 5.0

#: A port the reader cannot name as the receiver by its USB serial number is
#: taken as the GPS only if it sends this many checksummed NMEA sentences within
#: this many seconds. A receiver sends several a second, fix or no fix; an
#: Arduino, a modem or a serial console does not.
NMEA_PROBE_SECONDS = 3.0
NMEA_PROBE_SENTENCES = 2
#: Lines read from a probed port at most, whatever the clock says, so a device
#: streaming something else at speed cannot hold the probe.
NMEA_PROBE_MAX_LINES = 50

#: How long the port a survey opened may go without one checksummed NMEA
#: sentence before the receiver is looked for on the other ports
#: (`GPSReader.search_if_silent`). A receiver sends several sentences a second
#: from power-up, fix or no fix, so a port that has sent none in ten seconds is
#: not the receiver's, or not at this baud rate. COM3, the default in Settings,
#: is often a laptop's own serial-over-LAN (Intel AMT) or modem port: it opens,
#: sends nothing, and a survey on it had no positions and nothing to say why.
SILENT_PORT_SECONDS = 10.0

#: The most of a port's waiting input read to see whether it holds NMEA
#: (`_holds_nmea`): more than a search's worth. A receiver at 9600 baud sends
#: under 1,000 bytes a second, and a search past a silent port takes about
#: 30 s with an AMT port and two Bluetooth links away.
WAITING_INPUT_MAX_BYTES = 64 * 1024

#: USB vendors whose ports the search reads first: u-blox, whose receivers are
#: USB devices of their own, and Prolific, FTDI and Silicon Labs, the USB-serial
#: chips most other receivers are built on. See `_probe_order`.
LIKELY_RECEIVER_VIDS = (0x1546, 0x067B, 0x0403, 0x10C4)

#: How far behind the receiver's own clock a fix may be and still be current,
#: in seconds.
#:
#: A receiver stamps every GGA and RMC with the UTC time of the epoch it
#: measured, and sends it within a second of that. Windows keeps receiving while
#: the engine is not reading -- the computer asleep with the lid shut, the
#: process frozen -- and hands the whole backlog over on the next read: on one
#: survey a fix twenty minutes old came out of the buffer three seconds after
#: wake, was recorded as current 529 m from where the laptop was, and the
#: readings of that moment were placed there. Its own time said so; nothing
#: read it.
#:
#: The comparison is against the system clock, corrected by the offset learned
#: from the fixes themselves (`_fix_is_current`), so a PC clock that is minutes
#: out is not a reason to refuse every fix. A fresh fix lands about a second
#: behind the freshest one seen (output delay and the serial transfer of a busy
#: second); five seconds is that with room for a slow second or two, and is
#: shorter than STALE_FIX_SECONDS, so a fix is never kept here that the age
#: check would refuse anyway. At 50 km/h it is about 70 m.
STALE_NMEA_SECONDS = 5.0

#: A run of fixes that stay this consistently behind the learned offset, for at
#: least NMEA_RELEARN_SECONDS of system time, is the system clock having been
#: stepped (Windows syncs it, often on wake), not a backlog: a backlog is read in
#: one burst and its times climb a second per epoch while the system clock
#: barely moves. The offset is learned again from that run.
NMEA_RELEARN_SPREAD_SECONDS = 2.0
NMEA_RELEARN_SECONDS = 5.0

#: A read, or the time between two reads, longer than this means the thread was
#: not running: `readline()` gives up after one second and the GPS loop waits at
#: most half a second between reads. Whatever is in the input buffer then was
#: received while nobody was reading, so it is thrown away rather than parsed.
READ_GAP_FLUSH_SECONDS = 5.0

_DAY_SECONDS = 86400.0


def _now() -> float:
    """The clock the reopen backoff is measured on."""
    return time.monotonic()


def _utc_now() -> float:
    """The system's UTC time, Unix seconds. A function so tests can set it."""
    return time.time()


def _seconds_of_day(stamp):
    """A sentence's UTC time of day in seconds, or None when it carries none.

    The time of day only, never RMC's date: receivers with the GPS week-number
    rollover fault report a date 1024 weeks out while the time is right, and a
    backlog is minutes old, not days.
    """
    if stamp is None:
        return None
    try:
        return (stamp.hour * 3600 + stamp.minute * 60 + stamp.second
                + getattr(stamp, "microsecond", 0) / 1e6)
    except (AttributeError, TypeError):
        return None


def _gap(earlier, later) -> float:
    """Seconds between two `(wall, monotonic)` readings, by whichever clock saw
    more. The monotonic clock need not count time the computer slept; the wall
    clock can be stepped forward, which costs one needless flush at most."""
    return max(later[0] - earlier[0], later[1] - earlier[1])


def _wrap_day(seconds: float) -> float:
    """A difference of two times of day, folded into [-12 h, +12 h): 23:59:58
    against 00:00:01 the next day is 3 s, not 23 h 59 min."""
    return (seconds + _DAY_SECONDS / 2) % _DAY_SECONDS - _DAY_SECONDS / 2


def _list_ports() -> list:
    """The serial ports Windows lists now, or [] when they cannot be listed."""
    try:
        return list(serial.tools.list_ports.comports())
    except Exception as e:
        logger.debug("Serial ports could not be listed: %s", e)
        return []


def _com_number(device) -> int:
    """The number a port's name ends in, so COM3 comes before COM10."""
    match = re.search(r"(\d+)$", str(device))
    return int(match.group(1)) if match else 1 << 30


def _probe_order(info):
    """Where a listed port comes in the search for the receiver.

    Likely receivers first (`LIKELY_RECEIVER_VIDS`), then other USB devices,
    then ports with no USB identity (the computer's own serial port, Intel AMT
    serial-over-LAN), and Bluetooth links last, which Windows takes seconds to
    open, or to give up on when their device is away; each group in COM-number
    order. They were read in name order, COM10 before COM3.

    Every candidate is still read, whatever the order, so that two ports
    sending NMEA are seen as two (`_refind`): the order does not make the
    search shorter. Ending it at the first likely receiver would, and would
    also take a USB receiver beside a computer's own GNSS, which the search
    leaves to the operator.
    """
    vid = getattr(info, "vid", None)
    if vid in LIKELY_RECEIVER_VIDS:
        group = 0
    elif vid is not None:
        group = 1
    elif str(getattr(info, "hwid", "") or "").upper().startswith("BTHENUM"):
        group = 3
    else:
        group = 2
    return group, _com_number(info.device), str(info.device).upper()


def _close(handle):
    """Close a port, whatever state it is in."""
    try:
        handle.close()
    except Exception:
        pass


def _serial_number(info):
    """The USB serial number a port reports, or None.

    A device with no serial number of its own is given a Windows instance ID
    (`6&2ea6e1b4&0&1`) that changes with the USB socket; pyserial 3.5 already
    filters those out, and this does too rather than depend on it.
    """
    value = str(getattr(info, "serial_number", None) or "").strip()
    return value if value and "&" not in value else None


def _identity_of(info) -> dict:
    """What a listed port says about the device behind it."""
    return {
        "device": info.device,
        "vid": getattr(info, "vid", None),
        "pid": getattr(info, "pid", None),
        "serial_number": _serial_number(info),
        "hwid": getattr(info, "hwid", None),
        "description": getattr(info, "description", None),
    }


def _is_receiver(identity, info) -> bool:
    """True when `info` is the receiver `identity` was taken from: the same USB
    vendor, product and serial number. Never true without a serial number --
    two receivers of one model share the rest."""
    if not identity or not identity.get("serial_number"):
        return False
    return (_serial_number(info) == identity["serial_number"]
            and getattr(info, "vid", None) == identity.get("vid")
            and getattr(info, "pid", None) == identity.get("pid"))


def _is_other_device(identity, info) -> bool:
    """True when the device listed at a port is visibly not the receiver."""
    if not identity or info is None:
        return False
    if identity.get("vid") is not None and (
            (getattr(info, "vid", None), getattr(info, "pid", None))
            != (identity.get("vid"), identity.get("pid"))):
        return True
    theirs, ours = _serial_number(info), identity.get("serial_number")
    return bool(ours and theirs and ours != theirs)


def _open_quietly(device, baudrate, timeout):
    """`device` opened without raising DTR or RTS.

    pyserial raises both lines as it opens a port, and many boards take DTR
    going up as a reset: an Arduino restarts its sketch. A port that was already
    plugged in when the survey started belongs to whatever the operator has on
    it, so when it is opened only to see whether the receiver is there, it is
    constructed unopened, both lines are set low, and only then is it opened.
    Nothing is ever written to it.
    """
    handle = serial.Serial(baudrate=baudrate, timeout=timeout)   # no port: not opened yet
    handle.port = device
    handle.dtr = False
    handle.rts = False
    handle.open()
    return handle


def is_missing_port_error(error) -> bool:
    """True when opening a port failed because Windows does not list it."""
    lowered = str(error).lower()
    return "could not be found" in lowered or "filenotfounderror" in lowered or "no such file" in lowered


def _is_nmea(line: str) -> bool:
    """A whole NMEA 0183 sentence whose checksum is right."""
    if len(line) < 10 or line[0] != "$" or line[-3] != "*":
        return False
    body = line[1:-3]
    if not body[:5].isalnum() or "," not in body:
        return False
    try:
        want = int(line[-2:], 16)
    except ValueError:
        return False
    got = 0
    for ch in body:
        got ^= ord(ch)
    return got == want


def _holds_nmea(handle) -> bool:
    """Whether what `handle` has received and nobody has read holds a whole
    checksummed NMEA sentence.

    Read without waiting: only the bytes already waiting (`in_waiting`), at
    most WAITING_INPUT_MAX_BYTES, so it returns at once whatever the port's
    timeout. What is read is gone from the port, as the flush that follows a
    search would have thrown it away: it was sent while nobody read it.
    """
    if handle is None:
        return False
    try:
        waiting = int(getattr(handle, "in_waiting", 0) or 0)
        if waiting <= 0:
            return False
        raw = handle.read(min(waiting, WAITING_INPUT_MAX_BYTES))
    except Exception as e:
        logger.debug("GPS input waiting on a port could not be read: %s", e)
        return False
    text = raw.decode("ascii", errors="ignore")
    return any(_is_nmea(line.strip()) for line in text.splitlines())


def describe_serial_error(port: str, error: Exception) -> str:
    """Turn a serial exception into something an operator can act on.

    `PermissionError(13, 'Access is denied.')` on a COM port is the common one
    and the least informative: on Windows a serial port is exclusive, so it
    almost always means the port is already open — very often by this very
    application, because a scan is running and already holds the GPS.
    """
    text = str(error)
    lowered = text.lower()

    if "permission" in lowered or "access is denied" in lowered:
        return (
            f"{port} is already open by another program. A serial port can only be held by one "
            f"process at a time. Most often this is LOCKON itself: stop the active scan before "
            f"running a hardware test. Otherwise close any GPS or serial terminal application "
            f"(u-center, PuTTY, Arduino IDE) and retry."
        )
    if is_missing_port_error(error):
        # What to do about it depends on the caller: a survey looks for the
        # receiver by itself (`GPSReader.start`), the hardware test says to
        # scan the ports again.
        return (
            f"{port} does not exist. The receiver may have been unplugged, or Windows may have "
            f"given it a different COM number."
        )
    if "semaphore" in lowered or "timeout" in lowered:
        return f"{port} did not respond in time. Check the cable and that the receiver has power."
    return f"{port} could not be opened: {text}"


#: Talker IDs a position sentence may carry. Only GP (GPS) and GN (combined)
#: were read, so a receiver that labels its solution by constellation --
#: BeiDou ($GB, or $BD on older firmware), Galileo ($GA), GLONASS ($GL),
#: NavIC ($GI), QZSS ($GQ) -- sent fix after fix and looked as if it had none.
_TALKERS = ("GP", "GN", "GL", "GA", "GB", "BD", "GI", "GQ")

#: GGA quality values that are a measured position: GPS, DGPS, PPS, RTK fixed
#: and RTK float. 6 is dead reckoning (an estimate made with no satellites), 7
#: is a position typed in by hand and 8 is the receiver's simulator; none of
#: them is where the rig was, so none is placed as though it were.
_MEASURED_FIX_QUALITIES = (1, 2, 3, 4, 5)

#: RMC mode indicators (NMEA 2.3 and later) that are a measured position: the
#: same solutions as the GGA qualities above -- A autonomous, D differential,
#: P precise, R RTK fixed, F RTK float. E is dead reckoning, M manual input, S
#: the simulator and N no fix. A u-blox receiver reports dead reckoning as RMC
#: status A with mode E, so the status alone let through the estimates GGA
#: was already refusing. A receiver older than NMEA 2.3 sends no mode, and then
#: the status is all there is to go on.
_MEASURED_RMC_MODES = ("A", "D", "P", "R", "F")

#: How far apart, by the receiver's own clock, the GGA that measured the
#: quality and an RMC position may be for that quality to stay beside it. A
#: u-blox sends RMC before GGA in each epoch, so at one fix a second an RMC's
#: quality is the previous epoch's GGA, one second older. It was 1.5 s, one
#: epoch, and that was too tight: a receiver set to send GGA every few epochs,
#: or a Bluetooth link that drops a sentence now and then, left most RMC
#: positions with no HDOP, and no HDOP switches the HDOP gate off. Five seconds
#: keeps the quality across a GGA every five epochs at 1 Hz (or a few lost in a
#: row), and still clears it within five seconds of GGA no longer being accepted
#: (no fix, dead reckoning) while RMC carries on -- after that its last HDOP
#: would be describing positions it was not measured with.
QUALITY_MAX_AGE_SECONDS = 5.0


def _sentence_type(line):
    """'GGA' or 'RMC' for a position sentence from any known talker, else None."""
    if len(line) < 6 or line[0] != "$" or line[1:3] not in _TALKERS:
        return None
    kind = line[3:6]
    return kind if kind in ("GGA", "RMC") else None


def _has_position(msg) -> bool:
    """Whether a parsed GGA or RMC has a latitude and longitude, each with its
    hemisphere. pynmea2 reads a missing E/W as east and a missing longitude as
    0.0, so a sentence cut short after its latitude was a position on the
    prime meridian."""
    return (bool(getattr(msg, "lat", None)) and bool(getattr(msg, "lon", None))
            and getattr(msg, "lat_dir", None) in ("N", "S")
            and getattr(msg, "lon_dir", None) in ("E", "W"))


class GPSReader:
    """Reads GPS coordinates from a COM Port.
    
    Supports dynamic port configuration via UI.
    """

    #: Held by `start()`, `stop()`, a search taking the port it found
    #: (`_settle`) and the GPS thread dropping a port whose reads keep failing
    #: (`_read_failed`). `serial` is set only under it, so a stopped survey
    #: never ends up holding a port, and a thread without it reads `serial`
    #: once. Nothing that holds it takes it again, and the flush of a port a
    #: search found, which can block, is done before it is taken (`_settle`).
    #: Each reader makes its own in `__init__`; this one is for a reader made
    #: without it.
    _port_lock = threading.Lock()

    def __init__(self):
        self._port_lock = threading.Lock()
        self.port = None
        self.baudrate = 9600
        self.running = False
        self.serial = None
        self.last_fix = None
        self.satellites = 0
        # Why the port could not be opened, if it could not. Previously the
        # exception was swallowed and `serial` was simply left as None, so a GPS
        # that failed to connect looked exactly like a GPS that had no fix yet —
        # the operator drove for an hour and got no track and no explanation.
        self.last_error = None
        # The receiver as Windows lists it (USB VID/PID, serial number, hwid,
        # description), taken each time its port opens. Kept across surveys in
        # this process, so a receiver that has moved to another COM number is
        # still recognised the next time a survey cannot open the old one.
        # Dropped when the port it was taken from turns out to send no NMEA.
        self.identity = None
        # The port the survey was started with; `port` follows the receiver.
        self.configured_port = None
        # Changes the GPS loop announces: the receiver lost, found or back, a
        # port that sends no NMEA, ports that all do.
        self._notices = []
        # Names listed when the survey started or the receiver was lost. A port
        # that appears after that is probed for NMEA as it appears. One that was
        # already listed is probed only when the configured port was not listed
        # at Start, the receiver was lost, or the port open sends no NMEA
        # (`_look_at_listed`): once each, quietly (`_open_quietly`). Ports
        # probed that sent no NMEA are in `_probed`; ports that do, while more
        # than one does, are read again at each search.
        self._known_ports = None
        self._probed = set()
        self._look_at_listed = False
        # Whether the port open now has sent a checksummed NMEA sentence, and
        # whether the operator has been told it has not (`search_if_silent`).
        # Nothing is open yet, so there is nothing to look past.
        self._heard_nmea = True
        self._silence_said = False
        # The ports last named to the operator as all sending NMEA (`_refind`).
        self._ambiguous_said = frozenset()

    @staticmethod
    def get_available_ports() -> list[dict]:
        """Returns a list of available serial ports with descriptions."""
        try:
            ports = serial.tools.list_ports.comports()
            return [{"device": p.device, "description": p.description} for p in ports]
        except Exception:
            return []

    def start(self, port: str = "COM3", baudrate: int = 9600):
        """Open the serial port. Returns (ok, message).

        The message is written for the operator, not for a log: "access denied"
        from the OS means almost nothing, while "another program is holding the
        port" tells them what to do about it.

        Under `_port_lock`, so the search of a survey stopped just before cannot
        take a port while this one starts (`_settle`).
        """
        with self._port_lock:
            return self._start(port, baudrate)

    def _start(self, port, baudrate):
        """`start()`, with `_port_lock` held."""
        self.port = port
        self.configured_port = port
        self.baudrate = baudrate
        self.running = True
        # Which survey this is. Stop waits two seconds for the GPS thread, and a
        # search for the receiver can take longer: after Stop and a quick
        # Resume the old thread finishes its search with `running` true again,
        # and `reconnect()` checks this to keep it off the new run's port.
        self._generation = getattr(self, "_generation", 0) + 1
        self.last_error = None
        self._lost = False
        self._ever_opened = False
        self._loss_announced = False
        self._read_since_open = False
        self._notices = []
        self._probed = set()
        self._look_at_listed = False
        self._heard_nmea = False
        self._silence_said = False
        self._ambiguous_said = frozenset()
        self._retry_wait = 0.0
        self._known_ports = {p.device.upper() for p in _list_ports()}
        self._read_failures = 0
        # A new survey has no fix yet. The previous survey's last fix was kept,
        # so when this port failed to open the GPS loop found that fix stale and
        # reported "No GPS fix for 900s, the receiver has stopped sending" for a
        # receiver that had never been opened.
        self.last_fix = None
        self._fix_clock = None
        self._quality_sod = None
        # The receiver's clock against this one is learned again each survey.
        self._clock_offset = None
        self._behind = []
        self._stale_dropped = 0
        self._stale_oldest = 0.0
        self._last_read_end = None
        self._reopen_wait = 0.0
        self._next_reopen_at = 0.0
        self._opened_at = None

        try:
            self.serial = serial.Serial(self.port, self.baudrate, timeout=1)
            self._opened_at = _now()
            self._ever_opened = True
            self._remember(port)
            return True, f"Opened {port} at {baudrate} baud."
        except Exception as e:
            # Not given up on: `reconnect()` goes on looking for the receiver,
            # by its identity if a survey in this process has opened it before,
            # under this name, and on any port that appears and talks NMEA.
            # When this name is not listed at all, the receiver may already be
            # plugged in under another one (Windows numbers a USB receiver by
            # socket), so the ports listed now are looked at too, once each.
            # The setting used to be retried alone, and a receiver moved from
            # COM4 to COM7 gave a whole survey no positions.
            self.serial = None
            self._look_at_listed = str(port).upper() not in self._known_ports
            self.last_error = describe_serial_error(port, e)
            return False, f"{self.last_error} {self._search_sentence()}"

    def _search_sentence(self) -> str:
        """What the search does next, for the message that the port did not open."""
        if getattr(self, "_look_at_listed", False):
            where = "on every serial port"
        else:
            where = f"on {self.port} and on any port connected from now on"
        return (f"Looking for the receiver {where}: positions start as soon as it answers, "
                "and the port it answers on becomes the GPS port in Settings.")

    def _remember(self, device):
        """Take the identity of the receiver just opened on `device`."""
        for info in _list_ports():
            if str(info.device).upper() == str(device).upper():
                self.identity = _identity_of(info)
                return
        # Not listed (a virtual port): nothing to know it by elsewhere.
        self.identity = None

    def take_notices(self) -> list[dict]:
        """The changes since the last call, oldest first, for the GPS loop to say.

        Each is a dict with `kind`: "lost" (the port was dropped), "found" (a
        receiver that had not opened this survey now has) or "reconnected", and
        `port`, plus `previous_port` and `how` ("identity", "same_port",
        "nmea") for the last two; a receiver found past a port that sent no
        NMEA also has `silent_port` (the same as `port` when that port starts
        to send after all, read from it or found waiting on it before a search
        takes another port: `_settle`). "silent" is that port (`port`, `seconds`),
        said once, when the search past it starts (`search_if_silent`), and
        "ambiguous" names the `ports` that all send NMEA, of which none is
        taken (`_refind`).
        """
        notices, self._notices = getattr(self, "_notices", []), []
        return notices

    def stop(self):
        """Close the connection.

        Under `_port_lock`, which a search also holds while it takes the port
        it found (`_settle`). A STOP sent then (from the IPC thread) waits the
        moment the take lasts and closes the port taken; one sent before it is
        seen by the take, which closes its handle instead. The take checked the
        survey once, before throwing away the found port's backlog and closing
        the silent port, and assigned the handle afterwards: a STOP in between
        found the silent port already closed, or no port at all, and the port
        taken stayed open after Stop, so RESUME could not open it.

        The handle is taken out of `serial`, then closed. STOP looked at
        `serial` twice, whether it was open and then to close it, and the GPS
        thread dropping a port whose third read in a row had failed set it to
        None in between, without the lock: STOP failed with "'NoneType' object
        has no attribute 'close'" before the app heard the survey had stopped.
        The drop takes the lock now too (`_read_failed`).
        """
        with self._port_lock:
            self.running = False
            handle, self.serial = self.serial, None
            if handle is not None:
                _close(handle)

    def is_connected(self) -> bool:
        # `serial` read once: STOP, or a port dropped on the GPS thread, can set
        # it to None between two reads, and the hardware test asks this from a
        # thread of its own.
        handle = self.serial
        return handle is not None and handle.is_open

    def _read_failed(self, error):
        """Count a failed read; past a few in a row, close the port as gone.

        Closing it makes `is_connected()` false, which the GPS loop sees and
        answers with `reconnect()` every couple of seconds.
        """
        self._read_failures = getattr(self, "_read_failures", 0) + 1
        # Not describe_serial_error: its "permission" case means "held by another
        # program" when opening, while a read on an unplugged receiver raises a
        # PermissionError too.
        self.last_error = (
            f"{self.port or 'The GPS port'} stopped answering reads. The receiver may have been "
            f"unplugged or lost power. ({error})"
        )
        logger.debug("GPS read failed (%d in a row): %s", self._read_failures, error)
        if self._read_failures < READ_FAILURES_BEFORE_DROP:
            return
        now = _now()
        opened_at = getattr(self, "_opened_at", None)
        previous_wait = getattr(self, "_reopen_wait", 0.0)
        if opened_at is not None and now - opened_at < REOPEN_SETTLE_SECONDS:
            # Opened and failing again straight away: wait longer before the next
            # reopen. Logged once per step, so a port stuck this way goes quiet
            # once the wait reaches its ceiling.
            wait = min(REOPEN_BACKOFF_MAX_SECONDS, max(REOPEN_BACKOFF_FIRST_SECONDS, previous_wait * 2))
            if wait != previous_wait:
                logger.warning("GPS port %s failed again %.0fs after it was opened; closing it and "
                               "waiting %.0fs before reopening: %s",
                               self.port, now - opened_at, wait, error)
        else:
            wait = 0.0
            logger.warning("GPS port %s stopped answering reads; closing it: %s", self.port, error)
        if getattr(self, "_read_since_open", False):
            # Announced once per loss, for a port that had been working. One that
            # opens and fails again without ever reading is not announced each
            # time round, nor its reopening.
            self._loss_announced = True
            self._notices = getattr(self, "_notices", [])
            self._notices.append({"kind": "lost", "port": self.port})
        self._read_since_open = False
        self._reopen_wait = wait
        self._next_reopen_at = now + wait
        self._retry_wait = 0.0
        # Out of `serial` and closed under the lock STOP closes it under (see
        # stop()): done without it, a drop could land between STOP's two looks
        # at the port, and the two could close the one handle at once. The port
        # listing below stays outside, so STOP does not wait for it.
        with self._port_lock:
            handle, self.serial = self.serial, None
            if handle is not None:
                _close(handle)
        self._lost = True
        # What is plugged in as the receiver goes: a port that appears after
        # this is a candidate for it, and so, once, is one listed now. A
        # receiver pulled out and pushed into the next socket can be listed
        # under its new name before its old port has failed three reads, and
        # was then never opened.
        self._known_ports = {p.device.upper() for p in _list_ports()}
        self._look_at_listed = True

    def reconnect(self) -> bool:
        """Find the receiver again while the survey runs and it is not open.

        For a port dropped because its reads kept failing, and for one that
        never opened at Start (a receiver plugged in afterwards). Looked for in
        this order:

          1. by identity: the port listing the USB VID, PID and serial number
             it had when it last opened, under whatever COM name it has now;
          2. by name: the port it was last open on, unless the listing shows a
             different device there;
          3. only when the identity cannot name it (no serial number, or never
             opened): a port that appeared since the survey started or the
             receiver was lost, of the same VID/PID if that is known, that
             sends checksummed NMEA within NMEA_PROBE_SECONDS -- and only if
             exactly one does. When the configured port was not listed at
             Start, or the receiver was lost, the ports listed then are
             candidates too, each probed once, quietly (`_open_quietly`): DTR
             and RTS low, read and never written. Likely receivers are read
             first (`_probe_order`).

        Nothing is tried before the wait has run out: after a port that failed
        again straight after opening (`_read_failed`), or after a search that
        found nothing (RETRY_FIRST_SECONDS doubling to RETRY_MAX_SECONDS). True
        when the receiver is open again; `take_notices()` then says where.
        """
        if not self.running or not self.port or self.is_connected():
            return False
        if _now() < getattr(self, "_next_reopen_at", 0.0):
            return False
        previous = self.port
        generation = getattr(self, "_generation", 0)
        found = self._refind(generation)
        return self._settle(found, generation, previous)

    def search_if_silent(self) -> bool:
        """Look for the receiver on the other ports while the open one sends no NMEA.

        A port can open and not be the receiver's: COM3, the default in
        Settings, is often a laptop's own serial-over-LAN (Intel AMT) or modem
        port, and a survey on it ran its whole length with no positions and
        nothing said. Once the port has been open SILENT_PORT_SECONDS without
        one checksummed NMEA sentence, the operator is told, and the receiver
        is looked for the way `reconnect()` looks for a missing one: by its USB
        identity, then on each port listed, once and quietly, and on any port
        connected later, as it appears; taken only when exactly one sends NMEA.
        The silent port stays open and is read between searches, in case the
        receiver is on it after all (still starting, or at another baud rate);
        a search that finds nothing waits as `reconnect()`'s does, 1 s doubling
        to 5 s. It is not read while a search runs, so before a port found is
        taken, what it received meanwhile is looked at (`_settle`): if that
        holds NMEA, it is kept and the port found is closed.

        True when a search ran, whatever it found: the GPS loop then says the
        notices, and `port` is where the reader is now.
        """
        if not self.running or not self.is_connected() or getattr(self, "_heard_nmea", True):
            return False
        now = _now()
        opened_at = getattr(self, "_opened_at", None)
        if opened_at is None or now - opened_at < SILENT_PORT_SECONDS:
            return False
        if now < getattr(self, "_next_reopen_at", 0.0):
            return False
        silent = self.port
        if not getattr(self, "_silence_said", False):
            self._silence_said = True
            self._notices = getattr(self, "_notices", [])
            self._notices.append({"kind": "silent", "port": silent, "seconds": SILENT_PORT_SECONDS})
            logger.warning("GPS: %s has sent no NMEA in %.0fs; looking for the receiver on the other "
                           "serial ports: NMEA read, nothing written", silent, now - opened_at)
            # Every port listed is a candidate now, once each, as after a loss.
            self._look_at_listed = True
            # Taken when this port opened (`_remember`), and it has not shown
            # itself to be the receiver. Kept, its serial number would end the
            # search before any port is read for NMEA, and its model would
            # narrow the search to its own.
            identity = getattr(self, "identity", None)
            if identity and str(identity.get("device", "")).upper() == str(silent).upper():
                self.identity = None
        generation = getattr(self, "_generation", 0)
        found = self._refind(generation, skip=silent)
        if not self._settle(found, generation, silent, silent_port=silent) and self._search_wanted(generation):
            # Read on, from what it sends after this: it was not read while
            # the search ran.
            flush = getattr(self.serial, "reset_input_buffer", None)
            if flush is not None:
                try:
                    flush()
                except Exception as e:
                    logger.debug("GPS input buffer on %s could not be flushed: %s", silent, e)
            self._last_read_end = None
        return True

    def _search_wanted(self, generation) -> bool:
        """Whether the survey a search was started for is still running: not
        stopped, and not stopped and started again (`_generation`)."""
        return bool(self.running) and getattr(self, "_generation", 0) == generation

    def _settle(self, found, generation, previous, silent_port=None) -> bool:
        """Take what a search found, or wait before the next one. True when taken.

        `silent_port`: the search was `search_if_silent`'s, and that port, still
        open, is closed when a receiver is taken in its place -- unless it has
        started to send NMEA while the search ran. Then it is kept, and the
        port found is closed: the port in Settings is the operator's choice,
        and the search was only for its silence. Until v2.1.3 the port found
        was taken: a receiver on the port in Settings that first sent 12 s
        after it opened lost to another port sending NMEA, a WWAN modem's GNSS
        for one, the feed said the port in Settings "sent no GPS data", and
        Settings was moved to the other port. The rule that a port is taken
        only when no other sends NMEA did not count the port being looked past.

        The take is under `_port_lock`, and the survey is checked again there:
        see `stop()`.
        """
        if not self._search_wanted(generation):
            # Stopped, or stopped and started again, while the search ran: this
            # call is the old survey's, what it found, or did not, is not the
            # new one's, and nothing would close a handle kept now.
            if found is not None:
                _close(found[0])
            return False
        if found is None:
            wait = getattr(self, "_retry_wait", 0.0)
            self._retry_wait = min(RETRY_MAX_SECONDS, max(RETRY_FIRST_SECONDS, wait * 2))
            self._next_reopen_at = _now() + self._retry_wait
            return False
        handle, device, how = found
        # What the port holds was sent before it was taken. A receiver found
        # by its NMEA was kept open and unread while every other candidate was
        # read, 23 s on a laptop with an AMT port and Bluetooth links, and that
        # backlog was then read as current: the clock offset that judges a fix's age
        # (`_fix_is_current`) is learned from the first fix a survey reads, so
        # nothing refused it, and at 50 km/h the first fixes were up to 292 m
        # behind the rig. Thrown away here, so the first fix read is one the
        # receiver sent after this. Outside the lock: a flush can block, and
        # STOP must not wait for it.
        flush = getattr(handle, "reset_input_buffer", None)
        if flush is not None:
            try:
                flush()
            except Exception as e:
                logger.debug("GPS input buffer on %s could not be flushed: %s", device, e)
        with self._port_lock:
            if not self._search_wanted(generation):
                _close(handle)
                return False
            if silent_port is not None and _holds_nmea(self.serial):
                _close(handle)
                self._sends_after_all()
                logger.info("GPS: %s sent NMEA while the other ports were searched; kept, and %s, "
                            "found by the search, is closed", self.port, device)
                return False
            if silent_port is not None and self.serial is not None:
                _close(self.serial)
            self._take(handle, device, how, previous, silent_port)
            return True

    def _sends_after_all(self):
        """The port said to send no NMEA has sent some: the receiver is on it
        after all (it was still starting). Said, the search past it ends, and
        its identity, set aside for the search, is taken again."""
        self._heard_nmea = True
        self._notices = getattr(self, "_notices", [])
        self._notices.append({"kind": "found", "port": self.port, "previous_port": self.port,
                              "how": "same_port", "silent_port": self.port})
        self._remember(self.port)

    def _take(self, handle, device, how, previous, silent_port=None):
        """Make `handle`, open on `device`, the receiver's port, and say so.
        The caller holds `_port_lock` and has thrown away what the port held."""
        self.serial = handle
        self.port = device
        self._opened_at = _now()
        self._last_read_end = None
        self._read_failures = 0
        self._read_since_open = False
        self._retry_wait = 0.0
        # The NMEA search took it for the NMEA it sent; a port taken any other
        # way has yet to send some (`search_if_silent`).
        self._heard_nmea = how == "nmea"
        self._silence_said = False
        self._ambiguous_said = frozenset()
        self.last_error = None
        self._remember(device)
        if silent_port is not None or not getattr(self, "_ever_opened", True):
            kind = "found"
        elif getattr(self, "_loss_announced", False):
            kind = "reconnected"
        else:
            kind = None
        self._ever_opened = True
        self._lost = False
        self._loss_announced = False
        if kind:
            notice = {"kind": kind, "port": device, "previous_port": previous, "how": how}
            if silent_port is not None:
                notice["silent_port"] = silent_port
            self._notices = getattr(self, "_notices", [])
            self._notices.append(notice)
        # Said the first time. While the port keeps failing again straight away,
        # the drop's own line says each step of the wait.
        if silent_port is not None:
            logger.info("GPS receiver found on %s by its NMEA; %s, which sent none, is closed",
                        device, silent_port)
        elif getattr(self, "_reopen_wait", 0.0) and device == previous:
            logger.debug("GPS port %s reopened", device)
        elif device == previous:
            logger.info("GPS port %s reopened", device)
        else:
            logger.info("GPS receiver found on %s (was %s, matched by %s)", device, previous, how)

    def _open(self, device, timeout=1, probing=False, quietly=False):
        """A handle on `device`, or None when it will not open.

        A port opened only to see whether it is the receiver does not set
        `last_error`: why some other device would not open is not why the GPS
        is missing. `quietly` opens it with DTR and RTS low (`_open_quietly`).
        """
        try:
            if quietly:
                return _open_quietly(device, self.baudrate, timeout)
            return serial.Serial(device, self.baudrate, timeout=timeout)
        except Exception as e:
            if not probing:
                self.last_error = describe_serial_error(device, e)
            return None

    def _refind(self, generation=None, skip=None):
        """`(handle, device, how)` for the receiver, or None. See `reconnect()`.

        `skip` is a port not to open: the one open now that sends no NMEA
        (`search_if_silent`). The search ends where it is when the survey it
        was started for is stopped (`_search_wanted`): Stop waits two seconds
        for the GPS thread, and the candidates after the one being read were
        still opened after Stop had returned, a Bluetooth link among them.
        """
        if generation is None:
            generation = getattr(self, "_generation", 0)
        listed = _list_ports()
        by_name = {str(p.device).upper(): p for p in listed}
        identity = getattr(self, "identity", None)
        tried = {str(skip).upper()} if skip else set()

        # 1. The receiver itself, wherever it is listed now.
        for info in listed:
            if _is_receiver(identity, info) and str(info.device).upper() not in tried:
                if not self._search_wanted(generation):
                    return None
                tried.add(str(info.device).upper())
                handle = self._open(info.device)
                if handle is not None:
                    return handle, info.device, "identity"

        # 2. The name it had, unless that is visibly someone else's port now.
        name = self.port
        if name.upper() not in tried and not _is_other_device(identity, by_name.get(name.upper())):
            if not self._search_wanted(generation):
                return None
            tried.add(name.upper())
            handle = self._open(name)
            if handle is not None:
                return handle, name, "same_port"

        # 3. A port that talks NMEA -- never when a serial number names the
        # receiver, which step 1 would have found.
        if identity and identity.get("serial_number"):
            return None
        known = getattr(self, "_known_ports", None)
        if known is None:
            return None             # no record of what was there before
        current = set(by_name)
        # A port that went away and came back is new again; so is one probed
        # before, which may be a different device now.
        self._known_ports = known & current
        self._probed = getattr(self, "_probed", set()) & current
        fresh = current - self._known_ports - self._probed - tried
        # Listed already when the survey started without its port, or when the
        # receiver was lost: looked at once each, since `_probed` keeps them.
        already = (self._known_ports - self._probed - tried
                   if getattr(self, "_look_at_listed", False) else set())
        candidates = sorted(fresh | already, key=lambda n: _probe_order(by_name[n]))
        if identity and identity.get("vid") is not None:
            candidates = [n for n in candidates
                          if (by_name[n].vid, by_name[n].pid) == (identity["vid"], identity["pid"])]
        if any(n in already for n in candidates):
            logger.info("Looking for the GPS receiver on %s, already listed: NMEA read, nothing written",
                        ", ".join(n for n in candidates if n in already))
        hits = []
        for n in candidates:
            if not self._search_wanted(generation):
                break
            handle = self._probe(by_name[n].device, quietly=n in already, generation=generation)
            if handle is not None:
                hits.append((handle, by_name[n].device))
            elif self._search_wanted(generation):
                self._probed.add(n)
        if not self._search_wanted(generation):
            for handle, _ in hits:
                _close(handle)
            return None
        if len(hits) == 1:
            return hits[0][0], hits[0][1], "nmea"
        for handle, _ in hits:
            _close(handle)
        if not hits:
            self._ambiguous_said = frozenset()
            return None
        # Two or more ports send NMEA: two receivers, or a receiver and a
        # computer's own GNSS. No telling which is the one meant, so none is
        # taken. That was said in the log only, and the ports went into
        # `_probed`, so neither was read again while both stayed listed: with
        # one unplugged, the other was still never taken. They are read again
        # at every search now, so the one left is taken once the other is gone
        # or quiet, and the operator is told which they are, once for these.
        ports = sorted((d for _, d in hits), key=lambda d: (_com_number(d), str(d).upper()))
        said = frozenset(str(d).upper() for d in ports)
        if said != getattr(self, "_ambiguous_said", frozenset()):
            self._ambiguous_said = said
            self._notices = getattr(self, "_notices", [])
            self._notices.append({"kind": "ambiguous", "ports": ports})
            logger.warning("GPS: NMEA is arriving on %s; not choosing between them, so none is used "
                           "until the receiver's port is chosen in Settings or the others are unplugged",
                           ", ".join(ports))
        return None

    def _probe(self, device, quietly=False, generation=None):
        """An open handle on `device` if it sends NMEA, else None (and closed).

        Only ever read. `quietly` is for a port that was already plugged in:
        opened with DTR and RTS low (`_open_quietly`). Not opened at all once
        the survey the search was started for is stopped (`_search_wanted`).
        """
        if generation is None:
            generation = getattr(self, "_generation", 0)
        if not self._search_wanted(generation):
            return None
        handle = self._open(device, timeout=0.5, probing=True, quietly=quietly)
        if handle is None:
            return None
        deadline = _now() + NMEA_PROBE_SECONDS
        good = 0
        try:
            for _ in range(NMEA_PROBE_MAX_LINES):
                if not self._search_wanted(generation) or _now() >= deadline:
                    break
                raw = handle.readline()
                if _is_nmea(raw.decode("ascii", errors="ignore").strip()):
                    good += 1
                    if good >= NMEA_PROBE_SENTENCES:
                        handle.timeout = 1
                        return handle
        except Exception as e:
            logger.debug("GPS probe of %s failed: %s", device, e)
        logger.debug("%s did not send NMEA; not taken as the GPS", device)
        try:
            handle.close()
        except Exception:
            pass
        return None

    def update(self):
        """Read a line from the serial port and parse NMEA.
        This should be called periodically in a background thread.

        True when the line was a usable fix, False when a line was read but
        held no fix (GSV, GSA, VTG, a no-fix GGA, a garbled line), and None
        when there was nothing to read -- including a read that failed. The
        caller pauses only on None: a multi-constellation receiver sends a
        dozen sentences a second with no fix in them, and pausing after each
        one left the reader seconds behind the port. A failed read used to
        come back as False with the parse errors, so an unplugged receiver,
        whose handle stays open and whose every read raises, had the loop
        calling readline() flat out at 100% of a core.
        """
        # `serial` read once, as in is_connected(): STOP can take it out at any
        # moment.
        handle = self.serial
        if handle is None or not handle.is_open or not self.running:
            return None

        # Not running for a while (asleep, frozen): what the port holds now was
        # received while nobody read it. Thrown away before it can be parsed.
        started = (time.time(), time.monotonic())
        last_end = getattr(self, "_last_read_end", None)
        if last_end is not None and _gap(last_end, started) > READ_GAP_FLUSH_SECONDS:
            self._flush_input(_gap(last_end, started))
        try:
            raw = handle.readline()
        except Exception as e:
            self._last_read_end = None
            self._read_failed(e)
            return None
        ended = (time.time(), time.monotonic())
        self._last_read_end = ended
        self._read_failures = 0
        if raw:
            self._read_since_open = True
        if _gap(started, ended) > READ_GAP_FLUSH_SECONDS:
            # The read itself spanned the gap: the line it returned is from
            # before it, and so is the rest of the buffer.
            self._flush_input(_gap(started, ended))
            return None

        try:
            line = raw.decode('ascii', errors='ignore').strip()
            if not line:
                return None
            # Only a whole sentence whose checksum is right. pynmea2 takes the
            # `*hh` as optional, and readline() hands back whatever arrived
            # before its one-second timeout, so a line cut short mid-sentence
            # was parsed as if it were complete. A receiver always sends the
            # checksum; a line without one is a fragment.
            if not _is_nmea(line):
                return False
            if not getattr(self, "_heard_nmea", True):
                self._heard_nmea = True
                if getattr(self, "_silence_said", False):
                    # Said to send nothing, and the receiver after all.
                    self._sends_after_all()
                    logger.info("GPS: NMEA is arriving on %s now", self.port)

            sentence = _sentence_type(line)
            if sentence == 'GGA':
                msg = pynmea2.parse(line)
                # GGA carries its own verdict on whether it is usable, and this
                # never read it. `gps_qual` is 0 when the receiver has no fix. A
                # receiver in that state still emits GGA and still fills in a
                # latitude -- the last one it believed, or a partial solution --
                # and `latitude != 0.0` is true for all of it. So a cold start
                # was plotted as a position, and the operator saw the vehicle
                # sitting somewhere it had never been before the first real fix.
                # A fix the receiver does not stand behind is not a position.
                qual = int(getattr(msg, 'gps_qual', 0) or 0)
                if qual in _MEASURED_FIX_QUALITIES and _has_position(msg) and msg.latitude != 0.0:
                    if not self._fix_is_current(msg):
                        return False
                    self.satellites = int(getattr(msg, 'num_sats', 0) or 0)
                    # HDOP = Horizontal Dilution of Precision (lower = better)
                    # <1 Ideal, 1-2 Excellent, 2-5 Good, 5-10 Moderate, >10 Poor
                    hdop = float(getattr(msg, 'horizontal_dil', 0) or 0)
                    if not self.last_fix:
                        self.last_fix = {}
                    self.last_fix.update({
                        "latitude": msg.latitude,
                        "longitude": msg.longitude,
                        "altitude": float(msg.altitude) if getattr(msg, 'altitude', None) else 0.0,
                        "satellites": self.satellites,
                        "hdop": hdop,
                        "fix_quality": qual,
                        # When the quality above was measured, so a consumer can
                        # tell whether it describes the position it is sitting
                        # next to. GGA and RMC both update this one dict, and only
                        # GGA carries quality -- so without this an HDOP read
                        # seconds ago travelled alongside a position from a later
                        # RMC as though it had been measured with it.
                        "quality_at": time.time(),
                        "position_from": "GGA",
                        "timestamp": datetime.now().isoformat()
                    })
                    # The epoch it was measured in, by the receiver's clock, for
                    # the RMC branch to tell whether it still describes a position.
                    self._quality_sod = _seconds_of_day(getattr(msg, "timestamp", None))
                    self._note_fix_clock()
                    return True
            elif sentence == 'RMC':
                msg = pynmea2.parse(line)
                # RMC says the same thing in one character, and it was ignored
                # too. `status` is 'A' for active and 'V' for void. A void
                # sentence is the receiver stating that what it contains is not
                # to be trusted, and it was being read as position, speed and
                # heading like any other -- which is also where a heading comes
                # from on a vehicle that has not moved.
                status = str(getattr(msg, 'status', '') or '').upper()
                # And the mode indicator, where the receiver sends one: status A
                # with mode E is dead reckoning (see _MEASURED_RMC_MODES).
                mode = str(getattr(msg, 'mode_indicator', '') or '').upper()
                measured = not mode or mode in _MEASURED_RMC_MODES
                if status == 'A' and measured and _has_position(msg) and msg.latitude != 0.0:
                    if not self._fix_is_current(msg):
                        return False
                    if not self.last_fix:
                        self.last_fix = {}
                    # RMC carries no HDOP, no satellite count and no fix quality.
                    #
                    # Those three keys are written only by the GGA branch above,
                    # and both branches `update()` the same dict, so an RMC-only
                    # receiver never set `hdop` at all. `handler.py` read it as
                    # `fix.get('hdop', 0)`, and 0 means "not reported, accept" --
                    # so the `hdop > 5.0` quality gate could never fire. A gate
                    # reading "ideal" for a quality that was never measured.
                    #
                    # `hdop` is therefore set to None rather than left absent:
                    # "this receiver does not report it" and "it was measured as
                    # excellent" are different statements, and the caller now
                    # distinguishes them.
                    #
                    # A GGA quality is kept beside this position only when it
                    # was measured in the last few seconds
                    # (QUALITY_MAX_AGE_SECONDS). `quality_at` was meant to show an
                    # older one as stale, but nothing reads it: the HDOP gate and
                    # the stored reading took the last good GGA's HDOP as this
                    # position's for as long as RMC kept coming, after GGA had
                    # gone to no fix or dead reckoning. Unknown is the truth then.
                    if not self._quality_is_recent(msg):
                        self.last_fix.update({"hdop": None, "fix_quality": None,
                                              "satellites": None, "quality_at": None})
                    self.last_fix.update({
                        "latitude": msg.latitude,
                        "longitude": msg.longitude,
                        "speed": float(msg.spd_over_grnd) if getattr(msg, 'spd_over_grnd', None) else 0.0,
                        "heading": float(msg.true_course) if getattr(msg, 'true_course', None) else 0.0,
                        "position_from": "RMC",
                        "timestamp": datetime.now().isoformat()
                    })
                    self._note_fix_clock()
                    return True
        except Exception as e:
            logger.debug("GPS line could not be parsed: %s", e)

        return False

    def _quality_is_recent(self, msg) -> bool:
        """Whether the GGA quality in `last_fix` was measured within
        QUALITY_MAX_AGE_SECONDS of this RMC, by the receiver's clock. False when
        there is none, or either sentence carries no time to compare."""
        if not self.last_fix or self.last_fix.get("fix_quality") is None:
            return False
        measured = getattr(self, "_quality_sod", None)
        here = _seconds_of_day(getattr(msg, "timestamp", None))
        if measured is None or here is None:
            return False
        return abs(_wrap_day(here - measured)) <= QUALITY_MAX_AGE_SECONDS

    def _flush_input(self, gap_seconds):
        """Empty the port's input buffer after the reader was not running."""
        flush = getattr(self.serial, "reset_input_buffer", None)
        if flush is None:
            return
        try:
            flush()
            logger.info("GPS: %.0fs without a read (computer asleep or process frozen); "
                        "discarded what %s buffered meanwhile", gap_seconds, self.port)
        except Exception as e:
            logger.debug("GPS input buffer could not be flushed: %s", e)

    def _fix_is_current(self, msg) -> bool:
        """
        Whether a fix's own UTC time says it is current, by STALE_NMEA_SECONDS.

        `d` is the receiver's time of day less the system's. For a fresh fix it
        is the offset between the two clocks (near zero on a synced PC) less
        about a second of delivery; for a fix that sat in the buffer it is that
        much further behind. The offset is the highest `d` seen this survey --
        the freshest fix -- so a PC clock minutes out is learned, not refused;
        a fix more than the allowance behind it is a backlog, and is dropped:
        not stored as the fix, not sent, not used to place a reading.

        A sentence with no time keeps the old behaviour: it is used. A run of
        fixes that stays consistently behind for NMEA_RELEARN_SECONDS is the
        system clock having moved, and the offset is learned again from it.
        """
        sod = _seconds_of_day(getattr(msg, "timestamp", None))
        if sod is None:
            return True
        now = _utc_now()
        d = _wrap_day(sod - (now % _DAY_SECONDS))
        offset = getattr(self, "_clock_offset", None)
        if offset is None or d >= offset - STALE_NMEA_SECONDS:
            if offset is None or d > offset:
                self._clock_offset = d
            self._behind = []
            self._say_dropped()
            return True
        behind = getattr(self, "_behind", None) or []
        if behind and abs(d - behind[0][1]) > NMEA_RELEARN_SPREAD_SECONDS:
            behind = []
        behind.append((now, d))
        self._behind = behind
        if now - behind[0][0] >= NMEA_RELEARN_SECONDS:
            self._clock_offset = max(b[1] for b in behind)
            self._behind = []
            logger.warning("GPS: the receiver's clock now reads %.0fs from this computer's "
                           "(was %.0fs); the computer's clock was changed. Fixes are used again.",
                           self._clock_offset, offset)
            self._say_dropped()
            return True
        self._stale_dropped = getattr(self, "_stale_dropped", 0) + 1
        self._stale_oldest = max(getattr(self, "_stale_oldest", 0.0), offset - d)
        return False

    def _say_dropped(self):
        """Log once, when fresh fixes resume, how many old ones were dropped."""
        dropped = getattr(self, "_stale_dropped", 0)
        if dropped:
            logger.info("GPS: discarded %d buffered fix(es) up to %.0fs old by the receiver's "
                        "own time", dropped, getattr(self, "_stale_oldest", 0.0))
        self._stale_dropped = 0
        self._stale_oldest = 0.0

    def _note_fix_clock(self):
        """
        Record, beside the fix, when it arrived on the monotonic clock.

        Staleness is measured on that clock. The fix's `timestamp` is wall-clock
        time, which Windows steps when it syncs: stepped back, a dead receiver's
        last fix had a negative age, clamped to zero, and looked current until
        the wall clock caught up again. The timestamp stays for display and the
        record. Kept outside the fix dict, which is emitted to the UI as is, and
        paired with the timestamp so it is only ever used for that fix.
        """
        fix = self.last_fix or {}
        self._fix_clock = (fix.get("timestamp"), time.monotonic())

    def get_position(self) -> dict | None:
        """
        The latest fix, or None once it is too old to stamp anything with.

        This used to return `self.last_fix` unconditionally, and nothing ever
        aged it out. When a receiver was unplugged or lost power mid-drive,
        `is_connected()` kept returning True — it only checks that the serial
        handle is open, which survives the device going away — and every access
        point found for the rest of the drive was stamped with the coordinate
        where the GPS had stopped.

        The outlier filter could not catch it either: two identical positions
        imply zero movement, which is exactly what it is built to accept. So a
        dead receiver produced a map and a report placing an hour of findings on
        one spot, with a green GPS indicator the whole time.

        `timestamp` was already being recorded on every fix. It was simply never
        read.
        """
        fix = self.last_fix
        if not fix:
            return None
        if self.fix_age_seconds() > STALE_FIX_SECONDS:
            return None
        # A copy, not the live dict.
        #
        # This is read from the Wi-Fi scan thread while the GPS thread calls
        # `update()`, and the caller reads several keys from the result in
        # sequence. Handing back the live object let a latitude from before an
        # update be paired with a longitude from after it -- a coordinate that was
        # never measured anywhere, and one the outlier filter cannot catch because
        # it is a plausible point between two real ones.
        return dict(fix)

    def fix_age_seconds(self) -> float:
        """
        Seconds since the last fix, or infinity when there has never been one.

        A fix whose timestamp cannot be parsed is treated as infinitely old:
        failing toward "no position" costs a coordinate, while failing toward
        "position is current" writes a wrong one into the archive.
        """
        fix = self.last_fix
        if not fix:
            return float("inf")
        raw = fix.get("timestamp")
        if not raw:
            return float("inf")
        clock = getattr(self, "_fix_clock", None)
        if clock and clock[0] == raw:
            return max(0.0, time.monotonic() - clock[1])
        # A fix that did not come through `update()` (planted, or restored):
        # only its wall-clock timestamp says how old it is.
        try:
            stamped = datetime.fromisoformat(str(raw))
        except (TypeError, ValueError):
            return float("inf")
        return max(0.0, (datetime.now() - stamped).total_seconds())

    def is_stale(self) -> bool:
        """True when a fix exists but is too old to attribute a sighting to."""
        return bool(self.last_fix) and self.fix_age_seconds() > STALE_FIX_SECONDS

    def has_fix(self) -> bool:
        """
        Whether a *usable* fix exists.

        Deliberately the same staleness test as `get_position()`: a caller that
        checks this and then reads the position must not be told yes and handed
        None, and a stale fix is not a fix.
        """
        return self.get_position() is not None
