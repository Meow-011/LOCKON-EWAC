"""LOCKON EWAC — GPS Reader Module (PySerial / NMEA)

Reads NMEA 0183 sentences from a USB GPS Receiver.
"""
import logging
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


def _now() -> float:
    """The clock the reopen backoff is measured on."""
    return time.monotonic()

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
    if "could not be found" in lowered or "filenotfounderror" in lowered or "no such file" in lowered:
        return (
            f"{port} does not exist. The receiver may have been unplugged, or Windows may have "
            f"reassigned it to a different COM number - click SCAN PORTS to re-detect."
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


def _sentence_type(line):
    """'GGA' or 'RMC' for a position sentence from any known talker, else None."""
    if len(line) < 6 or line[0] != "$" or line[1:3] not in _TALKERS:
        return None
    kind = line[3:6]
    return kind if kind in ("GGA", "RMC") else None


class GPSReader:
    """Reads GPS coordinates from a COM Port.
    
    Supports dynamic port configuration via UI.
    """

    def __init__(self):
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
        """
        self.port = port
        self.baudrate = baudrate
        self.running = True
        self.last_error = None
        self._lost = False
        self._read_failures = 0
        # A new survey has no fix yet. The previous survey's last fix was kept,
        # so when this port failed to open the GPS loop found that fix stale and
        # reported "No GPS fix for 900s, the receiver has stopped sending" for a
        # receiver that had never been opened.
        self.last_fix = None
        self._fix_clock = None
        self._reopen_wait = 0.0
        self._next_reopen_at = 0.0
        self._opened_at = None

        try:
            self.serial = serial.Serial(self.port, self.baudrate, timeout=1)
            self._opened_at = _now()
            return True, f"Opened {port} at {baudrate} baud."
        except Exception as e:
            self.serial = None
            self.last_error = describe_serial_error(port, e)
            return False, self.last_error

    def stop(self):
        """Close the connection."""
        self.running = False
        if self.serial and self.serial.is_open:
            self.serial.close()
            self.serial = None

    def is_connected(self) -> bool:
        return self.serial is not None and self.serial.is_open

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
        self._reopen_wait = wait
        self._next_reopen_at = now + wait
        try:
            self.serial.close()
        except Exception:
            pass
        self.serial = None
        self._lost = True

    def reconnect(self) -> bool:
        """Reopen a port that was dropped mid-run because its reads kept failing.

        Does nothing for a port that never opened: that was reported when the
        survey started. Nor while the wait set after a port that failed again
        straight after opening (`_read_failed`) has not run out. True when the
        port is open again.
        """
        if not self.running or not getattr(self, "_lost", False) or not self.port:
            return False
        if _now() < getattr(self, "_next_reopen_at", 0.0):
            return False
        try:
            self.serial = serial.Serial(self.port, self.baudrate, timeout=1)
        except Exception as e:
            self.serial = None
            self.last_error = describe_serial_error(self.port, e)
            return False
        self._opened_at = _now()
        self._lost = False
        self._read_failures = 0
        self.last_error = None
        # Said the first time. While the port keeps failing again straight away,
        # the drop's own line says each step of the wait.
        if getattr(self, "_reopen_wait", 0.0):
            logger.debug("GPS port %s reopened", self.port)
        else:
            logger.info("GPS port %s reopened", self.port)
        return True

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
        if not self.is_connected() or not self.running:
            return None

        try:
            raw = self.serial.readline()
        except Exception as e:
            self._read_failed(e)
            return None
        self._read_failures = 0

        try:
            line = raw.decode('ascii', errors='ignore').strip()
            if not line:
                return None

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
                if qual in _MEASURED_FIX_QUALITIES and msg.latitude != 0.0:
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
                if status == 'A' and msg.latitude != 0.0:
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
                    # distinguishes them. `quality_at` is left as the GGA set it,
                    # so a stale quality is visible as stale instead of being
                    # silently attributed to this position.
                    self.last_fix.setdefault("hdop", None)
                    self.last_fix.setdefault("fix_quality", None)
                    self.last_fix.setdefault("satellites", None)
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
