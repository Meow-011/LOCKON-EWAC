"""
The GPS loop, and the check every fix passes before it becomes a position:
speed against the last good fix, and when to stop trusting that reference.

Part of `IPCHandler` (`ipc/handler.py`), split out by subject: the dispatch
table there routes to these methods by name.
"""
import logging
import math
import time
from collections import deque
from datetime import datetime

logger = logging.getLogger('ewac.ipc')

#: One knot is one international nautical mile (1852 m) an hour.
KNOTS_TO_KMH = 1.852

#: Two fixes judged less than this many seconds apart were read together: one
#: epoch's GGA and RMC, or a burst the serial driver had held. They are judged
#: as READ_TOGETHER_AS_SECONDS apart, one epoch at the 1 Hz most receivers
#: send (`GpsTrackMixin._judge_fix`).
READ_TOGETHER_SECONDS = 0.1
READ_TOGETHER_AS_SECONDS = 1.0


def _list_of(names):
    """`["COM3", "COM7", "COM9"]` as "COM3, COM7 and COM9"."""
    names = list(names)
    if len(names) < 2:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


class GpsTrackMixin:
    def _gps_loop(self, run=None, stop=None):
        """Background loop for reading Serial Port (see _wifi_loop on wrapping
        and on `run`, which ends a loop whose survey has been stopped)."""
        try:
            self._gps_loop_inner(run, stop)
        except Exception as e:
            if self._run_live(run):
                # Wi-Fi scanning carries on without positions, so this is the
                # only trace of why the track ended.
                logger.exception("GPS loop stopped on an exception (mission %s)",
                                 getattr(self, "_survey_mission_id", None))
                self.emit("gps_error", {"message": f"GPS loop stopped: {e}"})

    def _gps_loop_inner(self, run=None, stop=None):
        # Each survey's loop starts with nothing said: a stale fix reported in the
        # last one would otherwise be followed here by "GPS fix recovered."
        self._gps_stale_reported = False
        while self._run_live(run):
             if self.simulating:
                 # The vehicle actually moves, so the GPS trail on the map is a
                 # route rather than a single dot. A stationary trail cannot
                 # rehearse coverage, and localization needs the baseline that
                 # only movement provides.
                 if self.simulator is None:
                     self._run_wait(stop, 0.5)
                     continue
                 sim_fix = self.simulator.fix()
                 valid_lat, valid_lon = self._validate_gps(
                     sim_fix["latitude"], sim_fix["longitude"], sim_fix["hdop"]
                 )
                 if valid_lat is not None:
                     self.emit("gps_update", {
                         **sim_fix,
                         "latitude": valid_lat,
                         "longitude": valid_lon,
                         # The simulator's `speed` is already km/h.
                         "speed_kmh": self._speed_kmh(sim_fix, simulated=True),
                         "simulated": True,
                     })
                 self._run_wait(stop, 1)
                 continue

             # Hardware Mode
             #
             # A receiver that stopped sending does not report an error — the
             # serial handle stays open. Say it once per transition rather than
             # every loop, and say it plainly: a silent GPS is why a whole drive
             # can end up pinned to one coordinate. Checked before the connection
             # below, so it is also said when the reader has closed a port whose
             # reads kept failing (an unplugged receiver).
             if self.gps.is_stale():
                 if not getattr(self, "_gps_stale_reported", False):
                     self._gps_stale_reported = True
                     age = round(self.gps.fix_age_seconds(), 1)
                     self.emit("gps_error", {
                         "message": (
                             f"No GPS fix for {age}s — the receiver has stopped sending. "
                             "Access points found from now on will be recorded with no position "
                             "rather than with the last known one."
                         ),
                         "stale": True,
                         "fix_age_seconds": age,
                     })
             elif getattr(self, "_gps_stale_reported", False):
                 self._gps_stale_reported = False
                 self.emit("gps_error", {
                     "message": "GPS fix recovered.",
                     "stale": False,
                     "recovered": True,
                 })

             if not self.gps.is_connected():
                 # Don't spam errors, just wait. The reader looks for the
                 # receiver on its own backoff (by identity, by name, then a new
                 # port that talks NMEA), so one dropped mid-run, moved to
                 # another USB socket or plugged in after Start resumes the track.
                 found = self.gps.reconnect()
                 self._say_gps_notices()
                 if not found:
                     self._run_wait(stop, 0.5)
                 continue

             # Open, but no NMEA from it in SILENT_PORT_SECONDS: the receiver
             # may be on another port (COM3, the default, is often a laptop's
             # own AMT or modem port). The reader looks, on the same backoff,
             # and moves to the receiver if it finds one; meanwhile this port
             # is read as before. Said here too: a port that was said to be
             # silent and starts to send says so from `update()`.
             searched = self.gps.search_if_silent()
             self._say_gps_notices()
             if searched:
                 continue

             # True: a fix. False: a line with no fix in it. None: nothing to read.
             got = self.gps.update()
             if got:
                 fix = self.gps.get_position()
                 if fix:
                     # Apply quality + outlier detection to GPS trail too
                     hdop = fix.get('hdop')
                     valid_lat, valid_lon = self._validate_gps(
                         fix.get('latitude'), fix.get('longitude'), hdop,
                         fix_id=fix.get('timestamp'),
                     )
                     if valid_lat is not None:
                         self._record_fix(valid_lat, valid_lon,
                                          quality=self._fix_quality(fix))
                         self.emit("gps_update", {
                             **fix,
                             "latitude": valid_lat,
                             "longitude": valid_lon,
                             "speed_kmh": self._speed_kmh(fix),
                         })
             elif got is None:
                 # Pause only when the port had nothing. Pausing after every
                 # sentence without a fix (GSV, GSA, VTG: over ten a second on a
                 # multi-constellation receiver) let the reader fall seconds
                 # behind the port, and each fix was stamped when it was parsed,
                 # so the lag never showed as staleness: positions were placed
                 # where the vehicle had been, until the buffer overflowed.
                 self._run_wait(stop, 0.1)

    def _say_gps_notices(self):
        """Tell the operator what the reader's search for the receiver changed.

        On the `gps_error` channel the UI already reads: a lost receiver is a
        warning that unlocks the GPS indicator (`waiting`), a found one is news
        (`recovered`, `reconnected`) that leaves it to the next fix. A port
        that sends no NMEA (`silent`) and ports that all do (`ports`, none of
        them used) are warnings too, each naming its ports and what to do.

        A receiver back after a gap re-baselines the jump check. The reference
        is the last fix before the gap, and its age is measured on the monotonic
        clock, which need not count time the laptop slept: woken somewhere else
        after the receiver re-enumerated, every fix would imply an impossible
        speed until twenty of them had been thrown away, with a jump warning
        for a rig that only moved. The first fix from the reopened port starts
        the reference again, as a new survey does.
        """
        notices = getattr(self.gps, "take_notices", None)
        for notice in (notices() if notices else []):
            kind, port = notice.get("kind"), notice.get("port")
            if kind == "lost":
                self.emit("gps_error", {
                    "message": (
                        f"The GPS receiver on {port} stopped answering. Looking for it on {port} "
                        "and on every other serial port; positions resume as soon as it is back, "
                        "and access points found until then are recorded with no position."
                    ),
                    "waiting": True,
                    "port": port,
                })
                continue
            if kind == "silent":
                seconds = notice.get("seconds") or 10
                self.emit("gps_error", {
                    "message": (
                        f"{port} is open but has sent no GPS data (NMEA) in {seconds:.0f} seconds: it may "
                        "not be the receiver's port, or the receiver may not be at the baud rate in "
                        "Settings. Looking for the receiver on the other serial ports: positions start "
                        "as soon as it answers, and the port it answers on becomes the GPS port in "
                        "Settings."
                    ),
                    "waiting": True,
                    "silent": True,
                    "port": port,
                })
                continue
            if kind == "ambiguous":
                ports = [str(p) for p in notice.get("ports") or []]
                two = len(ports) == 2
                self.emit("gps_error", {
                    "message": (
                        f"GPS data (NMEA) is arriving on {_list_of(ports)}, so there is no telling "
                        f"which is the receiver, and {'neither' if two else 'none'} is used: access "
                        "points are recorded with no position. Choose the receiver's port in Settings, "
                        f"then PAUSE and RESUME; or unplug {'the other one' if two else 'the others'}, "
                        "and the one left is used by itself."
                    ),
                    "waiting": True,
                    "ports": ports,
                })
                continue
            if kind not in ("found", "reconnected"):
                continue
            with self._gps_state_lock:
                self._reset_gps_baseline()
            previous = notice.get("previous_port")
            moved = f" (it was on {previous})" if previous and previous != port else ""
            silent = notice.get("silent_port")
            if kind == "found" and silent and silent == port:
                text = (f"GPS data (NMEA) is arriving on {port} now: it is the receiver's port after "
                        "all, and the other ports are no longer searched.")
            elif kind == "found" and silent:
                text = (f"GPS receiver found on {port}; {silent} sent no GPS data. Positions start "
                        "with its first fix.")
            elif kind == "found":
                text = f"GPS receiver found on {port}{moved}; positions start with its first fix."
            else:
                text = f"GPS receiver reconnected on {port}{moved}."
            self.emit("gps_error", {
                "message": text,
                "recovered": True,
                "reconnected": True,
                "port": port,
                "previous_port": previous,
            })
            logger.info("GPS: %s", text)

    #: Validated fixes kept, for placing a reading where it was heard. About two
    #: minutes at one fix a second; readings older than a few seconds are not
    #: placed at all, so this only has to outlast a slow scan cycle.
    _FIX_HISTORY_LEN = 120
    #: A reading is placed between two fixes no further apart than this, or at a
    #: single fix no further than `_FIX_MATCH_S` from it. Otherwise it gets no
    #: position: a sighting with none is honest, one placed at a fix from ten
    #: seconds later is a fabricated coordinate.
    _FIX_BRACKET_S = 3.0
    _FIX_MATCH_S = 1.5
    #: A fix this much older than the newest one held means the computer's
    #: clock was set back. The Wi-Fi loop records the receiver's latest fix
    #: beside the GPS loop, so a fix can arrive one behind the newest; at one
    #: fix a second that is a second.
    _CLOCK_BACK_S = 2.0

    def _fix_history(self):
        hist = getattr(self, "_fixes", None)
        if hist is None:
            hist = self._fixes = deque(maxlen=self._FIX_HISTORY_LEN)
        return hist

    @staticmethod
    def _fix_time(fix):
        """When a fix from the reader was taken, in Unix seconds, or None.

        The reader stamps each fix with local `datetime.now()` as it parses it.
        """
        raw = (fix or {}).get("timestamp")
        if not raw:
            return None
        try:
            return datetime.fromisoformat(str(raw)).timestamp()
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _speed_kmh(fix, simulated=False):
        """A fix's speed in km/h, or None when it carries none.

        A receiver's `speed` is NMEA RMC speed over ground, in knots; the
        simulator's is km/h already. It went to the UI as it came and was
        stored unlabelled, so every real survey's speeds read 1.85 times too
        fast as km/h. Converted here, where the source is known, and sent as
        `speed_kmh`; `speed` is left as the receiver gave it.
        """
        raw = (fix or {}).get("speed")
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            return None
        return round(float(raw) if simulated else float(raw) * KNOTS_TO_KMH, 2)

    @classmethod
    def _fix_quality(cls, fix, simulated=False):
        """What a stored reading should say about the fix that placed it."""
        fix = fix or {}
        return {
            "hdop": fix.get("hdop"),
            "satellites": fix.get("satellites"),
            "speed_kmh": cls._speed_kmh(fix, simulated=simulated),
        }

    def _record_fix(self, lat, lon, when=None, quality=None):
        """Keep a validated fix, with the wall-clock time it was taken and,
        where given, its quality (`_fix_quality`), so a reading placed from it
        can be stored with that fix's HDOP rather than whichever came last."""
        if lat is None or lon is None:
            return
        when = time.time() if when is None else when
        history = self._fix_history()
        # Windows set the clock back (a laptop that first gets internet from a
        # phone, mid-drive). The fixes held carry times that are now coming
        # round again, and a reading heard at one of them was placed where the
        # car had been then: 167 m back for a 30 s step at 40 km/h, for as long
        # as the step. They cannot be told from new ones by time, so they go.
        if history and when < history[-1][0] - self._CLOCK_BACK_S:
            logger.warning("GPS: the computer's clock went back %.0f s; the %d fixes held from before "
                           "it no longer place readings", history[-1][0] - when, len(history))
            history.clear()
        history.append((when, lat, lon, quality or {}))

    def _fix_near(self, when):
        """The fix a reading heard at `when` was placed from, as the fields a
        reading carries (`fix_at`, `fix_hdop`, `fix_satellites`,
        `fix_speed_kmh`), or {} when no fix is close enough to have placed it.

        The nearer of the two fixes either side, within the same windows
        `_position_at` uses: an interpolated position comes from both, and the
        nearer one is the better statement of its quality.
        """
        if when is None:
            return {}
        fixes = sorted(self._fix_history(), key=lambda f: f[0])
        before = after = None
        for f in fixes:
            if f[0] <= when:
                before = f
            elif after is None:
                after = f
        bracketed = before and after and after[0] - before[0] <= self._FIX_BRACKET_S
        nearest = min((f for f in (before, after) if f), key=lambda f: abs(f[0] - when), default=None)
        if nearest is None or not (bracketed or abs(nearest[0] - when) <= self._FIX_MATCH_S):
            return {}
        quality = nearest[3] if len(nearest) > 3 else {}
        return {
            "fix_at": nearest[0],
            "fix_hdop": quality.get("hdop"),
            "fix_satellites": quality.get("satellites"),
            "fix_speed_kmh": quality.get("speed_kmh"),
        }

    def _position_at(self, when):
        """Where the rig was at `when` (Unix seconds), or None if that is not known.

        Interpolated between the fixes either side; the nearest fix when only one
        side is close enough. Readings are heard before the fix the scan loop
        takes, sometimes seconds before, so stamping them with that fix put them
        ahead of where they were measured, in the direction of travel.
        """
        # By time alone: entries carry a quality dict, which does not order,
        # and two fixes at one instant are a duplicate, not a tie to break.
        fixes = sorted(self._fix_history(), key=lambda f: f[0])
        if not fixes or when is None:
            return None
        before = after = None
        for f in fixes:
            if f[0] <= when:
                before = f
            elif after is None:
                after = f
        if before and after and after[0] - before[0] <= self._FIX_BRACKET_S:
            span = after[0] - before[0]
            k = 0.0 if span <= 0 else (when - before[0]) / span
            return (before[1] + k * (after[1] - before[1]), before[2] + k * (after[2] - before[2]))
        nearest = min((f for f in (before, after) if f), key=lambda f: abs(f[0] - when), default=None)
        if nearest and abs(nearest[0] - when) <= self._FIX_MATCH_S:
            return (nearest[1], nearest[2])
        return None

    @staticmethod
    def _haversine(lat1, lon1, lat2, lon2) -> float:
        """Calculate distance in meters between two GPS coordinates."""
        R = 6371000  # Earth radius in meters
        phi1 = math.radians(lat1)
        phi2 = math.radians(lat2)
        dphi = math.radians(lat2 - lat1)
        dlam = math.radians(lon2 - lon1)
        
        a = math.sin(dphi / 2) ** 2 + \
            math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
        return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

    #: Consecutive rejected fixes after which the stored reference is rebuilt
    #: rather than trusted. At roughly one fix a second this is a few seconds of
    #: refusals -- long enough that a single bad reading cannot move the baseline,
    #: short enough that a survey is not lost to one stale reference.
    _GPS_REJECTS_BEFORE_REBASELINE = 20

    def _reset_gps_baseline(self, lat=None, lon=None, when=None):
        """
        Forget the stored reference position, optionally seeding a new one.

        Called with no arguments at the start of every scan, because a new run is
        a new baseline: the rig may have been driven to another city, or the
        previous run may have been the simulator, whose origin is hard-coded to
        Bangkok. Called with a fix from `_validate_gps` when a long run of
        rejections has shown the stored reference to be the thing that is wrong.

        Assumes the caller holds `_gps_state_lock`, or that no scan is running.
        """
        self._last_valid_lat = lat
        self._last_valid_lon = lon
        self._last_valid_time = when if lat is not None else None
        self._gps_rejects = 0
        self._gps_reject_reported = False
        self._last_fix_id = None
        self._last_fix_result = (None, None)

    def _validate_gps(self, lat, lon, hdop=0, fix_id=None):
        """Validate GPS reading against quality and outlier detection.
        
        Returns (lat, lon) if valid, (None, None) if rejected.
        Two-stage validation:
          1. HDOP Quality: reject readings with HDOP > 5.0 (poor satellite geometry)
          2. Speed Check: reject readings implying > 200 km/h movement

        Called from two threads — the Wi-Fi scan loop and the GPS loop — so the
        whole comparison runs under a lock. The three `_last_valid_*` fields are
        one value, not three: reading a latitude from one fix against a longitude
        and a timestamp from another produces a meaningless distance, and the
        consequence is silent either way (a good fix discarded as a jump, so the
        AP is recorded with no position, or a real jump waved through).
        """
        if lat is None or lon is None:
            return None, None

        # Stage 1: HDOP Quality Filter
        # HDOP = Horizontal Dilution of Precision (lower = better)
        #   <1: Ideal  |  1-2: Excellent  |  2-5: Good  |  >5: Reject
        #
        # None, and 0, both mean "not reported" — accept, because some receivers
        # do not state it and refusing every fix from those would discard the whole
        # survey. None is the honest absence: `gps/reader.py` writes `hdop` only in
        # the GGA branch, and an RMC-only receiver used to leave the key missing,
        # which the caller read as `.get('hdop', 0)` — a measured, ideal zero. So
        # this gate could never fire for such a receiver, and the engine reported a
        # quality it had never measured.
        if hdop is not None and hdop > 5.0:
            return None, None

        # Elapsed time on the monotonic clock. The wall clock is stepped when
        # Windows syncs it: stepped back mid-drive, the interval went negative
        # and any jump was accepted as "too close to measure"; stepped back by
        # a little less than the interval, a valid move looked impossibly fast.
        now = time.monotonic()

        with self._gps_state_lock:
            # One fix is judged once. The GPS loop and the Wi-Fi loop both ask
            # about the latest fix, and the Wi-Fi loop asks up to a second after
            # it arrived. Judged again, an accepted fix moved the reference's
            # time to "now" while its position stayed where the fix was taken,
            # so the next real fix was measured over a shorter interval than it
            # was driven in: at 50 km/h a fix one second on, checked 0.2 s after
            # the repeat, implied 250 km/h and was thrown away as a jump. That
            # happened in roughly one cycle in seven at 50 km/h and two in five
            # at 100 km/h, each one a fix lost and a false GPS error in the feed.
            if fix_id is not None and fix_id == getattr(self, "_last_fix_id", None):
                return self._last_fix_result
            result = self._judge_fix(lat, lon, now)
            if fix_id is not None:
                self._last_fix_id = fix_id
                self._last_fix_result = result
            return result

    def _judge_fix(self, lat, lon, now):
        """The speed check proper. The caller holds `_gps_state_lock`."""
        # First valid reading: accept and initialize tracking
        if self._last_valid_lat is None:
            self._last_valid_lat = lat
            self._last_valid_lon = lon
            self._last_valid_time = now
            return lat, lon

        # Stage 2: Speed-based Outlier Detection
        time_diff = now - self._last_valid_time
        if time_diff < READ_TOGETHER_SECONDS:
            # Read together: one epoch's GGA and RMC, or a burst the serial
            # driver had held. The time between the two judgements says nothing
            # about the time between the two fixes. Such a fix used to be
            # accepted unchecked and the reference left where it was, so after
            # a burst the reference was the burst's oldest fix, and each live fix
            # for seconds afterwards implied an impossible speed from there: 7
            # refused after 23 s of backlog at 50 km/h, under a message blaming
            # a moved rig. Judged as one epoch apart instead, and when accepted
            # it becomes the reference, as any accepted fix does.
            time_diff = READ_TOGETHER_AS_SECONDS

        distance = self._haversine(
            self._last_valid_lat, self._last_valid_lon, lat, lon
        )
        implied_speed = distance / time_diff  # m/s

        if implied_speed > self._max_speed_ms:
            # GPS JUMP DETECTED. Reject the reading, but count the run.
            #
            # This used to be an unqualified `return None, None`, and the
            # baseline was never refreshed or reset anywhere: the three fields
            # were written in __init__ and here, and nothing in
            # _handle_start_scan, _handle_stop_scan or _handle_purge_data
            # touched them. So one wrong baseline voided positioning for the
            # rest of the process.
            #
            # It was reachable from the UI in two clicks. The simulator's
            # origin is hard-coded to Bangkok, so a rehearsal followed by a
            # real scan anywhere else left the simulated coordinate as the
            # baseline, and every true fix implied an impossible speed. The
            # field version is a receiver's first post-cold-start fix landing
            # at a stale almanac position.
            #
            # The operator saw nothing at all: no event was emitted here,
            # _handle_status still reported gps_locked via has_fix(), and
            # gps_update simply never fired, so a whole drive produced access
            # points with latitude None and no explanation.
            #
            # A long run of rejections is now taken as evidence about the
            # baseline rather than about the fixes. After
            # _GPS_REJECTS_BEFORE_REBASELINE consecutive refusals the receiver
            # is believed and the baseline is rebuilt from the current fix,
            # which is also the honest reading: one reading disagreeing with
            # the baseline is suspect, twenty consecutive ones mean the
            # baseline is.
            self._gps_rejects += 1

            if not self._gps_reject_reported:
                self._gps_reject_reported = True
                self.emit("gps_error", {
                    "message": (
                        f"GPS fixes are being rejected as impossible jumps: this one implies "
                        f"{implied_speed * 3.6:.0f} km/h from the last accepted position. "
                        "Access points found now are recorded with no position. If the rig "
                        "was moved, or a simulated survey ran before this one, the reference "
                        "position is stale and will be rebuilt automatically."
                    ),
                    "implied_speed_kmh": round(implied_speed * 3.6, 1),
                    "rejected_lat": lat,
                    "rejected_lon": lon,
                })

            if self._gps_rejects >= self._GPS_REJECTS_BEFORE_REBASELINE:
                # Read before the reset zeroes it, or the message says "0".
                rejected = self._gps_rejects
                self._reset_gps_baseline(lat, lon, now)
                self.emit("gps_error", {
                    "message": (
                        f"{rejected} consecutive GPS fixes disagreed with the stored "
                        "reference position, so the reference has been rebuilt from the "
                        "current fix. Positions are being recorded again. Access points found "
                        "while this was happening have no position and are reported as "
                        "unresolved."
                    ),
                    "rebaselined": True,
                })
                return lat, lon

            return None, None

        # Valid reading: update tracking state
        self._gps_rejects = 0
        self._gps_reject_reported = False
        self._last_valid_lat = lat
        self._last_valid_lon = lon
        self._last_valid_time = now
        return lat, lon
