"""
The wardriving survey: starting and stopping it, the Wi-Fi loop and what it
publishes (with the evil-twin verdicts; WPS rides on each row, read from the
beacon by `scanner.wlan_api`).

Part of `IPCHandler` (`ipc/handler.py`), split out by subject: the dispatch
table there routes to these methods by name.
"""
import logging
import threading
import time

import power
from scanner import evil_twin
from scanner.adapter_cal import CALIBRATION_WAIT_S, MIN_PAIRS
from scanner.scan_health import CycleOutcome, ScanHealth, describe_scan_error

logger = logging.getLogger('ewac.ipc')

#: How long to wait for the adapter to say a scan has finished, once it has been
#: seen to say so. Windows requires a driver to complete a scan within 4 s
#: (`WlanScan`); the BE200 this was measured on took 2.2-3.3 s.
SCAN_COMPLETE_TIMEOUT_S = 4.0

#: How often the survey looks for a Wi-Fi adapter besides the one it scans
#: with, so a USB adapter plugged in mid-drive joins without a restart.
EXTRA_ADAPTER_POLL_S = 10.0

#: A beacon Windows heard longer than this before START is not a reading of
#: the survey; see `WiFiScanner.skip_heard_before`.
HEARD_BEFORE_START_S = 3.0


class SurveyMixin:
    #: `_publish_aps` runs on the first adapter's loop and on each extra
    #: adapter's. The rogue-AP cache it updates and scores over is one dict.
    _publish_lock = threading.Lock()
    #: Whether each extra adapter is scanning ("yes", "unsure", "no"), and the
    #: best of them as last told to the app; see `_note_cover`.
    _cover_lock = threading.Lock()
    _extra_cover = {}
    _cover_said = "no"

    # _handle_status is defined below (after _gps_loop) with full GPS/WiFi status

    def _handle_start_scan(self, data):
        if self.scanning:
            # Returning silently here made the Start button look broken whenever
            # a scan thread had died but self.scanning was still True.
            self.emit("scan_error", {"message": "A scan is already running. Stop it before starting another."})
            logger.warning("Survey: start refused, a scan is already running (mission %s)",
                           getattr(self, "_survey_mission_id", None))
            return

        # A new run is a new baseline.
        #
        # Nothing reset these between runs, so the reference position survived
        # from one scan to the next and from the simulator into a live survey --
        # where it rejected every real fix, silently, for the rest of the process.
        with self._gps_state_lock:
            self._reset_gps_baseline()
        # Fixes from a previous run must not place this run's readings.
        self._fix_history().clear()
        # Nor its access points score this run's: the last mission may have
        # been another site, or the simulator. Only purge_data cleared this.
        self._ap_cache = {}
        # Nor its sightings: the live tracker kept `first_seen`, trend and peak
        # across surveys, so an AP from the last site came back STABLE rather
        # than NEW, and `scan_stopped.total_aps` counted the whole process.
        self.wifi.reset_tracker()
        # Nor what Windows heard before it began, which it still lists.
        self._skip_heard_before = time.time() - HEARD_BEFORE_START_S
        self.wifi.skip_heard_before = self._skip_heard_before
        # Nor what the last run said was wrong with the adapter. A fault is
        # said once, so one that outlasted a PAUSE was not said again after
        # RESUME, and the report took the rest of the drive for surveyed.
        self._wifi_error_reported = None
        # Nor whether a second adapter was scanning beside it.
        with self._cover_lock:
            self._extra_cover, self._cover_said = {}, "no"

        mission_id = data.get("mission_id", "unknown")
        com_port = data.get("com_port", "COM3")
        baud_rate = self._bounded_int(data.get("baud_rate"), 9600, 300, 921600)
        use_simulator = data.get("simulate", False)
        interface_name = data.get("interface_name", None)
        # Straight into time.sleep() in the scan loop. A negative value raises
        # ValueError there and kills the loop; infinity or a very large one is a
        # scan that never ticks again and a Stop button with nothing to stop.
        self.scan_interval = self._bounded_float(data.get("scan_interval"), 3.0, 0.5, 300.0)

        # This run's number before `scanning` is set, so no loop of the run
        # just stopped sees its run as live again. Moved to the new run last,
        # after the GPS port had opened (seconds, for a Bluetooth receiver), a
        # second adapter's loop -- Stop does not join those -- that got to its
        # publish meanwhile found `scanning` true and its own run current, and
        # its batch went into the caches emptied above.
        self._scan_run = getattr(self, "_scan_run", 0) + 1
        self._scan_stop = threading.Event()
        self.scanning = True
        self.simulating = use_simulator

        if not use_simulator:
            # The operator is about to look at real access points; tell the UI
            # straight away which one (if any) this machine is actually on.
            self._handle_get_net_context({})

        if self.simulating:
            # A scenario, not a single mock AP: a rehearsal has to exercise
            # localization, rogue scoring and coverage or it cannot show the
            # operator what their own report will look like.
            from scanner.simulator import Simulator
            from scanner.ap_track import ApTracker
            self.simulator = Simulator()
            # Its own tracker, so a rehearsal never mixes trend state into the
            # live scanner's.
            self.sim_tracker = ApTracker()
            self.emit("simulation_started", self.simulator.describe())

        # Start Hardware
        if not self.simulating:
            # Note: PyWiFi MUST be initialized and started inside the background thread!
            self.target_interface_name = interface_name
            gps_ok, gps_message = self.gps.start(port=com_port, baudrate=baud_rate)
            if not gps_ok:
                # This used to fail silently: the exception was swallowed, the
                # port stayed None, and the operator drove with the indicator on
                # "NO FIX" — indistinguishable from a receiver still acquiring.
                # Scanning continues, because Wi-Fi data without coordinates is
                # still worth collecting, but say plainly what was lost. The
                # reader keeps looking for the receiver (plugged in late, or on
                # another COM number), its message says where, and it says so
                # when it finds it.
                self.emit("gps_error", {"message": gps_message, "port": com_port, "waiting": True})
                self.emit("diagnostic_log", {"message": f"[GPS ERROR] {gps_message}"})
                logger.warning("GPS unavailable: %s", gps_message)
            else:
                logger.info("GPS: %s", gps_message)
            # Once per mission, not again on every Resume.
            if getattr(self, "_lid_warned_for", None) != mission_id:
                self._lid_warned_for = mission_id
                lid = self._lid_warning()
                if lid:
                    self.emit("power_warning", {"message": lid, "lid": True})
                    logger.info("Survey: %s", lid)

        self.emit("scan_started", {"mission_id": mission_id, "mode": "simulator" if use_simulator else "hardware"})
        # The engine log is the only record of when and why a survey stopped:
        # the start, the stop and an aborted loop are each written to it.
        self._survey_mission_id = mission_id
        self._no_iface_logged = False
        logger.info("Survey started: mission %s, %s, interface %s, interval %.1fs",
                    mission_id, "simulator" if use_simulator else "hardware",
                    interface_name or "default", self.scan_interval)

        # Start background loop threads, each bound to this run.
        #
        # Stop waited two seconds for a loop that could be asleep for the
        # whole scan interval (up to 300 s). A loop still asleep at Stop woke
        # after the next Start, saw `scanning` true again and carried on: two
        # Wi-Fi loops sharing one pywifi object, two GPS loops splitting one
        # serial port's sentences between them. A loop now runs only while its
        # run is the current one (numbered above), and sleeps on an event Stop
        # sets.
        run = (self._scan_run, self._scan_stop)
        self.wifi_thread = threading.Thread(target=self._wifi_loop, args=run, daemon=True)
        self.gps_thread = threading.Thread(target=self._gps_loop, args=run, daemon=True)
        self.wifi_thread.start()
        self.gps_thread.start()
        # Not joined at Stop: it does nothing but wait, and ends with its run.
        threading.Thread(target=self._sleep_watch_loop, args=run, daemon=True,
                         name="sleep-watch").start()

    @staticmethod
    def _lid_warning():
        """What closing the lid will do to this survey, or None (see power.py)."""
        return power.lid_warning()

    def _sleep_watch_loop(self, run=None, stop=None):
        """
        Notice that the computer slept while this survey ran, and say so.

        The power request the app holds (src-tauri/src/keep_awake.rs) stops the
        idle timer and not the lid. Closed on a laptop set to sleep, every thread
        here stops, and after wake the survey carried on as though nothing had
        happened: twenty-two minutes with no readings and no fixes, and nothing
        anywhere that said why. A thread that only waits a second at a time is
        the plainest witness: when it finds far more than a second has passed,
        nothing in this process was running. Not the GPS loop, whose reads and
        port searches can block for seconds on their own.

        Said once per gap, as `computer_slept` with the wall-clock times the
        thread last ran and ran again; the app records it with the mission and
        tells the operator. The jump check's reference is from before the gap,
        so it starts again, as after a receiver comes back.
        """
        watch = power.SleepWatch()
        try:
            while self._run_live(run):
                gap = watch.tick(time.time())
                if gap is not None:
                    self._say_slept(*gap)
                self._run_wait(stop, 1.0)
        except Exception:
            logger.exception("Survey: the sleep watch stopped")

    def _say_slept(self, went, came):
        """One stretch the computer was not running, told to the app and the log."""
        seconds = round(came - went)
        with self._gps_state_lock:
            self._reset_gps_baseline()
        self.emit("computer_slept", {"from": went, "to": came, "seconds": seconds})
        logger.warning("Survey: nothing ran for %d s (computer asleep?), mission %s",
                       seconds, getattr(self, "_survey_mission_id", None))

    def _run_live(self, run):
        """Whether a loop started for `run` should keep going."""
        return self.scanning and (run is None or getattr(self, "_scan_run", None) == run)

    @staticmethod
    def _run_wait(stop, seconds):
        """Sleep, but wake at once when the run is stopped."""
        if stop is None:
            time.sleep(seconds)
        else:
            stop.wait(seconds)

    def _halt_survey(self):
        """End the survey's loops and let go of its hardware.

        Shared by Stop and by a Wi-Fi loop that dies. The dying loop used only
        to clear `scanning`, so the GPS thread ended with the serial port still
        open and the reader still running, and the next Start could not open it:
        "COM3 is already open by another program... most often LOCKON itself".
        """
        self.scanning = False
        stop = getattr(self, "_scan_stop", None)
        if stop is not None:
            stop.set()
        self.wifi.stop()
        self.gps.stop()

    def _handle_stop_scan(self, data):
        was_simulating = self.simulating
        self._halt_survey()

        if self.wifi_thread:
            self.wifi_thread.join(timeout=2)
        if self.gps_thread:
            self.gps_thread.join(timeout=2)
        # Extra adapters' loops are not joined; one may be mid-publish.
        self._wait_for_publishing()

        # A simulated survey never touches the live scanner's tracker, so
        # counting that one reported 0 access points at the end of a rehearsal.
        if was_simulating and self.sim_tracker is not None:
            total = len(self.sim_tracker.discovered_aps)
        else:
            total = len(self.wifi.get_discovered_aps())

        self.emit("scan_stopped", {"total_aps": total, "simulated": was_simulating})
        logger.info("Survey stopped by stop_scan: mission %s, %d access points%s",
                    getattr(self, "_survey_mission_id", None), total,
                    " (simulated)" if was_simulating else "")
        self.simulator = None
        self.sim_tracker = None

    def _wifi_loop(self, run=None, stop=None):
        """Background loop for OS Wi-Fi Scans.

        Wrapped so a single exception cannot silently kill scanning: the loop
        used to die without a trace while self.scanning stayed True, which made
        every later Start look like a dead button.
        """
        try:
            self._wifi_loop_inner(run, stop)
        except Exception as e:
            if not self._run_live(run):
                logger.debug("Wi-Fi loop of a finished run raised", exc_info=True)
                return  # a finished run's loop must not end the current one
            try:
                self._halt_survey()
            except Exception:
                # `scanning` is already false; the UI must still hear the stop.
                logger.exception("Survey: releasing the hardware after the abort failed")
            self._wait_for_publishing()
            total = len(self.wifi.get_discovered_aps())
            logger.exception("Survey aborted: Wi-Fi scan loop stopped on an exception "
                             "(mission %s, %d access points)",
                             getattr(self, "_survey_mission_id", None), total)
            self.emit("scan_error", {"message": f"Wi-Fi scan loop stopped: {e}"})
            self.emit("scan_stopped", {"total_aps": total, "aborted": True})

    def _wifi_loop_inner(self, run=None, stop=None):
        notifier = None
        if not self.simulating:
            # FIX: Initialize PyWiFi inside the thread context to avoid Windows COM threading issues!
            import pywifi
            self.wifi.wifi = pywifi.PyWiFi()
            self.wifi.set_interface(getattr(self, 'target_interface_name', None))
            self._say_adapter_fallback()
            self.wifi.start()
            notifier = self._open_scan_notifier()
            # Started here, once this run's first adapter is chosen: started
            # beside this thread, it could read the previous run's adapter and
            # scan the one this run is about to use a second time.
            from scanner.adapter_cal import RssiCalibrator
            self._calibrator = RssiCalibrator()
            threading.Thread(target=self._extra_adapters_loop, args=(run, stop, self._calibrator),
                             daemon=True, name="wifi-extra-watch").start()
        try:
            self._wifi_cycles(run, stop, notifier)
        finally:
            if notifier is not None:
                try:
                    notifier.close()
                except Exception:
                    logger.debug("scan notifier did not close", exc_info=True)

    def _say_adapter_fallback(self):
        """Warn when the adapter chosen in Settings is missing and another scans."""
        missing = getattr(self.wifi, "fallback_from", None)
        if missing and self.wifi.iface is not None:
            self.emit("scan_error", {
                "message": (
                    f"The adapter chosen in Settings ({missing}) was not found, so this survey "
                    f"is scanning with {self.wifi.iface.name()} instead. A different adapter "
                    "hears with a different sensitivity, which moves the estimated positions; "
                    "stop and reconnect it if this survey should use it."
                ),
                "recoverable": True,
                "adapter_fallback": True,
            })
            logger.warning("Survey: adapter %s not found, scanning with %s instead",
                           missing, self.wifi.iface.name())

    def _find_wifi_interface(self):
        """Look for an adapter again, as Start does. True when there is one now.

        The loop said "retrying every 5 s" for a survey started with no adapter,
        but only re-read the interface picked at Start, so a USB adapter plugged
        in afterwards was never scanned with until Stop and Start.
        """
        try:
            self.wifi.set_interface(getattr(self, 'target_interface_name', None))
        except Exception:
            logger.debug("Wi-Fi interfaces could not be listed", exc_info=True)
            return False
        if not self.wifi.has_interface():
            return False
        logger.info("Survey: Wi-Fi interface %s found; scanning", self.wifi.iface.name())
        if getattr(self, "_no_iface_logged", False):
            # The end of the outage "No Wi-Fi interface found" began. The app
            # used to take the first network heard for it, so an empty road
            # driven with a working adapter counted as still without one.
            self.emit("scan_error", {
                "message": f"A Wi-Fi adapter was found; the survey is scanning with {self.wifi.iface.name()}.",
                "recovered": True,
            })
        self._say_adapter_fallback()
        return True

    def _open_scan_notifier(self):
        """The scanned adapter's scan-complete notices, or None to wait the interval."""
        try:
            from scanner.wlan_api import ScanNotifier
            guid_of = getattr(self.wifi, "_iface_guid", None)
            notifier = ScanNotifier(guid_of() if callable(guid_of) else None)
            if notifier.open():
                return notifier
        except Exception:
            logger.debug("scan notifier unavailable", exc_info=True)
        logger.info("Wi-Fi: no scan-complete notices; reading on the scan interval")
        return None

    def _wait_for_scan(self, notifier, stop, interval):
        """
        Wait for the scan just asked for to finish. True when the adapter said so.

        It slept the whole interval, then another half second after reading: about
        4 s a cycle at the default 3 s, while a scan takes 2-3 s. Now the results
        are read as soon as the adapter says the scan is done. Until it has said so
        once, this waits no longer than the interval, as before, so an adapter whose
        driver sends no notice loses nothing.
        """
        if notifier is None:
            self._run_wait(stop, interval)
            return False
        timeout = SCAN_COMPLETE_TIMEOUT_S if notifier.heard else interval
        return notifier.wait(timeout, stop)

    def _note_scan_health(self, health, outcome):
        """Feed one cycle to the stall check; say so when the radio stalls or is back.

        Once per transition. Recording carries on either way: a radio that
        comes back on its own is worth every reading it takes afterwards.
        """
        change = health.record(outcome)
        if change is None:
            return
        kind, payload = change
        if self._cover_said == "yes":
            # Said of the first adapter only: the survey goes on hearing.
            if kind == "stalled":
                stopped = "has stopped" if payload["certain"] else "may have stopped"
                payload["message"] = (
                    f"The first Wi-Fi adapter {stopped} scanning: {payload['why']}. "
                    "The other one is still scanning, so the survey carries on with it.")
            else:
                payload["message"] = "The first Wi-Fi adapter is scanning again."
        if kind == "stalled":
            self.emit("scan_stalled", payload)
            logger.warning(
                "Survey: Wi-Fi scanning stalled (mission %s): reason %s, %d cycles over %.0f s, "
                "WlanScan refused %d, scan-complete notices missed %d, scans failed %d, last code %s",
                getattr(self, "_survey_mission_id", None), payload["reason"], payload["cycles"],
                payload["seconds"], payload["refused_requests"], payload["notice_timeouts"],
                payload["failed_scans"], payload["error_code"] or "none")
        else:
            self.emit("scan_resumed", payload)
            logger.info("Survey: Wi-Fi scanning resumed after %s s (%d cycles)",
                        payload["stalled_seconds"], payload["stalled_cycles"])

    def _note_cover(self, run, name, scanning, last_good):
        """Whether an extra adapter is scanning, told to the app when it changes.

        A stretch the first adapter was stalled on was put down as driven with
        nothing listening although a second one was completing scans there and
        heard nothing, because there was nothing. The app sets this against the
        first adapter's faults (`src/lib/engineEvents/wifiFaults.ts`). With
        several extra adapters the best one counts. `last_good` is when this one
        last completed a scan: a stop is only known some cycles later.
        """
        with self._cover_lock:
            if not self._run_live(run):
                return
            self._extra_cover = {**self._extra_cover, name: scanning}
            states = self._extra_cover.values()
            best = next((s for s in ("yes", "unsure") if s in states), "no")
            if best == self._cover_said:
                return
            self._cover_said = best
            self.emit("extra_adapter", {
                "name": name, "state": "cover", "scanning": best,
                "seconds": 0.0 if best == "yes" else round(time.monotonic() - last_good, 1),
            })
        logger.info("Survey: an extra adapter scanning beside the first: %s (%s)", best, name)

    def _wifi_cycles(self, run, stop, notifier):
        # Whether the radio is actually scanning; see `scanner.scan_health`.
        health = ScanHealth()
        while self._run_live(run):
            if self.simulating:
                # The scenario drives both position and signal. Fixes go through
                # _validate_gps like a real receiver's so the rehearsal exercises
                # the same quality gate.
                sim_fix = self.simulator.fix()
                lat, lon = self._validate_gps(
                    sim_fix["latitude"], sim_fix["longitude"], sim_fix["hdop"]
                )
                results = []
                for raw in self.simulator.observe():
                    # Built by the same tracker the live scanner uses, so trend —
                    # which is what pins an AP on the map — behaves identically.
                    results.append(self.sim_tracker.build(
                        bssid=raw["bssid"],
                        ssid=raw["ssid"],
                        vendor=raw["vendor"],
                        encryption=raw["encryption"],
                        is_vulnerable=raw["is_vulnerable"],
                        rssi=raw["rssi"],
                        frequency=raw["frequency"],
                    ))
                if self._run_live(run) and results:
                    self._publish_aps(results, lat, lon, simulated=True, run=run)
                self._run_wait(stop, getattr(self, 'scan_interval', 2.0))
                continue

            # Hardware Mode
            if not self.wifi.has_interface():
                if not self._find_wifi_interface():
                    self.emit("error", {"message": "No Wi-Fi interface found. Enable simulator."})
                    # Emitted every cycle; logged once until an interface is back.
                    if not getattr(self, "_no_iface_logged", False):
                        self._no_iface_logged = True
                        logger.warning("Survey: no Wi-Fi interface found; retrying every 5 s")
                    self._run_wait(stop, 5)
                    continue
                if notifier is not None:
                    # Opened with no adapter to name, it hears every adapter.
                    notifier.select(self.wifi._iface_guid())
            self._no_iface_logged = False

            # The interval is the gap between scan requests -- what the probe
            # traffic costs, as Settings says -- not a sleep before every read.
            interval = getattr(self, 'scan_interval', 3.0)
            asked_at = time.monotonic()
            if notifier is not None:
                notifier.arm()
            # Whether this driver has been seen to send scan-complete notices:
            # only then is a missing one evidence that the scan did not finish.
            notices_known = notifier is not None and notifier.heard > 0
            failed_before = notifier.failed if notifier is not None else 0
            rc = self.wifi.trigger_scan()
            if rc not in (None, 0):
                # Refused: there is no scan to wait for. The interval wait at
                # the end of the cycle still paces the next request.
                completed = None
                logger.debug("Survey: WlanScan refused: %s", describe_scan_error(rc))
            else:
                done = self._wait_for_scan(notifier, stop, interval)
                completed = True if done else (False if notices_known else None)
            if not self._run_live(run):
                break
            scan_failed = notifier is not None and notifier.failed > failed_before
            
            # Fetch GPS *AFTER* the scan so coordinates aren't behind the car!
            fix = self.gps.get_position()
            raw_lat = fix['latitude'] if fix else None
            raw_lon = fix['longitude'] if fix else None
            hdop = (fix.get('hdop') if fix else None)
            
            # GPS QUALITY + OUTLIER DETECTION
            lat, lon = self._validate_gps(raw_lat, raw_lon, hdop,
                                          fix_id=fix.get('timestamp') if fix else None)
            # At the time the fix was taken, not now. `get_position` returns the
            # latest fix for up to eight seconds; recorded as "now" it placed
            # every reading heard during a GPS dropout at the last point before
            # it, where the rule is that such a reading gets no position. The
            # GPS loop records the same fix too; a duplicate at its own time is
            # harmless, one at a later time is not.
            fix_time = self._fix_time(fix)
            if fix_time is not None:
                self._record_fix(lat, lon, when=fix_time, quality=self._fix_quality(fix))
            
            results = self.wifi.get_results()
            calibrator = getattr(self, "_calibrator", None)
            if calibrator is not None and results:
                calibrator.note_reference(results)

            # A scan that could not read the radio is not a scan that found
            # nothing. Reported once per transition rather than every cycle, so
            # a persistent driver fault does not bury the feed.
            wifi_error = getattr(self.wifi, "last_error", None)
            if wifi_error:
                if getattr(self, "_wifi_error_reported", None) != wifi_error:
                    self._wifi_error_reported = wifi_error
                    self.emit("scan_error", {
                        "message": (
                            f"The wireless interface returned no scan results: {wifi_error}. "
                            "This is a fault in the adapter or its driver, not an observation "
                            "about the networks around you — nothing here means the spectrum is "
                            "empty."
                        ),
                        "recoverable": True,
                    })
                    logger.warning("Survey: the wireless interface returned no scan results: %s",
                                   wifi_error)
            elif getattr(self, "_wifi_error_reported", None):
                self._wifi_error_reported = None
                self.emit("scan_error", {
                    "message": "The wireless interface is returning scan results again.",
                    "recovered": True,
                })
                logger.info("Survey: the wireless interface is returning scan results again")

            if wifi_error:
                # Nothing was asked of the radio's health meanwhile, so bad
                # cycles from before the fault are not one run with the ones
                # after it. A stall already said stays open until it is over.
                if health.state is None:
                    health.reset()
            else:
                # A lost adapter is `scan_error`'s to report, above; this is
                # the radio that is there but has stopped scanning.
                self._note_scan_health(health, CycleOutcome(
                    request_rc=rc, completed=completed, failed=scan_failed,
                    fresh=len(results or ()), stale=getattr(self.wifi, "stale_skipped", 0) or 0))

            if self._run_live(run) and results:
                self._publish_aps(results, lat, lon, simulated=False, run=run)

            # The next scan once the interval since this one was asked for has
            # passed; at once when the scan itself took longer.
            self._run_wait(stop, max(0.0, interval - (time.monotonic() - asked_at)))

    def _extra_adapters_loop(self, run, stop, calibrator):
        """
        Scan with every other Wi-Fi adapter too, each on its own thread.

        One adapter is heard from about every three seconds and no faster,
        which at driving speed is a few readings per access point. Each extra
        adapter scans on its own schedule; its readings are put on the first
        adapter's scale by `calibrator` (see `scanner.adapter_cal`) and
        published like the first's. Nothing to set up: an adapter that is there
        is used, and one plugged in mid-survey joins within
        `EXTRA_ADAPTER_POLL_S`.
        """
        from scanner import wlan_api
        workers = {}
        try:
            while self._run_live(run):
                primary = wlan_api._guid_key(self.wifi._iface_guid())
                if primary is None:
                    # No first adapter yet (a survey started with none). Every
                    # adapter would look extra, and the one plugged in would be
                    # scanned here and again once the first loop picks it up.
                    self._run_wait(stop, EXTRA_ADAPTER_POLL_S)
                    continue
                try:
                    adapters = wlan_api.current_connections() or []
                except Exception:
                    logger.debug("Wi-Fi adapters could not be listed", exc_info=True)
                    adapters = []
                for a in adapters:
                    guid = wlan_api._guid_key(a.get("guid"))
                    if not guid or guid == primary or not a.get("description"):
                        continue
                    worker = workers.get(guid)
                    if worker is not None and worker.is_alive():
                        continue
                    worker = threading.Thread(target=self._extra_adapter_loop,
                                              args=(a["description"], run, stop, calibrator),
                                              daemon=True, name="wifi-extra")
                    workers[guid] = worker
                    worker.start()
                self._run_wait(stop, EXTRA_ADAPTER_POLL_S)
        except Exception:
            logger.exception("Survey: the watch for extra Wi-Fi adapters stopped")

    def _extra_adapter_loop(self, name, run, stop, calibrator):
        """One extra adapter's scans, until the run ends or the adapter goes."""
        from scanner import wlan_api
        from scanner.wifi import WiFiScanner
        from scanner.wlan_api import ScanNotifier
        reference = self.wifi.iface.name() if self.wifi.iface is not None else "the first adapter"
        scanner = WiFiScanner(name)
        if scanner.iface is None or scanner.fallback_from:
            return  # listed a moment ago, gone now
        mine = wlan_api._guid_key(scanner._iface_guid())
        scanner.tracker = self.wifi.tracker
        scanner.direct_only = True
        scanner.adjust_reading = calibrator.adjust
        scanner.skip_heard_before = getattr(self, "_skip_heard_before", None)
        scanner.start()
        notifier = ScanNotifier(scanner._iface_guid())
        if not notifier.open():
            notifier = None
        logger.info("Survey: also scanning with %s; its readings are put on %s's scale", name, reference)
        self.emit("extra_adapter", {
            "name": name, "state": "scanning", "reference": reference,
            "message": (f"Also scanning with {name}. Its readings join the survey once it and "
                        f"{reference} have heard the same networks (usually within a minute), "
                        f"adjusted to {reference}'s signal scale."),
        })
        calibrated = {}
        # Plugged back in, this adapter paired nothing while it was out: each
        # band not yet calibrated waits again rather than going in on its own
        # scale because its first wait ran out meanwhile.
        calibrator.restart_wait()
        paused = False
        # Whether this adapter's scans count for the survey (`_note_cover`):
        # not before one of its readings has gone in, nor while a band's are
        # held back, since a network it heard then would not be recorded.
        health, joined, cover, last_good = ScanHealth(), False, "no", time.monotonic()
        try:
            while self._run_live(run):
                interval = getattr(self, "scan_interval", 3.0)
                asked_at = time.monotonic()
                if mine is not None and wlan_api._guid_key(self.wifi._iface_guid()) == mine:
                    # The first loop now scans this adapter itself (it took the
                    # first one that came, or the chosen one went). Scanned
                    # here too, every reading would be published twice and the
                    # adapter calibrated against itself.
                    logger.info("Survey: %s is now the first adapter; its extra scan stops", name)
                    return
                if getattr(self.wifi, "adapter_missing", False):
                    # The first adapter's own message says nothing is recorded
                    # until it is back; readings on its scale with it gone
                    # would contradict that.
                    paused = True
                    cover = "no"
                    self._note_cover(run, name, cover, last_good)
                    health.reset()
                    self._run_wait(stop, interval)
                    continue
                if paused:
                    # The first adapter is back. Nothing was paired while it
                    # was gone, so the wait starts again, as on a replug.
                    paused = False
                    calibrator.restart_wait()
                if notifier is not None:
                    notifier.arm()
                notices_known = notifier is not None and notifier.heard > 0
                failed_before = notifier.failed if notifier is not None else 0
                completed = None
                rc = scanner.trigger_scan()
                if rc in (None, 0):
                    done = self._wait_for_scan(notifier, stop, interval)
                    completed = True if done else (False if notices_known else None)
                if not self._run_live(run):
                    break
                results = scanner.get_results()
                if getattr(scanner, "adapter_missing", False):
                    logger.info("Survey: %s was disconnected; carrying on with %s", name, reference)
                    self.emit("extra_adapter", {
                        "name": name, "state": "lost", "reference": reference,
                        "message": f"{name} was disconnected; the survey carries on with {reference}.",
                    })
                    return
                if results and self._run_live(run):
                    self._publish_aps(results, None, None, simulated=False, run=run)
                    joined = True
                outcome = CycleOutcome(
                    request_rc=rc, completed=completed,
                    failed=notifier is not None and notifier.failed > failed_before,
                    fresh=len(results or ()), stale=getattr(scanner, "stale_skipped", 0) or 0)
                health.record(outcome)
                if not joined or calibrator.holding():
                    cover = "no"
                elif outcome.verdict()[0] == "good":
                    cover, last_good = "yes", time.monotonic()
                elif health.state is not None:
                    cover = "unsure" if health.state == "unsure" else "no"
                self._note_cover(run, name, cover, last_good)
                now = calibrator.describe()
                for band, (offset, samples) in now.items():
                    if band not in calibrated:
                        logger.info("Survey: %s on %s is %+.1f dB from %s (%d paired readings)",
                                    name, band, -offset, reference, samples)
                calibrated = now
                # Once per band per run: the run's calibrator remembers what
                # was said, so a replug does not say it again.
                for band in calibrator.newly_uncalibrated():
                    self._say_uncalibrated(name, reference, band, calibrator.pairs(band))
                self._run_wait(stop, max(0.0, interval - (time.monotonic() - asked_at)))
        except Exception:
            logger.exception("Survey: scanning with %s stopped", name)
        finally:
            self._note_cover(run, name, "no", last_good)
            scanner.stop()
            if notifier is not None:
                try:
                    notifier.close()
                except Exception:
                    logger.debug("scan notifier did not close", exc_info=True)

    def _say_uncalibrated(self, name, reference, band, pairs):
        """Once per band per run: the second adapter's readings there joined
        short of a full calibration, on `pairs` samples (none: on its own scale).

        The calibrator recorded it and nothing read it, so readings that could
        be several dB off the first adapter's went into the survey unsaid. And
        with a few samples it said the adapters had heard nothing in common,
        which is not what a few means.
        """
        band_name = {"2.4G": "2.4 GHz", "5G": "5 GHz", "6G": "6 GHz"}.get(band, band)
        if pairs:
            logger.warning("Survey: %s on %s published on %d paired reading(s) with %s, fewer than "
                           "%d within %.0f s", name, band, pairs, reference, MIN_PAIRS, CALIBRATION_WAIT_S)
            those = "that one" if pairs == 1 else f"those {pairs}"
            message = (f"{name} and {reference} have heard the same {band_name} networks at the same "
                       f"moments only {pairs} {'time' if pairs == 1 else 'times'}, so {name}'s "
                       f"{band_name} readings join the survey adjusted to {reference}'s signal scale "
                       f"by an estimate from {those}, refined as more come in. Positions worked out "
                       "from them may be less accurate meanwhile.")
        else:
            logger.warning("Survey: %s on %s published uncalibrated: no readings paired with %s "
                           "within %.0f s", name, band, reference, CALIBRATION_WAIT_S)
            message = (f"{name} and {reference} have not heard the same {band_name} networks at the "
                       f"same moments, so {name}'s {band_name} readings join the survey on its own "
                       "signal scale until they do. Positions worked out from them may be less accurate.")
        self.emit("extra_adapter", {
            "name": name, "state": "uncalibrated", "band": band, "reference": reference,
            "pairs": pairs, "message": message,
        })

    def _handle_set_scan_interval(self, data):
        """Change the interval of a running scan.

        It was read only from `start_scan`, so moving the slider in Settings
        during a survey changed the number on screen and nothing else until the
        scan was stopped and started again. The scan loop reads the attribute
        on every cycle, so setting it is enough.
        """
        self.scan_interval = self._bounded_float(
            (data or {}).get("scan_interval"), getattr(self, "scan_interval", 3.0), 0.5, 300.0)

    def _publish_aps(self, results, lat, lon, simulated, run=None):
        """Stamp position, score for rogue APs and emit one batch.

        Shared by the live scan and the simulator on purpose: a rehearsal that
        went through a different publish path would not rehearse the verdicts,
        the position stamping or the batch shape the report is built from.

        With `run`, nothing is published once that run has ended, checked
        under the lock: a second adapter's loop that saw its run live before
        Stop could otherwise wait here and publish after `scan_stopped`, or
        into the next run's rogue-AP cache.
        """
        with self._publish_lock:
            if run is not None and not self._run_live(run):
                return
            self._publish_aps_locked(results, lat, lon, simulated)

    def _wait_for_publishing(self):
        """Let a batch being published finish, so none follows `scan_stopped`.

        `scanning` is already false when this is called, so a loop that takes
        the lock after it publishes nothing (`_publish_aps` with its run).
        """
        with self._publish_lock:
            pass

    def _publish_aps_locked(self, results, lat, lon, simulated):
        for ap in results:
            # Stamp the position the reading was heard at, when the OS says when
            # that was (WLAN API). Otherwise the cycle's own fix, as before.
            # Frontend handles peak tracking to pin at closest approach.
            #
            # A fresh reading goes through the fix history too. It used to take
            # the cycle's fix, which `get_position` hands back for up to eight
            # seconds after the receiver stops: for the first eight seconds of a
            # dropout every reading heard was placed at the last point before
            # it, up to ~90 m behind the car at 40 km/h. The history places it
            # only when a fix is within `_FIX_MATCH_S` of when it was heard.
            heard_at = ap.get('heard_at')
            if not simulated and heard_at is not None:
                pos = self._position_at(heard_at)
                ap['latitude'], ap['longitude'] = pos if pos else (None, None)
                # Which fix that was, so the reading is stored with its HDOP
                # and time rather than the latest fix the UI happened to hold.
                if pos:
                    ap.update(self._fix_near(heard_at))
            else:
                ap['latitude'] = lat
                ap['longitude'] = lon
            ap['simulated'] = simulated

        # Rogue-AP scoring runs over the APs heard recently, not just this
        # batch: a twin is only visible relative to its peers, so a per-batch
        # view would miss pairs split across scans. "Recently" is
        # evil_twin.PEER_WINDOW_S -- it used to be every AP of the session,
        # so on a drive an SSID heard kilometres apart was scored as a clone.
        # Copies, stamped with when and in which cycle they were heard; the
        # stamps stay out of the batch the UI receives.
        now = time.monotonic()
        self._publish_cycle = getattr(self, "_publish_cycle", 0) + 1
        for ap in results:
            if ap.get('bssid'):
                heard = dict(ap, _seen_at=now, _cycle=self._publish_cycle)
                # A reading whose security could not be read (a beacon the
                # driver returned cut short) does not undo the one before it,
                # as in the store and the database.
                before = self._ap_cache.get(ap['bssid']) or {}
                if not heard.get('encryption') and before.get('encryption'):
                    heard.update({k: before.get(k) for k in ('encryption', 'auth_type', 'cipher')})
                self._ap_cache[ap['bssid']] = heard
        # pop, not del: purge_data rebinds _ap_cache from the stdin thread, and
        # a KeyError here would end the survey as aborted.
        for bssid in [b for b, a in self._ap_cache.items()
                      if now - a.get("_seen_at", now) > evil_twin.PEER_WINDOW_S]:
            self._ap_cache.pop(bssid, None)
        try:
            verdicts = evil_twin.analyze(list(self._ap_cache.values()), now=now)
            for ap in results:
                verdict = verdicts.get(ap.get('bssid'))
                if verdict:
                    ap['is_evil_twin'] = verdict['is_evil_twin']
                    ap['rogue_verdict'] = verdict['verdict']
                    ap['rogue_score'] = verdict['score']
                    ap['rogue_indicators'] = verdict['indicators']
        except Exception as e:
            # Analysis must never take the scan down with it.
            self.emit("error", {"message": f"Rogue AP analysis failed: {e}"})

        # Underscored fields (the beacon's TSF uptime and element fingerprint)
        # are the scorer's inputs, read from the cached copies above. The
        # indicator they raise states its own evidence; the raw values are not
        # published or stored.
        for ap in results:
            for key in [k for k in ap if k.startswith("_")]:
                del ap[key]

        self.emit("aps_batch", {"aps": results, "total": len(results)})
