"""
The wardriving survey: starting and stopping it, the Wi-Fi loop and what it
publishes (with the evil-twin verdicts), the GPR heatmap, and the WPS check.

Part of `IPCHandler` (`ipc/handler.py`), split out by subject: the dispatch
table there routes to these methods by name.
"""
import logging
import threading
import time

from scanner import evil_twin

logger = logging.getLogger('ewac.ipc')

#: How long to wait for the adapter to say a scan has finished, once it has been
#: seen to say so. Windows requires a driver to complete a scan within 4 s
#: (`WlanScan`); the BE200 this was measured on took 2.2-3.3 s.
SCAN_COMPLETE_TIMEOUT_S = 4.0


class SurveyMixin:
    # _handle_status is defined below (after _gps_loop) with full GPS/WiFi status

    def _handle_start_scan(self, data):
        if self.scanning:
            # Returning silently here made the Start button look broken whenever
            # a scan thread had died but self.scanning was still True.
            self.emit("scan_error", {"message": "A scan is already running. Stop it before starting another."})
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

        mission_id = data.get("mission_id", "unknown")
        com_port = data.get("com_port", "COM3")
        baud_rate = self._bounded_int(data.get("baud_rate"), 9600, 300, 921600)
        use_simulator = data.get("simulate", False)
        interface_name = data.get("interface_name", None)
        # Straight into time.sleep() in the scan loop. A negative value raises
        # ValueError there and kills the loop; infinity or a very large one is a
        # scan that never ticks again and a Stop button with nothing to stop.
        self.scan_interval = self._bounded_float(data.get("scan_interval"), 3.0, 0.5, 300.0)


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
                # still worth collecting, but say plainly what was lost.
                self.emit("gps_error", {"message": gps_message, "port": com_port})
                self.emit("diagnostic_log", {"message": f"[GPS ERROR] {gps_message}"})
                logger.warning("GPS unavailable: %s", gps_message)
            else:
                logger.info("GPS: %s", gps_message)

        self.emit("scan_started", {"mission_id": mission_id, "mode": "simulator" if use_simulator else "hardware"})

        # Start background loop threads, each bound to this run.
        #
        # Stop waited two seconds for a loop that could be asleep for the
        # whole scan interval (up to 300 s). A loop still asleep at Stop woke
        # after the next Start, saw `scanning` true again and carried on: two
        # Wi-Fi loops sharing one pywifi object, two GPS loops splitting one
        # serial port's sentences between them. A loop now runs only while its
        # run is the current one, and sleeps on an event Stop sets.
        self._scan_run = getattr(self, "_scan_run", 0) + 1
        self._scan_stop = threading.Event()
        run = (self._scan_run, self._scan_stop)
        self.wifi_thread = threading.Thread(target=self._wifi_loop, args=run, daemon=True)
        self.gps_thread = threading.Thread(target=self._gps_loop, args=run, daemon=True)
        self.wifi_thread.start()
        self.gps_thread.start()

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

    def _handle_stop_scan(self, data):
        was_simulating = self.simulating
        self.scanning = False
        stop = getattr(self, "_scan_stop", None)
        if stop is not None:
            stop.set()
        self.wifi.stop()
        self.gps.stop()
        
        if self.wifi_thread:
            self.wifi_thread.join(timeout=2)
        if self.gps_thread:
            self.gps_thread.join(timeout=2)

        # A simulated survey never touches the live scanner's tracker, so
        # counting that one reported 0 access points at the end of a rehearsal.
        if was_simulating and self.sim_tracker is not None:
            total = len(self.sim_tracker.discovered_aps)
        else:
            total = len(self.wifi.get_discovered_aps())

        self.emit("scan_stopped", {"total_aps": total, "simulated": was_simulating})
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
                return  # a finished run's loop must not end the current one
            self.scanning = False
            self.emit("scan_error", {"message": f"Wi-Fi scan loop stopped: {e}"})
            self.emit("scan_stopped", {"total_aps": len(self.wifi.get_discovered_aps()), "aborted": True})

    def _wifi_loop_inner(self, run=None, stop=None):
        notifier = None
        if not self.simulating:
            # FIX: Initialize PyWiFi inside the thread context to avoid Windows COM threading issues!
            import pywifi
            self.wifi.wifi = pywifi.PyWiFi()
            self.wifi.set_interface(getattr(self, 'target_interface_name', None))
            self.wifi.start()
            notifier = self._open_scan_notifier()
        try:
            self._wifi_cycles(run, stop, notifier)
        finally:
            if notifier is not None:
                try:
                    notifier.close()
                except Exception:
                    logger.debug("scan notifier did not close", exc_info=True)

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

    def _wifi_cycles(self, run, stop, notifier):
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
                    self._publish_aps(results, lat, lon, simulated=True)
                self._run_wait(stop, getattr(self, 'scan_interval', 2.0))
                continue

            # Hardware Mode
            if not self.wifi.has_interface():
                self.emit("error", {"message": "No Wi-Fi interface found. Enable simulator."})
                self._run_wait(stop, 5)
                continue

            # The interval is the gap between scan requests -- what the probe
            # traffic costs, as Settings says -- not a sleep before every read.
            interval = getattr(self, 'scan_interval', 3.0)
            asked_at = time.monotonic()
            if notifier is not None:
                notifier.arm()
            self.wifi.trigger_scan()
            self._wait_for_scan(notifier, stop, interval)
            if not self._run_live(run):
                break
            
            # Fetch GPS *AFTER* the scan so coordinates aren't behind the car!
            fix = self.gps.get_position()
            raw_lat = fix['latitude'] if fix else None
            raw_lon = fix['longitude'] if fix else None
            hdop = (fix.get('hdop') if fix else None)
            
            # GPS QUALITY + OUTLIER DETECTION
            lat, lon = self._validate_gps(raw_lat, raw_lon, hdop)
            # At the time the fix was taken, not now. `get_position` returns the
            # latest fix for up to eight seconds; recorded as "now" it placed
            # every reading heard during a GPS dropout at the last point before
            # it, where the rule is that such a reading gets no position. The
            # GPS loop records the same fix too; a duplicate at its own time is
            # harmless, one at a later time is not.
            fix_time = self._fix_time(fix)
            if fix_time is not None:
                self._record_fix(lat, lon, when=fix_time)
            
            results = self.wifi.get_results()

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
            elif getattr(self, "_wifi_error_reported", None):
                self._wifi_error_reported = None
                self.emit("scan_error", {
                    "message": "The wireless interface is returning scan results again.",
                    "recovered": True,
                })

            if self._run_live(run) and results:
                self._publish_aps(results, lat, lon, simulated=False)

            # The next scan once the interval since this one was asked for has
            # passed; at once when the scan itself took longer.
            self._run_wait(stop, max(0.0, interval - (time.monotonic() - asked_at)))

    def _handle_set_scan_interval(self, data):
        """Change the interval of a running scan.

        It was read only from `start_scan`, so moving the slider in Settings
        during a survey changed the number on screen and nothing else until the
        scan was stopped and started again. The scan loop reads the attribute
        on every cycle, so setting it is enough.
        """
        self.scan_interval = self._bounded_float(
            (data or {}).get("scan_interval"), getattr(self, "scan_interval", 3.0), 0.5, 300.0)

    def _publish_aps(self, results, lat, lon, simulated):
        """Stamp position, score for rogue APs and emit one batch.

        Shared by the live scan and the simulator on purpose: a rehearsal that
        went through a different publish path would not rehearse the verdicts,
        the position stamping or the batch shape the report is built from.
        """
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
                self._ap_cache[ap['bssid']] = dict(ap, _seen_at=now, _cycle=self._publish_cycle)
        for bssid in [b for b, a in self._ap_cache.items()
                      if now - a.get("_seen_at", now) > evil_twin.PEER_WINDOW_S]:
            del self._ap_cache[bssid]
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

        self.emit("aps_batch", {"aps": results, "total": len(results)})

    def _handle_run_gpr(self, data):
        """
        Receives raw RSSI measurements from the frontend and runs GPR analysis.
        data format:
        {
            "bssid": "00:11:...",
            "measurements": [{"lat": 13.1, "lon": 100.1, "rssi": -55}, ...],
            "grid_resolution": 100
        }
        """
        bssid = data.get("bssid")
        measurements = data.get("measurements", [])
        # The search is O(n^2) in this number: the default is 10,000 cells and
        # the ceiling is 160,000. 10,000 would have been a hundred million.
        grid_res = self._bounded_int(data.get("grid_resolution"), 100, 10, 400)

        if not bssid or not measurements or not isinstance(measurements, list):
            self.emit("gpr_error", {"message": "Missing BSSID or measurements"})
            return

        def run():
            from scanner.gpr_engine import calculate_gpr_location
            try:
                self.emit("diagnostic_log", {"message": f"[GPR] Initiating matrix for {bssid} with {len(measurements)} points..."})
                result = calculate_gpr_location(measurements, grid_resolution=grid_res)
                if result:
                    self.emit("gpr_result", {"bssid": bssid, **result})
                    self.emit("diagnostic_log", {"message": f"[GPR] Analysis complete for {bssid}. Peak RSSI: {result['peak_rssi']:.1f}"})
                else:
                    self.emit("gpr_error", {"bssid": bssid, "message": "GPR analysis failed or insufficient data"})
            except Exception as e:
                self.emit("gpr_error", {"bssid": bssid, "message": str(e)})

        self._gpr_jobs().put(run)

    _gpr_jobs_lock = threading.Lock()

    def _gpr_jobs(self):
        """
        The queue of GPR fits, worked through one at a time by a single thread.

        Each request had a thread of its own, and the UI asks for up to twenty
        APs at once: twenty fits, each cubic in its readings and using every
        core numpy has, fighting each other and the survey loops for the CPU.
        One after another they finish sooner in total, and the survey keeps
        its share of the machine.
        """
        with self._gpr_jobs_lock:
            jobs = getattr(self, "_gpr_queue", None)
            if jobs is None:
                import queue
                jobs = self._gpr_queue = queue.Queue()

                def work():
                    while True:
                        job = jobs.get()
                        try:
                            job()  # reports its own errors
                        except Exception:
                            logger.exception("GPR job failed")

                threading.Thread(target=work, daemon=True, name="gpr").start()
            return jobs

    def _handle_scan_wps(self, data):
        """Scan nearby beacons for WPS Information Elements."""
        interface = data.get("interface")
        # Also clamped inside the detector. Bounded here as well because this
        # is where the untrusted value arrives, and the detector should not be
        # the only thing standing between a message and a 10-hour sniff.
        duration = self._bounded_int(data.get("duration"), 8, 1, 120)
        self.wps_detector.scan(interface=interface, duration=duration)

    def _handle_stop_wps(self, data):
        """Stop an active WPS scan."""
        self.wps_detector.stop()
