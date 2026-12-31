"""
IPC message handler for Tauri sidecar communication.

`IPCHandler` holds what every command shares -- the scanners, `emit`, the input
validators -- and the dispatch table in `handle`. The commands themselves live
beside it, one subject per file:

    network.py     join, forget, saved profiles, network context
    lan_audit.py   the sweep and the inspections run on what it found
    hardware.py    interfaces, the hardware test, the antenna benchmark
    survey.py      the wardriving survey and its Wi-Fi loop
    gps_track.py   the GPS loop and the check each fix passes

What stays here is capability, CVE data, the engine log, the methodology,
status, purge and shutdown.
"""
import sys
import json
import math
import logging
import threading
from datetime import datetime

logger = logging.getLogger("ewac.ipc")
from scanner.wifi import WiFiScanner
from scanner.lan import LANScanner
from scanner.passive import PassiveAnalyzer
from scanner.smb_enum import SMBEnumerator
from scanner.vuln_engine import VulnEngine
from scanner.traceroute import TracerouteEngine
from scanner.vlan_detect import VLANDetector
from scanner.web_exposure import WebExposureScanner
from gps.reader import GPSReader
from scanner import evil_twin
from ipc.network import NetworkMixin
from ipc.lan_audit import LanAuditMixin
from ipc.hardware import HardwareMixin
from ipc.survey import SurveyMixin
from ipc.gps_track import GpsTrackMixin


def parse_command(line):
    """One line from stdin, as the command it holds. Raises json.JSONDecodeError.

    A leading byte-order mark (U+FEFF) is not part of the command. The app never
    writes one, but text piped to the engine by hand can begin with one (Windows
    PowerShell with a UTF-8 `$OutputEncoding` writes it), and such a command was
    refused as "Invalid JSON". An engine log held four of them.
    """
    return json.loads(line.strip().lstrip("\ufeff"))


class IPCHandler(NetworkMixin, LanAuditMixin, HardwareMixin, SurveyMixin, GpsTrackMixin):
    def __init__(self):
        self.scanning = False
        self.wifi = WiFiScanner()
        self.lan = LANScanner(self)
        self.passive = PassiveAnalyzer(self)
        self.smb_enum = SMBEnumerator(self.emit)
        self.web_exposure = WebExposureScanner(self.emit)
        self.vuln_engine = VulnEngine(self.emit)
        self.traceroute = TracerouteEngine(self.emit)
        self.vlan_detector = VLANDetector(self.emit)
        self.gps = GPSReader()

        self.wifi_thread = None
        self.gps_thread = None
        self.simulating = False
        #: Set while a simulated survey is running (see scanner/simulator.py).
        self.simulator = None
        self.sim_tracker = None
        self._ap_peaks = {}  # BSSID → peak raw RSSI (for Vistumbler-style location tracking)
        # Every AP seen this session, so rogue-AP scoring can compare an AP
        # against peers that appeared in an earlier scan cycle.
        self._ap_cache = {}
        
        # GPS Outlier Detection state
        self._last_valid_lat = None
        self._last_valid_lon = None
        self._last_valid_time = None
        self._max_speed_ms = 55.6  # 200 km/h in m/s (max believable speed)
        #: Consecutive fixes rejected as jumps. See _validate_gps: a baseline that
        #: is itself wrong rejects every true fix forever, so the run of
        #: rejections is counted and eventually believed.
        self._gps_rejects = 0
        #: Set while rejections are being reported, so one episode produces one
        #: message instead of one per fix.
        self._gps_reject_reported = False

        # Serializes writes to stdout. See emit().
        self._emit_lock = threading.Lock()

        # Guards the GPS outlier-detection state above, which the Wi-Fi loop and
        # the GPS loop both read and write. An interleaved read/write pair made
        # _haversine compare a latitude from one fix against a longitude and
        # timestamp from another, which either rejected a valid fix as a
        # >200 km/h jump (the AP is then stamped with no position at all) or
        # accepted a real jump.
        self._gps_state_lock = threading.Lock()

    @staticmethod
    def _bounded_int(value, default, low, high):
        """
        A frontend-supplied number, forced into a range the engine can survive.

        Numeric parameters arrived from the IPC message untyped and unchecked and
        went straight into subprocess arguments, sleeps and loop bounds. The
        worst of them was `max_hops`: `traceroute.py` derives its subprocess
        timeout as `max_hops * (timeout + 1) + 10`, so `max_hops = 10000` is an
        eight-hour blocking `subprocess.run` that nothing in the app can
        interrupt. A JSON *string* where a number was expected was equally bad —
        `str(timeout * 1000)` on `"2"` produces a 2000-character argument, and
        the arithmetic raises `TypeError` deep inside a worker thread rather
        than as a validation error at the boundary.

        Out-of-range and unparseable both fall back to the default rather than
        raising: a request with a silly number is a request to do the normal
        thing, not a reason to strand the UI waiting for an event that never
        comes.
        """
        try:
            n = int(float(value))
        except (TypeError, ValueError):
            return default
        return max(low, min(high, n))

    @staticmethod
    def _bounded_float(value, default, low, high):
        """As `_bounded_int`, where a fraction is meaningful.

        `scan_interval` is the case: it goes straight into `time.sleep()` in the
        scan loop, and 0.5 s is a legitimate request while an integer floor of 1
        would not be. Rounding it to an int would silently change behaviour the
        operator asked for, so the two helpers exist separately rather than one
        pretending to cover both.

        NaN and infinity fall back to the default: both survive `float()`, and
        `sleep(inf)` is a scan loop that never ticks again.
        """
        try:
            n = float(value)
        except (TypeError, ValueError):
            return default
        if not math.isfinite(n):
            return default
        return max(low, min(high, n))

    @staticmethod
    def _port_or_none(value):
        """A TCP port, or None when the value is not one.

        Refuses rather than clamps, unlike the two helpers above, because this
        is a *required* argument naming a target. Clamping 99999 to 65535 would
        quietly attack a port nobody asked about — for a missing optional knob
        "do the normal thing" is right, but for a target it is not.

        It also has to reject a non-numeric string, not merely a number out of
        range: the web exposure check interpolates the port into a URL
        (`f"{scheme}://{ip}:{port}"`), so a value like `80/..%2f` is a request
        path of the caller's choosing rather than a port at all.
        """
        try:
            n = int(str(value).strip())
        except (TypeError, ValueError):
            return None
        return n if 1 <= n <= 65535 else None

    def emit(self, event: str, data: dict = None):
        """
        Send one JSON message to Tauri via stdout.

        The lock is not optional. Every thread in this process emits through
        here: up to 100 LAN host workers, the Wi-Fi scan loop, the GPS loop, the
        three advanced-intel listeners, the passive sniffer, and every
        command handler that runs in its own thread.

        `TextIOWrapper.write` is not atomic with respect to its internal buffer,
        and write-then-flush is two operations regardless. Without this lock two
        emitters interleave and the pipe carries a spliced line; the Tauri side
        fails to parse it and drops that record entirely. The failure is silent
        and non-deterministic — a discovered host, or an evidence record, simply
        never appears — which makes it the worst class of defect for a tool whose
        output is evidence.

        Held only around the write, so no scanner is ever blocked on anything
        but the pipe.
        """
        message = {
            "event": event,
            "data": data or {},
            "ts": datetime.now().isoformat(),
        }
        line = json.dumps(message) + "\n"
        with self._emit_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def handle(self, message: dict):
        """Route incoming commands"""
        cmd = message.get("cmd")
        data = message.get("data", {})

        handlers = {
            "ping": self._handle_ping,
            "start_scan": self._handle_start_scan,
            "stop_scan": self._handle_stop_scan,
            "set_scan_interval": self._handle_set_scan_interval,
            "get_status": self._handle_status,
            "get_interfaces": self._handle_get_interfaces,
            "purge_data": self._handle_purge_data,
            "start_intrusion": self._handle_start_intrusion,
            "stop_intrusion": self._handle_stop_intrusion,
            "list_sweep_targets": self._handle_list_sweep_targets,
            "start_smb_enum": self._handle_start_smb_enum,
            "start_web_exposure": self._handle_start_web_exposure,
            "stop_web_exposure": self._handle_stop_web_exposure,
            "start_vuln_scan": self._handle_start_vuln_scan,
            "stop_vuln_scan": self._handle_stop_vuln_scan,
            "test_hardware": self._handle_test_hardware,
            "run_benchmark": self._handle_run_benchmark,
            "start_passive": self._handle_start_passive,
            "stop_passive": self._handle_stop_passive,
            "get_passive_summary": self._handle_get_passive_summary,
            # Phase 7: Advanced Recon
            "start_traceroute": self._handle_start_traceroute,
            "stop_traceroute": self._handle_stop_traceroute,
            "start_vlan_detect": self._handle_start_vlan_detect,
            "start_deep_ssl_scan": self._handle_start_deep_ssl_scan,
            # Hardware capability, CVE provenance, diagnostics
            "check_capabilities": self._handle_check_capabilities,
            "get_cve_info": self._handle_get_cve_info,
            "update_cve_db": self._handle_update_cve_db,
            "get_engine_log": self._handle_get_engine_log,
            "get_net_context": self._handle_get_net_context,
            "join_network": self._handle_join_network,
            "forget_network": self._handle_forget_network,
            "list_audit_profiles": self._handle_list_audit_profiles,
            "check_saved_profile": self._handle_check_saved_profile,
            "get_methodology": self._handle_get_methodology,
        }

        handler = handlers.get(cmd)
        if handler:
            # A handler that raises must not take the command loop down with it,
            # and must not leave the UI waiting for an event that never comes.
            try:
                handler(data)
            except Exception as e:
                self.emit("error", {
                    "message": f"Command '{cmd}' failed: {e}",
                    "command": cmd,
                })
        else:
            self.emit("error", {"message": f"Unknown command: {cmd}"})

    def _handle_check_capabilities(self, data):
        """Report what this adapter and driver stack can actually do.

        The UI gates the 802.11 controls on this. A capture that cannot succeed
        returns a null result indistinguishable from "the target is secure", so
        the operator has to know before they run it, not after.
        """
        # The adapter the operator selected, so the raw-socket test answers about
        # the interface the capture will really use rather than about whatever
        # carries the default route. See capability.check_raw_socket.
        interface_name = data.get("interface_name") or None

        def run():
            # No bare thread body.
            #
            # This had no try/except, so any raise -- a comtypes fault from the
            # adapter calls in `check_wifi_scan` is the realistic one -- killed
            # the thread silently. No `capabilities` event was ever emitted and
            # the UI's 802.11 gates stayed at whatever they held before, which
            # on first run is the permissive default.
            try:
                import capability
                self.emit("capabilities", capability.probe(interface_name))
            except Exception as e:
                logger.exception("capability probe failed")
                self.emit("capabilities_error", {
                    "message": (
                        f"The hardware capability probe failed: {e}. "
                        "The 802.11 controls stay disabled, because a probe that "
                        "did not finish is not evidence the hardware is ready."
                    ),
                    "interface_name": interface_name,
                })
        threading.Thread(target=run, daemon=True).start()

    def _handle_get_cve_info(self, data):
        from scanner.cve_db import describe_source
        self.emit("cve_info", describe_source())

    def _handle_update_cve_db(self, data):
        """Operator-initiated CVE refresh. Never automatic — see cve_feed.py."""
        api_key = data.get("api_key")

        def run():
            from scanner.cve_db import describe_source
            try:
                import cve_feed
                self.emit("cve_update_started", {"source": "NVD CVE API 2.0"})
                cve_feed.fetch_from_nvd(emit=self.emit, api_key=api_key)
                # The data in force, as `cve_info` describes it: what the fetch
                # returns counts the download without the seed under it, so one
                # data set had two sizes, before and after the next start.
                self.emit("cve_update_complete", describe_source())
            except Exception as e:
                # The previous snapshot stays in force; say so rather than
                # leaving the operator unsure what data they are now using.
                self.emit("cve_update_error", {
                    "message": str(e),
                    "retained": describe_source(),
                })
        threading.Thread(target=run, daemon=True).start()

    def _handle_get_engine_log(self, data):
        import logging_setup
        # Bounded: the tail is serialised into a single JSON line on the pipe,
        # so an unbounded request is a request to put the whole log file through
        # stdout in one write.
        self.emit("engine_log", logging_setup.tail(self._bounded_int(data.get("lines"), 200, 1, 5000)))

    def _handle_get_methodology(self, data):
        """Everything the report's method appendix needs to state."""
        from scanner.cve_db import describe_source
        import build_stamp
        import capability

        # The build, not the marketing version.
        #
        # This used to answer a hardcoded "0.1.0", which names every build ever
        # made. The report prefers whatever the engine reports over its own
        # fallback, so the build stamp added for exactly this purpose — git
        # describe, build time, frozen or from source — was shadowed in the
        # normal case where the engine is reachable, and the method appendix
        # printed "0.1.0" for a sidecar compiled days apart from the one that
        # produced the findings.
        #
        # A severity traced to a rule set is auditable only if the software that
        # applied it can be named. This names it.
        stamp = build_stamp.describe()
        identity = " · ".join(part for part in (
            stamp.get("version"),
            stamp.get("git_describe"),
            f"built {stamp['built_at']}" if stamp.get("built_at") else None,
            None if stamp.get("frozen") else "from source",
        ) if part)

        # Off the command loop. `capability.probe()` imports scapy, queries
        # services and opens raw sockets -- seconds, on the thread that reads
        # stdin, so a Stop sent meanwhile waited behind the report appendix.
        def run():
            try:
                self.emit("methodology", {
                    "engine_version": identity,
                    "engine_build": stamp,
                    "platform": sys.platform,
                    "cve_data": describe_source(),
                    "evil_twin": evil_twin.describe_methodology(),
                    "capabilities": capability.probe(),
                })
            except Exception as e:  # noqa: BLE001 -- as `handle` reports a failed command
                logger.exception("get_methodology failed")
                self.emit("error", {"message": f"Command 'get_methodology' failed: {e}",
                                    "command": "get_methodology"})

        threading.Thread(target=run, daemon=True, name="methodology").start()

    def shutdown(self):
        """Stop every long-running operation. Idempotent; never raises."""
        for stop in (
            lambda: self.scanning and self._handle_stop_scan({}),
            self.lan.stop,
            self.passive.stop,
            self.traceroute.stop,
            self.web_exposure.stop_all,
            self.vuln_engine.stop,
        ):
            try:
                stop()
            except Exception:
                logger.debug("shutdown step failed", exc_info=True)

    def _handle_purge_data(self, data):
        self.wifi.clear_data()
        self._ap_cache = {}
        self.emit("data_purged", {})

    def _handle_ping(self, data):
        self.emit("pong", {"status": "alive"})

    def _handle_status(self, data):
        self.emit(
            "status",
            {
                "scanning": self.scanning,
                "gps_locked": self.gps.has_fix() if not self.simulating else True,
                "wifi_ready": self.wifi.has_interface() if not self.simulating else True,
                # Where each access point's WPA3/Personal/Enterprise/cipher came
                # from; "none" means neither source could read it. Not
                # meaningful for the simulator, which writes its own.
                "security_detail": None if self.simulating else getattr(self.wifi, "security_source", None),
            },
        )
