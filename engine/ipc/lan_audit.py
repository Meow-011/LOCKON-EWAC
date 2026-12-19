"""
The LAN audit commands: the sweep, and the inspections run on what it found
(vulnerability scan, SMB, web exposure, passive discovery, traceroute, VLAN,
TLS).

Part of `IPCHandler` (`ipc/handler.py`), split out by subject: the dispatch
table there routes to these methods by name.
"""
import logging

from scanner.lan_host import caller_sweep_targets

logger = logging.getLogger('ewac.ipc')


class LanAuditMixin:
    def _handle_start_intrusion(self, data):
        """
        Start a LAN sweep over the subnets the operator chose.

        The subnet list is passed through rather than rediscovered, so the
        operator's selection is what gets swept.

        A `check_default_credentials` key from a frontend older than v2.0.7 is
        ignored: the factory-login check it opted into no longer exists, and
        no sweep authenticates to anything.
        """
        scan_mode = data.get("scan_mode", "QUICK")
        # The UI's id for this sweep, echoed as `session_id` on every event the
        # run emits so it can drop a stopped run's stragglers. Passed through
        # unchanged when it is a plain id; anything else is no id at all.
        session_id = data.get("session_id")
        if isinstance(session_id, bool) or not isinstance(session_id, (str, int)):
            session_id = None
        tag = {} if session_id is None else {"session_id": session_id}

        requested = data.get("subnets")
        narrowed = None
        if requested:
            # Checked and narrowed like a discovered adapter: IPv4 only, at most
            # MAX_SWEEP_PREFIX wide. What cannot be swept is said, not dropped.
            subnets, narrowed, rejected = caller_sweep_targets(requested)
            if rejected:
                listed = "; ".join(f"{value!r}: {reason}" for value, reason in rejected[:10])
                # Not fatal: the subnets that were valid are still swept, and
                # the UI ends a sweep on an error unless told otherwise.
                self.emit("intrusion_error", {
                    "message": f"Not swept ({len(rejected)}): {listed}",
                    "fatal": False, **tag})
            if not subnets:
                self._intrusion_not_started(
                    "None of the requested subnets can be swept, so no sweep was started.", tag)
                return
        else:
            subnets = self.lan.get_all_subnets()
        if not subnets:
            self.emit("intrusion_error", {"message": "No local subnet detected — nothing to sweep.", **tag})
            self._intrusion_not_started("No local subnet was detected, so no sweep was started.", tag)
            return

        self.lan.start(
            target_cidr=subnets[0],
            extra_subnets=subnets[1:],
            scan_mode=scan_mode,
            session_id=session_id,
            narrowed_subnets=narrowed or None,
        )

    def _handle_list_sweep_targets(self, data):
        """
        The subnets this machine could sweep, each with its adapter and whether
        that adapter is virtual, so the operator chooses what a sweep covers
        (`sweep_targets`). Off the command loop: `ipconfig /all` takes a moment.
        """
        import threading

        def run():
            try:
                self.emit("sweep_targets", {"targets": self.lan.sweep_targets()})
            except Exception as e:  # noqa: BLE001 -- said, so the page is not left waiting
                logger.exception("list_sweep_targets failed")
                self.emit("sweep_targets", {
                    "targets": [],
                    "error": f"This machine's networks could not be read: {type(e).__name__}: {e}",
                })

        threading.Thread(target=run, daemon=True, name="list-sweep-targets").start()

    def _intrusion_not_started(self, reason, tag):
        """
        The terminal event for a sweep that never began.

        It was `aborted: true`, which the UI reports as a sweep the operator
        stopped, with an archive row and coverage figures for a run that probed
        nothing. `not_started` says what happened instead.
        """
        self.emit("intrusion_complete", {
            "aborted": False, "not_started": True, "scanned_count": 0, "host_count": 0,
            "reason": reason, **tag})

    def _handle_stop_intrusion(self, data):
        self.lan.stop()

    def _handle_start_vuln_scan(self, data):
        target_ip = data.get("target_ip")
        open_ports = data.get("open_ports", [])
        if not target_ip:
            self.emit("vuln_scan_completed", {"target": None, "findings": [],
                                              "error": "Missing target_ip"})
            return
        # The LAN scanner reports open ports as {"port": n, "service": s} dicts
        # while the vuln engine compares against bare ints, so normalize here
        # rather than letting every check silently fail to match.
        self.vuln_engine.start_scan(target_ip, self._normalize_ports(open_ports))

    def _handle_stop_vuln_scan(self, data):
        """Stop the vulnerability scan of `target_ip`. It still sends
        `vuln_scan_completed`, with the ports it did not reach left out of
        those examined."""
        self.vuln_engine.stop(data.get("target_ip"))

    @staticmethod
    def _normalize_ports(open_ports):
        normalized = []
        for entry in open_ports or []:
            if isinstance(entry, dict):
                value = entry.get("port")
            else:
                value = entry
            try:
                normalized.append(int(value))
            except (TypeError, ValueError):
                continue
        return normalized

    def _handle_start_smb_enum(self, data):
        target_ip = data.get("target_ip")
        # A port outside 1..65535 raises OverflowError inside socket.connect,
        # on a worker thread, where it becomes a scan that never reports.
        port = self._bounded_int(data.get("port"), 445, 1, 65535)
        if not target_ip:
            self.emit("smb_enum_error", {"message": "Missing target_ip"})
            return
        self.smb_enum.start_enum(target_ip, port)

    def _handle_start_web_exposure(self, data):
        target_ip = data.get("target_ip")
        # Validated, not clamped: the port is interpolated into the URLs requested.
        port = self._port_or_none(data.get("port"))
        is_https = data.get("is_https")
        if not target_ip or not port:
            self.emit("web_exposure_error", {
                "target": target_ip,
                "message": "A target IP and a TCP port between 1 and 65535 are required.",
            })
            return
        https_available = data.get("https_available")
        self.web_exposure.start(target_ip, port, None if is_https is None else bool(is_https),
                                None if https_available is None else bool(https_available))

    def _handle_stop_web_exposure(self, data):
        # The port when one is named: STOP on one port's button stops that run.
        self.web_exposure.stop(data.get("target_ip"), self._port_or_none(data.get("port")))

    def _handle_start_passive(self, data):
        interface = data.get("interface")
        duration = data.get("duration")  # None = unlimited
        # This machine's address on the audited network: its adapter is listened on.
        address = data.get("address") if isinstance(data.get("address"), str) else None
        self.passive.start(interface=interface, duration=duration, address=address)

    def _handle_stop_passive(self, data):
        self.passive.stop()

    def _handle_get_passive_summary(self, data):
        summary = self.passive.get_summary()
        # The live feed is rate limited per host, so it says how much it held
        # back. Otherwise a quiet feed on a busy link reads as a quiet network.
        self.emit("passive_summary", {
            "hosts": summary,
            "total": len(summary),
            "feed": self.passive.get_feed_stats(),
        })

    def _handle_start_traceroute(self, data):
        target_ip = data.get("target_ip")
        # 30 hops is the platform default and 64 is the protocol's ceiling;
        # beyond that the extra hops cannot exist, they only extend the timeout.
        max_hops = self._bounded_int(data.get("max_hops"), 30, 1, 64)
        timeout = self._bounded_int(data.get("timeout"), 2, 1, 10)
        if not target_ip:
            self.emit("traceroute_error", {"message": "Missing target_ip"})
            return
        # An argument that begins with '-' is read by tracert as an option, not
        # as a destination. There is no shell here, so this is the residual
        # injection surface and it is closed at the boundary.
        if str(target_ip).startswith("-"):
            self.emit("traceroute_error", {"message": "Invalid target_ip"})
            return
        self.traceroute.start_traceroute(target_ip, max_hops, timeout)

    def _handle_stop_traceroute(self, data):
        """Kill a running traceroute. It is a single blocking subprocess."""
        self.traceroute.stop()

    def _handle_start_vlan_detect(self, data):
        subnets = data.get("subnets", [])
        arp_cache = data.get("arp_cache")
        if not subnets:
            # The subnets the last sweep covered. Rediscovering every adapter
            # analysed VMnet and other unswept networks as segments of the
            # one audited, and reset the running sweep's narrowing record.
            swept = getattr(self.lan, "_swept_subnets", None)
            subnets = list(swept) if isinstance(swept, (list, tuple)) else []
        if not subnets:
            # Nothing swept yet: read the adapters, without side effects.
            found = self.lan.discover_subnets()
            subnets = list(found[0]) if found else []
        if not subnets:
            self.emit("vlan_scan_completed", {
                "subnets_analyzed": 0,
                "vlan_map": [],
                "findings": [{"type": "error", "severity": "INFO", "message": "No subnets detected"}]
            })
            return
        # Use LAN scanner's ARP cache if available
        if not arp_cache and hasattr(self.lan, 'arp_cache'):
            arp_cache = self.lan.arp_cache
        self.vlan_detector.start_detection(subnets, arp_cache)

    def _handle_start_deep_ssl_scan(self, data):
        target_ip = data.get("target_ip")
        port = self._bounded_int(data.get("port"), 443, 1, 65535)
        if not target_ip:
            self.emit("ssl_scan_error", {"message": "Missing target_ip"})
            return
        import threading

        def run():
            # The thread body had no try/except at all. `deep_ssl_scan` parses
            # certificate structures from a remote host, so a malformed
            # issuer/subject RDN is enough to raise — and then
            # `deep_ssl_scan_completed` never fires and the panel waits
            # indefinitely with no error anywhere.
            try:
                from scanner.ssl_check import deep_ssl_scan
                result = deep_ssl_scan(target_ip, port)
                self.emit("deep_ssl_scan_completed", {
                    "target": target_ip, "port": port, **result
                })
            except Exception as e:
                logger.exception("deep SSL scan failed for %s:%s", target_ip, port)
                self.emit("ssl_scan_error", {
                    "target": target_ip,
                    "port": port,
                    "message": f"The TLS inspection could not complete: {type(e).__name__}: {e}",
                })

        threading.Thread(target=run, daemon=True).start()
