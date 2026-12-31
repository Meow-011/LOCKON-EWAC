"""
The LAN sweep: which subnets, which hosts, what each runs, and the report of
what was and was not asked.

`LANScanner` is the sweep itself -- run_scan, scan_host and their bookkeeping.
What it is built from lives beside it, one subject per file:

    lan_discovery.py    UDP sweep, ARP read, alive filter, SSDP/NetBIOS/mDNS
    lan_host.py         addresses, MAC and vendor, TTL, the OS guess
    lan_probe.py        TCP/UDP probes, banners and versions

The sweep logs in to nothing. It used to try factory logins (SSH, FTP, HTTP
Basic) on an opt-in DEEP sweep and guess six SNMP community strings on every
DEEP sweep; both were removed in v2.0.7, because a login attempt on somebody
else's device can lock its account and is access rather than observation.

The constants and `LANScanner` are imported from here by `ipc/handler.py` and
the tests, so they are re-exported below.
"""
import logging
import queue
import threading
import time
# Not used here. The tests replace `lan.subprocess.run` to make `arp.exe`
# fail, and the module object is shared, so that reaches lan_discovery too.
import subprocess  # noqa: F401

import IPy

from scanner import net_context
from scanner.cve_db import annotate_host_inferences, qualify_host_matches
from scanner.lan_discovery import DiscoveryMixin, MAX_UDP_SWEEP_ADDRESSES
from scanner.lan_host import HostIdentityMixin, MAX_SWEEP_PREFIX
from scanner.lan_probe import ServiceProbeMixin, MAX_PORT_PROBE_THREADS, TARGET_PORTS, TLS_PORTS

__all__ = [
    "LANScanner", "ARP_SETTLE_SECONDS", "MAX_PORT_PROBE_THREADS",
    "MAX_UDP_SWEEP_ADDRESSES", "STEALTH_TIMEOUT", "TARGET_PORTS",
]

logger = logging.getLogger("ewac.lan")

#: How long to wait after the UDP ping sweep before reading the ARP table.
#:
#: The sweep fires one datagram per address to force ARP resolution and the OS
#: fills its table as replies land. Half a second was not enough for a whole
#: /24: a host that answered late was missing from the cache, so the pre-filter
#: skipped it and the sweep reported a clean result for an address it had
#: never probed.
ARP_SETTLE_SECONDS = 1.5

#: Per-connection timeout for STEALTH mode. Longer than the default so the
#: traffic looks less like a scanner, and passed explicitly to scan_port —
#: mutating the shared attribute raced across the mode's ten worker threads.
STEALTH_TIMEOUT = 1.5

#: How long a run waits, after Stop, for its secondary subnets to finish the host
#: each is on. They check for Stop between hosts, and a stopped host is cut short
#: after its port probes, so this is only reached by a host that hangs.
SECONDARY_STOP_GRACE_SECONDS = 10.0

#: How long a run waits for its secondary subnets while none of them finishes a
#: host. Every probe has its own timeout, so a secondary always ends; this is the
#: backstop against one that does not, so a sweep cannot stay "running" forever.
SECONDARY_STALL_SECONDS = 300.0

#: How many failed hosts a scope names. Their count is always given in full.
FAILED_HOSTS_NAMED = 20

#: How many failed hosts get a traceback in the log; the rest get one line each.
_FAILED_HOSTS_TRACED = 3

#: What a scope caveat says when a failed ARP read cost a DEEP sweep nothing, and
#: what `_stopped_scope` says instead once that sweep is stopped: kept, the
#: sentence told the report reader the whole range was probed beside "stopped
#: after 10 of 254".
_WHOLE_RANGE_PROBED = "so the pre-filter was not used: the whole range was probed directly."
_WHOLE_RANGE_STOPPED = ("so the pre-filter was not used: the whole range was to be probed "
                        "directly, but the sweep stopped first.")


#: A typed range holding none of this machine's addresses (`_range_is_off_link`).
_OFF_LINK_CAVEAT = (
    "This range does not include any address of this machine, so the ARP pre-filter "
    "could say nothing about it and every address was probed directly on the ports "
    "listed. There is no ping or ARP discovery past a router: a host with none of "
    "those ports open, or behind a firewall that drops the probes, does not appear.")
_OFF_LINK_DISCOVERY = "direct probe of every address (the range is not on this machine's segment)"


def _sweep_range(cidr):
    """
    `IPy.IP(cidr)` for a range a sweep may cover, else ValueError.

    The handler narrows what a caller asks for (`caller_sweep_targets`); this is
    the last check before the range is expanded into a list of every address,
    which for a /8 is sixteen million strings and for IPv6 never ends.
    """
    ips = IPy.IP(cidr)
    if ips.version() != 4 or ips.len() > 2 ** (32 - MAX_SWEEP_PREFIX):
        raise ValueError(f"{cidr} is not an IPv4 range of at most "
                         f"{2 ** (32 - MAX_SWEEP_PREFIX):,} addresses")
    return ips


def _broadcast_of(cidr):
    """The subnet's broadcast address, or None (/31, /32 and malformed ranges have none)."""
    try:
        return str(IPy.IP(cidr, make_net=True).broadcast())
    except Exception:
        return None


class LANScanner(DiscoveryMixin, HostIdentityMixin, ServiceProbeMixin):
    def __init__(self, ipc_handler):
        self.ipc = ipc_handler
        self.scanning = False
        self.target_subnet = None
        self.max_threads = 50
        self.timeout = 0.5
        # Scan history for diff detection, per subnet: {cidr: {"devices": {ip: mac},
        # "gateway_macs": [...]}}, and the subnets the last sweep covered.
        self._baselines = {}
        self._last_swept = []
        self._swept_subnets = []
        # One shared pool for every port probe, built on first use. See
        # MAX_PORT_PROBE_THREADS for why this is not a thread per port.
        self._port_pool = None
        self._port_pool_lock = threading.Lock()
        # Per-run tallies, so the terminal event can describe every subnet
        # swept rather than only the primary one.
        self._sweep_totals = {}
        self._sweep_totals_lock = threading.Lock()
        self.advanced_intel = {}
        self._intel_lock = threading.Lock()  # Guards advanced_intel (SSDP/NetBIOS/mDNS threads)
        # The gateways this machine's active default routes point at, read once
        # per run from the routing table. Empty means none could be read, and
        # then no host is called a gateway.
        self._gateways = frozenset()
        # The UI's session id for each run, by scan id, echoed on that run's
        # events. See `_emit_run`.
        self._run_sessions = {}
        # Each live run's primary-subnet figures and threads, by scan id, so a run
        # that raises can still say what it probed (`_end_failed_run`).
        self._runs = {}
        # Runs whose completion has been sent. Nothing more of theirs is
        # (`_emit_run`): a secondary subnet the run stopped waiting for is still
        # running, and its late hosts landed in a sweep the UI had closed.
        self._closed_runs = set()
        # Guards each secondary subnet's `closed` flag: the subnet's own last word
        # and the waiter's restatement of it when it is given up on
        # (`_secondary_last_word`, `_give_up_secondaries`).
        self._subnet_lock = threading.Lock()

    #: How many runs' session ids are remembered. A stopped run's workers can
    #: still be finishing a DEEP host after several restarts, and their events
    #: must keep naming their own session, so this is generous.
    _RUN_SESSIONS_KEPT = 64

    def _emit_run(self, scan_id, event, payload):
        """
        Emit an event that belongs to run `scan_id`, tagged with its session.

        Workers outlive Stop: a DEEP host takes seconds, and the UI may already
        have started the next sweep. Without an identity on each event the UI
        filed a stopped run's late hosts, progress and completion under the new
        session. `session_id` is the one the caller passed to `start`; absent
        when it gave none.

        Dropped once the run's completion has gone out (`_closed_runs`).
        """
        if scan_id is not None and scan_id in getattr(self, "_closed_runs", ()):
            logger.debug("%s after the run's completion, dropped", event)
            return
        session = getattr(self, "_run_sessions", {}).get(scan_id) if scan_id is not None else None
        if session is not None:
            payload = {**payload, "session_id": session}
        self.ipc.emit(event, payload)

    def _note_sweep(self, scan_id, in_range, probed):
        """Record what one subnet contributed to this run: its range and its plan."""
        with self._sweep_totals_lock:
            totals = self._sweep_totals.setdefault(
                scan_id, {"in_range": 0, "probed": 0, "subnets": 0, "reached": 0})
            totals["in_range"] += in_range
            totals["probed"] += probed
            totals["subnets"] += 1

    def _note_reached(self, scan_id):
        """
        Count one address actually probed for this run, on any subnet.

        `_note_sweep` records the plan. A stopped run needs what was done, which is
        this: only hosts finished while the run was still current, because a host
        finished after Stop is dropped unreported (see `scan_host`).
        """
        with self._sweep_totals_lock:
            totals = self._sweep_totals.setdefault(
                scan_id, {"in_range": 0, "probed": 0, "subnets": 0, "reached": 0})
            totals["reached"] += 1

    def _note_failed(self, scan_id):
        """Count one address whose probe raised, on any subnet (`_probe_host`)."""
        with self._sweep_totals_lock:
            totals = self._sweep_totals.setdefault(
                scan_id, {"in_range": 0, "probed": 0, "subnets": 0, "reached": 0})
            totals["failed"] = totals.get("failed", 0) + 1

    def _probe_host(self, ip, scan_mode, scan_id, failures, lock):
        """
        `scan_host`, with a host that raises recorded in `failures`. True when it finished.

        The primary subnet's workers called `scan_host` bare, so an exception ended
        the worker and lost the host: it was not reported, and the completion still
        counted the whole plan as probed. A failed host is now named in its subnet's
        scope (`_failure_fields`) and counted neither as probed nor as silent, and
        the sweep goes on to the next host.
        """
        try:
            self.scan_host(ip, scan_mode, scan_id)
            return True
        except Exception as e:
            with lock:
                failures.append({"ip": ip, "error": f"{type(e).__name__}: {e}"})
                traced = len(failures) <= _FAILED_HOSTS_TRACED
            if traced:
                logger.exception("probe of %s failed", ip)
            else:
                logger.warning("probe of %s failed: %s: %s", ip, type(e).__name__, e)
            self._note_failed(scan_id)
            return False

    def _interface_network(self, cidr):
        """The adapter's real network when `cidr` is a narrowed part of it."""
        return (getattr(self, "narrowed_subnets", None) or {}).get(cidr)

    def _with_narrowing(self, cidr, caveat):
        real = self._interface_network(cidr)
        if not real:
            return caveat
        return (f"The adapter is on {real}; this sweep covered {cidr}, the "
                f"{2 ** (32 - MAX_SWEEP_PREFIX):,}-address block around this machine. "
                f"The rest of {real} was not swept. " + caveat)

    def _sweep_summary(self, scan_id):
        with self._sweep_totals_lock:
            totals = self._sweep_totals.get(scan_id)
            return dict(totals) if totals else None

    def _run_is_current(self, scan_id):
        """
        Is `scan_id` still the active run?

        `self.scanning` is not the right question for anything below the primary
        subnet: `_run_scan` clears it when the primary drains, while secondary subnets
        are still working. `current_scan_id` is what `stop()` changes, so it is what
        distinguishes an operator stop from another subnet merely finishing.

        With no scan id -- a caller outside a run -- it falls back to `self.scanning`,
        which is the only signal such a caller has.
        """
        if scan_id is None:
            return bool(self.scanning)
        return getattr(self, "current_scan_id", None) == scan_id

    def _probe_port_for_run(self, ip, port, open_ports, lock, scan_id):
        """
        `scan_port`, unless the run that queued it was stopped or replaced first.

        A DEEP sweep queues its hosts' ports on the shared pool, about 3,700
        probes for 100 hosts of 37 ports, and the pool starts 128 at a time. STOP
        left that queue alone: in the review's repro the stopped run went on
        starting probes for 11 s after STOP, 2,932 of them on all 100 hosts it
        had in hand, and a sweep started 0.2 s after STOP sent its first probe
        only when they were done. A probe whose run is no longer current now
        returns before it opens a socket, so the queue drains at once. A probe
        already connecting finishes, which is the known gap: a running thread
        cannot be stopped.

        With no scan id (a host probed outside a run) it always probes, as
        `scan_host`'s own `stopped()` reads it.
        """
        if scan_id is not None and not self._run_is_current(scan_id):
            return
        self.scan_port(ip, port, open_ports, lock)

    def scan_host(self, ip, scan_mode="QUICK", scan_id=None):
        # First ICMP ping or initial 80/445 check to see if host is alive
        # A full ICMP ping library requires admin on Windows, so we use a quick port grab
        # Try port 80, 443, 445, or 22 as a generic is-alive check
        open_ports = []
        lock = threading.Lock()
        
        target_ports = TARGET_PORTS.copy()
        
        if scan_mode == "DEEP":
            target_ports.update({
                25: "SMTP", 53: "DNS", 110: "POP3", 143: "IMAP",
                3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC",
                6379: "Redis", 8443: "HTTPS-Alt", 27017: "MongoDB",
                # Phase 6 — Extended VA coverage
                88:    "Kerberos",
                135:   "MSRPC",
                389:   "LDAP",
                636:   "LDAPS",
                1433:  "MSSQL",
                1521:  "Oracle DB",
                2049:  "NFS",
                3000:  "Grafana/Node",
                5000:  "Docker/Flask",
                5985:  "WinRM",
                5986:  "WinRM-HTTPS",
                6443:  "Kubernetes API",
                8000:  "HTTP-Dev",
                8888:  "Jupyter",
                9090:  "Prometheus",
                9200:  "Elasticsearch",
                9443:  "vSphere",
                11211: "Memcached",
            })
            
        port_list = list(target_ports.keys())
        
        if scan_mode == "STEALTH":
            import random
            random.shuffle(port_list)
            # Serialized, shuffled, and spaced out. The longer timeout is passed
            # down rather than assigned to self: ten of these run concurrently.
            # Guarded on the run, not on `self.scanning`.
            #
            # `_run_scan` clears `self.scanning` when the *primary* subnet drains, and
            # `_scan_single_subnet` was taught not to read that as a stop -- but this
            # loop still did. So on a STEALTH multi-subnet sweep every secondary host
            # after that moment probed zero ports while `probed_here` still counted it,
            # which made the "stopped after N of M" caveat silent and left the run
            # affirmatively claiming coverage of addresses it had contacted on no port.
            # Worse than the behaviour the fix replaced.
            for port in port_list:
                if not self._run_is_current(scan_id):
                    break
                self.scan_port(ip, port, open_ports, lock, timeout=STEALTH_TIMEOUT)
                time.sleep(random.uniform(0.1, 0.5))  # Random inter-port jitter
        else:
            # Submitted to the shared pool rather than a thread each: with
            # 100 host workers in DEEP this was asking the OS for thousands
            # of threads at once. Through `_probe_port_for_run`, so a probe
            # still queued when its run is stopped never starts.
            pool = self._port_probe_pool()
            futures = [pool.submit(self._probe_port_for_run, ip, port, open_ports, lock, scan_id)
                       for port in port_list]
            for future in futures:
                try:
                    future.result()
                except Exception:
                    # One refused socket must not abandon the rest of the host.
                    pass

        # Stopped while the ports were probed: the result would be dropped at the
        # end anyway, so do not spend seconds more on TLS, UDP, SNMP and SMB for it.
        # This is what lets Stop end a sweep promptly. Asked again before each
        # slow phase below: a DEEP host that Stop landed in the middle of still
        # ran its reverse DNS, TLS scan (up to ~30 s), UDP probes and SMB reads,
        # and the run's completion waited for all of it.
        def stopped():
            return scan_id is not None and not self._run_is_current(scan_id)

        if stopped():
            return

        # Try to get MAC and Vendor from ARP cache
        mac, vendor = self.get_mac_and_vendor(ip)
        
        # Probe TTL for OS hint (lightweight, only if host appears alive)
        ttl_hint = None
        if open_ports or mac is not None:
            ttl = self.probe_ttl(ip)
            ttl_hint = self.ttl_to_os_hint(ttl)
            
        if open_ports or mac is not None:
            if stopped():
                return
            # DNS Reverse Lookup — try to resolve hostname from IP
            dns_hostname = self._reverse_dns(ip)
            
            # Fallback hostname chain: DNS → NetBIOS → mDNS → Web Title → generic
            hostname = dns_hostname or f"Unknown Host ({ip.split('.')[-1]})"
                
            # Merge Advanced Intel (snapshot under lock — discovery threads keep writing)
            with self._intel_lock:
                intel = dict(self.advanced_intel.get(ip, {}))
            
            # Hostname override from discovery protocols (higher confidence than DNS)
            if "netbios" in intel:
                hostname = intel["netbios"]
            elif "mdns" in intel:
                hostname = intel["mdns"] + ".local"
            else:
                # Fallback to Web Title if available and hostname is Unknown
                if hostname.startswith("Unknown"):
                    web_title = next((p.get("banner") for p in open_ports if p.get("port") in [80, 443, 8080] and p.get("banner")), None)
                    if web_title and len(web_title) > 3 and not web_title.startswith("HTTP/"):
                        hostname = web_title
                
            os_guess = self.determine_os(open_ports, vendor, ttl_hint, hostname)
            
            # OS Guess Override based on Advanced Intel
            if "ssdp" in intel:
                ssdp_str = intel["ssdp"].lower()
                if "linux" in ssdp_str and "upnp" in ssdp_str:
                    os_guess = "Network Router"
                elif "roku" in ssdp_str or "webos" in ssdp_str or "tizen" in ssdp_str:
                    os_guess = "Smart TV"
            if "netbios" in intel and os_guess in ["Unknown", "Unknown Host", "Linux/Unix"]:
                os_guess = "Windows"
            if "mdns" in intel:
                mdns_str = intel["mdns"].lower()
                if "apple" in mdns_str or "macbook" in mdns_str or "iphone" in mdns_str or "ipad" in mdns_str:
                    os_guess = "macOS / iOS Device"
                elif "appletv" in mdns_str:
                    os_guess = "Smart TV"
            
            # Map port numbers back to service names
            for p in open_ports:
                p["service"] = target_ports.get(p["port"], "Unknown")

            # ── Phase 6 Sprint B: DEEP-mode advanced analysis ──
            smb_os_version = None
            smbv1_enabled = None
            smb_read = None
            if scan_mode == "DEEP":
                if stopped():
                    return
                # B1: SSL/TLS Deep Analysis on HTTPS ports (Phase 7 upgrade).
                # One port per host: the first open one in TLS_PORTS' order
                # (`lan_probe`). `open_ports` is in the order the probes finished, so
                # taking its first inspected whichever port answered faster,
                # and a host with a different certificate on 443 and 8443 could
                # change findings from one run to the next.
                ssl_cert = None
                open_tcp = {p["port"] for p in open_ports}
                https_ports = [port for port in TLS_PORTS if port in open_tcp]
                if https_ports:
                    try:
                        from scanner.ssl_check import deep_ssl_scan
                        ssl_cert = deep_ssl_scan(ip, port=https_ports[0], timeout=3)
                    except Exception:
                        pass

                if stopped():
                    return
                # B2: UDP Port Scanning
                udp_results = []
                udp_lock = threading.Lock()
                udp_threads = []
                for uport in [53, 123, 137, 161, 500, 1900, 5353]:
                    ut = threading.Thread(target=self._scan_udp_port, args=(ip, uport, udp_results, udp_lock), daemon=True)
                    ut.start()
                    udp_threads.append(ut)
                for ut in udp_threads:
                    ut.join(timeout=3)
                # Append UDP results to open_ports
                open_ports.extend(udp_results)

                # B4: What the SMB service volunteers, with no credential sent.
                #
                #   * The Windows version, from the NTLM challenge to an
                #     unauthenticated session setup. It is the only release-level
                #     evidence the sweep has, which is what the EternalBlue and
                #     BlueKeep inferences below need. The OS guess says "Windows".
                #   * Whether signing is required, from the negotiate that same
                #     exchange opens with: no extra packet.
                #   * Whether SMBv1 is accepted: one more negotiate. EternalBlue
                #     lives in SMBv1, so a measured refusal also drops that
                #     inference; it used to stand on the version alone.
                #
                # Signing and SMBv1 were asked only by the on-demand SMB check,
                # and SMBv1 here only when the version was old enough to raise
                # EternalBlue, so a sweep never reported either for any host the
                # operator did not open by hand. They are reported as that check
                # reports them (`host.smb`), and the rule set scores them the same.
                if stopped():
                    return
                if any(p["port"] == 445 for p in open_ports if p.get("protocol") != "UDP"):
                    try:
                        from scanner.smb_enum import SMBEnumerator
                        smb = SMBEnumerator(lambda *a, **k: None)
                        info, signing_required = smb._ntlm_info_and_signing(ip, 445)
                        smb_os_version = info.get("os_version")
                        # The service naming its own Windows version is the best
                        # evidence there is; a guess that names a Windows role
                        # (a domain controller, IIS) says more and is kept.
                        if (str(smb_os_version or "").startswith("Windows")
                                and not os_guess.startswith("Windows")):
                            os_guess = "Windows"
                        smbv1_note = None
                        if not stopped():
                            smbv1_enabled, smbv1_note = smb._check_smbv1(ip, 445)
                        if signing_required is not None or smbv1_enabled is not None:
                            smb_read = {
                                "port": 445,
                                "signing_required": signing_required,
                                "smbv1_enabled": smbv1_enabled,
                                "smbv1_note": smbv1_note,
                                "computer_name": info.get("computer_name"),
                                "os_version": smb_os_version,
                            }
                    except Exception:
                        logger.debug("SMB read failed for %s", ip, exc_info=True)

            # Emit finding
            emit_data = {
                "ip": ip,
                "hostname": hostname,
                "os": os_guess,
                "mac": mac,
                "vendor": vendor,
                "open_ports": open_ports,
                "timestamp": time.time() * 1000,
                # A gateway is an address a default route points at. This was
                # `ip.endswith('.1') or ip.endswith('.254')`, which called a
                # printer at .254 a gateway, missed a router at .138, and
                # reached the report as "[NETWORK GATEWAY]".
                "isGateway": ip in self._gateways,
                # The computer running the sweep. Shown as THIS MACHINE and left
                # out of the assessment: it is the auditor's, not the client's.
                "isSelf": self._is_this_machine(ip),
            }

            # What the host's other ports say about each banner match: a
            # distribution another service names, and where an OpenSSL named in
            # a plain-HTTP Server header can be reached. Read from what the
            # probes collected; nothing more is sent.
            qualify_host_matches(open_ports, TLS_PORTS)

            # Advisories that follow from the Windows version rather than from a
            # version a service reported about itself — EternalBlue on 445,
            # BlueKeep on 3389 — and only when the SMB service reported one
            # (DEEP). They used to be matched against the OS guess, which never
            # names a release, so they could not fire at all.
            #
            # They are marked `inferred` so the rule set reports them at
            # SUSPECTED rather than CONFIRMED: a patched host looks the same.
            annotate_host_inferences(emit_data, smb_os_version=smb_os_version,
                                     smbv1_enabled=smbv1_enabled)
            # The DEEP sweep's TLS check, when it found something.
            if scan_mode == "DEEP":
                if ssl_cert and ssl_cert.get("findings"):
                    emit_data["ssl_cert"] = ssl_cert
                # SMB signing and SMBv1, when either was read.
                if smb_read:
                    emit_data["smb"] = smb_read
            # Checked again here, at the end. A DEEP host takes seconds of
            # probes, so a worker that picked it up before Stop finishes after
            # it, and its host used to land in whichever sweep the UI had moved
            # on to. A caller outside a run (no scan id) is not filtered.
            if scan_id is not None and not self._run_is_current(scan_id):
                return
            self._emit_run(scan_id, "intrusion_host_found", emit_data)

    def _emit_terminal(self, scan_id, total_ips, aborted=False, range_size=None, probed=None,
                       error=None):
        """Emit exactly one terminal event (progress + intrusion_complete) per run.

        Only the scan being torn down speaks: either we are still the active scan
        (normal completion) or stop() explicitly killed us (aborted). A scan that
        was superseded by a newer one stays silent — the newer scan emits instead.

        `total_ips` is what the primary subnet planned to probe; `probed` is what it
        actually probed, and defaults to the plan. They differ only on a stopped
        run, and the stopped run used to report the plan: `scanned_count`, progress
        100 and `addresses_probed_all_subnets` all claimed every planned address was
        probed when the operator had stopped it a tenth of the way through, so the
        report described addresses nobody had contacted as swept and quiet.

        `error` is set when the run ended on an exception, and is sent as is.
        """
        if probed is None:
            probed = total_ips
        current = getattr(self, 'current_scan_id', None)
        is_current = current == scan_id
        # Stopped by the user. It must still speak when a newer sweep has started
        # meanwhile -- a DEEP host can hold a halted run for seconds, and staying
        # silent left it with no completion at all. Its events carry its own
        # session, which the UI tells apart from the new one's; a run with no
        # session could not be told apart, so it speaks only if nothing replaced it.
        was_stopped = getattr(self, 'stopped_scan_id', None) == scan_id and (
            current is None or getattr(self, "_run_sessions", {}).get(scan_id) is not None)
        if not (is_current or was_stopped):
            return

        if not hasattr(self, '_terminated_scans'):
            self._terminated_scans = set()
        if scan_id in self._terminated_scans:
            return
        self._terminated_scans.add(scan_id)

        # Release the UI progress bar before the completion event. A stopped run
        # reports where it got to, not 100.
        progress = {"progress": 100, "scanned": probed, "total": total_ips}
        if aborted:
            progress["aborted"] = True
            if total_ips:
                progress["progress"] = int(probed * 100 / total_ips)
        self._emit_run(scan_id, "intrusion_progress", progress)
        payload = {"scanned_count": probed, "addresses_planned": total_ips}
        # The size of the range this was drawn from, so "scanned 6" can never be
        # read as "the subnet holds 6 addresses".
        if range_size is not None:
            payload["addresses_in_range"] = range_size
            payload["skipped_by_arp_filter"] = max(0, range_size - total_ips)

        # Totals across every subnet this run touched. `scanned_count` is the
        # primary subnet alone, which did not match the host count whenever a
        # background subnet contributed hosts of its own.
        summary = self._sweep_summary(scan_id)
        if summary:
            payload["subnets_swept"] = summary["subnets"]
            payload["addresses_planned_all_subnets"] = summary["probed"]
            # What was done. The run waits for its secondary subnets before this
            # is sent (`_wait_for_secondaries`), so on a normal run it is the
            # plan, and on a stopped, failed or stalled one it is what was reached.
            payload["addresses_probed_all_subnets"] = min(summary["reached"], summary["probed"])
            payload["addresses_in_range_all_subnets"] = summary["in_range"]
            payload["skipped_by_arp_filter_all_subnets"] = max(
                0, summary["in_range"] - summary["probed"])
        if aborted:
            payload["aborted"] = True
        if error:
            payload["error"] = error
        self._emit_run(scan_id, "intrusion_complete", payload)
        closed = getattr(self, "_closed_runs", None)
        if closed is None:
            closed = self._closed_runs = set()
        closed.add(scan_id)

    def run_scan(self, target_cidr=None, scan_id=None, scan_mode="QUICK", extra_subnets=None):
        """Thin wrapper guaranteeing a terminal event on every exit path."""
        try:
            self._run_scan(target_cidr, scan_id, scan_mode, extra_subnets)
        except Exception as e:
            logger.exception("LAN sweep failed")
            # No separate `intrusion_error`: the completion carries the error. Sent
            # first, it ended the sweep in the UI while this run was still waiting
            # for its secondary subnets, so SAVE INTEL archived the plan as probed.
            # Only a run that cannot say how it ended falls back to it.
            try:
                self._end_failed_run(scan_id, f"{type(e).__name__}: {e}")
            except Exception:
                logger.exception("the failed LAN sweep could not be ended")
                self._emit_run(scan_id, "intrusion_error", {"message": f"Scan failed: {e}"})
        finally:
            self._runs.pop(scan_id, None)

    def _end_failed_run(self, scan_id, error):
        """
        The terminal event for a run that raised, with what it had actually probed.

        This sent `scanned_count: 0` whatever had happened before the exception, and
        the UI writes that into the primary subnet's probed figure: the report said
        no address was probed, above a list of the hosts the sweep had found.

        The run is ended as a stop is. Left current, its secondary subnets kept
        probing and this waited for them up to SECONDARY_STALL_SECONDS, minutes in
        which the UI had already been told the sweep was over.
        """
        run = self._runs.get(scan_id) or {}
        # Workers and secondaries stop after their current host once the run is
        # no longer current; wait for them so the count is final. Bounded by the
        # stop grace, like a HALT.
        if self._run_is_current(scan_id):
            self.stop()
        deadline = time.monotonic() + SECONDARY_STOP_GRACE_SECONDS
        for t in run.get("workers", []):
            t.join(max(0.0, deadline - time.monotonic()))
        self._wait_for_secondaries(scan_id, run.get("secondaries", []))
        planned = run.get("planned", 0)
        reached = min(run.get("reached", 0), planned)
        if run.get("scope") is not None and reached < planned:
            self._emit_run(scan_id, "intrusion_scope", self._stopped_scope(
                run["scope"], reached, planned, error=error,
                failures=list(run.get("failures", []))))
        self._emit_terminal(scan_id, planned, aborted=True, range_size=run.get("in_range"),
                            probed=reached, error=error)

    def _run_scan(self, target_cidr=None, scan_id=None, scan_mode="QUICK", extra_subnets=None):
        """
        Sweep `target_cidr`, plus `extra_subnets` in background threads.

        `extra_subnets` exists so the caller can decide what gets swept.
        Previously this method always rediscovered the subnet list itself and
        swept everything it found, which meant the operator's subnet selection
        in the UI had no effect at all — `_handle_start_intrusion` resolved a
        list, and then this threw it away and called `get_all_subnets()` a second
        time. Two calls could also disagree: an adapter coming up between them
        changed what got swept.

        Passing None keeps the old auto-discovery behaviour, which is what a
        caller with no opinion should get.
        """
        # This run's primary-subnet figures and threads, kept up to date as it goes
        # so `_end_failed_run` can report them if anything below raises.
        run = self._runs[scan_id] = {"planned": 0, "reached": 0, "in_range": None,
                                     "scope": None, "workers": [], "secondaries": [],
                                     "failures": [], "subnets": {}}

        # Which addresses are gateways, from the routing table. Read-only.
        try:
            self._gateways = frozenset(net_context.default_gateways())
        except Exception:
            logger.debug("default gateways could not be read", exc_info=True)
            self._gateways = frozenset()

        # Multi-Subnet Auto Discovery
        extra_subnets = list(extra_subnets or [])
        if target_cidr is None:
            subnets = self.get_all_subnets()
            if subnets:
                # Emit all discovered subnets info
                self._emit_run(scan_id, "intrusion_subnets_found", {"subnets": subnets})
                target_cidr = subnets[0]  # Primary subnet
                # Scanned in background threads once the ARP cache exists (see below)
                extra_subnets = subnets[1:]
            else:
                target_cidr = self.get_subnet()
        else:
            # The caller chose the list. Announce it anyway: this event is how
            # the UI learns which subnet a session is against, and skipping it
            # on this path left archived intrusion reports labelled
            # 'UNKNOWN SUBNET' — the same defect the event was added to fix.
            self._emit_run(scan_id, "intrusion_subnets_found", {
                "subnets": [target_cidr] + extra_subnets,
            })
            # A /22 the page offered as an adapter's narrowed network is still
            # part of that network, and the scope has to say the rest was not swept.
            self._note_adapter_narrowing([target_cidr] + extra_subnets, scan_id)

        if not target_cidr:
            self.scanning = False
            self._emit_terminal(scan_id, 0)
            return

        # What this run sweeps, for the device diff: it compares only these.
        self._swept_subnets = [target_cidr] + list(extra_subnets)

        self.scanning = True
        
        # 1. Fast UDP Ping Sweep to populate the ARP table.
        #
        # Bounded by the actual CIDR rather than by an assumed /24, and it
        # reports what it covered — see _udp_ping_sweep for what the old version
        # did instead.
        subnet_prefix = '.'.join(target_cidr.split('/')[0].split('.')[:3])
        broadcast = _broadcast_of(target_cidr)

        # Start Advanced Intel Gatherers (NetBIOS, mDNS, SSDP), on every swept
        # subnet. They used to ask the primary's segment only, so a host on the
        # second adapter's network was never named by NetBIOS or mDNS. Each
        # additional subnet gets its own broadcast, and the multicast queries go
        # out of the adapter that holds an address on it.
        self.start_advanced_intel(subnet_prefix, broadcast=broadcast, also=[
            {"broadcast": _broadcast_of(c), "interface_ip": self._local_ip_in(c)}
            for c in extra_subnets])

        udp_sweep = self._udp_ping_sweep(target_cidr)
        # Every additional subnet is swept too, before the one ARP read below.
        #
        # The ARP-populating sweep covered the primary subnet only, so on a
        # machine with two adapters the second network's pre-filter read an ARP
        # table nothing had filled for it: in QUICK it fell back to .1, .254 and
        # this machine, and the report said every other address was never
        # contacted. With Wi-Fi and Ethernet both up, that was half the audit.
        run["udp"] = {}
        for extra in extra_subnets:
            try:
                run["udp"][extra] = self._udp_ping_sweep(extra)
            except Exception as e:  # noqa: BLE001 -- said in that subnet's scope
                run["udp"][extra] = {"attempted": 0, "sent": 0, "failed": 0,
                                     "cap": MAX_UDP_SWEEP_ADDRESSES, "error": str(e)}
        time.sleep(ARP_SETTLE_SECONDS)  # Let replies land before reading ARP
            
        # 2. Global ARP Cache Population (built locally, rebound in one statement so
        #    threads from an earlier scan never read a half-filled dict)
        self.arp_cache = self._read_arp_cache()

        # Additional subnets start now — they ARP pre-filter off the cache above.
        # Joined before the terminal event (`_wait_for_secondaries`).
        secondaries = run["secondaries"]
        for extra_subnet in extra_subnets:
            t = threading.Thread(target=self._scan_single_subnet, args=(extra_subnet, scan_id, scan_mode), daemon=True)
            t.start()
            secondaries.append(t)

        # 3. Queue IPs for port scanning
        try:
            ips = _sweep_range(target_cidr)
        except Exception as e:
            # Ended as a failed run: the secondaries are stopped, and the terminal
            # event, which the UI waits for, carries the error.
            self._end_failed_run(scan_id, f"Invalid CIDR: {e}")
            return

        ip_list = [str(ip) for ip in ips][1:-1] # Exclude network and broadcast

        scan_ips = self._filter_alive_ips(ip_list, scan_mode)     # Only scan alive hosts

        # How many addresses were actually probed. This number is reported, so it
        # has to be the truth.
        #
        # It used to be `len(scan_ips) if len(scan_ips) > 0 else 1`, which made a
        # run that probed *nothing* report `scanned_count: 1`. The `else 1` was
        # only ever guarding a division, and that division is guarded on its own
        # line below. Zero probed addresses is exactly the case where the count
        # matters most: it happens when the ARP pre-filter comes back empty,
        # including when `_read_arp_cache` failed rather than the network being
        # quiet.
        probed_count = len(scan_ips)
        # Denominator for the progress percentage only. Never reported.
        progress_total = max(1, probed_count)

        # Say how much of the range was actually probed.
        #
        # The ARP pre-filter can cut 253 addresses down to a handful, and until
        # now the only number that left this module was the filtered one. A
        # report then said "swept the subnet, 6 hosts" when what happened was
        # "probed the 6 addresses that answered ARP within half a second" — a
        # false negative wearing the clothes of a clean result. The operator has
        # to be able to tell those apart.
        self._note_sweep(scan_id, len(ip_list), len(scan_ips))
        run["planned"], run["in_range"] = probed_count, len(ip_list)

        # "Never asked" and "asked and got no answer" are different statements
        # about a host, and only the second one is a result. The ARP pre-filter
        # can only find a host the UDP sweep reached, so when the sweep was
        # capped the caveat has to say which addresses were never contacted at
        # all rather than lumping them in with the silent ones.
        arp_error = getattr(self, "arp_read_error", None)
        caveat, never_swept, off_link = self._coverage_caveat(ip_list, len(scan_ips), udp_sweep)

        scope = {
            "subnet": target_cidr,
            "addresses_in_range": len(ip_list),
            "addresses_probed": len(scan_ips),
            "skipped_by_arp_filter": max(0, len(ip_list) - len(scan_ips)),
            "addresses_never_swept": never_swept,
            "arp_read_error": arp_error,
            "udp_sweep": udp_sweep,
            "scan_mode": scan_mode,
            "discovery": (_OFF_LINK_DISCOVERY if off_link
                          else "ARP cache after a UDP ping sweep"
                          if scan_mode != "DEEP" or len(scan_ips) != len(ip_list)
                          else "full range (DEEP ignores the ARP pre-filter)"),
            "interface_network": self._interface_network(target_cidr),
            "caveat": self._with_narrowing(target_cidr, caveat),
        }
        self._emit_run(scan_id, "intrusion_scope", scope)
        run["scope"] = scope

        q = queue.Queue()
        for ip in scan_ips:
            q.put(ip)

        completed = 0
        # Hosts finished while this run was still current, in `run["reached"]`:
        # what a stopped or failed run actually covered. `completed` also counts a
        # host finished after Stop, whose result `scan_host` drops.
        completed_lock = threading.Lock()
        # Hosts whose probe raised (`_probe_host`): neither reached nor silent.
        failures = run["failures"]

        # Emit initial progress
        if getattr(self, 'current_scan_id', None) == scan_id:
            self._emit_run(scan_id, "intrusion_progress", {"progress": 0, "scanned": 0, "total": probed_count})
        
        # Adjust threads based on mode
        actual_threads = self.max_threads
        if scan_mode == "DEEP":
            actual_threads = 100 # Speed up deep scan
        elif scan_mode == "STEALTH":
            actual_threads = 10 # Slow down stealth scan
            
        def worker():
            nonlocal completed
            import random as _rnd
            while self.scanning and getattr(self, 'current_scan_id', None) == scan_id:
                # Blocking get with a timeout — a `not q.empty()` pre-check is
                # check-then-act and strands every loser on the last item forever
                try:
                    ip = q.get(timeout=0.2)
                except queue.Empty:
                    break
                finished = self._probe_host(ip, scan_mode, scan_id, failures, completed_lock)
                still_current = getattr(self, 'current_scan_id', None) == scan_id
                with completed_lock:
                    completed += 1
                    done = completed
                    if still_current and finished:
                        run["reached"] += 1
                if still_current and finished:
                    self._note_reached(scan_id)

                # Emit progress frequently
                if done % max(1, progress_total // 20) == 0 or done == probed_count:
                    progress = int((done / progress_total) * 100)
                    if getattr(self, 'current_scan_id', None) == scan_id:
                        self._emit_run(scan_id, "intrusion_progress", {"progress": progress, "scanned": done, "total": probed_count})
                q.task_done()
                
                # STEALTH: Randomized inter-host delay to avoid burst patterns
                if scan_mode == "STEALTH":
                    time.sleep(_rnd.uniform(0.5, 2.0))
                
        threads = run["workers"]
        for _ in range(actual_threads):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            threads.append(t)

        # Waited for in full while the run is current. Once it is stopped, a
        # worker still inside a host has only the grace a secondary gets: what it
        # finds now is dropped anyway, and the completion must not wait on it.
        stopped_at = None
        for t in threads:
            while t.is_alive():
                if not self._run_is_current(scan_id):
                    stopped_at = stopped_at or time.monotonic()
                    if time.monotonic() - stopped_at >= SECONDARY_STOP_GRACE_SECONDS:
                        break
                t.join(0.2)

        # Said as soon as the primary has probed its whole plan, for the reason
        # `_finished_scope` gives: a HALT or a disconnect while the secondaries
        # are still going must not cost this subnet its figure.
        # A host whose probe failed was tried, so the subnet finished its plan; it
        # says which hosts it could not probe.
        with completed_lock:
            reached = run["reached"]
            primary_failures = list(failures)
        if reached + len(primary_failures) >= probed_count:
            self._emit_run(scan_id, "intrusion_scope", self._finished_scope(
                scope, reached, planned=probed_count, failures=primary_failures))

        # The run is not over until its secondary subnets are: completing here
        # let the UI close the sweep, save it and count its hosts while the
        # secondaries were still finding more.
        self._wait_for_secondaries(scan_id, secondaries)

        # Only run diff/history bookkeeping if we are still the active scan
        if getattr(self, 'current_scan_id', None) == scan_id:
            self._emit_scan_diff(scan_id)
            self.scanning = False

        # Terminal event: normal completion, or aborted if stop() tore us down
        aborted = getattr(self, 'current_scan_id', None) != scan_id
        with completed_lock:
            probed_done = run["reached"] if aborted or failures else probed_count
            primary_failures = list(failures)
        if aborted and probed_done + len(primary_failures) < probed_count:
            # The scope emitted above described the plan, and the UI keeps one
            # scope per subnet -- so it is restated with what was reached.
            self._emit_run(scan_id, "intrusion_scope", self._stopped_scope(
                scope, probed_done, probed_count, failures=primary_failures))
        self._emit_terminal(scan_id, probed_count, aborted=aborted,
                            range_size=len(ip_list), probed=probed_done)

    def _coverage_caveat(self, ip_list, probed_count, udp_sweep):
        """
        What a subnet's scope says about the addresses it did not probe.

        Returns (caveat, never_swept, off_link). `udp_sweep` is the subnet's own
        ARP-populating sweep, or None when it had none -- an additional subnet
        swept on its own, outside `_run_scan` -- in which case nothing in the
        range was contacted before the pre-filter read the ARP table.
        """
        arp_error = getattr(self, "arp_read_error", None)
        off_link = probed_count >= len(ip_list) and self._range_is_off_link(ip_list)
        if udp_sweep is None:
            never_swept = 0 if off_link else max(0, len(ip_list) - probed_count)
        else:
            never_swept = max(0, len(ip_list) - udp_sweep.get("attempted", 0))
        caveat = ("Addresses that did not answer ARP in time were not probed. "
                  "A host that is powered on but silent, firewalled against "
                  "ARP, or simply slow will be absent from these results — "
                  "absence here is not evidence that nothing is there.")
        if off_link:
            caveat = _OFF_LINK_CAVEAT
        elif arp_error and probed_count >= len(ip_list):
            # DEEP falls back to the whole range when ARP found nothing, so the
            # failed read cost nothing here, and saying "fallback sample, re-run
            # in DEEP" described a full sweep as unsurveyed.
            caveat = (
                f"The ARP table could not be read ({arp_error}), {_WHOLE_RANGE_PROBED} "
                "A host that is powered on but firewalled or slow to answer may still be "
                "absent from these results.")
        elif arp_error:
            # The pre-filter decides what gets probed, so a failed read is the
            # most consequential failure in the sweep and the least visible: the
            # fallback quietly narrows 253 addresses to two and the run
            # completes looking normal.
            caveat = (
                f"The ARP table could not be read ({arp_error}), so the pre-filter that decides "
                "which addresses to probe had nothing to work from. This sweep covered only a "
                "fallback sample. Treat this subnet as unsurveyed rather than quiet, and re-run "
                "in DEEP mode, which ignores the pre-filter entirely."
            )
        elif udp_sweep is None:
            caveat = (
                "No ARP-populating sweep was sent to this subnet, so only addresses already "
                "in this machine's ARP table were probed here; the rest were never contacted. "
                "Absence here is not evidence that nothing is there.")
        elif udp_sweep.get("error"):
            caveat = (f"The UDP ping sweep that populates the ARP table failed "
                      f"({udp_sweep['error']}), so the pre-filter had little or nothing to work "
                      "from. Treat this subnet as unsurveyed rather than quiet.")
        elif never_swept > 0:
            caveat = (f"{never_swept} of the {len(ip_list)} addresses in this range were never "
                      f"contacted: the ARP-populating sweep is capped at {udp_sweep.get('cap')} "
                      "addresses per subnet to avoid flooding the segment with broadcasts. "
                      "Nothing in this result describes those addresses. Of the rest, any that "
                      "did not answer ARP in time were also not probed.")
        return caveat, never_swept, off_link

    def _local_ip_in(self, cidr):
        """This machine's address on `cidr`, or None when it holds none there."""
        try:
            net = IPy.IP(cidr, make_net=True)
            for ip in sorted(self._get_all_local_ips() or ()):
                try:
                    if IPy.IP(ip) in net:
                        return ip
                except Exception:
                    continue
        except Exception:
            logger.debug("no local address for %s", cidr, exc_info=True)
        return None

    def _secondary_threads(self, scan_mode):
        """How many hosts an additional subnet probes at once.

        It probed one at a time while the primary ran fifty, which on a second
        adapter turned a QUICK sweep into the longest part of the run. It now
        gets the ordinary pool, never DEEP's hundred: it runs beside the
        primary's, not after it. STEALTH keeps its slow, spread-out pace.
        """
        if scan_mode == "STEALTH":
            return max(1, min(10, self.max_threads))
        return max(1, self.max_threads)

    def _wait_for_secondaries(self, scan_id, threads):
        """
        Wait for this run's secondary subnets to finish. True when they all did.

        Progress keeps flowing meanwhile, for the whole run: the primary's own
        progress reached 100 when it drained. It is tagged `all_subnets: true`,
        because its `scanned`/`total` count every subnet: sent untagged, the UI
        read it as the primary's and its bar fell from 100% to 12%, and a
        disconnect then recorded the all-subnet count as the primary's probed
        figure (34 of a plan of 10). Bounded either way: after Stop by
        SECONDARY_STOP_GRACE_SECONDS, otherwise by SECONDARY_STALL_SECONDS with no
        host finished. A secondary given up on is still running: it is restated
        as cut short here (`_give_up_secondaries`), the terminal event counts only
        what it reached, and once that event is out nothing more of it is sent.
        """
        last_reached, moved_at, stopped_at = None, time.monotonic(), None
        while True:
            alive = [t for t in threads if t.is_alive()]
            if not alive:
                return True
            alive[0].join(0.25)
            now = time.monotonic()
            if not self._run_is_current(scan_id):
                stopped_at = stopped_at or now
                if now - stopped_at >= SECONDARY_STOP_GRACE_SECONDS:
                    logger.warning("secondary subnet still busy %.0fs after Stop; completing without it",
                                   now - stopped_at)
                    self._give_up_secondaries(scan_id, error=None)
                    return False
                continue
            summary = self._sweep_summary(scan_id) or {}
            # A host whose probe failed was still finished with: it is progress,
            # not a stall.
            reached = summary.get("reached", 0) + summary.get("failed", 0)
            planned = summary.get("probed", 0)
            if reached != last_reached:
                last_reached, moved_at = reached, now
                if planned:
                    done = min(reached, planned)
                    self._emit_run(scan_id, "intrusion_progress", {
                        "progress": int(done * 100 / planned), "scanned": done, "total": planned,
                        "all_subnets": True})
            elif now - moved_at >= SECONDARY_STALL_SECONDS:
                logger.warning("secondary subnet finished no host in %.0fs; completing without it",
                               now - moved_at)
                self._give_up_secondaries(scan_id, error=(
                    f"no address finished in {SECONDARY_STALL_SECONDS:.0f} s, so the sweep "
                    "completed without the rest of this subnet"))
                return False

    def _give_up_secondaries(self, scan_id, error):
        """
        Restate every secondary subnet of `scan_id` that has not said its last word.

        Called when `_wait_for_secondaries` stops waiting. The subnet's thread is
        still running and would have restated itself later -- after the completion,
        into a sweep the UI had closed, or not at all. Its figures are said now, as
        cut short (`error` None after a Stop), and its thread stops at its next host
        (`_secondary_goes_on`).
        """
        run = self._runs.get(scan_id) or {}
        for state in list(run.get("subnets", {}).values()):
            with self._subnet_lock:
                if state["closed"]:
                    continue
                state["closed"] = True
                probed, planned = state["probed"], state["planned"]
                failures = list(state["failures"])
                scope = dict(state["scope"])
            self._emit_run(scan_id, "intrusion_scope", self._stopped_scope(
                scope, probed, planned, error=error, failures=failures))

    def _secondary_goes_on(self, scan_id, state):
        """Whether a secondary subnet probes another host: its run is current, and open."""
        return self._run_is_current(scan_id) and not state["closed"]

    def _secondary_last_word(self, scan_id, state, scope_event):
        """Emit a secondary subnet's final scope, unless it was given up on first."""
        with self._subnet_lock:
            if state["closed"]:
                return
            state["closed"] = True
        self._emit_run(scan_id, "intrusion_scope", scope_event)

    @staticmethod
    def _failure_fields(failures):
        """
        What a scope says about hosts whose probe raised: the count, the first
        FAILED_HOSTS_NAMED of them with their errors, and a sentence for the caveat.
        """
        if not failures:
            return {}, ""
        named = failures[:FAILED_HOSTS_NAMED]
        ips = ", ".join(f["ip"] for f in named)
        more = f" and {len(failures) - len(named)} more" if len(failures) > len(named) else ""
        sentence = (f"{len(failures)} address(es) could not be probed because the probe failed "
                    f"({failures[0]['error']}): {ips}{more}. Nothing is known about them; they "
                    "are counted neither as probed nor as silent.")
        return {"addresses_failed": len(failures), "failed_hosts": named}, sentence

    @classmethod
    def _stopped_scope(cls, scope, probed, planned, error=None, failures=None):
        """
        `scope` restated for a subnet whose sweep ended before its plan did.

        Every field of the original is kept -- the UI replaces a subnet's scope with
        the latest one, so a restatement that dropped `addresses_in_range` read as a
        subnet with nothing in it. `addresses_probed` becomes what was actually
        probed, `addresses_planned` keeps the plan, and `addresses_not_reached` is
        the difference: addresses that were due to be probed and never were, or whose
        probe failed (`failures`, named in `failed_hosts`).
        """
        out = dict(scope)
        failed, failed_sentence = cls._failure_fields(failures)
        out.update(failed)
        out["addresses_probed"] = probed
        out["addresses_planned"] = planned
        out["addresses_not_reached"] = max(0, planned - probed)
        if error:
            out["error"] = error
            reason = (f"This subnet's sweep stopped early after {probed} of {planned} "
                      f"planned address(es): {error}. The rest were never contacted, and "
                      "no absence of findings among them means anything.")
        else:
            out["aborted"] = True
            reason = (f"This subnet's sweep was stopped after {probed} of {planned} "
                      "planned address(es). The rest were never contacted.")
        # A caveat saying the whole range was probed described the plan; the sweep
        # stopped before it got there.
        caveat = (scope.get("caveat") or "").replace(_WHOLE_RANGE_PROBED, _WHOLE_RANGE_STOPPED)
        out["caveat"] = " ".join(p for p in (reason, failed_sentence, caveat) if p)
        return out

    @classmethod
    def _finished_scope(cls, scope, probed, planned=None, failures=None):
        """
        `scope` restated for a subnet whose sweep went through every address it planned.

        The first scope event's `addresses_probed` is the plan. On a HALT the UI
        keeps no plan as a probed figure until the engine says what was reached,
        and only a subnet cut short was ever restated -- so a secondary that had
        finished before the HALT kept no figure at all, and the report said its
        probed count was not recorded. This is the subnet saying it finished:
        `finished: true`, and nothing left unreached but the hosts whose probe
        failed (`failures`), which are named.
        """
        out = dict(scope)
        planned = probed if planned is None else planned
        failed, failed_sentence = cls._failure_fields(failures)
        out.update(failed)
        out["addresses_probed"] = probed
        out["addresses_planned"] = planned
        out["addresses_not_reached"] = max(0, planned - probed)
        out["finished"] = True
        if failed_sentence:
            caveat = scope.get("caveat") or ""
            out["caveat"] = failed_sentence + (" " + caveat if caveat else "")
        return out

    def _emit_scan_diff(self, scan_id):
        """
        Compare this sweep's ARP cache with the previous one and report the change.

        Extracted from `_run_scan` so it can be tested. It was inline, and what it
        does on a failed ARP read -- the case that produced a "every device left the
        network" event out of a local command timing out -- was unreachable from a
        test without running a real sweep.
        """
        if getattr(self, 'current_scan_id', None) != scan_id:
            return
        # Scan History Diff Detection
        #
        # The diff is built from the ARP cache, so it is only meaningful when the
        # ARP read worked. `_read_arp_cache` returns {} on failure -- a timeout, a
        # non-zero exit, output a localised Windows prints in a shape the parser
        # does not recognise -- and this block had no guard, so `current_ips` was
        # empty and `disappeared_devices` became *every device seen last time*.
        # An `intrusion_diff {type: "disappeared"}` naming the whole LAN: a claim
        # that those machines left the network, manufactured out of a failed local
        # command, emitted while the sibling `intrusion_scope` event was correctly
        # reporting that the ARP table could not be read.
        #
        # The history is left alone in that case too. Overwriting it with {} would
        # have left the next sweep comparing against nothing, so the genuinely new
        # devices it found would go unannounced as well -- a second sweep's worth
        # of silent diff detection paid for one failed read.
        arp_failed = getattr(self, 'arp_read_error', None) is not None
        if arp_failed:
            self._emit_run(scan_id, "intrusion_diff", {
                "type": "unavailable",
                "devices": [],
                "count": 0,
                "reason": (
                    "The ARP table could not be read, so no comparison with the previous "
                    f"sweep was possible ({self.arp_read_error}). Nothing is claimed about "
                    "devices arriving or leaving."
                ),
            })
        else:
            # Only the swept network's devices, and only against the same network.
            #
            # This compared the machine's whole ARP table -- every adapter, plus
            # multicast and broadcast entries -- with the previous sweep's, whatever
            # had been swept and wherever. After auditing a second site, every
            # device from the first was announced as no longer responding; a VM
            # adapter's neighbours and a multicast group came and went as devices.
            #
            # And one baseline per subnet. There was one per machine: a sweep of
            # the Wi-Fi network alone after a sweep of Wi-Fi and Ethernet compared
            # fine, but a sweep of Ethernet alone in between replaced the Wi-Fi
            # baseline, and the next Wi-Fi sweep was "a different network" with
            # nothing reported. Each subnet is now compared with the last sweep
            # that covered it, and a subnet with no earlier sweep says nothing.
            nets = self._swept_networks()
            current = self._devices_in(getattr(self, 'arp_cache', {}) or {}, nets)
            baselines = dict(getattr(self, '_baselines', None) or {})
            last_swept = list(getattr(self, '_last_swept', None) or [])
            compared, other_gateway = [], []
            new_devices, disappeared_devices = set(), set()
            for net in nets:
                cidr = str(net)
                here = self._devices_in(current, [net])
                # The gateway's MAC is what tells two sites that both use
                # 192.168.1.0/24 apart.
                gateway_macs = sorted({mac for ip, mac in here.items() if ip in self._gateways})
                before = baselines.get(cidr)
                if before and before["devices"]:
                    if (before["gateway_macs"] and gateway_macs
                            and not set(before["gateway_macs"]) & set(gateway_macs)):
                        other_gateway.append(cidr)
                    else:
                        compared.append(cidr)
                        new_devices |= set(here) - set(before["devices"])
                        disappeared_devices |= set(before["devices"]) - set(here)
                baselines[cidr] = {"devices": here, "gateway_macs": gateway_macs}

            if other_gateway:
                self._emit_run(scan_id, "intrusion_diff", {
                    "type": "unavailable",
                    "devices": [],
                    "count": 0,
                    "subnets": other_gateway,
                    "reason": (
                        f"The previous sweep of {', '.join(other_gateway)} was of a different "
                        "network, behind a different gateway, so no device on it is reported "
                        "as new or gone."
                    ),
                })
            elif not compared and last_swept and not set(last_swept) & {str(n) for n in nets}:
                self._emit_run(scan_id, "intrusion_diff", {
                    "type": "unavailable",
                    "devices": [],
                    "count": 0,
                    "reason": (
                        "The previous sweep was of a different network "
                        f"({', '.join(last_swept)}), so no device is reported as new or gone."
                    ),
                })
            if new_devices:
                self._emit_run(scan_id, "intrusion_diff", {
                    "type": "new",
                    "devices": sorted(new_devices),
                    "count": len(new_devices),
                    "subnets": compared,
                })
            if disappeared_devices:
                self._emit_run(scan_id, "intrusion_diff", {
                    "type": "disappeared",
                    "devices": sorted(disappeared_devices),
                    "count": len(disappeared_devices),
                    "subnets": compared,
                })

            # This sweep becomes each of its subnets' baseline; the others keep theirs.
            self._baselines = baselines
            self._last_swept = sorted(str(n) for n in nets)

    def _swept_networks(self):
        """The subnets this run swept, as IPy networks. Unparseable ones are dropped."""
        nets = []
        for cidr in getattr(self, '_swept_subnets', None) or []:
            try:
                nets.append(IPy.IP(cidr, make_net=True))
            except Exception:
                continue
        return nets

    @staticmethod
    def _devices_in(table, nets):
        """`{ip: mac}` entries that are unicast hosts inside one of `nets`.

        Excludes each network's own and broadcast address, and any MAC with the
        group bit set (multicast, broadcast), which names no device.
        """
        out = {}
        for ip, mac in (table or {}).items():
            try:
                if int(str(mac).replace("-", ":").split(":")[0], 16) & 1:
                    continue
                addr = IPy.IP(ip)
            except Exception:
                continue
            for net in nets:
                if addr in net and addr != net.net() and addr != net.broadcast():
                    out[ip] = mac
                    break
        return out

    def _scan_single_subnet(self, target_cidr, scan_id, scan_mode):
        """
        Sweep one additional subnet: its ARP pre-filter, its scope, its hosts.

        Its UDP ping sweep was sent by `_run_scan`, with the primary's, before the
        one ARP read (`run["udp"]`). Runs on its own thread, started by `_run_scan`, which waits for it before
        the terminal event (`_wait_for_secondaries`). Two things here used to cost
        the run its honesty.

        **The primary subnet's completion stopped it.** `_run_scan` sets
        `self.scanning = False` when it finishes, and the loop below read that as a
        stop signal and broke. The primary runs 50 workers (100 in DEEP) while this
        probes sequentially, so the primary finishes first essentially always -- and
        `intrusion_scope` and `_note_sweep` have already claimed every one of these
        addresses as probed, which `_emit_terminal` folds into
        `addresses_probed_all_subnets`. On a multi-NIC host the report stated that
        the secondary subnets had been swept when most of their addresses were never
        contacted. The loop now watches `current_scan_id`, which is what actually
        identifies this run, and `stop()` changes it -- so an operator stop still
        halts it while another subnet merely finishing does not.

        **Every failure was invisible.** The body ended in `except Exception: pass`,
        wrapping the IPy parse, the pre-filter and every `scan_host` -- after the
        scope claim had already been emitted. A subnet that died halfway was
        indistinguishable from one that was swept clean. A host whose probe raises
        is now named and skipped (`_probe_host`); anything else that raises ends the
        subnet with the error.

        Its figures live in `state`, registered on the run, so a run that stops
        waiting for this subnet can restate it (`_give_up_secondaries`). Whichever
        of the two speaks first closes the subnet; the other says nothing more.
        """
        probed_here = 0
        failures = []
        # What is known about the subnet when something goes wrong. The error event
        # restates it rather than dropping it: the UI keeps one scope per subnet, and
        # one without `addresses_in_range` read as a subnet with no addresses in it.
        scope = {"subnet": target_cidr, "addresses_in_range": None, "addresses_probed": 0,
                 "scan_mode": scan_mode, "caveat": ""}
        planned = 0
        state = {"scope": scope, "probed": 0, "planned": 0, "failures": failures, "closed": False}
        run = self._runs.get(scan_id)
        if run is not None:
            run.setdefault("subnets", {})[target_cidr] = state
        try:
            ips = _sweep_range(target_cidr)
            ip_list = [str(ip) for ip in ips][1:-1]
            scope["addresses_in_range"] = len(ip_list)
            # Same ARP pre-filter as the primary path — scanning all 254 addresses
            # sequentially turns a QUICK scan on a second NIC into hours of work
            probed = self._filter_alive_ips(ip_list, scan_mode)
            planned = len(probed)
            # Background subnets count toward the run too. Without this the
            # terminal event described the primary subnet alone, so a report
            # could read "scanned 2 addresses, found 6 hosts".
            self._note_sweep(scan_id, len(ip_list), len(probed))
            # This subnet's own ARP-populating sweep, sent by `_run_scan` before
            # the ARP read. None when there was none (this subnet swept on its
            # own): then an address the pre-filter dropped was never contacted at
            # all -- not asked and silent, never asked -- and the scope says so.
            udp_sweep = ((self._runs.get(scan_id) or {}).get("udp") or {}).get(target_cidr)
            arp_error = getattr(self, "arp_read_error", None)
            caveat, never_swept, off_link = self._coverage_caveat(ip_list, len(probed), udp_sweep)
            scope = {
                "subnet": target_cidr,
                "addresses_in_range": len(ip_list),
                "addresses_probed": len(probed),
                "skipped_by_arp_filter": max(0, len(ip_list) - len(probed)),
                "addresses_never_swept": never_swept,
                "arp_read_error": arp_error,
                "udp_sweep": udp_sweep,
                "scan_mode": scan_mode,
                "discovery": (_OFF_LINK_DISCOVERY if off_link
                              else "full range (DEEP ignores the ARP pre-filter)"
                              if scan_mode == "DEEP" and len(probed) == len(ip_list)
                              else "ARP cache after a UDP ping sweep" if udp_sweep is not None
                              else "ARP cache, with no sweep of this subnet"),
                "interface_network": self._interface_network(target_cidr),
                "caveat": self._with_narrowing(target_cidr, f"Additional subnet. {caveat}"),
            }
            with self._subnet_lock:
                state["scope"], state["planned"] = scope, planned
            self._emit_run(scan_id, "intrusion_scope", scope)
            ip_list = probed

            # Probed by a pool, as the primary is. One host at a time made a
            # second adapter's QUICK sweep the longest part of the run.
            q = queue.Queue()
            for ip in probed:
                q.put(ip)
            counted = {"probed": 0}
            # Anything but a host probe raising (which `_probe_host` names and
            # skips) ends the subnet with the error, as it did one host at a time:
            # the first one stops every worker and is raised below.
            errors = []

            def worker():
                try:
                    work()
                except Exception as e:  # noqa: BLE001 -- raised again on this subnet's thread
                    errors.append(e)

            def work():
                import random as _rnd
                # `current_scan_id` only. `self.scanning` is cleared by whichever
                # subnet finishes first, which is not a stop and must not read as one.
                while self._secondary_goes_on(scan_id, state) and not errors:
                    try:
                        ip = q.get_nowait()
                    except queue.Empty:
                        return
                    finished = self._probe_host(ip, scan_mode, scan_id, failures, self._subnet_lock)
                    # A host finished after Stop is dropped unreported by `scan_host`,
                    # so it is not counted as probed either.
                    if not self._secondary_goes_on(scan_id, state):
                        return
                    if finished:
                        with self._subnet_lock:
                            counted["probed"] += 1
                            state["probed"] = counted["probed"]
                        self._note_reached(scan_id)
                    if scan_mode == "STEALTH":
                        time.sleep(_rnd.uniform(0.5, 2.0))

            pool = [threading.Thread(target=worker, daemon=True)
                    for _ in range(min(self._secondary_threads(scan_mode), max(1, len(probed))))]
            for t in pool:
                t.start()
            for t in pool:
                t.join()
            with self._subnet_lock:
                probed_here = counted["probed"]
            if errors:
                raise errors[0]
        except Exception as e:
            logger.exception("secondary subnet sweep failed for %s", target_cidr)
            self._secondary_last_word(scan_id, state, self._stopped_scope(
                scope, probed_here, planned, error=f"{type(e).__name__}: {e}",
                failures=list(failures)))
            return

        # Said plainly when the run was cut short rather than finishing. The figures
        # emitted before the loop describe what was planned. A subnet that finished
        # says that too (`_finished_scope`), naming any host whose probe failed.
        if probed_here + len(failures) < len(ip_list):
            last = self._stopped_scope(scope, probed_here, len(ip_list), failures=list(failures))
        else:
            last = self._finished_scope(scope, probed_here, planned=len(ip_list),
                                        failures=list(failures))
        self._secondary_last_word(scan_id, state, last)

    def start(self, target_cidr=None, scan_mode="QUICK", extra_subnets=None,
              session_id=None, narrowed_subnets=None):
        """
        Begin a sweep.

        `target_cidr` / `extra_subnets` let the caller decide what is swept.
        Leaving both None keeps auto-discovery. See `_run_scan` for why the
        caller's choice has to be carried rather than rediscovered here.

        `session_id` is the caller's name for this run, echoed on its events.
        `narrowed_subnets` maps a caller's CIDR that was narrowed to the range it
        asked for, so the scope caveat says what was left out.
        """
        self.scanning = False # Signal any old threads to die
        # This machine's addresses, read again for every sweep. Read once per
        # process, they went stale when the laptop joined another network or took
        # a new DHCP lease: a client now holding the old address was marked as
        # this machine and left out of the report, and a range holding none of
        # the cached addresses was treated as off-link.
        self.__dict__.pop('_local_ips_cache', None)
        # Unique ID for this run. Strictly increasing: two starts inside one
        # clock tick would otherwise share an id, and with it a session.
        scan_id = time.time()
        last = getattr(self, "_last_scan_id", None)
        if last is not None and scan_id <= last:
            scan_id = last + 1e-6
        self._last_scan_id = self.current_scan_id = scan_id
        # This sweep's own, not added to the last one's: a mapping left over from
        # an earlier sweep put "the rest of X was not swept" on a range that was
        # typed in whole. A new mapping, set only once this run is the latest, so
        # a halted run still reading ipconfig (`_note_adapter_narrowing`) can tell
        # it is no longer its own.
        self.narrowed_subnets = dict(narrowed_subnets or {})
        sessions =getattr(self, "_run_sessions", None)
        if sessions is None:
            sessions = self._run_sessions = {}
        sessions[self.current_scan_id] = session_id
        while len(sessions) > self._RUN_SESSIONS_KEPT:
            del sessions[next(iter(sessions))]
        self.scanning = True

        t = threading.Thread(
            target=self.run_scan,
            args=(target_cidr, self.current_scan_id, scan_mode, extra_subnets),
            daemon=True,
        )
        t.start()

        
    def stop(self):
        self.scanning = False
        self.stop_advanced_intel()
        # Remember who was torn down so run_scan can still emit its terminal event.
        # A second Stop, after the first cleared the current run, has nothing new
        # to name; writing None over the first one's id cost that run its completion.
        current = getattr(self, 'current_scan_id', None)
        if current is not None:
            self.stopped_scan_id = current
        self.current_scan_id = None
