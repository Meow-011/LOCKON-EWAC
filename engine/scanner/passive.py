"""LOCKON EWAC — Passive Traffic Analyzer
Listens to broadcast/multicast network traffic to gather intelligence
without performing any active scanning.
Captures: ARP requests, DHCP hostname leaks, mDNS announcements.
Requires: Npcap (managed mode is sufficient for broadcast traffic)
"""
import ipaddress
import re
import threading
import time
from datetime import datetime

from runctl import RunControl


#: Shortest gap between two `passive_host` events for the same host, in seconds.
#:
#: Every observed packet used to emit one event. On a busy link that is thousands
#: of writes a second onto a single pipe, and now that `IPCHandler.emit` holds a
#: lock the cost is paid by every other thread that wants to report something —
#: the flood would throttle the scanners it shares the pipe with.
#:
#: A repeat sighting of a host already on screen carries almost nothing: the
#: record is kept in `discovered` either way and the summary is authoritative.
#: What must never be dropped is the *first* sighting of a host, so `is_new`
#: always emits regardless of this interval.
_HOST_EVENT_MIN_INTERVAL_S = 2.0

#: The longest capture a caller may ask for, in seconds: a day. The value
#: arrives over IPC; a string raised TypeError inside the capture thread.
MAX_DURATION_S = 86400


def _duration_or_none(value):
    """A capture length in whole seconds within 1..MAX_DURATION_S, or None (until stopped)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if seconds != seconds or seconds <= 0:  # NaN, zero, negative
        return None
    return int(min(max(seconds, 1), MAX_DURATION_S))


# Values taken from a captured packet are checked before they are kept. Scapy
# reads an ARP sender as a MAC and an IPv4 address only when the packet says
# it carries those (hardware type 1, length 6; protocol 0x0800, length 4); any
# other ARP gives raw bytes. Kept as they were, bytes in a host record made
# the passive_host event and every later summary fail to serialise -- one odd
# packet from any machine on the link broke the capture's results for good.

def _mac_or_none(value):
    """An Ethernet address as 'aa:bb:cc:dd:ee:ff', or None for anything else."""
    if isinstance(value, (bytes, bytearray)):
        return ":".join(f"{b:02x}" for b in value) if len(value) == 6 else None
    if isinstance(value, str) and re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", value):
        return value.lower()
    return None


def _ipv4_or_none(value):
    """A dotted IPv4 address as a string, or None for anything else."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None



def interface_for_address(address, ifaces=None):
    """The name of the capture interface holding IPv4 `address`, or None.

    Passive capture listened on the survey adapter chosen in Settings, which on a
    machine with two adapters is not necessarily the one on the network being
    audited: it heard the other network, and the header said "ALL". The audited
    network's adapter is found by the address this machine holds on it.
    """
    if ifaces is None:
        try:
            from scapy.all import conf
            ifaces = list(conf.ifaces.values())
        except Exception:
            return None
    for iface in ifaces:
        held = set()
        ip = getattr(iface, "ip", None)
        if ip:
            held.add(ip)
        ips = getattr(iface, "ips", None)
        if isinstance(ips, dict):
            held.update(ips.get(4) or [])
        if address in held:
            return getattr(iface, "name", None) or None
    return None

class PassiveAnalyzer:
    def __init__(self, ipc_handler):
        self.ipc = ipc_handler
        # One token per capture; see runctl. `analyzing` reads it.
        self._runs = RunControl()
        self.analysis_thread = None
        self.discovered = {}    # IP → {"mac": str, "hostname": str, "source": str, "first_seen": str}
        self._lock = threading.Lock()
        # IP → monotonic time of the last emitted passive_host event.
        self._last_emit = {}
        # Counts what the rate limit held back, so the summary can say so rather
        # than leaving the operator to infer it from a quiet feed.
        self._suppressed_events = 0
        # MAC → DHCP hostname heard before the client had an address.
        self._names_by_mac = {}

    @property
    def analyzing(self):
        """Whether a capture is under way (and not stopped)."""
        return self._runs.active

    def start(self, interface=None, duration=None, address=None):
        """Start passive traffic analysis.
        
        Args:
            interface: Network interface to sniff on (None = default)
            address: This machine's address on the network being audited. The
                interface holding it is listened on, and named, in place of
                `interface` when one is found (`interface_for_address`).
            duration: How long to sniff in seconds (None = until stopped).
                Anything that is not a positive number means until stopped.
        """
        if self.analyzing:
            return

        duration = _duration_or_none(duration)
        if isinstance(address, str) and address:
            interface = interface_for_address(address) or interface
        token = self._runs.start()
        # This run's own record, so its completion counts its own hosts even
        # if a newer capture has started and replaced `self.discovered`.
        discovered = self.discovered = {}
        # Reset alongside `discovered`, or a previous run's rate-limit timers
        # would suppress the opening sightings of this one.
        self._last_emit = {}
        self._suppressed_events = 0
        self._names_by_mac = {}
        # The interface actually listened on, for the page to name. It showed the
        # survey adapter from Settings, or "ALL", whichever network was audited.
        self.ipc.emit("passive_started", {"interface": interface, "address": address,
                                          "duration": duration})

        def _analyze_loop():
            try:
                self._run_analysis(interface, duration, token)
            finally:
                # Single terminal event on every path (success, error, abort),
                # unless a newer capture has replaced this one: the UI is then
                # showing that one, and this stop would read as its end.
                if self._runs.finish(token):
                    self.ipc.emit("passive_stopped", {
                        "total_hosts": len(discovered)
                    })

        self.analysis_thread = threading.Thread(target=_analyze_loop, daemon=True)
        self.analysis_thread.start()

    def _run_analysis(self, interface=None, duration=None, token=None):
        """Sniff broadcast traffic in short slices until stopped or expired.

        Bounded slices mean ``stop()`` is honoured within ~1s even on a silent
        link, where ``stop_filter`` alone would never be evaluated. The loop
        watches its own run's `token`, so a Start straight after Stop cannot
        revive it.
        """
        if token is None:
            token = self._runs.start()
        try:
            from scapy.all import sniff, ARP, BOOTP, DHCP, DNS, IP, Ether
        except ImportError:
            self.ipc.emit("passive_error", {
                "message": "Scapy not available. Install with: pip install scapy"
            })
            return

        def _handle_packet(pkt):
            if token.stopped:
                return

            now = datetime.now().isoformat()

            # ── ARP: who-has requests reveal active devices ──
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                if arp.op == 1:  # who-has (request)
                    self._register_host(
                        ip=arp.psrc,
                        mac=arp.hwsrc,
                        hostname=None,
                        source="ARP",
                        detail=f"Looking for {arp.pdst}",
                        timestamp=now,
                    )
                elif arp.op == 2:  # is-at (reply)
                    self._register_host(
                        ip=arp.psrc,
                        mac=arp.hwsrc,
                        hostname=None,
                        source="ARP-Reply",
                        detail=f"Resolved {arp.psrc}",
                        timestamp=now,
                    )

            # ── DHCP: hostname field reveals device name ──
            if pkt.haslayer(DHCP):
                try:
                    options = {}
                    for opt in pkt[DHCP].options:
                        if isinstance(opt, tuple) and len(opt) >= 2:
                            options[opt[0]] = opt[1]

                    hostname = None
                    if 'hostname' in options:
                        raw = options['hostname']
                        if isinstance(raw, bytes):
                            hostname = raw.decode('utf-8', errors='ignore')
                        elif isinstance(raw, str):
                            hostname = raw

                    src_mac = pkt[Ether].src if pkt.haslayer(Ether) else None
                    src_ip = pkt[IP].src if pkt.haslayer(IP) else None
                    ciaddr = pkt[BOOTP].ciaddr if pkt.haslayer(BOOTP) else None
                    self._dhcp_hostname(hostname, src_ip, options.get('requested_addr'),
                                        ciaddr, src_mac, now)
                except Exception:
                    pass

            # ── mDNS: the responder's own host name ──
            if pkt.haslayer(DNS) and pkt.haslayer(IP):
                try:
                    if pkt[DNS].qr == 1:
                        self._mdns_reply(bytes(pkt[DNS]), pkt[IP].src,
                                         pkt[Ether].src if pkt.haslayer(Ether) else None, now)
                except Exception:
                    pass

        # Sniff in short slices so stop() is honoured promptly on a quiet link
        deadline = (time.monotonic() + duration) if duration else None
        while token.live:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                slice_timeout = min(1, remaining)
            else:
                slice_timeout = 1
            try:
                sniff(
                    iface=interface,
                    prn=_handle_packet,
                    stop_filter=lambda p: token.stopped,
                    store=False,
                    timeout=slice_timeout,
                    filter="arp or port 67 or port 68 or port 5353",
                )
            except PermissionError:
                self.ipc.emit("passive_error", {
                    "message": "Permission denied. Npcap required for passive sniffing."
                })
                return
            except Exception as e:
                self.ipc.emit("passive_error", {
                    "message": f"Passive analysis failed: {str(e)[:200]}"
                })
                return

    def _mdns_reply(self, dns_bytes, src_ip, mac, timestamp):
        """Register the sender of an mDNS reply, named as the active sweep names it.

        This took the first answer whose owner contained ".local" as the host's
        name. In a DNS-SD reply that is a PTR whose owner is a service type, so a
        Chromecast was listed as "_googlecast._tcp" and a printer as "_ipp._tcp".
        `mdns_host_name` reads the A record for the sender, else an SRV target,
        and returns None when the reply names only services -- then the host is
        still recorded as seen, without a name.
        """
        from scanner.lan_discovery import mdns_host_name
        name = mdns_host_name(dns_bytes, src_ip)
        self._register_host(
            ip=src_ip,
            mac=mac,
            hostname=name,
            source="mDNS",
            detail=f"Announced: {name}.local" if name else "Answered mDNS (services only, no host name)",
            timestamp=timestamp,
        )

    def _dhcp_hostname(self, hostname, src_ip, requested_addr, ciaddr, mac, timestamp):
        """Attribute a DHCP hostname (option 12) to an address.

        The packets that carry it -- DISCOVER and REQUEST -- come from 0.0.0.0,
        because the client has no address yet, and `_register_host` drops that
        source. Keyed on it, almost every DHCP hostname was thrown away. The
        address is the one the client asks for (option 50) or already holds
        (ciaddr); with neither, the name is kept against the MAC and given to
        that MAC's address when it is next seen.
        """
        hostname = hostname.strip() if isinstance(hostname, str) else ""
        if not hostname:
            return
        mac = _mac_or_none(mac)
        ip = None
        for candidate in (src_ip, requested_addr, ciaddr):
            candidate = _ipv4_or_none(candidate)
            if candidate and not candidate.startswith("0.0.0") and candidate != "255.255.255.255":
                ip = candidate
                break
        if ip is None:
            if mac:
                with self._lock:
                    self._names_by_mac[mac.lower()] = hostname
                    known = next((i for i, e in self.discovered.items()
                                  if (e.get("mac") or "").lower() == mac.lower()), None)
                if known:
                    self._register_host(known, mac, hostname, "DHCP",
                                        f"Hostname: {hostname}", timestamp)
            return
        self._register_host(ip, mac, hostname, "DHCP", f"Hostname: {hostname}", timestamp)

    def _register_host(self, ip, mac, hostname, source, detail, timestamp):
        """Register or update a passively discovered host.

        Every packet path ends here, so this is where what a packet said is
        checked (see `_mac_or_none`). A sender that is not an IPv4 address is
        not a host to record; a MAC that is not an Ethernet address is dropped
        and the host kept without one, as an mDNS sender without Ethernet is.
        """
        ip = _ipv4_or_none(ip)
        mac = _mac_or_none(mac)
        if not isinstance(hostname, str):
            hostname = None
        if not ip or ip.startswith("0.0.0") or ip == "255.255.255.255":
            return
        if not hostname and mac:
            hostname = self._names_by_mac.get(mac.lower())

        is_new = False
        with self._lock:
            if ip not in self.discovered:
                self.discovered[ip] = {
                    "mac": mac,
                    "hostname": hostname,
                    "source": source,
                    "first_seen": timestamp,
                    "last_seen": timestamp,
                    "events": [],
                }
                is_new = True
            else:
                entry = self.discovered[ip]
                entry["last_seen"] = timestamp
                if mac and not entry["mac"]:
                    entry["mac"] = mac
                if hostname and not entry["hostname"]:
                    entry["hostname"] = hostname

            self.discovered[ip]["events"].append({
                "source": source,
                "detail": detail,
                "time": timestamp,
            })
            # Keep only last 20 events per host
            if len(self.discovered[ip]["events"]) > 20:
                self.discovered[ip]["events"] = self.discovered[ip]["events"][-20:]

        # Emit event for real-time UI.
        #
        # A first sighting always goes out. A repeat is rate limited per host:
        # the record is already kept in `discovered` and returned by
        # get_summary(), so what is dropped here is a duplicate line in a feed,
        # never an observation.
        if is_new:
            should_emit = True
        else:
            now = time.monotonic()
            with self._lock:
                last = self._last_emit.get(ip)
                should_emit = last is None or (now - last) >= _HOST_EVENT_MIN_INTERVAL_S
                if should_emit:
                    self._last_emit[ip] = now
                else:
                    self._suppressed_events += 1

        if not should_emit:
            return

        if is_new:
            with self._lock:
                self._last_emit[ip] = time.monotonic()

        self.ipc.emit("passive_host", {
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "source": source,
            "detail": detail,
            "is_new": is_new,
            "timestamp": timestamp,
        })

    def stop(self):
        """Stop passive analysis."""
        self._runs.stop()

    def get_summary(self):
        """
        Return a summary of all passively discovered hosts.

        This, not the live feed, is the authoritative record: the feed is rate
        limited per host, so `event_count` here can exceed the number of lines
        that reached the UI.
        """
        with self._lock:
            summary = []
            for ip, info in self.discovered.items():
                summary.append({
                    "ip": ip,
                    "mac": info["mac"],
                    "hostname": info["hostname"],
                    "source": info["source"],
                    "first_seen": info["first_seen"],
                    "last_seen": info["last_seen"],
                    "event_count": len(info["events"]),
                })
            return summary

    def get_feed_stats(self):
        """
        How much of the live feed the rate limit held back.

        Reported so a quiet feed is never read as a quiet network. Every
        suppressed event was a repeat sighting of a host already in the summary;
        no host is ever hidden by this.
        """
        with self._lock:
            return {
                "suppressed_repeat_events": self._suppressed_events,
                "min_interval_seconds": _HOST_EVENT_MIN_INTERVAL_S,
            }
