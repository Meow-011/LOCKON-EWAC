"""
Which addresses are alive: the UDP sweep that fills the ARP table, the ARP
read, the filter that keeps only what answered, and the SSDP, NetBIOS and
mDNS queries behind start_advanced_intel that name what answered.

Part of `LANScanner` (`scanner/lan.py`), split out by subject.
"""
import logging
import platform
import re
import socket
import subprocess
import threading

import IPy

from runctl import RunControl
from winsys import system_tool

#: `_read_arp_cache`'s `except Exception` handler called `logger.debug` with no
#: `logger` in this module. A NameError raised inside an `except` block is not
#: caught by that block, so it escaped `_read_arp_cache` -- past the
#: `return arp_cache` it never reached -- and on out through `_run_scan` into
#: `run_scan`'s own handler. The whole sweep aborted with
#: `intrusion_error: "Scan failed: name 'logger' is not defined"`, and the
#: `arp_read_error` the handler had just written one line earlier was discarded
#: with the object.
#:
#: So the one path the ARP-read reporting exists for -- `arp.exe` failing with
#: anything other than a timeout, which on a localised Windows includes a decode
#: error -- was the path on which none of it ran.
logger = logging.getLogger("ewac.lan")

#: Most addresses the UDP ping sweep will touch in one subnet.
#:
#: The sweep exists to populate the ARP table, and every datagram it sends to an
#: unused address produces an ARP broadcast that every station on the segment
#: has to process. A /24 is 254 of those, which is unremarkable. A /16 is 65,534,
#: and firing that many is a broadcast storm — it would degrade the network
#: being assessed, which is the one thing a tool like this must not do. The ARP
#: table cannot hold that many neighbours either, so most of the work would be
#: discarded before it was read.
#:
#: When a range is larger than this the sweep covers the first
#: MAX_UDP_SWEEP_ADDRESSES addresses and says so, and `intrusion_scope` reports
#: it, because "never asked" and "asked and got no answer" are different
#: statements about a host.
MAX_UDP_SWEEP_ADDRESSES = 1024


def _dns_name(data, offset, depth=0):
    """(name, offset after it) for a DNS name at `offset`, following
    compression pointers. Raises ValueError on anything malformed."""
    labels = []
    jumped_to = None
    while True:
        if offset >= len(data) or depth > 16:
            raise ValueError("truncated or looping name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if jumped_to is None:
                jumped_to = offset + 2
            offset, depth = pointer, depth + 1
            continue
        label = data[offset + 1:offset + 1 + length]
        if len(label) < length:
            raise ValueError("truncated label")
        labels.append(label.decode("utf-8", errors="replace"))
        offset += 1 + length
    return ".".join(labels), (jumped_to if jumped_to is not None else offset)


def _dns_records(data):
    """Every resource record in a DNS message: (owner, type, rdata offset, rdata)."""
    if len(data) < 12:
        return []
    qd, an, ns, ar = (int.from_bytes(data[i:i + 2], "big") for i in (4, 6, 8, 10))
    offset = 12
    for _ in range(qd):
        _name, offset = _dns_name(data, offset)
        offset += 4
    records = []
    for _ in range(an + ns + ar):
        owner, offset = _dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype = int.from_bytes(data[offset:offset + 2], "big")
        rdlength = int.from_bytes(data[offset + 8:offset + 10], "big")
        start = offset + 10
        records.append((owner, rtype, start, data[start:start + rdlength]))
        offset = start + rdlength
    return records


def _host_label(name):
    """`name` without `.local`, or None if it names a service rather than a host."""
    name = (name or "").rstrip(".")
    if not name.lower().endswith(".local"):
        return None
    host = name[:-len(".local")]
    if not host or host.startswith("_") or "._" in host:
        return None
    return host


def mdns_host_name(data, src_ip):
    """The host name an mDNS reply gives for the machine that sent it, or None.

    From an A record for `src_ip` (its owner is the host name), else from an
    SRV record's target. Nothing else in the reply names the host: the query
    asks which *services* exist, so its PTR answers are service types.

    This was a regex for "<label>\\x05local", and the only literal "\\x05local"
    in such a reply follows "\\x04_udp" in the repeated question -- every
    Apple device, Chromecast and printer was named "udp.local", overriding its
    real reverse-DNS name in the report.
    """
    try:
        records = _dns_records(data)
    except ValueError:
        return None
    srv_target = None
    for owner, rtype, start, rdata in records:
        if rtype == 1 and len(rdata) == 4 and socket.inet_ntoa(rdata) == src_ip:
            host = _host_label(owner)
            if host:
                return host
        elif rtype == 33 and srv_target is None and len(rdata) > 6:
            try:
                target, _ = _dns_name(data, start + 6)
            except ValueError:
                continue
            srv_target = _host_label(target)
    return srv_target



def _multicast_on_each(sock, payload, group, interface_ips):
    """Send `payload` to `group` once more out of each adapter in `interface_ips`.

    A multicast query leaves by the default route's adapter unless told
    otherwise, so a second network never heard it. IP_MULTICAST_IF names the
    adapter by its own address. An adapter that has gone is skipped.
    """
    for ip in interface_ips:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            sock.sendto(payload, group)
        except OSError:
            continue

class DiscoveryMixin:
    def _udp_ping_sweep(self, target_cidr):
        """
        Send one datagram per address in `target_cidr` to force ARP resolution.

        Returns a dict describing what it actually did. Nothing about this is
        inferred by the caller, because every part of it used to be invisible:

            subnet_prefix = '.'.join(target_cidr.split('/')[0].split('.')[:3])
            for i in range(1, 255):
                s.sendto(b'', (f"{subnet_prefix}.{i}", 53))

        That took the first three octets and swept 1-254 regardless of the
        prefix length it had been given. Two consequences:

          * **It left the range.** A /25 such as 192.168.1.0/25 covers .0-.127,
            and this sent datagrams to .128-.254 as well — addresses outside the
            subnet the operator asked for.
          * **It under-covered anything larger than a /24.** On a /16 it touched
            254 of 65,534 addresses, so the ARP pre-filter could only ever find
            hosts in that one slice, and the sweep reported a clean result for
            the 65,280 addresses it had never asked about.

        The whole body was also wrapped in `except Exception: pass`, so a sweep
        that failed outright was indistinguishable from a quiet network — and the
        socket leaked on the way out.
        """
        stats = {
            "addresses_in_range": 0,
            "attempted": 0,
            "sent": 0,
            "failed": 0,
            "truncated": False,
            "cap": MAX_UDP_SWEEP_ADDRESSES,
            "error": None,
        }

        try:
            ips = IPy.IP(target_cidr)
        except Exception as e:
            stats["error"] = f"invalid CIDR: {e}"
            return stats

        local_ip = self.get_local_ip()   # once, not once per address
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # Enumerated from the range itself, so the sweep cannot leave it.
            # Network and broadcast are excluded the same way the port-probe
            # path excludes them, so the two agree on what "in range" means.
            addresses = []
            for ip in ips:
                addresses.append(str(ip))
                # Stop materialising a /16 once past the cap plus the two
                # endpoints we are about to drop.
                if len(addresses) > MAX_UDP_SWEEP_ADDRESSES + 2:
                    stats["truncated"] = True
                    break
            hosts = addresses[1:-1] if len(addresses) > 2 else []
            stats["addresses_in_range"] = max(0, len(ips) - 2)
            if len(hosts) > MAX_UDP_SWEEP_ADDRESSES:
                hosts = hosts[:MAX_UDP_SWEEP_ADDRESSES]
                stats["truncated"] = True
            stats["truncated"] = stats["truncated"] or len(hosts) < stats["addresses_in_range"]

            for host in hosts:
                if not self.scanning:
                    break
                stats["attempted"] += 1
                if host == local_ip:
                    continue
                try:
                    s.sendto(b'', (host, 53))
                    stats["sent"] += 1
                except OSError:
                    # One unreachable address is normal on a segment with holes
                    # in it; counted rather than ignored so a sweep where *every*
                    # send failed is visible.
                    stats["failed"] += 1
        except Exception as e:
            stats["error"] = str(e)
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

        return stats

    def _intel_runs(self):
        """The RunControl for the discovery listeners, made on first use."""
        with self._intel_lock:
            runs = getattr(self, "_intel_run_control", None)
            if runs is None:
                runs = self._intel_run_control = RunControl()
            return runs

    def stop_advanced_intel(self):
        """Stop the current discovery listeners within one receive timeout."""
        self._intel_runs().stop()

    def start_advanced_intel(self, subnet_prefix, broadcast=None, also=None):
        """
        Listen for SSDP, NetBIOS and mDNS answers while the sweep runs.

        `also` lists the run's additional subnets, each as {"broadcast",
        "interface_ip"}: NetBIOS is asked on each one's broadcast, and SSDP and
        mDNS out of the adapter holding `interface_ip`. They were asked on the
        primary's segment alone, so on a machine with two adapters no host on the
        second network was ever named by them.

        The listeners looped on `self.scanning`, which a restart sets again: a
        Stop then Start left the old run's three listeners going beside the new
        run's, sockets open, until both sweeps had finished. Each set now has
        its own token, stopped by the next start and by `stop()`, and closes
        its socket on the way out.
        """
        also = [a for a in (also or []) if isinstance(a, dict)]
        extra_broadcasts = [a["broadcast"] for a in also
                            if a.get("broadcast") and a.get("broadcast") != broadcast]
        extra_ifaces = [a["interface_ip"] for a in also if a.get("interface_ip")]
        runs = self._intel_runs()
        token = runs.start()
        with self._intel_lock:
            self.advanced_intel = {}

        def listening():
            return self.scanning and runs.is_current(token)

        def record(ip, key, value):
            with self._intel_lock:
                if not runs.is_current(token):
                    return  # a replaced run's answers are not this run's
                self.advanced_intel.setdefault(ip, {})[key] = value

        def run_ssdp():
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(2)
                msg = b'M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: "ssdp:all"\r\nST: ssdp:all\r\nMX: 1\r\n\r\n'
                s.sendto(msg, ('239.255.255.250', 1900))
                _multicast_on_each(s, msg, ('239.255.255.250', 1900), extra_ifaces)
                while listening():
                    try:
                        data, addr = s.recvfrom(1024)
                        ip = addr[0]
                        text = data.decode('utf-8', errors='ignore')
                        server_match = re.search(r'(?i)Server:\s*(.+)', text)
                        if server_match:
                            record(ip, "ssdp", server_match.group(1).strip())
                    except socket.timeout:
                        pass
            except Exception:
                pass
            finally:
                if s is not None:
                    s.close()
                
        def run_netbios():
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                s.settimeout(2)
                payload = b'\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20\x43\x4b\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x00\x00\x21\x00\x01'
                # Send to the subnet's real broadcast address.
                #
                # This was `{subnet_prefix}.255`, which is only the broadcast
                # address of a /24. On a /25 it is an address in the *other*
                # half of the range, and on a /16 it is one of 256 per-/24
                # broadcast addresses, so the query reached a fraction of the
                # segment. The caller now computes it from the CIDR.
                s.sendto(payload, (broadcast or f"{subnet_prefix}.255", 137))
                for extra_broadcast in extra_broadcasts:
                    try:
                        s.sendto(payload, (extra_broadcast, 137))
                    except OSError:
                        pass  # that adapter went away; the others still ask
                while listening():
                    try:
                        data, addr = s.recvfrom(1024)
                        ip = addr[0]
                        if len(data) > 57:
                            name = data[57:57+15].decode('ascii', errors='ignore').strip()
                            if name and all(c.isalnum() or c in '-_' for c in name):
                                record(ip, "netbios", name)
                    except socket.timeout:
                        pass
            except Exception:
                pass
            finally:
                if s is not None:
                    s.close()
                
        def run_mdns():
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(2)
                payload = b'\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01'
                s.sendto(payload, ('224.0.0.251', 5353))
                _multicast_on_each(s, payload, ('224.0.0.251', 5353), extra_ifaces)
                while listening():
                    try:
                        # A reply can exceed 1,024 bytes; a truncated one parses short.
                        data, addr = s.recvfrom(9000)
                        ip = addr[0]
                        name = mdns_host_name(data, ip)
                        if name:
                            record(ip, "mdns", name)
                    except socket.timeout:
                        pass
            except Exception:
                pass
            finally:
                if s is not None:
                    s.close()
                
        t1 = threading.Thread(target=run_ssdp, daemon=True)
        t2 = threading.Thread(target=run_netbios, daemon=True)
        t3 = threading.Thread(target=run_mdns, daemon=True)
        t1.start(); t2.start(); t3.start()

    def _read_arp_cache(self):
        """
        Read the OS ARP table into a fresh dict (never mutated in place).

        Sets `self.arp_read_error` on failure instead of returning an empty dict
        and leaving the caller to guess.

        This was `except Exception: pass; return {}`, and an empty ARP table is
        not a harmless outcome: `_filter_alive_ips` then finds nothing alive and
        falls back to probing the two addresses ending `.1` and `.254`. The
        sweep proceeded normally and reported "1 host found" on a subnet with
        forty live machines, which reads as a clean result.

        The failures that land here are ordinary: `arp.exe` taking longer than
        the five-second timeout, or a decoding error. Text-mode subprocess
        output used to be decoded as the ANSI codepage, strictly, so a single
        byte outside cp1252 in a localised adapter description raised
        `UnicodeDecodeError` from inside `subprocess.run`. The encoding is now
        stated explicitly on every such call in the engine, which stops that
        one happening at all.
        """
        arp_cache = {}
        self.arp_read_error = None
        try:
            kwargs = {}
            if platform.system().lower() == "windows":
                kwargs["creationflags"] = 0x08000000
                arp_cmd = [system_tool("arp"), "-a"]
            else:
                arp_cmd = ["arp", "-n"]

            result = subprocess.run(
                arp_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=5, **kwargs
            )
            if result.returncode != 0:
                self.arp_read_error = (
                    f"'{' '.join(arp_cmd)}' exited {result.returncode}"
                    + (f": {(result.stderr or '').strip()[:200]}" if result.stderr else "")
                )
                return arp_cache

            for line in (result.stdout or "").split('\n'):
                parts = line.split()
                if len(parts) >= 2:
                    ip_addr = parts[0]
                    mac = parts[1]
                    if re.match(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", mac):
                        arp_cache[ip_addr] = mac.replace('-', ':').lower()

            if not arp_cache:
                # The command ran and parsed, and there was nothing in it. On a
                # segment that was just swept with a UDP ping this is itself
                # suspicious — it usually means the output format was not what
                # the parser expects, which a localised Windows can produce.
                self.arp_read_error = (
                    "the ARP table was read successfully but contained no entries the parser "
                    "recognised"
                )
        except subprocess.TimeoutExpired:
            self.arp_read_error = "the ARP table read timed out after 5s"
        except Exception as e:
            self.arp_read_error = f"{type(e).__name__}: {e}"
            logger.debug("ARP cache read failed: %s", e)
        return arp_cache

    def _range_is_off_link(self, ip_list):
        """
        Whether none of this machine's own addresses is in `ip_list`.

        Then the range was typed in rather than read from an adapter, and is
        usually reached through a router, where this machine's ARP table can say
        nothing about it.
        """
        if not hasattr(self, '_local_ips_cache'):
            self._local_ips_cache = self._get_all_local_ips()
        local = self._local_ips_cache
        return bool(ip_list) and not any(ip in local for ip in ip_list)

    def _is_this_machine(self, ip):
        """
        Whether `ip` is one of this machine's own addresses.

        A sweep of the subnet in use finds the computer running it, and its
        Windows ports (135, 139, 445) were reported as findings about the
        network being audited.
        """
        if not hasattr(self, '_local_ips_cache'):
            self._local_ips_cache = self._get_all_local_ips()
        return ip in self._local_ips_cache

    def _filter_alive_ips(self, ip_list, scan_mode="QUICK"):
        """Pre-filter: Only scan IPs confirmed alive via ARP cache or known local IPs."""
        if not hasattr(self, '_local_ips_cache'):
            self._local_ips_cache = self._get_all_local_ips()

        arp_cache = getattr(self, 'arp_cache', {}) or {}
        local = self._local_ips_cache
        alive_ips = []
        for ip in ip_list:
            if ip in arp_cache or ip in local:
                alive_ips.append(ip)

        # If ARP found no other host, fall back (this can happen if the network
        # is truly empty or ARP didn't populate).
        #
        # Decided on ARP hits alone. This machine's own address was counted as
        # alive too, and it is in the swept range whenever the subnet is this
        # machine's own -- so when the ARP read failed `alive_ips` still held
        # that one address, neither fallback ran, and the sweep probed only this
        # machine. The scope caveat's advice to re-run in DEEP, "which ignores
        # the pre-filter", was then false: DEEP probed only this machine too.
        found_by_arp = any(ip in arp_cache and ip not in local for ip in ip_list)
        if not found_by_arp and self._range_is_off_link(ip_list):
            # A range the operator typed that this machine has no address in,
            # such as a server VLAN behind a router. ARP only ever sees the
            # segment this machine is on, so the pre-filter has nothing to offer
            # here, and the QUICK fallback probed just .1 and .254 of it. Every
            # address is probed directly, in every mode.
            return list(ip_list)
        if not found_by_arp and scan_mode == "DEEP":
            alive_ips = ip_list  # Deep scan forces full range
        elif not found_by_arp:
            # Try a few key addresses (gateway, DHCP range start), and this machine
            alive_ips = [ip for ip in ip_list
                         if ip.endswith('.1') or ip.endswith('.254') or ip in local]

        return alive_ips
