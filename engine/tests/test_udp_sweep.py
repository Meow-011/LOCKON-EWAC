"""Tests for the ARP-populating UDP ping sweep.

    python engine/tests/test_udp_sweep.py
    python -m pytest engine/tests/test_udp_sweep.py

Why this exists.

The sweep used to derive its target list like this:

    subnet_prefix = '.'.join(target_cidr.split('/')[0].split('.')[:3])
    for i in range(1, 255):
        s.sendto(b'', (f"{subnet_prefix}.{i}", 53))

It took the first three octets and swept 1-254 regardless of the prefix length
it had been handed. Three separate problems, none of them visible from outside:

1. **It sent packets outside the range it was given.** For `192.168.1.0/25` —
   which is .0 to .127 — it also sent datagrams to .128 through .254.
2. **It under-covered anything larger than a /24.** On a /16 it touched 254 of
   65,534 addresses, so the ARP pre-filter could only ever find hosts inside
   that one slice, and the sweep reported a clean result for the 65,280
   addresses it had never asked about.
3. **`except Exception: pass` wrapped the whole thing**, so a sweep that failed
   outright looked exactly like a quiet network, and the socket leaked on the
   way out.

Naively fixing (2) by enumerating the whole range replaces it with a worse
problem: 65,534 datagrams to unused addresses is 65,534 ARP broadcasts that
every station on the segment has to process. A tool that degrades the network it
is assessing has failed at something more important than coverage, so the sweep
is capped and reports the cap.

No packets are sent by these tests: the socket is replaced with one that records
destinations.
"""
import json as _json
import os
import socket as _socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import IPy  # noqa: E402
from scanner import lan  # noqa: E402
from scanner.lan import LANScanner, MAX_UDP_SWEEP_ADDRESSES  # noqa: E402


class _FakeIPC:
    def emit(self, *a, **k):
        pass


class _RecordingSocket:
    """A UDP socket that records where it was told to send, and sends nothing."""

    instances = []

    def __init__(self, *a, **k):
        self.sent = []
        self.closed = False
        _RecordingSocket.instances.append(self)

    def setsockopt(self, *a, **k):
        pass

    def settimeout(self, *a, **k):
        pass

    def sendto(self, payload, dest):
        self.sent.append(dest[0])

    def close(self):
        self.closed = True


class _FailingSocket(_RecordingSocket):
    def sendto(self, payload, dest):
        raise OSError("network is unreachable")


def _sweep(cidr, local_ip="10.255.255.255", socket_cls=_RecordingSocket):
    """Run the sweep against a recording socket and return (stats, destinations)."""
    _RecordingSocket.instances = []
    scanner = LANScanner(_FakeIPC())
    scanner.scanning = True
    scanner.get_local_ip = lambda: local_ip

    original = _socket.socket
    try:
        _socket.socket = socket_cls
        stats = scanner._udp_ping_sweep(cidr)
    finally:
        _socket.socket = original

    sent = _RecordingSocket.instances[0].sent if _RecordingSocket.instances else []
    return stats, sent


# ── The range is the range ──────────────────────────────────────────────────

def test_a_24_sweeps_exactly_its_own_hosts():
    stats, sent = _sweep("192.168.1.0/24")
    assert stats["addresses_in_range"] == 254
    assert len(sent) == 254
    assert sent[0] == "192.168.1.1"
    assert sent[-1] == "192.168.1.254"


def test_a_25_does_not_leave_its_own_half_of_the_range():
    # The exact regression. The old sweep sent to .128-.254 as well, which are
    # outside the subnet the operator asked for.
    stats, sent = _sweep("192.168.1.0/25")
    assert stats["addresses_in_range"] == 126
    assert len(sent) == 126
    network = IPy.IP("192.168.1.0/25")
    for dest in sent:
        assert IPy.IP(dest) in network, f"{dest} is outside 192.168.1.0/25"
    assert not any(int(d.split('.')[-1]) > 126 for d in sent), \
        "the sweep reached into the upper half of the /24 again"


def test_the_upper_half_of_a_split_24_is_swept_on_its_own_terms():
    stats, sent = _sweep("192.168.1.128/25")
    assert stats["addresses_in_range"] == 126
    assert sent[0] == "192.168.1.129"
    assert sent[-1] == "192.168.1.254"
    assert not any(int(d.split('.')[-1]) < 129 for d in sent)


def test_the_network_and_broadcast_addresses_are_never_targeted():
    for cidr in ("192.168.1.0/24", "192.168.1.0/25", "10.0.5.0/28"):
        _, sent = _sweep(cidr)
        net = IPy.IP(cidr)
        assert str(net.net()) not in sent, f"{cidr}: sent to the network address"
        assert str(net.broadcast()) not in sent, f"{cidr}: sent to the broadcast address"


def test_a_28_sweeps_fourteen_hosts_not_two_hundred_and_fifty_four():
    stats, sent = _sweep("10.0.5.0/28")
    assert stats["addresses_in_range"] == 14
    assert len(sent) == 14


def test_a_range_with_no_usable_hosts_sends_nothing():
    for cidr in ("192.168.1.1/32", "192.168.1.0/31"):
        stats, sent = _sweep(cidr)
        assert sent == [], f"{cidr} has no host addresses to sweep"
        assert stats["error"] is None


# ── The cap, and saying so ──────────────────────────────────────────────────

def test_a_16_is_capped_rather_than_flooding_the_segment():
    stats, sent = _sweep("10.0.0.0/16")
    assert stats["addresses_in_range"] == 65534, "the true size must still be reported"
    assert len(sent) <= MAX_UDP_SWEEP_ADDRESSES
    assert stats["truncated"] is True, "a capped sweep must say it was capped"
    assert stats["cap"] == MAX_UDP_SWEEP_ADDRESSES


def test_a_capped_sweep_still_stays_inside_the_range():
    _, sent = _sweep("10.0.0.0/16")
    network = IPy.IP("10.0.0.0/16")
    for dest in sent:
        assert IPy.IP(dest) in network, f"{dest} is outside 10.0.0.0/16"


def test_a_sweep_that_fits_under_the_cap_is_not_marked_truncated():
    stats, _ = _sweep("192.168.1.0/24")
    assert stats["truncated"] is False


def test_the_reported_size_is_the_range_not_what_was_swept():
    # This is what lets the caller say "N of M addresses were never contacted"
    # instead of presenting the swept slice as the whole subnet.
    stats, sent = _sweep("10.0.0.0/16")
    assert stats["addresses_in_range"] > len(sent)
    assert stats["attempted"] == len(sent) or stats["attempted"] == len(sent) + 1


# ── Failures are reported, never swallowed ─────────────────────────────────

def test_an_invalid_cidr_is_reported_rather_than_silently_skipped():
    stats, _ = _sweep("not-a-cidr")
    assert stats["error"], "a malformed range must be reported"
    assert stats["sent"] == 0


def test_every_send_failing_is_visible_in_the_counts():
    # A sweep where nothing could be sent used to be indistinguishable from a
    # quiet network, because the caller only ever saw the ARP table afterwards.
    stats, _ = _sweep("192.168.1.0/24", socket_cls=_FailingSocket)
    assert stats["sent"] == 0
    assert stats["failed"] == 254
    assert stats["attempted"] == 254


def test_the_socket_is_closed_even_when_sending_fails():
    _sweep("192.168.1.0/24", socket_cls=_FailingSocket)
    assert _RecordingSocket.instances[0].closed is True


def test_the_socket_is_closed_on_the_normal_path():
    _sweep("192.168.1.0/24")
    assert _RecordingSocket.instances[0].closed is True


# ── Cooperation with the rest of the scan ──────────────────────────────────

def test_the_local_address_is_not_swept():
    _, sent = _sweep("192.168.1.0/24", local_ip="192.168.1.50")
    assert "192.168.1.50" not in sent
    assert len(sent) == 253


def test_the_local_address_is_counted_as_attempted_even_though_it_is_skipped():
    stats, _ = _sweep("192.168.1.0/24", local_ip="192.168.1.50")
    # `attempted` is what the caller compares against the range size to decide
    # how many addresses were never contacted, so skipping our own address must
    # not look like a gap in coverage.
    assert stats["attempted"] == 254
    assert stats["sent"] == 253


def test_a_stopped_scan_abandons_the_sweep():
    _RecordingSocket.instances = []
    scanner = LANScanner(_FakeIPC())
    scanner.scanning = False
    scanner.get_local_ip = lambda: "10.255.255.255"
    original = _socket.socket
    try:
        _socket.socket = _RecordingSocket
        stats = scanner._udp_ping_sweep("192.168.1.0/24")
    finally:
        _socket.socket = original
    assert stats["sent"] == 0, "stop() must be honoured before anything goes on the wire"


# -- The ARP read's own error handler used to raise ---------------------------

"""
`_read_arp_cache`'s `except Exception` handler called `logger.debug`, and `lan.py`
had no `logger`. A NameError raised inside an `except` block is not caught by that
block, so it escaped the function -- past the `return arp_cache` it never reached
-- and on out through `_run_scan` into `run_scan`'s handler.

The whole sweep therefore aborted with
`intrusion_error: "Scan failed: name 'logger' is not defined"`, and the
`arp_read_error` the handler had written one line earlier was discarded with the
object. The one path all of that reporting exists for -- `arp.exe` failing with
anything other than a timeout, which on a localised Windows includes a decode
error -- was the path on which none of it ran.
"""


class _RaisingRun:
    """Stands in for `subprocess.run`, raising what a failing `arp.exe` raises."""

    def __init__(self, exc):
        self.exc = exc

    def __call__(self, *a, **k):
        raise self.exc


def _arp_read_with(exc):
    """`(result, arp_read_error)` from a read whose subprocess raised `exc`."""
    scanner = LANScanner(None)
    original = lan.subprocess.run
    lan.subprocess.run = _RaisingRun(exc)
    try:
        return scanner._read_arp_cache(), scanner.arp_read_error
    finally:
        lan.subprocess.run = original


def test_a_failing_arp_read_returns_a_table_instead_of_raising():
    # The caller assigns this straight into `self.arp_cache`. A raise here took
    # the entire sweep down.
    result, _ = _arp_read_with(UnicodeDecodeError("charmap", bytes([0x90]), 0, 1, "bad"))
    assert isinstance(result, dict)


def test_a_decode_failure_is_recorded_as_the_reason():
    # The localised-Windows case, and the reason the field exists at all.
    _, error = _arp_read_with(UnicodeDecodeError("charmap", bytes([0x90]), 0, 1, "bad"))
    assert error, "the read failed and said nothing about why"
    assert "UnicodeDecodeError" in error


def test_a_timeout_is_still_reported_with_its_own_wording():
    _, error = _arp_read_with(lan.subprocess.TimeoutExpired(cmd="arp", timeout=5))
    assert error and "timed out" in error


def test_a_missing_arp_binary_is_reported_rather_than_fatal():
    result, error = _arp_read_with(FileNotFoundError("arp.exe"))
    assert isinstance(result, dict)
    assert error and "FileNotFoundError" in error


def test_a_permission_error_is_reported_rather_than_fatal():
    result, error = _arp_read_with(PermissionError("denied"))
    assert isinstance(result, dict)
    assert error and "PermissionError" in error


# -- A failed ARP read is not the whole LAN leaving the network ---------------

"""
The device diff is built from the ARP cache, and `_read_arp_cache` returns {} on every
failure path while setting `arp_read_error`. The diff block had no guard, so
`current_ips` was empty and `disappeared_devices` became *every device seen last
sweep*: an `intrusion_diff {type: "disappeared"}` naming the whole LAN, emitted while
the sibling `intrusion_scope` event was correctly reporting that the table could not
be read.

The history was overwritten with {} as well. Because the emit is gated on
`if self.previous_scan:` and {} is falsy, the *next* sweep then emitted no diff at all
-- so one failed read also cost a second sweep's worth of detection, and a genuinely
new device arriving on it went unannounced.
"""


class _DiffIpc:
    def __init__(self):
        self.events = []

    def emit(self, name, payload=None):
        self.events.append((name, payload or {}))

    def named(self, name):
        return [p for n, p in self.events if n == name]


#: Unicast MACs to stand for devices; the low bit of the first octet is clear.
AA, BB, CC, ZZ = ("00:11:22:00:00:aa", "00:11:22:00:00:bb",
                  "00:11:22:00:00:cc", "00:11:22:00:00:ff")
GW_HOME, GW_SITE_B = "00:aa:00:00:00:01", "00:bb:00:00:00:01"


def _diff_after(previous, arp_cache, arp_error, subnets=("10.0.0.0/24",),
                previous_subnets=None, gateways=(), previous_gateway_macs=()):
    """
    Run the diff block for one completed sweep.

    Reaching it through `_run_scan` would need a real sweep, so the state it reads is
    set directly and the method is called with the scan it belongs to. The previous
    sweep is described the way `_emit_scan_diff` records it: per subnet, the
    devices in it and its gateway's MAC.
    """
    ipc = _DiffIpc()
    scanner = LANScanner(ipc)
    import IPy
    scanner._baselines = {
        cidr: {"devices": {ip: mac for ip, mac in previous.items() if IPy.IP(ip) in IPy.IP(cidr)},
               "gateway_macs": sorted(previous_gateway_macs)}
        for cidr in (previous_subnets or subnets)
    }
    scanner._last_swept = sorted(previous_subnets or subnets)
    scanner._swept_subnets = list(subnets)
    scanner._gateways = frozenset(gateways)
    scanner.arp_cache = dict(arp_cache)
    scanner.arp_read_error = arp_error
    scanner.current_scan_id = "S1"
    scanner.scanning = True
    scanner._emit_terminal = lambda *a, **k: None
    scanner._emit_scan_diff("S1")
    return ipc, scanner


def _history(scanner, cidr):
    """The devices `cidr`'s baseline holds for the next sweep of it."""
    return (scanner._baselines.get(cidr) or {}).get("devices")


def test_a_failed_arp_read_claims_nothing_about_devices_leaving():
    # The defect in one assertion.
    ipc, _ = _diff_after(
        previous={"10.0.0.1": AA, "10.0.0.2": BB, "10.0.0.3": CC},
        arp_cache={}, arp_error="the ARP table read timed out after 5s")
    assert ipc.named("intrusion_diff") and all(
        d["type"] != "disappeared" for d in ipc.named("intrusion_diff")), ipc.named("intrusion_diff")


def test_a_failed_arp_read_says_the_comparison_could_not_be_made():
    ipc, _ = _diff_after(
        previous={"10.0.0.1": AA}, arp_cache={}, arp_error="arp.exe exited 1")
    diffs = ipc.named("intrusion_diff")
    assert diffs and diffs[0]["type"] == "unavailable"
    assert "arp.exe exited 1" in diffs[0]["reason"]


def test_a_failed_arp_read_does_not_destroy_the_history():
    # Overwriting it with {} cost the next sweep its diff too, because the emit is
    # gated on the previous scan being non-empty.
    _, scanner = _diff_after(
        previous={"10.0.0.1": AA}, arp_cache={}, arp_error="timed out")
    assert _history(scanner, "10.0.0.0/24") == {"10.0.0.1": AA}


def test_a_successful_read_still_reports_devices_that_left():
    # The feature has to keep working, or the guard is just a mute.
    ipc, _ = _diff_after(
        previous={"10.0.0.1": AA, "10.0.0.2": BB},
        arp_cache={"10.0.0.1": AA}, arp_error=None)
    gone = [d for d in ipc.named("intrusion_diff") if d["type"] == "disappeared"]
    assert gone and gone[0]["devices"] == ["10.0.0.2"]


def test_a_successful_read_still_reports_new_devices():
    ipc, _ = _diff_after(
        previous={"10.0.0.1": AA},
        arp_cache={"10.0.0.1": AA, "10.0.0.9": ZZ}, arp_error=None)
    new = [d for d in ipc.named("intrusion_diff") if d["type"] == "new"]
    assert new and new[0]["devices"] == ["10.0.0.9"]


def test_a_successful_read_updates_the_history():
    _, scanner = _diff_after(
        previous={"10.0.0.1": AA},
        arp_cache={"10.0.0.1": AA, "10.0.0.9": ZZ}, arp_error=None)
    assert set(_history(scanner, "10.0.0.0/24")) == {"10.0.0.1", "10.0.0.9"}


# -- The diff is about the swept network, and only that network ------------------
#
# It compared every entry in the machine's ARP table -- every adapter, multicast and
# broadcast entries included -- with the previous sweep's, whatever had been swept
# and wherever. After auditing a second site, every device from the first was
# announced as no longer responding, and a VMnet adapter's or a multicast group's
# entries came and went as "devices".

def test_entries_outside_the_swept_subnet_are_not_devices():
    ipc, scanner = _diff_after(
        previous={"10.0.0.1": AA},
        arp_cache={
            "10.0.0.1": AA,
            "192.168.56.1": BB,                       # a host-only VM adapter
            "224.0.0.22": "01:00:5e:00:00:16",        # IGMP multicast
            "239.255.255.250": "01:00:5e:7f:ff:fa",   # SSDP multicast
            "10.0.0.255": "ff:ff:ff:ff:ff:ff",        # subnet broadcast
            "255.255.255.255": "ff:ff:ff:ff:ff:ff",
        }, arp_error=None)
    assert ipc.named("intrusion_diff") == [], ipc.named("intrusion_diff")
    assert _history(scanner, "10.0.0.0/24") == {"10.0.0.1": AA}, scanner._baselines


def test_a_multicast_mac_inside_the_subnet_is_not_a_device():
    ipc, _ = _diff_after(
        previous={"10.0.0.1": AA},
        arp_cache={"10.0.0.1": AA, "10.0.0.77": "01:00:5e:00:00:fb"}, arp_error=None)
    assert ipc.named("intrusion_diff") == [], ipc.named("intrusion_diff")


def test_a_sweep_of_another_network_does_not_say_the_last_one_left():
    ipc, scanner = _diff_after(
        previous={"10.0.0.1": AA, "10.0.0.2": BB, "10.0.0.3": CC},
        previous_subnets=("10.0.0.0/24",),
        subnets=("172.16.5.0/24",),
        arp_cache={"172.16.5.1": ZZ, "172.16.5.20": AA}, arp_error=None)
    diffs = ipc.named("intrusion_diff")
    assert all(d["type"] not in ("disappeared", "new") for d in diffs), diffs
    assert diffs and diffs[0]["type"] == "unavailable" and "different network" in diffs[0]["reason"], diffs
    # The new site becomes the history, so its next sweep compares against it.
    assert set(_history(scanner, "172.16.5.0/24")) == {"172.16.5.1", "172.16.5.20"}


def test_the_same_addresses_behind_a_different_gateway_are_another_network():
    # Two sites that both use 192.168.1.0/24 are told apart by the gateway's MAC.
    ipc, _ = _diff_after(
        previous={"192.168.1.1": GW_HOME, "192.168.1.20": AA, "192.168.1.30": BB},
        previous_subnets=("192.168.1.0/24",), previous_gateway_macs=(GW_HOME,),
        subnets=("192.168.1.0/24",), gateways=("192.168.1.1",),
        arp_cache={"192.168.1.1": GW_SITE_B, "192.168.1.40": CC}, arp_error=None)
    diffs = ipc.named("intrusion_diff")
    assert all(d["type"] not in ("disappeared", "new") for d in diffs), diffs


def test_the_same_gateway_is_compared_as_usual():
    ipc, _ = _diff_after(
        previous={"192.168.1.1": GW_HOME, "192.168.1.20": AA},
        previous_subnets=("192.168.1.0/24",), previous_gateway_macs=(GW_HOME,),
        subnets=("192.168.1.0/24",), gateways=("192.168.1.1",),
        arp_cache={"192.168.1.1": GW_HOME}, arp_error=None)
    gone = [d for d in ipc.named("intrusion_diff") if d["type"] == "disappeared"]
    assert gone and gone[0]["devices"] == ["192.168.1.20"], ipc.named("intrusion_diff")


# -- One baseline per subnet --------------------------------------------------------
#
# There was one per machine. With Wi-Fi and Ethernet both up, a sweep of the
# Ethernet network alone replaced the Wi-Fi network's baseline, and the next Wi-Fi
# sweep was "a different network" with nothing reported new or gone.

WIFI, WIRED = "192.168.1.0/24", "10.0.0.0/24"


def _diff_sweep(scanner, ipc, subnets, arp_cache, gateways=()):
    ipc.events.clear()
    scanner._swept_subnets = list(subnets)
    scanner._gateways = frozenset(gateways)
    scanner.arp_cache = dict(arp_cache)
    scanner.arp_read_error = None
    scanner.current_scan_id = "S1"
    scanner._emit_scan_diff("S1")
    return {d["type"]: d for d in ipc.named("intrusion_diff")}


def test_a_subnet_is_compared_with_the_last_sweep_that_covered_it():
    ipc = _DiffIpc()
    scanner = LANScanner(ipc)
    _diff_sweep(scanner, ipc, [WIFI, WIRED], {"192.168.1.20": AA, "10.0.0.5": BB})
    _diff_sweep(scanner, ipc, [WIRED], {"10.0.0.5": BB})
    diffs = _diff_sweep(scanner, ipc, [WIFI], {"192.168.1.20": AA, "192.168.1.30": CC})
    assert "unavailable" not in diffs, diffs
    assert diffs["new"]["devices"] == ["192.168.1.30"], diffs
    assert diffs["new"]["subnets"] == [WIFI], diffs


def test_a_subnet_with_no_earlier_sweep_says_nothing_beside_one_that_has():
    ipc = _DiffIpc()
    scanner = LANScanner(ipc)
    _diff_sweep(scanner, ipc, [WIFI], {"192.168.1.20": AA})
    diffs = _diff_sweep(scanner, ipc, [WIFI, WIRED], {"10.0.0.5": BB, "10.0.0.6": CC})
    # The Wi-Fi host left; the Ethernet hosts are not new, they were never swept before.
    assert diffs["disappeared"]["devices"] == ["192.168.1.20"], diffs
    assert "new" not in diffs and "unavailable" not in diffs, diffs


def test_another_gateway_on_one_subnet_does_not_silence_the_other():
    ipc = _DiffIpc()
    scanner = LANScanner(ipc)
    _diff_sweep(scanner, ipc, [WIFI, WIRED], {"192.168.1.1": GW_HOME, "10.0.0.5": BB},
           gateways=("192.168.1.1",))
    diffs = _diff_sweep(scanner, ipc, [WIFI, WIRED],
                   {"192.168.1.1": GW_SITE_B, "10.0.0.5": BB, "10.0.0.9": ZZ},
                   gateways=("192.168.1.1",))
    assert diffs["unavailable"]["subnets"] == [WIFI], diffs
    assert diffs["new"]["devices"] == ["10.0.0.9"], diffs


# ── mDNS names a host, never a service label ────────────────────────────────

_QUESTION = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"


def _rr(owner, rtype, rdata):
    return owner + rtype.to_bytes(2, "big") + b"\x80\x01" + (120).to_bytes(4, "big") \
        + len(rdata).to_bytes(2, "big") + rdata


def _reply(answers, additional=(), with_question=True):
    header = (b"\x00\x00\x84\x00" + (1 if with_question else 0).to_bytes(2, "big")
              + len(answers).to_bytes(2, "big") + b"\x00\x00"
              + len(additional).to_bytes(2, "big"))
    return header + (_QUESTION if with_question else b"") + b"".join(answers) + b"".join(additional)


def test_a_dns_sd_reply_never_names_a_host_udp():
    """The regex took whatever preceded "\\x05local", which in this reply is
    "_udp" -- so every responder became "udp.local"."""
    from scanner.lan_discovery import mdns_host_name
    # PTR answer: _services._dns-sd._udp.local -> _airplay._tcp.local, the owner
    # compressed to the question at offset 12, the data's "local" to offset 35.
    ptr = _rr(b"\xc0\x0c", 12, b"\x08_airplay\x04_tcp\xc0\x23")
    for with_q in (True, False):
        data = _reply([ptr] if with_q else [_rr(_QUESTION[:-4], 12, b"\x08_airplay\x04_tcp\x05local\x00")],
                      with_question=with_q)
        assert mdns_host_name(data, "192.168.1.40") is None


def test_the_host_name_comes_from_the_a_record_for_the_sender():
    from scanner.lan_discovery import mdns_host_name
    ptr = _rr(b"\xc0\x0c", 12, b"\x08_airplay\x04_tcp\xc0\x23")
    a_rec = _rr(b"\x0bLiving-Room\xc0\x23", 1, _socket.inet_aton("192.168.1.40"))
    other = _rr(b"\x05Other\xc0\x23", 1, _socket.inet_aton("192.168.1.99"))
    data = _reply([ptr], [other, a_rec])
    assert mdns_host_name(data, "192.168.1.40") == "Living-Room"


def test_an_srv_target_names_the_host_when_there_is_no_a_record():
    from scanner.lan_discovery import mdns_host_name
    srv = _rr(b"\x0bLiving Room\x08_airplay\x04_tcp\xc0\x23", 33,
              b"\x00\x00\x00\x00\x1b\x58" + b"\x09appletv-1\xc0\x23")
    assert mdns_host_name(_reply([srv]), "192.168.1.40") == "appletv-1"


def test_a_malformed_reply_is_no_name_not_an_exception():
    from scanner.lan_discovery import mdns_host_name
    assert mdns_host_name(b"\x00\x01\x02", "1.2.3.4") is None
    looping = _reply([_rr(b"\xc0\x30", 1, b"\x01\x02\x03\x04")], with_question=False)
    assert mdns_host_name(looping[:40], "1.2.3.4") is None


# -- Passive discovery names hosts the same way --------------------------------
#
# The passive analyzer took the first answer whose owner contained ".local" as
# the host's name. In a DNS-SD reply that is a PTR whose owner is a service type,
# so a Chromecast was listed as "_googlecast._tcp" and a printer as "_ipp._tcp".

def _passive_hosts_from(dns_bytes, src_ip="192.168.1.40", src_mac="aa:bb:cc:00:00:40"):
    """Feed one mDNS packet through PassiveAnalyzer's capture loop; return `discovered`."""
    import scapy.all as scapy_all
    from scapy.layers.l2 import Ether
    from scapy.layers.inet import IP, UDP
    from scapy.packet import Raw
    from scanner.passive import PassiveAnalyzer

    wire = bytes(Ether(src=src_mac, dst="01:00:5e:00:00:fb") / IP(src=src_ip, dst="224.0.0.251")
                 / UDP(sport=5353, dport=5353) / Raw(dns_bytes))
    pkt = Ether(wire)   # dissected, so the DNS layer is parsed as on the wire
    from runctl import RunToken
    p = PassiveAnalyzer(_FakeIPC())
    original = scapy_all.sniff
    token = RunToken()

    def fake_sniff(prn=None, **_kw):
        prn(pkt)
        token.stop()

    scapy_all.sniff = fake_sniff
    try:
        p._run_analysis(token=token)
    finally:
        scapy_all.sniff = original
    return p.discovered


def test_passive_mdns_does_not_name_a_host_after_a_service_type():
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        return
    ptr = _rr(b"\x0b_googlecast\x04_tcp\x05local\x00", 12, b"\x0aLiving-TV\xc0\x0c")
    found = _passive_hosts_from(_reply([ptr], with_question=False))
    names = [h.get("hostname") for h in found.values()]
    assert not any(n and n.startswith("_") for n in names), found


def test_passive_mdns_takes_the_name_from_the_senders_a_record():
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        return
    ptr = _rr(b"\x0b_googlecast\x04_tcp\x05local\x00", 12, b"\x0aLiving-TV\xc0\x0c")
    a_rec = _rr(b"\x09Living-TV\x05local\x00", 1, _socket.inet_aton("192.168.1.40"))
    found = _passive_hosts_from(_reply([ptr, a_rec], with_question=False))
    assert found["192.168.1.40"]["hostname"] == "Living-TV", found


# ── Passive discovery keeps the DHCP hostnames ─────────────────────────────

def test_a_dhcp_request_from_0_0_0_0_still_names_the_host():
    """DISCOVER and REQUEST carry option 12 and come from 0.0.0.0, which
    `_register_host` drops -- so keyed on the source, the name was lost."""
    from scanner.passive import PassiveAnalyzer
    p = PassiveAnalyzer(_FakeIPC())
    p._dhcp_hostname("laptop-7", "0.0.0.0", "192.168.1.77", "0.0.0.0", "aa:bb:cc:00:00:01", "t")
    assert p.discovered["192.168.1.77"]["hostname"] == "laptop-7"

    # A renewal holds its address in ciaddr.
    p._dhcp_hostname("printer", "0.0.0.0", None, "192.168.1.20", "aa:bb:cc:00:00:02", "t")
    assert p.discovered["192.168.1.20"]["hostname"] == "printer"


def test_a_dhcp_name_with_no_address_waits_for_the_mac():
    from scanner.passive import PassiveAnalyzer
    p = PassiveAnalyzer(_FakeIPC())
    p._dhcp_hostname("phone", "0.0.0.0", None, "0.0.0.0", "AA:BB:CC:00:00:03", "t")
    assert not p.discovered
    p._register_host("192.168.1.31", "aa:bb:cc:00:00:03", None, "ARP", "x", "t")
    assert p.discovered["192.168.1.31"]["hostname"] == "phone"


# ── One odd ARP packet does not break the capture's results ────────────────
#
# Scapy reads an ARP sender as a MAC and an IPv4 address only for hardware
# type 1 / length 6 and protocol 0x0800 / length 4; otherwise as raw bytes. A
# bytes MAC was kept in the host record, so the passive_host event and every
# later summary failed to serialise ("bytes is not JSON serializable").

class _JsonIPC:
    """Serialises every event as `IPCHandler.emit` does, and records it."""

    def __init__(self):
        self.events = []

    def emit(self, event, data=None):
        _json.dumps({"event": event, "data": data or {}})
        self.events.append((event, data))


def _passive_capture(packets):
    """Feed dissected packets through PassiveAnalyzer's capture loop."""
    import scapy.all as scapy_all
    from runctl import RunToken
    from scanner.passive import PassiveAnalyzer
    p = PassiveAnalyzer(_JsonIPC())
    original = scapy_all.sniff
    token = RunToken()

    def fake_sniff(prn=None, **_kw):
        for pkt in packets:
            prn(pkt)
        token.stop()

    scapy_all.sniff = fake_sniff
    try:
        p._run_analysis(token=token)
    finally:
        scapy_all.sniff = original
    return p


def _arp(**fields):
    from scapy.layers.l2 import Ether, ARP
    base = dict(op=1, psrc="192.168.1.50", pdst="192.168.1.1")
    base.update(fields)
    return Ether(bytes(Ether(src="aa:bb:cc:00:00:50", dst="ff:ff:ff:ff:ff:ff") / ARP(**base)))


def test_an_arp_with_an_odd_hardware_address_keeps_the_summary_serialisable():
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        return
    odd = _arp(hwlen=8, hwsrc=b"\x00\x11\x22\x33\x44\x55\x66\x77", hwdst=bytes(8))
    assert isinstance(odd["ARP"].hwsrc, bytes), "scapy no longer reads it as bytes"
    p = _passive_capture([odd, _arp(psrc="192.168.1.51", hwsrc="aa:bb:cc:00:00:51")])
    assert not [e for e, _ in p.ipc.events if e == "passive_error"], p.ipc.events
    summary = {h["ip"]: h for h in p.get_summary()}
    _json.dumps(summary)
    # The host was seen; its eight-byte "MAC" is no Ethernet address.
    assert summary["192.168.1.50"]["mac"] is None, summary
    assert summary["192.168.1.51"]["mac"] == "aa:bb:cc:00:00:51", summary


def test_a_six_byte_address_under_another_hardware_type_is_formatted():
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        return
    p = _passive_capture([_arp(hwtype=6, hwsrc=b"\x00\x11\x22\x33\x44\x55", hwdst=bytes(6))])
    summary = p.get_summary()
    _json.dumps(summary)
    assert [h["mac"] for h in summary] == ["00:11:22:33:44:55"], summary


def test_an_arp_whose_sender_is_not_ipv4_is_not_a_host_and_does_not_stop_the_capture():
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        return
    odd = _arp(ptype=0x86DD, psrc=b"\xc0\xa8\x01\x32")
    assert isinstance(odd["ARP"].psrc, bytes), "scapy no longer reads it as bytes"
    p = _passive_capture([odd, _arp(psrc="192.168.1.51")])
    assert not [e for e, _ in p.ipc.events if e == "passive_error"], p.ipc.events
    assert [h["ip"] for h in p.get_summary()] == ["192.168.1.51"]


def test_packet_values_of_the_wrong_type_are_not_kept():
    from scanner.passive import PassiveAnalyzer
    p = PassiveAnalyzer(_JsonIPC())
    p._register_host(b"192.168.1.9", "aa:bb:cc:00:00:09", None, "ARP", "x", "t")
    p._register_host("192.168.1.10", "not-a-mac", b"name", "mDNS", "x", "t")
    p._dhcp_hostname(b"laptop", "0.0.0.0", "192.168.1.11", None, None, "t")
    p._dhcp_hostname("phone", "0.0.0.0", b"\xc0\xa8\x01\x0c", None, b"\xaa\xbb\xcc\x00\x00\x0c", "t")
    assert list(p.discovered) == ["192.168.1.10"], p.discovered
    assert p.discovered["192.168.1.10"]["mac"] is None and p.discovered["192.168.1.10"]["hostname"] is None
    # The DHCP name with no usable address waits for its MAC, formatted.
    assert p._names_by_mac == {"aa:bb:cc:00:00:0c": "phone"}
    _json.dumps(p.get_summary())


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name)
            print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name)
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
