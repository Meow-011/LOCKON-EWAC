"""
What `LANScanner` answers without a network, and the names it is reached by.

    python engine/tests/test_lan_scanner_shape.py
    python -m pytest engine/tests/test_lan_scanner_shape.py

Why this exists.

`scanner/lan.py` was 2,050 lines: host identity, port and service probes,
SNMP, the factory-login check, discovery and the sweep itself, in one class.
It was split by subject into mixins. These tests were written and passed
against the single file first, so the split had something to answer to:

- the pure decisions — the OS guess, the TTL hint, banner parsing, the OUI
  lookup, the SNMP request bytes — give the same answers;
- every method and class attribute the IPC handler, the tests and the sweep
  reach is still on `LANScanner`, and every constant is still importable from
  `scanner.lan`, where `ipc/handler.py` and the tests import it.

No network: nothing here opens a socket.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import lan  # noqa: E402
from scanner.lan import LANScanner  # noqa: E402


def _scanner():
    return LANScanner(None)


def _ports(*numbers, **fields):
    return [dict(port=n, **fields) for n in numbers]


def test_the_os_guess_reads_banners_ports_vendor_and_ttl():
    s = _scanner()
    cases = [
        ((_ports(22, banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"),), "Linux Server"),
        ((_ports(135, 139, 445, 3389), None, "Windows"), "Windows"),
        ((_ports(80, server_header="Microsoft-IIS/10.0"),), "Windows Server"),
        ((_ports(80, 443), "Apple"), "macOS / iOS Device"),
        ((_ports(53, 80), "TP-Link"), "Network Router"),
        ((_ports(631, 9100),), "Network Printer"),
        ((_ports(554), None, None, "cam-front"), "IP Camera / NVR"),
        ((_ports(2375, banner="docker"),), "Docker Container"),
        (([], "Hewlett-Packard"), "Network Printer"),
        (([],), "Unknown"),
    ]
    for args, expected in cases:
        assert s.determine_os(*args) == expected, (args, expected)


def test_an_os_keyword_inside_another_word_is_not_a_match():
    """Substring matching: "boa" in "dashboard", "axis" in "praxis" and "maxis",
    "ilo" in "pilot". A page titled "Dashboard" was a router."""
    s = _scanner()
    for title in ("Dashboard", "Praxis Portal", "Maxis Home", "Pilot Console"):
        assert s.determine_os(_ports(8081, banner=title)) == "Unknown", title
    # The words themselves still count.
    assert s.determine_os(_ports(80, server_header="Boa/0.94.14rc21")) == "Network Router"
    assert s.determine_os(_ports(80, banner="AXIS M3045-V Network Camera")) == "IP Camera / NVR"
    assert s.determine_os(_ports(443, banner="HP iLO 5")) == "Server Management (IPMI/iLO)"
    assert s.determine_os(_ports(443, banner="iDRAC9 Login")) == "Server Management (IPMI/iLO)"
    assert s.determine_os(_ports(80, banner="TL-WR841N")) != "Unknown"


def test_the_server_header_outranks_the_page_title():
    s = _scanner()
    iis = dict(port=80, server_header="Microsoft-IIS/10.0")
    assert s.determine_os([dict(iis, banner="Dashboard")]) == "Windows Server"
    assert s.determine_os([dict(iis, banner="Boa Router Setup")]) == "Windows Server"
    assert s.determine_os([dict(iis, banner="Pilot Console")]) == "Windows Server"


# `ipconfig /all` with two adapters. The first has 10.1.1.25 as its address and
# 10.1.1.2 as gateway and DNS server; the second actually holds 10.1.1.2.
IPCONFIG_ALL = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : LAB-PC

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . :
   Physical Address. . . . . . . . . : AA-AA-AA-AA-AA-01
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv4 Address. . . . . . . . . . . : 10.1.1.25(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.1.1.2
   DHCP Server . . . . . . . . . . . : 10.1.1.2
   DNS Servers . . . . . . . . . . . : 10.1.1.2

Wireless LAN adapter Wi-Fi:

   Physical Address. . . . . . . . . : BB-BB-BB-BB-BB-02
   IPv4 Address. . . . . . . . . . . : 10.1.1.2(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.1.1.1
"""

# The same in German: every label translated, the shape unchanged.
IPCONFIG_ALL_DE = """
Ethernet-Adapter Ethernet:

   Physische Adresse . . . . . . . . : AA-AA-AA-AA-AA-01
   IPv4-Adresse  . . . . . . . . . . : 10.1.1.25(Bevorzugt)
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . : 10.1.1.2
   DNS-Server  . . . . . . . . . . . : 10.1.1.2

Drahtlos-LAN-Adapter WLAN:

   Physische Adresse . . . . . . . . : BB-BB-BB-BB-BB-02
   IPv4-Adresse  . . . . . . . . . . : 10.1.1.2(Bevorzugt)
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
"""


def test_this_machines_mac_is_the_adapter_that_holds_the_address():
    """`ip in section` matched 10.1.1.2 inside 10.1.1.25, and on the gateway and
    DNS lines, so the address got the first adapter's MAC."""
    from scanner.lan_host import local_mac_from_ipconfig_all
    for text in (IPCONFIG_ALL, IPCONFIG_ALL_DE):
        assert local_mac_from_ipconfig_all(text, "10.1.1.2") == "bb:bb:bb:bb:bb:02"
        assert local_mac_from_ipconfig_all(text, "10.1.1.25") == "aa:aa:aa:aa:aa:01"
        assert local_mac_from_ipconfig_all(text, "10.1.1.3") is None


def test_the_scanner_looks_up_its_own_mac_by_whole_address():
    import platform
    import types
    from scanner import lan_host
    if platform.system().lower() != "windows":
        return
    saved = lan_host.subprocess.run
    lan_host.subprocess.run = lambda *a, **k: types.SimpleNamespace(stdout=IPCONFIG_ALL)
    try:
        assert _scanner()._get_local_mac_for_ip("10.1.1.2") == "bb:bb:bb:bb:bb:02"
    finally:
        lan_host.subprocess.run = saved


def test_the_ttl_hint_is_a_coarse_family_and_nothing_without_a_ttl():
    s = _scanner()
    got = [s.ttl_to_os_hint(t) for t in (None, 64, 128, 255)]
    assert got == [None, "Linux", "Windows", "Router"]


def test_banners_parse_to_a_product_and_version():
    s = _scanner()
    cases = [
        ((22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu", ""), ("OpenSSH", "8.9p1")),
        ((80, "", "Apache/2.4.49 (Unix)"), ("Apache", "2.4.49")),
        ((80, "", "nginx/1.18.0"), ("nginx", "1.18.0")),
        ((21, "220 ProFTPD 1.3.5 Server", ""), ("ProFTPD", "1.3.5")),
        ((3306, "5.7.33-log", ""), ("MySQL", "5.7.33")),
        ((25, "220 mail ESMTP Postfix", ""), ("Postfix", None)),
        ((80, "", ""), (None, None)),
    ]
    for args, expected in cases:
        assert s._parse_service_version(*args) == expected, (args, expected)


def test_a_page_title_does_not_hide_the_server_version():
    """The Debian/Ubuntu default page is titled "Apache2 Ubuntu Default Page".
    Searched first, it gave version "2" and every Apache CVE was missed."""
    s = _scanner()
    got = s._parse_service_version(80, "Apache2 Ubuntu Default Page: It works", "Apache/2.4.49 (Unix)")
    assert got == ("Apache", "2.4.49"), got
    from scanner.cve_db import lookup_cves
    assert any(c.get("id") == "CVE-2021-41773" or c.get("cve") == "CVE-2021-41773"
               for c in lookup_cves(*got)), "the 2.4.49 traversal CVE is matched"
    # A title alone carries no version worth matching CVEs against.
    assert s._parse_service_version(80, "Apache2 Ubuntu Default Page", "")[1] != "2"


def test_the_vendor_lookup_ignores_the_locally_administered_bit():
    s = _scanner()
    assert s._lookup_vendor("00:10:83:aa:bb:cc") == "Hewlett-Packard"
    assert s._lookup_vendor("02:10:83:aa:bb:cc") == "Hewlett-Packard"
    assert s._lookup_vendor("ff:ff:ff:00:00:00") is None


def test_the_snmp_probe_is_one_credential_free_v3_discovery():
    # One SNMPv3 GET with an empty user and engine id: 60 bytes, version 3, no
    # community string anywhere in it. It replaced an SNMPv1 GET sent once per
    # guessed community.
    from scanner.lan_probe import SNMPV3_DISCOVERY_PROBE as probe
    assert len(probe) == 60 and probe[0] == 0x30 and probe[1] == len(probe) - 2
    assert probe[2:5] == b"\x02\x01\x03", "msgVersion 3"
    for community in (b"public", b"private", b"community", b"snmp", b"monitor", b"admin"):
        assert community not in probe, community


def test_the_deep_tls_check_reads_the_first_open_port_in_order_not_the_fastest():
    """
    A DEEP host gets one TLS inspection. The sweep took the first TLS port in
    `open_ports`, which is the order the probes finished, so a host whose 8443
    answered before its 443 had 8443 inspected, and one with a different
    certificate on each could change its findings from run to run (review of
    v2.0.18, lan-core finding 6). Probes stubbed: nothing is sent.
    """
    import threading
    import scanner.ssl_check as ssl_check

    class _IPC:
        def emit(self, *a, **k):
            pass

    s = LANScanner(_IPC())
    answered = []
    first_done = threading.Event()

    def scan_port(ip, port, open_ports, lock, timeout=None):
        if port not in (443, 8443):
            return
        if port == 443:
            first_done.wait(5)              # 443 answers after 8443
        with lock:
            open_ports.append({"port": port, "banner": ""})
            answered.append(port)
        first_done.set()

    picked = []
    s.scan_port = scan_port
    s.get_mac_and_vendor = lambda ip: (None, None)
    s.probe_ttl = lambda ip: None
    s._reverse_dns = lambda ip: None
    s._scan_udp_port = lambda *a, **k: None
    saved = ssl_check.deep_ssl_scan
    ssl_check.deep_ssl_scan = lambda ip, port=443, timeout=3: picked.append(port) or {"findings": []}
    try:
        s.scan_host("192.0.2.50", "DEEP")
    finally:
        ssl_check.deep_ssl_scan = saved
        if s._port_pool is not None:
            s._port_pool.shutdown(wait=False)
    assert answered == [8443, 443], answered
    assert picked == [443], picked
    assert lan.SWEEP_TLS_PORTS == (443, 8443, 9443, 5986, 6443)


def test_every_name_the_scanner_is_reached_by_is_still_on_it():
    expected = {
        "UDP_SERVICE_MAP", "_HEADER_PRODUCT_RE",
        "_header_product_cves", "_coverage_caveat", "_local_ip_in", "_secondary_threads",
        "_RUN_SESSIONS_KEPT", "_default_route_subnet", "_devices_in",
        "_emit_run", "_emit_scan_diff", "_end_failed_run", "_finished_scope",
        "_swept_networks", "_failure_fields", "_give_up_secondaries", "_note_failed",
        "_probe_host", "_probe_port_for_run", "_range_is_off_link", "_is_this_machine",
        "_secondary_goes_on", "_secondary_last_word",
        "_emit_terminal", "_filter_alive_ips", "_get_all_local_ips", "_intel_runs",
        "_get_local_mac_for_ip", "_interface_network", "_ipconfig_adapters", "_ipconfig_networks",
        "_lookup_vendor", "_note_adapter_narrowing",
        "_note_reached", "_note_sweep", "_stopped_scope", "_with_narrowing",
        "_parse_service_version", "_port_probe_pool",
        "_read_arp_cache", "_reverse_dns",
        "_run_is_current", "_run_scan", "_scan_single_subnet", "_scan_udp_port",
        "_sweep_summary",
        "_udp_ping_sweep", "_wait_for_secondaries",
        "determine_os", "discover_subnets", "get_all_subnets",
        "get_local_ip", "get_mac_and_vendor", "get_subnet", "probe_ttl",
        "run_scan", "scan_host", "scan_port", "start", "start_advanced_intel",
        "stop", "stop_advanced_intel", "sweep_targets", "ttl_to_os_hint",
    }
    have = {n for n in dir(LANScanner) if not n.startswith("__")}
    assert have == expected, (sorted(expected - have), sorted(have - expected))


def test_the_constants_are_still_importable_from_scanner_lan():
    for name in ("ARP_SETTLE_SECONDS", "MAX_PORT_PROBE_THREADS", "MAX_UDP_SWEEP_ADDRESSES",
                 "OUI_DB", "STEALTH_TIMEOUT", "TARGET_PORTS"):
        assert hasattr(lan, name), name
    assert lan.MAX_UDP_SWEEP_ADDRESSES == 1024
    assert lan.MAX_PORT_PROBE_THREADS == 128
    assert sorted(lan.TARGET_PORTS) == [21, 22, 23, 80, 139, 443, 445, 3389, 8080]


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    passed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"PASS {name}")
        except AssertionError as e:
            print(f"FAIL {name}: {e}")
    print(f"{passed}/{len(tests)} passed")
    sys.exit(0 if passed == len(tests) else 1)
