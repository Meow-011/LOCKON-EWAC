"""
What a LAN sweep is offered to cover, and how it treats a range typed in.

    python engine/tests/test_sweep_targets.py

Why this exists.

A sweep covered every adapter's subnet without asking. On the development
machine that meant VMware's VMnet1 and VMnet8 and two Hyper-V vEthernet
networks were swept beside the Wi-Fi network being audited, and the archive of
every sweep listed this machine and its VMs as hosts of the client's network.
The page now asks for the list (`list_sweep_targets`) and sweeps what the
operator ticks, so the list has to say which adapter each subnet is on and
whether that adapter is virtual, in any language Windows is set to.

A range typed in that this machine has no address in, such as a server VLAN
behind a router, was pre-filtered against this machine's ARP table, which can
never hold it: QUICK probed .1 and .254 and called the range swept.

No network: `ipconfig` output is canned and every probe is stubbed.
"""
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The failed read logs its traceback on purpose; it is not a test failure.
logging.getLogger("ewac.ipc").setLevel(logging.CRITICAL)

import scanner.lan_host as lan_host  # noqa: E402
from scanner.lan import LANScanner  # noqa: E402
from scanner.lan_host import parse_ipconfig_adapters  # noqa: E402

#: The development machine's `ipconfig /all`, cut to the lines that matter.
IPCONFIG_ALL = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : RIG

Unknown adapter Local Area Connection 4:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : ExpressVPN TUN Driver
   Physical Address. . . . . . . . . :
   IPv4 Address. . . . . . . . . . . : 10.66.0.2(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0

Unknown adapter Tailscale:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Tailscale Tunnel
   Physical Address. . . . . . . . . :
   IPv4 Address. . . . . . . . . . . : 100.109.216.40(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.255

Ethernet adapter VMware Network Adapter VMnet8:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : VMware Virtual Ethernet Adapter for VMnet8
   Physical Address. . . . . . . . . : 00-50-56-C0-00-08
   IPv4 Address. . . . . . . . . . . : 192.168.203.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : vpn.example.com
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 7 BE200 320MHz
   Physical Address. . . . . . . . . : 40-D1-33-30-E2-97
   IPv4 Address. . . . . . . . . . . : 192.168.2.178(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.2.3

Ethernet adapter vEthernet (WSL (Hyper-V firewall)):

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter #2
   Physical Address. . . . . . . . . : 00-15-5D-EE-CE-0E
   IPv4 Address. . . . . . . . . . . : 172.28.192.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . :

Ethernet adapter Ethernet 2:

   Connection-specific DNS Suffix  . : corp.example
   Description . . . . . . . . . . . : ASIX USB to Gigabit Ethernet Family Adapter
   Physical Address. . . . . . . . . : 6C-1F-F7-C0-22-94
   IPv4 Address. . . . . . . . . . . : 10.20.0.15(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
""".replace("\n", "\r\n")

#: The same shape on a German Windows: every label translated.
IPCONFIG_ALL_DE = """
Windows-IP-Konfiguration

Ethernet-Adapter vEthernet (Default Switch):

   Verbindungsspezifisches DNS-Suffix:
   Beschreibung. . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Physische Adresse . . . . . . . . : 00-15-5D-8C-FE-48
   IPv4-Adresse  . . . . . . . . . . : 172.25.208.1(Bevorzugt)
   Subnetzmaske  . . . . . . . . . . : 255.255.240.0

Drahtlos-LAN-Adapter WLAN:

   Verbindungsspezifisches DNS-Suffix: fritz.box
   Beschreibung. . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   Physische Adresse . . . . . . . . : 40-D1-33-30-E2-97
   IPv4-Adresse  . . . . . . . . . . : 192.168.178.20(Bevorzugt)
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . : 192.168.178.1
"""


def _by_address(rows):
    return {r["address"]: r for r in rows}


# -- Reading the adapters ---------------------------------------------------------------

def test_each_address_is_read_with_its_adapter():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL))
    assert set(rows) == {"10.66.0.2", "100.109.216.40", "192.168.203.1", "192.168.2.178",
                         "172.28.192.1", "10.20.0.15"}, rows
    assert rows["192.168.2.178"]["adapter"] == "Wireless LAN adapter Wi-Fi", rows
    assert rows["192.168.2.178"]["prefix"] == 24
    assert rows["172.28.192.1"]["prefix"] == 20
    assert rows["10.20.0.15"]["prefix"] == 16


def test_hypervisor_and_vpn_adapters_are_marked_virtual():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL))
    assert rows["192.168.203.1"]["virtual"] is True     # VMware, by MAC and by name
    assert rows["172.28.192.1"]["virtual"] is True      # Hyper-V (WSL)
    assert rows["10.66.0.2"]["virtual"] is True         # a TUN driver with no MAC at all
    assert rows["100.109.216.40"]["virtual"] is True    # Tailscale


def test_a_real_adapter_is_not_virtual_because_of_its_dns_suffix():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL))
    # Its DNS suffix is vpn.example.com, which names a VPN; the adapter is Wi-Fi.
    assert rows["192.168.2.178"]["virtual"] is False, rows["192.168.2.178"]
    assert rows["10.20.0.15"]["virtual"] is False, rows["10.20.0.15"]


def test_the_adapters_are_read_in_another_language():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL_DE))
    assert rows["172.25.208.1"]["virtual"] is True, rows
    assert rows["192.168.178.20"]["virtual"] is False, rows
    assert rows["192.168.178.20"]["adapter"] == "Drahtlos-LAN-Adapter WLAN", rows


# -- The list offered to the operator -----------------------------------------------------

class _IPC:
    def __init__(self):
        self.emitted = []

    def emit(self, event, data=None):
        self.emitted.append((event, data))


class _Done:
    def __init__(self, stdout):
        self.stdout = stdout
        self.returncode = 0


def _targets(text=IPCONFIG_ALL, primary="192.168.2.0/24", gateways=("192.168.2.1",)):
    from scanner import net_context
    lan = LANScanner(_IPC())
    lan._default_route_subnet = lambda networks=None: primary
    saved = (lan_host.platform.system, lan_host.subprocess.run, net_context.default_gateways)
    lan_host.platform.system = lambda: "Windows"
    lan_host.subprocess.run = lambda *a, **k: _Done(text)
    net_context.default_gateways = lambda: set(gateways)
    try:
        return lan.sweep_targets()
    finally:
        lan_host.platform.system, lan_host.subprocess.run, net_context.default_gateways = saved


def test_a_network_with_a_default_route_gateway_says_so():
    # Wi-Fi and Ethernet both up: both have a gateway, and the page ticks both.
    targets = {t["cidr"]: t for t in _targets(gateways=("192.168.2.1", "10.20.3.254"))}
    assert targets["192.168.2.0/24"]["has_gateway"] is True, targets
    # Read against the adapter's real network, not the narrowed sweep range.
    assert targets["10.20.0.0/22"]["has_gateway"] is True, targets
    assert targets["192.168.203.0/24"]["has_gateway"] is False, targets


def test_with_no_route_read_no_network_claims_a_gateway():
    assert not any(t["has_gateway"] for t in _targets(gateways=()))


def test_the_default_route_subnet_comes_first_and_is_marked():
    targets = _targets()
    assert targets[0]["cidr"] == "192.168.2.0/24", targets
    assert targets[0]["primary"] is True and targets[0]["virtual"] is False, targets[0]
    assert sum(t["primary"] for t in targets) == 1, targets


def test_overlay_and_single_address_networks_are_not_offered():
    cidrs = [t["cidr"] for t in _targets()]
    # Tailscale is a /32 in the CGNAT range: nothing to sweep.
    assert not any(c.startswith("100.") for c in cidrs), cidrs


def test_a_wide_network_is_offered_narrowed_and_says_from_what():
    targets = {t["address"]: t for t in _targets()}
    eth = targets["10.20.0.15"]
    assert eth["cidr"] == "10.20.0.0/22" and eth["narrowed_from"] == "10.20.0.0/16", eth


def test_virtual_subnets_are_offered_and_marked_so_the_page_can_leave_them_unticked():
    targets = {t["cidr"]: t for t in _targets()}
    assert targets["192.168.203.0/24"]["virtual"] is True, targets
    assert targets["192.168.203.0/24"]["adapter"] == "Ethernet adapter VMware Network Adapter VMnet8"


def test_the_command_answers_with_the_list_and_says_when_it_could_not_read_it():
    from ipc.handler import IPCHandler
    handler = IPCHandler.__new__(IPCHandler)
    sent = []
    handler.emit = lambda event, data=None: sent.append((event, data))

    class _Lan:
        def sweep_targets(self):
            return [{"cidr": "192.168.2.0/24"}]
    handler.lan = _Lan()
    handler._handle_list_sweep_targets({})
    for _ in range(200):
        if sent:
            break
        import time
        time.sleep(0.01)
    assert sent == [("sweep_targets", {"targets": [{"cidr": "192.168.2.0/24"}]})], sent

    class _Broken:
        def sweep_targets(self):
            raise OSError("ipconfig missing")
    handler.lan = _Broken()
    sent.clear()
    handler._handle_list_sweep_targets({})
    for _ in range(200):
        if sent:
            break
        import time
        time.sleep(0.01)
    [(event, data)] = sent
    assert event == "sweep_targets" and data["targets"] == [], sent
    assert "could not be read" in data["error"] and "ipconfig missing" in data["error"], data


# -- A range typed in, off this machine's segment -----------------------------------------

def _filter(local, arp, ips, mode):
    lan = LANScanner(_IPC())
    lan._local_ips_cache = set(local)
    lan.arp_cache = dict(arp)
    return lan._filter_alive_ips(ips, mode)


RANGE = [f"10.50.0.{i}" for i in range(1, 255)]


def test_an_off_link_range_is_probed_whole_in_quick():
    probed = _filter({"192.168.2.178"}, {}, RANGE, "QUICK")
    assert probed == RANGE, len(probed)


def test_an_off_link_range_is_probed_whole_in_stealth():
    assert _filter({"192.168.2.178"}, {}, RANGE, "STEALTH") == RANGE


def test_this_machines_own_subnet_still_uses_the_arp_pre_filter():
    own = [f"192.168.2.{i}" for i in range(1, 255)]
    probed = _filter({"192.168.2.178"}, {"192.168.2.3": "aa:bb:cc:dd:ee:ff"}, own, "QUICK")
    assert probed == ["192.168.2.3", "192.168.2.178"], probed


def test_an_off_link_range_says_how_it_was_covered():
    import time
    import scanner.lan as lanmod

    ipc = _IPC()
    lan = LANScanner(ipc)
    lan.start_advanced_intel = lambda *a, **k: None
    lan.stop_advanced_intel = lambda *a, **k: None
    lan._udp_ping_sweep = lambda cidr: {"attempted": 254, "cap": 1024}
    lan._read_arp_cache = lambda: {}
    lan.arp_read_error = None
    lan._get_all_local_ips = lambda: {"192.168.2.178"}
    lan.max_threads = 4
    lan.scan_host = lambda ip, scan_mode="QUICK", scan_id=None: None
    saved = (lanmod.ARP_SETTLE_SECONDS, lanmod.net_context.default_gateways)
    lanmod.ARP_SETTLE_SECONDS = 0
    lanmod.net_context.default_gateways = lambda: []
    try:
        lan.start(target_cidr="10.50.0.0/24", scan_mode="QUICK", session_id="S")
        deadline = time.monotonic() + 20
        while not any(e == "intrusion_complete" for e, _ in ipc.emitted) and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        lanmod.ARP_SETTLE_SECONDS, lanmod.net_context.default_gateways = saved
    scope = [d for e, d in ipc.emitted if e == "intrusion_scope"][0]
    assert scope["addresses_probed"] == scope["addresses_in_range"] == 254, scope
    assert "not on this machine's segment" in scope["discovery"], scope["discovery"]
    assert "does not include any address of this machine" in scope["caveat"], scope["caveat"]
    assert "fallback sample" not in scope["caveat"], scope["caveat"]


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


def test_this_machines_addresses_are_read_again_for_every_sweep():
    """
    They were read once per process. After the laptop moved to another network
    or took a new lease, a client holding the old address was marked as this
    machine and dropped from the report.
    """
    lan = LANScanner(_IPC())
    lan.run_scan = lambda *a, **k: None          # no sweep thread; only the start bookkeeping
    addresses = iter([{"192.168.1.23"}, {"10.0.0.7"}])
    lan._get_all_local_ips = lambda: next(addresses)
    lan.start(target_cidr="192.168.1.0/24", session_id="A")
    assert lan._is_this_machine("192.168.1.23")
    lan.stop()
    lan.start(target_cidr="192.168.1.0/24", session_id="B")
    assert not lan._is_this_machine("192.168.1.23"), "the old address is someone else's now"
    assert lan._is_this_machine("10.0.0.7")
    lan.stop()
