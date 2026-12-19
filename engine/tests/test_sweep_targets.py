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

#: A synthetic `ipconfig /all`, cut to the lines that matter and modelled on a
#: development machine's: a TUN VPN and Tailscale with no MAC, VMware's VMnet8
#: and WSL's vEthernet beside the Wi-Fi, and a USB Ethernet adapter. Every name
#: and address is made up. The physical adapters have RFC 7042 documentation
#: MACs. The virtual ones keep their hypervisor's prefix, Hyper-V's 00-15-5D and
#: VMware's 00-50-56, because the parser tells them by it. 00-50-56-C0-00-08 is
#: the address VMware gives the VMnet8 adapter on every host, so it names no
#: machine.
IPCONFIG_ALL = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : AUDIT-LAPTOP

Unknown adapter Local Area Connection 4:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : ExpressVPN TUN Driver
   Physical Address. . . . . . . . . :
   IPv4 Address. . . . . . . . . . . : 10.77.0.2(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0

Unknown adapter Tailscale:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Tailscale Tunnel
   Physical Address. . . . . . . . . :
   IPv4 Address. . . . . . . . . . . : 100.88.10.20(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.255

Ethernet adapter VMware Network Adapter VMnet8:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : VMware Virtual Ethernet Adapter for VMnet8
   Physical Address. . . . . . . . . : 00-50-56-C0-00-08
   IPv4 Address. . . . . . . . . . . : 192.168.150.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : vpn.example.com
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 7 BE200 320MHz
   Physical Address. . . . . . . . . : 00-00-5E-00-53-01
   IPv4 Address. . . . . . . . . . . : 192.168.20.178(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.20.3

Ethernet adapter vEthernet (WSL (Hyper-V firewall)):

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter #2
   Physical Address. . . . . . . . . : 00-15-5D-00-00-01
   IPv4 Address. . . . . . . . . . . : 172.26.176.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . :

Ethernet adapter Ethernet 2:

   Connection-specific DNS Suffix  . : corp.example
   Description . . . . . . . . . . . : ASIX USB to Gigabit Ethernet Family Adapter
   Physical Address. . . . . . . . . : 00-00-5E-00-53-02
   IPv4 Address. . . . . . . . . . . : 10.40.0.15(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
""".replace("\n", "\r\n")

#: The same shape on a German Windows: every label translated.
IPCONFIG_ALL_DE = """
Windows-IP-Konfiguration

Ethernet-Adapter vEthernet (Default Switch):

   Verbindungsspezifisches DNS-Suffix:
   Beschreibung. . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Physische Adresse . . . . . . . . : 00-15-5D-00-00-02
   IPv4-Adresse  . . . . . . . . . . : 172.21.64.1(Bevorzugt)
   Subnetzmaske  . . . . . . . . . . : 255.255.240.0

Drahtlos-LAN-Adapter WLAN:

   Verbindungsspezifisches DNS-Suffix: fritz.box
   Beschreibung. . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   Physische Adresse . . . . . . . . : 00-00-5E-00-53-01
   IPv4-Adresse  . . . . . . . . . . : 192.168.178.20(Bevorzugt)
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . : 192.168.178.1
"""


def _by_address(rows):
    return {r["address"]: r for r in rows}


# -- Reading the adapters ---------------------------------------------------------------

def test_each_address_is_read_with_its_adapter():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL))
    assert set(rows) == {"10.77.0.2", "100.88.10.20", "192.168.150.1", "192.168.20.178",
                         "172.26.176.1", "10.40.0.15"}, rows
    assert rows["192.168.20.178"]["adapter"] == "Wireless LAN adapter Wi-Fi", rows
    assert rows["192.168.20.178"]["prefix"] == 24
    assert rows["172.26.176.1"]["prefix"] == 20
    assert rows["10.40.0.15"]["prefix"] == 16


def test_hypervisor_and_vpn_adapters_are_marked_virtual():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL))
    assert rows["192.168.150.1"]["virtual"] is True     # VMware, by MAC and by name
    assert rows["172.26.176.1"]["virtual"] is True      # Hyper-V (WSL)
    assert rows["10.77.0.2"]["virtual"] is True         # a TUN driver with no MAC at all
    assert rows["100.88.10.20"]["virtual"] is True      # Tailscale


def test_a_real_adapter_is_not_virtual_because_of_its_dns_suffix():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL))
    # Its DNS suffix is vpn.example.com, which names a VPN; the adapter is Wi-Fi.
    assert rows["192.168.20.178"]["virtual"] is False, rows["192.168.20.178"]
    assert rows["10.40.0.15"]["virtual"] is False, rows["10.40.0.15"]


def test_the_adapters_are_read_in_another_language():
    rows = _by_address(parse_ipconfig_adapters(IPCONFIG_ALL_DE))
    assert rows["172.21.64.1"]["virtual"] is True, rows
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


def _targets(text=IPCONFIG_ALL, primary="192.168.20.0/24", gateways=("192.168.20.1",),
             routes=(), radios=(), route_via=None):
    """`sweep_targets` on canned output. `routes` is [(gateway, local)] for the
    default routes, `radios` is [(local address, SSID)] for connected wireless
    adapters, and `route_via` is the address the routing table sends a range from."""
    from scanner import net_context
    lan = LANScanner(_IPC())
    lan._default_route_subnet = lambda networks=None: primary
    saved = (lan_host.platform.system, lan_host.subprocess.run, net_context.default_gateways,
             net_context.default_routes, net_context.wireless_adapters, lan_host._route_address)
    lan_host.platform.system = lambda: "Windows"
    lan_host.subprocess.run = lambda *a, **k: _Done(text)
    net_context.default_gateways = lambda: set(gateways)
    net_context.default_routes = lambda: list(routes)
    net_context.wireless_adapters = lambda **k: [
        {"local_ip": ip, "ssid": ssid, "connected": True} for ip, ssid in radios]
    lan_host._route_address = lambda cidr, own=(): route_via
    try:
        return lan.sweep_targets()
    finally:
        (lan_host.platform.system, lan_host.subprocess.run, net_context.default_gateways,
         net_context.default_routes, net_context.wireless_adapters, lan_host._route_address) = saved


def test_a_network_with_a_default_route_gateway_says_so():
    # Wi-Fi and Ethernet both up: both have a gateway, and the page ticks both.
    targets = {t["cidr"]: t for t in _targets(gateways=("192.168.20.1", "10.40.3.254"))}
    assert targets["192.168.20.0/24"]["has_gateway"] is True, targets
    # Read against the adapter's real network, not the narrowed sweep range.
    assert targets["10.40.0.0/22"]["has_gateway"] is True, targets
    assert targets["192.168.150.0/24"]["has_gateway"] is False, targets


def test_with_no_route_read_no_network_claims_a_gateway():
    assert not any(t["has_gateway"] for t in _targets(gateways=()))


def test_the_default_route_subnet_comes_first_and_is_marked():
    targets = _targets()
    assert targets[0]["cidr"] == "192.168.20.0/24", targets
    assert targets[0]["primary"] is True and targets[0]["virtual"] is False, targets[0]
    assert sum(t["primary"] for t in targets) == 1, targets


def test_overlay_and_single_address_networks_are_not_offered():
    cidrs = [t["cidr"] for t in _targets()]
    # Tailscale is a /32 in the CGNAT range: nothing to sweep.
    assert not any(c.startswith("100.") for c in cidrs), cidrs


def test_a_wide_network_is_offered_narrowed_and_says_from_what():
    targets = {t["address"]: t for t in _targets()}
    eth = targets["10.40.0.15"]
    assert eth["cidr"] == "10.40.0.0/22" and eth["narrowed_from"] == "10.40.0.0/16", eth


def test_virtual_subnets_are_offered_and_marked_so_the_page_can_leave_them_unticked():
    targets = {t["cidr"]: t for t in _targets()}
    assert targets["192.168.150.0/24"]["virtual"] is True, targets
    assert targets["192.168.150.0/24"]["adapter"] == "Ethernet adapter VMware Network Adapter VMnet8"


def test_the_command_answers_with_the_list_and_says_when_it_could_not_read_it():
    from ipc.handler import IPCHandler
    handler = IPCHandler.__new__(IPCHandler)
    sent = []
    handler.emit = lambda event, data=None: sent.append((event, data))

    class _Lan:
        def sweep_targets(self):
            return [{"cidr": "192.168.20.0/24"}]
    handler.lan = _Lan()
    handler._handle_list_sweep_targets({})
    for _ in range(200):
        if sent:
            break
        import time
        time.sleep(0.01)
    assert sent == [("sweep_targets", {"targets": [{"cidr": "192.168.20.0/24"}]})], sent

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
    probed = _filter({"192.168.20.178"}, {}, RANGE, "QUICK")
    assert probed == RANGE, len(probed)


def test_an_off_link_range_is_probed_whole_in_stealth():
    assert _filter({"192.168.20.178"}, {}, RANGE, "STEALTH") == RANGE


def test_this_machines_own_subnet_still_uses_the_arp_pre_filter():
    own = [f"192.168.20.{i}" for i in range(1, 255)]
    probed = _filter({"192.168.20.178"}, {"192.168.20.3": "aa:bb:cc:dd:ee:ff"}, own, "QUICK")
    assert probed == ["192.168.20.3", "192.168.20.178"], probed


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
    lan._get_all_local_ips = lambda: {"192.168.20.178"}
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


# -- 172.31.x and 100.64/10: decided by the adapter, not the range ------------------------
#
# Every 172.31.x and 100.64/10 address was dropped as WSL or Tailscale. 172.31.0.0/16
# is AWS's default VPC range and part of the 172.16/12 offices use, so an auditor on
# such a network could not sweep it.

def _block(heading, description, mac, ip, mask="255.255.255.0", gateway=""):
    """One adapter as `ipconfig /all` prints it."""
    return (f"\n{heading}:\n\n"
            f"   Connection-specific DNS Suffix  . :\n"
            f"   Description . . . . . . . . . . . : {description}\n"
            f"   Physical Address. . . . . . . . . : {mac}\n"
            f"   IPv4 Address. . . . . . . . . . . : {ip}(Preferred)\n"
            f"   Subnet Mask . . . . . . . . . . . : {mask}\n"
            f"   Default Gateway . . . . . . . . . : {gateway}\n")


WSL_31 = _block("Ethernet adapter vEthernet (WSL (Hyper-V firewall))",
                "Hyper-V Virtual Ethernet Adapter #2", "00-15-5D-00-00-03",
                "172.31.208.1", "255.255.240.0")
OFFICE_31 = _block("Ethernet adapter Ethernet", "Intel(R) Ethernet Connection (17) I219-LM",
                   "00-00-5E-00-53-03", "172.31.40.12", "255.255.240.0", "172.31.32.1")
CGNAT_LAN = _block("Wireless LAN adapter Wi-Fi", "Intel(R) Wi-Fi 7 BE200 320MHz",
                   "00-00-5E-00-53-01", "100.70.3.9", "255.255.255.0", "100.70.3.1")


def test_a_real_adapter_on_172_31_is_offered_like_any_other_network():
    targets = {t["address"]: t for t in _targets(WSL_31 + OFFICE_31, primary="172.31.40.0/22",
                                                  gateways=("172.31.32.1",))}
    office = targets["172.31.40.12"]
    assert office["virtual"] is False and office["primary"] is True, office
    assert office["cidr"] == "172.31.40.0/22" and office["has_gateway"] is True, office


def test_wsl_on_172_31_is_offered_marked_virtual_as_wsl_elsewhere_always_was():
    targets = {t["address"]: t for t in _targets(WSL_31 + OFFICE_31, primary="172.31.40.0/22")}
    assert targets["172.31.208.1"]["virtual"] is True, targets


def test_a_real_adapter_given_a_cgnat_address_is_offered():
    # Some ISPs and mobile routers hand out 100.64/10 on the LAN side.
    [target] = _targets(CGNAT_LAN, primary="100.70.3.0/24", gateways=("100.70.3.1",))
    assert target["cidr"] == "100.70.3.0/24" and target["virtual"] is False, target


#: Plain `ipconfig`, which a sweep with no list given reads: no MAC, no description.
IPCONFIG_PLAIN = """
Windows IP Configuration

Unknown adapter Tailscale:

   Connection-specific DNS Suffix  . : tail000000.ts.net
   IPv6 Address. . . . . . . . . . . : fd7a:115c:a1e0::6458:a14
   IPv4 Address. . . . . . . . . . . : 100.88.10.20
   Subnet Mask . . . . . . . . . . . : 255.255.255.255
   Default Gateway . . . . . . . . . :

Ethernet adapter vEthernet (WSL (Hyper-V firewall)):

   Connection-specific DNS Suffix  . :
   Link-local IPv6 Address . . . . . : fe80::a:b:c:d%95
   IPv4 Address. . . . . . . . . . . : 172.31.208.1
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . :

Ethernet adapter VMware Network Adapter VMnet8:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 192.168.150.1
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : ec2.internal
   IPv4 Address. . . . . . . . . . . : 172.31.40.12
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . : 172.31.32.1
""".replace("\n", "\r\n")


def _discovered(text=IPCONFIG_PLAIN, system="Windows", adapters=None):
    lan = LANScanner(_IPC())
    lan._default_route_subnet = lambda networks=None: None
    lan.get_subnet = lambda: None
    if adapters is not None:
        lan._ipconfig_adapters = lambda: adapters
    saved = (lan_host.platform.system, lan_host.subprocess.run)
    lan_host.platform.system = lambda: system
    lan_host.subprocess.run = lambda *a, **k: _Done(text)
    try:
        return lan.discover_subnets()[0]
    finally:
        lan_host.platform.system, lan_host.subprocess.run = saved


def test_a_sweep_with_no_list_keeps_a_real_172_31_network_and_drops_wsl_and_tailscale():
    # Named by heading alone, which plain `ipconfig` does print.
    subnets = _discovered()
    assert "172.31.40.0/22" in subnets, subnets
    assert not any(s.startswith("172.31.208.") or s.startswith("100.") for s in subnets), subnets
    # A virtual adapter outside those ranges is still listed, as before.
    assert "192.168.150.0/24" in subnets, subnets


def test_an_overlay_address_whose_adapter_cannot_be_named_is_still_left_out():
    subnets = _discovered(adapters=[
        {"address": "172.31.0.5", "prefix": 24, "adapter": None, "virtual": None},
        {"address": "192.168.5.20", "prefix": 24, "adapter": None, "virtual": None}])
    assert subnets == ["192.168.5.0/24"], subnets


# -- Two adapters on one range --------------------------------------------------------------
#
# The second adapter on a range vanished from the list. Windows sends every probe to
# that range out of one adapter, so the row now says which, and names the other.

WIRED_HOME = _block("Ethernet adapter Ethernet", "Realtek PCIe GbE Family Controller",
                    "00-00-5E-00-53-03", "192.168.1.20", gateway="192.168.1.1")
WIFI_HOME = _block("Wireless LAN adapter Wi-Fi", "Intel(R) Wi-Fi 7 BE200 320MHz",
                   "00-00-5E-00-53-01", "192.168.1.34", gateway="192.168.1.1")
USB_WIFI = _block("Wireless LAN adapter Wi-Fi 4", "TP-Link Wireless MU-MIMO USB Adapter",
                  "00-00-5E-00-53-04", "192.168.1.101", gateway="192.168.1.1")
VMNET_1 = _block("Ethernet adapter VMware Network Adapter VMnet1",
                 "VMware Virtual Ethernet Adapter for VMnet1", "00-50-56-C0-00-01", "192.168.1.1")


def test_two_adapters_on_one_network_are_one_row_that_names_both():
    [row] = _targets(WIRED_HOME + WIFI_HOME, primary="192.168.1.0/24", gateways=("192.168.1.1",),
                     routes=[("192.168.1.1", "192.168.1.20"), ("192.168.1.1", "192.168.1.34")],
                     radios=[("192.168.1.34", "Office")], route_via="192.168.1.20")
    assert row["cidr"] == "192.168.1.0/24" and row["address"] == "192.168.1.20", row
    assert row["adapter"] == "Ethernet adapter Ethernet", row
    [other] = row["also_on"]
    assert other["adapter"] == "Wireless LAN adapter Wi-Fi" and other["address"] == "192.168.1.34"
    assert other["ssid"] == "Office"
    # Wired and wireless to the same gateway: nothing says they are two networks.
    assert other["other_network"] is False, other


def test_the_row_is_the_adapter_windows_routes_the_range_through():
    [row] = _targets(WIFI_HOME + USB_WIFI, primary="192.168.1.0/24",
                     radios=[("192.168.1.34", "Home"), ("192.168.1.101", "Home")],
                     route_via="192.168.1.101")
    assert row["address"] == "192.168.1.101", row
    assert row["adapter"] == "Wireless LAN adapter Wi-Fi 4", row
    [other] = row["also_on"]
    assert other["address"] == "192.168.1.34" and other["other_network"] is False, other


def test_two_networks_on_one_range_are_told_apart_by_ssid():
    # Two home routers, both 192.168.1.1: the gateway alone could not tell them apart.
    [row] = _targets(WIFI_HOME + USB_WIFI, primary="192.168.1.0/24",
                     routes=[("192.168.1.1", "192.168.1.34"), ("192.168.1.1", "192.168.1.101")],
                     radios=[("192.168.1.34", "Home"), ("192.168.1.101", "Client-Guest")],
                     route_via="192.168.1.34")
    [other] = row["also_on"]
    assert other["ssid"] == "Client-Guest" and other["other_network"] is True, other


def test_two_networks_on_one_range_are_told_apart_by_gateway():
    wired_elsewhere = WIRED_HOME.replace("192.168.1.1\n", "192.168.1.254\n")
    [row] = _targets(wired_elsewhere + WIFI_HOME, primary="192.168.1.0/24",
                     routes=[("192.168.1.254", "192.168.1.20"), ("192.168.1.1", "192.168.1.34")],
                     radios=[("192.168.1.34", "Home")], route_via="192.168.1.20")
    assert row["also_on"][0]["other_network"] is True, row


def test_a_vm_network_on_the_same_range_is_another_network():
    [row] = _targets(VMNET_1 + WIFI_HOME, primary="192.168.1.0/24", route_via="192.168.1.34")
    assert row["virtual"] is False, row
    [other] = row["also_on"]
    assert other["virtual"] is True and other["other_network"] is True, other


def test_without_a_route_read_the_first_adapter_listed_is_the_row():
    [row] = _targets(WIRED_HOME + WIFI_HOME, primary="192.168.1.0/24", route_via=None)
    assert row["address"] == "192.168.1.20", row
    assert row["also_on"][0]["other_network"] is False, row


def test_a_range_on_one_adapter_names_no_other():
    assert all(t["also_on"] == [] for t in _targets())
    # Two addresses on one adapter are not two ways in.
    second = WIRED_HOME.replace(
        "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n",
        "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
        "   IPv4 Address. . . . . . . . . . . : 192.168.1.21(Preferred)\n"
        "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n")
    [row] = _targets(second, primary="192.168.1.0/24", route_via="192.168.1.20")
    assert row["address"] == "192.168.1.20" and row["also_on"] == [], row


def test_the_route_is_read_from_the_routing_table_without_sending():
    # Loopback: the answer is fixed on every machine, and nothing leaves it.
    assert lan_host._route_address("127.0.0.0/30").startswith("127."), "loopback"
    assert lan_host._route_address("not a range") is None
    # A /32 has no address to ask of but this machine's own.
    assert lan_host._route_address("10.9.9.9/32", own={"10.9.9.9"}) is None


def test_each_default_route_is_read_with_the_address_it_leaves_from():
    import sys
    from scanner import net_context
    if sys.platform != "win32":
        return
    table = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.34     35
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.101     40
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0      10.250.32.1  Default
"""
    saved = net_context._run
    net_context._run = lambda *a, **k: table
    try:
        routes = net_context.default_routes()
    finally:
        net_context._run = saved
    assert routes == [("192.168.1.1", "192.168.1.34"), ("192.168.1.1", "192.168.1.101")], routes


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


# The block that runs the tests comes last: a test defined below it never ran.
if __name__ == "__main__":
    sys.exit(_main())
