"""
Who a host is: this machine's own addresses and subnets, a host's MAC and
vendor, its TTL, and the OS guess built from all of them.

Part of `LANScanner` (`scanner/lan.py`), split out by subject. A mixin rather
than functions so every call stays `self.<name>` and a test can still replace
one method on one scanner.
"""
import ipaddress
import platform
import re
import socket
import subprocess

from scanner import oui
from winsys import system_tool

#: Prefixes a hypervisor gives its virtual network cards, where `manufdb` names
#: another company, names one that says nothing of a virtual machine, or has no
#: entry because the prefix is locally administered (QEMU's, and VirtualBox's
#: host-only adapter). VMware, Xen, Parallels and Proxmox are in it by name.
HYPERVISOR_OUIS = {
    "00:15:5d": "Microsoft Corporation (Hyper-V)",
    "08:00:27": "PCS Systemtechnik GmbH (VirtualBox)",
    "0a:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
}


#: The widest range one subnet sweep covers: 1,024 addresses, the same cap as
#: the ARP-populating UDP sweep (`MAX_UDP_SWEEP_ADDRESSES`). An adapter on a
#: /16 is swept as the /22 around this machine, and the scope event says so.
#: Taking the real /16 would hand DEEP -- which probes every address when ARP
#: comes back empty -- 65,534 hosts to port-scan.
MAX_SWEEP_PREFIX = 22

_IPV4_VALUE = re.compile(r"^[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})\b")


def _netmask_prefix(text):
    """Prefix length of a contiguous dotted netmask, or None if it is not one."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{text}").prefixlen
    except ValueError:
        return None


def parse_ipconfig_ipv4(text):
    """(address, prefix length) for every IPv4 address `ipconfig` lists.

    Read by position, not by label. The labels are translated -- "IPv4-Adresse",
    "Adresse IPv4", "IPv4 アドレス" -- and matching the English "IPv4 Address"
    found nothing on any other Windows, which left the LAN sweep with no subnet
    at all. In every language an adapter's address line is followed directly by
    its subnet mask line, and a mask is recognisable by its value alone.
    """
    values = []
    for line in (text or "").splitlines():
        m = _IPV4_VALUE.match(line)
        values.append(m.group(1) if m else None)
    found = []
    for i, value in enumerate(values[:-1]):
        if not value or values[i + 1] is None:
            continue
        if _netmask_prefix(value) is not None and value.startswith("255."):
            continue  # a mask line itself
        prefix = _netmask_prefix(values[i + 1])
        if prefix is None or prefix == 0:
            continue
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            continue
        if (value, prefix) not in found:
            found.append((value, prefix))
    return found


#: A MAC as `ipconfig /all` prints it, alone at the end of its line. By shape,
#: not by the "Physical Address" label, which is translated. Anchored to the
#: line end so a DHCPv6 DUID, which is longer, cannot match its first six octets.
_IPCONFIG_MAC = re.compile(r':\s*([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s*$', re.MULTILINE)


def local_mac_from_ipconfig_all(text, ip):
    """
    The MAC of the adapter that holds `ip`, from `ipconfig /all`, or None.

    This looked for `ip in section`, a substring of the whole adapter block:
    10.1.1.2 matched an adapter on 10.1.1.25, or one whose gateway or DNS
    server was 10.1.1.2, and this machine's own address was given that
    adapter's MAC. Labels are translated, so the adapter's own address is
    found by position as `parse_ipconfig_ipv4` finds it: the address line
    directly followed by a subnet mask. Gateways and DNS servers have none.
    Failing that, the address as a whole token anywhere in a block.
    """
    sections = re.split(r'\r?\n(?=\S)', text or "")

    def mac_of(section):
        m = _IPCONFIG_MAC.search(section)
        return m.group(1).replace('-', ':').lower() if m else None

    for section in sections:
        if any(address == ip for address, _prefix in parse_ipconfig_ipv4(section)):
            return mac_of(section)
    token = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?![\d.])")
    for section in sections:
        if token.search(section):
            mac = mac_of(section)
            if mac:
                return mac
    return None


#: The host side of a hypervisor's or a VPN's adapter, by MAC prefix: VMware,
#: Hyper-V (and WSL), VirtualBox, Parallels, and the 00-FF prefix TAP drivers use.
_VIRTUAL_ADAPTER_MACS = ("00:50:56", "00:0c:29", "00:05:69", "00:1c:14", "00:15:5d",
                         "08:00:27", "0a:00:27", "00:1c:42", "00:ff:")

#: Words that name a virtual adapter in its connection name or its description.
_VIRTUAL_ADAPTER_WORDS = re.compile(
    r"virtual|vmware|virtualbox|hyper-v|vethernet|\bwsl\b|tap-windows|\btap\b|\btun\b|"
    r"wintun|vpn|tunnel|loopback|docker|tailscale|zerotier", re.I)


def parse_ipconfig_adapters(text):
    """
    Every IPv4 address `ipconfig /all` lists, with its adapter:
    [{"address", "prefix", "adapter", "virtual"}].

    `adapter` is the block's heading as Windows prints it, such as
    "Ethernet adapter VMware Network Adapter VMnet8". `virtual` is whether the
    adapter is the host side of a hypervisor or a VPN, which a sweep of the
    network being audited has no business covering: VMware's VMnet adapters and
    Hyper-V's vEthernet are this machine's own networks, and a sweep that
    included them put this machine's VMs, and this machine, in the client's
    report.

    Read by shape, as `parse_ipconfig_ipv4` reads, because the labels are
    translated. The MAC is the value shaped like one. The description is the
    line just before it: Windows prints Description then Physical Address in
    every language. Only the heading and the description are searched for
    words, so a DNS suffix such as vpn.example.com does not make the office
    network virtual.
    """
    found = []
    for section in re.split(r'\r?\n(?=\S)', text or ""):
        lines = section.splitlines()
        if not lines:
            continue
        heading = lines[0].strip().rstrip(":").strip()
        mac = None
        description = ""
        for i, line in enumerate(lines):
            m = _IPCONFIG_MAC.search(line)
            if m:
                mac = m.group(1).replace('-', ':').lower()
                if i > 0 and ":" in lines[i - 1]:
                    description = lines[i - 1].split(":", 1)[1].strip()
                break
        if mac is None:
            # A tunnel has no MAC; its Physical Address line is blank. Then the
            # description is the second labelled line, after the DNS suffix.
            labelled = [line.split(":", 1)[1].strip() for line in lines[1:] if ":" in line]
            if len(labelled) > 1:
                description = labelled[1]
        virtual = bool(mac and mac.startswith(_VIRTUAL_ADAPTER_MACS)) or bool(
            _VIRTUAL_ADAPTER_WORDS.search(f"{heading} {description}"))
        for address, prefix in parse_ipconfig_ipv4(section):
            found.append({"address": address, "prefix": prefix,
                          "adapter": heading or None, "virtual": virtual})
    return found


def sweep_network(ip, prefix):
    """The CIDR a sweep covers for `ip` on a `/prefix` network, and the real
    network when that had to be narrowed (else None)."""
    real = ipaddress.ip_interface(f"{ip}/{prefix}").network
    if prefix >= MAX_SWEEP_PREFIX:
        return str(real), None
    narrowed = ipaddress.ip_interface(f"{ip}/{MAX_SWEEP_PREFIX}").network
    return str(narrowed), str(real)


def caller_sweep_targets(subnets):
    """
    Check the subnets a caller asked to sweep: (targets, narrowed, rejected).

    `targets` are IPv4 network CIDRs, each narrowed by `sweep_network` exactly as
    a discovered adapter is; `narrowed` maps a narrowed CIDR to what was asked;
    `rejected` lists (value, reason) for every entry that cannot be swept.

    The list arrives over IPC and was swept as given. `IPy.IP(cidr)` expands
    its argument into a Python list of every address, so a /8 was sixteen
    million strings before the first probe and an IPv6 /64 never finished; a
    string where a list belonged was indexed character by character.
    """
    if not isinstance(subnets, list):
        return [], {}, [(subnets, "the subnet selection must be a list of IPv4 CIDRs")]
    targets, narrowed, rejected = [], {}, []
    for value in subnets:
        if not isinstance(value, str) or "/" not in value:
            rejected.append((value, "not an IPv4 CIDR such as 192.168.1.0/24"))
            continue
        address, _, _prefix = value.strip().partition("/")
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            rejected.append((value, "not an IPv4 CIDR such as 192.168.1.0/24"))
            continue
        if network.version != 4:
            rejected.append((value, "IPv6 ranges are not swept"))
            continue
        if network.prefixlen > 30:
            rejected.append((value, "a /31 or /32 has no host addresses to sweep"))
            continue
        # Narrowed around the address given, as an adapter's network is narrowed
        # around the adapter's own address.
        subnet, real = sweep_network(address, network.prefixlen)
        if real:
            narrowed[subnet] = real
        if subnet not in targets:
            targets.append(subnet)
    return targets, narrowed, rejected


def _mentions(text, *words):
    """
    Whether `text` names any of `words` as a word of its own, not inside
    another one: "boa" is not in "dashboard", "axis" not in "praxis", "ilo"
    not in "pilot". A word may carry a version number straight after it
    ("idrac9", "ilo4"), and one that ends in punctuation ("tl-") is a prefix.
    """
    for word in words:
        before = r"(?<![a-z0-9])" if word[0].isalnum() else ""
        after = r"\d*(?![a-z0-9])" if word[-1].isalnum() else ""
        if re.search(before + re.escape(word) + after, text):
            return True
    return False


def _os_from_text(text):
    """The OS family a service's own words name, or None. `text` is lowercase."""
    if _mentions(text, "docker", "container"):
        return "Docker Container"
    if _mentions(text, "kubernetes", "k8s"):
        return "Kubernetes Node"
    if _mentions(text, "esxi", "vmware esx"):
        return "Hypervisor (ESXi)"
    if _mentions(text, "proxmox", "pve"):
        return "Hypervisor (Proxmox)"
    # Firewall appliances
    if _mentions(text, "pfsense", "opnsense", "freebsd"):
        return "Firewall (pfSense/BSD)"
    if _mentions(text, "fortinet", "fortigate"):
        return "Firewall (FortiGate)"
    if _mentions(text, "mikrotik", "routeros"):
        return "Network Router (MikroTik)"
    # Microsoft before the router rules: IIS is never a router.
    if _mentions(text, "microsoft-iis") or (_mentions(text, "windows") and _mentions(text, "server")):
        return "Windows Server"
    # Router / Gateway — FIX A1: require router-like context, not just "gateway" keyword
    if _mentions(text, "openwrt", "boa", "lighttpd"):
        return "Network Router"
    if _mentions(text, "asus") and _mentions(text, "router", "firmware", "wrt"):
        return "Network Router"
    if _mentions(text, "tp-link") and _mentions(text, "router", "firmware", "tl-"):
        return "Network Router"
    if _mentions(text, "router") and not _mentions(text, "api", "payment"):
        return "Network Router"
    # Linux Distros
    if _mentions(text, "ubuntu", "debian", "centos", "alpine", "fedora", "arch linux",
                 "rocky", "almalinux"):
        return "Linux Server"
    if _mentions(text, "windows"):
        return "Windows"
    if _mentions(text, "nginx") and not _mentions(text, "kubernetes"):
        return "Linux Server (nginx)"
    if _mentions(text, "android"):
        return "Android Device"
    # IP Camera / NVR / DVR
    if _mentions(text, "camera", "nvr", "dvr", "hikvision", "dahua", "webcam", "axis", "amcrest"):
        return "IP Camera / NVR"
    if _mentions(text, "nas", "synology", "qnap", "freenas", "truenas"):
        return "Storage / NAS"
    if _mentions(text, "elasticsearch"):
        return "Linux Server (Elasticsearch)"
    if _mentions(text, "jupyter"):
        return "Linux Server (Jupyter)"
    if _mentions(text, "sonos"):
        return "Smart Speaker (Sonos)"
    if _mentions(text, "alexa", "amazon echo"):
        return "Smart Speaker (Alexa)"
    # IPMI / iLO / iDRAC
    if _mentions(text, "ilo", "idrac", "ipmi", "supermicro"):
        return "Server Management (IPMI/iLO)"
    return None


#: Ports a printer takes jobs on: raw (JetDirect), IPP and LPD.
_PRINTING_PORTS = frozenset({9100, 631, 515})
#: Ports only Windows normally listens on: RPC endpoint mapper, Remote Desktop,
#: WinRM. SMB (445) is not one of them, because Samba and macOS answer on it.
_WINDOWS_PORTS = frozenset({135, 3389, 5985, 5986})
#: Ports of a service that is there for what the device is, not for its maker:
#: Docker, Kubernetes, Proxmox, IPMI/iLO, RTSP.
_ROLE_PORTS = frozenset({2375, 2376, 6443, 10250, 8006, 623, 17988, 554})
#: Ports a router's own pages and DNS answer on.
_ROUTER_PORTS = frozenset({53, 80, 443, 8080, 8443})
#: Ports a phone does not listen on. One of a phone maker's devices that does
#: is something else it makes: a router, a television, a switch.
_NOT_A_PHONE_PORTS = _ROUTER_PORTS | {21, 22, 23, 139, 445}
#: Makers whose network card is a virtual machine's (`HYPERVISOR_OUIS` and `manufdb`).
_VIRTUAL_MAKERS = ("vmware", "virtualbox", "hyper-v", "qemu", "xensource", "parallels", "proxmox")
#: Makers of network storage and nothing else that is swept.
_NAS_MAKERS = ("synology", "qnap")


def _os_from_ports(ports, ttl_hint=None):
    """What a host's open TCP ports say it is, or None.

    445 says Windows unless the TTL is one no Windows sends: then it is Samba,
    on a NAS, a printer or a router. That was so only where the maker had a rule
    of its own, so a NAS that shares files was a "Windows Server (Web / IIS)"
    whatever its TTL (review of the v2.1.5 candidate).
    """
    smb_is_windows = 445 in ports and (
        ttl_hint not in ("Linux", "Router") or bool(_WINDOWS_PORTS & set(ports)))
    # Domain Controller (very specific combo)
    if 88 in ports and 389 in ports and 445 in ports:
        return "Windows Server (Domain Controller)"

    # Docker API
    if 2375 in ports or 2376 in ports:
        return "Docker Container"

    # Kubernetes API / Kubelet
    if 6443 in ports or 10250 in ports:
        return "Kubernetes Node"

    # Hypervisors
    if 902 in ports and 443 in ports:
        return "Hypervisor (ESXi)"
    if 8006 in ports:
        return "Hypervisor (Proxmox)"

    # IPMI / Out-of-band management
    if 623 in ports or 17988 in ports:
        return "Server Management (IPMI/iLO)"

    # FIX C1: RTSP check moved BEFORE web server check
    if 554 in ports:
        return "IP Camera / NVR"

    # Printers
    if _PRINTING_PORTS & set(ports) and not _WINDOWS_PORTS & set(ports):
        return "Network Printer"

    # Database Servers
    if 3306 in ports or 5432 in ports or 27017 in ports or 6379 in ports:
        if 22 in ports:
            return "Linux Server (Database)"
        return "Database Server"

    # Web Servers
    if (80 in ports or 443 in ports or 8080 in ports) and 22 in ports:
        return "Linux Server (Web)"

    if (80 in ports or 443 in ports) and smb_is_windows:
        return "Windows Server (Web / IIS)"

    # Smart TV / Chromecast / Media Player
    if 8008 in ports or 8009 in ports or 7000 in ports or 9080 in ports:
        return "Smart TV / Media Player"

    # Smart Speaker (Sonos)
    if 1400 in ports or 1443 in ports:
        return "Smart Speaker (Sonos)"

    # Windows Remote Management
    if 5985 in ports or 5986 in ports:
        return "Windows Server (WinRM)"
    # MSSQL
    if 1433 in ports:
        if smb_is_windows or 3389 in ports:
            return "Windows Server (MSSQL)"
        return "Database Server (MSSQL)"
    # Elasticsearch / Monitoring
    if 9200 in ports:
        return "Linux Server (Elasticsearch)"
    if 9090 in ports and 22 in ports:
        return "Linux Server (Monitoring)"
    # Jupyter Notebook
    if 8888 in ports:
        return "Linux Server (Jupyter)"
    # Memcached
    if 11211 in ports:
        return "Cache Server (Memcached)"

    # General Windows
    if smb_is_windows or 3389 in ports or 135 in ports:
        return "Windows"

    # General Linux
    if 22 in ports and 445 not in ports:
        return "Linux/Unix"

    # IoT fallback (few ports, only HTTP)
    if 80 in ports and len(ports) <= 2 and 445 not in ports:
        return "IoT Device / Router"

    # Apple Devices. 5000 is also a NAS's own page, beside the files it shares.
    if (5000 in ports and 445 not in ports) or 62078 in ports:
        return "Apple Device"
    return None


def _ports_outweigh_maker(ports, vendor, ttl_hint):
    """Whether the open ports say more about a host than who made its network card.

    The maker was asked first, so a Windows PC with 135, 445 and 3389 open was a
    "Network Printer" when HP made it, a "Network Router" when ASUS did and an
    "Android Device" when Samsung did.

    445 alone counts as Windows unless something says otherwise: a TTL no
    Windows sends (Samba on a NAS or a router), or a maker whose machines run
    its own system. That exception holds for the printing ports too, since macOS,
    Raspberry Pi OS and a NAS share a printer on 631; and a virtual machine is no
    printer (9100 is also where Prometheus reads a server).
    """
    ports = set(ports)
    name = (vendor or "").lower()
    own_system = _mentions(name, "apple", "raspberry pi", *_NAS_MAKERS)
    if ports & _ROLE_PORTS or {902, 443} <= ports:
        return True
    if ports & _PRINTING_PORTS and not own_system and not _mentions(name, *_VIRTUAL_MAKERS):
        return True
    if ttl_hint in ("Linux", "Router"):
        return False
    return bool(ports & _WINDOWS_PORTS) or (445 in ports and not own_system)


def _device_from_maker(vendor, ports, ttl_hint):
    """What a host probably is, from who made its network card, or None.

    `vendor` is `manufdb`'s full company name, so each rule asks for the words
    of the company meant, as whole words. "LG" stood inside "ALGOSYSTEM", "HTC"
    inside "BHTC" and "Amazon" inside "Amazonia", and "LG" alone is also LG
    Innotek and Ericsson-LG. HP has no rule: it makes more PCs than printers, and
    a printer is known by its printing ports.
    """
    name = (vendor or "").lower()
    ports = set(ports)
    if not name:
        return None
    if _mentions(name, "apple"):
        return "macOS / iOS Device"
    if _mentions(name, "samsung electronics", "samsung electro-mechanics", "samsung electro mechanics",
                 "xiaomi", "oppo mobile", "vivo mobile", "htc corporation", "huawei device",
                 "huawei technologies", "oneplus", "realme", "lg electronics (mobile"):
        # A TTL of 128 is a laptop of theirs: Android sends 64.
        return None if ports & _NOT_A_PHONE_PORTS or ttl_hint == "Windows" else "Android Device"
    if _mentions(name, "sony interactive", "sony computer entertainment", "nintendo"):
        return "Gaming Console"
    if _mentions(name, "lg electronics", "tcl king", "tcl technoly", "tcl new technology", "tcl moka", "roku"):
        return "Smart TV"
    if _mentions(name, "tp-link", "d-link", "netgear", "linksys"):
        # Their adapters are in PCs too.
        return None if ttl_hint == "Windows" and not ports & _ROUTER_PORTS else "Network Router"
    if _mentions(name, "asustek", "asus"):
        # ASUS makes more PCs than routers, so a router has to answer like one.
        return "Network Router" if ports & _ROUTER_PORTS else None
    if _mentions(name, "espressif", "tuya"):
        return "IoT Smart Device"
    if _mentions(name, "raspberry pi"):
        return "Linux (Raspberry Pi)"
    if _mentions(name, "cisco"):
        return "Cisco Network Device"
    if _mentions(name, *_VIRTUAL_MAKERS):
        return "Virtual Machine"
    if _mentions(name, *_NAS_MAKERS):
        return "Storage / NAS"
    if _mentions(name, "amazon technologies", "amazon.com"):
        return "Smart Speaker (Alexa)"
    if _mentions(name, "sonos"):
        return "Smart Speaker (Sonos)"
    if _mentions(name, "google"):
        # Google devices: Chromecast, Nest, Pixel
        return "Smart TV / Chromecast" if ports & {8008, 8009, 9000} else "Android Device"
    return None


def _in_overlay_range(ip):
    """
    Whether `ip` is in a range a VPN or WSL commonly takes: Tailscale's CGNAT
    100.64.0.0/10, or 172.31.x, where WSL and Docker often put their network.

    Only a clue, never the whole decision. Every 172.31.x and 100.64/10 address
    used to be dropped from a sweep on this alone, but 172.31.0.0/16 is AWS's
    default VPC range and part of the 172.16/12 many offices use, and some ISPs
    hand out CGNAT addresses on the LAN side: an auditor on such a network could
    not sweep it. The adapter is what says whether an address is this machine's
    own overlay, and this is used only beside it, or where it cannot be read.
    """
    first, second = (int(x) for x in ip.split(".")[:2])
    return (first == 100 and 64 <= second <= 127) or (first == 172 and second == 31)


def _route_address(cidr, own=()):
    """
    The address of this machine's that Windows sends traffic for `cidr` from,
    or None if it cannot be told.

    Connecting a UDP socket only looks the destination up in the routing table:
    nothing is sent. Asked of an address in the range that is not one of this
    machine's own, since those route to loopback.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        destination = next((str(h) for h in network.hosts() if str(h) not in own), None)
    except ValueError:
        return None
    if destination is None:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((destination, 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _one_sweep_path(subnet, members, own):
    """
    For adapters that share the sweep range `subnet`, the one a sweep goes
    through and what to say of the others: (adapter entry, real network, also_on).

    `members` is [(adapter entry, real network or None)], in ipconfig order;
    `own` is every address of this machine's;
    `also_on` lists every other adapter as {"adapter", "address", "ssid",
    "virtual", "other_network"}.

    The second adapter on a range used to vanish from the list. Windows sends
    every probe to that range out of one adapter, the one its routes prefer, so
    one sweep is all there can be. When both reach the same network (Ethernet
    and Wi-Fi to one office), that is right, and the row names both. When they
    are two networks that happen to use the same range (two home routers on
    192.168.1.0/24, a second radio joined to another network by CONNECT &
    AUDIT), only the one Windows routes to is swept, and `other_network` says
    so. Binding each probe to an adapter would mean rebuilding the sweep for a
    case one disconnect solves.

    Two networks are told apart only on evidence: a different gateway on each
    adapter's default route, different SSIDs, or one adapter virtual and the
    other not. Without any, `other_network` is False, which claims nothing
    beyond "swept once, through this adapter". The same gateway address is not
    taken as proof of one network either way: two consumer routers are both
    192.168.1.1, so it is only a difference that counts.
    """
    from . import net_context
    address = _route_address(subnet, own)
    # Without a route read, the first adapter listed: what the row showed before.
    chosen = next((m for m in members if m[0]["address"] == address), members[0])
    try:
        gateway_of = {local: gw for gw, local in net_context.default_routes()}
    except Exception:
        gateway_of = {}
    try:
        ssid_of = {a["local_ip"]: a["ssid"] for a in net_context.wireless_adapters()
                   if a.get("connected") and a.get("local_ip")}
    except Exception:
        ssid_of = {}

    def differ(x, y):
        return x is not None and y is not None and x != y

    via = chosen[0]
    also_on = []
    for a, _real in members:
        # A second address on the same adapter is not another way in.
        if a is via or (a["adapter"] is not None and a["adapter"] == via["adapter"]):
            continue
        also_on.append({
            "adapter": a["adapter"],
            "address": a["address"],
            "ssid": ssid_of.get(a["address"]),
            "virtual": a["virtual"],
            "other_network": bool(
                differ(gateway_of.get(a["address"]), gateway_of.get(via["address"]))
                or differ(ssid_of.get(a["address"]), ssid_of.get(via["address"]))
                or bool(a["virtual"]) != bool(via["virtual"])),
        })
    return via, chosen[1], also_on



def _holds_any(cidr, addresses):
    """Whether any of `addresses` lies in `cidr`. False for a malformed range."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return any(a in net for a in addresses)

class HostIdentityMixin:

    def get_local_ip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # Doesn't have to be reachable
            s.connect(('10.255.255.255', 1))
            IP = s.getsockname()[0]
        except Exception:
            IP = '127.0.0.1'
        finally:
            s.close()
        return IP

    def get_subnet(self):
        local_ip = self.get_local_ip()
        if local_ip == '127.0.0.1':
            return None
        
        # Assume /24 subnet for local networks
        ip_parts = local_ip.split('.')
        return f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"

    def _default_route_subnet(self, networks=None):
        """The sweep CIDR carrying this machine's default route, if it has one.

        Used to decide which subnet a sweep treats as primary. Never fatal:
        returns None and the caller falls back to interface order. `networks`
        is the (address, prefix) list already read from ipconfig, so the route's
        address gets its adapter's real mask; without a match it is a /24.
        """
        try:
            from . import net_context
            local_ip = net_context.default_route().get("local_ip")
        except Exception:
            return None
        if not local_ip or local_ip.count(".") != 3:
            return None
        for ip, prefix in networks or []:
            if ip == local_ip:
                return sweep_network(ip, prefix)[0]
        a, b, c, _d = local_ip.split(".")
        return f"{a}.{b}.{c}.0/24"

    def _ipconfig_networks(self):
        """(address, prefix) for each local IPv4 address. [] when unreadable."""
        return [(a["address"], a["prefix"]) for a in self._ipconfig_adapters()]

    def _ipconfig_adapters(self):
        """
        Each local IPv4 address with its adapter, from plain `ipconfig`:
        [{"address", "prefix", "adapter", "virtual"}]. [] when unreadable.

        Plain `ipconfig` prints no MAC and no description, so `virtual` rests on
        the adapter's heading ("vEthernet (WSL)", "Tailscale", "VMware Network
        Adapter VMnet8"). Off Windows nothing names the adapter, and `virtual`
        is None: not known.
        """
        if platform.system().lower() == "windows":
            result = subprocess.run([system_tool("ipconfig")], capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=5,
                                    creationflags=0x08000000)
            return parse_ipconfig_adapters(result.stdout)
        result = subprocess.run(["hostname", "-I"], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=5)
        return [{"address": ip, "prefix": 24, "adapter": None, "virtual": None}
                for ip in result.stdout.strip().split() if ip.count(".") == 3]

    def get_all_subnets(self):
        """Discover all active network interfaces and return their subnets.

        Also records which were narrowed, for the sweep about to run; see
        `discover_subnets` for a read with no side effect.
        """
        subnets, narrowed = self.discover_subnets()
        self.narrowed_subnets = narrowed
        return subnets

    def _note_adapter_narrowing(self, cidrs, scan_id=None):
        """
        Record, for a caller's subnets, any that is an adapter's network narrowed.

        The page offers `sweep_targets`, where a /16 adapter is already cut to its
        /22, and sends that /22 back. Swept as given, nothing recorded that it was
        part of something wider, so the scope said nothing of the rest of the /16.
        Only a /22 can be such a part, so nothing else costs an ipconfig read.

        `scan_id` is the run asking. The ipconfig read takes up to 5 s, and the
        operator can halt this run and start the next one meanwhile; this used to
        copy the mapping, read, then write the copy back, which gave the new run
        this one's "rest of X was not swept" note or wrote over the new run's own.
        So it takes this run's mapping before the read and adds to that one in
        place: `start` hands each run a new mapping only after making it the
        latest run, so a mapping taken while this run is still the latest is its
        own, and a later run's is never touched.
        """
        narrowed = getattr(self, "narrowed_subnets", None)
        if narrowed is None:
            narrowed = self.narrowed_subnets = {}
        if scan_id is not None and getattr(self, "_last_scan_id", None) != scan_id:
            return
        wanted = [c for c in cidrs if c not in narrowed
                  and str(c).endswith(f"/{MAX_SWEEP_PREFIX}")]
        if not wanted:
            return
        try:
            networks = self._ipconfig_networks()
        except Exception:
            return
        for ip, prefix in networks:
            subnet, real = sweep_network(ip, prefix)
            if real and subnet in wanted:
                narrowed[subnet] = real

    def discover_subnets(self):
        """`(subnets, narrowed)`: every active interface's sweep CIDR, and which were narrowed.

        Each is the adapter's own network as its mask states, narrowed to
        MAX_SWEEP_PREFIX when wider; `narrowed` maps a narrowed CIDR to the
        network it was taken from, so the scope event can say so.
        It was always a /24, which on a /23 left half the network out of scope
        and on a /25 swept the neighbouring segment.

        Ordered so the subnet carrying the default route comes first, because
        the caller sweeps `subnets[0]` as primary and hands the rest to
        background threads.

        Interface order put a VMware virtual adapter first on the development
        machine: the full sweep — UDP ping, advanced intel, the lot — went to an
        empty 192.168.198.0/24 while the network the operator was actually on
        was scanned as an afterthought. The result read as "swept the subnet, 0
        hosts", which is true of the wrong subnet.

        Reads only. A caller outside a sweep (the segmentation check) used
        `get_all_subnets`, which reset `narrowed_subnets` under a running sweep
        and dropped the "rest of X was not swept" caveat from its later events.

        An address in an overlay range is left out only when its adapter is
        virtual, or cannot be named: WSL on 172.31.x is this machine's own, an
        office or AWS network on 172.31.x is the one being audited.
        """
        subnets = []
        narrowed = {}
        try:
            adapters = self._ipconfig_adapters()
        except Exception:
            adapters = []
        networks = [(a["address"], a["prefix"]) for a in adapters]
        for a in adapters:
            ip, prefix = a["address"], a["prefix"]
            if ip.startswith('127.') or ip.startswith('169.254.'):
                continue
            if a["virtual"] is not False and _in_overlay_range(ip):
                continue
            subnet, real = sweep_network(ip, prefix)
            if real:
                narrowed[subnet] = real
            if subnet not in subnets:
                subnets.append(subnet)

        # Nothing read is a fallback case as much as an exception is. Only the
        # exception used to reach here, so an ipconfig that ran fine in another
        # language returned [] and the sweep stopped at "No local subnet detected".
        if not subnets:
            fallback = self.get_subnet()
            if fallback:
                subnets.append(fallback)

        # Promote the routed subnet. Virtual adapters (VMware, Hyper-V, VPN
        # taps) answer ipconfig just as readily as the real NIC and often come
        # first, so interface order is not a statement about which network
        # matters.
        primary = self._default_route_subnet(networks)
        if primary:
            if primary in subnets:
                subnets.remove(primary)
            subnets.insert(0, primary)
        return subnets, narrowed

    def sweep_targets(self):
        """
        The subnets this machine could sweep, for the operator to choose from.

        A list of {"cidr", "address", "adapter", "virtual", "primary",
        "narrowed_from", "has_gateway", "also_on"}, the default route's subnet
        first. Reads only.

        A sweep used to cover every adapter's subnet without asking, so the
        VMware and Hyper-V networks on the auditor's own laptop were swept, and
        their hosts reported, beside the network being audited. The page now
        asks for this list and sweeps what the operator ticks.

        Every virtual adapter is offered, marked, for the page to leave
        unticked, whatever its range: WSL on 172.31.x is offered as the WSL
        network on 172.28.x always was, and a real adapter on 172.31.x or
        100.64/10 is an ordinary network. Off Windows the adapter cannot be
        named, and the range is the only clue to an overlay.

        Two adapters on one range are one row: `address` and `adapter` are the
        one Windows sends the sweep through, and `also_on` names the others
        (`_one_sweep_path`).
        """
        adapters = []
        if platform.system().lower() == "windows":
            result = subprocess.run([system_tool("ipconfig"), "/all"], capture_output=True,
                                    text=True, encoding="utf-8", errors="replace", timeout=10,
                                    creationflags=0x08000000)
            adapters = parse_ipconfig_adapters(result.stdout)
        else:
            adapters = [{**a, "virtual": _in_overlay_range(a["address"])}
                        for a in self._ipconfig_adapters()]

        primary = self._default_route_subnet([(a["address"], a["prefix"]) for a in adapters])
        # Which networks have a gateway, from the routing table's active default
        # routes. The page ticks every real one that does: on a machine with
        # Wi-Fi and Ethernet both up, both are networks it is on.
        try:
            from . import net_context
            gateways = [ipaddress.ip_address(g) for g in net_context.default_gateways()]
        except Exception:
            gateways = []
        ranges = {}
        for a in adapters:
            ip = a["address"]
            if ip.startswith('127.') or ip.startswith('169.254.') or a["prefix"] > 30:
                continue
            subnet, real = sweep_network(ip, a["prefix"])
            ranges.setdefault(subnet, []).append((a, real))
        own = {a["address"] for a in adapters}
        targets = []
        for subnet, members in ranges.items():
            a, real = members[0]
            also_on = []
            if len(members) > 1:
                a, real, also_on = _one_sweep_path(subnet, members, own)
            targets.append({
                "cidr": subnet,
                "address": a["address"],
                "adapter": a["adapter"],
                "virtual": a["virtual"],
                "primary": subnet == primary,
                "narrowed_from": real,
                "has_gateway": _holds_any(real or subnet, gateways),
                "also_on": also_on,
            })
        targets.sort(key=lambda t: not t["primary"])
        return targets

    def probe_ttl(self, ip):
        """Probe TTL via a single ICMP ping to guess OS."""
        ttl = None

        # Use ping to reliably read TTL
        try:
            kwargs = {}
            if platform.system().lower() == "windows":
                kwargs["creationflags"] = 0x08000000
                ping_cmd = [system_tool("ping"), "-n", "1", "-w", "300", ip]
            else:
                ping_cmd = ["ping", "-c", "1", "-W", "1", ip]
            
            result = subprocess.run(ping_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=2, **kwargs)
            ttl_match = re.search(r'TTL[=:]\s*(\d+)', result.stdout, re.IGNORECASE)
            if ttl_match:
                ttl = int(ttl_match.group(1))
        except Exception:
            pass
        return ttl

    def ttl_to_os_hint(self, ttl):
        """Convert TTL value to an OS family hint."""
        if ttl is None:
            return None
        if ttl <= 64:
            return "Linux"
        elif ttl <= 128:
            return "Windows"
        elif ttl <= 255:
            return "Router"
        return None

    def _get_all_local_ips(self):
        """Get all IPs assigned to local network interfaces."""
        local_ips = set()
        try:
            for ip, _prefix in self._ipconfig_networks():
                local_ips.add(ip)
        except Exception:
            pass
        local_ips.add(self.get_local_ip())
        return local_ips

    
    def _get_local_mac_for_ip(self, ip):
        """Get the MAC of a local interface by matching its IP via ipconfig/ifconfig."""
        try:
            if platform.system().lower() == "windows":
                kwargs = {"creationflags": 0x08000000}
                result = subprocess.run([system_tool("ipconfig"), "/all"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, **kwargs)
                return local_mac_from_ipconfig_all(result.stdout, ip)
            else:
                import uuid
                mac_int = uuid.getnode()
                return ':'.join(['{:02x}'.format((mac_int >> elements) & 0xff) for elements in range(0, 2*6, 2)][::-1])
        except Exception:
            pass
        return None

    def _lookup_vendor(self, mac):
        """The maker of a host's network card, or None when nobody is named.

        Read from the table the Wi-Fi survey uses (`scanner.oui`). This side had
        78 prefixes of its own, typed by hand: most hosts had no maker, and 13
        of the 78 named a company the IEEE list does not. A locally administered address was also
        looked up with that bit cleared, which gave a phone's random address a
        real company's name; it is reported as randomised now.
        """
        hypervisor = HYPERVISOR_OUIS.get(mac[:8].lower())
        if hypervisor:
            return hypervisor
        try:
            vendor = oui.lookup_vendor(mac)
        except Exception:
            return None     # the MAC was read; only its maker was not
        return None if vendor == "Unknown" else vendor

    def get_mac_and_vendor(self, ip):
        try:
            # Check if the IP belongs to this machine (any local NIC)
            if not hasattr(self, '_local_ips_cache'):
                self._local_ips_cache = self._get_all_local_ips()
            
            if ip in self._local_ips_cache:
                mac = self._get_local_mac_for_ip(ip)
                if mac:
                    vendor = self._lookup_vendor(mac)
                    return mac, vendor

            # Lookup from global ARP cache
            if hasattr(self, 'arp_cache') and ip in self.arp_cache:
                mac = self.arp_cache[ip]
                vendor = self._lookup_vendor(mac)
                return mac, vendor
            
            # Last resort: try direct ARP lookup for this single IP (Windows)
            if platform.system().lower() == "windows":
                kwargs = {"creationflags": 0x08000000}
                result = subprocess.run([system_tool("arp"), "-a", ip], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=2, **kwargs)
                for line in result.stdout.split('\n'):
                    parts = line.split()
                    if len(parts) >= 2:
                        mac_candidate = parts[1]
                        if re.match(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", mac_candidate):
                            mac = mac_candidate.replace('-', ':').lower()
                            vendor = self._lookup_vendor(mac)
                            return mac, vendor
        except Exception:
            pass
        return None, None

    def determine_os(self, open_ports, vendor=None, ttl_hint=None, hostname=None):
        ports = [p["port"] for p in open_ports]
        banners = " ".join([p.get("banner", "") for p in open_ports if "banner" in p]).lower()
        # Include server headers and service versions in analysis
        server_headers = " ".join([p.get("server_header", "") for p in open_ports]).lower()
        svc_versions = " ".join([f'{p.get("service_name", "")} {p.get("service_version", "")}' for p in open_ports]).lower()
        combined_intel = banners + " " + server_headers + " " + svc_versions
        hostname_lower = (hostname or "").lower()

        # ──────────────────────────────────────────────
        # 0. Banner / Header / Version Based (Highest Accuracy)
        # ──────────────────────────────────────────────
        # The Server header and parsed versions first: they are the service
        # describing itself. For HTTP the banner is the page's <title>, which
        # is whatever the page author wrote, so a "Dashboard" titled page on IIS
        # was a router (by "boa") before the IIS header was ever looked at.
        guess = _os_from_text(server_headers + " " + svc_versions)
        if guess:
            return guess
        guess = _os_from_text(combined_intel)
        if guess:
            return guess

        # ──────────────────────────────────────────────
        # 1. Hostname-based OS hint (FIX D2)
        # ──────────────────────────────────────────────
        if hostname_lower:
            if hostname_lower.startswith("desktop-") or hostname_lower.startswith("win-") or hostname_lower.startswith("pc-"):
                return "Windows"
            if "macbook" in hostname_lower or "imac" in hostname_lower or "mac-" in hostname_lower:
                return "macOS / iOS Device"
            if "iphone" in hostname_lower or "ipad" in hostname_lower:
                return "macOS / iOS Device"
            if "-nas" in hostname_lower or "synology" in hostname_lower or "diskstation" in hostname_lower:
                return "Storage / NAS"

        # ──────────────────────────────────────────────
        # 2. Ports, then the maker, then the ports that say less
        # ──────────────────────────────────────────────
        from_ports = _os_from_ports(ports, ttl_hint)
        if from_ports and _ports_outweigh_maker(ports, vendor, ttl_hint):
            return from_ports
        guess = _device_from_maker(vendor, ports, ttl_hint) or from_ports
        if guess:
            return guess
        # A random address says "a phone or tablet" only when no port says more:
        # virtual machines and a router's extra interfaces use one too, and no
        # phone shares files on 445.
        if vendor == oui.RANDOMIZED and ttl_hint in (None, "Linux") and 445 not in ports:
            return "Mobile Phone (Random MAC)"

        # ──────────────────────────────────────────────
        # 3. TTL-based fallback (last resort)
        # ──────────────────────────────────────────────
        if ttl_hint:
            if ttl_hint == "Linux":
                return "Linux/Unix"
            elif ttl_hint == "Windows":
                return "Windows"
            elif ttl_hint == "Router":
                return "Network Router"

        return "Unknown"
