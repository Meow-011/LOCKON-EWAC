"""LOCKON EWAC — OUI (Organizationally Unique Identifier) Vendor Lookup

Uses Scapy's built-in manufdb which contains a comprehensive offline
database of IEEE OUI assignments. The Wi-Fi survey and the LAN sweep both read
it here, so one device has one maker in both.
"""

from scapy.all import conf

#: What a locally administered address is reported as.
RANDOMIZED = "Randomized (Local)"


def lookup_vendor(bssid: str) -> str:
    """Look up the manufacturer from a BSSID/MAC address.
    
    Args:
        bssid: MAC address in format "AA:BB:CC:DD:EE:FF"
    
    Returns:
        Vendor name string, or "Unknown" if not found.
    """
    if not bssid or len(bssid) < 8:
        return "Unknown"

    # A locally administered address (second digit 2, 6, A or E) was chosen by
    # software, so its first octets are nobody's. Asked before the table, which
    # lists about 200 prefixes in that space: a phone's random address that
    # happened to start with one was given that company's name.
    if bssid[1].upper() in ('2', '6', 'A', 'E'):
        return RANDOMIZED

    # Scapy's manufdb returns the MAC string itself if not found
    vendor = conf.manufdb._get_manuf(bssid)
    
    if vendor == bssid or not vendor:
        return "Unknown"
        
    return vendor
