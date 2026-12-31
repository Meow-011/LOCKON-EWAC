"""LOCKON EWAC — per-BSSID security from the Windows WLAN API.

Why this exists.

The detail PyWiFi does not provide -- WPA3 rather than WPA2, Personal or
Enterprise, the cipher, BSS Load -- came only from parsing `netsh wlan show
networks mode=bssid`. That output is localized: on a Windows whose display
language is not English the labels differ ("Authentication" is not what a Thai
Windows prints), the parse finds nothing, and every access point falls back to
PyWiFi's own answer. That answer calls a WPA3-Personal network "WPA2" and has
no Personal/Enterprise or cipher at all -- and nothing said so.

This reads the same scan cache through `wlanapi.dll` instead. The security
comes from the access point's own beacon: the RSN element (or the older WPA
vendor element) names the key-management and cipher suites as numbers, so
nothing here depends on the language of the machine. It is also per BSSID,
where netsh is per SSID -- two access points sharing a name with different
security (the shape an evil twin takes) are no longer reported as one.

Nothing here transmits. `WlanGetNetworkBssList` returns what the OS already
heard. The row shape matches `netsh_wlan.scan_networks()`, which remains the
fallback, and the vocabulary matches netsh's English strings so stored values
mean the same thing whichever source wrote them.
"""
import ctypes
import logging
import struct
import sys
import threading
import time
from ctypes import wintypes

from rf import freq_to_channel
from scanner.netsh_wlan import normalize_bssid, security_family, _VULNERABLE

# ── Information elements ────────────────────────────────────────────────────

IE_SSID = 0
IE_BSS_LOAD = 11
IE_RSN = 48
IE_VENDOR = 221

#: 00-0F-AC key-management suites (IEEE 802.11-2020 Table 9-151).
_RSN_AKM_ENTERPRISE = {1, 3, 5, 11, 12, 13, 14, 15, 16, 17, 22, 23}
#: 802.1X with SHA-1 (1) and its fast-transition form (3): what WPA2-Enterprise
#: uses.
_RSN_AKM_ENTERPRISE_SHA1 = {1, 3}
#: 802.1X with SHA-256 (5) or SHA-384 (23, and 22 with fast transition). With
#: none of the SHA-1 forms beside them *and* management frame protection
#: required, WPA3-Enterprise. The suite alone does not say so: a WPA2-Enterprise
#: network can offer 802.1X with SHA-256 and leave protection optional or off.
_RSN_AKM_ENTERPRISE_SHA2 = {5, 22, 23}
#: A pre-shared key: 2, 4 with fast transition, 6 with SHA-256, and the SHA-384
#: forms 20 and 19 (with fast transition).
_RSN_AKM_PSK = {2, 4, 6, 19, 20}
_RSN_AKM_SAE = {8, 9, 24, 25}
_RSN_AKM_OWE = {18}
_RSN_AKM_SUITE_B_192 = {12, 13}

#: 00-0F-AC cipher suites, named as netsh names them.
_CIPHERS = {1: "WEP", 2: "TKIP", 4: "CCMP", 5: "WEP", 8: "GCMP", 9: "GCMP-256", 10: "CCMP-256"}

#: DOT11_PHY_TYPE, named as netsh's "Radio type".
_PHY = {4: "802.11a", 5: "802.11b", 6: "802.11g", 7: "802.11n", 8: "802.11ac",
        9: "802.11ad", 10: "802.11ax", 11: "802.11be"}

_CAP_PRIVACY = 0x0010

#: RSN Capabilities, bit 6: management frame protection (802.11w) required.
_RSN_CAP_MFPR = 0x0040

#: Elements of 802.11n and later: HT Capabilities and Operation, VHT
#: Capabilities and Operation, and under element 255 the HE and EHT ones by
#: their extension ID. The standard does not allow WEP with any of them.
_IE_EXTENSION = 255
_HIGH_THROUGHPUT_IDS = {45, 61, 191, 192}
_HIGH_THROUGHPUT_EXT_IDS = {35, 36, 106, 108}

#: WAPI, China's own Wi-Fi security. Its element number was also given to BSS AC
#: Access Delay, so it is told by its suites' OUI, after version and count.
_IE_WAPI = 68
_WAPI_OUI = b"\x00\x14\x72"

#: FILETIME of 1970-01-01, in 100 ns ticks since 1601.
_FILETIME_UNIX_EPOCH = 116444736000000000


def filetime_to_unix(ft: int):
    """Seconds since 1970 for a FILETIME, or None for an unset one."""
    if not ft or ft <= _FILETIME_UNIX_EPOCH:
        return None
    return (ft - _FILETIME_UNIX_EPOCH) / 1e7


def ssid_name(octets):
    """`(name, utf8)`: the name a network's SSID octets are listed under.

    An SSID is up to 32 octets with no declared encoding. Nearly every name is
    UTF-8. One that is not -- a router set up in TIS-620, GBK or another older
    code page -- was decoded with `errors="replace"`, which turns every octet
    run UTF-8 cannot read into U+FFFD. Two Thai names of eight TIS-620 octets
    each came out as the same string, mostly replacement characters: two
    networks under one name, which the rogue-AP scorer then compared as each
    other's twins.

    Octets that are valid UTF-8 are decoded as UTF-8. Any others are decoded one
    character per octet (Latin-1), as PyWiFi already hands them over, so
    different octets are always different names, and every path that reads a
    network (`row_from_bss`, `wifi.pywifi_ssid`, `current_connections`) names
    it alike. `utf8` is False for those: their characters stand for octets,
    not for what a device displays, and the rogue-AP scorer compares such a
    name only with the same octets. (A Latin-1 "Café", octet E9, is the same
    string as a UTF-8 one, octets C3 A9; the flag tells them apart.)

    A hidden network's name is sent as NULs, so the name ends at the first NUL.
    Whitespace at either end is trimmed, as it always was; for a name that is
    not UTF-8, ASCII whitespace only, because octets 0x85 and 0xA0, which
    Unicode counts as spaces, are letters or halves of letters in those code
    pages.
    """
    raw = bytes(octets or b"").split(b"\x00", 1)[0]
    try:
        return raw.decode("utf-8").strip(), True
    except UnicodeDecodeError:
        return raw.strip().decode("latin-1"), False


def ssid_hex(octets):
    """The octets of a name `ssid_name` lists one character per octet, as
    upper-case hex; None for a UTF-8 name.

    Published with the access point (`ssid_hex`, not underscored, so the survey
    sends it), because the listed name is not the network's name: joining
    "TIS-620 octets B7 B4 CA CD BA" by its listed string wrote a profile for
    the UTF-8 of five Latin-1 letters, a network nothing broadcasts, and the
    join then timed out as if the passphrase were wrong (`wlan_join`). Up to
    the first NUL, as the name is, and not trimmed: these are the octets on the
    air.
    """
    raw = bytes(octets or b"").split(b"\x00", 1)[0]
    try:
        raw.decode("utf-8")
        return None
    except UnicodeDecodeError:
        return raw.hex().upper()


_WPA_OUI = b"\x00\x50\xf2"
_RSN_OUI = b"\x00\x0f\xac"
#: The Wi-Fi Alliance's OUI, and the types of its elements read here.
_WFA_OUI = b"\x50\x6f\x9a"
_OSEN_PREFIX = _WFA_OUI + b"\x12"
#: RSN Override and RSN Override 2 (WPA3 compatibility mode): an RSN element's
#: body, from its version on, after the type.
_RSN_OVERRIDE_PREFIXES = {_WFA_OUI + b"\x29", _WFA_OUI + b"\x2a"}


def iter_ies(blob: bytes):
    """(id, body) for each information element; stops at the first truncated one."""
    i = 0
    while i + 2 <= len(blob):
        eid, length = blob[i], blob[i + 1]
        body = blob[i + 2:i + 2 + length]
        if len(body) < length:
            return
        yield eid, body
        i += 2 + length


def _suites(body: bytes, offset: int):
    """A suite list (count, then 4-byte suites) at `offset`: ([(oui, type)], next_offset)."""
    if offset + 2 > len(body):
        return [], offset
    (count,) = struct.unpack_from("<H", body, offset)
    offset += 2
    out = []
    for _ in range(count):
        if offset + 4 > len(body):
            break
        out.append((body[offset:offset + 3], body[offset + 3]))
        offset += 4
    return out, offset


def _parse_security_ie(body: bytes, start: int, oui: bytes):
    """(akm_types, pairwise_cipher_types, capabilities) from an RSN body, or a WPA body past its header.

    `capabilities` is 0 where the body ends before them, which is what the
    standard says to assume: no management frame protection.
    """
    offset = start + 2   # version
    offset += 4          # group cipher
    pairwise, offset = _suites(body, offset)
    akms, offset = _suites(body, offset)
    (caps,) = struct.unpack_from("<H", body, offset) if offset + 2 <= len(body) else (0,)
    return ({t for o, t in akms if o == oui}, [t for o, t in pairwise if o == oui], caps)


def _cut_short(blob: bytes) -> bool:
    """Whether a set of elements ends in the middle of one, or holds none.

    Zeros at the end are padding, not a cut element. A set cut exactly between
    two elements looks like a whole one and cannot be told from it.
    """
    i = 0
    while i + 2 <= len(blob):
        i += 2 + blob[i + 1]
    return not blob or i > len(blob) or any(blob[i:])


def _other_security(eid: int, body: bytes) -> bool:
    """Whether an element announces a security this module has no label for: WAPI,
    OSEN (the Wi-Fi Alliance's online sign-up network), or an RSN Override
    element, which stands beside an RSN element and means nothing without it."""
    if eid == _IE_WAPI:
        return body[4:7] == _WAPI_OUI
    return eid == IE_VENDOR and (body[:4] == _OSEN_PREFIX or body[:4] in _RSN_OVERRIDE_PREFIXES)


def _high_throughput(eid: int, body: bytes) -> bool:
    """Whether an element is one only 802.11n or later carries."""
    if eid == _IE_EXTENSION:
        return body[:1] != b"" and body[0] in _HIGH_THROUGHPUT_EXT_IDS
    return eid in _HIGH_THROUGHPUT_IDS


def security_from_ies(blob: bytes, capability: int):
    """(auth_type, cipher) as netsh would print them, from a beacon's elements.

    Returns (None, None) when the elements say something this does not
    recognise, or were not read whole, so the caller keeps whatever it already
    had rather than storing a guess.
    """
    rsn = wpa = None
    overrides = []
    other = high_throughput = False
    for eid, body in iter_ies(blob):
        if eid == IE_RSN and rsn is None:
            rsn = body
        elif eid == IE_VENDOR and body[:4] == _WPA_OUI + b"\x01" and wpa is None:
            wpa = body
        else:
            other = other or _other_security(eid, body)
            high_throughput = high_throughput or _high_throughput(eid, body)
            if eid == IE_VENDOR and body[:4] in _RSN_OVERRIDE_PREFIXES:
                overrides.append(body[4:])

    if rsn is not None:
        akms, pairwise, caps = _parse_security_ie(rsn, 0, _RSN_OUI)
        if akms & _RSN_AKM_PSK:
            # WPA3 compatibility mode: the RSN element says WPA2-PSK, for every
            # client, and an RSN Override element, an RSN element in a vendor
            # one, offers SAE to those that read it. Both are accepted, as in
            # transition mode, where one element lists the two.
            for override in overrides:
                more_akms, more_pairwise, _ = _parse_security_ie(override, 0, _RSN_OUI)
                if more_akms & _RSN_AKM_SAE:
                    akms |= more_akms & _RSN_AKM_SAE
                    pairwise = pairwise + more_pairwise
        legacy = None
        if wpa is not None:
            # Both elements: WPA/WPA2 mixed mode. It still lets a WPA1 client
            # join, usually with TKIP, and calling it "WPA2-Personal" -- as
            # this did -- hid that from the report. The WPA element's ciphers
            # are part of what the network accepts, so they go in the label.
            legacy_akms, legacy_pairwise, _ = _parse_security_ie(wpa, 4, _WPA_OUI)
            pairwise = list(pairwise) + list(legacy_pairwise)
            legacy = ("Enterprise" if 1 in legacy_akms else "Personal" if 2 in legacy_akms else None)
        cipher = _cipher_label(pairwise)
        if akms & _RSN_AKM_SUITE_B_192:
            return "WPA3-Enterprise 192-bit", cipher
        if akms & _RSN_AKM_SAE:
            # SAE beside PSK is transition mode: a WPA2 client is still accepted.
            if akms & _RSN_AKM_PSK:
                # And a WPA1 one, where the WPA element is there too. The label
                # begins as WPA/WPA2's does, which is how the rules know it.
                if legacy == "Personal":
                    return "WPA/WPA2/WPA3-Personal (transition)", cipher
                return "WPA3-Personal (WPA2 transition)", cipher
            return "WPA3-Personal", cipher
        if akms & _RSN_AKM_OWE:
            return "OWE", cipher
        if akms & _RSN_AKM_ENTERPRISE:
            if legacy == "Enterprise":
                return "WPA/WPA2-Enterprise", cipher
            if (akms & _RSN_AKM_ENTERPRISE_SHA2 and not akms & _RSN_AKM_ENTERPRISE_SHA1
                    and caps & _RSN_CAP_MFPR):
                return "WPA3-Enterprise", cipher
            return "WPA2-Enterprise", cipher
        if akms & _RSN_AKM_PSK:
            if legacy == "Personal":
                return "WPA/WPA2-Personal", cipher
            return "WPA2-Personal", cipher
        return None, None

    if wpa is not None:
        akms, pairwise, _ = _parse_security_ie(wpa, 4, _WPA_OUI)
        cipher = _cipher_label(pairwise)
        if 1 in akms:
            return "WPA-Enterprise", cipher
        if 2 in akms:
            return "WPA-Personal", cipher
        return None, None

    # No security element. That says WEP or open only of a beacon read whole:
    # a driver that returned no elements, or cut them short, may have left out
    # the RSN one, and a WPA2 network came out as "WEP, CRITICAL" that way. Nor
    # does it when the beacon announces a security of another kind.
    if other or _cut_short(blob):
        return None, None
    # WEP if the privacy bit is set, open otherwise. Windows prints WEP as
    # "Open" + "WEP", and security_family reads it so. An 802.11n or later
    # network may not use WEP, so with those elements the privacy bit means a
    # security this does not know (a bridge's own, for one).
    if capability & _CAP_PRIVACY:
        if high_throughput:
            return None, None
        return "Open", "WEP"
    return "Open", "None"


def _cipher_label(types):
    """netsh's name for the pairwise cipher; both, strongest first, when mixed."""
    names = []
    for t in types:
        name = _CIPHERS.get(t)
        if name and name not in names:
            names.append(name)
    if not names:
        return None
    order = ["GCMP-256", "CCMP-256", "GCMP", "CCMP", "TKIP", "WEP"]
    names.sort(key=lambda n: order.index(n) if n in order else len(order))
    return "+".join(names)


#: The Wi-Fi Simple Configuration element: vendor-specific, OUI 00-50-F2, type 4.
_WPS_PREFIX = _WPA_OUI + b"\x04"

# WPS attribute IDs inside that element.
WPS_ATTR_STATE = 0x1044
WPS_ATTR_LOCKED = 0x1057
WPS_ATTR_VERSION = 0x104A
WPS_ATTR_CONFIG_METHODS = 0x1008
WPS_ATTR_DEVICE_NAME = 0x1011
WPS_ATTR_VENDOR_EXTENSION = 0x1049
#: The Wi-Fi Alliance's vendor ID inside 0x1049.
WFA_VENDOR_ID = b'\x00\x37\x2a'
# WPS 2.0 freezes 0x104A at 0x10 for backward compatibility and states the real
# version in the WFA extension's Version2 sub-element. Reading 0x104A alone
# reported every modern access point as WPS "1.0".


def _parse_wps_ie(ie_data: bytes) -> dict:
    """Parse WPS Information Element attributes from raw bytes."""
    result = {
        "wps_enabled": True,
        "wps_locked": False,
        "wps_version": None,
        "wps_config_methods": None,
        "wps_device_name": None,
    }
    
    version2 = None
    offset = 0
    while offset + 4 <= len(ie_data):
        attr_id = int.from_bytes(ie_data[offset:offset+2], 'big')
        attr_len = int.from_bytes(ie_data[offset+2:offset+4], 'big')
        attr_data = ie_data[offset+4:offset+4+attr_len]
        
        if attr_id == WPS_ATTR_STATE and len(attr_data) >= 1:
            # 0x01 = Not Configured, 0x02 = Configured
            result["wps_enabled"] = attr_data[0] in (0x01, 0x02)
            
        elif attr_id == WPS_ATTR_LOCKED and len(attr_data) >= 1:
            result["wps_locked"] = attr_data[0] == 0x01
            
        elif attr_id == WPS_ATTR_VERSION and len(attr_data) >= 1:
            result["wps_version"] = _version_text(attr_data[0])
            
        elif attr_id == WPS_ATTR_CONFIG_METHODS and len(attr_data) >= 2:
            methods = int.from_bytes(attr_data[:2], 'big')
            method_names = []
            if methods & 0x0001: method_names.append("USB")
            if methods & 0x0004: method_names.append("Label")
            if methods & 0x0008: method_names.append("Display")
            if methods & 0x0080: method_names.append("Keypad")
            if methods & 0x0100: method_names.append("PBC")
            if methods & 0x4000: method_names.append("Virtual PBC")
            if methods & 0x8000: method_names.append("Physical PBC")
            result["wps_config_methods"] = ", ".join(method_names) if method_names else "Unknown"
            
        elif attr_id == WPS_ATTR_DEVICE_NAME:
            try:
                result["wps_device_name"] = attr_data.decode('utf-8', errors='ignore')
            except Exception:
                pass

        elif attr_id == WPS_ATTR_VENDOR_EXTENSION and attr_data[:3] == WFA_VENDOR_ID:
            version2 = _wfa_version2(attr_data[3:]) or version2

        offset += 4 + attr_len

    if version2:
        result["wps_version"] = version2
    return result


def _version_text(byte):
    return f"{(byte >> 4) & 0x0F}.{byte & 0x0F}"


def _wfa_version2(subelements: bytes):
    """The Version2 sub-element (ID 0x00) of the WFA vendor extension, or None."""
    i = 0
    while i + 2 <= len(subelements):
        sub_id, sub_len = subelements[i], subelements[i + 1]
        body = subelements[i + 2:i + 2 + sub_len]
        if sub_id == 0x00 and len(body) >= 1:
            return _version_text(body[0])
        i += 2 + sub_len
    return None


def wps_from_ies(blob: bytes):
    """WPS as the access point advertises it, or None when nothing was read.

    An access point with WPS on puts the Simple Configuration element in its
    beacons and probe responses, and Windows hands those elements back with
    every scan. Reading WPS used to need a monitor-mode capture, which almost
    no adapter can do on Windows, so in practice it was never measured at all.

    No element in a non-empty set is a measurement: WPS is off. An empty set is
    not, because nothing was read. A long element can be split over several
    vendor elements, so the fragments are joined before they are parsed.
    """
    if not blob:
        return None
    fragments = [body[4:] for eid, body in iter_ies(blob)
                 if eid == IE_VENDOR and body[:4] == _WPS_PREFIX]
    if not fragments:
        return {"wps_measured": True, "wps_enabled": False, "wps_locked": False, "wps_version": None}
    parsed = _parse_wps_ie(b"".join(fragments))
    return {
        "wps_measured": True,
        "wps_enabled": bool(parsed.get("wps_enabled")),
        "wps_locked": bool(parsed.get("wps_locked")),
        "wps_version": parsed.get("wps_version"),
    }


def bss_load(blob: bytes):
    """(stations, utilization_pct) from a BSS Load element, or (None, None)."""
    for eid, body in iter_ies(blob):
        if eid == IE_BSS_LOAD and len(body) >= 3:
            stations, util = struct.unpack_from("<HB", body, 0)
            return stations, round(util * 100 / 255)
    return None, None


#: The Wi-Fi Alliance's OWE Transition Mode element.
_OWE_TRANSITION_PREFIX = _WFA_OUI + b"\x1c"


def owe_transition_from_ies(blob: bytes):
    """(bssid, ssid) of the BSS this one is paired with in OWE transition mode, or None.

    Enhanced Open's transition mode runs two BSSs under one name: an open one,
    for clients that cannot do OWE, and an OWE one, usually hidden. Each carries
    the Wi-Fi Alliance's OWE Transition Mode element (vendor-specific, OUI
    50-6F-9A, type 0x1C) naming the other: its BSSID (6 octets), an SSID length
    and the SSID, then optionally a band and a channel. Without reading it, the
    open half was scored as a plain open network, as though no client on it
    could have been encrypted.

    None when the element is absent or does not parse: a length past the end,
    an SSID longer than 32 octets, or a BSSID that cannot be one (all zeros, or
    a group address). A malformed element names nothing.
    """
    for eid, body in iter_ies(blob or b""):
        if eid != IE_VENDOR or body[:4] != _OWE_TRANSITION_PREFIX:
            continue
        rest = body[4:]
        if len(rest) < 7:
            return None
        mac, length = rest[:6], rest[6]
        if length > 32 or len(rest) < 7 + length:
            return None
        if mac == b"\x00" * 6 or mac[0] & 0x01:
            return None
        return normalize_bssid(mac.hex()), ssid_name(rest[7:7 + length])[0]
    return None


def pair_owe_transition(rows: dict) -> dict:
    """Give an open row the OWE BSS that names it, when it did not say so itself.

    Both halves of a transition pair carry the element, so normally each row
    already names the other. Where only the OWE half's element was read, the
    open half it names is marked from it, in place: the rating of an open
    network that has an OWE twin is decided by this field (`riskEngine`'s
    OWE_TRANSITION_OPEN), and it has to be on the open row to be stored with it.
    """
    for bssid, row in rows.items():
        target = row.get("owe_transition_bssid")
        if row.get("auth_type") != "OWE" or not target or target == bssid:
            continue
        other = rows.get(target)
        if other and other.get("encryption") == "OPEN" and not other.get("owe_transition_bssid"):
            other["owe_transition_bssid"] = bssid
            other["owe_transition_ssid"] = row.get("ssid", "").split("\x00", 1)[0] or None
    return rows


#: TSF values past this are not an uptime: five years, in microseconds.
_TSF_SANE_MAX_US = 5 * 365 * 24 * 3600 * 1_000_000


def tsf_uptime_s(tsf_us: int):
    """How long the access point's radio has been running, in seconds, or None.

    The beacon's Timestamp is the BSS's TSF timer, which starts at zero when the
    radio comes up and counts microseconds. A clone brought up for an attack has
    been running for minutes; the network it copies, usually for days. Zero is
    what a driver reports when it has no value, and anything past five years is
    not an uptime anyone's access point has, so both are None.
    """
    if not isinstance(tsf_us, int) or tsf_us <= 0 or tsf_us > _TSF_SANE_MAX_US:
        return None
    return tsf_us / 1e6


#: Elements whose presence is a setting of the network or the access point's
#: software, the same on every band it serves: 802.11r's Mobility Domain (54),
#: 802.11k's RM Enabled Capabilities (70), 802.11u's Interworking (107) and
#: Roaming Consortium (111), and Extended Capabilities (127). Rates, DS
#: parameters, ERP, power constraint, TPC, country, HT/VHT/HE/EHT and the other
#: extension elements are left out: a 2.4 GHz and a 5 GHz radio of one access
#: point differ in them by design. RSN is left out because its differences are
#: what the security indicators already judge, and TIM because a probe response
#: has none.
_BAND_NEUTRAL_IDS = (54, 70, 107, 111, 127)

#: Vendor elements left out of the fingerprint: WPA (security, judged
#: elsewhere), WPS (switched on per radio, and its state changes), Wi-Fi
#: Direct and Display (the device's, not the network's), OWE Transition
#: (only the open half of a pair has the open half's view of it) and the RSN
#: Override elements (security, as RSN itself: 0x2B is RSN Extension Override).
_FINGERPRINT_SKIP_VENDOR = {
    _WPA_OUI + b"\x01", _WPS_PREFIX,
    _WFA_OUI + b"\x09", _WFA_OUI + b"\x0a", _OWE_TRANSITION_PREFIX,
    *_RSN_OVERRIDE_PREFIXES, _WFA_OUI + b"\x2b",
}


def ie_fingerprint(blob: bytes):
    """The band-neutral elements a beacon carries, as a sorted tuple, or None.

    Tokens are `"id:<n>"` for the elements in `_BAND_NEUTRAL_IDS` and
    `"vendor:<OUI>-<type>"` for each vendor-specific element not in
    `_FINGERPRINT_SKIP_VENDOR`. Presence only, never content: Extended
    Capabilities, for one, carries a 2.4 GHz-only bit. None when nothing was
    read, which is not the same as a beacon with none of these.
    """
    if not blob:
        return None
    tokens = set()
    for eid, body in iter_ies(blob):
        if eid in _BAND_NEUTRAL_IDS:
            tokens.add(f"id:{eid}")
        elif eid == IE_VENDOR and len(body) >= 4 and body[:4] not in _FINGERPRINT_SKIP_VENDOR:
            tokens.add(f"vendor:{body[:3].hex().upper()}-{body[3]:02X}")
    return tuple(sorted(tokens))


def band_of(freq_khz: int):
    mhz = (freq_khz or 0) / 1000
    if not mhz:
        return None
    if mhz < 3000:
        return "2.4 GHz"
    if mhz < 5925:
        return "5 GHz"
    return "6 GHz"


def row_from_bss(bssid_bytes: bytes, ssid_bytes: bytes, phy: int, freq_khz: int,
                 capability: int, ies: bytes, host_timestamp: int = 0, rssi=None,
                 tsf: int = 0) -> dict:
    """One `scan_networks()` row from the fields of a WLAN_BSS_ENTRY.

    `heard_at` is when this host last received the access point's beacon or
    probe response, in Unix seconds. The OS keeps an entry between scans and
    hands it back unchanged -- same RSSI, older every time -- so without this a
    reading heard several seconds ago was stamped with where the car is now.

    `tsf` is the beacon's Timestamp field. It and the element fingerprint are
    for the rogue-AP scorer only (`_tsf_uptime_s`, `_ie_fingerprint`), as is
    `_ssid_not_utf8` (see `ssid_name`): the survey keeps underscored fields out
    of what it publishes and stores. `ssid_hex` is published: a join needs the
    octets of a name that is not UTF-8 (`ssid_hex`).
    """
    auth, cipher = security_from_ies(ies, capability)
    family = security_family(auth, cipher) if auth else None
    stations, util = bss_load(ies)
    wps = wps_from_ies(ies) or {}
    owe_pair = owe_transition_from_ies(ies)
    ssid, utf8 = ssid_name(ssid_bytes)
    return {
        **wps,
        "owe_transition_bssid": owe_pair[0] if owe_pair else None,
        "owe_transition_ssid": (owe_pair[1] or None) if owe_pair else None,
        "_tsf_uptime_s": tsf_uptime_s(tsf),
        "_ie_fingerprint": ie_fingerprint(ies),
        "_ssid_not_utf8": not utf8,
        "ssid": ssid,
        "ssid_hex": None if utf8 else ssid_hex(ssid_bytes),
        "auth_type": auth,
        "cipher": cipher,
        "encryption": family,
        "is_vulnerable": (family in _VULNERABLE) if family else None,
        "radio_type": _PHY.get(phy),
        "band": band_of(freq_khz),
        "channel": freq_to_channel(freq_khz / 1000) if freq_khz else None,
        "connected_stations": stations,
        "channel_utilization_pct": util,
        "heard_at": filetime_to_unix(host_timestamp),
        "rssi": rssi,
        # kHz, as PyWiFi reports it, so a reading built from this row
        # (`WiFiScanner._readings_from_wlanapi`) matches one built from PyWiFi.
        "frequency": freq_khz or None,
        "source": "wlanapi",
    }


# ── wlanapi.dll ─────────────────────────────────────────────────────────────

class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", wintypes.DWORD)]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", wintypes.DWORD), ("dwIndex", wintypes.DWORD),
                ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wintypes.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [("uRateSetLength", wintypes.ULONG), ("usRateSet", wintypes.USHORT * 126)]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID),
                ("uPhyId", wintypes.ULONG),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11BssType", ctypes.c_int),
                ("dot11BssPhyType", ctypes.c_int),
                ("lRssi", wintypes.LONG),
                ("uLinkQuality", wintypes.ULONG),
                ("bInRegDomain", wintypes.BOOLEAN),
                ("usBeaconPeriod", wintypes.USHORT),
                ("ullTimestamp", ctypes.c_ulonglong),
                ("ullHostTimestamp", ctypes.c_ulonglong),
                ("usCapabilityInformation", wintypes.USHORT),
                ("ulChCenterFrequency", wintypes.ULONG),
                ("wlanRateSet", WLAN_RATE_SET),
                ("ulIeOffset", wintypes.ULONG),
                ("ulIeSize", wintypes.ULONG)]


class WLAN_BSS_LIST_HEADER(ctypes.Structure):
    _fields_ = [("dwTotalSize", wintypes.DWORD), ("dwNumberOfItems", wintypes.DWORD)]


_DOT11_BSS_TYPE_ANY = 3


def _load():
    if sys.platform != "win32":
        return None
    try:
        return ctypes.WinDLL("wlanapi.dll")
    except OSError:
        return None


def _guid_key(guid):
    """A GUID given as text, braced or not, in `guid_text`'s form; None for none."""
    text = str(guid or "").strip().strip("{}").lower()
    return text or None


def merge_newest(row_sets) -> dict:
    """One row per BSSID from several adapters' lists: the most recently heard.

    A row with a receive time beats one without; between two without, the
    first listed is kept.
    """
    merged = {}
    for rows in row_sets:
        for bssid, row in rows.items():
            have = merged.get(bssid)
            heard = row.get("heard_at")
            if have is None or (heard is not None and
                                (have.get("heard_at") is None or heard > have["heard_at"])):
                merged[bssid] = row
    return merged


class AdapterMissing(Exception):
    """The adapter the scan runs on is no longer listed by the WLAN service."""


def scan_networks(guid=None) -> dict:
    """Per-BSSID enrichment from the OS's scan cache, keyed like netsh's.

    `guid` is the adapter the scan is running on. When it is given and listed,
    only that adapter's cache is read: PyWiFi's readings come from it, so its
    receive times and security are the ones that describe them. With two
    adapters, every list used to be merged and the last adapter listed won each
    BSSID -- often the idle built-in card, whose cached entry kept one old
    receive time, so the selected adapter's fresh readings were skipped as
    stale. With no `guid`, every adapter is read and the most recently heard
    row is kept for each BSSID.

    A `guid` the service no longer lists -- the USB adapter was pulled out mid
    survey -- raises `AdapterMissing`. It used to read every other adapter
    instead, and the built-in card's readings carried on as the selected
    adapter's, with a different sensitivity and nothing said.

    Empty when the API is unavailable (no WLAN service, no adapter, not
    Windows), never partial: an entry is either read whole or skipped.
    """
    selected = _guid_key(guid)
    dll = _load()
    if dll is None:
        return {}
    handle = wintypes.HANDLE()
    negotiated = wintypes.DWORD()
    if dll.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle)) != 0:
        return {}
    networks = {}
    iface_list = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
    try:
        if dll.WlanEnumInterfaces(handle, None, ctypes.byref(iface_list)) != 0:
            return {}
        try:
            count = iface_list.contents.dwNumberOfItems
            infos = ctypes.cast(ctypes.addressof(iface_list.contents.InterfaceInfo),
                                ctypes.POINTER(WLAN_INTERFACE_INFO))
            guids = [infos[i].InterfaceGuid for i in range(count)]
            if selected:
                chosen = [g for g in guids if guid_text(g) == selected]
                if not chosen:
                    raise AdapterMissing(selected)
            else:
                chosen = guids
            networks = pair_owe_transition(merge_newest(_bss_rows(dll, handle, g) for g in chosen))
        finally:
            dll.WlanFreeMemory(iface_list)
    finally:
        dll.WlanCloseHandle(handle, None)
    return networks


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID),
                ("dot11BssType", ctypes.c_int),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11PhyType", ctypes.c_int),
                ("uDot11PhyIndex", wintypes.ULONG),
                ("wlanSignalQuality", wintypes.ULONG),
                ("ulRxRate", wintypes.ULONG),
                ("ulTxRate", wintypes.ULONG)]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    # wlanSecurityAttributes follows; nothing here reads it, and the struct is
    # only ever read through a pointer the API allocated, so leaving it off
    # cannot read past the end.
    _fields_ = [("isState", ctypes.c_int),
                ("wlanConnectionMode", ctypes.c_int),
                ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES)]


_WLAN_INTERFACE_STATE_CONNECTED = 1
_WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7


def guid_text(guid) -> str:
    """A GUID as netsh prints it: lower case, no braces."""
    d4 = bytes(guid.Data4)
    return (f"{guid.Data1:08x}-{guid.Data2:04x}-{guid.Data3:04x}-"
            f"{d4[:2].hex()}-{d4[2:].hex()}")


def current_connections():
    """Each wireless adapter's association, read without any localized text.

    A list of {"guid", "description", "connected", "ssid", "ssid_hex", "bssid"},
    or None when the API cannot be asked at all -- which the caller must treat
    as "unknown", never as "not connected". `ssid_hex` is the octets of a name
    that is not UTF-8 (`ssid_hex`), so a join can tell such a network by them.
    """
    dll = _load()
    if dll is None:
        return None
    handle = wintypes.HANDLE()
    negotiated = wintypes.DWORD()
    if dll.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle)) != 0:
        return None
    rows = []
    iface_list = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
    try:
        if dll.WlanEnumInterfaces(handle, None, ctypes.byref(iface_list)) != 0:
            return None
        try:
            count = iface_list.contents.dwNumberOfItems
            infos = ctypes.cast(ctypes.addressof(iface_list.contents.InterfaceInfo),
                                ctypes.POINTER(WLAN_INTERFACE_INFO))
            for i in range(count):
                info = infos[i]
                row = {"guid": guid_text(info.InterfaceGuid),
                       "description": info.strInterfaceDescription,
                       "connected": info.isState == _WLAN_INTERFACE_STATE_CONNECTED,
                       "ssid": None, "ssid_hex": None, "bssid": None}
                if row["connected"]:
                    size = wintypes.DWORD()
                    data = ctypes.c_void_p()
                    guid = info.InterfaceGuid
                    rc = dll.WlanQueryInterface(handle, ctypes.byref(guid),
                                                _WLAN_INTF_OPCODE_CURRENT_CONNECTION, None,
                                                ctypes.byref(size), ctypes.byref(data), None)
                    if rc == 0 and data.value:
                        try:
                            attrs = WLAN_CONNECTION_ATTRIBUTES.from_address(data.value)
                            assoc = attrs.wlanAssociationAttributes
                            n = min(assoc.dot11Ssid.uSSIDLength, 32)
                            octets = bytes(assoc.dot11Ssid.ucSSID[:n])
                            row["ssid"] = ssid_name(octets)[0]
                            row["ssid_hex"] = ssid_hex(octets)
                            row["bssid"] = normalize_bssid(bytes(assoc.dot11Bssid).hex()) or None
                        finally:
                            dll.WlanFreeMemory(data)
                rows.append(row)
        finally:
            dll.WlanFreeMemory(iface_list)
    finally:
        dll.WlanCloseHandle(handle, None)
    return rows


def _bss_rows(dll, handle, guid) -> dict:
    rows = {}
    bss_list = ctypes.c_void_p()
    rc = dll.WlanGetNetworkBssList(handle, ctypes.byref(guid), None, _DOT11_BSS_TYPE_ANY,
                                   False, None, ctypes.byref(bss_list))
    if rc != 0 or not bss_list.value:
        return rows
    try:
        header = WLAN_BSS_LIST_HEADER.from_address(bss_list.value)
        first = bss_list.value + ctypes.sizeof(WLAN_BSS_LIST_HEADER)
        # The entries are 8-byte aligned after the two DWORDs.
        first += (-first) % ctypes.alignment(WLAN_BSS_ENTRY)
        size = ctypes.sizeof(WLAN_BSS_ENTRY)
        for i in range(header.dwNumberOfItems):
            addr = first + i * size
            e = WLAN_BSS_ENTRY.from_address(addr)
            bssid = normalize_bssid(bytes(e.dot11Bssid).hex())
            if not bssid:
                continue
            ssid = bytes(e.dot11Ssid.ucSSID[:min(e.dot11Ssid.uSSIDLength, 32)])
            ies = ctypes.string_at(addr + e.ulIeOffset, e.ulIeSize) if e.ulIeSize else b""
            row = row_from_bss(bytes(e.dot11Bssid), ssid, e.dot11BssPhyType,
                               e.ulChCenterFrequency, e.usCapabilityInformation, ies,
                               e.ullHostTimestamp, e.lRssi, e.ullTimestamp)
            # A BSSID can be listed twice (once per PHY type). The entry heard
            # last describes it; the list's order does not.
            prev = rows.get(bssid)
            if prev is None or (row.get("heard_at") or 0) >= (prev.get("heard_at") or 0):
                rows[bssid] = row
    finally:
        dll.WlanFreeMemory(bss_list)
    return rows


# ── When a scan has finished ────────────────────────────────────────────────

logger = logging.getLogger("ewac.wifi")

_WLAN_NOTIFICATION_SOURCE_NONE = 0
_WLAN_NOTIFICATION_SOURCE_ACM = 0x08
#: `wlan_notification_acm_scan_complete` and `_scan_fail` (wlanapi.h).
_ACM_SCAN_COMPLETE = 7
_ACM_SCAN_FAIL = 8


class WLAN_NOTIFICATION_DATA(ctypes.Structure):
    _fields_ = [("NotificationSource", wintypes.DWORD),
                ("NotificationCode", wintypes.DWORD),
                ("InterfaceGuid", GUID),
                ("dwDataSize", wintypes.DWORD),
                ("pData", ctypes.c_void_p)]


_NOTIFY_CALLBACK = (ctypes.WINFUNCTYPE(None, ctypes.POINTER(WLAN_NOTIFICATION_DATA), ctypes.c_void_p)
                    if sys.platform == "win32" else None)


class ScanNotifier:
    """
    Says when the adapter has finished a scan, from the WLAN service's own notice.

    The survey loop asked for a scan, slept the scan interval, read the results,
    then slept another half second: on the December 2026 surveys a cycle took
    about 4 s, so at 35 km/h an access point was heard once every ~40 m at best.
    Waiting for `wlan_notification_acm_scan_complete` instead lets the loop read
    as soon as the scan is done and never ask for a new scan in the middle of
    one. Nothing here transmits; registering only listens.

    `open()` is False when the notice cannot be had (not Windows, no WLAN
    service, registration refused); the caller then waits the interval, as it
    always did. A scan that fails (`_scan_fail`) also ends the wait: the cache
    holds what it holds, and reading it is no worse than waiting longer.
    """

    def __init__(self, guid=None):
        self._selected = _guid_key(guid)
        self._event = threading.Event()
        #: Notices for this adapter since `open()`; 0 means none has been seen.
        self.heard = 0
        self.failed = 0
        self._dll = None
        self._handle = None
        self._callback = None

    def open(self) -> bool:
        dll = _load()
        if dll is None or _NOTIFY_CALLBACK is None:
            return False
        handle = wintypes.HANDLE()
        negotiated = wintypes.DWORD()
        if dll.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle)) != 0:
            return False
        # Kept on self for as long as the registration lives: a callback object
        # collected while Windows still holds its address is a crash.
        callback = _NOTIFY_CALLBACK(self._on_notification)
        previous = wintypes.DWORD()
        rc = dll.WlanRegisterNotification(handle, _WLAN_NOTIFICATION_SOURCE_ACM, True, callback,
                                          None, None, ctypes.byref(previous))
        if rc != 0:
            logger.debug("WlanRegisterNotification failed: %s", rc)
            dll.WlanCloseHandle(handle, None)
            return False
        self._dll, self._handle, self._callback = dll, handle, callback
        return True

    def _on_notification(self, data, _context):
        # On a WLAN service thread: nothing may raise out of here.
        try:
            d = data.contents
            self.notice(d.NotificationSource, d.NotificationCode, guid_text(d.InterfaceGuid))
        except Exception:  # noqa: BLE001
            logger.debug("scan notification not understood", exc_info=True)

    def select(self, guid):
        """Count only `guid`'s scans from now on, as though opened for it.

        A survey started with no adapter opens its notifier with no GUID, which
        hears every adapter. Once its first adapter is found and a second one
        scans beside it, the first loop's wait ended on the second adapter's
        scans and counted that adapter's failed scans as its own.
        """
        self._selected = _guid_key(guid)
        self.heard = self.failed = 0
        self._event.clear()

    def notice(self, source, code, guid):
        """One notification. Only a scan ending on the selected adapter counts."""
        if source != _WLAN_NOTIFICATION_SOURCE_ACM or code not in (_ACM_SCAN_COMPLETE, _ACM_SCAN_FAIL):
            return
        if self._selected and _guid_key(guid) != self._selected:
            return
        if code == _ACM_SCAN_FAIL:
            self.failed += 1
        self.heard += 1
        self._event.set()

    def arm(self):
        """Forget an earlier scan's notice. Called just before asking for a scan."""
        self._event.clear()

    def wait(self, timeout, stop=None) -> bool:
        """True when a scan ended within `timeout`; False on timeout or `stop`."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            if stop is not None and stop.is_set():
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if self._event.wait(min(remaining, 0.1)):
                return True

    def close(self):
        if self._handle is None:
            return
        try:
            self._dll.WlanRegisterNotification(self._handle, _WLAN_NOTIFICATION_SOURCE_NONE, True,
                                               None, None, None, None)
        finally:
            self._dll.WlanCloseHandle(self._handle, None)
            self._handle = None
            self._callback = None
