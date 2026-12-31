"""Tests for the WLAN API reader's beacon parsing, and the scanner's fallback.

    python engine/tests/test_wlan_api.py
    python -m pytest engine/tests/test_wlan_api.py

Needs no adapter and never calls wlanapi.dll: the information elements are
built here byte by byte, as an access point would broadcast them.

Why these exist.

`netsh wlan` output is localized. On a Windows whose display language is not
English its labels differ, the parse yields nothing, and every access point
fell back to PyWiFi -- which calls WPA3 "WPA2" and has no Personal/Enterprise
or cipher at all. The WLAN API reads the beacon's own RSN element, whose
contents are numbers, so the answer cannot depend on the machine's language.
These pin that the numbers become the same strings netsh would have printed,
because those strings are what is stored and what the join flow and the
report read.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import wlan_api  # noqa: E402

OUI = b"\x00\x0f\xac"


def _rsn(akms, pairwise=(4,), group=4, caps=0):
    body = struct.pack("<H", 1) + OUI + bytes([group])
    body += struct.pack("<H", len(pairwise)) + b"".join(OUI + bytes([c]) for c in pairwise)
    body += struct.pack("<H", len(akms)) + b"".join(OUI + bytes([a]) for a in akms)
    body += struct.pack("<H", caps)  # RSN capabilities
    return bytes([48, len(body)]) + body


def _wpa1(akms, pairwise=(2,)):
    oui = b"\x00\x50\xf2"
    body = oui + b"\x01" + struct.pack("<H", 1) + oui + b"\x02"
    body += struct.pack("<H", len(pairwise)) + b"".join(oui + bytes([c]) for c in pairwise)
    body += struct.pack("<H", len(akms)) + b"".join(oui + bytes([a]) for a in akms)
    return bytes([221, len(body)]) + body


def _ssid(name=b"Office"):
    return bytes([0, len(name)]) + name


def test_wpa2_personal_and_enterprise_are_told_apart():
    assert wlan_api.security_from_ies(_ssid() + _rsn([2]), 0x11) == ("WPA2-Personal", "CCMP")
    assert wlan_api.security_from_ies(_ssid() + _rsn([1]), 0x11) == ("WPA2-Enterprise", "CCMP")
    # 802.1X with SHA-256 beside SHA-1 is the WPA2-Enterprise a WPA2 client
    # still joins, with management frame protection optional.
    assert wlan_api.security_from_ies(_rsn([1, 5], caps=0x80), 0x11) == ("WPA2-Enterprise", "CCMP")
    assert wlan_api.security_family("WPA3-Enterprise", "CCMP") == "WPA3"


def test_wpa3_is_not_reported_as_wpa2():
    # PyWiFi's answer for this access point is "WPA2". The beacon says SAE.
    assert wlan_api.security_from_ies(_rsn([8]), 0x11) == ("WPA3-Personal", "CCMP")


def test_transition_mode_says_wpa2_is_still_accepted():
    auth, cipher = wlan_api.security_from_ies(_rsn([2, 8]), 0x11)
    assert auth == "WPA3-Personal (WPA2 transition)"
    # Still the WPA3 family: the strongest it offers, as netsh resolves it.
    assert wlan_api.security_family(auth, cipher) == "WPA3"


def test_suite_b_and_owe():
    assert wlan_api.security_from_ies(_rsn([12], pairwise=(9,)), 0x11) == ("WPA3-Enterprise 192-bit", "GCMP-256")
    assert wlan_api.security_from_ies(_rsn([18]), 0x11)[0] == "OWE"


def test_wpa3_enterprise_is_sha2_logins_with_management_frame_protection_required():
    """802.1X with SHA-256 alone was called WPA3-Enterprise without reading
    whether protection was required, and SHA-384 alone WPA2-Enterprise."""
    required, capable = 0xC0, 0x80
    for akms in ([5], [23], [5, 23], [22, 23]):
        assert wlan_api.security_from_ies(_rsn(akms, caps=required), 0x11)[0] == "WPA3-Enterprise", akms
        for caps in (capable, 0):
            assert wlan_api.security_from_ies(_rsn(akms, caps=caps), 0x11)[0] == "WPA2-Enterprise", (akms, caps)
        assert wlan_api.security_from_ies(_rsn([1, *akms], caps=required), 0x11)[0] == "WPA2-Enterprise", akms
    # An RSN element that ends before its capabilities states no protection.
    whole = _rsn([5], caps=required)
    assert wlan_api.security_from_ies(bytes([48, whole[1] - 2]) + whole[2:-2], 0x11)[0] == "WPA2-Enterprise"


def test_a_pre_shared_key_with_sha_384_is_personal():
    for akm in (19, 20):
        assert wlan_api.security_from_ies(_rsn([akm]), 0x11) == ("WPA2-Personal", "CCMP"), akm
    assert wlan_api.security_from_ies(_rsn([20, 24]), 0x11)[0] == "WPA3-Personal (WPA2 transition)"


def _override(akms, pairwise=(4,), kind=0x29, caps=0xC0):
    """An RSN Override element: an RSN element's body behind the Wi-Fi Alliance's OUI and a type."""
    body = b"\x50\x6f\x9a" + bytes([kind]) + _rsn(akms, pairwise, caps=caps)[2:]
    return bytes([221, len(body)]) + body


def test_wpa3_compatibility_mode_is_read_from_the_rsn_override_elements():
    """Its RSN element says WPA2-PSK, and the SAE it offers is in the others."""
    both = _rsn([2]) + _override([8]) + _override([24], (9,), kind=0x2A)
    assert wlan_api.security_from_ies(both, 0x11) == ("WPA3-Personal (WPA2 transition)", "GCMP-256+CCMP")
    assert wlan_api.security_from_ies(_rsn([2]) + _override([8]), 0x11) == ("WPA3-Personal (WPA2 transition)", "CCMP")
    # One that offers no SAE, and one beside another kind of network, change nothing.
    assert wlan_api.security_from_ies(_rsn([2]) + _override([2]), 0x11) == ("WPA2-Personal", "CCMP")
    assert wlan_api.security_from_ies(_rsn([1]) + _override([8]), 0x11) == ("WPA2-Enterprise", "CCMP")
    # Security, so it is judged by its label and is not part of the fingerprint.
    assert wlan_api.ie_fingerprint(both) == ()


def test_wpa3_transition_beside_a_wpa1_element_keeps_its_wpa1_mark():
    auth, cipher = wlan_api.security_from_ies(_wpa1([2], (4,)) + _rsn([2, 8]), 0x11)
    assert (auth, cipher) == ("WPA/WPA2/WPA3-Personal (transition)", "CCMP")
    assert wlan_api.security_family(auth, cipher) == "WPA3"
    assert wlan_api.security_from_ies(_wpa1([2]) + _rsn([2]) + _override([8]), 0x11) == (
        "WPA/WPA2/WPA3-Personal (transition)", "CCMP+TKIP")


def test_wpa1_and_mixed_ciphers():
    assert wlan_api.security_from_ies(_wpa1([2]), 0x11) == ("WPA-Personal", "TKIP")
    assert wlan_api.security_from_ies(_wpa1([1]), 0x11)[0] == "WPA-Enterprise"
    # Strongest first, as netsh orders "CCMP" ahead of "TKIP".
    assert wlan_api.security_from_ies(_rsn([2], pairwise=(2, 4)), 0x11) == ("WPA2-Personal", "CCMP+TKIP")
    # Both elements: WPA/WPA2 mixed mode, which still lets a WPA1 client in
    # with TKIP. It was reported as plain "WPA2-Personal", cipher CCMP.
    assert wlan_api.security_from_ies(_wpa1([2]) + _rsn([2]), 0x11) == ("WPA/WPA2-Personal", "CCMP+TKIP")
    assert wlan_api.security_from_ies(_wpa1([1]) + _rsn([1]), 0x11)[0] == "WPA/WPA2-Enterprise"
    assert wlan_api.security_family("WPA/WPA2-Personal", "CCMP+TKIP") == "WPA2"


def test_owe_is_its_own_family_not_unknown():
    # Enhanced Open matched no family, so it was stored as unknown.
    auth, cipher = wlan_api.security_from_ies(_rsn([18]), 0x11)
    assert wlan_api.security_family(auth, cipher) == "OWE"
    row = wlan_api.row_from_bss(b"\x00" * 6, b"Cafe", 10, 5_955_000, 0x11, _rsn([18]))
    assert row["encryption"] == "OWE" and row["is_vulnerable"] is False, row


# -- WPS, read from the elements Windows already returns ---------------------

def _wps(*attrs):
    body = b"".join(struct.pack(">HH", a, len(v)) + v for a, v in attrs)
    return bytes([221, 4 + len(body)]) + b"\x00\x50\xf2\x04" + body


def test_wps_is_read_from_the_beacon_without_monitor_mode():
    on = wlan_api.wps_from_ies(_rsn([2]) + _wps((0x104A, b"\x10"), (0x1044, b"\x02")))
    assert on == {"wps_measured": True, "wps_enabled": True, "wps_locked": False, "wps_version": "1.0"}, on
    locked = wlan_api.wps_from_ies(_rsn([2]) + _wps((0x1044, b"\x02"), (0x1057, b"\x01")))
    assert locked["wps_enabled"] and locked["wps_locked"], locked


def test_no_wps_element_is_measured_off_but_no_elements_is_not_measured():
    assert wlan_api.wps_from_ies(_ssid() + _rsn([2])) == {
        "wps_measured": True, "wps_enabled": False, "wps_locked": False, "wps_version": None}
    assert wlan_api.wps_from_ies(b"") is None
    row = wlan_api.row_from_bss(b"\x00" * 6, b"x", 7, 2_437_000, 0x01, b"")
    assert "wps_measured" not in row, "nothing was read, so nothing is said about WPS"


def test_a_wps_element_split_over_two_vendor_elements_is_joined():
    whole = _wps((0x1044, b"\x02"), (0x1057, b"\x01"))[6:]   # attributes only
    head, tail = whole[:3], whole[3:]
    blob = (bytes([221, 4 + len(head)]) + b"\x00\x50\xf2\x04" + head
            + bytes([221, 4 + len(tail)]) + b"\x00\x50\xf2\x04" + tail)
    out = wlan_api.wps_from_ies(blob)
    assert out["wps_enabled"] and out["wps_locked"], out


def test_a_wps_2_access_point_is_not_reported_as_wps_1():
    """WPS 2.0 fixes attribute 0x104A at 0x10 and states its real version in
    the Wi-Fi Alliance vendor extension (0x1049, sub-element 0x00)."""
    legacy = b"\x10\x4a\x00\x01\x10"
    state = b"\x10\x44\x00\x01\x02"
    wfa = b"\x10\x49\x00\x06" + b"\x00\x37\x2a" + b"\x00\x01\x20"
    assert wlan_api._parse_wps_ie(legacy + state + wfa)["wps_version"] == "2.0"
    # A WPS 1.0 device has no extension and keeps what 0x104A says.
    assert wlan_api._parse_wps_ie(legacy + state)["wps_version"] == "1.0"
    # Another vendor's extension is not the WFA one.
    other = b"\x10\x49\x00\x06" + b"\x00\x11\x22" + b"\x00\x01\x20"
    assert wlan_api._parse_wps_ie(legacy + other)["wps_version"] == "1.0"


def test_open_and_wep_from_the_privacy_bit():
    assert wlan_api.security_from_ies(_ssid(), 0x01) == ("Open", "None")
    auth, cipher = wlan_api.security_from_ies(_ssid(), 0x11)
    assert (auth, cipher) == ("Open", "WEP")
    # Windows' own spelling of WEP, which security_family already reads as WEP.
    assert wlan_api.security_family(auth, cipher) == "WEP"


def _ie(eid, body=b""):
    return bytes([eid, len(body)]) + body


#: An old 802.11b/g access point's beacon, whole: rates, channel, TIM, ERP.
_OLD_BG = (_ssid() + _ie(1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24") + _ie(3, b"\x06") + _ie(5, b"\x00\x01\x00\x00")
           + _ie(42, b"\x00") + _ie(50, b"\x30\x48\x60\x6c") + _ie(221, b"\x00\x10\x18\x02\x00"))


def test_a_beacon_not_read_whole_is_unknown_not_wep_or_open():
    """A WPA2 network whose elements the driver returned empty or cut was
    reported as WEP, CRITICAL, because no RSN element was found in them."""
    beacon = _OLD_BG + _rsn([2])
    for blob in (b"", beacon[:-3], _OLD_BG[:-1], _ssid() + b"\x30", _ssid() + _rsn([2])[:5]):
        for capability in (0x11, 0x01):
            assert wlan_api.security_from_ies(blob, capability) == (None, None), (blob, capability)
    row = wlan_api.row_from_bss(b"\x00" * 6, b"x", 7, 2_437_000, 0x11, b"")
    assert row["encryption"] is None and row["is_vulnerable"] is None, row
    # Read before the cut, the security stands.
    assert wlan_api.security_from_ies(_rsn([2]) + _OLD_BG[:-1], 0x11) == ("WPA2-Personal", "CCMP")


def test_a_real_wep_and_a_real_open_network_are_still_reported():
    n_radio = _ie(45, b"\x00" * 26) + _ie(61, b"\x06" + b"\x00" * 21)
    for blob in (_OLD_BG, _OLD_BG + b"\x00", _OLD_BG + b"\x00" * 7):   # zeros: padding, not a cut element
        assert wlan_api.security_from_ies(blob, 0x11) == ("Open", "WEP"), blob
        assert wlan_api.security_from_ies(blob, 0x01) == ("Open", "None"), blob
    assert wlan_api.security_from_ies(_OLD_BG + n_radio + _ie(255, b"\x23" + b"\x00" * 21), 0x01) == ("Open", "None")
    # Element 68 is BSS AC Access Delay as well as WAPI, and that says nothing of security.
    assert wlan_api.security_from_ies(_OLD_BG + _ie(68, b"\x01\x00\x01\x00"), 0x11) == ("Open", "WEP")
    assert wlan_api.security_from_ies(_OLD_BG + _ie(221, b"\x50\x6f\x9a\x10\x00"), 0x01) == ("Open", "None")


def test_another_kind_of_security_is_unknown_not_wep():
    wapi = _ie(68, b"\x01\x00\x01\x00\x00\x14\x72\x02\x01\x00\x00\x14\x72\x01\x00\x14\x72\x01\x00\x00")
    osen = _ie(221, b"\x50\x6f\x9a\x12" + _rsn([1])[4:])
    for extra in (wapi, osen, _override([8]),
                  _ie(45, b"\x00" * 26), _ie(61, b"\x06" + b"\x00" * 21), _ie(191, b"\x00" * 12),
                  _ie(255, b"\x23" + b"\x00" * 21), _ie(255, b"\x6c" + b"\x00" * 12)):
        assert wlan_api.security_from_ies(_OLD_BG + extra, 0x11) == (None, None), extra
    # Beside an RSN element, that element answers.
    assert wlan_api.security_from_ies(_OLD_BG + _rsn([2]) + wapi, 0x11) == ("WPA2-Personal", "CCMP")
    # An extension element that is not HE or EHT leaves an old network's WEP alone.
    assert wlan_api.security_from_ies(_OLD_BG + _ie(255, b"\x20\x00"), 0x11) == ("Open", "WEP")


def test_an_unrecognised_suite_leaves_the_answer_unknown_not_guessed():
    assert wlan_api.security_from_ies(_rsn([99]), 0x11) == (None, None)


def test_a_truncated_element_stops_the_walk_without_raising():
    blob = _rsn([2])
    assert list(wlan_api.iter_ies(blob[:-3])) == []
    # A truncated suite count inside the RSN body is read as far as it goes.
    short = bytes([48, 8]) + struct.pack("<H", 1) + OUI + b"\x04" + b"\x05\x00"
    assert wlan_api.security_from_ies(short, 0x11) == (None, None)


def test_bss_load_is_none_when_not_advertised():
    assert wlan_api.bss_load(_rsn([2])) == (None, None)
    load = bytes([11, 5]) + struct.pack("<HBH", 7, 128, 0)
    assert wlan_api.bss_load(_rsn([2]) + load) == (7, 50)


# -- OWE transition, TSF and the element fingerprint -------------------------

def _owe_transition(mac=b"\x00\x11\x22\x33\x44\x56", ssid=b"owe-hidden", extra=b""):
    body = b"\x50\x6f\x9a\x1c" + mac + bytes([len(ssid)]) + ssid + extra
    return bytes([221, len(body)]) + body


def test_the_owe_transition_element_names_the_other_half_of_the_pair():
    blob = _ssid(b"Guest") + _owe_transition()
    assert wlan_api.owe_transition_from_ies(blob) == ("00:11:22:33:44:56", "owe-hidden")
    # The optional band and channel octets after the SSID change nothing.
    assert wlan_api.owe_transition_from_ies(_owe_transition(extra=b"\x51\x24"))[0] == "00:11:22:33:44:56"
    # An empty SSID is allowed: it names the BSSID alone.
    assert wlan_api.owe_transition_from_ies(_owe_transition(ssid=b"")) == ("00:11:22:33:44:56", "")
    # Another Wi-Fi Alliance element (here P2P, type 0x09) is not it.
    p2p = bytes([221, 10]) + b"\x50\x6f\x9a\x09" + b"\x00" * 6
    assert wlan_api.owe_transition_from_ies(_ssid() + p2p) is None
    assert wlan_api.owe_transition_from_ies(_ssid() + _rsn([2])) is None
    assert wlan_api.owe_transition_from_ies(b"") is None


def test_a_malformed_owe_transition_element_names_nothing():
    too_short = bytes([221, 8]) + b"\x50\x6f\x9a\x1c" + b"\x00\x11\x22\x33"
    ssid_past_the_end = bytes([221, 13]) + b"\x50\x6f\x9a\x1c" + b"\x00\x11\x22\x33\x44\x56" + bytes([20]) + b"ab"
    ssid_too_long = _owe_transition(ssid=b"x" * 33)
    zeros = _owe_transition(mac=b"\x00" * 6)
    group = _owe_transition(mac=b"\x01\x00\x5e\x00\x00\x01")
    for blob in (too_short, ssid_past_the_end, ssid_too_long, zeros, group):
        assert wlan_api.owe_transition_from_ies(blob) is None, blob
    # A truncated element ends the walk (iter_ies) without raising.
    assert wlan_api.owe_transition_from_ies(_owe_transition()[:-4]) is None


def test_a_row_carries_its_owe_pair_and_the_open_half_is_paired_from_the_owe_half():
    open_row = wlan_api.row_from_bss(b"\x00\x11\x22\x33\x44\x55", b"Guest", 10, 5_180_000, 0x01,
                                     _ssid(b"Guest") + _owe_transition())
    assert open_row["encryption"] == "OPEN"
    assert (open_row["owe_transition_bssid"], open_row["owe_transition_ssid"]) == ("00:11:22:33:44:56", "owe-hidden")
    # Only the OWE half's element was read: the open half it names is marked from it.
    rows = {
        "00:11:22:33:44:55": wlan_api.row_from_bss(b"\x00\x11\x22\x33\x44\x55", b"", 10, 5_180_000, 0x01, _ssid(b"")),
        "00:11:22:33:44:56": wlan_api.row_from_bss(b"\x00\x11\x22\x33\x44\x56", b"Guest", 10, 5_180_000, 0x11,
                                                   _ssid(b"Guest") + _rsn([18])
                                                   + _owe_transition(mac=b"\x00\x11\x22\x33\x44\x55", ssid=b"")),
        "00:11:22:33:44:57": wlan_api.row_from_bss(b"\x00\x11\x22\x33\x44\x57", b"Other", 10, 5_180_000, 0x01, _ssid(b"Other")),
    }
    assert rows["00:11:22:33:44:55"]["owe_transition_bssid"] is None
    wlan_api.pair_owe_transition(rows)
    assert rows["00:11:22:33:44:55"]["owe_transition_bssid"] == "00:11:22:33:44:56"
    assert rows["00:11:22:33:44:57"]["owe_transition_bssid"] is None
    # An element on a secured, non-OWE row pairs nothing.
    psk = {"00:11:22:33:44:58": {"auth_type": "WPA2-Personal", "owe_transition_bssid": "00:11:22:33:44:57"},
           "00:11:22:33:44:57": dict(rows["00:11:22:33:44:57"])}
    assert wlan_api.pair_owe_transition(psk)["00:11:22:33:44:57"]["owe_transition_bssid"] is None


def test_an_ssid_that_is_not_utf8_keeps_every_octet():
    """Decoded with errors="replace", two Thai names in TIS-620 (made up) were
    one string of U+FFFD. Such a name is now one character per octet, marked
    for the rogue-AP scorer; the OWE transition element's SSID is read alike."""
    rice, repair = "ร้านข้าว".encode("tis-620"), "ร้านซ่อม".encode("tis-620")
    rows = [wlan_api.row_from_bss(b"\x00" * 6, o, 7, 2_437_000, 0x01, _ssid(o)) for o in (rice, repair)]
    assert [r["ssid"] for r in rows] == [rice.decode("latin-1"), repair.decode("latin-1")], rows
    assert all(r["_ssid_not_utf8"] is True for r in rows)
    utf8 = wlan_api.row_from_bss(b"\x00" * 6, "ร้านข้าว".encode(), 7, 2_437_000, 0x01, b"")
    assert (utf8["ssid"], utf8["_ssid_not_utf8"]) == ("ร้านข้าว", False)
    # NUL padding is cut before the octets are decoded; spaces are trimmed.
    assert wlan_api.row_from_bss(b"\x00" * 6, b" Guest \x00\xff", 7, 2_437_000, 0x01, b"")["ssid"] == "Guest"
    doc = bytes.fromhex("00005E005301")         # RFC 7042 documentation address
    assert wlan_api.owe_transition_from_ies(_owe_transition(doc, rice)) == ("00:00:5E:00:53:01", rice.decode("latin-1"))
    assert wlan_api.owe_transition_from_ies(_owe_transition(doc, b"Caf\xc3\xa9\x00\x00")) == ("00:00:5E:00:53:01", "Café")


def test_the_tsf_is_an_uptime_only_when_it_could_be_one():
    assert wlan_api.tsf_uptime_s(240_000_000) == 240.0
    assert wlan_api.tsf_uptime_s(12 * 86400 * 1_000_000) == 12 * 86400
    # Zero is a driver with no value; past five years is no access point's uptime.
    for junk in (0, -1, 2 ** 64 - 1, 6 * 365 * 86400 * 1_000_000, None, "240"):
        assert wlan_api.tsf_uptime_s(junk) is None, junk
    row = wlan_api.row_from_bss(b"\x00" * 6, b"x", 7, 2_437_000, 0x01, b"", tsf=90_000_000)
    assert row["_tsf_uptime_s"] == 90.0
    assert wlan_api.row_from_bss(b"\x00" * 6, b"x", 7, 2_437_000, 0x01, b"")["_tsf_uptime_s"] is None


def test_the_element_fingerprint_holds_only_what_every_band_carries_alike():
    def ie(eid, body=b"\x00"):
        return bytes([eid, len(body)]) + body
    blob = (_ssid() + ie(1, b"\x82\x84") + ie(3, b"\x06") + ie(42) + ie(45, b"\x00" * 26) + ie(191, b"\x00" * 12)
            + ie(255, b"\x23\x00") + _rsn([2]) + ie(54, b"\x12\x34\x00") + ie(70, b"\x72\x00\x00\x00\x00")
            + ie(127, b"\x04") + ie(221, b"\x00\x0b\x86\x01\x04") + ie(221, b"\x00\x50\xf2\x02\x01")
            + _wps((0x1044, b"\x02")) + _wpa1([2]) + _owe_transition())
    assert wlan_api.ie_fingerprint(blob) == (
        "id:127", "id:54", "id:70", "vendor:000B86-01", "vendor:0050F2-02")
    # Content is not compared: another Extended Capabilities body is the same token.
    assert wlan_api.ie_fingerprint(ie(127, b"\x05\x00\x08")) == wlan_api.ie_fingerprint(ie(127, b"\x04"))
    assert wlan_api.ie_fingerprint(b"") is None
    assert wlan_api.ie_fingerprint(_ssid()) == ()


def test_a_row_has_the_shape_netsh_rows_have():
    from scanner import netsh_wlan  # noqa: F401 -- the shape it is compared with
    row = wlan_api.row_from_bss(b"\x00\x00\x5e\x00\x53\x01", b"Office", 8, 5_180_000, 0x11, _rsn([1]))
    assert set(row) == {"ssid", "auth_type", "cipher", "encryption", "is_vulnerable", "radio_type",
                        "band", "channel", "connected_stations", "channel_utilization_pct", "source",
                        "heard_at", "rssi", "frequency",
                        "wps_measured", "wps_enabled", "wps_locked", "wps_version",
                        "owe_transition_bssid", "owe_transition_ssid",
                        "_tsf_uptime_s", "_ie_fingerprint", "_ssid_not_utf8", "ssid_hex"}
    assert row["ssid_hex"] is None, "a UTF-8 name is joined by its UTF-8, so no octets are sent"
    assert row["encryption"] == "WPA2" and row["is_vulnerable"] is False
    assert row["auth_type"] == "WPA2-Enterprise"
    assert (row["band"], row["channel"], row["radio_type"]) == ("5 GHz", 36, "802.11ac")
    assert wlan_api.row_from_bss(b"\x00" * 6, b"x", 7, 2_437_000, 0x01, _ssid())["is_vulnerable"] is True


def test_the_entry_layout_matches_the_sdk():
    # WLAN_BSS_ENTRY is 360 bytes on x64 Windows; a field out of place reads
    # every later field from the wrong offset, including the IE blob.
    import ctypes
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(wlan_api.WLAN_BSS_ENTRY) == 360
        assert wlan_api.WLAN_BSS_ENTRY.ulIeOffset.offset == 352



def _scanner(api_rows, netsh_rows):
    from scanner import wifi
    s = object.__new__(wifi.WiFiScanner)
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    orig = (wifi.wlan_api.scan_networks, wifi.netsh_wlan.scan_networks)
    wifi.wlan_api.scan_networks = lambda guid=None: api_rows()
    wifi.netsh_wlan.scan_networks = netsh_rows
    try:
        return s, s._netsh_enrichment()
    finally:
        wifi.wlan_api.scan_networks, wifi.netsh_wlan.scan_networks = orig


def _boom():
    raise OSError("wlanapi.dll")


def test_the_scanner_prefers_the_api_and_falls_back_to_netsh():
    try:
        import pywifi  # noqa: F401
    except ImportError:
        return  # the scanner module needs PyWiFi to import
    s, rows = _scanner(lambda: {"A": {"x": 1}}, lambda: {"B": {}})
    assert rows == {"A": {"x": 1}} and s._enrichment_source == "wlanapi"
    s, rows = _scanner(_boom, lambda: {"B": {}})
    assert rows == {"B": {}} and s._enrichment_source == "netsh"
    s, rows = _scanner(lambda: {}, lambda: {})
    assert rows == {} and s._enrichment_source is None


# -- Two adapters: the selected one's readings are the ones read -------------
#
# Every adapter's BSS list was merged, and for each BSSID the last adapter
# listed supplied `heard_at` (and cipher and auth). With a USB dongle selected
# and the built-in card idle, the card's cached entry kept one old receive time;
# the scanner saw it unchanged and skipped the dongle's fresh readings as stale.

DONGLE = "1b2c3d4e-0000-1111-2222-333344445555"
BUILTIN = "da6f1dbb-0ee2-484d-b30e-730b54ea35e6"
AP = "AA:BB:CC:DD:EE:01"


def _api_row(heard_at, cipher="CCMP"):
    return {"encryption": "WPA2", "is_vulnerable": False, "auth_type": "WPA2-Personal",
            "cipher": cipher, "heard_at": heard_at}


def _with_adapters(adapters, fn):
    """Run `fn` with wlanapi.dll replaced: `adapters` is [(guid, rows or callable)].

    Returns (fn's result, the GUIDs whose BSS list was read, in order).
    """
    import ctypes
    import uuid
    from ctypes import wintypes

    class _List(ctypes.Structure):
        _fields_ = [("dwNumberOfItems", wintypes.DWORD), ("dwIndex", wintypes.DWORD),
                    ("InterfaceInfo", wlan_api.WLAN_INTERFACE_INFO * len(adapters))]

    buf = _List()
    buf.dwNumberOfItems = len(adapters)
    for i, (guid, _rows) in enumerate(adapters):
        u, g = uuid.UUID(guid), buf.InterfaceInfo[i].InterfaceGuid
        g.Data1, g.Data2, g.Data3 = u.fields[0], u.fields[1], u.fields[2]
        g.Data4[:] = list(u.bytes[8:])

    class _Dll:
        def WlanOpenHandle(self, *a):
            return 0

        def WlanCloseHandle(self, *a):
            return 0

        def WlanFreeMemory(self, *a):
            pass

        def WlanEnumInterfaces(self, handle, reserved, out):
            out._obj.contents = wlan_api.WLAN_INTERFACE_INFO_LIST.from_address(
                ctypes.addressof(buf))
            return 0

    by_guid, read = dict(adapters), []

    def bss_rows(dll, handle, guid):
        key = wlan_api.guid_text(guid)
        read.append(key)
        rows = by_guid[key]
        return dict(rows() if callable(rows) else rows)

    saved = (wlan_api._load, wlan_api._bss_rows)
    wlan_api._load, wlan_api._bss_rows = _Dll, bss_rows
    try:
        return fn(), read
    finally:
        wlan_api._load, wlan_api._bss_rows = saved


def test_only_the_selected_adapter_is_read():
    # The built-in card is listed last, so it used to win every BSSID.
    adapters = [(DONGLE, {AP: _api_row(200.0)}), (BUILTIN, {AP: _api_row(155.0, "TKIP")})]
    # PyWiFi holds the GUID as comtypes prints it: braced, upper case.
    out, read = _with_adapters(adapters, lambda: wlan_api.scan_networks("{%s}" % DONGLE.upper()))
    assert read == [DONGLE], read
    assert out[AP]["heard_at"] == 200.0 and out[AP]["cipher"] == "CCMP", out


def test_without_a_selected_adapter_the_newest_reading_wins():
    adapters = [(DONGLE, {AP: _api_row(200.0)}), (BUILTIN, {AP: _api_row(155.0, "TKIP")})]
    out, read = _with_adapters(adapters, lambda: wlan_api.scan_networks(None))
    assert read == [DONGLE, BUILTIN], read
    assert out[AP]["heard_at"] == 200.0 and out[AP]["cipher"] == "CCMP", out


def test_a_selected_adapter_that_is_gone_is_said_not_replaced():
    """Pulled out mid survey: every other adapter used to be read in its place,
    and the built-in card's readings went on as the dongle's."""
    adapters = [(BUILTIN, {AP: _api_row(155.0)})]
    try:
        _with_adapters(adapters, lambda: wlan_api.scan_networks(DONGLE))
    except wlan_api.AdapterMissing:
        pass
    else:
        raise AssertionError("another adapter's cache was read instead")
    try:
        from scanner import wifi
    except ImportError:
        return  # the scanner module needs PyWiFi to import

    class _Iface:
        _raw_obj = {"guid": "{%s}" % DONGLE.upper(), "name": "USB dongle"}

        def name(self):
            return "USB dongle"

        def scan_results(self):
            raise AssertionError("PyWiFi was asked about an adapter that is gone")

    s = object.__new__(wifi.WiFiScanner)
    s.iface, s.running, s.tracker, s.last_error = _Iface(), True, wifi.ApTracker(), None
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    s._heard_at, s.stale_skipped = {}, 0
    orig = wifi.netsh_wlan.scan_networks
    wifi.netsh_wlan.scan_networks = lambda: {AP: _api_row(1.0)}
    try:
        out, _read = _with_adapters(adapters, s.get_results)
    finally:
        wifi.netsh_wlan.scan_networks = orig
    assert out == [], out
    assert "USB dongle" in s.last_error and "no longer connected" in s.last_error, s.last_error


def test_merging_prefers_a_receive_time_and_keeps_every_bssid():
    B = "AA:BB:CC:DD:EE:02"
    merged = wlan_api.merge_newest([
        {AP: {"heard_at": None, "n": 1}, B: {"heard_at": 10.0, "n": 1}},
        {AP: {"heard_at": 5.0, "n": 2}, B: {"heard_at": 9.0, "n": 2}},
        {AP: {"heard_at": None, "n": 3}},
    ])
    assert (merged[AP]["n"], merged[B]["n"]) == (2, 1), merged


def test_the_selected_adapter_s_fresh_readings_are_not_skipped_as_stale():
    """The field case, through the scanner: a dongle selected, the card idle."""
    try:
        from scanner import wifi
    except ImportError:
        return  # the scanner module needs PyWiFi to import

    class _Profile:
        def __init__(self, rssi):
            self.bssid, self.ssid, self.signal, self.freq = AP.lower() + ":", "CORP", rssi, 2412000
            self.akm, self.auth = [4], [0]

    class _Iface:
        # As PyWiFi's Windows backend builds it.
        _raw_obj = {"guid": "{%s}" % DONGLE.upper(), "name": "USB dongle"}
        cycle = 0

        def scan_results(self):
            return [_Profile(-80 + 5 * _Iface.cycle)]

    def dongle_rows():
        return {AP: _api_row(1000.0 + _Iface.cycle)}

    s = object.__new__(wifi.WiFiScanner)
    s.iface, s.running, s.tracker, s.last_error = _Iface(), True, wifi.ApTracker(), None
    s._netsh_cache, s._netsh_cached_at, s.security_source = {}, 0.0, None
    s._heard_at, s.stale_skipped = {}, 0
    adapters = [(DONGLE, dongle_rows), (BUILTIN, {AP: _api_row(955.0)})]
    published = []
    for cycle in range(3):
        _Iface.cycle = cycle
        out, _read = _with_adapters(adapters, s.get_results)
        published.append([r["rssi"] for r in out])
        assert s.stale_skipped == 0, f"cycle {cycle}: the dongle's reading was skipped as stale"
    assert all(len(p) == 1 for p in published), published


# -- The current association, in any language --------------------------------
#
# `net_context.describe()` and the join handler's `previous_ssid` read the
# association from `netsh_wlan.connection_info()`, which matches the English
# labels "Name", "State", "SSID" and the value "connected". On a Thai or German
# Windows nothing matched, so a machine on a network was reported "Not
# associated with any access point" and the join result never named the network
# the operator was moved off. The WLAN API reports the same thing in numbers.

_THAI_NETSH = """
มีอินเทอร์เฟซ 1 รายการบนระบบ:

    ชื่อ                   : Wi-Fi
    คำอธิบาย              : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : 1b2c3d4e-0000-1111-2222-333344445555
    สถานะ                  : เชื่อมต่อแล้ว
    SSID                   : Office
"""


def _wireless(api, netsh_text):
    from scanner import net_context, netsh_wlan
    saved = (netsh_wlan._run, netsh_wlan.available)
    netsh_wlan._run = lambda *a, **k: netsh_text
    netsh_wlan.available = lambda: True
    try:
        return net_context.wireless_connection(api=api)
    finally:
        netsh_wlan._run, netsh_wlan.available = saved


_CONNECTED_ROW = {"guid": "1b2c3d4e-0000-1111-2222-333344445555", "description": "Intel",
                  "connected": True, "ssid": "Office", "bssid": "aa:bb:cc:dd:ee:01"}


def test_a_localised_windows_is_still_associated():
    info = _wireless(lambda: [_CONNECTED_ROW], _THAI_NETSH)
    assert info["connected"] is True, info
    assert (info["ssid"], info["bssid"]) == ("Office", "aa:bb:cc:dd:ee:01"), info
    # The adapter's name is read by layout, not by the translated label.
    assert info["interface"] == "Wi-Fi", info


def test_the_api_answer_wins_over_netsh_when_they_disagree():
    idle = {**_CONNECTED_ROW, "connected": False, "ssid": None, "bssid": None}
    info = _wireless(lambda: [idle], _THAI_NETSH)
    assert info["connected"] is False and info["ssid"] is None, info


def test_without_the_api_netsh_is_still_asked():
    english = ("\n    Name                   : Wi-Fi\n    State                  : connected\n"
               "    SSID                   : Office\n    AP BSSID               : aa:bb:cc:dd:ee:01\n")
    info = _wireless(lambda: None, english)
    assert info["connected"] is True and info["ssid"] == "Office", info


def test_describe_on_a_localised_windows_says_it_is_associated():
    from scanner import net_context, netsh_wlan
    saved = (wlan_api.current_connections, netsh_wlan._run, netsh_wlan.available,
             net_context.default_route, net_context.arp_lookup)
    wlan_api.current_connections = lambda: [_CONNECTED_ROW]
    netsh_wlan._run = lambda *a, **k: _THAI_NETSH
    netsh_wlan.available = lambda: True
    net_context.default_route = lambda: {"gateway_ip": None, "local_ip": None, "metric": None}
    net_context.arp_lookup = lambda ip: None
    try:
        d = net_context.describe()
    finally:
        (wlan_api.current_connections, netsh_wlan._run, netsh_wlan.available,
         net_context.default_route, net_context.arp_lookup) = saved
    assert d["connected"] is True and d["ssid"] == "Office", d
    assert "Not associated" not in d["note"], d["note"]



# -- Two radios: which one is in use, and which network each is on -----------------
#
# Only the first connected radio was described. With a USB dongle beside the
# built-in card, the SSID shown, the session label and the radio CONNECT & AUDIT
# joined on could all belong to the other network.

_GUID_A, _GUID_B = "aaaaaaaa-0000-1111-2222-333344445555", "bbbbbbbb-0000-1111-2222-333344445555"
_TWO_ROWS = [
    {"guid": _GUID_A, "description": "Intel", "connected": True, "ssid": "Office", "bssid": "aa:00:00:00:00:01"},
    {"guid": _GUID_B, "description": "Dongle", "connected": True, "ssid": "Lab", "bssid": "bb:00:00:00:00:01"},
]
_NETWORKS = {"Wi-Fi": ("192.168.1.50", "192.168.1.0/24"), "Wi-Fi 2": ("10.20.0.9", "10.20.0.0/22")}


def _two_radios(route_ip, rows=None):
    from scanner import net_context
    return net_context.wireless_adapters(
        api=lambda: rows or _TWO_ROWS, route_local_ip=route_ip,
        guids=lambda: {"Wi-Fi": _GUID_A, "Wi-Fi 2": _GUID_B},
        network=lambda name: _NETWORKS[name])


def test_every_radio_is_reported_with_its_own_network():
    out = _two_radios("10.20.0.9")
    assert [(a["interface"], a["ssid"], a["local_ip"], a["cidr"]) for a in out] == [
        ("Wi-Fi", "Office", "192.168.1.50", "192.168.1.0/24"),
        ("Wi-Fi 2", "Lab", "10.20.0.9", "10.20.0.0/22")], out
    assert [a["default_route"] for a in out] == [False, True], out


def test_a_radio_that_is_not_connected_has_no_network_and_no_route():
    idle = [_TWO_ROWS[0], {**_TWO_ROWS[1], "connected": False, "ssid": None, "bssid": None}]
    out = _two_radios("192.168.1.50", rows=idle)
    assert out[1]["connected"] is False and out[1]["ssid"] is None and out[1]["local_ip"] is None, out
    assert out[1]["default_route"] is False and out[0]["default_route"] is True, out


def test_without_the_api_no_radio_is_claimed():
    from scanner import net_context
    assert net_context.wireless_adapters(api=lambda: None) == []


def test_the_preferred_radio_is_the_one_described():
    from scanner import netsh_wlan, net_context
    saved = (netsh_wlan._run, netsh_wlan.available)
    netsh_wlan._run = lambda *a, **k: ""
    netsh_wlan.available = lambda: True
    try:
        first = net_context.wireless_connection(api=lambda: _TWO_ROWS)
        chosen = net_context.wireless_connection(api=lambda: _TWO_ROWS, prefer_guid=_GUID_B)
    finally:
        netsh_wlan._run, netsh_wlan.available = saved
    assert first["ssid"] == "Office", first
    assert chosen["ssid"] == "Lab", chosen


def test_describe_names_the_radio_that_carries_the_default_route():
    from scanner import net_context, netsh_wlan
    saved = (wlan_api.current_connections, netsh_wlan._run, netsh_wlan.available,
             netsh_wlan.interface_guids, netsh_wlan.adapter_ipv4_network, netsh_wlan.adapter_ipv4,
             net_context.default_route, net_context.arp_lookup)
    wlan_api.current_connections = lambda: _TWO_ROWS
    netsh_wlan._run = lambda *a, **k: ""
    netsh_wlan.available = lambda: True
    netsh_wlan.interface_guids = lambda *a: {"Wi-Fi": _GUID_A, "Wi-Fi 2": _GUID_B}
    netsh_wlan.adapter_ipv4_network = lambda name: _NETWORKS[name]
    netsh_wlan.adapter_ipv4 = lambda name: _NETWORKS[name][0] if name in _NETWORKS else None
    net_context.default_route = lambda: {"gateway_ip": "10.20.0.1", "local_ip": "10.20.0.9", "metric": 25}
    net_context.arp_lookup = lambda ip: None
    try:
        d = net_context.describe()
    finally:
        (wlan_api.current_connections, netsh_wlan._run, netsh_wlan.available,
         netsh_wlan.interface_guids, netsh_wlan.adapter_ipv4_network, netsh_wlan.adapter_ipv4,
         net_context.default_route, net_context.arp_lookup) = saved
    assert d["ssid"] == "Lab" and d["interface"] == "Wi-Fi 2", d
    assert [a["ssid"] for a in d["wireless_adapters"] if a["default_route"]] == ["Lab"], d


def test_an_adapters_address_and_network_are_read_by_layout():
    from scanner import netsh_wlan
    thai = ("\nการกำหนดค่าสำหรับอินเทอร์เฟซ \"Wi-Fi 2\"\n"
            "    DHCP เปิดใช้งาน                       : ใช่\n"
            "    ที่อยู่ IP                             : 10.20.0.9\n"
            "    คำนำหน้าซับเน็ต                       : 10.20.0.0/22 (มาสก์ 255.255.252.0)\n"
            "    เกตเวย์เริ่มต้น                        : 10.20.0.1\n")
    saved = netsh_wlan._run
    netsh_wlan._run = lambda *a, **k: thai
    try:
        assert netsh_wlan.adapter_ipv4_network("Wi-Fi 2") == ("10.20.0.9", "10.20.0.0/22")
        assert netsh_wlan.adapter_ipv4_network(None) == (None, None)
    finally:
        netsh_wlan._run = saved

def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn(); print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name); print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name); print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
