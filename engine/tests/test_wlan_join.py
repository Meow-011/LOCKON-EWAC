"""Tests for joining a Wi-Fi network before a LAN audit.

    python engine/tests/test_wlan_join.py

Why this exists.

`wlan_join` changes which network this machine is on, and it is handed a
passphrase to do it. Four properties have to hold whatever Windows answers:

  * the passphrase never comes back out -- not in a result, an event, an error
    message or a file left on disk;
  * nothing the operator saved is touched: profiles made here have their own
    prefix, and only that prefix can be deleted;
  * a failed attempt leaves nothing behind, and neither, by the next start,
    does a join cut off by a kill;
  * "joined" is measured, and which radio was joined is stated -- Windows joins
    by SSID, so it may pick a different access point than the one selected.

Nothing here touches the network or the real adapter: netsh is a fake. The
leftover-folder tests work in a fresh folder of their own and never read the
real %TEMP%.
"""
import ast
import json
import os
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import wlan_join  # noqa: E402

SECRET = "correct horse battery"   # 21 printable characters
NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}


class FakeNetsh:
    """Records every netsh call; reads the profile file while it exists."""

    def __init__(self, add=0, connect=0, delete=0, profiles=""):
        self.calls, self.profile_xml, self.profile_path = [], None, None
        self.codes = {"add": add, "connect": connect, "delete": delete}
        self.profiles = profiles

    def __call__(self, args, timeout=15):
        self.calls.append(list(args))
        verb = args[2] if len(args) > 2 else ""
        if verb == "add":
            path = next(a for a in args if a.startswith("filename="))[len("filename="):]
            self.profile_path = path
            with open(path, encoding="utf-8") as f:
                self.profile_xml = f.read()
            return self.codes["add"], "Profile is added"
        if verb == "connect":
            return self.codes["connect"], ""
        if verb == "delete":
            return self.codes["delete"], ""
        if verb == "show" and args[3] == "profiles":
            return 0, self.profiles
        if verb == "show" and args[3] == "profile":
            # As real netsh: found -> 0, missing -> 1 with an English sentence
            # that a localized Windows would word differently.
            name = next(a for a in args if a.startswith("name="))[len("name="):]
            listed = [ln.split(":", 1)[1].strip() for ln in self.profiles.splitlines() if ":" in ln]
            if name in listed:
                return 0, f"Profile {name} on interface Wi-Fi:"
            return 1, f'Profile "{name}" is not found on the system.'
        return 0, ""

    def verbs(self):
        return [c[2] for c in self.calls]


class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def connected(ssid, bssid="AA:BB:CC:DD:EE:01", interface="Wi-Fi"):
    return lambda: {"connected": True, "ssid": ssid, "bssid": bssid, "interface": interface}


def do_join(data, netsh, connection, ipv4=lambda _i: "192.168.10.23", timeout=30.0):
    clock = Clock()
    stages = []
    result = wlan_join.join(data, progress=stages.append, timeout=timeout, run=netsh,
                            connection=connection, ipv4=ipv4, sleep=clock.sleep, clock=clock.now)
    return result, stages


REQ = {"ssid": "Office-5G", "bssid": "aa:bb:cc:dd:ee:01", "family": "WPA2", "passphrase": SECRET}


# ── The passphrase ───────────────────────────────────────────────────────────

def test_the_passphrase_never_comes_back_out():
    netsh = FakeNetsh()
    result, stages = do_join(dict(REQ), netsh, connected("Office-5G"))
    assert result["ok"] is True
    assert SECRET not in json.dumps(result)
    assert SECRET not in json.dumps(stages)
    # It was in the profile Windows read -- and only there.
    assert SECRET in netsh.profile_xml
    assert all(SECRET not in " ".join(c) for c in netsh.calls), "never on a command line"


def test_the_profile_file_is_gone_after_netsh_has_read_it():
    netsh = FakeNetsh()
    do_join(dict(REQ), netsh, connected("Office-5G"))
    assert netsh.profile_path and not os.path.exists(netsh.profile_path)
    assert not os.path.exists(os.path.dirname(netsh.profile_path))


def test_the_profile_file_is_gone_even_when_netsh_refuses_it():
    netsh = FakeNetsh(add=1)
    result, _ = do_join(dict(REQ), netsh, connected("Office-5G"))
    assert result["ok"] is False and "refused" in result["reason"]
    assert not os.path.exists(netsh.profile_path)


def test_no_refusal_message_repeats_the_passphrase():
    for bad in ("short", "x" * 64 + "zz", "tab\there!", "ก" * 10):
        try:
            wlan_join.validate({"ssid": "a", "family": "WPA2", "passphrase": bad})
        except wlan_join.JoinError as e:
            assert bad not in str(e)
        else:
            raise AssertionError(f"accepted {bad!r}")


# ── What the profile says ────────────────────────────────────────────────────

def test_the_profile_is_manual_and_names_the_ssid_exactly():
    ssid = "สำนักงาน & <Lab>"                      # Thai, plus XML metacharacters
    xml = wlan_join.build_profile_xml(wlan_join.profile_name(ssid), ssid, "WPA2", SECRET)
    root = ET.fromstring(xml)                     # well-formed despite the SSID
    assert root.find("w:connectionMode", NS).text == "manual"
    assert root.find(".//w:SSID/w:hex", NS).text == ssid.encode("utf-8").hex().upper()
    assert root.find(".//w:SSID/w:name", NS).text == ssid
    assert root.find(".//w:authentication", NS).text == "WPA2PSK"
    assert root.find(".//w:keyType", NS).text == "passPhrase"


def test_open_and_wpa3_profiles():
    open_xml = ET.fromstring(wlan_join.build_profile_xml("LOCKON-AUDIT-x", "Guest", "OPEN"))
    assert open_xml.find(".//w:authentication", NS).text == "open"
    assert open_xml.find(".//w:sharedKey", NS) is None, "an open profile carries no key"
    sae = ET.fromstring(wlan_join.build_profile_xml("LOCKON-AUDIT-y", "Core", "WPA3", SECRET))
    assert sae.find(".//w:authentication", NS).text == "WPA3SAE"


def test_a_64_digit_hex_key_is_a_network_key_not_a_passphrase():
    key = "0123456789abcdef" * 4
    wlan_join.validate({"ssid": "a", "family": "WPA2", "passphrase": key})
    xml = ET.fromstring(wlan_join.build_profile_xml("LOCKON-AUDIT-z", "a", "WPA2", key))
    assert xml.find(".//w:keyType", NS).text == "networkKey"


def test_the_profile_name_cannot_collide_with_the_operators_own():
    name = wlan_join.profile_name("Office-5G")
    assert name.startswith(wlan_join.PROFILE_PREFIX) and name != "Office-5G"
    assert wlan_join.profile_name("Office 5G") != wlan_join.profile_name("Office_5G"), \
        "two SSIDs that sanitise alike still get different profiles"


# ── What is refused, and why ─────────────────────────────────────────────────

def test_security_types_this_cannot_join_honestly_are_refused_with_a_reason():
    for fam in ("ENTERPRISE", "WEP", "WPA"):
        try:
            wlan_join.validate({"ssid": "a", "family": fam})
        except wlan_join.JoinError as e:
            assert "Windows" in str(e), fam
        else:
            raise AssertionError(fam)
    assert wlan_join.family_of("WPA2", "WPA2-Enterprise") == "ENTERPRISE"
    assert wlan_join.family_of("WPA3", "WPA3-Personal") == "WPA3"
    assert wlan_join.family_of("OPEN", "Open") == "OPEN"
    assert wlan_join.family_of("", None) == "UNKNOWN", "unknown is not open"


def test_a_hidden_network_cannot_be_joined_from_here():
    for ssid in ("", None):
        try:
            wlan_join.validate({"ssid": ssid, "family": "OPEN"})
        except wlan_join.JoinError as e:
            assert "hidden" in str(e)
        else:
            raise AssertionError(ssid)


# ── The operator's saved profiles ────────────────────────────────────────────

def test_only_profiles_this_tool_made_can_be_deleted():
    netsh = FakeNetsh()
    for name in ("Office-5G", "HomeWifi", "", None, "lockon-audit-lowercase"):
        try:
            wlan_join.delete_profile(name, run=netsh)
        except wlan_join.JoinError:
            pass
        else:
            raise AssertionError(name)
    assert netsh.calls == [], "netsh was never asked to delete anything"
    assert wlan_join.delete_profile(wlan_join.profile_name("Office-5G"), run=netsh) is True


def test_with_no_passphrase_the_saved_profile_is_used_and_nothing_is_created():
    netsh = FakeNetsh(profiles="    All User Profile     : Office-5G\n    All User Profile     : Other\n")
    data = {k: v for k, v in REQ.items() if k != "passphrase"}
    result, _ = do_join(data, netsh, connected("Office-5G"))
    assert result["ok"] is True
    assert result["profile_name"] == "Office-5G" and result["profile_created"] is False
    assert "add" not in netsh.verbs()


def test_with_no_passphrase_and_no_saved_profile_it_asks_rather_than_guessing():
    netsh = FakeNetsh(profiles="    All User Profile     : Other\n")
    data = {k: v for k, v in REQ.items() if k != "passphrase"}
    result, _ = do_join(data, netsh, connected("Office-5G"))
    assert result["ok"] is False and "passphrase" in result["reason"]
    assert "connect" not in netsh.verbs()


# netsh output as a non-English Windows prints it: the labels and headers are
# translated, the layout is not. The wording here is illustrative; what matters
# is that none of it is English.
LOCALIZED = (
    "\r\n"
    "Profile auf Schnittstelle WLAN:\r\n"
    "\r\n"
    "Gruppenrichtlinienprofile (schreibgeschützt)\r\n"
    "---------------------------------\r\n"
    "    <Keine>\r\n"
    "\r\n"
    "Benutzerprofile\r\n"
    "-------------\r\n"
    "    Profil für alle Benutzer : Office-5G\r\n"
    "    โปรไฟล์ผู้ใช้ทั้งหมด     : LOCKON-AUDIT-Cafe-0123abcd\r\n"
    "    Profil für alle Benutzer : ฟุฟุฟ\r\n"
)


def test_a_saved_profile_is_found_whatever_language_windows_speaks():
    """The check used to keep only lines whose label said "profile", so on a
    Thai or German Windows it found nothing and asked for a passphrase the
    machine already had. It now asks netsh by name and reads the exit code."""
    netsh = FakeNetsh(profiles=LOCALIZED)
    data = {k: v for k, v in REQ.items() if k != "passphrase"}
    result, _ = do_join(data, netsh, connected("Office-5G"))
    assert result["ok"] is True and result["profile_name"] == "Office-5G"
    assert "add" not in netsh.verbs()


def test_the_saved_profile_check_reads_the_exit_code_and_never_the_key():
    netsh = FakeNetsh(profiles=LOCALIZED)
    assert wlan_join.has_saved_profile("ฟุฟุฟ", run=netsh) is True
    assert wlan_join.has_saved_profile("Nowhere", run=netsh) is False
    for call in netsh.calls:
        assert not any("key=" in a for a in call), "the stored passphrase is never requested"
    # A refusal whose text happens to contain the name is still a refusal.
    lying = lambda args, timeout=15: (1, "Office-5G")  # noqa: E731
    assert wlan_join.has_saved_profile("Office-5G", run=lying) is False


def test_the_profile_list_is_read_by_layout_not_by_its_english_words():
    """`list_audit_profiles` uses this. On a localized Windows it returned
    nothing, so a LOCKON-AUDIT- profile could never be removed from the app."""
    names = wlan_join.saved_profiles(run=lambda args, timeout=15: (0, LOCALIZED))
    assert names == ["Office-5G", "LOCKON-AUDIT-Cafe-0123abcd", "ฟุฟุฟ"]


def test_a_profile_listed_once_per_adapter_is_named_once():
    two = "    All User Profile : Office-5G\n" * 2 + "Profiles on interface Wi-Fi 2:\n"
    assert wlan_join.saved_profiles(run=lambda args, timeout=15: (0, two)) == ["Office-5G"]


# ── A failed attempt leaves nothing behind ───────────────────────────────────

def test_a_refused_connection_removes_the_profile_it_created():
    netsh = FakeNetsh(connect=1)
    result, _ = do_join(dict(REQ), netsh, connected("Office-5G"))
    assert result["ok"] is False
    assert netsh.verbs() == ["add", "connect", "delete"]
    assert result["profile_created"] is False and result["profile_name"] is None


def test_a_join_that_never_completes_is_a_failure_and_is_cleaned_up():
    netsh = FakeNetsh()
    result, _ = do_join(dict(REQ), netsh, connected("SomewhereElse"), timeout=5)
    assert result["ok"] is False and "did not complete" in result["reason"]
    assert netsh.verbs()[-1] == "delete"


# ── What "joined" means ──────────────────────────────────────────────────────

def test_the_radio_actually_joined_is_stated():
    """Windows joins by SSID. With several APs on one SSID it picks one, so the
    result says which -- for a suspected evil twin that is the whole question."""
    result, _ = do_join(dict(REQ), FakeNetsh(), connected("Office-5G", bssid="AA:BB:CC:DD:EE:99"))
    assert result["ok"] is True
    assert result["bssid_requested"] == "AA:BB:CC:DD:EE:01"
    assert result["bssid_joined"] == "AA:BB:CC:DD:EE:99"
    assert result["bssid_matches"] is False
    same, _ = do_join(dict(REQ), FakeNetsh(), connected("Office-5G"))
    assert same["bssid_matches"] is True


def test_joined_without_an_address_is_stated_and_not_undone():
    netsh = FakeNetsh()
    result, stages = do_join(dict(REQ), netsh, connected("Office-5G"),
                             ipv4=lambda _i: "169.254.10.1", timeout=5)
    assert result["ok"] is True and result["ip"] is None
    assert "DHCP" in result["reason"]
    assert "delete" not in netsh.verbs()
    assert stages == ["profile", "connecting", "address"]


# ── Which adapter, and whether its state was read ────────────────────────────

GUID_A, GUID_B = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000"

TWO_RADIOS_DE = (
    "\nEs gibt 2 Schnittstellen auf dem System:\n\n"
    "    Name                   : WLAN\n"
    "    Beschreibung           : Intel(R) Wi-Fi 6E AX211\n"
    f"    GUID                   : {GUID_A}\n"
    "    Status                 : Verbunden\n\n"
    "    Name                   : WLAN 2\n"
    "    Beschreibung           : USB dongle\n"
    f"    GUID                   : {GUID_B}\n"
    "    Status                 : Getrennt\n"
)


def test_adapter_guids_are_read_by_layout_in_any_language():
    from scanner import netsh_wlan
    assert netsh_wlan.interface_guids(TWO_RADIOS_DE) == {"WLAN": GUID_A, "WLAN 2": GUID_B}


def test_the_state_of_the_adapter_that_joined_is_the_one_read():
    """The built-in card is on the office network; the dongle joined the target.
    The first connected adapter was read, the SSID never matched, and the join
    'timed out' -- then deleted the profile the dongle had joined with."""
    rows = [
        {"guid": GUID_A, "connected": True, "ssid": "OFFICE", "bssid": "AA:AA:AA:AA:AA:AA"},
        {"guid": GUID_B, "connected": True, "ssid": "Office-5G", "bssid": "AA:BB:CC:DD:EE:01"},
    ]
    state = wlan_join.connection_state("WLAN 2", "Office-5G", api=lambda: rows,
                                       guids=lambda: {"WLAN": GUID_A, "WLAN 2": GUID_B})
    assert state["read"] is True and state["ssid"] == "Office-5G", state

    netsh = FakeNetsh()
    clock = Clock()
    result = wlan_join.join(dict(REQ), interface="WLAN 2", timeout=10, run=netsh,
                            connection=lambda: wlan_join.connection_state(
                                "WLAN 2", "Office-5G", api=lambda: rows,
                                guids=lambda: {"WLAN": GUID_A, "WLAN 2": GUID_B}),
                            ipv4=lambda _i: "10.0.0.5", sleep=clock.sleep, clock=clock.now)
    assert result["ok"] is True, result
    assert "delete" not in netsh.verbs()


def test_an_unreadable_state_keeps_the_profile_and_says_it_was_not_verified():
    """No WLAN API answer and netsh labels in another language: nothing was
    read, so nothing is known -- the join is not called a wrong passphrase and
    its profile is not deleted out from under a connection that may work."""
    def unreadable():
        return wlan_join.connection_state(None, "Office-5G", api=lambda: None,
                                          netsh=lambda _i: {"state": None})
    netsh = FakeNetsh()
    result, _ = do_join(dict(REQ), netsh, unreadable, timeout=5)
    assert result["ok"] is False and result.get("verified") is False
    assert "passphrase" not in result["reason"].lower()
    assert "delete" not in netsh.verbs()
    assert result["profile_created"] is True and result["profile_name"]


def test_a_read_state_that_never_joins_is_still_cleaned_up():
    def not_joined():
        return wlan_join.connection_state(None, "Office-5G", api=lambda: [
            {"guid": GUID_A, "connected": False, "ssid": None, "bssid": None}])
    netsh = FakeNetsh()
    result, _ = do_join(dict(REQ), netsh, not_joined, timeout=5)
    assert result["ok"] is False and "passphrase" in result["reason"]
    assert netsh.verbs()[-1] == "delete"


def test_a_join_with_no_adapter_named_reads_the_address_of_the_one_that_joined():
    """With no adapter chosen, the state came back with interface None and the
    address wait asked for the IPv4 of no adapter -- so every join from a
    disconnected state ended "Joined, but no IPv4 address"."""
    rows = [{"guid": GUID_B, "connected": True, "ssid": "Office-5G", "bssid": "AA:BB:CC:DD:EE:01"}]
    guids = {"WLAN": GUID_A, "WLAN 2": GUID_B}
    state = wlan_join.connection_state(None, "Office-5G", api=lambda: rows, guids=lambda: guids)
    assert state["interface"] == "WLAN 2", state

    asked = []

    def ipv4(name):
        asked.append(name)
        return "10.0.0.5" if name == "WLAN 2" else None
    result, _ = do_join(dict(REQ), FakeNetsh(), lambda: wlan_join.connection_state(
        None, "Office-5G", api=lambda: rows, guids=lambda: guids), ipv4=ipv4)
    assert result["ip"] == "10.0.0.5" and result["reason"] is None, result
    assert asked == ["WLAN 2"], asked


# ── A name that is not UTF-8 ─────────────────────────────────────────────────
#
# The scan lists such a name one character per octet (`wlan_api.ssid_name`) and
# publishes its octets as `ssid_hex`. The profile was written for the listed
# name's UTF-8: another network, which nothing broadcasts, so the join timed out
# and the operator was told the passphrase looked wrong. Made-up names.

def _air(octets, connected_to=None):
    """A WLAN API reading on one adapter, as Windows joins: only a profile
    naming the octets on the air connects."""
    from scanner import wlan_api

    def reading():
        joined = connected_to is not None and connected_to.profile_xml is not None and \
            f"<hex>{octets.hex().upper()}</hex>" in connected_to.profile_xml
        rows = [{"guid": GUID_A, "connected": joined,
                 "ssid": wlan_api.ssid_name(octets)[0] if joined else None,
                 "ssid_hex": wlan_api.ssid_hex(octets) if joined else None,
                 "bssid": "AA:BB:CC:DD:EE:01" if joined else None}]
        return wlan_join.connection_state(None, None, api=lambda: rows, guids=lambda: {"WLAN": GUID_A})
    return reading


def _as_scanned(octets):
    """The join request the app sends for an AP the scan listed."""
    from scanner import wlan_api
    req = dict(REQ, ssid=wlan_api.ssid_name(octets)[0])
    hexed = wlan_api.ssid_hex(octets)
    if hexed:
        req["ssid_hex"] = hexed
    return req


def test_a_name_that_is_not_utf8_is_joined_by_its_own_octets():
    for name, codec in (("ร้านข้าว", "tis-620"), ("ร้านซ่อม", "tis-620"), ("花店", "gbk"), ("网吧", "gbk")):
        octets = name.encode(codec)
        netsh = FakeNetsh()
        result, _ = do_join(_as_scanned(octets), netsh, _air(octets, netsh), timeout=5)
        root = ET.fromstring(netsh.profile_xml)
        assert root.find(".//w:SSID/w:hex", NS).text == octets.hex().upper(), (name, netsh.profile_xml)
        assert result["ok"] is True and result["reason"] is None, (name, result)
        assert "delete" not in netsh.verbs()
        assert result["profile_name"] == wlan_join.profile_name(_as_scanned(octets)["ssid"], octets)
        assert result["profile_name"].endswith(__import__("hashlib").sha256(octets).hexdigest()[:8])


def test_a_utf8_name_is_joined_as_before():
    octets = "ร้านข้าว".encode("utf-8")
    req = _as_scanned(octets)
    assert "ssid_hex" not in req and req["ssid"] == "ร้านข้าว"
    netsh = FakeNetsh()
    result, _ = do_join(req, netsh, _air(octets, netsh), timeout=5)
    assert result["ok"] is True, result
    assert ET.fromstring(netsh.profile_xml).find(".//w:SSID/w:hex", NS).text == octets.hex().upper()
    assert result["profile_name"] == wlan_join.profile_name("ร้านข้าว")


def test_a_20_octet_name_that_is_not_utf8_is_not_refused_as_too_long():
    octets = "ร้านข้าวแกงริมคลอง๒๒".encode("tis-620")
    assert len(octets) == 20 and len(_as_scanned(octets)["ssid"].encode("utf-8")) > 32
    assert wlan_join.validate(_as_scanned(octets))[0] == _as_scanned(octets)["ssid"]
    try:
        wlan_join.validate(_as_scanned(octets + b"\xa1" * 13))
    except wlan_join.JoinError as e:
        assert "32 bytes" in str(e)
    else:
        raise AssertionError("33 octets accepted")


def test_octets_that_are_not_the_name_s_are_refused_before_any_profile():
    octets = "花店".encode("gbk")
    for hexed in ("ZZ", "BBA8", "4F6666696365", "00" + octets.hex(), 12):
        netsh = FakeNetsh()
        try:
            do_join(dict(_as_scanned(octets), ssid_hex=hexed), netsh, _air(octets, netsh))
        except wlan_join.JoinError as e:
            assert "do not agree" in str(e), hexed
        else:
            raise AssertionError(f"accepted {hexed!r}")
        assert netsh.calls == [], "no profile for a network nobody asked for"


def test_a_name_windows_reads_its_own_way_is_not_called_a_wrong_passphrase():
    """netsh has only Windows' own reading of a name, which for TIS-620 octets is
    not the listed name: connected, and not provably to this network."""
    octets = "ร้านข้าว".encode("tis-620")

    def netsh_reading():
        return wlan_join.connection_state(None, None, api=lambda: None, netsh=lambda _i: {
            "state": "connected", "connected": True, "ssid": "ร้านข้าว", "bssid": "AA:BB:CC:DD:EE:01"})
    netsh = FakeNetsh()
    result, _ = do_join(_as_scanned(octets), netsh, netsh_reading, timeout=5)
    assert result["ok"] is False and result.get("verified") is False, result
    assert "passphrase" not in result["reason"].lower()
    assert "delete" not in netsh.verbs() and result["profile_created"] is True


def test_a_name_in_another_encoding_is_another_network():
    """"Café" in Latin-1 lists as "Café" in UTF-8 does. Read from its octets,
    the adapter on one is not on the other, either way round."""
    latin1, utf8 = "Café".encode("latin-1"), "Café".encode("utf-8")
    for asked, on_air in ((latin1, utf8), (utf8, latin1)):
        netsh = FakeNetsh()

        def other_network(_on_air=on_air):
            from scanner import wlan_api
            rows = [{"guid": GUID_A, "connected": True, "ssid": wlan_api.ssid_name(_on_air)[0],
                     "ssid_hex": wlan_api.ssid_hex(_on_air), "bssid": "AA:BB:CC:DD:EE:01"}]
            return wlan_join.connection_state(None, None, api=lambda: rows, guids=lambda: {"WLAN": GUID_A})
        result, _ = do_join(_as_scanned(asked), netsh, other_network, timeout=5)
        assert result["ok"] is False and "did not complete" in result["reason"], (asked, result)
        assert netsh.verbs()[-1] == "delete"


def test_every_netsh_call_is_an_argument_list_to_the_system32_binary():
    netsh = FakeNetsh()
    do_join(dict(REQ), netsh, connected("Office-5G"))
    from winsys import system_tool
    assert netsh.calls, "netsh was called"
    for call in netsh.calls:
        assert isinstance(call, list) and call[0] == system_tool("netsh"), call[0]


# ── A join cut off by a kill ─────────────────────────────────────────────────
#
# `_add_profile` deletes its folder in a `finally`, which a killed process never
# runs. Every test here stands a fresh folder in for %TEMP%; none reads the real one.

ENGINE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fake_temp():
    return tempfile.TemporaryDirectory(prefix="ewac-test-temp-")


def _leftover(base, content=SECRET):
    """A folder named and filled as `_add_profile` does it, left as a kill leaves it."""
    workdir = tempfile.mkdtemp(prefix=wlan_join._WORKDIR_PREFIX, dir=base)
    if content is not None:
        with open(os.path.join(workdir, "profile.xml"), "w", encoding="utf-8") as f:
            f.write(f"<keyMaterial>{content}</keyMaterial>")
    return workdir


def test_a_join_killed_while_netsh_had_the_file_leaves_it_and_the_next_start_deletes_it():
    # The engine really is killed (TerminateProcess on Windows) while the fake
    # netsh holds the file, as closing the app mid-join does.
    with _fake_temp() as base:
        child = "\n".join([
            "import sys, tempfile, time",
            f"sys.path.insert(0, {ENGINE_DIR!r})",
            f"tempfile.tempdir = {base!r}",
            "from scanner import wlan_join",
            "def netsh(args, timeout=15):",
            "    print('READY', flush=True)",
            "    time.sleep(60)",
            "    return 0, ''",
            f"wlan_join._add_profile({'<keyMaterial>' + SECRET + '</keyMaterial>'!r}, None, netsh)",
        ])
        proc = subprocess.Popen([sys.executable, "-B", "-c", child], stdout=subprocess.PIPE, text=True)
        guard = threading.Timer(30, proc.kill)
        guard.start()
        try:
            assert proc.stdout.readline().strip() == "READY"
            proc.kill()
            proc.wait()
        finally:
            guard.cancel()
            proc.kill()
            proc.stdout.close()
        left = [n for n in os.listdir(base) if n.startswith(wlan_join._WORKDIR_PREFIX)]
        assert len(left) == 1, left
        with open(os.path.join(base, left[0], "profile.xml"), encoding="utf-8") as f:
            assert SECRET in f.read(), "the kill left the passphrase in plain text"
        assert wlan_join.remove_leftover_workdirs(base) == 1
        assert os.listdir(base) == []


def test_a_folder_killed_before_the_file_was_written_is_deleted_too():
    with _fake_temp() as base:
        full, empty = _leftover(base), _leftover(base, content=None)
        assert wlan_join.remove_leftover_workdirs(base) == 2
        assert not os.path.exists(full) and not os.path.exists(empty)


def test_the_folder_a_join_makes_is_one_the_cleanup_recognises():
    # The pattern has to stay in step with how mkdtemp names the folder.
    with _fake_temp() as base:
        saved, tempfile.tempdir = tempfile.tempdir, base
        try:
            netsh = FakeNetsh()
            do_join(dict(REQ), netsh, connected("Office-5G"))
        finally:
            tempfile.tempdir = saved
        workdir = os.path.dirname(netsh.profile_path)
        assert os.path.dirname(workdir) == base
        assert wlan_join._WORKDIR_NAME.fullmatch(os.path.basename(workdir)), workdir


def test_nothing_but_a_folder_a_join_could_have_made_is_touched():
    with _fake_temp() as base:
        def folder(name, *files, subdir=None):
            os.mkdir(os.path.join(base, name))
            for f in files:
                with open(os.path.join(base, name, f), "w", encoding="utf-8") as fh:
                    fh.write("not a join's")
            if subdir:
                os.mkdir(os.path.join(base, name, subdir))
        folder("lockon-join-abc", "profile.xml")          # shorter than mkdtemp names
        folder("lockon-join-abcdefghi", "profile.xml")    # longer
        folder("lockon-join-ZYXWVUTS", "profile.xml")     # mkdtemp never uses capitals
        folder("my-lockon-join-abcdefgh", "profile.xml")  # does not start with the prefix
        folder("lockon-join-abcdefgh", "profile.xml", "notes.txt")  # holds something else too
        folder("lockon-join-ijklmnop", "notes.txt")
        folder("lockon-join-qrstuvwx", subdir="profile.xml")        # a folder, not the file
        with open(os.path.join(base, "lockon-join-01234567"), "w", encoding="utf-8") as fh:
            fh.write("a file, not a folder")
        before = sorted((d, sorted(fs)) for d, _, fs in os.walk(base))
        assert wlan_join.remove_leftover_workdirs(base) == 0
        assert sorted((d, sorted(fs)) for d, _, fs in os.walk(base)) == before


def test_a_link_named_like_a_join_folder_is_not_followed():
    with _fake_temp() as base:
        target = os.path.join(base, "elsewhere")
        os.mkdir(target)
        with open(os.path.join(target, "profile.xml"), "w", encoding="utf-8") as fh:
            fh.write("someone else's")
        link = os.path.join(base, "lockon-join-abcdefgh")
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(target, link)   # no privilege needed, unlike a symlink
        else:
            os.symlink(target, link, target_is_directory=True)
        try:
            assert wlan_join.remove_leftover_workdirs(base) == 0
            assert os.path.exists(os.path.join(target, "profile.xml"))
            assert os.path.lexists(link)
        finally:
            if os.path.islink(link):
                os.unlink(link)
            elif os.path.lexists(link):
                os.rmdir(link)   # removes a junction, never what it points to


def test_with_no_folder_named_it_looks_where_mkdtemp_puts_the_profile():
    with _fake_temp() as base:
        left = _leftover(base)
        real = tempfile.gettempdir
        tempfile.gettempdir = lambda: base
        try:
            assert wlan_join.remove_leftover_workdirs() == 1
        finally:
            tempfile.gettempdir = real
        assert not os.path.exists(left)


def test_a_temp_folder_that_cannot_be_read_is_not_an_error():
    with _fake_temp() as base:
        assert wlan_join.remove_leftover_workdirs(os.path.join(base, "missing")) == 0


def test_the_engine_clears_leftovers_before_it_reads_a_command():
    with open(os.path.join(ENGINE_DIR, "main.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    calls = [n.lineno for n in ast.walk(main) if isinstance(n, ast.Call)
             and getattr(n.func, "attr", None) == "remove_leftover_workdirs"]
    loop = next(n for n in ast.walk(main) if isinstance(n, ast.For) and ast.unparse(n.iter) == "sys.stdin")
    assert calls and min(calls) < loop.lineno, (calls, loop.lineno)


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"  FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
