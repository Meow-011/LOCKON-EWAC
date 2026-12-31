"""Tests for rogue AP / evil twin scoring.

    python engine/tests/test_evil_twin.py
    python -m pytest engine/tests/test_evil_twin.py

The false-positive tests matter more than the detection tests. The heuristic this
replaced would have labelled any WPA3 transition deployment an evil twin, which
in a report handed to the organisation running that deployment is a false
accusation. Those cases are locked down first.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.evil_twin import analyze, describe_methodology  # noqa: E402


def ap(bssid, ssid, encryption="WPA2", vendor="Cisco", channel=6, rssi=-60):
    return {"bssid": bssid, "ssid": ssid, "encryption": encryption,
            "vendor": vendor, "channel": channel, "rssi": rssi}


# ── must NOT fire ───────────────────────────────────────────────────────────

def test_wpa3_transition_mode_is_not_an_evil_twin():
    """The exact false positive the previous heuristic guaranteed."""
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP-WIFI", "WPA2", "Cisco", 1),
        ap("AA:BB:CC:00:00:02", "CORP-WIFI", "WPA3", "Cisco", 6),
    ]
    r = analyze(aps)
    assert all(not v["is_evil_twin"] for v in r.values()), r
    assert all(v["verdict"] == "CLEAR" for v in r.values()), r


def test_legacy_mixed_mode_is_not_an_evil_twin():
    aps = [
        ap("AA:BB:CC:00:00:01", "OFFICE", "WPA", "Aruba", 1),
        ap("AA:BB:CC:00:00:02", "OFFICE", "WPA2", "Aruba", 11),
    ]
    r = analyze(aps)
    assert all(not v["is_evil_twin"] for v in r.values()), r


def test_same_ssid_same_vendor_many_aps_is_a_normal_deployment():
    """A corporate estate: one SSID, many APs, same vendor, spaced channels."""
    aps = [ap(f"AA:BB:CC:00:00:0{i}", "CAMPUS", "WPA2", "Ubiquiti", ch, -55)
           for i, ch in enumerate([1, 6, 11, 1, 6], start=1)]
    r = analyze(aps)
    assert all(not v["is_evil_twin"] for v in r.values()), r


def test_single_ap_never_flagged():
    r = analyze([ap("AA:BB:CC:00:00:01", "HOME", "WPA2")])
    v = r["AA:BB:CC:00:00:01"]
    assert v["verdict"] == "CLEAR" and v["score"] == 0


def test_hidden_and_blank_ssids_are_not_grouped():
    aps = [
        ap("AA:BB:CC:00:00:01", "", "WPA2", "Cisco"),
        ap("AA:BB:CC:00:00:02", "", "OPEN", "TP-Link"),
        ap("AA:BB:CC:00:00:03", "<Hidden>", "OPEN", "Netgear"),
    ]
    r = analyze(aps)
    assert all(not v["is_evil_twin"] for v in r.values()), r


def test_different_ssids_are_never_peers():
    aps = [
        ap("AA:BB:CC:00:00:01", "NET-A", "WPA2", "Cisco"),
        ap("AA:BB:CC:00:00:02", "NET-B", "OPEN", "TP-Link"),
    ]
    r = analyze(aps)
    assert all(v["peers"] == [] for v in r.values())
    assert all(not v["is_evil_twin"] for v in r.values())


# ── must fire ───────────────────────────────────────────────────────────────

def test_open_clone_of_a_secured_network_is_flagged():
    """Classic captive/karma setup — and only the open one is accused."""
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP-WIFI", "WPA2", "Cisco", 1, -70),
        ap("11:22:33:00:00:99", "CORP-WIFI", "OPEN", "Espressif", 1, -40),
    ]
    r = analyze(aps)
    rogue = r["11:22:33:00:00:99"]
    legit = r["AA:BB:CC:00:00:01"]

    assert rogue["is_evil_twin"] is True, rogue
    assert rogue["verdict"] in ("LIKELY", "CONFIRMED"), rogue
    assert legit["is_evil_twin"] is False, "the legitimate AP must not be accused"
    codes = {i["code"] for i in rogue["indicators"]}
    assert "open_clone_of_secured" in codes


def test_vendor_mismatch_clone_is_detected():
    """The attack the old encryption-only rule could not see at all."""
    aps = [
        ap("AA:BB:CC:00:00:01", "GUEST-NET", "WPA2", "Cisco", 6, -65),
        ap("11:22:33:00:00:01", "GUEST-NET", "WPA2", "Espressif", 6, -35),
    ]
    r = analyze(aps)
    suspect = r["11:22:33:00:00:01"]
    codes = {i["code"] for i in suspect["indicators"]}
    assert "vendor_mismatch" in codes, suspect
    assert suspect["verdict"] != "CLEAR", suspect


def test_encryption_downgrade_is_flagged():
    aps = [
        ap("AA:BB:CC:00:00:01", "SECURE-NET", "WPA3", "Cisco", 36),
        ap("11:22:33:00:00:01", "SECURE-NET", "WEP", "Realtek", 36),
    ]
    r = analyze(aps)
    codes = {i["code"] for i in r["11:22:33:00:00:01"]["indicators"]}
    assert "encryption_downgrade" in codes


def test_spoofed_mac_contributes():
    # 0x02 second nibble => locally administered
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 1, -65),
        ap("02:11:22:33:44:55", "CORP", "WPA2", "Unknown", 1, -60),
    ]
    r = analyze(aps)
    codes = {i["code"] for i in r["02:11:22:33:44:55"]["indicators"]}
    assert "oui_randomized" in codes


def test_signal_outlier_contributes():
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 1, -80),
        ap("AA:BB:CC:00:00:02", "CORP", "WPA2", "Cisco", 6, -78),
        ap("11:22:33:00:00:01", "CORP", "WPA2", "Espressif", 11, -30),
    ]
    r = analyze(aps)
    codes = {i["code"] for i in r["11:22:33:00:00:01"]["indicators"]}
    assert "signal_outlier" in codes


# ── reporting contract ──────────────────────────────────────────────────────

def test_every_finding_carries_a_human_readable_reason():
    """A severity with no stated reason is not usable as evidence."""
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP-WIFI", "WPA2", "Cisco", 1, -70),
        ap("11:22:33:00:00:99", "CORP-WIFI", "OPEN", "Espressif", 1, -40),
    ]
    r = analyze(aps)
    for entry in r.values():
        for indicator in entry["indicators"]:
            assert indicator["detail"], "indicator without an explanation"
            assert indicator["weight"] > 0
            assert indicator["code"]


def test_score_equals_sum_of_indicator_weights():
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 1, -70),
        ap("02:11:22:33:44:55", "CORP", "OPEN", "Espressif", 1, -35),
    ]
    r = analyze(aps)
    for entry in r.values():
        assert entry["score"] == sum(i["weight"] for i in entry["indicators"])


def test_weak_evidence_stays_suspected_not_confirmed():
    """One mild indicator must not produce a confident accusation."""
    aps = [
        ap("AA:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 6, -60),
        ap("02:BB:CC:00:00:02", "CORP", "WPA2", "Cisco", 6, -58),
    ]
    r = analyze(aps)
    for entry in r.values():
        assert entry["verdict"] in ("CLEAR", "SUSPECTED"), entry


def test_methodology_is_self_describing():
    m = describe_methodology()
    assert m["reported_as_evil_twin_at"] == "LIKELY"
    assert m["thresholds"]["LIKELY"] < m["thresholds"]["CONFIRMED"]
    assert m["limitations"], "the report needs the limitations stated"
    assert any("transition" in s.lower() for s in m["limitations"])


def test_aps_heard_far_apart_on_a_drive_are_not_peers():
    """A chain's SSID heard kilometres apart formed one group: different
    vendors, a randomised BSSID, and a strong fresh reading against a weak one
    from elsewhere on the route added up to LIKELY -- an evil twin in the report."""
    old = ap("AA:BB:CC:00:00:01", "CAFE-FREE", "OPEN", "Cisco", 1, -88)
    old.update(_seen_at=0.0, _cycle=1)
    new = ap("06:11:22:33:44:55", "CAFE-FREE", "OPEN", "Ruckus", 1, -40)
    new.update(_seen_at=600.0, _cycle=200)
    assert analyze([old, new])["06:11:22:33:44:55"]["verdict"] != "CLEAR", \
        "without the window the old behaviour is reproduced"
    r = analyze([old, new], now=600.0)
    assert r["06:11:22:33:44:55"]["verdict"] == "CLEAR", r["06:11:22:33:44:55"]


def test_signal_is_compared_only_within_one_cycle():
    a = ap("AA:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 1, -85)
    a.update(_seen_at=95.0, _cycle=10)
    b = ap("AA:BB:CC:00:00:02", "CORP", "WPA2", "Cisco", 6, -45)
    b.update(_seen_at=100.0, _cycle=11)
    codes = [i["code"] for i in analyze([a, b], now=100.0)["AA:BB:CC:00:00:02"]["indicators"]]
    assert "signal_outlier" not in codes, codes
    b["_cycle"] = 10
    codes = [i["code"] for i in analyze([a, b], now=100.0)["AA:BB:CC:00:00:02"]["indicators"]]
    assert "signal_outlier" in codes, "the same-cycle comparison still fires"


# ── version 4: a home mesh and an extender ──────────────────────────────────
#
# A TP-Link mesh came out of a survey as two LIKELY evil twins and four
# SUSPECTED: one company under two vendor names, a mesh node's locally
# administered BSSID counted twice, and mesh nodes sharing a channel by design.
# The fixtures below are synthetic, modelled on that layout. Each vendor's OUI
# is real, so the vendor names fit the addresses, and the rest of every address
# is made up. The locally administered ones keep that bit set.

def test_a_mesh_from_one_company_under_two_vendor_names_is_clear():
    aps = [
        ap("1C:3B:F3:00:00:36", "HOME-MESH", "WPA2", "Tp-Link Technologies Co.,Ltd.", 3, -70),
        ap("1C:3B:F3:00:00:37", "HOME-MESH", "WPA2", "Tp-Link Technologies Co.,Ltd.", 44, -72),
        ap("60:83:E7:00:00:96", "HOME-MESH", "WPA2", "TP-Link Corporation Limited", 3, -60),
        ap("60:83:E7:00:00:97", "HOME-MESH", "WPA2", "TP-Link Corporation Limited", 44, -62),
        ap("3E:00:00:00:00:2F", "HOME-MESH", "WPA2", "Randomized (Local)", 44, -61),
    ]
    r = analyze(aps)
    assert all(v["verdict"] == "CLEAR" for v in r.values()), \
        {b: (v["verdict"], [i["code"] for i in v["indicators"]]) for b, v in r.items()}


def test_a_locally_administered_bssid_is_not_also_a_vendor_mismatch():
    aps = [
        ap("1C:3B:F3:00:00:01", "HOME", "WPA2", "Tp-Link Technologies Co.,Ltd.", 44, -70),
        ap("60:83:E7:00:00:02", "HOME", "WPA2", "Netgear", 1, -70),
        ap("3E:00:00:00:00:2F", "HOME", "WPA2", "Randomized (Local)", 44, -40),
    ]
    codes = [i["code"] for i in analyze(aps)["3E:00:00:00:00:2F"]["indicators"]]
    assert "vendor_mismatch" not in codes and "channel_conflict" not in codes, codes


def test_a_router_with_another_makers_extender_is_at_most_suspected():
    """Same SSID, same channel, another vendor, much closer: in its beacons an
    extender is exactly what a clone looks like, so it is not called one."""
    aps = [
        ap("9C:8C:D8:00:00:E0", "OFFICE", "WPA2", "Hewlett Packard Enterprise", 11, -85),
        ap("F4:28:53:00:00:6C", "OFFICE", "WPA2", "Zioncom Electronics (Shenzhen) Ltd.", 11, -45),
    ]
    r = analyze(aps)
    ext = r["F4:28:53:00:00:6C"]
    assert ext["verdict"] == "SUSPECTED" and not ext["is_evil_twin"], ext
    assert ext["score"] >= 45, "the indicators are still reported, with their weights"


def test_an_open_copy_of_a_secured_network_is_still_an_evil_twin():
    aps = [
        ap("9C:8C:D8:00:00:E0", "OFFICE", "WPA2", "Hewlett Packard Enterprise", 11, -85),
        ap("F6:28:53:00:00:6C", "OFFICE", "OPEN", "Randomized (Local)", 11, -45),
    ]
    v = analyze(aps)["F6:28:53:00:00:6C"]
    assert v["is_evil_twin"] and v["verdict"] in ("LIKELY", "CONFIRMED"), v


def test_enhanced_open_beside_its_open_twin_is_not_a_clone():
    aps = [
        ap("AA:BB:CC:00:00:01", "CAFE", "OPEN", "Cisco", 36, -60),
        ap("AA:BB:CC:00:00:02", "CAFE", "OWE", "Cisco", 36, -60),
    ]
    r = analyze(aps)
    assert all(v["verdict"] == "CLEAR" for v in r.values()), r


def test_methodology_states_the_cap():
    m = describe_methodology()
    assert m["version"] == 11
    assert set(m["capped_at_suspected_without"]) == {
        "open_clone_of_secured", "key_management_mismatch", "encryption_downgrade",
        "unexpected_encryption_split"}


# ── version 5: key management, uptime and beacon elements ───────────────────

def km(bssid, ssid, auth_type, vendor="Cisco", channel=6, **extra):
    family = "WPA3" if auth_type.startswith("WPA3") else "WPA" if auth_type.startswith("WPA-") else "WPA2"
    return {**ap(bssid, ssid, family, vendor, channel), "auth_type": auth_type, **extra}


def test_a_psk_copy_of_an_enterprise_network_is_at_least_likely():
    """One family ("WPA2") on both sides, so v4 scored this CLEAR."""
    aps = [km("00:BB:CC:00:00:01", "CORP", "WPA2-Enterprise", channel=1),
           km("00:BB:CC:00:00:02", "CORP", "WPA2-Enterprise", channel=11),
           km("00:BB:CC:00:00:03", "CORP", "WPA2-Personal", channel=6)]
    r = analyze(aps)
    twin = r["00:BB:CC:00:00:03"]
    assert [i["code"] for i in twin["indicators"]] == ["key_management_mismatch"], twin
    assert twin["verdict"] in ("LIKELY", "CONFIRMED") and twin["is_evil_twin"], twin
    assert "802.1X" in twin["indicators"][0]["detail"]
    # The Enterprise side is the network copied, not the copy.
    assert r["00:BB:CC:00:00:01"]["verdict"] == "CLEAR"
    assert r["00:BB:CC:00:00:02"]["verdict"] == "CLEAR"


def test_an_sae_or_transition_copy_of_an_enterprise_network_is_flagged_too():
    for auth in ("WPA3-Personal", "WPA3-Personal (WPA2 transition)", "WPA-Personal", "WPA/WPA2-Personal"):
        r = analyze([km("00:BB:CC:00:00:01", "CORP", "WPA2-Enterprise"),
                     km("00:BB:CC:00:00:02", "CORP", auth)])
        codes = [i["code"] for i in r["00:BB:CC:00:00:02"]["indicators"]]
        assert "key_management_mismatch" in codes, (auth, codes)
        assert r["00:BB:CC:00:00:02"]["verdict"] in ("LIKELY", "CONFIRMED"), auth


def test_wpa3_transition_deployments_are_not_a_key_management_mismatch():
    """SAE beside PSK is how WPA3 is rolled out: transition mode in one BSS, or
    SAE-only on 6 GHz beside PSK on 2.4/5 GHz. None of it is flagged."""
    pairs = [("WPA2-Personal", "WPA3-Personal (WPA2 transition)"),
             ("WPA2-Personal", "WPA3-Personal"),
             ("WPA3-Personal", "WPA3-Personal (WPA2 transition)"),
             ("WPA2-Enterprise", "WPA3-Enterprise"),
             ("WPA2-Enterprise", "WPA3-Enterprise 192-bit")]
    for a, b in pairs:
        r = analyze([km("00:BB:CC:00:00:01", "HOME", a), km("00:BB:CC:00:00:02", "HOME", b)])
        assert all(v["verdict"] == "CLEAR" and not v["indicators"] for v in r.values()), (a, b, r)


def test_an_unknown_key_management_is_never_a_mismatch():
    no_auth = ap("00:BB:CC:00:00:02", "CORP", "WPA2")   # netsh fallback / PyWiFi: no auth_type
    r = analyze([km("00:BB:CC:00:00:01", "CORP", "WPA2-Enterprise"), no_auth])
    assert all(v["verdict"] == "CLEAR" for v in r.values()), r


DAY = 86400


def test_a_radio_up_for_minutes_beside_an_estate_up_for_days_is_marked_fresh():
    aps = [km("00:BB:CC:00:00:01", "CAFE", "WPA2-Personal", _tsf_uptime_s=12 * DAY),
           km("00:BB:CC:00:00:02", "CAFE", "WPA2-Personal", _tsf_uptime_s=9 * DAY),
           km("00:BB:CC:00:00:03", "CAFE", "WPA2-Personal", _tsf_uptime_s=240.0)]
    r = analyze(aps)
    fresh = r["00:BB:CC:00:00:03"]
    assert [i["code"] for i in fresh["indicators"]] == ["fresh_boot"], fresh
    assert "4 minutes" in fresh["indicators"][0]["detail"] and "9 days" in fresh["indicators"][0]["detail"]
    # Alone it is not enough to call anything.
    assert fresh["verdict"] == "CLEAR" and not fresh["is_evil_twin"]
    assert not r["00:BB:CC:00:00:01"]["indicators"] and not r["00:BB:CC:00:00:02"]["indicators"]


def test_fresh_boot_needs_every_known_peer_to_be_old_and_a_sane_timestamp():
    young_estate = [km("00:BB:CC:00:00:01", "CAFE", "WPA2-Personal", _tsf_uptime_s=600.0),
                    km("00:BB:CC:00:00:02", "CAFE", "WPA2-Personal", _tsf_uptime_s=900.0)]
    assert all(not v["indicators"] for v in analyze(young_estate).values())
    one_old_one_rebooted = [km("00:BB:CC:00:00:01", "CAFE", "WPA2-Personal", _tsf_uptime_s=30 * DAY),
                            km("00:BB:CC:00:00:02", "CAFE", "WPA2-Personal", _tsf_uptime_s=3 * 3600),
                            km("00:BB:CC:00:00:03", "CAFE", "WPA2-Personal", _tsf_uptime_s=300.0)]
    assert not analyze(one_old_one_rebooted)["00:BB:CC:00:00:03"]["indicators"]
    # A timestamp the WLAN API did not stand behind is None (see wlan_api.tsf_uptime_s),
    # and a None or junk value is not compared.
    for junk in (None, 0, -5, "300"):
        aps = [km("00:BB:CC:00:00:01", "CAFE", "WPA2-Personal", _tsf_uptime_s=30 * DAY),
               km("00:BB:CC:00:00:02", "CAFE", "WPA2-Personal", _tsf_uptime_s=junk)]
        assert all(not v["indicators"] for v in analyze(aps).values()), junk


def test_fresh_boot_with_another_indicator_is_suspected_and_still_capped():
    aps = [km("00:11:22:00:00:01", "CAFE", "WPA2-Personal", "Cisco", 1, _tsf_uptime_s=20 * DAY),
           km("00:11:22:00:00:02", "CAFE", "WPA2-Personal", "Cisco", 11, _tsf_uptime_s=20 * DAY),
           km("60:77:88:00:00:03", "CAFE", "WPA2-Personal", "Netgear", 6, _tsf_uptime_s=120.0)]
    v = analyze(aps)["60:77:88:00:00:03"]
    assert {"fresh_boot", "vendor_mismatch"} <= {i["code"] for i in v["indicators"]}, v
    assert v["verdict"] == "SUSPECTED", v


SAME = ("id:127", "id:70", "id:54", "vendor:000B86-01", "vendor:0050F2-02")


def test_one_vendor_s_aps_with_different_beacon_elements_are_marked():
    aps = [km("00:BB:CC:00:00:01", "CORP", "WPA2-Personal", "Aruba", 1, _ie_fingerprint=SAME),
           km("00:BB:CC:00:00:02", "CORP", "WPA2-Personal", "Aruba", 6, _ie_fingerprint=SAME),
           # The vendor's address, other software: no 802.11k/r, no vendor element.
           km("00:BB:CC:00:00:03", "CORP", "WPA2-Personal", "Aruba", 11, _ie_fingerprint=("id:127", "vendor:0050F2-02"))]
    r = analyze(aps)
    odd = r["00:BB:CC:00:00:03"]
    assert [i["code"] for i in odd["indicators"]] == ["element_fingerprint_mismatch"], odd
    assert "2 of the 2 other Aruba" in odd["indicators"][0]["detail"]
    assert odd["verdict"] == "CLEAR"
    assert not r["00:BB:CC:00:00:01"]["indicators"] and not r["00:BB:CC:00:00:02"]["indicators"]


def test_the_2_4_and_5_ghz_radios_of_one_access_point_are_not_marked():
    """The fingerprint holds only band-neutral elements, so what differs between
    bands by design (rates, ERP, HT/VHT/HE, power constraint) never reaches it;
    one difference (a per-radio vendor element) is under the threshold."""
    from scanner import wlan_api
    def ie(eid, body=b"\x00"):
        return bytes([eid, len(body)]) + body
    common = ie(127, b"\x04\x00\x08") + ie(70, b"\x72\x00\x00\x00\x00") + ie(221, b"\x00\x50\xf2\x02\x01\x01")
    radio_24 = ie(1, b"\x82\x84\x8b\x96") + ie(3, b"\x06") + ie(42, b"\x00") + ie(50, b"\x0c\x12") + ie(45, b"\x00" * 26) + common
    radio_5 = (ie(1, b"\x8c\x12\x98\x24") + ie(32, b"\x03") + ie(35, b"\x00\x00") + ie(45, b"\x00" * 26)
               + ie(191, b"\x00" * 12) + ie(255, b"\x23" + b"\x00" * 20) + common + ie(221, b"\x00\x10\x18\x02\x00"))
    aps = [km("00:BB:CC:00:00:01", "HOME", "WPA2-Personal", "Aruba", 6, _ie_fingerprint=wlan_api.ie_fingerprint(radio_24)),
           km("00:BB:CC:00:00:02", "HOME", "WPA2-Personal", "Aruba", 36, _ie_fingerprint=wlan_api.ie_fingerprint(radio_5))]
    assert all(not v["indicators"] for v in analyze(aps).values())


def test_fingerprints_are_compared_only_within_one_vendor_and_when_read():
    aps = [km("00:11:22:00:00:01", "CORP", "WPA2-Personal", "Cisco", 1, _ie_fingerprint=SAME),
           km("00:44:55:00:00:02", "CORP", "WPA2-Personal", "Aruba", 6, _ie_fingerprint=("id:127",)),
           km("00:11:22:00:00:03", "CORP", "WPA2-Personal", "Cisco", 11)]   # netsh: nothing read
    codes = {i["code"] for v in analyze(aps).values() for i in v["indicators"]}
    assert "element_fingerprint_mismatch" not in codes, codes


def test_two_aps_that_differ_are_both_marked_because_neither_is_the_majority():
    aps = [km("00:BB:CC:00:00:01", "CORP", "WPA2-Personal", "Aruba", 1, _ie_fingerprint=SAME),
           km("00:BB:CC:00:00:02", "CORP", "WPA2-Personal", "Aruba", 6, _ie_fingerprint=("id:127",))]
    r = analyze(aps)
    assert all([i["code"] for i in v["indicators"]] == ["element_fingerprint_mismatch"] for v in r.values()), r
    assert all(v["verdict"] == "CLEAR" for v in r.values())


def test_fresh_boot_and_other_elements_together_stop_at_suspected():
    aps = [km("00:BB:CC:00:00:01", "CORP", "WPA2-Personal", "Aruba", 1, _ie_fingerprint=SAME, _tsf_uptime_s=40 * DAY),
           km("00:BB:CC:00:00:02", "CORP", "WPA2-Personal", "Aruba", 6, _ie_fingerprint=SAME, _tsf_uptime_s=40 * DAY),
           km("00:BB:CC:00:00:03", "CORP", "WPA2-Personal", "Aruba", 11, _ie_fingerprint=("id:127",), _tsf_uptime_s=90.0)]
    v = analyze(aps)["00:BB:CC:00:00:03"]
    assert v["score"] == 30 and v["verdict"] == "SUSPECTED" and not v["is_evil_twin"], v


def test_an_enterprise_copy_from_fresh_other_hardware_is_confirmed():
    aps = [km("00:BB:CC:00:00:01", "CORP", "WPA2-Enterprise", "Aruba", 1, _ie_fingerprint=SAME, _tsf_uptime_s=40 * DAY),
           km("00:BB:CC:00:00:02", "CORP", "WPA2-Enterprise", "Aruba", 6, _ie_fingerprint=SAME, _tsf_uptime_s=40 * DAY),
           km("00:BB:CC:00:00:03", "CORP", "WPA2-Personal", "Aruba", 11, _ie_fingerprint=("id:127",), _tsf_uptime_s=90.0)]
    v = analyze(aps)["00:BB:CC:00:00:03"]
    assert v["score"] == 45 + 15 + 15 and v["verdict"] == "CONFIRMED", v


# ── version 6: names that display alike ─────────────────────────────────────
#
# Access points were grouped by the exact SSID string, so a copy whose name
# only displays as the real one's was never compared with it.

def _codes(entry):
    return [i["code"] for i in entry["indicators"]]


def test_a_copy_with_an_invisible_character_in_its_name_is_compared_and_marked():
    for copy in ("CORP-GUEST\u200b", "CORP\u200d-GUEST", "\ufeffCORP-GUEST", "CORP-\u2066GUEST\u2069",
                 "CORP-GUEST\u200e", "\u200fCORP-GUEST"):
        aps = [ap("00:BB:CC:00:00:01", "CORP-GUEST", "WPA2", "Cisco", 1),
               ap("00:BB:CC:00:00:02", "CORP-GUEST", "WPA2", "Cisco", 11),
               ap("00:BB:CC:00:00:03", copy, "WPA2", "Cisco", 6)]
        r = analyze(aps)
        twin = r["00:BB:CC:00:00:03"]
        assert twin["peers"] == ["00:BB:CC:00:00:01", "00:BB:CC:00:00:02"], (ascii(copy), twin)
        assert _codes(twin) == ["lookalike_ssid"], (ascii(copy), twin)
        assert "U+" in twin["indicators"][0]["detail"] and "'CORP-GUEST'" in twin["indicators"][0]["detail"]
        # Alone it is SUSPECTED, not an evil twin; the real network is not marked.
        assert twin["verdict"] == "SUSPECTED" and not twin["is_evil_twin"], twin
        assert not r["00:BB:CC:00:00:01"]["indicators"] and not r["00:BB:CC:00:00:02"]["indicators"]


def test_a_name_reversed_behind_a_right_to_left_override_is_compared():
    """'\u202eTSEUG-PROC' displays as 'CORP-GUEST'."""
    for copy in ("\u202eTSEUG-PROC", "CORP-\u202eTSEUG\u202c", "\u202eTSEUG-PROC\u202c"):
        r = analyze([ap("00:BB:CC:00:00:01", "CORP-GUEST", "WPA2", "Cisco", 1),
                     ap("00:BB:CC:00:00:02", copy, "OPEN", "Cisco", 6)])
        twin = r["00:BB:CC:00:00:02"]
        assert {"lookalike_ssid", "open_clone_of_secured"} <= set(_codes(twin)), (ascii(copy), twin)
        assert twin["verdict"] == "CONFIRMED" and twin["is_evil_twin"], twin
        assert not r["00:BB:CC:00:00:01"]["indicators"]


def test_full_width_letters_are_folded_but_case_is_not():
    r = analyze([ap("00:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "ＣＯＲＰ", "WPA2", "Cisco", 6)])
    assert _codes(r["00:BB:CC:00:00:02"]) == ["lookalike_ssid"], r
    assert "Unicode forms" in r["00:BB:CC:00:00:02"]["indicators"][0]["detail"]
    r = analyze([ap("00:BB:CC:00:00:01", "CORP", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "corp", "WPA2", "Cisco", 6)])
    assert all(not v["peers"] and not v["indicators"] for v in r.values()), r


def test_ordinary_names_thai_and_emoji_included_group_as_before():
    names = ["CORP", "Corp", "บ้านน้ำใส", "บ้านน้ำ", "café", "Home \U0001F3E0", "\U0001F468\u200d\U0001F469\u200d\U0001F467 Fam",
             "A  B", "Guest-5G"]
    aps = [ap(f"00:BB:CC:00:{i:02X}:01", n, "WPA2", "Cisco", 1) for i, n in enumerate(names)]
    aps += [ap(f"00:BB:CC:00:{i:02X}:02", n, "WPA2", "Cisco", 6) for i, n in enumerate(names)]
    r = analyze(aps)
    for i, _ in enumerate(names):
        a, b = f"00:BB:CC:00:{i:02X}:01", f"00:BB:CC:00:{i:02X}:02"
        assert r[a]["peers"] == [b] and r[b]["peers"] == [a], (i, r[a], r[b])
    assert all(not v["indicators"] for v in r.values()), r


def test_with_no_clear_original_both_spellings_are_marked():
    """Two Unicode spellings of one Thai name ('ำ' and 'ํ' + 'า'), one AP each:
    neither is the majority and neither carries an invisible character, so
    which is the real one is not guessed."""
    r = analyze([ap("00:BB:CC:00:00:01", "น้ำ", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "น้ํา", "WPA2", "Cisco", 6)])
    assert all(_codes(v) == ["lookalike_ssid"] and v["verdict"] == "SUSPECTED" for v in r.values()), r


def test_a_name_of_nothing_but_invisible_characters_is_not_grouped():
    r = analyze([ap("00:BB:CC:00:00:01", "\u200b", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "\u200b\u200b", "OPEN", "Cisco", 6)])
    assert all(not v["peers"] and v["verdict"] == "CLEAR" for v in r.values()), r


# ── version 7: look-alike letters from another script ───────────────────────
#
# "HOME" spelled with a Cyrillic or Greek O displays as "HOME", and was grouped
# with nothing. Names are escaped here so the test reads what it sends.

CYR_O, GRK_O = "\u041e", "\u039f"   # capital O in Cyrillic and in Greek
HOME_CYR = "\u041d\u041e\u041c\u0415"  # "HOME" with every letter Cyrillic


def _lookalike(entry):
    return [i for i in entry["indicators"] if i["code"] == "lookalike_ssid"]


def test_a_cyrillic_o_in_home_is_compared_with_the_latin_home_and_marked():
    for copy in (f"H{CYR_O}ME", HOME_CYR):
        r = analyze([ap("00:BB:CC:00:00:01", "HOME", "WPA2", "Cisco", 1),
                     ap("00:BB:CC:00:00:02", "HOME", "WPA2", "Cisco", 11),
                     ap("00:BB:CC:00:00:03", copy, "WPA2", "Cisco", 6)])
        twin = r["00:BB:CC:00:00:03"]
        assert twin["peers"] == ["00:BB:CC:00:00:01", "00:BB:CC:00:00:02"], (ascii(copy), twin)
        assert _codes(twin) == ["lookalike_ssid"], (ascii(copy), twin)
        detail = twin["indicators"][0]["detail"]
        assert "Cyrillic U+041E" in detail and "'HOME'" in detail and "2 other AP(s)" in detail, detail
        assert twin["verdict"] == "SUSPECTED" and not twin["is_evil_twin"], twin
        # The network copied is not marked.
        assert not r["00:BB:CC:00:00:01"]["indicators"] and not r["00:BB:CC:00:00:02"]["indicators"], r


def test_a_greek_omicron_in_home_is_marked_likewise():
    for copy in (f"H{GRK_O}ME", "\u0397\u039f\u039c\u0395"):   # a Greek O; every letter Greek
        r = analyze([ap("00:BB:CC:00:00:01", "HOME", "WPA2", "Cisco", 1),
                     ap("00:BB:CC:00:00:02", copy, "WPA2", "Cisco", 6)])
        twin = r["00:BB:CC:00:00:02"]
        assert twin["peers"] == ["00:BB:CC:00:00:01"], (ascii(copy), twin)
        assert _codes(twin) == ["lookalike_ssid"], (ascii(copy), twin)
        assert "Greek U+039F" in twin["indicators"][0]["detail"], twin
        assert not r["00:BB:CC:00:00:01"]["indicators"], r


def test_lowercase_look_alikes_are_marked():
    pairs = [("paypal", "\u0440\u0430\u0443\u0440\u0430l"),   # all Cyrillic but the l
             ("google", "g\u043e\u043egle"),                  # two Cyrillic o
             ("apple", "\u0430\u0440\u0440l\u0435"),          # Cyrillic a, p, p, e
             ("coffee", "c\u03bfffee"),                       # Greek omicron
             ("Starbucks", "\u0405t\u0430rbu\u0441k\u0455")]  # Cyrillic S, a, c, s
    for real, copy in pairs:
        r = analyze([ap("00:BB:CC:00:00:01", real, "WPA2", "Cisco", 1),
                     ap("00:BB:CC:00:00:02", copy, "WPA2", "Cisco", 6)])
        assert _codes(r["00:BB:CC:00:00:02"]) == ["lookalike_ssid"], (real, ascii(copy), r)
        assert f"'{real}'" in r["00:BB:CC:00:00:02"]["indicators"][0]["detail"], r
        assert not r["00:BB:CC:00:00:01"]["indicators"], (real, r)


def test_a_cyrillic_or_greek_name_with_no_latin_twin_is_not_marked():
    """Russian and Greek names heard on their own, two APs each, beside a
    Cyrillic "HOME" that does have a Latin twin in the same scan: only that
    one is marked."""
    names = ["\u0420\u041e\u0421\u0410",                            # "Rosa": every letter a look-alike, read "POCA"
             "\u041f\u0440\u0438\u0432\u0435\u0442",                # "Privet"
             "\u0394\u03b9\u03ba\u03c4\u03c5\u03bf",                # "Diktyo"
             "\u041a\u0430\u0444\u0435 5G"]                         # "Kafe 5G"
    aps = [ap(f"00:BB:CC:00:{i:02X}:01", n, "WPA2", "Cisco", 1) for i, n in enumerate(names)]
    aps += [ap(f"00:BB:CC:00:{i:02X}:02", n, "WPA2", "Cisco", 6) for i, n in enumerate(names)]
    aps += [ap("00:BB:CC:00:FF:01", "HOME", "WPA2", "Cisco", 1),
            ap("00:BB:CC:00:FF:02", HOME_CYR, "WPA2", "Cisco", 6)]
    r = analyze(aps)
    for i, _ in enumerate(names):
        a, b = f"00:BB:CC:00:{i:02X}:01", f"00:BB:CC:00:{i:02X}:02"
        assert r[a]["peers"] == [b] and not r[a]["indicators"] and not r[b]["indicators"], (i, r[a], r[b])
    assert _codes(r["00:BB:CC:00:FF:02"]) == ["lookalike_ssid"], r
    assert not r["00:BB:CC:00:FF:01"]["indicators"], r


def test_identical_names_are_not_lookalikes_of_each_other():
    """Two APs both broadcasting the all-Cyrillic "HOME" are one network. Beside a
    Latin "HOME" each is marked once, against the Latin one only, and the Latin
    one is not marked even though it is the minority."""
    r = analyze([ap("00:BB:CC:00:00:01", HOME_CYR, "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", HOME_CYR, "WPA2", "Cisco", 6)])
    assert all(len(v["peers"]) == 1 and not v["indicators"] for v in r.values()), r
    r = analyze([ap("00:BB:CC:00:00:01", HOME_CYR, "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", HOME_CYR, "WPA2", "Cisco", 6),
                 ap("00:BB:CC:00:00:03", HOME_CYR, "WPA2", "Cisco", 11),
                 ap("00:BB:CC:00:00:04", "HOME", "WPA2", "Cisco", 11)])
    for b in ("00:BB:CC:00:00:01", "00:BB:CC:00:00:02", "00:BB:CC:00:00:03"):
        marks = _lookalike(r[b])
        assert len(marks) == 1 and "the name of 1 other AP(s) here ('HOME')" in marks[0]["detail"], (b, r[b])
    assert not r["00:BB:CC:00:00:04"]["indicators"], r


def test_a_mixed_script_name_imitates_the_all_cyrillic_one_but_not_the_reverse():
    r = analyze([ap("00:BB:CC:00:00:01", HOME_CYR, "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", f"H{CYR_O}ME", "WPA2", "Cisco", 6)])
    assert _codes(r["00:BB:CC:00:00:02"]) == ["lookalike_ssid"], r
    assert not r["00:BB:CC:00:00:01"]["indicators"], r


def test_look_alike_letters_combine_with_invisible_characters():
    # A Cyrillic O and a zero-width space in one name: one indicator, both named.
    r = analyze([ap("00:BB:CC:00:00:01", "HOME", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "HOME", "WPA2", "Cisco", 11),
                 ap("00:BB:CC:00:00:03", f"H{CYR_O}ME\u200b", "WPA2", "Cisco", 6)])
    twin = r["00:BB:CC:00:00:03"]
    assert _codes(twin) == ["lookalike_ssid"] and twin["score"] == 25, twin
    assert "U+041E" in twin["indicators"][0]["detail"] and "U+200B" in twin["indicators"][0]["detail"], twin
    # Beside the same look-alike without the space, both carry the indicator
    # once; the one with the space is also told apart from the other.
    r = analyze([ap("00:BB:CC:00:00:01", "HOME", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "HOME", "WPA2", "Cisco", 11),
                 ap("00:BB:CC:00:00:03", f"H{CYR_O}ME", "WPA2", "Cisco", 6),
                 ap("00:BB:CC:00:00:04", f"H{CYR_O}\u200bME", "WPA2", "Cisco", 1)])
    assert _codes(r["00:BB:CC:00:00:03"]) == ["lookalike_ssid"], r
    assert _codes(r["00:BB:CC:00:00:04"]) == ["lookalike_ssid"], r
    assert "U+200B" in r["00:BB:CC:00:00:04"]["indicators"][0]["detail"], r
    assert "U+200B" not in r["00:BB:CC:00:00:03"]["indicators"][0]["detail"], r
    assert not r["00:BB:CC:00:00:01"]["indicators"] and not r["00:BB:CC:00:00:02"]["indicators"], r
    # The Cyrillic letters reversed behind a right-to-left override display
    # as the all-Cyrillic "HOME", which reads as the Latin one.
    r = analyze([ap("00:BB:CC:00:00:01", "HOME", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "\u202e" + HOME_CYR[::-1], "WPA2", "Cisco", 6)])
    assert _codes(r["00:BB:CC:00:00:02"]) == ["lookalike_ssid"], r


def test_an_open_look_alike_of_a_secured_network_is_confirmed():
    r = analyze([ap("00:BB:CC:00:00:01", "CORP-GUEST", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "C\u041eRP-GUE\u0405T", "OPEN", "Cisco", 6)])
    twin = r["00:BB:CC:00:00:02"]
    assert {"lookalike_ssid", "open_clone_of_secured"} <= set(_codes(twin)), twin
    assert twin["verdict"] == "CONFIRMED" and twin["is_evil_twin"], twin
    assert not r["00:BB:CC:00:00:01"]["indicators"], r


def test_the_network_a_look_alike_imitates_is_not_the_one_marked():
    """Version 8. Compared across every name of one skeleton, the Latin original
    was the odd one out beside its copy: open beside a secured copy it came out
    LIKELY as an open clone, and on Cisco beside a copy on Espressif SUSPECTED
    by its vendor. It is now compared only with APs of its own name."""
    r = analyze([ap("00:BB:CC:00:00:01", "HOME", "OPEN", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", f"H{CYR_O}ME", "WPA2", "Cisco", 6)])
    real, copy = r["00:BB:CC:00:00:01"], r["00:BB:CC:00:00:02"]
    assert real["verdict"] == "CLEAR" and not real["indicators"] and not real["peers"], real
    assert _codes(copy) == ["lookalike_ssid"] and copy["peers"] == ["00:BB:CC:00:00:01"], copy

    star = "\u0405t\u0430rbu\u0441k\u0455"                 # Cyrillic S, a, c, s
    r = analyze([ap("00:BB:CC:00:00:01", "Starbucks", "OPEN", "Cisco", 1),
                 ap("24:0A:C4:00:00:02", star, "OPEN", "Espressif", 6)])
    real, copy = r["00:BB:CC:00:00:01"], r["24:0A:C4:00:00:02"]
    assert real["verdict"] == "CLEAR" and not real["indicators"], real
    assert {"lookalike_ssid", "vendor_mismatch"} <= set(_codes(copy)), copy
    assert copy["verdict"] == "SUSPECTED" and not copy["is_evil_twin"], copy


def test_the_original_is_still_judged_among_the_aps_of_its_own_name():
    # Beside a look-alike, the Latin name's own APs are compared as before: an
    # open AP among secured ones of the same Latin name is still an open clone.
    r = analyze([ap("00:BB:CC:00:00:01", "HOME", "WPA2", "Cisco", 1),
                 ap("00:BB:CC:00:00:02", "HOME", "OPEN", "Cisco", 11),
                 ap("00:BB:CC:00:00:03", f"H{CYR_O}ME", "WPA2", "Cisco", 6)])
    clone = r["00:BB:CC:00:00:02"]
    assert "open_clone_of_secured" in _codes(clone) and clone["peers"] == ["00:BB:CC:00:00:01"], clone
    assert not r["00:BB:CC:00:00:01"]["indicators"], r
    # The look-alike itself is compared with every AP it reads as, the open one included.
    assert r["00:BB:CC:00:00:03"]["peers"] == ["00:BB:CC:00:00:01", "00:BB:CC:00:00:02"], r


def test_latin_look_alikes_are_not_folded_and_case_is_kept():
    """'rn' for 'm', '0' for 'O', 'I' for 'l' are how ordinary names are
    written. A Cyrillic a in the same scan is still caught."""
    pairs = [("Barn", "Bam"), ("C0RP", "CORP"), ("WIFI", "WlFl"), ("vvave", "wave")]
    aps = []
    for i, (x, y) in enumerate(pairs):
        aps += [ap(f"00:BB:CC:00:{i:02X}:01", x, "WPA2", "Cisco", 1),
                ap(f"00:BB:CC:00:{i:02X}:02", y, "WPA2", "Cisco", 6)]
    aps += [ap("00:BB:CC:00:FF:01", "Farm", "WPA2", "Cisco", 1),
            ap("00:BB:CC:00:FF:02", "F\u0430rm", "WPA2", "Cisco", 6),
            # Cyrillic small o is "o", not "O": a case difference is kept.
            ap("00:BB:CC:00:FE:01", "HOME", "WPA2", "Cisco", 1),
            ap("00:BB:CC:00:FE:02", "H\u043eME", "WPA2", "Cisco", 6)]
    r = analyze(aps)
    for i, _ in enumerate(pairs):
        a, b = f"00:BB:CC:00:{i:02X}:01", f"00:BB:CC:00:{i:02X}:02"
        assert not r[a]["peers"] and not r[b]["peers"], (pairs[i], r[a], r[b])
        assert not r[a]["indicators"] and not r[b]["indicators"], (pairs[i], r[a], r[b])
    assert _codes(r["00:BB:CC:00:FF:02"]) == ["lookalike_ssid"], r
    assert not r["00:BB:CC:00:FE:02"]["peers"] and not r["00:BB:CC:00:FE:02"]["indicators"], r


def test_the_look_alike_table_is_cyrillic_and_greek_onto_one_ascii_letter():
    import unicodedata
    from scanner.evil_twin import _LOOKALIKE_LATIN
    assert 60 <= len(_LOOKALIKE_LATIN) <= 120, len(_LOOKALIKE_LATIN)
    for c, latin in _LOOKALIKE_LATIN.items():
        assert 0x370 <= ord(c) <= 0x52F and unicodedata.category(c).startswith("L"), hex(ord(c))
        assert unicodedata.normalize("NFKC", c) == c, hex(ord(c))
        assert len(latin) == 1 and latin.isascii() and latin.isalpha(), (hex(ord(c)), latin)
    shown = set(_LOOKALIKE_LATIN)
    for c in "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u04cf" \
             "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0405\u0406\u0408" \
             "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7" \
             "\u03bf\u03bd\u03b9":
        assert c in shown, hex(ord(c))


# ── version 9: names in another code page, and every invisible character ────
#
# An SSID whose octets were not UTF-8 reached the scorer with each unreadable
# octet run replaced by U+FFFD, so two different Thai names in TIS-620 were one
# name; and a variation selector or a Hangul filler, which are not category Cf,
# made a copy of "CORP-GUEST" that was compared with nothing. Made-up names,
# run through the WLAN API's row as a scan reads them.

def _heard(bssid, octets, encryption="WPA2", channel=6):
    """An AP as the survey caches it, its name read from `octets` by the WLAN API path."""
    from scanner import wlan_api
    row = wlan_api.row_from_bss(bytes.fromhex(bssid.replace(":", "")), octets, 7, 2_437_000, 0x11, b"")
    return dict(ap(bssid, row["ssid"], encryption, "Cisco", channel), _ssid_not_utf8=row["_ssid_not_utf8"])


def test_two_thai_names_in_tis_620_are_two_networks():
    """Open beside secured under one U+FFFD name, the open one was flagged as
    an evil twin of a network it has nothing to do with."""
    for a, b, codec in (("ร้านข้าว", "ร้านซ่อม", "tis-620"), ("花店", "网吧", "gbk")):
        r = analyze([_heard("00:00:5E:00:53:01", a.encode(codec), "WPA2", 1),
                     _heard("00:00:5E:00:53:02", b.encode(codec), "OPEN", 6)])
        assert all(not v["peers"] and v["verdict"] == "CLEAR" for v in r.values()), (codec, r)


def test_the_same_octets_in_another_code_page_are_still_compared():
    name = "ร้านข้าว".encode("tis-620")
    r = analyze([_heard("00:00:5E:00:53:01", name, "WPA2", 1),
                 _heard("00:00:5E:00:53:02", name, "WPA2", 11),
                 _heard("00:00:5E:00:53:03", name, "OPEN", 6)])
    clone = r["00:00:5E:00:53:03"]
    assert clone["peers"] == ["00:00:5E:00:53:01", "00:00:5E:00:53:02"], clone
    assert "open_clone_of_secured" in _codes(clone) and clone["is_evil_twin"], clone
    assert not r["00:00:5E:00:53:01"]["indicators"], r


def test_a_name_in_another_code_page_is_not_folded_or_read_for_look_alikes():
    """One character per octet, so folding it is folding octets: TIS-620 0xAD
    (a Thai letter) is the soft hyphen U+00AD, which was dropped, and 0xB9 and
    0xB3 (two more) are superscript one and three, which NFKC makes digits."""
    pairs = [("หญิง", "หิง"), ("บ้านณ", "บ้าน3")]
    for a, b in pairs:
        r = analyze([_heard("00:00:5E:00:53:01", a.encode("tis-620"), "WPA2", 1),
                     _heard("00:00:5E:00:53:02", b.encode("tis-620"), "WPA2", 6)])
        assert all(not v["peers"] and not v["indicators"] for v in r.values()), (a, b, r)
    # Nor is it compared with a UTF-8 name that is the same string: Latin-1
    # "Café" (octet E9) beside UTF-8 "Café" (C3 A9).
    r = analyze([_heard("00:00:5E:00:53:01", "Café".encode("latin-1"), "WPA2", 1),
                 _heard("00:00:5E:00:53:02", "Café".encode("utf-8"), "OPEN", 6)])
    assert all(not v["peers"] and v["verdict"] == "CLEAR" for v in r.values()), r
    assert any("TIS-620" in s for s in describe_methodology()["limitations"])


def test_a_copy_with_a_variation_selector_or_a_hangul_filler_is_compared_and_marked():
    for copy, code in (("CORP-GUEST\ufe0f", "U+FE0F"), ("CORP-GUEST\U000e0100", "U+E0100"),
                       ("CORP\u034f-GUEST", "U+034F"), ("CORP-GUEST\u3164", "U+3164"),
                       ("\u115fCORP-GUEST", "U+115F"), ("CORP-\u1160GUEST", "U+1160"),
                       ("CORP-GUEST\uffa0", "U+FFA0"), ("CORP-\u17b4GUEST", "U+17B4"),
                       ("CORP-GUEST\u180b", "U+180B"), ("CORP-GUEST\u180f", "U+180F")):
        r = analyze([ap("00:00:5E:00:53:01", "CORP-GUEST", "WPA2", "Cisco", 1),
                     ap("00:00:5E:00:53:02", "CORP-GUEST", "WPA2", "Cisco", 11),
                     ap("00:00:5E:00:53:03", copy, "WPA2", "Cisco", 6)])
        twin = r["00:00:5E:00:53:03"]
        assert twin["peers"] == ["00:00:5E:00:53:01", "00:00:5E:00:53:02"], (ascii(copy), twin)
        assert _codes(twin) == ["lookalike_ssid"], (ascii(copy), twin)
        assert f"invisible characters ({code})" in twin["indicators"][0]["detail"], (ascii(copy), twin)
        assert twin["verdict"] == "SUSPECTED" and not twin["is_evil_twin"], twin
        assert not r["00:00:5E:00:53:01"]["indicators"] and not r["00:00:5E:00:53:02"]["indicators"], r


def test_the_braille_blank_reads_as_a_space():
    r = analyze([ap("00:00:5E:00:53:01", "CORP GUEST", "WPA2", "Cisco", 1),
                 ap("00:00:5E:00:53:02", "CORP GUEST", "WPA2", "Cisco", 11),
                 ap("00:00:5E:00:53:03", "CORP\u2800GUEST", "OPEN", "Cisco", 6)])
    twin = r["00:00:5E:00:53:03"]
    assert {"lookalike_ssid", "open_clone_of_secured"} <= set(_codes(twin)), twin
    assert "U+2800" in [i for i in twin["indicators"] if i["code"] == "lookalike_ssid"][0]["detail"], twin
    # A name of blanks and fillers alone is no name, as one of invisible characters is not.
    for blank in ("\u2800", "\u3164", "\u2800\ufe0f", "\uffa0\u115f"):
        r = analyze([ap("00:00:5E:00:53:01", blank, "WPA2", "Cisco", 1),
                     ap("00:00:5E:00:53:02", blank + blank, "OPEN", "Cisco", 6)])
        assert all(not v["peers"] and v["verdict"] == "CLEAR" for v in r.values()), (ascii(blank), r)


def test_thai_vowel_and_tone_marks_are_kept_and_names_group_as_before():
    """They are category Mn, as the variation selectors are: the invisible
    characters are listed, not taken by category."""
    import unicodedata
    from scanner.evil_twin import _ssid_key
    for name in ("บ้านน้ำใส", "ร้านกาแฟ", "ที่นี่", "สวัสดีครับ"):
        assert _ssid_key(name) == unicodedata.normalize("NFKC", name), name
        marks = [c for c in name if unicodedata.category(c) == "Mn"]
        assert marks and all(c in _ssid_key(name) for c in marks), name
    # With and without a tone mark are two names; each groups with itself, and
    # a copy with a variation selector added is still compared and marked.
    aps = [ap("00:00:5E:00:53:01", "บ้าน", "WPA2", "Cisco", 1),
           ap("00:00:5E:00:53:02", "บ้าน", "WPA2", "Cisco", 6),
           ap("00:00:5E:00:53:11", "บาน", "WPA2", "Cisco", 1),
           ap("00:00:5E:00:53:12", "บาน", "WPA2", "Cisco", 6),
           ap("00:00:5E:00:53:21", "ร้านกาแฟ", "WPA2", "Cisco", 1),
           ap("00:00:5E:00:53:22", "ร้านกาแฟ", "WPA2", "Cisco", 11),
           ap("00:00:5E:00:53:23", "ร้านกาแฟ\ufe0f", "WPA2", "Cisco", 6)]
    r = analyze(aps)
    assert r["00:00:5E:00:53:01"]["peers"] == ["00:00:5E:00:53:02"], r
    assert r["00:00:5E:00:53:11"]["peers"] == ["00:00:5E:00:53:12"], r
    assert all(not r[b]["indicators"] for b in ("00:00:5E:00:53:01", "00:00:5E:00:53:02",
                                                "00:00:5E:00:53:11", "00:00:5E:00:53:12",
                                                "00:00:5E:00:53:21", "00:00:5E:00:53:22")), r
    assert _codes(r["00:00:5E:00:53:23"]) == ["lookalike_ssid"], r


# ── version 10: an invisible character between a letter and its accent ─────
#
# They were removed after NFKC, so a combining grapheme joiner, a variation
# selector or a zero-width joiner between "e" and U+0301 had already stopped
# NFKC composing the two: the copy kept "e" + U+0301 where the real name has
# U+00E9, the same "Café-STAFF" on screen and a key of its own. Made-up names.

def test_an_invisible_character_between_a_letter_and_its_accent_does_not_hide_a_copy():
    from scanner.evil_twin import _ssid_key
    real = "Caf\u00e9-STAFF"
    control = None
    for joiner in ("", "\u034f", "\ufe0f", "\u200d", "\u200b", "\U000e0100"):
        copy = "Cafe" + joiner + "\u0301-STAFF"
        assert _ssid_key(copy) == _ssid_key(real) == real, ascii(copy)
        r = analyze([ap("00:00:5E:00:53:01", real, "WPA2", "Cisco", 1),
                     ap("00:00:5E:00:53:02", real, "WPA2", "Cisco", 11),
                     ap("00:00:5E:00:53:03", copy, "OPEN", "Tp-Link Technologies Co.,Ltd.", 6)])
        twin = r["00:00:5E:00:53:03"]
        assert twin["peers"] == ["00:00:5E:00:53:01", "00:00:5E:00:53:02"], (ascii(copy), twin)
        assert twin["verdict"] == "CONFIRMED" and twin["is_evil_twin"], (ascii(copy), twin)
        # As the copy without the joiner reads: the same score, the same indicators.
        control = control or twin
        assert twin["score"] == control["score"] and _codes(twin) == _codes(control), (ascii(copy), twin)
        assert "open_clone_of_secured" in _codes(twin) and "lookalike_ssid" in _codes(twin), twin
        assert not r["00:00:5E:00:53:01"]["indicators"] and not r["00:00:5E:00:53:02"]["indicators"], r


def test_thai_names_key_as_in_version_9_unless_an_invisible_character_split_their_marks():
    """Folding again changes nothing for a name without an invisible character
    (NFKC twice is NFKC once), so Thai names, whose marks are kept, group as
    before. With an invisible character between two marks, the marks are put in
    the order they would have had without it, as they display."""
    import unicodedata
    from scanner.evil_twin import _ssid_key, _invisible, _BLANK

    def v9(ssid):
        # Version 9's key, for names with no right-to-left override.
        folded = unicodedata.normalize("NFKC", ssid)
        return "".join(_BLANK.get(c, c) for c in folded if not _invisible(c)).strip()

    for name in ("บ้านน้ำใส", "ร้านกาแฟ", "ที่นี่", "สวัสดีครับ", "น้ำ", "กุ้ง", "ฤๅษี", "ร้านข้าว 5G",
                 "ร้านกาแฟ\ufe0f", "\u200bบ้าน", "บ้าน\u2800สวน"):
        assert _ssid_key(name) == v9(name), name
    # A zero-width joiner between a tone mark and a vowel below: without it NFKC
    # puts the vowel (class 103) before the tone mark (class 107).
    assert _ssid_key("ก\u0e48\u200d\u0e38") == _ssid_key("ก\u0e38\u0e48") == unicodedata.normalize("NFKC", "ก\u0e48\u0e38")


def test_the_invisible_characters_are_unicode_s_default_ignorable_list():
    """DerivedCoreProperties.txt, Unicode 16.0: 4174 code points, none of them a
    letter or mark of a script a name is written in."""
    from scanner.evil_twin import _IGNORABLE
    every = "".join(map(chr, range(0x110000)))
    assert len(_IGNORABLE.findall(every)) == 4174
    for c in ("\u0e31", "\u0e34", "\u0e47", "\u0e48", "\u0e49", "\u0e4c", "\u0301", "\u093f", "\u2800", " "):
        assert not _IGNORABLE.match(c), hex(ord(c))


# ── version 11: control characters, an estate being renewed, unknown security ─

def test_a_copy_with_a_control_character_in_its_name_is_compared_and_marked():
    """An open "KESTREL" plus U+0001 or U+007F was CLEAR beside the secured one."""
    for copy in ("KESTREL\x01", "KESTREL\x7f", "KES\x02TREL", "\x1bKESTREL", "KESTREL\x9f"):
        r = analyze([ap("00:00:5E:00:53:01", "KESTREL", "WPA2", "Cisco", 1),
                     ap("00:00:5E:00:53:02", copy, "OPEN", "Cisco", 6)])
        clone = r["00:00:5E:00:53:02"]
        assert _codes(clone)[:2] == ["open_clone_of_secured", "lookalike_ssid"], (ascii(copy), clone)
        assert clone["verdict"] == "CONFIRMED", clone
        hidden = next(c for c in copy if c not in "KESTREL")
        assert f"U+{ord(hidden):04X}" in clone["indicators"][1]["detail"], clone
        assert not r["00:00:5E:00:53:01"]["indicators"], r


def test_a_tab_or_line_break_in_a_name_reads_as_a_space():
    for blank in "\t\n\r":
        r = analyze([ap("00:00:5E:00:53:01", "KESTREL GUEST", "WPA2", "Cisco", 1),
                     ap("00:00:5E:00:53:02", f"KESTREL{blank}GUEST", "OPEN", "Cisco", 6),
                     ap("00:00:5E:00:53:03", "KESTRELGUEST", "WPA2", "Cisco", 11)])
        assert r["00:00:5E:00:53:02"]["verdict"] == "CONFIRMED", r
        assert r["00:00:5E:00:53:02"]["peers"] == ["00:00:5E:00:53:01"], r


def test_a_name_in_another_code_page_keeps_its_control_octets():
    """GBK uses 0x81-0x9F, which are control characters only when listed one per octet."""
    a, b = "\x85\xc0\x81\xb6", "\x86\xc0\x81\xb6"
    r = analyze([dict(ap("00:00:5E:00:53:01", a, "WPA2", "Cisco", 1), _ssid_not_utf8=True),
                 dict(ap("00:00:5E:00:53:02", b, "OPEN", "Cisco", 6), _ssid_not_utf8=True)])
    assert all(v["verdict"] == "CLEAR" and not v["peers"] for v in r.values()), r


def _three(wpa_bssid="02:00:5E:00:53:03", wpa_vendor="Cisco", **extra):
    return [ap("02:00:5E:00:53:01", "KESTREL", "WPA3", "Cisco", 1),
            ap("06:00:5E:00:53:02", "KESTREL", "WPA2", "Cisco", 6),
            {**ap(wpa_bssid, "KESTREL", "WPA", wpa_vendor, 11), **extra}]


def test_wpa_wpa2_and_wpa3_under_one_name_is_an_estate_being_renewed():
    """Each pair was accepted, and the three together made WPA2 score 25 and
    WPA 30 where the BSSIDs are locally administered."""
    r = analyze(_three())
    assert all(v["verdict"] == "CLEAR" and _codes(v) == ["oui_randomized"] for v in r.values()), r
    ordinary = [dict(a, bssid="00" + a["bssid"][2:]) for a in _three()]
    assert all(not v["indicators"] for v in analyze(ordinary).values())


def test_a_twin_in_a_renewed_estate_is_still_caught():
    # A WPA copy on other hardware, as it is beside WPA3 alone.
    wpa = analyze(_three("00:11:22:00:53:03", "TP-Link"))["00:11:22:00:53:03"]
    assert _codes(wpa) == ["vendor_mismatch", "encryption_downgrade"] and wpa["verdict"] == "LIKELY", wpa
    # A brought-up copy on a made-up address.
    fresh = [dict(a, _tsf_uptime_s=9 * 86400) for a in _three()]
    fresh[2]["_tsf_uptime_s"] = 300
    assert analyze(fresh)["02:00:5E:00:53:03"]["verdict"] == "SUSPECTED"
    # An open copy.
    r = analyze(_three() + [ap("00:00:5E:00:53:04", "KESTREL", "OPEN", "Cisco", 6)])
    assert "open_clone_of_secured" in _codes(r["00:00:5E:00:53:04"]) and r["00:00:5E:00:53:04"]["is_evil_twin"], r


def test_wpa_beside_wpa3_with_no_wpa2_is_still_a_downgrade():
    r = analyze([ap("00:00:5E:00:53:01", "KESTREL", "WPA3", "Cisco", 1),
                 ap("02:00:5E:00:53:02", "KESTREL", "WPA", "Cisco", 6)])
    assert "encryption_downgrade" in _codes(r["02:00:5E:00:53:02"]), r
    assert ["WPA", "WPA2", "WPA3"] in describe_methodology()["legitimate_encryption_pairs"]


def test_an_unread_security_is_not_the_weaker_side_of_a_split():
    for unread in (None, "", "UNKNOWN"):
        r = analyze([ap("00:00:5E:00:53:01", "KESTREL", "WPA3", "Cisco", 1),
                     ap("00:00:5E:00:53:02", "KESTREL", "WPA", "Cisco", 6),
                     ap("02:00:5E:00:53:03", "KESTREL", unread, "Cisco", 11)])
        assert _codes(r["02:00:5E:00:53:03"]) == ["oui_randomized"], (unread, r)
        # Two makers, one security unread: which is the estate is not known, so
        # neither is taken for it.
        r = analyze([ap("00:00:5E:00:53:01", "KESTREL", "WPA2", "Cisco", 1),
                     ap("00:11:22:00:53:02", "KESTREL", unread, "TP-Link", 6)])
        assert [_codes(v) for v in r.values()] == [["vendor_mismatch"]] * 2, (unread, r)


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
