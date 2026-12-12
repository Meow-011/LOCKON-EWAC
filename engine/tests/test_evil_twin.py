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


# ── version 4: what a real survey turned up ─────────────────────────────────
#
# A TP-Link mesh at one house came out as two LIKELY evil twins and four
# SUSPECTED: one company under two vendor names, a mesh node's locally
# administered BSSID counted twice, and mesh nodes sharing a channel by design.

def test_a_mesh_from_one_company_under_two_vendor_names_is_clear():
    aps = [
        ap("1C:3B:F3:D9:8C:36", "HOME-MESH", "WPA2", "Tp-Link Technologies Co.,Ltd.", 3, -70),
        ap("1C:3B:F3:D9:8C:37", "HOME-MESH", "WPA2", "Tp-Link Technologies Co.,Ltd.", 44, -72),
        ap("60:83:E7:D7:47:96", "HOME-MESH", "WPA2", "TP-Link Corporation Limited", 3, -60),
        ap("60:83:E7:D7:47:97", "HOME-MESH", "WPA2", "TP-Link Corporation Limited", 44, -62),
        ap("3E:64:A1:A4:EA:2F", "HOME-MESH", "WPA2", "Randomized (Local)", 44, -61),
    ]
    r = analyze(aps)
    assert all(v["verdict"] == "CLEAR" for v in r.values()), \
        {b: (v["verdict"], [i["code"] for i in v["indicators"]]) for b, v in r.items()}


def test_a_locally_administered_bssid_is_not_also_a_vendor_mismatch():
    aps = [
        ap("1C:3B:F3:00:00:01", "HOME", "WPA2", "Tp-Link Technologies Co.,Ltd.", 44, -70),
        ap("60:83:E7:00:00:02", "HOME", "WPA2", "Netgear", 1, -70),
        ap("3E:64:A1:A4:EA:2F", "HOME", "WPA2", "Randomized (Local)", 44, -40),
    ]
    codes = [i["code"] for i in analyze(aps)["3E:64:A1:A4:EA:2F"]["indicators"]]
    assert "vendor_mismatch" not in codes and "channel_conflict" not in codes, codes


def test_a_router_with_another_makers_extender_is_at_most_suspected():
    """Same SSID, same channel, another vendor, much closer: in its beacons an
    extender is exactly what a clone looks like, so it is not called one."""
    aps = [
        ap("9C:8C:D8:00:92:E0", "OFFICE", "WPA2", "Hewlett Packard Enterprise", 11, -85),
        ap("F4:28:53:A8:69:6C", "OFFICE", "WPA2", "Zioncom Electronics (Shenzhen) Ltd.", 11, -45),
    ]
    r = analyze(aps)
    ext = r["F4:28:53:A8:69:6C"]
    assert ext["verdict"] == "SUSPECTED" and not ext["is_evil_twin"], ext
    assert ext["score"] >= 45, "the indicators are still reported, with their weights"


def test_an_open_copy_of_a_secured_network_is_still_an_evil_twin():
    aps = [
        ap("9C:8C:D8:00:92:E0", "OFFICE", "WPA2", "Hewlett Packard Enterprise", 11, -85),
        ap("F6:28:53:A8:69:6C", "OFFICE", "OPEN", "Randomized (Local)", 11, -45),
    ]
    v = analyze(aps)["F6:28:53:A8:69:6C"]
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
    assert m["version"] == 4
    assert set(m["capped_at_suspected_without"]) == {
        "open_clone_of_secured", "encryption_downgrade", "unexpected_encryption_split"}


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
