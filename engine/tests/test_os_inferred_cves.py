"""
Advisories that cannot be matched from a banner, and must not be asserted as if
they were.

SMB and RDP do not publish a patch level, so EternalBlue and BlueKeep can only
be inferred from the Windows version plus an open port. That is a weaker claim
than a version match, and the difference has to survive to the report: a fully
patched Windows 7 is not vulnerable to either, and this check cannot tell the
difference.

This knowledge used to live in `IntrusionPage.tsx` as a private table. An
operator saw "CVE-2019-0708 BlueKeep CRITICAL" on screen and the exported report
said nothing about it, because the engine's matcher never produced it.

It then moved here and still could never fire. It matched "windows 7", "xp",
"server 2003" and "server 2008" against the host's `os`, which comes from
`determine_os` -- and that only ever says "Windows" or "Windows Server ...", with
no release in it. The tests fed "Windows 7" in directly, a string the scanner
never produced, so they passed over a dead path. The inference now reads the
one place the sweep has a real Windows version: the NT version a host's SMB
service volunteers in its NTLM challenge ("Windows 6.1 build 7601"), which a
DEEP sweep reads from every host with 445 open.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.cve_db import (  # noqa: E402
    OS_INFERRED_CVES,
    annotate_host_inferences,
    infer_os_cves,
)

WIN7 = "Windows 6.1 build 7601"
XP = "Windows 5.1 build 2600"
SERVER_2008 = "Windows 6.0 build 6002"
WIN10 = "Windows 10.0 build 19045"
SERVER_2012 = "Windows 6.2 build 9200"


def test_a_legacy_windows_with_smb_open_is_flagged():
    hits = infer_os_cves(WIN7, 445)
    assert [h["cve"] for h in hits] == ["CVE-2017-0144"]


def test_a_legacy_windows_with_rdp_open_is_flagged():
    assert [h["cve"] for h in infer_os_cves(XP, 3389)] == ["CVE-2019-0708"]
    assert [h["cve"] for h in infer_os_cves(SERVER_2008, 3389)] == ["CVE-2019-0708"]


def test_a_modern_windows_is_not_flagged():
    assert infer_os_cves(WIN10, 445) == []
    assert infer_os_cves(SERVER_2012, 3389) == []


def test_what_determine_os_says_is_never_enough():
    """The dead path, pinned shut: the OS guess carries no release, and a
    release must not be guessed from it."""
    for guess in ("Windows", "Windows Server", "Windows Server (Domain Controller)",
                  "Windows Server (Web / IIS)", "Linux/Unix", "Network Router"):
        assert infer_os_cves(guess, 445) == [], guess
        assert infer_os_cves(guess, 3389) == [], guess


def test_an_undetermined_version_is_never_flagged():
    # Guessing here would put a CRITICAL advisory against every host whose
    # fingerprint failed, which is the opposite of what an unknown means.
    for value in (None, "", "   ", "Unknown", "unknown device", "UNKNOWN", "Windows x.y"):
        assert infer_os_cves(value, 445) == [], repr(value)


def test_a_port_with_no_inference_rule_yields_nothing():
    assert infer_os_cves(WIN7, 22) == []
    assert infer_os_cves(WIN7, 80) == []


def test_every_hit_is_marked_inferred_and_says_what_it_rests_on():
    # The flag is what the risk rule set reads to report SUSPECTED instead of
    # LIKELY; the basis is what a reader needs to judge it.
    for port in OS_INFERRED_CVES:
        for hit in infer_os_cves(WIN7, port):
            assert hit["inferred"] is True
            assert WIN7 in hit["inferred_from"] and "Windows 7" in hit["inferred_from"], hit
            assert len(hit.get("basis", "")) > 60
            # The basis has to state that a host which took the fix is not
            # affected, because that is the whole limitation of this inference.
            assert "not affected" in hit["basis"].lower()


def test_the_matching_machinery_does_not_leak_into_the_emitted_entry():
    for hit in infer_os_cves(WIN7, 445):
        assert "max_nt_version" not in hit


def test_the_shared_table_is_never_mutated():
    before = OS_INFERRED_CVES[445][0].copy()
    hit = infer_os_cves(WIN7, 445)[0]
    hit["severity"] = "MUTATED"
    hit["cve"] = "CVE-0000-0000"
    assert OS_INFERRED_CVES[445][0] == before


def test_annotate_adds_to_the_right_port_only():
    host = {
        "os": "Windows",
        "open_ports": [{"port": 445}, {"port": 3389}, {"port": 22}, {"port": 80}],
    }
    annotate_host_inferences(host, smb_os_version=WIN7)
    by_port = {p["port"]: [c["cve"] for c in p.get("cves", [])] for p in host["open_ports"]}
    assert by_port == {
        445: ["CVE-2017-0144"],
        3389: ["CVE-2019-0708"],
        22: [],
        80: [],
    }


def test_annotate_without_smb_evidence_adds_nothing():
    host = {"os": "Windows", "open_ports": [{"port": 445}, {"port": 3389}]}
    annotate_host_inferences(host)
    assert all("cves" not in p for p in host["open_ports"]), host


def test_annotate_keeps_a_real_banner_match_and_does_not_duplicate_it():
    host = {
        "os": "Windows",
        "open_ports": [{
            "port": 445,
            "cves": [{"cve": "CVE-2017-0144", "severity": "CRITICAL", "version_match": "exact"}],
        }],
    }
    annotate_host_inferences(host, smb_os_version=WIN7)
    cves = host["open_ports"][0]["cves"]
    assert len(cves) == 1
    assert cves[0].get("version_match") == "exact"
    assert "inferred" not in cves[0]


def test_annotate_appends_beside_an_unrelated_banner_match():
    host = {
        "os": "Windows",
        "open_ports": [{"port": 445, "cves": [{"cve": "CVE-2020-1472", "severity": "CRITICAL"}]}],
    }
    annotate_host_inferences(host, smb_os_version=WIN7)
    assert [c["cve"] for c in host["open_ports"][0]["cves"]] == ["CVE-2020-1472", "CVE-2017-0144"]


def test_a_udp_port_is_not_inferred_against():
    host = {"os": "Windows", "open_ports": [{"port": 445, "protocol": "UDP"}]}
    annotate_host_inferences(host, smb_os_version=WIN7)
    assert "cves" not in host["open_ports"][0]


def test_annotate_survives_a_host_with_nothing_in_it():
    for host in ({}, {"os": None}, {"os": "Windows", "open_ports": None}, {"open_ports": []}):
        annotate_host_inferences(host, smb_os_version=WIN7)  # must not raise


# -- The sweep reads the evidence and uses it ----------------------------------

def _deep_sweep_of_one_host(open_tcp, ntlm_info, smbv1=None, smbv1_asked=None, signing=None):
    """Run scan_host in DEEP mode with every network touch stubbed. Returns the emitted host."""
    from scanner.lan import LANScanner
    from scanner import smb_enum

    emitted = []

    class _IPC:
        def emit(self, event, data):
            if event == "intrusion_host_found":
                emitted.append(data)

    s = LANScanner(_IPC())
    s.scan_port = lambda ip, port, out, lock, timeout=None: (
        out.append({"port": port, "banner": ""}) if port in open_tcp else None)
    s.get_mac_and_vendor = lambda ip: ("00:11:22:33:44:55", None)
    s.probe_ttl = lambda ip: 128
    s._reverse_dns = lambda ip: None
    s._scan_udp_port = lambda *a, **k: None
    asked = []
    original = smb_enum.SMBEnumerator._ntlm_info_and_signing
    original_v1 = smb_enum.SMBEnumerator._check_smbv1

    def fake_ntlm(self, ip, port):
        asked.append((ip, port))
        return dict(ntlm_info), signing

    def fake_v1(self, ip, port):
        if smbv1_asked is not None:
            smbv1_asked.append((ip, port))
        return smbv1, "stubbed"

    smb_enum.SMBEnumerator._ntlm_info_and_signing = fake_ntlm
    smb_enum.SMBEnumerator._check_smbv1 = fake_v1
    try:
        s.scan_host("10.0.0.7", "DEEP")
    finally:
        smb_enum.SMBEnumerator._ntlm_info_and_signing = original
        smb_enum.SMBEnumerator._check_smbv1 = original_v1
        if s._port_pool is not None:
            s._port_pool.shutdown(wait=False)
    assert len(emitted) == 1, emitted
    return emitted[0], asked


def test_a_deep_sweep_infers_eternalblue_from_the_smb_version_it_read():
    host, asked = _deep_sweep_of_one_host({135, 139, 445, 3389}, {"os_version": WIN7})
    assert asked == [("10.0.0.7", 445)], asked
    by_port = {p["port"]: [c["cve"] for c in p.get("cves", [])]
               for p in host["open_ports"] if p.get("protocol") != "UDP"}
    assert by_port[445] == ["CVE-2017-0144"], by_port
    assert by_port[3389] == ["CVE-2019-0708"], by_port


def test_a_deep_sweep_of_a_current_windows_infers_nothing():
    host, _ = _deep_sweep_of_one_host({445, 3389}, {"os_version": WIN10})
    assert not any(p.get("cves") for p in host["open_ports"]), host["open_ports"]


def test_a_host_without_smb_is_not_asked_and_not_flagged():
    host, asked = _deep_sweep_of_one_host({3389}, {"os_version": WIN7})
    assert asked == [], "no SMB service, so nothing to read the version from"
    assert not any(p.get("cves") for p in host["open_ports"]), host["open_ports"]


# -- EternalBlue needs SMBv1, and a DEEP sweep now asks -------------------------
#
# The inference stood on the Windows version alone, so a Windows 7 host with
# SMBv1 switched off -- the standard hardening, and what Microsoft's own
# guidance has said since 2017 -- was still reported CRITICAL for EternalBlue.
# The sweep now asks the host whether it accepts SMBv1, and a measured refusal
# drops the advisory. "Could not be asked" changes nothing.

def test_a_measured_smbv1_refusal_drops_eternalblue_only():
    assert infer_os_cves(WIN7, 445, smbv1_enabled=False) == []
    # BlueKeep is an RDP flaw; SMBv1 says nothing about it.
    assert [h["cve"] for h in infer_os_cves(WIN7, 3389, smbv1_enabled=False)] == ["CVE-2019-0708"]


def test_an_unanswered_smbv1_question_keeps_the_inference():
    assert [h["cve"] for h in infer_os_cves(WIN7, 445, smbv1_enabled=None)] == ["CVE-2017-0144"]


def test_an_accepted_smbv1_is_named_in_the_basis():
    hit = infer_os_cves(WIN7, 445, smbv1_enabled=True)[0]
    assert "accept an SMBv1 negotiate" in hit["basis"], hit["basis"]
    assert "requires_smbv1" not in hit, "matching machinery must not leak into the entry"


def test_a_deep_sweep_drops_eternalblue_when_the_host_refuses_smbv1():
    asked = []
    host, _ = _deep_sweep_of_one_host({445, 3389}, {"os_version": WIN7},
                                      smbv1=False, smbv1_asked=asked)
    assert asked == [("10.0.0.7", 445)], asked
    by_port = {p["port"]: [c["cve"] for c in p.get("cves", [])]
               for p in host["open_ports"] if p.get("protocol") != "UDP"}
    assert by_port[445] == [], by_port
    assert by_port[3389] == ["CVE-2019-0708"], by_port


# -- Every DEEP host with 445 open is asked about signing and SMBv1 -------------
#
# SMBv1 was asked only when the Windows version was old enough to raise
# EternalBlue, and signing not at all, so a sweep reported neither: a Windows 10
# file server accepting SMBv1 with signing not required came back clean unless
# the operator opened it in the on-demand SMB check. Both are read for every
# host with 445 open now, and reported in the shape that check reports them.

def test_a_deep_sweep_asks_a_current_windows_about_smbv1_and_reports_it():
    asked = []
    host, _ = _deep_sweep_of_one_host({445}, {"os_version": WIN10, "computer_name": "FILES01"},
                                      smbv1=True, smbv1_asked=asked, signing=True)
    assert asked == [("10.0.0.7", 445)], asked
    assert host["smb"] == {"port": 445, "signing_required": True, "smbv1_enabled": True,
                           "smbv1_note": "stubbed", "computer_name": "FILES01",
                           "os_version": WIN10}, host["smb"]
    # A current Windows still infers nothing: SMBv1 alone is not EternalBlue.
    assert not any(p.get("cves") for p in host["open_ports"]), host["open_ports"]


def test_a_deep_sweep_reports_signing_not_required():
    host, _ = _deep_sweep_of_one_host({445}, {"os_version": SERVER_2012}, smbv1=False, signing=False)
    assert host["smb"]["signing_required"] is False, host["smb"]
    assert host["smb"]["smbv1_enabled"] is False, host["smb"]


def test_a_deep_sweep_that_read_neither_answer_carries_no_smb_record():
    # Nothing to score, and an empty record would read as a clean answer.
    host, asked = _deep_sweep_of_one_host({445}, {}, smbv1=None, signing=None)
    assert asked == [("10.0.0.7", 445)], asked
    assert "smb" not in host, host


def test_a_host_without_smb_carries_no_smb_record():
    host, _ = _deep_sweep_of_one_host({3389}, {"os_version": WIN7}, smbv1=True, signing=False)
    assert "smb" not in host, host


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
