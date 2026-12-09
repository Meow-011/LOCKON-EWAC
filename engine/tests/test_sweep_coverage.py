"""
What a LAN sweep says it covered, when it did not finish or could not see.

    python engine/tests/test_sweep_coverage.py

Why this exists.

A sweep's coverage figures are what a report's "nothing found" rests on, so a
figure that overstates coverage turns addresses nobody contacted into a clean
result. These pin the cases where that happened:

  * A stopped sweep reported every planned address as probed: `scanned_count`,
    progress 100 and `addresses_probed_all_subnets` were the plan, not the work.
  * A secondary subnet's "stopped after N of M" and error restatements carried
    no `addresses_in_range`. The UI keeps one scope per subnet and replaces it
    with the latest, so the subnet then read as having nothing in range.

No network: every probe is stubbed.
"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logging  # noqa: E402

import scanner.lan as lanmod  # noqa: E402
from scanner.lan import LANScanner  # noqa: E402

# The failed-subnet case logs its traceback on purpose; it is not a test failure.
logging.getLogger("ewac.lan").setLevel(logging.CRITICAL)


class _IPC:
    def __init__(self):
        self.emitted = []
        self._lock = threading.Lock()

    def emit(self, event, data=None):
        with self._lock:
            self.emitted.append((event, data))

    def named(self, event):
        with self._lock:
            return [d for e, d in self.emitted if e == event]


def _sweeper(stop_on_call=None, raise_on_call=None):
    """
    A scanner whose discovery says every address answered ARP and whose host probe
    is a stub. The stub stops the run on call `stop_on_call` (inside the host, as an
    operator pressing Stop mid-host would) or raises on `raise_on_call`.
    """
    ipc = _IPC()
    lan = LANScanner(ipc)
    lan.start_advanced_intel = lambda *a, **k: None
    lan.stop_advanced_intel = lambda *a, **k: None
    lan._udp_ping_sweep = lambda cidr: {"attempted": 254, "cap": 1024}
    lan._read_arp_cache = lambda: {}
    lan.arp_read_error = None
    lan._filter_alive_ips = lambda ips, mode: list(ips)
    lan.max_threads = 1
    calls = {"n": 0}

    def scan_host(ip, scan_mode="QUICK", scan_id=None):
        calls["n"] += 1
        if raise_on_call and calls["n"] == raise_on_call:
            raise RuntimeError("adapter vanished")
        if stop_on_call and calls["n"] == stop_on_call:
            lan.stop()

    lan.scan_host = scan_host
    return lan, ipc, calls


def _run_primary(lan, ipc, cidr="10.9.1.0/24", mode="QUICK", extra=None):
    saved = (lanmod.ARP_SETTLE_SECONDS, lanmod.net_context.default_gateways)
    lanmod.ARP_SETTLE_SECONDS = 0
    lanmod.net_context.default_gateways = lambda: []
    try:
        lan.start(target_cidr=cidr, extra_subnets=list(extra or []), scan_mode=mode, session_id="S")
        deadline = time.monotonic() + 20
        while not ipc.named("intrusion_complete") and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        lanmod.ARP_SETTLE_SECONDS, lanmod.net_context.default_gateways = saved
    [complete] = ipc.named("intrusion_complete")
    return complete


# -- A stopped primary sweep ----------------------------------------------------------

def test_a_stopped_sweep_reports_what_it_probed_not_what_it_planned():
    # Stop lands inside the fifth host: four finished while the run was current, and
    # the fifth's result is dropped by `scan_host`, so it was not covered either.
    lan, ipc, _ = _sweeper(stop_on_call=5)
    complete = _run_primary(lan, ipc)
    assert complete.get("aborted") is True, complete
    assert complete["scanned_count"] == 4, complete
    assert complete["addresses_planned"] == 254, complete
    assert complete["addresses_in_range"] == 254, complete
    assert complete["addresses_probed_all_subnets"] == 4, complete
    assert complete["addresses_planned_all_subnets"] == 254, complete


def test_a_stopped_sweep_does_not_report_progress_100():
    lan, ipc, _ = _sweeper(stop_on_call=5)
    _run_primary(lan, ipc)
    last = ipc.named("intrusion_progress")[-1]
    assert last["scanned"] == 4 and last["total"] == 254, last
    assert last["progress"] < 100, last
    assert last.get("aborted") is True, last


def test_a_stopped_sweep_restates_its_scope_with_what_was_reached():
    lan, ipc, _ = _sweeper(stop_on_call=5)
    _run_primary(lan, ipc)
    scopes = [d for d in ipc.named("intrusion_scope") if d["subnet"] == "10.9.1.0/24"]
    assert len(scopes) == 2, scopes
    first, last = scopes
    assert first["addresses_probed"] == 254          # the plan, as announced
    assert last["addresses_in_range"] == 254, last
    assert last["addresses_probed"] == 4, last
    assert last["addresses_planned"] == 254, last
    assert last["addresses_not_reached"] == 250, last
    assert last.get("aborted") is True, last
    # Nothing the first one said is lost in the restatement.
    for key in first:
        assert key in last, key
    assert "stopped after 4 of 254" in last["caveat"], last["caveat"]


def test_a_finished_sweep_still_reports_its_whole_plan():
    lan, ipc, calls = _sweeper()
    complete = _run_primary(lan, ipc)
    assert "aborted" not in complete, complete
    assert complete["scanned_count"] == 254 == calls["n"], complete
    last = ipc.named("intrusion_progress")[-1]
    assert last["progress"] == 100 and last["scanned"] == 254, last
    assert len(ipc.named("intrusion_scope")) == 1


# -- A secondary subnet cut short ------------------------------------------------------

def _secondary(lan, cidr="10.9.2.0/24"):
    lan.run_scan = lambda *a, **k: None      # `start` records the run and nothing more
    lan.start(target_cidr="10.9.1.0/24", session_id="S")
    lan._scan_single_subnet(cidr, lan.current_scan_id, "QUICK")


def test_a_stopped_secondary_subnet_keeps_its_range():
    """
    The restatement used to carry `addresses_probed` and a caveat only. The UI
    replaces a subnet's scope with the latest event, so the subnet was then shown
    as 0 in range.
    """
    lan, ipc, _ = _sweeper(stop_on_call=3)
    _secondary(lan)
    last = ipc.named("intrusion_scope")[-1]
    assert last["addresses_in_range"] == 254, last
    assert last["addresses_probed"] == 2, last
    assert last["addresses_planned"] == 254, last
    assert last["addresses_not_reached"] == 252, last
    assert last.get("aborted") is True, last
    assert "stopped after 2 of 254" in last["caveat"], last["caveat"]


def test_a_stopped_secondary_counts_toward_the_runs_total_as_reached():
    lan, ipc, _ = _sweeper(stop_on_call=3)
    _secondary(lan)
    summary = lan._sweep_summary(lan.stopped_scan_id)
    assert summary["reached"] == 2, summary
    assert summary["probed"] == 254, summary


def test_a_failed_secondary_subnet_keeps_its_range():
    lan, ipc, _ = _sweeper(raise_on_call=3)
    _secondary(lan)
    last = ipc.named("intrusion_scope")[-1]
    assert last["addresses_in_range"] == 254, last
    assert last["addresses_probed"] == 2, last
    assert last["addresses_planned"] == 254, last
    assert last["addresses_not_reached"] == 252, last
    assert "adapter vanished" in last["error"], last
    assert "aborted" not in last, last


# -- A secondary subnet's unprobed addresses were never asked ---------------------------

def test_a_secondary_subnets_unprobed_addresses_are_never_swept_not_silent():
    """
    The ARP-populating UDP sweep covers the primary subnet only, so an address on an
    additional subnet that the pre-filter dropped was never contacted. The scope did
    not say so, and the report computes silent = in range - probed - never swept, so
    every one of them was printed as "asked and stayed silent".
    """
    lan, ipc, _ = _sweeper()
    lan._filter_alive_ips = lambda ips, mode: list(ips)[:3]
    _secondary(lan)
    [scope] = ipc.named("intrusion_scope")
    assert scope["addresses_in_range"] == 254
    assert scope["addresses_probed"] == 3
    assert scope["addresses_never_swept"] == 251, scope
    silent = scope["addresses_in_range"] - scope["addresses_probed"] - scope["addresses_never_swept"]
    assert silent == 0


def test_a_secondary_subnets_scope_carries_every_field_the_primarys_does():
    lan, ipc, _ = _sweeper()
    _run_primary(lan, ipc)
    [primary] = ipc.named("intrusion_scope")

    lan2, ipc2, _ = _sweeper()
    _secondary(lan2)
    [secondary] = ipc2.named("intrusion_scope")
    missing = set(primary) - set(secondary)
    assert not missing, sorted(missing)


def test_a_secondary_subnet_says_when_the_arp_read_failed():
    lan, ipc, _ = _sweeper()
    lan._filter_alive_ips = lambda ips, mode: [ip for ip in ips if ip.endswith((".1", ".254"))]
    lan.arp_read_error = "arp.exe exited 1"
    _secondary(lan)
    [scope] = ipc.named("intrusion_scope")
    assert scope["arp_read_error"] == "arp.exe exited 1"
    assert "could not be read" in scope["caveat"]
    assert scope["addresses_never_swept"] == 252


# -- A failed ARP read must not narrow the sweep to this machine ------------------------

def _filter(mode, arp_cache):
    lan = LANScanner(_IPC())
    lan._get_all_local_ips = lambda: {"192.168.1.50"}   # this machine, on the swept subnet
    lan.arp_cache = arp_cache
    return lan._filter_alive_ips([f"192.168.1.{i}" for i in range(1, 255)], mode)


def test_deep_probes_the_full_range_when_arp_found_only_this_machine():
    """
    This machine's own address counted as alive, so the "nothing found by ARP"
    fallback never ran and a DEEP sweep probed one address: its own. The caveat
    told the operator to re-run in DEEP, which would have done the same.
    """
    assert len(_filter("DEEP", {})) == 254


def test_quick_falls_back_to_the_key_addresses_when_arp_found_only_this_machine():
    probed = _filter("QUICK", {})
    assert set(probed) == {"192.168.1.1", "192.168.1.254", "192.168.1.50"}, probed


def test_a_working_arp_read_still_drives_the_filter():
    probed = _filter("DEEP", {"192.168.1.7": "00:11:22:33:44:55"})
    assert set(probed) == {"192.168.1.7", "192.168.1.50"}, probed


# -- What the caveat says after a failed ARP read --------------------------------------
#
# DEEP after a failed read probes the whole range (above), but the caveat still said
# the sweep "covered only a fallback sample" and told the operator to re-run in DEEP:
# a full sweep described as unsurveyed, with advice to repeat what had just been done.

def _failed_arp(lan):
    def read():
        lan.arp_read_error = ("the ARP table was read successfully but contained no entries "
                              "the parser recognised")
        return {}
    lan._read_arp_cache = read
    lan._local_ips_cache = {"10.9.1.20", "10.9.2.20"}   # this machine is on both subnets
    del lan._filter_alive_ips                          # the real pre-filter


def test_deep_after_a_failed_arp_read_says_the_whole_range_was_probed():
    lan, ipc, calls = _sweeper()
    _failed_arp(lan)
    _run_primary(lan, ipc, mode="DEEP")
    [scope] = ipc.named("intrusion_scope")
    assert calls["n"] == scope["addresses_probed"] == scope["addresses_in_range"] == 254, scope
    assert scope["arp_read_error"], scope
    assert "fallback sample" not in scope["caveat"], scope["caveat"]
    assert "re-run" not in scope["caveat"].lower(), scope["caveat"]
    assert "could not be read" in scope["caveat"] and "whole range" in scope["caveat"], scope["caveat"]


def test_quick_after_a_failed_arp_read_still_says_fallback_sample():
    lan, ipc, _ = _sweeper()
    _failed_arp(lan)
    _run_primary(lan, ipc, mode="QUICK")
    [scope] = ipc.named("intrusion_scope")
    assert scope["addresses_probed"] < scope["addresses_in_range"], scope
    assert "fallback sample" in scope["caveat"], scope["caveat"]


def test_a_deep_secondary_after_a_failed_arp_read_says_the_whole_range_was_probed():
    lan, ipc, calls = _sweeper()
    _failed_arp(lan)
    lan.run_scan = lambda *a, **k: None
    lan.start(target_cidr="10.9.1.0/24", session_id="S")
    lan.arp_cache = lan._read_arp_cache()     # what the primary's run did before this
    lan._scan_single_subnet("10.9.2.0/24", lan.current_scan_id, "DEEP")
    [scope] = ipc.named("intrusion_scope")
    assert calls["n"] == scope["addresses_probed"] == 254, scope
    assert "fallback sample" not in scope["caveat"], scope["caveat"]
    assert "whole range" in scope["caveat"], scope["caveat"]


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
