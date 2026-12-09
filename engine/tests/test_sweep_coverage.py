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
    # The plan, then the subnet saying it finished it.
    first, done = ipc.named("intrusion_scope")
    assert first["addresses_probed"] == 254 and "finished" not in first, first
    assert done["finished"] is True and done["addresses_probed"] == 254, done


# -- A sweep that fails after probing began --------------------------------------------
#
# The exception path sent `scanned_count: 0`, which the UI writes into the primary
# scope's probed figure: the report then said no address was probed, above a list
# of the hosts the sweep had found.

def test_a_sweep_that_fails_after_probing_reports_what_it_probed():
    lan, ipc, calls = _sweeper()

    def boom(scan_id):
        raise RuntimeError("diff table corrupt")

    lan._emit_scan_diff = boom          # fails after every host was probed
    complete = _run_primary(lan, ipc)
    assert calls["n"] == 254
    assert complete.get("aborted") is True, complete
    assert complete["scanned_count"] == 254, complete
    assert complete["addresses_in_range"] == 254, complete
    assert "diff table corrupt" in complete.get("error", ""), complete
    # Said once, by the completion; a fatal error before it ended the sweep early.
    assert not ipc.named("intrusion_error"), ipc.named("intrusion_error")


def test_a_failed_run_stops_its_secondaries_instead_of_waiting_for_them():
    """
    The failed run waited for its secondaries as long as they kept finishing hosts,
    up to SECONDARY_STALL_SECONDS, after a fatal `intrusion_error` had already ended
    the sweep in the UI: SAVE INTEL in that window archived planned figures as probed.
    """
    lan, ipc, probes, _ = _two_subnets(lambda n: time.sleep(0.05))   # ~13 s of secondary
    real_filter = lan._filter_alive_ips

    def filter_alive(ips, mode):
        if ips and ips[0].startswith("10.9.1."):
            time.sleep(0.2)                       # the secondary is under way
            raise RuntimeError("adapter vanished")
        return real_filter(ips, mode)

    lan._filter_alive_ips = filter_alive
    started = time.monotonic()
    complete = _run_primary(lan, ipc, extra=["10.9.2.0/24"])
    assert time.monotonic() - started < 5, "the failed run waited for its secondary"
    assert complete.get("aborted") is True and "adapter vanished" in complete.get("error", ""), complete
    assert probes["secondary"] < 254, probes
    assert not ipc.named("intrusion_error"), ipc.named("intrusion_error")
    # The secondary says it was stopped, before the completion.
    order = [(e, d) for e, d in ipc.emitted if e in ("intrusion_scope", "intrusion_complete")]
    stopped = [i for i, (e, d) in enumerate(order)
               if e == "intrusion_scope" and d["subnet"] == "10.9.2.0/24" and d.get("aborted")]
    done = [i for i, (e, _) in enumerate(order) if e == "intrusion_complete"]
    assert stopped and stopped[0] < done[0], order


def test_a_sweep_that_fails_part_way_reports_what_it_reached():
    """
    The OS refuses the second worker thread (100 of them in DEEP, beside the port
    pool) after the first has probed a few hosts.
    """
    lan, ipc, calls = _sweeper()
    lan.max_threads = 2
    real_scan_host = lan.scan_host

    def slow_host(ip, scan_mode="QUICK", scan_id=None):
        real_scan_host(ip, scan_mode, scan_id)
        time.sleep(0.01)

    lan.scan_host = slow_host
    real_thread = lanmod.threading.Thread
    workers = {"n": 0}

    class _Thread(real_thread):
        def start(self):
            if getattr(self, "_target", None) is not None and self._target.__name__ == "worker":
                workers["n"] += 1
                if workers["n"] == 2:
                    deadline = time.monotonic() + 5
                    while calls["n"] < 5 and time.monotonic() < deadline:
                        time.sleep(0.005)
                    raise RuntimeError("can't start new thread")
            return super().start()

    lanmod.threading.Thread = _Thread
    try:
        complete = _run_primary(lan, ipc)
    finally:
        lanmod.threading.Thread = real_thread
    assert complete.get("aborted") is True, complete
    assert "can't start new thread" in complete.get("error", ""), complete
    # Four hosts had finished when the failure struck; the one in flight is
    # dropped, as after a HALT, since the failed run is ended as a stop is.
    assert 4 <= complete["scanned_count"] <= calls["n"] < 254, (complete, calls)
    assert complete["addresses_planned"] == 254, complete
    # The scope said 254 would be probed; it is restated with what was reached.
    last = [d for d in ipc.named("intrusion_scope") if d["subnet"] == "10.9.1.0/24"][-1]
    assert last["addresses_probed"] == complete["scanned_count"], last
    assert last["addresses_not_reached"] == 254 - complete["scanned_count"], last
    assert "can't start new thread" in last.get("error", ""), last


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


def test_a_finished_secondary_subnet_says_it_finished():
    """
    Only a secondary cut short was restated. On a HALT the UI holds no plan as a
    probed figure until the engine says what was reached, so a secondary that had
    already finished kept no figure, and the report said it was not recorded.
    """
    lan, ipc, _ = _sweeper()
    _secondary(lan)
    first, last = ipc.named("intrusion_scope")
    assert last["finished"] is True, last
    assert last["addresses_probed"] == last["addresses_planned"] == 254, last
    assert last["addresses_not_reached"] == 0, last
    assert "aborted" not in last and "error" not in last, last
    for key in first:
        assert key in last, key


def test_a_primary_that_finished_before_a_halt_keeps_its_figure():
    """HALT lands while the secondary is still going; the primary had finished."""
    lan, ipc = None, None

    def primary_done():
        return any(d.get("finished") for d in ipc.named("intrusion_scope")
                   if d["subnet"] == "10.9.1.0/24")

    def host(n):
        if n == 6:
            deadline = time.monotonic() + 10
            while not primary_done() and time.monotonic() < deadline:
                time.sleep(0.005)
            lan.stop()

    lan, ipc, _, _ = _two_subnets(host)
    complete = _run_primary(lan, ipc, extra=["10.9.2.0/24"])
    assert complete.get("aborted") is True and complete["scanned_count"] == 254, complete
    primary = [d for d in ipc.named("intrusion_scope") if d["subnet"] == "10.9.1.0/24"]
    assert primary[-1].get("finished") is True, primary
    assert primary[-1]["addresses_probed"] == 254, primary
    assert not any(d.get("aborted") for d in primary), primary
    secondary = [d for d in ipc.named("intrusion_scope") if d["subnet"] == "10.9.2.0/24"]
    assert not any(d.get("finished") for d in secondary), secondary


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
    scope = ipc.named("intrusion_scope")[0]
    assert scope["addresses_in_range"] == 254
    assert scope["addresses_probed"] == 3
    assert scope["addresses_never_swept"] == 251, scope
    silent = scope["addresses_in_range"] - scope["addresses_probed"] - scope["addresses_never_swept"]
    assert silent == 0


def test_a_secondary_subnets_scope_carries_every_field_the_primarys_does():
    lan, ipc, _ = _sweeper()
    _run_primary(lan, ipc)
    primary = ipc.named("intrusion_scope")[0]

    lan2, ipc2, _ = _sweeper()
    _secondary(lan2)
    secondary = ipc2.named("intrusion_scope")[0]
    missing = set(primary) - set(secondary)
    assert not missing, sorted(missing)


def test_a_secondary_subnet_says_when_the_arp_read_failed():
    lan, ipc, _ = _sweeper()
    lan._filter_alive_ips = lambda ips, mode: [ip for ip in ips if ip.endswith((".1", ".254"))]
    lan.arp_read_error = "arp.exe exited 1"
    _secondary(lan)
    scope = ipc.named("intrusion_scope")[0]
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


# -- A run with secondary subnets ends when they do -------------------------------------
#
# Secondary subnets were probed on threads nobody joined, so `intrusion_complete` went
# out when the primary drained. The UI ended the sweep, offered SAVE INTEL and wrote
# the session's host count while the secondary's hosts were still arriving, and
# `addresses_probed_all_subnets` claimed the secondary's whole plan as probed.

def _two_subnets(secondary_host=None):
    """A scanner whose primary is instant and whose secondary runs `secondary_host`."""
    lan, ipc, _ = _sweeper()
    probes = {"primary": 0, "secondary": 0}
    lock = threading.Lock()

    def scan_host(ip, scan_mode="QUICK", scan_id=None):
        side = "secondary" if ip.startswith("10.9.2.") else "primary"
        with lock:
            probes[side] += 1
            n = probes[side]
        if side == "secondary" and secondary_host:
            secondary_host(n)

    lan.scan_host = scan_host
    seen_at_complete = {}
    real_emit = ipc.emit

    def emit(event, data=None):
        if event == "intrusion_complete":
            with lock:
                seen_at_complete.update(probes)
        real_emit(event, data)

    ipc.emit = emit
    return lan, ipc, probes, seen_at_complete


def test_completion_waits_for_the_secondary_subnets():
    lan, ipc, probes, at_complete = _two_subnets(lambda n: time.sleep(0.004))
    complete = _run_primary(lan, ipc, extra=["10.9.2.0/24"])
    assert at_complete["secondary"] == 254, \
        f"intrusion_complete sent with {at_complete['secondary']} of 254 secondary addresses probed"
    assert "aborted" not in complete, complete
    assert complete["addresses_probed_all_subnets"] == 508, complete
    assert complete["addresses_planned_all_subnets"] == 508, complete
    assert complete["subnets_swept"] == 2, complete


def test_progress_keeps_flowing_while_the_secondaries_finish():
    lan, ipc, _, _ = _two_subnets(lambda n: time.sleep(0.004))
    _run_primary(lan, ipc, extra=["10.9.2.0/24"])
    progress = ipc.named("intrusion_progress")
    run_wide = [d for d in progress if d.get("total") == 508]
    assert run_wide, progress[-3:]
    assert all(d["scanned"] <= 508 and 0 <= d["progress"] <= 100 for d in run_wide), run_wide
    # Said to count every subnet, so it is never read as the primary's own.
    assert all(d.get("all_subnets") is True for d in run_wide), run_wide
    primary = [d for d in progress if not d.get("all_subnets")]
    assert all(d["total"] == 254 for d in primary), primary


def test_a_halt_stops_the_secondaries_and_completes_promptly():
    lan, ipc = None, None

    def host(n):
        if n == 6:
            lan.stop()
        time.sleep(0.05)

    lan, ipc, probes, at_complete = _two_subnets(host)
    started = time.monotonic()
    complete = _run_primary(lan, ipc, extra=["10.9.2.0/24"])
    assert time.monotonic() - started < 5
    assert complete.get("aborted") is True, complete
    assert complete["addresses_probed_all_subnets"] == 254 + 5, complete
    time.sleep(0.3)
    assert probes["secondary"] == 6, "the secondary kept probing after HALT"
    # The secondary's "stopped after" restatement arrives before the completion.
    order = [(e, d) for e, d in ipc.emitted if e in ("intrusion_scope", "intrusion_complete")]
    restated = [i for i, (e, d) in enumerate(order)
                if e == "intrusion_scope" and d["subnet"] == "10.9.2.0/24" and d.get("aborted")]
    done = [i for i, (e, _) in enumerate(order) if e == "intrusion_complete"]
    assert restated and restated[0] < done[0], order


def test_a_host_stopped_during_its_port_probes_skips_the_deep_checks():
    # A DEEP host spends seconds on TLS, UDP, SNMP and SMB after its ports, and its
    # result is dropped after Stop anyway; HALT waited for all of it.
    lan, ipc, _ = _sweeper()
    del lan.scan_host                      # the real one
    lan.run_scan = lambda *a, **k: None
    lan.start(target_cidr="10.9.1.0/24", session_id="S")
    scan_id = lan.current_scan_id

    def scan_port(ip, port, open_ports, lock, timeout=None):
        if port == 443:
            lan.stop()
            with lock:
                open_ports.append({"port": 443, "state": "open"})

    after_ports = []
    lan.scan_port = scan_port
    lan.get_mac_and_vendor = lambda ip: after_ports.append("mac") or (None, None)
    lan._scan_udp_port = lambda *a: after_ports.append("udp")
    lan.scan_host("10.9.1.5", "DEEP", scan_id)
    assert not after_ports, after_ports
    assert not ipc.named("intrusion_host_found")


def test_a_secondary_that_hangs_does_not_hold_completion_forever():
    release = threading.Event()

    def host(n):
        if n == 3:
            release.wait(30)

    lan, ipc, _, _ = _two_subnets(host)
    saved = lanmod.SECONDARY_STALL_SECONDS
    lanmod.SECONDARY_STALL_SECONDS = 0.5
    try:
        complete = _run_primary(lan, ipc, extra=["10.9.2.0/24"])
    finally:
        lanmod.SECONDARY_STALL_SECONDS = saved
        release.set()
    # What was done, not the plan.
    assert complete["addresses_probed_all_subnets"] == 254 + 2, complete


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
    scope = ipc.named("intrusion_scope")[0]
    assert calls["n"] == scope["addresses_probed"] == scope["addresses_in_range"] == 254, scope
    assert scope["arp_read_error"], scope
    assert "fallback sample" not in scope["caveat"], scope["caveat"]
    assert "re-run" not in scope["caveat"].lower(), scope["caveat"]
    assert "could not be read" in scope["caveat"] and "whole range" in scope["caveat"], scope["caveat"]


def test_a_stopped_deep_sweep_after_a_failed_arp_read_does_not_say_the_whole_range_was_probed():
    """
    The restatement prefixed "stopped after 10 of 254" to a caveat that went on to
    say the whole range was probed directly.
    """
    lan, ipc, _ = _sweeper(stop_on_call=11)
    _failed_arp(lan)
    _run_primary(lan, ipc, mode="DEEP")
    last = ipc.named("intrusion_scope")[-1]
    assert last.get("aborted") is True and last["addresses_probed"] == 10, last
    assert "stopped after 10 of 254" in last["caveat"], last["caveat"]
    assert "whole range was probed directly" not in last["caveat"], last["caveat"]
    assert "could not be read" in last["caveat"], last["caveat"]

    # The same for an additional subnet.
    lan, ipc, _ = _sweeper(stop_on_call=3)
    _failed_arp(lan)
    lan.run_scan = lambda *a, **k: None
    lan.start(target_cidr="10.9.1.0/24", session_id="S")
    lan.arp_cache = lan._read_arp_cache()
    lan._scan_single_subnet("10.9.2.0/24", lan.current_scan_id, "DEEP")
    last = ipc.named("intrusion_scope")[-1]
    assert last.get("aborted") is True and last["addresses_probed"] == 2, last
    assert "whole range was probed directly" not in last["caveat"], last["caveat"]


def test_quick_after_a_failed_arp_read_still_says_fallback_sample():
    lan, ipc, _ = _sweeper()
    _failed_arp(lan)
    _run_primary(lan, ipc, mode="QUICK")
    scope = ipc.named("intrusion_scope")[0]
    assert scope["addresses_probed"] < scope["addresses_in_range"], scope
    assert "fallback sample" in scope["caveat"], scope["caveat"]


def test_a_deep_secondary_after_a_failed_arp_read_says_the_whole_range_was_probed():
    lan, ipc, calls = _sweeper()
    _failed_arp(lan)
    lan.run_scan = lambda *a, **k: None
    lan.start(target_cidr="10.9.1.0/24", session_id="S")
    lan.arp_cache = lan._read_arp_cache()     # what the primary's run did before this
    lan._scan_single_subnet("10.9.2.0/24", lan.current_scan_id, "DEEP")
    scope = ipc.named("intrusion_scope")[0]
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
