"""Which sweep an event belongs to, and what a stopped sweep may still say.

    python engine/tests/test_lan_run_identity.py

Why this exists.

A DEEP host takes seconds of probes: TLS, UDP, SNMP, SMB, factory logins. A
worker that picked one up before Stop finished it afterwards and emitted
`intrusion_host_found` anyway, and the UI filed it under whichever sweep it had
moved on to. Nothing on the event said which run it came from: the UI sends a
`session_id` with `start_intrusion`, and the engine dropped it.

So a stopped or replaced run's host is dropped at the point of emission, and
every event a run emits carries the caller's `session_id`, for the UI to check.
No network: every probe is stubbed, and `run_scan` is replaced so `start` only
records the run.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.lan import LANScanner  # noqa: E402


class _IPC:
    def __init__(self):
        self.emitted = []

    def emit(self, event, data):
        self.emitted.append((event, data))

    def named(self, event):
        return [d for e, d in self.emitted if e == event]


def _scanner(on_probe=None):
    """A scanner whose host probes are stubbed. `on_probe` runs mid-host."""
    ipc = _IPC()
    s = LANScanner(ipc)
    s.run_scan = lambda *a, **k: None  # `start` records the run and nothing more

    def scan_port(ip, port, out, lock, timeout=None):
        if port == 80:
            out.append({"port": 80, "banner": ""})
            if on_probe:
                on_probe(s)

    s.scan_port = scan_port
    s.get_mac_and_vendor = lambda ip: ("00:11:22:33:44:55", None)
    s.probe_ttl = lambda ip: 64
    s._reverse_dns = lambda ip: None
    s._scan_udp_port = lambda *a, **k: None
    return s, ipc


def _scan(s, scan_id, mode="QUICK"):
    try:
        s.scan_host("10.0.0.7", mode, scan_id)
    finally:
        if s._port_pool is not None:
            s._port_pool.shutdown(wait=False)


# -- A host finished after Stop is not reported ------------------------------------

def test_a_host_finished_after_stop_is_dropped():
    s, ipc = _scanner(on_probe=lambda s: s.stop())
    s.start("10.0.0.0/24", session_id="A")
    _scan(s, s.current_scan_id)
    assert ipc.named("intrusion_host_found") == [], ipc.emitted


def test_a_host_finished_after_a_restart_is_dropped():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="A")
    old = s.current_scan_id
    s.start("10.0.0.0/24", session_id="B")
    _scan(s, old)
    assert ipc.named("intrusion_host_found") == [], ipc.emitted


def test_a_deep_host_carries_no_login_or_community_results():
    # Neither check exists any more (v2.0.7), so a DEEP host's payload has no
    # field that could carry one.
    s, ipc = _scanner()
    s.start("10.0.0.0/24", scan_mode="DEEP", session_id="A")
    _scan(s, s.current_scan_id, "DEEP")
    [host] = ipc.named("intrusion_host_found")
    assert "default_creds" not in host and "snmp_communities" not in host, host


def test_a_host_scanned_outside_any_run_is_still_reported():
    s, ipc = _scanner()
    _scan(s, None)
    assert len(ipc.named("intrusion_host_found")) == 1, ipc.emitted
    assert "session_id" not in ipc.named("intrusion_host_found")[0]


# -- Every event of a run names its session ----------------------------------------

def test_a_current_runs_host_carries_its_session():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="sess-1")
    _scan(s, s.current_scan_id)
    [host] = ipc.named("intrusion_host_found")
    assert host["session_id"] == "sess-1", host


def test_the_terminal_events_carry_the_session():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="sess-1")
    s._emit_terminal(s.current_scan_id, 3)
    for event in ("intrusion_progress", "intrusion_complete"):
        assert [d.get("session_id") for d in ipc.named(event)] == ["sess-1"], ipc.emitted


def test_a_stopped_run_completes_under_its_own_session_not_the_next_one():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="A")
    first = s.current_scan_id
    s.stop()
    s._emit_terminal(first, 1, aborted=True)
    s.start("10.0.0.0/24", session_id="B")
    s._emit_terminal(s.current_scan_id, 2)
    assert [d.get("session_id") for d in ipc.named("intrusion_complete")] == ["A", "B"], ipc.emitted


def test_a_halted_run_still_completes_after_a_new_sweep_starts():
    """
    A DEEP host can hold a halted run for seconds, and the operator can start the
    next sweep meanwhile. The halted run then saw itself neither current nor
    the stopped one with no current run, so it sent no completion at all. It
    completes under its own session, which the UI does not file under B's.
    """
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="A")
    first = s.current_scan_id
    s.stop()
    s.start("10.0.0.0/24", session_id="B")
    s._emit_terminal(first, 1, aborted=True)
    assert [(d.get("session_id"), d.get("aborted")) for d in ipc.named("intrusion_complete")] \
        == [("A", True)], ipc.emitted


def test_a_halted_run_with_no_session_stays_silent_once_replaced():
    # Nothing would tell its completion from the new run's, so it must not send one.
    s, ipc = _scanner()
    s.start("10.0.0.0/24")
    first = s.current_scan_id
    s.stop()
    s.start("10.0.0.0/24")
    s._emit_terminal(first, 1, aborted=True)
    assert ipc.named("intrusion_complete") == [], ipc.emitted


def test_a_second_stop_keeps_the_first_runs_completion():
    # The second Stop found no current run and wrote None over the stopped id.
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="A")
    first = s.current_scan_id
    s.stop()
    s.stop()
    s._emit_terminal(first, 1, aborted=True)
    assert [d.get("session_id") for d in ipc.named("intrusion_complete")] == ["A"], ipc.emitted


def test_a_deep_host_skips_its_remaining_phases_once_stopped():
    """
    The only stop check was after the port probes. A DEEP host Stop landed in
    then ran its TLS scan, UDP probes and SMB reads anyway, so Stop waited on all
    of them for a result that was dropped at the end.
    """
    import scanner.ssl_check as ssl_check
    from scanner import smb_enum
    s, ipc = _scanner()
    called = []

    def scan_port(ip, port, out, lock, timeout=None):
        if port in (443, 445):
            out.append({"port": port, "banner": ""})

    def tls(*a, **k):
        called.append("tls")
        s.stop()                            # the operator presses Stop mid-TLS
        return {}

    s.scan_port = scan_port
    s._scan_udp_port = lambda *a, **k: called.append("udp")
    saved = (ssl_check.deep_ssl_scan, smb_enum.SMBEnumerator._ntlm_info_and_signing)
    ssl_check.deep_ssl_scan = tls
    smb_enum.SMBEnumerator._ntlm_info_and_signing = \
        lambda self, ip, port: called.append("smb") or ({}, None)
    try:
        s.start("10.0.0.0/24", scan_mode="DEEP", session_id="A")
        _scan(s, s.current_scan_id, "DEEP")
    finally:
        ssl_check.deep_ssl_scan, smb_enum.SMBEnumerator._ntlm_info_and_signing = saved
    assert called == ["tls"], called
    assert ipc.named("intrusion_host_found") == [], ipc.emitted


def test_stop_starts_none_of_the_probes_still_queued_and_the_next_sweep_waits_for_none():
    """
    A DEEP host queues all its ports on the shared probe pool, which starts a
    fixed number at a time. STOP left the queue alone: in the review's repro
    (v2.0.18, lan-core finding 3) the stopped run started 2,932 more probes over
    11 s, on all 100 hosts in hand, and a sweep started 0.2 s after STOP sent its
    first probe only when they were done. Here 8 DEEP hosts queue 296 probes on
    4 workers, each probe a stubbed 50 ms; nothing is sent.
    """
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    s, _ = _scanner()
    started, started_lock = [], threading.Lock()

    def scan_port(ip, port, out, lock, timeout=None):
        with started_lock:
            started.append((time.monotonic(), ip))
        time.sleep(0.05)                    # a filtered port, scaled down

    s.scan_port = scan_port
    workers = 4
    s._port_pool = ThreadPoolExecutor(max_workers=workers)
    try:
        s.start("192.0.2.0/24", scan_mode="DEEP", session_id="A")
        run_a = s.current_scan_id
        hosts = [threading.Thread(target=s.scan_host, args=(f"192.0.2.{n}", "DEEP", run_a))
                 for n in range(1, 9)]
        for t in hosts:
            t.start()
        time.sleep(0.3)
        s.stop()
        stopped_at = time.monotonic()
        s.start("198.51.100.0/24", session_id="B")
        restarted_at = time.monotonic()
        s.scan_host("198.51.100.7", "QUICK", s.current_scan_id)
        for t in hosts:
            t.join(5)
    finally:
        s._port_pool.shutdown(wait=True)
    a_before = [t for t, ip in started if ip.startswith("192.0.2.") and t < stopped_at]
    a_after = [t for t, ip in started if ip.startswith("192.0.2.") and t >= stopped_at]
    b_first = min(t for t, ip in started if ip.startswith("198.51.100."))
    assert a_before, "the stopped run had started nothing: the test proves nothing"
    # At most one per worker: a probe that passed its check just before STOP.
    assert len(a_after) <= workers, f"{len(a_after)} of run A's probes started after STOP"
    assert not any(t.is_alive() for t in hosts), "run A's hosts still waiting on their queue"
    assert b_first - restarted_at < 1.0, f"the next sweep's first probe waited {b_first - restarted_at:.2f} s"


def test_a_run_started_without_a_session_carries_no_session_field():
    s, ipc = _scanner()
    s.start("10.0.0.0/24")
    _scan(s, s.current_scan_id)
    s._emit_terminal(s.current_scan_id, 1)
    assert ipc.emitted and all("session_id" not in d for _, d in ipc.emitted), ipc.emitted


def test_a_failed_run_reports_its_error_under_its_session():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="sess-1")

    def boom(*a, **k):
        raise RuntimeError("adapter vanished")

    s._run_scan = boom
    LANScanner.run_scan(s, "10.0.0.0/24", s.current_scan_id)
    # The completion carries the error; no separate fatal error ends the sweep first.
    assert not ipc.named("intrusion_error"), ipc.emitted
    [complete] = ipc.named("intrusion_complete")
    assert complete.get("session_id") == "sess-1", ipc.emitted
    assert "adapter vanished" in complete.get("error", ""), complete


def test_a_secondary_subnets_scope_carries_the_session():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="sess-1")
    s._filter_alive_ips = lambda ips, mode: []
    s._scan_single_subnet("10.9.0.0/29", s.current_scan_id, "QUICK")
    scopes = ipc.named("intrusion_scope")
    assert scopes and all(d.get("session_id") == "sess-1" for d in scopes), ipc.emitted


def test_the_scan_diff_carries_the_session():
    s, ipc = _scanner()
    s.start("10.0.0.0/24", session_id="sess-1")
    s.arp_read_error = "arp.exe exited 1"
    s._emit_scan_diff(s.current_scan_id)
    diffs = ipc.named("intrusion_diff")
    assert diffs and all(d.get("session_id") == "sess-1" for d in diffs), ipc.emitted


def test_two_starts_in_one_clock_tick_are_two_runs():
    import time
    s, _ = _scanner()
    saved = time.time
    time.time = lambda: 1000.0
    try:
        s.start("10.0.0.0/24", session_id="A")
        first = s.current_scan_id
        s.start("10.0.0.0/24", session_id="B")
    finally:
        time.time = saved
    assert s.current_scan_id != first
    assert s._run_sessions[first] == "A" and s._run_sessions[s.current_scan_id] == "B"


def test_a_halted_runs_adapter_read_leaves_the_next_runs_narrowing_alone():
    """
    The ipconfig read behind `_note_adapter_narrowing` takes up to 5 s. Run A
    was halted and run B started during it; A then wrote back its copy of the
    mapping, so B lost its own "rest of X was not swept" note and gained A's.
    """
    s, _ = _scanner()
    s.start("10.20.0.0/22", session_id="A")
    first = s.current_scan_id

    def ipconfig_while_b_starts():
        s.stop()
        s.start("10.30.0.0/22", session_id="B",
                narrowed_subnets={"10.30.0.0/22": "10.30.0.0/16"})
        return [("10.20.1.5", 16)]

    s._ipconfig_networks = ipconfig_while_b_starts
    s._note_adapter_narrowing(["10.20.0.0/22"], first)
    assert s.narrowed_subnets == {"10.30.0.0/22": "10.30.0.0/16"}, s.narrowed_subnets


def test_a_current_runs_adapter_read_adds_to_its_own_narrowing():
    s, _ = _scanner()
    s.start("10.20.0.0/22", session_id="A",
            narrowed_subnets={"10.30.0.0/22": "10.30.0.0/16"})
    s._ipconfig_networks = lambda: [("10.20.1.5", 16)]
    s._note_adapter_narrowing(["10.20.0.0/22"], s.current_scan_id)
    assert s.narrowed_subnets == {"10.30.0.0/22": "10.30.0.0/16",
                                  "10.20.0.0/22": "10.20.0.0/16"}, s.narrowed_subnets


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
