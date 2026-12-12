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
