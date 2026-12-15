"""Stop, then Start straight away: the old run ends, and the new one is untouched.

    python engine/tests/test_run_control.py

Why this exists.

Passive capture, the WPS sniff (since removed) and the LAN sweep's discovery
listeners each stopped on one shared boolean. Stop cleared it; a Start inside the same one-second
sniff slice set it again, so the old loop never saw the stop and two ran side by
side. When either ended, its `finally` cleared the flag under the new run too
and reported completion -- counting the new run's results.

Each run now has its own token (`runctl`). These drive the real loops with the
packet capture and the sockets replaced, so nothing leaves the machine.
"""
import os
import socket as _socket
import sys
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from runctl import RunControl, RunToken  # noqa: E402


def _wait_until(predicate, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


# -- The helper ---------------------------------------------------------------------

def test_a_new_run_stops_the_previous_one():
    runs = RunControl()
    first = runs.start()
    second = runs.start()
    assert first.stopped and second.live
    assert not runs.is_current(first) and runs.is_current(second)


def test_stop_stops_only_the_current_run_and_finish_names_the_current_one():
    runs = RunControl()
    first = runs.start()
    runs.stop()
    assert first.stopped and not runs.active
    second = runs.start()
    # The stopped run ends after the new one began: not current, stays silent.
    assert runs.finish(first) is False
    assert runs.active and second.live
    assert runs.finish(second) is True
    assert not runs.active


def test_a_token_wait_wakes_on_stop():
    token = RunToken()
    threading.Timer(0.05, token.stop).start()
    started = time.monotonic()
    assert token.wait(5) is True
    assert time.monotonic() - started < 2


# -- Passive capture -----------------------------------------------------------------

class _IPC:
    def __init__(self):
        self.emitted = []

    def emit(self, event, data=None):
        self.emitted.append((event, data or {}))

    def named(self, event):
        return [d for e, d in self.emitted if e == event]


class _FakeSniff:
    """`scapy.all.sniff` that holds each slice until released, per calling thread."""

    def __init__(self):
        self.calls = {}
        self.release = threading.Event()
        self.lock = threading.Lock()

    def __call__(self, prn=None, timeout=1, **_kw):
        me = threading.get_ident()
        with self.lock:
            self.calls[me] = self.calls.get(me, 0) + 1
        self.release.wait(timeout)


def _with_sniff(fake, fn):
    try:
        import scapy.all as scapy_all
    except ImportError:
        return None
    original = scapy_all.sniff
    scapy_all.sniff = fake
    try:
        return fn()
    finally:
        scapy_all.sniff = original


def test_a_passive_capture_stopped_and_restarted_in_one_slice_ends_the_old_loop():
    from scanner.passive import PassiveAnalyzer
    fake = _FakeSniff()

    def scenario():
        ipc = _IPC()
        p = PassiveAnalyzer(ipc)
        p.start()
        old_thread = p.analysis_thread
        assert _wait_until(lambda: fake.calls), "the first capture never sniffed"
        p.discovered["10.0.0.1"] = {"mac": None}          # the old run's host
        p.stop()
        p.start()                                         # inside the same slice
        new_thread = p.analysis_thread
        p.discovered["10.0.0.2"] = {"mac": None}
        p.discovered["10.0.0.3"] = {"mac": None}
        fake.release.set()                                # the slice ends
        old_thread.join(5)
        assert not old_thread.is_alive(), "the old capture loop kept running"
        assert p.analyzing, "the old run's finally ended the new capture"
        assert ipc.named("passive_stopped") == [], ipc.emitted
        p.stop()
        new_thread.join(5)
        assert not new_thread.is_alive()
        return ipc

    ipc = _with_sniff(fake, scenario)
    if ipc is None:
        return
    assert ipc.named("passive_stopped") == [{"total_hosts": 2}], ipc.emitted


def test_a_passive_duration_that_is_not_a_number_means_until_stopped():
    from scanner.passive import _duration_or_none, PassiveAnalyzer
    assert _duration_or_none("abc") is None
    assert _duration_or_none(None) is None
    assert _duration_or_none(True) is None
    assert _duration_or_none(-5) is None
    assert _duration_or_none(float("nan")) is None
    assert _duration_or_none("30") == 30
    assert _duration_or_none(10 ** 9) == 86400

    fake = _FakeSniff()
    fake.release.set()

    def scenario():
        ipc = _IPC()
        p = PassiveAnalyzer(ipc)
        p.start(duration="abc")        # raised TypeError in the capture thread
        assert _wait_until(lambda: fake.calls)
        assert p.analyzing
        p.stop()
        p.analysis_thread.join(5)
        return ipc

    ipc = _with_sniff(fake, scenario)
    if ipc is None:
        return
    assert ipc.named("passive_started")[0]["duration"] is None, ipc.emitted
    assert len(ipc.named("passive_stopped")) == 1, ipc.emitted
    assert not ipc.named("passive_error"), ipc.emitted


# -- Passive capture listens on the audited network's adapter ---------------------

class _Iface:
    def __init__(self, name, ip=None, ips=None):
        self.name, self.ip, self.ips = name, ip, ips


def test_the_capture_interface_is_found_by_the_address_held_on_it():
    from scanner.passive import interface_for_address
    ifaces = [_Iface("Wi-Fi", ip="192.168.1.50"),
              _Iface("Wi-Fi 2", ip=None, ips={4: ["10.20.0.9"], 6: ["fe80::1"]})]
    assert interface_for_address("10.20.0.9", ifaces) == "Wi-Fi 2"
    assert interface_for_address("192.168.1.50", ifaces) == "Wi-Fi"
    assert interface_for_address("172.16.0.1", ifaces) is None


def test_a_capture_started_for_an_address_listens_on_and_names_its_adapter():
    from scanner import passive
    fake = _FakeSniff()
    fake.release.set()
    asked = []

    def scenario():
        ipc = _IPC()
        p = passive.PassiveAnalyzer(ipc)
        saved = passive.interface_for_address
        passive.interface_for_address = lambda a: asked.append(a) or "Wi-Fi 2"
        try:
            p.start(interface="Wi-Fi", address="10.20.0.9")
        finally:
            passive.interface_for_address = saved
        p.stop()
        p.analysis_thread.join(5)
        return ipc

    ipc = _with_sniff(fake, scenario)
    if ipc is None:
        return
    assert asked == ["10.20.0.9"], asked
    started = ipc.named("passive_started")[0]
    assert started["interface"] == "Wi-Fi 2" and started["address"] == "10.20.0.9", started


# -- LAN discovery listeners --------------------------------------------------------

def _fake_socket_module(opened):
    class _Sock:
        def __init__(self, *a):
            self.closed = False
            opened.append(self)

        def settimeout(self, t):
            pass

        def setsockopt(self, *a):
            pass

        def sendto(self, *a):
            pass

        def recvfrom(self, n):
            time.sleep(0.02)
            raise _socket.timeout()

        def close(self):
            self.closed = True

    return types.SimpleNamespace(socket=_Sock, AF_INET=_socket.AF_INET,
                                 SOCK_DGRAM=_socket.SOCK_DGRAM, SOL_SOCKET=_socket.SOL_SOCKET,
                                 SO_BROADCAST=_socket.SO_BROADCAST, timeout=_socket.timeout)


def test_restarted_discovery_listeners_end_the_old_set_and_close_its_sockets():
    from scanner import lan_discovery
    from scanner.lan import LANScanner
    opened = []
    saved = lan_discovery.socket
    lan_discovery.socket = _fake_socket_module(opened)
    try:
        s = LANScanner(None)
        s.scanning = True
        s.start_advanced_intel("10.0.0", broadcast="10.0.0.255")
        assert _wait_until(lambda: len(opened) == 3)
        first = list(opened)
        s.start_advanced_intel("10.0.0", broadcast="10.0.0.255")   # scanning never went False
        assert _wait_until(lambda: all(sock.closed for sock in first)), \
            "the first run's listeners kept their sockets open"
        assert _wait_until(lambda: len(opened) == 6)
        second = opened[3:]
        assert not any(sock.closed for sock in second), "the new run's listeners were stopped"
        s.stop()
        assert _wait_until(lambda: all(sock.closed for sock in second)), \
            "stop() left the listeners running"
    finally:
        lan_discovery.socket = saved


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
