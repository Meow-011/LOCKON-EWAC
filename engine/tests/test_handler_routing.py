"""
Every command the frontend sends reaches the method it reached before.

    python engine/tests/test_handler_routing.py
    python -m pytest engine/tests/test_handler_routing.py

Why this exists.

`ipc/handler.py` was 1,385 lines: one class holding the dispatch table and all
thirty-four command handlers, from joining a network to validating a GPS fix.
It was split into mixins by subject. These tests were written and passed
against the single file first, so the split had something to answer to.

`test_handler.py` exercises what most handlers *do*. This holds the two things
a move can break without any handler changing: the routing — each command name
still lands on the same method, and nothing else answers — and the shape —
every method and class attribute the tests, the threads and `main.py` reach is
still on `IPCHandler`, with the static helpers still callable on the class.

Every handler is replaced by a recorder before routing, so nothing runs.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ipc.handler import IPCHandler  # noqa: E402

ROUTES = {
    "ping": "_handle_ping",
    "start_scan": "_handle_start_scan",
    "stop_scan": "_handle_stop_scan",
    "set_scan_interval": "_handle_set_scan_interval",
    "get_status": "_handle_status",
    "get_interfaces": "_handle_get_interfaces",
    "purge_data": "_handle_purge_data",
    "start_intrusion": "_handle_start_intrusion",
    "stop_intrusion": "_handle_stop_intrusion",
    "list_sweep_targets": "_handle_list_sweep_targets",
    "start_smb_enum": "_handle_start_smb_enum",
    "start_web_exposure": "_handle_start_web_exposure",
    "stop_web_exposure": "_handle_stop_web_exposure",
    "start_vuln_scan": "_handle_start_vuln_scan",
    "stop_vuln_scan": "_handle_stop_vuln_scan",
    "test_hardware": "_handle_test_hardware",
    "run_benchmark": "_handle_run_benchmark",
    "start_passive": "_handle_start_passive",
    "stop_passive": "_handle_stop_passive",
    "get_passive_summary": "_handle_get_passive_summary",
    "start_traceroute": "_handle_start_traceroute",
    "stop_traceroute": "_handle_stop_traceroute",
    "start_vlan_detect": "_handle_start_vlan_detect",
    "start_deep_ssl_scan": "_handle_start_deep_ssl_scan",
    "check_capabilities": "_handle_check_capabilities",
    "get_cve_info": "_handle_get_cve_info",
    "update_cve_db": "_handle_update_cve_db",
    "get_engine_log": "_handle_get_engine_log",
    "get_net_context": "_handle_get_net_context",
    "join_network": "_handle_join_network",
    "forget_network": "_handle_forget_network",
    "list_audit_profiles": "_handle_list_audit_profiles",
    "check_saved_profile": "_handle_check_saved_profile",
    "get_methodology": "_handle_get_methodology",
}


def _routing_handler():
    """A handler whose every `_handle_*` records its own name instead of running."""
    h = object.__new__(IPCHandler)
    h.reached = []
    h.emitted = []
    h.emit = lambda event, data=None: h.emitted.append((event, data or {}))
    for name in dir(IPCHandler):
        if name.startswith("_handle_"):
            setattr(h, name, (lambda n: lambda data: h.reached.append((n, data)))(name))
    return h


def test_every_command_reaches_the_method_it_always_did():
    for cmd, method in ROUTES.items():
        h = _routing_handler()
        h.handle({"cmd": cmd, "data": {"x": 1}})
        assert h.reached == [(method, {"x": 1})], (cmd, h.reached)
        assert h.emitted == [], (cmd, h.emitted)


def test_an_unknown_command_is_answered_not_dropped():
    h = _routing_handler()
    h.handle({"cmd": "format_disk"})
    assert h.reached == []
    assert h.emitted == [("error", {"message": "Unknown command: format_disk"})]


def test_a_handler_that_raises_is_reported_and_the_loop_survives():
    h = _routing_handler()

    def boom(_data):
        raise RuntimeError("adapter vanished")

    h._handle_ping = boom
    h.handle({"cmd": "ping"})
    assert h.emitted == [("error", {"message": "Command 'ping' failed: adapter vanished", "command": "ping"})]


def test_every_handler_method_is_routed_to():
    handlers = {n for n in dir(IPCHandler) if n.startswith("_handle_")}
    assert handlers == set(ROUTES.values()), sorted(handlers ^ set(ROUTES.values()))


def test_every_name_the_handler_is_reached_by_is_still_on_it():
    expected = set(ROUTES.values()) | {
        "_GPS_REJECTS_BEFORE_REBASELINE", "_bounded_float", "_bounded_int",
        "_CLOCK_BACK_S", "_FIX_BRACKET_S", "_FIX_HISTORY_LEN", "_FIX_MATCH_S", "_fix_history", "_fix_near", "_fix_quality", "_fix_time",
        "_position_at", "_record_fix", "_speed_kmh",
        "_gps_loop", "_gps_loop_inner", "_say_gps_notices", "_haversine", "_intrusion_not_started", "_normalize_ports",
        "_port_or_none", "_publish_aps", "_reset_gps_baseline", "_validate_gps", "_judge_fix",
        "_run_live", "_run_wait", "_lid_warning", "_sleep_watch_loop", "_say_slept",
        "_wifi_loop", "_wifi_loop_inner", "_wifi_cycles", "_wait_for_scan",
        "_open_scan_notifier", "_note_scan_health", "_halt_survey", "_say_adapter_fallback",
        "_find_wifi_interface", "emit", "handle", "shutdown",
        "_extra_adapters_loop", "_extra_adapter_loop", "_publish_aps_locked", "_publish_lock",
        "_say_uncalibrated", "_wait_for_publishing",
        "_note_cover", "_cover_lock", "_cover_said", "_extra_cover",
    }
    have = {n for n in dir(IPCHandler) if not n.startswith("__")}
    assert have == expected, (sorted(expected - have), sorted(have - expected))


def test_the_static_helpers_are_still_callable_on_the_class():
    assert IPCHandler._bounded_int(500, 10, 1, 100) == 100
    assert IPCHandler._bounded_float("x", 3.0, 0.5, 300.0) == 3.0
    assert IPCHandler._port_or_none("443") == 443
    assert IPCHandler._haversine(13.0, 100.0, 13.0, 100.0) == 0
    assert IPCHandler._GPS_REJECTS_BEFORE_REBASELINE == 20


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    passed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"PASS {name}")
        except AssertionError as e:
            print(f"FAIL {name}: {e}")
    print(f"{passed}/{len(tests)} passed")
    sys.exit(0 if passed == len(tests) else 1)
