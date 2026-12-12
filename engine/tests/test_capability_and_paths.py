"""Tests for the hardware capability probe.

    python engine/tests/test_capability_and_paths.py
    python -m pytest engine/tests/test_capability_and_paths.py

Why this exists.

**`capability.py`** is the module that decides what the operator is allowed to
trust. Its own docstring names the failure it exists to prevent: a capture on
hardware that cannot see the traffic returns nothing, and nothing looks exactly
like "there was nothing to see". Two properties therefore have to hold no matter
what the hardware says, and only a test can hold them:

  * no feature is offered that the app no longer runs -- the monitor-mode WPS
    scan is gone, and a `wps_scan` row read WPS SCAN BLOCKED in Settings while
    every survey scan was measuring WPS from the beacon; and
  * nothing reports itself ready as a constant. `wifi_scan.ready` was hardcoded
    `True`, so a machine with no wireless adapter — or with WLAN AutoConfig
    stopped — was told managed-mode scanning was available. A scan then returns
    an empty list, and an empty list reads as "no access points nearby".

Nothing here touches the network.
"""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import capability  # noqa: E402


# ── Capability probe ────────────────────────────────────────────────────────

def test_the_capability_probe_reports_every_feature_it_gates():
    report = capability.probe()
    assert set(report["features"]) == {
        "wifi_scan", "passive_sigint",
    }, sorted(report["features"])


def test_unavailable_features_agrees_with_the_feature_table():
    report = capability.probe()
    derived = sorted(name for name, f in report["features"].items() if not f["ready"])
    assert sorted(report["unavailable_features"]) == derived


def test_the_monitor_mode_wps_scan_is_not_a_feature_any_more():
    """WPS is read from the beacon elements of every survey scan
    (`wlan_api.wps_from_ies`), through the ordinary Wi-Fi interface. The
    monitor-mode sniff this probe used to gate is gone, and so is the driver
    query that existed only for it: a `wps_scan` row showed WPS SCAN BLOCKED on
    a built-in adapter while WPS was being measured on every scan."""
    saved = (capability.check_scapy, capability.check_npcap, capability.check_raw_socket,
             capability.check_wifi_scan)
    try:
        capability.check_scapy = lambda: {"available": True, "version": "test"}
        capability.check_npcap = lambda: {"available": True}
        capability.check_raw_socket = lambda interface=None: {"available": True, "probed_interface": interface}
        capability.check_wifi_scan = lambda: {"ready": True}
        report = capability.probe("Intel(R) Wi-Fi 7 BE200 320MHz")
    finally:
        (capability.check_scapy, capability.check_npcap, capability.check_raw_socket,
         capability.check_wifi_scan) = saved
    assert "wps_scan" not in report["features"], report["features"]
    assert "monitor_mode" not in report, sorted(report)
    for gone in ("check_monitor_mode", "query_operation_modes"):
        assert not hasattr(capability, gone), gone
    assert report["unavailable_features"] == [] and report["unconfirmed_features"] == []
    assert report["summary"] == "Every feature this probe can check is available."


def test_unconfirmed_and_unavailable_never_overlap():
    report = capability.probe()
    assert not set(report["unconfirmed_features"]) & set(report["unavailable_features"])
    for name in report["unconfirmed_features"]:
        assert report["features"][name]["ready"] and not report["features"][name]["confirmed"]


def test_every_capture_feature_carries_the_null_result_warning():
    # A feature that can silently produce nothing must say so here, because this
    # text is what stops an empty result being read as a clean one.
    report = capability.probe()
    assert report["features"]["wifi_scan"].get("caveat")


def test_wifi_scan_readiness_is_measured_not_assumed():
    fake = types.ModuleType("pywifi")

    class _PyWiFi:
        def interfaces(self):
            return []

    fake.PyWiFi = _PyWiFi
    original = sys.modules.get("pywifi")
    sys.modules["pywifi"] = fake
    try:
        result = capability.check_wifi_scan()
    finally:
        if original is None:
            del sys.modules["pywifi"]
        else:
            sys.modules["pywifi"] = original

    assert result["ready"] is False, "no adapter means no scan, whatever the constant said"
    assert "no wireless interface" in result["error"]
    assert "not the same as there being no access points" in result["hint"]


def test_an_unreadable_interface_list_is_not_ready_either():
    fake = types.ModuleType("pywifi")

    class _PyWiFi:
        def interfaces(self):
            raise OSError("the WLAN AutoConfig service is not running")

    fake.PyWiFi = _PyWiFi
    original = sys.modules.get("pywifi")
    sys.modules["pywifi"] = fake
    try:
        result = capability.check_wifi_scan()
    finally:
        if original is None:
            del sys.modules["pywifi"]
        else:
            sys.modules["pywifi"] = original

    assert result["ready"] is False
    assert "AutoConfig" in result["hint"]


def test_a_missing_pywifi_is_reported_with_a_fix_rather_than_a_crash():
    original = sys.modules.get("pywifi")
    sys.modules["pywifi"] = None  # import raises ImportError for a None entry
    try:
        result = capability.check_wifi_scan()
    finally:
        if original is None:
            del sys.modules["pywifi"]
        else:
            sys.modules["pywifi"] = original

    assert result["ready"] is False
    assert "pip install" in result["hint"]


def test_npcap_on_a_non_windows_platform_is_unknown_not_missing():
    original = capability.sys.platform
    capability.sys.platform = "linux"
    try:
        result = capability.check_npcap()
    finally:
        capability.sys.platform = original

    # False would assert that a Windows-only driver is absent on a platform
    # where the question does not apply.
    assert result["available"] is None
    assert result.get("note")


def test_is_admin_never_raises():
    assert capability.is_admin() in (True, False)


def test_the_probe_is_json_serialisable():
    # It crosses the IPC boundary as JSON. A value that cannot be encoded would
    # take the whole capability response down with it.
    import json
    json.dumps(capability.probe())


# -- The raw-socket probe used to answer about the wrong adapter -------------

"""
`check_raw_socket()` took no interface, so `conf.L2socket()` bound `conf.iface` --
whatever carries the default route, typically the Ethernet port on a docked rig.
Its verdict then drove `ready` for features that sniff the operator-selected
adapter instead, so with the capture dongle unplugged while Npcap worked on Ethernet,
the probe reported every one of them `ready: true` -- answering about a different
adapter from the one the capture would use.
"""


class _FakeL2Socket:
    """Records the interface it was constructed for."""

    opened = []

    def __init__(self, iface=None):
        type(self).opened.append(iface)
        if iface == "NO-SUCH-ADAPTER":
            raise OSError("failed to set hardware filter to promiscuous mode")

    def close(self):
        pass


def _probe_with_fake_socket(interface):
    """
    `check_raw_socket(interface)` against a stand-in L2 socket.

    Only `conf.L2socket` is swapped. `conf.iface` is left alone and read back,
    because scapy validates an assignment to it against the real adapters on the
    machine and refuses an invented name.
    """
    import scapy.all as scapy_all
    original_cls = scapy_all.conf.L2socket
    _FakeL2Socket.opened = []
    scapy_all.conf.L2socket = _FakeL2Socket
    try:
        return (capability.check_raw_socket(interface),
                list(_FakeL2Socket.opened),
                str(scapy_all.conf.iface))
    finally:
        scapy_all.conf.L2socket = original_cls


def test_the_raw_socket_test_binds_the_interface_it_was_given():
    # The defect in one assertion: the adapter asked about must be the adapter
    # opened, not whatever scapy defaults to.
    _, opened, _default = _probe_with_fake_socket("Wi-Fi 2 (capture dongle)")
    assert opened == ["Wi-Fi 2 (capture dongle)"], opened


def test_a_failure_on_the_chosen_adapter_is_not_ready():
    result, _, _default = _probe_with_fake_socket("NO-SUCH-ADAPTER")
    assert result["available"] is False
    assert result["error"]


def test_an_unplugged_adapter_is_reported_as_not_connected():
    """A saved USB adapter that is unplugged blocked every capture feature with
    scapy's "Interface '...' not found !", which reads like a driver fault. The
    fix the operator needs is to plug it in or pick another adapter."""
    result, _, _default = _probe_with_fake_socket("NO-SUCH-ADAPTER")
    assert result["missing"] is True
    assert "NO-SUCH-ADAPTER" in result["error"] and "not connected" in result["error"]
    assert "Hardware Interfaces" in result["hint"]


def test_a_present_adapter_that_fails_is_not_called_unplugged():
    # Only an adapter the system does not list is "not connected"; one it lists
    # that still fails is a capture problem, and keeps the real error.
    import scapy.all as scapy_all
    present = next(iter(scapy_all.conf.ifaces.values()), None)
    if present is None:
        return  # a machine with no adapters at all has nothing to test here
    original = _FakeL2Socket.__init__

    def failing(self, iface=None):
        raise OSError("failed to set hardware filter to promiscuous mode")
    _FakeL2Socket.__init__ = failing
    try:
        result, _, _default = _probe_with_fake_socket(present.name)
    finally:
        _FakeL2Socket.__init__ = original
    assert result["available"] is False
    assert not result.get("missing")
    assert "promiscuous" in result["error"]


def test_the_result_names_the_adapter_it_is_about():
    # A `ready` with nothing attributing it is how this hid for so long.
    result, _, _default = _probe_with_fake_socket("Wi-Fi 2 (capture dongle)")
    assert result["probed_interface"] == "Wi-Fi 2 (capture dongle)"


def test_a_failure_still_names_the_adapter():
    result, _, _default = _probe_with_fake_socket("NO-SUCH-ADAPTER")
    assert result["probed_interface"] == "NO-SUCH-ADAPTER"
    assert "NO-SUCH-ADAPTER" in result["hint"]


def test_with_no_adapter_named_the_default_is_reported_rather_than_implied():
    result, opened, default_iface = _probe_with_fake_socket(None)
    # Opened with no interface, i.e. scapy's default -- and the result says which
    # adapter that was, rather than leaving a bare `ready` to be read as being
    # about the capture dongle.
    assert opened == [None], opened
    assert result["probed_interface"] == default_iface


def test_the_probe_carries_the_capture_interface_through_to_the_report():
    # So the UI and the report can say which adapter the gates are about.
    report = capability.probe("Wi-Fi 2 (capture dongle)")
    assert report["capture_interface_requested"] == "Wi-Fi 2 (capture dongle)"
    assert "capture_interface" in report


def test_a_registered_but_stopped_npcap_service_is_not_available():
    """
    `available` was `bool(found_files) or service_present`, where
    `service_present` means only that `sc query npcap` exited 0 -- true for a
    service that is installed and stopped. `service_state` was parsed one line
    above and read by nothing.
    """
    import subprocess as _sp

    class _Result:
        returncode = 0
        stdout = "SERVICE_NAME: npcap\n        STATE              : 1  STOPPED\n"

    original_run = capability.subprocess.run
    original_exists = capability.os.path.exists
    capability.subprocess.run = lambda *a, **k: _Result()
    capability.os.path.exists = lambda p: False   # no driver files either
    try:
        if capability.sys.platform != "win32":
            return  # the function reports platform-not-applicable off Windows
        out = capability.check_npcap()
    finally:
        capability.subprocess.run = original_run
        capability.os.path.exists = original_exists

    assert out["service_present"] is True
    assert out["service_running"] is False
    assert out["available"] is False, "a stopped service was reported as available"
    assert out.get("note"), "the stopped state has to be stated"
    del _sp


def _npcap_with(state_line, files_exist, sc_raises=False):
    class _Result:
        returncode = 0
        stdout = f"SERVICE_NAME: npcap\n        STATE              : {state_line}\n"

    def run(*a, **k):
        if sc_raises:
            raise OSError("sc.exe unavailable")
        return _Result()
    original_run = capability.subprocess.run
    original_exists = capability.os.path.exists
    original_platform = capability.sys.platform
    capability.subprocess.run = run
    capability.os.path.exists = lambda p: files_exist
    capability.sys.platform = "win32"
    try:
        return capability.check_npcap()
    finally:
        capability.subprocess.run = original_run
        capability.os.path.exists = original_exists
        capability.sys.platform = original_platform


def test_a_stopped_npcap_is_not_available_even_with_its_driver_files_present():
    """`bool(found_files) or service_running` was true whenever npcap.sys
    existed, so the stopped-service fix above only held with no files."""
    out = _npcap_with("1  STOPPED", files_exist=True)
    assert out["driver_files"] and out["service_running"] is False
    assert out["available"] is False, "a stopped service was reported as available"
    assert _npcap_with("4  RUNNING", files_exist=True)["available"] is True
    # No service state to read: the driver files are the evidence there is.
    assert _npcap_with("", files_exist=True, sc_raises=True)["available"] is True


def test_a_capture_failure_does_not_tell_the_operator_to_elevate():
    # Audit-only, and nothing in it needs elevation; the hint said otherwise.
    original = capability._interface_present
    capability._interface_present = lambda name: True
    try:
        result, _, _default = _probe_with_fake_socket("NO-SUCH-ADAPTER")
    finally:
        capability._interface_present = original
    assert result["available"] is False and not result.get("missing")
    assert "elevat" not in result["hint"].lower(), result["hint"]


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
