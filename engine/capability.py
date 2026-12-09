"""LOCKON EWAC — Hardware capability probe

Why this exists.

The capture-based modules (passive LAN discovery, the WPS beacon scan, VLAN
detection) need Npcap, and the WPS scan needs an adapter that can enter monitor
mode. "Can I import scapy" succeeds on a machine with no Npcap at all, so it is
not a precondition worth anything.

A capture on hardware that cannot see the traffic returns nothing, and nothing
looks exactly like "there was nothing to see". A null result that cannot be
distinguished from a clean one is worse than no result, so the operator is told
what the hardware cannot do *before* they run it.

Every probe is read-only. Nothing here transmits, and nothing here changes
adapter state — a capability check that reconfigured the radio would be its own
kind of surprise.
"""
import os
import platform
import subprocess
import sys
from winsys import system_tool


def _no_window_kwargs():
    if sys.platform == "win32":
        return {"creationflags": 0x08000000}  # CREATE_NO_WINDOW
    return {}


def is_admin() -> bool:
    """Elevation state, reported for context. No audit feature requires it."""
    try:
        if sys.platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def check_scapy() -> dict:
    try:
        import scapy
        version = getattr(scapy, "__version__", "unknown")
        return {"available": True, "version": version}
    except Exception as e:
        return {"available": False, "error": str(e),
                "hint": "pip install scapy  (required for all 802.11 features)"}


def check_npcap() -> dict:
    """Detect Npcap / WinPcap on Windows.

    Checked three ways because any one of them can be misleading on its own:
    the driver files, the registry service entry, and whether scapy's L2 socket
    can actually be constructed.
    """
    if sys.platform != "win32":
        # On Linux/macOS raw capture is a kernel + privileges question, not a
        # driver install, so report accordingly rather than claiming "missing".
        return {
            "available": None,
            "platform": platform.system(),
            "note": "Npcap is Windows-only. On this platform raw capture depends on privileges (root/CAP_NET_RAW).",
        }

    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    driver_paths = [
        os.path.join(system_root, "System32", "Npcap", "npcap.sys"),
        os.path.join(system_root, "System32", "drivers", "npcap.sys"),
        os.path.join(system_root, "System32", "wpcap.dll"),
        os.path.join(system_root, "SysWOW64", "wpcap.dll"),
    ]
    found_files = [p for p in driver_paths if os.path.exists(p)]

    service_present = False
    service_state = None
    try:
        result = subprocess.run([system_tool("sc"), "query", "npcap"], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=5, **_no_window_kwargs())
        if result.returncode == 0:
            service_present = True
            for line in result.stdout.splitlines():
                if "STATE" in line:
                    service_state = line.split(":", 1)[-1].strip()
                    break
    except Exception:
        pass

    # A registered service is not a running one.
    #
    # This was `bool(found_files) or service_present`, where `service_present`
    # means only that `sc query npcap` exited 0 -- true for a service that is
    # installed and stopped. `service_state` was parsed directly above and then
    # never read by anything. So a stopped Npcap, or a leftover WinPcap
    # `wpcap.dll` from an old install, reported `npcap.available: true`.
    service_running = bool(service_state and "RUNNING" in service_state.upper())
    # Then `bool(found_files) or service_running`, which the driver files alone
    # satisfy, so a stopped Npcap still reported available. Where the service
    # exists its state decides; the files speak only when it cannot be asked.
    available = service_running if service_present else bool(found_files)
    out = {
        "available": available,
        "driver_files": found_files,
        "service_present": service_present,
        "service_state": service_state,
        "service_running": service_running,
    }
    if service_present and not service_running:
        out["note"] = (
            f"The Npcap service is installed but its state is {service_state or 'unknown'}. "
            "Raw capture will fail until it is running."
        )
    if not available:
        out["hint"] = ("Npcap is not installed. Install it from https://npcap.com "
                       "with 'Support raw 802.11 traffic' enabled, then restart LOCKON.")
    return out


def check_raw_socket(interface: str = None) -> dict:
    """Can scapy actually open a layer-2 socket on `interface`?

    Npcap files can be present while the install is broken or lacks the raw
    802.11 option, so probe the capability itself rather than trusting the
    driver's presence.

    `interface` is the adapter the capture will really use, and it matters.
    This took no argument, so `conf.L2socket()` bound `conf.iface` -- whatever
    carries the default route, typically the Ethernet port on a docked rig. The
    result then drove `ready` for features that sniff the operator-selected
    adapter instead, so with the capture dongle unplugged while Npcap worked fine
    on Ethernet, the probe reported every feature ready.

    The interface actually probed is returned either way, so a `ready` can be
    attributed to something rather than taken on trust.
    """
    try:
        from scapy.all import conf
        sock_cls = getattr(conf, "L2socket", None)
        if sock_cls is None:
            return {"available": False, "error": "scapy has no L2socket configured",
                    "probed_interface": interface}
        # Constructing and immediately closing is enough: it fails loudly when
        # the capture driver is missing, and it puts nothing on the wire.
        probed = interface or getattr(conf, "iface", None)
        s = sock_cls(iface=interface) if interface else sock_cls()
        try:
            s.close()
        except Exception:
            pass
        return {"available": True, "probed_interface": str(probed) if probed else None}
    except Exception as e:
        # Why it failed decides what the operator should do. A saved adapter
        # that is simply unplugged -- a USB capture dongle -- produced scapy's
        # "Interface '...' not found !", which read like a driver fault and
        # blocked every capture feature with no hint that plugging it in, or
        # choosing the built-in adapter, was the whole fix.
        if interface and not _interface_present(interface):
            return {
                "available": False,
                "missing": True,
                "probed_interface": interface,
                "error": f"The selected adapter '{interface}' is not connected - Windows does not list it.",
                "hint": (f"Plug '{interface}' in, or choose another adapter under Settings > "
                         "Hardware Interfaces; the readiness check re-runs when the selection changes."),
            }
        return {"available": False, "error": str(e),
                "probed_interface": interface or str(getattr(_scapy_conf(), "iface", None) or ""),
                "hint": ("Raw layer-2 capture is unavailable on "
                         f"{interface or 'the default interface'}. "
                         "Usually Npcap is missing or the wrong adapter is selected.")}


def _interface_present(name: str) -> bool:
    """Whether an adapter by this name (Windows name, description or NPF name)
    is one the system lists now. Unknown counts as present: this only exists to
    say "not connected" when that is established, never to guess it."""
    try:
        from scapy.all import conf
        for iface in conf.ifaces.values():
            if name in (getattr(iface, "name", None), getattr(iface, "description", None),
                        getattr(iface, "network_name", None)):
                return True
        return False
    except Exception:
        return True


def _scapy_conf():
    """scapy's conf, or a stand-in, so the error path above cannot itself raise."""
    try:
        from scapy.all import conf
        return conf
    except Exception:
        return type("_NoConf", (), {"iface": None})()


def list_interfaces() -> list:
    """Interfaces scapy can see, with whatever detail it exposes."""
    try:
        from scapy.all import get_working_ifaces
        out = []
        for iface in get_working_ifaces():
            out.append({
                "name": getattr(iface, "name", str(iface)),
                "description": getattr(iface, "description", None),
                "mac": getattr(iface, "mac", None),
                "index": getattr(iface, "index", None),
            })
        return out
    except Exception:
        try:
            from scapy.all import get_if_list
            return [{"name": n} for n in get_if_list()]
        except Exception:
            return []


def check_wifi_scan() -> dict:
    """Can the managed-mode scanner run at all?

    `probe()` reported `wifi_scan: {"ready": True}` as a constant, which is the
    one kind of statement this module exists to stop. Managed-mode scanning does
    not need Npcap, but it does need pywifi to import and it does need at least
    one WLAN interface — on a machine with no wireless adapter, or with the
    WLAN AutoConfig service stopped, the scan returns nothing while the
    capability report says it is ready. An empty scan that reads as "no access
    points here" is the null-result failure this module exists to prevent.
    """
    try:
        import pywifi
    except Exception as e:
        return {"ready": False, "error": f"pywifi is unavailable: {type(e).__name__}: {e}",
                "hint": "pip install pywifi comtypes"}
    try:
        interfaces = pywifi.PyWiFi().interfaces()
    except Exception as e:
        return {"ready": False, "error": f"the WLAN interface list could not be read: {type(e).__name__}: {e}",
                "hint": "On Windows this usually means the WLAN AutoConfig service is stopped."}
    if not interfaces:
        return {"ready": False, "error": "no wireless interface was found",
                "hint": "Managed-mode scanning needs a Wi-Fi adapter. A scan would return nothing, "
                        "which is not the same as there being no access points nearby."}
    return {"ready": True, "interface_count": len(interfaces),
            "interfaces": [getattr(i, "name", lambda: str(i))() if callable(getattr(i, "name", None))
                           else str(getattr(i, "name", i)) for i in interfaces]}


def _wlan_helper_path():
    """Npcap's WlanHelper.exe, which can ask a Wi-Fi driver what it supports."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    path = os.path.join(root, "System32", "Npcap", "WlanHelper.exe")
    return path if os.path.exists(path) else None


def _adapter_guid(interface: str):
    """The adapter's GUID, without braces (the form WlanHelper accepts), from
    its Windows name or description. GUID rather than name: names can be
    renamed, duplicated across adapters and localised."""
    try:
        from scapy.all import conf
        for iface in conf.ifaces.values():
            if interface in (getattr(iface, "name", None), getattr(iface, "description", None),
                             getattr(iface, "network_name", None)):
                network_name = getattr(iface, "network_name", "") or ""
                if "NPF_" in network_name:
                    return network_name.split("NPF_", 1)[1].strip("{}")
    except Exception:
        pass
    return None


def query_operation_modes(interface: str, run=None):
    """The 802.11 operation modes the adapter's driver reports, or None.

    `WlanHelper <guid> modes` is a read-only query of the driver's capability
    (it does not switch the adapter, so the operator's connection is untouched),
    and answers e.g. "managed" or "managed, monitor". None means it could not be
    asked -- no WlanHelper, an adapter scapy does not list, or a failed query --
    which is not the same as "no monitor mode".
    """
    helper = _wlan_helper_path()
    guid = _adapter_guid(interface) if interface else None
    if not helper or not guid:
        return None
    run = run or subprocess.run
    try:
        result = run([helper, guid, "modes"], capture_output=True, text=True, encoding="utf-8",
                     errors="replace", timeout=8, **_no_window_kwargs())
    except Exception:
        return None
    if result.returncode != 0 or not (result.stdout or "").strip():
        return None
    first = result.stdout.strip().splitlines()[0]
    modes = [m.strip().lower() for m in first.split(",") if m.strip()]
    return modes or None


def check_monitor_mode(interface: str = None) -> dict:
    """Report monitor-mode support as honestly as the platform allows.

    With an adapter named, its driver is asked which operation modes it supports
    (`query_operation_modes`, read-only). That is a statement from the driver,
    not a guess: "managed" alone is a definite no, and the WPS scan is blocked
    with the reason rather than left to come back inconclusive.

    This used to say that monitor mode could not be determined on Windows without
    switching the adapter, and so reported every adapter as unknown -- including
    built-in cards whose drivers plainly report managed mode only. Unknown is now
    kept for when the driver cannot be asked.

    A driver that lists "monitor" is reported as supported, with the caveat that
    the capture itself is the final proof: the WPS scan reports inconclusive if
    no beacon arrives.
    """
    if sys.platform != "win32":
        supported = None
        note = "On Linux, check with `iw list` for 'monitor' under supported interface modes."
        return {"supported": supported, "determinable": False, "note": note}

    npcap = check_npcap()
    raw = check_raw_socket(interface)

    if not npcap.get("available"):
        return {
            "supported": False,
            "determinable": True,
            "reason": "Npcap is not installed, so raw 802.11 capture is impossible regardless of the adapter.",
        }
    if not raw.get("available"):
        return {
            "supported": False,
            "determinable": True,
            "reason": f"Raw layer-2 socket could not be opened: {raw.get('error')}",
        }
    modes = query_operation_modes(interface) if interface else None
    if modes is not None:
        if "monitor" in modes:
            return {
                "supported": True,
                "determinable": True,
                "source": "driver",
                "modes": modes,
                "note": ("The adapter's driver reports monitor mode. The WPS scan is the final proof: "
                         "it reports inconclusive if no beacon arrives."),
            }
        return {
            "supported": False,
            "determinable": True,
            "source": "driver",
            "modes": modes,
            "reason": (f"This adapter's driver supports {', '.join(modes)} mode only, not monitor mode. "
                       "The WPS scan needs an adapter whose Windows driver supports monitor mode "
                       "(usually a USB adapter)."),
        }
    return {
        "supported": None,
        "determinable": False,
        "note": ("Npcap and raw capture are available. Whether this specific adapter can enter "
                 "monitor mode cannot be confirmed without a live test capture — most built-in "
                 "Windows adapters cannot. Run a short capture against a known AP to confirm."),
    }


def probe(interface: str = None) -> dict:
    """Full capability report, and what each shortfall actually blocks.

    `interface` is the adapter the operator has selected for capture. Without it
    the raw-socket test binds whatever carries the default route and then answers
    on behalf of six features that use a different adapter entirely; see
    `check_raw_socket`.
    """
    scapy_info = check_scapy()
    npcap = check_npcap() if scapy_info["available"] else {"available": False, "error": "scapy unavailable"}
    raw = check_raw_socket(interface) if scapy_info["available"] else {"available": False, "error": "scapy unavailable"}
    monitor = check_monitor_mode(interface) if scapy_info["available"] else {"supported": False, "determinable": True,
                                                                    "reason": "scapy unavailable"}
    admin = is_admin()

    raw_ok = bool(raw.get("available"))
    wifi_scan = check_wifi_scan()

    # What the operator is actually allowed to trust, per feature.
    features = {
        "wifi_scan": {
            "ready": bool(wifi_scan.get("ready")),
            "requires": "Windows Wi-Fi API (PyWiFi) and a wireless adapter",
            "note": "Managed-mode scanning works without Npcap.",
            "caveat": "Without an adapter a scan returns an empty list, which is not "
                      "evidence that no access points are present.",
            **({"error": wifi_scan["error"]} if wifi_scan.get("error") else {}),
            **({"hint": wifi_scan["hint"]} if wifi_scan.get("hint") else {}),
        },
        "passive_sigint": {
            "ready": raw_ok,
            "confirmed": raw_ok,
            "requires": "Npcap (managed mode is sufficient for broadcast traffic)",
        },
        "wps_scan": {
            # Three answers, from the adapter's driver (check_monitor_mode):
            #   it reports monitor mode  -> ready and confirmed;
            #   it reports no monitor    -> blocked, with the driver's reason --
            #                               a scan could only come back empty;
            #   it could not be asked    -> ready but unconfirmed, and the scan
            #                               reports inconclusive if it sees nothing.
            "ready": raw_ok and monitor.get("supported") is not False,
            "confirmed": raw_ok and monitor.get("supported") is True,
            **({"blocked_by": monitor.get("reason")} if raw_ok and monitor.get("supported") is False else {}),
            "requires": "Npcap + monitor-mode adapter (WPS is read from beacon frames)",
            "caveat": "Without monitor mode no beacon is captured and the scan is reported "
                      "inconclusive, not as 'no WPS'.",
        },
    }
    features["wifi_scan"]["confirmed"] = features["wifi_scan"]["ready"]

    blocking = [name for name, f in features.items() if not f["ready"]]
    unconfirmed = [name for name, f in features.items() if f["ready"] and not f["confirmed"]]

    return {
        "platform": platform.system(),
        "platform_release": platform.release(),
        "python": platform.python_version(),
        "elevated": admin,
        "scapy": scapy_info,
        "npcap": npcap,
        "raw_socket": raw,
        # What the raw-socket answer is about. A `ready` with no adapter named is
        # an answer about the default route, which is how an unplugged capture
        # dongle used to report every feature as available.
        "capture_interface": raw.get("probed_interface"),
        "capture_interface_requested": interface,
        "monitor_mode": monitor,
        "wifi_scan": wifi_scan,
        "interfaces": list_interfaces() if scapy_info["available"] else [],
        "features": features,
        "unavailable_features": blocking,
        "unconfirmed_features": unconfirmed,
        "summary": (
            f"{len(blocking)} feature(s) unavailable on this machine." if blocking
            else f"{len(unconfirmed)} feature(s) can run but their precondition could not be confirmed."
            if unconfirmed
            else "Every feature this probe can check is available."
        ),
    }
