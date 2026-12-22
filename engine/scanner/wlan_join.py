"""
Join a Wi-Fi network so the LAN behind it can be audited.

A LAN audit sweeps the network this machine is joined to. Before this, the
operator left the app, joined through Windows, and came back; the target drawer
could only say "NOT CONNECTED". This joins from the drawer instead, and is
deliberately narrow about it:

  * **A temporary profile, never the operator's own.** Windows names a profile
    after its SSID, so writing one under the SSID would overwrite whatever the
    operator had saved. Profiles made here are named `LOCKON-AUDIT-...`, set to
    connect manually (never automatically), and `forget` deletes only names with
    that prefix.
  * **The passphrase is handled once.** `netsh wlan add profile` only reads a
    file, so the profile XML is written to a private temporary directory, handed
    to netsh, and deleted in a `finally`; one a killed engine left behind is
    deleted when the engine next starts (`remove_leftover_workdirs`). Windows
    then holds the key itself (DPAPI-protected). It never appears in an event,
    a log line or an exception message -- the handler echoes exceptions to the
    UI, so this module never builds one from its input.
  * **Joined by SSID, verified by BSSID.** Windows connects to a network, not to
    a radio: with several access points sharing an SSID it picks one. The result
    states which BSSID was actually joined and whether it is the one asked for,
    because for a suspected evil twin that difference is the whole question.
  * **Three security types.** OPEN, WPA2-Personal and WPA3-Personal. 802.1X
    (Enterprise) needs credentials and certificate trust this cannot set up
    honestly, and WEP / WPA1 are legacy; each is refused with the reason.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape

from winsys import system_tool
from scanner import netsh_wlan

PROFILE_PREFIX = "LOCKON-AUDIT-"

# family -> (authentication, encryption) in the WLAN profile schema.
SUPPORTED = {
    "OPEN": ("open", "none"),
    "WPA2": ("WPA2PSK", "AES"),
    "WPA3": ("WPA3SAE", "AES"),
}

_REFUSED = {
    "WEP": "WEP is a legacy cipher; join it through Windows if this audit really needs it.",
    "WPA": "WPA1 (TKIP) is legacy; join it through Windows if this audit really needs it.",
    "ENTERPRISE": ("802.1X (Enterprise) networks need an account and certificate trust "
                   "that this cannot set up honestly; join through Windows, then audit."),
}

_BSSID = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


class JoinError(ValueError):
    """A request this module refuses. The message is safe to show: it never
    contains the passphrase."""


def _no_window_kwargs():
    if sys.platform == "win32":
        return {"creationflags": 0x08000000}  # CREATE_NO_WINDOW
    return {}


def _run(args, timeout=15):
    """Run netsh. Returns (returncode, stdout); never raises."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, **_no_window_kwargs())
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001 -- the caller reports a failed step
        return -1, f"{type(e).__name__}"


def family_of(encryption, auth_type=None):
    """Map an access point's reported security onto a join family, or a refusal key."""
    auth = (auth_type or "").lower()
    if "enterprise" in auth or "802.1x" in auth:
        return "ENTERPRISE"
    enc = (encryption or "").upper()
    if enc in ("OPEN", "NONE"):
        return "OPEN"
    if not enc:
        # Unknown is not open: guessing OPEN would try a secured network bare.
        return "UNKNOWN"
    if enc.startswith("WPA3"):
        return "WPA3"
    if enc.startswith("WPA2"):
        return "WPA2"
    if enc.startswith("WPA"):
        return "WPA"
    if enc.startswith("WEP"):
        return "WEP"
    return enc


def profile_name(ssid: str, octets=None) -> str:
    """A profile name that cannot collide with the operator's own.

    Readable where the SSID allows, and always unique to the SSID's exact bytes:
    `octets` (`ssid_octets`) where the name is not UTF-8.
    """
    raw = octets if octets is not None else ssid.encode("utf-8")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", ssid)[:32].strip("_") or "network"
    return f"{PROFILE_PREFIX}{safe}-{hashlib.sha256(raw).hexdigest()[:8]}"


def ssid_octets(data: dict) -> bytes:
    """The octets a join names its network by.

    A name that is not UTF-8 (TIS-620, GBK, another older code page) is listed
    one character per octet (`wlan_api.ssid_name`), and its octets come with it
    as `ssid_hex`. Encoded as UTF-8, that listed name is another network:
    TIS-620 B7 B4 CA CD BA became C2 B7 C2 B4 C3 8A C3 8D C2 BA, which nothing
    broadcasts, and a name of more than 16 such octets was refused as longer
    than 32. Any other name is its UTF-8, as it always was.

    The octets must be the listed name's, read the way the scan reads them, or
    the request is refused: a profile is never written for octets that are not
    the network asked for.
    """
    ssid = data.get("ssid")
    hexed = data.get("ssid_hex")
    if hexed is None or hexed == "":
        return ssid.encode("utf-8")
    from scanner import wlan_api
    try:
        octets = bytes.fromhex(hexed) if isinstance(hexed, str) else None
    except ValueError:
        octets = None
    if octets is None or wlan_api.ssid_name(octets)[0] != ssid:
        raise JoinError("The network's name and its octets do not agree; scan again, then join.")
    return octets


def validate(data: dict):
    """Check a join request. Returns (ssid, bssid, family, passphrase).

    Raises JoinError with an operator-readable reason. Nothing raised here
    includes the passphrase.
    """
    ssid = data.get("ssid")
    if not isinstance(ssid, str) or not ssid:
        raise JoinError("A network name is required; a hidden network cannot be joined from here.")
    if len(ssid_octets(data)) > 32:
        raise JoinError("That network name is longer than 802.11 allows (32 bytes).")

    bssid = data.get("bssid")
    bssid = netsh_wlan.normalize_bssid(bssid) if isinstance(bssid, str) else None
    if bssid and not _BSSID.match(bssid):
        bssid = None

    family = data.get("family")
    if not isinstance(family, str):
        raise JoinError("The network's security type is required.")
    family = family.upper()
    if family in _REFUSED:
        raise JoinError(_REFUSED[family])
    if family not in SUPPORTED:
        raise JoinError(f"{family} networks cannot be joined from here; join through Windows, then audit.")

    passphrase = data.get("passphrase")
    if passphrase in ("", None):
        passphrase = None
    if family == "OPEN":
        passphrase = None
    elif passphrase is not None:
        if not isinstance(passphrase, str):
            raise JoinError("The passphrase must be text.")
        is_hex_key = len(passphrase) == 64 and all(c in "0123456789abcdefABCDEF" for c in passphrase)
        if not is_hex_key:
            if not 8 <= len(passphrase) <= 63:
                raise JoinError("A WPA passphrase is 8 to 63 characters.")
            if any(not (0x20 <= ord(c) <= 0x7E) for c in passphrase):
                raise JoinError("A WPA passphrase uses printable ASCII characters only.")
        elif family == "WPA3":
            raise JoinError("WPA3 networks take a passphrase, not a 64-digit hex key.")
    return ssid, bssid, family, passphrase


def build_profile_xml(name: str, ssid: str, family: str, passphrase=None, octets=None) -> str:
    """A WLAN profile for one network.

    The SSID goes in as hex, which is exact for any bytes: `octets`
    (`ssid_octets`) where the name is not UTF-8, the name's UTF-8 otherwise.
    The name element is there for display only. `connectionMode` is manual, so
    Windows never joins this network on its own later.
    """
    auth, enc = SUPPORTED[family]
    ssid_hex = (octets if octets is not None else ssid.encode("utf-8")).hex().upper()
    if family == "OPEN":
        shared = ""
    else:
        if passphrase is None:
            raise JoinError("This network needs its passphrase.")
        key_type = "networkKey" if len(passphrase) == 64 and family == "WPA2" else "passPhrase"
        shared = (
            "<sharedKey>"
            f"<keyType>{key_type}</keyType>"
            "<protected>false</protected>"
            f"<keyMaterial>{escape(passphrase)}</keyMaterial>"
            "</sharedKey>"
        )
    return (
        '<?xml version="1.0"?>'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
        f"<name>{escape(name)}</name>"
        f"<SSIDConfig><SSID><hex>{ssid_hex}</hex><name>{escape(ssid)}</name></SSID></SSIDConfig>"
        "<connectionType>ESS</connectionType>"
        "<connectionMode>manual</connectionMode>"
        "<MSM><security>"
        f"<authEncryption><authentication>{auth}</authentication>"
        f"<encryption>{enc}</encryption><useOneX>false</useOneX></authEncryption>"
        f"{shared}"
        "</security></MSM>"
        "</WLANProfile>"
    )


def _iface_args(interface):
    return [f"interface={interface}"] if interface else []


def saved_profiles(run=_run):
    """Names of the Wi-Fi profiles Windows already holds.

    Read from the shape of the output, not its words. netsh's labels are
    localized, and this used to keep only lines whose label contained
    "profile" -- which on a Thai or German Windows is no line at all, so the
    LOCKON-AUDIT- profiles were never offered for removal. Each profile is an
    indented `<label> : <name>` line; headers ("Profiles on interface Wi-Fi:")
    are not indented. A machine with two adapters lists a profile once per
    adapter, so names are de-duplicated.
    """
    code, out = run([system_tool("netsh"), "wlan", "show", "profiles"])
    if code != 0:
        return []
    names = []
    for line in out.splitlines():
        if not line[:1].isspace() or ":" not in line:
            continue
        label, value = (part.strip() for part in line.split(":", 1))
        if label and value and value not in names:
            names.append(value)
    return names


def has_saved_profile(ssid: str, interface=None, run=_run) -> bool:
    """Whether Windows already holds a profile for this network.

    Asked by name and answered by the exit code alone (netsh exits 1 with
    "Profile ... is not found on the system"), so no localized text is read.
    Windows names a profile after its SSID. The passphrase stored in it is
    never asked for: `netsh wlan connect` lets Windows use it directly.
    """
    code, _ = run([system_tool("netsh"), "wlan", "show", "profile", f"name={ssid}",
                   *_iface_args(interface)])
    return code == 0


_WORKDIR_PREFIX = "lockon-join-"
_PROFILE_FILE = "profile.xml"
# What `tempfile.mkdtemp(prefix=_WORKDIR_PREFIX)` names a folder: the prefix and
# eight characters of tempfile's own alphabet. `remove_leftover_workdirs` touches
# nothing else.
_WORKDIR_NAME = re.compile(re.escape(_WORKDIR_PREFIX) + r"[a-z0-9_]{8}")
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT: a junction or a link


def _add_profile(xml: str, interface, run):
    """Hand the profile to netsh through a file that is deleted immediately."""
    workdir = tempfile.mkdtemp(prefix=_WORKDIR_PREFIX)
    path = os.path.join(workdir, _PROFILE_FILE)
    try:
        # Owner-only where the platform honours it; the directory is private
        # to this user under %TEMP% either way.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(xml)
        code, _ = run([system_tool("netsh"), "wlan", "add", "profile",
                       f"filename={path}", "user=current", *_iface_args(interface)])
        return code == 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _plain(path, is_kind):
    """Whether `path` is itself of that kind: not a link, a junction or another reparse point."""
    st = os.lstat(path)
    return is_kind(st.st_mode) and not getattr(st, "st_file_attributes", 0) & _REPARSE_POINT


def remove_leftover_workdirs(tmpdir=None) -> int:
    """Delete the profile folders an interrupted join left behind; return how many.

    `_add_profile` deletes its folder in a `finally`, and a `finally` does not
    run when the process is killed: the app closed, the engine restarted, or the
    power failed while netsh had the file. The profile in it holds the
    passphrase in plain text, so the engine clears these when it starts.

    Only a folder this module could have made is removed: a real directory
    (not a link or a junction) named exactly as `mkdtemp` names one here,
    holding nothing but `profile.xml` or nothing at all. Anything else is left
    as it is. The host stops the old engine before it starts a new one, so no
    join is in progress when this runs.
    """
    base = tmpdir if tmpdir is not None else tempfile.gettempdir()
    try:
        entries = list(os.scandir(base))
    except OSError:
        return 0
    removed = 0
    for entry in entries:
        if not _WORKDIR_NAME.fullmatch(entry.name):
            continue
        try:
            if not _plain(entry.path, stat.S_ISDIR):
                continue
            names = os.listdir(entry.path)
            if any(name != _PROFILE_FILE for name in names):
                continue
            if names:
                profile = os.path.join(entry.path, _PROFILE_FILE)
                if not _plain(profile, stat.S_ISREG):
                    continue
                os.remove(profile)
            os.rmdir(entry.path)
            removed += 1
        except OSError:
            continue
    return removed


def delete_profile(name: str, interface=None, run=_run) -> bool:
    """Delete a profile this module created. Refuses any other name."""
    if not isinstance(name, str) or not name.startswith(PROFILE_PREFIX):
        raise JoinError("Only a profile this tool created (LOCKON-AUDIT-...) can be removed from here.")
    code, _ = run([system_tool("netsh"), "wlan", "delete", "profile", f"name={name}",
                   *_iface_args(interface)])
    return code == 0


def connection_state(interface=None, ssid=None, api=None, guids=None, netsh=None) -> dict:
    """The association of the adapter a join used, and whether it could be read.

    `read` False means nothing could be established -- which must never be
    taken for "not joined". This used to be `netsh_wlan.connection_info()`,
    which answers for the first connected adapter (on a rig with two radios,
    the built-in card on the office network rather than the dongle that joined)
    and parses English labels (on any other Windows, nothing). Either way the
    join "timed out", and the profile it had just connected with was deleted.

    The WLAN API is asked first: it reports by GUID, in numbers, in any
    language. With an adapter name the GUID comes from `interface_guids`; with
    no name there is only one adapter to ask, or the one on `ssid`.

    `octets_read` says the SSID was read from its octets (the WLAN API), and
    `ssid_hex` then holds them for a name that is not UTF-8. netsh has only
    Windows' own reading of a name, so with it neither is known.
    """
    from scanner import wlan_api
    api = api or wlan_api.current_connections
    guids = guids or netsh_wlan.interface_guids
    netsh = netsh or netsh_wlan.connection_info
    unknown = {"read": False, "connected": None, "ssid": None, "bssid": None, "interface": interface}

    try:
        rows = api()
    except Exception:  # noqa: BLE001 -- unknown, not "not connected"
        rows = None
    if rows:
        chosen = None
        if interface:
            guid = (guids() or {}).get(interface)
            chosen = next((r for r in rows if guid and r.get("guid") == guid), None)
            if chosen is None and len(rows) == 1:
                chosen = rows[0]
        elif len(rows) == 1:
            chosen = rows[0]
        else:
            chosen = next((r for r in rows if r.get("connected") and r.get("ssid") == ssid), None)
            if chosen is None:
                # Several radios, none on the network: each was read, and none joined.
                return {"read": True, "connected": False, "ssid": None, "bssid": None,
                        "interface": interface}
        if chosen is not None:
            name = interface
            if name is None and chosen.get("connected"):
                # The join reads this adapter's IPv4 next, by name. Returned as
                # None, a join from a disconnected state asked for the address
                # of no adapter and always reported "no IPv4 address".
                try:
                    name = next((n for n, g in (guids() or {}).items()
                                 if g and g == chosen.get("guid")), None)
                except Exception:  # noqa: BLE001 -- unnamed, not a failed join
                    name = None
            return {"read": True, "connected": bool(chosen.get("connected")),
                    "ssid": chosen.get("ssid"), "bssid": chosen.get("bssid"),
                    "ssid_hex": chosen.get("ssid_hex"), "octets_read": True,
                    "interface": name}

    try:
        info = netsh(interface) or {}
    except Exception:  # noqa: BLE001
        return unknown
    if info.get("state") is None:
        return unknown
    return {"read": True, "connected": bool(info.get("connected")), "ssid": info.get("ssid"),
            "bssid": info.get("bssid"), "octets_read": False,
            "interface": info.get("interface") or interface}


def _on_network(info: dict, ssid: str, octets_hex) -> bool:
    """Whether a reading (`connection_state`) shows the adapter on the network asked for.

    By its listed name, and where the octets were read, by those too. A name
    that is not UTF-8 (`octets_hex`) is listed one character per octet, which
    is not how anything else shows it, and "Café" in Latin-1 lists as "Café" in
    UTF-8 does: the same name in another encoding is another network.
    """
    if not info.get("connected"):
        return False
    if info.get("octets_read"):
        seen = (info.get("ssid_hex") or "").upper() or None
        if octets_hex:
            return seen == octets_hex
        return seen is None and info.get("ssid") == ssid
    return info.get("ssid") == ssid


def join(data: dict, interface=None, progress=None, timeout=30.0,
         run=_run, connection=None,
         ipv4=netsh_wlan.adapter_ipv4, sleep=time.sleep, clock=time.monotonic) -> dict:
    """Join the network in `data`. Returns a result dict; never includes the passphrase.

    `progress(stage)` is called with "profile", "connecting", "address".
    `connection()` reports the adapter's association; see `connection_state`.
    """
    ssid, bssid, family, passphrase = validate(data)
    # The network's own octets, which a name that is not UTF-8 is known by
    # (`ssid_octets`); for any other name, its UTF-8, as before.
    octets = ssid_octets(data)
    from scanner import wlan_api
    octets_hex = wlan_api.ssid_hex(octets)
    say = progress or (lambda _stage: None)
    if connection is None:
        def connection():
            return connection_state(interface, ssid)
    result = {
        "ok": False, "ssid": ssid, "family": family,
        "bssid_requested": bssid, "bssid_joined": None, "bssid_matches": None,
        "interface": interface, "ip": None,
        "profile_name": None, "profile_created": False, "reason": None,
    }

    say("profile")
    if passphrase is None and family != "OPEN":
        # Use the profile the operator already saved for this network, if any:
        # Windows names it after the SSID. Nothing is created or changed.
        if has_saved_profile(ssid, interface, run):
            name = ssid
        else:
            result["reason"] = "This network needs its passphrase (Windows has no saved profile for it)."
            return result
    else:
        name = profile_name(ssid, octets)
        if not _add_profile(build_profile_xml(name, ssid, family, passphrase, octets), interface, run):
            result["reason"] = "Windows refused the network profile (netsh wlan add profile failed)."
            return result
        result["profile_created"] = True
    result["profile_name"] = name

    def give_up(reason):
        result["reason"] = reason
        if result["profile_created"]:
            # A failed attempt leaves nothing behind.
            try:
                delete_profile(name, interface, run)
            except JoinError:
                pass
            result["profile_created"] = False
            result["profile_name"] = None
        return result

    say("connecting")
    code, _ = run([system_tool("netsh"), "wlan", "connect", f"name={name}", *_iface_args(interface)])
    if code != 0:
        return give_up("Windows did not accept the connection request (netsh wlan connect failed).")

    deadline = clock() + timeout
    info = {}
    state_was_read = False
    while clock() < deadline:
        info = connection() or {}
        if info and info.get("read") is not False:
            state_was_read = True
        if _on_network(info, ssid, octets_hex):
            break
        sleep(1.0)
    else:
        if not state_was_read:
            # Windows accepted the request and this could not see the outcome.
            # Deleting the profile here would disconnect a join that may well
            # have worked, so it stays; FORGET on LAN AUDIT removes it.
            result["reason"] = ("Windows accepted the connection request, but this machine's "
                                "Wi-Fi state could not be read, so the join could not be verified. "
                                "Check the Wi-Fi status in Windows; the temporary profile was kept.")
            result["verified"] = False
            return result
        if octets_hex and info.get("connected") and not info.get("octets_read"):
            # Connected, under a name read by netsh, which reads a name that is
            # not UTF-8 its own way: perhaps this network, and not provably. Not
            # a wrong passphrase, and not undone, for the same reason as above.
            result["reason"] = ("Windows reports this adapter connected, but under a name that could "
                                "not be matched to this network's: the name is not UTF-8, and Windows "
                                "reads such a name its own way. Check the Wi-Fi status in Windows; "
                                "the temporary profile was kept.")
            result["verified"] = False
            return result
        return give_up("The connection did not complete in time. A wrong passphrase looks like this.")

    joined = netsh_wlan.normalize_bssid(info.get("bssid") or "") or None
    result["bssid_joined"] = joined
    result["bssid_matches"] = (joined == bssid) if (bssid and joined) else None
    result["interface"] = info.get("interface") or interface

    say("address")
    while clock() < deadline:
        ip = ipv4(result["interface"])
        if ip and not ip.startswith("169.254."):
            result["ip"] = ip
            break
        sleep(1.0)
    if not result["ip"]:
        # Associated but no address: the network is joined, there is just
        # nothing yet to sweep. Not undone -- the operator may want to wait.
        result["ok"] = True
        result["reason"] = "Joined, but no IPv4 address was assigned yet (DHCP has not answered)."
        return result

    result["ok"] = True
    return result
