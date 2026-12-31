"""LOCKON EWAC — WiFi Scanner Module (PyWiFi / Windows Native API)

Uses PyWiFi to leverage built-in Windows WiFi cards (Managed Mode)
instead of requiring Npcap/Monitor Mode adapters.
"""
import logging
import time
import pywifi
from pywifi import const

logger = logging.getLogger("ewac.wifi")
from rf import normalize_freq, freq_to_band
from .oui import lookup_vendor
from .ap_track import ApTracker
from . import netsh_wlan
from . import wlan_api


def pywifi_ssid(ssid: str):
    """`(name, utf8)` for the SSID PyWiFi returned: its octets, named as the
    WLAN API path names them (`wlan_api.ssid_name`).

    An 802.11 SSID is 32 raw octets with no declared encoding; in practice
    everything non-ASCII uses UTF-8. pywifi builds the string one byte at a
    time (`_wifiutil_win.py`):

        ssid += "%c" % networks[i].dot11Ssid.ucSSID[j]

    `"%c" % n` is `chr(n)`, which is Latin-1 decoding. So the three octets
    `E0 B8 9F` — UTF-8 for `ฟ` — arrive as the three characters
    `U+00E0 U+00B8 U+009F`, and the network `ฟุฟุฟ` is displayed as
    `à¸Ÿà¸¸à¸Ÿ`. Every non-ASCII SSID is affected: Thai, Chinese, Japanese,
    Cyrillic, and any Latin name with an accent.

    This is not cosmetic. The SSID is what the report names the network by,
    and what the CSV and the audit trail record.

    Re-encoding to Latin-1 recovers the octets exactly, and `ssid_name` names
    them: as UTF-8 where they are UTF-8. Where they are not (another code
    page, or binary) the name stays one character per octet, the string pywifi
    gave, and `utf8` is False -- a guess at some other code page would be
    inventing a name. The first adapter can be read through either path, so
    both must give the same octets the same name. A string containing anything
    above U+00FF cannot have come from the byte-by-byte path, and is taken as
    the name it already is.
    """
    ssid = ssid or ""
    if not ssid.isascii():
        try:
            return wlan_api.ssid_name(ssid.encode("latin-1"))
        except UnicodeEncodeError:
            pass
    # ASCII (most names, read once per access point per cycle) needs no
    # round trip, and is cut and trimmed exactly as `ssid_name` would.
    return ssid.split("\x00", 1)[0].strip(), True

def pywifi_security(profile):
    """(encryption, is_vulnerable) from PyWiFi's profile alone: the fallback.

    PyWiFi's Windows backend derives the AKM from the default cipher, and names
    only two: TKIP becomes WPA-PSK and CCMP becomes WPA2-PSK. Any other secured
    network -- WEP, GCMP, WPA3-SAE, WPA3-Enterprise 192-bit -- comes back with
    an empty AKM list, and an open one with `[AKM_TYPE_NONE]`. The empty list
    used to leave the default in place, which was OPEN and vulnerable: a WPA3
    network published as open. `auth` is a list there too, so the WEP check
    below compared a list with an int and never fired.

    What this cannot tell is unknown: `None`, which the risk rules read as
    "not assessed", the exports print as "Unknown", and the store never lets
    overwrite a security it already measured.
    """
    akm_types = list(getattr(profile, "akm", None) or [])
    auth = getattr(profile, "auth", None)
    auth_algs = auth if isinstance(auth, (list, tuple)) else [auth]

    # Shared-key authentication exists only for WEP.
    if const.AUTH_ALG_SHARED in auth_algs:
        return "WEP", True

    # SAE (6) and OWE (8) are WPA3. pywifi defines neither.
    #
    # `pywifi.const` goes up to `AKM_TYPE_UNKNOWN = 5` and stops, so 6 and 8
    # can never appear and the only one of the three literals that could ever
    # match was the UNKNOWN sentinel -- which this branch mapped to
    # `encryption = "WPA3", is_vulnerable = False`, conceding in its own comment
    # that it was a guess ("often maps to WPA3"). So every AKM the backend could
    # not classify was published as the strongest security this tool
    # recognises, and as not vulnerable, into the report and the rogue-AP
    # scorer.
    #
    # UNKNOWN is now what it says it is: unknown. It is checked after the
    # recognised AKMs, so one of those in the same list wins.
    if 6 in akm_types or 8 in akm_types:
        return "WPA3", False
    if const.AKM_TYPE_WPA2PSK in akm_types or const.AKM_TYPE_WPA2 in akm_types:
        return "WPA2", False
    if const.AKM_TYPE_WPAPSK in akm_types or const.AKM_TYPE_WPA in akm_types:
        return "WPA", True   # WPA1 is considered vulnerable
    if const.AKM_TYPE_UNKNOWN in akm_types:
        return None, False
    if akm_types and all(a == const.AKM_TYPE_NONE for a in akm_types):
        return "OPEN", True
    # Secured with something PyWiFi does not name, or no AKM reported at all.
    return None, False


#: Beacon fields beyond the security mode, passed through as the row has them.
#: The OWE pairing is published and stored; the underscored two are for the
#: rogue-AP scorer only, and the survey keeps them out of what it publishes.
_BEACON_FIELDS = ("owe_transition_bssid", "owe_transition_ssid", "_tsf_uptime_s", "_ie_fingerprint")


def _beacon_fields(row):
    return {k: row.get(k) for k in _BEACON_FIELDS} if row else {}


def _wps_fields(row):
    """WPS read from the beacon, only when it was read; see `wlan_api.wps_from_ies`.

    A row without `wps_measured` says nothing about WPS, and must not reach the
    report as "WPS off".
    """
    if not row or row.get("wps_measured") is not True:
        return {}
    return {k: row.get(k) for k in ("wps_measured", "wps_enabled", "wps_locked", "wps_version")}


class WiFiScanner:
    """Captures nearby WiFi access points using native OS scan.

    Works with any Windows Wi-Fi adapter, built-in or USB.
    """

    def __init__(self, target_iface_name: str = None):
        self.wifi = pywifi.PyWiFi()
        self.iface = None
        self.running = False
        # Smoothing, trend and first/last-seen bookkeeping live in ApTracker so
        # the simulator drives the same code a real scan does.
        self.tracker = ApTracker()

        # Why the last get_results() came back empty, when it was not simply
        # that nothing was in range. Read by the scan loop so a broken radio
        # backend is reported instead of looking like a quiet spectrum.
        self.last_error = None

        # Cache for the security enrichment. The call costs ~0.25 s, which is cheap
        # but not free at a 1.5 s scan interval, and the OS scan cache behind it
        # does not change faster than this anyway.
        self._netsh_cache = {}
        self._netsh_cached_at = 0.0

        # Where WPA3/Personal/Enterprise/cipher came from on the last scan:
        # "wlanapi", "netsh", or "none" when access points were seen and neither
        # could describe them. None until a scan has run. Reported in `status`,
        # because "none" otherwise looks exactly like a scan that worked -- the
        # access points are there, only quieter about their security, and PyWiFi
        # calls a WPA3 network WPA2.
        self.security_source = None

        # When each access point's current reading was heard, by the OS's own
        # receive timestamp (WLAN API only). A reading whose timestamp has not
        # moved since the last cycle is the same reading read again, and is not
        # published twice. See `get_results`.
        self._heard_at = {}
        #: Set at START (`ipc/survey.py`), Unix seconds: a beacon heard before
        #: this is not a reading of the survey. Windows lists the last beacon
        #: of every access point it has heard lately, and a newly started
        #: engine has nothing in `_heard_at` to know them by. Used for the
        #: first results of a run only: from then on `_read_again` knows them,
        #: and a clock set back mid-survey must not hide every later reading.
        self.skip_heard_before = None
        #: Readings skipped on the last cycle because the OS had not re-heard them.
        #: Read by the survey loop's stall check (`scanner.scan_health`): a
        #: cache full of readings none of which were re-heard is a radio that
        #: has stopped scanning, not an empty street.
        self.stale_skipped = 0
        #: WlanScan's return code for the last request; None when unknown.
        self.last_scan_rc = None

        #: Set on a second adapter's scanner (see `ipc/survey.py`): readings
        #: only from the WLAN API, whose receive times pair and place them, each
        #: put on the first adapter's scale by `adjust_reading(bssid, band,
        #: rssi, heard_at)`, which returns None to hold one back.
        self.direct_only = False
        self.adjust_reading = None

        self.set_interface(target_iface_name)

    def get_available_interfaces(self) -> list:
        """Return a list of string names for all found interfaces"""
        return [iface.name() for iface in self.wifi.interfaces()]

    def set_interface(self, name: str = None) -> bool:
        """Select a specific interface by name or fallback to first available"""
        interfaces = self.wifi.interfaces()
        if not interfaces:
            self.iface = None
            return False

        self.fallback_from = None
        if name:
            for iface in interfaces:
                if iface.name() == name:
                    self.iface = iface
                    return True
            # Said by the survey: readings from another adapter differ in
            # sensitivity, and nothing told the operator it had been swapped.
            self.fallback_from = name

        # Fallback to first
        self.iface = interfaces[0]
        return True

    def has_interface(self) -> bool:
        return self.iface is not None

    def start(self):
        """Start the scanning state"""
        self.running = True

    def stop(self):
        """Stop the scanning state"""
        self.running = False

    def trigger_scan(self):
        """Ask the OS for a scan. Returns WlanScan's return code, or None.

        PyWiFi's `iface.scan()` calls `WlanScan` and throws the result away
        (`_wifiutil_win.py`), so a request Windows refused -- the radio is
        off, the adapter is resetting after resume, the driver is busy -- went
        unnoticed and the survey carried on as though it had scanned. The same
        call is made here through PyWiFi's own handle and helper, so nothing
        else about the request changes, and the code is kept in
        `last_scan_rc`. Where PyWiFi's internals are not as expected, its
        public `scan()` runs as before and the code is None (unknown).
        """
        self.last_scan_rc = None
        if not (self.iface and self.running):
            return None
        ctrl = getattr(self.iface, "_wifi_ctrl", None)
        raw = getattr(self.iface, "_raw_obj", None)
        wlan_scan = getattr(ctrl, "_wlan_scan", None)
        guid = raw.get("guid") if isinstance(raw, dict) else None
        if callable(wlan_scan) and guid is not None and hasattr(ctrl, "_handle"):
            from ctypes import byref
            rc = wlan_scan(ctrl._handle, byref(guid))
            # PyWiFi sets `restypes` (sic), so ctypes returns a signed int:
            # 0x80342002 arrives negative. Normalised to the DWORD Windows sent.
            self.last_scan_rc = int(rc) & 0xFFFFFFFF if rc is not None else None
            return self.last_scan_rc
        self.iface.scan()
        return None

    NETSH_TTL_SECONDS = 2.0

    def _iface_guid(self):
        """The scanned adapter's GUID as PyWiFi holds it, or None.

        PyWiFi's Windows backend keeps it in `_raw_obj["guid"]` (a comtypes
        GUID, printed braced). The WLAN API is read for this adapter only, so
        its receive times describe the readings PyWiFi returned.
        """
        raw = getattr(getattr(self, "iface", None), "_raw_obj", None)
        guid = raw.get("guid") if isinstance(raw, dict) else None
        return str(guid) if guid is not None else None

    def _netsh_enrichment(self) -> dict:
        """Per-BSSID data PyWiFi does not provide, refreshed on a short TTL.

        The WLAN API first: it reads the beacon's own security elements, so it
        does not depend on the language Windows is set to. netsh is the
        fallback, and it is English-only -- on a Thai or German Windows its
        labels differ and it yields nothing.

        Never fatal: if both are missing or empty, this returns nothing and the
        scan falls back to PyWiFi's own values; `security_source` says so.
        """
        now = time.time()
        # The cache is for netsh only (~0.25 s a call). The WLAN API is read
        # every cycle: its receive timestamps are what tells a fresh reading
        # from one read again, and a cached copy would make every reading look
        # stale.
        if (getattr(self, "_enrichment_source", None) == "netsh"
                and now - self._netsh_cached_at < self.NETSH_TTL_SECONDS):
            return self._netsh_cache
        rows = {}
        guid = self._iface_guid()
        for source, read in (("wlanapi", lambda: wlan_api.scan_networks(guid)),
                             ("netsh", netsh_wlan.scan_networks)):
            try:
                rows = read()
            except wlan_api.AdapterMissing:
                # Not a reason to ask netsh, which lists every adapter's
                # networks: those are not this adapter's readings.
                self.adapter_missing = True
                self._enrichment_source = None
                self._netsh_cache = {}
                return {}
            except Exception as e:  # noqa: BLE001 -- the next source is tried
                logger.debug("%s enrichment failed: %s", source, e)
                rows = {}
            if rows:
                self._enrichment_source = source
                break
        else:
            self._enrichment_source = None
        # Set once the read has answered, never cleared before it: a second
        # adapter's loop reads the flag from its own thread (`ipc/survey.py`),
        # and cleared ahead of the call it saw a missing adapter as back for as
        # long as the call took, and published while the survey said nothing
        # was being recorded.
        self.adapter_missing = False
        self._netsh_cache = rows
        self._netsh_cached_at = now
        return self._netsh_cache

    def get_results(self) -> list:
        """
        Fetch results from the last OS scan and parse them.

        `last_error` is set instead of the failure being swallowed. This
        returned `[]` on any exception from `scan_results()`, and the caller
        publishes results only when the list is non-empty — so a driver or COM
        hiccup produced a scan that ran for as long as the operator left it,
        showing zero access points, with `wifi_ready: true` and no error
        anywhere. "No access points in range" and "the radio backend is broken"
        were the same observation.
        """
        self.last_error = None
        # Counted afresh each cycle: an early return below must not leave the
        # previous cycle's count standing for this one.
        self.stale_skipped = 0
        if getattr(self, "_cutoff_used", False):
            self._cutoff_used = False
            self.skip_heard_before = None

        if not self.iface or not self.running:
            return []

        enrichment = self._netsh_enrichment()
        if getattr(self, "adapter_missing", False):
            self.last_error = (
                f"the adapter this survey runs on ({self.iface.name()}) is no longer connected, "
                "so nothing is recorded until it is back; no other adapter's readings are used "
                "in its place"
            )
            return []
        direct = self._readings_from_wlanapi(enrichment)
        if direct is not None:
            return direct
        if getattr(self, "direct_only", False):
            # A second adapter's PyWiFi readings carry no receive time, so they
            # could be neither paired with the first adapter's nor placed by
            # when they were heard. Nothing is better than a reading on an
            # unknown scale at an unknown moment.
            return []

        try:
            results = self.iface.scan_results()
        except Exception as e:
            # The interface object survives, so this recurs every cycle; the
            # caller is responsible for not repeating itself.
            self.last_error = f"{type(e).__name__}: {e}"
            logger.debug("scan_results() failed: %s", e)
            return []

        if results:
            self.security_source = getattr(self, "_enrichment_source", None) if enrichment else "none"
        parsed_results = []
        for profile in results:
            # PyWiFi's own answer; the WLAN API or netsh row below replaces it
            # when either resolved a family.
            encryption, is_vulnerable = pywifi_security(profile)

            # Normalize BSSID format (upper case, colon separated).
            #
            # Through `netsh_wlan.normalize_bssid`, which strips every character
            # that is not a hex digit before regrouping. The old code only
            # handled the bare twelve-character case and passed anything else
            # through untouched — and PyWiFi hands back a trailing separator on
            # this platform, so every address was stored and printed as
            # `00:00:5E:00:53:48:`. It reached the report's telemetry table and
            # the evidence register looking like a truncated address.
            #
            # It also meant the stored key and the key used to match netsh
            # enrichment were different strings, with only the lookup side
            # normalised. Anything joining on the stored value had to know to
            # normalise first, and nothing said so.
            raw_bssid = (profile.bssid or "").upper()
            bssid = netsh_wlan.normalize_bssid(raw_bssid) or raw_bssid

            # Vendor lookup via OUI (MAC prefix)
            vendor = lookup_vendor(bssid)

            # Clean SSID. The old test looked for the literal four characters
            # \x00 rather than a NUL byte, so NUL-padded and hidden SSIDs were
            # passed through verbatim and rendered as mojibake. `pywifi_ssid`
            # cuts at the first NUL, before the octets are decoded.
            ssid, ssid_utf8 = pywifi_ssid(profile.ssid)

            # Some drivers omit `signal` entirely. This read sits outside the
            # per-profile try below, so an AttributeError here used to kill the
            # whole scan thread.
            current_rssi = getattr(profile, "signal", None)
            if current_rssi is None:
                continue
            
            # Frequency as the driver reports it; ApTracker normalizes kHz and
            # derives band/channel so the simulator cannot drift from this.
            frequency = getattr(profile, 'freq', None) or getattr(profile, 'frequency', None)

            # netsh knows things PyWiFi does not, and is right where the two
            # disagree: PyWiFi reports cipher as NONE for every network and
            # calls a WPA3-Personal AP "WPA2", which understates a correctly
            # secured network in the report and feeds the wrong encryption to
            # the rogue-AP scorer. Only override when netsh actually resolved a
            # family — an unrecognised (or localized) Authentication string
            # leaves PyWiFi's answer in place rather than blanking it.
            # Looked up on a normalized key: PyWiFi hands back BSSIDs with a
            # trailing colon ("00:00:5E:00:53:BA:") while netsh does not, so a
            # direct lookup silently matched nothing and every AP came back
            # unenriched.
            netsh_row = enrichment.get(netsh_wlan.normalize_bssid(bssid))

            # The same reading, read again. Windows keeps each access point's
            # last beacon between scans and returns it every time it is asked,
            # unchanged: on a driven survey half the logged readings repeated
            # the previous one exactly, many after the car had moved on. Each
            # was published as a new sighting at the car's new position, which
            # pulled positions along the direction of travel and counted one
            # measurement several times. Skipped once the OS's own receive
            # timestamp shows it has not been heard since.
            heard_at = netsh_row.get("heard_at") if netsh_row else None
            if self._read_again(netsh_wlan.normalize_bssid(bssid), heard_at):
                continue

            # For the rogue-AP scorer only, as on the WLAN API path: a name
            # that is not UTF-8 is compared only with the same octets. Those
            # octets are published too (`ssid_hex`): a join names the network
            # by them. pywifi's string is one character per octet.
            extra = {"_ssid_not_utf8": True if not ssid_utf8 else None,
                     "ssid_hex": None if ssid_utf8 else wlan_api.ssid_hex(profile.ssid.encode("latin-1"))}
            if netsh_row:
                if netsh_row.get("encryption"):
                    encryption = netsh_row["encryption"]
                    if netsh_row.get("is_vulnerable") is not None:
                        is_vulnerable = netsh_row["is_vulnerable"]
                extra.update({
                    "cipher": netsh_row.get("cipher"),
                    "auth_type": netsh_row.get("auth_type"),
                    "radio_type": netsh_row.get("radio_type"),
                    "connected_stations": netsh_row.get("connected_stations"),
                    "channel_utilization_pct": netsh_row.get("channel_utilization_pct"),
                    "heard_at": heard_at,
                    **_wps_fields(netsh_row),
                    **_beacon_fields(netsh_row),
                })

            ap_data = self.tracker.build(
                bssid=bssid,
                ssid=ssid,
                vendor=vendor,
                encryption=encryption,
                is_vulnerable=is_vulnerable,
                rssi=current_rssi,
                frequency=frequency,
                extra=extra,
            )
            parsed_results.append(ap_data)

        return parsed_results

    def _read_again(self, key, heard_at) -> bool:
        """
        Whether this reading is the one already published, read again, or was
        heard before the survey began (`skip_heard_before`).

        Windows keeps each access point's last beacon between scans and returns
        it unchanged; its receive time is what tells the two apart. Counted in
        `stale_skipped`. A reading with no receive time is never called stale.
        """
        if heard_at is None:
            return False
        if self._heard_at.get(key) == heard_at:
            self.stale_skipped += 1
            return True
        self._heard_at[key] = heard_at
        cutoff = getattr(self, "skip_heard_before", None)
        if cutoff is not None:
            self._cutoff_used = True
            if heard_at < cutoff:
                self.stale_skipped += 1
                return True
        return False

    def _readings_from_wlanapi(self, rows):
        """
        The cycle's readings built from the WLAN API's rows, or None to use PyWiFi.

        PyWiFi's `scan_results()` took 0.5-0.7 s a call on the BE200, against
        0.03 s for the WLAN API reading the same cache, and that came after every
        scan -- most of what kept a cycle above the scan interval once the loop
        read on the scan-complete notice. Measured side by side, the two listed
        the same BSSIDs with the same signal and SSID; PyWiFi only repeated some.
        So when the API answered for this adapter with everything a reading needs,
        PyWiFi is not asked at all. Anything missing, and the PyWiFi path runs as
        it always did.
        """
        if getattr(self, "_enrichment_source", None) != "wlanapi" or not rows:
            return None
        # Without this adapter's GUID the API merged every adapter's cache, and
        # another adapter's access points would be published as this one's.
        if self._iface_guid() is None:
            return None
        if not all(isinstance(r.get("rssi"), int) and r.get("frequency") for r in rows.values()):
            return None
        self.security_source = "wlanapi"
        adjust = getattr(self, "adjust_reading", None)
        direct_only = getattr(self, "direct_only", False)
        readings = []
        for key, row in rows.items():
            if direct_only and row.get("heard_at") is None:
                # A second adapter's reading with no receive time pairs with
                # nothing, and is never called the same reading read again
                # (`_read_again`): a driver that leaves it at zero had one
                # cached reading published every cycle, after the wait on its
                # own scale. That is why its PyWiFi readings are refused
                # (`get_results`), and the same holds here.
                continue
            if self._read_again(key, row.get("heard_at")):
                continue
            rssi = row["rssi"]
            if adjust is not None:
                rssi = adjust(key, freq_to_band(normalize_freq(row["frequency"])), rssi, row.get("heard_at"))
                if rssi is None:
                    continue
            # Named by `wlan_api.ssid_name`, which cut it at the first NUL (a
            # hidden network's name is sent as NULs, or as nothing) and trimmed
            # it. Not trimmed again: for a name that is not UTF-8, `strip()`
            # would take octets 0x85 and 0xA0 off its ends.
            ssid = (row.get("ssid") or "").split("\x00", 1)[0]
            encryption = row.get("encryption")
            is_vulnerable = bool(row.get("is_vulnerable")) if encryption else False
            readings.append(self.tracker.build(
                bssid=key,
                ssid=ssid,
                vendor=lookup_vendor(key),
                encryption=encryption,
                is_vulnerable=is_vulnerable,
                rssi=rssi,
                frequency=row["frequency"],
                extra={
                    "cipher": row.get("cipher"),
                    "auth_type": row.get("auth_type"),
                    "radio_type": row.get("radio_type"),
                    "connected_stations": row.get("connected_stations"),
                    "channel_utilization_pct": row.get("channel_utilization_pct"),
                    "heard_at": row.get("heard_at"),
                    "_ssid_not_utf8": True if row.get("_ssid_not_utf8") else None,
                    "ssid_hex": row.get("ssid_hex"),
                    **_wps_fields(row),
                    **_beacon_fields(row),
                },
            ))
        return readings

    @property
    def discovered_aps(self) -> dict:
        return self.tracker.discovered_aps

    def get_discovered_aps(self) -> dict:
        """Return all unique discovered access points over time"""
        return self.tracker.discovered_aps

    def reset_tracker(self):
        """Forget the previous survey's sightings: first/last seen, trend, peak.

        Not `_heard_at`. That records which beacon timestamps were already
        published, and forgetting it would republish the OS's cached last beacon
        of every AP -- heard before this survey began -- as a fresh reading.
        """
        self.tracker.clear()
        # Whatever START sets next is for this run's first results.
        self._cutoff_used = False

    def clear_data(self):
        """Purge all discovered targets"""
        self.tracker.clear()
        self._heard_at = {}
