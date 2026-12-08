"""
Which network the rig is on: joining one for an audit, the temporary profiles
that join leaves behind, whether a network already has a saved profile, and
the current network's context.

Part of `IPCHandler` (`ipc/handler.py`), split out by subject: the dispatch
table there routes to these methods by name.
"""
import logging
import threading

logger = logging.getLogger('ewac.ipc')


class NetworkMixin:
    def _handle_join_network(self, data):
        """Join a Wi-Fi network so the LAN behind it can be audited.

        See scanner/wlan_join.py. The passphrase in `data` is passed through once
        and never emitted, logged or put in an error message.
        """
        from scanner import wlan_join
        data = dict(data or {})
        ssid = data.get("ssid") if isinstance(data.get("ssid"), str) else None

        def refuse(message):
            self.emit("join_network_error", {"ssid": ssid, "message": message})

        if getattr(self, "_joining", False):
            return refuse("A join is already in progress.")
        # Changing network under a running sweep or capture would mix two
        # networks into one result.
        if getattr(self.lan, "scanning", False):
            return refuse("A LAN sweep is running. Stop it before changing network.")
        if getattr(self.passive, "analyzing", False):
            return refuse("Passive discovery is running. Stop it before changing network.")
        if not data.get("family"):
            data["family"] = wlan_join.family_of(data.get("encryption"), data.get("auth_type"))
        try:
            wlan_join.validate(data)
        except wlan_join.JoinError as e:
            return refuse(str(e))

        interface = data.get("interface_name") if isinstance(data.get("interface_name"), str) else None
        self._joining = True

        def run():
            try:
                # Read in any language (see net_context.wireless_connection):
                # netsh alone named no previous network on a localised Windows.
                from scanner import net_context
                before = net_context.wireless_connection() or {}
                result = wlan_join.join(
                    data, interface=interface,
                    progress=lambda stage: self.emit("join_network_progress", {"ssid": ssid, "stage": stage}),
                )
                result["previous_ssid"] = before.get("ssid") if before.get("connected") else None
                self.emit("join_network_completed", result)
                self.emit("net_context", net_context.describe())
            except wlan_join.JoinError as e:
                refuse(str(e))
            except Exception as e:  # noqa: BLE001
                # The type only: nothing raised here may carry the request.
                logger.error("join_network failed: %s", type(e).__name__)
                refuse(f"The join failed unexpectedly ({type(e).__name__}).")
            finally:
                data.pop("passphrase", None)
                self._joining = False

        threading.Thread(target=run, daemon=True, name="join-network").start()

    def _handle_forget_network(self, data):
        """Remove a temporary profile this tool created; Windows then rejoins
        whichever saved network it prefers."""
        from scanner import wlan_join

        name = (data or {}).get("profile_name")
        interface = (data or {}).get("interface_name")
        interface = interface if isinstance(interface, str) else None

        def run():
            try:
                ok = wlan_join.delete_profile(name, interface)
            except wlan_join.JoinError as e:
                self.emit("forget_network_completed", {"profile_name": name, "ok": False, "message": str(e)})
                return
            self.emit("forget_network_completed", {
                "profile_name": name, "ok": ok,
                "message": None if ok else "Windows did not remove the profile (netsh wlan delete profile failed).",
            })
            from scanner import net_context
            self.emit("net_context", net_context.describe())

        threading.Thread(target=run, daemon=True, name="forget-network").start()

    def _handle_list_audit_profiles(self, data):
        """The temporary profiles this tool has left in Windows.

        Asked of Windows rather than remembered by the app, so a profile from a
        session that crashed or was closed mid-audit is still offered for removal.
        """
        from scanner import wlan_join

        def run():
            names = [n for n in wlan_join.saved_profiles() if n.startswith(wlan_join.PROFILE_PREFIX)]
            self.emit("audit_profiles", {"profiles": names})

        threading.Thread(target=run, daemon=True, name="list-audit-profiles").start()

    def _handle_check_saved_profile(self, data):
        """Whether Windows already remembers this network, so the join panel can
        say before the operator types anything that no passphrase is needed.

        Answers yes or no only. The stored passphrase is never read: a join
        without one hands the saved profile to `netsh wlan connect`.
        """
        from scanner import wlan_join

        data = data or {}
        ssid = data.get("ssid")
        if not isinstance(ssid, str) or not ssid or len(ssid.encode("utf-8")) > 32:
            return self.emit("saved_profile_status", {"ssid": ssid if isinstance(ssid, str) else None, "saved": None})
        interface = data.get("interface_name") if isinstance(data.get("interface_name"), str) else None

        def run():
            try:
                saved = wlan_join.has_saved_profile(ssid, interface)
            except Exception as e:  # noqa: BLE001 -- unknown, not "no"
                logger.error("check_saved_profile failed: %s", type(e).__name__)
                saved = None
            self.emit("saved_profile_status", {"ssid": ssid, "saved": saved})

        threading.Thread(target=run, daemon=True, name="check-saved-profile").start()

    def _handle_get_net_context(self, data):
        """Which network this machine is on, and whether an AP can carry an IP.

        Only the associated access point can: a beacon frame has no layer 3
        address, so for every other AP in a scan there is no IP to know. The
        payload says which case applies rather than leaving the UI to infer it.
        """
        def run():
            from scanner import net_context
            try:
                self.emit("net_context", net_context.describe())
            except Exception as e:
                # Never fatal: this is context, not a measurement. Saying it
                # could not be read is better than a half-filled panel.
                self.emit("net_context", {
                    "connected": False,
                    "error": str(e),
                    "note": "The network context could not be read on this machine.",
                })
        threading.Thread(target=run, daemon=True).start()
