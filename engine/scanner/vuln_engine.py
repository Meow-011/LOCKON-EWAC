import threading
import socket
import logging
import urllib.request
import urllib.error
import urllib.parse
from ftplib import FTP

from scanner.web_exposure import WEB_PORTS

#: Ports this engine actually has a check for. Anything else in a scan result
#: is simply not examined, which the completion event now says out loud.
_CHECKED_PORTS = {21, 22, 23, 445, 3306, 6379} | WEB_PORTS


def _scheme_found(exposure, port):
    """The scheme the exposure check found `port` speaking, or None to go by its number.

    Only when that check stayed on this port. One that followed a redirect to
    HTTPS on another port learned what that port speaks, not this one.
    """
    try:
        parts = urllib.parse.urlsplit(exposure.get("url") or "")
        if parts.scheme in ("http", "https") and parts.port == int(port):
            return parts.scheme
    except ValueError:
        pass
    return None


class VulnEngine:
    def __init__(self, emit_cb):
        self.emit = emit_cb
        self.logger = logging.getLogger("VulnEngine")
        self._lock = threading.Lock()
        self._running = set()  # (target, threading.Event) per scan in progress

    def _check_port(self, target_ip, port, findings, incomplete, web_seen, known, stop_event):
        """Every check this engine has for one port, its results added to the
        lists given. False when STOP cut it short."""
        if port == 21:
            res = self.check_ftp_anon(target_ip)
            if res: findings.append(res)
        elif port == 22:
            res = self.check_ssh_config(target_ip)
            if res: findings.append(res)
        elif port == 6379:
            res = self.check_redis_auth(target_ip)
            if res: findings.append(res)
        elif port == 3306:
            res = self.check_mysql_auth(target_ip)
            if res: findings.append(res)
        elif port == 23:
            res = self.check_telnet(target_ip)
            if res: findings.append(res)

        # SMB Signing check
        if port == 445:
            res = self.check_smb_signing(target_ip)
            if res: findings.append(res)

        # Web Secrets Scanner + Header Leak
        if port in WEB_PORTS:
            # A port another port's redirect already led to is not asked again,
            # and a complete HTTPS run here is what a redirect here would get.
            exposure = known.get(port) or self.check_web_exposure(target_ip, port, known=known,
                                                                  stop_event=stop_event)
            if exposure.get("complete") and exposure.get("url") == f"https://{target_ip}:{port}":
                known.setdefault(port, exposure)
            for f in exposure["findings"]:
                key = (f.get("port"), f.get("code"), f.get("detail"))
                if key not in web_seen:
                    web_seen.add(key)
                    findings.append(f)
            if not exposure.get("complete"):
                incomplete.append({
                    "port": port,
                    "caveat": exposure.get("caveat") or "Not every path was tested.",
                })
            if stop_event.is_set():
                # The exposure check was cut, or the header check not reached.
                # A port whose every path was tested was in no list at all:
                # its findings stood beside a scan that never said it was
                # checked, and the report called web testing out of scope.
                if exposure.get("complete"):
                    incomplete.append({
                        "port": port, "reached": True, "exposure_complete": True,
                        "caveat": "Every path was tested for exposed files; the scan was "
                                  "stopped before the header check.",
                    })
                return False
            header_res = self.check_server_headers(target_ip, port,
                                                   scheme=_scheme_found(exposure, port))
            if header_res: findings.extend(header_res)
        return True

    def run_checks(self, target_ip, open_ports, stop_event=None):
        """Run modular vulnerability checks against open ports on a target.

        `vuln_scan_completed` is sent whatever happens. A check that raised --
        the web exposure check did, on a Location header it could not parse --
        killed this thread, the event was never sent, and the drawer stayed on
        SCANNING and refused another scan. A port whose check raises is not
        examined, and a web port says why. STOP (`stop_event`) ends the scan
        between ports and cuts a web exposure check in flight.
        """
        stop_event = stop_event or threading.Event()
        findings = []
        # Web ports whose exposure check did not test every path, with why,
        # and those whose paths were all tested when STOP left their header
        # check undone (`exposure_complete`).
        incomplete = []
        # Ports whose checks ran to the end, and ports with a check that STOP
        # left unchecked or cut short.
        finished, cut = [], []
        # Two ports can lead to one service (80 redirecting to 443): its files
        # are reported once, and its paths asked once (`known`).
        web_seen, known = set(), {}

        self.emit("vuln_scan_started", {"target": target_ip, "message": "Initializing vulnerability checks..."})

        try:
            for port in open_ports:
                # A web port whose paths another port's redirect has already
                # tested in full (`known`) needs no request for them. After
                # STOP it is still that run, with only its header check left
                # out: it was called "not reached" beside its own findings.
                if stop_event.is_set() and not (port in WEB_PORTS and port in known):
                    if port in _CHECKED_PORTS:
                        cut.append(port)
                    if port in WEB_PORTS:
                        # `reached`: nothing was asked here, so the report does
                        # not count it among the ports the check was run on.
                        incomplete.append({"port": port, "reached": False,
                                           "caveat": "The scan was stopped before this port was checked."})
                    continue
                try:
                    whole = self._check_port(target_ip, port, findings, incomplete, web_seen, known, stop_event)
                except Exception as e:
                    self.logger.exception("vulnerability checks failed for %s:%s", target_ip, port)
                    if port in WEB_PORTS and port not in {i["port"] for i in incomplete}:
                        incomplete.append({
                            "port": port,
                            "caveat": f"The check stopped with an error ({type(e).__name__}: {e}), "
                                      "so no path on this port is known to have been tested.",
                        })
                    continue
                (finished if whole else cut).append(port)
        finally:
            # What was examined, not only what was found.
            #
            # Every check returns None both when the service is clean and when it
            # could not be reached, so an empty `findings` list covered two very
            # different statements: "we checked and it is fine" and "nothing
            # answered". Naming the ports at least bounds the claim — a reader can
            # see that a host with one open port was not given a clean bill of
            # health for the other forty. A web port whose exposure check could not
            # test every path is listed apart, with the reason: it was not examined.
            unfinished = {i["port"] for i in incomplete}
            examined = sorted({p for p in finished if p in _CHECKED_PORTS} - unfinished)
            skipped = sorted({p for p in open_ports if p not in _CHECKED_PORTS})
            # Stopped with a port left unchecked. A STOP after the last check
            # changed nothing, and a web port incomplete for its own reasons
            # (a rate limit) was not stopped.
            halted = bool(cut)
            self.emit("vuln_scan_completed", {
                "target": target_ip,
                "findings": findings,
                "ports_examined": examined,
                "ports_without_a_check": skipped,
                "ports_incomplete": incomplete,
                "halted": halted,
                "caveat": (
                    ("The scan was stopped before every port was checked. " if halted else "")
                    + "Only the ports listed in ports_examined have a check behind them, and a "
                    "check that could not reach its service is indistinguishable here from one "
                    "that found nothing. An empty result is not a clean bill of health."
                ),
            })

    def check_ftp_anon(self, ip):
        """
        Check if FTP allows anonymous login.

        The finding is built the moment `login()` returns, before the disconnect.

        It used to be sequenced after `ftp.quit()`, which sends QUIT and then calls
        `voidresp()` -- raising `error_perm`, `error_temp` or `error_reply` on a
        non-2xx reply, and `OSError`/`EOFError` when the server simply drops the
        connection. Embedded and NAS FTP daemons do both routinely. The blanket
        `except Exception: return None` then swallowed a *demonstrated* anonymous
        login, and the host was reported as clean -- indistinguishable from one that
        refused the credential.
        """
        ftp = None
        try:
            ftp = FTP()
            ftp.connect(ip, timeout=3)
            ftp.login()  # Default is anonymous
            finding = {
                "vuln": "Anonymous FTP Login",
                "code": "ftp_anonymous",
                "severity": "HIGH",
                "port": 21,
                "description": "The FTP server allows unauthenticated 'anonymous' login, so anyone on the network can list and read its files, and write them if the server permits uploads. Disable anonymous access unless it is intended.",
                "cve": "CWE-284"
            }
        except Exception:
            return None
        finally:
            # Closing the session is tidiness; it cannot cost the finding.
            if ftp is not None:
                try:
                    ftp.quit()
                except Exception:
                    try:
                        ftp.close()
                    except Exception:
                        pass
        return finding

    def check_ssh_config(self, ip):
        """Check SSH for weak configuration indicators."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, 22))
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            s.close()
            
            if not banner:
                return None
            
            banner_lower = banner.lower()
            if "ssh-1" in banner_lower:
                return {
                    "vuln": "SSH Protocol v1 Enabled",
                    "code": "ssh_protocol_v1",
                    "severity": "CRITICAL",
                    "port": 22,
                    "description": f"SSH server supports deprecated protocol version 1, whose design does not protect a session against interception or tampering. Disable protocol 1. Banner: {banner}",
                    "cve": "CWE-327"
                }
            
            if "openssh" in banner_lower:
                import re
                ver_match = re.search(r'openssh[_\s](\d+\.\d+)', banner_lower)
                if ver_match:
                    version = float(ver_match.group(1))
                    if version < 7.4:
                        return {
                            "vuln": f"Outdated OpenSSH ({banner})",
                            "code": "ssh_openssh_outdated",
                            "severity": "HIGH",
                            "port": 22,
                            "description": f"OpenSSH version {ver_match.group(1)} is significantly outdated and may be affected by published vulnerabilities, including ones that disclose valid usernames or weaken authentication. Upgrade to a supported release.",
                            "cve": "CVE-2018-15473"
                        }
                    elif version < 8.0:
                        return {
                            "vuln": f"Aging OpenSSH Version ({banner})",
                            "code": "ssh_openssh_aging",
                            "severity": "MEDIUM",
                            "port": 22,
                            "description": f"OpenSSH version {ver_match.group(1)} should be upgraded. Older versions may have known vulnerabilities.",
                            "cve": "N/A"
                        }
            
            if "dropbear" in banner_lower:
                return {
                    "vuln": f"Dropbear SSH Detected ({banner})",
                    "code": "ssh_dropbear",
                    "severity": "LOW",
                    "port": 22,
                    "description": "Dropbear SSH is commonly used in embedded and IoT devices, which often ship with factory default credentials. Confirm the device's login has been changed from its default.",
                    "cve": "N/A"
                }
            
            return None
        except Exception:
            return None

    def check_redis_auth(self, ip):
        """Check if Redis is open without authentication."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, 6379))
            s.sendall(b"INFO\r\n")
            data = s.recv(1024).decode('utf-8', errors='ignore')
            s.close()
            
            if "redis_version" in data and "NOAUTH" not in data:
                return {
                    "vuln": "Unauthenticated Redis Database",
                    "code": "redis_no_auth",
                    "severity": "CRITICAL",
                    "port": 6379,
                    "description": "Redis database does not require authentication, so anyone who can reach this port can read and change its data and its configuration. Enable authentication and limit which hosts can connect.",
                    "cve": "CWE-287"
                }
        except Exception as e:
            self.logger.debug("Redis auth check failed for %s: %s", ip, e)
        return None

    def check_mysql_auth(self, ip):
        """Check if MySQL is reachable (and optionally allows empty root)."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, 3306))
            data = s.recv(1024)
            s.close()
            if b"mysql_native_password" in data or b"caching_sha2_password" in data:
                 return {
                    "vuln": "Exposed MySQL Interface",
                    "code": "mysql_exposed",
                    "severity": "LOW",
                    "port": 3306,
                    "description": "The MySQL database service accepts connections from the network, so its accounts can be tried by anyone who can reach this port. Limit which hosts can connect and make sure every account has a strong password.",
                    "cve": "N/A"
                }
        except Exception as e:
            self.logger.debug("MySQL auth check failed for %s: %s", ip, e)
        return None

    def check_telnet(self, ip):
        """Check if Telnet is running and responds with a prompt."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, 23))
            data = s.recv(1024).decode('utf-8', errors='ignore')
            s.close()
            
            if "login" in data.lower() or "password" in data.lower():
                 return {
                    "vuln": "Cleartext Telnet Service",
                    "code": "telnet_cleartext",
                    "severity": "MEDIUM",
                    "port": 23,
                    "description": "Telnet transmits all data, including credentials, in cleartext. It should be disabled and replaced with SSH.",
                    "cve": "CWE-319"
                }
        except Exception as e:
            self.logger.debug("Telnet check failed for %s: %s", ip, e)
        return None

    def check_smb_signing(self, ip):
        """Check if SMB signing is not required (authentication relay is then accepted).

        SMB2 first, through `smb_enum`'s negotiate, which is verified against a
        live server. This used to speak only SMB1, which Windows 10 1709 and
        Server 2019 onwards refuse: the connection dropped, the check returned
        None, and the most common relay-permitting state on a modern network --
        signing enabled but not required -- was never reported, while 445 was
        listed as examined. SMB1 is kept for servers that speak nothing newer.

        `smb_enum` answers in three states, not "required or not": its SMB1
        fallback for an SMB1-only host used to return only the required bit, so
        signing switched off was reported here as "enabled but not required" at
        MEDIUM, and the SMB1 check below, which tells them apart, was not reached.
        """
        try:
            from scanner.smb_enum import SMBEnumerator
            state = SMBEnumerator(lambda *a, **k: None)._smb_signing_state(ip, 445)
        except Exception as e:
            self.logger.debug("SMB signing check failed for %s: %s", ip, e)
            state = None
        if state == "required":
            return None
        if state in ("enabled", "disabled"):
            return self._smb_signing_finding(state == "enabled")
        return self._check_smb1_signing(ip)

    @staticmethod
    def _smb_signing_finding(signing_enabled):
        """The `smb_signing` finding: MEDIUM when enabled but not required, HIGH when off."""
        severity = "MEDIUM" if signing_enabled else "HIGH"
        status = "enabled but not required" if signing_enabled else "disabled"
        return {
            "vuln": f"SMB Signing {status.title()}",
            "code": "smb_signing",
            "severity": severity,
            "port": 445,
            "description": f"SMB message signing is {status}. Without required signing, the host cannot confirm that SMB traffic comes unaltered from the client it authenticated, so authentication relayed through another machine on the network is accepted. Require SMB signing on this host.",
            "cve": "CWE-294"
        }

    def _check_smb1_signing(self, ip):
        """The SMBv1 NEGOTIATE, for servers that answer nothing newer."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, 445))
            
            netbios_header = b'\x00\x00\x00\x85'
            smb_header = (
                b'\xff\x53\x4d\x42'
                b'\x72'
                b'\x00\x00\x00\x00'
                b'\x18'
                b'\x53\xc8'
                b'\x00\x00'
                b'\x00\x00\x00\x00\x00\x00\x00\x00'
                b'\x00\x00'
                b'\x00\x00'
                b'\xff\xfe'
                b'\x00\x00'
                b'\x00\x00'
            )
            negotiate = (
                b'\x00'
                b'\x62\x00'
                b'\x02'
                b'PC NETWORK PROGRAM 1.0\x00'
                b'\x02'
                b'LANMAN1.0\x00'
                b'\x02'
                b'Windows for Workgroups 3.1a\x00'
                b'\x02'
                b'LM1.2X002\x00'
                b'\x02'
                b'LANMAN2.1\x00'
                b'\x02'
                b'NT LM 0.12\x00'
            )
            
            packet = netbios_header + smb_header + negotiate
            s.sendall(packet)
            response = s.recv(1024)
            s.close()
            
            if len(response) > 39:
                if response[4:8] == b'\xff\x53\x4d\x42':
                    security_mode = response[39]
                    # MS-CIFS 2.2.4.52.2, SMB_COM_NEGOTIATE SecurityMode:
                    #   0x01 user-level authentication
                    #   0x02 encrypted passwords (challenge/response)
                    #   0x04 security signatures ENABLED
                    #   0x08 security signatures REQUIRED
                    #
                    # These masks were 0x02 and 0x04 — the SMB2 bit positions,
                    # one bit low for SMBv1. The byte offset was right, so the
                    # check looked like it worked.
                    #
                    # It inverted the answer for the configuration this finding
                    # exists to catch. A Windows member server or workstation
                    # defaults to SecurityMode = 0x07: user security, encrypted
                    # passwords, signing enabled but not required — precisely the
                    # state in which relayed authentication is accepted. `0x07 & 0x04` is truthy, so
                    # `signing_required` came out True, the guard below was
                    # skipped, and no finding was raised. Conversely 0x03
                    # (signatures off, encrypted passwords on) was downgraded
                    # from "disabled" to "enabled but not required".
                    #
                    # `smb_enum._check_smb_signing` reads SMB2, where 0x01/0x02
                    # are correct, so one host answered two different ways
                    # depending on which module reached it first.
                    signing_enabled = bool(security_mode & 0x04)
                    signing_required = bool(security_mode & 0x08)
                    
                    if not signing_required:
                        return self._smb_signing_finding(signing_enabled)
        except Exception as e:
            self.logger.debug("SMB signing check failed for %s: %s", ip, e)
        return None

    def check_server_headers(self, ip, port, scheme=None):
        """Check HTTP response headers for information leakage.

        `scheme` is what the exposure check found the port speaking. Chosen by
        the port number alone, a TLS service on a port outside the usual three
        (Cockpit's 9090, a NAS's 5001) was asked over plain HTTP, answered with
        an error or not at all, and these checks were skipped without a word.
        """
        findings = []
        # Without a scheme, the same HTTPS set the exposure check starts from.
        # 9443 was asked over plain HTTP, which a TLS port answers with an
        # error or not at all.
        from scanner.web_exposure import HTTPS_PORTS
        protocol = scheme or ("https" if port in HTTPS_PORTS else "http")
        
        try:
            # Not through the system proxy, whose own Server header would be
            # reported as this host's, and with a context that can complete a
            # legacy appliance's handshake (see scanner/lan_http.py).
            from scanner import lan_http
            ctx = lan_http.audit_tls_context()

            req = urllib.request.Request(f"{protocol}://{ip}:{port}/", headers={'User-Agent': 'Mozilla/5.0'})
            with lan_http.urlopen(req, timeout=3, context=ctx) as response:
                headers = dict(response.headers)
                
                server = headers.get("Server", "")
                if server:
                    import re
                    if re.search(r'/\d+\.', server):
                        findings.append({
                            "vuln": "Server Version Disclosure",
                            "code": "http_server_version",
                            "severity": "LOW",
                            "port": port,
                            "description": f"HTTP Server header reveals version: '{server}'. Publishing the exact version makes it easy to match the server against published vulnerabilities. Suppress the version in the header.",
                            "cve": "CWE-200"
                        })
                
                powered_by = headers.get("X-Powered-By", "")
                if powered_by:
                    findings.append({
                        "vuln": "X-Powered-By Header Leak",
                        "code": "http_powered_by",
                        "severity": "LOW",
                        "port": port,
                        "description": f"X-Powered-By header reveals technology stack: '{powered_by}'. It discloses the application framework, which is not needed by clients. Remove the header.",
                        "cve": "CWE-200"
                    })
                
                if not headers.get("X-Frame-Options") and not headers.get("Content-Security-Policy"):
                    findings.append({
                        "vuln": "Missing Clickjacking Protection",
                        "code": "http_missing_frame_options",
                        "severity": "LOW",
                        "port": port,
                        "description": "Neither X-Frame-Options nor Content-Security-Policy frame-ancestors directive is set. Another site can display this page inside a frame, which can be used to mislead a user into clicking controls on it. Set one of these headers.",
                        "cve": "CWE-1021"
                    })
                    
        except urllib.error.HTTPError as e:
            server = e.headers.get("Server", "") if hasattr(e, 'headers') else ""
            if server:
                import re
                if re.search(r'/\d+\.', server):
                    findings.append({
                        "vuln": "Server Version Disclosure",
                        "code": "http_server_version",
                        "severity": "LOW",
                        "port": port,
                        "description": f"HTTP Server header reveals version: '{server}'.",
                        "cve": "CWE-200"
                    })
        except Exception as e:
            self.logger.debug("Server header check failed for %s:%d: %s", ip, port, e)
        
        return findings

    def check_web_exposure(self, ip, port, known=None, stop_event=None):
        """The whole web exposure result for one service, its completeness
        included. See scanner/web_exposure.py."""
        from scanner import web_exposure
        return web_exposure.check(ip, port, stop_event=stop_event, known=known)

    def check_web_secrets(self, ip, port):
        """Exposed files on one web service, the findings only."""
        return self.check_web_exposure(ip, port)["findings"]

    def start_scan(self, target_ip, open_ports):
        """Starts the scan in a background thread."""
        running = (str(target_ip), threading.Event())
        with self._lock:
            self._running.add(running)

        def run():
            try:
                self.run_checks(target_ip, open_ports, running[1])
            finally:
                with self._lock:
                    self._running.discard(running)

        threading.Thread(target=run, daemon=True).start()

    def stop(self, target_ip=None):
        """Stop the scans of `target_ip`, or every scan: between ports, and in a
        web exposure check's requests."""
        with self._lock:
            for ip, event in self._running:
                if target_ip is None or ip == str(target_ip):
                    event.set()
