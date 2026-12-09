"""
The factory-login check: the one part of a sweep that authenticates to somebody
else's machine. Off unless the operator ticks it for a DEEP sweep; see
`tests/test_third_party_safety.py`.

Part of `LANScanner` (`scanner/lan.py`), split out by subject.
"""


class DefaultCredentialMixin:
    # ── Phase 6 Sprint C: Default Credential Check ──
    DEFAULT_CREDS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "1234"),
        ("admin", ""),
        ("root", "root"),
        ("root", "toor"),
        ("root", "password"),
        ("user", "user"),
    ]

    @staticmethod
    def credential_check_enabled(scan_mode, opted_in):
        """Whether a sweep may try factory logins: DEEP mode, and only on request."""
        return scan_mode == "DEEP" and opted_in is True

    def _quick_credential_check(self, ip, open_ports):
        """Non-intrusive test of common default credentials on SSH/FTP/HTTP.
        Returns a list of successful credential findings.
        """
        findings = []
        tcp_ports = {p["port"] for p in open_ports if p.get("protocol") != "UDP"}

        # SSH (port 22)
        if 22 in tcp_ports:
            cred = self._try_ssh_creds(ip, 22)
            if cred:
                findings.append({**cred, "port": 22, "service": "SSH"})

        # FTP (port 21)
        if 21 in tcp_ports:
            cred = self._try_ftp_creds(ip, 21)
            if cred:
                findings.append({**cred, "port": 21, "service": "FTP"})

        # HTTP Basic Auth, on each open HTTP port. Each has its own baseline:
        # `_try_http_creds` tries nothing unless that port challenges an
        # anonymous request and refuses a random login.
        #
        # This stopped after the first open port whatever it found, so a device
        # with an unauthenticated page on 80 and its Basic-auth admin console on
        # 8080 -- a common layout -- never had the console checked, and the
        # report's empty credential column read as "checked, none found".
        for http_port in [80, 8080, 8000]:
            if http_port in tcp_ports:
                cred = self._try_http_creds(ip, http_port)
                if cred:
                    findings.append({**cred, "port": http_port, "service": "HTTP"})

        return findings if findings else None

    def _try_ssh_creds(self, ip, port):
        """
        Test SSH default credentials using paramiko.

        As with FTP and HTTP, a credential is only demonstrated if the server
        refuses a login it should refuse. Some SSH servers (honeypots, embedded
        shells with auth disabled, keyboard-interactive that lets anyone in)
        accept any username and password, and the first factory pair was then
        reported as a recovered login. So a random account is tried first, and
        unless it is refused as an authentication failure nothing is claimed.
        """
        import secrets
        try:
            import paramiko
        except ImportError:
            return None

        def _login(user, pwd):
            """True if accepted, False if refused as bad auth, None for anything else."""
            client = paramiko.SSHClient()
            try:
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(ip, port=port, username=user, password=pwd,
                               timeout=2, banner_timeout=2, auth_timeout=2,
                               allow_agent=False, look_for_keys=False)
                return True
            except paramiko.AuthenticationException:
                return False
            except Exception:
                return None
            finally:
                # Every attempt, not only the one that worked. A refused login
                # left its Transport thread and TCP session open: up to eight per
                # host across a hundred workers on this machine, and on the target
                # unauthenticated sessions counting against MaxStartups until its
                # login grace time ran out.
                client.close()

        baseline_user = "ewac-" + secrets.token_hex(6)
        if _login(baseline_user, secrets.token_urlsafe(12)) is not False:
            return None

        for user, pwd in self.DEFAULT_CREDS:
            if _login(user, pwd) is True:
                return {"username": user, "password": pwd}
        return None

    def _try_ftp_creds(self, ip, port):
        """
        Test FTP default credentials.

        As with `_try_http_creds`, a credential is only demonstrated if the server
        refuses a login it should refuse and accepts this one.

        `ftplib.login` succeeds whenever the server answers 230, and some servers
        answer 230 to any USER, or accept any password. This took the first pair
        in DEFAULT_CREDS as recovered, and the rule set then reported "accepted
        the factory default login ... demonstrated access" at CRITICAL/CONFIRMED
        about a server that would have let anyone in with anything.

        So a random account that cannot exist is tried first. Only if the server
        refuses it (a 5xx reply) are the factory pairs tried. If it accepts it,
        the server has no meaningful login at all -- which the anonymous-FTP check
        reports as what it is, unauthenticated access -- and nothing here is a
        factory credential. If the baseline cannot be established (the connection
        fails, the server answers oddly) the result is None, not a guess.
        """
        import secrets
        from ftplib import FTP, error_perm

        def _login(user, pwd):
            """True if accepted, False if refused with a 5xx, None for anything else."""
            ftp = FTP()
            try:
                ftp.connect(ip, port, timeout=2)
                ftp.login(user=user, passwd=pwd)
                accepted = True
            except error_perm:
                accepted = False
            except Exception:
                accepted = None
            finally:
                # Closing is tidiness; it cannot change the answer above.
                try:
                    ftp.quit()
                except Exception:
                    try:
                        ftp.close()
                    except Exception:
                        pass
            return accepted

        baseline_user = "ewac-" + secrets.token_hex(6)
        if _login(baseline_user, secrets.token_urlsafe(12)) is not False:
            return None

        for user, pwd in self.DEFAULT_CREDS:
            if _login(user, pwd) is True:
                return {"username": user, "password": pwd}
        return None

    def _try_http_creds(self, ip, port):
        """
        Test HTTP Basic Auth default credentials.

        A credential is only demonstrated if the server refused the request
        *without* it and accepted it *with* it. Both halves are required.

        This used to send `Authorization: Basic admin:admin` and accept any
        response under 400 as proof the login worked. A server with no
        authentication on `/` answers 200 whatever is in that header — it never
        looks at it — so the first pair in DEFAULT_CREDS came back as a
        recovered credential for essentially every web server on the network.

        That is not a cosmetic error. `archive.ts` promotes this into the
        strongest claim the tool can publish: risk 100, CRITICAL, CONFIRMED,
        "A working credential was recovered ... This is demonstrated access, not
        a theoretical weakness." A clean appliance was reported as owned.

        So the unauthenticated baseline is established first and nothing is
        attempted unless the server actually demands credentials. 401 is the
        challenge we can answer; 403 is a refusal that Basic auth does not
        address, and a server that returns it unauthenticated is not guarding
        `/` with a password. Anything else — 200, a redirect, a 500, a
        connection error — means there is no Basic auth gate here to defeat, and
        the honest result is None rather than a guess.
        """
        import base64
        import secrets
        import urllib.request
        import urllib.error
        from scanner import lan_http

        url = f"http://{ip}:{port}/"

        def _status(user=None, pwd=None):
            """
            The server's status for `/`, with Basic credentials if given, or None
            if it gave no answer. The response is closed either way: it used to
            hold its socket until garbage collection, once per attempt per host.
            """
            req = urllib.request.Request(url)
            if user is not None:
                b64 = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                req.add_header("Authorization", f"Basic {b64}")
            try:
                resp = lan_http.urlopen(req, timeout=2)
            except urllib.error.HTTPError as e:
                e.close()
                return e.code
            except Exception:
                return None
            try:
                return resp.status
            finally:
                resp.close()

        if _status() != 401:
            return None

        # A server that challenges anonymous requests but lets any Basic
        # credential through is not checking passwords at all, so nothing it
        # accepts afterwards is a factory default. A random account must be
        # refused with the same 401 before the factory pairs mean anything.
        if _status("ewac-" + secrets.token_hex(6), secrets.token_urlsafe(12)) != 401:
            return None

        for user, pwd in self.DEFAULT_CREDS:
            status = _status(user, pwd)
            # The anonymous request was challenged and this one was not. 401
            # again is a rejected password; an error, or a server that stopped
            # answering the way it did a moment ago, is not a demonstrated login.
            if status is not None and status < 400:
                return {"username": user, "password": pwd}
        return None
