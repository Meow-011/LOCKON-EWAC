"""
The one part of a sweep that authenticates to somebody else's machine.

    python engine/tests/test_third_party_safety.py
    python -m pytest engine/tests/test_third_party_safety.py

Why this exists.

A DEEP sweep can try a short list of factory logins (admin/admin, root/root …)
against SSH, FTP and HTTP Basic auth on every host it finds. That is a real
login attempt: it can trip a lockout policy and it shows up in the target's
logs. So it is never on by default, it only runs when the operator ticks the box
for that sweep, and only DEEP mode reaches it. Each of those properties is held
here, because each is one careless edit away from being gone.

No network beyond 127.0.0.1: the FTP baseline is exercised against a fake
server on the loopback, everything else on the decision alone.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.lan import LANScanner  # noqa: E402


def test_the_scanner_attempts_no_credentials_until_a_run_allows_it():
    # A path that reaches scan_host without going through _run_scan must not
    # inherit permission from nowhere.
    assert LANScanner(None)._sweep_credentials_allowed is False


def test_a_deep_sweep_without_the_opt_in_attempts_nothing():
    assert LANScanner.credential_check_enabled("DEEP", False) is False


def test_a_deep_sweep_with_the_opt_in_attempts_the_check():
    assert LANScanner.credential_check_enabled("DEEP", True) is True


def test_quick_and_stealth_never_attempt_credentials_even_when_asked():
    assert LANScanner.credential_check_enabled("QUICK", True) is False
    assert LANScanner.credential_check_enabled("STEALTH", True) is False


def test_only_a_real_true_opts_in():
    # The flag crosses a JSON boundary. A truthy string is not consent.
    for value in ("true", "false", 1, "yes", None, [1]):
        assert LANScanner.credential_check_enabled("DEEP", value) is False, value


def test_the_factory_list_stays_short():
    # A default-credential check, not a password guesser: a long list would
    # trip lockout policies on the machines it touches.
    assert len(LANScanner.DEFAULT_CREDS) <= 10


def test_every_refused_ssh_login_is_closed():
    """A failed `connect` left its Transport thread and TCP session open: up to
    eight per host on this machine, and unauthenticated sessions held on the
    target until its login grace time ran out."""
    result, attempts, closed = _ssh_result(lambda user, pwd: False)
    assert result is None
    # The random baseline account, then every factory pair.
    assert len(attempts) == 1 + len(LANScanner.DEFAULT_CREDS), attempts
    assert len(closed) == len(attempts), f"{len(attempts)} attempts, {len(closed)} closed"


# ── SSH: a server that accepts any login has no factory credential ──────────
#
# The FTP check below learned this first: some servers let anyone in. SSH
# honeypots and embedded shells with auth switched off do the same, and the first
# factory pair came back as a recovered login at CRITICAL/CONFIRMED.

class _AuthFailed(Exception):
    pass


def _ssh_result(accept, connect_error=None):
    """Run `_try_ssh_creds` against a fake paramiko. Returns (result, attempts, closed)."""
    import types
    closed, attempts = [], []

    class _Client:
        def set_missing_host_key_policy(self, _policy):
            pass

        def connect(self, *a, **k):
            attempts.append((k.get("username"), k.get("password")))
            if connect_error is not None:
                raise connect_error
            if not accept(k.get("username"), k.get("password")):
                raise _AuthFailed("Authentication failed.")

        def close(self):
            closed.append(True)

    fake = types.SimpleNamespace(SSHClient=_Client, AutoAddPolicy=lambda: None,
                                 AuthenticationException=_AuthFailed)
    saved = sys.modules.get("paramiko")
    sys.modules["paramiko"] = fake
    try:
        return LANScanner(None)._try_ssh_creds("10.0.0.5", 22), attempts, closed
    finally:
        if saved is None:
            sys.modules.pop("paramiko", None)
        else:
            sys.modules["paramiko"] = saved


def test_an_ssh_server_that_accepts_any_login_yields_no_credential():
    result, attempts, _ = _ssh_result(lambda user, pwd: True)
    assert result is None, f"reported a factory login for a server that accepts anything: {result}"
    assert len(attempts) == 1, f"the baseline answered the question; tried {attempts}"
    assert attempts[0][0] not in {u for u, _ in LANScanner.DEFAULT_CREDS}, attempts


def test_an_ssh_server_with_a_real_factory_login_is_still_reported():
    result, attempts, _ = _ssh_result(lambda user, pwd: (user, pwd) == ("root", "root"))
    assert result == {"username": "root", "password": "root"}, (result, attempts)


def test_an_ssh_server_that_cannot_be_reached_is_not_guessed_at():
    # No baseline, no claim -- and no eight more connection attempts either.
    result, attempts, _ = _ssh_result(lambda u, p: False, connect_error=OSError("timed out"))
    assert result is None
    assert len(attempts) == 1, attempts


# ── HTTP Basic: the same baseline, and every response closed ───────────────

def _http_result(answer):
    """
    Run `_try_http_creds` with `lan_http.urlopen` answering `answer(auth_header)`
    as a status code. Returns (result, statuses, opened, closed).
    """
    import base64
    import io
    import urllib.error
    from scanner import lan_http
    opened, closed, seen = [], [], []

    class _Resp(io.BytesIO):
        def __init__(self, status):
            super().__init__(b"")
            self.status = status
            opened.append(self)

        def close(self):
            closed.append(self)
            super().close()

    def fake_urlopen(request, timeout, context=None):
        header = request.get_header("Authorization")
        creds = None
        if header:
            creds = tuple(base64.b64decode(header.split()[1]).decode().split(":", 1))
        seen.append(creds)
        status = answer(creds)
        if status >= 400:
            fp = _Resp(status)
            raise urllib.error.HTTPError(request.full_url, status, "x", {}, fp)
        return _Resp(status)

    saved = lan_http.urlopen
    lan_http.urlopen = fake_urlopen
    try:
        return LANScanner(None)._try_http_creds("10.0.0.7", 80), seen, opened, closed
    finally:
        lan_http.urlopen = saved


def test_a_web_server_that_lets_any_basic_login_through_yields_no_credential():
    result, seen, _, _ = _http_result(lambda creds: 401 if creds is None else 200)
    assert result is None, f"reported a factory login for a server that accepts anything: {result}"
    assert len(seen) == 2, f"the baseline answered the question; tried {seen}"
    assert seen[1][0] not in {u for u, _ in LANScanner.DEFAULT_CREDS}, seen


def test_a_web_server_with_a_real_factory_login_is_still_reported():
    result, seen, _, _ = _http_result(
        lambda creds: 200 if creds == ("admin", "password") else 401)
    assert result == {"username": "admin", "password": "password"}, (result, seen)


def test_every_open_http_port_is_checked_not_only_the_first():
    """
    The loop stopped after the first open HTTP port whatever it found. A device
    with an open page on 80 and its Basic-auth console on 8080 never had the
    console checked.
    """
    scanner = LANScanner(None)
    asked = []

    def try_http(ip, port):
        asked.append(port)
        return {"username": "admin", "password": "admin"} if port == 8080 else None

    scanner._try_http_creds = try_http
    scanner._try_ssh_creds = scanner._try_ftp_creds = lambda ip, port: None
    found = scanner._quick_credential_check(
        "10.0.0.5", [{"port": 80}, {"port": 8080}, {"port": 8000}])
    assert asked == [80, 8080, 8000], asked
    assert found == [{"username": "admin", "password": "admin", "port": 8080, "service": "HTTP"}], found


def _finding_descriptions(module_file):
    """The literal text of every `"description": ...` value in a module's source."""
    import ast
    tree = ast.parse(open(module_file, encoding="utf-8").read())
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and key.value == "description":
                parts = value.values if isinstance(value, ast.JoinedStr) else [value]
                out.append("".join(p.value for p in parts
                                   if isinstance(p, ast.Constant) and isinstance(p.value, str)))
    return out


def test_service_findings_are_written_as_audit_language():
    """
    v2 is audit-only, and its findings say what is exposed and why it matters.

    The service checks still carried v1's wording: "An attacker could ... write SSH
    keys", "vulnerable to brute-force attacks", "SMB relay attacks (e.g.,
    ntlmrelayx)". That names an attack tool and sketches how to use the weakness,
    in a document handed to the organisation being audited.
    """
    import re
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scanner", "vuln_engine.py")
    descriptions = _finding_descriptions(path)
    assert len(descriptions) >= 10, descriptions
    banned = re.compile(r"attacker|attacks?\b|ntlmrelayx|brute|exploit|ssh keys|lua script", re.I)
    offending = [d for d in descriptions if banned.search(d)]
    assert not offending, offending


def test_every_http_response_is_closed():
    _, seen, opened, closed = _http_result(
        lambda creds: 200 if creds == ("root", "root") else 401)
    assert len(opened) == len(seen) > 2, (len(opened), seen)
    unclosed = [r for r in opened if not any(r is c for c in closed)]
    assert not unclosed, f"{len(unclosed)} of {len(opened)} responses left open"


# ── FTP: a login that proves nothing is not a recovered credential ──────────
#
# `ftplib.login` succeeds whenever the server says 230, and some servers say it
# to any USER, or accept any password. `_try_ftp_creds` took the first pair in
# DEFAULT_CREDS as recovered, and the rule set reported "accepted the factory
# default login ... demonstrated access", CRITICAL and CONFIRMED, about a server
# that would have accepted anything. The HTTP check already refuses to claim a
# credential unless a request without it was refused; FTP now does the same with
# a random account that should not exist.

def _fake_ftp(accept):
    """An FTP server on 127.0.0.1 that logs in whoever `accept(user, pwd)` allows.

    Returns (port, stop, logins) where `logins` lists every USER/PASS pair tried.
    """
    import socket
    import threading
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(10)
    logins = []

    def session(conn):
        f = conn.makefile("rwb", buffering=0)
        f.write(b"220 fake ftp\r\n")
        user = None
        for raw in f:
            cmd, _, arg = raw.decode().strip().partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                if accept(user, None):
                    logins.append((user, None))
                    f.write(b"230 Login successful.\r\n")
                else:
                    f.write(b"331 Password required.\r\n")
            elif cmd == "PASS":
                logins.append((user, arg))
                f.write(b"230 Login successful.\r\n" if accept(user, arg)
                        else b"530 Login incorrect.\r\n")
            elif cmd == "QUIT":
                f.write(b"221 Bye.\r\n")
                return
            else:
                f.write(b"502 Not implemented.\r\n")

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                conn.settimeout(5)
                session(conn)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1], listener.close, logins


def _ftp_result(accept):
    port, stop, logins = _fake_ftp(accept)
    try:
        return LANScanner(None)._try_ftp_creds("127.0.0.1", port), logins
    finally:
        stop()


def test_an_ftp_server_that_accepts_any_password_yields_no_credential():
    result, logins = _ftp_result(lambda user, pwd: pwd is not None)
    assert result is None, f"reported a factory login for a server that accepts anything: {result}"
    assert len(logins) == 1, f"the baseline answered the question; tried {logins}"


def test_an_ftp_server_that_logs_in_on_user_alone_yields_no_credential():
    result, _ = _ftp_result(lambda user, pwd: True)
    assert result is None, result


def test_an_ftp_server_with_a_real_factory_login_is_still_reported():
    result, logins = _ftp_result(lambda user, pwd: (user, pwd) == ("admin", "admin"))
    assert result == {"username": "admin", "password": "admin"}, (result, logins)
    baseline_user = logins[0][0]
    assert baseline_user not in {u for u, _ in LANScanner.DEFAULT_CREDS}, logins


def test_an_ftp_server_that_refuses_everything_yields_nothing():
    result, logins = _ftp_result(lambda user, pwd: False)
    assert result is None
    assert len(logins) == 1 + len(LANScanner.DEFAULT_CREDS), logins


# ── Requests to a device never go through the system proxy ──────────────────

def test_the_direct_opener_ignores_the_system_proxy():
    import urllib.request
    from scanner import lan_http
    saved = urllib.request.getproxies
    urllib.request.getproxies = lambda: {"http": "http://10.0.0.1:3128",
                                         "https": "http://10.0.0.1:3128"}
    try:
        default = urllib.request.build_opener()
        direct = lan_http.opener()
    finally:
        urllib.request.getproxies = saved
    proxies = lambda o: [h.proxies for h in o.handlers  # noqa: E731
                         if isinstance(h, urllib.request.ProxyHandler)]
    assert any(proxies(default)), "the system proxy is what a plain opener uses"
    # An empty ProxyHandler registers no protocol and so is not listed at all;
    # what matters is that the default one, which reads the registry, is gone.
    assert not any(proxies(direct)), proxies(direct)


def test_every_check_that_talks_to_a_device_goes_direct():
    """web exposure, the header check, HSTS and Basic auth all built a plain
    urllib opener: on a machine with a corporate proxy, the proxy answered."""
    import urllib.request
    from scanner import lan_http, web_exposure, vuln_engine
    asked = []

    def record(request, timeout, context=None):
        asked.append(request.full_url)
        raise OSError("no network in tests")

    saved_open, saved_opener = lan_http.urlopen, lan_http.opener
    lan_http.urlopen = record

    class _Opener:
        def open(self, request, timeout=None):
            return record(request, timeout)

    lan_http.opener = lambda *h: _Opener()
    try:
        from scanner import ssl_check
        ssl_check.check_hsts("10.0.0.7")
        vuln_engine.VulnEngine(lambda *a, **k: None).check_server_headers("10.0.0.7", 80)
        try:
            web_exposure._open("http://10.0.0.7/.env", 1, None)
        except OSError:
            pass
        LANScanner(None)._try_http_creds("10.0.0.7", 80)
    finally:
        lan_http.urlopen, lan_http.opener = saved_open, saved_opener
    assert any(u.startswith("https://10.0.0.7") for u in asked), asked   # HSTS
    assert "http://10.0.0.7:80/" in asked, asked                          # headers, Basic auth
    assert "http://10.0.0.7/.env" in asked, asked                          # exposure
    assert urllib.request.urlopen.__module__ == "urllib.request"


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
