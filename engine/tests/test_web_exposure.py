"""Tests for the web exposure check.

    python engine/tests/test_web_exposure.py
    python -m pytest engine/tests/test_web_exposure.py

Why this exists.

`scanner/web_exposure.py` replaced a wordlist-driven directory scanner and a
seven-path secrets check. Three properties decide whether its output can be
acted on, and each has a test here:

  * **A finding needs a body that proves it.** A server that answers 200 for
    every URL (an SPA catch-all, a custom error page, a captive portal) must
    produce nothing, and a real file must still be reported.
  * **No secret is copied into a finding.** An exposed `.env` is reported by
    its key names; the values never reach the event, the archive or the PDF.
  * **Absence means something only if the server answered.** A run where any
    path went unanswered is not `complete` and says how much went untested, and
    so is one where every path got the same redirect or error.

Also here: the scheme is read from the server's answers, the heap dump
endpoint is never requested, and a request in flight is cut by STOP.

No network: `web_exposure._open` is replaced by a scripted server, except where
a test runs a real one on the loopback.
"""
import io
import os
import sys
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import web_exposure  # noqa: E402
from scanner import vuln_engine  # noqa: E402


class _Resp:
    def __init__(self, body, code=200, headers=None):
        self._body = body if isinstance(body, bytes) else body.encode()
        self._code = code
        self.headers = headers or {}

    def getcode(self):
        return self._code

    def read(self, n=None):
        return self._body[:n] if n else self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _serve(routes, default=404, unreachable=False):
    """Replace `_open` with a server answering `routes` (path -> body or code)."""
    def fake_open(url, timeout, context, **kw):
        if unreachable:
            raise urllib.error.URLError("[Errno 111] Connection refused")
        path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        answer = routes.get(path, default)
        if callable(answer):
            answer = answer(path)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            raise urllib.error.HTTPError(url, answer, "status", {}, None)
        return answer if isinstance(answer, _Resp) else _Resp(answer)
    return fake_open


def _error(url, code, body=""):
    """An error answer that carries a page, as urllib raises it."""
    return urllib.error.HTTPError(url, code, "error", {},
                                  io.BytesIO(body if isinstance(body, bytes) else body.encode()))


def _path_of(url):
    return "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"


def _serve_urls(answer_for):
    """Replace `_open` with a server whose answer depends on the whole URL, scheme and port included."""
    def fake_open(url, timeout, context, **kw):
        answer = answer_for(url)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            raise urllib.error.HTTPError(url, answer, "status", {}, None)
        return answer if isinstance(answer, _Resp) else _Resp(answer)
    return fake_open


def _check_urls(answer_for, port=80, **kw):
    original = web_exposure._open
    web_exposure._open = _serve_urls(answer_for)
    try:
        return web_exposure.check("10.0.0.5", port, **kw)
    finally:
        web_exposure._open = original


def _recording(routes, default=404):
    """A scripted server that also keeps every URL asked and the headers sent with it."""
    asked = []
    inner = _serve(routes, default)

    def fake_open(url, timeout, context, **kw):
        asked.append((url, kw.get("headers") or {}))
        return inner(url, timeout, context)
    return fake_open, asked


def _check(routes=None, default=404, unreachable=False):
    original = web_exposure._open
    web_exposure._open = _serve(routes or {}, default, unreachable)
    try:
        return web_exposure.check("10.0.0.5", 80)
    finally:
        web_exposure._open = original


SPA_INDEX = "<!DOCTYPE html>\n<html><head><title>App</title></head><body></body></html>"


# ── A body has to prove the file ────────────────────────────────────────────

def test_an_spa_catch_all_raises_nothing_at_all():
    result = _check(default=SPA_INDEX)
    assert result["findings"] == [], result["findings"]
    assert result["catch_all"] is True


def test_a_catch_all_that_serves_plain_text_still_raises_nothing():
    # The baseline is what catches this one: the same body for a path that
    # cannot exist means the body says nothing about any particular path.
    result = _check(default="OK\nstatus=up\n")
    assert result["findings"] == [], result["findings"]


def test_a_real_env_file_is_reported_by_key_names_only():
    body = "APP_ENV=production\nDB_PASSWORD=hunter2\nAWS_SECRET_ACCESS_KEY=AKIAXXXXXXXX\n"
    result = _check({"/.env": body})
    env = [f for f in result["findings"] if f["path"] == "/.env"]
    assert env and env[0]["severity"] == "CRITICAL", result["findings"]
    text = repr(env[0])
    assert "DB_PASSWORD" in text and "hunter2" not in text and "AKIAXXXXXXXX" not in text, text


def test_a_git_remote_has_its_credentials_stripped():
    body = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://deploy:ghp_secret123@github.com/acme/site.git\n'
    result = _check({"/.git/config": body})
    git = [f for f in result["findings"] if f["path"] == "/.git/config"][0]
    assert "ghp_secret123" not in repr(git) and "deploy:" not in repr(git), git
    assert "github.com/acme/site.git" in git["evidence"]
    assert git["severity"] == "CRITICAL", "a remote carrying credentials is the worse case"


def test_an_ssh_style_remote_user_is_not_called_a_credential():
    body = '[core]\n[remote "origin"]\n\turl = ssh://git@github.com/acme/site.git\n'
    git = [f for f in _check({"/.git/config": body})["findings"] if f["path"] == "/.git/config"][0]
    assert git["severity"] == "HIGH", git


def test_a_real_php_backup_is_reported():
    result = _check({"/wp-config.php.bak": "<?php\ndefine('DB_PASSWORD', 'hunter2');\n"})
    assert any(f["path"] == "/wp-config.php.bak" for f in result["findings"]), result["findings"]


def test_a_json_config_with_secret_keys_is_high_and_withholds_values():
    result = _check({"/config.json": '{"db": {"password": "hunter2"}, "name": "x"}'})
    cfg = [f for f in result["findings"] if f["path"] == "/config.json"][0]
    assert cfg["severity"] == "HIGH" and "hunter2" not in repr(cfg), cfg


def test_a_redirect_is_not_exposure():
    result = _check({"/.env": 302, "/.git/config": 301})
    assert result["findings"] == []


def test_a_private_key_is_reported_and_withheld():
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
    f = [x for x in _check({"/id_rsa": key})["findings"] if x["path"] == "/id_rsa"][0]
    assert "b3BlbnNzaC1rZXktdjEAAAAA" not in repr(f), f


def test_findings_are_ordered_most_severe_first():
    result = _check({"/.DS_Store": b"\x00\x00\x00\x01Bud1\x00\x00", "/.env": "A=1\n"})
    severities = [f["severity"] for f in result["findings"]]
    assert severities == ["CRITICAL", "LOW"], severities


def test_every_check_has_a_validator_and_a_remediation():
    for path, severity, title, cwe, validator, remediation in web_exposure.CHECKS:
        assert path.startswith("/") and callable(validator) and remediation, path
        assert severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), path
        # An HTML page is never one of these files unless the validator says so.
        assert validator(SPA_INDEX.encode(), SPA_INDEX) is None, path


# ── Completeness ────────────────────────────────────────────────────────────

def test_a_server_that_never_answered_is_not_complete():
    result = _check(unreachable=True)
    assert result["complete"] is False
    assert result["paths_answered"] == 0
    assert result["caveat"], "a check that tested nothing has to say so"


def test_a_server_that_answered_everything_is_complete():
    result = _check()
    assert result["complete"] is True
    assert result["paths_answered"] == len(web_exposure.CHECKS)
    assert result["caveat"] is None


def test_a_partly_answered_run_is_not_complete():
    """
    Two paths that got no answer were not tested, and the run still said
    `complete`: the drawer showed no Incomplete line, so their absence read as
    clean.
    """
    timeout = urllib.error.URLError("timed out")
    result = _check({"/.env": timeout, "/.git/config": timeout})
    assert result["complete"] is False
    assert result["paths_no_response"] == 2
    assert f"2 of {len(web_exposure.CHECKS)}" in result["caveat"], result["caveat"]


def test_a_stopped_run_is_not_complete():
    import threading
    stop = threading.Event()
    stop.set()
    original = web_exposure._open
    web_exposure._open = _serve({})
    try:
        result = web_exposure.check("10.0.0.5", 80, stop_event=stop)
    finally:
        web_exposure._open = original
    assert result["complete"] is False and result["halted"] is True


# ── The vulnerability scan uses the same check ──────────────────────────────

def test_the_vuln_engine_reports_through_the_same_validators():
    original = web_exposure._open
    web_exposure._open = _serve({}, default=SPA_INDEX)
    try:
        assert vuln_engine.VulnEngine(lambda *a, **k: None).check_web_secrets("10.0.0.5", 80) == []
    finally:
        web_exposure._open = original


def test_completion_events_name_their_target():
    events = []
    original = web_exposure._open
    web_exposure._open = _serve({"/.env": "A=1\n"})
    try:
        scanner = web_exposure.WebExposureScanner(lambda e, d=None: events.append((e, d)))
        scanner.start("10.0.0.5", 8080)
        import time
        deadline = time.time() + 5
        while time.time() < deadline and not any(e == "web_exposure_completed" for e, _ in events):
            time.sleep(0.02)
    finally:
        web_exposure._open = original
    done = [d for e, d in events if e == "web_exposure_completed"]
    assert done and done[0]["target"] == "10.0.0.5" and done[0]["port"] == 8080, events
    found = [d for e, d in events if e == "web_exposure_finding"]
    assert found and found[0]["target"] == "10.0.0.5", events


# -- Credentials in transit on plain HTTP --------------------------------------

LOGIN_PAGE = "<html><body><form method=post><input name=u><input type=password name=p></form></body></html>"


def _redirect(location, code=302):
    return urllib.error.HTTPError("x", code, "redirect", {"Location": location}, None)


def _check_with(routes, https_available=None, port=80):
    original = web_exposure._open
    web_exposure._open = _serve(routes)
    try:
        return web_exposure.check("10.0.0.5", port, https_available=https_available)
    finally:
        web_exposure._open = original


def _codes(result):
    return sorted(f["code"] for f in result["findings"])


def test_a_login_form_on_plain_http_is_a_finding():
    r = _check_with({"/": LOGIN_PAGE})
    assert _codes(r) == ["web_cleartext_login"], r["findings"]
    assert r["findings"][0]["path"] == "/"


def test_a_root_that_redirects_to_a_plain_http_login_is_followed_once():
    r = _check_with({"/": _redirect("/login.cgi"), "/login.cgi": LOGIN_PAGE})
    f = [x for x in r["findings"] if x["code"] == "web_cleartext_login"]
    assert len(f) == 1 and f[0]["path"] == "/login.cgi"


def test_a_redirect_to_another_address_or_port_is_not_named_as_this_login():
    """
    The redirect was followed when its Location began with "http://10.0.0.5",
    which 10.0.0.50 does too, and the port was never compared. The path was then
    asked of *this* service and reported as its login page.
    """
    for location in ("http://10.0.0.50/login.cgi", "http://10.0.0.5:8080/login.cgi",
                     "//10.0.0.50/login.cgi"):
        r = _check_with({"/": _redirect(location), "/login.cgi": LOGIN_PAGE})
        assert "web_cleartext_login" not in _codes(r), (location, r["findings"])
    # The same address and port, spelled out, is still this service.
    for location in ("http://10.0.0.5/login.cgi", "http://10.0.0.5:80/login.cgi",
                     "HTTP://10.0.0.5/login.cgi"):
        r = _check_with({"/": _redirect(location), "/login.cgi": LOGIN_PAGE})
        f = [x for x in r["findings"] if x["code"] == "web_cleartext_login"]
        assert len(f) == 1 and f[0]["path"] == "/login.cgi", (location, r["findings"])


def test_a_redirect_to_https_is_neither_finding():
    r = _check_with({"/": _redirect("https://10.0.0.5/")}, https_available=True)
    assert _codes(r) == []


def test_no_redirect_is_raised_only_when_the_host_serves_https():
    page = "<html><body>Printer status</body></html>"
    assert _codes(_check_with({"/": page}, https_available=True)) == ["web_http_no_https_redirect"]
    # Unknown, or no HTTPS at all: a missing redirect adds nothing to "unencrypted".
    assert _codes(_check_with({"/": page}, https_available=None)) == []
    assert _codes(_check_with({"/": page}, https_available=False)) == []


def test_an_https_service_is_not_checked_for_cleartext():
    assert _codes(_check_with({"/": LOGIN_PAGE}, https_available=True, port=443)) == []


def test_a_page_without_a_password_field_is_not_a_login():
    assert _codes(_check_with({"/": "<input type=text name=q>"})) == []


# -- The header check describes the target, and stays on it ----------------------
#
# `check_server_headers` went through `lan_http.urlopen`, which followed
# redirects anywhere. A device whose root redirected to another server -- a cloud
# login, a vendor portal -- had that server's missing X-Frame-Options and its
# Server header reported as the device's findings, and the sweep sent a request
# off the LAN. These run two real HTTP servers on the loopback: the target, and
# "elsewhere", reached by a different host name.

def _http_server(handler_fn):
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            handler_fn(self)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _send(h, code, headers, body=b""):
    h.send_response(code)
    for k, v in headers.items():
        h.send_header(k, v)
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


def test_a_redirect_to_another_host_is_not_followed_or_reported_as_the_target():
    hits = []

    def elsewhere(h):
        hits.append(h.path)
        _send(h, 200, {"Server": "OtherServer/9.9", "X-Powered-By": "Elsewhere"}, b"<html>portal</html>")

    other = _http_server(elsewhere)
    target = _http_server(lambda h: _send(h, 302, {
        "Location": f"http://localhost:{other.server_address[1]}/login"}))
    try:
        findings = vuln_engine.VulnEngine(lambda *a, **k: None).check_server_headers(
            "127.0.0.1", target.server_address[1])
    finally:
        other.shutdown()
        target.shutdown()
    assert hits == [], f"the check left the target and asked {hits}"
    text = " | ".join(f["description"] for f in findings)
    assert "OtherServer" not in text and "Elsewhere" not in text, findings
    assert not any(f["code"] == "http_missing_frame_options" for f in findings), findings


def test_a_redirect_on_the_same_host_is_still_followed():
    def target_fn(h):
        if h.path == "/":
            _send(h, 302, {"Location": "/login"})
        else:
            _send(h, 200, {"Server": "Appliance/2.1"}, b"<html>login</html>")

    target = _http_server(target_fn)
    try:
        findings = vuln_engine.VulnEngine(lambda *a, **k: None).check_server_headers(
            "127.0.0.1", target.server_address[1])
    finally:
        target.shutdown()
    codes = {f["code"] for f in findings}
    assert {"http_server_version", "http_missing_frame_options"} <= codes, findings


def test_port_9443_is_asked_over_https():
    from scanner import lan_http
    asked = []

    def record(request, timeout, context=None):
        asked.append(request.full_url)
        raise OSError("no network in tests")

    saved = lan_http.urlopen
    lan_http.urlopen = record
    try:
        vuln_engine.VulnEngine(lambda *a, **k: None).check_server_headers("10.0.0.7", 9443)
    finally:
        lan_http.urlopen = saved
    assert asked == ["https://10.0.0.7:9443/"], asked


# -- A catch-all that is not byte-identical is still a catch-all -----------------
#
# The baseline used to be a hash of the raw body, so a catch-all that echoed the
# requested path, or stamped a request id, produced a different hash for every
# path, and its body then met a lenient validator. Measured before the fix:
# "url:http://host/.htpasswd" was a CRITICAL password file, an API's
# {"error": "not found"} a MEDIUM configuration file, and a body starting "404"
# a HIGH Subversion working copy.

def test_a_catch_all_that_echoes_the_path_raises_nothing():
    result = _check(default=lambda p: f"Not found:{p}\nurl:http://10.0.0.5{p}\n")
    assert result["findings"] == [], result["findings"]
    assert result["catch_all"] is True


def test_a_catch_all_with_a_request_id_raises_nothing():
    import uuid
    result = _check(default=lambda p: f"404\nrequest-id={uuid.uuid4().hex}\n")
    assert result["findings"] == [], result["findings"]


def test_an_api_error_envelope_is_not_a_configuration_file():
    result = _check(default=lambda p: '{"error":"not found","path":"%s"}' % p)
    assert result["findings"] == [], result["findings"]
    # Not even without the baseline: the envelope proves nothing by itself.
    assert web_exposure._json_config(b"", '{"status": 404, "message": "Not Found"}') is None


def test_a_catch_all_only_for_dot_files_is_measured_too():
    # The plain-path baseline 404s; dot-files fall through to an echoing page.
    def answer(p):
        return f"denied:{p}\n" if p.startswith("/.") else 404
    result = _check(default=answer)
    assert result["findings"] == [], result["findings"]
    assert result["catch_all"] is True


def test_a_real_htpasswd_behind_a_catch_all_is_still_reported():
    body = "admin:$apr1$abcdefgh$0123456789abcdefghijkl\nops:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n"
    result = _check({"/.htpasswd": body}, default=lambda p: f"Not found:{p}\n")
    hits = [f for f in result["findings"] if f["path"] == "/.htpasswd"]
    assert hits and hits[0]["severity"] == "CRITICAL", result["findings"]
    assert "$apr1$" not in repr(hits[0]), "the hash is withheld"


def test_htpasswd_needs_every_line_to_be_an_account_with_a_hash():
    assert web_exposure._htpasswd(b"", "url:http://10.0.0.5/.htpasswd\n") is None
    assert web_exposure._htpasswd(b"", "root:password\n") is None
    assert web_exposure._htpasswd(b"", "admin:abCD12./efGH3\nWelcome to the device\n") is None
    assert web_exposure._htpasswd(b"", "admin:abCD12./efGH3\n") is not None   # DES crypt


def test_svn_entries_needs_the_real_layout_not_a_leading_number():
    assert web_exposure._svn_entries(b"", "404\nNot Found\n") is None
    assert web_exposure._svn_entries(b"", "12\n\ndir\n1234\nsvn://repo/trunk\n") is not None


def test_an_env_file_has_to_be_mostly_assignments():
    assert web_exposure._env_file(b"", "Service status page\nAll systems normal\nstatus=up\n") is None
    assert web_exposure._env_file(b"", "# app\nAPP_ENV=prod\nDB_HOST=db\n") is not None


def test_a_real_catch_all_server_on_the_loopback_raises_nothing():
    # A real HTTP server, not the scripted `_open`: 200 for every path, with the
    # path echoed and a fresh id per response, as many appliances do.
    import uuid

    def catch_all(h):
        body = (f"Not found:{h.path}\nurl:http://127.0.0.1{h.path}\n"
                f"id={uuid.uuid4().hex}\n").encode()
        _send(h, 200, {"Content-Type": "text/plain"}, body)

    srv = _http_server(catch_all)
    try:
        result = web_exposure.check("127.0.0.1", srv.server_address[1], is_https=False)
    finally:
        srv.shutdown()
    assert result["paths_answered"] == len(web_exposure.CHECKS), result
    assert result["catch_all"] is True
    assert result["findings"] == [], result["findings"]


# -- The scheme the server speaks ------------------------------------------------
#
# The scheme came from the port number alone: 443, 8443 and 9443 were HTTPS and
# everything else plain HTTP. A TLS service on 8080 or 3000 answered every path
# with one 400, and a port 80 that redirects everything to HTTPS answered every
# path with one 301. Both runs came back complete, every path answered, nothing
# found -- and nothing looked at.

ENV = "APP_ENV=production\nDB_PASSWORD=hunter2\n"
NGINX_TLS_400 = ("<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title></head>\r\n"
                 "<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n"
                 "<center>The plain HTTP request was sent to HTTPS port</center>\r\n</body>\r\n</html>\r\n")


def _env_over(scheme):
    def answer(url):
        return ENV if url.startswith(scheme) and _path_of(url) == "/.env" else 404
    return answer


def test_a_tls_port_asked_in_plain_http_is_checked_over_https():
    over_https = _env_over("https://")

    def answer(url):
        return _error(url, 400, NGINX_TLS_400) if url.startswith("http://") else over_https(url)
    result = _check_urls(answer, port=8080)
    assert result["scheme"] == "https" and result["url"] == "https://10.0.0.5:8080", result
    assert [f["path"] for f in result["findings"]] == ["/.env"], result["findings"]
    assert result["findings"][0]["url"].startswith("https://10.0.0.5:8080/"), result["findings"][0]
    assert "HTTPS" in result["scheme_note"], result["scheme_note"]
    assert result["complete"] is True, result["caveat"]


def test_a_tls_port_that_drops_plain_http_is_checked_over_https():
    over_https = _env_over("https://")

    def answer(url):
        if url.startswith("http://"):
            return ConnectionResetError(10054, "An existing connection was forcibly closed by the remote host")
        return over_https(url)
    result = _check_urls(answer, port=3000)
    assert result["scheme"] == "https", result
    assert [f["path"] for f in result["findings"]] == ["/.env"], result["findings"]


def test_an_https_port_that_speaks_plain_http_is_checked_over_http():
    import ssl
    over_http = _env_over("http://")

    def answer(url):
        if url.startswith("https://"):
            return urllib.error.URLError(ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number"))
        return over_http(url)
    result = _check_urls(answer, port=8443)
    assert result["scheme"] == "http" and result["url"] == "http://10.0.0.5:8443", result
    assert [f["path"] for f in result["findings"]] == ["/.env"], result["findings"]


def test_the_scheme_a_caller_chose_is_kept():
    def answer(url):
        return _error(url, 400, NGINX_TLS_400) if url.startswith("http://") else ENV
    result = _check_urls(answer, port=8080, is_https=False)
    assert result["scheme"] == "http" and result["findings"] == [], result
    # Every answer was that 400, so nothing was tested.
    assert result["complete"] is False and "answered 400" in result["caveat"], result["caveat"]


def test_every_path_redirected_to_https_on_the_same_host_is_checked_there():
    over_https = _env_over("https://10.0.0.5:443/")

    def answer(url):
        if url.startswith("http://10.0.0.5:80/"):
            return _redirect("https://10.0.0.5" + _path_of(url), 301)
        return over_https(url)
    result = _check_urls(answer, port=80)
    # Filed under the port asked for; the findings carry the port they are on.
    assert result["port"] == 80 and result["url"] == "https://10.0.0.5:443", result
    assert [(f["path"], f["port"]) for f in result["findings"]] == [("/.env", 443)], result["findings"]
    assert "301" in result["scheme_note"] and "https://10.0.0.5:443" in result["scheme_note"], result["scheme_note"]
    assert result["complete"] is True


def test_every_path_given_one_redirect_elsewhere_is_incomplete():
    result = _check_urls(lambda url: _redirect("http://10.0.0.5/login.cgi", 302), port=80)
    assert result["complete"] is False and result["findings"] == [], result
    assert "answered 302 to http://10.0.0.5/login.cgi" in result["caveat"], result["caveat"]


def test_every_path_answered_400_is_incomplete():
    # IIS answers a Host it has no binding for with 400 Invalid Hostname, whatever the path.
    result = _check_urls(lambda url: _error(url, 400, "<h2>Bad Request - Invalid Hostname</h2>"), port=80)
    assert result["scheme"] == "http", result
    assert result["complete"] is False and "answered 400" in result["caveat"], result["caveat"]


def test_a_redirect_to_an_https_port_that_does_not_answer_is_incomplete():
    def answer(url):
        if url.startswith("http://"):
            return _redirect("https://10.0.0.5/", 301)
        return urllib.error.URLError("[WinError 10061] No connection could be made")
    result = _check_urls(answer, port=80)
    assert result["complete"] is False and result["url"] == "http://10.0.0.5:80", result
    assert "did not answer" in result["caveat"], result["caveat"]


# -- The header check asks in the scheme the port was found to speak ---------------
#
# The vulnerability scan's response-header check (Server, X-Powered-By,
# clickjacking) chose its scheme from the port number after the exposure check
# had read the real one. A TLS service on 9090 was asked over plain HTTP,
# answered 400 or not at all, and its headers went unchecked without a word.

def _header_urls_after_exposure(port, answer):
    """The URLs the header check asked, after a vuln scan of `port` on a scripted server."""
    from scanner import lan_http
    asked = []

    def record(request, timeout, context=None):
        asked.append(request.full_url)
        raise OSError("no network in tests")

    saved_urlopen, saved_open = lan_http.urlopen, web_exposure._open
    lan_http.urlopen = record
    web_exposure._open = _serve_urls(answer)
    try:
        vuln_engine.VulnEngine(lambda *a, **k: None).run_checks("10.0.0.5", [port])
    finally:
        lan_http.urlopen, web_exposure._open = saved_urlopen, saved_open
    return asked


def test_the_header_check_asks_a_tls_port_over_https():
    def answer(url):
        return _error(url, 400, NGINX_TLS_400) if url.startswith("http://") else 404
    asked = _header_urls_after_exposure(9090, answer)
    assert asked == ["https://10.0.0.5:9090/"], asked


def test_a_port_whose_check_moved_to_another_port_keeps_its_own_scheme():
    # Port 80 redirects everything to 443: the exposure check ran there, which
    # says nothing about what port 80 itself speaks.
    def answer(url):
        if url.startswith("http://10.0.0.5:80/"):
            return _redirect("https://10.0.0.5" + _path_of(url), 301)
        return 404
    asked = _header_urls_after_exposure(80, answer)
    assert asked == ["http://10.0.0.5:80/"], asked


# -- The heap dump endpoint is never requested -------------------------------------

ACTUATOR_INDEX = ('{"_links":{"self":{"href":"http://10.0.0.5:8080/actuator","templated":false},'
                  '"health":{"href":"http://10.0.0.5:8080/actuator/health","templated":false},'
                  '"health-path":{"href":"http://10.0.0.5:8080/actuator/health/{*path}","templated":true},'
                  '"info":{"href":"http://10.0.0.5:8080/actuator/info","templated":false},'
                  '"beans":{"href":"http://10.0.0.5:8080/actuator/beans","templated":false},'
                  '"env":{"href":"http://10.0.0.5:8080/actuator/env","templated":false},'
                  '"heapdump":{"href":"http://10.0.0.5:8080/actuator/heapdump","templated":false}}}')


def test_no_request_ever_goes_to_the_heap_dump_endpoint():
    """
    A GET on /actuator/heapdump makes a Spring Boot process write a dump of its
    memory -- a full garbage collection and a file the size of the heap -- on
    every request. An audit must not cause that. The actuator's index says
    whether the endpoint is exposed.
    """
    for default in (404, SPA_INDEX):
        fake, asked = _recording({"/actuator": ACTUATOR_INDEX}, default)
        original = web_exposure._open
        web_exposure._open = fake
        try:
            web_exposure.check("10.0.0.5", 8080)
        finally:
            web_exposure._open = original
        assert asked, "nothing was asked"
        assert not [u for u, _ in asked if "heapdump" in u.lower()], [u for u, _ in asked if "heapdump" in u]
    assert not [c[0] for c in web_exposure.CHECKS if "heapdump" in c[0]]


def test_an_actuator_that_lists_heapdump_is_critical_without_calling_it():
    found = [f for f in _check({"/actuator": ACTUATOR_INDEX})["findings"] if f["path"] == "/actuator"]
    assert found and found[0]["severity"] == "CRITICAL" and found[0]["code"] == "web_exposure_critical", found
    assert found[0]["evidence"].index("heapdump") < found[0]["evidence"].index("beans"), "worst first"
    assert "not called" in found[0]["evidence"], found[0]["evidence"]


def test_the_actuator_index_is_graded_by_what_it_lists():
    def index(*names):
        links = ",".join(f'"{n}":{{"href":"http://h/actuator/{n}","templated":false}}' for n in ("self",) + names)
        return '{"_links":{%s}}' % links

    def grade(*names):
        return (web_exposure._actuator_index(b"", index(*names)) or {}).get("severity")
    # Health and info are what Spring Boot exposes over HTTP by default.
    assert web_exposure._actuator_index(b"", index("health", "info")) is None
    assert grade("health", "env") == "HIGH"
    assert grade("configprops") == "HIGH" and grade("jolokia") == "HIGH"
    assert grade("beans", "mappings") == "MEDIUM"
    assert grade("beans", "heapdump") == "CRITICAL"
    # Without its own self link it is not the actuator's index.
    assert web_exposure._actuator_index(b"", '{"_links":{"env":{"href":"x"}}}') is None


# -- The vulnerability scan says which web ports were not fully checked ---------------

def _quiet_headers():
    """The header check goes through lan_http.urlopen: nothing may leave the machine."""
    from scanner import lan_http
    saved = lan_http.urlopen

    def refuse(request, timeout, context=None):
        raise OSError("no network in tests")
    lan_http.urlopen = refuse
    return lambda: setattr(lan_http, "urlopen", saved)


def _vuln_scan(open_ports, fake_open):
    events = []
    restore = _quiet_headers()
    original = web_exposure._open
    web_exposure._open = fake_open
    try:
        vuln_engine.VulnEngine(lambda e, d=None: events.append((e, d))).run_checks("10.0.0.5", open_ports)
    finally:
        web_exposure._open = original
        restore()
    return [d for e, d in events if e == "vuln_scan_completed"][0]


def test_the_vuln_scan_does_not_count_an_unchecked_web_port_as_examined():
    """
    `check_web_secrets` kept the findings and dropped the rest, so a port whose
    every request went unanswered was listed in ports_examined beside the
    checked ones, and the drawer read "Checked port 80" over an empty result.
    """
    done = _vuln_scan([80], _serve({}, unreachable=True))
    assert 80 not in done["ports_examined"], done
    assert [p["port"] for p in done["ports_incomplete"]] == [80], done
    assert "did not answer" in done["ports_incomplete"][0]["caveat"], done


def test_two_ports_that_lead_to_one_service_report_its_files_once():
    def answer(url):
        if url.startswith("http://10.0.0.5:80/"):
            return _redirect("https://10.0.0.5" + _path_of(url), 301)
        return ENV if url == "https://10.0.0.5:443/.env" else 404
    done = _vuln_scan([80, 443], _serve_urls(answer))
    env = [f for f in done["findings"] if f.get("path") == "/.env"]
    assert len(env) == 1 and env[0]["port"] == 443, done["findings"]
    assert done["ports_examined"] == [80, 443] and done["ports_incomplete"] == [], done


# -- Reading the body ------------------------------------------------------------------

def test_a_byte_order_mark_or_utf16_does_not_hide_a_file():
    """
    Bodies were decoded as plain UTF-8, so a byte order mark stayed in front of
    the first line: a three-line .env from a Windows editor failed the
    assignment count, a JSON or Compose file did not start where its pattern
    looked, and a web.config saved as "Unicode" (UTF-16) was not text at all.
    """
    bom = b"\xef\xbb\xbf"
    config = ('<?xml version="1.0"?>\r\n<configuration><connectionStrings>'
              '<add name="db" connectionString="x"/></connectionStrings></configuration>')
    result = _check({
        "/.env": bom + b"APP_ENV=prod\nDB_HOST=db\nDB_PASSWORD=x\n",
        "/config.json": bom + b'{"db": {"password": "hunter2"}}',
        "/docker-compose.yml": bom + b"services:\n  web:\n    image: nginx\n",
        "/web.config": config.encode("utf-16"),
    })
    found = {f["path"]: f["severity"] for f in result["findings"]}
    assert found == {"/.env": "CRITICAL", "/config.json": "HIGH", "/docker-compose.yml": "MEDIUM",
                     "/web.config": "HIGH"}, found
    # Without a byte order mark too, by the zero bytes between ASCII letters.
    assert web_exposure._decode(config.encode("utf-16-le")) == config
    assert web_exposure._decode(config.encode("utf-16-be")) == config


def test_a_file_cut_off_at_the_read_limit_is_judged_on_its_whole_lines():
    """
    Only the first 8 KiB is read. An htpasswd longer than that ended in half an
    account line, which failed the every-line rule, so the file was missed.
    """
    body = "".join(f"user{i:04d}:$apr1$abcdefgh$0123456789abcdefghijkl\n" for i in range(400))
    assert len(body) > web_exposure.READ_LIMIT
    hits = [f for f in _check({"/.htpasswd": body})["findings"] if f["path"] == "/.htpasswd"]
    assert hits and hits[0]["severity"] == "CRITICAL", hits


def test_secret_key_names_are_matched_on_whole_parts():
    for name in ("author", "authority", "passiveMode", "auth_header_logo_url", "bypass", "tokenizer",
                 "passwordMinLength", "token_endpoint", "privateKeyPath"):
        assert not web_exposure._is_secret_key(name), name
    for name in ("password", "db_pass", "apiKey", "client_secret", "authToken", "AWS_SECRET_ACCESS_KEY",
                 "PGPASSWORD", "private_key", "connectionString"):
        assert web_exposure._is_secret_key(name), name


def test_a_json_config_without_a_secret_is_low():
    """`author`, `authority`, `passiveMode` and a logo URL made a configuration
    file HIGH as "secret-looking"; one with no secret at all was MEDIUM."""
    body = ('{"author": "Ops team", "authority": "https://sso.invalid", "passiveMode": true,'
            ' "auth_header_logo_url": "/img/logo.png", "showPassword": false, "version": "1.4"}')
    cfg = [f for f in _check({"/config.json": body})["findings"] if f["path"] == "/config.json"]
    assert cfg and cfg[0]["severity"] == "LOW" and cfg[0]["code"] == "web_exposure_low", cfg
    assert "none naming a secret" in cfg[0]["evidence"], cfg[0]["evidence"]


def test_a_json_catch_all_is_measured_by_a_json_baseline():
    """
    An API that answers any *.json path with the same document, and 404 to the
    rest, passed the three baselines, none of which was a .json, and its
    document was reported as an exposed configuration file.
    """
    doc = '{"app": "portal", "version": "2.3", "features": ["a", "b"]}'
    result = _check(default=lambda p: doc if p.endswith(".json") else 404)
    assert result["findings"] == [], result["findings"]
    assert result["catch_all"] is True


def test_every_request_asks_for_the_first_bytes_only():
    """A dump or an archive is recognised from its first bytes; the Range
    header keeps a server that honours it from sending the rest."""
    fake, asked = _recording({})
    original = web_exposure._open
    web_exposure._open = fake
    try:
        web_exposure.check("10.0.0.5", 80)
    finally:
        web_exposure._open = original
    ranges = {h.get("Range") for _, h in asked}
    assert asked and ranges == {f"bytes=0-{web_exposure.READ_LIMIT - 1}"}, ranges


def test_a_partial_content_answer_is_read_like_a_200_with_the_files_size_and_date():
    dump = _Resp("-- MySQL dump 10.13\nCREATE TABLE users (id int);\n", code=206,
                 headers={"Content-Range": "bytes 0-8191/52428800",
                          "Last-Modified": "Mon, 30 Nov 2026 22:15:00 GMT"})
    found = [f for f in _check({"/backup.sql": dump})["findings"] if f["path"] == "/backup.sql"]
    assert found and found[0]["severity"] == "HIGH", found
    assert "52,428,800 bytes" in found[0]["evidence"] and "2026-11-30" in found[0]["evidence"], found[0]["evidence"]


# -- Listings, debug pages and the newer paths ----------------------------------------

APACHE_LISTING = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">\n<html>\n <head>\n'
                  '  <title>Index of /backup</title>\n </head>\n <body>\n<h1>Index of /backup</h1>\n'
                  '<table><tr><th><a href="?C=N;O=D">Name</a></th></tr>'
                  '<tr><td><a href="/">Parent Directory</a></td></tr>'
                  '<tr><td><a href="site-2026-11-30.sql">site-2026-11-30.sql</a></td></tr>'
                  '<tr><td><a href="www.tar.gz">www.tar.gz</a></td></tr>'
                  '<tr><td><a href="notes.txt">notes.txt</a></td></tr></table>\n</body></html>\n')
NGINX_LISTING = ('<html>\r\n<head><title>Index of /uploads/</title></head>\r\n<body>\r\n'
                 '<h1>Index of /uploads/</h1><hr><pre><a href="../">../</a>\r\n'
                 '<a href="2026/">2026/</a>  30-Nov-2026 10:00  -\r\n'
                 '<a href="avatar.png">avatar.png</a>  30-Nov-2026 10:00  2048\r\n</pre><hr></body>\r\n</html>\r\n')
PYTHON_LISTING = ('<!DOCTYPE HTML>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
                  '<title>Directory listing for /</title>\n</head>\n<body>\n<h1>Directory listing for /</h1>\n'
                  '<hr>\n<ul>\n<li><a href="index.html">index.html</a></li>\n'
                  '<li><a href="db.sqlite3">db.sqlite3</a></li>\n</ul>\n<hr>\n</body>\n</html>\n')
IIS_GIT_LISTING = ('<html><head><title>10.0.0.5 - /.git/</title></head><body><H1>10.0.0.5 - /.git/</H1><hr>\n\n'
                   '<pre><A HREF="/">[To Parent Directory]</A><br><br>     11/30/2026  10:00 PM        &lt;dir&gt; '
                   '<A HREF="/.git/objects/">objects</A><br>     11/30/2026  10:00 PM           23 '
                   '<A HREF="/.git/HEAD">HEAD</A><br></pre><hr></body></html>')


def test_directory_listings_are_found_by_the_title_the_server_writes():
    result = _check({"/backup/": APACHE_LISTING, "/uploads/": NGINX_LISTING, "/": PYTHON_LISTING,
                     "/.git/": IIS_GIT_LISTING})
    found = {f["path"]: f for f in result["findings"]}
    assert {p: f["severity"] for p, f in found.items()} == {
        "/.git/": "HIGH", "/backup/": "MEDIUM", "/": "LOW", "/uploads/": "LOW"}, found
    backup = found["/backup/"]["evidence"]
    assert "3 entries" in backup and "2 named like a backup" in backup, backup
    assert "2 entries" in found["/.git/"]["evidence"], found["/.git/"]["evidence"]
    assert "site-2026" not in repr(found) and "www.tar.gz" not in repr(found), "names are withheld"


def test_a_page_that_only_mentions_an_index_is_not_a_listing():
    validators = {c[0]: c[4] for c in web_exposure.CHECKS}
    assert validators["/backup/"](b"", "<html><title>Index of products</title></html>") is None
    assert validators["/backup/"](b"", "<html><title>Index of /</title></html>") is None   # another directory
    assert validators["/"](b"", "<html><title>Index of /backup/</title></html>") is None
    assert validators["/uploads/"](b"", "<html><title>Files - /uploads/</title><body>none</body></html>") is None


DJANGO_404 = ('<!DOCTYPE html>\n<html lang="en">\n<head>\n'
              '  <meta http-equiv="content-type" content="text/html; charset=utf-8">\n'
              '  <title>Page not found at /lockon-exposure</title>\n'
              '  <meta name="robots" content="NONE,NOARCHIVE">\n</head>\n<body>\n'
              '  <main id="summary"><h1>Page not found <span>(404)</span></h1></main>\n'
              '  <footer id="explanation"><p>You are seeing this error because you have '
              '<code>DEBUG = True</code> in\n  your Django settings file.</p></footer>\n</body>\n</html>\n')


def test_a_framework_in_debug_mode_is_found_from_its_answer_to_a_missing_path():
    """
    The baselines were read for their status only. A Django 404 with DEBUG on,
    Rails' detailed exception page, ASP.NET with custom errors off and IIS's
    detailed errors each say the application shows its internals to anyone.
    """
    pages = {
        "Django debug page": DJANGO_404,
        "Rails detailed error page": ('<!DOCTYPE html>\n<html lang="en">\n<head>\n'
                                      '  <title>Action Controller: Exception caught</title>\n'),
        "ASP.NET detailed error page": ("<html><body><span><H1>Server Error in '/' Application.<hr></H1>\n"
                                        "<h2><i>The resource cannot be found.</i></h2></span>\n"
                                        "<b>Version Information:</b>&nbsp;Microsoft .NET Framework "
                                        "Version:4.0.30319; ASP.NET Version:4.8.4797.0\n</body></html>"),
        "IIS detailed error page": ('<!DOCTYPE html><html><head>'
                                    '<title>IIS 10.0 Detailed Error - 404.0 - Not Found</title></head></html>'),
    }
    for label, page in pages.items():
        result = _check(default=lambda p, page=page: _error(p, 404, page))
        debug = [f for f in result["findings"] if f["detail"] == label]
        assert len(debug) == 1 and debug[0]["severity"] == "MEDIUM", (label, result["findings"])
        assert debug[0]["code"] == "web_exposure_medium", debug
        assert debug[0]["path"].startswith("/lockon-exposure-"), debug
    assert _check(default=lambda p: _error(p, 404, "<html><h1>Not Found</h1></html>"))["findings"] == []


WERKZEUG_CONSOLE = ('<!doctype html>\n<html lang=en>\n  <head>\n    <title>Console // Werkzeug Debugger</title>\n'
                    '    <script>\n      var CONSOLE_MODE = true,\n          EVALEX = true,\n'
                    '          EVALEX_TRUSTED = {trusted},\n          SECRET = "0123456789abcdefghij";\n'
                    '    </script>\n')


def test_a_debugger_console_is_high_and_one_without_a_pin_critical():
    for trusted, code, grade in (("false", "web_debug_console", "HIGH"),
                                 ("true", "web_debug_console_open", "CRITICAL")):
        found = [f for f in _check({"/console": WERKZEUG_CONSOLE.format(trusted=trusted)})["findings"]
                 if f["path"] == "/console"]
        assert found and found[0]["code"] == code and found[0]["severity"] == grade, (trusted, found)


def test_a_symfony_profiler_is_high():
    path = "/_profiler/empty/search/results?limit=10"
    page = '<!DOCTYPE html>\n<html>\n<head>\n<title>Symfony Profiler</title>\n</head><body></body></html>'
    found = [f for f in _check({path: page})["findings"] if f["path"] == path]
    assert found and found[0]["severity"] == "HIGH", found


def test_keys_credential_stores_and_databases_at_their_usual_paths():
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
    sqlite = b"SQLite format 3\x00" + b"\x10\x00\x01\x01" + b"\x00" * 80
    result = _check({
        "/.git-credentials": "https://svc-build:ghp_secret123@git.corp.invalid\n",
        "/id_ed25519": key, "/id_ecdsa": key.replace("OPENSSH", "EC"), "/.ssh/id_ed25519": key,
        "/db.sqlite3": sqlite, "/database/database.sqlite": sqlite,
    })
    found = {f["path"]: f["severity"] for f in result["findings"]}
    assert found == {"/.git-credentials": "CRITICAL", "/id_ed25519": "CRITICAL", "/id_ecdsa": "CRITICAL",
                     "/.ssh/id_ed25519": "CRITICAL", "/db.sqlite3": "HIGH",
                     "/database/database.sqlite": "HIGH"}, found
    text = repr(result["findings"])
    assert "ghp_secret123" not in text and "svc-build" not in text and "b3BlbnNzaC1rZXktdjEAAAAA" not in text, text


def test_a_finding_says_readable_without_logging_in_not_publicly_readable():
    """A LAN audit reads a file from inside the network. "Publicly readable"
    claimed an exposure to the internet that nothing measured."""
    f = [x for x in _check({"/.env": "A=1\n"})["findings"] if x["path"] == "/.env"][0]
    assert "readable without logging in, from this network" in f["description"], f["description"]
    assert "publicly" not in f["description"]


# -- STOP cuts a request in flight ---------------------------------------------------

def _stalling_server(prefix=b"HTTP/1.1 200 OK\r\nX-Slow: ", interval=0.2):
    """A loopback server that sends `prefix` to every connection, then a byte per `interval`."""
    import socket
    import threading
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(50)
    listener.settimeout(0.5)
    stopped = threading.Event()

    def serve(conn):
        try:
            conn.settimeout(1)
            try:
                conn.recv(4096)
            except OSError:
                pass
            conn.sendall(prefix)
            while not stopped.wait(interval):
                conn.sendall(b"x")
        except OSError:
            pass
        finally:
            conn.close()

    def accept():
        while not stopped.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()

    def stop():
        stopped.set()
        listener.close()
    return listener.getsockname()[1], stop


def test_stop_cuts_a_request_in_flight():
    """
    STOP set an event that was read between requests, so it waited for the one
    in flight -- and a server that sends its headers a byte at a time kept that
    one going for as long as it liked.
    """
    import threading
    import time
    port, stop_server = _stalling_server()
    stop = threading.Event()
    out = {}
    worker = threading.Thread(target=lambda: out.update(result=web_exposure.check(
        "127.0.0.1", port, is_https=False, stop_event=stop)), daemon=True)
    try:
        worker.start()
        time.sleep(0.5)
        stop.set()
        started = time.monotonic()
        worker.join(5)
        took = time.monotonic() - started
    finally:
        stop_server()
    assert not worker.is_alive() and took < 2.0, f"the run went on for {took:.1f}s after STOP"
    result = out["result"]
    assert result["halted"] is True and result["complete"] is False, result
    assert result["paths_no_response"] == 0 and "stopped" in result["caveat"], result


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
