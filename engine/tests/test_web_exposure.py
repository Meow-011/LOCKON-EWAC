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
    so is one where most paths got a redirect or an error that says nothing
    about them.

Also here: the scheme is read from the server's answers, the heap dump
endpoint is never requested, and a request in flight is cut by STOP.

No network: `web_exposure._open` is replaced by a scripted server, except where
a test runs a real one on the loopback.
"""
import gzip
import io
import os
import sys
import urllib.error
import zlib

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


# -- Reviewed 2026-12-19: refusals, malformed headers, slow comparisons --------------

def test_a_path_refused_or_failed_was_not_tested():
    """
    A 429 or a 5xx counted as an answer, so a server that rate-limited or
    failed on the paths that matter came back complete, nothing found.
    """
    result = _check({"/.env": 503, "/.git/config": 429, "/backup.sql": 500})
    total = len(web_exposure.CHECKS)
    assert result["complete"] is False and result["paths_refused"] == 3, result
    assert result["paths_answered"] == total - 3 and result["paths_total"] == total, result
    assert f"3 of {total} request(s) got no usable answer" in result["caveat"], result["caveat"]
    assert "the server refused or failed: HTTP 429, HTTP 500, HTTP 503" in result["caveat"], result["caveat"]


def test_every_path_refused_is_one_uniform_answer():
    for code in (429, 503):
        result = _check(default=code)
        assert result["complete"] is False and f"answered {code}" in result["caveat"], (code, result["caveat"])
        assert "no usable answer" not in result["caveat"], "said once, not twice"


def test_a_location_that_cannot_be_parsed_does_not_end_the_run():
    """
    `urlsplit` raises ValueError on an unclosed IPv6 bracket. A Location at the
    root like that ended the whole run as an error, and in the vulnerability
    scan killed its thread before it reported.
    """
    result = _check_with({"/": _redirect("http://[fe80::1/login")})
    assert result["complete"] is True and _codes(result) == [], result
    # One that reads https still says where the server sends people.
    assert _codes(_check_with({"/": _redirect("https://[fe80::1/")}, https_available=True)) == []
    # Given to every path, it is a uniform answer like any other.
    result = _check_urls(lambda url: _redirect("https://[10.0.0.5/", 301), port=80)
    assert result["complete"] is False and "answered 301" in result["caveat"], result


def test_a_date_out_of_range_does_not_end_the_run():
    dump = _Resp("-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
                 headers={"Last-Modified": "Mon, 30 Nov 99999999999999999999 22:15:00 GMT"})
    result = _check({"/backup.sql": dump})
    found = [f for f in result["findings"] if f["path"] == "/backup.sql"]
    assert found and "last modified" not in found[0]["evidence"], found
    assert result["complete"] is True


def test_a_check_that_raises_still_ends_the_vulnerability_scan():
    """
    An exception in one port's check ended the scan's thread before it sent
    `vuln_scan_completed`, and the drawer stayed on SCANNING for good.
    """
    import logging
    real = web_exposure.check

    def check(ip, port, **kw):
        if port == 80:
            raise ValueError("Invalid IPv6 URL")
        return real(ip, port, **kw)
    web_exposure.check = check
    logging.getLogger("VulnEngine").disabled = True   # the traceback it logs is expected
    try:
        done = _vuln_scan([80, 8080], _serve({}))
    finally:
        web_exposure.check = real
        logging.getLogger("VulnEngine").disabled = False
    assert done["ports_examined"] == [8080], done
    assert [p["port"] for p in done["ports_incomplete"]] == [80], done
    assert "ValueError: Invalid IPv6 URL" in done["ports_incomplete"][0]["caveat"], done


def test_a_catch_all_that_changes_every_answer_is_compared_in_bounded_time():
    """
    Bodies were compared with difflib, in time that grows with the square of
    their length: a catch-all whose rows came in another order in every answer
    took seconds a comparison and minutes a port, and STOP waited for each
    comparison to end. Every answer here also carries a fresh token.
    """
    import base64
    import random
    import threading
    import time
    rows = [f"<tr><td>Device {i}</td><td>online</td></tr>" for i in range(200)]

    def page(path):
        token = "t0" + base64.b64encode(os.urandom(24)).decode()   # letters and digits both
        return (f'<html><head><title>Status</title></head><body><input type="hidden" name="csrf" '
                f'value="{token}"><table>{"".join(random.sample(rows, len(rows)))}</table></body></html>')

    stop = threading.Event()
    original = web_exposure._open
    web_exposure._open = _serve({}, default=page)
    out = {}
    worker = threading.Thread(target=lambda: out.update(result=web_exposure.check("10.0.0.5", 80, stop_event=stop)),
                              daemon=True)
    started = time.monotonic()
    try:
        worker.start()
        worker.join(10)
        took = time.monotonic() - started
    finally:
        stop.set()
        worker.join(60)
        web_exposure._open = original
    assert took < 10, f"the check took {took:.0f}s"
    assert out["result"]["catch_all"] is True and out["result"]["findings"] == [], out["result"]["findings"]
    assert out["result"]["complete"] is True, out["result"]["caveat"]


def test_a_catch_all_that_stamps_a_token_raises_nothing():
    """An API that answered every path with its JSON and a fresh session token
    had the answer for /config.json reported as a readable configuration."""
    import base64
    result = _check(default=lambda p: '{"app":"portal","session":"s1%s","features":["a","b"]}'
                    % base64.b64encode(os.urandom(18)).decode())
    assert result["findings"] == [], result["findings"]


def test_an_env_file_with_a_value_over_several_lines_is_still_one():
    """
    A quoted value can run over several lines -- a PEM key, a JSON service
    account -- and its lines counted against the rule that most of the file is
    assignments, so the file was missed. A line of the key that ended in base64
    padding also read as an assignment, naming part of the key.
    """
    body = ('APP_ENV=production\n'
            'JWT_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n'
            'dGhpcyBpcyBub3QgYSByZWFsIGtleSBidXQgaXQgbG9va3MgbGlrZSBvbmU=\n'
            'bm90aGluZyBoZXJlIGlzIGEgc2VjcmV0IGF0IGFsbCwgb2s=\n'
            '-----END RSA PRIVATE KEY-----"\n'
            "GOOGLE_CREDENTIALS='{\n"
            '  "type": "service_account",\n'
            '  "project_id": "demo-app"\n'
            "}'\n"
            'DB_HOST=db\n')
    env = [f for f in _check({"/.env": body})["findings"] if f["path"] == "/.env"]
    assert env and env[0]["severity"] == "CRITICAL", env
    assert "4 variable(s): APP_ENV, JWT_PRIVATE_KEY, GOOGLE_CREDENTIALS, DB_HOST" in env[0]["evidence"], env
    assert "dGhpcyBp" not in repr(env[0]) and "bm90aGlu" not in repr(env[0]), "nothing of the key is copied"
    # Prose with a quote that never closes is not an environment file.
    assert web_exposure._env_file(b"x" * 60, 'NOTE="this never ends\nsome prose\nmore prose\n') is None


def test_an_env_value_whose_quote_never_closes_is_one_line_not_a_rejected_file():
    """
    v2.0.18 read on past a quote that no later line closed, then rejected the
    whole file, so an exposed `.env` holding DB_PASSWORD raised nothing. Two
    real shapes: a password that starts with a quote, and a Windows path whose
    last backslash escapes the closing quote. v2.0.17 reported both. That line
    is now a value on its own, and the lines after it are read as before.
    """
    files = {
        "DB_PASSWORD, AWS_SECRET_ACCESS_KEY": (
            "APP_NAME=PortKestrelPortal\nAPP_ENV=production\nDB_HOST=192.0.2.20\nDB_USER=portal\n"
            "DB_PASSWORD='Qv7mR2x!9\nAWS_SECRET_ACCESS_KEY=madeupmadeupmadeupmadeup\n"
            "MAIL_HOST=smtp.example.test\n"),
        "DB_PASSWORD, API_TOKEN": (
            'APP_ENV=production\nLOG_DIR="C:\\logs\\"\nDB_PASSWORD=madeup\nAPI_TOKEN=madeupmadeup\n'),
    }
    for names, body in files.items():
        env = [f for f in _check({"/.env": body})["findings"] if f["path"] == "/.env"]
        assert env and env[0]["severity"] == "CRITICAL", (names, env)
        assert f"secret-looking names: {names}" in env[0]["evidence"], env[0]["evidence"]
        assert "Qv7mR2x" not in repr(env[0]) and "madeup" not in repr(env[0]), env[0]
    env = [f for f in _check({"/.env": files["DB_PASSWORD, AWS_SECRET_ACCESS_KEY"]})["findings"]
           if f["path"] == "/.env"][0]
    assert env["evidence"].startswith("7 variable(s): APP_NAME, APP_ENV, DB_HOST, DB_USER, DB_PASSWORD, "
                                      "AWS_SECRET_ACCESS_KEY, MAIL_HOST"), env["evidence"]

    # A value over several lines after it is still one value.
    body = ("DB_PASSWORD='Qv7mR2x!9\n"
            'JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n'
            "bWFkZSB1cCBmb3IgYSB0ZXN0LCBub3QgYSBrZXkgYXQgYWxs\n"
            '-----END PRIVATE KEY-----"\n'
            "APP_ENV=production\n")
    found = web_exposure._env_file(b"", body)
    assert found and found["evidence"].startswith("3 variable(s): DB_PASSWORD, JWT_PRIVATE_KEY, APP_ENV"), found

    # Prose with a stray quote is still not one: most of its lines are not assignments.
    for prose in ('Maintenance notice\nSTATUS="degraded\nThe harbour office portal is down.\n'
                  "Please try again later.\n",
                  "x='\nWelcome to Port Kestrel\nNothing to see here\n"):
        assert web_exposure._env_file(b"", prose) is None, prose
    # In a body cut at the read limit, the quote may close past the cut: the
    # lines after it are the value's, as before.
    assert web_exposure._env_assignments(b"x" * web_exposure.READ_LIMIT,
                                         'A=1\nKEY="-----BEGIN\nnot an assignment\n') == (
        [("A", "1"), ("KEY", '"-----BEGIN')], 2)


def test_htpasswd_in_every_format_apache_and_nginx_read():
    body = ("alice:$1$saltsalt$0123456789abcdefghijkl\n"
            "bob:$y$j9T$abcdefghijklmnopqrstuv$0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n"
            "carol:{SSHA}MTIzNDU2Nzg5MDEyMzQ1Njc4OTBzYWx0c2FsdA==\n")
    assert web_exposure._htpasswd(b"", body) is not None
    found = [f for f in _check({"/.htpasswd": body + "dave:{PLAIN}hunter2\n"})["findings"]
             if f["path"] == "/.htpasswd"]
    assert found and found[0]["severity"] == "CRITICAL", found
    assert "1 with its password in plain text" in found[0]["evidence"], found[0]["evidence"]
    assert "hunter2" not in repr(found[0]) and "$y$" not in repr(found[0]), found
    # Still every line: one account among prose is not the file.
    assert web_exposure._htpasswd(b"", "dave:{PLAIN}hunter2\nWelcome to the device\n") is None


def test_an_htpasswd_comment_field_is_read_after_every_hash():
    """
    nginx documents `name:password:comment`, and Apache reads the password up
    to the next colon. Only {PLAIN} took the comment, and every line has to
    match, so one commented account hid the whole file.
    """
    hashes = {
        "apr1": "$apr1$Pk2X3abc$" + "0123456789abcdefghijkl",
        "bcrypt": "$2y$10$" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0",
        "sha256-crypt": "$5$saltsalt$" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        "sha512-crypt": "$6$rounds=5000$saltsalt$" + "0123456789abcdefghijklmnopqrstuv" * 2
                        + "wxyzABCDEFGHIJKLMNOPQR",
        "des": "abCD12./efGH3",
    }
    for kind, hashed in hashes.items():
        body = f"admin:{hashed}\nkestrel:{hashed}:harbour office, added 2026-12\nops:{hashed}:\n"
        found = [f for f in _check({"/.htpasswd": body})["findings"] if f["path"] == "/.htpasswd"]
        assert found and found[0]["severity"] == "CRITICAL", (kind, found)
        assert found[0]["evidence"] == "3 account line(s); password hashes withheld", (kind, found[0])
        assert hashed not in repr(found[0]) and "harbour office" not in repr(found[0]), (kind, found[0])
    # A comment rescues no line that is not an account with a hash.
    for body in ("admin:$apr1$Pk2X3abc$tooshort:harbour office\n",
                 "admin:not-a-hash:harbour office\n",
                 f"admin:{hashes['bcrypt']}:harbour office\nWelcome to the device\n",
                 "url:http://10.0.0.5/.htpasswd:comment\n"):
        assert web_exposure._htpasswd(b"", body) is None, body


def test_a_credential_is_found_by_the_shape_of_its_value():
    """DATABASE_URL, MONGODB_URI and REDIS_URL end in a word that describes, so
    their names were not secrets, though each can carry a password."""
    body = '{"database": {"url": "postgres://app:hunter2@db.internal/app"}, "name": "portal"}'
    cfg = [f for f in _check({"/config.json": body})["findings"] if f["path"] == "/config.json"][0]
    assert cfg["severity"] == "HIGH" and "a credential in the value of: url" in cfg["evidence"], cfg
    assert "hunter2" not in repr(cfg) and "app:" not in repr(cfg), cfg
    env = [f for f in _check({"/.env": "APP_ENV=prod\nREDIS_URL=redis://:hunter2@cache:6379/0\n"})["findings"]
           if f["path"] == "/.env"][0]
    assert "a credential in the value of: REDIS_URL" in env["evidence"] and "hunter2" not in repr(env), env


FIREBASE_KEY = "AIza" + "A1b2C3d4E5" * 3 + "f6G7h"
FIREBASE_CONFIG = ('{"apiKey": "%s", "authDomain": "demo-app.firebaseapp.com", "projectId": "demo-app", '
                   '"messagingSenderId": "123456789012", "appId": "1:123456789012:web:0a1b2c3d"}' % FIREBASE_KEY)


def test_a_firebase_web_config_is_not_a_leaked_secret():
    """Its apiKey is sent to every visitor's browser by design, and graded the
    file HIGH as a secret."""
    cfg = [f for f in _check({"/config.json": FIREBASE_CONFIG})["findings"] if f["path"] == "/config.json"][0]
    assert cfg["severity"] == "LOW" and "none naming a secret" in cfg["evidence"], cfg
    assert "public client key" in cfg["evidence"] and FIREBASE_KEY not in repr(cfg), cfg
    # The same shape of key anywhere else can be a server's.
    assert web_exposure._json_config(b"", '{"apiKey": "%s", "region": "eu"}' % FIREBASE_KEY)["severity"] == "HIGH"
    # fetch()'s `credentials: "include"` is a setting: the file keeps its own grade, LOW.
    assert "severity" not in web_exposure._json_config(b"", '{"credentials": "include", "mode": "cors"}')


def test_every_remote_and_header_of_a_git_config_is_read():
    """Only the first `url =` was read, so a token in a second remote, in the
    Authorization header actions/checkout writes, or in a URL rewrite left the
    grade at HIGH."""
    origin = '[core]\n\tbare = false\n[remote "origin"]\n\turl = https://github.com/acme/site.git\n'
    bodies = {
        "glpat-secret": origin + '[remote "deploy"]\n\turl = https://ci:glpat-secret@gitlab.example/acme/site.git\n',
        "eC1hY2Nlc3M6c2VjcmV0": origin + '[http "https://github.com/"]\n'
                                         '\textraheader = AUTHORIZATION: basic eC1hY2Nlc3M6c2VjcmV0\n',
        "ghs_secret": origin + '[url "https://x-access-token:ghs_secret@github.com/"]\n'
                               '\tinsteadOf = https://github.com/\n',
    }
    for secret, body in bodies.items():
        git = [f for f in _check({"/.git/config": body})["findings"] if f["path"] == "/.git/config"][0]
        assert git["severity"] == "CRITICAL" and secret not in repr(git), (secret, git)
    git = [f for f in _check({"/.git/config": bodies["glpat-secret"]})["findings"] if f["path"] == "/.git/config"][0]
    assert "github.com/acme/site.git" in git["evidence"] and "gitlab.example/acme/site.git" in git["evidence"], git
    assert "ci:" not in repr(git), git
    # A password with an @ in it, and a token in the query, are not copied either:
    # the user information was cut at its first @, and a query was kept.
    for secret, url in (("p@ss-tail", "https://ci:p@ss-tail@gitlab.example/acme/site.git"),
                        ("tok-in-query", "https://gitlab.example/acme/site.git?private_token=tok-in-query")):
        body = '[core]\n\tbare = false\n[remote "origin"]\n\turl = ' + url + '\n'
        git = [f for f in _check({"/.git/config": body})["findings"] if f["path"] == "/.git/config"][0]
        assert "gitlab.example/acme/site.git" in git["evidence"], git
        assert secret.split("@")[-1] not in repr(git), (secret, git)


def _git_finding(body):
    return [f for f in _check({"/.git/config": body})["findings"] if f["path"] == "/.git/config"][0]


def test_a_quoted_git_value_is_read_as_git_reads_it():
    """
    git writes a value with a `;` or `#` in it in double quotes, so a remote
    whose password had one read `url = "https://deploy:...@host/..."`. It was
    taken with its opening quote: no user information was found, the password
    was copied into the evidence and the description, and the grade was HIGH.
    """
    core = '[core]\n\tbare = false\n[remote "origin"]\n'
    for key, secret in (("url", "Tr0ub;dor"), ("url", "Tr0ub#dor"), ("pushurl", "Tr0ub;dor"),
                        ("url", 'Tr0ub\\"dor;x'), ("url", "Tr0ub\\\\dor#x")):
        body = core + f'\t{key} = "https://deploy:{secret}@git.example.test/app.git"\n'
        git = _git_finding(body)
        assert git["severity"] == "CRITICAL", (key, secret, git)
        assert git["evidence"].endswith("; remote https://git.example.test/app.git "
                                        "(a remote URL embeds credentials; withheld)"), git["evidence"]
        assert "Tr0ub" not in repr(git) and "deploy:" not in repr(git), (key, secret, git)
    # A comment after a value is not part of it, quoted or not.
    for line in ("url = https://git.example.test/app.git ; mirror of the harbour office repo",
                 'url = "https://git.example.test/app.git" # mirror',
                 'url = "https://git.example.test/app.git";mirror'):
        git = _git_finding(core + "\t" + line + "\n")
        assert git["severity"] == "HIGH" and git["evidence"].endswith("; remote https://git.example.test/app.git"), \
            (line, git["evidence"])
    # Written by hand without quotes, a `;` inside the word is kept, not taken
    # for a comment: cut there, the first half of the password was the remote.
    git = _git_finding(core + "\turl = https://deploy:Tr0ub;dor@git.example.test/app.git\n")
    assert git["severity"] == "CRITICAL" and "Tr0ub" not in repr(git), git
    # User information is taken out wherever a URL stands in the value.
    git = _git_finding(core + '\turl = "  https://ci:tok3n@git.example.test/app.git"\n')
    assert git["severity"] == "CRITICAL" and "tok3n" not in repr(git) and "ci:" not in repr(git), git
    assert web_exposure._shown_remote("mirror https://ci:tok3n@git.example.test/a https://u:p@h.example/b") \
        == "mirror https://git.example.test/a https://h.example/b"
    # Looked for anywhere, a scheme is still found in time: a remote of 8 KiB
    # of letters took a second when one was tried from inside every run.
    import time
    for value in ("a" * 8150, "a." * 4075):
        started = time.perf_counter()
        web_exposure._git_config(b"", core + "\turl = " + value + "\n")
        assert time.perf_counter() - started < 0.5, value[:4]
    # The other places a credential sits read as they did, quoted too.
    for secret, body in (("ghs_secret", core + '[url "https://x-access-token:ghs_secret@github.com/"]\n'
                                             "\tinsteadOf = https://github.com/\n"),
                         ("eC1hY2Nlc3M6c2VjcmV0", core + '[http "https://github.com/"]\n'
                                                         '\textraheader = "AUTHORIZATION: basic eC1hY2Nlc3M6c2VjcmV0"\n')):
        git = _git_finding(body)
        assert git["severity"] == "CRITICAL" and secret not in repr(git), (secret, git)
    assert _git_finding(core + '\turl = "ssh://git@git.example.test/app.git"\n')["severity"] == "HIGH"


def test_blank_and_space_only_lines_are_read_quickly():
    """
    Six line patterns began `^\\s*` under re.M, and `\\s` runs on across
    newlines, so every line start was tried against the rest of the body: a
    git config of `[core]` and 8 KiB of blank lines took 1.5 to 2 seconds to
    read, an `.htaccess` as long about the same, with the GIL held. A line's
    indent is now spaces and tabs. The `http.extraheader` pattern also read
    the spaces after its `=` as two runs around an optional quote, and both
    took the same spaces in turn: one `extraheader=` and 8 KiB of spaces took
    over 0.3 seconds. The second run now starts only after a quote. Each body
    is read 32 times within the bound, so each old pattern fails it on its
    own, the cheapest by about 7 times, while a read now takes under half a
    millisecond.
    """
    import time
    size = 8192   # READ_LIMIT: the most of a body a validator is given
    blank, spaces = "\n" * size, " \n" * (size // 2)
    git = web_exposure._git_config
    cases = [(git, "blank lines", ("[core]\n" + blank)[:size]),   # its patterns run only past [core]
             (git, "space-only lines", ("[core]\n" + spaces)[:size]),
             (git, "spaces after extraheader=", ("[core]\nextraheader=" + " " * size)[:size])]
    for validator in (web_exposure._htaccess, web_exposure._aws_credentials, web_exposure._npmrc):
        cases += [(validator, "blank lines", blank), (validator, "space-only lines", spaces)]
    slow = []
    for validator, name, body in cases:
        started = time.perf_counter()
        for _ in range(32):
            result = validator(body.encode(), body)
            if time.perf_counter() - started >= 0.25:
                break
        elapsed = time.perf_counter() - started
        if elapsed >= 0.25:
            slow.append(f"{validator.__name__} on {name}: {elapsed:.2f} s")
        # Past its gate, git config is still reported; whitespace is nothing else.
        assert (result is not None) == (validator is git), (validator.__name__, name, result)
    assert not slow, slow


def test_a_meta_refresh_to_https_is_a_redirect():
    page = '<html><head><meta http-equiv="refresh" content="0; URL=https://10.0.0.5/"></head></html>'
    assert _codes(_check_with({"/": page}, https_available=True)) == []
    # One to another plain-HTTP page is not.
    page = '<html><head><meta http-equiv="refresh" content="0; url=/home"></head></html>'
    assert _codes(_check_with({"/": page}, https_available=True)) == ["web_http_no_https_redirect"]


def test_nothing_is_asked_once_stop_is_pressed():
    """The plain-HTTP check asked for the root page after STOP."""
    import threading
    stop = threading.Event()
    stop.set()
    fake, asked = _recording({"/": LOGIN_PAGE})
    original = web_exposure._open
    web_exposure._open = fake
    try:
        result = web_exposure.check("10.0.0.5", 80, stop_event=stop, https_available=True)
    finally:
        web_exposure._open = original
    assert asked == [], asked
    assert result["halted"] is True and result["findings"] == [], result


def test_a_stop_after_the_last_path_changes_nothing():
    """It made a run that had tested every path "stopped before every path was
    requested", and incomplete."""
    import threading
    stop = threading.Event()
    asked = []
    every_request = 4 + 1 + len(web_exposure.CHECKS)   # the baselines, the root, every path

    def fake(url, timeout, context, **kw):
        asked.append(url)
        if len(asked) == every_request:
            stop.set()
        raise urllib.error.HTTPError(url, 404, "status", {}, None)
    original = web_exposure._open
    web_exposure._open = fake
    try:
        result = web_exposure.check("10.0.0.5", 80, stop_event=stop)
    finally:
        web_exposure._open = original
    assert stop.is_set() and len(asked) == every_request, len(asked)
    assert result["halted"] is False and result["complete"] is True, result


def test_a_stop_while_an_answer_is_judged_leaves_that_path_untested():
    import threading
    stop = threading.Event()

    def page(path):
        if path == "/.env":
            stop.set()
        return SPA_INDEX
    original = web_exposure._open
    web_exposure._open = _serve({}, default=page)
    try:
        result = web_exposure.check("10.0.0.5", 80, stop_event=stop)
    finally:
        web_exposure._open = original
    assert result["halted"] is True and result["complete"] is False, result
    assert result["paths_answered"] < result["paths_attempted"], result
    assert "stopped before every path was tested" in result["caveat"], result["caveat"]


def test_a_stop_during_the_https_follow_up_is_reported_as_a_stop():
    """It was reported as "the server did not answer" there."""
    import threading
    stop = threading.Event()

    def answer(url):
        if url.startswith("http://"):
            return _redirect("https://10.0.0.5" + _path_of(url), 301)
        stop.set()
        return 404
    result = _check_urls(answer, port=80, stop_event=stop)
    assert result["halted"] is True and result["complete"] is False, result
    assert "stopped" in result["caveat"] and "did not answer" not in result["caveat"], result["caveat"]


def test_a_redirect_that_names_each_path_is_named_by_what_they_share():
    """The caveat quoted the first Location, a baseline's: a path that cannot exist."""
    result = _check_urls(lambda url: _redirect("http://10.0.0.5/portal" + _path_of(url), 302), port=80)
    assert "answered 302 to http://10.0.0.5/portal/..." in result["caveat"], result["caveat"]
    assert "lockon-exposure" not in result["caveat"], result["caveat"]


def test_a_redirect_to_443_does_not_ask_443_twice():
    """Port 80 redirecting to 443 ran 443's paths under port 80, then again as 443."""
    def answer(url):
        if url.startswith("http://10.0.0.5:80/"):
            return _redirect("https://10.0.0.5" + _path_of(url), 301)
        return ENV if url == "https://10.0.0.5:443/.env" else 404
    for ports in ([80, 443], [443, 80]):
        asked = []

        def fake(url, timeout, context, **kw):
            asked.append(url)
            return _serve_urls(answer)(url, timeout, context)
        done = _vuln_scan(ports, fake)
        at_443 = [u for u in asked if u.startswith("https://10.0.0.5:443/")]
        assert len(at_443) == 4 + len(web_exposure.CHECKS), (ports, len(at_443))
        assert done["ports_examined"] == [80, 443] and done["ports_incomplete"] == [], (ports, done)
        assert len([f for f in done["findings"] if f.get("path") == "/.env"]) == 1, (ports, done["findings"])


def test_a_second_start_says_the_check_is_already_running():
    """The second click's error replaced the running check's SCANNING with ERROR."""
    import threading
    import time
    release = threading.Event()
    events = []

    def slow(url, timeout, context, **kw):
        release.wait(5)
        raise urllib.error.HTTPError(url, 404, "status", {}, None)
    original = web_exposure._open
    web_exposure._open = slow
    scanner = web_exposure.WebExposureScanner(lambda e, d=None: events.append((e, d)))
    try:
        scanner.start("10.0.0.5", 80)
        scanner.start("10.0.0.5", 80)
        errors = [d for e, d in events if e == "web_exposure_error"]
        release.set()
        deadline = time.time() + 5
        while time.time() < deadline and not any(e == "web_exposure_completed" for e, _ in events):
            time.sleep(0.02)
    finally:
        scanner.stop_all()
        release.set()
        deadline = time.time() + 5
        while time.time() < deadline and scanner._runs:
            time.sleep(0.02)
        web_exposure._open = original
    assert errors and errors[0]["already_running"] is True, events
    assert any(e == "web_exposure_completed" for e, _ in events), "the first run went on"


def test_stop_on_one_port_stops_that_run_only():
    import threading
    scanner = web_exposure.WebExposureScanner(lambda *a, **k: None)
    on_80, on_8080, elsewhere = threading.Event(), threading.Event(), threading.Event()
    scanner._runs.update({("10.0.0.5", 80): on_80, ("10.0.0.5", 8080): on_8080, ("10.0.0.6", 80): elsewhere})
    scanner.stop("10.0.0.5", 8080)
    assert on_8080.is_set() and not on_80.is_set() and not elsewhere.is_set()
    scanner.stop("10.0.0.5")
    assert on_80.is_set() and not elsewhere.is_set()


def test_a_stopped_vulnerability_scan_still_reports_what_it_did_not_check():
    import threading
    stop = threading.Event()
    stop.set()
    fake, asked = _recording({})
    events = []
    restore = _quiet_headers()
    original = web_exposure._open
    web_exposure._open = fake
    try:
        vuln_engine.VulnEngine(lambda e, d=None: events.append((e, d))).run_checks("10.0.0.5", [80, 8080], stop)
    finally:
        web_exposure._open = original
        restore()
    done = [d for e, d in events if e == "vuln_scan_completed"][0]
    assert asked == [] and done["halted"] is True and done["ports_examined"] == [], done
    assert [p["port"] for p in done["ports_incomplete"]] == [80, 8080], done
    assert all(p["reached"] is False for p in done["ports_incomplete"]), done
    assert "stopped" in done["ports_incomplete"][0]["caveat"] and "stopped" in done["caveat"], done


def test_a_stop_after_the_last_port_does_not_call_the_scan_stopped():
    """
    A STOP pressed once every port was checked left nothing unchecked; a port
    incomplete for its own reasons (503 for every path) was not stopped.
    """
    import threading
    from scanner import lan_http
    stop = threading.Event()
    events = []

    def headers(request, timeout, context=None):
        if ":8080/" in request.full_url:
            stop.set()     # pressed while the last port's headers are read
        raise OSError("no network in tests")
    saved, original = lan_http.urlopen, web_exposure._open
    lan_http.urlopen = headers
    web_exposure._open = _serve_urls(lambda url: 503 if ":80/" in url else 404)
    try:
        vuln_engine.VulnEngine(lambda e, d=None: events.append((e, d))).run_checks("10.0.0.5", [80, 8080], stop)
    finally:
        lan_http.urlopen, web_exposure._open = saved, original
    done = [d for e, d in events if e == "vuln_scan_completed"][0]
    assert stop.is_set() and done["halted"] is False, done
    assert done["ports_examined"] == [8080] and [p["port"] for p in done["ports_incomplete"]] == [80], done
    assert "503" in done["ports_incomplete"][0]["caveat"] and "stopped" not in done["caveat"], done


def _only_the_header_check_skipped(entry, port):
    assert entry["port"] == port and entry["reached"] is True and entry["exposure_complete"] is True, entry
    assert entry["caveat"] == ("Every path was tested for exposed files; the scan was stopped "
                               "before the header check."), entry


def test_a_stop_between_a_complete_exposure_check_and_the_header_check_names_the_port():
    """
    STOP after a port's exposure check had answered every path, before its
    header check, left the port in no list: not examined, not incomplete, its
    findings reported all the same, and the report's appendix called web
    testing out of scope beside them. It is listed incomplete now, reached,
    with only its header check skipped. (The review's r07.)
    """
    import threading
    from scanner import lan_http
    stop = threading.Event()
    events, headers_asked = [], []

    class StoppedAsTheLastPathIsJudged(vuln_engine.VulnEngine):
        def check_web_exposure(self, ip, port, known=None, stop_event=None):
            result = super().check_web_exposure(ip, port, known=known, stop_event=stop_event)
            stop.set()
            return result

    def headers(request, timeout, context=None):
        headers_asked.append(request.full_url)
        raise OSError("no network in tests")
    saved, original = lan_http.urlopen, web_exposure._open
    lan_http.urlopen = headers
    web_exposure._open = _serve({"/.env": ENV})
    try:
        StoppedAsTheLastPathIsJudged(lambda e, d=None: events.append((e, d))).run_checks("10.0.0.5", [80], stop)
    finally:
        lan_http.urlopen, web_exposure._open = saved, original
    done = [d for e, d in events if e == "vuln_scan_completed"][0]
    assert [(f["port"], f.get("path")) for f in done["findings"]] == [(80, "/.env")], done["findings"]
    assert done["halted"] is True and done["ports_examined"] == [] and headers_asked == [], done
    assert len(done["ports_incomplete"]) == 1, done
    _only_the_header_check_skipped(done["ports_incomplete"][0], 80)


def test_a_stop_after_a_redirect_checked_443_in_full_does_not_call_443_unreached():
    """
    Port 80 redirects to 443, so port 80's exposure check asks every path of
    443 and keeps that run. STOP during port 80's header check listed 443
    "stopped before this port was checked" beside the /.env found on it, the
    report's limits named 443 as not every path tested, and the appendix did
    not count it. 443 is that run now, with only its header check skipped,
    and nothing is asked again. (The review's r08.)
    """
    import threading
    from scanner import lan_http
    stop = threading.Event()
    events, headers_asked, asked = [], [], []

    def answer(url):
        asked.append(url)
        if url.startswith("http://10.0.0.5:80/"):
            return _redirect("https://10.0.0.5" + _path_of(url), 301)
        return ENV if url == "https://10.0.0.5:443/.env" else 404

    def headers(request, timeout, context=None):
        headers_asked.append(request.full_url)
        stop.set()     # pressed while port 80's headers are read
        raise OSError("no network in tests")
    saved, original = lan_http.urlopen, web_exposure._open
    lan_http.urlopen = headers
    web_exposure._open = _serve_urls(answer)
    try:
        vuln_engine.VulnEngine(lambda e, d=None: events.append((e, d))).run_checks("10.0.0.5", [80, 443], stop)
    finally:
        lan_http.urlopen, web_exposure._open = saved, original
    done = [d for e, d in events if e == "vuln_scan_completed"][0]
    assert [(f["port"], f.get("path")) for f in done["findings"]] == [(443, "/.env")], done["findings"]
    assert done["halted"] is True and done["ports_examined"] == [80], done
    assert len(done["ports_incomplete"]) == 1, done
    _only_the_header_check_skipped(done["ports_incomplete"][0], 443)
    assert len([u for u in asked if u.startswith("https://10.0.0.5:443/")]) == 4 + len(web_exposure.CHECKS), asked
    assert headers_asked == ["http://10.0.0.5:80/"], headers_asked
    # A port no run has reached is still not reached.
    stop.clear()
    events.clear()
    lan_http.urlopen = headers
    web_exposure._open = _serve_urls(answer)
    try:
        vuln_engine.VulnEngine(lambda e, d=None: events.append((e, d))).run_checks("10.0.0.5", [80, 8080], stop)
    finally:
        lan_http.urlopen, web_exposure._open = saved, original
    done = [d for e, d in events if e == "vuln_scan_completed"][0]
    assert done["ports_incomplete"] == [{"port": 8080, "reached": False,
                                         "caveat": "The scan was stopped before this port was checked."}], done


def test_stop_ends_the_vulnerability_scan_of_that_host_only():
    import threading
    engine = vuln_engine.VulnEngine(lambda *a, **k: None)
    here, there = threading.Event(), threading.Event()
    engine._running |= {("10.0.0.5", here), ("10.0.0.6", there)}
    engine.stop("10.0.0.5")
    assert here.is_set() and not there.is_set()
    engine.stop()
    assert there.is_set()


# -- Reviewed again 2026-12-19: answers in bulk, Basic authentication ----------------
#
# "Every path got the same answer" was all or nothing. A port 80 that answered
# dot-files 403 and redirected everything else to HTTPS, or one that sent every
# path to its login page but 301'd the paths ending in a slash, gave two answers,
# so its run read complete, every path tested, nothing found -- and nothing had
# been looked at, on that port or on the HTTPS one. These are judged by the
# answers to the paths that are not dot-files, as a real server routes them.

def _dot(path):
    """Whether a segment of the path starts with a dot: /.env, /.git/config."""
    return any(part.startswith(".") for part in path.split("?", 1)[0].split("/"))


def _self_signed(tmpdir):
    """A throwaway key and self-signed certificate in `tmpdir`: (certfile, keyfile)."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    certfile, keyfile = os.path.join(tmpdir, "cert.pem"), os.path.join(tmpdir, "key.pem")
    with open(certfile, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(keyfile, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return certfile, keyfile


def _https_server(handler_fn):
    """`_http_server` over TLS, on the loopback, with a certificate made for the test."""
    import http.server
    import ssl
    import tempfile
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            handler_fn(self)

        def log_message(self, *a):
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as tmpdir:
        context.load_cert_chain(*_self_signed(tmpdir))

    class TLSServer(http.server.ThreadingHTTPServer):
        def get_request(self):
            sock, addr = self.socket.accept()
            return context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

        def finish_request(self, request, client_address):
            # The handshake in the request's own thread, so one slow client
            # does not hold up the others.
            try:
                request.settimeout(5)
                request.do_handshake()
            except OSError:
                return
            super().finish_request(request, client_address)

    srv = TLSServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _env_only(h):
    if h.path == "/.env":
        _send(h, 200, {"Content-Type": "text/plain"}, ENV.encode())
    else:
        _send(h, 404, {}, b"not found")


def test_a_port_that_redirects_most_paths_to_https_is_checked_there():
    """
    Review case: port 80 answers dot-files 403 and redirects everything else
    301 to HTTPS on the same address. Two answers, so not "the same answer":
    the run read complete with nothing found, and the HTTPS side, where the
    files are, was never asked.
    """
    tls = _https_server(_env_only)
    tls_port = tls.server_address[1]

    def plain(h):
        if _dot(h.path):
            _send(h, 403, {}, b"Forbidden")
        else:
            _send(h, 301, {"Location": f"https://127.0.0.1:{tls_port}/"})

    srv = _http_server(plain)
    port = srv.server_address[1]
    try:
        result = web_exposure.check("127.0.0.1", port)
    finally:
        srv.shutdown()
        tls.shutdown()
    assert result["port"] == port and result["url"] == f"https://127.0.0.1:{tls_port}", result
    assert [(f["path"], f["port"]) for f in result["findings"]] == [("/.env", tls_port)], result["findings"]
    assert result["complete"] is True and result["paths_answered"] == len(web_exposure.CHECKS), result
    assert f"so the paths were checked at https://127.0.0.1:{tls_port}" in result["scheme_note"], result["scheme_note"]


def test_a_port_that_sends_most_paths_to_its_login_page_tests_none_of_them():
    """
    Review case: every path 302s to the login page on the same plain-HTTP host,
    while the paths ending in a slash 301. It read complete, 58 of 58 tested.
    """
    def device(h):
        here = f"http://127.0.0.1:{h.server.server_address[1]}"
        if h.path == "/login.html":
            _send(h, 200, {"Content-Type": "text/html"}, LOGIN_PAGE.encode())
        elif h.path.endswith("/") and h.path != "/":
            _send(h, 301, {"Location": here + h.path.rstrip("/")})
        else:
            _send(h, 302, {"Location": here + "/login.html"})

    srv = _http_server(device)
    port = srv.server_address[1]
    try:
        result = web_exposure.check("127.0.0.1", port)
    finally:
        srv.shutdown()
    here, total = f"http://127.0.0.1:{port}", len(web_exposure.CHECKS)
    slashed = len([p for p, *_ in web_exposure.CHECKS if p.endswith("/") and p != "/"])
    assert result["complete"] is False and result["paths_answered"] == 0, result
    assert result["paths_attempted"] == total and result["url"] == here, result
    caveat = result["caveat"]
    assert f"{total - slashed} of {total} request(s) got 302 to {here}/login.html" in caveat, caveat
    assert f"{slashed} got 301 to {here}/..." in caveat and "those paths were not tested" in caveat, caveat
    # What the port answered itself stands: the login page it sends everyone to.
    assert _codes(result) == ["web_cleartext_login"], result["findings"]


def test_what_the_redirecting_port_serves_itself_is_kept_with_what_https_serves():
    """
    The HTTPS run used to be returned alone, so a real .env on port 80 -- or
    its login form over plain HTTP -- was dropped from the result, though it
    had already been streamed to the drawer. The archive keeps the result.
    """
    def answer(url):
        path = _path_of(url)
        if url.startswith("http://10.0.0.5:80/"):
            if path == "/":
                return LOGIN_PAGE
            if path == "/.env":
                return ENV
            return 403 if _dot(path) else _redirect("https://10.0.0.5/", 301)
        return ENV if url == "https://10.0.0.5:443/.env" else 404

    streamed = []
    result = _check_urls(answer, port=80, on_finding=streamed.append)
    assert result["url"] == "https://10.0.0.5:443" and result["complete"] is True, result
    found = sorted((f["code"], f["path"], f["port"]) for f in result["findings"])
    assert found == [("web_cleartext_login", "/", 80), ("web_exposure_critical", "/.env", 80),
                     ("web_exposure_critical", "/.env", 443)], found
    assert sorted((f["code"], f["path"], f["port"]) for f in streamed) == found, streamed
    assert "redirected" in result["scheme_note"] and "https://10.0.0.5:443" in result["scheme_note"], result["scheme_note"]


def test_redirects_from_half_the_plain_paths_or_fewer_still_count_as_answers():
    """Below the majority nothing changes: a directory's trailing-slash 301 is an answer."""
    total = len(web_exposure.CHECKS)
    slashed = {p for p, *_ in web_exposure.CHECKS if p.endswith("/")}
    result = _check_urls(lambda url: _redirect(_path_of(url) + "index.html", 301)
                         if _path_of(url) in slashed else 404)
    assert result["complete"] is True and result["paths_answered"] == total and result["caveat"] is None, result

    # Judged by the paths that are not dot-files, and the two such baselines.
    plain = [p for p, *_ in web_exposure.CHECKS if not _dot(p)]
    half = (len(plain) + 2) // 2

    def run(k):
        redirected = set(plain[:k])
        return _check_urls(lambda url: _redirect("http://10.0.0.5/login.cgi") if _path_of(url) in redirected else 404)
    at_half = run(half)
    assert at_half["complete"] is True and at_half["paths_answered"] == total, at_half
    over = run(half + 1)
    assert over["complete"] is False and over["paths_answered"] == total - (half + 1), over
    assert f"{half + 1} of {total} request(s) got 302 to http://10.0.0.5/login.cgi" in over["caveat"], over["caveat"]


def test_one_answer_to_every_path_tests_none_of_them():
    """It read "58/58 PATHS TESTED" beside "could not tell whether any of the files is there"."""
    total = len(web_exposure.CHECKS)
    result = _check_urls(lambda url: _redirect("http://10.0.0.5/login.cgi", 302), port=80)
    assert result["paths_answered"] == 0 and result["paths_attempted"] == total, result
    # The wording stays.
    assert result["caveat"] == ("Every request, including those for paths that cannot exist, was answered 302 "
                                "to http://10.0.0.5/login.cgi, so this check could not tell whether any of the "
                                "files is there."), result["caveat"]
    for code in (400, 429, 503):
        r = _check(default=code)
        assert r["complete"] is False and r["paths_answered"] == 0 and r["paths_attempted"] == total, (code, r)


def test_most_plain_paths_sent_elsewhere_leave_those_paths_untested():
    """No HTTPS to follow: incomplete, saying which answers went where."""
    plain = [p for p, *_ in web_exposure.CHECKS if not _dot(p)]
    total = len(web_exposure.CHECKS)
    result = _check_urls(lambda url: 404 if _dot(_path_of(url)) else _redirect("http://10.0.0.5/login.cgi"))
    # The dot-files' 404s said something about each of them.
    assert result["complete"] is False and result["paths_answered"] == total - len(plain), result
    assert result["paths_attempted"] == total, result
    assert f"{len(plain)} of {total} request(s) got 302 to http://10.0.0.5/login.cgi" in result["caveat"], result["caveat"]
    assert "those paths were not tested" in result["caveat"], result["caveat"]

    # Redirected to HTTPS, but the caller chose plain HTTP: not followed.
    result = _check_urls(lambda url: 403 if _dot(_path_of(url)) else _redirect("https://10.0.0.5/", 301),
                         is_https=False)
    assert result["url"] == "http://10.0.0.5:80" and result["complete"] is False, result
    assert f"{len(plain)} of {total} request(s) got 301 to https://10.0.0.5/" in result["caveat"], result["caveat"]


def test_an_https_port_that_redirects_every_path_to_itself_is_not_asked_twice():
    """
    443 redirecting every path to https://<same address>/login was "followed"
    to itself: every path asked twice, and a note saying the paths were
    checked at the URL they had just been asked at.
    """
    asked = []

    def answer(url):
        asked.append(url)
        return _redirect("https://10.0.0.5/login", 302)
    result = _check_urls(answer, port=443)
    assert len(asked) == 4 + len(web_exposure.CHECKS), len(asked)
    assert result["complete"] is False and result["scheme_note"] is None, result
    assert "answered 302 to https://10.0.0.5/login" in result["caveat"], result["caveat"]
    assert "did not answer" not in result["caveat"], result["caveat"]


def test_a_port_that_redirects_most_paths_to_443_does_not_ask_443_twice():
    def answer(url):
        path = _path_of(url)
        if url.startswith("http://10.0.0.5:80/"):
            if path == "/.env":
                return ENV
            return 403 if _dot(path) else _redirect("https://10.0.0.5/", 301)
        return ENV if url == "https://10.0.0.5:443/.env" else 404
    for ports in ([80, 443], [443, 80]):
        asked = []

        def fake(url, timeout, context, **kw):
            asked.append(url)
            return _serve_urls(answer)(url, timeout, context)
        done = _vuln_scan(ports, fake)
        at_443 = [u for u in asked if u.startswith("https://10.0.0.5:443/")]
        assert len(at_443) == 4 + len(web_exposure.CHECKS), (ports, len(at_443))
        assert done["ports_examined"] == [80, 443] and done["ports_incomplete"] == [], (ports, done)
        # 443's file once, and port 80's own.
        assert sorted(f["port"] for f in done["findings"] if f.get("path") == "/.env") == [80, 443], (ports, done)


def _with_auth(code, *challenges):
    """A handler answering the root `code` with one WWW-Authenticate header per challenge."""
    def device(h):
        if h.path != "/":
            _send(h, 404, {})
            return
        h.send_response(code)
        for challenge in challenges:
            h.send_header("WWW-Authenticate", challenge)
        h.send_header("Content-Length", "0")
        h.end_headers()
    return device


def _basic_auth_findings(handler, tls=False):
    srv = (_https_server if tls else _http_server)(handler)
    try:
        result = web_exposure.check("127.0.0.1", srv.server_address[1], is_https=tls)
    finally:
        srv.shutdown()
    return [f for f in result["findings"] if f["code"] == "web_cleartext_basic_auth"]


def test_basic_authentication_over_plain_http_is_a_finding():
    """
    A 401 that asks for Basic authentication over plain HTTP raised nothing: a
    browser that logs in sends the user name and password with every request,
    base64-encoded, not encrypted.
    """
    realm = "ACME-RT100 admin"
    for challenges in ([f'Basic realm="{realm}"'],
                       [f'basic realm="{realm}"', ],
                       [f'Digest realm="{realm}", qop="auth", nonce="5e2a", Basic realm="{realm}"'],
                       [f'Digest realm="{realm}", nonce="5e2a"', f'BASIC realm="{realm}", charset="UTF-8"']):
        found = _basic_auth_findings(_with_auth(401, *challenges))
        assert len(found) == 1, (challenges, found)
        f = found[0]
        assert (f["severity"], f["cve"], f["detail"], f["path"]) == ("MEDIUM", "CWE-319", None, "/"), f
        assert "401" in f["evidence"] and "Basic" in f["evidence"], f["evidence"]
        # The realm is the device's own text.
        assert not any(realm in str(v) for v in f.values()), f


def test_basic_authentication_on_the_page_the_root_redirects_to_is_found():
    challenge = urllib.error.HTTPError("x", 401, "auth", {"WWW-Authenticate": 'Basic realm="x"'}, None)
    r = _check_with({"/": _redirect("/cgi-bin/admin"), "/cgi-bin/admin": challenge})
    found = [f for f in r["findings"] if f["code"] == "web_cleartext_basic_auth"]
    assert len(found) == 1 and found[0]["path"] == "/cgi-bin/admin", r["findings"]


def test_digest_alone_or_basic_over_https_raises_nothing():
    # A realm or a parameter that mentions Basic is not a Basic challenge.
    assert _basic_auth_findings(_with_auth(401, 'Digest realm="Basic, admin", qop="auth", nonce="5e2a"')) == []
    assert _basic_auth_findings(_with_auth(401, 'Bearer realm="basic"', 'Digest scope="Basic realm"')) == []
    # Only a 401 asks for credentials.
    assert _basic_auth_findings(_with_auth(200, 'Basic realm="x"')) == []
    # Over HTTPS the credentials are encrypted in transit.
    assert _basic_auth_findings(_with_auth(401, 'Basic realm="x"'), tls=True) == []


# ── Compressed bodies ───────────────────────────────────────────────────────
#
# A server that compresses whatever it sends, though the request asks for none,
# was judged by the compressed bytes. A login page answered to every path was
# three HIGH "gzip archive is downloadable" findings, and an exposed `.env` was
# missed in a run that said it was complete.

def _packed(body, coding="gzip", **headers):
    body = body if isinstance(body, bytes) else body.encode()
    if coding in ("gzip", "x-gzip"):
        body = gzip.compress(body)
    elif coding == "deflate":
        body = zlib.compress(body)
    elif coding == "raw deflate":
        packer = zlib.compressobj(wbits=-15)
        coding, body = "deflate", packer.compress(body) + packer.flush()
    return _Resp(body, headers={"Content-Encoding": coding, **headers})


def _token_page(path):
    """A login page with a token that changes, as an embedded server answers every path."""
    import uuid
    return (f"<html><head><title>Device login</title></head><body><form><input type=password>"
            f"<input type=hidden name=csrf value={uuid.uuid4().hex}></form>"
            + "<p>Welcome to the device console.</p>" * 12 + "</body></html>")


def _paths(result):
    return sorted((f["path"], f["code"]) for f in result["findings"])


def test_a_compressed_catch_all_is_no_archive_and_its_login_page_is_found():
    plain = _check(default=_token_page)
    assert _paths(plain) == [("/", "web_cleartext_login")], plain["findings"]
    for coding in ("gzip", "x-gzip", "deflate", "raw deflate"):
        result = _check(default=lambda path: _packed(_token_page(path), coding))
        assert _paths(result) == _paths(plain), (coding, result["findings"])
        assert result["complete"] is True and result["catch_all"] is True, (coding, result)


def test_an_exposed_file_sent_compressed_is_found_and_its_values_withheld():
    for coding in ("gzip", "deflate", "raw deflate"):
        result = _check({"/.env": _packed("DB_PASSWORD=made-up-value\nAPP_NAME=x\n", coding)})
        assert _paths(result) == [("/.env", "web_exposure_critical")], (coding, result["findings"])
        assert "made-up-value" not in str(result) and result["complete"] is True, result


def test_a_real_archive_is_still_one():
    # Unlabelled gzip is the file. Labelled, a .tar.gz arrives as its tar, whose
    # stated length is the compressed one's and is not given as the file's.
    result = _check({"/backup.tar.gz": _Resp(gzip.compress(b"x" * 500), headers={"Content-Length": "40"})})
    assert _paths(result) == [("/backup.tar.gz", "web_exposure_high")], result["findings"]
    tar = b"backup/db.sql".ljust(257, b"\0") + b"ustar\x0000" + b"\0" * 800
    result = _check({"/backup.tar.gz": _packed(tar, "x-gzip", **{"Content-Length": "90"}),
                     "/backup.zip": _packed(b"PK\x03\x04" + b"\0" * 60)})
    assert _paths(result) == [("/backup.tar.gz", "web_exposure_high"), ("/backup.zip", "web_exposure_high")]
    assert "tar archive" in str(result["findings"]) and "bytes" not in str(result["findings"]), result["findings"]


def test_a_compression_bomb_is_read_to_the_limit_and_no_further():
    import time
    bomb = gzip.compress(b"\0" * 20_000_000)[:web_exposure.READ_LIMIT]
    many = (gzip.compress(b"") * 500)[:web_exposure.READ_LIMIT]     # hundreds of empty streams
    twice = gzip.compress(gzip.compress(b"\0" * 20_000_000))[:web_exposure.READ_LIMIT]
    for body, coding in ((bomb, "gzip"), (many, "gzip"), (twice, "gzip, gzip")):
        started = time.perf_counter()
        out, _, _ = web_exposure._decoded(body, {"Content-Encoding": coding}, True)
        took = time.perf_counter() - started
        assert len(out) <= web_exposure.READ_LIMIT, len(out)
        assert took < 0.5, f"{coding}: {took:.2f}s"
    # More encodings than any server uses are not undone at all.
    out, _, why = web_exposure._decoded(bomb, {"Content-Encoding": "gzip, " * 20 + "gzip"}, True)
    assert out == bomb and why, why


def test_a_body_longer_than_the_limit_is_cut_and_says_so():
    text = "".join(f"KEY_{i}=value{i}\n" for i in range(2000))
    body, ended, why = web_exposure._decoded(gzip.compress(text.encode()), {"Content-Encoding": "gzip"}, True)
    assert body == text.encode()[:web_exposure.READ_LIMIT] and ended is False and why is None
    # The part of the stream a Range answer holds: read as far as it goes.
    body, ended, why = web_exposure._decoded(gzip.compress(os.urandom(9000))[:4000],
                                             {"Content-Encoding": "gzip"}, True)
    assert 3000 < len(body) <= 4000 and ended is False and why is None


def test_a_broken_or_unknown_encoding_is_not_a_clean_answer():
    import uuid
    whole = gzip.compress(b"hello " * 400 + uuid.uuid4().bytes)
    for coding, body in (("gzip", lambda: b"\x1f\x8b\x08\x00" + uuid.uuid4().bytes * 4),
                         ("gzip", lambda: uuid.uuid4().bytes * 4),
                         ("gzip", lambda: b"\x1f\x8b\x08"),
                         ("gzip", lambda: whole[:-8] + uuid.uuid4().bytes[:8]),
                         ("br", lambda: uuid.uuid4().bytes * 4),
                         ("zstd", lambda: uuid.uuid4().bytes * 4)):
        result = _check({"/.env": _Resp(body(), headers={"Content-Encoding": coding})})
        assert result["findings"] == [], (coding, result["findings"])
        assert result["complete"] is False, (coding, result)
        assert result["paths_unread"] == 1 and result["paths_answered"] == result["paths_total"] - 1, result
        assert "could not be read" in result["caveat"] and not result["halted"], result["caveat"]
    # On every path: nothing raised, nothing called clean, nothing called a file.
    result = _check(default=lambda path: _Resp(b"\x1f\x8b\x08\x00" + os.urandom(64),
                                               headers={"Content-Encoding": "gzip"}))
    assert result["findings"] == [] and result["complete"] is False, result
    assert result["paths_unread"] == result["paths_total"] and result["paths_answered"] == 0, result


def test_what_was_read_before_a_break_still_proves_a_file():
    body = gzip.compress(b"DB_PASSWORD=made-up-value\nAPP_NAME=x\n")
    result = _check({"/.env": _Resp(body[:-8] + b"\0" * 8, headers={"Content-Encoding": "gzip"})})   # wrong checksum
    assert _paths(result) == [("/.env", "web_exposure_critical")], result
    # A plain body wrongly labelled is read as it was sent.
    for coding in ("gzip", "br", "utf-8"):
        result = _check({"/.env": _Resp("DB_PASSWORD=made-up-value\n", headers={"Content-Encoding": coding})})
        assert _paths(result) == [("/.env", "web_exposure_critical")], (coding, result)


def test_a_root_page_that_could_not_be_read_is_not_called_free_of_a_login():
    result = _check({"/": _Resp(os.urandom(80), headers={"Content-Encoding": "br"})})
    assert result["complete"] is False, result
    assert "login form" in result["caveat"] and "br encoding" in result["caveat"], result["caveat"]


def test_a_real_server_that_always_compresses():
    def device(h):
        text = "DB_PASSWORD=made-up-value\nAPP_NAME=x\n" if h.path == "/.env" else _token_page(h.path)
        body = gzip.compress(text.encode())
        h.send_response(200)
        h.send_header("Content-Encoding", "gzip")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    server = _http_server(device)
    try:
        result = web_exposure.check("127.0.0.1", server.server_address[1], is_https=False)
    finally:
        server.shutdown()
        server.server_close()
    assert _paths(result) == [("/", "web_cleartext_login"), ("/.env", "web_exposure_critical")], result["findings"]
    assert result["complete"] is True, result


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
