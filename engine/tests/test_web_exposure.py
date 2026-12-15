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
  * **Absence means something only if the server answered.** A run where
    nothing answered is not `complete`, and a partly answered run says how much
    went untested.

No network: `web_exposure._open` is replaced by a scripted server.
"""
import os
import sys
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import web_exposure  # noqa: E402
from scanner import vuln_engine  # noqa: E402


class _Resp:
    def __init__(self, body, code=200):
        self._body = body if isinstance(body, bytes) else body.encode()
        self._code = code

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
    def fake_open(url, timeout, context):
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
        return _Resp(answer)
    return fake_open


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


def test_a_partly_answered_run_is_complete_but_caveated():
    timeout = urllib.error.URLError("timed out")
    result = _check({"/.env": timeout, "/.git/config": timeout})
    assert result["complete"] is True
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
