"""
Web exposure check: files a web server should never hand out.

Replaces the wordlist-driven DirBuster and the seven-path `check_web_secrets`.
The rules that make a finding trustworthy:

* **A finding needs a body that proves it.** Every path has a validator that
  recognises the real file (an `.env` has KEY=value lines, a git config has a
  `[core]` section, an HPROF heap dump starts with its magic). A status code is
  never enough on its own, because answering 200 for every URL is the commonest
  web server behaviour there is (SPA catch-alls, custom error pages, captive
  portals).
* **A catch-all is measured, not assumed.** Random paths are requested first. If
  one answers 200, any candidate whose body resembles that baseline -- once the
  echoed path, request ids and numbers are flattened -- is discarded.
* **Redirects are not followed.** A redirect to a login page is not exposure.
* **Secrets are never copied into a finding.** An exposed `.env` is reported by
  the names of its keys with every value withheld; a git remote has its
  credentials stripped. The report states that the file is readable, which is
  the finding, without becoming a second copy of what leaked.
* **Absence is only meaningful if the server answered.** Requests that got no
  response are counted, and a run where nothing answered is not `complete`.
"""
from __future__ import annotations

import difflib
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger("WebExposure")

#: Bytes read per response. Enough for every validator below; a heap dump or a
#: SQL dump is recognised from its first lines, never downloaded.
READ_LIMIT = 8192
TIMEOUT_S = 3
MAX_WORKERS = 4
USER_AGENT = "LOCKON-EWAC web exposure check"

#: Ports treated as HTTPS when the caller does not say.
HTTPS_PORTS = {443, 8443, 9443}
#: Ports a vulnerability scan runs this check against.
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9090, 9443}

_SECRETISH = re.compile(r"(pass|secret|token|api[_-]?key|private|credential|auth)", re.I)


def _is_html(text: str) -> bool:
    head = text[:512].lower()
    return "<html" in head or "<!doctype html" in head


def _mask_keys(keys, limit=12):
    shown = list(dict.fromkeys(keys))[:limit]
    more = len(set(keys)) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


# ── Validators ────────────────────────────────────────────────────────────────
# Each takes (raw_bytes, text) and returns None when the body is not the file
# the path names, or a dict with `evidence` (safe to print) and optionally a
# `severity` that overrides the check's default.

_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", re.M)


def _env_file(raw, text):
    if _is_html(text):
        return None
    keys = _ENV_LINE.findall(text)
    if not keys:
        return None
    # Most of the file has to be assignments. A page with one "status=up" line
    # among prose is not an environment file.
    meaningful = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if len(keys) < 0.8 * len(meaningful):
        return None
    secret_keys = [k for k in keys if _SECRETISH.search(k)]
    evidence = f"{len(set(keys))} variable(s): {_mask_keys(keys)} (values withheld)"
    if secret_keys:
        evidence += f"; secret-looking names: {_mask_keys(secret_keys, 6)}"
    return {"evidence": evidence}


_GIT_URL = re.compile(r"^\s*url\s*=\s*(\S+)", re.M)


def _git_config(raw, text):
    if "[core]" not in text:
        return None
    result = {"evidence": "git repository configuration ([core] section) is readable"}
    url = _GIT_URL.search(text)
    if url:
        remote = url.group(1)
        userinfo = re.match(r"^[a-z][a-z0-9+.-]*://([^/@\s]+)@", remote, re.I)
        # `ssh://git@host` names a user and no secret; `https://user:token@host`
        # or `https://<token>@host` carries one.
        has_creds = bool(userinfo) and (":" in userinfo.group(1) or len(userinfo.group(1)) >= 20)
        safe = re.sub(r"^([a-z][a-z0-9+.-]*://)[^/@\s]+@", r"\1", remote, flags=re.I)
        result["evidence"] += f"; remote {safe}"
        if has_creds:
            result["evidence"] += " (the remote URL embeds credentials; withheld)"
            result["severity"] = "CRITICAL"
    return result


def _git_head(raw, text):
    t = text.strip()
    if t.startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}", t):
        return {"evidence": "git HEAD is readable, so the object store can usually be fetched too"}
    return None


def _svn_entries(raw, text):
    # A bare number on the first line is not enough: a catch-all whose body
    # starts "404" passed that test and was reported HIGH. The real file (format
    # 8 and later) is the format number, a blank line, then the entry kind "dir".
    if re.match(r"\s*\d+\r?\n\r?\n(?:dir|file)\r?\n", text) or ("<wc-entries" in text):
        return {"evidence": "Subversion working-copy metadata is readable"}
    return None


def _svn_wcdb(raw, text):
    if raw.startswith(b"SQLite format 3\x00"):
        return {"evidence": "Subversion wc.db (SQLite) is downloadable"}
    return None


def _hg_hgrc(raw, text):
    if _is_html(text):
        return None
    if re.search(r"^\[(paths|ui|extensions)\]", text, re.M):
        return {"evidence": "Mercurial repository configuration is readable"}
    return None


def _ds_store(raw, text):
    if len(raw) >= 8 and raw[4:8] == b"Bud1":
        return {"evidence": "macOS .DS_Store lists the directory's file names"}
    return None


def _compose(raw, text):
    if _is_html(text) or not re.search(r"^services\s*:", text, re.M):
        return None
    return {"evidence": "Docker Compose file (service layout, images, possibly environment values)"}


#: One htpasswd account: a user name and a password hash in a format Apache
#: writes -- apr1/MD5, bcrypt, SHA-crypt, {SHA}, or 13-character DES crypt.
#: `name:anything` was accepted before, so a catch-all that printed
#: "url:http://host/.htpasswd" was reported as a CRITICAL password file.
_HTPASSWD_LINE = re.compile(
    r"^[^:\s<>]+:(?:\$apr1\$[./0-9A-Za-z]{0,8}\$[./0-9A-Za-z]{22}"
    r"|\$2[abxy]?\$\d{2}\$[./0-9A-Za-z]{53}"
    r"|\$[56]\$(?:rounds=\d+\$)?[^$\s]{1,16}\$[./0-9A-Za-z]{43,86}"
    r"|\{SHA\}[A-Za-z0-9+/]{27}="
    r"|[./0-9A-Za-z]{13})$")


def _htpasswd(raw, text):
    if _is_html(text):
        return None
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    # Every line has to be an account line: the file holds nothing else, while
    # a page that merely contains one colon-joined token is not that file.
    if not lines or not all(_HTPASSWD_LINE.match(ln) for ln in lines):
        return None
    return {"evidence": f"{len(lines)} account line(s); password hashes withheld"}


def _htaccess(raw, text):
    if _is_html(text):
        return None
    if re.search(r"^\s*(RewriteEngine|RewriteRule|Require\s|Deny from|Allow from|AuthType|<IfModule)", text, re.M | re.I):
        return {"evidence": "Apache .htaccess rules are readable"}
    return None


_JSON_KEY = re.compile(r'"([A-Za-z0-9_.-]{1,64})"\s*:')


#: Keys an API's error envelope carries. A JSON body made only of these is the
#: server saying "not found", not a configuration file.
_JSON_ERROR_KEYS = frozenset({
    "error", "errors", "message", "msg", "status", "statuscode", "code", "detail",
    "details", "path", "timestamp", "title", "type", "success", "ok", "requestid",
    "request_id", "traceid", "trace_id",
})


def _json_config(raw, text):
    stripped = text.lstrip()
    if not (stripped.startswith("{") or stripped.startswith("[")):
        return None
    keys = _JSON_KEY.findall(text)
    if not keys or {k.lower() for k in keys} <= _JSON_ERROR_KEYS:
        return None
    secret_keys = [k for k in keys if _SECRETISH.search(k)]
    if secret_keys:
        return {"evidence": f"JSON configuration with secret-looking keys: {_mask_keys(secret_keys, 6)} (values withheld)",
                "severity": "HIGH"}
    return {"evidence": "JSON configuration is readable"}


def _php_source(raw, text):
    if "<?php" not in text:
        return None
    if "DB_" in text or "define(" in text or "$" in text:
        return {"evidence": "PHP source is served as text (database settings withheld)"}
    return None


def _web_config(raw, text):
    if "<configuration" not in text:
        return None
    if "connectionString" in text:
        return {"evidence": "ASP.NET web.config with connection strings (values withheld)", "severity": "HIGH"}
    return {"evidence": "ASP.NET web.config is readable"}


def _phpinfo(raw, text):
    match = re.search(r"PHP Version\s*(?:</[^>]+>\s*<[^>]+>)?\s*([0-9][0-9.]*)", text)
    if match and ("phpinfo" in text or "Build Date" in text):
        return {"evidence": f"phpinfo() output (PHP {match.group(1)}, full server configuration)"}
    return None


def _apache_status(raw, text):
    if "Apache Server Status" in text:
        return {"evidence": "Apache mod_status: live requests and client addresses"}
    return None


def _apache_info(raw, text):
    if "Apache Server Information" in text:
        return {"evidence": "Apache mod_info: loaded modules and configuration"}
    return None


def _aws_credentials(raw, text):
    if re.search(r"^\s*aws_access_key_id\s*=", text, re.M | re.I):
        return {"evidence": "AWS credentials file (keys withheld)"}
    return None


def _npmrc(raw, text):
    if "_authToken" in text or re.search(r"^\s*_auth\s*=", text, re.M):
        return {"evidence": "npm registry token present (withheld)"}
    return None


def _docker_config(raw, text):
    if '"auths"' in text:
        return {"evidence": "Docker registry credentials present (withheld)"}
    return None


def _sql_dump(raw, text):
    if _is_html(text):
        return None
    if re.search(r"(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", text, re.I):
        return {"evidence": "SQL database dump is downloadable"}
    return None


def _archive(raw, text):
    if raw.startswith(b"PK\x03\x04"):
        return {"evidence": "ZIP archive is downloadable"}
    if raw.startswith(b"\x1f\x8b"):
        return {"evidence": "gzip archive is downloadable"}
    return None


def _actuator_env(raw, text):
    if '"propertySources"' in text or '"activeProfiles"' in text:
        return {"evidence": "Spring Boot /actuator/env exposes configuration properties"}
    return None


def _heapdump(raw, text):
    if raw.startswith(b"JAVA PROFILE"):
        return {"evidence": "Java heap dump (HPROF); process memory may contain secrets"}
    return None


def _elmah(raw, text):
    if "Error Log for" in text:
        return {"evidence": "ELMAH error log with request details"}
    return None


def _trace_axd(raw, text):
    if "Application Trace" in text:
        return {"evidence": "ASP.NET trace.axd with request details"}
    return None


def _sftp_json(raw, text):
    if '"host"' in text and ('"password"' in text or '"username"' in text or '"privateKeyPath"' in text):
        return {"evidence": "VS Code SFTP deployment settings (credentials withheld)"}
    return None


def _private_key(raw, text):
    if "-----BEGIN" in text and "PRIVATE KEY-----" in text:
        return {"evidence": "private key (withheld)"}
    return None


#: path, default severity, title, CWE, validator, remediation
CHECKS = [
    *[(p, "CRITICAL", "Environment file", "CWE-538", _env_file,
       "Move the file outside the web root and rotate every value it held.")
      for p in ("/.env", "/.env.local", "/.env.production", "/.env.prod",
                "/.env.dev", "/.env.backup", "/.env.bak", "/.env.old")],
    ("/.git/config", "HIGH", "Git repository", "CWE-527", _git_config,
     "Block /.git in the web server and deploy without the repository metadata."),
    ("/.git/HEAD", "HIGH", "Git repository", "CWE-527", _git_head,
     "Block /.git in the web server and deploy without the repository metadata."),
    ("/.svn/entries", "HIGH", "Subversion metadata", "CWE-527", _svn_entries,
     "Block /.svn and deploy an export rather than a working copy."),
    ("/.svn/wc.db", "HIGH", "Subversion metadata", "CWE-527", _svn_wcdb,
     "Block /.svn and deploy an export rather than a working copy."),
    ("/.hg/hgrc", "HIGH", "Mercurial repository", "CWE-527", _hg_hgrc,
     "Block /.hg in the web server."),
    ("/.DS_Store", "LOW", "Directory listing file", "CWE-538", _ds_store,
     "Delete .DS_Store files from the deployment."),
    ("/docker-compose.yml", "MEDIUM", "Docker Compose file", "CWE-538", _compose,
     "Keep deployment files outside the web root."),
    ("/docker-compose.yaml", "MEDIUM", "Docker Compose file", "CWE-538", _compose,
     "Keep deployment files outside the web root."),
    ("/.htpasswd", "CRITICAL", "Password file", "CWE-522", _htpasswd,
     "Move the password file outside the web root and reset the accounts in it."),
    ("/.htaccess", "LOW", "Server rules file", "CWE-538", _htaccess,
     "Deny access to dot-files in the server configuration."),
    ("/config.json", "MEDIUM", "Configuration file", "CWE-538", _json_config,
     "Serve configuration from outside the web root; rotate any secrets it held."),
    *[(p, "CRITICAL", "WordPress configuration backup", "CWE-530", _php_source,
       "Delete editor and backup copies of wp-config.php and rotate the database password.")
      for p in ("/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old",
                "/wp-config.php.save", "/wp-config.txt")],
    ("/web.config", "MEDIUM", "ASP.NET configuration", "CWE-538", _web_config,
     "Ensure the server never serves web.config as a static file."),
    ("/phpinfo.php", "MEDIUM", "phpinfo page", "CWE-200", _phpinfo,
     "Remove diagnostic pages from production."),
    ("/info.php", "MEDIUM", "phpinfo page", "CWE-200", _phpinfo,
     "Remove diagnostic pages from production."),
    ("/server-status", "MEDIUM", "Apache server-status", "CWE-200", _apache_status,
     "Restrict mod_status to localhost or an admin network."),
    ("/server-info", "MEDIUM", "Apache server-info", "CWE-200", _apache_info,
     "Restrict mod_info to localhost or an admin network."),
    ("/.aws/credentials", "CRITICAL", "AWS credentials", "CWE-522", _aws_credentials,
     "Remove the file and rotate the access keys immediately."),
    ("/.npmrc", "HIGH", "npm credentials", "CWE-522", _npmrc,
     "Remove the file and revoke the token."),
    ("/.docker/config.json", "HIGH", "Docker registry credentials", "CWE-522", _docker_config,
     "Remove the file and rotate the registry credentials."),
    *[(p, "HIGH", "Database dump", "CWE-530", _sql_dump,
       "Remove database dumps from the web root.")
      for p in ("/backup.sql", "/dump.sql", "/database.sql", "/db.sql")],
    *[(p, "HIGH", "Backup archive", "CWE-530", _archive,
       "Remove backup archives from the web root.")
      for p in ("/backup.zip", "/backup.tar.gz", "/site.zip")],
    ("/actuator/env", "HIGH", "Spring Boot actuator", "CWE-200", _actuator_env,
     "Disable or authenticate actuator endpoints."),
    ("/actuator/heapdump", "CRITICAL", "Spring Boot heap dump", "CWE-200", _heapdump,
     "Disable the heapdump endpoint; treat secrets in that process as exposed."),
    ("/elmah.axd", "MEDIUM", "ELMAH error log", "CWE-200", _elmah,
     "Restrict ELMAH to authenticated administrators."),
    ("/trace.axd", "MEDIUM", "ASP.NET trace", "CWE-200", _trace_axd,
     "Disable tracing in production."),
    ("/.vscode/sftp.json", "HIGH", "Editor deployment settings", "CWE-522", _sftp_json,
     "Remove editor settings from the deployment and rotate the credentials."),
    ("/id_rsa", "CRITICAL", "SSH private key", "CWE-522", _private_key,
     "Remove the key and revoke it wherever it is authorised."),
    ("/.ssh/id_rsa", "CRITICAL", "SSH private key", "CWE-522", _private_key,
     "Remove the key and revoke it wherever it is authorised."),
]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError with the 3xx code


def _insecure_context():
    # The servers checked are internal appliances with self-signed certificates,
    # and often old ones whose suites Python's default client list refuses.
    from scanner import lan_http
    return lan_http.audit_tls_context()


def _open(url: str, timeout: float, context):
    """One GET with redirects disabled, never through the system proxy (which
    answers every path itself, so a run read as complete). Patched by tests."""
    from scanner import lan_http
    opener = lan_http.opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    return opener.open(request, timeout=timeout)


#: The longest one body may take to read, in seconds. The socket timeout only
#: bounds each receive, so a server sending one byte every two seconds held a
#: worker for READ_LIMIT receives -- over four hours for 8 KiB.
READ_DEADLINE_S = 6.0


def _read_body(response, limit=READ_LIMIT, deadline_s=READ_DEADLINE_S):
    """
    Up to `limit` bytes of `response`, stopping at `deadline_s` overall.

    `read1` returns what one receive delivered, so the deadline is checked
    between receives; the last one can still take a socket timeout. A body cut
    short by the deadline is returned as far as it got.
    """
    read_some = getattr(response, "read1", None)
    if read_some is None:
        return response.read(limit) or b""
    deadline = time.monotonic() + deadline_s
    data = b""
    while len(data) < limit and time.monotonic() < deadline:
        chunk = read_some(limit - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _fetch(url, context):
    """(status, body bytes) for an answered request, or raises for no answer."""
    try:
        with _open(url, TIMEOUT_S, context) as response:
            return response.getcode(), _read_body(response)
    except urllib.error.HTTPError as e:
        return e.code, b""


def _fetch_page(url, context):
    """(status, Location header or None, body) for an answered request; raises for no answer."""
    try:
        with _open(url, TIMEOUT_S, context) as response:
            headers = getattr(response, "headers", None) or {}
            return response.getcode(), headers.get("Location"), _read_body(response)
    except urllib.error.HTTPError as e:
        headers = getattr(e, "headers", None) or {}
        return e.code, headers.get("Location"), b""


#: A password field. The form is what a browser fills in and submits, so a page
#: that carries one over plain HTTP sends whatever is typed into it in cleartext.
_PASSWORD_FIELD = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.I)


def _cleartext_checks(base, ip, port, context, https_available):
    """What the root of a plain-HTTP service says about credentials in transit.

    Reads one page, and at most the one page it redirects to on the same plain
    HTTP host. Nothing is submitted: a password field in the page is the
    finding, because a browser posts whatever is typed into it in cleartext.

    The missing-redirect finding is raised only when the caller says the host
    also serves HTTPS. On a device with no HTTPS at all -- most printers -- the
    finding is that the service is unencrypted, which a missing redirect does
    not add to.
    """
    findings = []
    try:
        status, location, body = _fetch_page(f"{base}/", context)
    except Exception:
        return findings  # unanswered: the path checks below record it

    page_path, page_body = "/", body if status == 200 else b""
    redirects_to_https = False
    if 300 <= status < 400 and location:
        loc = location.strip()
        parts = urllib.parse.urlsplit(loc)
        scheme = parts.scheme.lower()
        # Same host means the same address *and* port. A prefix test on
        # "http://192.168.1.1" also matched 192.168.1.10, and ignored the port,
        # so the login page of another device or service was named as this one's.
        try:
            same_host = not parts.netloc or (
                parts.hostname == str(ip).lower() and (parts.port or 80) == int(port))
        except ValueError:
            same_host = False         # a port that is not a number
        if scheme == "https":
            redirects_to_https = True
        elif scheme in ("", "http") and (parts.netloc or loc.startswith("/")) and same_host:
            # One hop, on the same plain-HTTP host: a root that redirects to
            # /login is still a login page served in cleartext.
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            try:
                s2, _, b2 = _fetch_page(base + target, context)
                if s2 == 200:
                    page_path, page_body = target, b2
            except Exception:
                pass

    if page_body and _PASSWORD_FIELD.search(page_body.decode("utf-8", errors="replace")):
        findings.append({
            "vuln": f"Login form served over plain HTTP: {page_path}",
            "code": "web_cleartext_login",
            "severity": "HIGH",
            "port": int(port),
            "path": page_path,
            "detail": page_path,
            "url": base + page_path,
            "title": "Login form over plain HTTP",
            "description": f"{base}{page_path} serves a page with a password field over unencrypted HTTP. "
                           "Nothing was submitted; the page was read.",
            "evidence": "A password input element in the page",
            "remediation": "Serve the login over HTTPS only, and redirect plain HTTP to it.",
            "cve": "CWE-319",
        })

    if https_available and not redirects_to_https and (status == 200 or 300 <= status < 400):
        findings.append({
            "vuln": "Plain HTTP not redirected to HTTPS",
            "code": "web_http_no_https_redirect",
            "severity": "LOW",
            "port": int(port),
            "path": "/",
            "detail": None,
            "url": base + "/",
            "title": "Plain HTTP not redirected to HTTPS",
            "description": f"{base}/ answered (status {status}) without redirecting to HTTPS, "
                           "although this host also serves HTTPS.",
            "evidence": f"HTTP {status} at the root, no redirect to https://",
            "remediation": "Redirect every plain-HTTP request to the HTTPS service, then enable HSTS there.",
            "cve": "CWE-319",
        })
    return findings


def _normalise(body, path):
    """A response body with what varies per request taken out, for comparison.

    A catch-all is rarely byte-identical across paths: it echoes the path it was
    asked for, or stamps a request id or a time. Matching on a hash of the raw
    body let all of those through, and their bodies then met a lenient
    validator -- "url:http://host/.htpasswd" was a CRITICAL password file. So
    the requested path, long hex runs and every number are flattened first.
    """
    text = body[:READ_LIMIT].decode("utf-8", errors="replace")
    for needle in (path, path.lstrip("/")):
        if needle:
            text = text.replace(needle, "\x00")
    text = re.sub(r"[0-9a-f]{12,}", "#", text, flags=re.I)
    return re.sub(r"\d+", "0", text)


#: How alike a candidate's body must be to a baseline to count as the same page.
RESEMBLANCE = 0.9


def _resembles(a, b):
    """True when two normalised bodies are the same page, give or take a little."""
    if a == b:
        return True
    if not a or not b or min(len(a), len(b)) < RESEMBLANCE * max(len(a), len(b)):
        return False
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return matcher.quick_ratio() >= RESEMBLANCE and matcher.ratio() >= RESEMBLANCE


def scheme_for(port, is_https=None):
    if is_https is None:
        is_https = int(port) in HTTPS_PORTS
    return "https" if is_https else "http"


def check(ip, port, is_https=None, stop_event=None, on_finding=None, https_available=None):
    """Run every check against one web service. Synchronous.

    `https_available` is whether the same host serves HTTPS, as the sweep saw
    its ports. None (unknown) leaves the missing-redirect check out.

    Returns the findings plus the accounting a reader needs to judge an empty
    result: how many paths were asked, how many the server answered, and
    whether it serves a catch-all.
    """
    base = f"{scheme_for(port, is_https)}://{ip}:{port}"
    ctx = _insecure_context()
    result = {
        "target": ip, "port": int(port), "url": base, "findings": [],
        "paths_attempted": 0, "paths_answered": 0, "paths_no_response": 0,
        "last_error": None, "catch_all": False, "halted": False,
    }

    # The baseline: what does this server say about a path that cannot exist?
    # Asked three ways, because servers route a dot-file or a nested path
    # differently from a plain one, and a catch-all for one shape is not
    # always a catch-all for the others.
    baselines = []   # normalised bodies of the answers to a path that cannot exist
    try:
        token = uuid.uuid4().hex
        for i, probe in enumerate((f"/lockon-exposure-{token}",
                                   f"/.lockon-exposure-{token}",
                                   f"/.lockon-exposure-{token}/config")):
            try:
                status, body = _fetch(base + probe, ctx)
            except Exception:
                if i == 0:
                    raise      # the server did not answer at all
                continue
            if status == 200:
                result["catch_all"] = True
                baselines.append(_normalise(body, probe))
    except Exception as e:
        result["last_error"] = f"{type(e).__name__}: {e}"
        result["paths_no_response"] = len(CHECKS)
        result["paths_attempted"] = len(CHECKS)
        result["complete"] = False
        result["caveat"] = (f"The server did not answer a baseline request ({result['last_error']}), "
                            "so none of the paths were tested.")
        return result

    if scheme_for(port, is_https) == "http":
        for finding in _cleartext_checks(base, ip, port, ctx, https_available):
            result["findings"].append(finding)
            if on_finding:
                on_finding(finding)

    lock = threading.Lock()

    def run_one(entry):
        path, severity, title, cwe, validator, remediation = entry
        if stop_event is not None and stop_event.is_set():
            return
        url = base + path
        try:
            status, body = _fetch(url, ctx)
        except Exception as e:
            with lock:
                result["paths_attempted"] += 1
                result["paths_no_response"] += 1
                result["last_error"] = f"{type(e).__name__}: {e}"
            return
        with lock:
            result["paths_attempted"] += 1
            result["paths_answered"] += 1
        if status != 200 or not body:
            return
        if baselines and any(_resembles(_normalise(body, path), b) for b in baselines):
            return
        try:
            verdict = validator(body, body.decode("utf-8", errors="replace"))
        except Exception:
            logger.debug("validator failed for %s", url, exc_info=True)
            return
        if not verdict:
            return
        grade = verdict.get("severity", severity)
        finding = {
            "vuln": f"Exposed {title}: {path}",
            # The frontend rule set scores by code; the grade is the file's.
            "code": f"web_exposure_{grade.lower()}",
            "severity": grade,
            "port": int(port),
            "path": path,
            # Discriminates two exposed files on one host and port.
            "detail": path,
            "url": url,
            "title": title,
            "description": f"{url} is publicly readable. {verdict['evidence']}.",
            "evidence": verdict["evidence"],
            "remediation": remediation,
            "cve": cwe,
        }
        with lock:
            result["findings"].append(finding)
        if on_finding:
            on_finding(finding)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        list(pool.map(run_one, CHECKS))

    halted = stop_event is not None and stop_event.is_set()
    result["halted"] = halted
    answered, missing = result["paths_answered"], result["paths_no_response"]
    result["complete"] = bool(answered) and not halted and result["paths_attempted"] == len(CHECKS)
    caveats = []
    if halted:
        caveats.append("The check was stopped before every path was requested.")
    if missing:
        caveats.append(f"{missing} of {result['paths_attempted']} request(s) got no response"
                       + (f" ({result['last_error']})" if result["last_error"] else "")
                       + "; those paths were not tested.")
    if result["catch_all"]:
        caveats.append("The server answers 200 for paths that do not exist; findings were "
                       "kept only where the body proved the file.")
    result["caveat"] = " ".join(caveats) or None
    result["findings"].sort(key=lambda f: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(f["severity"]))
    return result


class WebExposureScanner:
    """On-demand runs from the host drawer, one per (ip, port) at a time."""

    def __init__(self, emit):
        self.emit = emit
        self._lock = threading.Lock()
        self._runs = {}  # (ip, port) -> threading.Event

    def start(self, target_ip, port, is_https=None, https_available=None):
        key = (str(target_ip), int(port))
        with self._lock:
            if key in self._runs:
                self.emit("web_exposure_error", {
                    "target": target_ip, "port": int(port),
                    "message": "A web exposure check is already running for this service.",
                })
                return
            stop = threading.Event()
            self._runs[key] = stop

        def run():
            try:
                self.emit("web_exposure_started", {
                    "target": target_ip, "port": int(port),
                    "url": f"{scheme_for(port, is_https)}://{target_ip}:{port}",
                    "total_paths": len(CHECKS),
                })
                result = check(target_ip, port, is_https, stop,
                               on_finding=lambda f: self.emit("web_exposure_finding",
                                                              {"target": target_ip, **f}),
                               https_available=https_available)
                self.emit("web_exposure_completed", {
                    **{k: v for k, v in result.items() if k != "findings"},
                    "findings": result["findings"],
                })
            except Exception as e:
                logger.exception("web exposure check failed for %s:%s", target_ip, port)
                self.emit("web_exposure_error", {
                    "target": target_ip, "port": int(port),
                    "message": f"The web exposure check could not complete: {type(e).__name__}: {e}",
                })
            finally:
                with self._lock:
                    self._runs.pop(key, None)

        threading.Thread(target=run, daemon=True).start()

    def stop(self, target_ip=None):
        with self._lock:
            for (ip, _port), event in self._runs.items():
                if target_ip is None or ip == str(target_ip):
                    event.set()

    def stop_all(self):
        self.stop(None)
