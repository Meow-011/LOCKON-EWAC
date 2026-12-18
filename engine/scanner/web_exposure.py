"""
Web exposure check: files and pages a web server should never hand out.

Replaces the wordlist-driven DirBuster and the seven-path `check_web_secrets`.
The rules that make a finding trustworthy:

* **A finding needs a body that proves it.** Every path has a validator that
  recognises the real file (an `.env` has KEY=value lines, a git config has a
  `[core]` section, a SQLite database starts with its magic). A status code is
  never enough on its own, because answering 200 for every URL is the commonest
  web server behaviour there is (SPA catch-alls, custom error pages, captive
  portals).
* **A catch-all is measured, not assumed.** Four paths that cannot exist are
  requested first: a plain one, a dot-file, a nested one and a `.json`. Any
  candidate whose body resembles one of their answers -- once the echoed path,
  request ids and numbers are flattened -- is discarded.
* **Redirects are not followed.** A redirect to a login page is not exposure.
* **Nothing that changes the server is asked for.** One GET per path, no
  credentials, no payloads. Spring Boot's heap dump endpoint is never called,
  because a GET there makes the process write a dump of its memory; the
  actuator's own index says whether it is exposed.
* **Secrets are never copied into a finding.** An exposed `.env` is reported by
  the names of its keys with every value withheld; a git remote has its
  credentials stripped. The report states that the file is readable, which is
  the finding, without becoming a second copy of what leaked.
* **Absence is only meaningful if the server answered.** A run is `complete`
  only when every path got an answer, and an answer that says something: a
  server that gives every path, including those that cannot exist, the same
  redirect or error has said nothing about any of them.
* **The scheme is read from the server, not assumed from the port.** A plain
  HTTP request that a TLS port refuses, or a server that redirects every path
  to HTTPS on the same host, is checked again over HTTPS.
* **Every request has one deadline**, from connecting to the last byte read,
  and STOP cuts requests in flight.
"""
from __future__ import annotations

import codecs
import collections
import difflib
import email.utils
import functools
import http.client
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger("WebExposure")

#: Bytes read per response, and asked for with a Range header. Enough for every
#: validator below; a dump or an archive is recognised from its first bytes,
#: never downloaded.
READ_LIMIT = 8192
TIMEOUT_S = 3
MAX_WORKERS = 4
USER_AGENT = "LOCKON-EWAC web exposure check"

#: Ports treated as HTTPS when the caller does not say.
HTTPS_PORTS = {443, 8443, 9443}
#: Ports a vulnerability scan runs this check against.
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9090, 9443}


def _is_html(text: str) -> bool:
    head = text[:512].lower()
    return "<html" in head or "<!doctype html" in head


def _mask_keys(keys, limit=12):
    shown = list(dict.fromkeys(keys))[:limit]
    more = len(set(keys)) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


# ── Reading a body ────────────────────────────────────────────────────────────

def _decode(raw):
    """The text of a body.

    UTF-16 when the body says so, by a byte order mark or by ASCII interleaved
    with zero bytes (a web.config saved as "Unicode" by Notepad); otherwise
    UTF-8 with any byte order mark dropped. A BOM left in front of the first
    line made it fail the line patterns, so a three-line `.env` was missed.
    """
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", errors="replace")
    if len(raw) >= 4 and raw[0] and not raw[1] and raw[2] and not raw[3]:
        return raw.decode("utf-16-le", errors="replace")
    if len(raw) >= 4 and not raw[0] and raw[1] and not raw[2] and raw[3]:
        return raw.decode("utf-16-be", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _whole_lines(text, truncated):
    """`text` without its last line when the body was cut off in the middle of it.

    Only READ_LIMIT bytes are read, so a longer file ends mid-line, and a
    validator that wants every line to be one thing (an htpasswd account) then
    rejected the whole file over its last half line. Text with no line break is
    left as it is: a minified JSON file is one line.
    """
    if not truncated:
        return text
    cut = max(text.rfind("\n"), text.rfind("\r"))
    return text[:cut + 1] if cut > 0 else text


# ── Secret key names ──────────────────────────────────────────────────────────
#
# Matched on whole parts of the name, split at underscores, dashes, dots and
# case changes. A substring match on "pass|auth|private" called `author`,
# `authority`, `passiveMode` and `auth_header_logo_url` secrets, and graded a
# configuration file HIGH for them.

#: Parts that name a secret on their own.
_SECRET_WORDS = frozenset({
    "password", "passwd", "pass", "pwd", "passphrase", "secret", "secrets", "token", "tokens",
    "credential", "credentials", "apikey", "privatekey", "privkey",
})
#: Endings that name one inside a run-together part (PGPASSWORD, accesstoken).
_SECRET_ENDINGS = ("password", "passwd", "secret", "token", "apikey")
#: Two parts that name one together.
_SECRET_PAIRS = frozenset({
    ("api", "key"), ("private", "key"), ("signing", "key"), ("encryption", "key"),
    ("master", "key"), ("auth", "key"), ("connection", "string"), ("connection", "strings"),
})
#: A last part that makes the value something about a secret rather than the
#: secret: where to change it, how long it must be, whether it is required.
_DESCRIBES = frozenset({
    "url", "uri", "endpoint", "path", "file", "dir", "link", "href", "page", "hint", "label",
    "placeholder", "length", "policy", "rule", "rules", "regex", "pattern", "min", "max",
    "enabled", "disabled", "required", "type", "mode", "expiry", "expires", "ttl", "lifetime",
    "timeout", "field", "name", "header", "prefix", "format", "location", "reset", "change",
})


def _key_parts(name):
    """A key name's words in lower case: apiKey, API_KEY and api-key are all api, key."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [p for p in re.split(r"[^a-z0-9]+", spaced.lower()) if p]


def _is_secret_key(name):
    """Whether a key name says its value is a secret."""
    parts = _key_parts(name)
    if not parts or parts[-1] in _DESCRIBES:
        return False
    if any(p in _SECRET_WORDS or p.endswith(_SECRET_ENDINGS) for p in parts):
        return True
    return any(pair in _SECRET_PAIRS for pair in zip(parts, parts[1:]))


# ── Validators ────────────────────────────────────────────────────────────────
# Each takes (raw_bytes, text) and returns None when the body is not the file
# the path names, or a dict with `evidence` (safe to print) and optionally a
# `severity` that overrides the check's default and a `code` that overrides
# `web_exposure_<severity>`.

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
    secret_keys = [k for k in keys if _is_secret_key(k)]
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


#: One line of git's credential store: scheme://user:password@host.
_GIT_CREDENTIAL = re.compile(r"^[a-z][a-z0-9+.-]*://[^:/@\s]+:[^@\s]+@([^/:\s]+)", re.I)


def _git_credentials(raw, text):
    if _is_html(text):
        return None
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    found = [_GIT_CREDENTIAL.match(ln) for ln in lines]
    # Every line has to be a stored login: the file holds nothing else.
    if not lines or not all(found):
        return None
    hosts = sorted({m.group(1).lower() for m in found})
    return {"evidence": f"{len(lines)} stored login(s) for {_mask_keys(hosts, 6)}; "
                        "user names and passwords withheld"}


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


def _sqlite_db(raw, text):
    if raw.startswith(b"SQLite format 3\x00"):
        return {"evidence": "SQLite database file is downloadable"}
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
#: A key whose value is a string with something in it. A secret is a string;
#: `"showPassword": true` is a setting about one.
_JSON_STRING_KEY = re.compile(r'"([A-Za-z0-9_.-]{1,64})"\s*:\s*"(?!")')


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
    secret_keys = [k for k in _JSON_STRING_KEY.findall(text) if _is_secret_key(k)]
    if secret_keys:
        return {"evidence": f"JSON configuration with secret-looking keys: {_mask_keys(secret_keys, 6)} (values withheld)",
                "severity": "HIGH"}
    return {"evidence": f"JSON configuration is readable ({len(set(keys))} key(s), none naming a secret)"}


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


#: Actuator endpoints graded by what they hand to anyone who asks. Any other
#: endpoint listed beside health and info is MEDIUM.
_ACTUATOR_GRADES = {"heapdump": "CRITICAL", "env": "HIGH", "configprops": "HIGH", "jolokia": "HIGH"}
_ACTUATOR_HARMLESS = frozenset({"self", "health", "info"})
_ACTUATOR_LINK = re.compile(r'"([A-Za-z][A-Za-z0-9-]*)"\s*:\s*\{\s*"href"\s*:')
_GRADES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _actuator_index(raw, text):
    """Spring Boot's /actuator index, read for what it lists.

    The endpoints themselves are not called. A GET on /actuator/heapdump makes
    the process write a dump of its memory, which an audit must not cause, and
    the index says whether it is there: an exposed heapdump is CRITICAL as
    listed.
    """
    if '"_links"' not in text:
        return None
    names = {n.split("-")[0] for n in _ACTUATOR_LINK.findall(text)}
    if "self" not in names:
        return None
    exposed = sorted(names - _ACTUATOR_HARMLESS)
    if not exposed:
        return None
    grade_of = {n: _ACTUATOR_GRADES.get(n, "MEDIUM") for n in exposed}
    ordered = sorted(exposed, key=lambda n: _GRADES.index(grade_of[n]))
    return {"evidence": f"Spring Boot actuator lists {len(exposed)} endpoint(s) beside health and info: "
                        f"{_mask_keys(ordered, 10)} (read from the index, not called)",
            "severity": grade_of[ordered[0]]}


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


def _werkzeug_console(raw, text):
    """Werkzeug's debugger console, served only when a Flask app runs in debug mode.

    `EVALEX_TRUSTED = true` on a first visit means the PIN is switched off:
    anyone who reaches the page can run code. The page is read; nothing is run.
    """
    if "Werkzeug" not in text or not re.search(r"CONSOLE_MODE\s*=\s*true", text):
        return None
    if re.search(r"EVALEX_TRUSTED\s*=\s*true", text):
        return {"evidence": "Werkzeug debugger console that runs Python code without asking for a PIN",
                "severity": "CRITICAL", "code": "web_debug_console_open"}
    return {"evidence": "Werkzeug debugger console (debug mode); it asks for a PIN before running code",
            "code": "web_debug_console"}


def _symfony_profiler(raw, text):
    if re.search(r"<title>[^<]*Symfony Profiler[^<]*</title>", text, re.I):
        return {"evidence": "Symfony profiler: it lists recorded requests, each with its headers, "
                            "cookies and the application's configuration"}
    return None


_LISTING_TITLE = r"(?:Index of|Directory listing for|Directory Listing For \[?|Directory:)\s*"
_HREF = re.compile(r"<a\s[^>]*?href\s*=\s*[\"']?([^\"'\s>]+)", re.I)
#: Names a listing should not show: backups, dumps, databases, keys.
_BACKUP_NAME = re.compile(
    r"\.(?:sql|bak|backup|old|orig|save|swp|zip|tar|tgz|gz|7z|rar|dump|db|sqlite3?|mdb|pem|key|env)/?$", re.I)


def _listing(path):
    """A validator for the directory listing a server writes for `path`.

    Recognised by its title, which names the directory: Apache, nginx and
    lighttpd ("Index of /x/"), Python's http.server ("Directory listing for
    /x/"), Tomcat ("Directory Listing For [/x/]"), Jetty ("Directory: /x/") and
    IIS ("host - /x/", with "[To Parent Directory]" or <dir> rows). The
    evidence counts the entries; their names are not copied.
    """
    named = "/" if path == "/" else re.escape(path.rstrip("/")) + "/?"
    title = re.compile(rf"<title>\s*{_LISTING_TITLE}{named}\]?\s*</title>", re.I)
    iis = re.compile(rf"<title>[^<]* - {named}</title>", re.I)

    def validator(raw, text):
        if not (title.search(text)
                or (iis.search(text) and ("[To Parent Directory]" in text or "&lt;dir&gt;" in text))):
            return None
        entries = {h for h in _HREF.findall(text)
                   if not h.startswith(("?", "#")) and h not in ("../", "..") and "://" not in h
                   and not (h.endswith("/") and path.startswith(h))}
        backups = sum(1 for h in entries if _BACKUP_NAME.search(urllib.parse.unquote(h)))
        evidence = f"directory listing of {path}: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}"
        if backups:
            evidence += f", {backups} named like a backup, database or key file"
        return {"evidence": evidence + " (names withheld)"}

    return validator


_LISTING_FIX = ("Turn directory listing off (Apache Options -Indexes, nginx autoindex off, "
                "IIS directory browsing off).")
_GIT_FIX = "Block /.git in the web server and deploy without the repository metadata."

#: path, default severity, title, CWE, validator, remediation
CHECKS = [
    *[(p, "CRITICAL", "Environment file", "CWE-538", _env_file,
       "Move the file outside the web root and rotate every value it held.")
      for p in ("/.env", "/.env.local", "/.env.production", "/.env.prod",
                "/.env.dev", "/.env.backup", "/.env.bak", "/.env.old")],
    ("/.git/config", "HIGH", "Git repository", "CWE-527", _git_config, _GIT_FIX),
    ("/.git/HEAD", "HIGH", "Git repository", "CWE-527", _git_head, _GIT_FIX),
    ("/.git/", "HIGH", "Git repository listing", "CWE-548", _listing("/.git/"), _GIT_FIX),
    ("/.git-credentials", "CRITICAL", "Git credential store", "CWE-522", _git_credentials,
     "Remove the file and change every password or token it holds."),
    ("/.svn/entries", "HIGH", "Subversion metadata", "CWE-527", _svn_entries,
     "Block /.svn and deploy an export rather than a working copy."),
    ("/.svn/wc.db", "HIGH", "Subversion metadata", "CWE-527", _svn_wcdb,
     "Block /.svn and deploy an export rather than a working copy."),
    ("/.hg/hgrc", "HIGH", "Mercurial repository", "CWE-527", _hg_hgrc,
     "Block /.hg in the web server."),
    ("/.DS_Store", "LOW", "Directory listing file", "CWE-538", _ds_store,
     "Delete .DS_Store files from the deployment."),
    ("/", "LOW", "Directory listing", "CWE-548", _listing("/"), _LISTING_FIX),
    ("/backup/", "MEDIUM", "Directory listing", "CWE-548", _listing("/backup/"), _LISTING_FIX),
    ("/uploads/", "LOW", "Directory listing", "CWE-548", _listing("/uploads/"), _LISTING_FIX),
    ("/docker-compose.yml", "MEDIUM", "Docker Compose file", "CWE-538", _compose,
     "Keep deployment files outside the web root."),
    ("/docker-compose.yaml", "MEDIUM", "Docker Compose file", "CWE-538", _compose,
     "Keep deployment files outside the web root."),
    ("/.htpasswd", "CRITICAL", "Password file", "CWE-522", _htpasswd,
     "Move the password file outside the web root and reset the accounts in it."),
    ("/.htaccess", "LOW", "Server rules file", "CWE-538", _htaccess,
     "Deny access to dot-files in the server configuration."),
    ("/config.json", "LOW", "Configuration file", "CWE-538", _json_config,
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
    *[(p, "HIGH", "Database file", "CWE-530", _sqlite_db,
       "Move the database outside the web root.")
      for p in ("/db.sqlite3", "/database/database.sqlite")],
    *[(p, "HIGH", "Backup archive", "CWE-530", _archive,
       "Remove backup archives from the web root.")
      for p in ("/backup.zip", "/backup.tar.gz", "/site.zip")],
    ("/actuator", "MEDIUM", "Spring Boot actuator", "CWE-200", _actuator_index,
     "Expose only health and info over HTTP (management.endpoints.web.exposure.include) and put the "
     "rest behind a login. If heapdump was listed, treat the secrets in that process as disclosed."),
    ("/actuator/env", "HIGH", "Spring Boot actuator", "CWE-200", _actuator_env,
     "Disable or authenticate actuator endpoints."),
    ("/elmah.axd", "MEDIUM", "ELMAH error log", "CWE-200", _elmah,
     "Restrict ELMAH to authenticated administrators."),
    ("/trace.axd", "MEDIUM", "ASP.NET trace", "CWE-200", _trace_axd,
     "Disable tracing in production."),
    ("/console", "HIGH", "Werkzeug debugger console", "CWE-489", _werkzeug_console,
     "Turn debug mode off in production, and do not serve the development server on the network."),
    ("/_profiler/empty/search/results?limit=10", "HIGH", "Symfony profiler", "CWE-489", _symfony_profiler,
     "Run the application in the prod environment, which does not load the profiler."),
    ("/.vscode/sftp.json", "HIGH", "Editor deployment settings", "CWE-522", _sftp_json,
     "Remove editor settings from the deployment and rotate the credentials."),
    *[(p, "CRITICAL", "SSH private key", "CWE-522", _private_key,
       "Remove the key and revoke it wherever it is authorised.")
      for p in ("/id_rsa", "/id_ed25519", "/id_ecdsa", "/.ssh/id_rsa", "/.ssh/id_ed25519")],
]

#: Validators of files whose size and date say how much leaked and how old it
#: is; both are read from the headers, without downloading the file.
_DOWNLOADS = (_sql_dump, _sqlite_db, _archive)


# ── Error pages only a debug mode serves ──────────────────────────────────────
# Read from the answers to the baseline paths, which cannot exist: a framework
# in debug mode answers them with its own detailed page. Each is recognised by
# text that only that page carries, near its top where it can be: the read
# stops at READ_LIMIT.

def _django_debug(t):
    return ("<code>DEBUG = True</code>" in t and "Django" in t) or (
        "<title>Page not found at /" in t and 'content="NONE,NOARCHIVE"' in t)


def _rails_debug(t):
    return ("<title>Action Controller: Exception caught</title>" in t
            or ("Routing Error" in t and "Rails.root:" in t))


def _aspnet_debug(t):
    return "Server Error in '/" in t and "Version Information:" in t and "ASP.NET Version" in t


def _iis_debug(t):
    return re.search(r"<title>IIS [0-9.]+ Detailed Error", t) is not None


#: label, recogniser, CWE, evidence, remediation
_DEBUG_PAGES = (
    ("Django debug page", _django_debug, "CWE-489",
     "Django's debug page: the application runs with DEBUG = True, which shows its URL patterns here "
     "and its settings and source code on an error",
     "Set DEBUG = False in the production settings."),
    ("Rails detailed error page", _rails_debug, "CWE-489",
     "Rails' detailed exception page: the application shows its routes and code to any visitor",
     "Run the application in production mode (config.consider_all_requests_local = false)."),
    ("ASP.NET detailed error page", _aspnet_debug, "CWE-209",
     "ASP.NET's detailed error page (customErrors off): framework versions here, and source code and "
     "stack traces on an error",
     "Set customErrors to On or RemoteOnly in web.config."),
    ("IIS detailed error page", _iis_debug, "CWE-209",
     "IIS's detailed error page: the server's physical paths and module configuration",
     "Set httpErrors errorMode to DetailedLocalOnly or Custom."),
)


# ── One request ───────────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError with the 3xx code


def _insecure_context():
    # The servers checked are internal appliances with self-signed certificates,
    # and often old ones whose suites Python's default client list refuses.
    from scanner import lan_http
    return lan_http.audit_tls_context()


#: The longest one request may take, from connecting to the last byte read, in
#: seconds. The socket timeout bounds each step and READ_DEADLINE_S the body,
#: but a server that sends its headers one byte at a time passed both and held
#: a worker -- and STOP waited for it.
REQUEST_DEADLINE_S = 10.0
#: How often requests in flight are looked at, in seconds.
WATCH_INTERVAL_S = 0.1


def _stopped(stop_event):
    return stop_event is not None and stop_event.is_set()


def _shut(sock):
    """Shut a socket down under the thread blocked reading it, which then wakes.

    `socket.socket.shutdown` rather than a TLS socket's own, which would also
    drop its TLS state under the reader.
    """
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class _Watch:
    """One request's deadline, and the sockets to shut when it passes or STOP is pressed."""

    def __init__(self, deadline_s, stop_event=None):
        self._deadline = time.monotonic() + deadline_s
        self._stop = stop_event
        self._lock = threading.Lock()
        self._socks = []
        self._done = False
        self.cut = False

    def due(self):
        return time.monotonic() >= self._deadline or _stopped(self._stop)

    def attach(self, sock):
        with self._lock:
            if self._done:
                return
            self._socks.append(sock)
            if self.cut:
                _shut(sock)

    def fire(self):
        with self._lock:
            if self._done or self.cut:
                return
            self.cut = True
            for sock in self._socks:
                _shut(sock)

    def finish(self):
        """Nothing is shut after this: the request is over and its socket closing."""
        with self._lock:
            self._done = True
            self._socks.clear()


class _Watchdog:
    """One thread for every request in flight, running only while there are any."""

    def __init__(self):
        self._lock = threading.Lock()
        self._watches = set()
        self._running = False

    def add(self, watch):
        with self._lock:
            self._watches.add(watch)
            if not self._running:
                self._running = True
                threading.Thread(target=self._run, name="web-exposure-watchdog", daemon=True).start()

    def discard(self, watch):
        with self._lock:
            self._watches.discard(watch)

    def _run(self):
        while True:
            time.sleep(WATCH_INTERVAL_S)
            with self._lock:
                if not self._watches:
                    self._running = False
                    return
                due = [w for w in self._watches if w.due()]
            for watch in due:
                watch.fire()


_WATCHDOG = _Watchdog()


class _WatchedConnection:
    """Hands every socket the connection opens to a `_Watch`."""

    def __init__(self, *args, watch, **kwargs):
        super().__init__(*args, **kwargs)
        self._watch = watch
        self._create_connection = self._watched_connection

    def _watched_connection(self, address, *args):
        sock = socket.create_connection(address, *args)
        self._watch.attach(sock)
        return sock


class _WatchedHTTPConnection(_WatchedConnection, http.client.HTTPConnection):
    pass


class _WatchedHTTPSConnection(_WatchedConnection, http.client.HTTPSConnection):
    def connect(self):
        # TCP first; then the handshake, started only once the TLS socket is
        # watched, so a server that stalls in the middle of it is cut too.
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host,
                                              do_handshake_on_connect=False)
        self._watch.attach(self.sock)
        self.sock.do_handshake()


class _WatchedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, watch):
        super().__init__()
        self._watch = watch

    def http_open(self, req):
        return self.do_open(functools.partial(_WatchedHTTPConnection, watch=self._watch), req)


class _WatchedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context, watch):
        super().__init__(context=context)
        self._watch = watch

    def https_open(self, req):
        return self.do_open(functools.partial(_WatchedHTTPSConnection, watch=self._watch), req,
                            context=self._context)


def _open(url: str, timeout: float, context, headers=None, watch=None):
    """One GET with redirects disabled, never through the system proxy (which
    answers every path itself, so a run read as complete). With a `watch`, the
    connection hands it its socket, so the request can be cut at its deadline
    or by STOP. Patched by tests."""
    from scanner import lan_http
    if watch is None:
        handlers = [urllib.request.HTTPSHandler(context=context)]
    else:
        handlers = [_WatchedHTTPHandler(watch), _WatchedHTTPSHandler(context, watch)]
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    return lan_http.opener(_NoRedirect, *handlers).open(request, timeout=timeout)


#: The longest one body may take to read, in seconds. The socket timeout only
#: bounds each receive, so a server sending one byte every two seconds held a
#: worker for READ_LIMIT receives -- over four hours for 8 KiB.
READ_DEADLINE_S = 6.0


def _read_some(response, limit=READ_LIMIT, deadline_s=READ_DEADLINE_S):
    """(up to `limit` bytes of `response`, whether the body ended there).

    `read1` returns what one receive delivered, so the deadline is checked
    between receives; the last one can still take a socket timeout. A body cut
    short by the deadline, or by its socket being shut, is returned as far as
    it got.
    """
    read_some = getattr(response, "read1", None)
    if read_some is None:
        data = response.read(limit) or b""
        return data, len(data) < limit
    deadline = time.monotonic() + deadline_s
    data = b""
    try:
        while len(data) < limit:
            if time.monotonic() >= deadline:
                return data, False
            chunk = read_some(limit - len(data))
            if not chunk:
                return data, True
            data += chunk
    except (OSError, http.client.HTTPException, ValueError):
        return data, False
    return data, False


def _read_body(response, limit=READ_LIMIT, deadline_s=READ_DEADLINE_S):
    """Up to `limit` bytes of `response`, stopping at `deadline_s` overall."""
    return _read_some(response, limit, deadline_s)[0]


_CONTENT_RANGE = re.compile(r"^\s*bytes\s+\d+-\d+/(\d+)\s*$", re.I)


def _declared_size(headers, status):
    """The whole file's size as the server states it: Content-Range on a 206,
    Content-Length on a 200. None when it does not say."""
    rng = _CONTENT_RANGE.match(headers.get("Content-Range") or "")
    if rng:
        return int(rng.group(1))
    if status == 200:
        length = (headers.get("Content-Length") or "").strip()
        if length.isdigit():
            return int(length)
    return None


def _status_of(response):
    status = getattr(response, "status", None)
    return status if isinstance(status, int) else response.getcode()


#: What came back for one request: the status, up to READ_LIMIT bytes of body,
#: the headers, and whether the body was cut short of the whole file.
_Answer = collections.namedtuple("_Answer", "status body headers truncated")

#: Asked of every request, so a server that honours it sends no more than is read.
_RANGE = {"Range": f"bytes=0-{READ_LIMIT - 1}"}


def _fetch(url, context, stop_event=None, error_body=False):
    """One GET and its `_Answer`. Raises when there was no answer, including
    when the request ran past REQUEST_DEADLINE_S or STOP cut it.

    A 206 is the Range answer and is read like a 200. An error's body is read
    only when `error_body` is set: the baselines, whose 404 page can be a debug
    page and whose 400 can say the port speaks TLS.
    """
    watch = _Watch(REQUEST_DEADLINE_S, stop_event)
    _WATCHDOG.add(watch)
    try:
        try:
            response = _open(url, TIMEOUT_S, context, headers=_RANGE, watch=watch)
        except urllib.error.HTTPError as e:
            response = e
        except Exception:
            if watch.cut and not _stopped(stop_event):
                raise TimeoutError(f"no answer within {REQUEST_DEADLINE_S:g} s") from None
            raise
        try:
            status = _status_of(response)
            headers = getattr(response, "headers", None) or {}
            if isinstance(response, urllib.error.HTTPError) and not error_body:
                body, ended = b"", True
            else:
                body, ended = _read_some(response)
        finally:
            watch.finish()
            close = getattr(response, "close", None)
            if close:
                close()
    finally:
        watch.finish()
        _WATCHDOG.discard(watch)
    size = _declared_size(headers, status)
    truncated = size > len(body) if size is not None else not ended
    return _Answer(status, body, headers, truncated)


def _download_facts(answer):
    """The size and date of a downloadable file, from its headers."""
    facts = []
    size = _declared_size(answer.headers, answer.status)
    if size is not None:
        facts.append(f"{size:,} bytes")
    modified = answer.headers.get("Last-Modified")
    if modified:
        try:
            facts.append(f"last modified {email.utils.parsedate_to_datetime(modified).date().isoformat()}")
        except (TypeError, ValueError, IndexError):
            pass
    return facts


def _finding(base, port, path, title, grade, code, evidence, remediation, cwe,
             detail=None, description=None):
    url = base + path
    return {
        "vuln": f"Exposed {title}: {path}",
        # The frontend rule set scores by code; the grade is the file's.
        "code": code or f"web_exposure_{grade.lower()}",
        "severity": grade,
        "port": int(port),
        "path": path,
        # Discriminates two exposed files on one host and port.
        "detail": detail or path,
        "url": url,
        "title": title,
        "description": description or f"{url} is readable without logging in, from this network. {evidence}.",
        "evidence": evidence,
        "remediation": remediation,
        "cve": cwe,
    }


#: A password field. The form is what a browser fills in and submits, so a page
#: that carries one over plain HTTP sends whatever is typed into it in cleartext.
_PASSWORD_FIELD = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.I)


def _cleartext_checks(base, ip, port, context, https_available, stop_event=None):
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
        root = _fetch(f"{base}/", context, stop_event)
    except Exception:
        return findings  # unanswered: the path checks below record it

    status, location = root.status, root.headers.get("Location")
    page_path, page_body = "/", root.body if status in (200, 206) else b""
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
                page = _fetch(base + target, context, stop_event)
                if page.status in (200, 206):
                    page_path, page_body = target, page.body
            except Exception:
                pass

    if page_body and _PASSWORD_FIELD.search(_decode(page_body)):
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

    if https_available and not redirects_to_https and (status in (200, 206) or 300 <= status < 400):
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
    text = _decode(body[:READ_LIMIT])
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


# ── The scheme, as the server answers it ──────────────────────────────────────

#: What a TLS port answers a plain-HTTP request with, in lower case: nginx,
#: Apache and Go's net/http.
_TLS_PORT_SAYS = (
    "the plain http request was sent to https port",
    "speaking plain http to an ssl-enabled server port",
    "client sent an http request to an https server",
)
#: What OpenSSL says when the server answers a handshake with something else.
_NOT_TLS = re.compile(r"WRONG_VERSION_NUMBER|RECORD_LAYER|PACKET_LENGTH_TOO_LONG|UNKNOWN_PROTOCOL|HTTP_REQUEST")


def _wrong_scheme(scheme, first):
    """Why the first baseline shows the port speaks the other scheme, or None.

    `first` is that request's `_Answer`, or the exception it raised.
    """
    if isinstance(first, _Answer):
        if scheme == "http" and first.status == 400:
            said = _decode(first.body).lower()
            if any(s in said for s in _TLS_PORT_SAYS):
                return "it answered that a plain-HTTP request was sent to its HTTPS port"
        return None
    reason = first.reason if isinstance(first, urllib.error.URLError) else first
    if scheme == "http" and isinstance(reason, (http.client.BadStatusLine, ConnectionResetError,
                                                ConnectionAbortedError)):
        return f"it closed a plain-HTTP request without an HTTP answer ({type(reason).__name__})"
    if scheme == "https" and isinstance(reason, ssl.SSLError) and _NOT_TLS.search(str(reason)):
        return "it answered the TLS handshake in plain text"
    return None


def _says_nothing(status):
    """An answer that, given to every path, says nothing about any of them."""
    return 300 <= status < 400 or status in (400, 421) or 500 <= status < 600


def _uniform(answers):
    """(status, Location) when every answer had one status and it says nothing."""
    statuses = {status for status, _ in answers}
    if len(statuses) != 1:
        return None
    status = statuses.pop()
    if not _says_nothing(status):
        return None
    return status, next((loc for _, loc in answers if loc), None)


def _https_port_on(location, ip):
    """The port of an https:// Location on the same address, or None."""
    if not location:
        return None
    parts = urllib.parse.urlsplit(location.strip())
    try:
        if parts.scheme.lower() != "https" or (parts.hostname or "") != str(ip).lower():
            return None
        return parts.port or 443
    except ValueError:
        return None


def _uniform_caveat(status, location):
    return (f"Every request, including those for paths that cannot exist, was answered {status}"
            f"{f' to {location}' if location else ''}, so this check could not tell whether any of the "
            "files is there.")


# ── The run ───────────────────────────────────────────────────────────────────

def _baselines(base, context, stop_event):
    """What the server says about paths that cannot exist.

    Asked four ways, because servers route a dot-file, a nested path and a
    `.json` differently from a plain path, and a catch-all for one shape is not
    always a catch-all for the others. Returns the (path, `_Answer`) pairs, and
    the exception the first request raised when it got no answer at all.
    """
    token = uuid.uuid4().hex
    answers = []
    for i, probe in enumerate((f"/lockon-exposure-{token}", f"/.lockon-exposure-{token}",
                               f"/.lockon-exposure-{token}/config", f"/lockon-exposure-{token}.json")):
        if _stopped(stop_event):
            break
        try:
            answers.append((probe, _fetch(base + probe, context, stop_event, error_body=True)))
        except Exception as e:
            if _stopped(stop_event):
                break          # cut by STOP: the run is halted, not unanswered
            if i == 0:
                return answers, e
    return answers, None


def _run(ip, port, scheme, context, baseline, failure, stop_event, on_finding, https_available):
    """Every path against one service, over one scheme."""
    base = f"{scheme}://{ip}:{port}"
    result = {
        "target": ip, "port": int(port), "url": base, "scheme": scheme, "findings": [],
        "paths_attempted": 0, "paths_answered": 0, "paths_no_response": 0,
        "last_error": None, "catch_all": False, "halted": False, "_uniform": None,
    }
    if failure is not None:
        result["last_error"] = f"{type(failure).__name__}: {failure}"
        result["halted"] = _stopped(stop_event)
        result["paths_no_response"] = len(CHECKS)
        result["paths_attempted"] = len(CHECKS)
        result["complete"] = False
        result["caveat"] = (f"The server did not answer a baseline request ({result['last_error']}), "
                            "so none of the paths were tested.")
        return result

    baselines = [_normalise(a.body, path) for path, a in baseline if a.status in (200, 206) and a.body]
    result["catch_all"] = bool(baselines)
    statuses = [(a.status, a.headers.get("Location")) for _, a in baseline]
    lock = threading.Lock()

    def report(finding):
        with lock:
            result["findings"].append(finding)
        if on_finding:
            on_finding(finding)

    for label, recognise, cwe, evidence, remediation in _DEBUG_PAGES:
        for path, answer in baseline:
            if answer.body and recognise(_decode(answer.body)):
                report(_finding(base, port, path, label, "MEDIUM", None, evidence, remediation, cwe,
                                detail=label,
                                description=f"{base}{path}, a path that does not exist, was answered with "
                                            f"this page. {evidence}."))
                break

    if scheme == "http":
        for finding in _cleartext_checks(base, ip, port, context, https_available, stop_event):
            report(finding)

    def run_one(entry):
        path, severity, title, cwe, validator, remediation = entry
        if _stopped(stop_event):
            return
        try:
            answer = _fetch(base + path, context, stop_event)
        except Exception as e:
            if _stopped(stop_event):
                return     # cut by STOP: not asked, rather than unanswered
            with lock:
                result["paths_attempted"] += 1
                result["paths_no_response"] += 1
                result["last_error"] = f"{type(e).__name__}: {e}"
            return
        with lock:
            result["paths_attempted"] += 1
            result["paths_answered"] += 1
            statuses.append((answer.status, answer.headers.get("Location")))
        if answer.status not in (200, 206) or not answer.body:
            return
        if baselines and any(_resembles(_normalise(answer.body, path), b) for b in baselines):
            return
        try:
            verdict = validator(answer.body, _whole_lines(_decode(answer.body), answer.truncated))
        except Exception:
            logger.debug("validator failed for %s", base + path, exc_info=True)
            return
        if not verdict:
            return
        evidence = verdict["evidence"]
        facts = _download_facts(answer) if validator in _DOWNLOADS else []
        if facts:
            evidence += f" ({', '.join(facts)})"
        report(_finding(base, port, path, title, verdict.get("severity", severity), verdict.get("code"),
                        evidence, remediation, cwe))

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        list(pool.map(run_one, CHECKS))

    halted = _stopped(stop_event)
    result["halted"] = halted
    answered, missing = result["paths_answered"], result["paths_no_response"]
    # Any path without an answer was not tested, so a run with one is not
    # complete: a partly answered run used to be, and absence then read as clean.
    result["complete"] = (bool(answered) and not halted and not missing
                          and result["paths_attempted"] == len(CHECKS))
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
    result["_uniform"] = None if halted else _uniform(statuses)
    result["findings"].sort(key=lambda f: _GRADES.index(f["severity"]))
    return result


def check(ip, port, is_https=None, stop_event=None, on_finding=None, https_available=None):
    """Run every check against one web service. Synchronous.

    `is_https` None lets the server decide the scheme: the port's usual one is
    tried first, and the other when the first answer says the port speaks it,
    or when every path is redirected to HTTPS on the same address. The result's
    `scheme` and `url` say what was finally checked and `scheme_note` why, and
    `port` stays the port asked for.

    `https_available` is whether the same host serves HTTPS, as the sweep saw
    its ports. None (unknown) leaves the missing-redirect check out.

    Returns the findings plus the accounting a reader needs to judge an empty
    result: how many paths were asked, how many the server answered, whether it
    serves a catch-all, and whether the run is complete.
    """
    context = _insecure_context()
    scheme = scheme_for(port, is_https)
    baseline, failure = _baselines(f"{scheme}://{ip}:{port}", context, stop_event)
    note = None
    if is_https is None and not _stopped(stop_event):
        first = failure if failure is not None else (baseline[0][1] if baseline else None)
        why = _wrong_scheme(scheme, first) if first is not None else None
        if why:
            other = "https" if scheme == "http" else "http"
            again, again_failure = _baselines(f"{other}://{ip}:{port}", context, stop_event)
            if again_failure is None and again:
                scheme, baseline, failure = other, again, None
                note = f"Port {port} speaks {other.upper()}: {why}."
    result = _run(ip, port, scheme, context, baseline, failure, stop_event, on_finding, https_available)
    result["scheme_note"] = note
    uniform = result.pop("_uniform")
    if uniform is None:
        return result

    status, location = uniform
    target = _https_port_on(location, ip) if is_https is None and note is None else None
    unanswered = None
    if target is not None:
        there = check(ip, target, is_https=True, stop_event=stop_event, on_finding=on_finding,
                      https_available=https_available)
        if there["paths_answered"]:
            there["port"] = int(port)
            there["scheme_note"] = (f"Port {port} answered every request {status} to {location}, "
                                    f"so the paths were checked at {there['url']}.")
            return there
        unanswered = f"Asked at {there['url']}, the server did not answer."
    result["complete"] = False
    result["caveat"] = " ".join(filter(None, [_uniform_caveat(status, location), unanswered, result["caveat"]]))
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
                # `run_port` files a finding under the run it came from: a run
                # that follows a redirect to HTTPS finds it on another port.
                result = check(target_ip, port, is_https, stop,
                               on_finding=lambda f: self.emit("web_exposure_finding",
                                                              {"target": target_ip, "run_port": int(port), **f}),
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
