"""LOCKON EWAC — CVE snapshot management

Design note, because the obvious approach is wrong for this tool.

An always-on scanner can stream a live vulnerability feed. This is a wardriving
rig: it is offline in the field, opened occasionally, and its output is a report
someone acts on months later. Chasing "always fresh" would mean the tool is
silently stale whenever the update failed, which is worse than being stale on
purpose.

So the contract here is:
  - A snapshot always ships with the build. The tool is never empty and works
    fully offline on day one.
  - The snapshot carries the date it was generated, and that date is surfaced in
    the UI and stamped into the exported report. A reader can then judge the
    findings for themselves instead of assuming currency.
  - Updates happen when the operator asks for them, with a network, before going
    out — not on a timer that will fire at the wrong moment.
  - A stale snapshot warns loudly but never blocks: a 6-month-old CVE list still
    finds 6-month-old holes.

What this file does NOT claim: the bundled snapshot is a small curated set keyed
to the services the scanner fingerprints. It is not a complete view of NVD, and
`describe()` says so, so the report cannot imply coverage the tool does not have.
"""
import json
import os
import re
import sys
from datetime import datetime, timezone

# Snapshot older than this is called out as stale in the UI and the report.
STALE_AFTER_DAYS = 30

# The snapshot format `save_snapshot` writes. 3 keeps a range's upper bound as
# NVD states it when NVD states it inclusively (`affected_to`, see
# `entries_from_cve`), which `cve_db` needs before it compares a range with
# versions outside the line the range is keyed to: "up to and including 9.8"
# arrives as `fixed_in: 9.9`, and 9.8p1, the release that fixed regreSSHion,
# sits below 9.9. Data written before (2, or no schema) is matched as it was
# then, each range only in the line it is keyed to; `load_snapshot` reads both.
SNAPSHOT_SCHEMA = 3

# How much of an advisory's NVD description an entry keeps. `cve_db` reads a
# fixed release out of the text, and a description cut here can end in half a
# version ("prior to 6.0." for 6.0.19), which it must not take as a release.
DESCRIPTION_KEPT = 300


def compares_ranges(snap):
    """True when `cve_db` compares the ranges in `snap` across version lines.

    Only data written in the current format: in older data an inclusive upper
    bound cannot be told from an exclusive one, and comparing it would report
    the release that fixed the flaw.
    """
    try:
        return int((snap or {}).get("schema") or 0) >= SNAPSHOT_SCHEMA
    except (TypeError, ValueError):
        return False


def _keeps_lower_bounds(snap):
    """True when any entry in `snap` carries a range's lower bound (`affected_from`).

    Snapshots have kept it since v2.0.3. Before, an entry named only the line its
    range starts in, and matched all of that line.
    """
    for versions in ((snap or {}).get("matrix") or {}).values():
        for entries in (versions or {}).values() if isinstance(versions, dict) else ():
            for entry in entries or ():
                if isinstance(entry, dict) and entry.get("affected_from"):
                    return True
    return False


# Products an update pulls *in addition* to everything the seed already covers.
#
# This list used to be the whole set, under a comment claiming it was "keyed to
# the top-level keys of CVE_MATRIX". It was not: `openssl` and `iis` were missing
# from it, so a refresh could not cover Heartbleed or the IIS WebDAV RCEs even in
# principle. The seed's own keys are now always included — see tracked_products().
_UPDATE_EXTRA_PRODUCTS = [
    "dropbear", "exim", "lighttpd", "mongodb", "postfix", "postgresql",
]


def tracked_products():
    """Every product an update asks NVD about, the seed's own keys included.

    Derived rather than written down, so a product added to the seed cannot be
    left out of updates — which is how `openssl` came to be un-updatable while
    the seed carried two OpenSSL CVEs.

    The import is lazy because `cve_db` imports this module, and the seed is
    optional here: a feed that cannot read it still pulls the extra products
    rather than failing.
    """
    try:
        from scanner.cve_db import CVE_MATRIX
        seed = set(CVE_MATRIX)
    except Exception:
        seed = set()
    return sorted(seed | set(_UPDATE_EXTRA_PRODUCTS))

_snapshot_cache = None


def _data_dir() -> str:
    """Where a downloaded snapshot lives: a per-user, writable directory.

    It deliberately does not sit beside the executable, which is where this used
    to put it. An installed copy lives under %ProgramFiles%, so `save_snapshot`
    could not create the file without elevation — the operator-initiated refresh
    this whole module exists to serve failed on exactly the machines where it
    matters, and the only sign of it was a `cve_update_error` the operator had to
    read. `logging_setup.log_dir()` already resolves a per-user directory for the
    same reason; this mirrors it, so logs and data sit side by side.

    Only the *update* layer is per-user. The seed in `cve_db.CVE_MATRIX` ships
    with the build, so the tool is still never empty and still works offline on
    day one, which is the contract in this module's docstring.

    Windows:  %LOCALAPPDATA%\\LOCKON-EWAC\\data
    Linux:    $XDG_DATA_HOME/LOCKON-EWAC/data
    macOS:    ~/Library/Application Support/LOCKON-EWAC/data
    """
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "LOCKON-EWAC", "data")
    if sys.platform == "darwin":
        return os.path.join(os.path.expanduser("~"), "Library",
                            "Application Support", "LOCKON-EWAC", "data")
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "LOCKON-EWAC", "data")


def snapshot_path() -> str:
    return os.path.join(_data_dir(), "cve_snapshot.json")


def load_snapshot(force: bool = False):
    """Return the on-disk snapshot, or None when only the built-in seed exists.

    Never raises: a corrupt snapshot degrades to the built-in seed rather than
    taking the engine down at import time.
    """
    global _snapshot_cache
    if _snapshot_cache is not None and not force:
        return _snapshot_cache

    path = snapshot_path()
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data.get("matrix"), dict):
            return None
        _snapshot_cache = data
        return data
    except Exception:
        return None


def _age_days(generated_at: str):
    if not generated_at:
        return None
    try:
        ts = datetime.fromisoformat(str(generated_at).replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - ts).days)


def describe(seed_entry_count: int = 0, seed_generated_at: str = None) -> dict:
    """Provenance of the CVE data currently in use.

    This is what gets stamped into the PDF, so it states the limits of the data
    as plainly as its contents.
    """
    snap = load_snapshot()
    if snap:
        generated_at = snap.get("generated_at")
        source = snap.get("source", "NVD")
        entries = int(snap.get("entry_count") or 0)
        products = len(snap.get("matrix") or {})
        origin = "snapshot"
    else:
        generated_at = seed_generated_at
        source = "Built-in seed list (hand-curated)"
        entries = seed_entry_count
        products = len(tracked_products())
        origin = "builtin"

    age = _age_days(generated_at)

    # What the pull could not establish, carried through to the report. A product
    # the update failed to retrieve must not read as a product with nothing
    # against it — that is the one way this data can mislead while looking fresh.
    empty = list((snap or {}).get("empty_products") or [])
    truncated = list((snap or {}).get("truncated_cpes") or [])
    unmapped = list((snap or {}).get("unmapped_products") or [])
    truncation = [t for t in ((snap or {}).get("truncation") or []) if isinstance(t, dict)]

    note = (f"Limited to the {len(tracked_products())} products this scanner fingerprints. "
            "Absence of a CVE here is not evidence that a host is unaffected.")
    if snap:
        # How the downloaded ranges are read, since that decides what can be missed,
        # and, in data from before v2.0.3, what can be reported that should not be.
        # Said of the data actually loaded: it was said of every snapshot, while one
        # downloaded before this version has none of its ranges compared.
        if compares_ranges(snap):
            note += (" A version range NVD gives with both bounds is matched by comparing "
                     "versions; one with no lower bound is not matched, and one with no "
                     "upper bound only within the version line it starts in. A release that "
                     "adds a letter or a portable number to an upper bound NVD includes, "
                     "such as 9.8p1 against a range up to and including 9.8, is not matched "
                     "against it, nor is an OpenSSH release reported with no portable number, "
                     "such as 9.8, which may be 9.8p1 with the number left out. Nor is a range "
                     "matched in another version line at or past the release the advisory's "
                     "own description names as fixed in that line, as \"before versions "
                     "1.15.6, 1.14.1\" names 1.14.1 for the 1.14 line.")
        else:
            if _keeps_lower_bounds(snap):
                note += (" This data was downloaded before ranges kept an inclusive upper "
                         "bound as NVD states it, so a range is matched only in the version "
                         "line it starts in.")
            else:
                note += (" This data was downloaded before ranges kept their lower bound, so "
                         "a range is matched only in the version line it starts in, and in all "
                         "of that line, releases before the range starts included.")
            note += (" UPDATE NOW (Settings, Local Data, CVE intelligence) downloads data whose "
                     "ranges are compared across version lines.")
        note += (" A version too coarse to place against a bound, such as 2.4, is not matched "
                 "against it.")
    if empty or unmapped:
        names = sorted({display_name(p) for p in set(empty) | set(unmapped)})
        note += (" This snapshot carries no entries for " + ", ".join(names)
                 + "; those services were not covered by the update and findings "
                   "for them rest on the built-in seed alone.")
    described = set()
    for t in truncation:
        cpe = t.get("cpe")
        described.add(cpe)
        name = display_name(_product_of_cpe(cpe) or cpe)
        since = f" (records published before {t['oldest_loaded']} were not)" if t.get("oldest_loaded") else ""
        note += (f" {name}: the newest {int(t.get('loaded') or 0):,} of "
                 f"{int(t.get('total') or 0):,} NVD records were loaded{since}.")
    # A snapshot written before `truncation` existed kept the oldest records and
    # dropped the newest, and says only which CPE it cut. Say what that means,
    # because an update fixes it.
    legacy = sorted(display_name(_product_of_cpe(c) or c) for c in set(truncated) - described)
    if legacy:
        note += (" " + ", ".join(legacy) + ": this snapshot kept the oldest records and is "
                 "missing the newest. Update to load the newest instead.")

    return {
        "origin": origin,
        "source": source,
        "generated_at": generated_at,
        "age_days": age,
        "stale": (age is None or age > STALE_AFTER_DAYS),
        "entry_count": entries,
        "product_count": products,
        "tracked_products": tracked_products(),
        "stale_after_days": STALE_AFTER_DAYS,
        "empty_products": empty,
        "truncated_cpes": truncated,
        "truncation": truncation,
        "unmapped_products": unmapped,
        # Whether the downloaded ranges are compared across version lines, as
        # `cve_db` decides it: False is data an earlier version downloaded, which
        # misses releases outside the line a range starts in until UPDATE NOW
        # replaces it, and Settings says so. None with no download (the seed).
        "compares_ranges": compares_ranges(snap) if snap else None,
        "coverage_note": note,
    }


def save_snapshot(matrix: dict, source: str, empty_products=None,
                  truncated_cpes=None, unmapped_products=None, truncation=None) -> dict:
    """Persist a freshly fetched matrix and return its new description.

    The three optional lists are what the pull could *not* establish, and they
    are stored rather than logged because they belong in the report: a product
    that came back empty is indistinguishable, in the matrix alone, from one with
    nothing known against it, and that is the difference between "we looked and
    found nothing" and "we never managed to look".
    """
    global _snapshot_cache
    os.makedirs(_data_dir(), exist_ok=True)
    entry_count = sum(len(v) for versions in matrix.values() for v in versions.values())
    payload = {
        "schema": SNAPSHOT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "entry_count": entry_count,
        "product_count": len(matrix),
        "empty_products": sorted(empty_products or []),
        "truncated_cpes": sorted(truncated_cpes or []),
        # Per CPE: how many records NVD had, how many were loaded (the newest),
        # and the publication date the loaded ones reach back to.
        "truncation": list(truncation or []),
        "unmapped_products": sorted(unmapped_products or []),
        "matrix": matrix,
    }
    tmp = snapshot_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=1)
    os.replace(tmp, snapshot_path())  # atomic, so a failed write cannot corrupt the live file
    _snapshot_cache = payload
    return describe()


# ── Pulling a snapshot from NVD ───────────────────────────────────────────────
#
# The first version of this asked NVD for `keywordSearch=<product>` — a free-text
# search over every CVE — and then filed the version literals out of each result's
# CPE configurations under that product name. It did not check that the CPE it was
# reading described the product being asked about, and it ignored version ranges
# entirely. The data it produced was not merely incomplete, it was wrong:
#
#     apache 2.4.6  -> CVE-2004-0700  "mod_ssl before 2.8.19"
#     apache 2.4.29 -> CVE-2004-0492  "mod_proxy in Apache 1.3.25 to 1.3.31"
#     apache 2.2.22 -> seven CVEs, every one keyed to a 1.3.x or 2.0.x release
#
# The `apache` table came back with 440 version keys including `9.0.2`, `9.2` and
# `9.1.0_r85` — Apache httpd has no 9.x — and `CVE-2004-0490`, a cPanel flaw,
# filed under `apache`. Apache 2.4.6 is the stock RHEL/CentOS 7 build, so this
# was not an edge case: it put a false HIGH at LIKELY confidence, captioned
# "matched from the service banner", into an ordinary report. By this project's
# own standard one false assertion like that discards every other number in the
# document, so the refresh was worse than no refresh at all.
#
# So the query is now by CPE, and every match is filtered to the vendor:product
# actually being asked about.

#: CPE 2.3 `vendor:product` names for each product this scanner fingerprints.
#:
#: Written out rather than guessed from the product key, because the two rarely
#: agree — OpenSSH is `openbsd:openssh`, vsftpd is `beasts:vsftpd` — and a guess
#: that misses returns an empty result, which is the failure mode that looks like
#: success. `fetch_from_nvd` reports any product that came back with nothing so a
#: wrong name here cannot pass as "no known vulnerabilities".
_CPE_PRODUCTS = {
    "apache": ["apache:http_server"],
    "nginx": ["nginx:nginx", "f5:nginx"],
    "openssh": ["openbsd:openssh"],
    "openssl": ["openssl:openssl"],
    "vsftpd": ["beasts:vsftpd"],
    "proftpd": ["proftpd:proftpd"],
    "samba": ["samba:samba"],
    "mysql": ["oracle:mysql"],
    "postgresql": ["postgresql:postgresql"],
    "redis": ["redis:redis", "redislabs:redis"],
    "mongodb": ["mongodb:mongodb"],
    "elasticsearch": ["elastic:elasticsearch", "elasticsearch:elasticsearch"],
    "tomcat": ["apache:tomcat"],
    "jenkins": ["jenkins:jenkins"],
    "phpmyadmin": ["phpmyadmin:phpmyadmin"],
    "microsoft-iis": ["microsoft:internet_information_services",
                      "microsoft:internet_information_server"],
    "iis": ["microsoft:internet_information_services",
            "microsoft:internet_information_server"],
    "dropbear": ["dropbear_ssh_project:dropbear_ssh", "matt_johnston:dropbear"],
    "lighttpd": ["lighttpd:lighttpd"],
    "exim": ["exim:exim"],
    "postfix": ["postfix:postfix"],
}

#: Pages of 200 results to take per CPE before giving up on the rest. A cap is
#: needed because NVD rate-limits anonymous callers to roughly five requests per
#: thirty seconds, so an uncapped pull over twenty products is an hour-long
#: operation. Whatever it leaves behind is named in the snapshot rather than
#: quietly dropped — see `truncated` in `fetch_from_nvd`.
_MAX_PAGES_PER_CPE = 5

_RESULTS_PER_PAGE = 200

_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#: Bounds on one NVD request. `urlopen`'s timeout limits each wait on the socket,
#: not the request: a server that sends a byte every 59 seconds never trips it,
#: and `read()` takes whatever size it is sent. A page of 200 CVEs is a few
#: megabytes, so neither bound comes near a real answer.
_REQUEST_DEADLINE_S = 180
_REQUEST_WAIT_S = 60
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_READ_CHUNK = 64 * 1024


def _read_capped(resp, deadline, max_bytes, clock):
    """The body of `resp`, refused past `max_bytes`, once `deadline` has passed,
    or when the connection ends before the answer does.

    A body that stops short of its Content-Length ends like a whole one, an
    empty read, and was handed to the JSON parser, so the operator read
    "Unterminated string starting at: line 1 column 227" for a dropped
    connection; a chunked one that stops short raised "IncompleteRead(0 bytes
    read)". Both now say the answer was cut off, and after how much.
    """
    import http.client

    declared = str(resp.headers.get("Content-Length") or "").strip()
    if declared.isdigit() and int(declared) > max_bytes:
        raise RuntimeError(f"the answer would be {int(declared):,} bytes, over the "
                           f"{max_bytes:,}-byte limit")
    # A chunked answer's own framing says where it ends; a Content-Length
    # beside it is to be ignored (RFC 9112, 6.3).
    chunked = "chunked" in str(resp.headers.get("Transfer-Encoding") or "").lower()
    expected = int(declared) if declared.isdigit() and not chunked else None
    body = bytearray()
    while True:
        if clock() > deadline:
            raise TimeoutError("the answer was still arriving at the deadline")
        try:
            chunk = resp.read1(_READ_CHUNK)
        except http.client.IncompleteRead:
            raise ConnectionError(f"the answer was cut off after {len(body):,} bytes") from None
        if not chunk:
            if expected is not None and len(body) < expected:
                raise ConnectionError(f"the answer was cut off after {len(body):,} of "
                                      f"{expected:,} bytes")
            return bytes(body)
        body += chunk
        if len(body) > max_bytes:
            raise RuntimeError(f"the answer passed the {max_bytes:,}-byte limit")


def _get_json(url, headers, deadline_s=_REQUEST_DEADLINE_S, wait_s=_REQUEST_WAIT_S,
              max_bytes=_MAX_RESPONSE_BYTES):
    """GET `url` and parse its JSON, within a total deadline and a size cap.

    The request runs on a worker thread, so the deadline holds in whichever
    stage it stalls: connecting, the TLS handshake, the headers or the body. A
    worker still waiting when the deadline passes is left to end by itself: its
    next read returns within `wait_s`, and it reads nothing more once it sees
    the time. Certificates are checked as `urlopen` always checks them.
    """
    import threading
    import time
    import urllib.request

    deadline = time.monotonic() + deadline_s
    outcome = {}

    def work():
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=wait_s) as resp:
                outcome["body"] = _read_capped(resp, deadline, max_bytes, time.monotonic)
        except BaseException as e:  # noqa: BLE001 -- raised again below, in the caller
            outcome["error"] = e

    worker = threading.Thread(target=work, name="nvd-request", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive():
        raise TimeoutError(f"no complete answer within {deadline_s} seconds")
    if "error" in outcome:
        raise outcome["error"]
    return json.loads(outcome["body"].decode("utf-8"))

#: How the report and Settings name a product, where its key is not already the
#: name people use. Anything absent is shown as its key.
_DISPLAY_NAMES = {
    "apache": "Apache httpd", "nginx": "nginx", "openssh": "OpenSSH", "openssl": "OpenSSL",
    "samba": "Samba", "mysql": "MySQL", "postgresql": "PostgreSQL", "redis": "Redis",
    "mongodb": "MongoDB", "elasticsearch": "Elasticsearch", "tomcat": "Apache Tomcat",
    "jenkins": "Jenkins", "phpmyadmin": "phpMyAdmin", "microsoft-iis": "Microsoft IIS",
    "iis": "Microsoft IIS", "dropbear": "Dropbear", "proftpd": "ProFTPD",
}


def display_name(product: str) -> str:
    return _DISPLAY_NAMES.get(product, product)


def _product_of_cpe(cpe: str):
    for product, cpes in _CPE_PRODUCTS.items():
        if cpe in cpes:
            return product
    return None


def _fetch_cpe_items(get, cpe, before_request=lambda: None):
    """Every NVD record for one CPE, or the newest of them when there are too many.

    Returns `(items, cut)`. `cut` is None when everything was loaded, otherwise a
    dict saying how much was left out and from when.

    NVD returns a CPE's records oldest first. This used to read pages from the
    start and stop at the cap, so what the cap dropped was the *newest* records:
    the MySQL snapshot held 876 CVEs and none published after 2021, which left a
    current 8.0 server with no findings from the four years that concern it. Now
    the first page is read to learn the total, and when the total is over the cap
    the pages are taken from the end instead, so what is dropped is the oldest --
    the part least likely to describe a server still in service. That costs one
    extra request, and only for a CPE that is over the cap.
    """
    import urllib.parse

    def page_at(start):
        before_request()
        params = urllib.parse.urlencode({
            "virtualMatchString": f"cpe:2.3:a:{cpe}",
            "resultsPerPage": _RESULTS_PER_PAGE,
            "startIndex": start,
            "noRejected": "",
        })
        return get(f"{_NVD_BASE}?{params}")

    first = page_at(0)
    total = int(first.get("totalResults") or 0)
    cap = _MAX_PAGES_PER_CPE * _RESULTS_PER_PAGE

    if total <= cap:
        items = list(first.get("vulnerabilities") or [])
        start = _RESULTS_PER_PAGE
    else:
        items = []
        start = total - cap
    while start < total:
        items.extend(page_at(start).get("vulnerabilities") or [])
        start += _RESULTS_PER_PAGE

    if total <= cap:
        return items, None
    published = sorted(
        str((it.get("cve") or {}).get("published") or "")[:10]
        for it in items if (it.get("cve") or {}).get("published")
    )
    return items, {
        "cpe": cpe,
        "total": total,
        "loaded": len(items),
        "oldest_loaded": published[0] if published else None,
    }


#: A CPE update field that names a release of its own: a release letter or a
#: release candidate, as NVD files ProFTPD's 1.3.5e and 1.3.5rc3 (`1.3.5:e`,
#: `1.3.5:rc3`).
_RELEASE_UPDATE = re.compile(r"[a-z]|rc\d+")


def _letter_release_products():
    """`cve_db._LETTER_RELEASE_PRODUCTS`, lazily, for the reason `tracked_products` gives."""
    try:
        from scanner.cve_db import _LETTER_RELEASE_PRODUCTS
        return _LETTER_RELEASE_PRODUCTS
    except Exception:
        return frozenset()


def _cpe_parts(criteria):
    """`(vendor, product, version)` from a CPE 2.3 string, or None if it is not one.

    For a product that numbers its patch releases with letters, an update field
    that is a release letter or a release candidate is part of the version. It
    was dropped, so `proftpd:1.3.5:rc3` became the exact key `1.3.5`, and an
    advisory for that release candidate alone was reported against a host on
    1.3.5, or on 1.3.5e while the banner parse dropped the letter too. Other
    products keep the field out: OpenSSH files its portable number there
    (`8.5:p1`), and its keys are the release (`8.5`), which "8.5p1" matches as
    before.
    """
    parts = (criteria or "").split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    vendor, product, version = parts[3], parts[4], parts[5]
    update = parts[6].lower() if len(parts) > 6 else ""
    if (version not in ("*", "-", "") and _RELEASE_UPDATE.fullmatch(update)
            and _product_of_cpe(f"{vendor}:{product}".lower()) in _letter_release_products()):
        version = f"{version}{update}"
    return vendor, product, version


def _next_version_after(version):
    """The smallest version above `version`, for turning `<= X` into `< Y`.

    NVD states an upper bound either exclusively (`versionEndExcluding`) or
    inclusively (`versionEndIncluding`), while an entry's `fixed_in` is always
    exclusive — `_is_fixed` treats "at or past" as safe. Bumping the last numeric
    component converts the one into the other exactly, for the dotted-numeric
    versions these products use. Returns None when there is no numeric component
    to bump, in which case the caller keeps no upper bound rather than inventing
    one.

    A release letter or portable number on the last component is bumped instead
    of the digits before it: the release after OpenSSL 1.0.2u is 1.0.2v, not
    1.0.3, and after OpenSSH 8.9p1 it is 8.9p2. Bumping the digits put the bound
    past 1.0.2v..1.0.2zz, so releases after the last affected one were reported.
    The order is the one `cve_db._version_tuple` uses, where "z" is followed by
    "za" as OpenSSL numbers it.
    """
    bits = (version or "").split(".")
    last = re.fullmatch(r"(\d+)(?:p(\d+)|([A-Za-z]+))", bits[-1])
    if last and last.group(2):
        bits[-1] = f"{last.group(1)}p{int(last.group(2)) + 1}"
        return ".".join(bits)
    if last and last.group(3):
        letters = last.group(3)
        if letters[-1] in "zZ":
            letters += "a"
        else:
            letters = letters[:-1] + chr(ord(letters[-1]) + 1)
        bits[-1] = last.group(1) + letters
        return ".".join(bits)
    for i in range(len(bits) - 1, -1, -1):
        digits = ""
        for ch in bits[i]:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            bits[i] = str(int(digits) + 1)
            return ".".join(bits[: i + 1])
    return None


def _line_key(version):
    """The matrix key naming the line `version` sits in: `2.4.52` -> `2.4`.

    A key stands for a line (`_version_match` matches `2.4` against `2.4.6`), so
    two components is the natural width: it is what `fixed_in` was designed to
    narrow, and it is how the hand-curated seed entries are keyed.
    """
    bits = [b for b in (version or "").split(".") if b]
    if not bits:
        return None
    return ".".join(bits[:2])


def _keys_for_match(version, match):
    """The `(key, fixed_in)` pairs one `cpeMatch` justifies.

    Three shapes, and the third is the one the old code got wrong by ignoring it:

      * a concrete version in the CPE (`...:http_server:2.4.49:...`) names that one
        release. It is returned with `exact=True`, because a key in this matrix is
        otherwise matched as a *line* by `cve_db._version_match` — so without the
        flag `2.0` claimed every 2.0.x host, including the patched 2.0.65;
      * a bare `*` with no bounds names the whole product, which cannot be pinned
        to a build. Skipped, because a finding nobody can check against a version
        is a finding that cannot be defended;
      * a range becomes the line of its lower bound plus a `fixed_in` from its
        upper bound, which is exactly what this matrix already expresses.

    A range spanning more than one line (`1.3.0` to `2.4.52`) is keyed to the
    line of its lower bound. `cve_db.lookup_cves` also compares a version against
    both bounds, so a version in a later line is matched as well (see
    `cve_db._range_index`). That needs both bounds: a range with no upper bound
    is matched only within the line it is keyed to, which errs toward missing.
    The bounds themselves are not returned here; `entries_from_cve` stores the
    lower one, and an upper one NVD states inclusively, on the entry (see
    `_affected_from` and `_affected_to`).
    """
    if version not in ("*", "-", ""):
        # Marked exact, because the matrix keys *lines*.
        #
        # This returned `(version, None)`, and a key in that matrix is matched as a
        # prefix by `cve_db._version_match` while `_is_fixed` treats an absent
        # `fixed_in` as "never fixed". So `...:http_server:2.0:*:*:*` became an
        # unbounded claim over the whole 2.0 line, and a host on 2.0.65 -- the final,
        # fully patched release of it -- was asserted vulnerable at NVD's severity.
        #
        # NVD carries many two- and one-component concrete versions, so this is the
        # ordinary case rather than a corner of the data.
        return [(version, None, True)]

    start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
    end_excluding = match.get("versionEndExcluding")
    end_including = match.get("versionEndIncluding")

    fixed_in = end_excluding
    if not fixed_in and end_including:
        fixed_in = _next_version_after(end_including)

    # A range with no lower bound — "everything before 1.21.0" — spans an unknown
    # number of lines, and this matrix keys lines. Anchoring on the upper bound
    # instead produced an entry that excluded its own line: nginx came back keyed
    # to `1.21` with `fixed_in: 1.21.0`, so every 1.21.x host was "already fixed"
    # and the key existed only to shadow others. Skipped, which errs toward
    # missing — the direction `coverage_note` already declares.
    if not start:
        return []

    key = _line_key(start)
    if not key:
        return []
    # Not exact: a range-derived key genuinely names a line, which is what the
    # matrix's prefix matching is for.
    return [(key, fixed_in, False)]


def _affected_from(match):
    """`(version, inclusive)` for a range's lower bound, or None.

    The key only names the bound's *line*, so without this a range starting
    inside the line covered the whole of it: CVE-2019-0211 (Apache 2.4.17 to
    2.4.38) was keyed `2.4` and asserted for 2.4.10. `cve_db.lookup_cves` skips
    an entry for a version below it.
    """
    if match.get("versionStartIncluding"):
        return match["versionStartIncluding"], True
    if match.get("versionStartExcluding"):
        return match["versionStartExcluding"], False
    return None


def _affected_to(match):
    """The last affected release, when NVD states a range's upper bound inclusively.

    `fixed_in` is exclusive, so `_keys_for_match` turns `versionEndIncluding 9.8`
    into `fixed_in: 9.9` -- and 9.8p1, the portable release that fixed
    regreSSHion, sits below 9.9. Whether NVD's "9.8" takes in 9.8p1, or an
    OpenSSL "1.0.2" its lettered releases, the bound does not say;
    `cve_db.lookup_cves` reads this to leave such a release unmatched. An entry
    without it -- an exclusive bound, or data written before it was kept -- is
    read through `fixed_in` alone, as before.
    """
    if match.get("versionEndExcluding"):
        return None
    return match.get("versionEndIncluding") or None


def _severity_of(cve):
    """The CVSS base severity NVD reports, preferring the newest metric present."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData") or {}
            sev = data.get("baseSeverity") or entries[0].get("baseSeverity")
            if sev:
                return str(sev).upper()
    return "UNKNOWN"


def entries_from_cve(item, cpe_products):
    """`(version_key, entry)` pairs this CVE justifies for one product.

    `cpe_products` is the set of `vendor:product` names the caller asked about,
    and every match is tested against it. That single check is what stops a
    cPanel or mod_ssl advisory being filed under `apache` because the words
    matched: NVD returns a CVE when *any* of its configurations matches, and the
    other configurations in it describe entirely different software.

    Pure, so it can be tested against recorded NVD payloads without a network.
    """
    cve = item.get("cve") or item
    cve_id = cve.get("id")
    if not cve_id:
        return []

    descriptions = cve.get("descriptions") or []
    text = next((d.get("value") for d in descriptions if d.get("lang") == "en"), "")
    severity = _severity_of(cve)

    out = []
    seen = set()
    for config in cve.get("configurations") or []:
        platform = _platform_of(config)
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parsed = _cpe_parts(match.get("criteria"))
                if not parsed:
                    continue
                vendor, product, version = parsed
                if f"{vendor}:{product}".lower() not in cpe_products:
                    continue
                for key, fixed_in, exact in _keys_for_match(version, match):
                    lower = None if exact else _affected_from(match)
                    # Only beside the `fixed_in` it was turned into.
                    upper = _affected_to(match) if fixed_in and not exact else None
                    # `exact` is part of the identity: the same key can arrive once
                    # as a concrete version and once as the lower bound of a range,
                    # and those are different claims about the same line. So is an
                    # inclusive bound: `<= 9.8` and `< 9.9` share a `fixed_in`.
                    if (key, fixed_in, exact, lower, upper) in seen:
                        continue
                    seen.add((key, fixed_in, exact, lower, upper))
                    entry = {
                        "cve": cve_id,
                        "severity": severity,
                        "description": (text[:DESCRIPTION_KEPT] if text
                                        else "No description supplied by NVD."),
                    }
                    if fixed_in:
                        entry["fixed_in"] = fixed_in
                    if lower:
                        entry["affected_from"] = lower[0]
                        if not lower[1]:
                            # Absent means inclusive, so a snapshot written
                            # with only `affected_from` reads the common case.
                            entry["affected_from_excluded"] = True
                    if upper:
                        # Read by `cve_db.lookup_cves`; see `_affected_to`.
                        entry["affected_to"] = upper
                    if exact:
                        # Read by `cve_db.lookup_cves`, which otherwise treats every
                        # key as a line and would extend this one over all of it.
                        entry["exact_version"] = True
                    if platform:
                        # Read by `cve_db.lookup_cves`, which matches it only when
                        # the banner shows that platform.
                        entry["platform"] = platform
                    out.append((key, entry))
    return out


def _platform_of(config):
    """Return "windows" when a configuration applies only with the product
    running on Windows, else None.

    NVD states that as an AND configuration: the vulnerable application CPE,
    plus a non-vulnerable `cpe:2.3:o:microsoft:windows` it runs on. Read from
    the structure rather than the description, so a Windows-only Tomcat or
    Apache flaw is not asserted against a Linux host from its version alone.
    """
    if str(config.get("operator") or "").upper() != "AND":
        return None
    platforms = []
    for node in config.get("nodes") or []:
        for match in node.get("cpeMatch") or []:
            criteria = str(match.get("criteria") or "")
            if not match.get("vulnerable") and criteria.startswith("cpe:2.3:o:"):
                platforms.append(criteria)
    if platforms and all(p.startswith("cpe:2.3:o:microsoft:windows") for p in platforms):
        return "windows"
    return None


def _claim(entry):
    """What an entry asserts about its key: the CVE, its bounds, and whether
    it names that one release or the whole line. Two entries differing in any of
    these are different claims, even for the same CVE."""
    return (entry.get("cve"), entry.get("fixed_in"), bool(entry.get("exact_version")),
            entry.get("affected_from"), bool(entry.get("affected_from_excluded")),
            entry.get("affected_to"))


def fetch_from_nvd(emit=None, api_key: str = None, products=None) -> dict:
    """Pull a fresh snapshot from NVD for the tracked products.

    Operator-initiated only — see the module docstring. Returns the new
    description on success and raises on failure, so the caller can report the
    reason rather than silently leaving the old data in place.

    Queries by CPE (`virtualMatchString`), not by keyword, and keeps only the
    matches whose vendor and product are the ones being asked about. See the
    comment above `_CPE_PRODUCTS` for what the keyword version did instead.

    NVD rate-limits anonymous callers to roughly five requests per thirty
    seconds, so this is deliberately slow and sequential rather than parallel.
    Each request is bounded in time and size (`_get_json`).
    """
    import time

    products = products or tracked_products()
    headers = {"User-Agent": "LOCKON-EWAC/0.1"}
    if api_key:
        headers["apiKey"] = api_key
    pause = 1 if api_key else 6

    matrix = {}
    per_product = {}
    truncated = []
    truncation = []
    unmapped = []
    total = len(products)
    requests_made = 0

    def _pace():
        # NVD's rate limit: a pause before every request but the first.
        nonlocal requests_made
        if requests_made:
            time.sleep(pause)
        requests_made += 1

    def _get(url):
        return _get_json(url, headers)

    for idx, product in enumerate(products, 1):
        if emit:
            emit("cve_update_progress", {
                "product": product, "current": idx, "total": total,
                "progress": int(idx / total * 100),
            })

        cpes = _CPE_PRODUCTS.get(product)
        if not cpes:
            # No CPE name for a tracked product: say so rather than returning an
            # empty table that reads as "nothing known about it".
            unmapped.append(product)
            continue
        wanted = {c.lower() for c in cpes}

        for cpe in cpes:
            try:
                items, cut = _fetch_cpe_items(_get, cpe, before_request=_pace)
            except Exception as e:
                raise RuntimeError(f"NVD request failed for '{cpe}': {e}")
            if cut:
                truncated.append(cpe)
                truncation.append(cut)

            for item in items:
                for key, entry in entries_from_cve(item, wanted):
                    bucket = matrix.setdefault(product, {}).setdefault(key, [])
                    # The same claim once, but not the same CVE once. NVD often
                    # describes one flaw on one line both as a concrete version
                    # (`2.4`, exact) and as a range (`2.4.0` to `2.4.54`), and
                    # both land on key `2.4`. Deduplicated on the id alone, the
                    # first kept and the range was dropped: a host on 2.4.50
                    # lost the advisory because "exactly 2.4" came first.
                    if not any(_claim(e) == _claim(entry) for e in bucket):
                        bucket.append(entry)
                        per_product[product] = per_product.get(product, 0) + 1

    if not matrix:
        raise RuntimeError(
            "NVD returned no version-pinned entries; keeping the existing snapshot.")

    empty = sorted(p for p in products if not per_product.get(p))
    return save_snapshot(
        matrix,
        source="NVD CVE API 2.0 (CPE-matched)",
        empty_products=empty,
        truncated_cpes=sorted(set(truncated)),
        unmapped_products=sorted(set(unmapped)),
        truncation=truncation,
    )
