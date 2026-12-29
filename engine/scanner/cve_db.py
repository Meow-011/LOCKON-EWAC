"""
LOCKON EWAC - Offline CVE Intelligence Database
Provides a fast, local dictionary of high-impact vulnerabilities matched by banner versions.

CVE_MATRIX below is the built-in *seed*: a hand-curated list, last reviewed on
SEED_GENERATED_AT. If a downloaded snapshot exists it takes precedence — see
`cve_feed.py` for why updates are operator-initiated rather than automatic, and
for the provenance that gets stamped into the exported report.

Nothing here should be read as complete coverage of NVD. `cve_feed.describe()`
carries that caveat so a report built on this data cannot overstate it.
"""
import copy
import functools
import re

# The newest entry in the seed list is from 2023, so this is the honest date for
# it. The UI and the report show the resulting age rather than hiding it.
SEED_GENERATED_AT = "2023-12-31T00:00:00+00:00"

CVE_MATRIX = {
    "apache": {
        "2.4.49": [
            {"cve": "CVE-2021-41773", "severity": "CRITICAL", "description": "Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49."}
        ],
        "2.4.50": [
            {"cve": "CVE-2021-42013", "severity": "CRITICAL", "description": "Path traversal and remote code execution in Apache HTTP Server 2.4.50."}
        ],
        "2.4.51": [
            {"cve": "CVE-2022-22720", "severity": "HIGH", "description": "HTTP request smuggling vulnerability in Apache HTTP Server."}
        ],
    },
    "nginx": {
        "1.18.0": [
            {"cve": "CVE-2021-23017", "severity": "HIGH", "description": "1-Byte Memory Overwrite in DNS resolver (if configured) leading to DoS or RCE."}
        ],
        "1.20.0": [
            {"cve": "CVE-2021-23017", "severity": "HIGH", "description": "DNS resolver memory overwrite vulnerability."}
        ],
    },
    "openssh": {
        "7.7": [
            {"cve": "CVE-2018-15473", "severity": "MEDIUM", "description": "OpenSSH username enumeration vulnerability."}
        ],
        "8.2": [
            {"cve": "CVE-2020-15778", "severity": "MEDIUM", "description": "SCP command injection vulnerability (requires valid credentials)."}
        ],
        # CVE-2023-38408 (ssh-agent PKCS#11) was keyed to 9.1 here. It is a flaw
        # in the *client's* ssh-agent, exploited by a server the user forwards
        # their agent to; the sshd banner of the host being audited says nothing
        # about it, so it was a HIGH finding against the wrong machine.
    },
    "vsftpd": {
        # Inferred, not asserted: the version cannot show whether this build
        # came from the tampered archive, and every other 2.3.4 is clean.
        "2.3.4": [
            {"cve": "CVE-2011-2523", "severity": "CRITICAL", "inferred": True,
             "description": "vsftpd 2.3.4 backdoor command execution.",
             "basis": "The backdoor was never in vsftpd's own code. It was in a copy of the 2.3.4 source archive that had been tampered with on the download site, for a few days in 2011, and vsftpd 2.3.4 built from the real source does not have it. The version matched; whether this build came from the tampered archive cannot be read from the banner."}
        ]
    },
    "proftpd": {
        # Fixed in 1.3.5a. ProFTPD numbers its patch releases with letters (see
        # `_LETTER_RELEASE_PRODUCTS`), so this key covers 1.3.5a to 1.3.5e as
        # well, and the bound leaves them out.
        "1.3.5": [
            {"cve": "CVE-2015-3306", "severity": "HIGH", "fixed_in": "1.3.5a", "description": "ProFTPD 1.3.5 mod_copy Remote Command Execution."}
        ]
    },
    "openssl": {
        # OpenSSL patch releases are letters, and each key covers its lettered
        # releases (see `_LETTER_RELEASE_PRODUCTS`): Heartbleed is 1.0.1
        # through 1.0.1f.
        "1.0.1": [
            {"cve": "CVE-2014-0160", "severity": "CRITICAL", "fixed_in": "1.0.1g", "description": "Heartbleed Bug - TLS heartbeat read overrun."}
        ],
        "1.0.2": [
            {"cve": "CVE-2016-2107", "severity": "HIGH", "fixed_in": "1.0.2h", "description": "AES-NI CBC MAC check padding oracle vulnerability."}
        ],
    },
    # Keyed as the Server header names it ("Microsoft-IIS/6.0"). Only 6.0 has
    # WebDAV CVE-2017-7269. CVE-2021-31166 is an HTTP.sys flaw in Windows 10 /
    # Server 2004 and 20H2 only; "Microsoft-IIS/10.0" is every IIS since 2015
    # and cannot tell those builds apart, so it is not matched from the banner.
    "microsoft-iis": {
        "6.0": [
            {"cve": "CVE-2017-7269", "severity": "CRITICAL", "description": "IIS 6.0 WebDAV ScStoragePathFromUrl buffer overflow allowing remote code execution."}
        ],
    },
    "samba": {
        # The 3.x series reached end of life without a vendor patch for this, so
        # the whole line stays vulnerable and carries no `fixed_in`.
        "3.5": [
            {"cve": "CVE-2017-7494", "severity": "CRITICAL", "description": "SambaCry - Remote code execution via writable share (similar to EternalBlue)."}
        ],
        # `fixed_in` bounds the line. Without it, Samba 4.6.16 — which carries the
        # patch — was reported CRITICAL for SambaCry purely because it is in the
        # 4.6 line, and that assertion reached the report's headline figure.
        "4.6": [
            {"cve": "CVE-2017-7494", "severity": "CRITICAL", "fixed_in": "4.6.4", "description": "SambaCry - Arbitrary shared library upload and execution."}
        ],
    },
    "tomcat": {
        "8.5.19": [
            {"cve": "CVE-2017-12617", "severity": "CRITICAL", "description": "Apache Tomcat Remote Code Execution via PUT method (JSP upload)."}
        ],
        # Windows only: matched only when the banner shows a Windows build.
        "9.0.0": [
            {"cve": "CVE-2019-0232", "severity": "CRITICAL", "platform": "windows", "description": "Apache Tomcat CGI Servlet Remote Code Execution (Windows only)."}
        ],
    },
    "elasticsearch": {
        # Affected 1.4.x before 1.4.3 (and 1.3.x before 1.3.8).
        "1.4": [
            {"cve": "CVE-2015-1427", "severity": "CRITICAL", "fixed_in": "1.4.3", "description": "Elasticsearch Groovy scripting engine sandbox bypass (RCE)."}
        ],
    },
    "jenkins": {
        "2.0": [
            {"cve": "CVE-2017-1000353", "severity": "CRITICAL", "description": "Jenkins deserialization vulnerability allowing unauthenticated remote code execution."}
        ],
        "2.150": [
            {"cve": "CVE-2019-1003000", "severity": "CRITICAL", "description": "Jenkins Script Security sandbox bypass allowing arbitrary code execution."}
        ],
    },
    "phpmyadmin": {
        "4.8": [
            {"cve": "CVE-2018-12613", "severity": "HIGH", "description": "phpMyAdmin Local File Inclusion vulnerability allowing remote code execution."}
        ],
    },
    "mysql": {
        # Affected 5.5.x before 5.5.24 (and 5.1.x before 5.1.63). Without the
        # bound, every 5.5 release after the patch — 5.5.62 among them — was
        # reported HIGH for an authentication bypass it does not have.
        "5.5": [
            {"cve": "CVE-2012-2122", "severity": "HIGH", "fixed_in": "5.5.24", "description": "MySQL authentication bypass — ~1/256 chance of login with wrong password."}
        ],
    },
    "redis": {
        # A Debian/Ubuntu packaging flaw, not an upstream one, and Redis INFO
        # names no distribution. So it is inferred (SUSPECTED), never asserted.
        "5.0": [
            {"cve": "CVE-2022-0543", "severity": "CRITICAL", "inferred": True,
             "description": "Redis Lua sandbox escape allowing arbitrary command execution. Applies only to Redis as packaged by Debian and Ubuntu, whose builds load the system Lua library; upstream Redis is not affected.",
             "basis": "Redis does not report who packaged it, so whether this is a Debian or Ubuntu build cannot be read. The flaw exists only in those distributions' packages: the version matched, the packaging could not be established."}
        ],
    },
}


def _seed_entry_count():
    return sum(len(v) for versions in CVE_MATRIX.values() for v in versions.values())


#: The merged matrix, memoised against the snapshot it was built from. See
#: `active_matrix()` for why identity rather than a value key, and why the
#: snapshot reference is held rather than just its id.
_ACTIVE_CACHE = {"snapshot": None, "matrix": None}


def _merge_matrix(seed, snapshot):
    """Snapshot entries added on top of the seed; a CVE the seed holds at a key stays the seed's.

    The seed is a floor, not a default. It is hand-curated and keyed to the
    version strings this scanner actually reads off a banner, so where both sides
    carry the same CVE id the seed's entry is the one kept. A severity revision
    published after the seed was written is therefore not picked up for an id the
    seed already holds — the accepted cost of never silently losing a curated
    match, and the reason this does not rank severities (there is no severity
    ordering in the engine, and inventing one here would be a second rule set).
    """
    merged = copy.deepcopy(seed)

    # Which entries are the seed's own. They are exempt from `_apply_known_fixes`,
    # because the seed is a floor: the *absence* of a `fixed_in` on a curated entry
    # is as deliberate as its presence, and letting downloaded data add one can
    # delete a curated finding. It did, immediately and in the worst possible
    # place — NVD carries Heartbleed as a range over line `1.0` fixed in `1.0.1g`,
    # that bound was stamped onto the seed's `openssl 1.0.1` entry, and
    # `CVE-2014-0160` stopped being reported at all.
    seed_entries = {
        (product, version, entry.get("cve"))
        for product, versions in merged.items()
        for version, entries in versions.items()
        for entry in entries
    }

    for product, versions in (snapshot or {}).items():
        target = merged.setdefault(product, {})
        for version, entries in (versions or {}).items():
            existing = target.setdefault(version, [])
            # A CVE the seed holds at this key is the seed's. Among the
            # snapshot's own entries, one CVE can be two claims -- exactly this
            # release, and the line up to a fix -- and both are kept; this
            # deduplicated on the id alone and dropped whichever came second.
            curated = {e.get("cve") for e in existing}
            seen = set()
            for entry in entries or []:
                claim = (entry.get("cve"), entry.get("fixed_in"), bool(entry.get("exact_version")),
                         entry.get("affected_from"), bool(entry.get("affected_from_excluded")))
                if entry.get("cve") in curated or claim in seen:
                    continue
                existing.append(entry)
                seen.add(claim)

    _apply_known_fixes(merged, exempt=seed_entries)
    return merged


def _apply_known_fixes(matrix, exempt=frozenset()):
    """Give every entry for a CVE the earliest `fixed_in` known for it.

    A flaw is fixed in one release, not several, but the two sources disagree
    about shape. NVD describes OpenSSH CVE-2003-0190 both as a range fixed before
    3.6.1 *and* as an exact affected version 3.6.1, and the seed carries its own
    hand-reviewed `fixed_in` for the CVEs it covers. Left alone, the unbounded
    entry wins for a host on the fixing release and the tool reports a flaw that
    release contains the fix for.

    So a `fixed_in` is treated as a property of the CVE *within one version line*
    rather than of one entry, and the **earliest** one wins. Earliest excludes
    more, which is the safe direction: a missed finding is declared in
    `coverage_note`, while a host accused of a bug it was patched against
    discredits the document. It also makes the seed's curated bound govern the
    snapshot's rawer data for the CVEs the seed knows.

    Scoped to the line, not the product, because a flaw often spans lines with a
    different fix in each: a CVE fixed in 1.0.5 that also affects exactly 2.0.3
    would, under a product-wide rule, have 1.0.5 applied to the 2.0.3 entry and
    the genuine 2.0.3 finding would disappear.

    Two components is still too wide for OpenSSL, whose 1.0.1 and 1.0.2 (and
    1.1.0 and 1.1.1) are separate series sharing the key "1.0" (or "1.1").
    CVE-2016-2105 is fixed in 1.0.1t and in 1.0.2h; the earliest, 1.0.1t, was
    stamped onto the 1.0.2 entry, so 1.0.2g read as fixed and the finding went.
    A fix below the first release an entry affects cannot be that entry's fix,
    so only fixes at or past the entry's own start are considered for it. This
    is applied when the snapshot is merged, so it also repairs a snapshot that
    was downloaded before it.
    """
    def line_of(version):
        bits = [b for b in (version or "").split(".") if b]
        return ".".join(bits[:2])

    for product, versions in matrix.items():
        known_fixes = {}
        for key, entries in versions.items():
            line = line_of(key)
            for entry in entries:
                fixed = entry.get("fixed_in")
                if fixed:
                    known_fixes.setdefault((line, entry.get("cve")), []).append(fixed)
        if not known_fixes:
            continue
        for key, entries in versions.items():
            line = line_of(key)
            for entry in entries:
                if (product, key, entry.get("cve")) in exempt:
                    continue      # a curated seed entry governs itself
                # The entry's own start: a range's lower bound, else the key,
                # which for an exact entry is the one release it names.
                floor = entry.get("affected_from") or key
                usable = [f for f in known_fixes.get((line, entry.get("cve")), ())
                          if _is_fixed(f, floor)]
                if usable:
                    entry["fixed_in"] = min(usable, key=_version_tuple)


class _Merged(dict):
    """The seed with a snapshot merged over it, and whether the snapshot's ranges
    are compared across version lines (`cve_feed.compares_ranges`). Carried on
    the matrix itself, so `_range_index` can never pair one snapshot's matrix
    with another's answer."""
    __slots__ = ("compares_ranges",)


def active_matrix():
    """The CVE data in force: the seed, with any downloaded snapshot merged over it.

    A snapshot is merged, never substituted. It used to replace the seed
    outright, and that quietly made the tool detect *less*. Measured against a
    real NVD pull: the refresh returned none of 14 of the seed's 23 entries —
    Heartbleed, the Apache 2.4.49 and 2.4.50 traversals, both IIS WebDAV RCEs,
    the Redis Lua sandbox escape, the phpMyAdmin LFI — and switched them off
    while reporting `age_days: 0` and `stale: false`. An update that narrows
    coverage while making the report look *more* current is the worst thing this
    module can do to a document someone acts on, so the invariant is that a
    refresh may only ever add. `test_cve_matching` locks it.
    """
    try:
        from cve_feed import compares_ranges, load_snapshot
        snap = load_snapshot()
        if snap and snap.get("matrix"):
            # Merging deepcopies the seed and walks the whole snapshot, measured
            # at 0.195 s against a 41,596-entry pull. `lookup_cves` calls this
            # once per service on every host, so without a cache a LAN sweep paid
            # that per lookup and the matrix-derived tests took eleven minutes.
            #
            # Keyed on the snapshot object's identity, and the reference is held,
            # so the id cannot be reused by a later object after a collection —
            # a stale hit here would serve the wrong CVE data, which is worse
            # than being slow. `load_snapshot` returns its own cached dict, so
            # this recomputes exactly when the snapshot is actually reloaded.
            if _ACTIVE_CACHE["snapshot"] is not snap:
                merged = _Merged(_merge_matrix(CVE_MATRIX, snap["matrix"]))
                merged.compares_ranges = compares_ranges(snap)
                _ACTIVE_CACHE["matrix"] = merged
                _ACTIVE_CACHE["snapshot"] = snap
            return _ACTIVE_CACHE["matrix"]
    except Exception:
        # A missing or broken feed module must never stop a scan — fall back.
        pass
    return CVE_MATRIX


def describe_source():
    """Provenance of the CVE data, for the UI and the report's method appendix."""
    try:
        from cve_feed import describe
        info = describe(seed_entry_count=_seed_entry_count(),
                        seed_generated_at=SEED_GENERATED_AT)
        # The counts have to describe what is actually in force. `describe()` can
        # only see the snapshot, and a snapshot is merged over the seed rather
        # than replacing it, so its own figures understate the data the findings
        # were produced from. `source` says the merge happened because this
        # string is printed verbatim in the method appendix.
        matrix = active_matrix()
        info["entry_count"] = sum(
            len(v) for versions in matrix.values() for v in versions.values())
        info["product_count"] = len(matrix)
        if info.get("origin") == "snapshot":
            info["origin"] = "snapshot+seed"
            info["source"] = f"{info.get('source')} merged over the built-in seed"
        return info
    except Exception:
        return {
            "origin": "builtin",
            "source": "Built-in seed list (hand-curated)",
            "generated_at": SEED_GENERATED_AT,
            "age_days": None,
            "stale": True,
            "entry_count": _seed_entry_count(),
            "coverage_note": "Curated subset; absence of a CVE is not evidence a host is unaffected.",
        }


def _version_tuple(value):
    """
    Dotted version as a tuple of ints, for ordering.

    Two kinds of suffix, and they mean opposite things:

    * a *packaging* suffix is noise and is dropped ("4.6.16-Debian" -> 4, 6, 16),
      because banners routinely carry one and it says nothing about the upstream
      release;
    * a bare *letter* suffix directly on the digits is part of the release
      ordering and is kept ("1.0.1g" -> 1, 0, 1, 7). OpenSSL numbers its patch
      releases this way, and dropping the letter made `1.0.1g` compare equal to
      `1.0.1` — so a host on 1.0.1f, which is vulnerable to Heartbleed, was read
      as being at the fixing release and CVE-2014-0160 went unreported. That is
      the single most recognisable finding this tool can make.

    Each component yields its number, and a lettered component yields an extra
    ordinal after it; an unlettered one yields an implicit 0 there, so `1.0.1`
    sorts below `1.0.1a` as it should. A component with no leading digits counts
    as 0 rather than raising.
    """
    parts = []
    for chunk in str(value).split("."):
        digits = ""
        rest = ""
        for i, ch in enumerate(chunk):
            if not ch.isdigit():
                rest = chunk[i:]
                break
            digits += ch
        parts.append(int(digits) if digits else 0)
        portable = _PORTABLE_SUFFIX.fullmatch(rest) if rest else None
        if portable:
            # OpenSSH's portable release number: 9.3p2 follows 9.3p1, and a
            # fix shipped in 9.3p2 must not be credited to 9.3p1.
            parts.append(int(portable.group(1)))
        # A tail of letters is a release letter, and so is one followed by a
        # packaging tag ("1.0.1e-fips"): dropping the letter there would put a
        # vulnerable 1.0.1e level with 1.0.1. A tail that starts with a
        # separator ("-Debian", "+deb11u1", "~rc1") is packaging, and dropped.
        elif rest and _RELEASE_LETTERS.match(rest):
            # a=1 .. z=26, so an absent letter (0) sorts first.
            ordinal = 0
            for ch in _RELEASE_LETTERS.match(rest).group(1).lower():
                ordinal = ordinal * 27 + (ord(ch) - ord('a') + 1)
            parts.append(ordinal)
        else:
            parts.append(0)
    return tuple(parts)


def _is_fixed(ver, fixed_in):
    """
    True when `ver` is at or past the release that fixed the issue.

    A matrix key names a *line* — "4.6" stands for 4.6.x — which is too coarse on
    its own for any CVE that was patched within that line. Samba is the worked
    example: CVE-2017-7494 is keyed to "4.6" and was fixed in 4.6.4, so without
    an upper bound every host on 4.6.4 through 4.6.16 was asserted vulnerable to
    a bug it had already been patched against, at CRITICAL, in the report's
    headline figure.

    Entries carry `fixed_in` only where the fixing release is well established.
    Where it is absent the line match stands, and the caller can see from
    `version_match` that it was a line match rather than an exact one.
    """
    if not fixed_in:
        return False
    a = _version_tuple(ver)
    b = _version_tuple(fixed_in)
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return a >= b


#: OpenSSH's portable-release suffix: the "p1" in "8.9p1".
_PORTABLE_SUFFIX = re.compile(r"p(\d+)")

#: A release letter, optionally followed by a packaging tag: "g", "e-fips".
_RELEASE_LETTERS = re.compile(r"([A-Za-z]+)(?:[-+~_].*)?$")

#: Products that number patch releases with letters after the version
#: (OpenSSL "1.0.1f", ProFTPD "1.3.5e"), so a key names its lettered releases
#: too. Only these: elsewhere a letter can mark a pre-release ("2.0b"), which is
#: not in the line. `cve_feed` reads this as well, to keep a letter NVD files in
#: a CPE's update field.
_LETTER_RELEASE_PRODUCTS = frozenset({"openssl", "proftpd"})


def _below_affected_range(ver, entry):
    """True when `ver` is below the first release the entry affects.

    `affected_from` is the lower bound of an NVD range (`cve_feed`), inclusive
    unless `affected_from_excluded`. Entries without it -- the seed, and
    snapshots written before it existed -- have no lower bound, as before.
    """
    start = entry.get("affected_from")
    if not start:
        return False
    a = _version_tuple(ver)
    b = _version_tuple(start)
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return a <= b if entry.get("affected_from_excluded") else a < b


#: A version's release and the suffix on its last component, read from its
#: start: "9.8p1" -> ("9.8", "p1"), "1.0.2k-fips" -> ("1.0.2", "k"). Whatever
#: follows, such as a packaging tail, is neither, and cannot hide the suffix.
_RELEASE_AND_SUFFIX = re.compile(r"(\d+(?:\.\d+)*)([a-z][a-z0-9]*)?", re.I)


def _suffixed_on_inclusive_bound(ver, entry, product=None):
    """True when `ver` adds a suffix to an inclusive upper bound that has none.

    NVD states some upper bounds inclusively, and `fixed_in` is exclusive:
    regreSSHion's "8.6 up to and including 9.8" arrives as `fixed_in: 9.9`
    with `affected_to: 9.8` (`cve_feed._affected_to`), and 9.8p1 -- the release
    that fixed it -- sits below 9.9. Whether "9.8" takes in 9.8p1, or an OpenSSL
    "1.0.2" its lettered releases, the bound does not say, so such a version is
    not placed against it, and the matcher errs toward missing. A version below
    the bound's release (9.7p1) is placed as before, and so is the bound's own
    release without a suffix (9.8), except for OpenSSH. An entry without
    `affected_to` -- an exclusive bound, or data written before it was kept --
    is unaffected.

    An OpenSSH release with no portable number is OpenBSD's own release or a
    vendor's build of a portable one with the number left out (`vendor_build`),
    so "9.8" can be 9.8p1, and the bound places it no better. regreSSHion's
    bound put OpenBSD's 9.8, the release that fixed it, inside the range.
    """
    bound = entry.get("affected_to")
    if not bound:
        return False
    v = _RELEASE_AND_SUFFIX.match(ver or "")
    b = _RELEASE_AND_SUFFIX.match(str(bound))
    if not v or not b or b.group(2):
        return False
    if not v.group(2) and product != "openssh":
        return False
    release, bound_release = _version_tuple(v.group(1)), _version_tuple(b.group(1))
    width = max(len(release), len(bound_release))
    return _padded(release, width) == _padded(bound_release, width)


#: Products that name full releases with two components: OpenSSH 3.6 is a
#: release of its own (3.6.1 followed it), Dropbear is year.number, IIS is
#: major.minor. For them a two-part version is exact, not a line.
_COMPLETE_AT_TWO = frozenset({"openssh", "dropbear", "microsoft-iis", "iis", "jenkins"})


def _too_coarse_for(ver, bound, product=None):
    """True when `ver` is too coarse to say which side of `bound` it falls on.

    A banner often names only a line: "Apache/2.4", "Samba 4.6", "MySQL 5.5".
    Against a bound inside that line -- fixed in 2.4.52, affected from 4.6.0 --
    such a version could be either side, and the comparison used to pad it with
    zeros, which reads "2.4" as 2.4.0 and so always as the oldest release of the
    line. Every advisory ever fixed within the line was then asserted, at the
    CVE's own severity: "Apache/2.4" drew every 2.4 CVE as if the version were
    known. The matcher errs toward missing, so a version that cannot be placed
    is not a match.

    Coarse means fewer dotted components than the bound *and* equal to the
    bound cut to the same width. "2.3" against 2.4.52 is not coarse: it is below
    the bound whatever its patch level.
    """
    if not bound:
        return False
    ver_parts = str(_base_release(ver)).split(".")
    if product in _COMPLETE_AT_TWO and len(ver_parts) >= 2:
        return False
    bound_parts = str(bound).split(".")
    if len(ver_parts) >= len(bound_parts):
        return False
    return _version_tuple(".".join(ver_parts)) == _version_tuple(".".join(bound_parts[:len(ver_parts)]))


def _base_release(ver):
    """`ver` without an OpenSSH portable suffix: "8.9p1" -> "8.9". Else unchanged.

    Every OpenSSH a LAN audit meets is the portable build and announces itself as
    "OpenSSH_8.9p1", while advisories and ranges are keyed to the release, "8.9".
    The match below compared the two as strings, so "8.9p1" matched no key and
    no OpenSSH advisory could ever be reported from a real banner.
    """
    head, sep, tail = ver.rpartition(".")
    m = re.fullmatch(r"(\d+)p\d+", tail) if sep else None
    return f"{head}.{m.group(1)}" if m else ver


def _version_match(ver, known_ver, letter_releases=False):
    """
    How `ver` matches a matrix key, or None if it does not.

    A key like "5.0" stands for the 5.0.x line, so it matches "5.0.1" but must
    not match "5.09" — and must never match "6.5.0", which is what the removed
    substring test did. A portable release ("8.9p1") matches as its base
    release ("8.9"); a key that itself carries the suffix still matches exactly.

    With `letter_releases`, "1.0.1f" is in the "1.0.1" line. Without it the
    key matched only a bare "1.0.1", which no real OpenSSL banner reports, so
    Heartbleed was never found on the releases it affects.
    """
    for candidate in dict.fromkeys((ver, _base_release(ver))):
        if candidate == known_ver:
            return "exact"
    for candidate in dict.fromkeys((ver, _base_release(ver))):
        if candidate.startswith(known_ver + "."):
            return "version_prefix"
    if (letter_releases and known_ver[-1:].isdigit() and ver.startswith(known_ver)
            and re.fullmatch(r"[a-z]{1,2}(?:[-+~_][^.]*)?", ver[len(known_ver):], re.I)):
        return "version_prefix"
    return None


# ── Ranges that span lines ───────────────────────────────────────────────────
#
# A snapshot keys a range to the line of its lower bound (`cve_feed`), and a key
# is matched as a line, so a range was only ever matched inside that line. Each
# OpenSSH release is a line of its own, so regreSSHion -- which NVD gives as
# 8.5p1, and as 8.6 up to and including 9.8 -- was keyed at 8.5 and 8.6, and
# every host from 8.7 to 9.7p1, nearly every host it affects, got nothing. A
# range that states both bounds is now also matched by comparing versions: a
# version inside it is reported whichever line it is in, provided it can be
# compared at all.
#
# Only a range with both bounds. One with no upper bound ("from 2.0 on") is
# still matched only in its own line, as before: read literally it would claim
# every later release, and the matcher errs toward missing.
#
# And only in data that keeps an upper bound NVD states inclusively as such
# (`affected_to`, snapshot format 3, `cve_feed.compares_ranges`). NVD gives
# regreSSHion as "8.6 up to and including 9.8"; `fixed_in` is exclusive, so
# that arrives as 9.9, and 9.8p1 -- the release that fixed it -- would be
# reported. A release that adds a suffix to such a bound is not placed against
# it (`_suffixed_on_inclusive_bound`). Data downloaded before keeps each range
# in its own line until UPDATE NOW replaces it, and the coverage note says so.
#
# A range matched in another line also carries whatever NVD's range leaves out.
# NVD gives CVE-2018-16845 for nginx as 1.1.3 up to 1.15.6, while its own
# description says "before versions 1.15.6, 1.14.1": the 1.14 branch was fixed
# in 1.14.1, and 1.14.1 and 1.14.2 were reported. So a range is not matched in
# another line when the entry's description names a release in the version's
# own line, at or below it, as fixed (`_fixed_in_line_by_description`).

#: A version that can be placed against a range's bounds: dotted numbers, an
#: OpenSSH portable number, a release letter for the products that use them,
#: and any packaging tail. A release candidate ("1.3.5rc3") or a pre-release
#: letter ("2.4.49b") is not: `_version_tuple` cannot say where it falls
#: against the release it comes before.
_COMPARABLE_VERSION = re.compile(
    r"\d+(?:\.\d+)*(?:p\d+|(?P<letters>[a-z]{1,2}))?(?:[-+~_].*)?", re.I)


def _comparable(ver, product):
    m = _COMPARABLE_VERSION.fullmatch(ver or "")
    return bool(m) and (not m.group("letters") or product in _LETTER_RELEASE_PRODUCTS)


def _padded(parts, width):
    return parts + (0,) * (width - len(parts))


#: A release a description names as fixed, in a list after "before", "prior to"
#: or "fixed in": "before versions 1.15.6, 1.14.1", "prior to 2.4.52". Not a
#: line ("4.17.x before 4.17.12" gives 4.17.12 only), not another vendor's
#: package ("Percona Server before 5.5.51-38.2" in a MySQL advisory, "before
#: 0.9.8g-9 on Debian"), and not a release that begins the next clause, which is
#: affected rather than fixed: "before 0.9.8zh, 1.0.1 before 1.0.1t" gives
#: 0.9.8zh and 1.0.1t, never 1.0.1. Nor what follows "from before", which is
#: affected too: Tomcat's "from 8.5.0 through 8.5.100, from before 7.0.0".
_NAMED_RELEASE = (r"\d+(?:\.\d+)+(?:p\d+|[a-z]{1,2})?(?!\w)(?!\.[\w*])(?!-\w)"
                  r"(?!\s+(?:before|prior|through|to|up|and later|or later|onwards?)\b)")
_NAMED_FIXES = re.compile(
    rf"(?<!\bfrom\s)\b(?:before|prior to|fixed in)\s+(?:versions?\s+)?"
    rf"({_NAMED_RELEASE}(?:(?:\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+){_NAMED_RELEASE})*)", re.I)
_RELEASE_TOKEN = re.compile(r"\d+(?:\.\d+)+(?:p\d+|[a-z]{1,2})?", re.I)


@functools.lru_cache(maxsize=4096)
def _named_fixes(description):
    """The releases `description` names as fixed (see `_NAMED_RELEASE`).

    Two more are left out, both found in NVD's text: a release of two numbers
    and no suffix, which is as often a line ("before 2.0.59, and 2.2, when
    RewriteEngine is enabled" names 2.2 as affected), and a release the text
    ends on where a snapshot cut it (`cve_feed.DESCRIPTION_KEPT`): "prior to
    6.0." was "prior to 6.0.19". Leaving a fix out keeps a match, as before.
    """
    from cve_feed import DESCRIPTION_KEPT
    text = description or ""
    cut = len(text) >= DESCRIPTION_KEPT
    found = []
    for clause in _NAMED_FIXES.finditer(text):
        for token in _RELEASE_TOKEN.finditer(text, clause.start(1), clause.end(1)):
            if cut and not text[token.end():].strip(" ."):
                continue
            m = _RELEASE_AND_SUFFIX.fullmatch(token.group(0))
            if m and (m.group(2) or m.group(1).count(".") >= 2):
                found.append(token.group(0))
    return tuple(found)


def _release_line(ver, product):
    """The series `ver` belongs to, to set it beside a fix a description names.

    Its first two numbers (nginx 1.14.2 is in 1.14, OpenSSH 9.8p1 in 9.8),
    or all of them for a product whose patch releases are letters: OpenSSL
    1.0.1 and 1.0.2 are separate series, and 1.0.1t, which fixed a flaw in
    one, says nothing of 1.0.2g. None for a single number.
    """
    m = _RELEASE_AND_SUFFIX.match(str(ver or ""))
    if not m:
        return None
    parts = tuple(int(p) for p in m.group(1).split("."))
    if product in _LETTER_RELEASE_PRODUCTS:
        return parts
    return parts[:2] if len(parts) >= 2 else None


def _fixed_in_line_by_description(ver, entry, product):
    """True when the entry's description names a release in `ver`'s line, at or below `ver`, as fixed.

    Applied to a range matched in another line only, where NVD's bounds are
    all that placed the version: "before versions 1.15.6, 1.14.1" keeps nginx
    1.14.0 and 1.12.2 inside a range up to 1.15.6, and takes 1.14.1 and 1.14.2
    out of it.

    The text is English, read by pattern: a release of another product that
    falls in the version's line would be taken as this one's fix, as two MySQL
    advisories give MariaDB's "before 5.5.51" beside MySQL "through 5.5.52".
    Those are matched in their own line, where this is not applied, and over a
    real snapshot no range matched across lines is misread (ENGINEERING_LOG,
    v2.1.1).
    """
    line = _release_line(ver, product)
    if line is None:
        return False
    return any(_release_line(fix, product) == line and _is_fixed(ver, fix)
               for fix in _named_fixes(entry.get("description") or ""))


#: `(matrix, index, width)` for the matrix in force; see `_range_index`. One
#: tuple, assigned whole, so no thread can pair one matrix with another's index.
_RANGE_CACHE = {"built": None}


def _range_index(matrix):
    """`(index, width)`: per product, `(key, entry, low, high)` for each range with both bounds.

    Built once per matrix, not per lookup: `lookup_cves` runs for every service
    on every host of a sweep, against a snapshot of tens of thousands of
    entries. `low` and `high` are the bounds' `_version_tuple`s, zero-padded to
    `width`, so a lookup only compares tuples -- the comparison `_is_fixed` and
    `_below_affected_range` make, which pad the same way.
    """
    built = _RANGE_CACHE["built"]
    if built is not None and built[0] is matrix:
        return built[1], built[2]
    found = {}
    # Only data that keeps an inclusive upper bound as NVD states it. In older
    # data `<= 9.8` and `< 9.9` read the same, so comparing would report the
    # release that fixed the flaw; each range stays in its own line, as then.
    compared = matrix.items() if getattr(matrix, "compares_ranges", False) else ()
    for product, versions in compared:
        for key, entries in versions.items():
            for entry in entries:
                if entry.get("exact_version") or not entry.get("affected_from") or not entry.get("fixed_in"):
                    continue
                found.setdefault(product, []).append(
                    (key, entry, _version_tuple(entry["affected_from"]), _version_tuple(entry["fixed_in"])))
    width = max((max(len(low), len(high)) for rows in found.values() for _, _, low, high in rows), default=0)
    index = {product: [(key, entry, _padded(low, width), _padded(high, width)) for key, entry, low, high in rows]
             for product, rows in found.items()}
    _RANGE_CACHE["built"] = (matrix, index, width)
    return index, width


# ── Distribution builds ──────────────────────────────────────────────────────
#
# "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" and "Apache/2.4.41 (Ubuntu)" are upstream
# versions as packaged by a distribution, and distributions backport security
# fixes without changing the upstream number. The version still matched, so the
# advisory is kept; but whether this build carries the fix cannot be read from
# the banner. Such matches are marked `inferred` with a `basis`, which the rule
# set already reports at SUSPECTED with the basis as its rationale — the same
# treatment, and for the same reason, as an advisory inferred from the OS.

_DISTRO_TAGS = (
    ("Ubuntu", r"ubuntu"), ("Debian", r"debian|\+deb\d+u\d+"), ("Raspbian", r"raspbian"),
    ("Red Hat", r"red\s?hat|rhel|\.el\d+"), ("CentOS", r"centos"), ("Fedora", r"fedora|\.fc\d+"),
    ("SUSE", r"opensuse|suse"), ("FreeBSD", r"freebsd"), ("Alpine", r"alpine"),
    ("Amazon Linux", r"amzn|amazon\s?linux"), ("AlmaLinux", r"almalinux"), ("Rocky Linux", r"rocky"),
)


def distro_packager(text):
    """The distribution a banner says built this service, or None."""
    if not text:
        return None
    for name, pattern in _DISTRO_TAGS:
        if re.search(rf"(?<![a-z])(?:{pattern})", str(text), re.I):
            return name
    return None


def _qualify_distro_build(cve_entry, packager, service_name, service_version, evidence=None):
    """Mark a match as possibly carrying a fix `packager` backported.

    `evidence` says where the distribution was read when it was not this
    service's own banner: another service on the same host.
    """
    cve_entry["inferred"] = True
    cve_entry["possibly_backported"] = True
    service = f"{service_name} {service_version}".strip()
    if evidence:
        backport = (
            f"The banner reports {service} without naming a distribution, but {evidence} on "
            f"the same host reports a {packager} build. If this is {packager}'s package too, it "
            f"may already carry the fix: {packager} backports security fixes without changing "
            "the upstream version. The version matched; the patch level could not be read."
        )
    else:
        backport = (
            f"The banner reports {service} as packaged by {packager}. "
            f"{packager} backports security fixes without changing the upstream version, so "
            "this build may already carry the fix: the version matched, the patch level "
            "could not be read."
        )
    # A seed entry that is already an inference keeps its own reason too.
    prior = cve_entry.get("basis")
    cve_entry["basis"] = f"{prior} {backport}" if prior else backport


# ── Vendor builds that name no distribution ──────────────────────────────────
#
# Two kinds of OpenSSH banner show a vendor's build without naming a
# distribution for `distro_packager` to find:
#
#   * a release with no portable number, "OpenSSH_8.7". Portable OpenSSH, which
#     Linux distributions and most devices build, reports its number
#     ("OpenSSH_8.7p1"). OpenBSD's own sshd does not, and nor do builds whose
#     vendor leaves it out: Red Hat Enterprise Linux and the distributions built
#     from it send "OpenSSH_8.7" (9), "OpenSSH_8.0" (8) and "OpenSSH_7.4" (7);
#   * "OpenSSH_for_Windows_9.5", Microsoft's port, which Windows ships.
#
# Red Hat backports fixes and OpenBSD issues them as errata, neither changing
# the version, and Microsoft's port is its own build of an OpenSSH release. So
# the version is not the patch level, as it is not for a distribution's
# package. Such a match was a plain one, at LIKELY, with advice to update to a
# release outside the range, which a patched build never does: once ranges were
# compared across lines, regreSSHion was HIGH at LIKELY on every RHEL 9-family
# host and on OpenSSH for Windows from 8.6 to 9.8. It is qualified the way a
# distribution's is.

#: An OpenSSH version with its portable number: "8.9p1", "6.6.1p1", "9.6p1-debian".
_PORTABLE_RELEASE = re.compile(r"\d+(?:\.\d+)*p\d+(?:[-+~_].*)?", re.I)


def vendor_build(service_name, service_version):
    """Whose build an OpenSSH banner that names no distribution shows, or None.

    "windows" for Microsoft's port (`OpenSSH_for_Windows`), "bare" for an
    OpenSSH release reported without its portable number (OpenBSD's own, or a
    vendor's such as Red Hat's), None for anything else, a portable build
    included.
    """
    name = str(service_name or "").strip().lower()
    if name == "openssh_for_windows":
        return "windows"
    version = str(service_version or "").strip()
    if name == "openssh" and version and not _PORTABLE_RELEASE.fullmatch(version):
        return "bare"
    return None


def _qualify_vendor_build(cve_entry, vendor, service_version):
    """Mark a match as possibly fixed by the vendor `vendor_build` named.

    Worded to be true whoever built it: a bare release is OpenBSD's as well as
    Red Hat's, and not every vendor that leaves the number out is named.
    """
    cve_entry["inferred"] = True
    cve_entry["possibly_backported"] = True
    if vendor == "windows":
        basis = (
            f"The banner reports OpenSSH for Windows {service_version}, Microsoft's port of "
            "OpenSSH. The version names the OpenSSH release the port is based on; whether a "
            "flaw in that release applies to the port, and whether Microsoft has fixed it in "
            "an update, cannot be read from the banner. The version matched; the patch level "
            "could not be read."
        )
    else:
        basis = (
            f"The banner reports OpenSSH {service_version} with no portable number such as p1. "
            "OpenBSD's own sshd reports its version that way, and so do some vendors' builds, "
            "Red Hat Enterprise Linux and the distributions built from it among them. OpenBSD "
            "and Red Hat both fix flaws without changing the version, so this build may already "
            "carry the fix: the version matched, the patch level could not be read."
        )
    prior = cve_entry.get("basis")
    cve_entry["basis"] = f"{prior} {basis}" if prior else basis


# ── Advisories a server banner cannot speak to ───────────────────────────────
#
# Two kinds of advisory are filed under a product and still say nothing about
# the service a sweep found:
#
#   * client-side flaws. OpenSSH is the product for both sshd and the ssh,
#     scp and ssh-agent clients, and NVD files them all under one CPE. A flaw in
#     the client is exploited by a malicious *server* against a user, so an sshd
#     banner on the audited host is no evidence of it -- yet it matched on the
#     version alone and was reported against that host;
#   * platform-bound flaws ("on Windows", "Windows only"). They exist only when
#     the product runs on that platform, which a banner usually does not say.
#
# Both are dropped rather than downgraded: the matcher errs toward missing, and
# `coverage_note` already says absence is not evidence.

#: Per product, description text that marks a client-side flaw. Narrow on
#: purpose: only wording NVD uses for the client binaries themselves, and for
#: the client's own configuration.
#:
#: `ssh_config` and `VerifyHostKeyDNS` are that configuration. Without them
#: CVE-2025-26465 ("when the VerifyHostKeyDNS option is enabled", ssh checking
#: the server it connects to) matched every sshd from 6.9 to 9.8 once ranges
#: were compared across lines, and CVE-2026-35386 (a user name on the ssh
#: command line, expanded by "%" in ssh_config) every sshd from 10.0 to 10.2.
#: "ssh in OpenSSH" names the client wherever it stands: NVD also begins a
#: description with it ("ssh in OpenSSH before 4.7", CVE-2007-4752), not only
#: "In ssh in OpenSSH". `ssh-keysign` is the client's host-based helper.
_CLIENT_SIDE = {
    "openssh": re.compile(
        r"\bssh-agent\b|\bssh-add\b|\bssh-keygen\b|\bssh-keyscan\b|\bssh-keysign\b"
        r"|\bclient[- ]side\b|\bthe client in\b|\bin the client\b|\bscp client\b"
        r"|\bOpenSSH client\b|\bssh in OpenSSH\b|\bssh\(1\)|\bssh_config\b"
        r"|\bVerifyHostKeyDNS\b", re.I),
}

#: Per product, client-only advisories whose descriptions no safe pattern
#: reads, each checked by hand against its text. A pattern for "malicious
#: servers" or `known_hosts` would also take server flaws: CVE-2002-0083 is
#: open to "local users or remote malicious servers", and sshd reads
#: known_hosts for host-based authentication.
#:
#: The last three were added in v2.1.3, before any of them was matched: the
#: snapshot read in the review of v2.1.2 (generated 2026-12-20) has none of
#: them. Given a range with a lower bound, each would match every sshd in it
#: at the next UPDATE NOW.
_CLIENT_SIDE_CVES = {
    "openssh": frozenset({
        "CVE-2000-0217",   # the client's X11 forwarding default, used by a malicious server
        "CVE-2000-0992",   # scp, writing where a malicious scp server tells it to
        "CVE-2004-0175",   # scp, the same, from "remote malicious servers"
        "CVE-2005-2666",   # the client's known_hosts kept in plain text
        "CVE-2005-2797",   # ssh's -D option turning on GatewayPorts
        "CVE-2006-0225",   # scp expanding file names twice in a local copy
        "CVE-2019-6110",   # the scp client showing a server's stderr as sent: a malicious one masks its output
        "CVE-2021-36368",  # a client forwarding its agent cannot tell what FIDO confirms, server offering None
        "CVE-2024-39894",  # the client's ObscureKeystrokeTiming error, timing attacks on echo-off passwords
    }),
}

_WINDOWS_ONLY = re.compile(
    r"\bWindows only\b|\bonly on (?:Microsoft )?Windows\b|\bwhen running on (?:Microsoft )?Windows\b"
    r"|\bon (?:Microsoft )?Windows\b(?!,? (?:and|or|as well as|\/) )(?!\/)", re.I)

_WINDOWS_BANNER = re.compile(r"win32|win64|windows|microsoft", re.I)


def _not_server_evidence(known_svc, entry, banner):
    """True when this advisory cannot be read off the banner of the audited host."""
    if entry.get("cve") in _CLIENT_SIDE_CVES.get(known_svc, ()):
        return True
    text = entry.get("description") or ""
    client = _CLIENT_SIDE.get(known_svc)
    if client is not None and client.search(text):
        return True
    windows_only = entry.get("platform") == "windows" or bool(_WINDOWS_ONLY.search(text))
    if windows_only and not _WINDOWS_BANNER.search(banner or ""):
        return True
    return False


def _service_keys(matrix, svc):
    """
    Matrix keys that plausibly name this service.

    Banners are not canonical — "apache httpd", "Apache/2.4.49 (Unix)" and
    "apache" all describe the same daemon — so a substring test on the *service*
    is kept deliberately. It only widens which version table is consulted; the
    version itself still has to match, which is where the precision has to be.

    Every matching key, not only an exact one. An exact hit used to end the
    search, so "microsoft-iis" never reached the `iis` table that held IIS 6.0
    and the one IIS version with a seeded RCE matched nothing. A snapshot built
    before the two were merged still carries an `iis` table.
    """
    keys = [svc] if svc in matrix else []
    keys += [known for known in matrix if known != svc and known in svc]
    return keys


def lookup_cves(service_name, service_version, banner=None):
    """Return a list of CVE objects if the service and version match known vulnerable configurations.

    `banner` is the text the version was read from. When it names a
    distribution build, each match is qualified as possibly backported (see
    `distro_packager`) instead of being stated as a plain version match, and so
    is each match for an OpenSSH build the version shows a vendor made
    (`vendor_build`).

    Matching is deliberately narrow. It used to end in a substring test on the
    version string — `if known_ver in ver` — which asserted CVEs that the
    evidence did not support and would have destroyed the credibility of every
    other number in a report:

        Redis 6.5.0     -> CVE-2022-0543 CRITICAL   (keyed to 5.0; "5.0" in "6.5.0")
        Samba 4.6.16    -> CVE-2017-7494 CRITICAL   (fixed in 4.6.4)
        MySQL 5.5.62    -> CVE-2012-2122 HIGH       (fixed in 5.5.24)
        Elasticsearch 6.1.4 -> CVE-2015-1427 CRITICAL (keyed to 1.4)

    Each of those reached the report's headline CRITICAL+HIGH figure at LIKELY
    confidence, with a rationale reading "Matched from the service banner",
    which tells a reader a version matched. One of them checked by a sysadmin
    would have been enough to discard the whole document.

    A missed CVE is a gap the report already declares (`coverage_note`:
    absence of a CVE is not evidence a host is unaffected). An asserted CVE that
    is false is a different kind of failure, so the matching errs toward missing.

    Every returned entry carries `version_match` — "exact", "version_prefix",
    or "version_range" for a range matched outside the line it is keyed to (see
    `_range_index`) — so a caller can state how the match was made instead of
    implying precision it does not have.

    Returns deep copies. The previous version handed back references into the
    module-level matrix and then annotated them, so up to 100 scan threads
    mutated shared global state and every emitted finding aliased it.
    """
    if not service_name or not service_version:
        return []

    matrix = active_matrix()
    ranges, width = _range_index(matrix)
    svc = service_name.lower()
    ver = service_version.lower()

    matched = []   # (cve_entry, match_kind)

    for known_svc in _service_keys(matrix, svc):
        table = matrix[known_svc]

        # Every key that matches, most specific first — not just the best one.
        #
        # This used to take a single winning key: the exact version if present,
        # otherwise the longest prefix. With only the hand-curated seed in the
        # table that was invisible, because no product had both a line key and an
        # exact key inside it. A downloaded snapshot has both routinely, and then
        # the narrower key *shadowed* the wider one: `apache` carried
        # CVE-1999-1199 at line `1.3` and a separate exact key `1.3.1`, so a host
        # reporting 1.3.1 matched only `1.3.1` and the 1.3-line advisory was
        # silently dropped.
        #
        # That made a refresh able to *remove* findings, which is the whole thing
        # the merge exists to prevent — adding keys changed which one won. Every
        # matching key names a line this version genuinely belongs to, so all of
        # them contribute. Most-specific-first ordering means the de-duplication
        # below keeps the exact match's `version_match` label when a CVE appears
        # at both.
        candidates = []
        letters = known_svc in _LETTER_RELEASE_PRODUCTS
        for known_ver in table:
            kind = _version_match(ver, known_ver, letter_releases=letters)
            if kind is not None:
                candidates.append((0 if kind == "exact" else 1, -len(known_ver),
                                   known_ver, kind))
        candidates.sort()

        for _, _, key, kind in candidates:
            for entry in table[key]:
                # An entry derived from a concrete CPE version names that release and
                # no other.
                #
                # `_version_match` treats every key as a *line* -- "2.0" matches
                # "2.0.65" as a prefix -- which is right for range-derived keys and
                # wrong for this one. `cve_feed._keys_for_match` returns
                # `[(version, None)]` for a concrete CPE version, and `_is_fixed`
                # returns False when `fixed_in` is absent, so a refresh that pulled
                # `cpe:2.3:a:apache:http_server:2.0:*:*:*` asserted every 2.0.x host
                # vulnerable -- including 2.0.65, the final patched release of the
                # line. A positive false assertion, which is the opposite of the
                # "errs toward missing" stance this module declares.
                if entry.get("exact_version") and kind != "exact":
                    continue
                # A version that names only the line cannot be placed against a
                # bound inside it ("Samba 4.6" against fixed in 4.6.4).
                if (_too_coarse_for(ver, entry.get("fixed_in"), known_svc)
                        or _too_coarse_for(ver, entry.get("affected_from"), known_svc)):
                    continue
                # A version at or past the fixing release is not vulnerable, even
                # though it falls inside the keyed line.
                if _is_fixed(ver, entry.get("fixed_in")):
                    continue
                # Nor one that adds a suffix to an inclusive upper bound (9.8p1
                # against "up to and including 9.8"), which the bound cannot place.
                if _suffixed_on_inclusive_bound(ver, entry, known_svc):
                    continue
                # Nor is one older than the range's first affected release.
                if _below_affected_range(ver, entry):
                    continue
                # Nor a client-side or platform-bound flaw the banner cannot show.
                if _not_server_evidence(known_svc, entry, banner):
                    continue
                matched.append((entry, kind))

        # Ranges keyed to another line, by comparing versions (see `_range_index`).
        # A range in a line this version matched was decided above, as before.
        rows = ranges.get(known_svc)
        if rows and _comparable(ver, known_svc):
            own_lines = {key for _, _, key, _ in candidates}
            v = _version_tuple(ver)
            wide = len(v) > width      # longer than every bound: pad the bounds instead
            v = _padded(v, max(width, len(v)))
            for key, entry, low, high in rows:
                if key in own_lines:
                    continue
                if wide:
                    low, high = _padded(low, len(v)), _padded(high, len(v))
                # `fixed_in` is the first release that is not affected.
                if v >= high or (v <= low if entry.get("affected_from_excluded") else v < low):
                    continue
                if (_too_coarse_for(ver, entry.get("fixed_in"), known_svc)
                        or _too_coarse_for(ver, entry.get("affected_from"), known_svc)
                        or _suffixed_on_inclusive_bound(ver, entry, known_svc)
                        or _not_server_evidence(known_svc, entry, banner)
                        or _fixed_in_line_by_description(ver, entry, known_svc)):
                    continue
                matched.append((entry, "version_range"))

    # Copy before annotating so the shared matrix is never touched.
    cves = []
    seen_ids = set()
    for entry, kind in matched:
        cve_id = entry.get("cve", "")
        # Two service keys can point at the same advisory; report it once.
        if cve_id and cve_id in seen_ids:
            continue
        seen_ids.add(cve_id)
        entry = copy.deepcopy(entry)
        entry["version_match"] = kind
        cves.append(entry)

    # No `exploit` key is attached. Findings used to carry Metasploit modules
    # and copy-ready attack commands per CVE; this is an audit tool, and a
    # report's reader needs the flaw and its risk, not the means to use it.
    packager = distro_packager(banner)
    if packager:
        for cve_entry in cves:
            _qualify_distro_build(cve_entry, packager, service_name, service_version)
    else:
        # A vendor build the version shows: "OpenSSH_8.7", "OpenSSH_for_Windows_9.5".
        vendor = vendor_build(service_name, service_version)
        if vendor:
            for cve_entry in cves:
                _qualify_vendor_build(cve_entry, vendor, service_version)

    return cves


# ── What a host's other ports say ────────────────────────────────────────────
#
# `lookup_cves` reads one banner at a time, and two things a match depends on
# can be on another port of the same host:
#
#   * the distribution. Debian's nginx announces a bare "nginx/1.18.0" while the
#     sshd beside it says "OpenSSH_8.4p1 Debian-5+deb11u3", so CVE-2021-23017 was
#     reported at LIKELY on a Debian 11 host, though Debian had backported that
#     fix before Debian 11 shipped. Only a banner that named its distribution
#     itself was qualified;
#   * where an OpenSSL can be reached. "Apache/2.2.15 (Unix) OpenSSL/1.0.1e-fips"
#     in the Server header on port 80 put Heartbleed on port 80, which speaks no
#     TLS, and with 443 open as well the same library was counted on both.
#
# Both are read from what the probes already collected: nothing is sent.

#: An OpenSSL a Server header names: "OpenSSL/1.0.1e-fips" -> "1.0.1e".
_OPENSSL_IN_HEADER = re.compile(r"(?<![\w-])OpenSSL/(\d+\.\d+(?:\.\d+)*[a-z]{0,2})", re.I)


def qualify_host_matches(open_ports, tls_ports):
    """Qualify a host's banner matches by what its other ports show, in place.

    `tls_ports` are the ports the sweep reads over TLS. Called once the host's
    TCP ports have been read, before the advisories inferred from the Windows
    version are added, which this leaves alone. Returns `open_ports`.
    """
    tcp = sorted((p for p in open_ports or [] if p.get("protocol") != "UDP"),
                 key=lambda p: p.get("port") or 0)
    _place_header_openssl(tcp, frozenset(tls_ports))
    _qualify_by_host_distribution(tcp)
    return open_ports


def _set_cves(port_entry, cves):
    """A port entry carries `cves` only when there are some, as `scan_port` writes it."""
    if cves:
        port_entry["cves"] = cves
    else:
        port_entry.pop("cves", None)


def _header_openssl(port_entry, hit):
    """`(version, name)` when `hit` matched an OpenSSL the port's Server header names, else None."""
    product = hit.get("matched_product")
    if product:
        name, _, version = str(product).partition(" ")
        return (version.lower(), str(product)) if name.lower() == "openssl" and version else None
    # The header named OpenSSL alone, so it was read as the port's own service.
    if (str(port_entry.get("service_name") or "").lower() == "openssl" and port_entry.get("service_version")
            and _OPENSSL_IN_HEADER.search(str(port_entry.get("server_header") or ""))):
        version = str(port_entry["service_version"])
        return version.lower(), f"OpenSSL {version}"
    return None


def _openssl_named(port_entry):
    """The OpenSSL versions a port's Server header names, lowercased."""
    return {m.group(1).lower() for m in _OPENSSL_IN_HEADER.finditer(str(port_entry.get("server_header") or ""))}


def _place_header_openssl(ports, tls_ports):
    """OpenSSL advisories on a port that can reach the library over TLS, and once per host.

    A Server header read over plain HTTP still names the library the web server
    would use for TLS, so its advisories move to the host's first TLS port that
    names no other OpenSSL, or stay on the plain port at SUSPECTED when there is
    none, with a basis that says no TLS was seen. The same library named on two
    ports is reported on one: the first TLS port that names it.
    """
    tls = [p for p in ports if p.get("port") in tls_ports]
    home = {}      # library version -> the TLS port its advisories are reported on

    for port_entry in tls:
        kept = []
        for hit in port_entry.get("cves") or []:
            library = _header_openssl(port_entry, hit)
            if library and home.setdefault(library[0], port_entry) is not port_entry:
                continue        # counted on an earlier TLS port
            kept.append(hit)
        _set_cves(port_entry, kept)

    for port_entry in ports:
        if port_entry.get("port") in tls_ports or not port_entry.get("cves"):
            continue
        kept = []
        for hit in port_entry["cves"]:
            library = _header_openssl(port_entry, hit)
            if not library:
                kept.append(hit)
                continue
            version, name = library
            target = home.get(version)
            if target is None:
                target = next((p for p in tls if _openssl_named(p) <= {version}), None)
                if target is not None:
                    home[version] = target
            if target is None:
                hit["inferred"] = True
                basis = (
                    f"Port {port_entry['port']} speaks plain HTTP. Its Server header names {name}, "
                    "the library the web server would use for TLS, but no TLS was seen on this "
                    "port, and no TLS port on this host was seen using it. The version matched; "
                    "whether these flaws can be reached from the network was not established."
                )
                prior = hit.get("basis")
                hit["basis"] = f"{prior} {basis}" if prior else basis
                kept.append(hit)
                continue
            if hit.get("cve") in {c.get("cve") for c in target.get("cves") or []}:
                continue        # the TLS port already reports it
            hit["matched_on_port"] = port_entry["port"]
            target.setdefault("cves", []).append(hit)
        _set_cves(port_entry, kept)


def _qualify_by_host_distribution(ports):
    """Qualify the matches no banner of their own qualified, when another port names a distribution.

    The first port, in port order, whose banner or Server header names one is
    the evidence. Every banner match on the host not already marked possibly
    backported is then marked so, with a basis naming that port.
    """
    source = None
    for port_entry in ports:
        packager = distro_packager(f"{port_entry.get('server_header') or ''} {port_entry.get('banner') or ''}")
        if packager:
            source = (port_entry, packager)
            break
    if source is None:
        return
    witness, packager = source
    service = " ".join(str(v) for v in (witness.get("service_name"), witness.get("service_version")) if v)
    where = f"the {service} on port {witness['port']}" if service else f"port {witness['port']}"
    for port_entry in ports:
        own = " ".join(str(v) for v in (port_entry.get("service_name"), port_entry.get("service_version")) if v)
        for hit in port_entry.get("cves") or []:
            # A match qualified by its own banner already, or not a banner match.
            if hit.get("possibly_backported") or "version_match" not in hit:
                continue
            product = str(hit.get("matched_product") or own)
            # A header product is looked up against the header alone, so the tag
            # can be on its own port, in the page title.
            _qualify_distro_build(hit, packager, product, "",
                                  evidence=None if port_entry is witness else where)


# ── Advisories inferred from the operating system rather than a banner ────────
#
# These are a different kind of claim from everything above, and the difference
# has to survive all the way to the report.
#
# `lookup_cves` matches a *version string the service reported about itself*.
# EternalBlue and BlueKeep cannot be matched that way: SMB and RDP do not
# announce a patch level, so the only signal available is "this looks like an
# operating system from the era when the flaw shipped unpatched, and the port is
# open". That is an inference, not an observation, and a fully patched Windows 7
# is not vulnerable to either.
#
# The UI used to hold this knowledge privately, in a `getPortIntel` table inside
# `IntrusionPage.tsx`. An operator saw "CVE-2019-0708 BlueKeep CRITICAL" on
# screen and the exported report — built from this module — said nothing about
# it, because the matcher here never produced it. The screen and the document
# disagreed about the same host, and the document is the thing somebody acts on.
#
# So the knowledge lives here now, and it carries the two things the UI table
# could not: the CVE data vintage this module is stamped with, and an explicit
# `inferred` flag that the rule set turns into SUSPECTED confidence rather than
# CONFIRMED. Absence of an inference is not evidence of a patched host, and its
# presence is not evidence of an unpatched one — both are stated in the entry.

#
# The evidence is the Windows NT version, and only where the scanner actually
# read one. This used to match "windows 7", "xp", "server 2003" and "server 2008"
# against the host's `os` -- but that comes from `determine_os`, which only ever
# says "Windows" or "Windows Server ...", so neither advisory could fire on a real
# sweep, while tests that fed "Windows 7" in directly passed. The NT version comes
# from the NTLM challenge a host's SMB service volunteers to an unauthenticated
# session setup ("Windows 6.1 build 7601"); a DEEP sweep reads it from every host
# with 445 open. A host with RDP but no SMB gives no version, and gets no
# inference: a release is never guessed.

#: NT version -> the releases it names, for the finding's text.
_NT_RELEASES = {
    (5, 0): "Windows 2000",
    (5, 1): "Windows XP",
    (5, 2): "Windows XP x64 / Server 2003",
    (6, 0): "Windows Vista / Server 2008",
    (6, 1): "Windows 7 / Server 2008 R2",
}

OS_INFERRED_CVES = {
    445: [
        {
            "cve": "CVE-2017-0144",
            "severity": "CRITICAL",
            "description": "EternalBlue: remote code execution in SMBv1. Inferred from the Windows version the SMB service reported, not from a patch level.",
            "risk": "Unauthenticated remote code execution as SYSTEM, and the basis of several self-propagating worms.",
            "max_nt_version": (6, 1),
            # EternalBlue is a flaw in the SMBv1 server. A host the sweep measured
            # refusing SMBv1 cannot be reached by it, patched or not.
            "requires_smbv1": True,
            "basis": "SMB does not publish a patch level, so this is inferred from the Windows version in the host's NTLM challenge and an open port 445. A host patched against MS17-010 is not affected, and this check cannot tell the difference.",
        },
    ],
    3389: [
        {
            "cve": "CVE-2019-0708",
            "severity": "CRITICAL",
            "description": "BlueKeep: pre-authentication remote code execution in Remote Desktop Services. Inferred from the Windows version the host's SMB service reported, not from a patch level.",
            "risk": "Unauthenticated remote code execution, wormable across a flat network.",
            "max_nt_version": (6, 1),
            "basis": "RDP does not publish a patch level, so this is inferred from the Windows version in the host's NTLM challenge (read over SMB) and an open port 3389. A host with the May 2019 update, or with NLA enforced, is not affected, and this check cannot tell the difference.",
        },
    ],
}


def _nt_version(os_version):
    """(major, minor) from "Windows 6.1 build 7601", or None.

    Build 0 is Samba's fixed placeholder, not a Windows release, so it is None too.
    """
    m = re.fullmatch(r"\s*Windows (\d+)\.(\d+)(?: build (\d+))?\s*", str(os_version or ""))
    if not m or m.group(3) == "0":
        return None
    return (int(m.group(1)), int(m.group(2)))


def infer_os_cves(os_version, port, smbv1_enabled=None):
    """
    Advisories suggested by a host's Windows NT version and this open port.

    `os_version` is the NTLM-reported version, "Windows 6.1 build 7601" -- not
    the OS guess, which names no release. Anything that is not such a version
    yields nothing: an unknown is not a match, and guessing here would put a
    CRITICAL advisory against every host whose fingerprint was vague.

    Every entry is marked `inferred: True`. The rule set reads that and reports
    the finding at SUSPECTED confidence with the `basis` as its rationale, so a
    reader is told what the claim rests on rather than being shown a CVE id that
    looks matched.
    """
    nt = _nt_version(os_version)
    if nt is None:
        return []

    out = []
    for entry in OS_INFERRED_CVES.get(port, []):
        if nt > entry["max_nt_version"]:
            continue
        # Measured refusing SMBv1: the protocol the flaw lives in is not there.
        # Only a measured False counts; None (could not be asked) changes nothing.
        if entry.get("requires_smbv1") and smbv1_enabled is False:
            continue
        hit = copy.deepcopy(entry)
        hit.pop("max_nt_version", None)
        if hit.pop("requires_smbv1", None) and smbv1_enabled is True:
            hit["basis"] += " The host did accept an SMBv1 negotiate during this sweep, which is the protocol the flaw needs."
        hit["inferred"] = True
        release = _NT_RELEASES.get(nt)
        hit["inferred_from"] = (f"{os_version.strip()} ({release}), reported by the SMB service"
                                if release else f"{os_version.strip()}, reported by the SMB service")
        out.append(hit)
    return out


def annotate_host_inferences(host, smb_os_version=None, smbv1_enabled=None):
    """
    Add version-inferred advisories to a finished host record, in place.

    `smb_os_version` is the NT version the host's SMB service reported, when the
    sweep read one. Without it nothing is added. `smbv1_enabled` is the sweep's
    own SMBv1 measurement (True, False, or None when it could not be asked); a
    measured False drops EternalBlue, which needs SMBv1.

    An advisory the banner matcher already produced is never duplicated: a real
    version match is the stronger statement and it keeps its entry.
    """
    for port_entry in host.get("open_ports") or []:
        if port_entry.get("protocol") == "UDP":
            continue
        inferred = infer_os_cves(smb_os_version, port_entry.get("port"), smbv1_enabled)
        if not inferred:
            continue
        existing = port_entry.get("cves") or []
        have = {c.get("cve") for c in existing}
        added = [c for c in inferred if c.get("cve") not in have]
        if added:
            port_entry["cves"] = existing + added
    return host
