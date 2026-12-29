"""Tests for CVE-to-service matching.

    python engine/tests/test_cve_matching.py
    python -m pytest engine/tests/test_cve_matching.py

Why this exists.

`lookup_cves` used to end in a substring test on the version string:

    for known_svc in matrix:
        if known_svc in svc:
            for known_ver in matrix[known_svc]:
                if known_ver in ver:            # <-- this
                    cves.extend(matrix[known_svc][known_ver])

`"5.0" in "6.5.0"` is True, so a current Redis 6.5.0 was asserted vulnerable to
a CVE keyed to 5.0. Four such assertions were confirmed against the shipped seed
list:

    Redis 6.5.0          -> CVE-2022-0543 CRITICAL   (keyed to 5.0)
    Samba 4.6.16         -> CVE-2017-7494 CRITICAL   (fixed in 4.6.4)
    MySQL 5.5.62         -> CVE-2012-2122 HIGH       (fixed in 5.5.24)
    Elasticsearch 6.1.4  -> CVE-2015-1427 CRITICAL   (keyed to 1.4)

Each reached the report's headline CRITICAL+HIGH figure at LIKELY confidence,
with a rationale reading "Matched from the service banner on port N" — wording
that tells the reader a version matched. A manager who has one of these checked
by a sysadmin discards every other number in the document, so the cost of a
false assertion here is the whole report, not one row.

A *missed* CVE is a gap the tool already declares in `coverage_note`: absence of
a CVE is not evidence a host is unaffected. So this matching errs toward
missing, and these tests hold it there.
"""
import contextlib
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.cve_db import (  # noqa: E402
    lookup_cves, active_matrix, _merge_matrix, describe_source, CVE_MATRIX,
    _version_match, _is_fixed,
)


def _ids(results):
    return [c.get("cve") for c in results]


@contextlib.contextmanager
def seed_only():
    """Run with only the hand-curated seed in force, whatever this machine has.

    The tests below derive their cases *from* the matrix and then assert a
    property of the matcher over it. That is only meaningful against data this
    project controls. Against a 41,596-entry NVD pull they assert NVD's internal
    consistency instead, and it does not hold: NVD describes OpenSSH
    CVE-2003-0190 both as a range fixed before 3.6.1 and as exact version 3.6.1
    affected, so "the fixing release is never reported" has a counter-example in
    the data rather than in the code.

    Merged-snapshot behaviour is covered deliberately and separately, further
    down, against synthetic snapshots — so nothing is left unchecked by scoping
    these to the seed. What is gained is that they mean the same thing on every
    machine, which the first run with a real snapshot in force proved they did
    not.
    """
    import cve_feed
    from scanner import cve_db
    original = cve_feed.load_snapshot
    cve_feed.load_snapshot = lambda force=False: None
    cve_db._ACTIVE_CACHE["snapshot"] = None
    try:
        yield
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None


# ── The premise ─────────────────────────────────────────────────────────────

def test_the_matrix_has_data_to_match_against():
    with seed_only():
        # If this fails, every other test here is passing vacuously.
        m = active_matrix()
        assert m, "the CVE matrix is empty"
        assert any(table for table in m.values()), "no service in the matrix has any version keyed"


# ── The bug that motivated this file ────────────────────────────────────────

def test_a_version_that_merely_contains_a_key_never_matches():
    with seed_only():
        # The general shape of the Redis 6.5.0 defect: "9.5.0" contains "5.0" but is
        # not in the 5.0 line. Derived from the live matrix so it cannot rot as the
        # seed list changes.
        m = active_matrix()
        checked = 0
        for svc, table in m.items():
            for key in table:
                probe = "9." + key      # contains `key`, does not start with it
                # Skip any probe some *other* key in this table legitimately claims,
                # by an exact hit or as a line prefix. `"9." + key` is synthetic, and
                # against a large table it collides with real data: a downloaded
                # snapshot gives `apache` 440 version keys including `9.2`, which
                # `9.2.4.49` prefix-matches correctly. Testing only for an exact
                # collision reported that correct match as the substring defect.
                if any(_version_match(probe, other) for other in table):
                    continue
                hits = lookup_cves(svc, probe)
                assert hits == [], (
                    f"{svc} {probe} matched {_ids(hits)} keyed to {key} by substring"
                )
                checked += 1
        assert checked > 0, "no version keys were exercised"


def test_a_later_major_version_is_not_accused_of_an_older_lines_cve():
    with seed_only():
        # The four confirmed false positives, by name. Each asserts its premise
        # first, so a seed-list change shows up as a premise failure rather than as a
        # test that quietly stops checking anything.
        cases = [
            ("redis", "6.5.0", "CVE-2022-0543"),
            ("samba", "4.6.16", "CVE-2017-7494"),
            ("mysql", "5.5.62", "CVE-2012-2122"),
            ("elasticsearch", "6.1.4", "CVE-2015-1427"),
        ]
        m = active_matrix()
        exercised = 0
        for svc, ver, cve in cases:
            keys = [k for k in m if k in svc or svc in k]
            if not keys:
                continue            # that service is not in this matrix build
            exercised += 1
            got = _ids(lookup_cves(svc, ver))
            assert cve not in got, f"{svc} {ver} is still asserted vulnerable to {cve}"
        assert exercised > 0, "none of the four documented cases could be exercised"


# ── What must still match ───────────────────────────────────────────────────

def test_every_exact_version_in_the_matrix_still_matches():
    with seed_only():
        # Removing the substring fallback must not cost a single genuine detection.
        m = active_matrix()
        checked = 0
        for svc, table in m.items():
            for key, entries in table.items():
                if not entries:
                    continue
                # A line key whose fix sits inside the line ("4.6", fixed in 4.6.4)
                # is not matched by the bare line version, which cannot be placed
                # against the fix; its first release still is.
                # A Windows-only entry needs a banner that shows Windows.
                hits = (lookup_cves(svc, key) or lookup_cves(svc, key + ".0")
                        or lookup_cves(svc, key, banner="(Win64)"))
                assert hits, f"{svc} {key} is in the matrix but no longer matches itself"
                checked += 1
        assert checked > 0


def test_an_exact_match_is_labelled_exact():
    """An exact key's own entries are labelled exact.

    A lookup now collects *every* matching key rather than only the most specific
    one, so an exact version can also inherit advisories from the wider line it
    sits in, labelled `version_prefix`. Both appear; what this holds is that the
    label tells the truth about which one it was, because the report prints it.
    """
    with seed_only():
        m = active_matrix()
        svc = next(iter(m))
        key = next(iter(m[svc]))
        hits = lookup_cves(svc, key)
        assert hits, f"{svc} {key} matched nothing"
        for entry in hits:
            assert entry["version_match"] in ("exact", "version_prefix")
        assert any(e["version_match"] == "exact" for e in hits)


def _with_snapshot(matrix):
    """A context manager putting a synthetic snapshot in force, written in the
    current format (`schema`), as an update today writes it."""
    import cve_feed
    from scanner import cve_db

    @contextlib.contextmanager
    def ctx():
        original = cve_feed.load_snapshot
        snap = {"schema": cve_feed.SNAPSHOT_SCHEMA, "matrix": matrix}
        cve_feed.load_snapshot = lambda force=False: snap
        cve_db._ACTIVE_CACHE["snapshot"] = None
        try:
            yield
        finally:
            cve_feed.load_snapshot = original
            cve_db._ACTIVE_CACHE["snapshot"] = None
    return ctx()


def test_an_exact_version_also_inherits_its_lines_advisories():
    """A narrower key must not shadow a wider one it sits inside.

    Found with real data: `apache` carried CVE-1999-1199 at line `1.3` and a
    separate exact key `1.3.1`. A host reporting 1.3.1 matched only `1.3.1`, so
    the 1.3-line advisory was dropped — a refresh that merely *added* the exact
    key therefore *removed* a finding, which is the one thing the merge exists to
    prevent.
    """
    with _with_snapshot({"apache": {
        "1.3": [{"cve": "CVE-1999-1199", "severity": "HIGH", "description": "line"}],
        "1.3.1": [{"cve": "CVE-2000-1205", "severity": "LOW", "description": "exact"}],
    }}):
        got = {e["cve"]: e["version_match"] for e in lookup_cves("apache", "1.3.1")}
        assert got.get("CVE-1999-1199") == "version_prefix", got
        assert got.get("CVE-2000-1205") == "exact", got


def test_a_fix_bound_governs_every_entry_for_that_cve_in_its_line():
    """NVD contradicts itself, and the safe reading has to win.

    It describes OpenSSH CVE-2003-0190 both as a range fixed before 3.6.1 *and*
    as exact version 3.6.1 affected. Taking the unbounded entry reports a host
    running the release that contains the fix — the class of false assertion that
    discredits every other number in the document.
    """
    matrix = {"openssh": {
        "3.6": [{"cve": "CVE-2003-0190", "severity": "MEDIUM",
                 "description": "range", "fixed_in": "3.6.1"}],
        "3.6.1": [{"cve": "CVE-2003-0190", "severity": "MEDIUM",
                   "description": "exact, unbounded"}],
    }}
    with _with_snapshot(matrix):
        assert "CVE-2003-0190" not in _ids(lookup_cves("openssh", "3.6.1")),             "the fixing release was reported vulnerable to the bug it fixes"
        # A release genuinely before the fix is still reported.
        assert "CVE-2003-0190" in _ids(lookup_cves("openssh", "3.6"))


def test_a_fix_bound_does_not_leak_into_another_line():
    """Scoped to the line, because a flaw often spans lines with a different fix.

    A product-wide rule would apply the 1.0.5 bound to the exact 2.0.3 entry and
    delete a genuine finding — over-correcting the previous test's fix.
    """
    with _with_snapshot({"nginx": {
        "1.0": [{"cve": "CVE-2010-0001", "severity": "HIGH",
                 "description": "old line", "fixed_in": "1.0.5"}],
        "2.0.3": [{"cve": "CVE-2010-0001", "severity": "HIGH",
                   "description": "also affects 2.0.3"}],
    }}):
        assert "CVE-2010-0001" in _ids(lookup_cves("nginx", "2.0.3"))
        assert "CVE-2010-0001" not in _ids(lookup_cves("nginx", "1.0.5"))


def _openssl_snapshot(cve_id, *ranges):
    """The snapshot `cve_feed` builds for one OpenSSL CVE given as NVD ranges."""
    import cve_feed
    item = {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "A described flaw."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            dict(criteria="cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", vulnerable=True, **r)
            for r in ranges]}]}],
    }}
    table = {}
    for key, entry in cve_feed.entries_from_cve(item, {"openssl:openssl"}):
        table.setdefault(key, []).append(entry)
    return {"openssl": table}


def test_a_fix_in_one_openssl_series_does_not_mark_another_fixed():
    """
    OpenSSL 1.0.1 and 1.0.2 are separate series that share the line key "1.0".
    CVE-2016-2105 is fixed in 1.0.1t and in 1.0.2h; the earlier fix was applied to
    the 1.0.2 entry, so a host on 1.0.2g read as fixed and the finding vanished.
    The same for 1.1.0 and 1.1.1.
    """
    snap = _openssl_snapshot(
        "CVE-2099-2105",
        {"versionStartIncluding": "1.0.1", "versionEndExcluding": "1.0.1t"},
        {"versionStartIncluding": "1.0.2", "versionEndExcluding": "1.0.2h"},
        {"versionStartIncluding": "1.1.0", "versionEndExcluding": "1.1.0l"},
        {"versionStartIncluding": "1.1.1", "versionEndExcluding": "1.1.1d"},
    )
    with _with_snapshot(snap):
        for vulnerable in ("1.0.1s", "1.0.2g", "1.1.0k", "1.1.1c"):
            assert "CVE-2099-2105" in _ids(lookup_cves("openssl", vulnerable)), vulnerable
        for patched in ("1.0.1t", "1.0.2h", "1.1.0l", "1.1.1d"):
            assert "CVE-2099-2105" not in _ids(lookup_cves("openssl", patched)), patched


def test_an_inclusive_lettered_end_stops_at_that_letter():
    # NVD's "up to and including 1.0.2u" means 1.0.2v is past it. The bound was
    # bumped to 1.0.3, which put 1.0.2v onwards inside the range.
    snap = _openssl_snapshot(
        "CVE-2099-0002", {"versionStartIncluding": "1.0.2", "versionEndIncluding": "1.0.2u"})
    with _with_snapshot(snap):
        assert "CVE-2099-0002" in _ids(lookup_cves("openssl", "1.0.2u"))
        assert "CVE-2099-0002" not in _ids(lookup_cves("openssl", "1.0.2v"))


def test_a_patch_release_matches_its_line_and_is_labelled_a_prefix():
    with seed_only():
        # A key of "5.0" stands for the 5.0.x line, so 5.0.99 is in it — unless the
        # entry declares the release that fixed it, which is the next test.
        m = active_matrix()
        for svc, table in m.items():
            for key, entries in table.items():
                if not entries or any(e.get("fixed_in") for e in entries):
                    continue
                probe = key + ".99"
                if probe in table:
                    continue
                hits = lookup_cves(svc, probe)
                assert hits, f"{svc} {probe} should fall in the {key} line"
                for entry in hits:
                    assert entry["version_match"] == "version_prefix"
                return
        raise AssertionError("no unbounded service/version pair was available to exercise")


# ── Upper bounds: a patched release inside a keyed line ─────────────────────

def test_a_release_at_or_past_its_fix_is_not_reported():
    with seed_only():
        # A matrix key names a whole line, which is too coarse for any CVE patched
        # within that line. `fixed_in` is the bound; without it Samba 4.6.16 and
        # MySQL 5.5.62 were both asserted vulnerable to bugs they carry the patch for.
        m = active_matrix()
        checked = 0
        for svc, table in m.items():
            for key, entries in table.items():
                for entry in entries:
                    fixed_in = entry.get("fixed_in")
                    if not fixed_in:
                        continue
                    checked += 1
                    got = _ids(lookup_cves(svc, fixed_in))
                    assert entry["cve"] not in got, (
                        f"{svc} {fixed_in} is the fixing release and must not be reported "
                        f"vulnerable to {entry['cve']}"
                    )
                    # And anything after it.
                    later = fixed_in + ".99"
                    assert entry["cve"] not in _ids(lookup_cves(svc, later)), (
                        f"{svc} {later} is past the fix for {entry['cve']}"
                    )
        assert checked > 0, "no entry in the matrix declares a fixing release"


def test_a_release_before_the_fix_is_still_reported():
    with seed_only():
        # The bound must not silence the versions that are genuinely affected.
        m = active_matrix()
        checked = 0
        for svc, table in m.items():
            for key, entries in table.items():
                for entry in entries:
                    fixed_in = entry.get("fixed_in")
                    if not fixed_in:
                        continue
                    parts = fixed_in.split(".")
                    if not parts[-1].isdigit() or int(parts[-1]) == 0:
                        continue
                    earlier = ".".join(parts[:-1] + [str(int(parts[-1]) - 1)])
                    assert entry["cve"] in _ids(lookup_cves(svc, earlier)), (
                        f"{svc} {earlier} is before the fix for {entry['cve']} and must "
                        "still be reported"
                    )
                    checked += 1
        assert checked > 0


def test_a_distribution_suffix_does_not_break_the_comparison():
    # Banners routinely carry one: "4.6.16-Debian", "5.5.62-0ubuntu0.14.04.1".
    m = active_matrix()
    for svc, table in m.items():
        for key, entries in table.items():
            for entry in entries:
                fixed_in = entry.get("fixed_in")
                if not fixed_in:
                    continue
                assert entry["cve"] not in _ids(lookup_cves(svc, fixed_in + "-Debian")), (
                    f"a distribution suffix on {fixed_in} defeated the fixed_in bound"
                )
                return
    raise AssertionError("no bounded entry was available to exercise")


def test_a_digit_glued_onto_a_key_is_a_different_version():
    # "5.09" is not in the "5.0" line, though it starts with those characters.
    # This is what separates a component-aware prefix from a string prefix.
    m = active_matrix()
    for svc, table in m.items():
        for key in table:
            if not table[key] or not key[-1].isdigit():
                continue
            probe = key + "9"
            if probe in table or any(probe.startswith(k + ".") for k in table):
                continue
            assert lookup_cves(svc, probe) == [], (
                f"{svc} {probe} must not match the {key} line"
            )
            return
    raise AssertionError("no suitable version key was available to exercise")


def test_a_banner_that_names_the_service_with_extra_words_still_matches():
    # Banners are not canonical: "apache httpd" and "apache" are one daemon.
    # Service matching stays deliberately loose; only the version is strict.
    m = active_matrix()
    svc = next(iter(m))
    key = next(iter(m[svc]))
    if not m[svc][key]:
        return
    assert lookup_cves(f"{svc} httpd", key), (
        f"a banner naming '{svc}' with extra words should still reach its version table"
    )


# ── Every result states how it was matched ──────────────────────────────────

def test_every_result_records_how_the_version_was_matched():
    with seed_only():
        # Without this a report cannot tell a reader whether a version matched
        # exactly or by line, which is the difference between a fact and an
        # inference.
        m = active_matrix()
        seen = 0
        for svc, table in m.items():
            for key in table:
                for entry in lookup_cves(svc, key):
                    assert entry.get("version_match") in ("exact", "version_prefix"), entry
                    seen += 1
        assert seen > 0


def test_no_result_lists_the_same_cve_twice():
    # Two service keys can point at one advisory; the report must not count it
    # twice in its severity rollup.
    m = active_matrix()
    for svc, table in m.items():
        for key in table:
            ids = _ids(lookup_cves(svc, key))
            assert len(ids) == len(set(ids)), f"{svc} {key} returned duplicates: {ids}"


# ── Absence and isolation ───────────────────────────────────────────────────

def test_a_missing_service_or_version_returns_nothing():
    assert lookup_cves(None, "1.0") == []
    assert lookup_cves("redis", None) == []
    assert lookup_cves("", "") == []
    assert lookup_cves("definitely-not-a-real-daemon", "1.2.3") == []


def test_a_result_is_a_copy_and_never_aliases_the_matrix():
    with seed_only():
        # Up to 100 scan threads annotate these entries. The matrix is module-level
        # global state; handing out references made every emitted finding alias it.
        m = active_matrix()
        svc = next(iter(m))
        key = next(iter(m[svc]))
        first = lookup_cves(svc, key)
        if not first:
            return
        first[0]["cve"] = "MUTATED"
        first[0]["severity"] = "MUTATED"
        second = lookup_cves(svc, key)
        assert second[0]["cve"] != "MUTATED", "lookup_cves handed back a reference into the matrix"
        assert m[svc][key][0].get("version_match") is None, (
            "annotating a result wrote back into the shared matrix"
        )


def test_case_is_not_significant_in_a_banner():
    with seed_only():
        m = active_matrix()
        svc = next(iter(m))
        key = next(iter(m[svc]))
        if not m[svc][key]:
            return
        assert _ids(lookup_cves(svc.upper(), key.upper())) == _ids(lookup_cves(svc, key))


# ---------------------------------------------------------------------------
# A refresh may only ever ADD coverage.
#
# `active_matrix()` used to return a downloaded snapshot *instead of* the seed.
# Measured against a real NVD pull on 2026-10-01, that lost 14 of the seed's 23
# entries, because NVD's version-pinned results simply do not contain them:
#
#     openssl 1.0.1 -> CVE-2014-0160  Heartbleed
#     apache 2.4.49 -> CVE-2021-41773 path traversal -> RCE
#     apache 2.4.50 -> CVE-2021-42013 path traversal -> RCE
#     iis 6.0/7.5   -> CVE-2017-7269  WebDAV RCE
#     redis 5.0     -> CVE-2022-0543  Lua sandbox escape
#     ... and nine more
#
# The pull reported `age_days: 0` and `stale: false` while doing it, so the
# report would have looked *more* authoritative while detecting less. That is
# the exact failure this project is built to prevent, so these tests hold the
# merge in place.
# ---------------------------------------------------------------------------

def _snapshot_without_openssl():
    """A snapshot shaped like NVD's real answer: broad, but missing the seed's."""
    return {
        "nginx": {"1.18.0": [{"cve": "CVE-2021-23017", "severity": "CRITICAL",
                              "description": "Resolver off-by-one."}]},
        "postfix": {"3.4.0": [{"cve": "CVE-2023-51764", "severity": "MEDIUM",
                               "description": "SMTP smuggling."}]},
    }


def test_a_snapshot_never_removes_a_seed_entry():
    merged = _merge_matrix(CVE_MATRIX, _snapshot_without_openssl())
    for product, versions in CVE_MATRIX.items():
        assert product in merged, f"snapshot dropped seed product {product}"
        for version, entries in versions.items():
            assert version in merged[product], f"dropped {product} {version}"
            kept = {e["cve"] for e in merged[product][version]}
            for entry in entries:
                assert entry["cve"] in kept, f"dropped {entry['cve']}"


def test_heartbleed_survives_a_snapshot_that_has_no_openssl():
    """The single most recognisable finding this tool can make."""
    merged = _merge_matrix(CVE_MATRIX, _snapshot_without_openssl())
    assert "CVE-2014-0160" in {e["cve"] for e in merged["openssl"]["1.0.1"]}


def test_merge_adds_what_the_seed_does_not_have():
    merged = _merge_matrix(CVE_MATRIX, _snapshot_without_openssl())
    assert "postfix" in merged
    assert "CVE-2023-51764" in {e["cve"] for e in merged["postfix"]["3.4.0"]}
    assert "CVE-2021-23017" in {e["cve"] for e in merged["nginx"]["1.18.0"]}


def test_the_same_cve_id_is_not_listed_twice():
    """A report that lists one CVE twice is a report nobody trusts the count in."""
    dup = {"openssl": {"1.0.1": [{"cve": "CVE-2014-0160", "severity": "HIGH",
                                 "description": "NVD wording."}]}}
    merged = _merge_matrix(CVE_MATRIX, dup)
    entries = [e for e in merged["openssl"]["1.0.1"] if e["cve"] == "CVE-2014-0160"]
    assert len(entries) == 1
    # The seed's own entry is the one kept: it is hand-curated and keyed to the
    # version string the scanner actually reads off a banner.
    assert entries[0]["severity"] == "CRITICAL"


def test_merge_does_not_mutate_the_seed():
    before = copy.deepcopy(CVE_MATRIX)
    _merge_matrix(CVE_MATRIX, {"openssl": {"1.0.1": [
        {"cve": "CVE-9999-0001", "severity": "LOW", "description": "x"}]}})
    assert CVE_MATRIX == before, "the seed was edited in place"


def test_active_matrix_merges_rather_than_replaces():
    """The integration path, with the snapshot loader standing in for a real pull."""
    import cve_feed
    original = cve_feed.load_snapshot
    cve_feed.load_snapshot = lambda force=False: {
        "matrix": _snapshot_without_openssl()}
    try:
        m = active_matrix()
        assert "CVE-2014-0160" in {e["cve"] for e in m["openssl"]["1.0.1"]}
        assert "postfix" in m
    finally:
        cve_feed.load_snapshot = original


def test_lookup_still_finds_heartbleed_with_a_snapshot_in_force():
    """End to end: what a scan would actually report for an OpenSSL 1.0.1 banner."""
    import cve_feed
    original = cve_feed.load_snapshot
    cve_feed.load_snapshot = lambda force=False: {
        "matrix": _snapshot_without_openssl()}
    try:
        assert "CVE-2014-0160" in _ids(lookup_cves("openssl", "1.0.1"))
    finally:
        cve_feed.load_snapshot = original


def test_every_seed_product_is_updatable():
    """`openssl` and `iis` were in the seed but absent from the update list.

    So the two OpenSSL CVEs and both IIS WebDAV RCEs could never be refreshed,
    no matter how often the operator ran an update.
    """
    from cve_feed import tracked_products
    tracked = set(tracked_products())
    missing = sorted(set(CVE_MATRIX) - tracked)
    assert not missing, f"seed products no update can cover: {missing}"


def test_describe_source_counts_the_merged_set_not_the_snapshot():
    import cve_feed
    original = cve_feed.load_snapshot
    snap = _snapshot_without_openssl()
    cve_feed.load_snapshot = lambda force=False: {
        "matrix": snap, "generated_at": "2026-10-01T00:00:00+00:00",
        "source": "NVD CVE API 2.0", "entry_count": 2,
    }
    try:
        info = describe_source()
        merged = _merge_matrix(CVE_MATRIX, snap)
        expected = sum(len(v) for versions in merged.values() for v in versions.values())
        assert info["entry_count"] == expected, (
            f"reported {info['entry_count']}, in force {expected}")
        assert info["product_count"] == len(merged)
        # Said out loud, because this string is printed in the method appendix.
        assert info["origin"] == "snapshot+seed"
        assert "merged over the built-in seed" in info["source"]
    finally:
        cve_feed.load_snapshot = original


def test_the_merged_matrix_is_not_rebuilt_on_every_lookup():
    """Merging deepcopies the seed; `lookup_cves` is called per service per host.

    Measured at 0.195 s per merge against a 41,596-entry snapshot, so without the
    cache a LAN sweep paid that for every lookup and the matrix-derived tests in
    this file took eleven minutes. Identity is the assertion: a second call must
    hand back the very same object, not an equal one.
    """
    import cve_feed
    from scanner import cve_db
    original = cve_feed.load_snapshot
    snap = {"matrix": _snapshot_without_openssl()}
    cve_feed.load_snapshot = lambda force=False: snap
    cve_db._ACTIVE_CACHE["snapshot"] = None
    try:
        first = active_matrix()
        assert active_matrix() is first, "the merge was recomputed"
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None


def test_a_reloaded_snapshot_invalidates_the_cache():
    """Serving stale CVE data would be worse than being slow, so a new snapshot
    object must rebuild rather than hit."""
    import cve_feed
    from scanner import cve_db
    original = cve_feed.load_snapshot
    cve_db._ACTIVE_CACHE["snapshot"] = None
    try:
        cve_feed.load_snapshot = lambda force=False: {
            "matrix": {"postfix": {"3.4.0": [{"cve": "CVE-1111-1111",
                                             "severity": "LOW", "description": "x"}]}}}
        assert "CVE-1111-1111" in {e["cve"] for e in active_matrix()["postfix"]["3.4.0"]}
        # A different snapshot object, with different contents.
        cve_feed.load_snapshot = lambda force=False: {
            "matrix": {"postfix": {"3.4.0": [{"cve": "CVE-2222-2222",
                                             "severity": "LOW", "description": "y"}]}}}
        ids = {e["cve"] for e in active_matrix()["postfix"]["3.4.0"]}
        assert "CVE-2222-2222" in ids, "a reloaded snapshot was served from cache"
        assert "CVE-1111-1111" not in ids
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None


def test_a_release_letter_orders_within_its_patch_level():
    """OpenSSL numbers patch releases with a letter, and it is not noise.

    Dropping it made `1.0.1g` compare equal to `1.0.1`, so a host on 1.0.1f was
    read as sitting at the fixing release and **Heartbleed went unreported** —
    the single most recognisable finding this tool can make.
    """
    from scanner.cve_db import _version_tuple as vt
    assert vt("1.0.1") < vt("1.0.1a") < vt("1.0.1f") < vt("1.0.1g") < vt("1.0.2")
    assert _is_fixed("1.0.1g", "1.0.1g") is True
    assert _is_fixed("1.0.1f", "1.0.1g") is False, "a vulnerable release read as patched"


def test_a_packaging_suffix_is_still_noise():
    """The opposite case, and the reason the letter rule has to be narrow.

    `4.6.16-Debian` is upstream 4.6.16 with a distribution tag; treating the tag
    as a release ordinal would put it above 4.6.16 and un-exclude a patched host.
    """
    from scanner.cve_db import _version_tuple as vt
    assert vt("4.6.16-Debian") == vt("4.6.16")
    assert _is_fixed("4.6.16-Debian", "4.6.4") is True
    for noisy in ("1.2.3+deb11u1", "1.2.3~rc1", "1.2.3-1ubuntu2"):
        assert vt(noisy) == vt("1.2.3"), noisy


def test_a_seed_entry_is_immune_to_a_downloaded_fix_bound():
    """The seed is a floor, and the absence of a `fixed_in` on it is deliberate.

    Found the hard way: NVD carries Heartbleed as a range over line `1.0` fixed in
    `1.0.1g`. Applying that bound to the seed's own `openssl 1.0.1` entry made
    CVE-2014-0160 stop being reported altogether — a downloaded bound deleting the
    most famous curated finding in the file.
    """
    with _with_snapshot({"openssl": {
        "1.0": [{"cve": "CVE-2014-0160", "severity": "CRITICAL",
                 "description": "range", "fixed_in": "1.0.1g"}],
    }}):
        assert "CVE-2014-0160" in _ids(lookup_cves("openssl", "1.0.1")),             "a snapshot bound was applied to the seed's own entry"
        # The snapshot's own entry still carries its bound, so a patched host in
        # that line is still excluded.
        assert "CVE-2014-0160" not in _ids(lookup_cves("openssl", "1.0.1g"))


# -- OpenSSH portable releases ------------------------------------------------
#
# Every OpenSSH a LAN audit meets is the portable build, and it announces itself
# as "OpenSSH_8.9p1". The matcher compared "8.9p1" against the key "8.9" with
# `startswith("8.9.")`, which is False, so no OpenSSH advisory could match the
# version string the scanner actually reads: `lookup_cves("OpenSSH", "8.9p1")`
# was [] while "8.9" returned two CVEs.

def test_an_openssh_portable_release_matches_its_base_version():
    with seed_only():
        plain = _ids(lookup_cves("OpenSSH", "8.2"))
        assert "CVE-2020-15778" in plain, "premise: the seed keys this CVE to 8.2"
        assert _ids(lookup_cves("OpenSSH", "8.2p1")) == plain
        hit = lookup_cves("OpenSSH", "8.2p1")[0]
        assert hit["version_match"] == "exact", hit


def test_a_portable_suffix_does_not_widen_the_match():
    with seed_only():
        # 8.20p1 is not in the 8.2 line, and 18.2p1 is not 8.2.
        assert "CVE-2020-15778" not in _ids(lookup_cves("OpenSSH", "8.20p1"))
        assert "CVE-2020-15778" not in _ids(lookup_cves("OpenSSH", "18.2p1"))


def test_the_portable_number_orders_releases_against_a_fix_bound():
    from scanner.cve_db import _version_tuple as vt
    assert vt("9.3p1") < vt("9.3p2") < vt("9.4p1")
    assert vt("9.3") < vt("9.3p1")
    assert _is_fixed("9.3p2", "9.3p2") is True
    assert _is_fixed("9.3p1", "9.3p2") is False, "a vulnerable portable release read as patched"
    with _with_snapshot({"openssh": {
        "9.3": [{"cve": "CVE-2099-0001", "severity": "HIGH",
                 "description": "range", "fixed_in": "9.3p2"}],
    }}):
        assert "CVE-2099-0001" in _ids(lookup_cves("OpenSSH", "9.3p1"))
        assert "CVE-2099-0001" not in _ids(lookup_cves("OpenSSH", "9.3p2"))


def test_a_distribution_build_is_qualified_rather_than_dropped():
    """`OpenSSH_8.2p1 Ubuntu-4ubuntu0.5` may carry backported fixes.

    The upstream version still matched, so the advisory is kept; but it is
    marked the way an OS-inferred advisory is, so the rule set reports it at
    SUSPECTED with the reason stated, not at LIKELY as if the version settled it.
    """
    with seed_only():
        banner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
        hits = lookup_cves("OpenSSH", "8.2p1", banner=banner)
        hit = next(c for c in hits if c["cve"] == "CVE-2020-15778")
        assert hit["inferred"] is True, hit
        assert hit["possibly_backported"] is True, hit
        assert "Ubuntu" in hit["basis"] and "backport" in hit["basis"], hit["basis"]
        # The same version from an unpackaged build is a plain banner match.
        plain = lookup_cves("OpenSSH", "8.2p1", banner="SSH-2.0-OpenSSH_8.2p1")
        assert all(not c.get("inferred") for c in plain), plain


def test_known_packaging_tags_are_recognised_and_nothing_else_is():
    from scanner.cve_db import distro_packager
    assert distro_packager("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6") == "Ubuntu"
    assert distro_packager("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3") == "Debian"
    assert distro_packager("Apache/2.4.6 (CentOS)") == "CentOS"
    assert distro_packager("Apache/2.4.49 (Unix)") is None
    assert distro_packager("SSH-2.0-OpenSSH_8.9p1") is None
    assert distro_packager("") is None and distro_packager(None) is None


def test_iis_advisories_match_only_the_releases_they_affect():
    """IIS 6.0 matched nothing while 7.5 and 10.0 were accused.

    CVE-2017-7269 is IIS 6.0 WebDAV only, and sat in an `iis` table that the
    "microsoft-iis" lookup never reached. CVE-2021-31166 is HTTP.sys on two
    Windows 10 releases, which "Microsoft-IIS/10.0" cannot identify.
    """
    with seed_only():
        assert "CVE-2017-7269" in _ids(lookup_cves("Microsoft-IIS", "6.0"))
        assert "CVE-2017-7269" not in _ids(lookup_cves("Microsoft-IIS", "7.5"))
        assert "CVE-2021-31166" not in _ids(lookup_cves("Microsoft-IIS", "10.0"))


def test_an_exact_service_key_does_not_hide_the_others_that_match():
    # A snapshot written before `iis` was merged into `microsoft-iis` still has it.
    with _with_snapshot({"iis": {"8.0": [{"cve": "CVE-TEST-0008", "severity": "HIGH",
                                          "description": "d"}]}}):
        assert "CVE-TEST-0008" in _ids(lookup_cves("Microsoft-IIS", "8.0"))


def test_heartbleed_is_found_on_the_lettered_releases_it_affects():
    """The key `1.0.1` matched only a bare "1.0.1"; every real banner says
    "1.0.1e" or "1.0.1f", so Heartbleed was never reported from one."""
    with seed_only():
        for vulnerable in ("1.0.1", "1.0.1a", "1.0.1e", "1.0.1f", "1.0.1e-fips"):
            assert "CVE-2014-0160" in _ids(lookup_cves("OpenSSL", vulnerable)), vulnerable
        for patched in ("1.0.1g", "1.0.1u", "1.0.1t-fips", "1.0.2", "1.0.10"):
            assert "CVE-2014-0160" not in _ids(lookup_cves("OpenSSL", patched)), patched
        # The 1.0.2 advisory is bounded the same way now that letters reach it.
        assert "CVE-2016-2107" in _ids(lookup_cves("OpenSSL", "1.0.2g"))
        assert "CVE-2016-2107" not in _ids(lookup_cves("OpenSSL", "1.0.2k"))


def test_a_release_letter_joins_a_line_only_for_products_that_use_them():
    # Elsewhere a letter can mark a pre-release: "2.4.49b" is not Apache 2.4.49.
    assert _version_match("1.0.1f", "1.0.1", letter_releases=True) == "version_prefix"
    assert _version_match("1.0.1f", "1.0.1") is None
    assert _version_match("1.0.10", "1.0.1", letter_releases=True) is None
    with seed_only():
        assert lookup_cves("Apache", "2.4.49b") == []


def test_a_kibana_advisory_is_not_filed_against_elasticsearch():
    with seed_only():
        assert "CVE-2018-17246" not in _ids(lookup_cves("Elasticsearch", "6.4.2"))


def test_a_distribution_packaging_flaw_is_inferred_not_asserted():
    """CVE-2022-0543 exists only in Debian/Ubuntu's Redis packages, and Redis
    INFO names no distribution, so a version match cannot establish it."""
    with seed_only():
        hit = next(c for c in lookup_cves("Redis", "5.0.7") if c["cve"] == "CVE-2022-0543")
        assert hit["inferred"] is True, hit
        assert "Debian" in hit["description"] and "Ubuntu" in hit["description"], hit
        assert hit.get("basis"), hit
        # A distro banner adds the backport caveat without losing that reason.
        tagged = next(c for c in lookup_cves("Redis", "5.0.7", banner="redis 5.0.7 (Debian)")
                      if c["cve"] == "CVE-2022-0543")
        assert "packaging could not be established" in tagged["basis"], tagged["basis"]
        assert "backport" in tagged["basis"], tagged["basis"]


def test_no_finding_carries_exploit_instructions():
    """An audit report states the flaw and its risk, not how to use it.

    Findings used to carry an `exploit` block -- a Metasploit module and a
    copy-ready attack command per CVE -- which the UI offered to copy to the
    clipboard with the target's address filled in.
    """
    from scanner import cve_db
    assert not hasattr(cve_db, "EXPLOIT_SUGGESTIONS")
    assert not hasattr(cve_db, "lookup_exploits")
    with seed_only():
        seen = 0
        for svc, table in active_matrix().items():
            for key in table:
                for hit in lookup_cves(svc, key, banner="Apache/2.4.41 (Ubuntu)"):
                    assert "exploit" not in hit, (svc, key, hit)
                    seen += 1
        assert seen > 0
    for port in (445, 3389):
        for hit in cve_db.infer_os_cves("Windows 6.1 build 7601", port):
            assert "exploit" not in hit, hit


# -- A version that names only a line cannot be placed inside it -----------------
#
# "Apache/2.4", "Samba 4.6", "MySQL 5.5": the banner gives the line and not the
# release. Padded with zeros, "2.4" read as 2.4.0 -- the oldest release of the
# line -- so every advisory ever fixed inside 2.4 was asserted at its own
# severity. Measured before the fix: Samba 4.6 drew CVE-2017-7494 (fixed in
# 4.6.4), MySQL 5.5 CVE-2012-2122 (fixed in 5.5.24), Elasticsearch 1.4
# CVE-2015-1427 (fixed in 1.4.3), and "Apache 2.4" a range fixed in 2.4.52.

def test_a_line_only_version_is_not_matched_against_a_fix_inside_the_line():
    with seed_only():
        for svc, ver, cve in (("samba", "4.6", "CVE-2017-7494"),
                              ("mysql", "5.5", "CVE-2012-2122"),
                              ("elasticsearch", "1.4", "CVE-2015-1427")):
            assert cve not in _ids(lookup_cves(svc, ver)), (svc, ver)
        # The full release before the fix is still reported.
        assert "CVE-2017-7494" in _ids(lookup_cves("samba", "4.6.2"))
        assert "CVE-2012-2122" in _ids(lookup_cves("mysql", "5.5.20"))


def test_a_line_only_version_is_not_matched_against_a_range_inside_the_line():
    with _with_snapshot({"apache": {"2.4": [
            {"cve": "CVE-2021-44790", "severity": "CRITICAL", "description": "mod_lua",
             "fixed_in": "2.4.52", "affected_from": "2.4.0"}]}}):
        assert "CVE-2021-44790" not in _ids(lookup_cves("apache", "2.4"))
        assert "CVE-2021-44790" in _ids(lookup_cves("apache", "2.4.51"))
        assert "CVE-2021-44790" not in _ids(lookup_cves("apache", "2.4.52"))


def test_a_line_with_no_fix_inside_it_still_matches_the_bare_line():
    # Redis 5.0 carries no fix bound: the whole line is affected, so the line
    # version is enough. (It is a Debian packaging flaw, inferred either way.)
    with seed_only():
        assert "CVE-2022-0543" in _ids(lookup_cves("redis", "5.0"))


def test_a_two_part_openssh_release_is_a_release_not_a_line():
    # OpenSSH 3.6 is a release of its own; 3.6.1 followed it.
    with _with_snapshot({"openssh": {"3.6": [
            {"cve": "CVE-2003-0190", "severity": "MEDIUM", "description": "range",
             "fixed_in": "3.6.1"}]}}):
        assert "CVE-2003-0190" in _ids(lookup_cves("openssh", "3.6"))
        assert "CVE-2003-0190" not in _ids(lookup_cves("openssh", "3"))


# -- Advisories a server banner cannot speak to ----------------------------------

def test_the_ssh_agent_advisory_is_no_longer_in_the_seed():
    # CVE-2023-38408 is a flaw in the client's ssh-agent. It was keyed to 9.1
    # and reported HIGH against every host whose sshd said 9.1.
    ids = {e["cve"] for versions in CVE_MATRIX.values() for v in versions.values() for e in v}
    assert "CVE-2023-38408" not in ids
    with seed_only():
        assert lookup_cves("openssh", "9.1") == []


def test_a_client_side_openssh_advisory_from_a_snapshot_is_not_matched():
    with _with_snapshot({"openssh": {"8.4": [
            {"cve": "CVE-2020-14145", "severity": "MEDIUM", "fixed_in": "8.5",
             "description": "The client side in OpenSSH 5.7 through 8.4 has an Observable Discrepancy."},
            {"cve": "CVE-2023-51385", "severity": "MEDIUM", "fixed_in": "9.6",
             "description": "In ssh in OpenSSH before 9.6, OS command injection might occur if a user name has shell metacharacters."},
            {"cve": "CVE-2021-41617", "severity": "HIGH", "fixed_in": "8.8",
             "description": "sshd in OpenSSH 6.2 through 8.x before 8.8 fails to correctly initialize supplemental groups."},
    ]}}):
        ids = _ids(lookup_cves("openssh", "8.4p1"))
        assert "CVE-2021-41617" in ids, "a server-side sshd flaw is still reported"
        assert "CVE-2020-14145" not in ids and "CVE-2023-51385" not in ids, ids


def test_a_client_flaw_named_by_the_clients_own_wording_is_not_matched():
    """CVE-2025-26465 is ssh, the client, accepting a server's key when its
    VerifyHostKeyDNS option is on, and CVE-2026-35386 a user name on ssh's
    command line expanded through "%" in ssh_config. Neither was read as the
    client's, so once ranges were compared across lines the first was reported
    on every sshd from 6.9 to 9.8 and the second on every one from 10.0 to
    10.2. Each is tried with a server's wording too, so the range is shown to
    match and only the wording decides."""
    cases = (
        ("CVE-2025-26465", {"versionStartIncluding": "6.9", "versionEndIncluding": "9.8"},
         "A flaw in OpenSSH when the VerifyHostKeyDNS option is enabled lets a machine in the "
         "middle impersonate a server.", ("7.4p1", "8.9p1", "9.6p1")),
        ("CVE-2026-35386", {"versionStartIncluding": "10.0", "versionEndExcluding": "10.3"},
         "In OpenSSH before 10.3, a user name on the command line can run commands, given a "
         "non-default use of % in ssh_config.", ("10.1p1", "10.2p1")),
        ("CVE-2007-4752", {"versionStartIncluding": "4.0", "versionEndExcluding": "4.7"},
         "ssh in OpenSSH before 4.7 uses a trusted X11 cookie when an untrusted one cannot be "
         "created.", ("4.3p2", "4.5p1")),
        ("CVE-2011-4327", {"versionStartIncluding": "5.0", "versionEndExcluding": "5.8p2"},
         "ssh-keysign in OpenSSH before 5.8p2 runs a helper with open file descriptors.",
         ("5.3p1", "5.8p1")),
    )
    for cve_id, bounds, text, versions in cases:
        client = _nvd_snapshot("openssh", "openbsd:openssh", cve_id, bounds, description=text)
        server = _nvd_snapshot("openssh", "openbsd:openssh", cve_id, bounds,
                               description="A flaw in sshd in OpenSSH.")
        for version in versions:
            with _with_snapshot(server):
                assert cve_id in _ids(lookup_cves("OpenSSH", version)), (cve_id, version, "server")
            with _with_snapshot(client):
                assert cve_id not in _ids(lookup_cves("OpenSSH", version)), (cve_id, version)


def test_client_flaws_no_safe_wording_marks_are_named_by_id():
    """scp writing where a malicious server tells it to (CVE-2004-0175) or the
    client keeping known_hosts in plain text (CVE-2005-2666) cannot be read off
    the wording: "malicious servers" is also in CVE-2002-0083, open to "local
    users or remote malicious servers", and sshd reads known_hosts for
    host-based authentication. So the client-only ones are named."""
    from scanner.cve_db import _CLIENT_SIDE_CVES
    named = _CLIENT_SIDE_CVES["openssh"]
    assert len(named) == 9, sorted(named)
    for cve_id in sorted(named):
        with _with_snapshot({"openssh": {"3.0": [
                {"cve": cve_id, "severity": "MEDIUM", "description": "A flaw."},
                {"cve": "CVE-2099-0083", "severity": "MEDIUM", "description": "A flaw."}]}}):
            ids = _ids(lookup_cves("OpenSSH", "3.0p1"))
            assert "CVE-2099-0083" in ids and cve_id not in ids, (cve_id, ids)
    with _with_snapshot({"openssh": {"3.0": [
            {"cve": "CVE-2002-0083", "severity": "CRITICAL", "fixed_in": "3.1",
             "description": "Off-by-one error in the channel code of OpenSSH 2.0 through 3.0.2 "
                            "allows local users or remote malicious servers to gain privileges."}]}}):
        assert "CVE-2002-0083" in _ids(lookup_cves("OpenSSH", "3.0p1"))


#: Client-only advisories named in v2.1.3, each given a lower bound, and worded
#: close to the advisory's own text: no wording rule reads them as the
#: client's. With the sshd banners whose range each covers.
_NAMED_BEFORE_THEY_MATCH = (
    ("CVE-2024-39894", {"versionStartIncluding": "9.5", "versionEndExcluding": "9.8"},
     "OpenSSH 9.5 through 9.7 before 9.8 sometimes allows timing attacks against echo-off "
     "password entry (e.g., for su and Sudo) because of an ObscureKeystrokeTiming logic error.",
     (("OpenSSH", "9.6p1"), ("OpenSSH", "9.7p1"), ("OpenSSH_for_Windows", "9.5"))),
    ("CVE-2019-6110", {"versionStartIncluding": "7.0", "versionEndIncluding": "7.9"},
     "In OpenSSH 7.9, due to accepting and displaying arbitrary stderr output from the server, "
     "a malicious server (or Man-in-The-Middle attacker) can manipulate the client output.",
     (("OpenSSH", "7.4p1"), ("OpenSSH", "7.4"))),
    ("CVE-2021-36368", {"versionStartIncluding": "8.2", "versionEndExcluding": "8.9"},
     "An issue was discovered in OpenSSH before 8.9. If a client is using public-key "
     "authentication with agent forwarding but without -oLogLevel=verbose, and an attacker has "
     "silently modified the server to support the None authentication option, then the user "
     "cannot determine whether FIDO authentication is going to confirm.",
     (("OpenSSH", "8.4p1"), ("OpenSSH", "8.7"))),
)


def test_client_only_advisories_given_a_lower_bound_are_not_matched_on_an_sshd():
    """
    Idea 1 of the review of v2.1.2. CVE-2024-39894 (the client's
    ObscureKeystrokeTiming), CVE-2019-6110 (the scp client showing a server's
    stderr as sent) and CVE-2021-36368 (agent forwarding and FIDO) are the
    client's, and nothing in their wording says so to a rule. None is in the
    snapshot the review read, so none is matched today; given a lower bound,
    each was matched on every sshd in its range. Beside each: the same range
    and wording under another id, which is matched, so the id is what decides;
    and a server advisory naming agent forwarding too, which still is.
    """
    server = _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2025-32728",
                           {"versionStartIncluding": "7.4", "versionEndExcluding": "10.0"},
                           description="In sshd in OpenSSH before 10.0, the DisableForwarding directive "
                                       "does not adhere to the documentation stating that it disables X11 "
                                       "and agent forwarding.")
    for cve_id, bounds, text, hosts in _NAMED_BEFORE_THEY_MATCH:
        table = {}
        for snap in (_nvd_snapshot("openssh", "openbsd:openssh", cve_id, bounds, description=text),
                     _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2099-0001", bounds, description=text),
                     server):
            for key, entries in snap["openssh"].items():
                table.setdefault(key, []).extend(entries)
        with _with_snapshot({"openssh": table}):
            for service, version in hosts:
                ids = _ids(lookup_cves(service, version, banner=f"SSH-2.0-{service}_{version}"))
                assert cve_id not in ids, (cve_id, service, version, ids)
                assert "CVE-2099-0001" in ids, (cve_id, service, version, "not in the range", ids)
                assert "CVE-2025-32728" in ids, (cve_id, service, version, "a server flaw dropped", ids)


def test_the_servers_own_wording_is_not_read_as_the_clients():
    from scanner.cve_db import _not_server_evidence
    for text in (
            "sshd in OpenSSH 6.2 through 8.x before 8.8 fails to initialize supplemental groups.",
            "OpenSSH before 9.3p2 mishandles a Match block in a non-default sshd_config.",
            "Off-by-one error in the channel code of OpenSSH 2.0 through 3.0.2 allows local users "
            "or remote malicious servers to gain privileges.",
            "A pre-authentication integer overflow if a client or server is configured to use a "
            "crafted XMSS key.",
            "scp in OpenSSH through 8.3p1 allows command injection in the scp.c toremote function."):
        entry = {"cve": "CVE-2099-0001", "description": text}
        assert not _not_server_evidence("openssh", entry, "SSH-2.0-OpenSSH_9.6p1"), text


def test_a_windows_only_advisory_needs_a_windows_banner():
    with seed_only():
        assert "CVE-2019-0232" not in _ids(lookup_cves("tomcat", "9.0.0"))
        assert "CVE-2019-0232" not in _ids(lookup_cves("tomcat", "9.0.0", banner="Apache-Coyote/1.1 (Ubuntu)"))
        assert "CVE-2019-0232" in _ids(lookup_cves("tomcat", "9.0.0", banner="Apache Tomcat (Win64)"))
    # A snapshot entry with no platform field is read from its description.
    with _with_snapshot({"apache": {"2.4": [
            {"cve": "CVE-2099-0001", "severity": "HIGH", "fixed_in": "2.4.60",
             "description": "Apache HTTP Server on Windows allows UNC path SSRF."}]}}):
        assert "CVE-2099-0001" not in _ids(lookup_cves("apache", "2.4.58", banner="Apache/2.4.58 (Unix)"))
        assert "CVE-2099-0001" in _ids(lookup_cves("apache", "2.4.58", banner="Apache/2.4.58 (Win64)"))
    # "on Windows and Linux" is not platform-bound.
    with _with_snapshot({"apache": {"2.4": [
            {"cve": "CVE-2099-0003", "severity": "HIGH", "fixed_in": "2.4.60",
             "description": "A flaw in Apache HTTP Server on Windows and Linux."}]}}):
        assert "CVE-2099-0003" in _ids(lookup_cves("apache", "2.4.58", banner="Apache/2.4.58 (Unix)"))


def test_the_feed_records_a_windows_only_configuration():
    import cve_feed
    item = {"cve": {
        "id": "CVE-2099-0002",
        "descriptions": [{"lang": "en", "value": "A flaw."}],
        "configurations": [{"operator": "AND", "nodes": [
            {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                           "versionStartIncluding": "9.0.0", "versionEndExcluding": "9.0.18"}]},
            {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]},
        ]}],
    }}
    entries = cve_feed.entries_from_cve(item, {"apache:tomcat"})
    assert entries and all(e.get("platform") == "windows" for _, e in entries), entries
    # The same CVE without the running-on node is not platform-bound.
    item["cve"]["configurations"][0]["nodes"].pop()
    item["cve"]["configurations"][0]["operator"] = "OR"
    assert all("platform" not in e for _, e in cve_feed.entries_from_cve(item, {"apache:tomcat"}))


# ── Wording a version cannot carry alone ────────────────────────────────────

def test_a_proftpd_letter_release_is_past_the_mod_copy_fix():
    """CVE-2015-3306 was fixed in ProFTPD 1.3.5a, and ProFTPD numbers patch
    releases with letters. The seed entry had no bound, so once a letter reaches
    the matcher (`lan_probe` dropped it), 1.3.5a to 1.3.5e would be reported."""
    with seed_only():
        assert "CVE-2015-3306" in _ids(lookup_cves("ProFTPD", "1.3.5"))
        for fixed in ("1.3.5a", "1.3.5b", "1.3.5c", "1.3.5d", "1.3.5e"):
            assert "CVE-2015-3306" not in _ids(lookup_cves("ProFTPD", fixed)), fixed
        # OpenSSL's letters and OpenSSH's portable numbers match as before.
        assert "CVE-2014-0160" in _ids(lookup_cves("OpenSSL", "1.0.1f"))
        assert "CVE-2014-0160" not in _ids(lookup_cves("OpenSSL", "1.0.1g"))
        assert _version_match("8.9p1", "8.9") == "exact"
        assert _version_match("1.0.1f", "1.0.1", letter_releases=True) == "version_prefix"


def test_vsftpd_234_is_inferred_and_says_why():
    """Only a copy of 2.3.4 tampered with on the download site, for a few days
    in 2011, has the backdoor. The version alone was reported at LIKELY."""
    with seed_only():
        hit, = lookup_cves("vsftpd", "2.3.4")
        assert hit["cve"] == "CVE-2011-2523"
        assert hit["inferred"] is True, hit
        assert not hit.get("possibly_backported"), hit
        assert "tampered" in hit["basis"] and "2011" in hit["basis"], hit["basis"]


# ── What a host's other ports say ──────────────────────────────────────────

class _NoIPC:
    def emit(self, *a, **k):
        pass


def _port(port, service_name, service_version, banner="", server_header=""):
    """A port entry as `scan_port` writes it, matched against the matrix in force."""
    from scanner.lan import LANScanner
    entry = {"port": port, "banner": banner}
    if server_header:
        entry["server_header"] = server_header
    entry["service_name"], entry["service_version"] = service_name, service_version
    hits = lookup_cves(service_name, service_version, banner=f"{server_header} {banner}".strip())
    hits += LANScanner(_NoIPC())._header_product_cves(server_header, service_name, service_version, hits)
    if hits:
        entry["cves"] = hits
    return entry


#: A Server header naming the web server and the OpenSSL it would use for TLS.
_APACHE_OPENSSL = "Apache/2.2.15 (Unix) OpenSSL/1.0.1e-fips"


def _web(port, header=_APACHE_OPENSSL):
    return _port(port, "Apache", "2.2.15", banner="HTTP/1.1 200 OK", server_header=header)


def _qualify(ports):
    from scanner.cve_db import qualify_host_matches
    from scanner.lan_probe import TLS_PORTS
    return qualify_host_matches(ports, TLS_PORTS)


def test_a_distribution_another_port_names_qualifies_an_untagged_banner():
    """Debian 11's nginx announces "nginx/1.18.0" and nothing more, while the sshd
    beside it says Debian. CVE-2021-23017 was reported at LIKELY, though Debian
    had backported its fix before Debian 11 shipped."""
    with seed_only():
        ports = [_port(22, "OpenSSH", "8.4p1", banner="SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3"),
                 _port(80, "nginx", "1.18.0", banner="HTTP/1.1 200 OK", server_header="nginx/1.18.0")]
        hit, = ports[1]["cves"]
        assert hit["cve"] == "CVE-2021-23017" and not hit.get("inferred"), hit
        _qualify(ports)
        hit, = ports[1]["cves"]
        assert hit["possibly_backported"] is True and hit["inferred"] is True, hit
        assert "nginx 1.18.0 without naming a distribution" in hit["basis"], hit["basis"]
        assert "OpenSSH 8.4p1 on port 22" in hit["basis"] and "Debian" in hit["basis"], hit["basis"]


def test_a_host_with_no_distribution_evidence_is_unchanged():
    with seed_only():
        ports = [_port(22, "OpenSSH", "8.4p1", banner="SSH-2.0-OpenSSH_8.4p1"),
                 _port(80, "nginx", "1.18.0", banner="HTTP/1.1 200 OK", server_header="nginx/1.18.0"),
                 _port(21, "vsftpd", "2.3.4", banner="220 (vsFTPd 2.3.4)")]
        before = copy.deepcopy(ports)
        _qualify(ports)
        assert ports == before


def test_an_openssl_named_over_plain_http_is_reported_once_on_the_tls_port():
    """"Apache/2.2.15 (Unix) OpenSSL/1.0.1e-fips" on 80 and on 443 put Heartbleed
    on port 80, which speaks no TLS, and counted the library on both ports."""
    with seed_only():
        ports = [_web(80), _web(443)]
        assert _ids(ports[0]["cves"]) == ["CVE-2014-0160"] == _ids(ports[1]["cves"])
        _qualify(ports)
        assert "cves" not in ports[0], ports[0]
        hit, = ports[1]["cves"]
        assert hit["cve"] == "CVE-2014-0160" and not hit.get("inferred"), hit


def test_an_openssl_named_over_plain_http_moves_to_a_tls_port_that_names_none():
    with seed_only():
        ports = [_web(80), {"port": 443, "banner": "HTTP/1.1 200 OK", "server_header": "Apache"}]
        _qualify(ports)
        assert "cves" not in ports[0], ports[0]
        hit, = ports[1]["cves"]
        assert hit["cve"] == "CVE-2014-0160" and hit["matched_on_port"] == 80, hit
        assert not hit.get("inferred"), hit


def test_an_openssl_with_no_tls_port_stays_on_the_plain_port_as_an_inference():
    with seed_only():
        ports = [_web(80)]
        _qualify(ports)
        hit, = ports[0]["cves"]
        assert hit["inferred"] is True and not hit.get("possibly_backported"), hit
        assert "Port 80 speaks plain HTTP" in hit["basis"], hit["basis"]
        assert "no TLS was seen on this port" in hit["basis"], hit["basis"]
        # A TLS port that names a different OpenSSL is not where this one runs.
        ports = [_web(80), _web(443, header="Apache/2.2.15 (Unix) OpenSSL/1.0.2k")]
        _qualify(ports)
        hit, = ports[0]["cves"]
        assert hit["inferred"] is True, hit
        assert "cves" not in ports[1], ports[1]


def test_the_same_openssl_on_two_tls_ports_is_counted_once():
    with seed_only():
        ports = [_web(80), _web(443), _web(8443)]
        _qualify(ports)
        assert [_ids(p.get("cves", [])) for p in ports] == [[], ["CVE-2014-0160"], []], ports
        # Apache's own advisories are not the library's, and stay where they were.
        ports = [_port(80, "Apache", "2.4.49", server_header="Apache/2.4.49 (Unix) OpenSSL/1.0.1e"),
                 _port(443, "Apache", "2.4.49", server_header="Apache/2.4.49 (Unix) OpenSSL/1.0.1e")]
        _qualify(ports)
        assert "CVE-2021-41773" in _ids(ports[0]["cves"]) and "CVE-2021-41773" in _ids(ports[1]["cves"])
        assert "CVE-2014-0160" not in _ids(ports[0]["cves"]), ports[0]


# ── Ranges that span version lines ──────────────────────────────────────────

def _nvd_snapshot(product, cpe, cve_id, *ranges, description="A described flaw."):
    """The snapshot `cve_feed` builds for one CVE given as NVD ranges on `cpe`."""
    import cve_feed
    item = {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            dict(criteria=f"cpe:2.3:a:{cpe}:*:*:*:*:*:*:*:*", vulnerable=True, **r)
            for r in ranges]}]}],
    }}
    table = {}
    for key, entry in cve_feed.entries_from_cve(item, {cpe}):
        table.setdefault(key, []).append(entry)
    return {product: table}


def test_a_range_is_matched_in_every_line_it_spans():
    """A range across OpenSSH releases, as regreSSHion's is: here 8.5p1 up to,
    not including, 9.8p1. A range is keyed to the line of its lower bound and a
    key is matched as a line, so only 8.5p1 got it, and every host from 8.7 to
    9.7p1 -- most of those affected -- did not."""
    snap = _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2099-6387",
                         {"versionStartIncluding": "8.5p1", "versionEndExcluding": "9.8p1"})
    assert len(snap["openssh"]) == 1, snap      # still one key, as before
    with _with_snapshot(snap):
        for affected in ("8.5p1", "8.7", "8.9p1", "9.2p1", "9.6p1", "9.7p1", "9.6p1-debian"):
            assert "CVE-2099-6387" in _ids(lookup_cves("OpenSSH", affected)), affected
        for clear in ("8.4p1", "9.8p1", "9.9p1", "7.4p1"):
            assert "CVE-2099-6387" not in _ids(lookup_cves("OpenSSH", clear)), clear
        hit = next(c for c in lookup_cves("OpenSSH", "9.2p1") if c["cve"] == "CVE-2099-6387")
        assert hit["version_match"] == "version_range", hit
        # A distribution build is still qualified, not asserted.
        tagged = lookup_cves("OpenSSH", "9.2p1", banner="SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
        hit = next(c for c in tagged if c["cve"] == "CVE-2099-6387")
        assert hit["possibly_backported"] is True, hit


def test_an_exclusive_lower_bound_and_an_inclusive_upper_bound_hold_across_lines():
    snap = _nvd_snapshot("nginx", "f5:nginx", "CVE-2099-1717",
                         {"versionStartExcluding": "1.18.0", "versionEndIncluding": "1.21.6"})
    with _with_snapshot(snap):
        for affected in ("1.18.1", "1.19.0", "1.20.2", "1.21.6"):
            assert "CVE-2099-1717" in _ids(lookup_cves("nginx", affected)), affected
        for clear in ("1.18.0", "1.21.7", "1.22.0", "1.16.1"):
            assert "CVE-2099-1717" not in _ids(lookup_cves("nginx", clear)), clear


def test_a_range_in_one_line_matches_as_before():
    """Apache 2.4.17 to 2.4.38 and nginx 1.20.0 to 1.20.1: the line decides, as it did."""
    apache = _nvd_snapshot("apache", "apache:http_server", "CVE-2099-0211",
                           {"versionStartIncluding": "2.4.17", "versionEndIncluding": "2.4.38"})
    with _with_snapshot(apache):
        assert _ids(lookup_cves("Apache", "2.4.17")) == ["CVE-2099-0211"]
        hit, = lookup_cves("Apache", "2.4.38")
        assert hit["version_match"] == "version_prefix", hit
        for clear in ("2.4.16", "2.4.39", "2.2.34", "2.5.0", "2.4"):
            assert "CVE-2099-0211" not in _ids(lookup_cves("Apache", clear)), clear
    nginx = _nvd_snapshot("nginx", "f5:nginx", "CVE-2099-0101",
                          {"versionStartIncluding": "1.20.0", "versionEndExcluding": "1.20.1"})
    with _with_snapshot(nginx):
        assert "CVE-2099-0101" in _ids(lookup_cves("nginx", "1.20.0"))
        assert "CVE-2099-0101" not in _ids(lookup_cves("nginx", "1.20.1"))
        assert "CVE-2099-0101" not in _ids(lookup_cves("nginx", "1.21.0"))


def test_an_openssl_range_reaches_a_later_line_with_its_letters():
    snap = _openssl_snapshot("CVE-2099-0286",
                             {"versionStartIncluding": "1.0.2", "versionEndExcluding": "1.1.1k"})
    with _with_snapshot(snap):
        for affected in ("1.0.2", "1.0.2u", "1.1.0", "1.1.0l", "1.1.1", "1.1.1j", "1.1.1j-fips"):
            assert "CVE-2099-0286" in _ids(lookup_cves("OpenSSL", affected)), affected
        for clear in ("1.1.1k", "1.1.1w", "3.0.0", "1.0.1u", "1.0.1"):
            assert "CVE-2099-0286" not in _ids(lookup_cves("OpenSSL", clear)), clear
    # The seed's own advisories are untouched by a snapshot range on another line.
    with _with_snapshot(snap):
        assert "CVE-2014-0160" in _ids(lookup_cves("OpenSSL", "1.0.1f"))
        assert "CVE-2014-0160" not in _ids(lookup_cves("OpenSSL", "1.1.0l"))


def test_what_a_range_cannot_place_is_not_matched_across_lines():
    snap = _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2099-6387",
                         {"versionStartIncluding": "8.5p1", "versionEndExcluding": "9.8p1"})
    with _with_snapshot(snap):
        # A version too coarse to place against a bound.
        assert "CVE-2099-6387" not in _ids(lookup_cves("OpenSSH", "9"))
    # A pre-release letter on a product without letter releases, and a release candidate.
    apache = _nvd_snapshot("apache", "apache:http_server", "CVE-2099-0049",
                           {"versionStartIncluding": "2.2.0", "versionEndExcluding": "2.4.50"})
    with _with_snapshot(apache):
        assert "CVE-2099-0049" in _ids(lookup_cves("Apache", "2.4.49"))
        assert "CVE-2099-0049" not in _ids(lookup_cves("Apache", "2.4.49b"))
    proftpd = _nvd_snapshot("proftpd", "proftpd:proftpd", "CVE-2099-0035",
                            {"versionStartIncluding": "1.2.0", "versionEndExcluding": "1.3.6"})
    with _with_snapshot(proftpd):
        assert "CVE-2099-0035" in _ids(lookup_cves("ProFTPD", "1.3.5e"))
        assert "CVE-2099-0035" not in _ids(lookup_cves("ProFTPD", "1.3.5rc3"))
    # A range with no upper bound stays in its own line: read literally it claims every later release.
    open_ended = _nvd_snapshot("nginx", "f5:nginx", "CVE-2099-0002", {"versionStartIncluding": "1.20.0"})
    with _with_snapshot(open_ended):
        assert "CVE-2099-0002" in _ids(lookup_cves("nginx", "1.20.2"))
        assert "CVE-2099-0002" not in _ids(lookup_cves("nginx", "1.22.1"))
    # An entry for one concrete release stays exact.
    exact = {"apache": {"2.4.49": [{"cve": "CVE-2099-4949", "severity": "HIGH",
                                     "description": "x", "exact_version": True}]}}
    with _with_snapshot(exact):
        assert "CVE-2099-4949" in _ids(lookup_cves("Apache", "2.4.49"))
        assert "CVE-2099-4949" not in _ids(lookup_cves("Apache", "2.4.50"))


def test_the_range_index_is_built_once_per_matrix():
    """`lookup_cves` runs for every service of every host in a sweep."""
    from scanner import cve_db
    snap = _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2099-6387",
                         {"versionStartIncluding": "8.5p1", "versionEndExcluding": "9.8p1"})
    with _with_snapshot(snap):
        lookup_cves("OpenSSH", "9.2p1")
        built = cve_db._RANGE_CACHE["built"]
        lookup_cves("OpenSSH", "9.3p1")
        lookup_cves("nginx", "1.18.0")
        assert cve_db._RANGE_CACHE["built"] is built
        assert built[0] is active_matrix()


# ── An upper bound NVD states inclusively ───────────────────────────────────

#: The vulnerable cpeMatch entries NVD lists for OpenSSH under CVE-2024-6387
#: (regreSSHion), in the shape its API returns them. Public data, recorded so
#: the test needs no network.
_REGRESSHION_CPE_MATCHES = [
    {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
     "versionEndExcluding": "4.4"},
    {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
     "versionStartIncluding": "8.6", "versionEndIncluding": "9.8"},
    {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:4.4:-:*:*:*:*:*:*"},
    {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*"},
    {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.6:-:*:*:*:*:*:*"},
]


def _matrix_of(product, cpe, item):
    """The snapshot matrix `cve_feed` builds from one recorded NVD record."""
    import cve_feed
    table = {}
    for key, entry in cve_feed.entries_from_cve(item, {cpe}):
        table.setdefault(key, []).append(entry)
    return {product: table}


def _regresshion():
    """The snapshot matrix for regreSSHion as NVD records it (`_REGRESSHION_CPE_MATCHES`)."""
    item = {"cve": {
        "id": "CVE-2024-6387",
        "descriptions": [{"lang": "en", "value": "A signal handler race condition in sshd."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "negate": False,
                                       "cpeMatch": _REGRESSHION_CPE_MATCHES}]}],
    }}
    return _matrix_of("openssh", "openbsd:openssh", item)


def test_regresshion_as_nvd_states_it_is_not_reported_on_the_release_that_fixed_it():
    """NVD states regreSSHion for OpenSSH as 8.6 up to and including 9.8, beside
    concrete 8.5p1 and 8.6 entries and a range below 4.4 with no lower bound.
    `fixed_in` is exclusive, so the inclusive bound arrived as 9.9, and once
    ranges were compared across lines 9.8p1 -- the release that fixed it -- was
    reported."""
    with _with_snapshot(_regresshion()):
        def kind(version):
            return {c["cve"]: c["version_match"]
                    for c in lookup_cves("OpenSSH", version)}.get("CVE-2024-6387")

        assert kind("8.5p1") == "exact"
        for version in ("8.6p1", "8.7p1", "8.9p1", "9.2p1", "9.6p1", "9.7p1"):
            assert kind(version), version
        for version in ("8.4p1", "9.8p1", "9.8p1-debian", "9.9p1"):
            assert kind(version) is None, version
        # Below 4.4 the range states no lower bound, so it is not matched.
        for version in ("4.3p2", "3.9p1"):
            assert kind(version) is None, version


def test_an_inclusive_bound_with_no_suffix_in_question_matches_as_before():
    """nginx up to and including 1.20.1: 1.20.1 is affected and 1.20.2 is not,
    in every line the range spans. Only a release that adds a suffix to the
    bound is left out: OpenSSL up to and including 1.0.2 does not place 1.0.2k,
    while 1.0.1u, below the bound's release, and 1.0.2 itself still match."""
    nginx = _nvd_snapshot("nginx", "f5:nginx", "CVE-2099-0017",
                          {"versionStartIncluding": "1.18.0", "versionEndIncluding": "1.20.1"})
    with _with_snapshot(nginx):
        for version in ("1.18.0", "1.19.6", "1.20.0", "1.20.1"):
            assert "CVE-2099-0017" in _ids(lookup_cves("nginx", version)), version
        for version in ("1.17.10", "1.20.2", "1.21.0"):
            assert "CVE-2099-0017" not in _ids(lookup_cves("nginx", version)), version
    openssl = _nvd_snapshot("openssl", "openssl:openssl", "CVE-2099-0002",
                            {"versionStartIncluding": "1.0.1", "versionEndIncluding": "1.0.2"})
    with _with_snapshot(openssl):
        for version in ("1.0.1u", "1.0.2"):
            assert "CVE-2099-0002" in _ids(lookup_cves("OpenSSL", version)), version
        assert "CVE-2099-0002" not in _ids(lookup_cves("OpenSSL", "1.0.2k"))


def test_data_written_before_inclusive_bounds_were_kept_matches_each_range_in_its_line():
    """A snapshot downloaded with v2.0.3 to v2.0.18 keeps lower bounds but reads
    `<= 9.8` and `< 9.9` alike, so comparing its ranges across lines would report
    9.8p1. Its ranges stay in their own lines, as they were matched then, until
    UPDATE NOW replaces it."""
    import cve_feed
    from scanner import cve_db
    matrix = _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2099-6387",
                           {"versionStartIncluding": "8.6", "versionEndIncluding": "9.8"})
    for entries in matrix["openssh"].values():
        for entry in entries:
            entry.pop("affected_to", None)          # not written then
    original = cve_feed.load_snapshot
    try:
        for snap in ({"schema": 2, "matrix": matrix}, {"matrix": matrix}):
            cve_feed.load_snapshot = lambda force=False, snap=snap: snap
            cve_db._ACTIVE_CACHE["snapshot"] = None
            assert "CVE-2099-6387" in _ids(lookup_cves("OpenSSH", "8.6p1")), "its own line"
            for version in ("8.9p1", "9.8p1"):
                assert "CVE-2099-6387" not in _ids(lookup_cves("OpenSSH", version)), (snap.get("schema"), version)
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None


# ── Vendor builds that name no distribution ─────────────────────────────────

#: A server flaw across OpenSSH releases, as CVE-2021-41617 is: 6.2 up to 8.8.
_SSHD_RANGE = ({"versionStartIncluding": "6.2", "versionEndExcluding": "8.8"},)


def _sshd_snapshot():
    return _nvd_snapshot("openssh", "openbsd:openssh", "CVE-2099-1617", *_SSHD_RANGE,
                         description="sshd in OpenSSH 6.2 through 8.x before 8.8 mishandles groups.")


def _hit(cve_id, service, version, banner=None):
    if banner is None:
        banner = f"SSH-2.0-{service}_{version}"
    return next((c for c in lookup_cves(service, version, banner=banner) if c["cve"] == cve_id), None)


def test_which_openssh_banners_show_a_vendors_build():
    from scanner.cve_db import vendor_build
    assert vendor_build("OpenSSH", "8.7") == "bare"
    assert vendor_build("OpenSSH", "6.6.1") == "bare"
    assert vendor_build("OpenSSH_for_Windows", "9.5") == "windows"
    assert vendor_build("OpenSSH_for_Windows", "9.5p1") == "windows"
    for name, version in (("OpenSSH", "8.7p1"), ("OpenSSH", "6.6.1p1"), ("OpenSSH", "9.6p1-debian"),
                          ("nginx", "1.18.0"), ("dropbear", "2022.83"), ("OpenSSH", ""), (None, None)):
        assert vendor_build(name, version) is None, (name, version)


def test_an_openssh_release_with_no_portable_number_is_qualified_not_asserted():
    """"OpenSSH_8.7", "OpenSSH_8.0" and "OpenSSH_7.4" are what Red Hat
    Enterprise Linux 9, 8 and 7, and the distributions built from them, send,
    and OpenBSD's own sshd sends its release the same way. Both fix flaws
    without changing the version and neither banner names a distribution, so a
    match was plain, at LIKELY: regreSSHion was HIGH at LIKELY on every RHEL
    9-family host. The reason given has to be true whoever built it."""
    with _with_snapshot(_sshd_snapshot()):
        for version in ("7.4", "8.0", "8.7", "6.6.1"):
            hit = _hit("CVE-2099-1617", "OpenSSH", version)
            assert hit["possibly_backported"] is True and hit["inferred"] is True, hit
            assert f"OpenSSH {version} with no portable number such as p1" in hit["basis"], hit["basis"]
            assert "OpenBSD" in hit["basis"] and "Red Hat" in hit["basis"], hit["basis"]
            assert "may already carry the fix" in hit["basis"], hit["basis"]
        # A portable build is a plain match, as before.
        for version in ("7.4p1", "8.0p1", "8.7p1", "6.6.1p1"):
            hit = _hit("CVE-2099-1617", "OpenSSH", version)
            assert not hit.get("inferred") and not hit.get("possibly_backported"), hit
        # A distribution the banner names is the reason, not the missing number.
        hit = _hit("CVE-2099-1617", "OpenSSH", "7.4", banner="SSH-2.0-OpenSSH_7.4 FreeBSD-20170903")
        assert "packaged by FreeBSD" in hit["basis"] and "no portable number" not in hit["basis"], hit
    with _with_snapshot(_regresshion()):
        hit = _hit("CVE-2024-6387", "OpenSSH", "8.7")
        assert hit["possibly_backported"] is True and hit["version_match"] == "version_range", hit


def test_openssh_for_windows_is_qualified_as_microsofts_build():
    """"OpenSSH_for_Windows_9.5" is Microsoft's port, which Windows ships and
    Microsoft updates; its version names the OpenSSH release the port is based
    on, not its patch level. regreSSHion was HIGH at LIKELY on it."""
    with _with_snapshot(_regresshion()):
        for version in ("9.5", "9.5p1", "8.6"):
            hit = _hit("CVE-2024-6387", "OpenSSH_for_Windows", version)
            assert hit["possibly_backported"] is True and hit["inferred"] is True, hit
            assert f"OpenSSH for Windows {version}, Microsoft's port of OpenSSH" in hit["basis"], hit["basis"]
            assert "Red Hat" not in hit["basis"], hit["basis"]


def test_a_bare_openssh_release_on_an_inclusive_bound_is_not_placed_against_it():
    """OpenBSD's own 9.8 is the release that fixed regreSSHion, and NVD's "up
    to and including 9.8" took it in; qualified, it would still be reported. A
    release with no portable number can also be 9.8p1 with the number left out,
    as Red Hat's builds leave it, so the bound places it no better than 9.8p1,
    which it has not placed since v2.1.0."""
    with _with_snapshot(_regresshion()):
        assert _hit("CVE-2024-6387", "OpenSSH", "9.8") is None
        assert _hit("CVE-2024-6387", "OpenSSH", "9.8p1") is None
        assert _hit("CVE-2024-6387", "OpenSSH_for_Windows", "9.8") is None
        for version in ("8.6", "8.7", "9.3", "9.7"):
            assert _hit("CVE-2024-6387", "OpenSSH", version), version


def test_a_vendor_build_keeps_its_reason_and_names_no_distribution_for_the_host():
    """A host's other port naming a distribution does not qualify a bare
    release a second time; and a bare release names no distribution, so it
    says nothing of the nginx beside it, which OpenBSD may serve as well."""
    with _with_snapshot(_sshd_snapshot()):
        ports = [_port(22, "OpenSSH", "8.7", banner="SSH-2.0-OpenSSH_8.7"),
                 _port(80, "Apache", "2.4.37", banner="HTTP/1.1 200 OK",
                       server_header="Apache/2.4.37 (Red Hat Enterprise Linux)")]
        _qualify(ports)
        hit = next(c for c in ports[0]["cves"] if c["cve"] == "CVE-2099-1617")
        assert hit["basis"].count("no portable number") == 1 and "port 80" not in hit["basis"], hit["basis"]
        ports = [_port(22, "OpenSSH", "8.7", banner="SSH-2.0-OpenSSH_8.7"),
                 _port(80, "nginx", "1.18.0", banner="HTTP/1.1 200 OK", server_header="nginx/1.18.0")]
        _qualify(ports)
        hit = next(c for c in ports[1]["cves"] if c["cve"] == "CVE-2021-23017")
        assert not hit.get("inferred") and not hit.get("possibly_backported"), hit


# ── A fix the advisory's own text names ─────────────────────────────────────

def test_the_releases_a_description_names_as_fixed():
    """What NVD's own wording names as fixed, and the wording found in real
    advisories that only looks like it: each of the last group named a release
    that was affected, another vendor's package, or half a version."""
    from scanner.cve_db import _named_fixes
    cases = {
        "nginx before versions 1.15.6, 1.14.1 has a vulnerability": ("1.15.6", "1.14.1"),
        "OpenSSL before 0.9.8zh, 1.0.1 before 1.0.1t, and 1.0.2 before 1.0.2h": ("0.9.8zh", "1.0.1t", "1.0.2h"),
        "Exim 4.85 through 4.92 (fixed in 4.92.1) allows": ("4.92.1",),
        "Apache HTTP Server 2.4.x prior to 2.4.52.": ("2.4.52",),
        "OpenSSH before 9.8p1 has a race.": ("9.8p1",),
        # A line, a release candidate, a wildcard and a version that is not a fix name none.
        "Samba 4.x before 4.5.x": (),
        "ProFTPD before 1.3.5rc3": (),
        "builds before 2.4.* are affected": (),
        "A flaw in OpenSSH 9.8.": (),
        "": (),
        # A two-part release is as often a line, which is affected.
        "Apache 1.3 from 1.3.28, 2.0.46 and other versions before 2.0.59, and 2.2, when RewriteEngine is enabled":
            ("2.0.59",),
        "PostgreSQL versions before 13.2 and 12.6 allow": (),
        # Another vendor's package, and the versions before a range named as affected.
        "MySQL through 5.5.51; Percona Server before 5.5.51-38.2, and 5.7.x before 5.7.14-8": (),
        "OpenSSL 0.9.8c-1 up to versions before 0.9.8g-9 on Debian-based operating systems": (),
        "This issue affects Apache Tomcat: from 8.5.0 through 8.5.100, from before 7.0.0.": (),
    }
    for text, expected in cases.items():
        assert _named_fixes(text) == expected, (text, _named_fixes(text))
    # A description a snapshot cut (`cve_feed.DESCRIPTION_KEPT`) can end in half a version.
    import cve_feed
    head = "x" * (cve_feed.DESCRIPTION_KEPT - len(" prior to 6.0.")) + " prior to 6.0."
    assert len(head) == cve_feed.DESCRIPTION_KEPT and _named_fixes(head) == (), _named_fixes(head)
    head = "x" * (cve_feed.DESCRIPTION_KEPT - len(" prior to 7.0.1")) + " prior to 7.0.1"
    assert _named_fixes(head) == (), _named_fixes(head)
    assert _named_fixes("MongoDB v7.0 versions prior to 7.0.1.") == ("7.0.1",), "an uncut text keeps it"


def test_a_range_is_not_matched_in_a_line_its_own_description_says_was_fixed():
    """NVD gives CVE-2018-16845 for nginx as 1.1.3 up to 1.15.6, while its own
    description says "before versions 1.15.6, 1.14.1": 1.14.1 fixed the 1.14
    branch. Compared across lines, 1.14.1 and 1.14.2 were reported."""
    nginx = _nvd_snapshot("nginx", "f5:nginx", "CVE-2018-16845",
                          {"versionStartIncluding": "1.1.3", "versionEndExcluding": "1.15.6"},
                          description="nginx before versions 1.15.6, 1.14.1 has a vulnerability in "
                                      "the ngx_http_mp4_module.")
    with _with_snapshot(nginx):
        for affected in ("1.1.3", "1.10.3", "1.12.2", "1.13.12", "1.14.0", "1.15.5"):
            assert "CVE-2018-16845" in _ids(lookup_cves("nginx", affected)), affected
        for clear in ("1.14.1", "1.14.2", "1.15.6", "1.16.1"):
            assert "CVE-2018-16845" not in _ids(lookup_cves("nginx", clear)), clear
    # A release that begins the next clause is affected, not fixed: 1.21.0 is in "1.21.0 before 1.21.3".
    nginx = _nvd_snapshot("nginx", "f5:nginx", "CVE-2099-0023",
                          {"versionStartIncluding": "1.0.0", "versionEndExcluding": "1.21.3"},
                          description="nginx before 1.20.2, 1.21.0 before 1.21.3 mishandles a header.")
    with _with_snapshot(nginx):
        for affected in ("1.19.10", "1.20.1", "1.21.0", "1.21.2"):
            assert "CVE-2099-0023" in _ids(lookup_cves("nginx", affected)), affected
        for clear in ("1.20.2", "1.21.3"):
            assert "CVE-2099-0023" not in _ids(lookup_cves("nginx", clear)), clear
    # OpenSSL's series are whole releases: 1.0.1t fixed 1.0.1, and says nothing of 1.0.2g.
    openssl = _nvd_snapshot("openssl", "openssl:openssl", "CVE-2099-2107",
                            {"versionStartIncluding": "0.9.8", "versionEndExcluding": "1.0.2h"},
                            description="OpenSSL before 0.9.8zh, 1.0.1 before 1.0.1t, and 1.0.2 "
                                        "before 1.0.2h mishandles a padding check.")
    with _with_snapshot(openssl):
        for affected in ("1.0.1", "1.0.1s", "1.0.2", "1.0.2g"):
            assert "CVE-2099-2107" in _ids(lookup_cves("OpenSSL", affected)), affected
        for clear in ("1.0.1t", "1.0.1u", "1.0.2h"):
            assert "CVE-2099-2107" not in _ids(lookup_cves("OpenSSL", clear)), clear
    # Only across lines. In the line a range is keyed to, its own bound decides,
    # as before: two MySQL advisories name MariaDB's releases beside MySQL's,
    # and MySQL 5.5.51 and 5.5.52 are affected whatever MariaDB 5.5.51 fixed.
    mysql = _nvd_snapshot("mysql", "oracle:mysql", "CVE-2099-6662",
                          {"versionStartIncluding": "5.5.0", "versionEndIncluding": "5.5.52"},
                          description="Oracle MySQL through 5.5.52; MariaDB before 5.5.51 allow local users "
                                      "to create arbitrary configurations.")
    with _with_snapshot(mysql):
        for affected in ("5.5.50", "5.5.51", "5.5.52"):
            assert "CVE-2099-6662" in _ids(lookup_cves("MySQL", affected)), affected
        assert "CVE-2099-6662" not in _ids(lookup_cves("MySQL", "5.5.53"))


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
