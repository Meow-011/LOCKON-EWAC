"""Tests for CVE provenance.

    python engine/tests/test_cve_provenance.py
    python -m pytest engine/tests/test_cve_provenance.py

The snapshot age is what lets a reader judge how much a CVE finding is worth,
so it has to be computed, stated and degraded honestly. Nothing here touches
the network.
"""
import contextlib
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cve_feed  # noqa: E402


# ── CVE provenance ──────────────────────────────────────────────────────────

@contextlib.contextmanager
def no_snapshot():
    """Run with no downloaded snapshot in force, whatever this machine has.

    `describe()` reads the real `_data_dir()`, so a test asserting the *builtin*
    branch passes only on a machine where nobody has ever run a successful CVE
    update. Two tests below did exactly that, and they went red the first time a
    snapshot actually landed in `%LOCALAPPDATA%` — a failure that says nothing
    about the code under test. An empty temp directory makes the premise
    explicit instead of inherited from the environment.
    """
    original = cve_feed._data_dir
    cached = cve_feed._snapshot_cache
    with tempfile.TemporaryDirectory() as d:
        cve_feed._data_dir = lambda: d
        cve_feed._snapshot_cache = None
        try:
            yield
        finally:
            cve_feed._data_dir = original
            cve_feed._snapshot_cache = cached


def test_age_and_staleness_are_computed_from_the_snapshot_date():
    with no_snapshot():
        fresh = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
        info = cve_feed.describe(seed_entry_count=10, seed_generated_at=fresh)
        assert info["age_days"] == 3
        assert info["stale"] is False

        old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
        info = cve_feed.describe(seed_entry_count=10, seed_generated_at=old)
        assert info["age_days"] == 400
        assert info["stale"] is True


def test_unknown_date_is_treated_as_stale():
    """Failing closed: data of unknown vintage must not read as current."""
    with no_snapshot():
        info = cve_feed.describe(seed_entry_count=10, seed_generated_at=None)
        assert info["age_days"] is None
        assert info["stale"] is True


def test_description_always_states_its_coverage_limits():
    info = cve_feed.describe(seed_entry_count=10, seed_generated_at=None)
    assert info["coverage_note"]
    # The report must never be able to imply full NVD coverage.
    assert "not evidence" in info["coverage_note"].lower()


def test_save_and_load_roundtrip(monkeypatch=None):
    """A saved snapshot takes precedence over the seed and reports its own date."""
    with tempfile.TemporaryDirectory() as d:
        original = cve_feed._data_dir
        cve_feed._data_dir = lambda: d
        cve_feed._snapshot_cache = None
        try:
            matrix = {"apache": {"2.4.49": [{"cve": "CVE-2021-41773", "severity": "CRITICAL", "description": "x"}]}}
            info = cve_feed.save_snapshot(matrix, source="unit-test")
            assert info["origin"] == "snapshot"
            assert info["entry_count"] == 1
            assert info["stale"] is False  # just generated

            cve_feed._snapshot_cache = None
            loaded = cve_feed.load_snapshot(force=True)
            assert loaded["matrix"] == matrix
            assert loaded["source"] == "unit-test"
        finally:
            cve_feed._data_dir = original
            cve_feed._snapshot_cache = None


def test_corrupt_snapshot_degrades_to_the_seed():
    """A broken file must not take the engine down at import time."""
    with tempfile.TemporaryDirectory() as d:
        original = cve_feed._data_dir
        cve_feed._data_dir = lambda: d
        cve_feed._snapshot_cache = None
        try:
            with open(os.path.join(d, "cve_snapshot.json"), "w", encoding="utf-8") as f:
                f.write("{ this is not json")
            assert cve_feed.load_snapshot(force=True) is None
            info = cve_feed.describe(seed_entry_count=27, seed_generated_at="2023-12-31T00:00:00+00:00")
            assert info["origin"] == "builtin"
            assert info["entry_count"] == 27
        finally:
            cve_feed._data_dir = original
            cve_feed._snapshot_cache = None


def test_snapshot_missing_matrix_is_rejected():
    with tempfile.TemporaryDirectory() as d:
        original = cve_feed._data_dir
        cve_feed._data_dir = lambda: d
        cve_feed._snapshot_cache = None
        try:
            with open(os.path.join(d, "cve_snapshot.json"), "w", encoding="utf-8") as f:
                json.dump({"schema": 1, "generated_at": "2026-01-01T00:00:00+00:00"}, f)
            assert cve_feed.load_snapshot(force=True) is None
        finally:
            cve_feed._data_dir = original
            cve_feed._snapshot_cache = None


def test_lookup_returns_copies_not_shared_state():
    """The matrix is read by up to 100 scan threads; findings must not alias it."""
    from scanner.cve_db import lookup_cves, CVE_MATRIX
    first = lookup_cves("apache", "2.4.49")
    assert first, "expected a seeded match"
    first[0]["description"] = "MUTATED BY CALLER"
    first[0]["injected"] = True

    second = lookup_cves("apache", "2.4.49")
    assert second[0]["description"] != "MUTATED BY CALLER"
    assert "injected" not in second[0]
    # And the module-level matrix itself is untouched.
    assert all("injected" not in e for v in CVE_MATRIX["apache"].values() for e in v)


# ── NVD extraction ──────────────────────────────────────────────────────────
#
# The pull used to ask NVD for `keywordSearch=apache` and file every version
# literal it found under `apache`, without checking the CPE described Apache. It
# produced, against the real API:
#
#     apache 2.4.6  -> CVE-2004-0700  "mod_ssl before 2.8.19"
#     apache 2.4.29 -> CVE-2004-0492  "mod_proxy in Apache 1.3.25 to 1.3.31"
#
# and a cPanel advisory filed under `apache`. 2.4.6 is stock RHEL/CentOS 7, so
# that is a false HIGH in an ordinary report. These tests run against recorded
# payload shapes, with no network.

APACHE = {"apache:http_server"}


def _cve(cve_id, nodes, severity="HIGH", text="A described flaw."):
    return {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": text}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": severity}}]},
        "configurations": [{"nodes": nodes}],
    }}


def _match(criteria, vulnerable=True, **bounds):
    m = {"criteria": criteria, "vulnerable": vulnerable}
    m.update(bounds)
    return m


def test_a_cpe_for_another_product_is_ignored():
    """The whole defect in one assertion: NVD returns a CVE when *any* of its
    configurations matches, and the others describe different software."""
    item = _cve("CVE-2004-0490", [{"cpeMatch": [
        _match("cpe:2.3:a:cpanel:cpanel:9.1.0_r85:*:*:*:*:*:*:*"),
    ]}])
    assert cve_feed.entries_from_cve(item, APACHE) == []


def test_only_the_asked_for_product_is_kept_from_a_mixed_cve():
    item = _cve("CVE-2021-41773", [{"cpeMatch": [
        _match("cpe:2.3:a:cpanel:cpanel:9.2:*:*:*:*:*:*:*"),
        _match("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
    ]}])
    got = cve_feed.entries_from_cve(item, APACHE)
    assert [k for k, _ in got] == ["2.4.49"]


def test_a_concrete_cpe_version_becomes_an_exact_key():
    item = _cve("CVE-2021-41773", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
    ]}])
    (key, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert key == "2.4.49"
    assert "fixed_in" not in entry      # an exact version needs no upper bound
    assert entry["severity"] == "HIGH"


def test_a_range_becomes_a_line_key_with_a_fixed_in():
    item = _cve("CVE-2022-31813", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionStartIncluding="2.4.0", versionEndExcluding="2.4.54"),
    ]}])
    (key, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert key == "2.4"
    assert entry["fixed_in"] == "2.4.54"


def test_the_release_after_a_lettered_version_is_the_next_letter():
    # Bumping the digits made "<= 1.0.2u" into "< 1.0.3", so 1.0.2v onwards
    # were read as affected.
    assert cve_feed._next_version_after("1.0.2u") == "1.0.2v"
    assert cve_feed._next_version_after("0.9.8z") == "0.9.8za"
    assert cve_feed._next_version_after("8.9p1") == "8.9p2"
    # Plain dotted versions are unchanged.
    assert cve_feed._next_version_after("2.4.52") == "2.4.53"
    assert cve_feed._next_version_after("2.4") == "2.5"


def _pulled(items, product="apache"):
    """The matrix `fetch_from_nvd` would save for `items`, with no network or disk."""
    saved = (cve_feed._fetch_cpe_items, cve_feed.save_snapshot)
    captured = {}
    cve_feed._fetch_cpe_items = lambda get, cpe, before_request=None: (items, None)
    cve_feed.save_snapshot = lambda matrix, **kw: captured.setdefault("matrix", matrix)
    try:
        cve_feed.fetch_from_nvd(products=[product])
    finally:
        cve_feed._fetch_cpe_items, cve_feed.save_snapshot = saved
    return captured["matrix"]


#: One CVE NVD describes twice on the same line: as the concrete version 2.4
#: and as the range 2.4.0 up to 2.4.54. Both land on key "2.4".
_TWICE = _cve("CVE-2099-2400", [{"cpeMatch": [
    _match("cpe:2.3:a:apache:http_server:2.4:*:*:*:*:*:*:*"),
    _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
           versionStartIncluding="2.4.0", versionEndExcluding="2.4.54"),
]}])


def test_a_range_is_not_dropped_because_an_exact_entry_came_first():
    """The bucket was deduplicated on the CVE id alone, so the range-derived
    entry for the same key was discarded and only "exactly 2.4" survived -- a
    host on 2.4.50 lost the advisory."""
    bucket = _pulled([_TWICE])["apache"]["2.4"]
    shapes = sorted((e.get("exact_version", False), e.get("fixed_in")) for e in bucket)
    assert shapes == [(False, "2.4.54"), (True, None)], bucket


def test_the_kept_range_reaches_a_lookup():
    from scanner import cve_db
    matrix = _pulled([_TWICE])
    original = cve_feed.load_snapshot
    cve_feed.load_snapshot = lambda force=False: {"matrix": matrix}
    cve_db._ACTIVE_CACHE["snapshot"] = None
    try:
        ids = [c["cve"] for c in cve_db.lookup_cves("Apache", "2.4.50")]
        fixed = [c["cve"] for c in cve_db.lookup_cves("Apache", "2.4.54")]
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None
    assert "CVE-2099-2400" in ids, ids
    assert "CVE-2099-2400" not in fixed, fixed


def test_an_inclusive_upper_bound_is_converted_exactly():
    """`<= 2.4.53` and `fixed_in` are different claims; one bump reconciles them."""
    item = _cve("CVE-2022-0001", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionStartIncluding="2.4.0", versionEndIncluding="2.4.53"),
    ]}])
    (_, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert entry["fixed_in"] == "2.4.54"


def test_a_range_with_no_lower_bound_is_skipped():
    """"Everything before 1.21.0" spans an unknown number of lines.

    Anchoring such a range on its *upper* bound produced an entry that excluded
    its own line: nginx came back keyed to `1.21` with `fixed_in: 1.21.0`, so
    every 1.21.x host was already "fixed" and the key existed only to shadow
    others. Skipping errs toward missing, which `coverage_note` declares.
    """
    item = _cve("CVE-2021-3618", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionEndExcluding="1.21.0"),
    ]}])
    assert cve_feed.entries_from_cve(item, APACHE) == []


def test_a_range_with_only_a_lower_bound_keeps_no_upper_bound():
    """An unfixed flaw: affected from here on, with nothing to exclude."""
    item = _cve("CVE-2024-0001", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionStartIncluding="2.4.50"),
    ]}])
    (key, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert key == "2.4"
    assert "fixed_in" not in entry


def _lookup_with(matrix, product, version):
    from scanner import cve_db
    original = cve_feed.load_snapshot
    snap = {"schema": cve_feed.SNAPSHOT_SCHEMA, "matrix": matrix}     # as written today
    cve_feed.load_snapshot = lambda force=False: snap
    cve_db._ACTIVE_CACHE["snapshot"] = None
    try:
        return [c["cve"] for c in cve_db.lookup_cves(product, version)]
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None


def test_a_release_before_a_range_starts_is_not_reported():
    """CVE-2019-0211 affects Apache 2.4.17 to 2.4.38. The key names only the
    line, 2.4, and the lower bound was dropped, so 2.4.10 was reported."""
    item = _cve("CVE-2019-0211", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionStartIncluding="2.4.17", versionEndIncluding="2.4.38"),
    ]}])
    (_, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert entry["affected_from"] == "2.4.17"
    assert not entry.get("affected_from_excluded")
    matrix = _pulled([item])
    assert "CVE-2019-0211" not in _lookup_with(matrix, "Apache", "2.4.10")
    assert "CVE-2019-0211" in _lookup_with(matrix, "Apache", "2.4.17")
    assert "CVE-2019-0211" in _lookup_with(matrix, "Apache", "2.4.38")
    assert "CVE-2019-0211" not in _lookup_with(matrix, "Apache", "2.4.39")


def test_an_exclusive_lower_bound_excludes_the_boundary_release():
    item = _cve("CVE-2099-0002", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionStartExcluding="2.4.20", versionEndExcluding="2.4.30"),
    ]}])
    (_, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert entry["affected_from_excluded"] is True
    matrix = _pulled([item])
    assert "CVE-2099-0002" not in _lookup_with(matrix, "Apache", "2.4.20")
    assert "CVE-2099-0002" in _lookup_with(matrix, "Apache", "2.4.21")


def test_a_snapshot_without_lower_bounds_still_matches_its_line():
    # Written before `affected_from` existed: no bound, the line match stands.
    matrix = {"apache": {"2.4": [{"cve": "CVE-2099-0003", "severity": "HIGH",
                                  "description": "d", "fixed_in": "2.4.30"}]}}
    assert "CVE-2099-0003" in _lookup_with(matrix, "Apache", "2.4.1")


def test_an_unbounded_product_wide_match_is_skipped():
    """Affecting "all versions" cannot be pinned to a build, so it is not a
    finding anyone could check. The old code skipped these too — correctly."""
    item = _cve("CVE-2020-0000", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"),
    ]}])
    assert cve_feed.entries_from_cve(item, APACHE) == []


def test_a_non_vulnerable_match_is_not_an_assertion():
    """`vulnerable: false` names the platform a flaw runs *on*, not the flaw."""
    item = _cve("CVE-2020-0001", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", vulnerable=False),
    ]}])
    assert cve_feed.entries_from_cve(item, APACHE) == []


def test_the_recorded_false_positives_cannot_come_back():
    """The two measured against the live API, by name."""
    mod_ssl = _cve("CVE-2004-0700", [{"cpeMatch": [
        _match("cpe:2.3:a:modssl:mod_ssl:2.8.18:*:*:*:*:*:*:*"),
    ]}])
    mod_proxy = _cve("CVE-2004-0492", [{"cpeMatch": [
        _match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
               versionStartIncluding="1.3.25", versionEndIncluding="1.3.31"),
    ]}])
    assert cve_feed.entries_from_cve(mod_ssl, APACHE) == [], "mod_ssl is not httpd"
    # This one *is* an httpd advisory, so it is kept — but keyed to 1.3, which is
    # where it belongs, so a 2.4.29 host never matches it.
    keys = [k for k, _ in cve_feed.entries_from_cve(mod_proxy, APACHE)]
    assert keys == ["1.3"], keys


def test_severity_prefers_the_newest_metric():
    item = {"cve": {
        "id": "CVE-2021-0001",
        "descriptions": [{"lang": "en", "value": "x"}],
        "metrics": {
            "cvssMetricV2": [{"baseSeverity": "LOW"}],
            "cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL"}}],
        },
        "configurations": [{"nodes": [{"cpeMatch": [
            _match("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")]}]}],
    }}
    (_, entry), = cve_feed.entries_from_cve(item, APACHE)
    assert entry["severity"] == "CRITICAL"


def test_every_product_an_update_pulls_has_a_cpe_name():
    """A product with no CPE name silently returns nothing, which reads as "no
    known vulnerabilities" — the failure mode that looks like success."""
    missing = [p for p in cve_feed.tracked_products()
               if p not in cve_feed._CPE_PRODUCTS]
    assert not missing, f"tracked products with no CPE mapping: {missing}"


def test_what_the_pull_could_not_establish_reaches_the_report():
    with no_snapshot():
        matrix = {"apache": {"2.4.49": [{"cve": "CVE-2021-41773",
                                         "severity": "CRITICAL", "description": "x"}]}}
        info = cve_feed.save_snapshot(
            matrix, source="unit-test",
            empty_products=["exim"], unmapped_products=["lighttpd"],
            truncated_cpes=["apache:http_server"])
        assert info["empty_products"] == ["exim"]
        assert info["unmapped_products"] == ["lighttpd"]
        # The coverage note is what the PDF prints, so the gap has to be in it.
        assert "exim" in info["coverage_note"]
        assert "lighttpd" in info["coverage_note"]
        # A snapshot that names a cut CPE and nothing more predates newest-first
        # paging, so it is missing the newest records -- and an update fixes that.
        assert "Apache httpd" in info["coverage_note"]
        assert "missing the newest" in info["coverage_note"]
        assert "apache:http_server" not in info["coverage_note"], "named as people know it"


def test_the_coverage_note_says_how_downloaded_ranges_are_matched():
    """Ranges are compared across version lines now. Which ones still cannot be
    matched decides what a report can miss, so the note says."""
    with no_snapshot():
        seed = cve_feed.describe(seed_entry_count=10, seed_generated_at=None)["coverage_note"]
        assert "comparing versions" not in seed, "the seed has no downloaded ranges"
        matrix = {"apache": {"2.4": [{"cve": "CVE-2099-1", "severity": "HIGH", "description": "x",
                                       "affected_from": "2.4.0", "fixed_in": "2.4.54"}]}}
        note = cve_feed.save_snapshot(matrix, source="unit-test")["coverage_note"]
        assert "matched by comparing versions" in note, note
        assert "no lower bound is not matched" in note, note
        assert "no upper bound only within the version line it starts in" in note, note
        assert "not evidence" in note.lower()


def test_an_inclusive_upper_bound_is_kept_beside_the_fixed_in_made_from_it():
    """NVD states regreSSHion as 8.6 up to and including 9.8. `fixed_in` is
    exclusive, so it becomes 9.9, and 9.8p1 -- the release that fixed it -- sits
    below that. The bound NVD stated is kept as `affected_to`; an exclusive
    bound, and a concrete version, have nothing to keep."""
    item = _cve("CVE-2024-6387", [{"cpeMatch": [
        _match("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
               versionStartIncluding="8.6", versionEndIncluding="9.8"),
        _match("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
               versionStartIncluding="8.6", versionEndExcluding="9.9"),
        _match("cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*"),
    ]}])
    got = {(key, e.get("fixed_in"), e.get("affected_to"), bool(e.get("exact_version")))
           for key, e in cve_feed.entries_from_cve(item, {"openbsd:openssh"})}
    assert got == {("8.5", None, None, True), ("8.6", "9.9", None, False),
                   ("8.6", "9.9", "9.8", False)}, got
    # Two claims, not one: `<= 9.8` and `< 9.9` share a `fixed_in`.
    inclusive, exclusive = (e for _, e in cve_feed.entries_from_cve(item, {"openbsd:openssh"})
                            if not e.get("exact_version"))
    assert cve_feed._claim(inclusive) != cve_feed._claim(exclusive)


def test_the_coverage_note_is_true_of_the_data_actually_loaded():
    """The note said every snapshot's ranges were compared across version lines.
    Data downloaded before this version has none compared: before v2.0.3 with no
    lower bound kept at all, and since then with no inclusive upper bound kept.
    Each says what it is, and names the button that replaces it as it reads."""
    line_only = {"cve": "CVE-2099-1", "severity": "HIGH", "description": "x", "fixed_in": "2.4.54"}
    with_lower = dict(line_only, affected_from="2.4.17")
    cases = [
        ({"schema": 2, "matrix": {"apache": {"2.4": [line_only]}}},
         "before ranges kept their lower bound", "releases before the range starts included"),
        ({"matrix": {"apache": {"2.4": [line_only]}}},
         "before ranges kept their lower bound", "releases before the range starts included"),
        ({"schema": 2, "matrix": {"apache": {"2.4": [with_lower]}}},
         "before ranges kept an inclusive upper bound", "matched only in the version line"),
    ]
    original = cve_feed.load_snapshot
    try:
        for snap, when, how in cases:
            cve_feed.load_snapshot = lambda force=False, snap=snap: snap
            note = cve_feed.describe(seed_entry_count=10)["coverage_note"]
            assert when in note and how in note, note
            assert "matched only in the version line it starts in" in note, note
            assert "UPDATE NOW (Settings, Local Data, CVE intelligence)" in note, note
            assert "comparing versions" not in note, note
            assert "no portable number" not in note and "names as fixed" not in note, note
        current = {"schema": cve_feed.SNAPSHOT_SCHEMA, "matrix": {"apache": {"2.4": [with_lower]}}}
        cve_feed.load_snapshot = lambda force=False: current
        note = cve_feed.describe(seed_entry_count=10)["coverage_note"]
        assert "matched by comparing versions" in note and "UPDATE NOW" not in note, note
        assert "such as 9.8p1 against a range up to and including 9.8" in note, note
        # A bare OpenSSH release at such a bound, and a line the advisory's text says was fixed.
        assert "an OpenSSH release reported with no portable number, such as 9.8" in note, note
        assert "names as fixed in that line" in note, note
    finally:
        cve_feed.load_snapshot = original
    # The button as the note names it: `uppercase` renders "Update now" as UPDATE NOW.
    card_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                             "src", "components", "settings", "LocalDataCard.tsx")
    with open(card_path, encoding="utf-8") as f:
        card = f.read()
    assert "'Update now'" in card and 'name="CVE intelligence"' in card and "Local Data" in card


def test_the_description_says_whether_the_loaded_ranges_are_compared():
    """Settings turns the CVE row amber with UPDATE NEEDED on `compares_ranges`
    False. It was only in the note, which the screen shows in grey, so after an
    upgrade the row stayed green over data that misses releases outside a
    range's own version line. The flag is the one `cve_db` matches by."""
    from scanner import cve_db
    line_only = {"cve": "CVE-2099-1", "severity": "HIGH", "description": "x", "fixed_in": "2.4.54"}
    with_lower = dict(line_only, affected_from="2.4.17")
    cases = [
        ({"schema": 2, "matrix": {"apache": {"2.4": [with_lower]}}}, False),
        ({"matrix": {"apache": {"2.4": [line_only]}}}, False),
        ({"schema": cve_feed.SNAPSHOT_SCHEMA, "matrix": {"apache": {"2.4": [with_lower]}}}, True),
    ]
    original = cve_feed.load_snapshot
    try:
        for snap, compared in cases:
            cve_feed.load_snapshot = lambda force=False, snap=snap: snap
            cve_db._ACTIVE_CACHE["snapshot"] = None
            assert cve_feed.describe(seed_entry_count=10)["compares_ranges"] is compared, snap
            info = cve_db.describe_source()     # what `cve_info` sends the UI
            assert info["compares_ranges"] is compared, snap
            assert cve_db.active_matrix().compares_ranges is compared, snap
    finally:
        cve_feed.load_snapshot = original
        cve_db._ACTIVE_CACHE["snapshot"] = None
    with no_snapshot():
        # The seed has no downloaded ranges; its age is what Settings warns about.
        assert cve_feed.describe(seed_entry_count=10)["compares_ranges"] is None


def test_a_release_letter_in_the_cpe_update_field_is_kept_for_products_that_use_them():
    """NVD can file a letter release in the CPE update field (`1.3.5:e`). The
    field was dropped, so an advisory for one letter release became the exact
    key `1.3.5`, and was reported against hosts on 1.3.5."""
    assert cve_feed._cpe_parts("cpe:2.3:a:proftpd:proftpd:1.3.5:e:*:*:*:*:*:*") == ("proftpd", "proftpd", "1.3.5e")
    assert cve_feed._cpe_parts("cpe:2.3:a:proftpd:proftpd:1.3.5:rc3:*:*:*:*:*:*")[2] == "1.3.5rc3"
    assert cve_feed._cpe_parts("cpe:2.3:a:proftpd:proftpd:1.3.5:-:*:*:*:*:*:*")[2] == "1.3.5"
    assert cve_feed._cpe_parts("cpe:2.3:a:openssl:openssl:1.0.1:f:*:*:*:*:*:*")[2] == "1.0.1f"
    # OpenSSH files its portable number there; its keys are the release, which 8.5p1 matches.
    assert cve_feed._cpe_parts("cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*")[2] == "8.5"
    # Nothing else in the field is a release: a beta, or a letter on a product without them.
    assert cve_feed._cpe_parts("cpe:2.3:a:openssl:openssl:1.0.1:beta1:*:*:*:*:*:*")[2] == "1.0.1"
    assert cve_feed._cpe_parts("cpe:2.3:a:apache:http_server:2.4.49:b:*:*:*:*:*:*")[2] == "2.4.49"
    # A range's version field stays what it was.
    assert cve_feed._cpe_parts("cpe:2.3:a:proftpd:proftpd:*:*:*:*:*:*:*:*")[2] == "*"


def test_an_advisory_for_one_proftpd_letter_release_is_not_filed_against_another():
    item = _cve("CVE-2099-3306", [{"cpeMatch": [
        _match("cpe:2.3:a:proftpd:proftpd:1.3.5:e:*:*:*:*:*:*")]}])
    (key, entry), = cve_feed.entries_from_cve(item, {"proftpd:proftpd"})
    assert key == "1.3.5e" and entry["exact_version"] is True, (key, entry)
    matrix = {"proftpd": {key: [entry]}}
    assert "CVE-2099-3306" in _lookup_with(matrix, "ProFTPD", "1.3.5e")
    assert "CVE-2099-3306" not in _lookup_with(matrix, "ProFTPD", "1.3.5")
    assert "CVE-2099-3306" not in _lookup_with(matrix, "ProFTPD", "1.3.5d")


def test_a_cut_is_described_by_what_was_loaded_and_from_when():
    with no_snapshot():
        matrix = {"mysql": {"8.0": [{"cve": "CVE-2024-1", "severity": "HIGH", "description": "x"}]}}
        info = cve_feed.save_snapshot(
            matrix, source="unit-test", truncated_cpes=["oracle:mysql"],
            truncation=[{"cpe": "oracle:mysql", "total": 1912, "loaded": 1000,
                         "oldest_loaded": "2018-04-19"}])
        note = info["coverage_note"]
        assert "MySQL: the newest 1,000 of 1,912 NVD records were loaded" in note
        assert "before 2018-04-19" in note
        assert "missing the newest" not in note


class _FakeNvd:
    """NVD for one CPE: `total` records, oldest first, as the real API pages them."""

    def __init__(self, total):
        self.total = total
        self.starts = []

    def __call__(self, url):
        import urllib.parse
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        start, size = int(q["startIndex"][0]), int(q["resultsPerPage"][0])
        self.starts.append(start)
        stop = min(start + size, self.total)
        return {"totalResults": self.total, "vulnerabilities": [
            {"cve": {"id": f"CVE-{i}", "published": f"{2000 + i // 100:04d}-01-01T00:00:00"}}
            for i in range(start, stop)]}


def test_a_cpe_under_the_cap_is_read_whole_and_in_order():
    nvd = _FakeNvd(450)
    items, cut = cve_feed._fetch_cpe_items(nvd, "oracle:mysql")
    assert cut is None
    assert len(items) == 450 and nvd.starts == [0, 200, 400]


def test_a_cpe_over_the_cap_keeps_the_newest_not_the_oldest():
    """The cap used to drop the newest records: MySQL stopped at 2021."""
    cap = cve_feed._MAX_PAGES_PER_CPE * cve_feed._RESULTS_PER_PAGE
    nvd = _FakeNvd(cap + 912)
    items, cut = cve_feed._fetch_cpe_items(nvd, "oracle:mysql")
    ids = {it["cve"]["id"] for it in items}
    assert len(items) == cap
    assert f"CVE-{cap + 911}" in ids, "the newest record is kept"
    assert "CVE-0" not in ids, "the oldest is what the cap drops"
    assert cut == {"cpe": "oracle:mysql", "total": cap + 912, "loaded": cap,
                   "oldest_loaded": "2009-01-01"}
    # One page to learn the total, then the cap's worth from the end.
    assert nvd.starts[0] == 0 and len(nvd.starts) == cve_feed._MAX_PAGES_PER_CPE + 1


def test_every_request_is_paced():
    calls = []
    cve_feed._fetch_cpe_items(_FakeNvd(450), "oracle:mysql", before_request=lambda: calls.append(1))
    assert len(calls) == 3


def test_an_update_reports_the_data_in_force_as_the_next_start_will():
    """`cve_update_complete` carried the download's own count and `cve_info`,
    from the next start on, the count with the seed under it. A sweep's archive
    records the figure, so one data set had two sizes."""
    import threading
    import time
    from ipc.handler import IPCHandler
    from scanner import cve_db

    entry = {"cve": "CVE-2099-1", "severity": "HIGH", "description": "x", "exact_version": True}
    handler = object.__new__(IPCHandler)
    emitted = []
    handler.emit = lambda event, data=None: emitted.append((event, data))
    fetch = cve_feed.fetch_from_nvd
    with no_snapshot():
        cve_feed.fetch_from_nvd = lambda emit=None, api_key=None: cve_feed.save_snapshot(
            {"apache": {"9.9.9": [entry]}}, source="test")
        try:
            before = set(threading.enumerate())
            handler._handle_update_cve_db({})
            for t in set(threading.enumerate()) - before:
                t.join(10)
            deadline = time.monotonic() + 10
            while len(emitted) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            handler._handle_get_cve_info({})
        finally:
            cve_feed.fetch_from_nvd = fetch
    cve_db._ACTIVE_CACHE["snapshot"] = None
    assert [e for e, _ in emitted] == ["cve_update_started", "cve_update_complete", "cve_info"], emitted
    done, info = emitted[1][1], emitted[2][1]
    assert done == info, (done, info)
    assert done["entry_count"] == cve_db._seed_entry_count() + 1
    assert done["origin"] == "snapshot+seed"


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn(); print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name); print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name); print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
