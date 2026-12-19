"""Tests that the app's hot queries use an index.

    python engine/tests/test_query_plans.py
    python -m pytest engine/tests/test_query_plans.py

This lives on the engine side because it needs nothing but `sqlite3` and the
migration files. The TypeScript suites run against a stubbed `plugin-sql` and
cannot see a query plan at all.

Why it exists.

Six of the seven queries the application runs most were full table scans,
measured with EXPLAIN QUERY PLAN against the real schema. Three separate causes:

  * `UPPER(col) = UPPER(?)` cannot use an ordinary index on `col`. Three
    lookups did this — WPS measurement writes, evidence-by-BSSID and
    clients-by-BSSID (the clients table was dropped in migration 020) — defensively, because `access_points.bssid` is a
    BINARY-collated TEXT PRIMARY KEY and nothing in the schema stops `AA:BB`
    and `aa:bb` being two different access points. Worse, two indexes existed
    *specifically* to serve those queries and could never be used by them, so
    they were pure write cost.
  * `idx_findings_subject` leads with `subject_type`, so filtering on
    `subject_id` alone could not use it — and that is the query the Findings
    view runs.
  * `audit_log` was indexed on `ts`, `decision` and `command`, but not on
    `scope_id`, the one column the audit-trail export filters by.

A WPS scan (since removed) returning 300 access points against an inventory
of 5,000 was 1.5 million row reads. These assert the plans directly, so a future schema
change that silently reintroduces a scan fails here instead of being discovered
as "the app got slow".
"""
import glob
import os
import sqlite3
import sys
import tempfile

MIGRATIONS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "src-tauri", "migrations",
)



def _db():
    """A fresh database with every migration applied, the way sqlx applies them."""
    d = tempfile.mkdtemp()
    con = sqlite3.connect(os.path.join(d, "plans.db"))
    for f in sorted(glob.glob(os.path.join(MIGRATIONS_DIR, "*.sql"))):
        con.executescript("BEGIN;" + open(f, encoding="utf-8").read() + ";COMMIT;")
    return con


def _plan(con, sql):
    return " | ".join(r[3] for r in con.execute("EXPLAIN QUERY PLAN " + sql))


def _assert_indexed(con, label, sql):
    plan = _plan(con, sql)
    assert plan.startswith("SEARCH") or "COVERING INDEX" in plan, (
        f"{label} is not using an index:\n    {plan}"
    )
    return plan


def _assert_no_temp_btree(con, label, sql):
    plan = _plan(con, sql)
    assert "TEMP B-TREE" not in plan, (
        f"{label} still needs a temporary sort:\n    {plan}"
    )


# ── The case-insensitive lookups ───────────────────────────────────────────

def test_case_insensitive_access_point_writes_use_an_index():
    # `saveApLocation` runs one of these per located access point. The WPS scan's
    # `recordWpsMeasurements`, the first writer of this shape, went with the scan.
    con = _db()
    _assert_indexed(
        con, "saveApLocation",
        "UPDATE access_points SET latitude = 1 WHERE UPPER(bssid) = UPPER('AA:BB')",
    )
    con.close()


def test_evidence_by_bssid_uses_an_index():
    con = _db()
    _assert_indexed(
        con, "getEvidenceForBssid",
        "SELECT * FROM evidence_files WHERE UPPER(bssid) = UPPER('AA:BB')",
    )
    con.close()


def test_the_evidence_link_lookup_uses_an_index():
    # `linkEvidenceToFindings`, which runs once per distinct AP subject on every
    # assessment write.
    con = _db()
    _assert_indexed(
        con, "linkEvidenceToFindings",
        "SELECT id FROM evidence_files WHERE UPPER(bssid) = 'AA:BB' ORDER BY id",
    )
    con.close()


def test_an_ordinary_index_cannot_serve_an_upper_query():
    # The premise. If this ever stops being true, the expression indexes are
    # unnecessary and should go, because every index costs write throughput.
    con = _db()
    con.execute("CREATE TABLE _probe (v TEXT)")
    con.execute("CREATE INDEX _probe_plain ON _probe(v)")
    plan = _plan(con, "SELECT * FROM _probe WHERE UPPER(v) = 'X'")
    assert plan.startswith("SCAN"), f"expected a scan, got: {plan}"
    con.close()


# ── The columns the app filters on ─────────────────────────────────────────

def test_findings_by_subject_uses_an_index_and_needs_no_sort():
    con = _db()
    sql = "SELECT * FROM findings WHERE subject_id = 'AA:BB' ORDER BY risk_score DESC"
    _assert_indexed(con, "getFindings by subject", sql)
    # The index carries the ordering, so the temp b-tree sort is gone too.
    _assert_no_temp_btree(con, "getFindings by subject", sql)
    con.close()


def test_the_audit_export_filter_uses_an_index():
    con = _db()
    _assert_indexed(
        con, "getAuditLogForScope",
        "SELECT * FROM audit_log WHERE scope_id = 1 ORDER BY ts DESC",
    )
    con.close()


def test_distinct_bssids_per_mission_is_index_only():
    # Replay and the coverage figures do this over `scan_logs`, the
    # highest-volume table.
    con = _db()
    plan = _plan(con, "SELECT DISTINCT bssid FROM scan_logs WHERE mission_id = 'M'")
    assert "COVERING INDEX" in plan, f"expected an index-only scan, got: {plan}"
    assert "TEMP B-TREE" not in plan, f"still sorting: {plan}"
    con.close()


# ── Reading a whole mission ───────────────────────────────────────────────
#
# Opening a mission reads all its readings, and the coverage figures and the
# replay read them again. Without `sqlite_stat1` the planner chose
# `idx_scan_mission_bssid` for `mission_id = ?`, which fetches the rows one
# network at a time from all over the table: on a made-up mission of 338,460
# readings each of these took about a second, against a fifth of that through
# `idx_scan_mission_time`, which holds them in the order they were written.
# The queries below are the app's, in `wardrivingDB.ts`, `coverageDB.ts` and
# `report/replay.ts`.

def _assert_by_time(con, label, sql):
    plan = _assert_indexed(con, label, sql)
    assert "idx_scan_mission_time" in plan, f"{label} does not read in time order:\n    {plan}"
    return plan


def test_opening_a_mission_reads_its_readings_in_time_order_without_a_sort():
    con = _db()
    _assert_by_time(con, "getMissionData readings", (
        "SELECT bssid, rssi, latitude, longitude, frequency FROM scan_logs "
        "WHERE mission_id = 'M' AND latitude IS NOT NULL AND longitude IS NOT NULL "
        "ORDER BY timestamp, id"))
    _assert_no_temp_btree(con, "getMissionData readings", (
        "SELECT bssid, rssi, latitude, longitude, frequency FROM scan_logs "
        "WHERE mission_id = 'M' AND latitude IS NOT NULL AND longitude IS NOT NULL "
        "ORDER BY timestamp, id"))
    con.close()


def test_the_coverage_figures_read_a_mission_in_time_order():
    con = _db()
    _assert_by_time(con, "coverage fix quality", (
        "SELECT AVG(hdop) as avg_hdop, MAX(hdop) as worst_hdop, AVG(satellites) as avg_sats "
        "FROM scan_logs INDEXED BY idx_scan_mission_time WHERE mission_id = 'M' AND hdop IS NOT NULL"))
    _assert_by_time(con, "coverage channels", (
        "SELECT DISTINCT channel FROM scan_logs INDEXED BY idx_scan_mission_time "
        "WHERE mission_id = 'M' AND channel IS NOT NULL ORDER BY channel"))
    # The record times: each second once, from the index alone.
    times = ("SELECT timestamp AS t FROM gps_logs WHERE mission_id = 'M' UNION ALL "
             "SELECT DISTINCT timestamp AS t FROM scan_logs WHERE mission_id = 'M'")
    plan = _plan(con, times)
    assert "COVERING INDEX idx_scan_mission_time" in plan, f"expected an index-only read, got: {plan}"
    assert "TEMP B-TREE" not in plan, f"still sorting: {plan}"
    con.close()


def test_the_replay_reads_first_heard_times_in_time_order():
    con = _db()
    _assert_by_time(con, "readFirstHeard", (
        "SELECT bssid, MIN(timestamp) AS first FROM scan_logs INDEXED BY idx_scan_mission_time "
        "WHERE mission_id = 'M' GROUP BY bssid"))
    con.close()


def test_left_alone_the_planner_reads_a_mission_one_network_at_a_time():
    # Why the reads above say ORDER BY or INDEXED BY: without them the planner
    # still picks the network index. If this starts failing the planner has
    # changed its mind, and the hints may no longer be needed.
    con = _db()
    plan = _plan(con, "SELECT bssid, rssi FROM scan_logs WHERE mission_id = 'M' AND hdop IS NOT NULL")
    assert "idx_scan_mission_bssid" in plan, plan
    con.close()


def test_the_risk_cache_triggers_find_missions_by_bssid_through_an_index():
    # Migration 032's triggers on `access_points` clear the stored HIGH RISK
    # count of every mission that saw the access point, and the one on update
    # runs on every sighting whose security fields changed. The primary key
    # of `mission_access_points` leads with the mission, so without
    # `idx_map_bssid` each of those would read the whole table.
    con = _db()
    plan = _assert_indexed(
        con, "missions naming a BSSID",
        "UPDATE missions SET high_risk_cache = NULL WHERE id IN "
        "(SELECT mission_id FROM mission_access_points WHERE bssid = 'AA' OR bssid = 'BB') "
        "AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL)",
    )
    assert "idx_map_bssid" in plan, f"expected idx_map_bssid, got: {plan}"
    con.close()


def test_the_archive_list_counts_only_the_missions_it_asks_for():
    # `HIGH_RISK_ROWS_SQL`, restricted to the missions whose stored count is
    # not current: a search on the primary key, not a scan of every mission's
    # rows.
    con = _db()
    plan = _plan(
        con,
        "SELECT p.mission_id FROM mission_access_points p "
        "JOIN access_points a ON a.bssid = p.bssid "
        "WHERE p.mission_id IN (SELECT value FROM json_each('[\"M\"]'))",
    )
    assert "SCAN p" not in plan and "SEARCH p" in plan, f"expected a search of p, got: {plan}"
    con.close()


# ── Indexes that no query can use are gone ────────────────────────────────

def test_indexes_no_query_can_use_were_dropped():
    # Each cost write throughput and returned nothing. `idx_scan_coords` is the
    # expensive one: one row per sighting per scan cycle, and nothing ever
    # filters on latitude as a leading column.
    con = _db()
    names = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    for dead in ("idx_scan_coords", "idx_ap_coords", "idx_audit_command",
                 "idx_audit_decision", "idx_evidence_sha", "idx_evidence_kind",
                 "idx_reports_sha", "idx_hosts_mac",
                 "idx_evidence_bssid", "idx_clients_assoc"):
        assert dead not in names, f"{dead} is still present"
    con.close()


def test_the_indexes_the_app_relies_on_are_present():
    con = _db()
    names = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    for needed in ("idx_ap_bssid_upper", "idx_evidence_bssid_upper",
                   "idx_findings_subject_upper",
                   "idx_findings_subject_score", "idx_audit_scope",
                   "idx_scan_mission_bssid",
                   # Named by INDEXED BY in coverageDB.ts and report/replay.ts:
                   # without it those queries fail rather than run slowly.
                   "idx_scan_mission_time",
                   # No query reads it, but deleting an `access_points` row makes
                   # SQLite look for `scan_logs` rows still naming it (the foreign
                   # key), and deleteMission now deletes the networks only that
                   # mission saw: without it, a full scan per network.
                   "idx_scan_bssid",
                   # Migration 032's triggers find a BSSID's missions with it.
                   "idx_map_bssid"):
        assert needed in names, f"{needed} is missing"
    con.close()


def test_every_migration_still_applies_cleanly():
    con = _db()
    con.execute("PRAGMA foreign_keys=ON")
    assert con.execute("PRAGMA foreign_key_check").fetchall() == []
    con.close()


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
