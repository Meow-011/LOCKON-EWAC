"""Tests that the schema migrations apply, and that removed secrets leave the file.

    python engine/tests/test_migrations.py
    python -m pytest engine/tests/test_migrations.py

Why this exists.

Migration 020 removes the credential vault, the cracking history and the
client (MAC/probe) inventory. Those tables held recovered passwords, cracked
Wi-Fi passphrases and third-party device identifiers. Dropping a table does not
erase it: SQLite marks the pages free with their bytes intact, so the rows stay
readable with `strings ewac.db` until the file is rewritten. The application
therefore VACUUMs once after 020 (driven by the `maintenance_flags` row it
inserts), and these tests hold both halves against the real migration files:
the premise (a DROP alone leaks) and the guarantee (DROP + VACUUM does not).

It lives on the engine side because it needs nothing but `sqlite3` and the
migration files, and because it asserts a property of the database *file*.
"""
import glob
import json
import os
import re
import sqlite3
import sys
import tempfile

MIGRATIONS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "src-tauri", "migrations",
)

MARKER = "PLAINTEXT_SECRET_%04d_ZZ"
MARKER_RE = rb"PLAINTEXT_SECRET_[0-9]{4}_ZZ"
SEEDED = 200


def _migrations():
    files = sorted(glob.glob(os.path.join(MIGRATIONS_DIR, "*.sql")))
    assert files, f"no migrations found in {MIGRATIONS_DIR}"
    return files


def _apply(con, files):
    for f in files:
        # sqlx applies each migration in its own transaction.
        con.executescript("BEGIN;" + open(f, encoding="utf-8").read() + ";COMMIT;")


def _before_020(path):
    """A v1.x database holding recovered secrets and an archive that embeds one."""
    files = _migrations()
    m020 = next(f for f in files if os.path.basename(f).startswith("020"))
    con = sqlite3.connect(path)
    _apply(con, files[: files.index(m020)])
    for i in range(SEEDED):
        con.execute(
            "INSERT INTO credentials (target_ip, port, service, username, password)"
            " VALUES (?,?,?,?,?)",
            (f"10.0.0.{i % 254 + 1}", 22, "ssh", f"user{i}", MARKER % i),
        )
        con.execute(
            "INSERT INTO cracking_history (pcap_file, ssid, wordlist, result, cracked_password)"
            " VALUES (?,?,?,?,?)",
            (f"cap{i}.pcap", f"net{i}", "list.txt", "SUCCESS", MARKER % (i + 5000)),
        )
    con.execute(
        "INSERT INTO intel_reports (id, type, target_name, timestamp, raw_data) VALUES (?,?,?,?,?)",
        ("r1", "INTRUSION", "lab", 0, json.dumps({
            "hosts": [{"ip": "10.0.0.1"}],
            "credentials": [{"username": "u", "password": MARKER % 9999}],
        })),
    )
    con.commit()
    return con, files[files.index(m020):]


def _recoverable(path):
    with open(path, "rb") as fh:
        return len(re.findall(MARKER_RE, fh.read()))


def test_every_migration_applies_cleanly_in_order():
    with tempfile.TemporaryDirectory() as d:
        con = sqlite3.connect(os.path.join(d, "m.db"))
        _apply(con, _migrations())
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        con.close()
    assert {"missions", "access_points", "intel_reports", "findings"} <= tables, tables
    assert not ({"credentials", "cracking_history", "vault_meta", "clients"} & tables), tables


def test_migration_020_asks_for_a_reclaim():
    with tempfile.TemporaryDirectory() as d:
        con = sqlite3.connect(os.path.join(d, "m.db"))
        _apply(con, _migrations())
        row = con.execute(
            "SELECT value FROM maintenance_flags WHERE key = 'reclaim_after_020'").fetchone()
        con.close()
    assert row == ("pending",), row


def test_migration_020_strips_the_vault_snapshot_from_archives():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.db")
        con, rest = _before_020(path)
        _apply(con, rest)
        raw = json.loads(con.execute("SELECT raw_data FROM intel_reports WHERE id='r1'").fetchone()[0])
        con.close()
    assert "credentials" not in raw, raw
    assert raw["hosts"] == [{"ip": "10.0.0.1"}], "the rest of the archive must survive"


def test_the_premise_a_drop_alone_leaves_the_secrets_in_the_file():
    # If this stops being true, the reclaim is guarding nothing and that should
    # be visible rather than assumed.
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.db")
        con, rest = _before_020(path)
        _apply(con, rest)
        con.close()
        assert _recoverable(path) > 0, "DROP TABLE now erases its pages; this premise is stale"


def test_a_vacuum_after_020_leaves_nothing_recoverable():
    # What `src/lib/database.ts` does once when it finds the flag pending.
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.db")
        con, rest = _before_020(path)
        _apply(con, rest)
        con.execute("VACUUM")
        con.close()
        leaked = _recoverable(path)
        assert leaked == 0, f"{leaked} secrets still readable after the reclaim"


def test_a_purge_without_a_vacuum_leaves_rows_readable():
    # The premise behind the VACUUM at the end of purgeCollectedData().
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "p.db")
        con = sqlite3.connect(path)
        _apply(con, _migrations())
        for i in range(SEEDED):
            con.execute("INSERT INTO access_points (bssid, ssid) VALUES (?, ?)",
                        (f"AA:BB:CC:DD:{i // 256:02X}:{i % 256:02X}", MARKER % i))
        con.commit()
        con.execute("DELETE FROM access_points")
        con.commit()
        con.close()
        assert _recoverable(path) > 0


def test_a_purge_with_a_vacuum_leaves_nothing_readable():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "p.db")
        con = sqlite3.connect(path)
        _apply(con, _migrations())
        for i in range(SEEDED):
            con.execute("INSERT INTO access_points (bssid, ssid) VALUES (?, ?)",
                        (f"AA:BB:CC:DD:{i // 256:02X}:{i % 256:02X}", MARKER % i))
        con.commit()
        con.execute("DELETE FROM access_points")
        con.commit()
        con.execute("VACUUM")
        con.close()
        assert _recoverable(path) == 0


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
