-- v2.0 removes credential recovery and per-device probe history.
--
-- The vault (credentials), the cracking history and the client inventory are
-- gone from the application. Their tables hold recovered passwords, cracked
-- Wi-Fi passphrases and third-party device identifiers, and leaving them in the
-- file with no screen that can show or purge them would be the worst of both:
-- the liability kept, the control removed. So they are dropped.
--
-- A DROP leaves the rows' bytes in free pages. The application VACUUMs once
-- after this migration (see `maintenance_flags` below and `src/lib/database.ts`),
-- which is what actually removes them from the file. A VACUUM cannot run here:
-- sqlx applies each migration inside a transaction.

DROP TABLE IF EXISTS credentials;
DROP TABLE IF EXISTS cracking_history;
DROP TABLE IF EXISTS vault_meta;
DROP TABLE IF EXISTS clients;

-- Archived reports carried a snapshot of the vault under `credentials`. The
-- section that printed it is gone, so the copies go with it.
UPDATE intel_reports
SET raw_data = json_remove(raw_data, '$.credentials')
WHERE json_valid(raw_data) AND json_type(raw_data, '$.credentials') IS NOT NULL;

CREATE TABLE IF NOT EXISTS maintenance_flags (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

INSERT OR REPLACE INTO maintenance_flags (key, value)
VALUES ('reclaim_after_020', 'pending');
