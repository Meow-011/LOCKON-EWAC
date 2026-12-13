-- What a survey recorded, and when it stopped recording.
--
-- A 64-minute drive was reported as 64 minutes surveyed with no gaps, while
-- every reading and every fix had stopped 36 minutes before END MISSION: the
-- survey had been paused and the pause was written nowhere. Coverage counted
-- only the gaps between rows, so time before the first row and after the last
-- one could not be seen.
--
-- 1. `mission_events`: the operator's PAUSE and RESUME (the button and Ctrl+S)
--    and the engine's reasons for recording nothing -- a scan that returned no
--    results, an adapter that disappeared, a scan that stopped by itself -- so
--    the report can say why a stretch is missing, not only that it is.
--
--      PAUSED          the operator paused the survey
--      RESUMED         the operator resumed it
--      SCAN_ERROR      the adapter returned no scan results
--      SCAN_RECOVERED  scan results came back after SCAN_ERROR or NO_ADAPTER
--      NO_ADAPTER      no Wi-Fi interface was found
--      SCAN_ABORTED    the scan stopped without being asked to
CREATE TABLE IF NOT EXISTS mission_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id  TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    at          DATETIME NOT NULL DEFAULT (datetime('now')),
    kind        TEXT NOT NULL CHECK (kind IN (
                    'PAUSED', 'RESUMED', 'SCAN_ERROR', 'SCAN_RECOVERED',
                    'NO_ADAPTER', 'SCAN_ABORTED')),
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS idx_mission_events_mission ON mission_events(mission_id, at);

-- 2. Speed in km/h, in a column that says so.
--
-- `speed` in both tables held whatever the fix carried: knots from a real
-- receiver (NMEA RMC speed over ground), km/h from the simulator. Nothing
-- labelled it, and nothing told the two apart except `is_simulated`. Rewriting
-- the old rows in place would need that guess to be right for every row, and a
-- column whose unit changed at some unrecorded row is worse than one with a
-- misleading name. So `speed` is left exactly as it was written and no longer
-- written; `speed_kmh` is written from now on, converted where the unit is
-- known (the engine). A reader that wants speed for an old row reads
-- `speed_kmh`, falling back to `speed * 1.852` for a field row and `speed` for
-- a simulated one (see `SPEED_KMH_SQL` in src/lib/wardrivingDB.ts).
ALTER TABLE scan_logs ADD COLUMN speed_kmh REAL;
ALTER TABLE gps_logs  ADD COLUMN speed_kmh REAL;

-- 3. When a reading was heard, and when the fix that placed it was taken.
--
-- `timestamp` is when the row was inserted, up to a scan cycle after the radio
-- heard the network. `heard_at` is the adapter's own time for the reading (the
-- WLAN API reports it; netsh does not, and the column is then NULL). `fix_at`
-- is the time of the GPS fix the position, HDOP and satellite count came from,
-- where the engine says which fix that was. Both UTC, as SQLite writes.
ALTER TABLE scan_logs ADD COLUMN heard_at DATETIME;
ALTER TABLE scan_logs ADD COLUMN fix_at   DATETIME;

-- 4. Coverage that says what was not recorded.
--
--   recorded_seconds    mission time with a fix or a reading at most
--                       gap_threshold_seconds away
--   unrecorded_seconds  the rest, start and end of the mission included
--   unrecorded_spans    JSON: [{from, to, seconds, cause, detail}], frozen
--                       with the row like everything else in it
ALTER TABLE mission_coverage ADD COLUMN recorded_seconds   INTEGER;
ALTER TABLE mission_coverage ADD COLUMN unrecorded_seconds INTEGER;
ALTER TABLE mission_coverage ADD COLUMN unrecorded_spans   TEXT;
