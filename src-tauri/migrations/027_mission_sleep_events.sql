-- The computer went to sleep during a survey, and woke.
--
-- A survey's laptop slept for 22 minutes with its lid closed, in the middle of
-- a drive. The mission came back COMPLETED with no readings and no fixes for
-- those minutes and nothing that said why: the power request the app holds
-- stops the idle timer, not the lid. The engine now notices the stretch it did
-- not run (engine/power.py) and the app writes it down:
--
--   SUSPENDED   the computer went to sleep (`at` is the last moment the engine
--               was seen running)
--   WOKE        it woke (`at` is when the engine ran again)
--
-- Not RESUMED: that is the operator pressing Resume, and the survey was never
-- paused. Coverage reads the pair as the reason a stretch is empty, and the
-- route is not joined across it.
--
-- SQLite cannot change a CHECK constraint in place, so the table is rebuilt
-- with every row it had, ids included.

CREATE TABLE mission_events_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id  TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    at          DATETIME NOT NULL DEFAULT (datetime('now')),
    kind        TEXT NOT NULL CHECK (kind IN (
                    'PAUSED', 'RESUMED', 'SCAN_ERROR', 'SCAN_RECOVERED',
                    'NO_ADAPTER', 'SCAN_ABORTED', 'SUSPENDED', 'WOKE')),
    detail      TEXT
);

INSERT INTO mission_events_new (id, mission_id, at, kind, detail)
SELECT id, mission_id, at, kind, detail FROM mission_events;

DROP TABLE mission_events;
ALTER TABLE mission_events_new RENAME TO mission_events;

CREATE INDEX IF NOT EXISTS idx_mission_events_mission ON mission_events(mission_id, at);
