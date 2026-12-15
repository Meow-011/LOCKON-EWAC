-- WPS as each mission measured it.
--
-- 022 kept what one mission saw of an access point apart from the shared
-- `access_points` row, and left WPS on the shared row. That row holds the
-- latest WPS reading from any mission, so replay and the archive list read one
-- survey's WPS as every survey's: a mission that found WPS 1.0 unlocked (HIGH)
-- lost the finding once a later mission read WPS off, and an old survey gained
-- a finding nobody made during it.
--
-- NULL `wps_scanned_at` here means this mission did not measure WPS for this
-- access point, as on the shared row (migration 013).
ALTER TABLE mission_access_points ADD COLUMN wps_enabled INTEGER;
ALTER TABLE mission_access_points ADD COLUMN wps_locked INTEGER;
ALTER TABLE mission_access_points ADD COLUMN wps_version TEXT;
ALTER TABLE mission_access_points ADD COLUMN wps_scanned_at TEXT;

-- Missions recorded before this get the shared reading only when it was taken
-- during that mission: between the mission's start and the last time it saw
-- the access point. That is this mission's own last reading, since nothing
-- later overwrote it. Taken outside that span, it is another survey's, and the
-- mission is left "not measured": the one it really took is gone, and showing
-- someone else's would be the leak this migration is for.
--
-- A positive reading with no time (written before 013) can only have come from
-- a real scan and cannot be placed in time. Every mission that saw the access
-- point keeps it, which is what each replayed as until now.
--
-- datetime() on both sides because the removed WPS scan wrote ISO-8601 with a
-- 'T', which compares wrongly as text against SQLite's own form.
UPDATE mission_access_points
   SET (wps_enabled, wps_locked, wps_version, wps_scanned_at) =
       (SELECT a.wps_enabled, a.wps_locked, a.wps_version, a.wps_scanned_at
          FROM access_points a
         WHERE a.bssid = mission_access_points.bssid)
 WHERE EXISTS (
       SELECT 1
         FROM access_points a
         JOIN missions m ON m.id = mission_access_points.mission_id
        WHERE a.bssid = mission_access_points.bssid
          AND ((a.wps_scanned_at IS NOT NULL
                AND datetime(a.wps_scanned_at) >= datetime(m.start_time)
                AND datetime(a.wps_scanned_at) <= datetime(mission_access_points.last_seen))
               OR (a.wps_scanned_at IS NULL AND a.wps_enabled = 1)));
