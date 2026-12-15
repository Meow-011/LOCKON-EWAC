-- Networks no survey in the archive saw.
--
-- `access_points` is shared between missions, and until v2.0.13 deleting a
-- mission never touched it: a network seen only in the deleted survey kept its
-- row -- name, security, stored position -- with nothing left that saw it.
-- v2.0.13's `deleteMission` takes those rows with the mission; this takes the
-- ones earlier deletes left. On one real database, 163 of 5,801.
--
-- Nothing reads such a row. Every query that reads `access_points` reaches it
-- through a mission: through `mission_access_points` (the archive list, the
-- replay's per-mission reading) or a mission's `scan_logs` (the replay, the
-- coverage figures), and the one write by BSSID, `saveApLocation`, is for a
-- network the running survey has just recorded. The engine does not open the
-- database. Archives keep their own copy of what they hold.
--
-- The test is the one `deleteMission` uses: no mission row names the network,
-- and no row holds a foreign key to it (`scan_logs`, and the v1
-- `vulnerability_results`, which v2 never writes). A migration rather than a
-- step at startup because it runs before anything can be recording: a survey
-- writes the shared row a moment before the mission's own, and a cleanup in
-- between would see the network as nobody's.
DELETE FROM access_points
 WHERE NOT EXISTS (SELECT 1 FROM mission_access_points p WHERE p.bssid = access_points.bssid)
   AND NOT EXISTS (SELECT 1 FROM scan_logs s WHERE s.bssid = access_points.bssid)
   AND NOT EXISTS (SELECT 1 FROM vulnerability_results v WHERE v.bssid = access_points.bssid);
