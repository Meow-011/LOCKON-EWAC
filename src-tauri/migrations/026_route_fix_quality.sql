-- Fix quality on every point of the route.
--
-- `scan_logs` has carried HDOP and the satellite count of the fix behind each
-- reading since migration 003, but `gps_logs` -- the route itself -- never did,
-- so how good the track was could not be judged once the survey was over: not
-- by the report, not by a reader asking why a line ran through a building.
--
-- Written from the fix the point was recorded from (`gps_update`), and from the
-- current fix on a heartbeat row, which repeats the last position.
--
--   hdop        horizontal dilution of precision as the receiver stated it
--   satellites  satellites in use for that fix
--   NULL        not stated by the receiver, or a row written before this
--               column existed
ALTER TABLE gps_logs ADD COLUMN hdop       REAL;
ALTER TABLE gps_logs ADD COLUMN satellites INTEGER;
