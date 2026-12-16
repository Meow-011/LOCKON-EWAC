-- Each mission's HIGH RISK count, kept with the mission.
--
-- The archive list computed it on every open: one row per mission and access
-- point, with every field the rule set reads, carried to the window and judged
-- there (`getMissions`). On a test database of 50 missions and 30,000 such
-- rows that was about 11 MB per open, and it grows with every survey kept.
--
-- `high_risk_cache` is the count; `high_risk_cache_key` names what it was
-- computed with: the rule-set version and the query (`highRiskCacheKey`). The
-- app reads a count only when both are set and the key is the current one, and
-- recomputes the rest. Left NULL here, so the first open after this migration
-- computes every mission once.
ALTER TABLE missions ADD COLUMN high_risk_cache INTEGER;
ALTER TABLE missions ADD COLUMN high_risk_cache_key TEXT;

-- The triggers below find the missions that saw an access point by its BSSID.
-- The primary key leads with the mission, so without this each lookup would
-- read the whole table.
CREATE INDEX IF NOT EXISTS idx_map_bssid ON mission_access_points(bssid);

-- A stored count must never outlive the rows it was counted from, whichever
-- code writes them, so the database forgets it itself. Each trigger clears the
-- count and the key; the `IS NOT NULL` test makes it a read, not a write, for a
-- mission already cleared, which is every sighting of a survey after its first.
--
-- What one mission saw of an access point: any change to its rows.
CREATE TRIGGER IF NOT EXISTS trg_risk_cache_map_insert
AFTER INSERT ON mission_access_points
BEGIN
    UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = NULL
     WHERE id = NEW.mission_id
       AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL);
END;

CREATE TRIGGER IF NOT EXISTS trg_risk_cache_map_update
AFTER UPDATE ON mission_access_points
BEGIN
    UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = NULL
     WHERE id IN (OLD.mission_id, NEW.mission_id)
       AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL);
END;

CREATE TRIGGER IF NOT EXISTS trg_risk_cache_map_delete
AFTER DELETE ON mission_access_points
BEGIN
    UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = NULL
     WHERE id = OLD.mission_id
       AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL);
END;

-- The shared row fills in what a mission's own row left empty
-- (COALESCE(p.x, a.x)), so a later survey that updates it can change an
-- earlier mission's count. Every mission that names the BSSID is cleared.
--
-- Only for the columns the count reads from it (`HIGH_RISK_ROWS_SQL`), and
-- only when one of them changed: every sighting rewrites `last_seen`, and
-- clearing on that would clear every earlier survey of the same streets each
-- time the area was driven again. A test holds this list to the query.
CREATE TRIGGER IF NOT EXISTS trg_risk_cache_ap_update
AFTER UPDATE OF bssid, ssid, encryption, cipher, auth_type, vendor, channel, band, is_evil_twin
ON access_points
WHEN OLD.bssid IS NOT NEW.bssid
  OR OLD.ssid IS NOT NEW.ssid
  OR OLD.encryption IS NOT NEW.encryption
  OR OLD.cipher IS NOT NEW.cipher
  OR OLD.auth_type IS NOT NEW.auth_type
  OR OLD.vendor IS NOT NEW.vendor
  OR OLD.channel IS NOT NEW.channel
  OR OLD.band IS NOT NEW.band
  OR OLD.is_evil_twin IS NOT NEW.is_evil_twin
BEGIN
    UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = NULL
     WHERE id IN (SELECT mission_id FROM mission_access_points
                   WHERE bssid = OLD.bssid OR bssid = NEW.bssid)
       AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL);
END;

-- The count joins the two tables, so a shared row arriving after a mission's
-- row, or leaving, changes it too.
CREATE TRIGGER IF NOT EXISTS trg_risk_cache_ap_insert
AFTER INSERT ON access_points
BEGIN
    UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = NULL
     WHERE id IN (SELECT mission_id FROM mission_access_points WHERE bssid = NEW.bssid)
       AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL);
END;

CREATE TRIGGER IF NOT EXISTS trg_risk_cache_ap_delete
AFTER DELETE ON access_points
BEGIN
    UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = NULL
     WHERE id IN (SELECT mission_id FROM mission_access_points WHERE bssid = OLD.bssid)
       AND (high_risk_cache IS NOT NULL OR high_risk_cache_key IS NOT NULL);
END;
