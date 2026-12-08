-- What each mission observed, kept per mission.
--
-- `access_points` is keyed on the BSSID alone, so one row described an access
-- point across every survey that ever saw it: the first encryption recorded
-- won for ever (the upsert never touched it), and the vulnerable, evil-twin
-- and rogue flags were the maximum over all missions. A retest drive of an AP
-- that had gone from OPEN to WPA2 replayed, and archived, as OPEN.
--
-- `mission_access_points` holds what one mission saw of one access point.
-- `access_points` stays as the cross-mission record (vendor, WPS measurement,
-- stored positions); replay reads this table first and falls back to it.
CREATE TABLE IF NOT EXISTS mission_access_points (
    mission_id              TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    bssid                   TEXT NOT NULL,
    ssid                    TEXT,
    encryption              TEXT,
    cipher                  TEXT,
    auth_type               TEXT,
    is_vulnerable           INTEGER NOT NULL DEFAULT 0,
    is_evil_twin            INTEGER NOT NULL DEFAULT 0,
    rogue_verdict           TEXT,
    rogue_score             INTEGER NOT NULL DEFAULT 0,
    rogue_indicators        TEXT,
    radio_type              TEXT,
    connected_stations      INTEGER,
    channel_utilization_pct REAL,
    is_simulated            INTEGER NOT NULL DEFAULT 0,
    first_seen              DATETIME NOT NULL DEFAULT (datetime('now')),
    last_seen               DATETIME NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (mission_id, bssid)
);

-- Missions recorded before this table existed get the only values there are:
-- the shared row's. That is what they replayed as until now, so nothing an
-- existing archive shows changes; only surveys from here on are kept apart.
INSERT OR IGNORE INTO mission_access_points (
    mission_id, bssid, ssid, encryption, cipher, auth_type, is_vulnerable,
    is_evil_twin, rogue_verdict, rogue_score, rogue_indicators, radio_type,
    connected_stations, channel_utilization_pct, is_simulated, first_seen, last_seen
)
SELECT s.mission_id, a.bssid, a.ssid, a.encryption, a.cipher, a.auth_type,
       COALESCE(a.is_vulnerable, 0), COALESCE(a.is_evil_twin, 0), a.rogue_verdict,
       COALESCE(a.rogue_score, 0), a.rogue_indicators, a.radio_type,
       a.connected_stations, a.channel_utilization_pct, COALESCE(a.is_simulated, 0),
       MIN(s.timestamp), MAX(s.timestamp)
  FROM scan_logs s
  JOIN access_points a ON a.bssid = s.bssid
 WHERE s.mission_id IN (SELECT id FROM missions)
 GROUP BY s.mission_id, a.bssid;

-- The findings a retest baseline was taken over.
--
-- A baseline recorded a mission id and a timestamp, and the comparison then
-- queried `findings` by that mission. But a finding is one row per fingerprint
-- and every later sighting moved it to the newest mission, so by retest time
-- the baseline's issues that were still present had left its mission: they
-- were missing from STILL OPEN, which listed only what had not been seen
-- again. The baseline now keeps its own copy of what it was taken over.
CREATE TABLE IF NOT EXISTS baseline_findings (
    baseline_id  INTEGER NOT NULL REFERENCES assessment_baselines(id) ON DELETE CASCADE,
    fingerprint  TEXT NOT NULL,
    subject_type TEXT,
    subject_id   TEXT,
    category     TEXT,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    risk_score   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (baseline_id, fingerprint)
);
