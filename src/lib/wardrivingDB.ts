import { getDb, reclaimFreePages, executeTransaction } from './database';
import type { Mission, AccessPoint } from '../types/models';
import { estimateLocation, mergeObservation, type Observation } from './localization';
import { isHighRiskAp } from './apRisk';

/**
 * Create a mission.
 *
 * `simulated` is recorded on the mission itself so a report built from it can
 * say so on its face. Note the single quotes around 'now': the double-quoted
 * form only worked by way of SQLite's double-quoted-string misfeature, and
 * would throw `no such column: now` on a build compiled with SQLITE_DQS=0.
 */
export async function createMission(name: string, simulated = false): Promise<string> {
  const db = await getDb();
  const id = crypto.randomUUID();
  await db.execute(
    "INSERT INTO missions (id, name, status, start_time, is_simulated) VALUES ($1, $2, $3, datetime('now'), $4)",
    [id, name, 'ACTIVE', simulated ? 1 : 0]
  );
  return id;
}

export async function completeMission(missionId: string): Promise<void> {
  const db = await getDb();
  await db.execute(
    "UPDATE missions SET status = $1, end_time = datetime('now'), end_reason = 'OPERATOR' WHERE id = $2",
    ['COMPLETED', missionId]
  );
}

/** Flag a mission as simulated after the fact (e.g. simulator toggled mid-run). */
export async function markMissionSimulated(missionId: string): Promise<void> {
  const db = await getDb();
  await db.execute('UPDATE missions SET is_simulated = 1 WHERE id = $1', [missionId]);
}

export async function logGps(missionId: string, lat: number, lon: number, heading: number | null, speed: number | null): Promise<void> {
  const db = await getDb();
  // `heading || 0` and `speed || 0` recorded an unknown heading and speed as
  // "stationary, facing due north" — a measurement, not a gap. Both columns are
  // nullable (migration 003), so absence can be stored as absence. A receiver
  // that reports no course over ground is common at low speed, and coverage
  // reporting reads these rows back.
  const finite = (v: number | null | undefined) =>
    typeof v === 'number' && Number.isFinite(v) ? v : null;
  await db.execute(
    'INSERT INTO gps_logs (mission_id, latitude, longitude, heading, speed) VALUES ($1, $2, $3, $4, $5)',
    [missionId, lat, lon, finite(heading), finite(speed)]
  );
}

/**
 * Record what a WPS scan actually measured.
 *
 * Only access points whose beacon was parsed belong here. `wps_scanned_at`
 * (migration 013) is what makes the zero meaningful: without it, the schema's
 * `wps_enabled INTEGER NOT NULL DEFAULT 0` gave every access point ever seen a
 * confident "no WPS" that nobody had measured, and the report printed it as an
 * observation read from the beacon.
 *
 * Rows are only updated, never inserted. An access point that has never been
 * seen by the survey has no row to attach a WPS measurement to, and inventing
 * one would put an access point in the archive that was never surveyed.
 */
export async function recordWpsMeasurements(
  measurements: { bssid: string; wps_enabled: boolean; wps_locked: boolean; wps_version?: string | null }[],
  measuredAt: string
): Promise<void> {
  if (!measurements.length) return;
  const db = await getDb();
  for (const m of measurements) {
    const bssid = String(m.bssid ?? '').trim();
    if (!bssid) continue;
    await db.execute(
      `UPDATE access_points
          SET wps_enabled = $1, wps_locked = $2,
              wps_version = COALESCE($3, wps_version),
              wps_scanned_at = $4
        WHERE UPPER(bssid) = UPPER($5)`,
      [m.wps_enabled ? 1 : 0, m.wps_locked ? 1 : 0, m.wps_version ?? null, measuredAt, bssid]
    );
  }
}

/** GPS fix quality at the moment of a sighting. */
export interface FixQuality {
  hdop?: number | null;
  satellites?: number | null;
  altitude?: number | null;
  speed?: number | null;
}

export async function logAccessPoint(
  missionId: string,
  ap: AccessPoint,
  lat: number | null,
  lon: number | null,
  /**
   * Fix quality is persisted now. The engine has always reported HDOP and
   * satellite count, and the KPI tile showed them live, but nothing wrote them —
   * so after a drive there was no way to tell a genuinely empty area from one
   * surveyed on a bad fix. Coverage reporting depends on these columns.
   */
  fix: FixQuality = {}
): Promise<void> {
  const db = await getDb();

  // The engine stamps `simulated` on every AP it emits; treat a missing flag as
  // real only because older rows predate the field — never invent the opposite.
  const simulated = ap.simulated ? 1 : 0;

  // 1. Insert or update the Access Point in the master table.
  //    frequency/band/WPS/evil-twin are persisted now: the app already carried
  //    them in its types, but they were dropped on write, so a replayed mission
  //    could never match the map's EVIL_TWIN or WPS filters.
  await db.execute(`
    INSERT INTO access_points (
      bssid, ssid, vendor, encryption, cipher, auth_type, is_vulnerable, channel,
      frequency, band, is_evil_twin, wps_enabled, wps_locked, wps_version,
      is_simulated, rogue_verdict, rogue_score, rogue_indicators,
      radio_type, connected_stations, channel_utilization_pct, first_seen, last_seen
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, datetime('now'), datetime('now'))
    ON CONFLICT(bssid) DO UPDATE SET
      last_seen = datetime('now'),
      ssid = CASE WHEN excluded.ssid IS NOT NULL THEN excluded.ssid ELSE access_points.ssid END,
      vendor = CASE WHEN excluded.vendor IS NOT NULL THEN excluded.vendor ELSE access_points.vendor END,
      channel = CASE WHEN excluded.channel IS NOT NULL THEN excluded.channel ELSE access_points.channel END,
      frequency = CASE WHEN excluded.frequency IS NOT NULL THEN excluded.frequency ELSE access_points.frequency END,
      band = CASE WHEN excluded.band IS NOT NULL THEN excluded.band ELSE access_points.band END,
      -- Freshest non-null wins for the security fields. They were absent from
      -- this list, so the first sighting ever recorded held for good: a netsh
      -- reading with no cipher was never corrected by the WLAN API's, and an
      -- AP that moved from OPEN to WPA2 stayed OPEN. (What one mission saw is
      -- kept apart in mission_access_points; this row is the latest reading.)
      encryption = CASE WHEN excluded.encryption IS NOT NULL AND excluded.encryption <> ''
                        THEN excluded.encryption ELSE access_points.encryption END,
      cipher = CASE WHEN excluded.cipher IS NOT NULL THEN excluded.cipher ELSE access_points.cipher END,
      auth_type = CASE WHEN excluded.auth_type IS NOT NULL THEN excluded.auth_type ELSE access_points.auth_type END,
      is_vulnerable = MAX(access_points.is_vulnerable, excluded.is_vulnerable),
      is_evil_twin = MAX(access_points.is_evil_twin, excluded.is_evil_twin),
      -- A survey sighting carries no WPS data, so excluded.wps_enabled is always
      -- 0 here and MAX() simply preserves whatever a WPS scan measured.
      -- wps_scanned_at is deliberately absent from this statement: only
      -- recordWpsMeasurements may set it, because only a scan that parsed the
      -- beacon has the right to claim WPS was measured. A survey sighting must
      -- never turn an unmeasured AP into a measured one.
      wps_enabled = MAX(access_points.wps_enabled, excluded.wps_enabled),
      wps_locked = MAX(access_points.wps_locked, excluded.wps_locked),
      wps_version = CASE WHEN excluded.wps_version IS NOT NULL THEN excluded.wps_version ELSE access_points.wps_version END,
      -- Once an AP has been seen for real, a later simulated sighting must not
      -- downgrade it, and a real sighting clears a simulated-only record.
      is_simulated = MIN(access_points.is_simulated, excluded.is_simulated),
      -- Keep the strongest rogue assessment seen for this AP. A twin is only
      -- visible relative to its peers, so a later scan that happened to see
      -- fewer of them must not erase an earlier, better-informed verdict.
      rogue_verdict = CASE WHEN excluded.rogue_score >= access_points.rogue_score
                           THEN excluded.rogue_verdict ELSE access_points.rogue_verdict END,
      rogue_indicators = CASE WHEN excluded.rogue_score >= access_points.rogue_score
                              THEN excluded.rogue_indicators ELSE access_points.rogue_indicators END,
      rogue_score = MAX(access_points.rogue_score, excluded.rogue_score),
      -- Freshest non-null wins. A sighting from an adapter that does not report
      -- BSS Load must not erase a reading from one that does, and NULL is the
      -- only honest value for "this adapter did not say".
      radio_type = CASE WHEN excluded.radio_type IS NOT NULL
                        THEN excluded.radio_type ELSE access_points.radio_type END,
      connected_stations = CASE WHEN excluded.connected_stations IS NOT NULL
                                THEN excluded.connected_stations
                                ELSE access_points.connected_stations END,
      channel_utilization_pct = CASE WHEN excluded.channel_utilization_pct IS NOT NULL
                                     THEN excluded.channel_utilization_pct
                                     ELSE access_points.channel_utilization_pct END
  `, [
    ap.bssid, ap.ssid || null, ap.vendor || null, ap.encryption, ap.cipher || null, ap.auth_type || null,
    ap.is_vulnerable ? 1 : 0, ap.channel ?? null,
    ap.frequency ?? null, ap.band || null, ap.is_evil_twin ? 1 : 0,
    // A survey sighting never carries WPS data — it comes from a separate
    // `scan_wps` run that parses beacon information elements. These two are
    // written here only because the columns are `NOT NULL` (migration 008); the
    // value that means anything is `wps_scanned_at`, which only
    // `recordWpsMeasurements` sets. Until a scan has run, `wps_scanned_at` is
    // NULL and the report reads these as "not measured" rather than as an
    // observation. See `wpsMeasured` in ReportsPage.
    ap.wps_enabled ? 1 : 0, ap.wps_locked ? 1 : 0, ap.wps_version || null,
    simulated,
    ap.rogue_verdict ?? null,
    Math.round(ap.rogue_score ?? 0),
    ap.rogue_indicators ? JSON.stringify(ap.rogue_indicators) : null,
    // Nullable on purpose. `connected_stations ?? 0` would say "measured, no
    // devices" for an adapter that never reported BSS Load at all, and those
    // are different findings about an open network.
    ap.radio_type || null,
    typeof ap.connected_stations === 'number' ? ap.connected_stations : null,
    typeof ap.channel_utilization_pct === 'number' ? ap.channel_utilization_pct : null
  ]);

  // 1b. What *this* mission saw of the access point (migration 022).
  //
  //     The row above is shared by every mission that ever saw the BSSID, so a
  //     replay read another survey's encryption and flags. Replay and the
  //     archive's risk counts read this one. Within a mission the security
  //     fields take the freshest non-null reading, and the rogue verdict keeps
  //     its best-informed value, as the shared row does.
  await db.execute(`
    INSERT INTO mission_access_points (
      mission_id, bssid, ssid, encryption, cipher, auth_type, is_vulnerable,
      is_evil_twin, rogue_verdict, rogue_score, rogue_indicators, radio_type,
      connected_stations, channel_utilization_pct, is_simulated, first_seen, last_seen
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, datetime('now'), datetime('now'))
    ON CONFLICT(mission_id, bssid) DO UPDATE SET
      last_seen = datetime('now'),
      ssid = COALESCE(excluded.ssid, mission_access_points.ssid),
      encryption = CASE WHEN excluded.encryption IS NOT NULL AND excluded.encryption <> ''
                        THEN excluded.encryption ELSE mission_access_points.encryption END,
      cipher = COALESCE(excluded.cipher, mission_access_points.cipher),
      auth_type = COALESCE(excluded.auth_type, mission_access_points.auth_type),
      is_vulnerable = MAX(mission_access_points.is_vulnerable, excluded.is_vulnerable),
      is_evil_twin = MAX(mission_access_points.is_evil_twin, excluded.is_evil_twin),
      rogue_verdict = CASE WHEN excluded.rogue_score >= mission_access_points.rogue_score
                           THEN excluded.rogue_verdict ELSE mission_access_points.rogue_verdict END,
      rogue_indicators = CASE WHEN excluded.rogue_score >= mission_access_points.rogue_score
                              THEN excluded.rogue_indicators ELSE mission_access_points.rogue_indicators END,
      rogue_score = MAX(mission_access_points.rogue_score, excluded.rogue_score),
      radio_type = COALESCE(excluded.radio_type, mission_access_points.radio_type),
      connected_stations = COALESCE(excluded.connected_stations, mission_access_points.connected_stations),
      channel_utilization_pct = COALESCE(excluded.channel_utilization_pct, mission_access_points.channel_utilization_pct),
      is_simulated = MIN(mission_access_points.is_simulated, excluded.is_simulated)
  `, [
    missionId, ap.bssid, ap.ssid || null, ap.encryption || null, ap.cipher || null, ap.auth_type || null,
    ap.is_vulnerable ? 1 : 0, ap.is_evil_twin ? 1 : 0,
    ap.rogue_verdict ?? null, Math.round(ap.rogue_score ?? 0),
    ap.rogue_indicators ? JSON.stringify(ap.rogue_indicators) : null,
    ap.radio_type || null,
    typeof ap.connected_stations === 'number' ? ap.connected_stations : null,
    typeof ap.channel_utilization_pct === 'number' ? ap.channel_utilization_pct : null,
    simulated,
  ]);

  // 2. Add a scan log entry linked to the mission.
  //
  // A scan_logs row is a signal measurement at a position: `estimateLocation`
  // reads these rows back to place the access point on the map, and the report
  // prints the resulting coordinate and error radius.
  //
  // `rssi` used to be written as `ap.rssi ?? -90`, so a sighting that carried no
  // signal reading was stored as a hard -90 dBm, indistinguishable from an
  // observed -90. Those invented readings then fed the localizer and produced
  // coordinates and confidence figures with nothing behind them, and they also
  // made the telemetry column's correct 'n/r' branch unreachable.
  //
  // `scan_logs.rssi` is `INTEGER NOT NULL` (migration 001), so the column cannot
  // hold "not reported". The honest option left is not to claim a measurement
  // that does not exist: no reading, no row. The access point itself is still
  // recorded above, so the sighting is not lost — only the fabricated number is.
  //
  // Making this a nullable column would be better still, and would let the row
  // record "seen here, signal not reported". That needs a table rebuild, which
  // SQLite cannot do with ALTER.
  if (ap.rssi === null || ap.rssi === undefined || !Number.isFinite(ap.rssi)) {
    return;
  }

  await db.execute(`
    INSERT INTO scan_logs (mission_id, bssid, rssi, channel, frequency, latitude, longitude,
                           altitude, speed, hdop, satellites, is_simulated)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
  `, [
    missionId, ap.bssid, ap.rssi, ap.channel ?? null, ap.frequency ?? null, lat, lon,
    fix.altitude ?? null, fix.speed ?? null, fix.hdop ?? null, fix.satellites ?? null,
    simulated
  ]);
}

/**
 * Persist a refined location (e.g. the GPR post-processing result).
 *
 * This used to UPDATE latitude/longitude on access_points, which had no such
 * columns, so SQLite rejected every write and the .catch(console.error) around
 * it hid the failure. The columns exist as of migration 008.
 */
export interface LocationQuality {
  confidence?: number | null;
  errorRadiusM?: number | null;
  modeRadiusM?: number | null;
  mirrorLat?: number | null;
  mirrorLon?: number | null;
  mirrorDistanceM?: number | null;
  crossTrackM?: number | null;
  alongTrackM?: number | null;
  ambiguous?: boolean;
  notes?: string[];
}

export async function saveApLocation(
  bssid: string,
  lat: number,
  lon: number,
  method: string,
  quality: LocationQuality | number | null = null
): Promise<void> {
  const db = await getDb();
  // Accepts a bare confidence number for older callers.
  const q: LocationQuality = typeof quality === 'number' ? { confidence: quality } : (quality ?? {});
  const result = await db.execute(
    `UPDATE access_points
     SET latitude = $1, longitude = $2, location_method = $3, location_confidence = $4,
         location_error_m = $5, location_mode_error_m = $6,
         location_mirror_lat = $7, location_mirror_lon = $8, location_mirror_distance_m = $9,
         geometry_cross_track_m = $10, geometry_along_track_m = $11, geometry_ambiguous = $12,
         location_notes = $13
     WHERE UPPER(bssid) = UPPER($14)`,
    [
      lat, lon, method, q.confidence ?? null,
      q.errorRadiusM ?? null, q.modeRadiusM ?? null,
      q.mirrorLat ?? null, q.mirrorLon ?? null, q.mirrorDistanceM ?? null,
      q.crossTrackM ?? null, q.alongTrackM ?? null, q.ambiguous ? 1 : 0,
      q.notes ? JSON.stringify(q.notes) : null,
      bssid,
    ]
  );

  /*
    An UPDATE that matched nothing is a silent loss, and this is the most
    expensive thing in the app to lose: a GPR fix is minutes of computation the
    operator asked for explicitly.

    The match is now case-insensitive, as `recordWpsMeasurements` already was.
    The two disagreed — this one required an exact match — so a caller holding a
    lowercase BSSID (netsh and PyWiFi do not agree on case) updated zero rows
    and nothing anywhere said so. This function's own header records the last
    time a write here failed invisibly; that is the reason for the check rather
    than only the fix.
  */
  if (!result.rowsAffected) {
    console.warn(`[DB] saveApLocation matched no access point for BSSID ${bssid}; `
      + `the ${method} position was not stored.`);
  }
}

export async function getMissions(): Promise<Mission[]> {
  const db = await getDb();
  const missions = await db.select<Mission[]>(`
    SELECT
      m.*,
      COUNT(DISTINCT s.bssid) as total_aps
    FROM missions m
    LEFT JOIN scan_logs s ON m.id = s.mission_id
    GROUP BY m.id
    ORDER BY m.start_time DESC
  `);

  /*
    HIGH RISK is the rule set's answer, so it is computed here rather than in SQL.

    The tile counted `is_vulnerable OR encryption = 'OPEN'`, a rule of its own.
    A likely or confirmed rogue and an unlocked WPS PIN are HIGH to the rule set
    -- counted by the live KPI, red on both maps, raised in the report -- and the
    archive listed the same mission with nothing high risk in it.

    One query for every mission, carrying only what `isHighRiskAp` reads, judged
    on what each mission saw (migration 022) rather than on the shared row. The
    work is one pass over the distinct (mission, access point) pairs, which is
    what the SQL count already had to visit.
  */
  const rows = await db.select<(Record<string, unknown> & { mission_id: string })[]>(`
    SELECT s.mission_id                               AS mission_id,
           a.bssid                                    AS bssid,
           COALESCE(p.ssid, a.ssid)                   AS ssid,
           COALESCE(p.encryption, a.encryption)       AS encryption,
           a.vendor, a.channel, a.band,
           a.wps_enabled, a.wps_locked, a.wps_scanned_at,
           COALESCE(p.is_evil_twin, a.is_evil_twin)   AS is_evil_twin,
           CASE WHEN p.bssid IS NOT NULL THEN p.rogue_verdict ELSE a.rogue_verdict END AS rogue_verdict,
           CASE WHEN p.bssid IS NOT NULL THEN p.rogue_score ELSE a.rogue_score END     AS rogue_score,
           CASE WHEN p.bssid IS NOT NULL THEN p.connected_stations ELSE a.connected_stations END AS connected_stations
    FROM (SELECT DISTINCT mission_id, bssid FROM scan_logs) s
    JOIN access_points a ON a.bssid = s.bssid
    LEFT JOIN mission_access_points p ON p.mission_id = s.mission_id AND p.bssid = s.bssid
  `);
  const highRisk = new Map<string, number>();
  for (const row of rows) {
    if (isHighRiskAp(row)) highRisk.set(row.mission_id, (highRisk.get(row.mission_id) ?? 0) + 1);
  }
  for (const m of missions) m.high_risk_aps = highRisk.get(m.id) ?? 0;
  return missions;
}

/**
 * Where the most recent real surveys took place: one point per mission, the mean
 * of its GPS track. Used to ask whether the offline basemap covers the places
 * the operator actually works. Simulated missions are left out -- the simulator
 * puts its scenario wherever it likes -- and so are missions with no track.
 */
export async function getRecentSurveyCentres(limit = 10): Promise<{ id: string; name: string; lat: number; lon: number }[]> {
  const db = await getDb();
  const rows = await db.select<{ id: string; name: string; lat: number; lon: number }[]>(`
    SELECT m.id AS id, m.name AS name, AVG(g.latitude) AS lat, AVG(g.longitude) AS lon
    FROM missions m
    JOIN gps_logs g ON g.mission_id = m.id
    WHERE m.is_simulated = 0
    GROUP BY m.id
    ORDER BY m.start_time DESC
    LIMIT $1
  `, [limit]);
  return rows.filter(r => Number.isFinite(r.lat) && Number.isFinite(r.lon));
}

export async function deleteMission(missionId: string): Promise<void> {
  /*
    `gps_logs`, `scan_logs` and `mission_coverage` all declare
    `REFERENCES missions(id) ON DELETE CASCADE`, so the last statement would
    clear them on its own. They are still deleted explicitly because the cascade
    only fires when `PRAGMA foreign_keys` is on, which is a per-connection
    setting on a pooled connection nobody here controls.

    `findings` and `assessment_baselines` carry a plain `mission_id TEXT` with no
    foreign key, so nothing cascades to them. They were left behind: rows
    describing a mission that no longer exists, still counted by every query
    that does not filter by mission — which is how a deleted survey went on
    contributing to a headline risk figure. A finding is a statement about a
    mission's observations; deleting the mission deletes the grounds for it.

    `evidence_files` (written by v1.x captures) is the same omission and holds
    capture paths, so it is cleared too.

    One transaction, so a failure part-way cannot leave half a mission behind.
    The pages are reclaimed afterwards: rows leave the index, not the file.
  */
  await executeTransaction([
    { sql: 'DELETE FROM gps_logs WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM scan_logs WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM mission_coverage WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM mission_access_points WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM findings WHERE mission_id = $1', values: [missionId] },
    { sql: `DELETE FROM baseline_findings WHERE baseline_id IN
              (SELECT id FROM assessment_baselines WHERE mission_id = $1)`, values: [missionId] },
    { sql: 'DELETE FROM assessment_baselines WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM evidence_files WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM missions WHERE id = $1', values: [missionId] },
  ]);
  await reclaimFreePages();
}

export interface MissionData {
  aps: AccessPoint[];
  gpsPath: [number, number][];
}

export async function getMissionData(missionId: string, locationMethod: 'bayesian_grid' | 'trilateration' | 'weighted_centroid' | 'peak_rssi' = 'bayesian_grid'): Promise<MissionData> {
  const db = await getDb();
  
  // 1. Get all unique APs for this mission.
  //
  //    What this mission observed comes from `mission_access_points`; the shared
  //    row supplies only what is not per survey (vendor, channel, WPS
  //    measurement). Reading the shared row alone replayed another mission's
  //    encryption and flags as this one's.
  const aps = await db.select<AccessPoint[]>(`
    SELECT a.*,
           COALESCE(p.ssid, a.ssid)                   AS ssid,
           COALESCE(p.encryption, a.encryption)       AS encryption,
           COALESCE(p.cipher, a.cipher)               AS cipher,
           COALESCE(p.auth_type, a.auth_type)         AS auth_type,
           COALESCE(p.is_vulnerable, a.is_vulnerable) AS is_vulnerable,
           COALESCE(p.is_evil_twin, a.is_evil_twin)   AS is_evil_twin,
           CASE WHEN p.bssid IS NOT NULL THEN p.rogue_verdict ELSE a.rogue_verdict END       AS rogue_verdict,
           CASE WHEN p.bssid IS NOT NULL THEN p.rogue_score ELSE a.rogue_score END           AS rogue_score,
           CASE WHEN p.bssid IS NOT NULL THEN p.rogue_indicators ELSE a.rogue_indicators END AS rogue_indicators,
           COALESCE(p.radio_type, a.radio_type)       AS radio_type,
           CASE WHEN p.bssid IS NOT NULL THEN p.connected_stations ELSE a.connected_stations END AS connected_stations,
           CASE WHEN p.bssid IS NOT NULL THEN p.channel_utilization_pct ELSE a.channel_utilization_pct END AS channel_utilization_pct,
           COALESCE(p.is_simulated, a.is_simulated)   AS is_simulated,
           COALESCE(p.first_seen, a.first_seen)       AS first_seen,
           COALESCE(p.last_seen, a.last_seen)         AS last_seen
    FROM access_points a
    JOIN (SELECT DISTINCT bssid FROM scan_logs WHERE mission_id = $1) m ON a.bssid = m.bssid
    LEFT JOIN mission_access_points p ON p.mission_id = $1 AND p.bssid = a.bssid
  `, [missionId]);

  // 2. Fetch all scan logs for this mission to perform Post-Processing refinement
  // `frequency` is in this list because the code below reads it. It was not,
  // and the read was written as `(log as any).frequency` — so it was always
  // `undefined`, and every replayed sighting reached the localizer with no
  // frequency at all. The path-loss model then fell back to its default band
  // for a 5 GHz access point, which is a systematic distance error in the
  // position and the error radius the report prints. The column has been
  // written since migration 001; only the SELECT was missing it, and the `any`
  // cast is what stopped the compiler saying so.
  const logs = await db.select<{bssid: string, rssi: number, latitude: number,
                                longitude: number, frequency: number | null}[]>(`
    SELECT bssid, rssi, latitude, longitude, frequency
    FROM scan_logs
    WHERE mission_id = $1 AND latitude IS NOT NULL AND longitude IS NOT NULL
  `, [missionId]);

  // rogue_indicators is stored as JSON text; parse it back so a replayed archive
  // can print the reasons behind a verdict, not just the verdict.
  for (const ap of aps as any[]) {
    // The column is `is_simulated`; every consumer of a live sighting reads
    // `simulated`. Without this a replayed simulator run had no `simulated`
    // field at all, and archiving the replay stored it as FIELD data.
    ap.simulated = Number(ap.is_simulated) === 1;
    if (typeof ap.rogue_indicators === 'string') {
      try {
        ap.rogue_indicators = JSON.parse(ap.rogue_indicators);
      } catch {
        ap.rogue_indicators = [];
      }
    }
  }

  // 3. Re-aggregate sightings per BSSID.
  //    selectDiverse (inside mergeObservation) keeps the geometry and the full
  //    signal range rather than the strongest N, which is what the old
  //    "top 100 highest RSSI" rule did — and which discarded exactly the distant
  //    weak readings the estimators need to place a transmitter.
  const historyMap = new Map<string, Observation[]>();
  for (const log of logs) {
    const obs: Observation = {
      lat: log.latitude, lon: log.longitude, rssi: log.rssi,
      frequency: log.frequency ?? null,
    };
    historyMap.set(log.bssid, mergeObservation(historyMap.get(log.bssid) || [], obs, 100));
  }

  // 4. Apply the selected estimator.
  //
  //    Yielding to the event loop every few access points keeps the UI alive
  //    while this runs. The grid search costs about 6 ms per AP, so a 200-AP
  //    archive is roughly a second of work — long enough that doing it in one
  //    synchronous block visibly freezes the window while a mission opens.
  //    (It was 40 ms per AP, i.e. nine seconds, before the search was optimised.)
  const YIELD_EVERY = 12;
  let processed = 0;

  for (const ap of aps) {
    if (++processed % YIELD_EVERY === 0) {
      await new Promise<void>(resolve => setTimeout(resolve, 0));
    }
    const history = historyMap.get(ap.bssid) || [];

    // A GPR position stored by an earlier version is recomputed like any
    // other. It was kept in preference to the estimate as "the most accurate
    // the tool can produce"; it is the peak of a smoothed signal field, which
    // lies on the route driven, not at the transmitter. With no sightings to
    // recompute from, the stored position is all there is and is left alone.
    if (history.length > 0) {
      // Find peak for UI display
      const peak = history.reduce((max, obs) => obs.rssi > max.rssi ? obs : max, history[0]);
      ap.rssi = peak.rssi;

      // Refine the location, and keep everything the estimate says about how
      // much it is worth. Storing only the point is what let a coin-flip
      // position be presented as a fact.
      const estimate = estimateLocation(history, locationMethod);
      ap.latitude = estimate.lat;
      ap.longitude = estimate.lon;
      ap.location_method = estimate.method;
      // Carried into the archive, not just held in the live store. Without it
      // the report redraws an unresolved position as a resolved one: the notes
      // still say the receiver never moved, but every structured consumer --
      // the survey map, the position-quality table -- sees a coordinate like
      // any other. A caveat that only exists in prose is one a figure can
      // contradict.
      ap.location_resolved = estimate.resolved !== false;
      ap.location_confidence = estimate.confidence;
      ap.location_error_m = estimate.errorRadiusM;
      ap.location_mode_error_m = estimate.modeRadiusM ?? null;
      ap.location_mirror_lat = estimate.mirrorCandidate?.lat ?? null;
      ap.location_mirror_lon = estimate.mirrorCandidate?.lon ?? null;
      ap.location_mirror_distance_m = estimate.mirrorDistanceM ?? null;
      ap.geometry_cross_track_m = estimate.geometry.crossTrackM;
      ap.geometry_along_track_m = estimate.geometry.alongTrackM;
      ap.geometry_ambiguous = estimate.geometry.mirrorAmbiguous ? 1 : 0;
      ap.location_notes = JSON.stringify(estimate.notes);
    }
  }

  // Get the GPS path (ordered by time)
  const gpsRows = await db.select<{latitude: number, longitude: number}[]>(`
    SELECT latitude, longitude FROM gps_logs 
    WHERE mission_id = $1 
    ORDER BY timestamp ASC
  `, [missionId]);

  const gpsPath = gpsRows.map((r: any) => [r.longitude, r.latitude] as [number, number]);

  return { aps, gpsPath };
}

export async function getMissionRawLogs(missionId: string): Promise<{bssid: string, rssi: number, lat: number, lon: number}[]> {
  const db = await getDb();
  const logs = await db.select<{bssid: string, rssi: number, latitude: number, longitude: number}[]>(`
    SELECT bssid, rssi, latitude, longitude 
    FROM scan_logs 
    WHERE mission_id = $1 AND latitude IS NOT NULL AND longitude IS NOT NULL
  `, [missionId]);
  
  return logs.map(l => ({
    bssid: l.bssid,
    rssi: l.rssi,
    lat: l.latitude,
    lon: l.longitude
  }));
}
