import { getDb, reclaimSoon, executeTransaction } from './database';
import type { Mission, AccessPoint } from '../types/models';
import { estimateLocation, historyFromReadings, HISTORY_CAP, type LocationEstimate, type Observation } from './localization';
import { resolveDevices } from './devices';
import { isHighRiskAp, HIGH_RISK_RULES_VERSION } from './apRisk';
import { estimateFields } from './estimateFields';
import { coordinatePair } from './numbers';
import { parseDbTime } from './time';
import { CLOCK_DETAIL } from './wifiOutages';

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
  clockSetBackS();
  await db.execute(
    "INSERT INTO missions (id, name, status, start_time, is_simulated) VALUES ($1, $2, $3, datetime('now'), $4)",
    [id, name, 'ACTIVE', simulated ? 1 : 0]
  );
  return id;
}

export async function completeMission(missionId: string): Promise<void> {
  await noteClock(missionId);
  await writing;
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

const finite = (v: number | null | undefined) =>
  typeof v === 'number' && Number.isFinite(v) ? v : null;

/** Knots to km/h: one international nautical mile is 1852 m. */
export const KNOTS_TO_KMH = 1.852;

/**
 * A row's speed in km/h, as an SQL expression over a table alias.
 *
 * `speed_kmh` from migration 024 on. Before it, `speed` held what the fix
 * carried: knots from a real receiver (NMEA RMC), km/h from the simulator, and
 * nothing in the column said which. Every reader of a speed goes through this,
 * so none of them reads knots as km/h.
 *
 * `simulated` is an SQL expression that is 1 for a simulated row: the row's own
 * `is_simulated` in `scan_logs`; `gps_logs` has none, so a reader of it passes
 * the mission's.
 */
export const speedKmhSql = (alias: string, simulated = `${alias}.is_simulated`) =>
  `COALESCE(${alias}.speed_kmh, CASE WHEN ${alias}.speed IS NULL THEN NULL `
  + `WHEN COALESCE(${simulated}, 0) = 1 THEN ${alias}.speed `
  + `ELSE ${alias}.speed * ${KNOTS_TO_KMH} END)`;

/**
 * Record a fix on the route. `speedKmh` is km/h, as the engine sends it in
 * `speed_kmh`; the old `speed` column is no longer written (migration 024).
 * `quality` is the fix's HDOP and satellite count (migration 026), so how good
 * the route was can be judged after the survey.
 */
export async function logGps(
  missionId: string, lat: number, lon: number, heading: number | null, speedKmh: number | null,
  quality: { hdop?: number | null; satellites?: number | null } = {},
): Promise<void> {
  const db = await getDb();
  // `heading || 0` and `speed || 0` recorded an unknown heading and speed as
  // "stationary, facing due north" — a measurement, not a gap. Both columns are
  // nullable (migration 003), so absence can be stored as absence. A receiver
  // that reports no course over ground is common at low speed, and coverage
  // reporting reads these rows back.
  //
  // HDOP 0 is the "no figure" `gps/reader.py` documents, not a perfect fix.
  const hdop = finite(quality.hdop);
  await db.execute(
    'INSERT INTO gps_logs (mission_id, latitude, longitude, heading, speed_kmh, hdop, satellites) VALUES ($1, $2, $3, $4, $5, $6, $7)',
    [missionId, lat, lon, finite(heading), finite(speedKmh),
     hdop !== null && hdop > 0 ? hdop : null, finite(quality.satellites)]
  );
}

/**
 * GPS fix quality at the moment of a sighting, and when it was heard.
 *
 * Times are Unix seconds, as the engine sends them. `fixAt` and the quality
 * fields describe the fix that placed the reading when the engine says which
 * one that was; otherwise they are the latest fix the app had, which can be a
 * scan cycle away from it.
 */
export interface FixQuality {
  hdop?: number | null;
  satellites?: number | null;
  altitude?: number | null;
  /** km/h. */
  speedKmh?: number | null;
  /** When the adapter heard the reading, Unix seconds. */
  heardAt?: number | null;
  /** When the fix that placed it was taken, Unix seconds. */
  fixAt?: number | null;
}

/**
 * Unix seconds as SQLite's own UTC form, with milliseconds, or null.
 * Read back by `parseDbTime` like every other stamp in the database.
 */
export function unixToDbTime(seconds: number | null | undefined): string | null {
  const s = finite(seconds);
  if (s === null || s <= 0) return null;
  const d = new Date(s * 1000);
  if (isNaN(d.getTime())) return null;
  return d.toISOString().replace('T', ' ').replace(/Z$/, '');
}

/**
 * Why a survey stopped recording, or that it started again (migration 024);
 * SUSPENDED and WOKE are the computer going to sleep and waking (027).
 */
export type MissionEventKind =
  | 'PAUSED' | 'RESUMED' | 'SCAN_ERROR' | 'SCAN_RECOVERED' | 'NO_ADAPTER' | 'SCAN_ABORTED'
  | 'SUSPENDED' | 'WOKE';

export interface MissionEvent {
  at: string;
  kind: MissionEventKind;
  detail: string | null;
}

/** The computer's clock against one nobody can set, ms, when last looked at. */
let clockOffset: number | null = null;

/** Whole seconds the computer's clock was set back since this was last asked, or 0. */
function clockSetBackS(): number {
  const offset = Date.now() - performance.now();
  const back = clockOffset === null ? 0 : clockOffset - offset;
  clockOffset = offset;
  return back >= 2000 ? Math.round(back / 1000) : 0;
}

/** The last event being written. One at a time: the order of the rows is the order things happened in. */
let writing: Promise<void> = Promise.resolve();

function writeEvent(missionId: string, kind: MissionEventKind, detail: string | null, at: string | null): Promise<void> {
  const mine = writing.then(async () => {
    const db = await getDb();
    // Cut by code point: the detail can be the engine's own message, and a cut
    // through a surrogate pair would make the write fail at the Tauri IPC.
    await db.execute(
      "INSERT INTO mission_events (mission_id, at, kind, detail) VALUES ($1, COALESCE($4, datetime('now')), $2, $3)",
      [missionId, kind, detail ? Array.from(String(detail)).slice(0, 500).join('') : null, at]
    );
  });
  writing = mine.catch(() => {});
  return mine;
}

/**
 * Write down that the computer's clock was set back during the survey, if it
 * was since this was last asked. Every stamp after it repeats earlier ones, and
 * without this a fault that spans it reads as shorter than it was, or as none.
 */
export async function noteClock(missionId: string): Promise<void> {
  const back = clockSetBackS();
  if (back === 0) return;
  await writeEvent(missionId, 'SCAN_RECOVERED', `${CLOCK_DETAIL} ${back} s.`, null)
    .catch(err => console.error('[DB] could not record that the clock was set back:', err));
}

/**
 * Write down that a survey paused, resumed, or stopped recording for a reason
 * of its own. Coverage reads these back to say why a stretch has no data.
 *
 * `at` (a database stamp, `unixToDbTime`) for an event that happened earlier
 * than it is written: the computer went to sleep at the last moment the engine
 * ran, and that is only known once it has woken.
 */
export async function recordMissionEvent(
  missionId: string, kind: MissionEventKind, detail: string | null = null, at: string | null = null,
): Promise<void> {
  void noteClock(missionId);
  await writeEvent(missionId, kind, detail, at);
}

export async function getMissionEvents(missionId: string): Promise<MissionEvent[]> {
  const db = await getDb();
  return db.select<MissionEvent[]>(
    'SELECT at, kind, detail FROM mission_events WHERE mission_id = $1 ORDER BY id ASC',
    [missionId]
  );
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
      radio_type, connected_stations, channel_utilization_pct, first_seen, last_seen,
      wps_scanned_at, owe_transition_bssid, owe_transition_ssid
    )
    -- encryption is NOT NULL here (migration 001), and a WLAN API row can carry
    -- no security reading. A NULL failed the insert and, with it, the mission
    -- row and the signal reading below: a 23-minute survey lost 22 access
    -- points that way. 'UNKNOWN' is the column's own default for "not reported".
    VALUES ($1, $2, $3, COALESCE(NULLIF($4, ''), 'UNKNOWN'), $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, datetime('now'), datetime('now'),
            CASE WHEN $22 = 1 THEN datetime('now') ELSE NULL END, $23, $24)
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
      -- 'UNKNOWN' is the stand-in above for no reading, so it never replaces one.
      encryption = CASE WHEN excluded.encryption NOT IN ('', 'UNKNOWN')
                        THEN excluded.encryption ELSE access_points.encryption END,
      cipher = CASE WHEN excluded.cipher IS NOT NULL THEN excluded.cipher ELSE access_points.cipher END,
      auth_type = CASE WHEN excluded.auth_type IS NOT NULL THEN excluded.auth_type ELSE access_points.auth_type END,
      -- The OWE transition pairing (migration 025), as auth_type.
      owe_transition_bssid = COALESCE(excluded.owe_transition_bssid, access_points.owe_transition_bssid),
      owe_transition_ssid = CASE WHEN excluded.owe_transition_bssid IS NOT NULL
                                 THEN excluded.owe_transition_ssid ELSE access_points.owe_transition_ssid END,
      is_vulnerable = MAX(access_points.is_vulnerable, excluded.is_vulnerable),
      is_evil_twin = MAX(access_points.is_evil_twin, excluded.is_evil_twin),
      -- WPS is a measurement only when the engine parsed the beacon's elements
      -- for it ($22, the row's wps_measured flag); then the freshest reading wins
      -- and wps_scanned_at says when. A sighting without that flag (an older
      -- engine, the fallback scan) carries no WPS data: it leaves a measured
      -- row as it is (as missionStore does), keeps the old MAX() on a row never
      -- measured, and never turns an unmeasured AP into a measured one.
      wps_enabled = CASE WHEN $22 = 1 THEN excluded.wps_enabled
                         WHEN access_points.wps_scanned_at IS NOT NULL THEN access_points.wps_enabled
                         ELSE MAX(access_points.wps_enabled, excluded.wps_enabled) END,
      wps_locked = CASE WHEN $22 = 1 THEN excluded.wps_locked
                        WHEN access_points.wps_scanned_at IS NOT NULL THEN access_points.wps_locked
                        ELSE MAX(access_points.wps_locked, excluded.wps_locked) END,
      wps_scanned_at = CASE WHEN $22 = 1 THEN excluded.wps_scanned_at
                            ELSE access_points.wps_scanned_at END,
      -- The version goes with the rest of the reading. A measured sighting with
      -- WPS off carries none, and keeping the earlier one left "WPS 1.0" beside
      -- wps_enabled = 0.
      wps_version = CASE WHEN $22 = 1 THEN excluded.wps_version
                         WHEN access_points.wps_scanned_at IS NOT NULL THEN access_points.wps_version
                         ELSE COALESCE(excluded.wps_version, access_points.wps_version) END,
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
    // Meaningful only with `wps_measured` (the engine parsed the beacon's WPS
    // element, $22 below); otherwise written only because the columns are
    // `NOT NULL` (migration 008), and `wps_scanned_at` stays NULL so the report
    // reads them as "not measured" rather than as an observation.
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
    typeof ap.channel_utilization_pct === 'number' ? ap.channel_utilization_pct : null,
    ap.wps_measured === true ? 1 : 0,
    ap.owe_transition_bssid || null, ap.owe_transition_ssid || null,
  ]);

  // 1b. What *this* mission saw of the access point (migration 022).
  //
  //     The row above is shared by every mission that ever saw the BSSID, so a
  //     replay read another survey's encryption and flags. Replay and the
  //     archive's risk counts read this one. Within a mission the security
  //     fields take the freshest non-null reading, and the rogue verdict keeps
  //     its best-informed value, as the shared row does.
  //
  //     WPS too (migration 029). It was read from the shared row, which holds
  //     the latest measurement from any mission, so a later survey that found
  //     WPS off took an earlier one's unlocked-PIN finding away. Only a sighting
  //     the engine measured ($18 not NULL) writes it, as on the shared row.
  const wpsMeasured = ap.wps_measured === true;
  await db.execute(`
    INSERT INTO mission_access_points (
      mission_id, bssid, ssid, encryption, cipher, auth_type, is_vulnerable,
      is_evil_twin, rogue_verdict, rogue_score, rogue_indicators, radio_type,
      connected_stations, channel_utilization_pct, is_simulated, first_seen, last_seen,
      owe_transition_bssid, owe_transition_ssid,
      wps_enabled, wps_locked, wps_version, wps_scanned_at
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, datetime('now'), datetime('now'), $16, $17,
            $18, $19, $20, CASE WHEN $18 IS NOT NULL THEN datetime('now') END)
    ON CONFLICT(mission_id, bssid) DO UPDATE SET
      wps_enabled = CASE WHEN excluded.wps_scanned_at IS NOT NULL
                         THEN excluded.wps_enabled ELSE mission_access_points.wps_enabled END,
      wps_locked = CASE WHEN excluded.wps_scanned_at IS NOT NULL
                        THEN excluded.wps_locked ELSE mission_access_points.wps_locked END,
      -- As measured, NULL included: a measured sighting with WPS off carries no
      -- version, and the earlier one stayed beside wps_enabled = 0.
      wps_version = CASE WHEN excluded.wps_scanned_at IS NOT NULL
                         THEN excluded.wps_version ELSE mission_access_points.wps_version END,
      wps_scanned_at = COALESCE(excluded.wps_scanned_at, mission_access_points.wps_scanned_at),
      last_seen = datetime('now'),
      ssid = COALESCE(excluded.ssid, mission_access_points.ssid),
      encryption = CASE WHEN excluded.encryption IS NOT NULL AND excluded.encryption <> ''
                        THEN excluded.encryption ELSE mission_access_points.encryption END,
      cipher = COALESCE(excluded.cipher, mission_access_points.cipher),
      auth_type = COALESCE(excluded.auth_type, mission_access_points.auth_type),
      owe_transition_bssid = COALESCE(excluded.owe_transition_bssid, mission_access_points.owe_transition_bssid),
      owe_transition_ssid = CASE WHEN excluded.owe_transition_bssid IS NOT NULL
                                 THEN excluded.owe_transition_ssid ELSE mission_access_points.owe_transition_ssid END,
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
    ap.owe_transition_bssid || null, ap.owe_transition_ssid || null,
    wpsMeasured ? (ap.wps_enabled ? 1 : 0) : null,
    wpsMeasured ? (ap.wps_locked ? 1 : 0) : null,
    wpsMeasured ? (ap.wps_version || null) : null,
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

  // `speed_kmh`, not `speed`: see migration 024 and `speedKmhSql`. `heard_at`
  // and `fix_at` are the reading's own time and its fix's, where known;
  // `timestamp` stays the insert time it always was.
  await db.execute(`
    INSERT INTO scan_logs (mission_id, bssid, rssi, channel, frequency, latitude, longitude,
                           altitude, speed_kmh, hdop, satellites, is_simulated, heard_at, fix_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
  `, [
    missionId, ap.bssid, ap.rssi, ap.channel ?? null, ap.frequency ?? null, lat, lon,
    finite(fix.altitude), finite(fix.speedKmh), finite(fix.hdop), finite(fix.satellites),
    simulated, unixToDbTime(fix.heardAt), unixToDbTime(fix.fixAt),
  ]);
}

/**
 * Persist a refined location.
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
    expensive thing in the app to lose: a refined position can be minutes of
    computation.

    The match is now case-insensitive, as the WPS scan's update (since
    removed) already was. The two disagreed — this one required an exact
    match — so a caller holding a lowercase BSSID (netsh and PyWiFi do not
    agree on case) updated zero rows and nothing anywhere said so. This function's own header records the last
    time a write here failed invisibly; that is the reason for the check rather
    than only the fix.
  */
  if (!result.rowsAffected) {
    console.warn(`[DB] saveApLocation matched no access point for BSSID ${bssid}; `
      + `the ${method} position was not stored.`);
  }
}

/*
  HIGH RISK is the rule set's answer, so it is computed in the app rather than
  in SQL.

  The tile counted `is_vulnerable OR encryption = 'OPEN'`, a rule of its own.
  A likely or confirmed rogue and an unlocked WPS PIN are HIGH to the rule set
  -- counted by the live KPI, red on both maps, raised in the report -- and the
  archive listed the same mission with nothing high risk in it.

  These are the rows it is computed from: one per (mission, access point),
  carrying only what `isHighRiskAp` reads, judged on what each mission saw
  (migration 022) rather than on the shared row. The shared row fills in only
  what that mission's row left empty, as `getMissionData` does when it has a
  mission row. `$1` is a JSON array of the missions to count.

  Migration 032's trigger on `access_points` clears a mission's stored count
  when one of the columns read here from `a` changes; a test holds the two
  lists together. Any edit to this text changes `highRiskCacheKey`, so every
  stored count is recomputed under it.
*/
export const HIGH_RISK_ROWS_SQL = `
    SELECT p.mission_id                               AS mission_id,
           a.bssid                                    AS bssid,
           COALESCE(p.ssid, a.ssid)                   AS ssid,
           COALESCE(p.encryption, a.encryption)       AS encryption,
           -- Rule set 8 reads the cipher and key management beside the family:
           -- without them a TKIP-only WPA2 network is WPA2 (10) here and WPA1
           -- (72, HIGH) in the report.
           COALESCE(p.cipher, a.cipher)               AS cipher,
           COALESCE(p.auth_type, a.auth_type)         AS auth_type,
           -- Rule set 10: an open network paired with an OWE one is MEDIUM.
           p.owe_transition_bssid                     AS owe_transition_bssid,
           a.vendor, a.channel, a.band,
           -- WPS as this mission measured it (migration 029), as getMissionData.
           COALESCE(p.wps_enabled, 0)                 AS wps_enabled,
           COALESCE(p.wps_locked, 0)                  AS wps_locked,
           p.wps_version                              AS wps_version,
           p.wps_scanned_at                           AS wps_scanned_at,
           COALESCE(p.is_evil_twin, a.is_evil_twin)   AS is_evil_twin,
           p.rogue_verdict                            AS rogue_verdict,
           p.rogue_score                              AS rogue_score,
           p.connected_stations                       AS connected_stations
    FROM mission_access_points p
    JOIN access_points a ON a.bssid = p.bssid
    WHERE p.mission_id IN (SELECT value FROM json_each($1))
`;

/**
 * What a stored HIGH RISK count must have been computed with to be used: the
 * rule set's answers (`HIGH_RISK_RULES_VERSION`) and the rows it read
 * (`HIGH_RISK_ROWS_SQL`, by an FNV-1a digest of its text).
 */
export function highRiskCacheKey(): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < HIGH_RISK_ROWS_SQL.length; i++) {
    hash ^= HIGH_RISK_ROWS_SQL.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return `rules ${HIGH_RISK_RULES_VERSION}; rows ${hash.toString(16).padStart(8, '0')}`;
}

/** The two columns of migration 032, which are the list's business only. */
type MissionRow = Mission & { high_risk_cache?: number | null; high_risk_cache_key?: string | null };

/*
  The archive list reads `mission_access_points`, not `scan_logs`.

  Both of its queries used to go through `scan_logs`, the largest table: the
  count grouped every reading of every mission, and the HIGH RISK query took
  DISTINCT (mission, access point) over all of them. On a test database of 50
  missions and 500,000 readings that was close to a second each time the
  drawer opened. `mission_access_points` already holds one row per mission and
  access point (written with every sighting since migration 022, and filled in
  from `scan_logs` for older missions), so the same answers come from a table
  with one row where `scan_logs` has dozens.

  One difference, on purpose: an access point heard without a signal reading
  writes a `mission_access_points` row but no `scan_logs` row (see
  `logAccessPoint`), so it is now counted in the mission's access points and
  can count towards HIGH RISK. It was heard in that mission, so it belongs in
  the count; the replay still lists only access points it has readings for.
*/
export async function getMissions(): Promise<Mission[]> {
  const db = await getDb();
  const missions = await db.select<MissionRow[]>(`
    SELECT
      m.*,
      (SELECT COUNT(*) FROM mission_access_points p WHERE p.mission_id = m.id) as total_aps
    FROM missions m
    ORDER BY m.start_time DESC
  `);

  /*
    Each mission's HIGH RISK count is kept with it (migration 032), and only
    the missions without a current one are counted here.

    Counting every mission on every open carried one row per (mission, access
    point) to the window, with every field the rule set reads: about 11 MB per
    open on a test database of 50 missions and 30,000 such rows, growing with
    every survey kept.

    A stored count is used only if it is set and carries the current key.
    The database clears it itself on any write that could change it (the
    triggers in 032), so a survey being recorded is simply recounted after
    each sighting, and an earlier one when a later survey changes a shared
    row it reads.

    A sighting can land while this counts. So the missions to count are first
    marked with a token of this call's own, which those triggers clear like a
    count, and a result is stored only where the token is still there. A
    count that raced a write is returned, as any read would be, and left for
    the next open to redo. Storing is a convenience: if it fails, the counts
    are still right and only the next open pays for them again.
  */
  const key = highRiskCacheKey();
  const highRisk = new Map<string, number>();
  const stale: string[] = [];
  for (const m of missions) {
    if (m.high_risk_cache !== null && m.high_risk_cache !== undefined && m.high_risk_cache_key === key) {
      highRisk.set(m.id, Number(m.high_risk_cache));
    } else {
      stale.push(m.id);
    }
  }

  if (stale.length) {
    const ids = JSON.stringify(stale);
    const token = `counting ${crypto.randomUUID()}`;
    let marked = false;
    try {
      await db.execute(
        `UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = $1
          WHERE id IN (SELECT value FROM json_each($2))`,
        [token, ids]
      );
      marked = true;
    } catch (err) {
      console.warn('[DB] could not mark HIGH RISK counts for storing; they are counted, not stored:', err);
    }

    const rows = await db.select<(Record<string, unknown> & { mission_id: string })[]>(HIGH_RISK_ROWS_SQL, [ids]);
    const counted: Record<string, number> = Object.fromEntries(stale.map(id => [id, 0]));
    for (const row of rows) {
      if (isHighRiskAp(row)) counted[row.mission_id] = (counted[row.mission_id] ?? 0) + 1;
    }
    for (const id of stale) highRisk.set(id, counted[id]);

    if (marked) {
      try {
        await db.execute(
          `UPDATE missions
              SET high_risk_cache = (SELECT j.value FROM json_each($1) j WHERE j.key = missions.id),
                  high_risk_cache_key = $2
            WHERE high_risk_cache_key = $3`,
          [JSON.stringify(counted), key, token]
        );
      } catch (err) {
        console.warn('[DB] could not store HIGH RISK counts; the next open counts them again:', err);
      }
    }
  }

  for (const m of missions) {
    m.high_risk_aps = highRisk.get(m.id) ?? 0;
    delete m.high_risk_cache;
    delete m.high_risk_cache_key;
  }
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

    `access_points` is shared between missions, so it was never touched here,
    and a network seen only in the deleted mission kept its row -- name,
    security, stored position -- with nothing left in the archive that saw it.
    Those rows go now; a network any other mission saw stays. "Saw" is read from
    `mission_access_points` (one row per mission and network, including
    networks heard without a signal reading) and, after this mission's own
    readings are gone, from any `scan_logs` row left, since a reading keeps its
    network's row by foreign key. `vulnerability_results` references it too; v2
    never writes that table, but a row from v1 must not make the whole delete
    fail. The statement sits after this mission's readings are deleted and
    before its `mission_access_points` rows, which name the candidates.

    The foreign key is also why `idx_scan_bssid` stays, although no query reads
    it: with `foreign_keys` on, every deleted `access_points` row makes SQLite
    look for readings that still name it. Without the index that is a full scan
    of `scan_logs` per network -- 120 networks took 14.7 s on a 500,000-reading
    test database, against 75 ms with it.

    One transaction, so a failure part-way cannot leave half a mission behind.
    The pages are reclaimed afterwards, or at the next start if a survey or a
    sweep is running: rows leave the index, not the file.
  */
  await executeTransaction([
    { sql: 'DELETE FROM gps_logs WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM scan_logs WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM mission_events WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM mission_coverage WHERE mission_id = $1', values: [missionId] },
    { sql: `DELETE FROM access_points
            WHERE bssid IN (SELECT bssid FROM mission_access_points WHERE mission_id = $1
                            EXCEPT
                            SELECT bssid FROM mission_access_points WHERE mission_id <> $1)
              AND NOT EXISTS (SELECT 1 FROM scan_logs s WHERE s.bssid = access_points.bssid)
              AND NOT EXISTS (SELECT 1 FROM vulnerability_results v WHERE v.bssid = access_points.bssid)`,
      values: [missionId] },
    { sql: 'DELETE FROM mission_access_points WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM findings WHERE mission_id = $1', values: [missionId] },
    { sql: `DELETE FROM baseline_findings WHERE baseline_id IN
              (SELECT id FROM assessment_baselines WHERE mission_id = $1)`, values: [missionId] },
    { sql: 'DELETE FROM assessment_baselines WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM evidence_files WHERE mission_id = $1', values: [missionId] },
    { sql: 'DELETE FROM missions WHERE id = $1', values: [missionId] },
  ]);
  // Now if nothing is recording, otherwise at the next start: see `reclaimSoon`.
  await reclaimSoon();
}

export interface MissionData {
  aps: AccessPoint[];
  gpsPath: [number, number][];
  /** Each fix's time, ms, parallel to `gpsPath`; null where unreadable. */
  gpsTimes?: (number | null)[];
  /** PAUSED and RESUMED, ms. */
  pauses?: number[];
}

export async function getMissionData(missionId: string, locationMethod: 'bayesian_grid' | 'trilateration' | 'weighted_centroid' | 'peak_rssi' = 'bayesian_grid'): Promise<MissionData> {
  const db = await getDb();
  
  // 1. Get all unique APs for this mission.
  //
  //    What this mission observed comes from `mission_access_points`; the shared
  //    row supplies only what is not per survey (vendor, channel). Reading the
  //    shared row alone replayed another mission's encryption and flags as this
  //    one's.
  //
  //    WPS is per mission too (migration 029). No measurement in this mission
  //    is "not measured" (0, with no wps_scanned_at), not whatever a later
  //    survey of the same access point found.
  const aps = await db.select<AccessPoint[]>(`
    SELECT a.*,
           COALESCE(p.ssid, a.ssid)                   AS ssid,
           COALESCE(p.encryption, a.encryption)       AS encryption,
           COALESCE(p.cipher, a.cipher)               AS cipher,
           COALESCE(p.auth_type, a.auth_type)         AS auth_type,
           CASE WHEN p.bssid IS NOT NULL THEN p.owe_transition_bssid ELSE a.owe_transition_bssid END AS owe_transition_bssid,
           CASE WHEN p.bssid IS NOT NULL THEN p.owe_transition_ssid ELSE a.owe_transition_ssid END   AS owe_transition_ssid,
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
           COALESCE(p.last_seen, a.last_seen)         AS last_seen,
           CASE WHEN p.bssid IS NOT NULL THEN COALESCE(p.wps_enabled, 0) ELSE a.wps_enabled END AS wps_enabled,
           CASE WHEN p.bssid IS NOT NULL THEN COALESCE(p.wps_locked, 0) ELSE a.wps_locked END   AS wps_locked,
           CASE WHEN p.bssid IS NOT NULL THEN p.wps_version ELSE a.wps_version END               AS wps_version,
           CASE WHEN p.bssid IS NOT NULL THEN p.wps_scanned_at ELSE a.wps_scanned_at END         AS wps_scanned_at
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
  //
  // In the order they were recorded, which is the order of `idx_scan_mission_time`
  // (the id breaks ties within a second without a sort). Unordered, the planner
  // read the mission through `idx_scan_mission_bssid`, one network at a time,
  // jumping about the table: 1.6-1.8 s against 0.35-0.65 s for a made-up
  // mission of 338,460 readings, the size of the largest one measured. Each
  // network's readings still come in the order they were written, so its
  // history is the same, unless the computer's clock was set back during the
  // survey: readings stamped with the repeated seconds then come in time order.
  //
  // The HDOP only where the reading names the fix that placed it (`fix_at`), as
  // the live path does (`fixHdopOf`); a row without one holds whichever HDOP the
  // engine reported last.
  const logs = await db.select<{bssid: string, rssi: number, latitude: number,
                                longitude: number, frequency: number | null, hdop: number | null}[]>(`
    SELECT bssid, rssi, latitude, longitude, frequency,
           CASE WHEN fix_at IS NOT NULL THEN hdop END AS hdop
    FROM scan_logs
    WHERE mission_id = $1 AND latitude IS NOT NULL AND longitude IS NOT NULL
    ORDER BY timestamp, id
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
  //    selectDiverse keeps the geometry and the full signal range rather than
  //    the strongest N, which is what the old "top 100 highest RSSI" rule did —
  //    and which discarded exactly the distant weak readings the estimators
  //    need to place a transmitter. Grouped first and thinned once per AP
  //    (historyFromReadings), yielding as it goes: folded in one reading at a
  //    time, a mission that looped one area froze the window for seconds.
  const readingsByBssid = new Map<string, Observation[]>();
  for (const log of logs) {
    const list = readingsByBssid.get(log.bssid);
    const obs: Observation = {
      lat: log.latitude, lon: log.longitude, rssi: log.rssi,
      frequency: log.frequency ?? null,
      hdop: log.hdop ?? null,
    };
    if (list) list.push(obs); else readingsByBssid.set(log.bssid, [obs]);
  }
  const historyMap = new Map<string, Observation[]>();
  // By time, not by count: one AP heard from thousands of places costs as much
  // as a hundred heard from a few.
  let sinceYield = performance.now();
  for (const [bssid, readings] of readingsByBssid) {
    historyMap.set(bssid, historyFromReadings(readings, HISTORY_CAP));
    if (performance.now() - sinceYield > 30) {
      await new Promise<void>(resolve => setTimeout(resolve, 0));
      sinceYield = performance.now();
    }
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
  /** Each network's own estimate, for the device pass below. */
  const ownEstimates = new Map<string, LocationEstimate>();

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
      // position be presented as a fact. `location_resolved` in particular:
      // without it the report redraws an unresolved position as a resolved one.
      const estimate = estimateLocation(history, locationMethod);
      ownEstimates.set(ap.bssid, estimate);
      ap.latitude = estimate.lat;
      ap.longitude = estimate.lon;
      // Every field the estimate fills, from the one list the live store uses
      // too (see estimateFields). This kept its own list, and so did the store,
      // and the two disagreed about what a survey's report contained.
      Object.assign(ap, estimateFields(estimate));
    }
  }

  // 5. Networks to devices. A router's 2.4 and 5 GHz networks, its guest SSID
  //    and its hidden backhaul are one box: they are counted as one device and
  //    placed from all their readings together, where that is better than each
  //    alone (see devices.ts). The live store does the same before archiving
  //    (`settleEstimates`), so a replay and a live archive agree.
  const { outcomes } = await resolveDevices(aps.map(ap => ({
    bssid: ap.bssid,
    ssid: ap.ssid,
    history: historyMap.get(ap.bssid) || [],
    estimate: ownEstimates.get(ap.bssid) ?? null,
  })), locationMethod);
  for (const ap of aps) {
    const outcome = outcomes.get(ap.bssid);
    if (!outcome) continue;
    Object.assign(ap, outcome.fields);
    if (outcome.estimate) {
      ap.latitude = outcome.estimate.lat;
      ap.longitude = outcome.estimate.lon;
      Object.assign(ap, estimateFields(outcome.estimate));
    }
  }

  // Get the GPS path (ordered by time), with each fix's time so the replayed
  // map breaks its line where the receiver recorded nothing (src/lib/track.ts).
  const gpsRows = await db.select<{latitude: number, longitude: number, timestamp: string}[]>(`
    SELECT latitude, longitude, timestamp FROM gps_logs
    WHERE mission_id = $1
    ORDER BY timestamp ASC, id ASC
  `, [missionId]);

  const gpsPath = gpsRows.map((r: any) => [r.longitude, r.latitude] as [number, number]);
  const gpsTimes = gpsRows.map(r => parseDbTime(r.timestamp)?.getTime() ?? null);
  const pauses = await getMissionPauses(missionId);

  return { aps, gpsPath, gpsTimes, pauses };
}

/**
 * When the operator paused or resumed a mission, or the computer slept or
 * woke, in ms, for breaking its route (`src/lib/track.ts`). Either between two
 * fixes is a bridge however short.
 */
export async function getMissionPauses(missionId: string): Promise<number[]> {
  const db = await getDb();
  const rows = await db.select<{ at: string }[]>(
    "SELECT at FROM mission_events WHERE mission_id = $1 AND kind IN ('PAUSED', 'RESUMED', 'SUSPENDED', 'WOKE') ORDER BY at ASC, id ASC",
    [missionId]
  );
  return rows.map(r => parseDbTime(r.at)?.getTime()).filter((t): t is number => typeof t === 'number' && Number.isFinite(t));
}

/** One place an access point was heard from during a mission, and how strongly. */
export interface ApReading { lat: number; lon: number; rssi: number }

/**
 * Where one access point was heard from in one mission, for the report map's
 * focus view, or null when the mission is not in this computer's database.
 *
 * Null and an empty list are different answers. An archive imported from
 * another machine, or one whose mission was deleted, carries no readings at all
 * -- the archive keeps the estimates, not the measurements -- and the map says
 * so rather than drawing an empty set as though nothing had been heard.
 *
 * Readings at the same spot (about a metre) are one point at the strongest
 * reading: a receiver parked for four hundred readings is one place, not four
 * hundred dots. `idx_scan_mission_bssid` serves the lookup. A pair that is not
 * a position (0, 0 is an absent column) is not a place it was heard from.
 */
export async function getApReadings(missionId: string, bssid: string): Promise<ApReading[] | null> {
  const db = await getDb();
  const mission = await db.select<{ id: string }[]>('SELECT id FROM missions WHERE id = $1', [missionId]);
  if (mission.length === 0) return null;
  const rows = await db.select<{ lat: number; lon: number; rssi: number }[]>(`
    SELECT ROUND(latitude, 5) AS lat, ROUND(longitude, 5) AS lon, MAX(rssi) AS rssi
    FROM scan_logs
    WHERE mission_id = $1 AND bssid = $2
      AND latitude IS NOT NULL AND longitude IS NOT NULL
    GROUP BY ROUND(latitude, 5), ROUND(longitude, 5)
  `, [missionId, bssid]);
  const out: ApReading[] = [];
  for (const r of rows) {
    const at = coordinatePair(r.lat, r.lon);
    const rssi = Number(r.rssi);
    if (at && Number.isFinite(rssi)) out.push({ lat: at.lat, lon: at.lon, rssi });
  }
  return out;
}
