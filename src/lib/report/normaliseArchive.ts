/**
 * An archive file from outside, made safe to store before anything reads it.
 *
 * Why this exists.
 *
 * IMPORT checked that six keys were truthy and stored the parsed file as it
 * was. Everything that reads an archive afterwards -- the table, the map, the
 * risk rules, the PDF -- was written against archives this app produced, and
 * assumes their types: `open_ports` is a list, an access point is an object, a
 * coordinate is a number on the globe. A file that broke one of those
 * assumptions threw during render, and the only error boundary wraps the whole
 * app. The Reports page selects the newest archive when it opens, the file
 * chooses its own timestamp, so REINITIALIZE landed on the same archive and
 * crashed again. PURGE, which deletes every archive, was the only way out.
 *
 * So the file is put into the shape the readers expect on the way in:
 *
 *   - A field of the wrong kind is corrected where the intent is plain (a number
 *     written as text) and dropped where it is not. Dropping is the safe
 *     direction: every reader already treats an absent field as "not recorded".
 *   - A list keeps the entries that are of the right kind and loses the rest.
 *   - A coordinate off the globe is removed, never moved onto it.
 *   - A timestamp in the future is set to the moment of import, so a file cannot
 *     pin itself to the top of the archive list.
 *
 * Only fields the app reads are checked. Anything else in the file is kept as it
 * came, so an archive this app wrote -- by any version -- imports unchanged.
 *
 * A file whose core is unusable (no id, no name, no time it was taken, no data
 * object) is refused with a reason rather than repaired: there is nothing to
 * show for it.
 */
import type { Report as IntelReport } from '../../stores/reportStore';
import { finiteNumber } from '../numbers';

export type ArchiveImport =
  | {
      ok: true;
      report: IntelReport;
      /** What was corrected or dropped, one line each, for the operator. Empty for a clean file. */
      repairs: string[];
    }
  | { ok: false; reason: string };

type Obj = Record<string, any>;

const isObj = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Collects what was changed, so the import can say so instead of fixing things silently. */
class Repairs {
  readonly lines: string[] = [];
  add(path: string, what: string) {
    this.lines.push(`${path}: ${what}`);
  }
}

function describe(v: unknown): string {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'a list';
  return typeof v === 'object' ? 'an object' : `a ${typeof v}`;
}

/** A text field: a number or a boolean becomes its text, anything else non-null goes. */
function str(o: Obj, key: string, path: string, r: Repairs) {
  if (!(key in o)) return;
  const v = o[key];
  if (v === null || v === undefined || typeof v === 'string') return;
  if (typeof v === 'number' || typeof v === 'boolean') {
    o[key] = String(v);
    r.add(`${path}.${key}`, `${describe(v)} where text belongs, kept as text`);
    return;
  }
  delete o[key];
  r.add(`${path}.${key}`, `${describe(v)} where text belongs, dropped`);
}

/** A numeric field: number-shaped text becomes the number, anything else non-null goes. */
function num(o: Obj, key: string, path: string, r: Repairs) {
  if (!(key in o)) return;
  const v = o[key];
  if (v === null || v === undefined) return;
  if (typeof v === 'number' && Number.isFinite(v)) return;
  const n = finiteNumber(v);
  if (n !== null) {
    o[key] = n;
    r.add(`${path}.${key}`, 'a number written as text, kept as the number');
    return;
  }
  delete o[key];
  r.add(`${path}.${key}`, `${describe(v)} where a number belongs, dropped`);
}

/** An object field, rebuilt by `fix` when one is given. Null is left alone: every reader checks for it. */
function obj(o: Obj, key: string, path: string, r: Repairs, fix?: (v: Obj, path: string) => Obj) {
  if (!(key in o)) return;
  const v = o[key];
  if (v === null || v === undefined) return;
  if (!isObj(v)) {
    delete o[key];
    r.add(`${path}.${key}`, `${describe(v)} where an object belongs, dropped`);
    return;
  }
  if (fix) o[key] = fix({ ...v }, `${path}.${key}`);
}

/**
 * A list field. Not a list: dropped. A list: each entry through `item`, which
 * returns the entry to keep or `undefined` to lose it.
 */
function arr(o: Obj, key: string, path: string, r: Repairs, item: (v: unknown, path: string) => unknown = keepObject) {
  if (!(key in o)) return;
  const v = o[key];
  if (v === null || v === undefined) return;
  if (!Array.isArray(v)) {
    delete o[key];
    r.add(`${path}.${key}`, `${describe(v)} where a list belongs, dropped`);
    return;
  }
  const out: unknown[] = [];
  let dropped = 0;
  v.forEach((entry, i) => {
    const kept = item(entry, `${path}.${key}[${i}]`);
    if (kept === undefined) dropped++;
    else out.push(kept);
  });
  if (dropped) r.add(`${path}.${key}`, `${dropped} of ${v.length} entr${v.length === 1 ? 'y was' : 'ies were'} not usable, dropped`);
  o[key] = out;
}

/** An entry that must be an object; kept untouched if it is one. */
const keepObject = (v: unknown) => (isObj(v) ? v : undefined);

const inLat = (v: number) => v >= -90 && v <= 90;
const inLon = (v: number) => v >= -180 && v <= 180;

/**
 * A latitude/longitude pair on one record. Off the globe, both go: a position
 * that cannot be on the earth is not a position, and half of one is not either.
 * 0, 0 is left alone -- every reader already treats it as absent, and an archive
 * this app wrote may carry it.
 */
function pair(o: Obj, latKey: string, lonKey: string, path: string, r: Repairs) {
  num(o, latKey, path, r);
  num(o, lonKey, path, r);
  const lat = o[latKey];
  const lon = o[lonKey];
  if ((typeof lat === 'number' && !inLat(lat)) || (typeof lon === 'number' && !inLon(lon))) {
    delete o[latKey];
    delete o[lonKey];
    r.add(`${path}.${latKey}/${lonKey}`, `${lat}, ${lon} is not on the globe, dropped`);
  }
}

const AP_TEXT = [
  'bssid', 'ssid', 'vendor', 'encryption', 'cipher', 'auth_type', 'owe_transition_bssid', 'owe_transition_ssid',
  'rogue_verdict', 'wps_version', 'wps_scanned_at', 'band', 'rssi_trend', 'radio_type', 'location_method',
  'device_id', 'device_named_ssid', 'first_seen', 'last_seen',
];
const AP_NUMBERS = [
  'rogue_score', 'heard_at', 'channel', 'frequency', 'rssi', 'connected_stations', 'channel_utilization_pct',
  'location_confidence', 'device_networks', 'device_index', 'location_error_m', 'location_mode_error_m',
  'location_mirror_distance_m', 'geometry_cross_track_m', 'geometry_along_track_m', 'geometry_ambiguous',
  'is_simulated',
];

function accessPoint(v: unknown, path: string, r: Repairs): Obj | undefined {
  if (!isObj(v)) return undefined;
  const ap: Obj = { ...v };
  for (const k of AP_TEXT) str(ap, k, path, r);
  for (const k of AP_NUMBERS) num(ap, k, path, r);
  pair(ap, 'latitude', 'longitude', path, r);
  pair(ap, 'location_mirror_lat', 'location_mirror_lon', path, r);
  arr(ap, 'rogue_indicators', path, r);
  // Stored as JSON text by the database and as a list by some builds; both are read.
  if ('location_notes' in ap && ap.location_notes !== null && typeof ap.location_notes !== 'string' && !Array.isArray(ap.location_notes)) {
    r.add(`${path}.location_notes`, `${describe(ap.location_notes)} where notes belong, dropped`);
    delete ap.location_notes;
  }
  return ap;
}

function openPort(v: unknown, path: string, r: Repairs): Obj | undefined {
  if (!isObj(v)) return undefined;
  const p: Obj = { ...v };
  num(p, 'port', path, r);
  for (const k of ['protocol', 'service', 'banner', 'server_header', 'service_name', 'service_version']) str(p, k, path, r);
  arr(p, 'cves', path, r);
  return p;
}

function host(v: unknown, path: string, r: Repairs): Obj | undefined {
  if (!isObj(v)) return undefined;
  const h: Obj = { ...v };
  for (const k of ['ip', 'hostname', 'os', 'mac', 'vendor', 'status']) str(h, k, path, r);
  arr(h, 'open_ports', path, r, (p, at) => openPort(p, at, r));
  arr(h, 'snmp_communities', path, r, e => e);
  obj(h, 'ssl_cert', path, r);
  obj(h, 'smb', path, r);
  // A list in current archives, a single object in older ones; `defaultCredsOf` reads both.
  if ('default_creds' in h && h.default_creds !== null && !Array.isArray(h.default_creds) && !isObj(h.default_creds)) {
    r.add(`${path}.default_creds`, `${describe(h.default_creds)} where logins belong, dropped`);
    delete h.default_creds;
  }
  return h;
}

const COVERAGE_NUMBERS = [
  'duration_seconds', 'distance_metres', 'point_count', 'bbox_min_lat', 'bbox_min_lon', 'bbox_max_lat',
  'bbox_max_lon', 'avg_hdop', 'worst_hdop', 'avg_satellites', 'gap_count', 'max_gap_seconds',
  'gap_threshold_seconds', 'aps_2g', 'aps_5g', 'aps_6g', 'aps_unknown_band', 'recorded_seconds', 'unrecorded_seconds',
];

/**
 * The frozen coverage row. The report formats each figure with `toFixed`, so a
 * figure that is text threw and took the merged PDF with it. A figure that is
 * not a number becomes null, which the report prints as not recorded.
 */
function coverage(c: Obj, path: string, r: Repairs): Obj {
  for (const k of COVERAGE_NUMBERS) {
    const had = k in c;
    num(c, k, path, r);
    // `num` removes what it cannot read; this row's readers test for null.
    if (had && !(k in c)) c[k] = null;
  }
  for (const k of ['mission_id', 'computed_at', 'channels_seen', 'notes', 'unrecorded_spans']) {
    if (k in c && c[k] !== null && typeof c[k] !== 'string') {
      r.add(`${path}.${k}`, `${describe(c[k])} where text belongs, dropped`);
      c[k] = null;
    }
  }
  return c;
}

function cveData(c: Obj, path: string, r: Repairs): Obj {
  for (const k of ['generated_at', 'source', 'origin', 'coverage_note', 'age_at']) str(c, k, path, r);
  for (const k of ['entry_count', 'age_days', 'stale_after_days']) num(c, k, path, r);
  return c;
}

function tracePath(t: Obj, path: string, r: Repairs): Obj {
  arr(t, 'hops', path, r, e => e);
  arr(t, 'analysis', path, r, e => e);
  return t;
}

/**
 * The drawn route, and the times beside it. Entries are `[lon, lat]` (or
 * `{lat, lon}` in some older archives). One that is not a position on the globe
 * is dropped, and its time with it, so the two lists stay in step.
 */
function route(raw: Obj, r: Repairs) {
  arr(raw, 'pathPauses', 'rawData', r, e => (typeof e === 'number' && Number.isFinite(e) ? e : undefined));
  if ('pathTimes' in raw && raw.pathTimes !== null && !Array.isArray(raw.pathTimes)) {
    r.add('rawData.pathTimes', `${describe(raw.pathTimes)} where a list belongs, dropped`);
    delete raw.pathTimes;
  }
  if (!('pathCoords' in raw) || raw.pathCoords === null) return;
  if (!Array.isArray(raw.pathCoords)) {
    r.add('rawData.pathCoords', `${describe(raw.pathCoords)} where a list belongs, dropped`);
    delete raw.pathCoords;
    return;
  }
  const coords: unknown[] = raw.pathCoords;
  const times: unknown[] | null = Array.isArray(raw.pathTimes) && raw.pathTimes.length === coords.length ? raw.pathTimes : null;
  const keptCoords: unknown[] = [];
  const keptTimes: unknown[] = [];
  let dropped = 0;
  coords.forEach((c, i) => {
    let kept: unknown;
    if (Array.isArray(c)) {
      const lon = finiteNumber(c[0]);
      const lat = finiteNumber(c[1]);
      if (lon !== null && lat !== null && inLon(lon) && inLat(lat)) {
        kept = lon === c[0] && lat === c[1] ? c : [lon, lat, ...c.slice(2)];
      }
    } else if (isObj(c)) {
      const lon = finiteNumber(c.lon ?? c.lng);
      const lat = finiteNumber(c.lat);
      if (lon !== null && lat !== null && inLon(lon) && inLat(lat)) kept = c;
    }
    if (kept === undefined) { dropped++; return; }
    keptCoords.push(kept);
    if (times) keptTimes.push(times[i]);
  });
  if (dropped) r.add('rawData.pathCoords', `${dropped} of ${coords.length} point(s) not on the globe, dropped`);
  raw.pathCoords = keptCoords;
  if (times) {
    // A time is a number of milliseconds or null where it was not known.
    let bad = 0;
    raw.pathTimes = keptTimes.map(t => {
      if (t === null || (typeof t === 'number' && Number.isFinite(t))) return t;
      bad++;
      return null;
    });
    if (bad) r.add('rawData.pathTimes', `${bad} time(s) not a number, set to unknown`);
  }
}

function rawData(input: Obj, r: Repairs): Obj {
  const raw: Obj = { ...input };
  const at = 'rawData';
  for (const k of ['missionId', 'mission_id', 'sessionId', 'session_id', 'subnet']) str(raw, k, at, r);
  obj(raw, 'mission', at, r);

  arr(raw, 'accessPoints', at, r, (v, p) => accessPoint(v, p, r));
  arr(raw, 'aps', at, r, (v, p) => accessPoint(v, p, r));
  arr(raw, 'hosts', at, r, (v, p) => host(v, p, r));
  route(raw, r);

  obj(raw, 'coverage', at, r, (v, p) => coverage(v, p, r));
  obj(raw, 'cveData', at, r, (v, p) => cveData(v, p, r));
  // The build that saved the archive (v2.1.1 on), kept as recorded: the
  // appendix prints it as that build's, never as this one's.
  obj(raw, 'savedBy', at, r, (v, p) => {
    str(v, 'app', p, r);
    num(v, 'positionMethod', p, r);
    return v;
  });

  for (const k of ['subnets', 'sweepScopes', 'serviceObservations', 'smbEnums', 'tlsInspections']) arr(raw, k, at, r);
  arr(raw, 'traceroutePaths', at, r, (v, p) => (isObj(v) ? tracePath({ ...v }, p, r) : undefined));
  for (const k of ['smbEnum', 'tlsInspection', 'segmentation', 'dirbuster']) obj(raw, k, at, r);
  obj(raw, 'traceroutePath', at, r, (v, p) => tracePath(v, p, r));
  obj(raw, 'passiveCapture', at, r, (v, p) => {
    arr(v, 'hosts', p, r);
    return v;
  });
  return raw;
}

const SUMMARY_COUNTS = ['totalNodes', 'criticalNodes', 'totalAPs', 'vulnerableAPs'];

/** A time as epoch milliseconds: a number, or text that is one or that `Date` can read. */
function epochMs(v: unknown): number | null {
  const n = finiteNumber(v);
  if (n !== null) return n;
  if (typeof v !== 'string') return null;
  const parsed = Date.parse(v);
  return Number.isFinite(parsed) ? parsed : null;
}

/** `input` is the parsed file. `now` is when it is being imported. */
export function normaliseArchive(input: unknown, now: number = Date.now()): ArchiveImport {
  const refuse = (reason: string): ArchiveImport => ({ ok: false, reason });
  if (!isObj(input)) return refuse('the file holds no archive object.');

  const id = typeof input.id === 'string' ? input.id
    : typeof input.id === 'number' && Number.isFinite(input.id) ? String(input.id) : '';
  if (!id.trim()) return refuse('the archive has no id.');
  if (typeof input.type !== 'string' || !input.type.trim()) return refuse('the archive does not say what kind of survey it is.');
  const targetName = typeof input.targetName === 'string' ? input.targetName
    : typeof input.targetName === 'number' && Number.isFinite(input.targetName) ? String(input.targetName) : '';
  if (!targetName.trim()) return refuse('the archive has no name.');
  const taken = epochMs(input.timestamp);
  if (taken === null) return refuse('the archive does not say when it was taken.');
  if (!isObj(input.summary)) return refuse('the archive has no summary.');
  if (!isObj(input.rawData)) return refuse('the archive carries no data object.');

  const r = new Repairs();
  const report: Obj = { ...input, id, targetName };

  if (typeof input.id !== 'string') r.add('id', 'a number, kept as text');
  if (typeof input.targetName !== 'string') r.add('targetName', 'a number, kept as text');

  /*
    The list is sorted newest first and the page opens on the first entry, so a
    file dated in the future would stay on top -- and be what opens -- for as long
    as it is kept. Text dates are stored as numbers too: SQLite sorts any text
    above every number, which would pin it just the same.
  */
  if (taken > now) {
    report.timestamp = now;
    r.add('timestamp', `${new Date(taken).toISOString()} is in the future, set to the time of import`);
  } else if (typeof input.timestamp !== 'number') {
    report.timestamp = taken;
    r.add('timestamp', 'written as text, stored as a number');
  }

  const summary: Obj = { ...input.summary };
  for (const k of SUMMARY_COUNTS) num(summary, k, 'summary', r);
  report.summary = summary;

  // Every reader tests `simulated` for truthiness, so a value that is not a
  // boolean is stored as what it already meant there. Truthy reads as simulated,
  // which is also the cautious reading of a file nobody can vouch for.
  if ('simulated' in report && report.simulated !== undefined && typeof report.simulated !== 'boolean') {
    r.add('simulated', `${describe(report.simulated)} where true/false belongs, read as ${!!report.simulated}`);
    report.simulated = !!report.simulated;
  }

  report.rawData = rawData(input.rawData, r);
  return { ok: true, report: report as IntelReport, repairs: r.lines };
}
