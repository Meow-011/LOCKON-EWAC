#!/usr/bin/env node
/**
 * How far from the truth the app places access points, measured on a real drive.
 *
 *     node scripts/field-accuracy.mjs --truth truth.csv
 *     node scripts/field-accuracy.mjs --truth truth.csv --method all --json <out.json>
 *     node scripts/field-accuracy.mjs --list [--truth truth.csv]
 *
 * Why this exists.
 *
 * Every accuracy figure in the docs comes from the simulator, and the simulator
 * draws its signal from the same path-loss model the estimator inverts. This
 * measures the estimator against access points whose real positions the operator
 * knows: drive past them, end the mission, write down where they are, run this.
 * Nothing in the app or in the survey changes.
 *
 * Where the readings come from: the app's database, not an archive.
 *
 * An archive (Archive, EXPORT, JSON TO CLIPBOARD) holds each access point's final
 * estimate and none of the readings behind it: `archivedAccessPoint` in
 * src/stores/missionStore.ts drops them on purpose. The readings are in
 * `scan_logs`, which is what the app reads when a mission is opened again. So
 * this reads the database, and only reads it.
 *
 * How the positions are made: by the app's own replay, not a copy of it.
 *
 * `getMissionData` in src/lib/wardrivingDB.ts is bundled with esbuild, as the npm
 * test scripts bundle src, with its `./database` import pointed at a read-only
 * connection. It turns the stored readings into each access point's estimate the
 * way opening the mission in the app does: positioned readings only, RSSI and
 * frequency as stored, merged into ~2 m cells and capped (`historyFromReadings`),
 * the baseline and moving-transmitter gates of `estimateLocation`, and the device
 * pooling of `resolveDevices`. The method is the app's default unless --method
 * says otherwise. The radio model has no settings to copy: its constants are
 * compiled into src/lib/localization.ts.
 *
 * What it prints: metres, never coordinates.
 *
 * Output like this gets pasted into issues and chats, and a BSSID next to a
 * position is an address. Each access point is named by its row in the truth
 * file, its note, and the last two octets of its BSSID. Nothing prints a latitude
 * or a longitude unless --reveal is given.
 *
 * What it never does: write to the database, or write any file unless --json
 * names one.
 */
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** The three methods Settings offers (`locationMethod` in src/stores/engineStore.ts). */
export const METHODS = ['bayesian_grid', 'trilateration', 'weighted_centroid'];

/**
 * What a fresh install uses: `defaultConfig.locationMethod` in
 * src/stores/engineStore.ts. tests/fieldAccuracy.test.mjs holds the two together.
 */
export const DEFAULT_METHOD = 'bayesian_grid';

const USAGE = `usage:
  node scripts/field-accuracy.mjs --truth <truth.csv> [options]
  node scripts/field-accuracy.mjs --list [--truth <truth.csv>] [--db <ewac.db>]

  --truth <file>    CSV of bssid,lat,lon[,note]: where your access points really are
  --mission <id>    the mission to score, or the start of its id (see --list);
                    default: the newest mission that heard any of them
  --method <name>   ${METHODS.join(', ')} or all; default ${DEFAULT_METHOD}
  --db <file>       the app's database; default %APPDATA%\\<app id>\\ewac.db
  --json <file>     also write the results to this file
  --reveal          also print full BSSIDs and coordinates (keep that output private)
  --list            list the missions in the database, newest first`;

/** A mistake in what was asked for: printed without a stack, exit code 2. */
export class UsageError extends Error {}

// ── Arguments ───────────────────────────────────────────────────────────────

export function parseArgs(argv) {
  const opts = { method: DEFAULT_METHOD, reveal: false, list: false, help: false };
  const valued = { '--truth': 'truth', '--mission': 'mission', '--method': 'method', '--db': 'db', '--json': 'json' };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--reveal') opts.reveal = true;
    else if (arg === '--list') opts.list = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg in valued) {
      const value = argv[++i];
      if (value === undefined || value.startsWith('--')) throw new UsageError(`${arg} needs a value`);
      opts[valued[arg]] = value;
    } else {
      throw new UsageError(`unknown argument: ${arg}`);
    }
  }
  if (opts.method !== 'all' && !METHODS.includes(opts.method)) {
    throw new UsageError(`--method must be one of ${METHODS.join(', ')} or all, not "${opts.method}"`);
  }
  if (!opts.help && !opts.list && !opts.truth) throw new UsageError('--truth is required');
  return opts;
}

// ── The truth file ──────────────────────────────────────────────────────────

const MAC = /^[0-9a-f]{2}([:-]?)[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}$/i;

/** A BSSID as the engine stores it (`normalize_bssid`): upper case, colons. */
export function canonicalBssid(text) {
  const t = String(text ?? '').trim();
  if (!MAC.test(t)) return null;
  return t.replace(/[:-]/g, '').toUpperCase().match(/../g).join(':');
}

/** "..:3F:A1": enough to tell your own access points apart, not enough to look one up. */
export const maskBssid = (bssid) => `..:${bssid.slice(-5)}`;

/**
 * The truth file, or every problem with it.
 *
 * `bssid,lat,lon[,note]`, decimal degrees, south and west negative. A header row,
 * blank lines and lines starting with # are skipped. Everything after the third
 * comma is the note, so a note may contain commas. Any bad row refuses the whole
 * file: a score over the rows that happened to parse is not the score asked for.
 */
export function parseTruth(text, name = 'truth file') {
  const rows = [];
  const problems = [];
  const lineOf = new Map();
  let sawData = false;
  String(text).replace(/^\uFEFF/, '').split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    const at = `${name} line ${i + 1}`;
    if (!line || line.startsWith('#')) return;
    const [bssidText, latText, lonText, ...rest] = line.split(',');
    if (!sawData && /^"?bssid"?$/i.test(bssidText.trim())) { sawData = true; return; }
    sawData = true;
    if (latText === undefined || lonText === undefined) {
      problems.push(`${at}: expected bssid,lat,lon[,note], found "${line}"`);
      return;
    }
    const bssid = canonicalBssid(bssidText);
    if (!bssid) {
      problems.push(`${at}: "${bssidText.trim()}" is not a BSSID (six pairs of hex digits, like 0A:1B:2C:3D:4E:5F)`);
      return;
    }
    const degrees = (textValue, what, limit) => {
      const t = textValue.trim();
      const value = t === '' ? NaN : Number(t);
      if (!Number.isFinite(value)) {
        problems.push(`${at}: ${what} "${t}" is not a number (decimal degrees, ${what === 'latitude' ? 'south' : 'west'} negative)`);
        return null;
      }
      if (Math.abs(value) > limit) {
        problems.push(`${at}: ${what} ${t} is not between -${limit} and ${limit}`);
        return null;
      }
      return value;
    };
    const lat = degrees(latText, 'latitude', 90);
    const lon = degrees(lonText, 'longitude', 180);
    if (lat === null || lon === null) return;
    // What an empty column decays into, and what the app treats as no position.
    if (lat === 0 && lon === 0) {
      problems.push(`${at}: 0, 0 is not a position`);
      return;
    }
    if (lineOf.has(bssid)) {
      problems.push(`${at}: ${bssid} is already listed on line ${lineOf.get(bssid)}`);
      return;
    }
    lineOf.set(bssid, i + 1);
    const note = rest.join(',').trim().replace(/^"(.*)"$/, '$1').trim();
    rows.push({ row: rows.length + 1, bssid, lat, lon, note });
  });
  if (problems.length === 0 && rows.length === 0) problems.push(`${name}: no access points in it`);
  return { rows, problems };
}

// ── Arithmetic ──────────────────────────────────────────────────────────────

/**
 * The p-quantile of ascending numbers, interpolating between the two nearest
 * (Excel's PERCENTILE.INC). With a handful of access points the 90th percentile
 * is most of the way to the largest error.
 */
export function percentile(sorted, p) {
  if (sorted.length === 0) return null;
  const h = (sorted.length - 1) * p;
  const lo = Math.floor(h);
  const hi = Math.ceil(h);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (h - lo);
}

/** The summary of one method's results. Errors and coverage are over placed access points only. */
export function summarise(results) {
  const placed = results.filter(r => r.status === 'placed');
  const errors = placed.map(r => r.errorM).sort((a, b) => a - b);
  const withRadius = placed.filter(r => r.radiusM !== null);
  const covered = withRadius.filter(r => r.covered).length;
  const ambiguous = placed.filter(r => r.mirrorErrorM !== null);
  const notPlaced = {};
  for (const r of results) if (r.status !== 'placed') notPlaced[r.status] = (notPlaced[r.status] ?? 0) + 1;
  return {
    accessPoints: results.length,
    placed: placed.length,
    notPlaced,
    medianErrorM: percentile(errors, 0.5),
    p90ErrorM: percentile(errors, 0.9),
    withRadius: withRadius.length,
    covered,
    coveredShare: withRadius.length ? covered / withRadius.length : null,
    mirrorAmbiguous: ambiguous.length,
    otherCandidateNearer: ambiguous.filter(r => r.mirrorErrorM < r.errorM).length,
  };
}

// ── The app's code, bundled ─────────────────────────────────────────────────

/*
  The app's modules, bundled as the npm test scripts bundle them (esbuild,
  --bundle --format=esm --platform=node), into memory rather than a file.

  `./database` is the one import replaced. The real one opens the database the
  app's way, which writes: it switches the journal to WAL, closes interrupted
  missions and may VACUUM. Here `getDb` hands out a connection that can only
  read, and the two writers wardrivingDB.ts imports throw if called. If that
  module ever imports something else from `./database`, the bundle fails to
  build and says which name is missing.
*/
const ENTRY = `
export { getMissionData } from './src/lib/wardrivingDB';
export { metresBetween, MIN_ALONG_TRACK_M } from './src/lib/localization';
export { positionCodes, POSITION_CODES } from './src/lib/report/positionCodes';
export { apMirror, isMovingWithRig, isUnresolved, locationNotesOf, locationMethodLabel } from './src/lib/position';
export { coordinatePair } from './src/lib/numbers';
export { DB_NAME } from './src/lib/constants';
export { useReadOnlyDatabase } from 'field-accuracy:read-only-database';
`;

const READ_ONLY_DATABASE = `
let handle = null;
export function useReadOnlyDatabase(db) { handle = db; }
export async function getDb() {
  if (!handle) throw new Error('field-accuracy: no database is open');
  return handle;
}
const refuse = () => { throw new Error('field-accuracy reads the database and never writes to it'); };
export const reclaimSoon = refuse;
export const executeTransaction = refuse;
`;

let appModules = null;

/** The bundle, built once per process. */
export function loadAppModules() {
  appModules ??= (async () => {
    let esbuild;
    try {
      esbuild = await import('esbuild');
    } catch {
      throw new UsageError('esbuild is not installed: run `npm ci` in the repository first');
    }
    const result = await esbuild.build({
      stdin: { contents: ENTRY, resolveDir: ROOT, loader: 'ts', sourcefile: 'field-accuracy-entry.ts' },
      bundle: true,
      format: 'esm',
      platform: 'node',
      write: false,
      logLevel: 'error',
      plugins: [{
        name: 'read-only-database',
        setup(build) {
          build.onResolve({ filter: /^(?:\.\/database|field-accuracy:read-only-database)$/ },
            () => ({ path: 'read-only-database', namespace: 'field-accuracy' }));
          build.onLoad({ filter: /.*/, namespace: 'field-accuracy' },
            () => ({ contents: READ_ONLY_DATABASE, loader: 'js' }));
        },
      }],
    });
    const code = result.outputFiles[0].text;
    return import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
  })();
  return appModules;
}

// ── The database, read-only ─────────────────────────────────────────────────

/** Where the app keeps it: `DB_NAME` in the app's config directory, which Tauri names after the identifier. */
export function defaultDatabasePath(dbName) {
  const appData = process.env.APPDATA;
  if (!appData) return null;
  const { identifier } = JSON.parse(readFileSync(join(ROOT, 'src-tauri', 'tauri.conf.json'), 'utf8'));
  return join(appData, identifier, dbName.replace(/^sqlite:/, ''));
}

/** A path fit to print: under %APPDATA% it says so, anything else is its file name. */
function shownPath(path) {
  const appData = process.env.APPDATA;
  if (appData) {
    const rel = relative(appData, path);
    if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return `%APPDATA%\\${rel}`;
  }
  return basename(path);
}

/**
 * Open the app's database without changing it, or anything beside it.
 *
 * A `-wal` file beside it means the app has it open, or was not closed cleanly:
 * rows may sit in the WAL that the main file does not have yet, so it is read
 * through SQLite's own read-only connection. Otherwise the file holds everything,
 * and it is opened as immutable: a read-only connection to a WAL database creates
 * `-wal` and `-shm` files and leaves them in the app's folder, and immutable does
 * not. A Node whose SQLite takes no URI falls back to the plain read-only open,
 * which still changes nothing in the database but may leave those two files.
 */
export async function openReadOnly(path) {
  const { DatabaseSync } = await import('node:sqlite');
  if (existsSync(`${path}-wal`)) return new DatabaseSync(path, { readOnly: true });
  try {
    const db = new DatabaseSync(`${pathToFileURL(path).href}?immutable=1`, { readOnly: true });
    db.prepare('SELECT 1 FROM sqlite_master LIMIT 1').get();
    return db;
  } catch {
    return new DatabaseSync(path, { readOnly: true });
  }
}

/**
 * The connection `getMissionData` is given: `select` as tauri-plugin-sql serves
 * it, `$1` bound to the first value and rows as plain objects; `execute` refused.
 */
function pluginShaped(raw) {
  const bind = (sql, values) => {
    if (!values || values.length === 0) return undefined;
    const out = {};
    for (const match of String(sql).matchAll(/\$(\d+)/g)) {
      const v = values[Number(match[1]) - 1];
      out[`$${match[1]}`] = typeof v === 'boolean' ? (v ? 1 : 0) : v === undefined ? null : v;
    }
    return Object.keys(out).length ? out : undefined;
  };
  return {
    async select(sql, values) {
      const statement = raw.prepare(sql);
      const bindings = bind(sql, values);
      return (bindings ? statement.all(bindings) : statement.all()).map(row => ({ ...row }));
    },
    async execute() {
      throw new Error('field-accuracy reads the database and never writes to it');
    },
  };
}

function missions(db) {
  return db.prepare(
    `SELECT id, name, start_time, end_time, status, is_simulated
       FROM missions ORDER BY start_time DESC, rowid DESC`
  ).all();
}

/** Per mission, how many of these BSSIDs it heard. */
function heardByMission(db, bssids) {
  const rows = db.prepare(
    `SELECT mission_id, COUNT(DISTINCT UPPER(bssid)) AS heard FROM scan_logs
      WHERE UPPER(bssid) IN (SELECT value FROM json_each(?)) GROUP BY mission_id`
  ).all(JSON.stringify(bssids));
  return new Map(rows.map(r => [r.mission_id, Number(r.heard)]));
}

/** For each BSSID this mission heard: readings, and readings with a position (what the replay uses). */
function readingCounts(db, missionId, bssids) {
  const rows = db.prepare(
    `SELECT UPPER(bssid) AS bssid, COUNT(*) AS heard,
            SUM(CASE WHEN latitude IS NOT NULL AND longitude IS NOT NULL THEN 1 ELSE 0 END) AS positioned
       FROM scan_logs
      WHERE mission_id = ? AND UPPER(bssid) IN (SELECT value FROM json_each(?))
      GROUP BY UPPER(bssid)`
  ).all(missionId, JSON.stringify(bssids));
  return new Map(rows.map(r => [r.bssid, { heard: Number(r.heard), positioned: Number(r.positioned) }]));
}

/** The newest migration the database has, against the newest this checkout has. */
function schemaNote(db) {
  let applied;
  try {
    applied = db.prepare('SELECT MAX(version) AS v FROM _sqlx_migrations').get()?.v ?? null;
  } catch {
    return null;   // no sqlx bookkeeping: not a database the app opened
  }
  const here = Math.max(...readdirSync(join(ROOT, 'src-tauri', 'migrations'))
    .map(f => Number.parseInt(f, 10)).filter(Number.isFinite));
  if (applied === null || Number(applied) === here) return null;
  return `the database is at migration ${applied} and this checkout at ${here}; `
    + 'score it with the checkout that matches the installed app';
}

// ── Scoring ─────────────────────────────────────────────────────────────────

const finite = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

/**
 * One access point under one method: where the app put it, against the truth.
 *
 * `ap` is the record the replay produced for this BSSID, undefined when the
 * mission never heard it. Only a position an estimator produced is placed. For
 * "too little travel" the mark is where the receiver stood and the radius is the
 * one claim it makes, so the radius is still checked.
 */
export function scoreAccessPoint(app, truth, ap, counts, method) {
  const base = {
    row: truth.row, bssid: truth.bssid, note: truth.note, method,
    sightings: counts?.positioned ?? 0, withoutPosition: counts ? counts.heard - counts.positioned : 0,
    status: 'placed', errorM: null, radiusM: null, covered: null,
    codes: [], notes: [], mirrorErrorM: null, alongTrackM: null, deviceNetworks: null,
    estimate: null, mirror: null,
  };
  if (!ap || !counts) return { ...base, status: 'not_heard' };
  // The replay leaves an access point with no positioned reading as the shared
  // row has it, which can hold a position stored by another mission.
  if (counts.positioned === 0) return { ...base, status: 'no_position', codes: ['U'] };

  const at = app.coordinatePair(ap.latitude, ap.longitude);
  const distance = at ? app.metresBetween(truth.lon, truth.lat, at.lon, at.lat) : null;
  const radius = finite(ap.location_error_m);
  const mirror = app.apMirror(ap);
  const status = app.isMovingWithRig(ap) ? 'moving'
    : app.isUnresolved(ap) ? 'too_little_travel'
    : at ? 'placed' : 'no_position';
  return {
    ...base,
    method: ap.location_method ?? method,
    status,
    errorM: distance,
    radiusM: radius,
    covered: radius !== null && distance !== null ? distance <= radius : null,
    codes: app.positionCodes(ap),
    notes: app.locationNotesOf(ap),
    mirrorErrorM: mirror && status === 'placed' ? app.metresBetween(truth.lon, truth.lat, mirror.lon, mirror.lat) : null,
    alongTrackM: finite(ap.geometry_along_track_m),
    deviceNetworks: finite(ap.device_networks),
    estimate: at,
    mirror: mirror ? { lat: mirror.lat, lon: mirror.lon } : null,
  };
}

// ── Printing ────────────────────────────────────────────────────────────────

const metres = (v) => (v === null || v === undefined ? '-' : `${v.toFixed(1)} m`);
const pct = (v) => `${Math.round(v * 100)}%`;
const coord = (p) => `${p.lat.toFixed(6)}, ${p.lon.toFixed(6)}`;
const firstSentence = (text) => text.split(/(?<=\.)\s/)[0];

const STATUS_TEXT = {
  not_heard: 'not heard in this mission',
  no_position: 'not placed: no reading with a GPS position',
  too_little_travel: 'not placed: too little travel',
  moving: 'not placed: moves with the rig',
};

function apName(t, reveal) {
  const id = reveal ? t.bssid : maskBssid(t.bssid);
  return t.note ? `${t.note} ${id}` : id;
}

/**
 * The estimator's notes that no caveat code names, one sentence each. Which
 * notes those are is the app's own call (`positionCodes`), asked one note at a
 * time.
 */
function otherNotes(app, r) {
  return r.notes
    .filter(n => app.positionCodes({ latitude: 1, longitude: 1, location_notes: [n] }).includes('N'))
    .map(firstSentence);
}

function detailLines(app, r) {
  const lines = [];
  const label = Object.fromEntries(app.POSITION_CODES.map(c => [c.code, c.label]));
  if (r.status !== 'placed') {
    let why = STATUS_TEXT[r.status];
    if (r.status === 'too_little_travel') {
      if (r.alongTrackM !== null) why += ` (${r.alongTrackM.toFixed(1)} m of travel, ${app.MIN_ALONG_TRACK_M} m needed)`;
      if (r.errorM !== null) why += `; the mark is where the receiver stood, ${metres(r.errorM)} from the truth`;
    }
    if (r.status === 'no_position') why += ` (heard ${r.withoutPosition} time${r.withoutPosition === 1 ? '' : 's'} without one)`;
    lines.push(why);
  }
  const caveats = r.codes.filter(c => !['S', 'R', 'U'].includes(c));
  if (caveats.length) lines.push(`caveats: ${caveats.map(c => `${c} ${label[c] ?? ''}`.trim()).join(', ')}`);
  for (const note of otherNotes(app, r)) lines.push(`note: ${note}`);
  if (r.mirrorErrorM !== null) {
    lines.push(`the other candidate is ${metres(r.mirrorErrorM)} from the truth`
      + (r.mirrorErrorM < r.errorM ? ' (nearer than the one reported)' : ''));
  }
  if (r.codes.includes('D') && r.deviceNetworks) lines.push(`placed with its device: ${r.deviceNetworks} networks pooled`);
  if (r.withoutPosition > 0 && r.status !== 'no_position') {
    lines.push(`${r.withoutPosition} more reading${r.withoutPosition === 1 ? '' : 's'} without a GPS position, not used`);
  }
  return lines;
}

/** Decided before any estimator runs, so one row says it for every method. */
const BEFORE_ESTIMATION = new Set(['not_heard', 'no_position']);

export function formatReport({ app, header, truthRows, methods, results, summaries, reveal }) {
  const out = [];
  out.push('LOCKON EWAC field accuracy (scripts/field-accuracy.mjs)');
  for (const [k, v] of header) out.push(`${k.padEnd(9)}${v}`);
  out.push('');

  const nameWidth = Math.max(12, ...truthRows.map(t => apName(t, reveal).length));
  const methodWidth = Math.max(6, ...methods.map(x => x.length));
  const indent = ' '.repeat(3 + 2 + nameWidth + 2);
  out.push(`${'#'.padStart(3)}  ${'access point'.padEnd(nameWidth)}  ${'method'.padEnd(methodWidth)}  `
    + `${'sightings'.padStart(9)}  ${'error'.padStart(9)}  ${'radius'.padStart(9)}  covered`);
  for (const t of truthRows) {
    const first = results[methods[0]][t.row - 1];
    const rows = BEFORE_ESTIMATION.has(first.status) ? ['any'] : methods;
    rows.forEach((method, i) => {
      const r = method === 'any' ? first : results[method][t.row - 1];
      const placed = r.status === 'placed';
      out.push(`${(i === 0 ? String(t.row) : '').padStart(3)}  ${(i === 0 ? apName(t, reveal) : '').padEnd(nameWidth)}  `
        + `${(methods.length > 1 ? method : methods[0]).padEnd(methodWidth)}  ${String(r.sightings).padStart(9)}  `
        + `${(placed ? metres(r.errorM) : '-').padStart(9)}  ${metres(r.radiusM).padStart(9)}  `
        + `${r.covered === null ? '-' : r.covered ? 'yes' : 'NO'}`);
      for (const line of detailLines(app, r)) out.push(`${indent}${line}`);
      if (reveal && r.estimate) {
        out.push(`${indent}truth ${coord(t)}; ${placed ? 'estimate' : 'mark'} ${coord(r.estimate)}`
          + (r.mirror && r.mirrorErrorM !== null ? `; other candidate ${coord(r.mirror)}` : ''));
      }
    });
  }

  for (const method of methods) {
    const s = summaries[method];
    out.push('');
    const others = Object.entries(s.notPlaced).map(([k, n]) => `${n} ${STATUS_TEXT[k].replace(/^not placed: /, '')}`);
    out.push(`${method}, ${app.locationMethodLabel(method)}: ${s.placed} of ${s.accessPoints} placed`
      + (others.length ? `; ${others.join(', ')}` : ''));
    if (s.placed === 0) {
      out.push('  nothing placed, so no error to measure');
      continue;
    }
    out.push(`  error: median ${metres(s.medianErrorM)}, 90th percentile ${metres(s.p90ErrorM)}`);
    out.push(s.withRadius
      ? `  radius covered the truth: ${s.covered} of ${s.withRadius} (${pct(s.coveredShare)})`
      : '  no radius to check (this method states none)');
    if (s.mirrorAmbiguous) {
      out.push(`  mirror-ambiguous: ${s.mirrorAmbiguous}; the other candidate was nearer the truth in ${s.otherCandidateNearer}`);
    }
  }
  out.push('');
  out.push(reveal
    ? 'Coordinates and full BSSIDs are printed above: keep this output private.'
    : 'Metres from the positions in the truth file. No coordinates are printed; --reveal prints them.');
  return out.join('\n');
}

function toJson({ mission, truthName, methods, results, summaries, reveal }) {
  const strip = (r) => {
    const { estimate, mirror, bssid, ...rest } = r;
    return reveal ? { ...rest, bssid, estimate, mirror } : { ...rest, bssid: maskBssid(bssid) };
  };
  return {
    tool: 'scripts/field-accuracy.mjs',
    mission: {
      id: mission.id, name: mission.name, startTime: mission.start_time, status: mission.status,
      simulated: Number(mission.is_simulated) === 1,
    },
    truthFile: truthName,
    methods,
    results: Object.fromEntries(methods.map(k => [k, results[k].map(strip)])),
    summaries,
  };
}

// ── The run ─────────────────────────────────────────────────────────────────

function pickMission(all, wanted, heard) {
  if (wanted) {
    const hits = all.filter(x => x.id === wanted || x.id.startsWith(wanted));
    if (hits.length === 0) throw new UsageError(`no mission with an id starting "${wanted}" (see --list)`);
    if (hits.length > 1) throw new UsageError(`"${wanted}" starts ${hits.length} mission ids; give more of it`);
    return hits[0];
  }
  const newest = all.find(x => (heard.get(x.id) ?? 0) > 0);
  if (!newest) {
    throw new UsageError('no mission in this database heard any access point in the truth file; check the BSSIDs');
  }
  return newest;
}

function listMissions(db, shown, truthRows) {
  const all = missions(db);
  const heard = truthRows ? heardByMission(db, truthRows.map(t => t.bssid)) : null;
  const counts = new Map(db.prepare(
    `SELECT mission_id, COUNT(DISTINCT bssid) AS networks,
            SUM(CASE WHEN latitude IS NOT NULL AND longitude IS NOT NULL THEN 1 ELSE 0 END) AS sightings
       FROM scan_logs GROUP BY mission_id`
  ).all().map(r => [r.mission_id, r]));
  const out = [`Missions in ${shown}, newest first:`, ''];
  out.push(`  ${'id'.padEnd(8)}  ${'started (UTC)'.padEnd(16)}  ${'status'.padEnd(9)}  ${'data'.padEnd(9)}  `
    + `${'networks'.padStart(8)}  ${'sightings'.padStart(9)}  ${heard ? 'truth heard  ' : ''}name`);
  for (const x of all) {
    const c = counts.get(x.id);
    out.push(`  ${x.id.slice(0, 8)}  ${String(x.start_time ?? '').slice(0, 16).padEnd(16)}  ${String(x.status).padEnd(9)}  `
      + `${(Number(x.is_simulated) === 1 ? 'simulated' : 'field').padEnd(9)}  ${String(c?.networks ?? 0).padStart(8)}  `
      + `${String(c?.sightings ?? 0).padStart(9)}  `
      + `${heard ? `${`${heard.get(x.id) ?? 0} of ${truthRows.length}`.padEnd(11)}  ` : ''}${x.name}`);
  }
  if (all.length === 0) out.push('  (none)');
  return out.join('\n');
}

export async function run(argv) {
  const opts = parseArgs(argv);
  if (opts.help) return { text: USAGE };

  let truthRows = null;
  let truthName = null;
  if (opts.truth) {
    if (!existsSync(opts.truth) || !statSync(opts.truth).isFile()) throw new UsageError(`no truth file at ${opts.truth}`);
    truthName = basename(opts.truth);
    const { rows, problems } = parseTruth(readFileSync(opts.truth, 'utf8'), truthName);
    if (problems.length) {
      throw new UsageError(`${problems.join('\n')}\nNothing was scored. Fix the truth file and run again.`);
    }
    truthRows = rows;
  }

  const app = await loadAppModules();
  const dbPath = opts.db ? resolve(opts.db) : defaultDatabasePath(app.DB_NAME);
  if (!dbPath) throw new UsageError('--db is needed: the app keeps its database under %APPDATA%, which is not set here');
  if (!existsSync(dbPath)) throw new UsageError(`no database at ${opts.db ?? shownPath(dbPath)}`);
  const shown = shownPath(dbPath);
  const db = await openReadOnly(dbPath);
  try {
    if (opts.list) return { text: listMissions(db, shown, truthRows) };

    const bssids = truthRows.map(t => t.bssid);
    const mission = pickMission(missions(db), opts.mission, heardByMission(db, bssids));
    const counts = readingCounts(db, mission.id, bssids);
    const methods = opts.method === 'all' ? METHODS : [opts.method];
    const schema = schemaNote(db);

    app.useReadOnlyDatabase(pluginShaped(db));
    const results = {};
    for (const method of methods) {
      let aps;
      try {
        ({ aps } = await app.getMissionData(mission.id, method));
      } catch (err) {
        throw schema ? new UsageError(`${err.message}\n(${schema})`) : err;
      }
      // Keyed as the engine spells a BSSID; the first record of a spelling wins.
      const byBssid = new Map();
      for (const ap of aps) {
        const key = canonicalBssid(ap.bssid) ?? String(ap.bssid).toUpperCase();
        if (!byBssid.has(key)) byBssid.set(key, ap);
      }
      results[method] = truthRows.map(t => scoreAccessPoint(app, t, byBssid.get(t.bssid), counts.get(t.bssid), method));
    }
    const summaries = Object.fromEntries(methods.map(k => [k, summarise(results[k])]));

    const simulated = Number(mission.is_simulated) === 1;
    const header = [
      ['Database', `${shown}, read-only`],
      ['Mission', `${mission.id.slice(0, 8)} ${mission.name}, started ${String(mission.start_time).slice(0, 16)} UTC, `
        + `${String(mission.status).toLowerCase()}${simulated ? ', SIMULATED: these are not field figures' : ''}`],
      ['Truth', `${truthName}, ${truthRows.length} access point${truthRows.length === 1 ? '' : 's'}, `
        + `${truthRows.filter(t => counts.has(t.bssid)).length} heard in this mission`],
      ['Method', methods.length > 1 ? 'all three that Settings offers'
        : `${methods[0]}${methods[0] === DEFAULT_METHOD ? " (the app's default)" : ''}`],
    ];
    if (schema) header.push(['Warning', schema]);
    if (mission.status === 'ACTIVE') {
      header.push(['Warning', 'the mission has not ended; if it is still recording, these figures will change']);
    }

    const text = formatReport({ app, header, truthRows, methods, results, summaries, reveal: opts.reveal });
    const json = toJson({ mission, truthName, methods, results, summaries, reveal: opts.reveal });
    if (opts.json) {
      const target = resolve(opts.json);
      writeFileSync(target, `${JSON.stringify(json, null, 2)}\n`);
      const rel = relative(ROOT, target);
      if (opts.reveal && !rel.startsWith('..') && !isAbsolute(rel)) {
        console.error(`${opts.json} holds coordinates and is inside the repository: do not commit it.`);
      }
    }
    return { text, json };
  } finally {
    db.close();
  }
}

/*
  node:sqlite says it is experimental on every run, which is the one line of
  output that is not about the survey. Every other warning still prints.
*/
function quietSqliteWarning() {
  process.removeAllListeners('warning');
  process.on('warning', (w) => {
    if (w.name === 'ExperimentalWarning' && /SQLite/i.test(w.message)) return;
    console.error(`${w.name}: ${w.message}`);
  });
}

async function main() {
  quietSqliteWarning();
  try {
    const { text } = await run(process.argv.slice(2));
    console.log(text);
  } catch (err) {
    if (err instanceof UsageError) {
      console.error(`field-accuracy: ${err.message}`);
      process.exitCode = 2;
    } else {
      console.error(err);
      process.exitCode = 1;
    }
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
