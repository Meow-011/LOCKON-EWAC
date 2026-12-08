#!/usr/bin/env node
/**
 * What the map actually draws, measured in the shipped application.
 *
 *     npm run tauri build -- --no-bundle
 *     npm run check:map:onscreen                 both parts
 *     npm run check:map:onscreen -- --basemap    the offline basemap only
 *     npm run check:map:onscreen -- --load       the 10,000-AP map only
 *     options: --aps N (default 10000), --out DIR (screenshots; default the OS temp dir)
 *
 * Two known gaps were "proven up to the data, not on screen", and both for the
 * same reason: jsdom has no canvas, and the app exposes no handle on its map.
 * This drives the built binary over the Chrome DevTools Protocol and adds none.
 * Everything it does to the app is what an operator does -- a reload, a click,
 * a drag, a scroll -- and everything it reads is the page's own requests, the
 * page's own console and the page's own frames.
 *
 * 1. The offline basemap.
 *    `check-basemap-runtime.mjs` proved the archive is read; whether the style
 *    reaches the canvas was left open, because the only evidence it found (a
 *    dark pixel) was dark with the archive and without it. The evidence used
 *    here is glyph requests: the offline style is the only one whose labels come
 *    from `/map/glyphs/`, and MapLibre asks for a glyph range only when it is
 *    about to draw a label from a tile it has. So a glyph request means the style
 *    is applied AND the archive covers what is on screen. Both ways a field rig
 *    loses its basemap are driven:
 *      a. started with no network at all (`navigator.onLine` false from the
 *         first script, every tile host blocked, the HTTP cache off);
 *      b. a network that is up but cannot reach the tile hosts.
 *    Needs an archive installed (Settings -> Local data) that covers the map's
 *    default centre, which is where a launch with no GPS fix opens.
 *
 * 2. The live map with many access points.
 *    The feature pipeline was measured to the worker with 10,000 APs; how the
 *    WebView draws that many was not. A mission of that size is written into
 *    the database, opened through MISSION ARCHIVE -> REPLAY MISSION, and the
 *    page's own animation frames are recorded while it loads and while the map
 *    is dragged and zoomed with real input events.
 *
 *    THE DATABASE IS THE OPERATOR'S OWN. The app reads one fixed path and
 *    offers no way to point it elsewhere, so the mission has to go there. The
 *    file (and its -wal/-shm, if any) is copied aside first and copied back
 *    after the app has exited, and the restored file is checked to be
 *    byte-identical to the copy. A backup left behind by an interrupted run is
 *    never overwritten: the harness refuses to start and says where it is.
 */
import {
  copyFileSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  refuseIfAppAlreadyRunning, runningAppImages, waitForDebugger, launchApp, shutdownApp, connect, cdp,
  pollFor, APP_URL_HINTS,
} from './cdp.mjs';

const PORT = 9229;
const args = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const ONLY_BASEMAP = args.includes('--basemap');
const ONLY_LOAD = args.includes('--load');
const APS = Number(arg('--aps', '10000'));
const OUT = arg('--out', join(tmpdir(), 'lockon-map-onscreen'));
mkdirSync(OUT, { recursive: true });

const log = (m) => console.log(`[map:onscreen] ${m}`);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const problems = [];

const BLOCKED = ['*basemaps.cartocdn.com*', '*server.arcgisonline.com*', '*s3.amazonaws.com*'];
const DATA_DIR = join(process.env.APPDATA ?? '', 'com.lockon.ewac');
const DB = join(DATA_DIR, 'ewac.db');
const SIDE_FILES = ['', '-wal', '-shm'];
const BACKUP_SUFFIX = '.map-harness-backup';

/** The app or its engine, still running -- including the copy part 1 just stopped. */
const appRunning = () => runningAppImages().length > 0;

async function attach() {
  await waitForDebugger(PORT, 120000);
  const pages = await cdp(PORT, '/json/list');
  const page = pages.find(p => p.type === 'page' && APP_URL_HINTS.some(h => (p.url || '').includes(h)))
    ?? pages.find(p => p.type === 'page' && p.webSocketDebuggerUrl);
  if (!page) throw new Error('no page to attach to');
  const session = await connect(page);
  session.requests = [];
  session.logged = [];
  session.onEvent = (msg) => {
    if (msg.method === 'Network.requestWillBeSent') session.requests.push(msg.params?.request?.url ?? '');
    if (msg.method === 'Runtime.consoleAPICalled') {
      session.logged.push((msg.params?.args ?? []).map(a => a.value ?? a.description ?? '').join(' '));
    }
  };
  await session.send('Runtime.enable', {});
  await session.send('Network.enable', {});
  await session.send('Page.enable', {});
  return session;
}

async function screenshot(session, name) {
  const { data } = await session.send('Page.captureScreenshot', { format: 'png' });
  const path = join(OUT, name);
  writeFileSync(path, Buffer.from(data, 'base64'));
  return path;
}

// ── 1. The offline basemap ───────────────────────────────────────────────────

async function basemapScenario(session, label, { coldOffline }) {
  let scriptId = null;
  if (coldOffline) {
    // From the first line of script the page runs: as a rig opened with no
    // signal sees it. Defined on the prototype so nothing in the page can have
    // read the real value first.
    ({ identifier: scriptId } = await session.send('Page.addScriptToEvaluateOnNewDocument', {
      source: "Object.defineProperty(Navigator.prototype, 'onLine', { get: () => false, configurable: true });",
    }));
  }
  await session.send('Network.setBlockedURLs', { urls: BLOCKED });
  await session.send('Network.setCacheDisabled', { cacheDisabled: true });
  session.requests.length = 0;
  session.logged.length = 0;
  await session.evaluate('location.reload()').catch(() => {});

  const deadline = Date.now() + 40000;
  let glyphs = [];
  while (Date.now() < deadline) {
    await sleep(1000);
    glyphs = session.requests.filter(u => u.includes('/map/glyphs/'));
    if (glyphs.length > 0) break;
  }
  // Let the labels that were asked for arrive before the picture is taken.
  await sleep(4000);
  const shot = await screenshot(session, `basemap-${coldOffline ? 'cold-offline' : 'tiles-blocked'}.png`);
  if (scriptId) await session.send('Page.removeScriptToEvaluateOnNewDocument', { identifier: scriptId });

  const said = [...new Set(session.logged.filter(l => l.includes('[basemap]')))];
  const onLine = await session.evaluate('navigator.onLine').catch(() => null);
  const ready = said.some(l => l.includes('archive ready'));
  log(`${label}: navigator.onLine=${onLine}, archive ${ready ? 'ready' : 'NOT reported ready'}, `
    + `${glyphs.length} glyph request(s); screenshot ${shot}`);
  for (const line of said.slice(0, 3)) log(`  app: ${line.slice(0, 160)}`);
  if (!ready) {
    problems.push(`${label}: the app never reported the archive ready (is one installed, covering the default centre?)`);
  } else if (glyphs.length === 0) {
    problems.push(`${label}: the archive was read but no label was drawn from it -- the map is not showing the offline basemap`);
  } else {
    log(`  PROVEN: the offline style reached the canvas (${decodeURIComponent(glyphs[0].split('/map/glyphs/')[1] ?? '')})`);
  }
}

async function partBasemap() {
  log('-- offline basemap --');
  const app = launchApp(PORT, 'release');
  try {
    const session = await attach();
    await sleep(3000);
    await basemapScenario(session, 'started with no network', { coldOffline: true });
    await basemapScenario(session, 'network up, tile hosts unreachable', { coldOffline: false });
  } finally {
    await shutdownApp(app.app);
  }
}

// ── 2. The live map with many access points ──────────────────────────────────

const sha = f => createHash('sha256').update(readFileSync(f)).digest('hex');

function backUpDatabase() {
  for (const s of SIDE_FILES) {
    if (existsSync(DB + s + BACKUP_SUFFIX)) {
      throw new Error(`${DB + s + BACKUP_SUFFIX} exists: an earlier run did not finish restoring. `
        + 'Compare it with the database and put back the right one before running this again.');
    }
  }
  const saved = {};
  for (const s of SIDE_FILES) {
    if (existsSync(DB + s)) {
      copyFileSync(DB + s, DB + s + BACKUP_SUFFIX);
      saved[s] = sha(DB + s);
    }
  }
  return saved;
}

function restoreDatabase(saved) {
  for (const s of SIDE_FILES) {
    if (s in saved) copyFileSync(DB + s + BACKUP_SUFFIX, DB + s);
    else if (existsSync(DB + s)) unlinkSync(DB + s);   // written by this run; it must not replay into the restored file
  }
  for (const s of SIDE_FILES) {
    if (!(s in saved)) continue;
    if (sha(DB + s) !== saved[s]) {
      throw new Error(`${DB + s} does not match its backup after restoring; the backup is kept at ${DB + s + BACKUP_SUFFIX}`);
    }
  }
  for (const s of Object.keys(saved)) unlinkSync(DB + s + BACKUP_SUFFIX);
}

/**
 * A mission of `n` access points on a grid around the map's default centre,
 * each heard three times from a drive line beside it. Locally administered
 * BSSIDs (02:…), so none can be a real device's.
 */
async function writeSyntheticMission(n) {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(DB);
  const id = `map-harness-${n}`;
  const now = new Date().toISOString().replace('T', ' ').slice(0, 19);
  const side = Math.ceil(Math.sqrt(n));
  const step = 0.0006;                       // ~65 m
  const [lon0, lat0] = [100.5018 - (side * step) / 2, 13.7563 - (side * step) / 2];
  const encryptions = ['WPA2', 'WPA2', 'WPA2', 'WPA3', 'OPEN', 'WEP'];
  db.exec('BEGIN');
  try {
    db.prepare(`INSERT INTO missions (id, name, start_time, end_time, status, created_at, is_simulated)
                VALUES (?, ?, ?, ?, 'COMPLETED', ?, 1)`)
      .run(id, `MAP HARNESS ${n} APs`, now, now, now);
    const ap = db.prepare(`INSERT INTO access_points
      (bssid, ssid, encryption, is_vulnerable, channel, first_seen, last_seen, is_simulated,
       frequency, is_evil_twin, wps_enabled, wps_locked, rogue_score, geometry_ambiguous)
      VALUES (?, ?, ?, ?, 6, ?, ?, 1, 2437, 0, 0, 0, 0, 0)`);
    const per = db.prepare(`INSERT INTO mission_access_points
      (mission_id, bssid, ssid, encryption, is_vulnerable, is_evil_twin, rogue_score, is_simulated, first_seen, last_seen)
      VALUES (?, ?, ?, ?, ?, 0, 0, 1, ?, ?)`);
    const sight = db.prepare(`INSERT INTO scan_logs
      (mission_id, bssid, timestamp, rssi, channel, frequency, latitude, longitude, is_simulated)
      VALUES (?, ?, ?, ?, 6, 2437, ?, ?, 1)`);
    for (let i = 0; i < n; i++) {
      const bssid = `02:4D:${((i >> 16) & 255).toString(16).padStart(2, '0')}:${((i >> 8) & 255).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}:01`.toUpperCase();
      const enc = encryptions[i % encryptions.length];
      const vuln = enc === 'OPEN' || enc === 'WEP' ? 1 : 0;
      const ssid = `HARNESS-${i}`;
      const lat = lat0 + Math.floor(i / side) * step;
      const lon = lon0 + (i % side) * step;
      ap.run(bssid, ssid, enc, vuln, now, now);
      per.run(id, bssid, ssid, enc, vuln, now, now);
      // Heard from a drive line 40 m south, at three points along it.
      for (const [dLon, rssi] of [[-0.0004, -72], [0, -64], [0.0004, -71]]) {
        sight.run(id, bssid, now, rssi, lat - 0.00036, lon + dLon);
      }
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  } finally {
    db.close();
  }
  return id;
}

/** Frame intervals and long tasks, recorded by the page itself. */
// One frame loop and one observer per page, however many recordings are taken;
// a second loop would interleave its intervals with the first and halve them.
const START_RECORDING = `(() => {
  window.__mapFrames = []; window.__mapLong = [];
  if (window.__mapRecording) return true;
  window.__mapRecording = true;
  let last = performance.now();
  const tick = t => { window.__mapFrames.push(t - last); last = t; requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
  try { new PerformanceObserver(l => { for (const e of l.getEntries()) window.__mapLong.push(e.duration); })
          .observe({ entryTypes: ['longtask'] }); } catch {}
  return true;
})()`;
const TAKE_RECORDING = `(() => { const f = window.__mapFrames || [], l = window.__mapLong || [];
  window.__mapFrames = []; window.__mapLong = []; return { frames: f.slice(1), long: l.slice() }; })()`;

function frameStats({ frames, long }) {
  const s = [...frames].sort((a, b) => a - b);
  const q = p => s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : NaN;
  const total = frames.reduce((a, b) => a + b, 0);
  return {
    frames: frames.length,
    fps: total ? (frames.length / (total / 1000)) : 0,
    p50: q(0.5), p95: q(0.95), max: s.at(-1) ?? NaN,
    over50: frames.filter(f => f > 50).length,
    longTasks: long.length, longMs: long.reduce((a, b) => a + b, 0),
  };
}
const fmt = s => `${s.frames} frames, ${s.fps.toFixed(0)} fps, frame p50 ${s.p50.toFixed(1)} ms / `
  + `p95 ${s.p95.toFixed(1)} ms / max ${s.max.toFixed(0)} ms, ${s.over50} over 50 ms, `
  + `${s.longTasks} long task(s) totalling ${s.longMs.toFixed(0)} ms`;

async function click(session, what, expr) {
  const ok = await session.evaluate(`(() => { const el = ${expr}; if (!el) return false; el.click(); return true; })()`);
  if (!ok) throw new Error(`could not find ${what}`);
}

async function mouse(session, type, x, y, extra = {}) {
  await session.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1, ...extra });
}

/** Drag and zoom the map with real input events, as an operator would. */
async function interact(session) {
  const r = await session.evaluate(`(() => { const c = document.querySelector('.maplibregl-canvas');
    if (!c) return null; const b = c.getBoundingClientRect();
    return { x: b.left + b.width / 2, y: b.top + b.height / 2, w: b.width, h: b.height }; })()`);
  if (!r) throw new Error('no map canvas on screen');
  // Neither the drags nor the wheel steps cancel out: the map has to end
  // somewhere else, so the screenshots before and after can show it moved.
  for (const [dx, dy] of [[260, 0], [-160, 120], [0, -60], [-200, -80], [240, 80]]) {
    await mouse(session, 'mousePressed', r.x, r.y, { buttons: 1 });
    for (let i = 1; i <= 20; i++) {
      await mouse(session, 'mouseMoved', r.x + (dx * i) / 20, r.y + (dy * i) / 20, { buttons: 1 });
      await sleep(16);
    }
    await mouse(session, 'mouseReleased', r.x + dx, r.y + dy);
    await sleep(300);
  }
  for (const delta of [-500, -500, -500, 500, 500, 500, -500, -500]) {
    await session.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: r.x, y: r.y, deltaX: 0, deltaY: delta });
    await sleep(400);
  }
}

async function partLoad() {
  log(`-- live map with ${APS.toLocaleString()} access points --`);
  if (appRunning()) {
    throw new Error('LOCKON is running. Close it first: the database is copied aside and back while it is closed.');
  }
  if (!existsSync(DB)) throw new Error(`no database at ${DB}`);
  const saved = backUpDatabase();
  log(`database backed up beside itself (${Object.keys(saved).map(s => 'ewac.db' + s).join(', ')})`);
  let app = null;
  try {
    const id = await writeSyntheticMission(APS);
    log(`wrote mission ${id}: ${APS} APs, ${APS * 3} sightings`);
    app = launchApp(PORT, 'release');
    const session = await attach();
    await pollFor(session, 'the Mission Archive button',
      `[...document.querySelectorAll('button')].some(b => /Mission Archive/i.test(b.textContent || ''))`, 60000);
    await sleep(3000);
    await click(session, 'the Mission Archive button',
      `[...document.querySelectorAll('button')].find(b => /Mission Archive/i.test(b.textContent || ''))`);
    await pollFor(session, 'the harness mission in the drawer',
      `document.body.innerText.includes('MAP HARNESS ${APS} APs')`, 30000);

    await session.evaluate(START_RECORDING);
    const t0 = Date.now();
    await click(session, 'REPLAY MISSION on the harness mission',
      `(() => { const card = [...document.querySelectorAll('.glass-card')].find(c => (c.innerText || '').includes('MAP HARNESS ${APS} APs'));
        return card && [...card.querySelectorAll('button')].find(b => /REPLAY MISSION/.test(b.textContent || '')); })()`);
    // The drawer closes itself when the mission has loaded, so "loaded" is the
    // drawer gone and the count on the dashboard. A load that throws leaves the
    // drawer open and logs; that ends the wait instead of running out the clock.
    const countRe = APS.toLocaleString('en-US').replace(',', ',?');
    const loadDeadline = Date.now() + 300000;
    for (;;) {
      const done = await session.evaluate(`(() => {
        const open = [...document.querySelectorAll('h2')].some(h => /MISSION ARCHIVE/.test(h.textContent || ''));
        return !open && /\\b${countRe}\\b/.test(document.body.innerText);
      })()`).catch(() => false);
      if (done) break;
      const failed = session.logged.find(l => l.includes('Failed to load mission'));
      if (failed) throw new Error(`the replay failed: ${failed.slice(0, 200)}`);
      if (Date.now() > loadDeadline) throw new Error('the replay did not finish loading within 5 minutes');
      await sleep(500);
    }
    const loadedAfter = (Date.now() - t0) / 1000;
    const loading = frameStats(await session.evaluate(TAKE_RECORDING));
    log(`replay loaded in ${loadedAfter.toFixed(1)} s (localising every AP is part of that)`);
    log(`  while loading: ${fmt(loading)}`);

    // The map is the whole screen now; let it draw.
    await session.evaluate(START_RECORDING);
    await sleep(8000);
    const settle = frameStats(await session.evaluate(TAKE_RECORDING));
    log(`  first 8 s on screen: ${fmt(settle)}`);
    const before = await screenshot(session, `live-map-${APS}.png`);
    log(`  screenshot ${before}`);

    await session.evaluate(START_RECORDING);
    await interact(session);
    await sleep(1000);   // the last wheel step eases out
    const moving = frameStats(await session.evaluate(TAKE_RECORDING));
    log(`  dragging and zooming: ${fmt(moving)}`);
    const after = await screenshot(session, `live-map-${APS}-after-interaction.png`);
    log(`  screenshot ${after}`);

    // Smooth frames while nothing moves would be a false pass: the input has to
    // have moved the map.
    if (readFileSync(before).equals(readFileSync(after))) {
      problems.push('the map did not move under drag and wheel input, so the frame figures measure a still picture');
    }
    if (moving.p95 > 100) problems.push(`95th-percentile frame while dragging is ${moving.p95.toFixed(0)} ms (over 100 ms)`);
  } finally {
    if (app) await shutdownApp(app.app);
    restoreDatabase(saved);
    log('database restored byte-for-byte; the harness mission is gone');
  }
}

// Before either part: both launch their own copy and stop it afterwards.
await refuseIfAppAlreadyRunning(PORT, 'map:onscreen');
try {
  if (!ONLY_LOAD) await partBasemap();
  if (!ONLY_BASEMAP) await partLoad();
} catch (e) {
  problems.push(e.message);
}

if (problems.length) {
  console.error('[map:onscreen] FAIL');
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
log('PASS');
