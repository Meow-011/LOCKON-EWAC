// Serve Port Kestrel's tiles in place of CARTO's, for the preview copy of LOCKON only.
//
//     node scripts/readme-shots/serve-town-tiles.mjs
//
// Attaches over CDP (port 9224) to the running app and to every worker it starts,
// since MapLibre fetches tiles from workers, and answers each carto.streets tile
// request from .readme-shots/tiles, or with an all-ocean tile outside the town.
// Nothing leaves the machine for those requests. Runs until stopped; logs to
// .readme-shots/serve-tiles.log. It refuses to run unless the app on the port
// is the preview copy: it turns the HTTP cache off, and that is the real
// profile's cache if the app was started without its own identifier.
import { readFileSync, existsSync, appendFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { assertPreviewApp } from './preview.mjs';

const { connect, Session } = await import('../cdp.mjs');

const PORT = 9224;
const WORK = fileURLToPath(new URL('../../.readme-shots/', import.meta.url));
const DIR = `${WORK}tiles`;
const LOG = `${WORK}serve-tiles.log`;
if (!existsSync(`${DIR}/ocean.mvt`)) {
  console.error('No tiles in .readme-shots/tiles. Run scripts/readme-shots/town.py first.');
  process.exit(2);
}
const OCEAN = readFileSync(`${DIR}/ocean.mvt`).toString('base64');
const log = m => appendFileSync(LOG, `${new Date().toISOString()} ${m}\n`);

const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
const page = list.find(t => t.type === 'page');
const guard = await connect(page, Session);
await assertPreviewApp(guard);
guard.ws.close();
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });

let id = 0;
const send = (method, params = {}, sessionId) => {
  const msg = { id: ++id, method, params };
  if (sessionId) msg.sessionId = sessionId;
  ws.send(JSON.stringify(msg));
};
const PATTERNS = { patterns: [{ urlPattern: '*carto.streets*' }] };
let served = 0, ocean = 0;

ws.onmessage = ev => {
  const msg = JSON.parse(ev.data);
  if (msg.method === 'Target.attachedToTarget') {
    // A new worker: intercept its requests too, then let it start.
    const sid = msg.params.sessionId;
    log(`attached ${msg.params.targetInfo.type} ${msg.params.targetInfo.url.slice(0, 60)}`);
    send('Fetch.enable', PATTERNS, sid);
    send('Network.setCacheDisabled', { cacheDisabled: true }, sid);
    send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sid);
    send('Runtime.runIfWaitingForDebugger', {}, sid);
  } else if (msg.method === 'Fetch.requestPaused') {
    const { requestId, request } = msg.params;
    const m = request.url.match(/\/(\d+)\/(\d+)\/(\d+)\.mvt/);
    let body = OCEAN;
    if (m) {
      const f = `${DIR}/${m[1]}/${m[2]}/${m[3]}.mvt`;
      if (existsSync(f)) { body = readFileSync(f).toString('base64'); served++; } else ocean++;
    }
    send('Fetch.fulfillRequest', {
      requestId, responseCode: 200, body,
      responseHeaders: [
        { name: 'Content-Type', value: 'application/x-protobuf' },
        { name: 'Access-Control-Allow-Origin', value: '*' },
        { name: 'Cache-Control', value: 'no-store' },
      ],
    }, msg.sessionId);
    if ((served + ocean) % 25 === 0) log(`tiles: town ${served}, ocean ${ocean}`);
  }
};

// The HTTP cache would answer with CARTO's tiles from an earlier run before the
// request ever reached Fetch, so it is cleared and turned off.
send('Network.enable');
send('Network.setCacheDisabled', { cacheDisabled: true });
send('Network.clearBrowserCache');
send('Fetch.enable', PATTERNS);
send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
log('serving the town');
console.log('Serving Port Kestrel tiles. Leave this running; stop it with Ctrl+C.');
setInterval(() => log(`tiles: town ${served}, ocean ${ocean}`), 60000);
