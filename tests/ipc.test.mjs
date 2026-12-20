/**
 * Regression tests for the engine connection state machine.
 *
 *     npm run test:ipc
 *
 * These exist because of a real failure: the app launched, the sidecar started,
 * and the UI sat on "Engine: OFFLINE" forever. The engine's own log told the
 * story in two lines —
 *
 *     Engine starting
 *     stdin closed; engine exiting
 *
 * — with no second start. React's development double-mount spawned the engine,
 * the effect cleanup called disconnect() which set the shutdown flag and then
 * awaited the in-flight spawn, and the second mount called connect() again.
 * connect() returned that same in-flight promise *before* clearing the flag, so
 * the spawn resolved into its own shutdown branch, killed the process it had
 * just created, and nothing ever spawned again.
 *
 * The ordering inside connect() is therefore load-bearing, which is exactly the
 * kind of thing that gets "tidied" later. Hence these tests.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { engineIPC } from '../.test-build/ipc.mjs';
import { resetShellStub, spawned, liveChildren, delaySends } from './stubs/engine-host.mjs';

const tick = (ms = 0) => new Promise(r => setTimeout(r, ms));

async function freshIPC() {
  // The module exports a singleton, so reset it between tests.
  await engineIPC.disconnect().catch(() => {});
  resetShellStub();
  return engineIPC;
}

test('a normal connect produces exactly one live engine', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  assert.equal(spawned.length, 1);
  assert.equal(liveChildren().length, 1);
  assert.equal(ipc.connected, true);
});

test('React StrictMode double-mount leaves the engine running', async () => {
  // The exact sequence that produced the OFFLINE bug: mount, cleanup, mount —
  // with the cleanup's disconnect racing an in-flight spawn.
  const ipc = await freshIPC();
  resetShellStub({ delay: 20 });          // spawn is slow enough to overlap

  const mount1 = ipc.connect();           // mount 1, not awaited
  const cleanup = ipc.disconnect();       // effect cleanup, not awaited
  const mount2 = ipc.connect();           // mount 2, immediately after

  await Promise.all([mount1, cleanup, mount2]);
  await tick(30);

  assert.equal(ipc.connected, true, 'the app must end up connected');
  assert.equal(liveChildren().length, 1, 'exactly one engine should be alive');
});

test('a late connect cancels a pending shutdown', async () => {
  const ipc = await freshIPC();
  resetShellStub({ delay: 20 });

  await ipc.connect();
  assert.equal(liveChildren().length, 1);

  const closing = ipc.disconnect();
  const reopening = ipc.connect();        // something still wants the engine
  await Promise.all([closing, reopening]);
  await tick(30);

  assert.equal(ipc.connected, true, 'the reconnect must win over the shutdown');
  assert.equal(liveChildren().length, 1);
});

test('concurrent connects never spawn a second engine', async () => {
  // Two engines feeding the same listener map is what wrote every access point
  // to the database twice.
  const ipc = await freshIPC();
  resetShellStub({ delay: 10 });

  await Promise.all([ipc.connect(), ipc.connect(), ipc.connect()]);
  await tick(20);

  assert.equal(spawned.length, 1, `spawned ${spawned.length} engines`);
  assert.equal(liveChildren().length, 1);
});

test('connect is a no-op once already connected', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  await ipc.connect();
  await ipc.connect();
  assert.equal(spawned.length, 1);
});

test('an explicit disconnect really stops the engine', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  await ipc.disconnect();
  assert.equal(liveChildren().length, 0, 'the child must be killed');
  assert.equal(ipc.connected, false);
});

test('after a disconnect the engine can be started again', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  await ipc.disconnect();
  await ipc.connect();
  assert.equal(ipc.connected, true);
  assert.equal(liveChildren().length, 1);
});

test('a failed spawn reports the failure and schedules a retry', async () => {
  const ipc = await freshIPC();
  resetShellStub({ fail: true });

  const events = [];
  const off = ipc.on('spawn_failed', m => events.push(m));

  await assert.rejects(() => ipc.connectWithRetry());
  assert.equal(events.length, 1, 'a spawn failure must be announced');
  assert.equal(ipc.connected, false);

  off();
  await ipc.disconnect().catch(() => {});
});

test('send throws rather than silently dropping when not connected', async () => {
  const ipc = await freshIPC();
  await assert.rejects(() => ipc.send('ping'), /not connected/i);
});

test('messages reach subscribers and unsubscribe cleanly', async () => {
  const ipc = await freshIPC();
  await ipc.connect();

  const seen = [];
  const off = ipc.on('ready', m => seen.push(m));
  const command = spawned[0].command;

  command.stdout.emit('data', JSON.stringify({ event: 'ready', data: { version: '0.1.0' }, ts: 't' }));
  assert.equal(seen.length, 1);
  assert.equal(seen[0].data.version, '0.1.0');

  off();
  command.stdout.emit('data', JSON.stringify({ event: 'ready', data: {}, ts: 't' }));
  assert.equal(seen.length, 1, 'no delivery after unsubscribe');
});

test('malformed engine output does not throw', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  const command = spawned[0].command;
  // The engine prints a CryptographyDeprecationWarning to stdout's neighbour on
  // startup; non-JSON must simply be ignored.
  assert.doesNotThrow(() => command.stdout.emit('data', 'not json at all'));
  assert.doesNotThrow(() => command.stdout.emit('data', ''));
});

test('half a surrogate pair from the engine arrives as U+FFFD, in values and keys alike', async () => {
  /*
    A device on the audited LAN answered GET / on 9200 with
    `{"version":{"number":"1.4.2\udc80"}}`. The engine's json.dumps writes that
    half pair as an escape and JSON.parse kept it, so every write of the host was
    refused by the Tauri IPC (serde_json rejects a lone surrogate escape) and the
    host never reached Scan History. JSON.stringify writes the line the same way
    Python does.
  */
  const ipc = await freshIPC();
  await ipc.connect();
  const seen = [];
  const off = ipc.on('intrusion_host_found', m => seen.push(m));
  const line = JSON.stringify({
    event: 'intrusion_host_found',
    data: {
      ip: '192.0.2.10',
      open_ports: [{ port: 9200, banner: 'Elasticsearch 1.4.2\udc80', cves: [{ cve: 'CVE-2015-1427' }] }],
      hostname: '\ud83dkestrel-depot',
      by_name: { '\ud800k': 1 },
      vehicle: 'van \u{1F69A}',
      literal: '\\udc80',
    },
    ts: 't',
  });
  assert.ok(line.includes('"Elasticsearch 1.4.2\\udc80"'), 'the line carries the escape, as the engine writes it');
  spawned[0].command.stdout.emit('data', line);
  off();

  assert.equal(seen.length, 1);
  const d = seen[0].data;
  assert.equal(d.open_ports[0].banner, 'Elasticsearch 1.4.2\uFFFD');
  assert.equal(d.hostname, '\uFFFDkestrel-depot');
  assert.deepEqual(Object.keys(d.by_name), ['\uFFFDk']);
  assert.equal(d.vehicle, 'van \u{1F69A}', 'a whole pair is one character, and is kept');
  assert.equal(d.literal, '\\udc80', 'an escaped backslash is text, not a surrogate');
  const strings = [];
  (function walk(v) {
    if (typeof v === 'string') strings.push(v);
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { strings.push(k); walk(x); }
  })(seen[0]);
  assert.ok(strings.every(s => !/\p{Cs}/u.test(s)), 'a lone surrogate reached a subscriber');
});

test('an engine that dies on its own is reported as disconnected', async () => {
  const ipc = await freshIPC();
  await ipc.connect();

  const events = [];
  const off = ipc.on('disconnected', m => events.push(m));
  spawned[0].command.handlers.close?.();

  assert.equal(events.length, 1);
  assert.equal(ipc.connected, false);
  off();
  await ipc.disconnect().catch(() => {});
});

/*
  ── One bad handler used to silence every handler after it ────────────────────

  `dispatch` was two bare `forEach` calls with no isolation, and its only real call
  site sits inside `try { JSON.parse(line); this.dispatch(msg) } catch {}` — whose
  comment reads "ignore non-JSON lines".

  So a handler throwing synchronously (a `msg.data as {...}` field arriving undefined
  and a `.map` run on it) aborted the forEach, skipping every later handler for that
  event and all the wildcard listeners, and the error was discarded with no console
  line at all — indistinguishable from a stray print on the engine's stdout. Which
  handlers lost their event depended on registration order, and 61 are registered in
  one place.
*/

test('a handler that throws does not stop the handlers after it', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  const command = spawned[0].command;

  const reached = [];
  const offA = ipc.on('ready', () => { reached.push('first'); });
  const offB = ipc.on('ready', () => { throw new Error('field was undefined'); });
  const offC = ipc.on('ready', () => { reached.push('third'); });

  command.stdout.emit('data', JSON.stringify({ event: 'ready', data: {}, ts: 't' }));

  assert.deepEqual(reached, ['first', 'third'],
    'a throw in the middle handler cost the one registered after it');
  offA(); offB(); offC();
});

test('a throwing event handler does not cost the wildcard listeners', async () => {
  // The wildcard list is dispatched after the per-event one, so it used to be
  // skipped entirely whenever any event handler threw.
  const ipc = await freshIPC();
  await ipc.connect();
  const command = spawned[0].command;

  let wildcardSaw = 0;
  const offThrow = ipc.on('ready', () => { throw new Error('boom'); });
  const offStar = ipc.on('*', () => { wildcardSaw += 1; });

  command.stdout.emit('data', JSON.stringify({ event: 'ready', data: {}, ts: 't' }));

  assert.equal(wildcardSaw, 1);
  offThrow(); offStar();
});

test('a handler throw is reported rather than swallowed', async () => {
  /*
    The dispatch call sits inside the JSON.parse catch, so the throw produced no
    output of any kind. A database write that silently did not happen is the worst
    possible shape for this failure in a tool that produces evidence.
  */
  const ipc = await freshIPC();
  await ipc.connect();
  const command = spawned[0].command;

  const originalError = console.error;
  const logged = [];
  console.error = (...args) => { logged.push(args.map(String).join(' ')); };
  try {
    const off = ipc.on('ready', () => { throw new Error('field was undefined'); });
    command.stdout.emit('data', JSON.stringify({ event: 'ready', data: {}, ts: 't' }));
    off();
  } finally {
    console.error = originalError;
  }

  assert.ok(logged.some(l => l.includes('ready') && l.includes('field was undefined')),
    `the throw was not reported; console.error got ${JSON.stringify(logged)}`);
});

test('a handler that unsubscribes during dispatch does not skip its neighbour', async () => {
  // Several handlers call `off()` on their own terminal event. Mutating the array
  // being iterated drops the next element, so dispatch iterates a copy.
  const ipc = await freshIPC();
  await ipc.connect();
  const command = spawned[0].command;

  const reached = [];
  const offA = ipc.on('ready', () => { reached.push('first'); offA(); });
  const offB = ipc.on('ready', () => { reached.push('second'); });

  command.stdout.emit('data', JSON.stringify({ event: 'ready', data: {}, ts: 't' }));

  assert.deepEqual(reached, ['first', 'second']);
  offB();
});

/*
  ── The host owns the engine (src-tauri/src/engine.rs) ─────────────────────────

  A reload used to leave the old engine running with nothing holding it while the
  new page started a second. The host now replaces the running engine on start,
  and tags every line with the session it belongs to.
*/

test('starting again replaces the engine rather than adding a second', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  await ipc.disconnect();
  await ipc.connect();
  assert.equal(liveChildren().length, 1, 'two engines are running at once');
});

test('a line from an engine this page did not start is ignored', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  const old = spawned[0];
  await ipc.disconnect();
  await ipc.connect();

  const seen = [];
  const off = ipc.on('ready', m => seen.push(m));
  // The old run's session no longer matches; its output must not be dispatched.
  old.alive = true;
  old.command.stdout.emit('data', JSON.stringify({ event: 'ready', data: { from: 'old' }, ts: 't' }));
  assert.equal(seen.length, 0, 'output from a replaced engine was delivered');
  off();
});

test('a command reaches the host as one JSON line', async () => {
  const ipc = await freshIPC();
  await ipc.connect();
  await ipc.send('ping', { n: 1 });
  const line = liveChildren()[0].written.at(-1);
  assert.deepEqual(JSON.parse(line), { cmd: 'ping', data: { n: 1 } });
  assert.ok(!line.includes('\n'));
});

test('an engine that dies before it is ready backs off instead of restarting every second', async () => {
  /*
    The attempt counter was reset as soon as the start resolved, which proves only
    that a process was created. A damaged bundle -- an ImportError in main.py, an
    antivirus-quarantined file under _internal -- starts, dies a second later, and
    was restarted every second for ever: the backoff never grew and the operator
    never got the "giving up" message that exists for exactly that case.
  */
  const ipc = await freshIPC();
  const delays = [];
  const off = ipc.on('reconnecting', m => delays.push(m.data.delay));
  try {
    await ipc.connect();
    spawned.at(-1).command.handlers.close();     // dies without saying `ready`
    await tick(1150);                            // first retry fires after 1 s
    assert.equal(spawned.length, 2, 'the first retry started a second engine');
    spawned.at(-1).command.handlers.close();     // and that one dies too
    await tick(20);
    assert.deepEqual(delays, [1000, 2000], 'the second retry must wait longer than the first');
  } finally {
    off();
    await ipc.disconnect().catch(() => {});
  }
});

test('an engine that reached ready starts the backoff from the beginning again', async () => {
  const ipc = await freshIPC();
  const delays = [];
  const off = ipc.on('reconnecting', m => delays.push(m.data.delay));
  try {
    await ipc.connect();
    spawned.at(-1).command.handlers.close();
    await tick(1150);
    const engine = spawned.at(-1);
    engine.command.stdout.emit('data', JSON.stringify({ event: 'ready', data: {}, ts: 't' }));
    await tick(10);
    engine.command.handlers.close();             // a crash after a healthy run
    await tick(20);
    assert.deepEqual(delays, [1000, 1000], 'a healthy run resets the backoff');
  } finally {
    off();
    await ipc.disconnect().catch(() => {});
  }
});

test('commands reach the engine in the order they were sent', async () => {
  /*
    `PassiveSigintView` sends `get_passive_summary` and then `stop_passive` so the
    summary is taken before the capture stops. Each `engine_send` is its own async
    task on the host, so two sent back to back could reach the engine reversed.
  */
  const ipc = await freshIPC();
  await ipc.connect();
  delaySends(30, 0);                             // the first send is the slow one
  const a = ipc.send('get_passive_summary');
  const b = ipc.send('stop_passive');
  await Promise.all([a, b]);
  const cmds = spawned.at(-1).written.map(l => JSON.parse(l).cmd);
  assert.deepEqual(cmds, ['get_passive_summary', 'stop_passive']);
});
