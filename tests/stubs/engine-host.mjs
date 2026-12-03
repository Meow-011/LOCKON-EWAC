/**
 * Stand-in for the Rust engine host (`src-tauri/src/engine.rs`) under Node.
 *
 * `ipc.ts` starts, feeds and stops the engine through three commands and hears
 * from it through three events. This models the parts the connection state
 * machine depends on: starting is asynchronous, a start replaces any engine
 * already running, a stop terminates it, and every event carries the session it
 * belongs to.
 *
 * State lives on globalThis so it is shared even if the bundle and the test end
 * up with separate copies of this module.
 */
const state = (globalThis.__ewacEngineHost ??= {
  spawned: [], delay: 0, fail: false, listeners: new Map(), sendDelays: [],
});

export const spawned = state.spawned;

export function resetShellStub({ delay = 0, fail = false } = {}) {
  state.spawned.length = 0;
  state.delay = delay;
  state.fail = fail;
  state.sendDelays = [];
}

/**
 * Per-call delays for the next `engine_send` invocations, in call order.
 *
 * Models the host: each `engine_send` is its own async task, and two issued
 * back to back can reach the engine's lock in either order.
 */
export function delaySends(...ms) {
  state.sendDelays = ms;
}

export function liveChildren() {
  return state.spawned.filter(c => c.alive);
}

function fire(event, payload) {
  for (const handler of [...(state.listeners.get(event) ?? [])]) handler({ event, payload });
}

class FakeEngine {
  constructor(session, id) {
    this.id = id;
    this.session = session;
    this.alive = true;
    this.written = [];
    // Shaped like the old shell stub's `command`, so tests push a stdout line
    // with `child.command.stdout.emit('data', line)` and end the process with
    // `child.command.handlers.close()`.
    this.command = {
      stdout: { emit: (_event, line) => { if (this.alive) fire('engine://stdout', { session, line }); } },
      stderr: { emit: (_event, line) => { if (this.alive) fire('engine://stderr', { session, line }); } },
      handlers: { close: () => this.terminate() },
    };
  }

  terminate() {
    if (!this.alive) return;
    this.alive = false;
    this.killedAt = Date.now();
    fire('engine://terminated', { session: this.session, code: 0 });
  }
}

/** `invoke` for the three engine commands; undefined means "not mine". */
export async function hostInvoke(cmd, args) {
  if (cmd === 'engine_start') {
    if (state.delay) await new Promise(r => setTimeout(r, state.delay));
    if (state.fail) {
      state.fail = false;
      throw new Error('spawn failed: binary not found');
    }
    for (const running of liveChildren()) running.terminate();
    const engine = new FakeEngine(args?.session, state.spawned.length + 1);
    state.spawned.push(engine);
    return null;
  }
  if (cmd === 'engine_send') {
    const wait = state.sendDelays.shift() ?? 0;
    if (wait) await new Promise(r => setTimeout(r, wait));
    const engine = liveChildren().at(-1);
    if (!engine) throw new Error('Engine not connected');
    engine.written.push(args?.line);
    return null;
  }
  if (cmd === 'engine_stop') {
    for (const running of liveChildren()) running.terminate();
    return null;
  }
  return undefined;
}

export async function listen(event, handler) {
  const list = state.listeners.get(event) ?? [];
  list.push(handler);
  state.listeners.set(event, list);
  return () => {
    const current = state.listeners.get(event) ?? [];
    state.listeners.set(event, current.filter(h => h !== handler));
  };
}
