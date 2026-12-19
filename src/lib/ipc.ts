/** LOCKON EWAC — Engine IPC (the Rust host owns the sidecar; see src-tauri/src/engine.rs) */
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type { EngineMessage, EngineCommand } from '../types/engine';

export type MessageHandler = (msg: EngineMessage) => void;

interface LinePayload { session: string; line: string }
interface TerminatedPayload { session: string; code: number | null }

/*
  Engine text is made well-formed here, where it arrives, once.

  Python's `json.dumps` writes a lone surrogate as an escape (`"\udc80"`), and
  `JSON.parse` keeps it. A device on the audited network can put one there: an
  Elasticsearch on 9200 answering `{"version":{"number":"1.4.2\udc80"}}` gave
  the banner "Elasticsearch 1.4.2" plus a lone surrogate. Every write of that
  host then failed, because Tauri sends an invoke as JSON and serde_json refuses
  a lone surrogate escape: the host and all its ports were never stored, so
  Scan History and Sweep Comparison did not have it, and only the console said
  so. A lone surrogate becomes U+FFFD, as `String.prototype.toWellFormed` does
  (not in this project's ES2020 lib); keys are made well-formed too.

  Only a line that can hold one is walked: the host hands over valid UTF-8, so a
  surrogate reaches `JSON.parse` only as a `\uD800`-`\uDFFF` escape (or as a
  raw pair, which is harmless and costs only the walk).
*/
const MAY_HOLD_SURROGATE = /\\u[dD][89a-fA-F]|[\uD800-\uDFFF]/;
/** Half a surrogate pair with no other half. `u`: a whole pair is one code point. */
const LONE_SURROGATE = /\p{Cs}/u;
const LONE_SURROGATES = /\p{Cs}/gu;

/** `s` with every lone surrogate replaced by U+FFFD. */
function wellFormed(s: string): string {
  return LONE_SURROGATE.test(s) ? s.replace(LONE_SURROGATES, '\uFFFD') : s;
}

/** A `JSON.parse` reviver that leaves every string well-formed, keys included. */
function wellFormedReviver(_key: string, value: unknown): unknown {
  if (typeof value === 'string') return wellFormed(value);
  if (value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).some(k => LONE_SURROGATE.test(k))) {
    // `fromEntries` defines each key as data, so a `__proto__` key stays a key.
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [wellFormed(k), v]));
  }
  return value;
}

/** One line from the engine, every string in it well-formed. Throws on a line that is not JSON. */
export function parseEngineLine(line: string): EngineMessage {
  return (MAY_HOLD_SURROGATE.test(line)
    ? JSON.parse(line, wellFormedReviver)
    : JSON.parse(line)) as EngineMessage;
}

class EngineIPC {
  /**
   * The run this page started. Every line from the host carries the session it
   * belongs to, so output from an engine this page did not start -- one being
   * replaced, or a late line from the last run -- is ignored.
   */
  private session: string | null = null;
  private hostListening: Promise<void> | null = null;
  private listeners: Map<string, MessageHandler[]> = new Map();
  private _connected = false;
  private _reconnectAttempts = 0;
  private _maxReconnectAttempts = 10;
  private _reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  /**
   * In-flight connect, so concurrent callers share one sidecar.
   *
   * React StrictMode mounts effects twice in dev. `connect()` is async and was
   * not awaited by the cleanup, so cleanup ran while `child` was still null,
   * killed nothing, and the second connect spawned a *second* engine process.
   * Both fed the same listener map, so every AP was written to the database
   * twice and every sonar ping fired twice.
   */
  private _connecting: Promise<void> | null = null;
  /** Set while disconnecting so a late reconnect cannot resurrect the child. */
  private _shuttingDown = false;

  /** The previous `engine_send`, so the next one waits for it. Never rejects. */
  private _sendChain: Promise<unknown> = Promise.resolve();

  get connected() { return this._connected; }

  async connect(): Promise<void> {
    // `_shuttingDown` is part of this condition on purpose. A disconnect that
    // has already decided to kill the child, but has not finished doing so,
    // still leaves `_connected` true for a moment; returning early there would
    // hand the caller a connection that is about to be destroyed.
    if (this._connected && this.session && !this._shuttingDown) return;

    // Cancel any pending shutdown FIRST, before the in-flight check below.
    //
    // Getting this order wrong left the engine permanently offline. Under React
    // StrictMode the sequence is: mount spawns the sidecar; cleanup calls
    // disconnect(), which sets the shutdown flag and then awaits the in-flight
    // spawn; the second mount calls connect() again, which returned the very
    // same in-flight promise without clearing the flag. That spawn then resolved
    // into its own "we are shutting down" branch, killed the process it had just
    // created, and nothing ever spawned again. The engine log showed it exactly:
    // "Engine starting" followed immediately by "stdin closed; engine exiting",
    // and no second start.
    this._shuttingDown = false;

    if (this._connecting) return this._connecting;

    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }

    this._connecting = this._spawn()
      .finally(() => { this._connecting = null; });
    return this._connecting;
  }

  /** Subscribe to the host's engine events once per page. */
  private _listenToHost(): Promise<void> {
    this.hostListening ??= (async () => {
      await listen<LinePayload>('engine://stdout', (e) => {
        if (e.payload.session !== this.session) return;
        let message: EngineMessage;
        try {
          message = parseEngineLine(e.payload.line);
        } catch { return; /* ignore non-JSON lines */ }
        // `ready` is what proves the engine healthy, so it -- not a successful
        // spawn -- is what resets the backoff. See `_spawn`.
        if (message?.event === 'ready') this._reconnectAttempts = 0;
        this.dispatch(message);
      });
      await listen<LinePayload>('engine://stderr', (e) => {
        if (e.payload.session !== this.session) return;
        // Not everything on stderr is a failure: Python writes warnings there,
        // and the engine logs its own WARNING records there to keep stdout,
        // the IPC channel, clean. Classified rather than shouted.
        const text = String(e.payload.line ?? '');
        if (!text.trim()) return;
        const looksFatal = /Traceback \(most recent call last\)|^\s*(CRITICAL|ERROR)\b|Error:|Exception\b/m.test(text);
        const looksWarning = /\bWARNING\b|Warning:/m.test(text);
        if (looksFatal) console.error('[Engine]', text);
        else if (looksWarning) console.warn('[Engine]', text);
        else console.debug('[Engine]', text);
      });
      await listen<TerminatedPayload>('engine://terminated', (e) => {
        if (e.payload.session !== this.session) return;
        this._connected = false;
        this.session = null;
        this.dispatch({ event: 'disconnected', data: {}, ts: new Date().toISOString() });
        if (!this._shuttingDown) this._attemptReconnect();
      });
    })();
    return this.hostListening;
  }

  private async _spawn(): Promise<void> {
    await this._listenToHost();
    // Set before the start so the engine's first line (`ready`) is recognised:
    // it can arrive before `invoke` resolves.
    const session = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
    this.session = session;
    try {
      await invoke('engine_start', { session });
    } catch (err) {
      if (this.session === session) this.session = null;
      throw err;
    }
    if (this._shuttingDown) {
      // disconnect() was called while the start was in flight.
      await invoke('engine_stop').catch(() => {});
      if (this.session === session) this.session = null;
      return;
    }
    this._connected = true;
    // The backoff is NOT reset here. A resolved start proves a process was
    // created, not that it works: a damaged bundle starts, dies a second later,
    // and with the reset here it was restarted every second for ever and the
    // "giving up" message never came. The `ready` line resets it instead.
  }

  /**
   * Retry a failed connect.
   *
   * Spawn failures used to be terminal: auto-reconnect only ran from the
   * `close` handler, which never fires when the process could not start, so a
   * missing or AV-quarantined sidecar left the app permanently offline with no
   * recovery short of a restart.
   */
  async connectWithRetry(): Promise<void> {
    try {
      await this.connect();
    } catch (err) {
      console.error('[Engine IPC] Spawn failed:', err);
      this.dispatch({
        event: 'spawn_failed',
        data: { message: String(err), attempt: this._reconnectAttempts + 1 },
        ts: new Date().toISOString(),
      });
      this._attemptReconnect();
      throw err;
    }
  }

  private _attemptReconnect() {
    if (this._shuttingDown) return;
    if (this._reconnectAttempts >= this._maxReconnectAttempts) {
      console.error(`[Engine IPC] Max reconnect attempts (${this._maxReconnectAttempts}) reached. Giving up.`);
      this.dispatch({ event: 'reconnect_failed', data: { attempts: this._reconnectAttempts }, ts: new Date().toISOString() });
      return;
    }

    const delay = Math.min(1000 * Math.pow(2, this._reconnectAttempts), 30000); // 1s, 2s, 4s... max 30s
    this._reconnectAttempts++;
    console.warn(`[Engine IPC] Reconnecting in ${delay}ms (attempt ${this._reconnectAttempts}/${this._maxReconnectAttempts})...`);

    this.dispatch({ event: 'reconnecting', data: { attempt: this._reconnectAttempts, delay }, ts: new Date().toISOString() });

    this._reconnectTimer = setTimeout(async () => {
      this._reconnectTimer = null;
      try {
        await this.connect();
        console.log('[Engine IPC] Reconnected successfully.');
        this.dispatch({ event: 'reconnected', data: {}, ts: new Date().toISOString() });
      } catch (err) {
        console.error('[Engine IPC] Reconnect failed:', err);
        this._attemptReconnect();
      }
    }, delay);
  }

  /**
   * Send a command to the engine.
   *
   * Typed against EngineCommand so a mistyped name is a compile error rather
   * than a silent "Unknown command" at runtime — the union existed already but
   * the signature took a bare string, so it protected nothing.
   */
  async send(cmd: EngineCommand, data?: Record<string, unknown>) {
    if (!this.session || !this._connected) throw new Error('Engine not connected');
    const line = JSON.stringify({ cmd, data: data ?? {} });
    // One at a time, in call order. Each `engine_send` is its own async task on
    // the host, so two issued back to back could reach the engine reversed --
    // and some callers depend on order (a summary taken before a stop).
    const sent = this._sendChain.then(() => invoke('engine_send', { line }));
    this._sendChain = sent.catch(() => {});
    await sent;
  }

  on(event: string, handler: MessageHandler) {
    const handlers = this.listeners.get(event) ?? [];
    handlers.push(handler);
    this.listeners.set(event, handlers);
    return () => this.off(event, handler); // Return unsubscribe function
  }

  off(event: string, handler: MessageHandler) {
    const handlers = this.listeners.get(event) ?? [];
    this.listeners.set(event, handlers.filter(h => h !== handler));
  }

  /**
   * Wait for the one `event` message whose `id` matches, or give up.
   *
   * The engine answers some commands per subject rather than per call:
   * `verify_evidence` echoes back the row id it was given precisely so a caller
   * re-hashing a whole register can tell which answer belongs to which artifact.
   * Without a keyed wait, the only way to consume those replies is a flat
   * listener plus caller-side bookkeeping, which is part of why the register
   * verifier shipped with no caller at all.
   *
   * It rejects on timeout rather than resolving with a default. A silent default
   * here would be recorded as a verification result, and an artifact that was
   * never actually checked must not end up in the report as one that was. The
   * caller counts a rejection as `failed`, which the PDF states separately.
   *
   * The listener is removed on every exit path, including the timeout, so a
   * late reply cannot settle an already-abandoned promise or accumulate.
   */
  awaitKeyed<T extends { id?: unknown }>(
    event: string,
    id: number,
    timeoutMs = 15000,
  ): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      let unsubscribe: (() => void) | null = null;
      const timer = setTimeout(() => {
        unsubscribe?.();
        reject(new Error(`No ${event} for id ${id} within ${timeoutMs}ms`));
      }, timeoutMs);

      unsubscribe = this.on(event, (msg) => {
        const payload = msg.data as T | undefined;
        // Compared as numbers on purpose: the id crosses a JSON boundary, and a
        // sidecar that echoed it back as a string would otherwise never match,
        // which would read as a timeout -- an artifact reported unchecked when
        // the engine did in fact check it.
        if (!payload || Number(payload.id) !== id) return;
        clearTimeout(timer);
        unsubscribe?.();
        resolve(payload);
      });
    });
  }

  private dispatch(msg: EngineMessage) {
    /*
      Each handler is isolated, and a throw is reported rather than discarded.

      There was no isolation at all: two bare `forEach` calls. A single handler
      throwing synchronously — a `msg.data as {...}` field arriving undefined and a
      `.map` or `.toUpperCase` run on it — aborted the `forEach`, so every later
      handler for that event and all the wildcard listeners were skipped for that
      message. With 61 subscriptions registered in one place, the ones that lost
      their event depended on registration order.

      Worse, the only call site that matters sits inside
      `try { JSON.parse(line); this.dispatch(msg) } catch {}`, whose comment reads
      "ignore non-JSON lines". So the throw was swallowed with no console line,
      indistinguishable from a stray print on the engine's stdout, and a database
      write or a store update simply did not happen. (One of the other dispatch
      sites is inside the reconnect timer's `try`, where a handler throw also
      produced a spurious "Reconnect failed" and another reconnect attempt.)

      Reported per handler and per listener list, so one bad handler costs its own
      update and nothing else.
    */
    this.deliver(this.listeners.get(msg.event), msg, msg.event);
    this.deliver(this.listeners.get('*'), msg, `${msg.event} (wildcard)`);
  }

  /** Call each handler in its own try, so one failure cannot silence the rest. */
  private deliver(handlers: MessageHandler[] | undefined, msg: EngineMessage, label: string) {
    if (!handlers?.length) return;
    // A copy: a handler may call `off()` (several unsubscribe on their own
    // terminal event), and mutating the array being iterated skips a neighbour.
    for (const h of [...handlers]) {
      try {
        h(msg);
      } catch (err) {
        console.error(`[Engine IPC] handler for '${label}' threw:`, err);
      }
    }
  }

  /**
   * Shut the sidecar down.
   *
   * Call this when the application is closing, not from a component cleanup.
   * The engine is an app-lifetime singleton: tearing it down whenever a
   * component unmounts fights React's development double-mount and, when it
   * loses, leaves the app with no engine at all.
   */
  async disconnect() {
    this._shuttingDown = true;
    // An explicit stop ends this lifecycle; the next connect gets a full set of
    // retries rather than inheriting the count from a crash loop before it.
    this._reconnectAttempts = 0;

    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }

    // Wait for an in-flight start so the engine it produced is stopped rather
    // than left running.
    if (this._connecting) {
      await this._connecting.catch(() => {});
    }

    // A connect() issued while we were waiting cancels this shutdown — it means
    // something still wants the engine, and killing it now would strand them.
    if (!this._shuttingDown) return;

    // Cleared against *this* run, not whatever is current by the time the stop
    // resolves: a connect() racing the stop installs a fresh session mid-await,
    // and blanking it unconditionally would throw that healthy connection away.
    const doomed = this.session;
    if (doomed) {
      await invoke('engine_stop').catch(err => console.error('[Engine IPC] Stop failed:', err));
      if (this.session === doomed) {
        this.session = null;
        this._connected = false;
      }
    } else if (this._shuttingDown) {
      this._connected = false;
    }
  }
}

export const engineIPC = new EngineIPC();
