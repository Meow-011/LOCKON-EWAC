/**
 * The wardriving survey: access points (WPS rides on each one, read from its
 * beacon elements), GPS fixes, and the events that end a survey -- an error, a
 * stop, a simulation.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`, which
 * documents the contract every handler here keeps.
 */
import { engineIPC } from '../ipc';
import { logGps, logAccessPoint, markMissionSimulated, recordMissionEvent, unixToDbTime, type FixQuality } from '../wardrivingDB';
import { forgetWifiFaults, noteEvent, wifiCover, wifiFaultOver, wifiFaultStarted, wokeSince } from './wifiFaults';
import { engineAnswered, gpsPortMoved, scanStarted } from '../surveyControl';
import { asleepSentence, formatSleep } from '../coverageDB';
import { metresBetween, gpsStepFloorM } from '../localization';
import { settleStep, unsettled, jumpStep, noJump, type SettleState, type JumpState } from '../gpsSettling';
import { isHighRiskAp } from '../apRisk';
import { useEngineStore } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import type { EngineMessage, SimulationScenario } from '../../types/engine';
import type { AccessPoint } from '../../types/models';
import { coordinatePair } from '../numbers';
import { upsertFindings } from '../findingsDB';
import { assessAccessPoint } from '../riskEngine';
import type { RouterContext } from './context';

/**
 * Assess an AP through the single risk rule set and store the resulting findings.
 *
 * Severity used to be recomputed at render time by whichever view happened to be
 * drawing, which is how one PDF ended up counting a network as vulnerable in its
 * headline while printing it as LOW in the table below. Findings are now written
 * once, with the reason and the rule version attached, and every view reads them.
 */
/**
 * How often a stationary receiver's position is re-recorded. Well inside the
 * 30 s that coverage treats as a dropout, so standing still never reads as one.
 */
export const GPS_HEARTBEAT_MS = 10_000;

/**
 * The fix a reading is stored with.
 *
 * The engine places a reading heard at a known time (`heard_at`, from the WLAN
 * API) from its own fix history, and says which fix that was: `fix_at`,
 * `fix_hdop`, `fix_satellites`, `fix_speed_kmh`. Those are the ones stored
 * then. Otherwise -- netsh, the simulator, an older engine -- the latest fix
 * the app had is all there is, as before, and `fix_at` stays empty so nothing
 * claims to know which fix it was.
 */
export function readingFix(ap: AccessPoint, latest: { hdop: number | null; satellites: number | null; speed: number | null }): FixQuality {
  const a = ap as any;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const fixAt = num(a.fix_at);
  return fixAt !== null
    ? { hdop: num(a.fix_hdop), satellites: num(a.fix_satellites), speedKmh: num(a.fix_speed_kmh), heardAt: num(a.heard_at), fixAt }
    : { hdop: latest.hdop, satellites: latest.satellites, speedKmh: latest.speed, heardAt: num(a.heard_at), fixAt: null };
}

/** What the operator is told on wake when the computer slept during a survey. */
export function sleptToast(seconds: number): string {
  return `This computer slept for ${formatSleep(seconds)} during the survey; nothing was recorded. `
    + 'Closing the lid puts it to sleep.';
}

/**
 * The engine's message when the computer has no Wi-Fi interface at all
 * (`_wifi_cycles` in engine/ipc/survey.py). Sent on `error` every five seconds
 * while it lasts, with no flag of its own, so it is recognised by its text.
 */
export const NO_ADAPTER_MESSAGE = /^No Wi-Fi interface found/;

/**
 * An engine `error`, checked for the one that means the survey is recording
 * nothing: no Wi-Fi interface. Called by the router's own `error` handler, so
 * the event keeps a single listener.
 */
export function noteEngineError(message: string): void {
  if (NO_ADAPTER_MESSAGE.test(message)) wifiFaultStarted('adapter', 'NO_ADAPTER', message);
}

function persistFindingsForAp(ap: AccessPoint, missionId: string) {
  try {
    const findings = assessAccessPoint(ap as any);
    if (findings.length === 0) return;
    upsertFindings(findings, { mission_id: missionId })
      .catch(err => console.error('[DB] upsertFindings error:', err));
  } catch (err) {
    console.error('[Risk] assessment failed:', err);
  }
}


export function registerSurveyEvents(ctx: RouterContext): () => void {
  const { setGpsFix, addAccessPoint, showEngineToast, playSonarPing } = ctx;

  /** When a fix was last written to `gps_logs`, and for which mission. */
  let lastGpsLog: { missionId: string; at: number } | null = null;
  /** Whether the receiver has settled for this mission; see src/lib/gpsSettling.ts. */
  let settle: { missionId: string; state: SettleState } | null = null;
  /** The last fix used, for the jump gate; see src/lib/gpsSettling.ts. */
  let jump: JumpState = noJump();

  const unsubAP = engineIPC.on('ap_found', (msg: EngineMessage) => {
    const ap = msg.data as unknown as AccessPoint;
    const mState = useMissionStore.getState();
    const isNew = !mState.accessPoints.has(ap.bssid);

    addAccessPoint(ap);
    // The merged record: the store keeps the better-informed rogue verdict and
    // the fields an earlier sighting established. Assessing the raw event let a
    // weaker later sighting downgrade a CONFIRMED rogue finding in the table.
    const current = useMissionStore.getState().accessPoints.get(ap.bssid) ?? ap;

    if (isNew) {
      playSonarPing(isHighRiskAp(current, !!(current as any).simulated));
    }

    if (mState.activeMission) {
      const engine = useEngineStore.getState();
      // Fix quality travels with the sighting so coverage reporting can later
      // distinguish an empty area from one surveyed on a poor fix.
      // The engine's own stamp, not the store's last fix: the engine sets it
      // to null when there is no valid fix, and the store never clears.
      logAccessPoint(mState.activeMission.id, ap, ap.latitude ?? null, ap.longitude ?? null, readingFix(ap, engine))
        .catch(err => console.error('[DB] logAP error:', err));

      persistFindingsForAp(current, mState.activeMission.id);
    }
  });

  const unsubAPBatch = engineIPC.on('aps_batch', (msg: EngineMessage) => {
    // Payload is now { aps, total } rather than a bare array: emit() coerces a
    // falsy payload to {}, so an empty batch arrived as {} and broke consumers.
    const aps = (msg.data as { aps?: AccessPoint[] })?.aps;
    if (!Array.isArray(aps)) return;

    const mState = useMissionStore.getState();
    const known = new Set(mState.accessPoints.keys());
    // Merge first, then assess the merged records (see `ap_found`).
    mState.addAccessPoints(aps);
    const merged = useMissionStore.getState().accessPoints;

    let newApFound = false;
    let newHighRisk = false;

    for (const ap of aps) {
      const current = merged.get(ap.bssid) ?? ap;
      if (!known.has(ap.bssid)) {
        newApFound = true;
        if (isHighRiskAp(current, !!(current as any).simulated)) newHighRisk = true;
      }

      if (mState.activeMission) {
        const engine = useEngineStore.getState();
        logAccessPoint(mState.activeMission.id, ap, ap.latitude ?? null, ap.longitude ?? null, readingFix(ap, engine))
          .catch(err => console.error('[DB] logAP batch error:', err));

        persistFindingsForAp(current, mState.activeMission.id);
      }
    }

    if (newApFound) {
      playSonarPing(newHighRisk);
    }
  });

  const unsubGPS = engineIPC.on('gps_update', (msg: EngineMessage) => {
    const data = msg.data as any;
    /*
      An impossible jump from the last fix used is not used at all: the marker
      stays where it was and nothing is recorded (`jumpStep`,
      src/lib/gpsSettling.ts). Judged first, so the store's accepted position
      and the route never disagree about where the vehicle is.
    */
    const pair = coordinatePair(data.latitude, data.longitude);
    if (pair) {
      const step = jumpStep(jump, { lon: pair.lon, lat: pair.lat, t: Date.now() });
      jump = step.state;
      if (!step.use) return;
    }
    /*
      Speed is `speed_kmh`, which the engine converts where it knows the unit.
      `speed` is what the fix carried: knots from a real receiver, km/h from the
      simulator. It was stored as it came, unlabelled, and read as km/h it was
      1.85 times too fast (migration 024). An engine that sends no `speed_kmh`
      leaves speed unknown rather than guessed.
    */
    const speedKmh = typeof data.speed_kmh === 'number' && Number.isFinite(data.speed_kmh) ? data.speed_kmh : null;
    // satellites/hdop are carried through so the KPI tile can show the real
    // fix quality instead of the hardcoded 8 it used to display.
    setGpsFix({
      latitude: data.latitude,
      longitude: data.longitude,
      heading: data.heading,
      speed: speedKmh,
      satellites: data.satellites,
      hdop: data.hdop,
    });

    const mState = useMissionStore.getState();
    /*
      `coordinatePair`, not `data.latitude && data.longitude`.

      This is the gate on *recording*, not on drawing: a fix that fails it is
      never appended to the track and `logGps` never runs, so it is absent from
      the database and from every document made afterwards. A truthiness test
      therefore meant that on the equator or the prime meridian the survey
      silently recorded nothing at all, and the one rule this project has for
      what counts as a position was written down two files away.
    */
    const fix = pair;
    if (mState.activeMission && fix) {
      const missionId = mState.activeMission.id;
      const now = Date.now();
      const hdop = typeof data.hdop === 'number' && Number.isFinite(data.hdop) ? data.hdop : null;
      const satellites = typeof data.satellites === 'number' && Number.isFinite(data.satellites) ? data.satellites : null;
      /*
        Nothing is recorded until the receiver has settled.

        The first fix of a survey used to become its first route point and its
        S marker however the receiver was converging. Now the route waits for
        SETTLE_FIXES fixes that agree (src/lib/gpsSettling.ts), at most
        SETTLE_MAX_WAIT_MS, and again after a pause or a gap. The vehicle marker
        and the GPS tile still follow every fix; only the record waits, and the
        top bar says GPS SETTLING meanwhile.
      */
      const lastPause = mState.pathPauses[mState.pathPauses.length - 1];
      const restart = !settle || settle.missionId !== missionId
        || (typeof lastPause === 'number' && settle.state.lastAt !== null && lastPause >= settle.state.lastAt);
      const state = settleStep(restart ? unsettled() : settle!.state, { lon: fix.lon, lat: fix.lat, hdop, t: now });
      settle = { missionId, state };
      if (mState.gpsSettling === state.settled) mState.setGpsSettling(!state.settled);
      if (!state.settled) return;
      /*
        A fix is not a step.

        Every fix used to be appended, so a receiver standing still wrote its own
        scatter into the route as though it were travel. One archived survey holds
        280 fixes spanning 9.9 m end to end: the vehicle marker crawled around the
        map while nobody moved, the track filled with noise, and --- worse --- the
        localizer reads that track as the baseline it trilaterates from, so the
        scatter was being offered to it as geometry.

        GPS_STEP_M is the floor for calling something movement. Consumer receivers
        scatter a few metres while stationary; below that this is noise, and the
        last accepted position stands.
      */
      /*
        The same floor as the marker, derived from this fix's own HDOP.

        It matters more here than on screen. A marker that crawls is a nuisance
        for as long as the operator is looking at it; a track that records scatter
        as route is handed to the localizer as the baseline it multilaterates
        from, and then to the report as the distance surveyed.
      */
      const prev = mState.pathCoords[mState.pathCoords.length - 1];
      const floorM = gpsStepFloorM(data.hdop);
      const moved = !prev || metresBetween(prev[0], prev[1], fix.lon, fix.lat) >= floorM;
      if (moved) {
        mState.appendPathCoord([fix.lon, fix.lat], now);
        logGps(missionId, fix.lat, fix.lon, data.heading, speedKmh, { hdop, satellites })
          .catch(err => console.error('[DB] logGps error:', err));
        lastGpsLog = { missionId, at: now };
      } else if (prev && (lastGpsLog?.missionId !== missionId
                          || now - lastGpsLog.at >= GPS_HEARTBEAT_MS)) {
        /*
          A heartbeat while standing still: the last accepted position again,
          with this fix's time.

          Rows were written only on movement, and coverage calls any gap over
          30 s between rows a GPS dropout -- so a minute at a traffic light, or
          a slow walk on a fix with HDOP 4, went into the report as lost signal
          and "areas covered during a dropout are not represented". The
          position repeated is the one already on the track, so no scatter is
          added and no distance is counted; only the time says the receiver
          was still answering. The in-memory track gets it too, or the maps
          and the archive would call the stop a dropout the database does not.
        */
        logGps(missionId, prev[1], prev[0], data.heading, speedKmh, { hdop, satellites })
          .catch(err => console.error('[DB] logGps heartbeat error:', err));
        mState.notePathHeartbeat(now);
        lastGpsLog = { missionId, at: now };
      }
    }
  });

  /*
    A fault of the adapter is a reason a stretch of the survey holds no
    readings, and the report can only say so if it was written down. The engine
    reports one and its recovery once per transition, so each is one row.

    Three things on this event are not that. Another adapter scanning in place
    of the one chosen in Settings (`adapter_fallback`) works: it was written
    down as a fault with no recovery, and the report blamed it for the next
    stretch without data. A refused second START and the message sent with an
    aborted scan are not `recoverable`; the abort is written below.
  */
  const unsubScanError = engineIPC.on('scan_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string; recovered?: boolean; recoverable?: boolean; adapter_fallback?: boolean };
    const text = `SCAN: ${data.message}`;
    if (data.adapter_fallback) {
      showEngineToast(text, 'warning', 15000);
      return;
    }
    showEngineToast(text, data.recovered ? 'info' : 'error');
    if (data.recovered) wifiFaultOver(['results', 'adapter'], data.message);
    else if (data.recoverable) wifiFaultStarted('results', 'SCAN_ERROR', data.message);
  });

  /** A run of the scan began: this survey's first, or after a PAUSE or an engine restart. */
  const unsubScanStarted = engineIPC.on('scan_started', (msg: EngineMessage) => {
    forgetWifiFaults();
    scanStarted((msg.data as { mission_id?: unknown } | undefined)?.mission_id, showEngineToast);
  });

  /*
    Not every gps_error means the fix is gone.

    The engine sends its recovery notices on this event too: "GPS fix
    recovered." (`recovered: true`, `stale: false`) and the notice that the
    reference position was rebuilt and positions are recorded again
    (`rebaselined: true`). Every one of them used to unlock the GPS, so the
    indicator went to NO FIX under a warning at the moment the fix came back,
    until the next poll corrected it. Those are said as news and leave the lock
    alone. A run of fixes rejected as impossible jumps (`implied_speed_kmh`) is
    a warning about the positions, not a lost receiver, and leaves it alone too.
    A stale receiver and every plain error -- a port that would not open, a
    loop that died -- are a lost fix.

    A receiver found or reconnected (`reconnected`) names the port it answered
    on, and that port becomes the one in Settings, so the next survey opens it
    straight away. It was ignored: Settings kept the COM number the receiver
    had left, and every later Start failed on it the same way.

    A port that is open and sends no GPS data (`silent`), and ports that all
    send it (`ports`, none of them used), are plain warnings with something
    to wait for or to do, in more words than five seconds allow: shown for 15.
  */
  const unsubGpsError = engineIPC.on('gps_error', (msg: EngineMessage) => {
    const data = (msg.data ?? {}) as {
      message?: string; stale?: boolean; recovered?: boolean; rebaselined?: boolean; implied_speed_kmh?: number;
      reconnected?: boolean; port?: unknown; silent?: boolean; ports?: unknown;
    };
    let text = `GPS: ${data.message ?? 'receiver error'}`;
    if (data.recovered === true || data.rebaselined === true) {
      const port = typeof data.port === 'string' ? data.port.trim() : '';
      const engine = useEngineStore.getState();
      if (data.reconnected === true && port) gpsPortMoved(port);
      if (data.reconnected === true && port && engine.config.comPort !== port) {
        engine.setConfig({ comPort: port });
        text += ` Settings now uses ${port}.`;
      }
      showEngineToast(text, 'info');
      return;
    }
    showEngineToast(text, 'warning', data.silent === true || Array.isArray(data.ports) ? 15000 : undefined);
    if (data.stale === true || (data.stale === undefined && data.implied_speed_kmh === undefined)) {
      useEngineStore.getState().setGpsLocked(false);
    }
  });

  /*
    The computer slept while the survey ran (engine/ipc/survey.py notices: a
    thread that waits a second at a time found minutes had passed). Written
    down as SUSPENDED at the last moment the engine ran and WOKE when it ran
    again, so the report says why the stretch is empty and the route is not
    joined across it; and the operator is told now, with the likely reason.
  */
  const unsubSlept = engineIPC.on('computer_slept', (msg: EngineMessage) => {
    const data = (msg.data ?? {}) as { from?: number; to?: number; seconds?: number };
    const from = typeof data.from === 'number' && Number.isFinite(data.from) ? data.from : null;
    const to = typeof data.to === 'number' && Number.isFinite(data.to) ? data.to : null;
    if (from === null || to === null || to <= from) return;
    showEngineToast(sleptToast(to - from), 'warning', 12000);
    wokeSince(Date.now() - to * 1000);
    const mState = useMissionStore.getState();
    const mission = mState.activeMission;
    if (!mission) return;
    const detail = asleepSentence(from * 1000, to * 1000);
    recordMissionEvent(mission.id, 'SUSPENDED', detail, unixToDbTime(from))
      .then(() => recordMissionEvent(mission.id, 'WOKE', detail, unixToDbTime(to)))
      .catch(err => console.error('[DB] recordMissionEvent error:', err));
    mState.notePathPause(from * 1000);
    mState.notePathPause(to * 1000);
  });

  /** Said once when a field survey starts: what closing the lid will do (engine/power.py). */
  const unsubPowerWarning = engineIPC.on('power_warning', (msg: EngineMessage) => {
    const text = (msg.data as { message?: string } | undefined)?.message;
    if (text) showEngineToast(text, 'warning', 15000);
  });

  /*
    A second Wi-Fi adapter joined the survey, or was pulled out
    (engine/ipc/survey.py, `_extra_adapter_loop`). Told, not recorded: neither
    leaves a gap in the survey while the first adapter scans. `cover` says
    whether an extra adapter is scanning, for when the first is not.
  */
  const unsubExtraAdapter = engineIPC.on('extra_adapter', (msg: EngineMessage) => {
    const data = (msg.data ?? {}) as { message?: string; state?: string; scanning?: unknown; seconds?: unknown };
    if (data.state === 'cover') {
      const scanning = data.scanning === 'yes' || data.scanning === 'unsure' ? data.scanning : 'no';
      if (wifiCover(scanning, typeof data.seconds === 'number' && Number.isFinite(data.seconds) ? data.seconds : 0)) {
        showEngineToast('WI-FI: Nothing is being recorded from any Wi-Fi adapter now. '
          + 'Check airplane mode and that the adapters are connected.', 'warning', 12000);
      }
      return;
    }
    const text = data.message;
    if (text) showEngineToast(`SCAN: ${text}`, 'info', 10000);
  });

  /*
    PAUSE and then RESUME sends a stop and a start, and the engine answers the
    first some time after the second was pressed. Taken as the last word, it
    showed PAUSED over a survey that was running, and one whose engine then died
    was neither resumed nor written down. `engineAnswered` says when a start
    sent since makes the stop old news: the run it ended is not this one.
  */
  const unsubScanStopped = engineIPC.on('scan_stopped', (msg: EngineMessage) => {
    const data = msg.data as { total_aps?: number; aborted?: boolean };
    if (engineAnswered(data.aborted ? 'aborted' : 'stop') === 'start') return;
    useEngineStore.getState().setScanning(false);
    forgetWifiFaults();
    // The scenario belongs to the survey that just ended; keeping it would
    // show a rehearsal's details next to the next live drive.
    useEngineStore.setState({ simulation: null });
    if (data.aborted) {
      showEngineToast('Scan stopped unexpectedly — check the engine log.', 'warning');
      noteEvent('SCAN_ABORTED', 'The scan stopped without being asked to.');
    }
  });

  /**
   * A simulated survey announces its scenario up front, so the operator is
   * told what they are rehearsing rather than inferring it from the map.
   */
  const unsubSimulation = engineIPC.on('simulation_started', (msg: EngineMessage) => {
    const scenario = msg.data as unknown as SimulationScenario;
    useEngineStore.setState({ simulation: scenario });
    /*
      The engine is driving the simulator under a mission recorded as a field
      survey. Resume now runs a mission in its recorded mode and the switch is
      locked while one runs, so this should not happen; if it does, the record
      is corrected rather than a rehearsal being archived as field evidence.
    */
    const running = useMissionStore.getState().activeMission;
    if (running && Number(running.is_simulated) !== 1) {
      useMissionStore.getState().markActiveSimulated();
      markMissionSimulated(running.id)
        .catch(err => console.error('[DB] markMissionSimulated error:', err));
    }
    showEngineToast(
      `Simulated survey: ${scenario.ap_count} access points along a ${Math.round(scenario.route_length_m)} m route. `
      + 'Nothing recorded from it is field evidence.',
      'warning', 9000
    );
  });

  return () => {
    unsubAP();
    unsubAPBatch();
    unsubGPS();
    unsubScanError();
    unsubScanStarted();
    unsubGpsError();
    unsubSlept();
    unsubPowerWarning();
    unsubExtraAdapter();
    unsubScanStopped();
    unsubSimulation();
  };
}
