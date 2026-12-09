/**
 * The wardriving survey: access points, GPS fixes, the GPR heatmap, the WPS
 * scan, and the events that end a survey -- an error, a stop, a simulation.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`, which
 * documents the contract every handler here keeps.
 */
import { engineIPC } from '../ipc';
import { logGps, logAccessPoint, recordWpsMeasurements, markMissionSimulated } from '../wardrivingDB';
import { metresBetween, gpsStepFloorM } from '../localization';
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
      logAccessPoint(mState.activeMission.id, ap, ap.latitude ?? null, ap.longitude ?? null, {
        hdop: engine.hdop, satellites: engine.satellites, speed: engine.speed,
      }).catch(err => console.error('[DB] logAP error:', err));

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
        logAccessPoint(mState.activeMission.id, ap, ap.latitude ?? null, ap.longitude ?? null, {
          hdop: engine.hdop, satellites: engine.satellites, speed: engine.speed,
        }).catch(err => console.error('[DB] logAP batch error:', err));

        persistFindingsForAp(current, mState.activeMission.id);
      }
    }

    if (newApFound) {
      playSonarPing(newHighRisk);
    }
  });

  const unsubGPS = engineIPC.on('gps_update', (msg: EngineMessage) => {
    const data = msg.data as any;
    // satellites/hdop are carried through so the KPI tile can show the real
    // fix quality instead of the hardcoded 8 it used to display.
    setGpsFix({
      latitude: data.latitude,
      longitude: data.longitude,
      heading: data.heading,
      speed: data.speed,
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
    const fix = coordinatePair(data.latitude, data.longitude);
    if (mState.activeMission && fix) {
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
      const missionId = mState.activeMission.id;
      const now = Date.now();
      if (moved) {
        mState.appendPathCoord([fix.lon, fix.lat]);
        logGps(missionId, fix.lat, fix.lon, data.heading, data.speed)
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
          was still answering.
        */
        logGps(missionId, prev[1], prev[0], data.heading, data.speed)
          .catch(err => console.error('[DB] logGps heartbeat error:', err));
        lastGpsLog = { missionId, at: now };
      }
    }
  });

  let gprBatchCount = 0;
  let gprBatchTimer: ReturnType<typeof setTimeout> | null = null;
  const unsubGprResult = engineIPC.on('gpr_result', (msg: EngineMessage) => {
    const data = msg.data as {
      bssid: string; lat: number; lon: number; confidence: number; peak_rssi: number;
      error_radius_m?: number; nearest_measurement_m?: number; notes?: string[];
    };

    /*
      Reported, not saved over the access point's position.

      This wrote the GPR peak into access_points, and reopening the mission
      then kept it in preference to the likelihood grid ("the most accurate
      estimate the tool can produce"). It is not: GPR smooths the measured
      signal field and returns its peak, which lies on or near the route
      driven, by construction -- "where the signal was strongest", not where
      the transmitter is. Saving it replaced a position that could sit off the
      road, with its radius and mirror candidate, by one that cannot.
    */
    console.info(`[GPR] ${data.bssid}: signal peak ${data.peak_rssi} dBm at ${data.lat.toFixed(5)}, ${data.lon.toFixed(5)}`
      + (typeof data.error_radius_m === 'number' ? ` (+/-${Math.round(data.error_radius_m)} m)` : ''));
    // The archive button sends up to twenty at once: one line for the batch,
    // not a toast per access point.
    gprBatchCount += 1;
    if (gprBatchTimer) clearTimeout(gprBatchTimer);
    gprBatchTimer = setTimeout(() => {
      showEngineToast(
        `GPR: signal peak found for ${gprBatchCount} access point(s). These are where the signal was strongest along the route, `
        + 'not transmitter positions, so the position estimates are unchanged.',
        'info');
      gprBatchCount = 0;
      gprBatchTimer = null;
    }, 1500);
  });

  const unsubGprError = engineIPC.on('gpr_error', (msg: EngineMessage) => {
    const data = msg.data as { bssid?: string; message: string };
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: `GPR ERROR: ${data.message}`, type: 'error' }
    }));
  });

  /**
   * WPS scan results, persisted as measurements.
   *
   * Until now this listener existed but could never fire, because nothing sent
   * `scan_wps`. Meanwhile `access_points.wps_enabled` defaulted to 0 and the
   * report read that default as an observation — printing "no access point
   * advertised WPS in its beacon" about a beacon parse that never ran.
   *
   * Only access points whose beacon was actually parsed are written, and each
   * gets `wps_scanned_at` so a measured "no WPS" can be told apart from an
   * access point the scan never covered (migration 013).
   */
  const unsubWpsScanComplete = engineIPC.on('wps_scan_complete', (msg: EngineMessage) => {
    const data = msg.data as {
      total_aps: number; wps_enabled: number; wps_locked: number;
      results: Array<{ bssid: string; wps_enabled: boolean; wps_locked: boolean; wps_version?: string }>;
      inconclusive?: boolean; frames_seen?: number; beacons_seen?: number;
      reason?: string; caveat?: string;
    };

    if (data.inconclusive) {
      // The radio handed us nothing. This says nothing about the networks
      // around us, so nothing is written and the toast says why.
      showEngineToast(
        `WPS scan inconclusive: ${data.reason ?? 'no beacon was captured'} Nothing was recorded — this is not evidence that WPS is disabled.`,
        'error', 10000
      );
      return;
    }

    showEngineToast(
      `WPS scan: ${data.wps_enabled} advertising WPS (${data.wps_locked} rate-limited) out of ${data.total_aps} access point(s) measured.`,
      data.wps_enabled > 0 ? 'warning' : 'info', 7000
    );

    const measuredAt = new Date().toISOString();
    // The live store feeds the archive, the table feeds a replayed mission.
    // Both have to carry the measurement or the report loses it on one path.
    useMissionStore.getState().applyWpsMeasurements(
      (data.results || []).map(r => ({
        bssid: r.bssid,
        wps_enabled: !!r.wps_enabled,
        wps_locked: !!r.wps_locked,
        wps_version: r.wps_version ?? null,
      })),
      measuredAt
    );
    recordWpsMeasurements(
      (data.results || []).map(r => ({
        bssid: r.bssid,
        wps_enabled: !!r.wps_enabled,
        wps_locked: !!r.wps_locked,
        wps_version: r.wps_version ?? null,
      })),
      measuredAt
    ).catch(err => console.error('[DB] recordWpsMeasurements error:', err));

    window.dispatchEvent(new CustomEvent('lockon:wps_results', { detail: data.results }));
  });

  const unsubWpsError = engineIPC.on('wps_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: `WPS ERROR: ${data.message}`, type: 'error' }
    }));
  });

  const unsubScanError = engineIPC.on('scan_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    showEngineToast(`SCAN: ${data.message}`, 'error');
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
  */
  const unsubGpsError = engineIPC.on('gps_error', (msg: EngineMessage) => {
    const data = (msg.data ?? {}) as {
      message?: string; stale?: boolean; recovered?: boolean; rebaselined?: boolean; implied_speed_kmh?: number;
    };
    const text = `GPS: ${data.message ?? 'receiver error'}`;
    if (data.recovered === true || data.rebaselined === true) {
      showEngineToast(text, 'info');
      return;
    }
    showEngineToast(text, 'warning');
    if (data.stale === true || (data.stale === undefined && data.implied_speed_kmh === undefined)) {
      useEngineStore.getState().setGpsLocked(false);
    }
  });

  const unsubScanStopped = engineIPC.on('scan_stopped', (msg: EngineMessage) => {
    const data = msg.data as { total_aps?: number; aborted?: boolean };
    useEngineStore.getState().setScanning(false);
    // The scenario belongs to the survey that just ended; keeping it would
    // show a rehearsal's details next to the next live drive.
    useEngineStore.setState({ simulation: null });
    if (data.aborted) {
      showEngineToast('Scan stopped unexpectedly — check the engine log.', 'warning');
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
    unsubGprResult();
    unsubGprError();
    unsubWpsScanComplete();
    unsubWpsError();
    unsubScanError();
    unsubGpsError();
    unsubScanStopped();
    unsubSimulation();
  };
}
