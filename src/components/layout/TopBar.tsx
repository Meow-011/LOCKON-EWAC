/** TopBar — Mission info, timer, and quick actions */
import { useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useEngineStore } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import { useUIStore } from '../../stores/uiStore';
import { formatFix } from '../../lib/numbers';
import { StatusBadge } from '../common/StatusBadge';
import { engineIPC } from '../../lib/ipc';
import { createMission, completeMission, recordMissionEvent } from '../../lib/wardrivingDB';
import type { Mission } from '../../types/models';
import type { Report } from '../../stores/reportStore';
import { archiveCurrentSurvey } from '../../lib/archiveSurvey';
import { debriefOf, type MissionDebrief } from '../../lib/missionDebrief';
import { EndMissionModal } from './EndMissionModal';
import { ArchiveNextSteps } from '../common/ArchiveNextSteps';

function formatTime(seconds: number): string {
  const h = Math.floor(seconds / 3600).toString().padStart(2, '0');
  const m = Math.floor((seconds % 3600) / 60).toString().padStart(2, '0');
  const s = (seconds % 60).toString().padStart(2, '0');
  return `${h}:${m}:${s}`;
}

export function TopBar() {
  const connected = useEngineStore(s => s.connected);
  const scanning = useEngineStore(s => s.scanning);
  const gpsLocked = useEngineStore(s => s.gpsLocked);
  const latitude = useEngineStore(s => s.latitude);
  const longitude = useEngineStore(s => s.longitude);

  const activeMission = useMissionStore(s => s.activeMission);
  // A fix, but the route is not recorded until it settles (src/lib/gpsSettling.ts).
  const gpsSettling = useMissionStore(s => s.gpsSettling) && !!activeMission && gpsLocked;
  // Whether what is on screen is a rehearsal. The report has always marked it
  // on every page; the live screen did not, so a simulated survey looked
  // exactly like a real one while it ran.
  const simulationOn = useEngineStore(s => s.config.emulateHardware);
  const missionSimulated = !!activeMission?.is_simulated;
  const securityDetail = useEngineStore(s => s.securityDetail);
  const scanStall = useEngineStore(s => s.scanStall);
  const elapsedSeconds = useMissionStore(s => s.elapsedSeconds);
  const totalAPs = useMissionStore(s => s.totalAPs);
  const incrementElapsed = useMissionStore(s => s.incrementElapsed);


  /*
    Timer tick, by the clock rather than by counting ticks.

    It added one second per tick, and a timer does not tick while the computer
    sleeps (and a minimised window's timers may be slowed by the WebView), so a
    survey with a 22-minute lid-closed sleep in it read 22 minutes short of
    the duration its report states. Now each tick adds the whole seconds that
    have actually passed: the timer is the mission's length, as in the report,
    and the sleep itself is said on wake and in the coverage.
  */
  useEffect(() => {
    let interval: number;
    if (activeMission || scanning) {
      let last = Date.now();
      let carry = 0;
      interval = window.setInterval(() => {
        const now = Date.now();
        carry += Math.max(0, now - last);
        last = now;
        const whole = Math.floor(carry / 1000);
        if (whole > 0) {
          carry -= whole * 1000;
          incrementElapsed(whole);
        }
      }, 1000);
    }
    return () => window.clearInterval(interval);
  }, [activeMission, scanning, incrementElapsed]);

  // System Vitals Polling
  const [vitals, setVitals] = useState<{cpu_usage: number, ram_usage: number, ram_total: number} | null>(null);

  // Archive button feedback, held in React state rather than written into the
  // DOM, and cleared on unmount.
  const [archiveState, setArchiveState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');
  // The end-of-mission panel: open while this holds what it summarises.
  const [endDebrief, setEndDebrief] = useState<MissionDebrief | null>(null);
  // What was just saved, and the panel that says what to do with it.
  const [nextSteps, setNextSteps] = useState<{ report: Report; already: boolean } | null>(null);
  const archiveTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (archiveTimer.current) clearTimeout(archiveTimer.current);
  }, []);

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const data = await invoke('get_system_vitals');
        setVitals(data as any);
      } catch (err) {
        // Silently ignore if not ready
      }
    }, 2000);
    return () => clearInterval(interval);
  }, []);

  return (
    <header className="flex items-center justify-between h-12 px-4 bg-space-900/80 backdrop-blur-sm border-b border-space-500/20">
      {/* Left — Mission Info */}
      <div className="flex items-center gap-4">
        {(missionSimulated || simulationOn) && (
          <span
            data-testid="simulation-badge"
            title={missionSimulated
              ? 'This mission is driven by the simulator. Nothing on screen was measured, and the report marks every page as simulated.'
              : 'Simulation Override is on in Settings: the next scan will be simulated, not measured.'}
            className="px-2 py-0.5 rounded border border-risk-high/50 bg-risk-high/15 text-risk-high text-[10px] font-tactical tracking-widest"
          >
            {missionSimulated ? 'SIMULATED SURVEY' : 'SIMULATION ON'}
          </span>
        )}
        {/*
          Neither the WLAN API nor netsh could describe the access points'
          security. The scan still works, so nothing else would look wrong: only
          WPA3 is reported as WPA2 and Personal/Enterprise is missing, in the
          table and in the report.
        */}
        {securityDetail === 'none' && !missionSimulated && (
          <span
            data-testid="security-detail-badge"
            title="Windows did not describe the access points' security on this scan. WPA3 may be reported as WPA2, and Personal/Enterprise and the cipher are unknown. The report counts the access points affected. Positions are also less precise: without the time each reading was heard, a reading the adapter has not re-heard is counted again at the car's new position."
            className="px-2 py-0.5 rounded border border-risk-medium/50 bg-risk-medium/15 text-risk-medium text-[10px] font-tactical tracking-widest"
          >
            SECURITY DETAIL UNAVAILABLE
          </span>
        )}
        {/*
          netsh described the security, so the badge above is absent, but it
          does not say when each reading was heard. Without that, a reading the
          adapter has not re-heard is published again at the car's new
          position, and positions drift along the direction of travel. The WLAN
          API is what normally answers; this shows when it did not.
        */}
        {securityDetail === 'netsh' && !missionSimulated && (
          <span
            data-testid="reading-age-badge"
            title="The WLAN API did not answer, so the time each reading was heard is unknown. A reading the adapter has not re-heard is counted again at the car's new position, which pulls positions along the direction of travel. Security details are unaffected."
            className="px-2 py-0.5 rounded border border-risk-medium/50 bg-risk-medium/15 text-risk-medium text-[10px] font-tactical tracking-widest"
          >
            POSITIONS LESS PRECISE
          </span>
        )}
        {/*
          The adapter is there but has stopped scanning: airplane mode, a radio
          that did not come back after resume, a driver refusing every request.
          Nothing is heard, so the stretch driven meanwhile is not evidence of
          an empty street. Cleared when the engine hears it scanning again.
        */}
        {scanStall && (
          <span
            data-testid="scan-stall-badge"
            title={scanStall.message}
            className="px-2 py-0.5 rounded border border-risk-high/50 bg-risk-high/15 text-risk-high text-[10px] font-tactical tracking-widest"
          >
            WI-FI NOT SCANNING
          </span>
        )}
        {activeMission ? (
          <div className="flex items-center gap-3">
            <StatusBadge level={scanning ? "ACTIVE" : "PAUSED"} label={activeMission?.name || "ACTIVE SCAN"} pulse={scanning} />
            <span className="text-sm text-neon-400 font-tech tracking-wider font-medium tabular-nums">
              {formatTime(elapsedSeconds)}
            </span>
            {/* No WPS button: WPS is read from each access point's beacon elements on
                every scan (`wps_measured`), which needs no monitor mode. */}
            {scanning ? (
              <button
                onClick={() => {
                  engineIPC.send('stop_scan').catch(console.error);
                  // Optimistically update to avoid jitter
                  useEngineStore.getState().setScanning(false);
                  // Written down, so the report can say this stretch was paused
                  // rather than show it as surveyed (migration 024).
                  recordMissionEvent(activeMission.id, 'PAUSED', 'Paused by the operator.').catch(console.error);
                  // And the route is not joined across it (src/lib/track.ts).
                  useMissionStore.getState().notePathPause();
                }}
                className="text-xs px-2.5 py-1 rounded bg-risk-high/20 text-risk-high hover:bg-risk-high/40 transition-colors uppercase font-tactical"
              >
                Pause
              </button>
            ) : (
              <div className="flex gap-2">
                <button 
                  onClick={() => {
                    const { config } = useEngineStore.getState();
                    // The mission's own mode and id. This sent the override's
                    // current value and no id, so a paused field mission resumed
                    // with the switch on carried on as a simulation.
                    engineIPC.send('start_scan', {
                      mission_id: activeMission.id,
                      simulate: Number(activeMission.is_simulated) === 1,
                      com_port: config.comPort,
                      baud_rate: config.baudRate,
                      interface_name: config.interfaceName,
                      scan_interval: config.scanInterval
                    }).catch(console.error);
                    useEngineStore.getState().setScanning(true);
                    recordMissionEvent(activeMission.id, 'RESUMED', 'Resumed by the operator.').catch(console.error);
                    useMissionStore.getState().notePathPause();
                  }}
                  className="text-xs px-3 py-1 rounded bg-neon-600/20 text-neon-400 hover:bg-neon-600/40 border border-neon-500/30 transition-colors uppercase font-tactical"
                >
                  Resume
                </button>
                <button 
                  // Asks first: see EndMissionModal.
                  onClick={() => setEndDebrief(debriefOf(useMissionStore.getState()))}
                  className="text-xs px-2.5 py-1 rounded bg-risk-critical/20 text-risk-critical hover:bg-risk-critical/40 transition-colors uppercase font-tactical"
                >
                  End Mission
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-2">
            {totalAPs > 0 && (
              <button 
                onClick={async () => {
                  // The label used to be set to "SAVED" by writing innerHTML on a
                  // React-managed node, before the insert had even been attempted.
                  // It is React state now, and it only says SAVED once the write
                  // resolved. The write itself is shared with END & SAVE.
                  if (archiveState === 'saving') return;
                  setArchiveState('saving');
                  try {
                    const outcome = await archiveCurrentSurvey();
                    setArchiveState('saved');
                    if (outcome.status === 'already') {
                      window.dispatchEvent(new CustomEvent('lockon:toast', {
                        detail: { message: `Already archived as "${outcome.report.targetName}"; nothing has changed since.`, type: 'info' }
                      }));
                    } else {
                      window.dispatchEvent(new CustomEvent('lockon:toast', {
                        detail: { message: `Archived ${outcome.report.rawData.accessPoints.length} AP(s) to Intel Reports`, type: 'success' }
                      }));
                      setNextSteps({ report: outcome.report, already: false });
                    }
                  } catch (err) {
                    console.error('[DB] archive error:', err);
                    setArchiveState('error');
                    window.dispatchEvent(new CustomEvent('lockon:toast', {
                      detail: { message: `Archive failed: ${err}`, type: 'error' }
                    }));
                  }

                  if (archiveTimer.current) clearTimeout(archiveTimer.current);
                  archiveTimer.current = setTimeout(() => {
                    archiveTimer.current = null;
                    setArchiveState('idle');
                  }, 2500);
                }}
                disabled={archiveState === 'saving'}
                className="text-xs px-3 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 transition-colors uppercase font-tactical shadow-sm disabled:opacity-60"
              >
                {archiveState === 'saving' ? 'Saving…'
                  : archiveState === 'saved' ? 'Saved'
                  : archiveState === 'error' ? 'Failed'
                  : 'Archive'}
              </button>
            )}
            
            <button
              onClick={() => {
                useUIStore.getState().setShowMissionArchive(true);
              }}
              className="text-xs px-3 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 hover:text-white border border-space-500/30 transition-colors uppercase font-tactical flex items-center gap-2"
            >
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
              Mission Archive
            </button>

            <button 
              onClick={async () => {
                const { config } = useEngineStore.getState();
                const { startMission } = useMissionStore.getState();

                // Checked before the mission row is written. The send below throws
                // when the engine is down, but `createMission` had already run by
                // then, so every failed start left a mission ACTIVE for ever.
                if (!engineIPC.connected) {
                  window.dispatchEvent(new CustomEvent('lockon:toast', {
                    detail: { message: 'Could not start scan: the engine is not connected. Wait for READY; if it stays offline, restart LOCKON EWAC.', type: 'error' }
                  }));
                  return;
                }

                try {
                  const missionName = `WARDESK-${new Date().toISOString().split('T')[0]}`;
                  const missionId = await createMission(missionName, config.emulateHardware);
                  const mission: Mission = {
                    id: missionId,
                    name: missionName,
                    status: 'ACTIVE',
                    start_time: new Date().toISOString(),
                    created_at: new Date().toISOString(),
                    is_simulated: config.emulateHardware ? 1 : 0
                  };
                  startMission(mission);

                  await engineIPC.send('start_scan', {
                    mission_id: missionId,
                    simulate: config.emulateHardware,
                    com_port: config.comPort,
                    baud_rate: config.baudRate,
                    interface_name: config.interfaceName,
                    scan_interval: config.scanInterval
                  });
                  // The resume path set this; the new-mission path did not, so the
                  // button showed the wrong label until the 2s status poll caught up.
                  useEngineStore.getState().setScanning(true);
                } catch (err) {
                  // Previously only a console.error: if createMission rejected, the
                  // start_scan call never ran and "Start Scan" appeared to do nothing.
                  console.error('[Scan] start failed:', err);
                  window.dispatchEvent(new CustomEvent('lockon:toast', {
                    detail: { message: `Could not start scan: ${err}`, type: 'error' }
                  }));
                }
              }}
              className="text-xs px-3 py-1 rounded bg-neon-600/20 text-neon-400 hover:bg-neon-600/40 border border-neon-500/30 transition-colors uppercase font-tactical"
            >
              Start Scan
            </button>
          </div>
        )}
      </div>

      {/* Right — Status Indicators */}
      <div className="flex items-center gap-3">
        {/* Lat/Lon Coordinates - Only show when we have a fix */}
        {/*
            The hemisphere comes from the sign.

            This printed `${latitude.toFixed(4)}°N ${longitude.toFixed(4)}°E` with
            the letters written in, so a fix south of the equator or west of
            Greenwich read as "-13.7563°N" -- a minus sign and a hemisphere letter
            contradicting each other, in the readout checked most often. The
            offline-basemap card was fixed for this exact thing; this was not,
            because each had its own formatter.

            `formatFix` also decides what counts as a fix, instead of the truthiness
            test that hid the readout on the equator and the prime meridian.
        */}
        {gpsLocked && formatFix(latitude, longitude) && (
          <div className="hidden sm:flex items-center px-2.5 py-1 rounded-md bg-risk-low/10 border border-risk-low/30">
            <span className="text-xs font-tech text-risk-low tracking-tight">
              {formatFix(latitude, longitude)}
            </span>
          </div>
        )}

        {/* AP Count */}
        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-space-800/60 border border-space-500/20">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-neon-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
            <circle cx="12" cy="20" r="1"/>
          </svg>
          <span className="text-sm font-tech text-gray-300">{totalAPs}</span>
        </div>

        {/* GPS */}
        <div
          data-testid="gps-chip"
          title={gpsSettling
            ? 'GPS SETTLING: the receiver has a fix, and the route is recorded once a few fixes in a row agree (a few seconds; at most 30). The vehicle marker already follows it.'
            : undefined}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md border ${
          gpsSettling
            ? 'bg-risk-medium/10 border-risk-medium/40 text-risk-medium'
            : gpsLocked
            ? 'bg-risk-low/10 border-risk-low/30 text-risk-low' 
            : 'bg-space-800/60 border-space-500/20 text-gray-500'
        }`}>
          <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M20 10c0 4.993-5.539 10.193-7.399 11.799a1 1 0 0 1-1.202 0C9.539 20.193 4 14.993 4 10a8 8 0 0 1 16 0"/>
            <circle cx="12" cy="10" r="3"/>
          </svg>
          <span className="text-xs font-mono">{gpsSettling ? 'GPS SETTLING' : gpsLocked ? 'FIX' : 'NO FIX'}</span>
        </div>

        {/* System Vitals */}
        {vitals && (
          <div className="hidden lg:flex items-center gap-3 px-3 py-1 rounded-md bg-space-800/60 border border-space-500/20 font-mono text-[10px] text-gray-400 tracking-wider">
            <div className="flex items-center gap-1" title="System-wide CPU Usage">
              <span className="text-gray-500">SYS CPU</span>
              <span className={vitals.cpu_usage > 80 ? 'text-risk-critical' : 'text-neon-400'}>
                {Math.round(vitals.cpu_usage)}%
              </span>
            </div>
            <div className="w-px h-3 bg-space-500/50"></div>
            <div className="flex items-center gap-1" title="System-wide RAM Usage">
              <span className="text-gray-500">SYS RAM</span>
              <span className={(vitals.ram_usage / vitals.ram_total) > 0.8 ? 'text-risk-critical' : 'text-risk-info'}>
                {vitals.ram_usage.toFixed(1)}GB
              </span>
            </div>
          </div>
        )}

        {/*
            Engine state, carried by the border rather than by a halo.

            Scanning used to be a two-second `boxShadow` pulse breathing around
            this pill. The state it was signalling is also in the dot colour, the
            text colour and the word itself, so removing the glow removes nothing
            from the reader -- but the border was `/30` in all three states, which
            left the glow doing real work at a glance. It is `/70` while scanning
            now, so the pill still stands out across the bar without lighting up.
        */}
        <div
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md border ${
            connected
              ? scanning
                ? 'bg-neon-500/10 border-neon-500/70'
                : 'bg-risk-low/10 border-risk-low/30'
              : 'bg-risk-critical/10 border-risk-critical/30'
          }`}
        >
          <div className={`w-1.5 h-1.5 rounded-full ${
            connected ? scanning ? 'bg-neon-500' : 'bg-risk-low' : 'bg-risk-critical'
          }`} />
          <span className={`text-xs font-mono ${
            connected ? scanning ? 'text-neon-400' : 'text-risk-low' : 'text-risk-critical'
          }`}>
            {connected ? scanning ? 'SCANNING' : 'READY' : 'OFFLINE'}
          </span>
        </div>
      </div>

      <EndMissionModal
        open={!!endDebrief}
        debrief={endDebrief}
        onKeepSurveying={() => setEndDebrief(null)}
        onEndOnly={async () => {
          await endMission();
          setEndDebrief(null);
          window.dispatchEvent(new CustomEvent('lockon:toast', {
            detail: { message: 'Mission ended. It is in MISSION ARCHIVE; ARCHIVE in the top bar saves it to INTEL ARCHIVE.', type: 'info' }
          }));
        }}
        onEndAndSave={async () => {
          await endMission();
          const outcome = await archiveCurrentSurvey();
          setEndDebrief(null);
          setNextSteps({ report: outcome.report, already: outcome.status === 'already' });
        }}
      />
      <ArchiveNextSteps
        saved={nextSteps?.report ?? null}
        already={nextSteps?.already}
        onClose={() => setNextSteps(null)}
      />
    </header>
  );
}

/**
 * Close the mission's row and stop it in the store. The row is written first so
 * the coverage an archive computes straight after has the mission's end. A
 * failed write is logged and the mission still stops, as the button always
 * did: the app closes an unended mission at its next start.
 */
async function endMission(): Promise<void> {
  const { activeMission, stopMission } = useMissionStore.getState();
  if (activeMission) {
    await completeMission(activeMission.id).catch(err => console.error('[DB] completeMission error:', err));
  }
  stopMission();
}
