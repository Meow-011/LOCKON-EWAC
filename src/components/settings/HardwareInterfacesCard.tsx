/** The Wi-Fi adapter and GPS port the engine uses, and the hardware test. */
import { useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useEngineStore, type EngineState } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import { engineIPC } from '../../lib/ipc';
import { visibleText } from '../../lib/html';
import type { HardwareRuns } from './useHardwareRuns';
import { DiagramFrame, SurveyDataPath } from './SettingsDiagrams';

export function HardwareInterfacesCard({ updateConfig, runs }: {
  updateConfig: (changes: Partial<EngineState['config']>) => void;
  runs: HardwareRuns;
}) {
  const config = useEngineStore(s => s.config);
  const connected = useEngineStore(s => s.connected);
  const wifiInterfaces = useEngineStore(s => s.wifiInterfaces);
  const comPorts = useEngineStore(s => s.comPorts);
  const simulation = useEngineStore(s => s.simulation);
  // Active or paused: a paused mission is still `activeMission`.
  const missionRunning = useMissionStore(s => s.activeMission !== null);
  const { isTesting, diagnosticLogs, handleTestHardware } = runs;
  const logBoxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    /*
      Scroll the terminal, never the page.

      This was `scrollIntoView()` on the last line. That scrolls every scrollable
      ancestor too -- the whole Settings page -- so each diagnostic line yanked
      the page back down to the terminal for as long as the test ran, and the
      readiness card above it could not be read meanwhile.
    */
    const box = logBoxRef.current;
    if (box) box.scrollTop = box.scrollHeight;
  }, [diagnosticLogs]);

  /*
    The adapter, as saved -- and whether Windows still lists it. A USB dongle
    saved here and later unplugged stayed the saved choice while the dropdown
    showed the first adapter in the list, and the readiness probe went on asking
    about the dongle: PASSIVE SIGINT BLOCKED, with the built-in card apparently
    selected.
  */
  const savedAdapter = config.interfaceName || '';
  const savedAdapterMissing = !!savedAdapter && !wifiInterfaces.includes(savedAdapter);

  /*
    The GPS port, the same way. A receiver moved to another USB socket comes
    back under another COM number: the select showed the first port listed as
    chosen while Start still sent the old one, and with one port listed it could
    not even be picked. Only once ports are listed: before the engine has
    answered, nothing is known to be missing.
  */
  const savedPort = config.comPort || '';
  const savedPortMissing = !!savedPort && comPorts.length > 0 && !comPorts.some(p => p.device === savedPort);

  const selectAdapter = (name: string) => {
    updateConfig({ interfaceName: name });
    // The readiness card answers about the selected adapter, so a new selection
    // gets a new answer rather than keeping the last adapter's verdict.
    if (connected) {
      useEngineStore.setState({ capabilities: null });
      engineIPC.send('check_capabilities', { interface_name: name || null }).catch(console.error);
    }
  };

  return (
    <div className="glass-card p-6 mb-6">
      <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="4" y="4" width="16" height="16" rx="2" /><rect x="9" y="9" width="6" height="6" /><line x1="9" y1="1" x2="9" y2="4" /><line x1="15" y1="1" x2="15" y2="4" /><line x1="9" y1="20" x2="9" y2="23" /><line x1="15" y1="20" x2="15" y2="23" /><line x1="20" y1="9" x2="23" y2="9" /><line x1="20" y1="14" x2="23" y2="14" /><line x1="1" y1="9" x2="4" y2="9" /><line x1="1" y1="14" x2="4" y2="14" /></svg>
          Hardware Interfaces
        </h3>

      <div className="space-y-6">
        {/* Wi-Fi Adapter Selection */}
        <div>
          <label className="block text-xs text-neon-400 font-mono mb-2">TARGET NETWORK INTERFACE</label>
          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <div className="relative w-full sm:w-2/3">
              <select
                data-testid="adapter-select"
                value={savedAdapter}
                onChange={(e) => selectAdapter(e.target.value)}
                className="appearance-none bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 pr-10 text-sm font-mono w-full focus:outline-none focus:border-space-500/50 transition-colors"
              >
                <option value="" disabled>Select Capture Interface...</option>
                {/* The saved adapter, even when it is not plugged in. Without
                    this option React shows the first adapter in the list
                    instead, so the screen named the built-in card while every
                    check ran against the absent dongle. */}
                {savedAdapterMissing && (
                  <option value={savedAdapter}>{savedAdapter} — NOT CONNECTED</option>
                )}
                {wifiInterfaces.map(iface => (
                  <option key={iface} value={iface}>{iface}</option>
                ))}
                {wifiInterfaces.length === 0 && <option value="" disabled>No interfaces detected</option>}
              </select>
              <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center px-2 text-space-400">
                <svg className="fill-current h-4 w-4" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" /></svg>
              </div>
            </div>
            <button
              onClick={() => engineIPC.send('get_interfaces').catch(console.error)}
              className="px-3 py-2 text-xs font-tactical text-gray-400 border border-space-500/20 rounded hover:bg-space-800 hover:text-white transition-colors"
            >
              SCAN PORTS
            </button>
          </div>
          {savedAdapterMissing && wifiInterfaces.length > 0 && (
            <p data-testid="adapter-missing" className="text-[10px] text-risk-high font-mono mt-1.5 leading-relaxed">
              The saved adapter <span className="text-gray-200">{savedAdapter}</span> is not connected. Plug it in, or choose
              one that is — until then Passive SIGINT is checked against an adapter that is not there.
            </p>
          )}
          <p className="text-[10px] text-gray-500 font-mono mt-1.5">The Wi-Fi card used for scanning and capture. Changing it re-runs the readiness check above.</p>
        </div>

        {/* GPS COM Port */}
        <div>
          <label className="block text-xs text-neon-400 font-mono mb-2">NMEA GPS RECEIVER (COM PORT)</label>
          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <div className="relative w-full sm:w-2/3">
              <select
                data-testid="com-port-select"
                value={savedPort}
                onChange={(e) => updateConfig({ comPort: e.target.value })}
                className="appearance-none bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 pr-10 text-sm font-mono w-full focus:outline-none focus:border-space-500/50 transition-colors"
              >
                {/* "", not a port name: it was "COM3", so a real COM3 selected
                    here showed as this placeholder. */}
                <option value="" disabled>Select Serial Port...</option>
                {savedPortMissing && (
                  <option value={savedPort}>{savedPort} — NOT CONNECTED</option>
                )}
                {comPorts.map(port => (
                  <option key={port.device} value={port.device}>{port.device} - {port.description}</option>
                ))}
                {comPorts.length === 0 && savedPort && <option value={savedPort}>{savedPort} (Manual Entry)</option>}
              </select>
              <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center px-2 text-space-400">
                <svg className="fill-current h-4 w-4" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" /></svg>
              </div>
            </div>

            <div className="relative w-full sm:w-1/3">
              <select
                value={config.baudRate || 9600}
                onChange={(e) => updateConfig({ baudRate: parseInt(e.target.value, 10) })}
                className="appearance-none bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 pr-10 text-sm font-mono w-full focus:outline-none focus:border-space-500/50 transition-colors"
              >
                <option value={4800}>4800 bps</option>
                <option value={9600}>9600 bps</option>
                <option value={19200}>19200 bps</option>
                <option value={38400}>38400 bps</option>
                <option value={57600}>57600 bps</option>
                <option value={115200}>115200 bps</option>
              </select>
              <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center px-2 text-space-400">
                <svg className="fill-current h-4 w-4" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" /></svg>
              </div>
            </div>
          </div>
          {savedPortMissing && (
            <p data-testid="com-port-missing" className="text-[10px] text-risk-high font-mono mt-1.5 leading-relaxed">
              The saved port <span className="text-gray-200">{savedPort}</span> is not connected. A survey looks for the
              receiver on the listed ports and saves the one it answers on; or choose it here.
            </p>
          )}
          <p className="text-[10px] text-gray-500 font-mono mt-1.5 mb-3">Specify active serial port for GPS tracking data (Click SCAN PORTS above to detect).</p>

          {/* Test Hardware Button & Terminal */}
          <div className="mt-4">
            <button
              onClick={handleTestHardware}
              disabled={isTesting}
              className={`px-4 py-2 text-xs font-tactical tracking-widest border rounded transition-all flex items-center gap-2 ${isTesting ? 'bg-space-800 border-space-500/30 text-gray-400 cursor-not-allowed' : 'bg-space-800/80 border-neon-500/50 text-neon-400 hover:bg-neon-900/30 hover:border-neon-400'}`}
            >
              {isTesting ? (
                <><div className="w-2 h-2 rounded-full bg-neon-500 animate-pulse" /> TESTING DIAGNOSTICS...</>
              ) : (
                <><svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19.428 15.428a2 2 0 00-1.022-.547l-2.387-.477a6 6 0 00-3.86.517l-.318.158a6 6 0 01-3.86.517L6.05 15.21a2 2 0 00-1.806.547M8 4h8l-1 1v5.172a2 2 0 00.586 1.414l5 5c1.26 1.26.367 3.414-1.415 3.414H4.828c-1.782 0-2.674-2.154-1.414-3.414l5-5A2 2 0 009 10.172V5L8 4z" /></svg> TEST HARDWARE</>
              )}
            </button>

            <AnimatePresence>
              {(isTesting || diagnosticLogs.length > 0) && (
                <motion.div
                  ref={logBoxRef}
                  data-testid="diagnostic-log"
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: 'auto' }}
                  exit={{ opacity: 0, height: 0 }}
                  className="mt-3 bg-black/60 border border-space-500/30 rounded p-3 h-48 overflow-y-auto font-mono text-[10px] text-gray-300 relative"
                >
                  {diagnosticLogs.map((log, i) => (
                    <div key={i} className={`${log.includes('SUCCESS') ? 'text-signal-strong' : log.includes('ERROR') || log.includes('WARNING') ? 'text-risk-high' : log.includes('RAW') ? 'text-space-400' : 'text-neon-400'} mb-1`}>
                      {log}
                    </div>
                  ))}
                  {isTesting && (
                    <div className="text-gray-500 animate-pulse mt-2 flex items-center gap-2">
                      <div className="w-1.5 h-1.5 rounded-full bg-neon-500" /> Awaiting sensor data...
                    </div>
                  )}
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </div>

        {/* Simulation Mode Toggle */}
        <div className="flex items-center justify-between pt-4 border-t border-space-500/10">
          <div>
            <span id="simulation-override-label" className="block text-sm text-gray-200 font-medium font-tactical tracking-wide">SIMULATION OVERRIDE</span>
            <span id="simulation-override-help" className="text-[10px] text-gray-500 font-mono">Drive a scenario instead of the radio: {simulation ? simulation.ap_count : 11} access points along a route, so a report can be rehearsed before the field.</span>
            {/*
              A mission keeps the mode it was recorded in. The switch could be
              flipped mid-mission and RESUME used it, so one mission id could hold
              a field survey and a simulation.
            */}
            {missionRunning && (
              <span id="simulation-override-lock" className="block text-[10px] text-risk-medium font-mono mt-1">
                Locked while a mission is running or paused. End the mission to change it.
              </span>
            )}
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={config.emulateHardware}
            aria-labelledby="simulation-override-label"
            aria-describedby={missionRunning ? 'simulation-override-help simulation-override-lock' : 'simulation-override-help'}
            disabled={missionRunning}
            onClick={() => updateConfig({ emulateHardware: !config.emulateHardware })}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors border border-space-500/20 focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400 focus-visible:ring-offset-2 focus-visible:ring-offset-space-900 disabled:opacity-50 disabled:cursor-not-allowed ${config.emulateHardware ? 'bg-neon-600 border-neon-500' : 'bg-space-800'}`}
          >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${config.emulateHardware ? 'translate-x-6' : 'translate-x-1'}`} />
          </button>
        </div>

        {/*
          What the running scenario actually contains. Shown so the operator
          knows what to expect in the rehearsal report — and so a scenario
          that lost its turn is visible rather than silently degrading the
          localization they are reviewing.
        */}
        {simulation && (
          <div className="mt-3 p-3 rounded border border-amber-500/40 bg-amber-500/5">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[10px] font-tactical tracking-widest text-amber-400">
                SIMULATED SURVEY RUNNING — NOT FIELD EVIDENCE
              </span>
              <span className="text-[9px] font-mono text-gray-500">
                {Math.round(simulation.route_length_m)} m @ {simulation.speed_kmh} km/h
                {simulation.route_has_turn
                  ? ' · route turns'
                  : ' · STRAIGHT ROUTE: sides of the road are ambiguous'}
              </span>
            </div>
            <div className="max-h-40 overflow-y-auto no-scrollbar space-y-1">
              {simulation.aps.map(ap => (
                <div key={ap.bssid} className="flex items-baseline gap-2 text-[9px] font-mono">
                  <span className="text-gray-500 w-[132px] shrink-0">{ap.bssid}</span>
                  <span className="text-gray-300 w-[112px] shrink-0 truncate">{visibleText(ap.ssid) || '<hidden>'}</span>
                  <span className={`w-[42px] shrink-0 ${ap.encryption === 'OPEN' || ap.encryption === 'WEP' ? 'text-risk-critical' : 'text-gray-400'}`}>
                    {ap.encryption}
                  </span>
                  <span className="text-gray-600 truncate">{ap.note}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/*
          What the three settings above add up to: where a reading comes from,
          where its position comes from, and where both go. Drawn from the
          saved adapter, port and baud rate, and from the override, so it shows
          the scenario standing in for both sources when that is what will run.
        */}
        <div className="pt-4 border-t border-space-500/10">
          <DiagramFrame title={config.emulateHardware ? 'WHERE A READING COMES FROM: SIMULATION' : 'WHERE A READING COMES FROM'}>
            <SurveyDataPath
              adapter={savedAdapter || null}
              comPort={config.comPort}
              baudRate={config.baudRate || 9600}
              intervalS={config.scanInterval}
              simulated={config.emulateHardware}
              scenarioAps={simulation ? simulation.ap_count : 11}
            />
          </DiagramFrame>
        </div>
      </div>
    </div>
  );
}
