import { useState, useCallback, useRef, useEffect, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { APP_VERSION } from '../lib/constants';
import { useEngineStore } from '../stores/engineStore';
import { useMissionStore } from '../stores/missionStore';
import { useUIStore } from '../stores/uiStore';
import { engineIPC } from '../lib/ipc';
import { saveBenchmark, getBenchmarks, deleteBenchmark, type BenchmarkResult } from '../lib/benchmarkDB';
import type { EngineMessage } from '../types/engine';
import { LocalizationPreview } from '../components/settings/LocalizationPreview';
import { getDataFootprint, purgeCollectedData, type PurgeResult } from '../lib/database';
import { basemapStatus, basemapCoverage, registerBasemapProtocol, openBasemapFolder, type BasemapStatus } from '../lib/basemap';
import { describeBounds, surveysCovered, basemapState } from '../lib/basemapStyle';
import { getRecentSurveyCentres } from '../lib/wardrivingDB';
import { DataRow, RowNote, RowCallout } from '../components/settings/DataRow';
import * as maplibregl from 'maplibre-gl';
import { assessGeometry } from '../lib/localization';

const VEHICLES = [
  { id: 'arrow.svg', name: 'NAVIGATION ARROW' },
  { id: 'car1.svg', name: 'PATROL SEDAN' },
  { id: 'car2.svg', name: 'TACTICAL SUV' },
  { id: 'car3.svg', name: 'HATCHBACK' },
  { id: 'car4.svg', name: 'WHITE SEDAN' },
  { id: 'car5.svg', name: 'COVERT VAN' }
];

/**
 * Measured localization error by route shape.
 *
 * Simulation: AP 40 m off a road, 300 m of driving, five noise seeds per route.
 * "Wrong side" counts the runs that placed the AP on the opposite side of the
 * road from the truth. Driving the same street twice is worse than driving it
 * once because a second pass only reinforces the symmetry about the line of
 * travel; a single turn breaks it.
 */
const GEOMETRY_TRIALS: { route: string; error: string; wrongSide: string; good: boolean }[] = [
  { route: 'Single straight pass', error: '31 m', wrongSide: '2 of 5', good: false },
  { route: 'Same street driven twice', error: '25 m', wrongSide: '5 of 5', good: false },
  { route: 'Two parallel streets', error: '13 m', wrongSide: '0 of 5', good: true },
  { route: 'Route with one turn', error: '5 m', wrongSide: '0 of 5', good: true },
  { route: 'Loop around the block', error: '14 m', wrongSide: '0 of 5', good: true }
];

/** Typed verbatim before collected data is deleted. */
const PURGE_PHRASE = 'PURGE';

const errText = (err: unknown): string =>
  err instanceof Error ? err.message : typeof err === 'string' ? err : JSON.stringify(err);

/** A date as `29 Nov 2026`: one unambiguous form, not the machine's locale (`11/29/2026`). */
function dayLabel(iso: string | null | undefined): string {
  if (!iso) return 'unknown';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'unknown'
    : d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

export function SettingsPage() {
  // Narrow selectors: this page is large and the status poll writes engine state
  // every 2s, so subscribing to the whole store re-rendered all of it each tick.
  const config = useEngineStore(s => s.config);
  const setConfig = useEngineStore(s => s.setConfig);
  const connected = useEngineStore(s => s.connected);
  // What the running sidecar is, so a stale build cannot hide behind a
  // version string that never changes.
  const engineBuild = useEngineStore(s => s.engineBuild);
  const wifiReady = useEngineStore(s => s.wifiReady);
  const gpsLocked = useEngineStore(s => s.gpsLocked);
  const wifiInterfaces = useEngineStore(s => s.wifiInterfaces);
  const comPorts = useEngineStore(s => s.comPorts);
  const egoVehicle = useUIStore(s => s.egoVehicle);
  const setEgoVehicle = useUIStore(s => s.setEgoVehicle);

  // Live survey geometry. The driven path is what determines whether the side of
  // the road can be resolved at all, so the route itself is assessed rather than
  // any one target's sightings — assessGeometry only reads positions. pathCoords
  // is stored GeoJSON-style, [lon, lat].
  const pathCoords = useMissionStore(s => s.pathCoords);
  const routeGeometry = useMemo(
    () =>
      pathCoords.length < 3
        ? null
        : assessGeometry(pathCoords.map(([lon, lat]) => ({ lat, lon, rssi: 0 }))),
    [pathCoords]
  );

  const [saveStatus, setSaveStatus] = useState<'IDLE' | 'SAVING' | 'SAVED'>('IDLE');
  const saveTimeout = useRef<number | null>(null);

  const [isTesting, setIsTesting] = useState(false);
  const [diagnosticLogs, setDiagnosticLogs] = useState<string[]>([]);
  const logBoxRef = useRef<HTMLDivElement>(null);

  // Hardware capability and CVE provenance come from the engine, so the UI shows
  // what is actually true of this rig rather than what it hopes is true.
  const caps = useEngineStore(s => s.capabilities);
  const simulation = useEngineStore(s => s.simulation);
  const cveInfo = useEngineStore(s => s.cveInfo);
  const [cveUpdating, setCveUpdating] = useState(false);
  const [cveUpdateProgress, setCveUpdateProgress] = useState<string | null>(null);
  const [cveMessage, setCveMessage] = useState<string | null>(null);
  const [engineLog, setEngineLog] = useState<{ path: string; lines: string[] } | null>(null);

  /*
    Offline basemap state.

    Coverage is read separately from installation because they are different
    claims: an extract of one city satisfies "installed" everywhere and "covers
    where you are standing" almost nowhere.
  */
  const [basemap, setBasemap] = useState<BasemapStatus | null>(null);
  const [basemapCoverageInfo, setBasemapCoverageInfo] = useState<{ minZoom: number; maxZoom: number; bounds: [number, number, number, number] } | null>(null);
  // Where recent real surveys took place, to ask whether the archive covers them.
  // null when they could not be read: then nothing is claimed either way.
  const [surveyCentres, setSurveyCentres] = useState<{ id: string; name: string; lat: number; lon: number }[] | null>(null);
  const [basemapFolderError, setBasemapFolderError] = useState<string | null>(null);
  const basemapCover = basemapCoverageInfo && surveyCentres
    ? surveysCovered(basemapCoverageInfo.bounds, surveyCentres) : null;
  // No survey record (or none readable) is nothing to compare against: READY.
  const basemapStateNow = basemapState(basemapCover ?? { covered: 0, total: 0 });
  const [basemapError, setBasemapError] = useState<string | null>(null);

  // Benchmark state
  const [isBenchmarking, setIsBenchmarking] = useState(false);
  const [benchmarkLabel, setBenchmarkLabel] = useState('');
  const [benchmarkNotes, setBenchmarkNotes] = useState('');
  const [benchmarkInterface, setBenchmarkInterface] = useState<string | null>(null);
  const [benchmarkProgress, setBenchmarkProgress] = useState(0);
  const [benchmarkHistory, setBenchmarkHistory] = useState<BenchmarkResult[]>([]);
  const [lastBenchmark, setLastBenchmark] = useState<BenchmarkResult | null>(null);
  const [benchmarkExpanded, setBenchmarkExpanded] = useState(false);
  const [deleteConfirmId, setDeleteConfirmId] = useState<number | null>(null);
  const [compareIds, setCompareIds] = useState<number[]>([]);

  // ── Purge state ───────────────────────────────────────────────────────────
  const [purgeStage, setPurgeStage] = useState<'IDLE' | 'REVIEW' | 'RUNNING' | 'DONE'>('IDLE');
  const [footprint, setFootprint] = useState<PurgeResult[] | null>(null);
  const [purgeConfirmText, setPurgeConfirmText] = useState('');
  const [purgeResult, setPurgeResult] = useState<PurgeResult[] | null>(null);
  const [purgeError, setPurgeError] = useState<string | null>(null);

  /** Why a long-running panel cleared itself, when it was not a clean finish. */
  const [runtimeNotice, setRuntimeNotice] = useState<string | null>(null);

  // Refs to capture latest form values inside event handler closures
  const benchmarkLabelRef = useRef(benchmarkLabel);
  const benchmarkNotesRef = useRef(benchmarkNotes);
  const benchmarkInterfaceRef = useRef(benchmarkInterface);
  // `config` needs the same treatment: the handlers below are registered once
  // with []-deps, so reading config directly captured the first render's value
  // and a benchmark recorded "Unknown" whenever the interface was auto-selected
  // after mount.
  const configRef = useRef(config);
  const isTestingRef = useRef(isTesting);
  const isBenchmarkingRef = useRef(isBenchmarking);
  isTestingRef.current = isTesting;
  isBenchmarkingRef.current = isBenchmarking;
  benchmarkLabelRef.current = benchmarkLabel;
  benchmarkNotesRef.current = benchmarkNotes;
  benchmarkInterfaceRef.current = benchmarkInterface;
  configRef.current = config;

  // Watchdogs so a dead engine does not leave a panel spinning forever.
  const testTimeout = useRef<number | null>(null);
  const benchTimeout = useRef<number | null>(null);
  const clearTestWatchdog = () => { if (testTimeout.current) { window.clearTimeout(testTimeout.current); testTimeout.current = null; } };
  const clearBenchWatchdog = () => { if (benchTimeout.current) { window.clearTimeout(benchTimeout.current); benchTimeout.current = null; } };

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

  useEffect(() => {
    // CVE refresh lifecycle. A failed update must say so and name the data that
    // remains in force — leaving the operator unsure which vintage they are on
    // is worse than the staleness itself.
    const unsubCveStart = engineIPC.on('cve_update_started', () => {
      setCveUpdating(true);
      setCveMessage(null);
      setCveUpdateProgress('Contacting NVD…');
    });
    const unsubCveProgress = engineIPC.on('cve_update_progress', (msg: EngineMessage) => {
      const d = msg.data as any;
      setCveUpdateProgress(`Fetching ${d.product} (${d.current}/${d.total})…`);
    });
    const unsubCveDone = engineIPC.on('cve_update_complete', (msg: EngineMessage) => {
      const info = msg.data as any;
      setCveUpdating(false);
      setCveUpdateProgress(null);
      useEngineStore.setState({ cveInfo: info });
      setCveMessage(`Updated: ${info.entry_count} entries across ${info.product_count} products.`);
    });
    const unsubCveError = engineIPC.on('cve_update_error', (msg: EngineMessage) => {
      const d = msg.data as any;
      setCveUpdating(false);
      setCveUpdateProgress(null);
      const kept = d.retained?.generated_at
        ? ` Still using data generated ${dayLabel(d.retained.generated_at)}.`
        : '';
      setCveMessage(`Update failed: ${d.message}.${kept}`);
    });

    const unsubEngineLog = engineIPC.on('engine_log', (msg: EngineMessage) => {
      const d = msg.data as any;
      setEngineLog({ path: d.path, lines: d.lines || [] });
    });

    const unsubLog = engineIPC.on('diagnostic_log', (msg: EngineMessage) => {
      const data = msg.data as { message: string };
      setDiagnosticLogs(prev => [...prev, `[${new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}] ${data.message}`]);
    });

    const unsubComplete = engineIPC.on('diagnostic_complete', () => {
      clearTestWatchdog();
      setIsTesting(false);
    });

    // Benchmark events
    const unsubBenchmarkResult = engineIPC.on('benchmark_result', async (msg: EngineMessage) => {
      const data = msg.data as any;
      const rssiValues: number[] = data.rssi_values || [];
      const channels: number[] = data.channels || [];

      // Categorize by frequency band.
      //
      // The engine sends `freq_to_channel(...)`, which returns None by design
      // when the frequency is unknown — "returns None rather than a guess". That
      // null arrived here typed as `number`, failed both range tests, and fell
      // into the final `else`, so every access point whose channel could not be
      // derived was counted as a 6 GHz one. The engine went out of its way not
      // to invent a channel and this loop invented a band from it.
      //
      // Unknowns are now counted separately rather than assigned to a band.
      let aps2g = 0, aps5g = 0, aps6g = 0, apsUnknownBand = 0;
      channels.forEach((ch: number | null) => {
        if (typeof ch !== 'number' || !Number.isFinite(ch)) { apsUnknownBand++; return; }
        if (ch >= 1 && ch <= 14) aps2g++;
        else if (ch >= 36 && ch <= 177) aps5g++;
        else if (ch >= 1) aps6g++;
        else apsUnknownBand++;
      });

      // Categorize by signal strength bands
      let excellent = 0, good = 0, fair = 0, weak = 0;
      rssiValues.forEach((rssi: number) => {
        if (rssi >= -50) excellent++;
        else if (rssi >= -60) good++;
        else if (rssi >= -70) fair++;
        else weak++;
      });

      const minRssi = rssiValues.length > 0 ? Math.min(...rssiValues) : null;
      const maxRssi = rssiValues.length > 0 ? Math.max(...rssiValues) : null;
      const avgRssi = rssiValues.length > 0 ? rssiValues.reduce((a: number, b: number) => a + b, 0) / rssiValues.length : null;

      const result: Omit<BenchmarkResult, 'id' | 'created_at'> = {
        label: benchmarkLabelRef.current || `Benchmark ${new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short' })}`,
        // The adapter the engine measured, not the one the page asked for: those
        // differed whenever the selected adapter was unplugged.
        interface_name: data.interface || benchmarkInterfaceRef.current || configRef.current.interfaceName || 'Unknown',
        total_aps: data.total_aps || rssiValues.length,
        aps_2g: aps2g,
        aps_5g: aps5g,
        aps_6g: aps6g,
        min_rssi: minRssi,
        max_rssi: maxRssi,
        avg_rssi: avgRssi ? parseFloat(avgRssi.toFixed(1)) : null,
        band_excellent: excellent,
        band_good: good,
        band_fair: fair,
        band_weak: weak,
        scan_duration_ms: data.duration_ms || null,
        notes: benchmarkNotesRef.current || null
      };

      try {
        const id = await saveBenchmark(result);
        const saved = { ...result, id, created_at: new Date().toISOString() } as BenchmarkResult;
        setLastBenchmark(saved);
        setBenchmarkHistory(prev => [saved, ...prev]);
      } catch (err) {
        console.error('[DB] saveBenchmark error:', err);
      }

      clearBenchWatchdog();
      setIsBenchmarking(false);
      setBenchmarkLabel('');
      setBenchmarkNotes('');
      setBenchmarkProgress(0);
    });

    const unsubBenchmarkProgress = engineIPC.on('benchmark_progress', (msg: EngineMessage) => {
      const data = msg.data as any;
      setBenchmarkProgress(data.aps_found || 0);
    });

    const unsubBenchmarkError = engineIPC.on('benchmark_error', (msg: EngineMessage) => {
      const message = (msg.data as any)?.message || 'Benchmark failed.';
      console.error('[Benchmark] Error:', message);
      clearBenchWatchdog();
      setIsBenchmarking(false);
      setRuntimeNotice(`BENCHMARK FAILED — ${message}`);
    });

    /**
     * A run used to be cleared only by its own completion event, so an engine
     * that died mid-run left the panel spinning with no way back. These are the
     * generic failure paths.
     */
    const abortRuns = (reason: string) => {
      if (!isTestingRef.current && !isBenchmarkingRef.current) return;
      clearTestWatchdog();
      clearBenchWatchdog();
      setIsTesting(false);
      setIsBenchmarking(false);
      setRuntimeNotice(reason);
    };

    const unsubScanError = engineIPC.on('scan_error', (msg: EngineMessage) => {
      abortRuns(`ENGINE REPORTED A SCAN ERROR — ${(msg.data as any)?.message || 'no detail given'}`);
    });
    const unsubGenericError = engineIPC.on('error', (msg: EngineMessage) => {
      abortRuns(`ENGINE ERROR — ${(msg.data as any)?.message || 'no detail given'}`);
    });
    const unsubDisconnected = engineIPC.on('disconnected', () => {
      abortRuns('ENGINE UPLINK LOST — the run was abandoned. Reconnect and try again.');
    });

    // Load benchmark history on mount
    getBenchmarks().then(setBenchmarkHistory).catch(console.error);

    return () => {
      clearTestWatchdog();
      clearBenchWatchdog();
      unsubLog();
      unsubCveStart();
      unsubCveProgress();
      unsubCveDone();
      unsubCveError();
      unsubEngineLog();
      unsubComplete();
      unsubBenchmarkResult();
      unsubBenchmarkProgress();
      unsubBenchmarkError();
      unsubScanError();
      unsubGenericError();
      unsubDisconnected();
    };
  }, []);

  const updateConfig = useCallback((changes: Partial<typeof config>) => {
    setConfig(changes);
    setSaveStatus('SAVING');
    if (saveTimeout.current) window.clearTimeout(saveTimeout.current);

    saveTimeout.current = window.setTimeout(() => {
      setSaveStatus('SAVED');
      setTimeout(() => setSaveStatus('IDLE'), 2000);
    }, 500);
  }, [setConfig]);

  /*
    The adapter, as saved -- and whether Windows still lists it. A USB dongle
    saved here and later unplugged stayed the saved choice while the dropdown
    showed the first adapter in the list, and the readiness probe went on asking
    about the dongle: PASSIVE SIGINT and WPS SCAN BLOCKED, with the built-in
    card apparently selected.
  */
  const savedAdapter = config.interfaceName || '';
  const savedAdapterMissing = !!savedAdapter && !wifiInterfaces.includes(savedAdapter);

  const selectAdapter = (name: string) => {
    updateConfig({ interfaceName: name });
    // The readiness card answers about the selected adapter, so a new selection
    // gets a new answer rather than keeping the last adapter's verdict.
    if (connected) {
      useEngineStore.setState({ capabilities: null });
      engineIPC.send('check_capabilities', { interface_name: name || null }).catch(console.error);
    }
  };

  const handleTestHardware = () => {
    setDiagnosticLogs([]);
    setRuntimeNotice(null);
    setIsTesting(true);
    clearTestWatchdog();
    testTimeout.current = window.setTimeout(() => {
      testTimeout.current = null;
      setIsTesting(false);
      setRuntimeNotice('DIAGNOSTICS TIMED OUT — no completion from the engine within 90s. The result below may be incomplete.');
    }, 90_000);
    engineIPC.send('test_hardware', {
      com_port: config.comPort,
      baud_rate: config.baudRate,
      interface_name: config.interfaceName
    }).catch((e) => {
      console.error(e);
      clearTestWatchdog();
      setIsTesting(false);
      setRuntimeNotice(`COULD NOT START DIAGNOSTICS — ${errText(e)}`);
    });
  };

  const handleRunBenchmark = () => {
    setRuntimeNotice(null);
    setIsBenchmarking(true);
    setLastBenchmark(null);
    setBenchmarkProgress(0);
    clearBenchWatchdog();
    benchTimeout.current = window.setTimeout(() => {
      benchTimeout.current = null;
      setIsBenchmarking(false);
      setRuntimeNotice('BENCHMARK TIMED OUT — no result from the engine within 5 minutes. Nothing was recorded.');
    }, 300_000);
    const targetInterface = benchmarkInterface || config.interfaceName;
    engineIPC.send('run_benchmark', {
      interface_name: targetInterface
    }).catch((e) => {
      console.error(e);
      clearBenchWatchdog();
      setIsBenchmarking(false);
      setRuntimeNotice(`COULD NOT START BENCHMARK — ${errText(e)}`);
    });
  };

  const refreshBasemap = useCallback(async () => {
    setBasemapError(null);
    try {
      const status = await basemapStatus();
      setBasemap(status);
      if (!status.installed) { setBasemapCoverageInfo(null); return; }
      const archive = registerBasemapProtocol((name, handler) => {
        // Registering twice throws, and this page can be opened repeatedly.
        try { maplibregl.addProtocol(name, handler as never); } catch { /* already registered */ }
      });
      setBasemapCoverageInfo(await basemapCoverage(archive));
      setSurveyCentres(await getRecentSurveyCentres().catch(() => null));
    } catch (e) {
      setBasemap(null);
      setBasemapCoverageInfo(null);
      setBasemapError(`The offline basemap could not be checked — ${errText(e)}.`);
    }
  }, []);

  useEffect(() => { void refreshBasemap(); }, [refreshBasemap]);

  // ── Purge actions ────────────────────────────────────────────────────────

  const openPurgeReview = async () => {
    setPurgeError(null);
    setPurgeResult(null);
    setPurgeConfirmText('');
    setFootprint(null);
    setPurgeStage('REVIEW');
    try {
      setFootprint(await getDataFootprint());
    } catch (err) {
      setPurgeError(`Could not read the current data footprint: ${errText(err)}`);
    }
  };

  const cancelPurge = () => {
    setPurgeStage('IDLE');
    setFootprint(null);
    setPurgeConfirmText('');
    setPurgeError(null);
  };

  const executePurge = async () => {
    if (purgeConfirmText.trim().toUpperCase() !== PURGE_PHRASE) return;
    setPurgeStage('RUNNING');
    setPurgeError(null);
    try {
      const deleted = await purgeCollectedData();
      setPurgeResult(deleted);
      // The engine keeps its own in-memory dicts; clearing the tables alone
      // would leave the live view populated from RAM.
      try {
        await engineIPC.send('purge_data');
      } catch (err) {
        setPurgeError(`Database rows were deleted, but the engine's in-memory state was not cleared (${errText(err)}). Restart the engine to be sure.`);
      }
      useMissionStore.getState().reset();
      setPurgeStage('DONE');
    } catch (err) {
      setPurgeError(`Purge failed: ${errText(err)}. Nothing is guaranteed to have been deleted — re-check the footprint.`);
      setPurgeStage('REVIEW');
    } finally {
      setPurgeConfirmText('');
    }
  };

  const footprintTotal = footprint?.reduce((sum, r) => sum + r.rowsAffected, 0) ?? 0;
  const purgedTotal = purgeResult?.reduce((sum, r) => sum + r.rowsAffected, 0) ?? 0;

  const handleDeleteBenchmark = async (id: number) => {
    try {
      await deleteBenchmark(id);
      setBenchmarkHistory(prev => prev.filter(b => b.id !== id));
      if (lastBenchmark?.id === id) setLastBenchmark(null);
      setCompareIds(prev => prev.filter(cid => cid !== id));
      setDeleteConfirmId(null);
    } catch (err) {
      console.error('[DB] deleteBenchmark error:', err);
    }
  };

  const toggleCompare = (id: number) => {
    setCompareIds(prev => {
      if (prev.includes(id)) return prev.filter(cid => cid !== id);
      if (prev.length >= 2) return [prev[1], id];
      return [...prev, id];
    });
  };

  const compareA = benchmarkHistory.find(b => b.id === compareIds[0]);
  const compareB = benchmarkHistory.find(b => b.id === compareIds[1]);

  /** Calculate a 0-100 benchmark score based on key metrics */
  const getBenchmarkScore = (b: BenchmarkResult): number => {
    if (b.total_aps === 0) return 0;
    // Weight: 40% AP count, 30% avg RSSI, 20% sensitivity, 10% excellent ratio
    const apScore = Math.min(b.total_aps / 50, 1) * 40;
    const avgScore = b.avg_rssi ? Math.max(0, Math.min(1, (b.avg_rssi + 90) / 40)) * 30 : 0;
    const sensScore = b.min_rssi ? Math.max(0, Math.min(1, (Math.abs(b.min_rssi) - 50) / 50)) * 20 : 0;
    const excellentRatio = b.total_aps > 0 ? (b.band_excellent + b.band_good) / b.total_aps : 0;
    const qualityScore = excellentRatio * 10;
    return Math.round(Math.min(100, apScore + avgScore + sensScore + qualityScore));
  };

  return (
    <div
      className="w-full py-6 px-6 pb-20 relative h-full overflow-y-auto no-scrollbar select-none"
      style={{ WebkitTapHighlightColor: 'transparent' }}
    >
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
      >
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-2xl font-bold text-white text-tactical tracking-wider">SETTINGS</h2>

          {/* Feedback Loop Indicator */}
          <div className="h-6 flex items-center justify-end w-32">
            <AnimatePresence mode="wait">
              {saveStatus === 'SAVING' && (
                <motion.span key="saving" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="text-xs font-mono text-gray-400 flex items-center gap-2">
                  <div className="w-1.5 h-1.5 rounded-full bg-gray-400 animate-pulse" /> SAVING...
                </motion.span>
              )}
              {saveStatus === 'SAVED' && (
                <motion.span key="saved" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="text-xs font-mono text-signal-strong flex items-center gap-2">
                  <div className="w-1.5 h-1.5 rounded-full bg-signal-strong" /> CONFIG SAVED
                </motion.span>
              )}
            </AnimatePresence>
          </div>
        </div>

        {/* About System Hero */}
        <div className="glass-card mb-6 p-8 flex flex-col md:flex-row items-center md:items-start gap-10 bg-gradient-to-r from-space-900/80 to-space-900/20 border-l-4 border-l-neon-500">
          <div className="flex-shrink-0 flex flex-col items-center group mt-2">
            <img src="/brand/LOCKON_logo.svg" alt="Lockon Mascot" className="w-32 h-32 object-contain group-hover:scale-105 transition-transform duration-500" />
            <div className="mt-4 bg-space-900/80 px-3 py-1 rounded-sm text-[10px] font-mono text-neon-400 border border-neon-500/30 tracking-widest">v{APP_VERSION}</div>
          </div>

          <div className="flex-grow flex flex-col items-center md:items-start text-center md:text-left">
            <h2 className="text-3xl font-bold text-white text-tactical tracking-widest mb-1">LOCKON EWAC</h2>
            <div className="text-[11px] font-mono text-gray-400 mb-5 uppercase tracking-wider">Early Warning & Control - Active Reconnaissance</div>

            <div className="flex flex-wrap items-center justify-center md:justify-start gap-2 mb-6">
              <span className="px-2 py-1 bg-risk-critical/10 border border-risk-critical/30 rounded text-[9px] font-tactical text-risk-critical tracking-widest">CORE: RUST / TAURI</span>
              <span className="px-2 py-1 bg-neon-500/10 border border-neon-500/30 rounded text-[9px] font-tactical text-neon-400 tracking-widest">UI: VITE / REACT</span>
              {/*
                The engine badge says which build, not just which language.

                It read "ENGINE: PYTHON 3" while the engine reported a hardcoded
                "0.1.0", so a sidecar compiled days earlier looked identical to a
                fresh one — and a decoding bug already fixed in the source went
                on being reported from the field, because nothing anywhere said
                the running .exe predated the fix. A build older than the source
                is called out rather than merely displayed.
              */}
              {(() => {
                const build = engineBuild;
                if (!build) {
                  return (
                    <span
                      className="px-2 py-1 bg-space-700/40 border border-space-500/40 rounded text-[9px] font-tactical text-gray-400 tracking-widest"
                      title="The engine has not reported its build. Either it is not connected, or it predates the build stamp — in which case it is at least this old."
                    >ENGINE: BUILD UNKNOWN</span>
                  );
                }
                const stamp = build.built_at ? build.built_at.replace('T', ' ').replace('+00:00', 'Z') : 'unknown';
                const rev = build.git_describe ?? 'no revision';
                const dirty = build.git_describe?.includes('dirty');
                return (
                  <span
                    className={`px-2 py-1 rounded text-[9px] font-tactical tracking-widest ${
                      dirty
                        ? 'bg-amber-500/10 border border-amber-500/30 text-amber-300'
                        : 'bg-signal-strong/10 border border-signal-strong/30 text-signal-strong'
                    }`}
                    title={`Python ${build.python} · ${build.frozen ? 'compiled sidecar' : 'running from source'}`
                      + `\nBuilt: ${stamp}`
                      + `\nRevision: ${rev}`
                      + (dirty ? '\n\nBuilt from a working tree with uncommitted changes, so the revision does not identify it exactly.' : '')
                      + (build.frozen ? '\n\nIf this is older than your last change to engine/, rebuild the sidecar — the running code is not the code you edited.' : '')}
                  >
                    ENGINE: {build.frozen ? 'BUILD' : 'SOURCE'} {stamp.slice(0, 16)}
                  </span>
                );
              })()}
              <span className="px-2 py-1 bg-risk-high/10 border border-risk-high/30 rounded text-[9px] font-tactical text-risk-high tracking-widest">GIS: MAPLIBRE-GL</span>
            </div>

            <div className="text-[11px] text-gray-400 font-mono leading-relaxed border-t border-space-500/20 pt-5 w-full space-y-3">
              <p>
                <strong className="text-neon-400 font-tactical tracking-wide">LOCKON EWAC</strong> is an advanced agentic network warfare and threat intelligence platform designed for deep reconnaissance and tactical auditing.
              </p>
              <p>
                Operating strictly off-grid, it provides high-fidelity, real-time spatial awareness across <strong>2.4GHz, 5GHz, and 6GHz</strong> 802.11 environments. The system incorporates an autonomous offensive kill-chain—featuring WPS auditing, PMKID capture, and offline Hashcat integration—engineered for advanced red team operations.
              </p>
              <p className="text-risk-high text-[10px] mt-2 border-l-2 border-risk-high pl-2">
                AUTHORIZED USE ONLY. OPERATOR DISCRETION IS STRICTLY ADVISED.
              </p>
            </div>
          </div>
        </div>

        {/* ─────────────────────── HARDWARE READINESS ───────────────────────
            The most consequential panel on this page. A handshake capture on an
            adapter that cannot enter monitor mode returns nothing, and "nothing"
            is indistinguishable from "the target is secure" — that is how this
            tool could produce a confidently wrong report. So what the hardware
            cannot do is stated up front, per feature, with the reason. */}
        <div className={`glass-card p-6 mb-6 border-l-2 ${
          !caps ? 'border-l-space-500'
            : caps.unavailable_features.length === 0 && !(caps.unconfirmed_features?.length) ? 'border-l-signal-strong'
            : 'border-l-risk-high'
        }`}>
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0" /><path d="M1.42 9a16 16 0 0 1 21.16 0" /><path d="M8.53 16.11a6 6 0 0 1 6.95 0" /><line x1="12" y1="20" x2="12.01" y2="20" /></svg>
              Hardware Readiness (802.11)
            </h3>
            <div className="flex items-center gap-2">
              {/* Three states, not two. A feature that can start but whose
                  precondition was never verified (the WPS scan without confirmed
                  monitor mode) is not "available": counting it so made this read
                  ALL AVAILABLE on rigs where that scan could see nothing. */}
              {caps && (() => {
                const blocked = caps.unavailable_features.length;
                const unconfirmed = caps.unconfirmed_features?.length ?? 0;
                return (
                  <span data-testid="capability-headline" className={`px-2 py-0.5 rounded text-[9px] font-tactical tracking-wider border ${
                    blocked === 0 && unconfirmed === 0
                      ? 'bg-signal-strong/10 border-signal-strong/40 text-signal-strong'
                      : 'bg-risk-high/10 border-risk-high/40 text-risk-high'
                  }`}>
                    {blocked > 0 ? `${blocked} BLOCKED`
                      : unconfirmed > 0 ? `${unconfirmed} UNCONFIRMED`
                      : 'ALL AVAILABLE'}
                  </span>
                );
              })()}
              <button
                onClick={() => engineIPC.send('check_capabilities', {
                  interface_name: config.interfaceName || null,
                }).catch(console.error)}
                disabled={!connected}
                className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase disabled:opacity-40"
              >
                Re-probe
              </button>
            </div>
          </div>

          {!caps ? (
            <div className="text-xs font-mono text-gray-500">
              {connected ? 'Probing hardware capability…' : 'Engine offline — capability is unknown.'}
            </div>
          ) : (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">
                {[
                  { label: 'NPCAP DRIVER', ok: caps.npcap.available, detail: caps.npcap.available === null ? caps.npcap.note : (caps.npcap.available ? (caps.npcap.service_state || 'present') : 'not installed') },
                  { label: 'RAW L2 SOCKET', ok: caps.raw_socket.available, detail: caps.raw_socket.available ? 'available' : (caps.raw_socket.error || 'unavailable') },
                  { label: 'ELEVATED', ok: caps.elevated, detail: caps.elevated ? 'administrator' : 'standard user' },
                  { label: 'MONITOR MODE', ok: caps.monitor_mode.supported, detail: caps.monitor_mode.supported === null
                      ? 'cannot be confirmed'
                      : caps.monitor_mode.source === 'driver'
                        ? `driver reports: ${(caps.monitor_mode.modes ?? []).join(', ') || 'nothing'}`
                        : (caps.monitor_mode.supported ? 'supported' : (caps.monitor_mode.reason || 'unsupported')) },
                ].map(item => (
                  <div key={item.label} className="p-3 bg-space-800/50 rounded border border-space-500/10">
                    <div className="text-[10px] text-gray-500 font-mono mb-1">{item.label}</div>
                    <div className="flex items-center gap-2">
                      <div className={`w-2 h-2 rounded-full shrink-0 ${
                        item.ok === true ? 'bg-signal-strong'
                          : item.ok === false ? 'bg-risk-critical'
                          : 'bg-risk-high'
                      }`} />
                      <span className={`text-[10px] font-tactical ${
                        item.ok === true ? 'text-signal-strong' : item.ok === false ? 'text-risk-critical' : 'text-risk-high'
                      }`}>
                        {item.ok === true ? 'YES' : item.ok === false ? 'NO' : 'UNKNOWN'}
                      </span>
                    </div>
                    <div className="text-[9px] font-mono text-gray-600 mt-1 leading-tight">{item.detail}</div>
                  </div>
                ))}
              </div>

              {/* Monitor mode is reported as unknown rather than guessed at, and
                  the reason is spelled out — a confident wrong answer here is the
                  whole problem this panel exists to prevent. */}
              {caps.monitor_mode.note && (
                <div className="text-[10px] font-mono text-risk-high bg-risk-high/10 border border-risk-high/30 rounded px-3 py-2 mb-4 leading-relaxed">
                  {caps.monitor_mode.note}
                </div>
              )}

              <div className="space-y-1.5">
                {Object.entries(caps.features).map(([name, f]) => {
                  const unconfirmed = f.ready && f.confirmed === false;
                  return (
                  <div key={name} className={`flex items-start gap-3 px-3 py-2 rounded border text-[10px] font-mono ${
                    !f.ready ? 'bg-risk-critical/5 border-risk-critical/30'
                      : unconfirmed ? 'bg-risk-high/5 border-risk-high/30'
                      : 'bg-space-900/50 border-space-500/20'
                  }`}>
                    <span className={`shrink-0 w-20 font-tactical tracking-wider ${
                      !f.ready ? 'text-risk-critical' : unconfirmed ? 'text-risk-high' : 'text-signal-strong'
                    }`}>
                      {!f.ready ? 'BLOCKED' : unconfirmed ? 'UNCONFIRMED' : 'READY'}
                    </span>
                    <span className="shrink-0 w-40 text-gray-300 uppercase">{name.replace(/_/g, ' ')}</span>
                    <span className="text-gray-600 flex-1 leading-tight">
                      Requires {f.requires}.
                      {!f.ready && (f.blocked_by ?? f.caveat) && <span className="text-risk-high"> {f.blocked_by ?? f.caveat}</span>}
                      {f.ready && f.caveat && <span className="text-risk-high/70"> {f.caveat}</span>}
                      {f.note && <span className="text-gray-500"> {f.note}</span>}
                    </span>
                  </div>
                  );
                })}
              </div>

              {caps.npcap.hint && (
                <div className="text-[10px] font-mono text-gray-400 mt-3 px-3 py-2 bg-space-800/50 rounded border border-space-500/20">
                  {caps.npcap.hint}
                </div>
              )}
            </>
          )}
        </div>

        {/* ─────────────────────────── LOCAL DATA ───────────────────────────
            Three things this machine carries offline, and how current each is.

            They were three full-width cards, each about 400px tall for four to
            six short facts. The page has no width constraint, so on a 1920px
            display that is a slab nearly 1900px wide holding a two-character
            entry count, and the three together came to roughly 1,200px of mostly
            nothing. Constraining the content to a reading column — the first
            attempt — made it worse: the values lined up and the emptiness beside
            them became the obvious thing on the screen. The container was wrong.

            They are also one subject. "What does this rig hold, how old is it,
            and what can I do about it" is a single question, and a row answers it
            in the shape a wide viewport is actually good for.

            Every qualification the three cards carried is still here, under the
            row it belongs to. The rewrite was about the container; what each one
            is allowed to claim is unchanged. */}
        <div className="glass-card p-6 mb-6">
          <div className="flex items-center justify-between mb-2 border-b border-space-500/20 pb-3">
            <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-neon-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <ellipse cx="12" cy="5" rx="9" ry="3" /><path d="M3 5v14a9 3 0 0 0 18 0V5" /><path d="M3 12a9 3 0 0 0 18 0" />
              </svg>
              Local Data
            </h3>
            <span className="text-[10px] font-mono text-gray-600">carried on this machine, used with no network</span>
          </div>

          {/* ── CVE snapshot ── */}
          <DataRow
            name="CVE intelligence"
            badge={cveInfo ? (cveInfo.age_days != null ? `${cveInfo.age_days} DAYS OLD` : 'AGE UNKNOWN') : null}
            tone={cveInfo?.stale ? 'warn' : cveInfo ? 'ok' : 'idle'}
            facts={!cveInfo ? (connected ? 'Reading provenance…' : 'Engine offline.') : (
              <>
                {cveInfo.entry_count.toLocaleString('en-US')} CVEs{cveInfo.product_count ? ` across ${cveInfo.product_count} products` : ''} · {
                  /*
                    Three origins, not two. A downloaded snapshot is merged *over*
                    the seed rather than replacing it, so `snapshot+seed` is the
                    normal state after an update — testing only for 'snapshot'
                    reported that as "built-in seed" and hid the update entirely.
                  */
                  cveInfo.origin === 'snapshot+seed' ? 'snapshot + built-in seed'
                    : cveInfo.origin === 'snapshot' ? 'downloaded snapshot'
                      : 'built-in seed'
                }
                <span className="text-gray-600"> · generated {dayLabel(cveInfo.generated_at)}</span>
              </>
            )}
            action={
              <button
                onClick={() => {
                  setCveUpdating(true);
                  engineIPC.send('update_cve_db').catch(err => {
                    setCveUpdating(false);
                    setCveMessage(`Update could not start: ${err}`);
                  });
                }}
                disabled={!connected || cveUpdating}
                className="text-[10px] px-2 py-1 rounded bg-neon-600/20 text-neon-400 hover:bg-neon-600/40 border border-neon-500/30 font-tactical uppercase disabled:opacity-40"
              >
                {cveUpdating ? 'Updating…' : 'Update now'}
              </button>
            }
          >
            {cveInfo?.stale && (
              <RowCallout tone="warn">
                This data is older than {cveInfo.stale_after_days ?? 30} days. Findings still reflect
                real issues, but only ones known as of the date above. The report states this age so a
                reader can judge it — update before going out if you have a connection.
              </RowCallout>
            )}
            {cveInfo && <RowNote>{cveInfo.coverage_note}</RowNote>}
            {cveUpdateProgress && <p className="text-[10px] font-mono text-neon-400">{cveUpdateProgress}</p>}
            {cveMessage && <p className="text-[10px] font-mono text-gray-300">{cveMessage}</p>}
          </DataRow>

          {/* ── Offline basemap ── */}
          <DataRow
            name="Offline basemap"
            badge={basemapError ? 'UNREADABLE'
              : !basemap ? null
                : !basemap.installed ? 'NOT INSTALLED'
                  : !basemapCoverageInfo ? 'UNREADABLE'
                    : basemapStateNow}
            tone={basemapError ? 'bad'
              : !basemap?.installed ? 'idle'
                : !basemapCoverageInfo || basemapStateNow !== 'READY' ? 'warn' : 'ok'}
            facts={basemapError ? basemapError : !basemap ? 'Reading…' : (() => {
              if (!basemap.installed) return 'no archive — the offline map is a flat grid';
              if (!basemapCoverageInfo) return 'present, but its header did not parse';
              /*
                The bounds in words rather than in storage order. This printed
                `11.22, 43.75, 11.29, 43.79` — four bare floats with nothing
                saying which was which, for a figure whose only job is to answer
                "does this cover where I am working".
              */
              const box = describeBounds(basemapCoverageInfo.bounds);
              return (
                <>
                  {/* The size is a fact about the file, so it lives here, not in the badge. */}
                  {Math.max(1, Math.round((basemap.size_bytes ?? 0) / 1048576)).toLocaleString('en-US')} MB · z{basemapCoverageInfo.minZoom}–z{basemapCoverageInfo.maxZoom}
                  {box.extent && <> · {box.extent}</>}
                  <span className="text-gray-600"> · {box.lon}, {box.lat}</span>
                </>
              );
            })()}
            action={
              <>
                <button
                  data-testid="basemap-open-folder"
                  onClick={() => {
                    setBasemapFolderError(null);
                    openBasemapFolder().catch(e => setBasemapFolderError(`The folder could not be opened: ${errText(e)}.`));
                  }}
                  title="Open the folder the archive goes in. Put a file named basemap.pmtiles there, then press Re-check."
                  className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase"
                >
                  Open folder
                </button>
                <button
                  onClick={() => { void refreshBasemap(); }}
                  className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase"
                >
                  Re-check
                </button>
              </>
            }
          >
            {basemapCoverageInfo && basemapStateNow !== 'READY' && basemapCover && (
              <RowCallout tone="warn">
                {basemapStateNow === 'OUT OF AREA'
                  ? <>None of your last {basemapCover.total} surveys lies inside this archive. Offline, the map there will be a plain background with no roads or place names. </>
                  : <>This archive covers {basemapCover.covered} of your last {basemapCover.total} surveys; offline, the others will have no roads or place names. </>}
                Install an extract of the area you work in.
              </RowCallout>
            )}
            {basemapFolderError && <RowCallout tone="bad">{basemapFolderError}</RowCallout>}
            {basemap && <RowNote title={basemap.path}><span className="break-all">{basemap.path}</span></RowNote>}
            {basemap?.installed && !basemapCoverageInfo && !basemapError && (
              <RowCallout tone="warn">
                A file is present but its header could not be read, so it is not being used. An archive
                whose header will not parse is worse than none — every tile request would fail — so the
                flat grid is shown instead. Check that the file is a PMTiles v3 archive and was copied whole.
              </RowCallout>
            )}
            {basemap && !basemap.installed && (
              <RowNote>
                Press Open folder, put a PMTiles v3 archive there named basemap.pmtiles, and press Re-check.
                An extract of the area you work in is a few megabytes; the whole planet is tens of
                gigabytes. See docs/INSTALL.md for how to produce one.
              </RowNote>
            )}
            {basemap?.installed && basemapCoverageInfo && (
              <RowNote>
                Used automatically whenever the remote basemap is unreachable. The area outside those
                bounds is drawn as plain background, which is the edge of the data rather than a map that
                failed to load.
              </RowNote>
            )}
          </DataRow>

        </div>

        {/* ─────────────────────────── ENGINE LOG ─────────────────────────── */}
        <div className="glass-card p-6 mb-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="16" y1="13" x2="8" y2="13" /><line x1="16" y1="17" x2="8" y2="17" /></svg>
              Engine Log
            </h3>
            <button
              onClick={() => engineIPC.send('get_engine_log', { lines: 300 }).catch(console.error)}
              disabled={!connected}
              className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase disabled:opacity-40"
            >
              Load log
            </button>
          </div>
          {engineLog ? (
            <>
              <div className="text-[9px] font-mono text-gray-600 mb-2 break-all">{engineLog.path}</div>
              <div className="bg-space-950 border border-space-500/20 rounded p-3 max-h-64 overflow-y-auto font-mono text-[9px] leading-relaxed">
                {engineLog.lines.length === 0
                  ? <span className="text-gray-600">Log file is empty.</span>
                  : engineLog.lines.map((line, i) => (
                      <div key={i} className={
                        line.includes('CRITICAL') || line.includes('ERROR') ? 'text-risk-critical'
                          : line.includes('WARNING') ? 'text-risk-high'
                          : 'text-gray-400'
                      }>{line}</div>
                    ))}
              </div>
            </>
          ) : (
            <div className="text-xs font-mono text-gray-500">
              The engine now writes a rotating log file. Load it here when something went wrong in the
              field — previously failures left no artifact at all.
            </div>
          )}
        </div>

        {/* Live Diagnostics */}
        <div className="glass-card p-6 mb-6 border-l-2 border-l-neon-500">
          <h3 className="text-xs font-semibold text-neon-400 text-tactical tracking-wider mb-4 uppercase flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-neon-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12" /></svg>
              Live System Diagnostics
            </h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="p-3 bg-space-800/50 rounded border border-space-500/10">
              <div className="text-[10px] text-gray-500 font-mono mb-1">ENGINE UPLINK</div>
              <div className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full ${connected ? 'bg-signal-strong' : 'bg-risk-critical animate-pulse'}`} />
                <span className={`text-sm font-mono ${connected ? 'text-white' : 'text-risk-critical'}`}>{connected ? 'ONLINE' : 'OFFLINE'}</span>
              </div>
            </div>

            <div className="p-3 bg-space-800/50 rounded border border-space-500/10">
              <div className="text-[10px] text-gray-500 font-mono mb-1">WI-FI ADAPTER</div>
              <div className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full ${wifiReady ? 'bg-signal-strong' : 'bg-risk-high animate-pulse'}`} />
                <span className={`text-sm font-mono ${wifiReady ? 'text-white' : 'text-risk-high'}`}>{wifiReady ? 'READY' : 'SEARCHING'}</span>
              </div>
            </div>

            <div className="p-3 bg-space-800/50 rounded border border-space-500/10">
              <div className="text-[10px] text-gray-500 font-mono mb-1">SATELLITE FIX</div>
              <div className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full ${gpsLocked ? 'bg-signal-strong' : 'bg-gray-600'}`} />
                <span className="text-sm text-white font-mono">{gpsLocked ? 'LOCKED' : 'NO FIX'}</span>
              </div>
            </div>

            <div className="p-3 bg-space-800/50 rounded border border-space-500/10">
              <div className="text-[10px] text-gray-500 font-mono mb-1">FIRMWARE</div>
              <div className="flex items-center gap-2">
                <span className="text-sm text-gray-300 font-mono">v{APP_VERSION}</span>
              </div>
            </div>
          </div>

          {runtimeNotice && (
            <div className="mt-4 flex items-start justify-between gap-3 rounded border border-risk-high/40 bg-risk-high/10 p-3">
              <div className="text-[11px] font-mono text-risk-high leading-relaxed">{runtimeNotice}</div>
              <button onClick={() => setRuntimeNotice(null)} className="text-[9px] font-tactical text-gray-500 hover:text-gray-300 shrink-0">DISMISS</button>
            </div>
          )}
        </div>

        {/* Hardware Configuration */}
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
                  one that is — until then Passive SIGINT and the WPS scan are checked against an adapter that is not there.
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
                    value={config.comPort}
                    onChange={(e) => updateConfig({ comPort: e.target.value })}
                    className="appearance-none bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 pr-10 text-sm font-mono w-full focus:outline-none focus:border-space-500/50 transition-colors"
                  >
                    <option value="COM3" disabled>Select Serial Port...</option>
                    {comPorts.map(port => (
                      <option key={port.device} value={port.device}>{port.device} - {port.description}</option>
                    ))}
                    {comPorts.length === 0 && <option value={config.comPort}>{config.comPort} (Manual Entry)</option>}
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
                <label className="block text-sm text-gray-200 font-medium font-tactical tracking-wide">SIMULATION OVERRIDE</label>
                <span className="text-[10px] text-gray-500 font-mono">Drive a scenario instead of the radio: {simulation ? simulation.ap_count : 11} access points along a route, so a report can be rehearsed before the field.</span>
              </div>
              <button
                onClick={() => updateConfig({ emulateHardware: !config.emulateHardware })}
                className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors focus:outline-none border border-space-500/20 ${config.emulateHardware ? 'bg-neon-600 border-neon-500' : 'bg-space-800'}`}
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
                      <span className="text-gray-300 w-[112px] shrink-0 truncate">{ap.ssid || '<hidden>'}</span>
                      <span className={`w-[42px] shrink-0 ${ap.encryption === 'OPEN' || ap.encryption === 'WEP' ? 'text-risk-critical' : 'text-gray-400'}`}>
                        {ap.encryption}
                      </span>
                      <span className="text-gray-600 truncate">{ap.note}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Report — who prepared it. Printed as PREPARED BY on the cover and stored
            as `exported_by` on the export record; left empty, the cover says NOT
            RECORDED rather than inventing a name. */}
        <div className="glass-card p-6 mb-6">
          <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="16" y1="13" x2="8" y2="13" /><line x1="16" y1="17" x2="8" y2="17" /></svg>
              Report
            </h3>
          <label htmlFor="operator-name" className="block text-xs text-neon-400 font-mono mb-2">PREPARED BY</label>
          <input
            id="operator-name"
            data-testid="operator-name"
            type="text"
            maxLength={120}
            value={config.operatorName ?? ''}
            onChange={(e) => updateConfig({ operatorName: e.target.value })}
            placeholder="Name, team or organisation"
            className="w-full bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 text-sm font-mono placeholder-gray-600 focus:outline-none focus:border-space-500/50 transition-colors"
          />
          <p className="text-[10px] text-gray-500 font-mono mt-2">
            Printed on the cover of every report exported from now on, and stored as who exported it. Left empty, the cover says NOT RECORDED. Kept on this machine only.
          </p>
        </div>

        {/* Visual Preferences */}
        <div className="glass-card p-6 mb-6">
          <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="13.5" cy="6.5" r=".5" /><circle cx="17.5" cy="10.5" r=".5" /><circle cx="8.5" cy="7.5" r=".5" /><circle cx="6.5" cy="12.5" r=".5" /><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z" /></svg>
              Visual Preferences
            </h3>

          <div>
            <label className="block text-xs text-neon-400 font-mono mb-3">EGO VEHICLE (MAP AVATAR)</label>
            <div className="flex gap-4 overflow-x-auto no-scrollbar pb-2">
              {VEHICLES.map(v => (
                <button
                  key={v.id}
                  onClick={() => setEgoVehicle(v.id)}
                  className={`flex flex-col items-center flex-shrink-0 p-3 w-32 rounded border transition-all ${egoVehicle === v.id ? 'bg-space-800 border-neon-500' : 'bg-space-900 border-space-500/30 hover:bg-space-800/80 hover:border-space-500/50'}`}
                >
                  <div className="w-12 h-12 bg-space-950 rounded mb-3 border border-space-500/10 flex items-center justify-center p-2">
                    <img
                      src={`/map/vehicles/${v.id}`}
                      alt={v.name}
                      onError={(e) => {
                        // Fallback placeholder logic
                        (e.target as HTMLImageElement).src = 'data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><path d="M5 21l3-11h8l3 11M3 21h18M12 10v11"/></svg>';
                      }}
                      className="w-full h-full object-contain"
                      style={{ filter: egoVehicle === v.id ? 'none' : 'grayscale(100%) opacity(40%)' }}
                    />
                  </div>
                  <span className={`text-[10px] font-tactical tracking-wider break-words text-center ${egoVehicle === v.id ? 'text-neon-400' : 'text-gray-500'}`}>{v.name}</span>
                </button>
              ))}
            </div>
            <p className="text-[10px] text-gray-500 font-mono mt-2">Select the tactical indicator shown on the war-driving map.</p>
          </div>
        </div>

        {/* Geospatial & Map Configuration */}
        <div className="glass-card p-6 mb-6 border-l-2 border-l-neon-500">
          <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z" /><circle cx="12" cy="10" r="3" /></svg>
              Geospatial Configuration
            </h3>

          <div className="space-y-6">
            {/* Map Style */}
            <div>
              <label className="block text-xs text-neon-400 font-mono mb-3">MAP STYLE</label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <button
                  onClick={() => updateConfig({ mapStyle: 'DARK' })}
                  className={`relative p-4 rounded border text-left transition-all duration-300 overflow-hidden group ${config.mapStyle === 'DARK' ? 'bg-space-800 border-neon-500' : 'bg-space-900 border-space-500/30 hover:border-space-500/60 hover:-translate-y-1'}`}
                >
                  {/* Active Indicator */}
                  {config.mapStyle === 'DARK' && (
                    <div className="absolute top-3 right-3 flex items-center gap-1.5 z-20">
                      <div className="w-1.5 h-1.5 rounded-full bg-neon-400 animate-pulse" />
                      <span className="text-[9px] font-tactical text-neon-400 tracking-widest">ACTIVE</span>
                    </div>
                  )}

                  <div className="relative z-10 flex items-center gap-3 mb-2">
                    <svg xmlns="http://www.w3.org/2000/svg" className={`w-5 h-5 ${config.mapStyle === 'DARK' ? 'text-neon-400' : 'text-gray-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>
                    <div className={`text-sm font-tactical tracking-wider ${config.mapStyle === 'DARK' ? 'text-white' : 'text-gray-300'}`}>DARK MATTER</div>
                  </div>
                  <div className="relative z-10 text-[10px] text-gray-500 font-mono">High-contrast tactical dark mode. Optimal for night ops and low-light field conditions.</div>
                </button>

                <button
                  onClick={() => updateConfig({ mapStyle: 'SATELLITE', enable3DBuildings: false })}
                  className={`relative p-4 rounded border text-left transition-all duration-300 overflow-hidden group ${config.mapStyle === 'SATELLITE' ? 'bg-space-800 border-neon-500' : 'bg-space-900 border-space-500/30 hover:border-space-500/60 hover:-translate-y-1'}`}
                >
                  {/* Active Indicator */}
                  {config.mapStyle === 'SATELLITE' && (
                    <div className="absolute top-3 right-3 flex items-center gap-1.5 z-20">
                      <div className="w-1.5 h-1.5 rounded-full bg-neon-400 animate-pulse" />
                      <span className="text-[9px] font-tactical text-neon-400 tracking-widest">ACTIVE</span>
                    </div>
                  )}

                  <div className="relative z-10 flex items-center gap-3 mb-2">
                    <svg xmlns="http://www.w3.org/2000/svg" className={`w-5 h-5 ${config.mapStyle === 'SATELLITE' ? 'text-neon-400' : 'text-gray-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10" /><line x1="2" y1="12" x2="22" y2="12" /><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" /></svg>
                    <div className={`text-sm font-tactical tracking-wider ${config.mapStyle === 'SATELLITE' ? 'text-white' : 'text-gray-300'}`}>ORBITAL IMAGERY</div>
                  </div>
                  <div className="relative z-10 text-[10px] text-gray-500 font-mono">High-resolution satellite view. Essential for physical target recon and structure identification.</div>
                </button>
              </div>

              {/* Live Preview Pane */}
              <div className="mt-4 rounded border border-space-500/30 overflow-hidden bg-space-950 relative">
                <img
                  src={`/map/style-previews/${config.mapStyle === 'SATELLITE' ? 'orbital_imagery.svg' : (config.enable3DBuildings ? 'dark_matter-3D.svg' : 'dark_matter.svg')}`}
                  alt="Map Preview"
                  className="w-full h-auto object-contain transition-opacity duration-500"
                />
                <div className="absolute top-2 left-2 px-2 py-1 bg-space-900/80 backdrop-blur text-[9px] font-tactical text-gray-400 rounded tracking-widest border border-space-500/20">
                  LIVE PREVIEW
                </div>
              </div>

              <div className="mt-5 flex items-start gap-2 text-space-400 px-1">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 mt-0.5 shrink-0 text-neon-500/70" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>
                <div className="text-[10px] font-mono leading-relaxed">
                  <span className="text-neon-400 font-tactical mr-1">ENGINE OPTIMIZATION NOTE:</span>
                  This preview is a visual representation. The active MapLibre rendering engine employs custom tile pruning, dynamic label filtering, and texture optimization to ensure maximum WebGL performance and UI responsiveness during operations.
                </div>
              </div>
            </div>

            {/* Map Toggles */}
            <div className="flex flex-col gap-5 pt-6 border-t border-space-500/10">
              <div className={`flex items-center justify-between group transition-opacity ${config.mapStyle === 'SATELLITE' ? 'opacity-50 pointer-events-none' : ''}`}>
                <div className="flex items-start gap-3">
                  <div className={`p-2 rounded mt-0.5 transition-colors ${config.enable3DBuildings ? 'bg-neon-500/20 text-neon-400' : 'bg-space-800 text-gray-500 group-hover:text-gray-400'}`}>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                  </div>
                  <div>
                    <label className={`block text-sm font-medium font-tactical tracking-wide transition-colors ${config.enable3DBuildings ? 'text-white' : 'text-gray-400'}`}>3D TERRAIN & BUILDINGS</label>
                    <span className="text-[10px] text-gray-500 font-mono">
                      {config.mapStyle === 'SATELLITE' ? 'Not available in Orbital Imagery mode.' : 'Extrude 3D building geometry when zooming in.'}
                    </span>
                  </div>
                </div>

                {/* Tactical Segmented Switch */}
                <button
                  disabled={config.mapStyle === 'SATELLITE'}
                  onClick={() => updateConfig({ enable3DBuildings: !config.enable3DBuildings })}
                  className="flex rounded overflow-hidden border border-space-500/30 text-[10px] font-tactical tracking-widest shrink-0"
                >
                  <div className={`px-4 py-1.5 transition-colors ${!config.enable3DBuildings ? 'bg-space-700 text-gray-300' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>OFF</div>
                  <div className={`px-4 py-1.5 transition-all ${config.enable3DBuildings ? 'bg-neon-600 text-space-950' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>ON</div>
                </button>
              </div>

              <div className="flex items-center justify-between group">
                <div className="flex items-start gap-3">
                  <div className={`p-2 rounded mt-0.5 transition-colors ${config.enableHeatmap ? 'bg-risk-high/20 text-risk-high' : 'bg-space-800 text-gray-500 group-hover:text-gray-400'}`}>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"></path></svg>
                  </div>
                  <div>
                    <label className={`block text-sm font-medium font-tactical tracking-wide transition-colors ${config.enableHeatmap ? 'text-white' : 'text-gray-400'}`}>HEATMAP RENDERER</label>
                    <span className="text-[10px] text-gray-500 font-mono">Density of <span className="text-gray-400">estimated transmitter positions</span>, shaded by their latest reading — not signal measured along the route. Shrinks the markers and hides the uncertainty rings beneath it.</span>
                  </div>
                </div>

                {/* Tactical Segmented Switch */}
                <button
                  onClick={() => updateConfig({ enableHeatmap: !config.enableHeatmap })}
                  className="flex rounded overflow-hidden border border-space-500/30 text-[10px] font-tactical tracking-widest shrink-0"
                >
                  <div className={`px-4 py-1.5 transition-colors ${!config.enableHeatmap ? 'bg-space-700 text-gray-300' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>OFF</div>
                  <div className={`px-4 py-1.5 transition-all ${config.enableHeatmap ? 'bg-risk-high text-space-950' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>ON</div>
                </button>
              </div>

            </div>
          </div>
        </div>

        {/* RF Tuning */}
        <div className="glass-card p-6 mb-6">
          <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="4" y1="21" x2="4" y2="14" /><line x1="4" y1="10" x2="4" y2="3" /><line x1="12" y1="21" x2="12" y2="12" /><line x1="12" y1="8" x2="12" y2="3" /><line x1="20" y1="21" x2="20" y2="16" /><line x1="20" y1="12" x2="20" y2="3" /><line x1="1" y1="14" x2="7" y2="14" /><line x1="9" y1="8" x2="15" y2="8" /><line x1="17" y1="16" x2="23" y2="16" /></svg>
              RF Tuning
            </h3>

          <div>
            <div className="flex justify-between items-end mb-2">
              <label className="block text-xs text-neon-400 font-mono">SCAN INTERVAL LATENCY</label>
              <span className="text-xs font-mono text-white bg-space-800 px-2 py-0.5 rounded border border-space-500/20">
                {config.scanInterval.toFixed(1)}s
              </span>
            </div>
            <input
              type="range"
              min="1.0" max="10.0" step="0.5"
              value={config.scanInterval}
              onChange={(e) => updateConfig({ scanInterval: parseFloat(e.target.value) })}
              className="w-full accent-neon-500 h-1.5 bg-space-800 rounded-lg appearance-none cursor-pointer"
            />
            <div className="flex justify-between text-[10px] text-gray-600 font-mono mt-1.5">
              <span>More Aggressive (1s)</span>
              <span>More Stealthy (10s)</span>
            </div>
          </div>

          {/* AP Location Method */}
          <div className="pt-5 border-t border-space-500/10">
            <label className="block text-xs text-neon-400 font-mono mb-3">AP LOCATION METHOD</label>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <button
                onClick={() => updateConfig({ locationMethod: 'bayesian_grid' })}
                className={`p-4 rounded border text-left transition-all relative overflow-hidden ${config.locationMethod === 'bayesian_grid'
                  ? 'bg-space-800 border-risk-high'
                  : 'bg-space-900 border-space-500/30 hover:border-space-500/50'
                  }`}
              >
                <div className="absolute top-0 right-0 px-2 py-0.5 bg-signal-strong/20 text-[8px] font-tactical text-signal-strong border-b border-l border-signal-strong/50 rounded-bl tracking-wider">RECOMMENDED</div>
                <div className="flex items-center gap-2 mb-2">
                  <div className={`w-2 h-2 rounded-full ${config.locationMethod === 'bayesian_grid' ? 'bg-risk-high animate-pulse' : 'bg-gray-600'}`} />
                  <span className={`text-xs font-tactical tracking-wider ${config.locationMethod === 'bayesian_grid' ? 'text-risk-high' : 'text-gray-400'}`}>LIKELIHOOD GRID</span>
                </div>
                <p className="text-[10px] text-gray-500 font-mono leading-relaxed">
                  Searches a grid for the position that best explains every RSSI reading, so it can place a transmitter <span className="text-gray-300">off</span> the surveyed path. Most accurate of the three on every route measured, and the only one that still works from a single straight pass. Reports an error radius in metres, and flags a mirrored candidate when the route cannot rule one out.
                </p>
              </button>

              <button
                onClick={() => updateConfig({ locationMethod: 'weighted_centroid' })}
                className={`p-4 rounded border text-left transition-all ${config.locationMethod === 'weighted_centroid'
                  ? 'bg-space-800 border-signal-strong'
                  : 'bg-space-900 border-space-500/30 hover:border-space-500/50'
                  }`}
              >
                <div className="flex items-center gap-2 mb-2">
                  <div className={`w-2 h-2 rounded-full ${config.locationMethod === 'weighted_centroid' ? 'bg-signal-strong' : 'bg-gray-600'}`} />
                  <span className={`text-xs font-tactical tracking-wider ${config.locationMethod === 'weighted_centroid' ? 'text-signal-strong' : 'text-gray-400'}`}>TRACK POSITION</span>
                </div>
                <p className="text-[10px] text-gray-500 font-mono leading-relaxed">
                  Average of the sighting positions, weighted by <span className="text-gray-300">inverse modelled range</span>. The result is a blend of points you drove through, so it <span className="text-gray-300">cannot leave the path</span> — measured off-track displacement is 0 m. It states <span className="text-gray-300">no uncertainty radius and no second candidate</span>, so the map will say so for every access point while this is selected. Use it as a sanity baseline, not as a transmitter fix.
                </p>
              </button>

              <button
                onClick={() => updateConfig({ locationMethod: 'trilateration' })}
                className={`p-4 rounded border text-left transition-all ${config.locationMethod === 'trilateration'
                  ? 'bg-space-800 border-[#ff00ff]'
                  : 'bg-space-900 border-space-500/30 hover:border-space-500/50'
                  }`}
              >
                <div className="flex items-center gap-2 mb-2">
                  <div className={`w-2 h-2 rounded-full ${config.locationMethod === 'trilateration' ? 'bg-[#ff00ff]' : 'bg-gray-600'}`} />
                  <span className={`text-xs font-tactical tracking-wider ${config.locationMethod === 'trilateration' ? 'text-[#ff00ff]' : 'text-gray-400'}`}>MULTILATERATION</span>
                </div>
                <p className="text-[10px] text-gray-500 font-mono leading-relaxed">
                  Least-squares fit of the ranges implied by the path loss model, solved to convergence. Can leave the path, but it is the hungriest option: it needs more sightings than the others and a route with real shape before it beats the grid. Reports an error radius, and on a straight pass <span className="text-gray-300">both candidate positions and the distance between them</span> — the radius is widened to reach the second one, so expect a large number there rather than a tight one.
                </p>
              </button>
            </div>

            {/*
              The selected method, demonstrated rather than described. It runs
              the real estimator over a synthetic drive, so the panel cannot
              drift away from the code the way a drawn illustration would.
            */}
            <LocalizationPreview method={config.locationMethod} />

            {/* Survey geometry: what the route shape does to the answer. */}
            <div className="mt-5 p-4 rounded border border-space-500/30 bg-space-900/60">
              <div className="flex items-center gap-2 mb-2">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-neon-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 18 9 6l6 12 6-12" /></svg>
                <span className="text-xs font-tactical tracking-wider text-neon-400">SURVEY GEOMETRY</span>
              </div>

              <p className="text-[10px] text-gray-500 font-mono leading-relaxed mb-3">
                With every sighting on one straight line, the fit is symmetric about that line: an AP 40 m left and an AP 40 m right explain the measurements equally well, and <span className="text-gray-300">no algorithm can tell which side it is on</span>. Driving the same street again makes it worse, not better — a second pass only reinforces the symmetry. One turn resolves it.
              </p>

              <div className="border border-space-500/20 rounded overflow-hidden mb-3">
                <div className="grid grid-cols-[1fr_auto_auto] gap-x-4 px-3 py-1.5 bg-space-800/70 text-[9px] font-tactical tracking-wider text-gray-500">
                  <span>ROUTE DRIVEN</span>
                  <span className="text-right">MEDIAN ERR</span>
                  <span className="text-right">WRONG SIDE</span>
                </div>
                {GEOMETRY_TRIALS.map(trial => (
                  <div
                    key={trial.route}
                    className="grid grid-cols-[1fr_auto_auto] gap-x-4 px-3 py-1.5 text-[10px] font-mono border-t border-space-500/10"
                  >
                    <span className={trial.good ? 'text-gray-300' : 'text-gray-500'}>{trial.route}</span>
                    <span className="text-right text-gray-400">{trial.error}</span>
                    <span className={`text-right ${trial.good ? 'text-signal-strong' : 'text-risk-high'}`}>{trial.wrongSide}</span>
                  </div>
                ))}
              </div>

              <p className="text-[10px] text-gray-500 font-mono leading-relaxed mb-3">
                <span className="text-gray-300 font-tactical tracking-wider mr-2">SO:</span>
                Turn a corner, run a parallel street, or loop the block. Any leg that leaves the line is worth more than another pass along it. Figures are from a simulated AP 40 m off a 300 m road, five noise seeds per route.
              </p>

              {/* Live read on the current route, from the recorded GPS path. */}
              <div className="pt-3 border-t border-space-500/10 flex gap-2 items-start">
                <div className={`w-2 h-2 rounded-full shrink-0 mt-1 ${!routeGeometry ? 'bg-gray-600' : routeGeometry.mirrorAmbiguous ? 'bg-risk-high' : 'bg-signal-strong'}`} />
                <p className="text-[10px] font-mono leading-relaxed">
                  <span className={`font-tactical tracking-wider mr-2 ${!routeGeometry ? 'text-gray-500' : routeGeometry.mirrorAmbiguous ? 'text-risk-high' : 'text-signal-strong'}`}>
                    {/*
                      Three states, not two. "Parked" and "drove in a straight
                      line" are both ambiguous but need opposite advice, and the
                      old two-state version showed a stationary rig's GPS
                      scatter as CURRENT ROUTE: SHAPED — a near-circular blob
                      scores a perfect cross/along ratio.
                    */}
                    {!routeGeometry
                      ? 'CURRENT ROUTE: NO DATA'
                      : routeGeometry.insufficientBaseline
                        ? 'CURRENT ROUTE: STATIONARY'
                        : routeGeometry.mirrorAmbiguous
                          ? 'CURRENT ROUTE: STILL A LINE'
                          : 'CURRENT ROUTE: SHAPED'}
                  </span>
                  <span className="text-gray-500">
                    {!routeGeometry
                      ? 'Not enough recorded GPS path yet to assess the survey geometry.'
                      : routeGeometry.note}
                  </span>
                </p>
              </div>
            </div>

            <div className="mt-5 pt-4 border-t border-space-500/10 flex gap-3 items-start">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10" /><path d="M12 16v-4" /><path d="M12 8h.01" /></svg>
              <p className="text-[10px] text-gray-500 font-mono leading-relaxed">
                <span className="text-gray-300 font-tactical tracking-wider mr-2">ARCHIVE POST-PROCESSING:</span>
                The method above runs live during a sweep on a capped set of sighting points. Archiving a mission re-runs it without that cap, and additionally fits a <strong className="text-gray-400 font-normal">Gaussian Process Regression</strong> surface over the recorded signal field. GPR smooths the measurements and returns the peak of that smoothed field — so its answer lies on or near the path you drove, by construction. Read it as a de-noised "where was the signal strongest", not as a transmitter fix. It now reports an error radius in metres alongside the position.
              </p>
            </div>
          </div>
        </div>

        {/* Antenna Benchmark */}
        <div className="glass-card p-6 mb-6 border-l-2 border-l-signal-strong">
          <div className="flex items-center justify-between mb-5 border-b border-space-500/20 pb-2">
            <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-signal-strong" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M2 20h.01" /><path d="M7 20v-4" /><path d="M12 20v-8" /><path d="M17 20V8" /><path d="M22 4v16" /></svg>
              Antenna Benchmark
            </h3>
            {benchmarkHistory.length > 0 && (
              <button
                onClick={() => setBenchmarkExpanded(!benchmarkExpanded)}
                className="text-[10px] font-tactical text-gray-500 hover:text-gray-300 transition-colors flex items-center gap-1"
              >
                {benchmarkExpanded ? 'COLLAPSE' : `VIEW HISTORY (${benchmarkHistory.length})`}
                <svg xmlns="http://www.w3.org/2000/svg" className={`w-3 h-3 transition-transform ${benchmarkExpanded ? 'rotate-180' : ''}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="6 9 12 15 18 9" /></svg>
              </button>
            )}
          </div>

          <p className="text-[10px] text-gray-500 font-mono mb-4">Run a full Wi-Fi environment scan to measure your adapter's reception capability. Compare results across different antennas and cards.</p>

          {/* Run Controls */}
          <div className="space-y-3 mb-5">
            {/* Interface Selector */}
            <div>
              <label className="block text-[10px] text-gray-500 font-mono mb-1.5">BENCHMARK INTERFACE</label>
              <div className="relative">
                <select
                  value={benchmarkInterface || config.interfaceName || ''}
                  onChange={(e) => setBenchmarkInterface(e.target.value)}
                  className="appearance-none bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 pr-10 text-sm font-mono w-full focus:outline-none focus:border-space-500/50 transition-colors"
                >
                  {/* Same reason as the adapter selector above: an adapter that
                      is not plugged in is shown as that, not as the first one. */}
                  {(() => {
                    const chosen = benchmarkInterface || config.interfaceName || '';
                    return chosen && !wifiInterfaces.includes(chosen)
                      ? <option value={chosen}>{chosen} — NOT CONNECTED</option>
                      : null;
                  })()}
                  {wifiInterfaces.map(iface => (
                    <option key={iface} value={iface}>{iface}</option>
                  ))}
                  {wifiInterfaces.length === 0 && <option value="" disabled>No interfaces detected — click SCAN PORTS above</option>}
                </select>
                <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center px-2 text-space-400">
                  <svg className="fill-current h-4 w-4" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" /></svg>
                </div>
              </div>
              <p className="text-[10px] text-gray-600 font-mono mt-1">Select the Wi-Fi adapter to benchmark. You can test with your built-in card or an external antenna.</p>
            </div>

            {/* Label + Notes */}
            <div className="flex flex-col sm:flex-row gap-3">
              <input
                type="text"
                value={benchmarkLabel}
                onChange={(e) => setBenchmarkLabel(e.target.value)}
                placeholder="Label (e.g. TP-Link 722N, Stock Antenna)"
                className="flex-1 bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 text-sm font-mono placeholder-gray-600 focus:outline-none focus:border-space-500/50 transition-colors"
              />
              <input
                type="text"
                value={benchmarkNotes}
                onChange={(e) => setBenchmarkNotes(e.target.value)}
                placeholder="Notes (e.g. 3rd floor, outdoor, rainy)"
                className="flex-1 bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 text-sm font-mono placeholder-gray-600 focus:outline-none focus:border-space-500/50 transition-colors"
              />
            </div>

            {/* Run Button + Live Progress */}
            <div className="flex items-center gap-3">
              <button
                onClick={handleRunBenchmark}
                disabled={isBenchmarking || (!benchmarkInterface && !config.interfaceName)}
                className={`px-5 py-2 text-xs font-tactical tracking-widest border rounded transition-all flex items-center gap-2 shrink-0 ${isBenchmarking
                  ? 'bg-space-800 border-space-500/30 text-gray-400 cursor-not-allowed'
                  : (!benchmarkInterface && !config.interfaceName)
                    ? 'bg-space-800 border-space-500/20 text-gray-600 cursor-not-allowed'
                    : 'bg-signal-strong/10 border-signal-strong/50 text-signal-strong hover:bg-signal-strong/20'
                  }`}
              >
                {isBenchmarking ? (
                  <><div className="w-2 h-2 rounded-full bg-signal-strong animate-pulse" /> SCANNING AIRSPACE...</>
                ) : (
                  <><svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 20h.01" /><path d="M7 20v-4" /><path d="M12 20v-8" /><path d="M17 20V8" /><path d="M22 4v16" /></svg> RUN BENCHMARK</>
                )}
              </button>
              {isBenchmarking && (
                <div className="flex items-center gap-2 text-sm font-mono text-signal-strong">
                  <div className="w-1.5 h-1.5 rounded-full bg-signal-strong animate-pulse" />
                  {benchmarkProgress} APs found
                </div>
              )}
            </div>
          </div>

          {/* Last Result Card */}
          <AnimatePresence>
            {lastBenchmark && (
              <motion.div
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                className="bg-space-950/50 border border-signal-strong/30 rounded-lg p-5 mb-5"
              >
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <div className="text-[10px] font-mono text-signal-strong mb-1">LATEST BENCHMARK RESULT</div>
                    <div className="text-sm font-tactical text-white tracking-wider">{lastBenchmark.label}</div>
                    <div className="text-[10px] font-mono text-gray-500 mt-0.5">{lastBenchmark.interface_name}</div>
                  </div>
                  <div className="flex items-center gap-6">
                    <div className="text-right">
                      <div className={`text-3xl font-mono font-bold ${getBenchmarkScore(lastBenchmark) >= 70 ? 'text-signal-strong' : getBenchmarkScore(lastBenchmark) >= 40 ? 'text-risk-high' : 'text-risk-critical'}`}>{getBenchmarkScore(lastBenchmark)}</div>
                      <div className="text-[10px] font-tactical text-gray-400">SCORE</div>
                    </div>
                    <div className="text-right">
                      <div className="text-3xl font-mono font-bold text-white">{lastBenchmark.total_aps}</div>
                      <div className="text-[10px] font-tactical text-gray-400">APs DETECTED</div>
                    </div>
                  </div>
                </div>

                {/* Stats Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">
                  <div className="bg-space-900/80 rounded p-3 border border-space-500/10">
                    <div className="text-[10px] font-mono text-gray-500 mb-1">STRONGEST</div>
                    <div className="text-sm font-mono text-signal-strong">{lastBenchmark.max_rssi ?? '—'} dBm</div>
                  </div>
                  <div className="bg-space-900/80 rounded p-3 border border-space-500/10">
                    <div className="text-[10px] font-mono text-gray-500 mb-1">WEAKEST</div>
                    <div className="text-sm font-mono text-risk-high">{lastBenchmark.min_rssi ?? '—'} dBm</div>
                  </div>
                  <div className="bg-space-900/80 rounded p-3 border border-space-500/10">
                    <div className="text-[10px] font-mono text-gray-500 mb-1">AVERAGE</div>
                    <div className="text-sm font-mono text-neon-400">{lastBenchmark.avg_rssi ?? '—'} dBm</div>
                  </div>
                  <div className="bg-space-900/80 rounded p-3 border border-space-500/10">
                    <div className="text-[10px] font-mono text-gray-500 mb-1">DURATION</div>
                    <div className="text-sm font-mono text-gray-300">{lastBenchmark.scan_duration_ms ? `${(lastBenchmark.scan_duration_ms / 1000).toFixed(1)}s` : '—'}</div>
                  </div>
                </div>

                {/* Signal Distribution Bar */}
                <div className="mb-3">
                  <div className="text-[10px] font-mono text-gray-500 mb-2">SIGNAL DISTRIBUTION</div>
                  <div className="flex h-5 rounded overflow-hidden border border-space-500/20">
                    {lastBenchmark.total_aps > 0 && (
                      <>
                        {lastBenchmark.band_excellent > 0 && (
                          <div className="bg-signal-strong flex items-center justify-center" style={{ width: `${(lastBenchmark.band_excellent / lastBenchmark.total_aps) * 100}%` }}>
                            <span className="text-[8px] font-mono text-white">{lastBenchmark.band_excellent}</span>
                          </div>
                        )}
                        {lastBenchmark.band_good > 0 && (
                          <div className="bg-neon-500 flex items-center justify-center" style={{ width: `${(lastBenchmark.band_good / lastBenchmark.total_aps) * 100}%` }}>
                            <span className="text-[8px] font-mono text-white">{lastBenchmark.band_good}</span>
                          </div>
                        )}
                        {lastBenchmark.band_fair > 0 && (
                          <div className="bg-risk-high flex items-center justify-center" style={{ width: `${(lastBenchmark.band_fair / lastBenchmark.total_aps) * 100}%` }}>
                            <span className="text-[8px] font-mono text-white">{lastBenchmark.band_fair}</span>
                          </div>
                        )}
                        {lastBenchmark.band_weak > 0 && (
                          <div className="bg-risk-critical flex items-center justify-center" style={{ width: `${(lastBenchmark.band_weak / lastBenchmark.total_aps) * 100}%` }}>
                            <span className="text-[8px] font-mono text-white">{lastBenchmark.band_weak}</span>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                  <div className="flex gap-4 mt-2 text-[9px] font-mono">
                    <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-signal-strong" />Excellent (≥ -50)</span>
                    <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-neon-500" />Good (-51 to -60)</span>
                    <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-risk-high" />Fair (-61 to -70)</span>
                    <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-risk-critical" />Weak (&lt; -70)</span>
                  </div>
                </div>

                {/* Band Breakdown */}
                {/*
                  Access points whose channel the driver never reported are no
                  longer counted as 6 GHz, so the three band figures can now sum
                  to less than the total. That remainder is shown rather than
                  left as an unexplained gap — it is the difference between "this
                  adapter saw no 6 GHz networks" and "this adapter could not tell
                  us", which is the whole reason the benchmark exists.
                */}
                <div className="flex flex-wrap gap-3 text-[10px] font-mono">
                  <span className="px-2 py-1 bg-space-900 rounded border border-space-500/20 text-gray-300">2.4 GHz: <strong className="text-white">{lastBenchmark.aps_2g}</strong></span>
                  <span className="px-2 py-1 bg-space-900 rounded border border-space-500/20 text-gray-300">5 GHz: <strong className="text-white">{lastBenchmark.aps_5g}</strong></span>
                  {lastBenchmark.aps_6g > 0 && (
                    <span className="px-2 py-1 bg-space-900 rounded border border-space-500/20 text-gray-300">6 GHz: <strong className="text-white">{lastBenchmark.aps_6g}</strong></span>
                  )}
                  {(() => {
                    const banded = lastBenchmark.aps_2g + lastBenchmark.aps_5g + lastBenchmark.aps_6g;
                    const unknown = lastBenchmark.total_aps - banded;
                    if (unknown <= 0) return null;
                    return (
                      <span
                        title="The driver reported no frequency for these access points, so their band could not be derived. They are not counted in any band above."
                        className="px-2 py-1 bg-space-900 rounded border border-amber-400/30 text-amber-300"
                      >
                        band not reported: <strong>{unknown}</strong>
                      </span>
                    );
                  })()}
                </div>

                {/* Notes */}
                {lastBenchmark.notes && (
                  <div className="mt-3 text-[10px] font-mono text-gray-500 border-t border-space-500/10 pt-2">
                    <span className="text-gray-600">NOTE:</span> {lastBenchmark.notes}
                  </div>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          {/* Benchmark History Table */}
          <AnimatePresence>
            {benchmarkExpanded && benchmarkHistory.length > 0 && (
              <motion.div
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                className="overflow-hidden"
              >
                <div className="flex items-center justify-between mb-2">
                  <div className="text-[10px] font-mono text-gray-500 uppercase tracking-wider">Comparison History</div>
                  {compareIds.length > 0 && (
                    <button onClick={() => setCompareIds([])} className="text-[9px] font-tactical text-gray-600 hover:text-gray-300 transition-colors">CLEAR SELECTION</button>
                  )}
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-[10px] font-mono">
                    <thead>
                      <tr className="text-gray-500 border-b border-space-500/20">
                        <th className="text-left py-2 pr-2 w-8">VS</th>
                        <th className="text-left py-2 pr-3">LABEL</th>
                        <th className="text-left py-2 pr-3">INTERFACE</th>
                        <th className="text-right py-2 pr-3">APs</th>
                        <th className="text-right py-2 pr-3">AVG dBm</th>
                        <th className="text-right py-2 pr-3">MIN dBm</th>
                        <th className="text-right py-2 pr-3">DATE</th>
                        <th className="text-right py-2"></th>
                      </tr>
                    </thead>
                    <tbody>
                      {benchmarkHistory.map((b) => (
                        <tr key={b.id} className={`border-b border-space-500/10 hover:bg-space-800/30 transition-colors ${compareIds.includes(b.id) ? 'bg-signal-strong/5' : ''}`}>
                          <td className="py-2 pr-2">
                            <button
                              onClick={() => toggleCompare(b.id)}
                              className={`w-4 h-4 rounded border flex items-center justify-center transition-colors ${compareIds.includes(b.id) ? 'bg-signal-strong border-signal-strong text-white' : 'border-space-500/40 hover:border-signal-strong/50'}`}
                            >
                              {compareIds.includes(b.id) && <span className="text-[8px]">✓</span>}
                            </button>
                          </td>
                          <td className="py-2 pr-3">
                            <div className="text-white">{b.label}</div>
                            {b.notes && <div className="text-[9px] text-gray-600 mt-0.5 truncate max-w-[160px]">{b.notes}</div>}
                          </td>
                          <td className="py-2 pr-3 text-gray-400 max-w-[120px] truncate">{b.interface_name}</td>
                          <td className="py-2 pr-3 text-right text-signal-strong font-bold">{b.total_aps}</td>
                          <td className="py-2 pr-3 text-right text-neon-400">{b.avg_rssi ?? '—'}</td>
                          <td className="py-2 pr-3 text-right text-risk-high">{b.min_rssi ?? '—'}</td>
                          <td className="py-2 pr-3 text-right text-gray-500">{new Date(b.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: '2-digit' })}</td>
                          <td className="py-2 text-right">
                            <button
                              onClick={() => deleteConfirmId === b.id ? handleDeleteBenchmark(b.id) : setDeleteConfirmId(b.id)}
                              className={`text-[9px] px-2 py-0.5 rounded transition-colors ${deleteConfirmId === b.id ? 'bg-risk-critical text-white' : 'text-gray-600 hover:text-risk-critical'}`}
                            >
                              {deleteConfirmId === b.id ? 'CONFIRM' : '✕'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Side-by-Side Comparison Card */}
                {compareA && compareB && (
                  <div className="mt-4 bg-space-950/60 border border-neon-500/30 rounded-lg p-5">
                    <div className="text-[10px] font-tactical text-neon-400 mb-4 tracking-wider">SIDE-BY-SIDE COMPARISON</div>
                    <div className="grid grid-cols-3 gap-2 text-[10px] font-mono">
                      {/* Header */}
                      <div className="text-gray-600 py-1">METRIC</div>
                      <div className="text-center text-white font-bold py-1 bg-space-800/50 rounded">{compareA.label}</div>
                      <div className="text-center text-white font-bold py-1 bg-space-800/50 rounded">{compareB.label}</div>
                      {/* Total APs */}
                      <div className="text-gray-500 py-1.5">Total APs</div>
                      <div className={`text-center py-1.5 font-bold ${compareA.total_aps >= compareB.total_aps ? 'text-signal-strong' : 'text-gray-400'}`}>{compareA.total_aps}</div>
                      <div className={`text-center py-1.5 font-bold ${compareB.total_aps >= compareA.total_aps ? 'text-signal-strong' : 'text-gray-400'}`}>{compareB.total_aps}</div>
                      {/* Avg RSSI */}
                      <div className="text-gray-500 py-1.5">Avg RSSI</div>
                      <div className={`text-center py-1.5 ${(compareA.avg_rssi ?? -100) >= (compareB.avg_rssi ?? -100) ? 'text-signal-strong' : 'text-gray-400'}`}>{compareA.avg_rssi ?? '—'} dBm</div>
                      <div className={`text-center py-1.5 ${(compareB.avg_rssi ?? -100) >= (compareA.avg_rssi ?? -100) ? 'text-signal-strong' : 'text-gray-400'}`}>{compareB.avg_rssi ?? '—'} dBm</div>
                      {/* Min RSSI (sensitivity) */}
                      <div className="text-gray-500 py-1.5">Weakest Detected</div>
                      <div className={`text-center py-1.5 ${(compareA.min_rssi ?? -100) <= (compareB.min_rssi ?? -100) ? 'text-signal-strong' : 'text-gray-400'}`}>{compareA.min_rssi ?? '—'} dBm</div>
                      <div className={`text-center py-1.5 ${(compareB.min_rssi ?? -100) <= (compareA.min_rssi ?? -100) ? 'text-signal-strong' : 'text-gray-400'}`}>{compareB.min_rssi ?? '—'} dBm</div>
                      {/* 2.4G */}
                      <div className="text-gray-500 py-1.5">2.4 GHz</div>
                      <div className={`text-center py-1.5 ${compareA.aps_2g >= compareB.aps_2g ? 'text-signal-strong' : 'text-gray-400'}`}>{compareA.aps_2g}</div>
                      <div className={`text-center py-1.5 ${compareB.aps_2g >= compareA.aps_2g ? 'text-signal-strong' : 'text-gray-400'}`}>{compareB.aps_2g}</div>
                      {/* 5G */}
                      <div className="text-gray-500 py-1.5">5 GHz</div>
                      <div className={`text-center py-1.5 ${compareA.aps_5g >= compareB.aps_5g ? 'text-signal-strong' : 'text-gray-400'}`}>{compareA.aps_5g}</div>
                      <div className={`text-center py-1.5 ${compareB.aps_5g >= compareA.aps_5g ? 'text-signal-strong' : 'text-gray-400'}`}>{compareB.aps_5g}</div>
                      {/* Excellent Band */}
                      <div className="text-gray-500 py-1.5">Excellent Signal</div>
                      <div className={`text-center py-1.5 ${compareA.band_excellent >= compareB.band_excellent ? 'text-signal-strong' : 'text-gray-400'}`}>{compareA.band_excellent}</div>
                      <div className={`text-center py-1.5 ${compareB.band_excellent >= compareA.band_excellent ? 'text-signal-strong' : 'text-gray-400'}`}>{compareB.band_excellent}</div>
                    </div>
                  </div>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          {benchmarkHistory.length === 0 && !isBenchmarking && (
            <div className="text-center py-6 text-gray-600 font-mono text-xs">
              No benchmark records yet. Run your first benchmark to start comparing adapters.
            </div>
          )}
          {benchmarkExpanded && benchmarkHistory.length > 0 && compareIds.length < 2 && (
            <div className="text-center py-2 text-gray-600 font-mono text-[10px]">
              Select 2 results from the table above to compare side-by-side.
            </div>
          )}
        </div>

        {/* Danger Zone */}
        <div className="glass-card p-6 border border-risk-critical/30 bg-risk-critical/5">
          <h3 className="text-xs font-semibold text-risk-critical text-tactical tracking-wider mb-2 uppercase flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-risk-critical" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" /></svg>
              Danger Zone
            </h3>
          <p className="text-xs text-gray-400 font-mono mb-4">Destructive actions cannot be reversed. Proceed with extreme caution.</p>

          <div className="p-4 bg-space-950/50 rounded border border-risk-critical/20">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium text-white">Purge Collected Data</div>
                <div className="text-[10px] text-gray-500 font-mono mt-0.5">
                  Deletes every row of collected intelligence from the local database and clears the engine's in-memory state.
                </div>
              </div>

              {purgeStage === 'IDLE' && (
                <button
                  onClick={openPurgeReview}
                  className="px-4 py-2 rounded text-xs font-tactical uppercase transition-all bg-space-800 border border-risk-critical/30 text-risk-critical hover:bg-risk-critical/20"
                >
                  REVIEW & PURGE
                </button>
              )}
            </div>

            {/* What is NOT purgeable — stated up front, not discovered afterwards */}
            <div className="mt-4 flex items-start gap-2 rounded border border-space-500/20 bg-space-900/60 p-3">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 mt-0.5 shrink-0 text-neon-500/70" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
              <p className="text-[10px] text-gray-400 font-mono leading-relaxed">
                <span className="text-gray-200 font-tactical tracking-wider mr-1">KEPT ON PURPOSE:</span>
                engagement records left by v1 (its scope, targets and audit log) are never touched by this button. v2 no longer
                writes them, but they may be the only record of what past work was authorized to do, and they hold no secrets.
              </p>
            </div>

            {/* Step 1 — real footprint */}
            {(purgeStage === 'REVIEW' || purgeStage === 'RUNNING') && (
              <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} className="mt-4 rounded border border-risk-critical/40 bg-space-900/80 p-4">
                <div className="text-[10px] font-tactical tracking-widest text-risk-critical mb-3">STEP 1 — WHAT WILL BE DELETED</div>

                {!footprint ? (
                  <div className="text-[11px] font-mono text-gray-500">Counting rows...</div>
                ) : footprintTotal === 0 ? (
                  <div className="text-[11px] font-mono text-gray-400">
                    All purgeable tables are already empty. There is nothing to delete.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-[10px] font-mono">
                      <thead>
                        <tr className="text-gray-500 border-b border-space-500/20">
                          <th className="text-left py-1.5 pr-3">TABLE</th>
                          <th className="text-right py-1.5">ROWS</th>
                        </tr>
                      </thead>
                      <tbody>
                        {footprint.filter(r => r.rowsAffected > 0).map(r => (
                          <tr key={r.table} className="border-b border-space-500/10">
                            <td className="py-1.5 pr-3 text-gray-300">{r.table}</td>
                            <td className="py-1.5 text-right text-risk-critical font-bold">{r.rowsAffected.toLocaleString()}</td>
                          </tr>
                        ))}
                        <tr>
                          <td className="py-2 pr-3 text-gray-200 font-tactical tracking-wider">TOTAL</td>
                          <td className="py-2 text-right text-white font-bold">{footprintTotal.toLocaleString()}</td>
                        </tr>
                      </tbody>
                    </table>
                    <div className="text-[10px] font-mono text-gray-600 mt-1">
                      {footprint.filter(r => r.rowsAffected === 0).length} further purgeable table(s) are already empty.
                    </div>
                  </div>
                )}

                {/* Step 2 — explicit confirmation */}
                <div className="mt-4 pt-4 border-t border-space-500/20">
                  <div className="text-[10px] font-tactical tracking-widest text-risk-critical mb-2">STEP 2 — CONFIRM</div>
                  <p className="text-[11px] font-mono text-gray-300 mb-2">
                    Type <span className="text-risk-critical font-bold">{PURGE_PHRASE}</span> to delete the {footprintTotal.toLocaleString()} row(s) above. This cannot be undone.
                  </p>
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={purgeConfirmText}
                      onChange={(e) => setPurgeConfirmText(e.target.value)}
                      placeholder={PURGE_PHRASE}
                      disabled={purgeStage === 'RUNNING'}
                      className={`flex-1 bg-space-900 border text-white rounded px-3 py-2 text-xs font-mono placeholder-gray-600 focus:outline-none ${purgeConfirmText.trim().toUpperCase() === PURGE_PHRASE ? 'border-risk-critical' : 'border-space-500/30'}`}
                    />
                    <button
                      onClick={executePurge}
                      disabled={purgeStage === 'RUNNING' || purgeConfirmText.trim().toUpperCase() !== PURGE_PHRASE || footprintTotal === 0}
                      className={`px-4 py-2 rounded text-xs font-tactical uppercase tracking-widest transition-all ${purgeStage === 'RUNNING'
                        ? 'bg-space-800 border border-space-500/30 text-gray-400 cursor-wait'
                        : purgeConfirmText.trim().toUpperCase() === PURGE_PHRASE && footprintTotal > 0
                          ? 'bg-risk-critical text-white'
                          : 'bg-space-800 border border-space-500/20 text-gray-600 cursor-not-allowed'}`}
                    >
                      {purgeStage === 'RUNNING' ? 'PURGING...' : 'EXECUTE PURGE'}
                    </button>
                    <button
                      onClick={cancelPurge}
                      disabled={purgeStage === 'RUNNING'}
                      className="px-4 py-2 rounded text-xs font-tactical uppercase tracking-widest text-gray-400 border border-space-500/30 hover:bg-space-800 hover:text-white transition-colors disabled:opacity-40"
                    >
                      CANCEL
                    </button>
                  </div>
                </div>
              </motion.div>
            )}

            {/* Step 3 — what was actually removed */}
            {purgeStage === 'DONE' && purgeResult && (
              <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} className="mt-4 rounded border border-signal-strong/40 bg-signal-strong/5 p-4">
                <div className="flex items-center justify-between mb-3">
                  <div className="text-[10px] font-tactical tracking-widest text-signal-strong">PURGE COMPLETE — {purgedTotal.toLocaleString()} ROW(S) DELETED</div>
                  <button onClick={cancelPurge} className="text-[9px] font-tactical text-gray-500 hover:text-gray-300">CLOSE</button>
                </div>
                {purgedTotal === 0 ? (
                  <div className="text-[11px] font-mono text-gray-400">The database reported no rows removed. Nothing was there to delete.</div>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {purgeResult.filter(r => r.rowsAffected > 0).map(r => (
                      <span key={r.table} className="px-2 py-1 rounded border border-space-500/20 bg-space-900 text-[10px] font-mono text-gray-300">
                        {r.table} <strong className="text-signal-strong">−{r.rowsAffected.toLocaleString()}</strong>
                      </span>
                    ))}
                  </div>
                )}
                <div className="text-[10px] font-mono text-gray-500 mt-3">
                  Counts are what the database reported deleting, not an assumption. The engine's in-memory state and the live mission
                  view were reset as well.
                </div>
              </motion.div>
            )}

            {purgeError && (
              <div className="mt-4 rounded border border-risk-critical/50 bg-risk-critical/10 p-3 text-[11px] font-mono text-risk-critical">{purgeError}</div>
            )}
          </div>
        </div>

      </motion.div>

    </div>
  );
}
