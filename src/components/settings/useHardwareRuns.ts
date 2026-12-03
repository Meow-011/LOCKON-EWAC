/**
 * The two long runs Settings starts on the engine: the hardware test and the
 * antenna benchmark.
 *
 * One hook rather than two because they share a failure path. A run used to be
 * cleared only by its own completion event, so an engine that died mid-run left
 * the panel spinning; `scan_error`, `error` and `disconnected` now clear
 * whichever run is going, and one notice says why.
 */
import { useEffect, useRef, useState } from 'react';
import { useEngineStore } from '../../stores/engineStore';
import { engineIPC } from '../../lib/ipc';
import { saveBenchmark, getBenchmarks, deleteBenchmark, type BenchmarkResult } from '../../lib/benchmarkDB';
import type { EngineMessage } from '../../types/engine';
import { errText } from './format';

export function useHardwareRuns() {
  const config = useEngineStore(s => s.config);

  const [isTesting, setIsTesting] = useState(false);
  const [diagnosticLogs, setDiagnosticLogs] = useState<string[]>([]);

  // Benchmark state
  const [isBenchmarking, setIsBenchmarking] = useState(false);
  const [benchmarkLabel, setBenchmarkLabel] = useState('');
  const [benchmarkNotes, setBenchmarkNotes] = useState('');
  const [benchmarkInterface, setBenchmarkInterface] = useState<string | null>(null);
  const [benchmarkProgress, setBenchmarkProgress] = useState(0);
  const [benchmarkHistory, setBenchmarkHistory] = useState<BenchmarkResult[]>([]);
  const [lastBenchmark, setLastBenchmark] = useState<BenchmarkResult | null>(null);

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
      unsubComplete();
      unsubBenchmarkResult();
      unsubBenchmarkProgress();
      unsubBenchmarkError();
      unsubScanError();
      unsubGenericError();
      unsubDisconnected();
    };
  }, []);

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

  /** Delete a stored benchmark; true when it is gone. */
  const removeBenchmark = async (id: number): Promise<boolean> => {
    try {
      await deleteBenchmark(id);
      setBenchmarkHistory(prev => prev.filter(b => b.id !== id));
      setLastBenchmark(prev => (prev?.id === id ? null : prev));
      return true;
    } catch (err) {
      console.error('[DB] deleteBenchmark error:', err);
      return false;
    }
  };

  return {
    isTesting, diagnosticLogs, handleTestHardware,
    isBenchmarking, benchmarkProgress, benchmarkHistory, lastBenchmark,
    benchmarkLabel, setBenchmarkLabel, benchmarkNotes, setBenchmarkNotes,
    benchmarkInterface, setBenchmarkInterface,
    handleRunBenchmark, removeBenchmark,
    runtimeNotice, dismissNotice: () => setRuntimeNotice(null),
  };
}

export type HardwareRuns = ReturnType<typeof useHardwareRuns>;
