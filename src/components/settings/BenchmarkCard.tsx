/** Antenna benchmark: measure an adapter and antenna, keep the results, compare two. */
import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useEngineStore } from '../../stores/engineStore';
import type { BenchmarkResult } from '../../lib/benchmarkDB';
import { parseDbTime } from '../../lib/time';
import type { HardwareRuns } from './useHardwareRuns';

export function BenchmarkCard({ runs }: { runs: HardwareRuns }) {
  const config = useEngineStore(s => s.config);
  const wifiInterfaces = useEngineStore(s => s.wifiInterfaces);
  const {
    isBenchmarking, benchmarkProgress, benchmarkHistory, lastBenchmark,
    benchmarkLabel, setBenchmarkLabel, benchmarkNotes, setBenchmarkNotes,
    benchmarkInterface, setBenchmarkInterface, handleRunBenchmark,
  } = runs;
  const [benchmarkExpanded, setBenchmarkExpanded] = useState(false);
  const [deleteConfirmId, setDeleteConfirmId] = useState<number | null>(null);
  const [compareIds, setCompareIds] = useState<number[]>([]);

  const handleDeleteBenchmark = async (id: number) => {
    if (!(await runs.removeBenchmark(id))) return;
    setCompareIds(prev => prev.filter(cid => cid !== id));
    setDeleteConfirmId(null);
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
    <>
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
                        <td className="py-2 pr-3 text-right text-gray-500">{/* SQLite's UTC stamp, in local time; `new Date()` read it as local. */}
                          {parseDbTime(b.created_at)?.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: '2-digit' }) ?? '—'}</td>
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
    </>
  );
}
