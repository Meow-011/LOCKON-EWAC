/** The radio model the localizer uses, and whether the route driven can resolve a side of the road. */
import { useMemo } from 'react';
import { useEngineStore, type EngineState } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import { assessGeometry } from '../../lib/localization';
import { LocalizationPreview } from './LocalizationPreview';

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

export function RfTuningCard({ updateConfig }: {
  updateConfig: (changes: Partial<EngineState['config']>) => void;
}) {
  const config = useEngineStore(s => s.config);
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
  return (
    <>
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
    </>
  );
}
