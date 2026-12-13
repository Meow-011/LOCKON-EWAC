/** The radio model the localizer uses, and whether the route driven can resolve a side of the road. */
import type { ReactNode } from 'react';
import { useEngineStore, type EngineState } from '../../stores/engineStore';
import { LocalizationPreview } from './LocalizationPreview';
import { DiagramFrame, ScanCycleTimeline } from './SettingsDiagrams';
import { engineIPC } from '../../lib/ipc';

/** The slider's range, and the part of it worth using. */
const INTERVAL_MIN_S = 1;
const INTERVAL_MAX_S = 10;
export const RECOMMENDED_INTERVAL_S: [number, number] = [2, 3];
/**
 * How long one scan took on the adapter the recommendation was measured on
 * (Intel BE200, see WHY below). The timeline and the paragraph both read it.
 */
export const MEASURED_SCAN_S = 3;
const pct = (s: number) => ((s - INTERVAL_MIN_S) / (INTERVAL_MAX_S - INTERVAL_MIN_S)) * 100;

type LocationMethod = EngineState['config']['locationMethod'];

/** One selectable estimator. */
function MethodCard({ id, label, selected, onSelect, tone, border, dot, badge, children }: {
  id: LocationMethod;
  label: string;
  selected: LocationMethod;
  onSelect: (changes: Partial<EngineState['config']>) => void;
  tone: string;
  border: string;
  dot: string;
  badge?: string;
  children: ReactNode;
}) {
  const on = selected === id;
  return (
    <button
      type="button"
      data-testid={`method-${id}`}
      aria-pressed={on}
      onClick={() => onSelect({ locationMethod: id })}
      className={`w-full p-4 rounded border text-left transition-all relative overflow-hidden ${on
        ? `bg-space-800 ${border}`
        : 'bg-space-900 border-space-500/30 hover:border-space-500/50'}`}
    >
      {badge && (
        <div className="absolute top-0 right-0 px-2 py-0.5 bg-signal-strong/20 text-[8px] font-tactical text-signal-strong border-b border-l border-signal-strong/50 rounded-bl tracking-wider">{badge}</div>
      )}
      <div className="flex items-center gap-2 mb-2">
        <div className={`w-2 h-2 rounded-full ${on ? dot : 'bg-gray-600'}`} />
        <span className={`text-xs font-tactical tracking-wider ${on ? tone : 'text-gray-400'}`}>{label}</span>
      </div>
      <p className="text-[10px] text-gray-500 font-mono leading-relaxed">{children}</p>
    </button>
  );
}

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
  const scanning = useEngineStore(s => s.scanning);

  // Sent to a running scan as well as saved. The engine read the interval only
  // at start, so a change mid-survey moved the number here and nothing else.
  const setInterval = (scanInterval: number) => {
    updateConfig({ scanInterval });
    if (useEngineStore.getState().scanning) {
      engineIPC.send('set_scan_interval', { scan_interval: scanInterval }).catch(console.error);
    }
  };
  const [recLo, recHi] = RECOMMENDED_INTERVAL_S;
  const inRecommended = config.scanInterval >= recLo && config.scanInterval <= recHi;
  // The current route's own geometry is read out live on the map (RouteAdvice),
  // where it can be acted on; it was duplicated here, a page away from the drive.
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
            <label className="block text-xs text-neon-400 font-mono">SCAN INTERVAL</label>
            <span
              data-testid="scan-interval-value"
              className={`text-xs font-mono px-2 py-0.5 rounded border ${inRecommended
                ? 'text-white bg-space-800 border-space-500/20'
                : 'text-risk-medium bg-risk-medium/10 border-risk-medium/40'}`}
            >
              {config.scanInterval.toFixed(1)}s{inRecommended ? '' : ' · outside recommended'}
            </span>
          </div>
          <div className="relative">
            {/* The track, then the recommended band over it, then the input on top. */}
            <div className="absolute inset-x-0 top-1/2 -translate-y-1/2 h-1.5 rounded-lg bg-space-800 pointer-events-none" />
            <div
              data-testid="scan-interval-recommended"
              className="absolute top-1/2 -translate-y-1/2 h-3 rounded bg-signal-strong/25 border border-signal-strong/50 pointer-events-none"
              style={{ left: `${pct(recLo)}%`, width: `${pct(recHi) - pct(recLo)}%` }}
            />
            <input
              type="range"
              aria-label="Scan interval in seconds"
              min={INTERVAL_MIN_S} max={INTERVAL_MAX_S} step="0.5"
              value={config.scanInterval}
              onChange={(e) => setInterval(parseFloat(e.target.value))}
              className="relative w-full accent-neon-500 h-1.5 bg-transparent rounded-lg appearance-none cursor-pointer"
            />
          </div>
          <div className="relative h-3 text-[9px] font-tactical tracking-wider text-signal-strong">
            <span className="absolute -translate-x-1/2 whitespace-nowrap" style={{ left: `${(pct(recLo) + pct(recHi)) / 2}%` }}>
              RECOMMENDED {recLo}–{recHi}s
            </span>
          </div>
          <div className="flex justify-between text-[10px] text-gray-600 font-mono mt-1.5">
            <span>1s: more readings, more probe requests</span>
            <span>10s: fewer readings, quieter</span>
          </div>
          {/* The interval as the engine runs it: what the slider changes, and,
              below the length of a scan, what it does not. */}
          <div className="mt-3">
            <DiagramFrame title="THIRTY SECONDS AT THIS INTERVAL">
              <ScanCycleTimeline intervalS={config.scanInterval} scanS={MEASURED_SCAN_S} />
            </DiagramFrame>
          </div>
          {/*
            What the number does. "More aggressive / more stealthy" said neither:
            each cycle asks the adapter to scan, which sends probe requests on
            every channel, and a reading the adapter has not re-heard since the
            last cycle is now skipped rather than published again at the new
            position. So a shorter interval buys only as many readings as the
            adapter actually hears, and always costs probe traffic.
          */}
          <p className="text-[10px] text-gray-500 font-mono leading-relaxed mt-2">
            How often the adapter is asked to scan. Each scan sends probe requests on every channel. A reading the adapter has not heard again since the last scan is skipped, not counted twice, so a shorter interval adds readings only as fast as the adapter can hear them.{' '}
            {scanning ? 'A change applies to the scan now running.' : 'A change also applies to a scan already running.'}
          </p>
          {/*
            Why 2-3 s, from a measurement rather than a feeling: the real survey
            loop on the real adapter (Intel BE200), stationary, 52-70 access
            points in range, 45 s per run, two rounds in opposite order.

              interval   cycle    scans/min   fresh readings/min
                 1 s     2.9-3.0     ~23         335 / 404
                 2 s     2.9-3.1     ~21         361 / 397
                 3 s     3.0         ~20         385 / 383
                 5 s     5.0         ~12         275 / 312

            The loop reads each scan as it ends and does not ask for the next
            before then, and a scan takes about 3 s, so below 3 s the interval
            changes almost nothing. Above it the readings thin out.

            The earlier loop slept the interval whatever the scan was doing: 1 s
            then ran 35 scans a minute against 16 at 3 s for 14% more readings.
          */}
          <p data-testid="scan-interval-why" className="text-[10px] text-gray-500 font-mono leading-relaxed mt-2">
            <span className="text-signal-strong font-tactical tracking-wider mr-2">WHY {recLo}–{recHi}s:</span>
            Measured on a laptop adapter: a scan takes about {MEASURED_SCAN_S} s, and the next one is not asked for until the last has ended, so 1 s, 2 s and 3 s all ran 20–23 scans a minute, with about the same probe requests, and gave the same number of readings. At 5 s readings fell by about a fifth. Measured standing still with 52–70 access points in range; another adapter, or a busy street, may shift this.
          </p>
        </div>

        {/* AP Location Method */}
        <div className="pt-5 border-t border-space-500/10">
          <label className="block text-xs text-neon-400 font-mono mb-3">AP LOCATION METHOD</label>
          {/*
            One method, not a choice of three. The grid is the most accurate on
            every route measured and the only one that reports a radius and a
            mirrored candidate; offering the others side by side is how a
            survey came to be run on the track-position baseline by mistake.
            They are kept, folded away, for a machine too slow for the grid --
            and the cost that would justify that is stated, not implied.
          */}
          <MethodCard
            id="bayesian_grid" label="LIKELIHOOD GRID" selected={config.locationMethod}
            onSelect={updateConfig} tone="text-risk-high" border="border-risk-high" dot="bg-risk-high animate-pulse"
            badge="RECOMMENDED"
          >
            Searches a grid for the position that best explains every RSSI reading, so it can place a transmitter <span className="text-gray-300">off</span> the surveyed path. Most accurate on most simulated routes, and the only method that still works from a single straight pass. Reports an error radius in metres, and flags a mirrored candidate when the route cannot rule one out.
          </MethodCard>

          <details className="mt-3 group" open={config.locationMethod !== 'bayesian_grid'}>
            <summary className="cursor-pointer text-[10px] font-tactical tracking-wider text-gray-500 hover:text-gray-300 select-none">
              LOW-SPEC MACHINE: CHEAPER METHODS
            </summary>
            <p className="text-[10px] text-gray-500 font-mono leading-relaxed mt-2 mb-3">
              Measured on a recent laptop: under 1 ms per access point for the grid, under 0.1 ms for these. A live sweep caps position estimates at 60 ms of work per second, so on a slow machine the grid refreshes positions less often rather than stalling the map. Pick one of these only if opening a large archive is too slow. Both are less accurate, and the report will say so.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <MethodCard
                id="weighted_centroid" label="TRACK POSITION" selected={config.locationMethod}
                onSelect={updateConfig} tone="text-signal-strong" border="border-signal-strong" dot="bg-signal-strong"
              >
                Average of the sighting positions, weighted by <span className="text-gray-300">inverse modelled range</span>. It <span className="text-gray-300">cannot leave the path</span> you drove, and states <span className="text-gray-300">no uncertainty radius and no second candidate</span>. A sanity baseline, not a transmitter fix.
              </MethodCard>
              <MethodCard
                id="trilateration" label="MULTILATERATION" selected={config.locationMethod}
                onSelect={updateConfig} tone="text-[#ff00ff]" border="border-[#ff00ff]" dot="bg-[#ff00ff]"
              >
                Least-squares fit of the ranges implied by the path loss model. Can leave the path, but needs more sightings than the grid and a route with real shape before it is close. On a straight pass it reports <span className="text-gray-300">both candidate positions</span> and a radius wide enough to reach the second.
              </MethodCard>
            </div>
          </details>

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

            <p className="text-[10px] text-gray-500 font-mono leading-relaxed">
              <span className="text-gray-300 font-tactical tracking-wider mr-2">SO:</span>
              Turn a corner, run a parallel street, or loop the block. Any leg that leaves the line is worth more than another pass along it. Figures are from a simulated AP 40 m off a 300 m road, five noise seeds per route.
            </p>
          </div>

          <div className="mt-5 pt-4 border-t border-space-500/10 flex gap-3 items-start">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10" /><path d="M12 16v-4" /><path d="M12 8h.01" /></svg>
            <p className="text-[10px] text-gray-500 font-mono leading-relaxed">
              <span className="text-gray-300 font-tactical tracking-wider mr-2">ARCHIVE POST-PROCESSING:</span>
              Opening an archived mission re-runs this method over every stored sighting, not the capped set used live.
            </p>
          </div>
        </div>
      </div>
    </>
  );
}
