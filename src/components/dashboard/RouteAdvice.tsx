/** The survey map's one-line read on whether the route is placing access points well. */
import { useMemo } from 'react';
import { useEngineStore } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import { routeAdvice } from '../../lib/routeAdvice';

export function RouteAdvice() {
  const scanning = useEngineStore(s => s.scanning);
  const accessPoints = useMissionStore(s => s.accessPoints);
  const pathCoords = useMissionStore(s => s.pathCoords);
  const lastMovedAt = useMissionStore(s => s.lastMovedAt);
  // Recomputed on every scan batch (accessPoints changes with each), which is
  // what lets a rig that stopped moving be called stationary without a timer.
  const read = useMemo(
    () => (scanning ? routeAdvice(accessPoints.values(), pathCoords, { lastMovedAt }) : null),
    [scanning, accessPoints, pathCoords, lastMovedAt],
  );
  // Only while a survey runs, and only when there is something to do: a
  // permanent banner is one the operator learns not to read.
  if (!read || !read.advice) return null;
  return (
    <div
      data-testid="route-advice"
      title="Positions are estimated from signal strength along the route. A straight road leaves two equally good answers, one on each side; the report flags each such access point."
      className="flex items-center gap-2 px-2 py-1 rounded border border-signal-fair/40 bg-space-950/85 backdrop-blur-sm pointer-events-auto max-w-[min(520px,70%)]"
    >
      <span className="text-[10px] font-tactical tracking-widest text-signal-fair shrink-0">
        {read.recent === 'stationary' ? 'STATIONARY' : `${read.ambiguous}/${read.positioned} EITHER SIDE`}
      </span>
      <span className="text-[10px] font-mono text-gray-300 truncate">{read.advice}</span>
    </div>
  );
}
