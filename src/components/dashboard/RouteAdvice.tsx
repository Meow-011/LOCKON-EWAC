/** The survey map's read on whether the route is placing access points well, as a chip. */
import { useMemo } from 'react';
import { useEngineStore } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import { routeAdvice } from '../../lib/routeAdvice';
import { MapChip } from '../common/MapChip';

const WHY = 'Positions are estimated from signal strength along the route. A straight road leaves two equally good answers, one on each side; the report flags each such access point.';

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
  // permanent note is one the operator learns not to read.
  if (!read || !read.advice) return null;
  /*
    A chip under the map's title rather than a sentence across the top of it.
    The sentence stayed up for as long as the vehicle was parked, which is the
    one time the operator is reading the map closely. The word and the colour
    are what changes what they do; the sentence is in the tooltip and one click
    away, for the first time they see it.
  */
  return (
    <MapChip
      testId="route-advice"
      tone="warn"
      label={read.recent === 'stationary' ? 'STATIONARY' : `${read.ambiguous}/${read.positioned} EITHER SIDE`}
      title={`${read.advice} ${WHY}`}
    >
      <p className="text-gray-200">{read.advice}</p>
      <p className="text-gray-500">{WHY}</p>
    </MapChip>
  );
}
