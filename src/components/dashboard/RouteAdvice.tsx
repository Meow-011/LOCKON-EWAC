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
  /*
    A hotspot in the car is not on either side of anything: it is counted on
    its own, so the EITHER SIDE figure is the one a turn can change.
  */
  const moving = [
    read.moving > 0 ? `${read.moving} move${read.moving === 1 ? 's' : ''} with the rig and cannot be placed from any route.` : '',
    read.apart > 0
      ? `${read.apart} ${read.apart === 1 ? 'was' : 'were'} heard at places too far apart for one fixed transmitter and ${read.apart === 1 ? 'is' : 'are'} not placed.`
      : '',
  ].filter(Boolean).join(' ');
  const summary = [
    read.moving > 0 ? `${read.moving} moves with the rig` : '',
    read.apart > 0 ? `${read.apart} heard too far apart` : '',
  ].filter(Boolean).join(', ');
  return (
    <MapChip
      testId="route-advice"
      tone="warn"
      label={read.recent === 'stationary' ? 'STATIONARY' : `${read.ambiguous}/${read.positioned} EITHER SIDE`}
      summary={summary || null}
      title={`${read.advice} ${moving ? `${moving} ` : ''}${WHY}`}
    >
      <p className="text-gray-200">{read.advice}</p>
      {moving && <p data-testid="route-advice-moving" className="text-gray-300">{moving}</p>}
      <p className="text-gray-500">{WHY}</p>
    </MapChip>
  );
}
