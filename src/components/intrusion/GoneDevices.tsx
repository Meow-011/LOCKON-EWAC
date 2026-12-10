/**
 * The addresses that were in the ARP table at the previous sweep of this
 * network and are not in it now.
 *
 * The engine has sent this half of its diff all along and the router stored it,
 * but nothing drew it: a device that left was a five-second toast and then
 * nothing, while a device that arrived kept its NEW TARGET badge on the card. On
 * a retest the one that left may be the very thing that was remediated -- or
 * something that is only switched off, which is why the line says it cannot
 * tell which.
 */
import { useState } from 'react';

const SHOWN = 8;

export function GoneDevices({ ips }: { ips: string[] }) {
  const [all, setAll] = useState(false);
  if (ips.length === 0) return null;
  const sorted = [...ips].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const shown = all ? sorted : sorted.slice(0, SHOWN);
  return (
    <div data-testid="gone-devices" className="mb-3 py-2 px-3 rounded border border-space-500/20 bg-space-900/40 text-[11px] font-mono text-gray-400 leading-relaxed">
      <span className="text-[10px] font-tactical text-gray-300 tracking-wider mr-2">
        NOT SEEN THIS SWEEP ({ips.length})
      </span>
      {shown.map(ip => (
        <span key={ip} className="inline-block mr-2 px-1.5 rounded bg-space-800 border border-space-500/30 text-gray-300">{ip}</span>
      ))}
      {sorted.length > SHOWN && (
        <button onClick={() => setAll(a => !a)} className="text-neon-400 hover:text-neon-300 mr-2">
          {all ? 'LESS' : `+${sorted.length - SHOWN} MORE`}
        </button>
      )}
      <div className="text-[10px] text-gray-500 mt-1">
        In the ARP table at the previous sweep of this network, and not now. Switched off, asleep or gone: the sweep cannot tell which.
      </div>
    </div>
  );
}
