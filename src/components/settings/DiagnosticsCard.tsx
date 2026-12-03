/** Live system status, and why a long run cleared itself when it was not a clean finish. */
import { APP_VERSION } from '../../lib/constants';
import { useEngineStore } from '../../stores/engineStore';

export function DiagnosticsCard({ runtimeNotice, onDismissNotice }: {
  runtimeNotice: string | null;
  onDismissNotice: () => void;
}) {
  const connected = useEngineStore(s => s.connected);
  const wifiReady = useEngineStore(s => s.wifiReady);
  const gpsLocked = useEngineStore(s => s.gpsLocked);
  return (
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
          <button onClick={onDismissNotice} className="text-[9px] font-tactical text-gray-500 hover:text-gray-300 shrink-0">DISMISS</button>
        </div>
      )}
    </div>
  );
}
