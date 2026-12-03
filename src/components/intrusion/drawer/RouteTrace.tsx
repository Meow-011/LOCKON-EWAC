/** The traced path: hops as they stream in, then what the engine read from them. */
import type { Inspections } from '../useInspections';

export function RouteTrace({ trace }: { trace: Inspections['trace'] }) {
  return (
    <div className="bg-space-950/30 rounded-lg border border-space-500/20 p-4">
      <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider flex items-center justify-between">
        <span className="flex items-center gap-2">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
          ROUTE TRACE
        </span>
        {trace.state === 'TRACING' && <span className="text-neon-400 text-[9px] animate-pulse">TRACING...</span>}
        {trace.state === 'DONE' && <span className="text-gray-600 text-[9px]">{trace.hops.length} HOPS</span>}
      </h3>

      {/* Hop List */}
      <div className="space-y-1">
        {trace.hops.map((hop: any, idx: number) => (
          <div key={idx} className="flex items-center gap-2 group">
            <span className="text-[10px] font-mono text-gray-600 w-5 text-right shrink-0">{hop.hop}</span>
            <div className={`flex-1 flex items-center gap-2 px-2 py-1 rounded border transition-colors ${
              hop.timeout ? 'border-space-500/10 bg-space-900/30' :
              hop.is_target ? 'border-neon-500/30 bg-neon-500/5' :
              'border-space-500/15 bg-space-950/40 hover:border-space-500/30'
            }`}>
              {hop.ip ? (
                <>
                  <span className={`text-[10px] font-mono ${hop.is_target ? 'text-neon-400 font-bold' : 'text-gray-300'}`}>{hop.ip}</span>
                  {hop.hostname && <span className="text-[9px] text-gray-500 truncate">({hop.hostname})</span>}
                </>
              ) : (
                <span className="text-[10px] font-mono text-gray-600">* * *</span>
              )}
              {hop.avg_rtt != null ? (
                <span className={`text-[9px] font-mono ml-auto shrink-0 ${
                  hop.avg_rtt > 100 ? 'text-risk-critical' :
                  hop.avg_rtt > 50 ? 'text-amber-400' :
                  'text-gray-500'
                }`}>{hop.avg_rtt}ms</span>
              ) : hop.rtt_below_1ms ? (
                /* The tool gave an upper bound, not a figure. Shown as the
                   bound it is — this used to read "0.5ms", a number nothing
                   measured. */
                <span className="text-[9px] font-mono ml-auto shrink-0 text-gray-500">&lt;1ms</span>
              ) : null}
            </div>
            {/* Connector line */}
            {idx < trace.hops.length - 1 && (
              <div className="absolute left-[22px] mt-5 w-[1px] h-1 bg-space-500/20" />
            )}
          </div>
        ))}
      </div>

      {/* Analysis findings */}
      {trace.analysis.length > 0 && (
        <div className="mt-3 pt-3 border-t border-space-500/10 space-y-1.5">
          {trace.analysis.map((finding: any, idx: number) => (
            <div key={idx} className={`text-[10px] font-mono flex items-start gap-1.5 ${
              finding.type === 'firewall' ? 'text-risk-critical' :
              finding.type === 'nat' ? 'text-amber-400' :
              finding.type === 'latency' ? 'text-amber-500' :
              finding.type === 'warning' ? 'text-risk-high' :
              'text-gray-400'
            }`}>
              <span className="shrink-0 mt-0.5">
                {finding.type === 'firewall' ? '🛡️' :
                 finding.type === 'nat' ? '🔀' :
                 finding.type === 'latency' ? '⚡' :
                 finding.type === 'warning' ? '⚠️' : 'ℹ️'}
              </span>
              {finding.message}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
