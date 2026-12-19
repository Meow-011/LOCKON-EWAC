/** One web exposure check per web port, its result beneath its button. */
import { WEB_PORTS } from '../../../lib/constants';
import { severityClasses } from '../../../lib/severityStyle';
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import type { Inspections } from '../useInspections';

/** TCP ports a web service on the same host is treated as HTTPS on. */
const HTTPS_PORTS = [443, 8443, 9443];

/** The port a run's URL names (`https://10.0.0.80:443`), or NaN. */
const portOf = (url?: string | null) => Number(/:(\d+)$/.exec(url ?? '')?.[1]);

export function WebExposureCheck({ selectedHost, insp }: { selectedHost: DiscoveredHost; insp: Inspections }) {
  // Whether the sweep saw HTTPS on another port of this host: a plain-HTTP
  // service that does not redirect is a finding only when there is somewhere
  // to redirect to. Not the port itself: 8443 serving plain HTTP was told the
  // host had HTTPS because 8443 was open.
  const httpsElsewhere = (port: number) => selectedHost.open_ports
    .some(p => p.port !== port && HTTPS_PORTS.includes(p.port) && String(p.protocol ?? 'TCP').toUpperCase() !== 'UDP');
  return (
    <>
      {selectedHost.open_ports
        .filter(p => WEB_PORTS.includes(p.port))
        .map(p => {
          const run = insp.webExposure[`${selectedHost.ip}:${p.port}`];
          return (
            <div key={`we-${p.port}`} className="space-y-2" data-testid={`web-exposure-${p.port}`}>
              {run?.state === 'SCANNING' ? (
                <button
                  onClick={() => insp.stopWebExposure(selectedHost.ip, p.port)}
                  className="w-full py-3 bg-neon-500/10 text-neon-400 text-xs font-tactical tracking-widest rounded border border-neon-500/50 flex items-center justify-center gap-2"
                >
                  <svg className="w-4 h-4 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
                  CHECKING PORT {p.port}… (CLICK TO STOP)
                </button>
              ) : (
                <button
                  onClick={() => insp.startWebExposure(selectedHost.ip, p.port, httpsElsewhere(p.port))}
                  className="w-full py-3 bg-neon-500/10 hover:bg-neon-500 text-neon-400 hover:text-space-950 text-xs font-tactical tracking-widest rounded transition-all border border-neon-500/50 flex items-center justify-center gap-2"
                >
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><circle cx="11.5" cy="14.5" r="2.5"/><path d="M13.3 16.3 15 18"/></svg>
                  {run?.state === 'DONE' ? 'RE-CHECK' : 'CHECK'} WEB EXPOSURE — PORT {p.port}
                </button>
              )}
              {run?.state === 'ERROR' && (
                <div className="text-[10px] font-mono text-risk-high">{run.message}</div>
              )}
              {run?.state === 'DONE' && (
                <div className="w-full flex flex-col gap-2 bg-space-950 border border-neon-500/30 p-3 rounded text-sm">
                  <div className="flex justify-between items-center border-b border-space-500/20 pb-2">
                    {/* "Nothing exposed" only when every path was tested. */}
                    <span className="text-neon-400 font-tactical tracking-widest text-[10px]">
                      {run.findings.length ? `${run.findings.length} FINDING(S)` : run.complete ? 'NOTHING EXPOSED' : 'NO FINDING (INCOMPLETE)'}
                    </span>
                    {/* Out of every path in the check: a refused, failed or stopped path was not tested. */}
                    <span className="text-gray-500 font-mono text-[10px]">
                      {run.paths_answered ?? 0}/{run.paths_total ?? run.paths_attempted ?? 0} PATHS TESTED
                    </span>
                  </div>
                  {/* Where the paths were asked: the server can move the check to HTTPS, or to another port. */}
                  {run.url && (
                    <div className="text-[10px] font-mono text-gray-500 break-all">ASKED AT {run.url}</div>
                  )}
                  {run.scheme_note && (
                    <div className="text-[10px] font-mono text-neon-400/80">{run.scheme_note}</div>
                  )}
                  {run.findings.map((f: any, i: number) => (
                    <div key={i} className="text-[10px] font-mono leading-relaxed">
                      <div className="flex justify-between gap-2">
                        <span className="text-gray-200 break-all">
                          {f.title ? `${f.title}: ${f.path}` : f.path}
                          {/* A run that followed a redirect to HTTPS keeps what this port served itself: such a file is not at the URL above. */}
                          {typeof f.port === 'number' && Number.isFinite(portOf(run.url)) && f.port !== portOf(run.url) && (
                            <span className="text-gray-500"> (PORT {f.port})</span>
                          )}
                        </span>
                        <span className={severityClasses(f.severity).text}>{f.severity}</span>
                      </div>
                      <div className="text-gray-500">{f.evidence}</div>
                      <div className="text-gray-600">{f.remediation}</div>
                    </div>
                  ))}
                  {!run.complete && (
                    <div className="text-[10px] font-mono text-amber-400/90">
                      Incomplete: absence of a finding here does not mean the files are not there.
                    </div>
                  )}
                  {run.caveat && (
                    <div className="text-[10px] font-mono text-gray-500">{run.caveat}</div>
                  )}
                </div>
              )}
            </div>
          );
        })}
    </>
  );
}
