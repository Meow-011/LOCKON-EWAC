/** The TLS / certificate inspection of the host's TLS port, and what it could not establish. */
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import { TLS_PORTS, type Inspections } from '../useInspections';
import { tlsRows } from '../tlsRows';
import { severityClasses } from '../../../lib/severityStyle';

export function TlsInspection({ selectedHost, insp }: { selectedHost: DiscoveredHost; insp: Inspections }) {
  const { report: sslScanReport, error: sslScanError } = insp.tls;
  const { ownsResult, startTlsScan, dismissTls } = insp;
  // Another host's finished result is not this host's: here it was never run.
  const sslScanState = insp.tls.state === 'SUCCESS' && !ownsResult('ssl', selectedHost.ip) ? 'IDLE' : insp.tls.state;
  const rows = sslScanState === 'SUCCESS' && sslScanReport
    ? tlsRows(String(sslScanReport.target ?? selectedHost.ip), sslScanReport) : [];
  return (
    <>
      {/* ───────────────────────── TLS INSPECTION ─────────────────────────
          `start_deep_ssl_scan` reached nothing before this. The engine
          handler, the policy gate and `deep_ssl_scan` were all written
          and tested; no code path sent the command, and no listener read
          either of the two events it answers with.

          The port list is the common implicit-TLS set rather than 443
          alone, because a mail or LDAP service with an expired
          certificate is the same finding and the port scan already
          reports those. 80 is deliberately absent: STARTTLS is a
          different negotiation and this scanner does not speak it, so
          offering the button there would produce a failure that reads
          like a result. */}
      {selectedHost.open_ports.some(p => TLS_PORTS.includes(p.port)) && (
        <>
          {sslScanState === 'IDLE' && (
            <button
              onClick={() => startTlsScan(selectedHost)}
              className="w-full py-3 bg-emerald-500/10 hover:bg-emerald-600 text-emerald-400 hover:text-white text-xs font-tactical tracking-widest rounded transition-all border border-emerald-500/50 flex items-center justify-center gap-2"
            >
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></svg>
              TLS / CERTIFICATE INSPECTION
            </button>
          )}

          {sslScanState === 'SCANNING' && (
            <div className="w-full flex items-center justify-center gap-2 bg-space-900 border border-emerald-500/50 p-3 rounded text-sm relative">
              <svg className="w-4 h-4 text-emerald-500 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
              <span className="text-emerald-400 font-mono text-xs">NEGOTIATING TLS, READING CERTIFICATE…</span>
            </div>
          )}

          {sslScanState === 'SUCCESS' && ownsResult('ssl', selectedHost.ip) && (
            <div className="w-full flex flex-col gap-2 bg-space-950 border border-emerald-500/30 p-3 rounded text-sm relative">
              <button onClick={dismissTls} className="absolute top-2 right-2 p-1 text-gray-500 hover:text-white transition-colors rounded hover:bg-space-800">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
              <span className="text-emerald-400 font-tactical tracking-widest text-[10px] border-b border-space-500/20 pb-2">
                TLS INSPECTION{sslScanReport?.port ? ` — PORT ${sslScanReport.port}` : ''}
              </span>

              {sslScanError ? (
                <div className="text-[10px] font-mono text-risk-high bg-risk-high/10 border border-risk-high/30 rounded px-3 py-2 leading-relaxed">
                  {sslScanError}
                  <div className="text-gray-400 mt-1">
                    Nothing here says this host's TLS is sound — only that it could not be examined.
                  </div>
                </div>
              ) : (
                <div className="space-y-2 mt-1 text-[10px] font-mono">
                  {/* Certificate identity first: it is what an operator
                      writes down, and it is also how they tell whether
                      they scanned what they meant to. */}
                  <div className="grid grid-cols-2 gap-2">
                    <div><span className="text-gray-600">SUBJECT</span><div className="text-gray-300 break-all">{sslScanReport?.cn || 'not reported'}</div></div>
                    <div><span className="text-gray-600">ISSUER</span><div className="text-gray-300 break-all">{sslScanReport?.issuer || 'not reported'}</div></div>
                    <div><span className="text-gray-600">EXPIRES</span><div className={sslScanReport?.expired ? 'text-risk-critical font-bold' : 'text-gray-300'}>{sslScanReport?.expires || 'not reported'}{sslScanReport?.expired ? ' (EXPIRED)' : ''}</div></div>
                    <div><span className="text-gray-600">PROTOCOL</span><div className="text-gray-300">{sslScanReport?.protocol || 'not reported'}{sslScanReport?.cipher_name ? ` · ${sslScanReport.cipher_name}` : ''}</div></div>
                  </div>

                  {rows.length > 0 && (
                    <div className="space-y-1 pt-1">
                      {rows.map(row => {
                        const style = row.severity ? severityClasses(row.severity) : null;
                        return (
                          <div key={row.key} data-tls-finding className={`rounded px-2 py-1.5 border leading-relaxed ${
                            style ? `${style.bg} ${style.border} ${style.text}` : 'bg-space-800 border-space-500/30 text-gray-300'
                          }`}>
                            {row.severity && <><span className="font-bold">{row.severity}</span>{' — '}</>}
                            <span>{row.text}</span>
                            {row.detail && <div className="text-gray-400 mt-0.5">{row.detail}</div>}
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {/*
                    The inconclusive list is rendered with the same
                    weight as the findings, which is the whole reason
                    `deep_ssl_scan` builds one: "a check that did not run
                    produces an entry in `inconclusive`, never a
                    finding". Hiding it here would undo that in the one
                    place the operator actually reads.
                  */}
                  {Array.isArray(sslScanReport?.inconclusive) && sslScanReport.inconclusive.length > 0 && (
                    <div className="pt-1">
                      <div className="text-gray-500 mb-1">NOT ESTABLISHED ({sslScanReport.inconclusive.length})</div>
                      <div className="space-y-1">
                        {sslScanReport.inconclusive.map((c: any, i: number) => (
                          <div key={i} className="bg-space-800 border border-space-500/30 rounded px-2 py-1 text-gray-400 leading-relaxed">
                            <span className="text-gray-300">{c.check}</span> — {c.reason}
                          </div>
                        ))}
                      </div>
                      <div className="text-gray-600 mt-1 leading-relaxed">
                        These checks did not run. Their absence from the findings above is not a pass.
                      </div>
                    </div>
                  )}

                  {/* Only over a report: with none, nothing ran and nothing can be said to have passed. */}
                  {sslScanReport && rows.length === 0
                    && (!sslScanReport?.inconclusive || sslScanReport.inconclusive.length === 0) && (
                    <div className="text-signal-strong bg-signal-strong/10 border border-signal-strong/30 rounded px-2 py-1.5 leading-relaxed">
                      Every check ran, and none of them raised anything on this port.
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </>
  );
}
