/**
 * What the sweep itself established about the host: a factory login that was
 * accepted, the certificate it presented, and the SNMP communities that answered.
 */
import { defaultCredsOf } from '../../../lib/apRisk';
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import { TlsCertificatePanel } from '../TlsCertificatePanel';

export function HostEvidence({ selectedHost }: { selectedHost: DiscoveredHost }) {
  return (
    <>
      {(defaultCredsOf(selectedHost).length > 0 || selectedHost.ssl_cert || selectedHost.snmp_communities) && (
        <div className="space-y-4">
          {defaultCredsOf(selectedHost).length > 0 && (
            <div className="bg-risk-critical/10 border border-risk-critical/30 rounded-lg p-4" data-testid="default-creds">
              <h4 className="text-[10px] font-tactical text-risk-critical tracking-wider mb-2 flex items-center gap-2">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"></path></svg>
                FACTORY DEFAULT LOGIN ACCEPTED
              </h4>
              <div className="space-y-1">
                {defaultCredsOf(selectedHost).map((c, i) => (
                  <div key={i} className="text-sm font-mono text-white">
                    {c.service ?? 'service'}{c.port ? ` :${c.port}` : ''} — {c.username}:{c.password || '(empty)'}
                  </div>
                ))}
              </div>
              <div className="text-[10px] font-mono text-gray-400 mt-2">
                Change the default password (or disable the account) on this device.
              </div>
            </div>
          )}

          {selectedHost.ssl_cert && <TlsCertificatePanel cert={selectedHost.ssl_cert} />}

          {selectedHost.snmp_communities && (
            <div className="bg-space-950/30 border border-space-500/20 rounded-lg p-4">
              <h4 className="text-[10px] font-tactical text-gray-400 tracking-wider mb-2">SNMP COMMUNITIES</h4>
              <div className="space-y-2">
                {selectedHost.snmp_communities.map((c: any, idx: number) => (
                  <div key={idx} className="text-xs font-mono">
                    <span className="text-amber-400">{c.community}</span>
                    <div className="text-[10px] text-gray-500 mt-0.5 truncate" title={c.sys_descr}>{c.sys_descr}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </>
  );
}
