/** SMB enumeration: SMBv1, signing, the NTLM identity, and the shares a null session reaches. */
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import { SMB_PORTS, type Inspections } from '../useInspections';

export function SmbEnumeration({ selectedHost, insp }: { selectedHost: DiscoveredHost; insp: Inspections }) {
  const { findings: smbEnumFindings } = insp.smb;
  const { ownsResult, startSmbEnum, dismissSmb } = insp;
  // Another host's finished result is not this host's: here it was never run.
  const smbEnumState = insp.smb.state === 'SUCCESS' && !ownsResult('smb', selectedHost.ip) ? 'IDLE' : insp.smb.state;
  return (
    <>
      {/* SMB / AD ENUM BUTTON */}
      {selectedHost.open_ports.some(p => SMB_PORTS.includes(p.port)) && (
        <>
          {smbEnumState === 'IDLE' && (
            <button
              onClick={() => startSmbEnum(selectedHost.ip)}
              className="w-full py-3 bg-blue-500/10 hover:bg-blue-600 text-blue-400 hover:text-white text-xs font-tactical tracking-widest rounded transition-all border border-blue-500/50 flex items-center justify-center gap-2"
            >
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 22h14a2 2 0 0 0 2-2V7.5L14.5 2H6a2 2 0 0 0-2 2v4" /><polyline points="14 2 14 8 20 8" /><path d="M2 15h10" /><path d="m9 18 3-3-3-3" /></svg>
              SMB DEEP ENUMERATION
            </button>
          )}

          {smbEnumState === 'SCANNING' && (
            <div className="w-full flex items-center justify-center gap-2 bg-space-900 border border-blue-500/50 p-3 rounded text-sm relative">
              <svg className="w-4 h-4 text-blue-500 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
              <span className="text-blue-400 font-mono text-xs">PROBING NTLM CHALLENGE & SMBv1...</span>
            </div>
          )}

          {smbEnumState === 'SUCCESS' && ownsResult('smb', selectedHost.ip) && smbEnumFindings && (
            <div className="w-full flex flex-col gap-2 bg-space-950 border border-blue-500/30 p-3 rounded text-sm relative">
              <button onClick={dismissSmb} className="absolute top-2 right-2 p-1 text-gray-500 hover:text-white transition-colors rounded hover:bg-space-800">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
              <span className="text-blue-400 font-tactical tracking-widest text-[10px] border-b border-space-500/20 pb-2">SMB ENUMERATION REPORT</span>

              <div className="space-y-2 mt-1">
                <div className="flex justify-between items-center text-[10px] font-mono">
                  <span className="text-gray-500">SMBv1 SUPPORT:</span>
                  {/*
                    Three states, not two. The check returns null when
                    it could not reach the host at all, and rendering
                    that as DISABLED reported a clean security posture
                    for a machine that was merely firewalled.
                  */}
                  <span className={
                    smbEnumFindings.smbv1_enabled === true ? 'text-risk-critical animate-pulse font-bold'
                    : smbEnumFindings.smbv1_enabled === false ? 'text-signal-strong'
                    : 'text-gray-500'
                  }>
                    {smbEnumFindings.smbv1_enabled === true ? 'ENABLED (VULNERABLE)'
                     : smbEnumFindings.smbv1_enabled === false ? 'DISABLED'
                     : 'COULD NOT DETERMINE'}
                  </span>
                </div>
                {/*
                  The evidence behind the verdict.

                  DISABLED and COULD NOT DETERMINE were the same value until
                  now — the probe was malformed, so every host got the second
                  one — and the two are opposite claims. A reset from a host
                  that answers SMB2 is a refusal; a reset from a host that
                  answers nothing is silence. The engine says which, and the
                  note also carries the limit of the inference, since a
                  middlebox can reset a connection too.
                */}
                {smbEnumFindings.smbv1_note && (
                  <div className="text-[9px] font-mono text-gray-500 leading-snug -mt-1 mb-1">
                    {String(smbEnumFindings.smbv1_note)}
                  </div>
                )}

                <div className="flex justify-between items-center text-[10px] font-mono">
                  <span className="text-gray-500">SMB SIGNING:</span>
                  <span className={
                    smbEnumFindings.signing_required === true ? 'text-signal-strong' :
                    smbEnumFindings.signing_required === false ? 'text-amber-400 font-bold' :
                    'text-gray-500'
                  }>
                    {smbEnumFindings.signing_required === true ? 'REQUIRED' :
                     smbEnumFindings.signing_required === false ? 'NOT REQUIRED (RELAY RISK)' :
                     'UNKNOWN'}
                  </span>
                </div>

                <div className="flex justify-between items-center text-[10px] font-mono">
                  <span className="text-gray-500">OS VERSION:</span>
                  <span className="text-gray-300">{smbEnumFindings.os_version || 'Unknown'}</span>
                </div>

                <div className="flex justify-between items-center text-[10px] font-mono">
                  <span className="text-gray-500">DOMAIN/WORKGROUP:</span>
                  <span className="text-white bg-space-800 px-1 rounded">{smbEnumFindings.domain_name || 'Unknown'}</span>
                </div>

                <div className="flex justify-between items-center text-[10px] font-mono">
                  <span className="text-gray-500">COMPUTER NAME:</span>
                  <span className="text-gray-300">{smbEnumFindings.computer_name || 'Unknown'}</span>
                </div>

                {(smbEnumFindings.dns_domain_name || smbEnumFindings.dns_computer_name) && (
                  <div className="pt-2 border-t border-space-500/10 mt-2">
                    {smbEnumFindings.dns_domain_name && (
                      <div className="flex justify-between items-center text-[9px] font-mono">
                        <span className="text-gray-600">DNS DOMAIN:</span>
                        <span className="text-gray-400">{smbEnumFindings.dns_domain_name}</span>
                      </div>
                    )}
                    {smbEnumFindings.dns_computer_name && (
                      <div className="flex justify-between items-center text-[9px] font-mono">
                        <span className="text-gray-600">DNS HOST:</span>
                        <span className="text-gray-400">{smbEnumFindings.dns_computer_name}</span>
                      </div>
                    )}
                  </div>
                )}

                {/* Share Enumeration Results */}
                {smbEnumFindings.shares && smbEnumFindings.shares.length > 0 && (
                  <div className="pt-2 border-t border-space-500/10 mt-2">
                    <div className="text-[9px] font-mono text-gray-500 mb-1.5">ACCESSIBLE SHARES:</div>
                    <div className="space-y-1">
                      {smbEnumFindings.shares.map((share: any, i: number) => (
                        <div key={i} className="flex items-center justify-between text-[10px] font-mono bg-space-900/50 px-2 py-1 rounded">
                          <span className="text-gray-300 flex items-center gap-1.5">
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 text-blue-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
                            \\{share.name}
                          </span>
                          {/* The engine sends 'OPEN' or 'DENIED'. This compared with
                              'FULL', which it never sends, so every share an anonymous
                              session reached was labelled ACCESS DENIED. */}
                          <span className={share.access === 'OPEN' ? 'text-risk-critical font-bold' : 'text-gray-500'}>
                            {share.access === 'OPEN' ? 'OPEN ACCESS' : 'ACCESS DENIED'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {smbEnumFindings.shares && smbEnumFindings.shares.length === 0 && (
                  <div className="pt-2 border-t border-space-500/10 mt-2">
                    <div className="text-[9px] font-mono text-gray-600">NO SHARES ACCESSIBLE VIA NULL SESSION</div>
                    {/*
                      Why, in the engine's own words. An empty list has two
                      causes that read identically without it: a session was
                      established and nothing was reachable, or the server
                      refused the anonymous session outright. Both are
                      results; they are not the same result.
                    */}
                    {smbEnumFindings.shares_note && (
                      <div className="text-[9px] font-mono text-gray-500 mt-1 leading-snug">
                        {String(smbEnumFindings.shares_note)}
                      </div>
                    )}
                  </div>
                )}
                {/*
                  `shares: null` means the enumeration never got an answer
                  it could read, which is not the same claim as "no shares
                  are accessible". The engine reports it in `inconclusive`;
                  this is the screen's half of saying so, because the
                  branch above renders a clean result and an operator
                  cannot tell the two apart from an absent section.
                */}
                {smbEnumFindings.shares === null && (
                  <div className="pt-2 border-t border-space-500/10 mt-2">
                    <div className="text-[9px] font-mono text-amber-400">
                      SHARE ENUMERATION INCONCLUSIVE — This is NOT evidence that no
                      shares are exposed.
                    </div>
                    {smbEnumFindings.shares_note && (
                      <div className="text-[9px] font-mono text-amber-400/70 mt-1 leading-snug">
                        {String(smbEnumFindings.shares_note)}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </>
  );
}
