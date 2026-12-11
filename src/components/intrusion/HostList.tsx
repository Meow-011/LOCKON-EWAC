/**
 * The hosts the sweep found, as cards, or what to say when there are none.
 *
 * Every colour here is the rule set's (see `hostAssessment.ts`), never a port
 * number's.
 */
import { motion, AnimatePresence } from 'framer-motion';
import { severityClasses } from '../../lib/severityStyle';
import type { DiscoveredHost } from '../../stores/intrusionStore';
import { byConcern, deviceIcon, findingHeadline, type HostAssessment } from './hostAssessment';

/** Short enough to sit inside a port badge. */
const SEVERITY_SHORT: Record<string, string> = {
  CRITICAL: 'CRIT', HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW', INFO: 'INFO',
};

export function HostList({
  hostList, anyHostInSubnet, isActive, hasScanned, targetSubnet, newDevices,
  riskStyle, portSeverity, hostFindings, onAnalyze,
}: {
  /** The hosts that pass the filter and the search, sorted. */
  hostList: DiscoveredHost[];
  /** Whether the selected subnet has any host at all, before filtering. */
  anyHostInSubnet: boolean;
  isActive: boolean;
  hasScanned: boolean;
  targetSubnet: string | null;
  newDevices: string[];
  riskStyle: HostAssessment['riskStyle'];
  portSeverity: HostAssessment['portSeverity'];
  hostFindings: HostAssessment['hostFindings'];
  onAnalyze: (ip: string) => void;
}) {
  return (
    <div className="flex-1 overflow-y-auto no-scrollbar pb-10">
    {!isActive && !anyHostInSubnet && (
      hasScanned ? (
        <div className="h-full flex flex-col items-center justify-center border-2 border-dashed border-space-500/20 rounded-xl p-6 bg-space-900/30">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-16 h-16 text-risk-high mb-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line>
          </svg>
          <h3 className="text-xl font-tactical text-gray-300 tracking-wider mb-4">NO TARGETS DETECTED</h3>

          <div className="bg-space-950/60 border border-space-500/30 rounded-lg p-5 max-w-2xl w-full text-left">
            <h4 className="text-xs font-tactical text-risk-high mb-3 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="10.29 3.86 1.82 18 2 21 22 21 22.18 18 13.71 3.86 10.29 3.86"></polygon><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
              TACTICAL ADVISORY: ZERO NODE RESPONSE
            </h4>
            <ul className="space-y-3 text-sm font-mono text-gray-400">
              <li className="flex gap-2">
                <span className="text-neon-500 mt-0.5">»</span>
                <div><strong className="text-gray-300">AP Isolation Active:</strong> Public Wi-Fi networks (hotels, cafes, hospitals) typically block client-to-client communication. This is a network restriction, not a scanner fault.</div>
              </li>
              <li className="flex gap-2">
                <span className="text-neon-500 mt-0.5">»</span>
                {/* What DEEP does differently, not a promise to get past anything:
                    it probes the whole range when no address answered ARP. */}
                <div><strong className="text-gray-300">No ARP answers:</strong> QUICK and STEALTH probe only the addresses that answered ARP. If none did, a <span className="text-neon-400">DEEP SCAN</span> probes the whole range directly. A host that drops every probe still will not show.</div>
              </li>
              <li className="flex gap-2">
                <span className="text-neon-500 mt-0.5">»</span>
                <div><strong className="text-gray-300">Subnet Mismatch:</strong> Ensure the target subnet ({targetSubnet}) aligns with the physical network architecture.</div>
              </li>
            </ul>
          </div>
        </div>
      ) : (
        <div className="h-full flex flex-col items-center justify-center border-2 border-dashed border-space-500/20 rounded-xl p-10 bg-space-900/30 relative overflow-hidden group">
          {/* Tactical Radar Background */}
          <div className="absolute inset-0 flex items-center justify-center opacity-[0.03] group-hover:opacity-10 transition-opacity duration-1000">
            <div className="w-[500px] h-[500px] rounded-full border-2 border-space-400 animate-[spin_10s_linear_infinite] border-t-transparent border-l-transparent"></div>
            <div className="absolute w-[350px] h-[350px] rounded-full border border-space-400 border-dashed animate-[spin_15s_linear_infinite_reverse]"></div>
            <div className="absolute w-[200px] h-[200px] rounded-full border border-space-400"></div>
            <div className="absolute w-full h-[1px] bg-space-400"></div>
            <div className="absolute h-full w-[1px] bg-space-400"></div>
          </div>

          <div className="relative z-10 flex flex-col items-center">
            <img src="/illustrations/awaiting.svg" alt="Awaiting Orders" className="w-36 h-36 opacity-50 mb-4" />
            <h3 className="text-lg font-tactical text-gray-400 tracking-wider mb-2">AWAITING ORDERS</h3>
            <p className="text-sm font-mono text-gray-600 max-w-md text-center">
              Initiate subnet sweep to map out connected devices, identify open service ports, and evaluate potential intrusion vectors within the Local Area Network.
            </p>
          </div>
        </div>
      )
    )}

      {/*
        One grid. There were two, nested, since the page was split into
        components: the cards were laid out three-up inside the outer grid's
        first column, a third of the page, so each card was a ninth of it and
        the address, hostname and service badges were cut off.
      */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        <AnimatePresence>
          {hostList.map((host) => {
            const risk = riskStyle(host);
            return (
              <motion.div
                key={host.ip}
                initial={{ opacity: 0, scale: 0.95 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.95 }}
                transition={{ duration: 0.2 }}
                className={`glass-card p-5 relative overflow-hidden group border ${risk.border} ${risk.bg} transition-all duration-300`}
              >
                {host.isSelf && (
                  <div className="absolute top-0 right-0 bg-amber-500/10 px-3 py-1 text-[10px] font-tactical text-amber-300 border-b border-l border-amber-500/30 rounded-bl-lg">
                    THIS MACHINE
                  </div>
                )}
                {host.isGateway && !host.isSelf && (
                  <div className="absolute top-0 right-0 bg-neon-500/10 px-3 py-1 text-[10px] font-tactical text-neon-400 border-b border-l border-neon-500/30 rounded-bl-lg">
                    NETWORK GATEWAY
                  </div>
                )}
                {newDevices.includes(host.ip) && !host.isGateway && !host.isSelf && (
                  <div className="absolute top-0 right-0 bg-neon-500/20 px-3 py-1 text-[10px] font-tactical text-neon-400 border-b border-l border-neon-500/50 rounded-bl-lg animate-pulse">
                    NEW TARGET
                  </div>
                )}

                <div className="flex items-start gap-4 mb-4 mt-2">
                  <div className="flex items-center justify-center w-14 h-14 shrink-0">
                    {(() => {
                            const icon = deviceIcon(host.os);
                            const iconClass = "w-14 h-14 object-contain";
                            return icon === 'Unknown'
                              ? <img src={`/icons/devices/Unknown.svg`} alt="Unknown" className={`${iconClass} opacity-70`} />
                              : <img src={`/icons/devices/${icon}.svg`} alt={icon} className={iconClass} />;
                          })()}
                  </div>
                  <div>
                    <h3 className={`text-xl font-mono font-bold ${risk.iconText.replace('text-', 'text-').replace('-500', '-300')}`}>{host.ip}</h3>
                    <p className="text-xs font-mono text-gray-400 mt-1">{host.hostname}</p>
                    <p className="text-[10px] font-tactical text-gray-500 uppercase mt-1">{host.os}</p>
                  </div>
                </div>

                {/*
                  What the rule set raised, in words. The card was only tinted:
                  RECON SUMMARY said "1 VULN" and the operator had to open the
                  drawer -- or the PDF -- to learn what it was.
                */}
                {host.isSelf && (
                  <div data-testid="card-self" className="mb-3 text-xs font-mono text-amber-300/80 leading-snug">
                    The computer running this sweep. Its ports are listed, but it is not assessed: it is not part of the network under audit.
                  </div>
                )}
                {(() => {
                  const found = [...hostFindings(host)].sort(byConcern);
                  if (found.length === 0) return null;
                  const top = found[0];
                  const c = severityClasses(top.severity);
                  return (
                    <div data-testid="card-finding" className="mb-3 flex items-start gap-2 text-xs font-mono">
                      <span className={`shrink-0 px-1.5 py-0.5 rounded border text-[10px] font-tactical ${c.border} ${c.text}`}>{top.severity}</span>
                      <span className="text-gray-300 leading-snug">
                        {findingHeadline(top, host.ip)}
                        {found.length > 1 && <span className="text-gray-500"> +{found.length - 1} more</span>}
                      </span>
                    </div>
                  );
                })()}

                <div className="bg-space-950/60 rounded border border-space-500/20 p-3">
                  <div className="text-[10px] font-mono text-gray-500 mb-2">IDENTIFIED SERVICES</div>
                  {host.open_ports.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {host.open_ports.map((p, i) => {
                        /*
                          Coloured by what the rule set says about this
                          port, not by the port number. The old branch
                          painted anything in a hardcoded list HIGH,
                          including port 22 — which the rule set does not
                          consider a finding at all.
                        */
                        const sev = portSeverity(host, p.port);
                        const badgeStyle = sev
                          ? `${severityClasses(sev).bg} ${severityClasses(sev).border} ${severityClasses(sev).text}`
                          : 'bg-space-800 border-space-500/50 text-gray-300';
                        const dotStyle = sev
                          ? `${severityClasses(sev).dot}${sev === 'CRITICAL' || sev === 'HIGH' ? ' animate-pulse' : ''}`
                          : 'bg-gray-400';

                        return (
                          <span key={`${p.port}-${i}`} title={sev ? `${sev}: raised by the rule set` : 'Open; the rule set raises nothing for it'} className={`text-xs font-mono border px-2 py-0.5 rounded flex items-center gap-1.5 transition-colors cursor-default ${badgeStyle}`}>
                            <span className={`w-1.5 h-1.5 rounded-full ${dotStyle}`} />
                            {p.port} {p.service}
                            {/* In words as well as in colour: amber and red are
                                one colour to a red-green colour-blind reader. */}
                            {sev && <span data-testid="port-severity" className="text-[9px] font-tactical tracking-wider opacity-90">{SEVERITY_SHORT[sev]}</span>}
                          </span>
                        );
                      })}
                    </div>
                  ) : (
                    <span className="text-xs font-mono text-gray-600 block">None of the ports probed is open.</span>
                  )}
                </div>

                <button
                  onClick={() => onAnalyze(host.ip)}
                  className={`w-full mt-4 py-2 border ${risk.border} text-xs font-tactical uppercase tracking-widest rounded transition-all duration-300 bg-space-900/50 hover:bg-neon-500 hover:text-space-950 hover:border-neon-500 ${risk.iconText.replace('text-', 'text-')} hover:text-space-950`}
                >
                  Analyze Node
                </button>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </div>
  );
}
