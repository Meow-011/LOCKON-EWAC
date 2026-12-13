/**
 * HARDWARE READINESS. The most consequential panel on the page.
 *
 * A capture on hardware that cannot see the traffic returns nothing, and
 * "nothing" is indistinguishable from "the target is secure" — that is how this
 * tool could produce a confidently wrong report. So what the hardware cannot do
 * is stated up front, per feature, with the reason.
 *
 * WPS is not a row here: it is read from each access point's beacon elements on
 * every survey scan, through the ordinary Wi-Fi interface, and needs neither
 * Npcap nor monitor mode.
 */
import { useEngineStore } from '../../stores/engineStore';
import { engineIPC } from '../../lib/ipc';

export function HardwareReadinessCard() {
  // Hardware capability comes from the engine, so the UI shows what is actually
  // true of this rig rather than what it hopes is true.
  const caps = useEngineStore(s => s.capabilities);
  const config = useEngineStore(s => s.config);
  const connected = useEngineStore(s => s.connected);
  return (
    <div className={`glass-card p-6 mb-6 border-l-2 ${
      !caps ? 'border-l-space-500'
        : caps.unavailable_features.length === 0 && !(caps.unconfirmed_features?.length) ? 'border-l-signal-strong'
        : 'border-l-risk-high'
    }`}>
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0" /><path d="M1.42 9a16 16 0 0 1 21.16 0" /><path d="M8.53 16.11a6 6 0 0 1 6.95 0" /><line x1="12" y1="20" x2="12.01" y2="20" /></svg>
          Hardware Readiness (802.11)
        </h3>
        <div className="flex items-center gap-2">
          {/* Three states, not two. A feature that can start but whose
              precondition was never verified is not "available": counting it
              so once made this read ALL AVAILABLE on rigs where a scan could
              see nothing. */}
          {caps && (() => {
            const blocked = caps.unavailable_features.length;
            const unconfirmed = caps.unconfirmed_features?.length ?? 0;
            return (
              <span data-testid="capability-headline" className={`px-2 py-0.5 rounded text-[9px] font-tactical tracking-wider border ${
                blocked === 0 && unconfirmed === 0
                  ? 'bg-signal-strong/10 border-signal-strong/40 text-signal-strong'
                  : 'bg-risk-high/10 border-risk-high/40 text-risk-high'
              }`}>
                {blocked > 0 ? `${blocked} BLOCKED`
                  : unconfirmed > 0 ? `${unconfirmed} UNCONFIRMED`
                  : 'ALL AVAILABLE'}
              </span>
            );
          })()}
          <button
            onClick={() => engineIPC.send('check_capabilities', {
              interface_name: config.interfaceName || null,
            }).catch(console.error)}
            disabled={!connected}
            className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase disabled:opacity-40"
          >
            Re-probe
          </button>
        </div>
      </div>

      {!caps ? (
        <div className="text-xs font-mono text-gray-500">
          {connected ? 'Probing hardware capability…' : 'Engine offline — capability is unknown.'}
        </div>
      ) : (
        <>
          {/* Four tiles, one row. `sm:grid-cols-3` put three in the first row and
              left the 6 GHz tile alone under them; below `lg` they are two by two,
              which is still a whole grid. The detail wraps inside its quarter. */}
          <div data-testid="readiness-tiles" className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
            {[
              { label: 'NPCAP DRIVER', ok: caps.npcap.available, detail: caps.npcap.available === null ? caps.npcap.note : (caps.npcap.available ? (caps.npcap.service_state || 'present') : 'not installed') },
              { label: 'RAW L2 SOCKET', ok: caps.raw_socket.available, detail: caps.raw_socket.available ? 'available' : (caps.raw_socket.error || 'unavailable') },
              { label: 'ELEVATED', ok: caps.elevated, detail: caps.elevated ? 'administrator' : 'standard user' },
              // Whether a 6 GHz count of zero can mean anything. 802.11ax alone
              // is never read as 6 GHz; only the driver's band list says yes.
              (() => {
                const six = caps.wifi_bands?.bands?.['6 GHz'];
                return {
                  label: 'WI-FI 6 GHZ BAND',
                  ok: six?.state === 'supported' ? true : six?.state === 'not_supported' ? false : null,
                  detail: !six ? 'not reported by this engine'
                    : six.note ?? (six.source && six.source !== 'none' ? `from the ${six.source}` : 'Windows did not say'),
                };
              })(),
            ].map(item => (
              <div key={item.label} data-testid="readiness-tile" className="min-w-0 p-3 bg-space-800/50 rounded border border-space-500/10">
                <div className="text-[10px] text-gray-500 font-mono mb-1">{item.label}</div>
                <div className="flex items-center gap-2">
                  <div className={`w-2 h-2 rounded-full shrink-0 ${
                    item.ok === true ? 'bg-signal-strong'
                      : item.ok === false ? 'bg-risk-critical'
                      : 'bg-risk-high'
                  }`} />
                  <span className={`text-[10px] font-tactical ${
                    item.ok === true ? 'text-signal-strong' : item.ok === false ? 'text-risk-critical' : 'text-risk-high'
                  }`}>
                    {item.ok === true ? 'YES' : item.ok === false ? 'NO' : 'UNKNOWN'}
                  </span>
                </div>
                <div className="text-[9px] font-mono text-gray-600 mt-1 leading-snug break-words">{item.detail}</div>
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            {Object.entries(caps.features).map(([name, f]) => {
              const unconfirmed = f.ready && f.confirmed === false;
              return (
              <div key={name} className={`flex items-start gap-3 px-3 py-2 rounded border text-[10px] font-mono ${
                !f.ready ? 'bg-risk-critical/5 border-risk-critical/30'
                  : unconfirmed ? 'bg-risk-high/5 border-risk-high/30'
                  : 'bg-space-900/50 border-space-500/20'
              }`}>
                <span className={`shrink-0 w-20 font-tactical tracking-wider ${
                  !f.ready ? 'text-risk-critical' : unconfirmed ? 'text-risk-high' : 'text-signal-strong'
                }`}>
                  {!f.ready ? 'BLOCKED' : unconfirmed ? 'UNCONFIRMED' : 'READY'}
                </span>
                <span className="shrink-0 w-40 text-gray-300 uppercase">{name.replace(/_/g, ' ')}</span>
                <span className="text-gray-600 flex-1 leading-tight">
                  Requires {f.requires}.
                  {!f.ready && (f.blocked_by ?? f.caveat) && <span className="text-risk-high"> {f.blocked_by ?? f.caveat}</span>}
                  {f.ready && f.caveat && <span className="text-risk-high/70"> {f.caveat}</span>}
                  {f.note && <span className="text-gray-500"> {f.note}</span>}
                </span>
              </div>
              );
            })}
          </div>

          {caps.npcap.hint && (
            <div className="text-[10px] font-mono text-gray-400 mt-3 px-3 py-2 bg-space-800/50 rounded border border-space-500/20">
              {caps.npcap.hint}
            </div>
          )}
        </>
      )}
    </div>
  );
}
