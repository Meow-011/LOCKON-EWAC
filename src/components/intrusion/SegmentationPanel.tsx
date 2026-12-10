/**
 * The network segmentation check, beside the recon summary.
 *
 * `start_vlan_detect` had no caller, and unlike the TLS scan it belongs to the
 * network rather than to a host: it reads every subnet the sweep found, so it
 * sits beside the recon summary and not in the host drawer.
 *
 * Most of what it returns is inferred rather than measured, and the panel is
 * built around saying which is which. A VLAN id read off the third octet renders
 * as a guess with its basis attached; a gateway assumed to be the first usable
 * address says it is assumed; and only `gateway_alive` — one ping, one answer —
 * is shown as a measurement. The engine ships the basis strings alongside the
 * values so this cannot drift apart from what the numbers actually are.
 */
import { ipInCidr } from '../../lib/cidr';
import { SEVERITY_ORDER, segmentationFindingRating } from '../../lib/riskEngine';
import { severityClasses } from '../../lib/severityStyle';
import type { DiscoveredHost, SweepScope } from '../../stores/intrusionStore';
import type { Inspections } from './useInspections';

/**
 * The way into the check, at the end of the RECON SUMMARY row.
 *
 * It was a bar the width of the page holding one button, 50px of the host
 * list's height before the check had run at all. The panel takes that space
 * once there is a result to show.
 */
export function SegmentationStartButton({ onStart }: { onStart: () => void }) {
  return (
    <button
      onClick={onStart}
      className="ml-auto px-3 py-1 bg-space-900/60 hover:bg-space-800 border border-space-500/20 hover:border-indigo-500/40 text-gray-400 hover:text-indigo-300 text-[10px] font-tactical tracking-wider rounded transition-all flex items-center gap-2 whitespace-nowrap"
    >
      <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="2" y="2" width="8" height="8" rx="1" /><rect x="14" y="2" width="8" height="8" rx="1" /><rect x="2" y="14" width="8" height="8" rx="1" /><rect x="14" y="14" width="8" height="8" rx="1" /></svg>
      ANALYSE NETWORK SEGMENTATION
    </button>
  );
}

export function SegmentationPanel({ vlan, open, onToggleOpen, onDismiss, hosts, sweepScopes }: {
  vlan: Inspections['vlan'];
  /**
   * Collapsed by default once a scan completes. The summary line carries the
   * result an operator came for in about 44px; the table is the evidence behind
   * it and worth roughly 200px of the host list, so it is opened on request.
   * Held by the page, so it stays open across sweeps once opened.
   */
  open: boolean;
  onToggleOpen: () => void;
  onDismiss: () => void;
  hosts: Record<string, DiscoveredHost>;
  sweepScopes: Record<string, SweepScope>;
}) {
  // Not run yet: the start button lives in the RECON SUMMARY row (below).
  if (vlan.state === 'IDLE') return null;
  return (
    <div className="mb-3">

      {vlan.state === 'SCANNING' && (
        <div className="w-full flex items-center justify-center gap-2 py-2 bg-space-900/60 border border-indigo-500/40 rounded">
          <svg className="w-3.5 h-3.5 text-indigo-400 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
          <span className="text-indigo-300 font-mono text-[10px]">{vlan.progress || 'PROBING SEGMENT BOUNDARIES…'}</span>
        </div>
      )}

      {vlan.state === 'DONE' && (() => {
        /*
          Collapsed to one line by default, and a table when opened.

          The first version of this put every subnet on two lines with
          "(basis not stated)" written out eight times, and ran to about
          470px. It did not overlap the host cards — it is an ordinary
          block and they sit in a `flex-1 overflow-y-auto` sibling — but
          every pixel it took came out of their viewport, so with four
          subnets the operator saw the bottom edge of two cards and
          nothing else. Squeezing looks exactly like covering.

          The qualification is said once, in a column header and a
          footnote, instead of once per value. That was the single
          largest thing on screen and it was repetition, not information.
        */
        const rows = Array.isArray(vlan.report?.vlan_map) ? vlan.report.vlan_map : [];
        const findings = Array.isArray(vlan.report?.findings) ? vlan.report.findings : [];
        const answered = rows.filter((v: any) => v?.gateway_alive === true).length;
        const routed = findings.find((f: any) => f?.type === 'inter_vlan');
        /*
          Rated by the rule set, never by the engine's own label.

          `vlan_detect.py` sends rogue DHCP as HIGH, and this panel printed that
          in red while the report's findings table printed the rule set's
          MEDIUM / SUSPECTED for the same finding. A type the rule set does not
          score carries no label at all.
        */
        const rated: { f: any; rating: ReturnType<typeof segmentationFindingRating> }[] =
          findings.map((f: any) => ({ f, rating: segmentationFindingRating(f) }));
        const worst = rated
          .filter(r => r.rating && SEVERITY_ORDER[r.rating.severity] >= SEVERITY_ORDER.MEDIUM)
          .sort((a, b) => SEVERITY_ORDER[b.rating!.severity] - SEVERITY_ORDER[a.rating!.severity])[0];

        // The engine's own words for why a value is what it is. Collected
        // rather than assumed, so a future basis reaches the footnote
        // instead of being quietly replaced by this file's idea of it.
        const bases = (key: string) => [...new Set(
          rows.map((v: any) => v?.[key]).filter((b: unknown): b is string => typeof b === 'string' && !!b)
        )];
        /*
          How many machines are in each range, and whether anyone looked.

          The trap this avoids is printing `0`. A sweep covers one subnet
          at a time, so the segmentation map routinely lists three ranges
          nothing has ever probed -- and `0 found` for those would read as
          "we looked and the VLAN is empty", which is the exact shape of
          claim this project exists not to make. A range with no sweep
          scope says so instead.

          The coverage figure comes from the sweep's own record rather
          than from the host count, because "2 found" means very different
          things out of 254 addresses probed and out of 6.
        */
        const statsFor = (cidr: string) => {
          const scope = sweepScopes[cidr];
          if (!scope) return null;
          // A figure the engine did not send is "n/r", never 0 or "null".
          const figure = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? String(v) : 'n/r');
          return {
            found: Object.values(hosts).filter(h => ipInCidr(h.ip, cidr)).length,
            probed: figure(scope.addressesProbed),
            inRange: figure(scope.addressesInRange),
          };
        };

        const vlanBasis = bases('vlan_id_basis');
        const gwBasis = bases('gateway_basis');

        return (
          <div className="w-full bg-space-950 border border-indigo-500/30 rounded">
            {/* The summary line, which is the whole result for most runs. */}
            <div className="flex items-center gap-2 px-3 py-2">
              <button
                onClick={onToggleOpen}
                className="flex items-center gap-2 flex-1 min-w-0 text-left group"
                aria-expanded={open}
              >
                <svg xmlns="http://www.w3.org/2000/svg"
                  className={`w-3 h-3 shrink-0 text-gray-500 group-hover:text-indigo-300 transition-transform ${open ? 'rotate-90' : ''}`}
                  viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <polyline points="9 18 15 12 9 6" />
                </svg>
                <span className="text-indigo-300 font-tactical tracking-widest text-[10px] shrink-0">SEGMENTATION</span>
                {vlan.error ? (
                  <span className="text-[10px] font-mono text-risk-high truncate">could not be analysed</span>
                ) : (
                  <span className="text-[10px] font-mono text-gray-400 truncate">
                    {rows.length} subnet(s) · {answered} gateway(s) answered
                    {routed && <span className="text-risk-medium"> · inter-VLAN routing</span>}
                    {worst && <span className={severityClasses(worst.rating!.severity).text}> · {String(worst.f?.message ?? `${worst.rating!.severity} finding`).slice(0, 48)}</span>}
                  </span>
                )}
              </button>
              <button
                onClick={onDismiss}
                title="Dismiss"
                className="p-1 text-gray-500 hover:text-white transition-colors rounded hover:bg-space-800 shrink-0"
              >
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
            </div>

            {open && (
              <div className="border-t border-space-500/20 px-3 py-2">
                {vlan.error ? (
                  <div className="text-[10px] font-mono text-risk-high leading-relaxed">
                    {vlan.error}
                    <div className="text-gray-400 mt-1">
                      Nothing here says this network is segmented or flat — only that it was not analysed.
                    </div>
                  </div>
                ) : (
                  <>
                    {/* The findings first: they are the result, the table is the evidence. */}
                    {rated.length > 0 && (
                      <div className="space-y-1 mb-2">
                        {rated.map(({ f, rating }, i: number) => (
                          <div key={i} className={`text-[10px] font-mono leading-relaxed rounded px-2 py-1 border ${
                            rating && SEVERITY_ORDER[rating.severity] >= SEVERITY_ORDER.MEDIUM
                              ? severityClasses(rating.severity).chip
                              : 'bg-space-900/60 border-space-500/20 text-gray-400'
                          }`}>
                            {rating
                              ? <><span className="font-bold">{rating.severity} / {rating.confidence}</span> — {String(f?.message ?? 'no message')}</>
                              : String(f?.message ?? 'no message')}
                          </div>
                        ))}
                      </div>
                    )}

                    {rows.length > 0 && (
                      // Capped and scrolled: a sweep of a dozen subnets must
                      // not take the host list's viewport with it, which is
                      // the fault this whole rewrite is for.
                      <div className="max-h-48 overflow-y-auto no-scrollbar">
                        <table className="w-full text-[10px] font-mono border-collapse">
                          <thead className="sticky top-0 bg-space-950">
                            <tr className="text-gray-600 text-left">
                              <th className="font-normal pb-1 pr-3">SUBNET</th>
                              <th className="font-normal pb-1 pr-3">VLAN<span className="text-gray-700">*</span></th>
                              <th className="font-normal pb-1 pr-3">GATEWAY<span className="text-gray-700">*</span></th>
                              <th className="font-normal pb-1 pr-3">CLASS</th>
                              <th className="font-normal pb-1 pr-3">HOSTS</th>
                              <th className="font-normal pb-1 text-right">GATEWAY</th>
                            </tr>
                          </thead>
                          <tbody>
                            {rows.map((v: any, i: number) => (
                              <tr key={i} className="border-t border-space-500/10">
                                <td className="py-1 pr-3 text-gray-200 whitespace-nowrap">{String(v?.subnet ?? '?')}</td>
                                {v?.error ? (
                                  <td colSpan={5} className="py-1 text-risk-high">could not be read: {String(v.error)}</td>
                                ) : (
                                  <>
                                    <td className="py-1 pr-3 text-gray-400">{v?.vlan_id != null ? String(v.vlan_id) : '—'}</td>
                                    <td className="py-1 pr-3 text-gray-400 whitespace-nowrap">{v?.gateway ? String(v.gateway) : '—'}</td>
                                    <td className="py-1 pr-3 text-gray-500 whitespace-nowrap">{String(v?.network_class ?? '—')}</td>
                                    {(() => {
                                      const stats = statsFor(String(v?.subnet ?? ''));
                                      return (
                                        <td
                                          className={`py-1 pr-3 whitespace-nowrap ${stats ? 'text-gray-300' : 'text-gray-600'}`}
                                          title={stats
                                            ? `${stats.found} host(s) answered out of ${stats.probed} address(es) probed in a range of ${stats.inRange}`
                                            : 'no sweep has covered this range, so nothing is known about what is in it'}
                                        >
                                          {stats
                                            ? <>{stats.found} found <span className="text-gray-600">/ {stats.probed} probed</span></>
                                            : 'not swept'}
                                        </td>
                                      );
                                    })()}
                                    {/*
                                      Three states, and the third is not "no".
                                      A /31 has no first usable host, so nothing
                                      was pinged — printing "no" for it would
                                      report a gateway that failed to answer.
                                    */}
                                    <td className={`py-1 text-right whitespace-nowrap ${
                                      v?.gateway_alive === true ? 'text-signal-strong'
                                        : v?.gateway_alive === false ? 'text-gray-500'
                                        : 'text-gray-600'
                                    }`}>
                                      {v?.gateway_alive === true ? 'answered'
                                        : v?.gateway_alive === false ? 'no reply'
                                        : 'not probed'}
                                    </td>
                                  </>
                                )}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    {/*
                      The qualification, once.

                      Built from the basis strings the engine sent rather
                      than written here, so a column whose derivation
                      changes cannot keep a footnote that describes the
                      old one.
                    */}
                    <div className="text-gray-600 text-[10px] font-mono leading-relaxed mt-2 pt-2 border-t border-space-500/20">
                      {`* ${vlanBasis.length === 1 ? `VLAN ${vlanBasis[0]}` : 'VLAN id inferred'}; ${gwBasis.length === 1 ? `gateway ${gwBasis[0]}` : 'gateway assumed'}. Read from the address ranges, not read from any switch — only the gateway reachability column was measured. Confirm against the switch configuration before recording this as the network’s segmentation. HOSTS counts what this sweep found in each range and how much of it was probed; a range no sweep has covered says so rather than showing zero.`}
                    </div>
                  </>
                )}
              </div>
            )}
          </div>
        );
      })()}
    </div>
  );
}
