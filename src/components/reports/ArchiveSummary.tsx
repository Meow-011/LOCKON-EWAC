/** The simulated-data strip and the EXECUTIVE SUMMARY tiles. */
import type { Report as IntelReport } from '../../stores/reportStore';
import type { summarise } from '../../lib/riskEngine';
import { apsOf, isWirelessReport } from '../../lib/report/archive';
import { deviceCount } from '../../lib/devices';

export function ArchiveSummary({ selectedReport, computedTotal, computedSignificant, selectedSummary, significantSubjectCount }: {
  selectedReport: IntelReport;
  computedTotal: number;
  computedSignificant: number;
  selectedSummary: ReturnType<typeof summarise>;
  significantSubjectCount: number;
}) {
  // Networks, not boxes: a router broadcasting two bands and a guest network
  // is four. Absent on an archive from before devices were grouped.
  const devices = isWirelessReport(selectedReport) ? deviceCount(apsOf(selectedReport))?.devices ?? null : null;
  return (
    <>
      {/* Tactical Summary */}
      <div>
        <h4 className="text-xs font-tactical text-gray-500 mb-4 tracking-widest border-b border-space-500/20 pb-2">EXECUTIVE SUMMARY</h4>
        {/*
          The two figures line up.

          They did not: "CRITICAL + HIGH FINDINGS" wraps to two lines
          while "TOTAL APs" does not, so the numbers sat at different
          heights and one card carried a footnote the other lacked.
          Two numbers presented side by side as a comparison have to
          share a baseline, or the eye reads the lower one as
          subordinate. The label and footnote rows are given the same
          reserved height in both, so the figures cannot drift apart
          again when a label changes length.
        */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 items-stretch">
          <div className="bg-space-800/50 border border-space-500/20 rounded-lg p-4 flex flex-col">
            <div className="text-xs font-mono text-gray-500 leading-tight min-h-[2rem]">
              {isWirelessReport(selectedReport) ? 'TOTAL APs' : 'TOTAL NODES'}
            </div>
            <div className="text-4xl font-tech tracking-wider text-white tabular-nums drop-shadow-md">{computedTotal}</div>
            <div className="text-[9px] font-mono text-gray-500 mt-1 leading-tight min-h-[1.5rem]">
              {isWirelessReport(selectedReport)
                ? (devices !== null ? `networks (BSSIDs) seen, from about ${devices} device${devices === 1 ? '' : 's'}` : 'access points seen')
                : 'hosts that answered'}
            </div>
          </div>
          <div
            className="bg-risk-critical/5 border border-risk-critical/20 rounded-lg p-4 flex flex-col"
            title="Issues rated CRITICAL or HIGH by the single risk rule set, the same figure the exported PDF prints. SUSPECTED ones are counted apart as needing verification, and an access-point configuration issue counts once per network name."
          >
            <div className="text-xs font-mono text-risk-critical leading-tight min-h-[2rem]">CRITICAL + HIGH FINDINGS</div>
            <div className="text-4xl font-tech tracking-wider text-risk-critical tabular-nums drop-shadow-md">{computedSignificant}</div>
            <div className="text-[9px] font-mono text-gray-500 mt-1 leading-tight min-h-[1.5rem]" data-testid="significant-footnote">
              {selectedSummary.total} finding(s) in total
              {selectedSummary.toVerify > 0
                ? ` - ${selectedSummary.toVerify} more CRITICAL/HIGH to verify (suspected, not counted)`
                : ''}
            </div>
          </div>

          {/* Donut Chart / Network Area */}
          <div className="col-span-2 bg-space-800/10 border border-space-500/20 rounded-lg p-4 flex items-center justify-between">
            <div>
              <div className="text-xs font-mono text-gray-500 mb-1">NETWORK LAYER</div>
              <div className="text-lg font-mono text-white pt-1">{isWirelessReport(selectedReport) ? '802.11 / Wi-Fi' : 'LAN / Subnet'}</div>
            </div>

            {isWirelessReport(selectedReport) && computedTotal > 0 && (
              <div className="relative w-16 h-16 flex items-center justify-center">
                <svg viewBox="0 0 36 36" className="w-16 h-16 transform -rotate-90">
                  <path
                    className="text-space-600"
                    strokeDasharray="100, 100"
                    d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                    fill="none" stroke="currentColor" strokeWidth="3"
                  />
                  <path
                    className="text-risk-critical"
                    strokeDasharray={`${Math.min(100, (computedTotal ? significantSubjectCount / computedTotal : 0) * 100)}, 100`}
                    d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                    fill="none" stroke="currentColor" strokeWidth="3"
                  />
                </svg>
                <div
                  className="absolute flex items-center justify-center font-mono text-[10px] text-gray-400"
                  title="Share of access points carrying at least one HIGH or CRITICAL finding."
                >
                  {computedTotal ? Math.round((significantSubjectCount / computedTotal) * 100) : 0}%
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
