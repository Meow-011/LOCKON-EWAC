/**
 * What the rule set raised about this host from the sweep, as the report states
 * it: the severity and confidence, why, and what to do.
 *
 * These were on screen only as a colour. The drawer's port cards carried hand
 * written hardening notes, and the rule set's own rationale and remediation --
 * the text the PDF prints for the same host -- appeared nowhere until export.
 * Results of the checks run from this drawer are listed under those checks, as
 * before.
 */
import { severityClasses } from '../../../lib/severityStyle';
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import { byConcern, findingHeadline, type HostAssessment } from '../hostAssessment';

export function HostFindings({ selectedHost, hostFindings }: {
  selectedHost: DiscoveredHost;
  hostFindings: HostAssessment['hostFindings'];
}) {
  const found = [...hostFindings(selectedHost)].sort(byConcern);
  return (
    <div data-testid="host-findings">
      <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider">
        Findings from the sweep ({found.length})
      </h3>
      {found.length === 0 ? (
        <div className="p-4 rounded-lg border border-space-500/20 bg-space-950/30 text-xs font-mono text-gray-500">
          The rule set raised nothing from what the sweep observed on this host. The checks below look further.
        </div>
      ) : (
        <div className="space-y-3">
          {found.map(f => {
            const c = severityClasses(f.severity);
            return (
              <div key={f.fingerprint} className={`p-4 rounded-lg border ${c.border} bg-space-950/40`}>
                <div className="flex items-start gap-2 mb-2">
                  <span className={`shrink-0 text-[10px] font-tactical px-2 py-0.5 rounded border ${c.border} ${c.text}`}>{f.severity}</span>
                  <span className="shrink-0 text-[10px] font-tactical px-2 py-0.5 rounded border border-space-500/30 text-gray-400">{f.confidence}</span>
                  <span className="text-sm font-mono text-gray-200 leading-snug">{findingHeadline(f, selectedHost.ip)}</span>
                </div>
                <p className="text-xs font-mono text-gray-400 leading-relaxed">{f.rationale}</p>
                {f.remediation && (
                  <p className="mt-2 text-xs font-mono text-gray-300 leading-relaxed">
                    <span className="text-[10px] font-tactical text-neon-400 mr-2">FIX</span>{f.remediation}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
