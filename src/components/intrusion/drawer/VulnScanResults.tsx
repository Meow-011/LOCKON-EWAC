/** What the vulnerability scan found on this host, or what it could and could not check. */
import { severityClasses } from '../../../lib/severityStyle';
import { assessServiceObservations, type Severity } from '../../../lib/riskEngine';
import type { VulnByTarget } from '../../../stores/auditResultsStore';

/*
  Web ports whose exposure check did not test every path: nothing answered,
  some paths went unanswered or were refused (429) or failed (5xx), most paths
  got a redirect or an error that says nothing about them, or the scan was
  stopped. They are not among the ports examined, whatever else was found.
  A port whose every path was tested when STOP came (`exposure_complete`) is
  listed too, for its response headers: it read "not fully checked for
  exposed files" beside the files found on it.
*/
function IncompleteWebPorts({ scan }: { scan: VulnByTarget | undefined }) {
  const ports = scan?.ports_incomplete ?? [];
  if (ports.length === 0 && !scan?.halted) return null;
  return (
    <div className="mt-3 p-3 rounded-lg border border-amber-400/30 bg-amber-400/5 text-[10px] font-mono text-gray-400 leading-relaxed" data-testid="vuln-incomplete-ports">
      {/* A port the stopped scan did not reach is in no list: say so whatever was found. */}
      {scan?.halted && (
        <div className="text-amber-300">The scan was stopped before every port was checked.</div>
      )}
      {ports.map(p => (
        <div key={p.port}>
          <span className="text-amber-300">{p.exposure_complete
            ? `Port ${p.port}'s response headers were not checked.`
            : `Port ${p.port} was not fully checked for exposed files.`}</span> {p.caveat}
        </div>
      ))}
    </div>
  );
}

/*
  The severity the rule set gives an observation.

  This printed `f.severity`, the label `vuln_engine.py` attaches for its own
  log, while the finding persisted for the report is scored by
  `assessServiceObservations`. The two disagreed: Telnet read MEDIUM here and
  HIGH (85) in the PDF, an outdated OpenSSH banner HIGH here and MEDIUM (45)
  there. The screen now asks the same rule set the report does, so an
  observation it has no rule for reads at the same floor in both places.
*/
function ruledSeverity(target: string, observation: any): Severity {
  return assessServiceObservations(target || 'host', [observation])[0]?.severity ?? 'LOW';
}

export function VulnScanResults({ target, findings, scan }: { target: string; findings: any[]; scan: VulnByTarget | undefined }) {
  if (findings.length > 0) {
    return (
      <div className="space-y-4 mt-4">
        <h4 className="text-[10px] font-tactical text-gray-500 tracking-wider flex items-center justify-between">
          <span>VULNERABILITY SCAN FINDINGS</span>
          <span className="text-gray-600 border border-gray-600/30 px-1.5 py-0.5 rounded text-[8px]">{findings.length} FOUND</span>
        </h4>
        {findings.map((f, i) => {
          const severity = ruledSeverity(target, f);
          const style = severityClasses(severity);
          return (
          <div key={i} className={`bg-space-950/30 border rounded-lg p-4 ${style.border} ${style.text}`}>
            <div className="flex items-start justify-between gap-2">
              <h4 className="text-[10px] font-tactical tracking-wider mb-2">{f.vuln}</h4>
              <span className={`text-[9px] font-tactical px-1.5 py-0.5 rounded border shrink-0 ${
                style.border + ' ' + style.bg
              }`}>{severity}</span>
            </div>
            <div className="text-xs font-mono text-gray-300">{f.description}</div>
            <div className="text-[10px] font-mono text-gray-500 mt-2">PORT: {f.port} {f.cve !== 'N/A' && `| ${f.cve}`}</div>
          </div>
          );
        })}
        <IncompleteWebPorts scan={scan} />
      </div>
    );
  }
  /*
    This used to be a green tick reading "NO VULNERABILITIES
    DETECTED — All active checks passed. No exposed secrets, weak
    services, or misconfigurations found on this target."
    `vuln_engine.py` sends the opposite alongside those findings:
    only a listed set of ports has a check behind it, a check
    that could not reach its service is indistinguishable from
    one that found nothing, and "an empty result is not a clean
    bill of health". All of it was discarded at this boundary.
  */
  // `scan` is the full payload for this host, kept for exactly this.
  const examined = scan?.ports_examined ?? [];
  const unchecked = scan?.ports_without_a_check ?? [];
  const partly = scan?.ports_incomplete ?? [];
  return (
    <div className="mt-4 p-4 rounded-lg border border-amber-400/30 bg-amber-400/5">
      <div className="flex items-start gap-3">
        <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
        <div className="min-w-0">
          <div className="text-xs font-tactical text-amber-300 tracking-wider">NO FINDING FROM THE CHECKS THAT RAN</div>
          <div className="text-[10px] font-mono text-gray-400 mt-1 leading-relaxed">
            {examined.length > 0
              ? <>Checked port{examined.length === 1 ? '' : 's'} <span className="text-gray-200">{examined.join(', ')}</span>. </>
              : partly.length > 0 || scan?.halted
                ? <>No port was checked in full. </>
                : <>No port on this host has a check behind it. </>}
            {unchecked.length > 0 && (
              <>Port{unchecked.length === 1 ? '' : 's'} <span className="text-amber-200">{unchecked.join(', ')}</span> {unchecked.length === 1 ? 'was' : 'were'} open but not examined. </>
            )}
            {scan?.caveat ?? 'A check that could not reach its service looks the same here as one that found nothing. This is not a clean bill of health.'}
          </div>
          <IncompleteWebPorts scan={scan} />
        </div>
      </div>
    </div>
  );
}
