/**
 * After a survey or a sweep is saved: what it became, and what can be done
 * with it from here.
 *
 * Nothing said so before. A Wi-Fi survey and a LAN audit are saved from
 * different pages, as separate archives, and the only way to put both in one
 * PDF was MULTI in INTEL ARCHIVE, which an operator had to find for
 * themselves. This names that, and offers it for an archive of the other kind
 * saved around the same time.
 */
import { useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Dialog, dialogButton } from './Dialog';
import { useReportStore, type Report } from '../../stores/reportStore';
import { useUIStore } from '../../stores/uiStore';
import { combineCandidates } from '../../lib/missionDebrief';
import { showDbTime } from '../../lib/time';

const kindOf = (r: Report) => (r.type === 'INTRUSION' ? 'LAN audit' : 'Wi-Fi survey');

function sizeOf(r: Report): string {
  if (r.type === 'INTRUSION') {
    const n = r.summary?.totalNodes ?? (Array.isArray(r.rawData?.hosts) ? r.rawData.hosts.length : null);
    return n == null ? '' : `${n} host${n === 1 ? '' : 's'}`;
  }
  const n = r.summary?.totalAPs ?? (Array.isArray(r.rawData?.accessPoints) ? r.rawData.accessPoints.length : null);
  return n == null ? '' : `${n} access point${n === 1 ? '' : 's'}`;
}

function Step({ title, detail, onClick, testId }: { title: string; detail: string; onClick: () => void; testId?: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      data-testid={testId}
      className="w-full text-left px-4 py-3 rounded-lg border border-space-500/25 bg-space-950/40 hover:bg-space-800 hover:border-neon-500/50 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400"
    >
      <div className="text-xs font-tactical tracking-widest text-white">{title}</div>
      <div className="text-[11px] font-mono text-gray-400 mt-1 leading-relaxed">{detail}</div>
    </button>
  );
}

export function ArchiveNextSteps({
  saved, already = false, onClose,
}: {
  /** The archive just saved. The panel is open while this is set. */
  saved: Report | null;
  /** It was in the archive already and nothing was written. */
  already?: boolean;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const reports = useReportStore(s => s.reports);
  const doneRef = useRef<HTMLButtonElement>(null);

  const go = (select: string[], exportPdf = false) => {
    useUIStore.getState().setReportsIntent({ select, exportPdf });
    onClose();
    navigate('/reports');
  };

  const partners = saved ? combineCandidates(saved, reports) : [];
  const other = saved?.type === 'INTRUSION' ? 'Wi-Fi survey' : 'LAN audit';

  return (
    <Dialog
      open={!!saved}
      title={already ? 'ALREADY IN INTEL ARCHIVE' : 'SAVED TO INTEL ARCHIVE'}
      tone="success"
      onClose={onClose}
      initialFocus={doneRef}
      testId="archive-next-steps"
      footer={<button ref={doneRef} type="button" onClick={onClose} className={dialogButton.quiet}>DONE</button>}
    >
      {saved && (
        <div className="space-y-4">
          <div className="text-xs font-mono text-gray-300 leading-relaxed">
            <span className="text-white">{saved.targetName}</span>
            <span className="text-gray-500"> · {kindOf(saved)}{sizeOf(saved) && ` · ${sizeOf(saved)}`}</span>
            {already && (
              <div className="text-gray-500 mt-1">Nothing has changed since it was saved, so it was not saved again.</div>
            )}
          </div>

          <div className="space-y-2">
            <div className="text-[10px] font-mono text-gray-500 uppercase tracking-wider">What next</div>
            <Step
              testId="next-open"
              title="OPEN REPORT"
              detail="See it in INTEL ARCHIVE: the summary, the table and the map. Export it as PDF, CSV, KML or GeoJSON from there."
              onClick={() => go([saved.id])}
            />
            <Step
              testId="next-pdf"
              title="EXPORT PDF"
              detail={`Build the PDF of this ${kindOf(saved)} on its own now.`}
              onClick={() => go([saved.id], true)}
            />
            {partners.map(p => (
              <Step
                key={p.id}
                testId={`next-combine-${p.id}`}
                title={`COMBINE WITH ${kindOf(p).toUpperCase()}`}
                detail={`One PDF with both: ${p.targetName} (${showDbTime(p.timestamp)}${sizeOf(p) && `, ${sizeOf(p)}`}). Opens INTEL ARCHIVE with the two ticked under MULTI; press MERGE TO PDF.`}
                onClick={() => go([saved.id, p.id])}
              />
            ))}
          </div>

          <p className="text-[11px] font-mono text-gray-500 leading-relaxed border-t border-space-500/15 pt-3">
            A Wi-Fi survey and a LAN audit are saved as separate archives and put together
            when the report is made: in INTEL ARCHIVE press MULTI, tick them, and MERGE TO PDF.
            {partners.length === 0 && ` No ${other} was saved within 12 hours of this one, so none is offered here.`}
          </p>
        </div>
      )}
    </Dialog>
  );
}
