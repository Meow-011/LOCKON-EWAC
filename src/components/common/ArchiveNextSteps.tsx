/**
 * After a survey or a sweep is saved: what it became, and what can be done
 * with it from here.
 *
 * Nothing said so before. A Wi-Fi survey and a LAN audit are saved from
 * different pages, as separate archives, and the only way to put both in one
 * PDF was MULTI in INTEL ARCHIVE, which an operator had to find for
 * themselves. This names that, and offers it for an archive of the other kind
 * saved around the same time.
 *
 * The archives it offers to combine with are one group under one heading, each
 * row named by what it is, with how far apart in time the two were saved. They
 * were cards that all read "COMBINE WITH WI-FI SURVEY", told apart only by the
 * small print. Every step is a button and now looks like one, with an arrow;
 * the one most likely wanted (the closest archive to combine with, or else
 * OPEN REPORT) is the one picked out.
 */
import { useRef, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { Dialog, dialogButton } from './Dialog';
import { useReportStore, type Report } from '../../stores/reportStore';
import { useUIStore } from '../../stores/uiStore';
import { combineCandidates } from '../../lib/missionDebrief';
import { showDbTime } from '../../lib/time';
// A listed archive carries no data; its digest says how big it is.
import { archivedApCount, archivedHostCount } from '../../lib/report/archiveDigest';

const isLan = (r: Report) => r.type === 'INTRUSION';
const kindOf = (r: Report) => (isLan(r) ? 'LAN audit' : 'Wi-Fi survey');

function sizeOf(r: Report): string {
  if (isLan(r)) {
    const n = r.summary?.totalNodes ?? archivedHostCount(r);
    return n == null ? '' : `${n} host${n === 1 ? '' : 's'}`;
  }
  const n = r.summary?.totalAPs ?? archivedApCount(r);
  return n == null ? '' : `${n} access point${n === 1 ? '' : 's'}`;
}

/*
  What INTEL ARCHIVE shows and exports for this kind. It promised "the map" and
  "KML or GeoJSON" for a LAN audit too, which has no coordinates: INTEL ARCHIVE
  disables both exports for it and says why.
*/
function openDetail(r: Report): string {
  return isLan(r)
    ? 'See it in the ARCHIVE: the summary and the host table. Export it as PDF or CSV from there.'
    : 'See it in the ARCHIVE: the summary, the table and the map. Export it as PDF, CSV, KMZ or GeoJSON from there.';
}

/** "1 h 26 min before this", for how far apart two archives were saved. */
export function gapText(ms: number): string {
  const min = Math.round(Math.abs(ms) / 60_000);
  if (min === 0) return 'saved within a minute of this';
  const h = Math.floor(min / 60);
  const span = h === 0 ? `${min} min` : `${h} h${min % 60 ? ` ${min % 60} min` : ''}`;
  return `${span} ${ms < 0 ? 'before' : 'after'} this`;
}

function Arrow() {
  return (
    <svg aria-hidden="true" className="w-4 h-4 shrink-0 text-gray-500 group-hover:text-neon-400 transition-colors" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M5 12h14M13 6l6 6-6 6" />
    </svg>
  );
}

function Step({ title, detail, onClick, testId, picked = false, badge }: {
  title: ReactNode; detail: string; onClick: () => void; testId?: string;
  /** The step most likely wanted: picked out from the rest. */
  picked?: boolean;
  badge?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      data-testid={testId}
      data-picked={picked || undefined}
      className={`group w-full text-left px-4 py-3 rounded-lg border flex items-center gap-3 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400 ${picked
        ? 'border-neon-500/60 bg-neon-500/10 hover:bg-neon-500/15'
        : 'border-space-500/25 bg-space-950/40 hover:bg-space-800 hover:border-neon-500/50'}`}
    >
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs font-tactical tracking-widest text-white">{title}</span>
          {badge && (
            <span className="text-[9px] font-tactical tracking-widest px-1.5 py-0.5 rounded border border-neon-500/50 text-neon-300">{badge}</span>
          )}
        </div>
        <div className="text-[11px] font-mono text-gray-400 mt-1 leading-relaxed">{detail}</div>
      </div>
      <Arrow />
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
  const other = saved && isLan(saved) ? 'Wi-Fi survey' : 'LAN audit';

  return (
    <Dialog
      open={!!saved}
      title={already ? 'ALREADY IN THE ARCHIVE' : 'SAVED TO THE ARCHIVE'}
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
              <div className="text-gray-500 mt-1">
                Saved {showDbTime(saved.timestamp)}. Nothing has changed since, so it was not saved again.
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="text-[10px] font-mono text-gray-500 uppercase tracking-wider">What next</div>
            <Step
              testId="next-open"
              title="OPEN REPORT"
              detail={openDetail(saved)}
              picked={partners.length === 0}
              onClick={() => go([saved.id])}
            />
            <Step
              testId="next-pdf"
              title="EXPORT PDF"
              detail={`Build the PDF of this ${kindOf(saved)} on its own now.`}
              onClick={() => go([saved.id], true)}
            />
          </div>

          {partners.length > 0 && (
            <div className="space-y-2" data-testid="combine-group">
              <div>
                <div className="text-[10px] font-mono text-gray-500 uppercase tracking-wider">
                  Combine into one PDF with a {other}
                </div>
                <div className="text-[11px] font-mono text-gray-500 mt-1 leading-relaxed">
                  Opens the ARCHIVE with the two ticked under MULTI; press MERGE TO PDF there.
                </div>
              </div>
              {partners.map((p, i) => (
                <Step
                  key={p.id}
                  testId={`next-combine-${p.id}`}
                  title={p.targetName}
                  badge={i === 0 && partners.length > 1 ? 'CLOSEST IN TIME' : undefined}
                  picked={i === 0}
                  detail={[
                    `Saved ${showDbTime(p.timestamp)}, ${gapText(Number(p.timestamp) - Number(saved.timestamp))}`,
                    sizeOf(p),
                  ].filter(Boolean).join(' · ')}
                  onClick={() => go([saved.id, p.id])}
                />
              ))}
            </div>
          )}

          {/* How the two kinds come together, said only when nothing above already offers it. */}
          {partners.length === 0 && (
            <p className="text-[11px] font-mono text-gray-500 leading-relaxed border-t border-space-500/15 pt-3">
              A Wi-Fi survey and a LAN audit are saved as separate archives and put together
              when the report is made: in the ARCHIVE press MULTI, tick them, and MERGE TO PDF.
              {` No ${other} was saved within 12 hours of this one, so none is offered here.`}
            </p>
          )}
        </div>
      )}
    </Dialog>
  );
}
