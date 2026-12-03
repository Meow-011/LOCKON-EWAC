/** A simulated archive must never read as field evidence, in the UI or in the PDF. */
import type { Report as IntelReport } from '../../stores/reportStore';

export function SimulatedStrip({ selectedReport }: { selectedReport: IntelReport }) {
  if (!selectedReport.simulated) return null;
  return (
    <div className="px-6 py-2 bg-amber-400/15 border-b border-amber-400/40 flex items-center gap-3">
      <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-amber-300 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" /></svg>
      <span className="text-[11px] font-tactical tracking-widest text-amber-300">SIMULATED DATA</span>
      <span className="text-[11px] font-mono text-amber-200/80">
        This archive was produced by the hardware simulator. Its findings are NOT field-verified and must not be cited as evidence of real exposure. Exported PDFs are marked accordingly on every page.
      </span>
    </div>
  );
}
