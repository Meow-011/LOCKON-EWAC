/** Who prepared the report: printed as PREPARED BY on the cover. */
import { useEngineStore, type EngineState } from '../../stores/engineStore';

export function ReportPreparerCard({ updateConfig }: {
  updateConfig: (changes: Partial<EngineState['config']>) => void;
}) {
  const config = useEngineStore(s => s.config);
  return (
    <>
      {/* Report — who prepared it. Printed as PREPARED BY on the cover and stored
          as `exported_by` on the export record; left empty, the cover says NOT
          RECORDED rather than inventing a name. */}
      <div className="glass-card p-6 mb-6">
        <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="16" y1="13" x2="8" y2="13" /><line x1="16" y1="17" x2="8" y2="17" /></svg>
            Report
          </h3>
        <label htmlFor="operator-name" className="block text-xs text-neon-400 font-mono mb-2">PREPARED BY</label>
        <input
          id="operator-name"
          data-testid="operator-name"
          type="text"
          maxLength={120}
          value={config.operatorName ?? ''}
          onChange={(e) => updateConfig({ operatorName: e.target.value })}
          placeholder="Name, team or organisation"
          className="w-full bg-space-900 border border-space-500/30 text-white rounded px-3 py-2 text-sm font-mono placeholder-gray-600 focus:outline-none focus:border-space-500/50 transition-colors"
        />
        <p className="text-[10px] text-gray-500 font-mono mt-2">
          Printed on the cover of every report exported from now on, and stored as who exported it. Left empty, the cover says NOT RECORDED. Kept on this machine only.
        </p>
      </div>
    </>
  );
}
