/** The engine's rotating log file, loaded on request. */
import { useEffect, useState } from 'react';
import { useEngineStore } from '../../stores/engineStore';
import { engineIPC } from '../../lib/ipc';
import { APP_LOG_PATH, ENGINE_LOG_PATH } from '../../lib/constants';
import type { EngineMessage } from '../../types/engine';

export function EngineLogCard() {
  const connected = useEngineStore(s => s.connected);
  const [engineLog, setEngineLog] = useState<{ path: string; lines: string[] } | null>(null);

  useEffect(() => {
    const unsubEngineLog = engineIPC.on('engine_log', (msg: EngineMessage) => {
      const d = msg.data as any;
      setEngineLog({ path: d.path, lines: d.lines || [] });
    });
    return () => { unsubEngineLog(); };
  }, []);

  return (
    <div className="glass-card p-6 mb-6">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="16" y1="13" x2="8" y2="13" /><line x1="16" y1="17" x2="8" y2="17" /></svg>
          Engine Log
        </h3>
        <button
          onClick={() => engineIPC.send('get_engine_log', { lines: 300 }).catch(console.error)}
          disabled={!connected}
          className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase disabled:opacity-40"
        >
          Load log
        </button>
      </div>
      {engineLog ? (
        <>
          <div className="text-[9px] font-mono text-gray-600 mb-2 break-all">{engineLog.path}</div>
          <div className="bg-space-950 border border-space-500/20 rounded p-3 max-h-64 overflow-y-auto font-mono text-[9px] leading-relaxed">
            {engineLog.lines.length === 0
              ? <span className="text-gray-600">Log file is empty.</span>
              : engineLog.lines.map((line, i) => (
                  <div key={i} className={
                    line.includes('CRITICAL') || line.includes('ERROR') ? 'text-risk-critical'
                      : line.includes('WARNING') ? 'text-risk-high'
                      : 'text-gray-400'
                  }>{line}</div>
                ))}
          </div>
        </>
      ) : connected ? (
        <p className="text-xs font-mono text-gray-500">
          The engine writes a rotating log file. Load it here when something went wrong in the field.
        </p>
      ) : (
        /* Offline is when the log matters most and when the engine cannot send
           it, so the button is disabled. Say where the file is instead. */
        <div className="text-xs font-mono text-gray-500">
          <p>The engine is offline, so it cannot send its log. Open the file directly:</p>
          <div className="mt-1 text-gray-300 break-all select-all">{ENGINE_LOG_PATH}</div>
          <p className="mt-3">Whether it started, and how it stopped, is in the app's own log beside it:</p>
          <div className="mt-1 text-gray-300 break-all select-all">{APP_LOG_PATH}</div>
        </div>
      )}
    </div>
  );
}
