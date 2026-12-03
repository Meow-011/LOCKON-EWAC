/** The live map's style and what it draws. */
import { useEngineStore, type EngineState } from '../../stores/engineStore';

export function MapStyleCard({ updateConfig }: {
  updateConfig: (changes: Partial<EngineState['config']>) => void;
}) {
  const config = useEngineStore(s => s.config);
  return (
    <>
      {/* Geospatial & Map Configuration */}
      <div className="glass-card p-6 mb-6 border-l-2 border-l-neon-500">
        <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z" /><circle cx="12" cy="10" r="3" /></svg>
            Geospatial Configuration
          </h3>

        <div className="space-y-6">
          {/* Map Style */}
          <div>
            <label className="block text-xs text-neon-400 font-mono mb-3">MAP STYLE</label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <button
                onClick={() => updateConfig({ mapStyle: 'DARK' })}
                className={`relative p-4 rounded border text-left transition-all duration-300 overflow-hidden group ${config.mapStyle === 'DARK' ? 'bg-space-800 border-neon-500' : 'bg-space-900 border-space-500/30 hover:border-space-500/60 hover:-translate-y-1'}`}
              >
                {/* Active Indicator */}
                {config.mapStyle === 'DARK' && (
                  <div className="absolute top-3 right-3 flex items-center gap-1.5 z-20">
                    <div className="w-1.5 h-1.5 rounded-full bg-neon-400 animate-pulse" />
                    <span className="text-[9px] font-tactical text-neon-400 tracking-widest">ACTIVE</span>
                  </div>
                )}

                <div className="relative z-10 flex items-center gap-3 mb-2">
                  <svg xmlns="http://www.w3.org/2000/svg" className={`w-5 h-5 ${config.mapStyle === 'DARK' ? 'text-neon-400' : 'text-gray-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>
                  <div className={`text-sm font-tactical tracking-wider ${config.mapStyle === 'DARK' ? 'text-white' : 'text-gray-300'}`}>DARK MATTER</div>
                </div>
                <div className="relative z-10 text-[10px] text-gray-500 font-mono">High-contrast tactical dark mode. Optimal for night ops and low-light field conditions.</div>
              </button>

              <button
                onClick={() => updateConfig({ mapStyle: 'SATELLITE', enable3DBuildings: false })}
                className={`relative p-4 rounded border text-left transition-all duration-300 overflow-hidden group ${config.mapStyle === 'SATELLITE' ? 'bg-space-800 border-neon-500' : 'bg-space-900 border-space-500/30 hover:border-space-500/60 hover:-translate-y-1'}`}
              >
                {/* Active Indicator */}
                {config.mapStyle === 'SATELLITE' && (
                  <div className="absolute top-3 right-3 flex items-center gap-1.5 z-20">
                    <div className="w-1.5 h-1.5 rounded-full bg-neon-400 animate-pulse" />
                    <span className="text-[9px] font-tactical text-neon-400 tracking-widest">ACTIVE</span>
                  </div>
                )}

                <div className="relative z-10 flex items-center gap-3 mb-2">
                  <svg xmlns="http://www.w3.org/2000/svg" className={`w-5 h-5 ${config.mapStyle === 'SATELLITE' ? 'text-neon-400' : 'text-gray-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10" /><line x1="2" y1="12" x2="22" y2="12" /><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" /></svg>
                  <div className={`text-sm font-tactical tracking-wider ${config.mapStyle === 'SATELLITE' ? 'text-white' : 'text-gray-300'}`}>ORBITAL IMAGERY</div>
                </div>
                <div className="relative z-10 text-[10px] text-gray-500 font-mono">High-resolution satellite view. Essential for physical target recon and structure identification.</div>
              </button>
            </div>

            {/* Live Preview Pane */}
            <div className="mt-4 rounded border border-space-500/30 overflow-hidden bg-space-950 relative">
              <img
                src={`/map/style-previews/${config.mapStyle === 'SATELLITE' ? 'orbital_imagery.svg' : (config.enable3DBuildings ? 'dark_matter-3D.svg' : 'dark_matter.svg')}`}
                alt="Map Preview"
                className="w-full h-auto object-contain transition-opacity duration-500"
              />
              <div className="absolute top-2 left-2 px-2 py-1 bg-space-900/80 backdrop-blur text-[9px] font-tactical text-gray-400 rounded tracking-widest border border-space-500/20">
                LIVE PREVIEW
              </div>
            </div>

            <div className="mt-5 flex items-start gap-2 text-space-400 px-1">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 mt-0.5 shrink-0 text-neon-500/70" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>
              <div className="text-[10px] font-mono leading-relaxed">
                <span className="text-neon-400 font-tactical mr-1">ENGINE OPTIMIZATION NOTE:</span>
                This preview is a visual representation. The active MapLibre rendering engine employs custom tile pruning, dynamic label filtering, and texture optimization to ensure maximum WebGL performance and UI responsiveness during operations.
              </div>
            </div>
          </div>

          {/* Map Toggles */}
          <div className="flex flex-col gap-5 pt-6 border-t border-space-500/10">
            <div className={`flex items-center justify-between group transition-opacity ${config.mapStyle === 'SATELLITE' ? 'opacity-50 pointer-events-none' : ''}`}>
              <div className="flex items-start gap-3">
                <div className={`p-2 rounded mt-0.5 transition-colors ${config.enable3DBuildings ? 'bg-neon-500/20 text-neon-400' : 'bg-space-800 text-gray-500 group-hover:text-gray-400'}`}>
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                </div>
                <div>
                  <label className={`block text-sm font-medium font-tactical tracking-wide transition-colors ${config.enable3DBuildings ? 'text-white' : 'text-gray-400'}`}>3D TERRAIN & BUILDINGS</label>
                  <span className="text-[10px] text-gray-500 font-mono">
                    {config.mapStyle === 'SATELLITE' ? 'Not available in Orbital Imagery mode.' : 'Extrude 3D building geometry when zooming in.'}
                  </span>
                </div>
              </div>

              {/* Tactical Segmented Switch */}
              <button
                disabled={config.mapStyle === 'SATELLITE'}
                onClick={() => updateConfig({ enable3DBuildings: !config.enable3DBuildings })}
                className="flex rounded overflow-hidden border border-space-500/30 text-[10px] font-tactical tracking-widest shrink-0"
              >
                <div className={`px-4 py-1.5 transition-colors ${!config.enable3DBuildings ? 'bg-space-700 text-gray-300' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>OFF</div>
                <div className={`px-4 py-1.5 transition-all ${config.enable3DBuildings ? 'bg-neon-600 text-space-950' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>ON</div>
              </button>
            </div>

            <div className="flex items-center justify-between group">
              <div className="flex items-start gap-3">
                <div className={`p-2 rounded mt-0.5 transition-colors ${config.enableHeatmap ? 'bg-risk-high/20 text-risk-high' : 'bg-space-800 text-gray-500 group-hover:text-gray-400'}`}>
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"></path></svg>
                </div>
                <div>
                  <label className={`block text-sm font-medium font-tactical tracking-wide transition-colors ${config.enableHeatmap ? 'text-white' : 'text-gray-400'}`}>HEATMAP RENDERER</label>
                  <span className="text-[10px] text-gray-500 font-mono">Density of <span className="text-gray-400">estimated transmitter positions</span>, shaded by their latest reading — not signal measured along the route. Shrinks the markers and hides the uncertainty rings beneath it.</span>
                </div>
              </div>

              {/* Tactical Segmented Switch */}
              <button
                onClick={() => updateConfig({ enableHeatmap: !config.enableHeatmap })}
                className="flex rounded overflow-hidden border border-space-500/30 text-[10px] font-tactical tracking-widest shrink-0"
              >
                <div className={`px-4 py-1.5 transition-colors ${!config.enableHeatmap ? 'bg-space-700 text-gray-300' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>OFF</div>
                <div className={`px-4 py-1.5 transition-all ${config.enableHeatmap ? 'bg-risk-high text-space-950' : 'bg-space-900 text-gray-600 hover:text-gray-400'}`}>ON</div>
              </button>
            </div>

          </div>
        </div>
      </div>
    </>
  );
}
