/** The vehicle drawn at the rig's position on the live map. */
import { useUIStore } from '../../stores/uiStore';

const VEHICLES = [
  { id: 'arrow.svg', name: 'NAVIGATION ARROW' },
  { id: 'car1.svg', name: 'PATROL SEDAN' },
  { id: 'car2.svg', name: 'TACTICAL SUV' },
  { id: 'car3.svg', name: 'HATCHBACK' },
  { id: 'car4.svg', name: 'WHITE SEDAN' },
  { id: 'car5.svg', name: 'COVERT VAN' }
];

export function VisualPreferencesCard() {
  const egoVehicle = useUIStore(s => s.egoVehicle);
  const setEgoVehicle = useUIStore(s => s.setEgoVehicle);
  return (
    <>
      {/* Visual Preferences */}
      <div className="glass-card p-6 mb-6">
        <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider mb-5 uppercase border-b border-space-500/20 pb-2 flex items-center gap-2">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="13.5" cy="6.5" r=".5" /><circle cx="17.5" cy="10.5" r=".5" /><circle cx="8.5" cy="7.5" r=".5" /><circle cx="6.5" cy="12.5" r=".5" /><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z" /></svg>
            Visual Preferences
          </h3>

        <div>
          <label className="block text-xs text-neon-400 font-mono mb-3">EGO VEHICLE (MAP AVATAR)</label>
          <div className="flex gap-4 overflow-x-auto no-scrollbar pb-2">
            {VEHICLES.map(v => (
              <button
                key={v.id}
                onClick={() => setEgoVehicle(v.id)}
                className={`flex flex-col items-center flex-shrink-0 p-3 w-32 rounded border transition-all ${egoVehicle === v.id ? 'bg-space-800 border-neon-500' : 'bg-space-900 border-space-500/30 hover:bg-space-800/80 hover:border-space-500/50'}`}
              >
                <div className="w-12 h-12 bg-space-950 rounded mb-3 border border-space-500/10 flex items-center justify-center p-2">
                  <img
                    src={`/map/vehicles/${v.id}`}
                    alt={v.name}
                    onError={(e) => {
                      // Fallback placeholder logic
                      (e.target as HTMLImageElement).src = 'data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><path d="M5 21l3-11h8l3 11M3 21h18M12 10v11"/></svg>';
                    }}
                    className="w-full h-full object-contain"
                    style={{ filter: egoVehicle === v.id ? 'none' : 'grayscale(100%) opacity(40%)' }}
                  />
                </div>
                <span className={`text-[10px] font-tactical tracking-wider break-words text-center ${egoVehicle === v.id ? 'text-neon-400' : 'text-gray-500'}`}>{v.name}</span>
              </button>
            ))}
          </div>
          <p className="text-[10px] text-gray-500 font-mono mt-2">Select the tactical indicator shown on the war-driving map.</p>
        </div>
      </div>
    </>
  );
}
