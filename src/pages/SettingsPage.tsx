/**
 * Settings: the page holds what every card shares -- the save indicator and
 * `updateConfig` -- and the order of the cards. Each card is a component in
 * `components/settings/` with its own state and its own engine events.
 */
import { useState, useCallback, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useEngineStore } from '../stores/engineStore';
import { AboutCard } from '../components/settings/AboutCard';
import { HardwareReadinessCard } from '../components/settings/HardwareReadinessCard';
import { LocalDataCard } from '../components/settings/LocalDataCard';
import { EngineLogCard } from '../components/settings/EngineLogCard';
import { DiagnosticsCard } from '../components/settings/DiagnosticsCard';
import { HardwareInterfacesCard } from '../components/settings/HardwareInterfacesCard';
import { ReportPreparerCard } from '../components/settings/ReportPreparerCard';
import { VisualPreferencesCard } from '../components/settings/VisualPreferencesCard';
import { MapStyleCard } from '../components/settings/MapStyleCard';
import { RfTuningCard } from '../components/settings/RfTuningCard';
import { BenchmarkCard } from '../components/settings/BenchmarkCard';
import { DangerZoneCard } from '../components/settings/DangerZoneCard';
import { useHardwareRuns } from '../components/settings/useHardwareRuns';

export function SettingsPage() {
  // Narrow selectors: this page is large and the status poll writes engine state
  // every 2s, so subscribing to the whole store re-rendered all of it each tick.
  // Each card selects only what it reads.
  const config = useEngineStore(s => s.config);
  const setConfig = useEngineStore(s => s.setConfig);

  const [saveStatus, setSaveStatus] = useState<'IDLE' | 'SAVING' | 'SAVED'>('IDLE');
  const saveTimeout = useRef<number | null>(null);

  const updateConfig = useCallback((changes: Partial<typeof config>) => {
    setConfig(changes);
    setSaveStatus('SAVING');
    if (saveTimeout.current) window.clearTimeout(saveTimeout.current);

    saveTimeout.current = window.setTimeout(() => {
      setSaveStatus('SAVED');
      setTimeout(() => setSaveStatus('IDLE'), 2000);
    }, 500);
  }, [setConfig]);

  // The hardware test and the benchmark, which share one failure notice.
  const runs = useHardwareRuns();

  return (
    <div
      className="w-full py-6 px-6 pb-20 relative h-full overflow-y-auto no-scrollbar select-none [&_p:not(.text-center)]:text-justify [&_p]:hyphens-auto"
      style={{ WebkitTapHighlightColor: 'transparent' }}
    >
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
      >
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-2xl font-bold text-white text-tactical tracking-wider">SETTINGS</h2>

          {/* Feedback Loop Indicator */}
          <div className="h-6 flex items-center justify-end w-32">
            <AnimatePresence mode="wait">
              {saveStatus === 'SAVING' && (
                <motion.span key="saving" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="text-xs font-mono text-gray-400 flex items-center gap-2">
                  <div className="w-1.5 h-1.5 rounded-full bg-gray-400 animate-pulse" /> SAVING...
                </motion.span>
              )}
              {saveStatus === 'SAVED' && (
                <motion.span key="saved" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="text-xs font-mono text-signal-strong flex items-center gap-2">
                  <div className="w-1.5 h-1.5 rounded-full bg-signal-strong" /> CONFIG SAVED
                </motion.span>
              )}
            </AnimatePresence>
          </div>
        </div>

        <AboutCard />
        <HardwareReadinessCard />
        <LocalDataCard />
        <EngineLogCard />
        <DiagnosticsCard runtimeNotice={runs.runtimeNotice} onDismissNotice={runs.dismissNotice} />
        <HardwareInterfacesCard updateConfig={updateConfig} runs={runs} />
        <ReportPreparerCard updateConfig={updateConfig} />
        <VisualPreferencesCard />
        <MapStyleCard updateConfig={updateConfig} />
        <RfTuningCard updateConfig={updateConfig} />
        <BenchmarkCard runs={runs} />
        <DangerZoneCard />

      </motion.div>

    </div>
  );
}
