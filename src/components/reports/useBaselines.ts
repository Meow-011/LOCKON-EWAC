/** The retest baselines: which one the next PDF compares against, and recording a new one. */
import { useCallback, useEffect, useState } from 'react';
import type { Report as IntelReport } from '../../stores/reportStore';
import { createBaseline, listBaselines, type RetestDelta } from '../../lib/findingsDB';
import { assessReport, baselineSourceOf, missionIdOf, sessionIdOf } from '../../lib/report/archive';
import { withFullStop } from '../../lib/sentence';
import type { ShowNotification } from './useReportNotice';

export function useBaselines(showNotification: ShowNotification) {
  /*
    The retest baseline, selectable again.

    It was pinned at `null` with a comment explaining that the control had been
    removed and that `compareToBaseline` and its tests were "left in findingsDB
    for whatever brings the feature back". Everything else was already in place:
    the PDF builder's RETEST / REMEDIATION DELTA section, the fingerprint
    matching that recognises an issue across visits instead of reporting it as
    new each time, and `ExportMenu`'s own `selected` and `keepOpen` fields, whose
    documentation names this feature as the reason they exist. What was missing
    was the menu group.

    It is a setting, not an action: choosing one decides what the *next* PDF
    contains, so the menu marks the current choice rather than only listing the
    options, and stays open when one is picked.

    `null` remains a first-class choice rather than an absence. A document that
    claims no remediation progress is the correct output when no baseline was
    chosen, and "No comparison" has to be visibly selected for an operator to
    know that is what they are about to export.
  */
  const [baselineId, setBaselineId] = useState<number | null>(null);
  const [baselines, setBaselines] = useState<{ id: number; label: string; created_at: string; finding_count: number }[]>([]);
  const [baselineError, setBaselineError] = useState<string | null>(null);
  const baselineDelta: RetestDelta | null = null;

  /*
    The stored baselines, read once and after each new one is recorded.

    A read failure is held and shown rather than swallowed. An empty list and a
    list that could not be read look identical in a menu, and the difference
    decides whether "No comparison" means "you have not taken a baseline" or
    "this export may be missing one you did take".
  */
  const refreshBaselines = useCallback(async () => {
    try {
      setBaselines(await listBaselines());
      setBaselineError(null);
    } catch (e) {
      setBaselines([]);
      setBaselineError(`The stored baselines could not be read — ${withFullStop(e instanceof Error ? e.message : String(e))}`);
    }
  }, []);

  useEffect(() => { void refreshBaselines(); }, [refreshBaselines]);

  /**
   * Record the current findings as a baseline to compare future visits against.
   *
   * Scoped to the selected report's mission, not to the installation: a baseline
   * is a baseline *of* something, and `createBaseline` counts what it is a
   * baseline of using the same scoping `compareToBaseline` uses, so the two
   * agree about the denominator every percentage in the retest section is
   * derived from.
   *
   * It does not select itself afterwards. Comparing a set of findings against a
   * baseline taken from those same findings produces a delta of zero, which is
   * a true statement that reads as "nothing changed" — exactly the wrong thing
   * to put under a REMEDIATION DELTA heading on the day the work starts.
   */
  const handleCreateBaseline = useCallback(async (report: IntelReport) => {
    try {
      const label = `${report.targetName} — ${new Date().toISOString().slice(0, 10)}`;
      // Scoped to this archive's own survey. `(report as any).missionId` was always
      // undefined -- the id lives in rawData -- so every baseline was rig-wide and
      // its delta counted other engagements' remediation.
      // The archive's own findings, assessed now, are what later exports are
      // compared against -- the same rule set the PDF applies to them.
      // And the archive itself, so a retest can date the baseline and read its
      // checks from it, whatever kind of archive it is (v2.1.4). What a retest
      // reads there is kept with the baseline, for when it is deleted (v2.1.5).
      await createBaseline(label, {
        mission_id: missionIdOf(report),
        session_id: sessionIdOf(report),
        source: baselineSourceOf(report),
        archive: report.rawData,
        findings: assessReport(report),
      });
      await refreshBaselines();
      showNotification(`BASELINE RECORDED — "${label}". Select it on a later export to show what changed.`);
    } catch (e) {
      showNotification(`COULD NOT RECORD BASELINE — ${e instanceof Error ? e.message : String(e)}`);
    }
  }, [refreshBaselines]);

  return { baselineId, setBaselineId, baselines, baselineError, baselineDelta, refreshBaselines, handleCreateBaseline };
}

export type Baselines = ReturnType<typeof useBaselines>;
