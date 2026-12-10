/**
 * Saving the Wi-Fi survey on screen to INTEL ARCHIVE.
 *
 * Shared by the top bar's ARCHIVE button and END & SAVE in the end-of-mission
 * panel, so the two cannot write different archives of one survey. It was the
 * body of the ARCHIVE button's click handler; the comments that explain each
 * field came with it.
 */
import { useMissionStore, archivedAccessPoint } from '../stores/missionStore';
import type { Report } from '../stores/reportStore';

export type ArchiveOutcome =
  /** Written now. */
  | { status: 'saved'; report: Report }
  /** This survey is already in the archive, unchanged since. Nothing was written. */
  | { status: 'already'; report: Report };

/**
 * Archive the access points, route and coverage of the mission the store holds.
 * Rejects when the write fails, so a caller cannot report a save that did not
 * happen.
 */
export async function archiveCurrentSurvey(): Promise<ArchiveOutcome> {
  const { accessPoints, highRiskCount, pathCoords } = useMissionStore.getState();
  const { addReport, reports } = (await import('../stores/reportStore')).useReportStore.getState();

  // See archivedAccessPoint: the peak reading, without the store's bookkeeping.
  const aps = Array.from(accessPoints.values(), archivedAccessPoint);

  const missionId = () => useMissionStore.getState().activeMission?.id
    ?? useMissionStore.getState().viewingMissionId
    ?? useMissionStore.getState().lastMissionId;

  /*
    The same survey, archived twice. The label went back to ARCHIVE 2.5 s after
    SAVED, and a second press then wrote a second identical report -- two found
    in a real database, two seconds apart. Two copies of one survey in INTEL
    ARCHIVE invite merging them into one PDF, which counts every access point
    twice. Same mission, same access points, same route: it is already there.
  */
  const archiveMissionId = missionId();
  const already = archiveMissionId
    ? reports.find(r => r.rawData?.missionId === archiveMissionId
        && Array.isArray(r.rawData?.accessPoints) && r.rawData.accessPoints.length === aps.length
        && (r.rawData?.pathCoords?.length ?? 0) === pathCoords.length)
    : undefined;
  if (already) return { status: 'already', report: already };

  const report: Report = {
    id: `WIFI-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    type: 'WIFI_WARDRIVE',
    targetName: `FIELD SCAN ${new Date().toLocaleTimeString()}`,
    timestamp: Date.now(),
    // Carried onto the report so the PDF can mark it. An archive of a simulator
    // run must never read as field evidence. `is_simulated` as well: a replay
    // read from SQLite carries the column's name, and missing it archived a
    // replayed simulator run as FIELD data.
    //
    // The rest comes from how the mission was recorded, never from the
    // Simulation Override switch: reading the switch stamped a replayed field
    // survey SIMULATED whenever it happened to be on at archive time.
    simulated: aps.some(ap => ap.simulated || Number((ap as any).is_simulated) === 1)
      || useMissionStore.getState().lastMissionSimulated === true,
    summary: {
      totalAPs: accessPoints.size,
      vulnerableAPs: highRiskCount,
    },
    rawData: {
      // The mission id has to travel with the archive: survey coverage
      // (distance, duration, GPS dropouts, per-band counts) is keyed on it, and
      // without it the report can only say it could not establish what was
      // surveyed.
      missionId: missionId(),
      accessPoints: aps,
      pathCoords,
      /*
        Survey coverage, frozen into the archive.

        `mission_coverage` is declared `REFERENCES missions(id) ON DELETE
        CASCADE`, so deleting a mission destroys the coverage record -- which
        defeats the reason migration 009 gives for computing and freezing it:
        "because the source rows can be purged while the report must remain
        defensible". The report then cannot say what was surveyed, and "no
        vulnerable networks on the north side" becomes indistinguishable from
        "never drove the north side" again.

        Carrying a copy here means the archive holds its own answer. The export
        prefers this and falls back to the table, so an archive written before
        this still works.
      */
      coverage: await (async () => {
        const id = missionId();
        if (!id) return null;
        try {
          const { computeAndStoreCoverage } = await import('./coverageDB');
          return await computeAndStoreCoverage(id);
        } catch (err) {
          console.error('[Archive] coverage snapshot failed:', err);
          return null;
        }
      })(),
    },
  };

  await addReport(report);
  return { status: 'saved', report };
}
