/**
 * Single bundle entry for the database tests.
 *
 * One entry because `database.ts` caches the open connection in module state. Bundling each module separately would
 * give each its own cached connection — and its own database — so a row written
 * through one export would be invisible to another, and the tests would pass or
 * fail on bundling order rather than on behaviour.
 */
export * from '../../src/lib/wardrivingDB';
export * from '../../src/lib/coverageDB';
export { wifiFaultWindows, silentStretches } from '../../src/lib/wifiOutages';
// Start, pause, resume and end, as the top bar and Ctrl+S call them, and the resume after an engine restart.
export * from '../../src/lib/surveyControl';
export {
  getDb, reclaimFreePages, reclaimSoon, runPendingReclaim, closeInterruptedMissions, purgeCollectedData, rewritePending,
  noteWifiFaultsLogged,
} from '../../src/lib/database';
export {
  upsertFindings,
  createBaseline,
  compareToBaseline,
  getFindings,
  setFindingStatus,
  getFindingsSummary,
  listBaselines,
  OS_INFERRED_CVE_IDS,
  OS_INFERRED_PORTS,
} from '../../src/lib/findingsDB';
export * from '../../src/lib/intrusionDB';
// What a retest reads from the archives on each side, and what a baseline keeps of its own.
export { archiveChecks, packChecks, unpackChecks } from '../../src/lib/sweepChecks';
export { apReads, packGaps } from '../../src/lib/retestEvidence';
// What a new sweep records as probed, which the retest reads back.
export { probedPortsRecord, portsProbedBy, recordedEnd, sweepEnd } from '../../src/lib/sweepCompare';
export * from '../../src/lib/reportDB';
export { engineIPC } from '../../src/lib/ipc';

/*
  The report assembler, tested against the same real SQLite the DB modules use.

  It is here rather than in its own entry because almost everything it does is a
  database read reconciled against another one — deduplicating a finding seen in
  two archives, keeping the better-informed rogue verdict, deciding whether a
  coverage row is the archive's frozen copy or a recomputed one. A stubbed
  select() would prove it calls the right functions and nothing about the
  numbers, which are the whole point.
*/
export { assembleReportData, recordedCveDataOf } from '../../src/lib/report/assemble';
// The findings BASELINE records from an archive, for the retest tests that start from one,
// and the archive it keeps as the baseline's source (v2.1.4).
export { assessReport, baselineSourceOf } from '../../src/lib/report/archive';
// The archive EXPORT NODE REPORT writes, for the retest tests of a baseline recorded from one.
export { nodeReport } from '../../src/lib/report/sweepArchive';
// The replay's first-heard read, for the test that whole-mission reads go in time order.
export { readFirstHeard } from '../../src/lib/report/replay';
export { useEngineStore } from '../../src/stores/engineStore';

/*
  The engine event router, and the stores it writes into.

  Exported here so a test can connect the real `ipc.ts`, register the real
  handlers, feed a line of JSON down the stub child's stdout and assert what
  landed. That whole path was unreachable while the handlers lived inside
  `AppShell`'s closure.
*/
export { registerEngineHandlers } from '../../src/lib/engineRouter';
export { useMissionStore, archivedAccessPoint, settleEstimates, apCounter } from '../../src/stores/missionStore';
export { SETTLE_FIXES } from '../../src/lib/gpsSettling';
export { useIntrusionStore } from '../../src/stores/intrusionStore';
export { useAuditResultsStore, finishedWebExposure } from '../../src/stores/auditResultsStore';
export { liveChildren, resetShellStub } from '../stubs/engine-host.mjs';

/*
  The stores that had no tests. Bundled here because `reportStore` writes
  through `reportDB` to SQLite, and the interesting cases are the ones where that
  write fails.
*/
export { useReportStore } from '../../src/stores/reportStore';
export { usePassiveSigintStore } from '../../src/stores/passiveSigintStore';
export { useUIStore } from '../../src/stores/uiStore';

/*
  The rule set's one answer to "is this access point high risk", so a count
  the database produces can be held against it.
*/
export { isHighRiskAp, HIGH_RISK_RULES_VERSION } from '../../src/lib/apRisk';

/*
  What the archive list knows about an archive without reading its data, and
  the SAVE INTEL check that reads it, held against the real database.
*/
export { archivedMissionId, archivedApCount, archivedHostCount, archivedPathLength, digestOf } from '../../src/lib/report/archiveDigest';
export { sameSweepArchive } from '../../src/lib/report/sweepArchive';
export { withRawData, withRawDataAll } from '../../src/stores/reportStore';
export { archiveCurrentSurvey } from '../../src/lib/archiveSurvey';
