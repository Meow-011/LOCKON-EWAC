/** Importing an archive from a JSON file, with its provenance stamped on the way in. */
import { useRef } from 'react';
import { useReportStore, type Report as IntelReport } from '../../stores/reportStore';
import { reportExists, markImported } from '../../lib/reportDB';
import { errText } from '../../lib/report/archive';
import { normaliseArchive } from '../../lib/report/normaliseArchive';
import type { ShowNotification } from './useReportNotice';

export function useArchiveImport({ showNotification, setSelectedReportId }: {
  showNotification: ShowNotification;
  setSelectedReportId: (id: string) => void;
}) {
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleImportClick = () => {
    fileInputRef.current?.click();
  };


  /**
   * `intel_reports.id` is a PRIMARY KEY and `addReport` now rejects rather than
   * swallowing the constraint error, so the duplicate case has to be handled
   * here: tell the operator the archive is already stored, and offer a re-import
   * under a fresh id when they genuinely want a second copy.
   */
  const importReport = async (candidate: IntelReport, forceNewId = false, repaired = 0) => {
    // Said in the toast rather than only in the console: the archive stored is
    // not byte for byte the file that was chosen, and the operator should know.
    const repairNote = repaired > 0
      ? ` ${repaired} malformed field(s) were corrected or dropped on the way in.`
      : '';
    /*
      `origin` is stamped here, on the way in.

      `markImported` below is the database half and it was the only half. The
      store received the parsed file object verbatim — whose `origin` is whatever
      the file carried, normally nothing — and `loadReports()` has exactly one
      caller, at app start. So for the rest of the session the in-memory record
      said nothing about where it came from, and the PDF cover reads
      `r.origin === 'IMPORTED'` off the store: the filter came back empty, the
      `!! IMPORTED DATA - NOT GATHERED BY THIS RIG !!` banner was skipped, and
      the cover printed "LIVE HARDWARE [FIELD DATA]" in green for a file that
      arrived over the network from somewhere unknown.

      It corrected itself after a restart, because the database was right. That is
      what kept it hidden: anyone who imported, restarted, then exported saw the
      correct document.

      `saveReport` does not write the column, so the UPDATE is still needed. Both
      halves now, and the failure message below says which one did not land.
    */
    const record: IntelReport = {
      ...candidate,
      ...(forceNewId
        ? { id: `${candidate.id}-COPY-${Date.now().toString(36).toUpperCase()}` }
        : {}),
      origin: 'IMPORTED',
    };

    try {
      const alreadyInStore = useReportStore.getState().reports.some(r => r.id === record.id);
      const alreadyArchived = alreadyInStore || await reportExists(record.id);

      if (alreadyArchived) {
        setSelectedReportId(record.id);
        showNotification(
          `ALREADY ARCHIVED: report ${record.id} is already in this archive — nothing was imported. CLICK TO IMPORT A SECOND COPY UNDER A NEW ID.`,
          'error',
          () => { void importReport(candidate, true, repaired); }
        );
        return;
      }

      await useReportStore.getState().addReport(record);

      /*
        Mark it as imported before anything can export it.

        `markImported` existed and had no callers, so an imported archive kept
        `origin` at its schema default of 'LOCAL' — and the PDF cover printed
        "DATA SOURCE: LIVE HARDWARE [FIELD DATA]" for it. Any JSON file with the
        right five keys became field evidence gathered by this rig, and the
        "IMPORTED" badge the UI already had could never appear. That is a way
        around the whole `simulated` provenance chain, through the one door that
        accepts a file from outside.

        A failure here is not silent and does not leave the record looking local:
        the import is reported as provenance-unverified so the operator knows not
        to export it as field data.
      */
      let provenanceRecorded = true;
      try {
        await markImported(record.id);
      } catch (err) {
        provenanceRecorded = false;
        console.error('[Reports] markImported failed:', err);
      }

      setSelectedReportId(record.id);
      showNotification(
        provenanceRecorded
          ? (forceNewId
              ? `ARCHIVE IMPORTED AS A NEW COPY: ${record.targetName} (ID ${record.id}) — marked IMPORTED, not field data.${repairNote}`
              : `ARCHIVE IMPORTED: ${record.targetName} (ID ${record.id}) — marked IMPORTED, not field data.${repairNote}`)
          // The in-memory record is marked regardless, so this session exports
          // correctly. What failed is the database write, which means the mark is
          // lost at the next restart — and then it would export as field data.
          : `IMPORTED, BUT PROVENANCE WAS NOT SAVED: ${record.targetName} (ID ${record.id}). It is marked IMPORTED for this session only; after a restart it would export as LIVE HARDWARE. Re-import it or correct the record before delivering.${repairNote}`,
        provenanceRecorded ? 'success' : 'error'
      );
    } catch (err) {
      showNotification(`IMPORT FAILED: ${errText(err)}`, 'error');
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const json = JSON.parse(event.target?.result as string);
        /*
          Put into the shape every reader of an archive assumes before it is
          stored. Checking that six keys were truthy let `open_ports: "22"` or a
          route point at latitude 500 through, and the first render of it threw
          and took the app down -- on every visit to this page, because the page
          opens on the newest archive and the file chose its own date. See
          normaliseArchive.ts.
        */
        const checked = normaliseArchive(json);
        if (checked.ok) {
          if (checked.repairs.length) console.warn('[Reports] imported archive repaired:', checked.repairs);
          void importReport(checked.report, false, checked.repairs.length);
        } else {
          showNotification(`INVALID ARCHIVE: ${checked.reason} The file was not imported.`, 'error');
        }
      } catch (err) {
        showNotification(`DECRYPTION FAILED: Unable to parse the JSON archive (${errText(err)}).`, 'error');
      }
      if (fileInputRef.current) fileInputRef.current.value = "";
    };
    reader.onerror = () => {
      showNotification("READ FAILED: The archive file could not be read from disk.", 'error');
      if (fileInputRef.current) fileInputRef.current.value = "";
    };
    reader.readAsText(file);
  };

  return { fileInputRef, handleImportClick, handleFileChange };
}
