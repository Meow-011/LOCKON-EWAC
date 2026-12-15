-- One findings row per mission or sweep, not one for every survey there was.
--
-- `findings` was unique on the fingerprint alone, and the fingerprint names the
-- subject and the issue (HOST|192.168.1.10|exposed_service|445), not the survey.
-- So the second sweep to see an issue took over the first one's row, moving its
-- mission_id or session_id to the newer survey, and deleting that survey then
-- deleted the row describing the first one too.
--
-- The row is now unique per mission and sweep as well. COALESCE because a
-- unique index treats every NULL as different from every other, and each row
-- has a NULL in one of the two (a survey's finding has no sweep, and the other
-- way round): on the bare columns the upsert would never find the row it is
-- meant to update. Retest is untouched: it compares fingerprints recorded in
-- `baseline_findings` (migration 022), not rows of this table.
--
-- Existing rows are already unique by fingerprint alone, so they are unique by
-- the wider key too, and nothing needs rewriting. A row that an earlier survey
-- lost to a later one stays with the later one: which survey first raised it
-- was overwritten and is not recorded anywhere.
DROP INDEX IF EXISTS idx_findings_fingerprint;
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_scope_fingerprint
    ON findings(fingerprint, COALESCE(mission_id, ''), COALESCE(session_id, ''));
