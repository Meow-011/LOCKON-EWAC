/**
 * LOCAL DATA: what this machine carries offline, and how current each is.
 *
 * They were three full-width cards, each about 400px tall for four to six short
 * facts. The page has no width constraint, so on a 1920px display that is a
 * slab nearly 1900px wide holding a two-character entry count, and the three
 * together came to roughly 1,200px of mostly nothing. Constraining the content
 * to a reading column — the first attempt — made it worse: the values lined up
 * and the emptiness beside them became the obvious thing on the screen. The
 * container was wrong.
 *
 * They are also one subject. "What does this rig hold, how old is it, and what
 * can I do about it" is a single question, and a row answers it in the shape a
 * wide viewport is actually good for.
 *
 * Every qualification the three cards carried is still here, under the row it
 * belongs to. The rewrite was about the container; what each one is allowed to
 * claim is unchanged.
 */
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import * as maplibregl from 'maplibre-gl';
import { useEngineStore } from '../../stores/engineStore';
import { engineIPC } from '../../lib/ipc';
import { basemapStatus, basemapCoverage, registerBasemapProtocol, openBasemapFolder, type BasemapStatus } from '../../lib/basemap';
import { describeBounds, surveysCovered, basemapState } from '../../lib/basemapStyle';
import { getRecentSurveyCentres } from '../../lib/wardrivingDB';
import {
  automaticBackup, backUpDatabase, backupState, subscribeBackup, showBackupInFolder, BACKUP_FILES,
  type AutomaticBackup,
} from '../../lib/databaseBackup';
import type { EngineMessage } from '../../types/engine';
import { DataRow, RowNote, RowCallout } from './DataRow';
import { errText, dayLabel, sizeLabel } from './format';
import { DiagramFrame, MapSourceChain } from './SettingsDiagrams';

export function LocalDataCard() {
  const connected = useEngineStore(s => s.connected);
  const mapStyle = useEngineStore(s => s.config.mapStyle);
  // CVE provenance comes from the engine, so the age shown is the data's own.
  const cveInfo = useEngineStore(s => s.cveInfo);
  const [cveUpdating, setCveUpdating] = useState(false);
  const [cveUpdateProgress, setCveUpdateProgress] = useState<string | null>(null);
  const [cveMessage, setCveMessage] = useState<string | null>(null);
  const cveUpdatingRef = useRef(cveUpdating);
  cveUpdatingRef.current = cveUpdating;
  /*
    Data an earlier version downloaded matches each range only in the version
    line it starts in. That was said only in the grey note below, under a green
    badge, so after an upgrade nothing on the screen looked wrong while findings
    were missing. `null` is the seed, whose age already turns the row amber.
  */
  const cveNeedsUpdate = cveInfo?.compares_ranges === false;

  /*
    Offline basemap state.

    Coverage is read separately from installation because they are different
    claims: an extract of one city satisfies "installed" everywhere and "covers
    where you are standing" almost nowhere.
  */
  const [basemap, setBasemap] = useState<BasemapStatus | null>(null);
  const [basemapCoverageInfo, setBasemapCoverageInfo] = useState<{ minZoom: number; maxZoom: number; bounds: [number, number, number, number] } | null>(null);
  // Where recent real surveys took place, to ask whether the archive covers them.
  // null when they could not be read: then nothing is claimed either way.
  const [surveyCentres, setSurveyCentres] = useState<{ id: string; name: string; lat: number; lon: number }[] | null>(null);
  const [basemapFolderError, setBasemapFolderError] = useState<string | null>(null);
  const basemapCover = basemapCoverageInfo && surveyCentres
    ? surveysCovered(basemapCoverageInfo.bounds, surveyCentres) : null;
  // No survey record (or none readable) is nothing to compare against: READY.
  const basemapStateNow = basemapState(basemapCover ?? { covered: 0, total: 0 });
  const [basemapError, setBasemapError] = useState<string | null>(null);

  // This session's last backup. Kept outside the card, so it is still shown
  // after leaving Settings; nothing is persisted.
  const backup = useSyncExternalStore(subscribeBackup, backupState);
  const [backupFolderError, setBackupFolderError] = useState<string | null>(null);
  // The copy the host made by itself before this version's migrations, or why
  // it could not. Settled before the page loaded.
  const [automatic, setAutomatic] = useState<AutomaticBackup | null>(null);
  useEffect(() => {
    let live = true;
    void automaticBackup().then(a => { if (live) setAutomatic(a); });
    return () => { live = false; };
  }, []);
  // The host shows the last copy it wrote this session, made either way.
  const copySaved = backup.status === 'saved' || automatic?.status === 'saved';

  useEffect(() => {
    // CVE refresh lifecycle. A failed update must say so and name the data that
    // remains in force — leaving the operator unsure which vintage they are on
    // is worse than the staleness itself.
    const unsubCveStart = engineIPC.on('cve_update_started', () => {
      setCveUpdating(true);
      setCveMessage(null);
      setCveUpdateProgress('Contacting NVD…');
    });
    const unsubCveProgress = engineIPC.on('cve_update_progress', (msg: EngineMessage) => {
      const d = msg.data as any;
      setCveUpdateProgress(`Fetching ${d.product} (${d.current}/${d.total})…`);
    });
    const unsubCveDone = engineIPC.on('cve_update_complete', (msg: EngineMessage) => {
      const info = msg.data as any;
      setCveUpdating(false);
      setCveUpdateProgress(null);
      useEngineStore.setState({ cveInfo: info });
      setCveMessage(`Updated: ${info.entry_count} entries across ${info.product_count} products.`);
    });
    const unsubCveError = engineIPC.on('cve_update_error', (msg: EngineMessage) => {
      const d = msg.data as any;
      setCveUpdating(false);
      setCveUpdateProgress(null);
      const kept = d.retained?.generated_at
        ? ` Still using data generated ${dayLabel(d.retained.generated_at)}.`
        : '';
      // The reason can end with a full stop of its own, the engine's or that of
      // the Windows or library text inside it: "…keeping the existing
      // snapshot.. Still using data…". It ends with one here, whoever wrote it.
      const reason = String(d.message).trim().replace(/\.+$/, '');
      setCveMessage(`Update failed: ${reason}.${kept}`);
    });

    /*
      An update ends with its own event, which an engine that died never sends,
      so the button sat on "Updating…" with no way back. Whatever the update had
      fetched was not written; the data in force is what it was before.
    */
    const unsubDisconnected = engineIPC.on('disconnected', () => {
      if (!cveUpdatingRef.current) return;
      setCveUpdating(false);
      setCveUpdateProgress(null);
      setCveMessage('Update interrupted: the engine disconnected before it finished. The CVE data in force is unchanged; try again once the engine is back.');
    });

    return () => {
      unsubCveStart();
      unsubCveProgress();
      unsubCveDone();
      unsubCveError();
      unsubDisconnected();
    };
  }, []);

  const refreshBasemap = useCallback(async () => {
    setBasemapError(null);
    try {
      const status = await basemapStatus();
      setBasemap(status);
      if (!status.installed) { setBasemapCoverageInfo(null); return; }
      const archive = registerBasemapProtocol((name, handler) => {
        // Registering twice throws, and this page can be opened repeatedly.
        try { maplibregl.addProtocol(name, handler as never); } catch { /* already registered */ }
      });
      setBasemapCoverageInfo(await basemapCoverage(archive));
      setSurveyCentres(await getRecentSurveyCentres().catch(() => null));
    } catch (e) {
      setBasemap(null);
      setBasemapCoverageInfo(null);
      setBasemapError(`The offline basemap could not be checked — ${errText(e)}.`);
    }
  }, []);

  useEffect(() => { void refreshBasemap(); }, [refreshBasemap]);

  return (
    <div className="glass-card p-6 mb-6">
      <div className="flex items-center justify-between mb-2 border-b border-space-500/20 pb-3">
        <h3 className="text-xs font-semibold text-gray-300 text-tactical tracking-wider uppercase flex items-center gap-2">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-neon-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <ellipse cx="12" cy="5" rx="9" ry="3" /><path d="M3 5v14a9 3 0 0 0 18 0V5" /><path d="M3 12a9 3 0 0 0 18 0" />
          </svg>
          Local Data
        </h3>
        <span className="text-[10px] font-mono text-gray-600">carried on this machine, used with no network</span>
      </div>

      {/* ── CVE snapshot ── */}
      <DataRow
        name="CVE intelligence"
        badge={cveInfo ? (cveNeedsUpdate ? 'UPDATE NEEDED'
          : cveInfo.age_days != null ? `${cveInfo.age_days} DAYS OLD` : 'AGE UNKNOWN') : null}
        tone={cveInfo?.stale || cveNeedsUpdate ? 'warn' : cveInfo ? 'ok' : 'idle'}
        facts={!cveInfo ? (connected ? 'Reading provenance…' : 'Engine offline.') : (
          <>
            {cveInfo.entry_count.toLocaleString('en-US')} CVEs{cveInfo.product_count ? ` across ${cveInfo.product_count} products` : ''} · {
              /*
                Three origins, not two. A downloaded snapshot is merged *over*
                the seed rather than replacing it, so `snapshot+seed` is the
                normal state after an update — testing only for 'snapshot'
                reported that as "built-in seed" and hid the update entirely.
              */
              cveInfo.origin === 'snapshot+seed' ? 'snapshot + built-in seed'
                : cveInfo.origin === 'snapshot' ? 'downloaded snapshot'
                  : 'built-in seed'
            }
            <span className="text-gray-600"> · generated {dayLabel(cveInfo.generated_at)}</span>
          </>
        )}
        action={
          <button
            onClick={() => {
              setCveUpdating(true);
              engineIPC.send('update_cve_db').catch(err => {
                setCveUpdating(false);
                setCveMessage(`Update could not start: ${err}`);
              });
            }}
            disabled={!connected || cveUpdating}
            className="text-[10px] px-2 py-1 rounded bg-neon-600/20 text-neon-400 hover:bg-neon-600/40 border border-neon-500/30 font-tactical uppercase disabled:opacity-40"
          >
            {cveUpdating ? 'Updating…' : 'Update now'}
          </button>
        }
      >
        {cveNeedsUpdate && (
          <RowCallout tone="warn">
            This data was downloaded by an earlier version, which matches each CVE range only in the
            version line the range starts in, so a host on a later line inside the range gets no
            finding: regreSSHion (CVE-2024-6387) is not raised for OpenSSH 8.7 to 9.7p1. Press Update
            now once, with a connection, to download data whose ranges are compared.
          </RowCallout>
        )}
        {cveInfo?.stale && (
          <RowCallout tone="warn">
            This data is older than {cveInfo.stale_after_days ?? 30} days. Findings still reflect
            real issues, but only ones known as of the date above. The report states this age so a
            reader can judge it — update before going out if you have a connection.
          </RowCallout>
        )}
        {cveInfo && <RowNote>{cveInfo.coverage_note}</RowNote>}
        {cveUpdateProgress && <p className="text-[10px] font-mono text-neon-400">{cveUpdateProgress}</p>}
        {cveMessage && <p className="text-[10px] font-mono text-gray-300">{cveMessage}</p>}
      </DataRow>

      {/* ── Offline basemap ── */}
      <DataRow
        name="Offline basemap"
        badge={basemapError ? 'UNREADABLE'
          : !basemap ? null
            : !basemap.installed ? 'NOT INSTALLED'
              : !basemapCoverageInfo ? 'UNREADABLE'
                : basemapStateNow}
        tone={basemapError ? 'bad'
          : !basemap?.installed ? 'idle'
            : !basemapCoverageInfo || basemapStateNow !== 'READY' ? 'warn' : 'ok'}
        facts={basemapError ? basemapError : !basemap ? 'Reading…' : (() => {
          if (!basemap.installed) return 'no archive — the offline map is a flat grid';
          if (!basemapCoverageInfo) return 'present, but its header did not parse';
          /*
            The bounds in words rather than in storage order. This printed
            `11.22, 43.75, 11.29, 43.79` — four bare floats with nothing
            saying which was which, for a figure whose only job is to answer
            "does this cover where I am working".
          */
          const box = describeBounds(basemapCoverageInfo.bounds);
          return (
            <>
              {/* The size is a fact about the file, so it lives here, not in the badge. */}
              {Math.max(1, Math.round((basemap.size_bytes ?? 0) / 1048576)).toLocaleString('en-US')} MB · z{basemapCoverageInfo.minZoom}–z{basemapCoverageInfo.maxZoom}
              {box.extent && <> · {box.extent}</>}
              <span className="text-gray-600"> · {box.lon}, {box.lat}</span>
            </>
          );
        })()}
        action={
          <>
            <button
              data-testid="basemap-open-folder"
              onClick={() => {
                setBasemapFolderError(null);
                openBasemapFolder().catch(e => setBasemapFolderError(`The folder could not be opened: ${errText(e)}.`));
              }}
              title="Open the folder the archive goes in. Put a file named basemap.pmtiles there, then press Re-check."
              className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase"
            >
              Open folder
            </button>
            <button
              onClick={() => { void refreshBasemap(); }}
              className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase"
            >
              Re-check
            </button>
          </>
        }
      >
        {basemapCoverageInfo && basemapStateNow !== 'READY' && basemapCover && (
          <RowCallout tone="warn">
            {basemapStateNow === 'OUT OF AREA'
              ? <>None of your last {basemapCover.total} surveys lies inside this archive. Offline, the map there will be a plain background with no roads or place names. </>
              : <>This archive covers {basemapCover.covered} of your last {basemapCover.total} surveys; offline, the others will have no roads or place names. </>}
            Install an extract of the area you work in.
          </RowCallout>
        )}
        {basemapFolderError && <RowCallout tone="bad">{basemapFolderError}</RowCallout>}
        {basemap && <RowNote title={basemap.path}><span className="break-all">{basemap.path}</span></RowNote>}
        {basemap?.installed && !basemapCoverageInfo && !basemapError && (
          <RowCallout tone="warn">
            A file is present but its header could not be read, so it is not being used. An archive
            whose header will not parse is worse than none — every tile request would fail — so the
            flat grid is shown instead. Check that the file is a PMTiles v3 archive and was copied whole.
          </RowCallout>
        )}
        {basemap && !basemap.installed && (
          <RowNote>
            Press Open folder, put a PMTiles v3 archive there named basemap.pmtiles, and press Re-check.
            An extract of the area you work in is a few megabytes; the whole planet is tens of
            gigabytes. See docs/INSTALL.md for how to produce one.
          </RowNote>
        )}
        {basemap?.installed && basemapCoverageInfo && (
          <RowNote>
            Used by itself whenever the online basemap cannot be reached, at startup or later, and
            left by itself for the online one when the connection answers again. The area outside those
            bounds is drawn as plain background, which is the edge of the data rather than a map that
            failed to load.
          </RowNote>
        )}
        {/* The order a map falls back in, with where this machine would land
            offline marked from what was just read. Nothing is claimed until
            the archive has been checked. */}
        {(basemap || basemapError) && (
          <DiagramFrame title="WHICH MAP IS DRAWN">
            <MapSourceChain
              mapStyle={mapStyle}
              archive={basemapError ? 'unknown'
                : !basemap?.installed ? 'none'
                  : !basemapCoverageInfo ? 'unreadable'
                    : 'ready'}
              zoom={basemapCoverageInfo ? { min: basemapCoverageInfo.minZoom, max: basemapCoverageInfo.maxZoom } : null}
            />
          </DiagramFrame>
        )}
      </DataRow>

      {/* ── Database backup ── */}
      <DataRow
        name="Database backup"
        badge={backup.status === 'saved' ? 'SAVED' : backup.status === 'failed' ? 'FAILED' : null}
        tone={backup.status === 'saved' ? 'ok' : backup.status === 'failed' ? 'bad' : 'idle'}
        facts={backup.status === 'saved'
          ? <>{sizeLabel(backup.backup.size_bytes)} · {backup.backup.path.split(/[\\/]/).pop()}</>
          : backup.status === 'running' ? 'Copying ewac.db to your Downloads folder…'
            : backup.status === 'failed' ? 'no copy was made'
              : 'a copy of ewac.db, saved to your Downloads folder'}
        action={
          <>
            {copySaved && (
              <button
                data-testid="backup-show-in-folder"
                onClick={() => {
                  setBackupFolderError(null);
                  showBackupInFolder().catch(e => setBackupFolderError(`The folder could not be opened: ${errText(e)}.`));
                }}
                className="text-[10px] px-2 py-1 rounded bg-space-800 text-gray-300 hover:bg-space-700 border border-space-500/30 font-tactical uppercase"
              >
                Show in folder
              </button>
            )}
            <button
              data-testid="backup-now"
              onClick={() => { setBackupFolderError(null); void backUpDatabase(); }}
              disabled={backup.status === 'running'}
              title="Save a copy of the database in your Downloads folder. An existing file is never overwritten."
              className="text-[10px] px-2 py-1 rounded bg-neon-600/20 text-neon-400 hover:bg-neon-600/40 border border-neon-500/30 font-tactical uppercase disabled:opacity-40"
            >
              {backup.status === 'running' ? 'Backing up…' : 'Back up now'}
            </button>
          </>
        }
      >
        {backup.status === 'failed' && <RowCallout tone="bad">{errText(backup.error)}</RowCallout>}
        {backup.status === 'saved' && (
          <RowNote title={backup.backup.path}>Saved as <span className="break-all">{backup.backup.path}</span></RowNote>
        )}
        {/* Complete, but another program kept it from its name: it still ends in .partial. */}
        {backup.status === 'saved' && backup.backup.note && (
          <RowCallout tone="warn"><span className="break-words">{backup.backup.note}</span></RowCallout>
        )}
        {/*
          From the second start after a failed migration, by this version or
          one that fixes it, the copy that start made may already hold part of
          the update: an earlier one is named as the copy from before it, and
          an earlier version may have made it.
        */}
        {automatic?.status === 'saved' && (
          <RowNote title={automatic.path}>
            {automatic.first ? (
              <>
                Before this update changed the database, a copy was saved as{' '}
                <span className="break-all">{automatic.first}</span>. Another was saved at this start,
                which may already hold some of this update's changes, as{' '}
                <span className="break-all">{automatic.path}</span>
              </>
            ) : (
              <>Before this version updated the database, it saved a copy as <span className="break-all">{automatic.path}</span></>
            )}
          </RowNote>
        )}
        {automatic?.status === 'saved' && automatic.note && (
          <RowCallout tone="warn"><span className="break-words">{automatic.note}</span></RowCallout>
        )}
        {automatic?.status === 'failed' && (
          <RowCallout tone="warn">
            {automatic.first ? (
              <>
                No copy was made at this start: {automatic.error} The copy from before this update
                is <span className="break-all">{automatic.first}</span>.
              </>
            ) : (
              <>This version updated the database without a copy first: {automatic.error}</>
            )}
          </RowCallout>
        )}
        {backupFolderError && <RowCallout tone="bad">{backupFolderError}</RowCallout>}
        <RowNote>
          Safe to press while a survey records. A copy is also made by itself before an update
          changes the database: the first and the newest made by each of the last three versions
          are kept; after an update fails, so is the copy from before it, with a few made since.
          Neither PURGE nor the uninstaller deletes these copies ({BACKUP_FILES} in
          Downloads), or what a copy cut short leaves there ({BACKUP_FILES}.partial and
          .partial-journal): delete them yourself before passing this machine on.
        </RowNote>
        {/* Here, not in a document: an offline field laptop has no docs folder. */}
        <RowNote>
          To restore one: close LOCKON EWAC; move ewac.db, ewac.db-wal and ewac.db-shm out of
          %APPDATA%\com.lockon.ewac, keeping them until the restore works; copy the backup into that
          folder and rename it ewac.db; start LOCKON EWAC. Use the same version or a newer one.
        </RowNote>
      </DataRow>

    </div>
  );
}
