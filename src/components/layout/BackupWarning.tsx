/**
 * The warning the window opens with when no copy of the database could be made
 * before this update (src-tauri/src/backup.rs).
 *
 * Settings → Local Data says so too, but only to someone who opens it, and only
 * until the app closes: the next start has nothing to copy and reports nothing.
 *
 * Not the app's toast. That holds one message at a time and gives it four
 * seconds, and the engine's own warnings at start (capture features this
 * hardware lacks, CVE data out of date) replace it within seconds. This stays
 * until it is put away, once per window.
 */
import { useEffect, useState } from 'react';
import {
  automaticBackup, automaticBackupWarning, backupWarningDismissed, dismissBackupWarning,
} from '../../lib/databaseBackup';

export function BackupWarning() {
  const [text, setText] = useState<string | null>(null);

  useEffect(() => {
    if (backupWarningDismissed()) return;
    let live = true;
    void automaticBackup().then(a => { if (live) setText(automaticBackupWarning(a)); });
    return () => { live = false; };
  }, []);

  if (!text) return null;
  return (
    <div
      role="alert"
      data-testid="backup-warning"
      className="max-w-[min(90vw,720px)] px-5 py-3 rounded-lg border backdrop-blur-md shadow-2xl text-xs font-tactical tracking-wider flex items-start gap-2 bg-risk-high/20 border-risk-high/40 text-risk-high"
    >
      <span className="shrink-0">⚠</span>
      <span className="break-words min-w-0">{text}</span>
      <button
        type="button"
        data-testid="backup-warning-dismiss"
        aria-label="Dismiss this warning"
        title="Dismiss"
        onClick={() => { dismissBackupWarning(); setText(null); }}
        className="shrink-0 px-1 text-risk-high/70 hover:text-risk-high"
      >
        ✕
      </button>
    </div>
  );
}
