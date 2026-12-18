/** Formatting shared by the Settings cards. */

export const errText = (err: unknown): string =>
  err instanceof Error ? err.message : typeof err === 'string' ? err : JSON.stringify(err);

/** A file size as `12.5 MB`, or `640 KB` under one megabyte. */
export function sizeLabel(bytes: number): string {
  return bytes < 1048576
    ? `${Math.max(1, Math.round(bytes / 1024)).toLocaleString('en-US')} KB`
    : `${(bytes / 1048576).toLocaleString('en-US', { maximumFractionDigits: 1 })} MB`;
}

/** A date as `29 Nov 2026`: one unambiguous form, not the machine's locale (`11/29/2026`). */
export function dayLabel(iso: string | null | undefined): string {
  if (!iso) return 'unknown';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'unknown'
    : d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}
