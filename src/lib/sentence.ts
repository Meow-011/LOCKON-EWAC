/** Text the app did not write, joined into a sentence of its own. */

/**
 * `reason` ending with exactly one full stop, for a message that goes on after
 * it: "Purge failed: <reason>. Nothing is guaranteed…".
 *
 * The reason is the engine's or the host's, and it, or the Windows or library
 * text inside it, can end with a full stop of its own. Settings added a second:
 * "…keeping the existing snapshot.. Still using data…" (review of v2.1.3, item
 * 13). Anything that is not a string reads as `String()` gives it, as in the
 * templates this replaced: `errText(undefined)` is `undefined`.
 */
export function withFullStop(reason: unknown): string {
  return `${String(reason).trim().replace(/\.+$/, '')}.`;
}
