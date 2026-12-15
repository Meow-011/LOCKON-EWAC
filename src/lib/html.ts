/**
 * Escaping for the one place this application builds HTML from strings.
 *
 * MapLibre popups take markup, not nodes: `Popup.setHTML(s)` assigns to
 * `innerHTML` internally. Five popup builders — three on the report map, two on
 * the live dashboard — interpolated an access point's SSID, BSSID, vendor and
 * encryption straight into a template and handed the result to it.
 *
 * An SSID is a string chosen by whoever owns the access point, which on a survey
 * includes the access point under investigation. Every other consumer in this
 * project already treats it that way and says why: KML goes through `xmlEscape`,
 * CSV through the formula neutralisation in `csv.ts`, the PDF through `ascii()`.
 * The popups were the exception.
 *
 * The floor on the damage is a report-grade falsehood rather than code
 * execution: an access point named `</div><div hidden>` can suppress or rewrite
 * the BSSID, encryption, severity and error-radius lines of its own popup, and
 * that popup is what gets screenshotted into a document. Script execution is a
 * separate question and is currently refused by the shipped CSP, but relying on
 * that is relying on one control to cover for a missing one.
 *
 * Kept in its own module rather than imported from `report/archive.ts`, which is
 * where `xmlEscape` lives: the dashboard map would then pull the whole archive
 * layer into its chunk for one function.
 */

/*
  Invisible format characters (Unicode category Cf): the bidi overrides and
  isolates (U+202A-202E, U+2066-2069), the marks (U+200E/F), zero-width spaces
  and joiners (U+200B-200D), the BOM (U+FEFF), the soft hyphen and the rest.

  A zero-width joiner directly after an emoji is left alone: it is how a family
  or a profession emoji is spelled, and it is visible as the emoji it builds.
*/
const FORMAT_CHARS = /(?<!\p{Extended_Pictographic}[\u{FE0F}\u{1F3FB}-\u{1F3FF}]?)‍|(?!‍)\p{Cf}/gu;

/**
 * `value` with every invisible format character shown as a marker: `⟨U+202E⟩`.
 *
 * An SSID is up to 32 bytes chosen by whoever owns the access point, and these
 * characters render as nothing or reorder what follows. `‮TSEUG-PROC`
 * displayed as "CORP-GUEST" -- a rogue access point named to read as the
 * client's guest network, in the table, on the map and in every export. A
 * zero-width space makes two different SSIDs look identical. The marker says
 * the character is there and which one it is.
 *
 * For display and export only. Stored values, matching and sorting keep the
 * original text: the marker is not the network's name.
 */
export function visibleText(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return s.replace(FORMAT_CHARS, ch =>
    `⟨U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟩`);
}

/**
 * `value` as HTML text, safe to interpolate into markup or a quoted attribute.
 *
 * Escapes the five significant characters. `&` first, or the ampersands
 * introduced by the later replacements would be escaped a second time and the
 * SSID `a<b` would render as `a&lt;b`.
 *
 * Control characters are stripped rather than escaped, matching `xmlEscape`: an
 * SSID is 32 arbitrary bytes and nothing is gained by rendering a C0 control.
 * Null and undefined become the empty string, so a missing field cannot print
 * the word "undefined" into a document.
 *
 * Invisible format characters are shown as markers (`visibleText`): a popup
 * is screenshotted into reports, and a bidi override in it rewrites the name.
 */
export function escapeHtml(value: unknown): string {
  const s = visibleText(value);
  return s
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    // `&#39;` rather than `&apos;`: both are valid HTML5, the numeric form is
    // also valid in the HTML4 and XML contexts this string may be pasted into.
    .replace(/'/g, '&#39;');
}

/**
 * The label for a network that broadcasts no SSID.
 *
 * A constant because the literal was written as `'<Hidden SSID>'` inside a
 * template. With no space after the `<`, an HTML parser reads that as a tag
 * named `hidden` carrying an attribute `ssid` — so it rendered as nothing at
 * all, and a hidden network's popup had a blank title where the fallback was
 * supposed to be. Escaped at the point of use like any other text.
 */
export const HIDDEN_SSID_LABEL = '<Hidden SSID>';
