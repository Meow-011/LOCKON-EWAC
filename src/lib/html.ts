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
  Characters that show as nothing, or as an empty space nobody would take for a
  character. The same ones the rogue-AP scorer reads as invisible or blank
  (`_invisible` and `_BLANK` in engine/scanner/evil_twin.py), so a name it calls
  a look-alike shows why:

    - format characters (category Cf): the bidi overrides and isolates
      (U+202A-202E, U+2066-2069), the marks (U+200E/F), zero-width spaces and
      joiners (U+200B-200D), the BOM (U+FEFF), the soft hyphen and the rest;
    - control characters (category Cc), U+0001 and U+007F for two;
    - Unicode's other default-ignorable code points: the variation selectors,
      the combining grapheme joiner (U+034F) and the Hangul fillers (U+3164);
    - the Braille blank (U+2800).

  `KEPT` says where one of them is part of how a name is written.
*/
const HIDDEN_CHARS = /[\p{Cf}\p{Cc}\p{Default_Ignorable_Code_Point}\u2800]/gu;

/**
 * Scripts whose spelling uses the zero-width joiner and non-joiner: a Persian
 * plural, a Sinhala or Devanagari conjunct. By script extension, so a vowel mark
 * several of them share counts as theirs.
 */
const JOINING = '\\p{scx=Arab}\\p{scx=Syrc}\\p{scx=Nkoo}\\p{scx=Mong}\\p{scx=Deva}\\p{scx=Beng}\\p{scx=Guru}'
  + '\\p{scx=Gujr}\\p{scx=Orya}\\p{scx=Taml}\\p{scx=Telu}\\p{scx=Knda}\\p{scx=Mlym}\\p{scx=Sinh}\\p{scx=Khmr}';

/*
  Where such a character belongs to the name, by what stands before and after
  it. Anywhere else it is marked:

    - the variation selector that asks for an emoji's drawing, after the emoji,
      and in a keycap (a digit, U+FE0F, U+20E3);
    - a zero-width joiner between two emoji: how a family or a profession is
      spelled, and visible as the emoji it builds;
    - a joiner or non-joiner between two letters of a script in `JOINING`, or
      after the sign that takes a consonant's vowel away (the virama), where it
      can also end a word;
    - the zero-width space between two Khmer letters, which a Khmer keyboard's
      space bar types;
    - the Mongolian vowel separator and variation selectors after a Mongolian
      letter.
*/
const VIRAMA = '\u094D\u09CD\u0A4D\u0ACD\u0B4D\u0BCD\u0C4D\u0CCD\u0D4D\u0DCA\u17D2';
const KEPT: readonly { chars: string; before: RegExp; after: RegExp }[] = [
  { chars: '\uFE0E\uFE0F', before: /\p{Extended_Pictographic}$/u, after: /^/u },
  { chars: '\uFE0E\uFE0F', before: /[0-9#*]$/u, after: /^\u20E3/u },
  { chars: '\u200D', before: /\p{Extended_Pictographic}[\uFE0F\u{1F3FB}-\u{1F3FF}]?$/u, after: /^\p{Extended_Pictographic}/u },
  { chars: '\u200C\u200D', before: new RegExp(`[${JOINING}]$`, 'u'), after: new RegExp(`^[${JOINING}]`, 'u') },
  { chars: '\u200C\u200D', before: new RegExp(`[${VIRAMA}]$`, 'u'), after: /^/u },
  { chars: '\u200B', before: /\p{scx=Khmr}$/u, after: /^\p{scx=Khmr}/u },
  { chars: '\u180B\u180C\u180D\u180E\u180F', before: /\p{Script=Mongolian}$/u, after: /^/u },
];

function belongs(ch: string, at: number, whole: string): boolean {
  // Four code units back and two on: an emoji and its skin tone, and the next character.
  const before = whole.slice(Math.max(0, at - 4), at);
  const after = whole.slice(at + ch.length, at + ch.length + 2);
  return KEPT.some(k => k.chars.includes(ch) && k.before.test(before) && k.after.test(after));
}

/*
  Code points that are not characters at all: the 66 noncharacters (U+FFFE,
  U+FFFF, U+FDD0-FDEF and the last two of every plane) and half of a surrogate
  pair with no other half. Neither is drawn as anything, so "Depot" and "Depot"
  plus U+FFFF read alike. And U+FFFE, U+FFFF and a lone surrogate are not XML
  1.0 characters: one beacon named with one made every KML of its survey
  unreadable, refused whole by expat-based readers (libkml, GDAL and QGIS;
  Google Earth itself was not tried). `u`: a well-formed pair is one code
  point, so only a half standing alone is matched.
*/
const NOT_CHARACTERS = /[\p{Noncharacter_Code_Point}\p{Cs}]/gu;

/**
 * Everything XML 1.0 does not allow in a document (its `Char` production): the
 * C0 controls but tab, line feed and carriage return, U+FFFE, U+FFFF and a lone
 * surrogate. What `xmlEscape` and `escapeHtml` take out last, after
 * `visibleText` has marked the ones a reader should see, so whatever reaches a
 * KML is a well-formed document.
 */
export const NOT_XML_CHAR = /[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu;

/** `⟨U+202E⟩`: which code point is there. A lone surrogate is named by its own value. */
function marker(ch: string): string {
  return `⟨U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟩`;
}

/**
 * `value`, a name, with every character that shows as nothing given as a marker:
 * `⟨U+202E⟩`. So is every code point that is not a character (`NOT_CHARACTERS`).
 *
 * An SSID is up to 32 bytes chosen by whoever owns the access point, and these
 * characters render as nothing or reorder what follows. `\u202ETSEUG-PROC`
 * displayed as "CORP-GUEST" -- a rogue access point named to read as the
 * client's guest network, in the table, on the map and in every export. A
 * zero-width space, a Hangul filler or a control character makes two different
 * SSIDs look identical. The marker says the character is there and which one it
 * is. One a name needs is left alone (`KEPT`): an emoji's, a Persian word's.
 *
 * For display and export only. Stored values, matching and sorting keep the
 * original text: the marker is not the network's name.
 */
export function visibleText(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return s
    .replace(HIDDEN_CHARS, (ch, at: number, whole: string) => (belongs(ch, at, whole) ? ch : marker(ch)))
    .replace(NOT_CHARACTERS, marker);
}

/**
 * `visibleText` for text of any kind, such as a finding's reason: a tab, a line
 * feed and a carriage return lay it out, and stay as they are. In a name they
 * are as invisible as the rest, so a name goes through `visibleText` first; the
 * markers it leaves pass through here unchanged.
 */
export function visibleProse(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return s.split(/([\t\n\r])/).map((part, i) => (i % 2 ? part : visibleText(part))).join('');
}

/**
 * `value` as HTML text, safe to interpolate into markup or a quoted attribute.
 *
 * Escapes the five significant characters. `&` first, or the ampersands
 * introduced by the later replacements would be escaped a second time and the
 * SSID `a<b` would render as `a&lt;b`.
 *
 * Invisible characters are shown as markers (`visibleProse`): a popup is
 * screenshotted into reports, and a bidi override in it rewrites the name.
 * Control characters among them: they were stripped, and an SSID ending in one
 * read as the network it copies. Anything XML 1.0 refuses that is left
 * (`NOT_XML_CHAR`) is taken out, matching `xmlEscape`: the KML cards are this
 * markup inside CDATA, which is still XML. Null and undefined become the empty
 * string, so a missing field cannot print the word "undefined" into a document.
 */
export function escapeHtml(value: unknown): string {
  const s = visibleProse(value);
  return s
    .replace(NOT_XML_CHAR, '')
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
