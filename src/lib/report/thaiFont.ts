/**
 * LOCKON EWAC — Thai in the PDF report.
 *
 * jsPDF's built-in fonts are WinAnsi: they have no Thai glyphs, and one Thai
 * character in a string made jsPDF re-encode the whole line as UTF-16, so a
 * cover reading "TARGET: <Thai name>" printed as "\0T\0A\0R...". Since v2.0.1
 * `ascii()` turned every Thai character into "?" instead. A Thai target name
 * or SSID is ordinary input for this tool, so neither was acceptable.
 *
 * The fix is a second font, used only where it is needed. **Sarabun** (Cadson
 * Demak, SIL Open Font License 1.1) is bundled in Regular and Bold; it carries
 * Latin as well as Thai, so a string that contains Thai is drawn in it whole —
 * "TARGET: <Thai name>" is one run in one font, not a Latin run and a Thai run
 * stitched together.
 *
 * Where the switch happens: `installThaiText` wraps three methods on the one
 * jsPDF instance an export draws on, right where it is created.
 *
 *   - `text`              — draws a string (or each line of an array) that
 *                           contains Thai in Sarabun, at the same size, bold for
 *                           bold, and puts the previous font back afterwards.
 *   - `getStringUnitWidth`— measures a string that contains Thai in Sarabun.
 *                           `getTextWidth` goes through it, and so does every
 *                           width jspdf-autotable takes of a cell.
 *   - `splitTextToSize`   — wraps a paragraph that contains Thai line by line,
 *                           measuring each line in the font it will be drawn
 *                           in, and breaks Thai between words (`wrapThai`).
 *
 * The rule the three share is per line: a line that contains Thai is measured
 * and drawn in Sarabun, a line that does not is measured and drawn in whatever
 * the section set. That is what keeps wrapping, `truncateToWidth`, centring and
 * autotable's column widths honest — a width taken in one font and drawn in
 * another is how text ends up past the margin. Autotable needs no hook of its
 * own: it measures with `getTextWidth`/`splitTextToSize` and draws with `text`
 * on this same instance, so an SSID cell in Thai is handled like any other
 * line.
 *
 * Why wrap the instance rather than edit the sections: about seventy
 * `setFont` calls and every autotable in thirteen files would otherwise have
 * to learn which strings might be Thai, and the next section written would
 * forget. A string with no Thai never reaches the Sarabun branch, so a report
 * without Thai is drawn by exactly the calls it was drawn by before.
 *
 * The font is added to the document lazily, per style, the first time a Thai
 * string is measured or drawn in that style. jsPDF writes every font that was
 * *added* (`putOnlyUsedFonts` is off), so adding it up front would put a font
 * object into every report; added on demand, a report with no Thai does not
 * carry it at all. jsPDF subsets an embedded TrueType font to the glyphs used,
 * so one that does is larger by tens of kilobytes, not by the whole file.
 *
 * jsPDF does no OpenType shaping, and Thai needs some: without it a tone mark
 * over a vowel is drawn inside it. The few substitutions Thai cannot be read
 * without are made here, with the font's own alternate glyphs -- see "Mark
 * placement" below, and "Thai in the report" in docs/ENGINEERING_LOG.md for
 * what the rendered page looked like before and after. Accented Latin and
 * Vietnamese are drawn in Sarabun too (see `THAI` below); any other character
 * prints as its code point, `<U+1F337>` (`ascii()`).
 *
 * Font files: `src/assets/fonts/Sarabun-{Regular,Bold}.ttf`, from
 * https://github.com/google/fonts/tree/main/ofl/sarabun (upstream
 * https://github.com/cadsondemak/Sarabun), version 1.000. SHA-256:
 *   Sarabun-Regular.ttf 226d4f368fbc0457990ddef2692679badfd2c1a4e89e5ac4d43c10ba7743b2f1
 *   Sarabun-Bold.ttf    d38308ca27d067b9a1b79006337c1f9a66c29aa016d96a9d88d3801da7fa83b9
 * Licence text: THIRD-PARTY-NOTICES.md, "Bundled fonts".
 *
 * `?inline` makes Vite put the bytes in the bundle as a data URL (and esbuild,
 * for the tests, with `--loader:.ttf=dataurl`), so nothing is fetched when a
 * report is drawn — the CSP would refuse it, and the field has no network.
 */
import type jsPDF from 'jspdf';
import sarabunRegular from '../../assets/fonts/Sarabun-Regular.ttf?inline';
import sarabunBold from '../../assets/fonts/Sarabun-Bold.ttf?inline';
import { SARABUN_CHARS } from './archive';

/** The family name the Thai font is registered under in a document. */
export const THAI_FONT = 'Sarabun';

/**
 * Every character beyond ASCII that Sarabun draws, which is the set `ascii()`
 * keeps: Thai, and accented Latin and Vietnamese as well. The
 * built-in fonts could encode Latin-1 but not Latin Extended or Vietnamese,
 * and drawing a line in two fonts by character class would break the
 * one-font-per-line measuring rule below, so one rule covers all of it: a line
 * with any of these is a Sarabun line. The names here still say "Thai", which
 * is why the font was added.
 */
const THAI = new RegExp(`[${SARABUN_CHARS}]`);

/**
 * A character and the Thai marks stacked on it, which have no advance width
 * of their own and must never start a line.
 */
const CLUSTER = /[\s\S][\u0E31\u0E34-\u0E3A\u0E47-\u0E4E]*/g;

/**
 * Thai word boundaries. Thai is written without spaces between words, so a
 * line can only be broken well with a dictionary; Chromium (WebView2) and Node
 * carry ICU's. Without it, a run is broken between characters instead.
 */
const SEGMENTER = (Intl as any).Segmenter ? new (Intl as any).Segmenter('th', { granularity: 'word' }) : null;
const wordsOf = (s: string): string[] => SEGMENTER ? Array.from(SEGMENTER.segment(s), (x: any) => x.segment as string) : [s];
const clustersOf = (s: string): string[] => s.match(CLUSTER) ?? [];

/**
 * Wrap one paragraph containing Thai to `maxWidth`, measuring each candidate
 * line with `width` -- in the font that line will be drawn in.
 *
 * jsPDF's `splitTextToSize` breaks only at spaces and measures every line in
 * one font. Here a line that has picked up Thai is measured in Sarabun and one
 * that has not in the section's font, and a run of Thai that does not fit is
 * broken between words (between characters only when one word is wider than
 * the line), never between a character and its marks.
 */
export function wrapThai(text: string, maxWidth: number, width: (s: string) => number): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    const candidate = line ? `${line} ${word}` : word;
    if (width(candidate) <= maxWidth) { line = candidate; continue; }
    if (!THAI.test(word) && width(word) <= maxWidth) { lines.push(line); line = word; continue; }
    let sep = line ? ' ' : '';
    for (const part of wordsOf(word)) {
      for (const piece of width(part) <= maxWidth ? [part] : clustersOf(part)) {
        const joined = line ? line + sep + piece : piece;
        if (!line || width(joined) <= maxWidth) line = joined;
        else { lines.push(line); line = piece; }
        sep = '';
      }
    }
  }
  lines.push(line);
  return lines;
}

const FILES = {
  normal: { name: 'Sarabun-Regular.ttf', data: sarabunRegular },
  bold: { name: 'Sarabun-Bold.ttf', data: sarabunBold },
} as const;
type Style = keyof typeof FILES;

/** Whether a string, or any line of an array of them, contains Thai. */
export function hasThai(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(hasThai);
  return typeof value === 'string' && THAI.test(value);
}

/** The base64 body of a data URL; anything else is passed through. */
const base64Of = (dataUrl: string) => dataUrl.startsWith('data:') ? dataUrl.slice(dataUrl.indexOf(',') + 1) : dataUrl;

/*
  Mark placement: the part of shaping Thai cannot do without.

  Sarabun draws each above-base mark at the height it takes when it sits on a
  consonant alone. A shaping renderer then swaps in an alternate glyph where the
  context needs one -- the font carries them, they are simply not reachable by
  a character code. jsPDF does no shaping, and drawn without it the most common
  word in the language came out wrong: the tone mark of ที่ was drawn inside
  the vowel beneath it and vanished, so the page read ที; น้ำ put its tone mark
  on top of the circle of sara am; ปั๊ม crossed the tail of the ป.

  So the four substitutions a Thai shaper makes are made here, with the font's
  own alternates, which is what HarfBuzz picks for Sarabun (checked word by
  word against `hb-shape` on these files):

    - a tone mark after an upper vowel, or before sara am  -> `.small`, drawn high
    - an upper vowel or mark on ป ฝ ฟ                    -> `.narrow`, left of the tail
    - ุ ู ฺ under ฎ ฏ  -> `.small` below a `.short` consonant; under ญ ฐ the
      consonant's `.less` form, without the descender the vowel would cross
    - ฬ with an upper mark                                -> its `.short` form

  The alternates are given private-use code points in jsPDF's in-memory copy
  of the font's character map (the file is not modified), the string is
  rewritten to those code points just before it is drawn, and the PDF's
  ToUnicode map is pointed back at the real characters, so text copied out of
  the report is the text that went in. Every alternate has the advance width of
  the glyph it replaces -- zero for the marks -- so a line measured before the
  rewrite is the width of the line drawn after it.

  What is still not done is the horizontal nudge HarfBuzz adds on top: a tone
  mark stacked over an upper vowel on ป ฝ ฟ (ปี่, ปั๊ม) sits a little to the
  right of where a shaping renderer would put it, over the tail rather than
  beside it. It is legible.
*/
const TALL = new Set([0x0E1B, 0x0E1D, 0x0E1F]); // ป ฝ ฟ
const UPPER_VOWEL = new Set([0x0E31, 0x0E34, 0x0E35, 0x0E36, 0x0E37, 0x0E47]);
const TONE = new Set([0x0E48, 0x0E49, 0x0E4A, 0x0E4B, 0x0E4C]);
const BELOW = new Set([0x0E38, 0x0E39, 0x0E3A]);
const SARA_AM = 0x0E33;
const isMark = (c: number) => c === 0x0E31 || (c >= 0x0E34 && c <= 0x0E3A) || (c >= 0x0E47 && c <= 0x0E4E);
const uni = (c: number, suffix: string) => `uni${c.toString(16).toUpperCase().padStart(4, '0')}.${suffix}`;

/** Every alternate the rules can pick: the character it stands for, and its glyph name in Sarabun. */
const ALTERNATES: [number, string][] = [
  ...[0x0E31, 0x0E34, 0x0E35, 0x0E36, 0x0E37, 0x0E47, 0x0E48, 0x0E49, 0x0E4A, 0x0E4B, 0x0E4C, 0x0E4D]
    .map((c): [number, string] => [c, uni(c, 'narrow')]),
  ...[0x0E48, 0x0E49, 0x0E4A, 0x0E4B, 0x0E4C, 0x0E38, 0x0E39, 0x0E3A]
    .map((c): [number, string] => [c, uni(c, 'small')]),
  [0x0E0E, 'doChadathai.short'],
  [0x0E0F, 'toPatakthai.short'],
  [0x0E2C, 'loChulathai.short'],
  [0x0E0D, 'yoYingthai.less'],
  [0x0E10, 'thoThanthai.less'],
];
/** The private-use code point alternate `i` is reached by. Sarabun maps nothing here. */
const PUA_BASE = 0xF000;
const PUA_BY_NAME = new Map(ALTERNATES.map(([, name], i) => [name, PUA_BASE + i]));
const BASE_OF_PUA = new Map(ALTERNATES.map(([code], i) => [PUA_BASE + i, code]));
const CONSONANT_FORM: Record<number, string> = {
  0x0E0E: 'doChadathai.short', 0x0E0F: 'toPatakthai.short', 0x0E2C: 'loChulathai.short',
  0x0E0D: 'yoYingthai.less', 0x0E10: 'thoThanthai.less',
};

/**
 * Rewrite a Thai string to the alternates its context calls for, using only
 * those `reachable` in the font. Same length, same advance widths.
 */
export function placeThaiMarks(s: string, reachable: ReadonlySet<number>): string {
  const out = Array.from({ length: s.length }, (_, i) => s.charCodeAt(i));
  const swap = (i: number, name: string | undefined) => {
    const pua = name ? PUA_BY_NAME.get(name) : undefined;
    if (pua !== undefined && reachable.has(pua)) out[i] = pua;
  };
  let base = -1;
  let upper = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!isMark(c)) { base = i; upper = false; continue; }
    const b = base < 0 ? -1 : s.charCodeAt(base);
    if (BELOW.has(c)) {
      if (b === 0x0E0E || b === 0x0E0F) { swap(base, CONSONANT_FORM[b]); swap(i, uni(c, 'small')); }
      else if (b === 0x0E0D || b === 0x0E10) swap(base, CONSONANT_FORM[b]);
    } else if (TONE.has(c) && (upper || s.charCodeAt(i + 1) === SARA_AM)) {
      swap(i, uni(c, 'small'));
    } else {
      if (TALL.has(b)) swap(i, uni(c, 'narrow'));
      else if (b === 0x0E2C) swap(base, CONSONANT_FORM[b]);
      if (UPPER_VOWEL.has(c)) upper = true;
    }
  }
  return String.fromCharCode(...out);
}

/** The text a string drawn by `placeThaiMarks` stands for. */
export function plainThai(s: string): string {
  return s.replace(/[\uF000-\uF0FF]/g, ch => String.fromCharCode(BASE_OF_PUA.get(ch.charCodeAt(0)) ?? ch.charCodeAt(0)));
}

/**
 * Teach one document to draw Thai. Returns the same document.
 *
 * Call it once, where the document is created. Calling it twice is harmless.
 */
export function installThaiText<T extends jsPDF>(doc: T): T {
  const d = doc as any;
  if (d.__thaiText) return doc;
  d.__thaiText = true;

  /** Per style added: the alternates reachable in it, and the ToUnicode fixes they need. */
  const added = new Map<Style, { reachable: Set<number>; fix: () => void }>();
  const text = d.text;
  const getStringUnitWidth = d.getStringUnitWidth;
  const splitTextToSize = d.splitTextToSize;

  const addStyle = (style: Style) => {
    doc.addFileToVFS(FILES[style].name, base64Of(FILES[style].data));
    doc.addFont(FILES[style].name, THAI_FONT, style);
    // jsPDF's parsed copy of the font: its glyph names (`post`, format 2 in
    // these files), its character map, and the ToUnicode map it will write.
    const meta = d.internal.getFont(THAI_FONT, style)?.metadata;
    const post = meta?.post;
    const codeMap = meta?.cmap?.unicode?.codeMap;
    const reachable = new Set<number>();
    const restore: [number, number][] = [];
    if (post?.glyphNameIndex && post.names && codeMap) {
      const gidByName = new Map<string, number>();
      post.glyphNameIndex.forEach((index: number, gid: number) => {
        if (index >= 258) gidByName.set(post.names[index - 258], gid);
      });
      ALTERNATES.forEach(([code, name], i) => {
        const gid = gidByName.get(name);
        if (gid === undefined || codeMap[PUA_BASE + i] !== undefined) return;
        codeMap[PUA_BASE + i] = gid;
        reachable.add(PUA_BASE + i);
        restore.push([gid, code]);
      });
    }
    // jsPDF records the code point each glyph was drawn from and writes that
    // map out with the file; an alternate was drawn from a private-use code.
    const fix = () => {
      for (const [gid, code] of restore) if (meta.toUnicode?.[gid] !== undefined) meta.toUnicode[gid] = code;
    };
    added.set(style, { reachable, fix });
  };

  /** Run `fn` with Sarabun set in the current style, then put the font back. */
  const inThai = <R>(fn: (style: Style) => R): R => {
    const { fontName, fontStyle } = doc.getFont();
    // Sarabun is bundled in two styles; italic falls back to upright.
    const style: Style = /bold/i.test(fontStyle) ? 'bold' : 'normal';
    if (fontName === THAI_FONT) return fn(style);
    if (!added.has(style)) addStyle(style);
    doc.setFont(THAI_FONT, style);
    try {
      return fn(style);
    } finally {
      doc.setFont(fontName, fontStyle);
    }
  };

  /** Draw text that is all Thai-font, with its marks placed. */
  const drawThai = (value: string | string[], x: number, y: number, options: any, transform: any) => inThai(style => {
    const { reachable, fix } = added.get(style)!;
    const placed = Array.isArray(value) ? value.map(v => placeThaiMarks(String(v), reachable)) : placeThaiMarks(String(value), reachable);
    text.call(doc, placed, x, y, options, transform);
    fix();
  });

  d.text = function (this: unknown, value: any, x: number, y: number, options?: any, transform?: any) {
    if (!hasThai(value)) return text.call(doc, value, x, y, options, transform);
    const lines: string[] = (Array.isArray(value) ? value : [value])
      .flatMap((line: unknown) => String(line).split(/\r\n|\r|\n/));
    // Every line in Thai, or only one line: one call, so jsPDF lays it out.
    if (lines.length === 1 || lines.every(line => THAI.test(line))) {
      drawThai(value, x, y, options, transform);
      return doc;
    }
    // A mix: one call per line, each in its own font, at the baselines jsPDF
    // would have used for the block (font size x line-height factor).
    const leading = doc.getFontSize() * (options?.lineHeightFactor ?? doc.getLineHeightFactor()) / doc.internal.scaleFactor;
    lines.forEach((line, i) => {
      if (THAI.test(line)) drawThai(line, x, y + i * leading, options, transform);
      else text.call(doc, line, x, y + i * leading, options, transform);
    });
    return doc;
  };

  d.getStringUnitWidth = function (this: unknown, value: string, options?: any) {
    // jsPDF's own `text` passes the font it is drawing in; that answer stands.
    if (options?.font || !hasThai(value)) return getStringUnitWidth.call(doc, value, options);
    return inThai(() => getStringUnitWidth.call(doc, value, options));
  };

  d.splitTextToSize = function (this: unknown, value: any, maxWidth: number, options?: any) {
    if (!hasThai(value)) return splitTextToSize.call(doc, value, maxWidth, options);
    // Autotable passes the cell's font size rather than setting it.
    const size = options?.fontSize ?? doc.getFontSize();
    const width = (s: string) => d.getStringUnitWidth(s) * size / doc.internal.scaleFactor;
    // Paragraph by paragraph, as jsPDF does; one without Thai is left to jsPDF.
    return (Array.isArray(value) ? value : [value])
      .flatMap((v: unknown) => String(v).split(/\r\n|\r|\n/))
      .flatMap((p: string) => THAI.test(p) ? wrapThai(p, maxWidth, width) : splitTextToSize.call(doc, p, maxWidth, options));
  };

  return doc;
}
