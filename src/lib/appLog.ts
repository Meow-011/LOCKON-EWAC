/**
 * The page's part of the app's own log (src-tauri/src/app_log.rs): an error
 * nothing caught, by name and message, through one command, `app_log`.
 *
 * The host writes `lockon-ewac.log` beside the engine's log, in
 * `%LOCALAPPDATA%\LOCKON-EWAC\logs`. Before it, an error that stopped the page
 * went to a console the built app does not have, and nothing was left to read.
 *
 * What is sent: the kind (`error`, thrown and not caught; `rejection`, a promise
 * nothing awaited; `boundary`, caught by an error boundary, which drew its fault
 * screen), the error's name and its message. Never its stack, a component's
 * props or state, or an argument. The message is masked here, before it leaves
 * the page, by the rules the host applies again to whatever the page sends
 * (`mask` in app_log.rs); one list of cases, tests/app-log-cases.json, tests
 * both. At most 10 a minute and 100 a page load are sent, and the host writes no
 * more than that either. The next one sent says how many were not, so the log
 * shows where a loop of errors was cut.
 */
import { invoke } from '@tauri-apps/api/core';

export type PageErrorKind = 'error' | 'rejection' | 'boundary';

/** A message, at most, once masked. */
export const MESSAGE_CHARS = 300;
/** How much of a message is read at all. */
const INPUT_CHARS = 2000;
/** A longer name, or one that is not a plain name, is sent as `Error`. */
const NAME_CHARS = 40;
export const PAGE_PER_MINUTE = 10;
export const PAGE_PER_LOAD = 100;
const MINUTE_MS = 60_000;

const SPACE_LIKE = /[\u0000-\u001f\u007f-\u009f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]/g;
/** The names a value is withheld after, in any case and inside a longer name, as `client_secret` or `apiKey`: `pass` after the two that start with it. */
const SECRET_WORDS = ['passphrase', 'password', 'pass', 'psk', 'pwd', 'secret', 'token', 'key', 'authorization'];
/** Values that can hold a space: a passphrase, or `Basic` and the credentials after it. */
const PHRASE_WORDS = ['passphrase', 'password', 'authorization'];
/** Withheld from even with no `:` or `=`: `wrong passphrase 'Kestrel2026'`. */
const BARE_WORDS = ['passphrase', 'password'];
/** A Wi-Fi profile's passphrase, as Windows writes the profile. */
const KEY_MATERIAL = '<keymaterial>';
const KEY_MATERIAL_END = '</keymaterial>';
const WITHHELD = '<withheld>';

const isAlnum = (c: string | undefined) => c !== undefined && /^[A-Za-z0-9]$/.test(c);
const isAlpha = (c: string | undefined) => c !== undefined && /^[A-Za-z]$/.test(c);
const isHex = (c: string | undefined) => c !== undefined && /^[0-9A-Fa-f]$/.test(c);
const isDigit = (c: string | undefined) => c !== undefined && /^[0-9]$/.test(c);
/** ASCII only, as the host compares. */
const lower = (c: string) => (c >= 'A' && c <= 'Z' ? String.fromCharCode(c.charCodeAt(0) + 32) : c);

function isIdentifier(s: string[]): boolean {
  return s.length > 0 && /^[A-Za-z_$]$/.test(s[0]) && s.every(c => /^[A-Za-z0-9_$]$/.test(c));
}

/**
 * What a message becomes before it is sent, character for character as the
 * host masks it:
 *
 * - every control character and every kind of space becomes a space, so a
 *   message is one line and cannot write a line of its own;
 * - only the first 2,000 characters are read, back to a space;
 * - the value after one of `SECRET_WORDS` and a `:` or `=` is `<withheld>`, as
 *   the engine withholds it from a line it could not read (engine/main.py).
 *   After `passphrase`, `password` or `authorization` a space does not end the
 *   value, and a value in single quotes goes on to the end of the message; after
 *   `passphrase` or `password` and a space, with no `:` or `=`, the rest of the
 *   message is withheld. So is what a Wi-Fi profile holds in `<keyMaterial>`;
 * - degrees with minutes, `19°50'31.6"N`, or with decimals become `<num>`;
 * - text in double quotes or backquotes becomes `…`, from the first quote to the
 *   last: where a JSON parse error quotes what it could not parse, that is a
 *   survey's data. Text in single quotes too, unless it is one character or a
 *   name, as the property in `reading 'map'` is;
 * - a URL becomes `<url>`; a Windows path `<path>`, with a name in it that has a
 *   space, `C:\Users\<first> <last>` or `OneDrive - <organisation>`; a MAC
 *   address `<mac>`, with separators, as twelve hex digits or in short form,
 *   `0:0:5e:0:53:1`; an IPv4 or IPv6 address `<ip>`, after a word and a colon
 *   too; a number with four or more decimals, as a coordinate has, `<num>`, and
 *   each of a pair joined by a comma, as `19.842, -141.237` is;
 * - then it is cut to 300 characters.
 *
 * Not recognised: an SSID or a host name written plainly, outside quotes and
 * URLs, or as one word in single quotes, and the other kinds SECURITY.md lists;
 * none of the errors the app throws itself writes one.
 */
export function maskMessage(message: string): string {
  let s = bounded(message);
  s = withholdSecrets(s);
  s = hideDegrees(s);
  s = hideSingleQuoted(hideBetween(hideBetween(s, '"'), '`'));
  s = hideUrls(s);
  s = hidePaths(s);
  s = hideMacs(s);
  s = hideIpv6(s);
  s = hideCoordinates(s);
  s = hideNumbers(s);
  return cut(s, MESSAGE_CHARS);
}

/** Characters, not UTF-16 units, as the host counts; a lone surrogate, which it could not read, is U+FFFD. */
function bounded(message: string): string[] {
  let s = Array.from(message.replace(SPACE_LIKE, ' '), c =>
    c.length === 1 && c >= '\ud800' && c <= '\udfff' ? '\ufffd' : c);
  if (s.length > INPUT_CHARS) {
    const nextIsSpace = s[INPUT_CHARS] === ' ';
    s = s.slice(0, INPUT_CHARS);
    if (!nextIsSpace) {
      const space = s.lastIndexOf(' ');
      if (space >= 0) s = s.slice(0, space);
    }
  }
  return s;
}

/** `word`, in lower case, at `i`, in any case. */
function wordAt(s: string[], i: number, word: string): boolean {
  return Array.from(word).every((wc, k) => s[i + k] !== undefined && lower(s[i + k]) === wc);
}

function withholdSecrets(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (wordAt(s, i, KEY_MATERIAL)) {
      const from = i + KEY_MATERIAL.length;
      let to = from;
      while (to < s.length && !wordAt(s, to, KEY_MATERIAL_END)) to++;
      out.push(...s.slice(i, from));
      if (to > from) out.push(...WITHHELD);
      i = to;
      continue;
    }
    const found = secretAt(s, i);
    if (!found) {
      out.push(s[i]);
      i++;
      continue;
    }
    const [start, end] = found;
    out.push(...s.slice(i, start));
    const quote = s[start];
    if (quote === '"' || quote === "'") out.push(quote, ...WITHHELD, quote);
    else out.push(...WITHHELD);
    i = end;
  }
  return out;
}

/**
 * At `i`, a secret's name, a quote or none, spaces, `:` or `=`, spaces and a value: where the value starts and ends.
 * After one of `BARE_WORDS` and a space, with no `:` or `=`, the value is all that follows.
 */
function secretAt(s: string[], i: number): [number, number] | null {
  const word = SECRET_WORDS.find(w => wordAt(s, i, w));
  if (!word) return null;
  const after = i + word.length;
  let j = after;
  if (s[j] === '"' || s[j] === "'") j++;
  while (s[j] === ' ') j++;
  if (s[j] === ':' || s[j] === '=') {
    j++;
    while (s[j] === ' ') j++;
  } else if (BARE_WORDS.includes(word) && s[after] === ' ') {
    return j < s.length ? [j, s.length] : null;
  } else {
    return null;
  }
  const phrase = PHRASE_WORDS.includes(word);
  const start = j;
  if (start >= s.length) return null;
  if (s[start] === '"') {
    let k = start + 1;
    while (k < s.length) {
      // An escape takes the character after it; a backslash with none after it
      // ends the value before it.
      if (s[k] === '\\') {
        if (k + 1 < s.length) { k += 2; continue; }
        return [start, k];
      }
      if (s[k] === '"') return [start, k + 1];
      k++;
    }
    return [start, s.length];
  }
  if (s[start] === "'") {
    // A passphrase in single quotes can hold one.
    if (phrase) return [start, s.length];
    const close = s.indexOf("'", start + 1);
    return [start, close < 0 ? s.length : close + 1];
  }
  const ends = phrase ? ',;&)]}"' : ' ,;&)]}"\'';
  let end = start;
  while (end < s.length && !ends.includes(s[end])) end++;
  return end > start ? [start, end] : null;
}

/**
 * Degrees with minutes, and seconds or not (`19°50'31.6"N`, `19° 50.527′`), or with decimals (`19.842°`), become
 * `<num>`; the hemisphere's letter after them stays. Whole degrees alone, as a temperature is written, stay too.
 * Before quotes are read: a minute's and a second's marks are quotes.
 */
function hideDegrees(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    const end = degreesAt(s, i);
    if (end !== null) {
      out.push(...'<num>');
      i = end;
    } else {
      out.push(s[i]);
      i++;
    }
  }
  return out;
}

/** Digits, then `.` and digits or not: where the number ends, and whether it has decimals. */
function numberAt(s: string[], i: number): [number, boolean] | null {
  let k = i;
  while (isDigit(s[k])) k++;
  if (k === i) return null;
  if (s[k] === '.' && isDigit(s[k + 1])) {
    k++;
    while (isDigit(s[k])) k++;
    return [k, true];
  }
  return [k, false];
}

function degreesAt(s: string[], i: number): number | null {
  if (isAlnum(s[i - 1]) || s[i - 1] === '.') return null;
  const degrees = numberAt(s, i);
  if (degrees === null || s[degrees[0]] !== '°') return null;
  let end = degrees[0] + 1;
  let minutes = false;
  let j = end;
  while (s[j] === ' ') j++;
  const m = numberAt(s, j);
  if (m !== null && (s[m[0]] === "'" || s[m[0]] === '′' || s[m[0]] === '’')) {
    minutes = true;
    end = m[0] + 1;
    j = end;
    while (s[j] === ' ') j++;
    const sec = numberAt(s, j);
    if (sec !== null) {
      if (s[sec[0]] === '"' || s[sec[0]] === '″' || s[sec[0]] === '”') end = sec[0] + 1;
      else if (s[sec[0]] === "'" && s[sec[0] + 1] === "'") end = sec[0] + 2;
    }
  }
  return minutes || degrees[1] ? end : null;
}

/** The text from the first `quote` to the last becomes `…`; after a lone one, the rest of the message. */
function hideBetween(s: string[], quote: string): string[] {
  const first = s.indexOf(quote);
  if (first < 0) return s;
  const last = s.lastIndexOf(quote);
  const innerEnd = last > first ? last : s.length;
  if (innerEnd === first + 1) return s;
  return [...s.slice(0, first + 1), '…', ...s.slice(innerEnd)];
}

/**
 * Text in single quotes becomes `…` unless it is one character or a name. A
 * quote with a letter or digit before it opens nothing, and one with a letter or
 * digit after it closes nothing: they are apostrophes.
 */
function hideSingleQuoted(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (s[i] === "'" && !isAlnum(s[i - 1])) {
      let k = i + 1;
      while (k < s.length && !(s[k] === "'" && !isAlnum(s[k + 1]))) k++;
      if (k < s.length) {
        const inner = s.slice(i + 1, k);
        const kept = inner.length <= 1 || (inner.length <= NAME_CHARS && isIdentifier(inner));
        out.push("'", ...(kept ? inner : ['…']), "'");
        i = k + 1;
        continue;
      }
    }
    out.push(s[i]);
    i++;
  }
  return out;
}

/** `scheme://` and everything up to the next space. */
function hideUrls(s: string[]): string[] {
  const schemeChar = (c: string) => isAlnum(c) || c === '+' || c === '.' || c === '-';
  const out: string[] = [];
  let copied = 0;
  let k = 0;
  while (k + 3 <= s.length) {
    if (s[k] === ':' && s[k + 1] === '/' && s[k + 2] === '/') {
      let start = k;
      while (start > copied && schemeChar(s[start - 1])) start--;
      // A scheme starts with a letter.
      while (start < k && !isAlpha(s[start])) start++;
      if (start < k) {
        let end = k + 3;
        while (end < s.length && s[end] !== ' ') end++;
        out.push(...s.slice(copied, start), ...'<url>');
        copied = end;
        k = end;
        continue;
      }
    }
    k++;
  }
  out.push(...s.slice(copied));
  return out;
}

/**
 * `C:\…`, `C:/…` or `\\server\…` up to a space, and the words after it that belong to it: each that holds a
 * separator, a folder name with a space in it; the words that can be part of a name before one of those, as in
 * `OneDrive - Kestrel Air Wing\Downloads`; and after a profile folder, `C:\Users\<first>`, or `OneDrive`, the words
 * that can be part of its name, where the path ends.
 */
function hidePaths(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (!pathStarts(s, i)) {
      out.push(s[i]);
      i++;
      continue;
    }
    let end = wordEnd(s, i);
    while (end < s.length) {
      // The words after `end` that can be part of a name, and the first after them that holds a separator, if one does.
      let k = end;
      let joined = -1;
      while (k < s.length) {
        const next = wordEnd(s, k + 1);
        const word = s.slice(k + 1, next);
        if (word.some(c => c === '\\' || c === '/')) {
          joined = next;
          break;
        }
        if (!nameLike(word)) break;
        k = next;
      }
      if (joined >= 0) {
        end = joined;
        continue;
      }
      if (k > end && namesFollow(s.slice(i, end))) end = k;
      break;
    }
    out.push(...'<path>');
    i = end;
  }
  return out;
}

/** Where the word at `from` ends: at the next space. */
function wordEnd(s: string[], from: number): number {
  let k = from;
  while (k < s.length && s[k] !== ' ') k++;
  return k;
}

const notAscii = (c: string) => c.codePointAt(0)! > 0x7f;

/** A word that can be part of a folder's or a person's name: one that starts with a capital or with a letter outside ASCII, or a dash. */
function nameLike(word: string[]): boolean {
  const c = word[0];
  if (c === undefined) return false;
  return /^[A-Z]$/.test(c) || notAscii(c) || (word.length === 1 && c === '-');
}

/** Whether a path ends at a profile folder, `…\Users\<name>`, or at `…\OneDrive`: a name that can go on after a space. */
function namesFollow(path: string[]): boolean {
  const parts: string[][] = [[]];
  for (const c of path) {
    if (c === '\\' || c === '/') parts.push([]);
    else parts[parts.length - 1].push(c);
  }
  const lowered = (part: string[]) => part.map(lower).join('');
  const last = parts[parts.length - 1];
  if (lowered(last) === 'onedrive') return true;
  const tail = last[last.length - 1];
  return parts.length >= 2 && lowered(parts[parts.length - 2]) === 'users' && tail !== undefined
    && (isAlnum(tail) || notAscii(tail));
}

function pathStarts(s: string[], i: number): boolean {
  const before = s[i - 1];
  const drive = isAlpha(s[i]) && s[i + 1] === ':' && (s[i + 2] === '\\' || s[i + 2] === '/') && !isAlnum(before);
  const unc = s[i] === '\\' && s[i + 1] === '\\' && s[i + 2] !== undefined && s[i + 2] !== ' '
    && s[i + 2] !== '\\' && before !== '\\';
  return drive || unc;
}

/**
 * Six pairs of hex digits joined by `:` or by `-`, or three fours joined by `.`, with no hex digit on either side;
 * twelve hex digits with no separator; or six groups of one or two joined by `:`, the short form.
 */
function hideMacs(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (!isHex(s[i - 1])) {
      const len = macAt(s, i);
      if (len > 0) {
        out.push(...'<mac>');
        i += len;
        continue;
      }
    }
    out.push(s[i]);
    i++;
  }
  return out;
}

function macAt(s: string[], i: number): number {
  for (const sep of [':', '-']) {
    let pairs = true;
    for (let g = 0; g < 6 && pairs; g++) {
      const at = i + g * 3;
      pairs = isHex(s[at]) && isHex(s[at + 1]) && (g === 5 || s[at + 2] === sep);
    }
    // Nor the separator and a hex digit after: in `MAC:00:00:5E:00:53:01` the address is the last six pairs, not
    // `AC` and five of them.
    const more = s[i + 17] === sep && isHex(s[i + 18]);
    if (pairs && !isHex(s[i + 17]) && !more) return 17;
  }
  let fours = true;
  for (let g = 0; g < 3 && fours; g++) {
    const at = i + g * 5;
    fours = [0, 1, 2, 3].every(d => isHex(s[at + d])) && (g === 2 || s[at + 4] === '.');
  }
  if (fours && s[i - 1] !== '.' && !isHex(s[i + 14])) return 14;
  // Twelve with no separator, a letter among them, and no letter or digit on either side: a number of twelve
  // digits, a size in bytes, is not one.
  const twelve = s.slice(i, i + 12);
  if (twelve.length === 12 && twelve.every(c => isHex(c)) && twelve.some(c => isAlpha(c))
    && !isAlnum(s[i - 1]) && !isAlnum(s[i + 12])) return 12;
  // The short form, `0:0:5e:0:53:1`, with no hex digit or `:` on either side: not part of an IPv6 address.
  if (s[i - 1] === ':') return 0;
  let k = i;
  for (let g = 0; g < 6; g++) {
    let n = 0;
    while (n < 3 && isHex(s[k + n])) n++;
    if (n === 0 || n > 2) return 0;
    k += n;
    if (g < 5) {
      if (s[k] !== ':') return 0;
      k++;
    }
  }
  return !isHex(s[k]) && s[k] !== ':' ? k - i : 0;
}

/**
 * A run of hex digits, colons and dots with `::` in it or seven colons, and no letter or `_` on either side: not
 * `std::io`, nor a time. A colon after a word joins the run and is not part of it: `host:2001:db8::1`.
 */
function hideIpv6(s: string[]): string[] {
  const inRun = (c: string | undefined) => isHex(c) || c === ':' || c === '.';
  const word = (c: string | undefined) => isAlnum(c) || c === '_';
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (!inRun(s[i])) {
      out.push(s[i]);
      i++;
      continue;
    }
    let end = i;
    while (end < s.length && inRun(s[end])) end++;
    const start = s[i] === ':' && word(s[i - 1]) ? i + 1 : i;
    const run = s.slice(start, end);
    const colons = run.filter(c => c === ':').length;
    const double = run.some((c, k) => c === ':' && run[k + 1] === ':');
    out.push(...s.slice(i, start));
    if (colons >= 2 && (double || colons >= 7) && !word(s[start - 1]) && !word(s[end])) out.push(...'<ip>');
    else out.push(...run);
    i = end;
  }
  return out;
}

/**
 * Two numbers joined by a comma, as a latitude and longitude are written, `19.842, -141.237`: each becomes `<num>`,
 * and their signs and the comma stay. Each has one to three digits before its point and two or more after it, three
 * in one of them at least: about 100 m, where two decimals are a kilometre, and `3.10, 3.11` are versions. The first
 * is a latitude or the second is, and neither is more than 180.
 */
function hideCoordinates(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    const pair = pairAt(s, i);
    if (pair !== null) {
      out.push(...'<num>', ...s.slice(pair[0], pair[1]), ...'<num>');
      i = pair[2];
    } else {
      out.push(s[i]);
      i++;
    }
  }
  return out;
}

function pairAt(s: string[], i: number): [number, number, number] | null {
  const a = coordinateAt(s, i);
  if (a === null) return null;
  let j = a[0];
  while (s[j] === ' ') j++;
  if (s[j] !== ',') return null;
  j++;
  while (s[j] === ' ') j++;
  if (s[j] === '-') j++;
  const b = coordinateAt(s, j);
  if (b === null) return null;
  const fits = a[2] <= 180 && b[2] <= 180 && (a[2] <= 90 || b[2] <= 90) && Math.max(a[1], b[1]) >= 3;
  return fits ? [a[0], j, b[0]] : null;
}

/** A number at `i` as a coordinate is written, with nothing joined to it but a sign: where it ends, how many decimals it has, and its whole part. */
function coordinateAt(s: string[], i: number): [number, number, number] | null {
  if (isAlnum(s[i - 1]) || s[i - 1] === '.') return null;
  let k = i;
  while (isDigit(s[k])) k++;
  if (k - i < 1 || k - i > 3 || s[k] !== '.') return null;
  let e = k + 1;
  while (isDigit(s[e])) e++;
  const decimals = e - k - 1;
  if (decimals < 2 || isAlpha(s[e]) || (s[e] === '.' && isDigit(s[e + 1]))) return null;
  return [e, decimals, Number(s.slice(i, k).join(''))];
}

/**
 * In each run of digits and dots, dots at either end aside: four or more groups
 * of one to three digits are an IPv4 address, `<ip>`; two groups, the second of
 * four digits or more, a coordinate or as precise, `<num>`.
 */
function hideNumbers(s: string[]): string[] {
  const inRun = (c: string | undefined) => isDigit(c) || c === '.';
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (!inRun(s[i])) {
      out.push(s[i]);
      i++;
      continue;
    }
    let end = i;
    while (end < s.length && inRun(s[end])) end++;
    let a = i;
    while (a < end && s[a] === '.') a++;
    let b = end;
    while (b > a && s[b - 1] === '.') b--;
    const groups = s.slice(a, b).join('').split('.');
    const ip = groups.length >= 4 && groups.every(g => g.length >= 1 && g.length <= 3);
    const decimal = groups.length === 2 && groups[0].length > 0 && groups[1].length >= 4;
    out.push(...s.slice(i, a));
    if (ip) out.push(...'<ip>');
    else if (decimal) out.push(...'<num>');
    else out.push(...s.slice(a, b));
    out.push(...s.slice(b, end));
    i = end;
  }
  return out;
}

function cut(s: string[], max: number): string {
  return s.length <= max ? s.join('') : s.slice(0, max - 1).join('') + '…';
}

/** The error's name if it is a plain name of up to 40 characters, as `TypeError` is; else `Error`. */
export function errorName(name: unknown): string {
  const chars = typeof name === 'string' ? Array.from(name) : [];
  return chars.length <= NAME_CHARS && isIdentifier(chars) ? (name as string) : 'Error';
}

/** The name and masked message of what was thrown or rejected; nothing else of it. */
export function describeError(value: unknown): { name: string; message: string } {
  if (value instanceof Error) return { name: errorName(value.name), message: maskMessage(String(value.message)) };
  if (typeof value === 'string') return { name: 'Error', message: maskMessage(value) };
  return { name: 'Error', message: `(not an Error: ${value === null ? 'null' : typeof value})` };
}

/** At most `perMinute` in any 60 seconds and `perLoad` in all. */
export function createLimit(perMinute = PAGE_PER_MINUTE, perLoad = PAGE_PER_LOAD, now: () => number = Date.now): () => boolean {
  const times: number[] = [];
  let sent = 0;
  return () => {
    if (sent >= perLoad) return false;
    const t = now();
    while (times.length > 0 && t - times[0] >= MINUTE_MS) times.shift();
    if (times.length >= perMinute) return false;
    times.push(t);
    sent++;
    return true;
  };
}

let admit = createLimit();
/** Errors not sent since the last one that was: the next one sent says how many. */
let dropped = 0;

/** For tests: count from nothing again, with this clock. */
export function resetAppLogLimit(now: () => number = Date.now): void {
  admit = createLimit(PAGE_PER_MINUTE, PAGE_PER_LOAD, now);
  dropped = 0;
}

/**
 * Send one error to the app's log, with how many were not sent before it, if any: the host writes that number
 * before the error, so the log shows where a loop of errors was cut. Never throws, and a host that does not answer
 * is let be: the log is for afterwards.
 */
export function recordPageError(kind: PageErrorKind, value: unknown): void {
  try {
    if (!admit()) {
      dropped++;
      return;
    }
    const { name, message } = describeError(value);
    const args = dropped > 0 ? { kind, name, message, dropped } : { kind, name, message };
    dropped = 0;
    invoke('app_log', args).catch(() => { /* nothing to do */ });
  } catch {
    /* an error handler must not throw */
  }
}

/**
 * Listen for what nothing caught: an error thrown in a script or a handler, and
 * a promise rejected that nothing awaited. Installed before React renders, so an
 * error while the first chunk loads is caught. Returns what removes them.
 */
export function installAppLog(target: Window = window): () => void {
  const onError = (event: ErrorEvent) => recordPageError('error', event.error ?? event.message);
  const onRejection = (event: PromiseRejectionEvent) => recordPageError('rejection', event.reason);
  target.addEventListener('error', onError);
  target.addEventListener('unhandledrejection', onRejection);
  return () => {
    target.removeEventListener('error', onError);
    target.removeEventListener('unhandledrejection', onRejection);
  };
}
