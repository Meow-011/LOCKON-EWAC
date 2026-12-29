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
 * more than that either.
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
const SECRET_WORDS = ['passphrase', 'password', 'secret', 'key'];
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
 * - the value after `passphrase`, `password`, `secret` or `key` and a `:` or
 *   `=` is `<withheld>`, as the engine withholds it from a line it could not
 *   read (engine/main.py);
 * - text in double quotes or backquotes becomes `…`, from the first quote to the
 *   last: where a JSON parse error quotes what it could not parse, that is a
 *   survey's data. Text in single quotes too, unless it is one character or a
 *   name, as the property in `reading 'map'` is;
 * - a URL becomes `<url>`, a Windows path `<path>`, a MAC address `<mac>`, an
 *   IPv4 or IPv6 address `<ip>`, and a number with four or more decimals, as a
 *   coordinate has, `<num>`;
 * - then it is cut to 300 characters.
 *
 * An SSID or a host name written plainly, outside quotes and URLs, is not
 * recognised; none of the errors the app throws itself writes one.
 */
export function maskMessage(message: string): string {
  let s = bounded(message);
  s = withholdSecrets(s);
  s = hideSingleQuoted(hideBetween(hideBetween(s, '"'), '`'));
  s = hideUrls(s);
  s = hidePaths(s);
  s = hideMacs(s);
  s = hideIpv6(s);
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

function withholdSecrets(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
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

/** At `i`, a secret's name, a quote or none, spaces, `:` or `=`, spaces and a value: where the value starts and ends. */
function secretAt(s: string[], i: number): [number, number] | null {
  const word = SECRET_WORDS.find(w => Array.from(w).every((wc, k) => s[i + k] !== undefined && lower(s[i + k]) === wc));
  if (!word) return null;
  let j = i + word.length;
  if (s[j] === '"' || s[j] === "'") j++;
  while (s[j] === ' ') j++;
  if (s[j] !== ':' && s[j] !== '=') return null;
  j++;
  while (s[j] === ' ') j++;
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
    const close = s.indexOf("'", start + 1);
    return [start, close < 0 ? s.length : close + 1];
  }
  let end = start;
  while (end < s.length && !' ,;&)]}"\''.includes(s[end])) end++;
  return end > start ? [start, end] : null;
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

/** `C:\…`, `C:/…` or `\\server\…` up to a space, and each word after a space that holds a separator: a folder name with a space in it. */
function hidePaths(s: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (!pathStarts(s, i)) {
      out.push(s[i]);
      i++;
      continue;
    }
    let end = i;
    while (end < s.length && s[end] !== ' ') end++;
    while (end < s.length) {
      let next = end + 1;
      while (next < s.length && s[next] !== ' ') next++;
      if (!s.slice(end + 1, next).some(c => c === '\\' || c === '/')) break;
      end = next;
    }
    out.push(...'<path>');
    i = end;
  }
  return out;
}

function pathStarts(s: string[], i: number): boolean {
  const before = s[i - 1];
  const drive = isAlpha(s[i]) && s[i + 1] === ':' && (s[i + 2] === '\\' || s[i + 2] === '/') && !isAlnum(before);
  const unc = s[i] === '\\' && s[i + 1] === '\\' && s[i + 2] !== undefined && s[i + 2] !== ' '
    && s[i + 2] !== '\\' && before !== '\\';
  return drive || unc;
}

/** Six pairs of hex digits joined by `:` or by `-`, or three fours joined by `.`, with no hex digit on either side. */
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
    if (pairs && !isHex(s[i + 17])) return 17;
  }
  let fours = true;
  for (let g = 0; g < 3 && fours; g++) {
    const at = i + g * 5;
    fours = [0, 1, 2, 3].every(d => isHex(s[at + d])) && (g === 2 || s[at + 4] === '.');
  }
  return fours && s[i - 1] !== '.' && !isHex(s[i + 14]) ? 14 : 0;
}

/** A run of hex digits, colons and dots with `::` in it or seven colons, and no letter or `_` on either side: not `std::io`, nor a time. */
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
    const run = s.slice(i, end);
    const colons = run.filter(c => c === ':').length;
    const double = run.some((c, k) => c === ':' && run[k + 1] === ':');
    if (colons >= 2 && (double || colons >= 7) && !word(s[i - 1]) && !word(s[end])) out.push(...'<ip>');
    else out.push(...run);
    i = end;
  }
  return out;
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

/** For tests: count from nothing again, with this clock. */
export function resetAppLogLimit(now: () => number = Date.now): void {
  admit = createLimit(PAGE_PER_MINUTE, PAGE_PER_LOAD, now);
}

/** Send one error to the app's log. Never throws, and a host that does not answer is let be: the log is for afterwards. */
export function recordPageError(kind: PageErrorKind, value: unknown): void {
  try {
    if (!admit()) return;
    const { name, message } = describeError(value);
    invoke('app_log', { kind, name, message }).catch(() => { /* nothing to do */ });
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
