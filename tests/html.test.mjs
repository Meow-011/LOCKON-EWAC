/**
 * Tests for the escaping that stands between an SSID and a map popup.
 *
 *     npm run test:html
 *
 * Why this exists.
 *
 * MapLibre's `Popup.setHTML` assigns to `innerHTML`. Five popup builders -- three
 * on the report map, two on the live dashboard -- interpolated an access point's
 * SSID, BSSID, vendor and encryption straight into a template and handed the
 * result to it.
 *
 * An SSID is 32 bytes chosen by whoever owns the access point, which on a survey
 * includes the access point being investigated. Every other consumer in this
 * project already treats it as hostile and says why: KML through `xmlEscape`, CSV
 * through the formula neutralisation in `csv.ts`, the PDF through `ascii()`. The
 * popups were the exception, and the engineering log's claim that there was no
 * `innerHTML` anywhere in `src/` was no longer true because of them.
 *
 * The floor on the damage is not script execution -- the shipped CSP refuses that
 * -- it is a report-grade falsehood. An access point named `</div><div hidden>`
 * can suppress or rewrite the BSSID, encryption, severity and error-radius lines
 * of its own popup, and that popup is what gets screenshotted into a document.
 * A control that is only correct because a second control is working is the thing
 * this file is here to stop being true.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { escapeHtml, visibleText, HIDDEN_SSID_LABEL } from '../.test-build/html.mjs';

test('the five significant characters are all escaped', () => {
  assert.equal(escapeHtml('&<>"\''), '&amp;&lt;&gt;&quot;&#39;');
});

test('an ampersand is escaped once, not twice', () => {
  // `&` has to be replaced first. Done last, it would re-escape the ampersands
  // the other replacements introduce, and `a<b` would render as `a&lt;b`.
  assert.equal(escapeHtml('a<b'), 'a&lt;b');
  assert.equal(escapeHtml('Tom & Jerry'), 'Tom &amp; Jerry');
  assert.equal(escapeHtml('&amp;'), '&amp;amp;');
});

test('an SSID cannot close the element it is rendered in', () => {
  const ssid = '</div><div hidden>';
  const out = escapeHtml(ssid);
  assert.ok(!out.includes('<'), out);
  assert.ok(!out.includes('>'), out);
});

test('an SSID cannot introduce an event handler', () => {
  const out = escapeHtml('<img src=x onerror=alert(1)>');
  assert.ok(!out.includes('<img'), out);
  assert.equal(out, '&lt;img src=x onerror=alert(1)&gt;');
});

test('an SSID cannot break out of a quoted attribute', () => {
  // These strings are also interpolated into `class="..."` positions.
  assert.ok(!escapeHtml('" onload="alert(1)').includes('"'));
  assert.ok(!escapeHtml("' onload='alert(1)").includes("'"));
});

test('control characters are stripped rather than rendered', () => {
  assert.equal(escapeHtml('a\x00b\x07c'), 'abc');
});

test('a newline and a tab are kept', () => {
  // Stripping these would silently alter a legitimate value; they are harmless
  // in HTML text and the range in the regex deliberately excludes them.
  assert.equal(escapeHtml('a\nb\tc'), 'a\nb\tc');
});

test('null and undefined render as nothing, never as the word', () => {
  // A missing field printing "undefined" into a document is its own small lie.
  assert.equal(escapeHtml(null), '');
  assert.equal(escapeHtml(undefined), '');
});

test('a number survives unchanged', () => {
  // RSSI and channel go through the same path.
  assert.equal(escapeHtml(-72), '-72');
  assert.equal(escapeHtml(0), '0');
});

test('a plain SSID is returned unchanged', () => {
  // The common case must not be mangled: this is what the operator reads.
  assert.equal(escapeHtml('CAFE-GUEST-5G'), 'CAFE-GUEST-5G');
  assert.equal(escapeHtml('บ้านคุณสมชาย'), 'บ้านคุณสมชาย');
});

test('the hidden-SSID label is plain text, not markup', () => {
  /*
    It was written inline as `'<Hidden SSID>'`. With no space after the `<`, an
    HTML parser reads that as a tag named `hidden` with an attribute `ssid`, so it
    rendered as nothing at all: a hidden network's popup had a blank title where
    the fallback was meant to be. It is a constant now, and escaped like any other
    text, so it renders as the characters it is written with.
  */
  assert.equal(escapeHtml(HIDDEN_SSID_LABEL), '&lt;Hidden SSID&gt;');
  assert.ok(HIDDEN_SSID_LABEL.includes('<'), 'the label is meant to read as <...>');
});

test('escaping is idempotent in the sense that matters', () => {
  // Not literally idempotent -- `&` is re-escaped, which is correct -- but a
  // value that has already been escaped can never produce live markup.
  const once = escapeHtml('</div>');
  const twice = escapeHtml(once);
  assert.ok(!twice.includes('<') && !twice.includes('>'));
});

// ── Invisible format characters ─────────────────────────────────────────────

test('a bidi override is shown, not obeyed', () => {
  /*
    U+202E reverses what follows it, so `\u202ETSEUG-PROC` displayed as
    "CORP-GUEST": a rogue access point named to read as the client's guest
    network, in the table, the popup and every export.
  */
  assert.equal(visibleText('\u202ETSEUG-PROC'), '⟨U+202E⟩TSEUG-PROC');
  assert.equal(escapeHtml('\u202ETSEUG-PROC'), '⟨U+202E⟩TSEUG-PROC');
});

test('every invisible format character is marked, by code point', () => {
  // Isolates, marks, zero-width space and joiner, the BOM, the soft hyphen.
  for (const cp of [0x202A, 0x202B, 0x202C, 0x202D, 0x2066, 0x2067, 0x2068, 0x2069, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, 0x00AD]) {
    const hex = cp.toString(16).toUpperCase().padStart(4, '0');
    assert.equal(visibleText(`A${String.fromCodePoint(cp)}B`), `A⟨U+${hex}⟩B`, `U+${hex}`);
  }
});

test('an emoji built with a joiner is left whole', () => {
  // The joiner after an emoji is how the emoji is spelled, and it is visible.
  const family = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}';
  assert.equal(visibleText(`Home ${family}`), `Home ${family}`);
});

test('ordinary text, Thai included, is untouched', () => {
  // Thai uses no format characters; its combining marks are a different category.
  assert.equal(visibleText('บ้านคุณสมชาย CAFE-5G'), 'บ้านคุณสมชาย CAFE-5G');
  assert.equal(visibleText(null), '');
  assert.equal(visibleText(-72), '-72');
});

// ── Code points that are not characters ─────────────────────────────────────

test('a noncharacter or half a surrogate pair is marked, so two names stay two', () => {
  /*
    The octets EF BF BF are valid UTF-8 for U+FFFF, so a beacon named "Depot"
    plus those three octets reached every screen and export as a name that
    drew as "Depot". U+FFFF, U+FFFE and a lone surrogate are not XML 1.0
    characters either, and one of them made a survey's whole KML unreadable.
  */
  assert.equal(visibleText('Depot\uFFFF'), 'Depot⟨U+FFFF⟩');
  assert.equal(visibleText('Depot\uFFFE'), 'Depot⟨U+FFFE⟩');
  assert.equal(visibleText('Depot\uFDD0'), 'Depot⟨U+FDD0⟩');
  assert.equal(visibleText('Depot\u{10FFFF}'), 'Depot⟨U+10FFFF⟩');
  assert.equal(visibleText('Depot\uD83D'), 'Depot⟨U+D83D⟩', 'a high half with nothing after it');
  assert.equal(visibleText('\uDC80Depot'), '⟨U+DC80⟩Depot', 'a low half with nothing before it');
  assert.notEqual(visibleText('Depot\uFFFF'), visibleText('Depot\uFFFE'));
  assert.equal(escapeHtml('<Depot\uFFFF>'), '&lt;Depot⟨U+FFFF⟩&gt;');
  // A whole pair is one character, and an emoji is left alone.
  assert.equal(visibleText('Depot \u{1F69A}'), 'Depot \u{1F69A}');
});

test('nothing escapeHtml returns is a character XML refuses, whatever it is given', () => {
  // Every UTF-16 code unit, alone and between letters: the KML cards are this
  // markup inside CDATA, which a strict reader refuses whole over one.
  const illegal = /[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;
  for (let unit = 0; unit <= 0xFFFF; unit++) {
    const ch = String.fromCharCode(unit);
    for (const s of [ch, `a${ch}b`]) {
      assert.ok(!illegal.test(escapeHtml(s)), `U+${unit.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  }
});
