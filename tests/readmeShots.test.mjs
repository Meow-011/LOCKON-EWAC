/**
 * Tests for what keeps this machine out of the README screenshots.
 *
 *     npm run test:readmeshots
 *
 * Why this exists.
 *
 * `scripts/readme-shots/drive.mjs` takes the README's screenshots from a copy of
 * the app, and before each one it replaces with [redacted] the joined Wi-Fi
 * network's name, this computer's and the user's names, and this machine's
 * addresses (`preview.mjs`). A review found four ways that let something
 * through: netsh's code page turned a Thai or accented network name into "?",
 * so it matched nothing; names were matched in one case only; IPv6 addresses and
 * MACs without separators were not looked for; and a shot was taken whether or
 * not the last check found anything, so a render after the redact put the real
 * text back into the image. Each is held here.
 *
 * Everything here is made up: the names are Port Kestrel's, the addresses are
 * documentation ones (RFC 5737, RFC 3849, RFC 7042). Nothing reads this
 * machine's network; the two Windows tests run cmd's echo through the same
 * wrapper netsh runs in.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import jsdom from 'jsdom';

import {
  checkedCapture, fromBase64, joinedNetworks, privateStrings, scrubScript, scrubText, utf8Command,
} from '../scripts/readme-shots/preview.mjs';

const { JSDOM } = jsdom;
const NAMES = ['KESTREL-RIG', 'surveyor'];

test('a private name is found in any case, but not inside a longer English word', () => {
  const r = scrubText('Saved by SURVEYOR on kestrel-rig.lan; surveyors and kestrel-rigs stay', NAMES, false);
  assert.equal(r.text, 'Saved by [redacted] on [redacted].lan; surveyors and kestrel-rigs stay');
  assert.equal(r.names, 2);
});

test('a Thai or accented network name is found inside other text, in any case', () => {
  const r = scrubText('เชื่อมต่อกับบ้านท่าเรือแล้ว · CAFÉ KESTREL 5G', ['บ้านท่าเรือ', 'Café Kestrel'], false);
  assert.equal(r.text, 'เชื่อมต่อกับ[redacted]แล้ว · [redacted] 5G');
  assert.equal(r.names, 2);
});

test('a name is matched as written, not as a pattern, and the longest first', () => {
  const r = scrubText('Home (5G)+ and Home, axb, a.b', ['Home', 'Home (5G)+', 'a.b'], false);
  assert.equal(r.text, '[redacted] and [redacted], axb, [redacted]');
  assert.equal(r.names, 3);
});

test('every IPv4 address and range, and a MAC address in four spellings, is found', () => {
  const r = scrubText('192.0.2.10 198.51.100.0/24 00:00:5E:00:53:01 00-00-5e-00-53-02 0000.5e00.5303 00005E005304', [], true);
  assert.equal(r.text, Array(6).fill('[redacted]').join(' '));
  assert.equal(r.addresses, 6);
});

test('an IPv6 address is found whole, with a zone, a prefix or an IPv4 tail', () => {
  const r = scrubText('2001:db8::1, 2001:db8:0:0:0:0:0:1, fe80::a:b:c:d%12, 2001:db8::/32, ::ffff:192.0.2.1 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334.', [], true);
  assert.equal(r.text, '[redacted], [redacted], [redacted], [redacted], [redacted] and [redacted].');
  assert.equal(r.addresses, 6);
});

test('a time, a ratio or a version is not an address, and a MAC is counted once', () => {
  const plain = '00:07:58 · 12:30 · 16:9 · v2.0.17 · 3 of 5 · Port Kestrel';
  assert.deepEqual(scrubText(plain, [], true), { text: plain, names: 0, addresses: 0 });
  assert.equal(scrubText('gateway 00:00:5e:00:53:01', [], true).addresses, 1);
});

test('without addresses, only the private names are replaced', () => {
  const r = scrubText('KESTREL-RIG at 192.0.2.10, 2001:db8::1', NAMES, false);
  assert.deepEqual(r, { text: '[redacted] at 192.0.2.10, 2001:db8::1', names: 1, addresses: 0 });
});

test('the private strings are the names, the networks and each address as Windows shows it', () => {
  const found = privateStrings({
    hostname: 'KESTREL-RIG',
    username: 'surveyor',
    networks: ['บ้านท่าเรือ', 'KESTREL-STAFF', 'ab'],
    interfaces: {
      'Wi-Fi': [
        { address: '192.0.2.10', mac: '00:00:5e:00:53:01', internal: false },
        { address: 'fe80::a:b:c:d%12', mac: '00:00:5e:00:53:01', internal: false },
      ],
      Tunnel: [{ address: '198.51.100.7', mac: '00:00:00:00:00:00', internal: false }],
      Loopback: [{ address: '127.0.0.1', mac: '00:00:00:00:00:00', internal: true }],
    },
  });
  for (const s of ['KESTREL-RIG', 'surveyor', 'บ้านท่าเรือ', 'KESTREL-STAFF', '192.0.2.10', 'fe80::a:b:c:d',
    '198.51.100.7', '00:00:5e:00:53:01', '00-00-5e-00-53-01', '00005e005301']) {
    assert.ok(found.includes(s), s);
  }
  for (const s of ['ab', '127.0.0.1', '00:00:00:00:00:00', 'fe80::a:b:c:d%12']) assert.ok(!found.includes(s), s);
});

test('the joined network is read from the SSID and Profile lines, in any script', () => {
  const netsh = [
    '',
    'There is 1 interface on the system:',
    '',
    '    Name                   : Wi-Fi',
    '    Physical address       : 00:00:5e:00:53:01',
    '    State                  : connected',
    '    SSID                   : บ้านท่าเรือ',
    '    AP BSSID               : 00:00:5e:00:53:a4',
    '    Band                   : 5 GHz',
    '    Profile                : บ้านท่าเรือ 2',
    '',
  ].join('\r\n');
  assert.deepEqual(joinedNetworks(netsh), ['บ้านท่าเรือ', 'บ้านท่าเรือ 2']);
  assert.equal(fromBase64(Buffer.from(netsh, 'utf8').toString('base64')), netsh);
  assert.deepEqual(joinedNetworks('There is no wireless interface on the system.'), []);
});

test('the wrapper netsh runs in keeps a Thai name intact', { skip: process.platform !== 'win32' && 'needs Windows' }, () => {
  // cmd's echo, like netsh, writes in the console's code page.
  const name = 'บ้านท่าเรือ Café-5G';
  const [file, args] = utf8Command(`& "$env:SystemRoot\\System32\\cmd.exe" /d /c echo ${name}`);
  assert.equal(fromBase64(execFileSync(file, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })).trim(), name);
});

test('the wrapper fails, rather than answering nothing, when its command cannot run', { skip: process.platform !== 'win32' && 'needs Windows' }, () => {
  const [file, args] = utf8Command('& "C:\\no\\such\\program.exe"');
  assert.throws(() => execFileSync(file, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }), e => e.status === 1);
});

function page() {
  return new JSDOM(`<body>
    <p>Joined KESTREL-STAFF at 192.0.2.10</p>
    <input id="name" value="kestrel-staff">
    <span id="gw" title="Gateway 00:00:5e:00:53:01">gw</span>
    <button id="forget" aria-label="Forget KESTREL-STAFF">x</button>
    <input id="range" placeholder="192.0.2.0/24">
  </body>`, { runScripts: 'outside-only', pretendToBeVisual: true });
}

// The page's own objects belong to its window; a copy compares as a plain object.
const run = async (dom, script) => ({ ...(await dom.window.eval(script)) });

test('the page script replaces text, field values and labels, not placeholders', async () => {
  const dom = page();
  const doc = dom.window.document;
  assert.deepEqual(await run(dom, scrubScript(['KESTREL-STAFF'], 'find')), { names: 3, addresses: 2 });
  assert.equal(doc.querySelector('p').textContent, 'Joined KESTREL-STAFF at 192.0.2.10', 'find changed the page');
  assert.deepEqual(await run(dom, scrubScript(['KESTREL-STAFF'], 'redact')), { names: 3, addresses: 2 });
  assert.equal(doc.querySelector('p').textContent, 'Joined [redacted] at [redacted]');
  assert.equal(doc.querySelector('#name').value, '[redacted]');
  assert.equal(doc.querySelector('#gw').getAttribute('title'), 'Gateway [redacted]');
  assert.equal(doc.querySelector('#forget').getAttribute('aria-label'), 'Forget [redacted]');
  assert.equal(doc.querySelector('#range').getAttribute('placeholder'), '192.0.2.0/24');
  assert.deepEqual(await run(dom, scrubScript(['KESTREL-STAFF'], 'find', true, { afterRender: true })), { names: 0, addresses: 0 });
  assert.deepEqual(await run(page(), scrubScript(['KESTREL-STAFF'], 'find', false)), { names: 3, addresses: 0 });
});

// A stand-in for drive.mjs's CDP session on a jsdom page. `render` runs at a
// numbered step, as a re-render of the real app would: 1 after the redact, 2
// after the check that follows it, 3 after the capture.
function session(dom, render = {}) {
  let step = 0;
  const shots = [];
  return {
    shots,
    async evaluate(script) {
      const out = await run(dom, script);
      render[++step]?.(dom.window.document);
      return out;
    },
    async send(method) {
      shots.push(method);
      render[++step]?.(dom.window.document);
      return { data: 'UE5H' };
    },
  };
}
const putBack = doc => { doc.querySelector('p').textContent = 'Joined KESTREL-STAFF at 192.0.2.10'; };

test('a shot is captured only when nothing private is on the page', async () => {
  const s = session(page());
  const shot = await checkedCapture(s, ['KESTREL-STAFF'], true);
  assert.equal(shot.data, 'UE5H');
  assert.deepEqual(shot.redacted, { names: 3, addresses: 2 });
  assert.deepEqual(s.shots, ['Page.captureScreenshot']);
});

test('a shot is refused when a render puts a name back, before or during the capture', async () => {
  const before = session(page(), { 1: putBack });
  await assert.rejects(checkedCapture(before, ['KESTREL-STAFF'], true), /came back after the redact/);
  assert.deepEqual(before.shots, [], 'it captured anyway');
  const during = session(page(), { 3: putBack });
  await assert.rejects(checkedCapture(during, ['KESTREL-STAFF'], true), /on the page as it was captured/);
  const kept = session(page(), { 1: doc => { doc.querySelector('p').textContent = 'AP 00:00:5e:00:53:a4'; } });
  assert.equal((await checkedCapture(kept, ['KESTREL-STAFF'], false)).data, 'UE5H', '"keep" refused a made-up BSSID');
});
