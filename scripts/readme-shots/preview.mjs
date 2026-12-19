// What drive.mjs, serve-town-tiles.mjs and check-text.mjs share: the check that
// the app on the debugging port is the preview copy, what counts as private on
// this machine, and how it is kept out of an image.
import { execFileSync } from 'node:child_process';
import os from 'node:os';

export const PREVIEW_ID = 'com.lockon.ewac.previews';

// Both scripts drive whatever answers on port 9224. If the app was started
// without --config, it runs as com.lockon.ewac: a town survey would be saved
// into the real ewac.db, and the tile server would clear the real profile's
// HTTP cache. The basemap path is derived from the running app's own data
// folder, so it names the identifier the app actually runs under.
export async function assertPreviewApp(session) {
  let path = '';
  try {
    const status = await session.evaluate("window.__TAURI_INTERNALS__.invoke('basemap_status')");
    path = String(status?.path ?? '');
  } catch (e) {
    console.error(`Could not ask the app which data folder it uses: ${e.message}`);
    process.exit(3);
  }
  if (!path.toLowerCase().includes(`\\${PREVIEW_ID}\\`)) {
    console.error(`The app on this port is not the preview copy: its data folder is ${path.replace(/\\[^\\]*$/, '') || 'unknown'}.`
      + `\nStart it with --config '{"identifier":"${PREVIEW_ID}"}' (step 4 of scripts/readme-shots/README.md).`);
    process.exit(3);
  }
}

// netsh writes in the console's code page, which was 437 for a Node child on the
// machine the shots were taken on, so a Thai, accented or emoji network name came
// back as "?" and matched nothing on the page. PowerShell switches the console to
// UTF-8 for the one command, puts the code page back, and hands the text over as
// Base64, which no code page can change. If anything in that fails, it exits 1.
export const NETSH = '& "$env:SystemRoot\\System32\\netsh.exe" wlan show interfaces';

/** [file, args] that print the output of the PowerShell command `native` as Base64 of UTF-8. */
export function utf8Command(native = NETSH) {
  const script = [
    "$ProgressPreference = 'SilentlyContinue'",
    '$previous = [Console]::OutputEncoding',
    'try {',
    '  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false',
    '  $text = (' + native + ') -join "`n"',
    '} catch {',
    '  [Console]::Error.WriteLine($_.Exception.Message)',
    '  exit 1',
    '} finally {',
    '  try { [Console]::OutputEncoding = $previous } catch {}',
    '}',
    '[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$text))',
  ].join('\n');
  const root = process.env.SystemRoot || 'C:\\Windows';
  return [`${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')]];
}

/** What utf8Command printed, as text. */
export function fromBase64(printed) {
  return Buffer.from(String(printed ?? '').trim(), 'base64').toString('utf8');
}

/** The joined networks' names in `netsh wlan show interfaces` output: each interface's SSID and profile. */
export function joinedNetworks(netsh) {
  const names = new Set();
  for (const m of String(netsh).matchAll(/^\s+(?:SSID|Profile)\s+:\s(.+)$/gm)) names.add(m[1].trim());
  return [...names].filter(Boolean);
}

function readJoinedNetworks() {
  const [file, args] = utf8Command();
  let printed;
  try {
    printed = execFileSync(file, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    // Without the joined network's name the page cannot be checked for it.
    const why = `${e.stderr ?? ''}`.split(/\r?\n/).find(l => l.trim() && !/^(#< CLIXML|<Objs)/.test(l))
      || e.message.split('\n')[0];
    throw new Error(`Could not read the joined Wi-Fi network's name, so nothing was checked: ${why.trim()}`);
  }
  // No wireless adapter, or the WLAN service stopped: netsh says so, and nothing is joined.
  return joinedNetworks(fromBase64(printed));
}

// The joined Wi-Fi networks' names, this computer's name, the user's name, and
// this machine's own addresses and MACs (with colons, with hyphens as ipconfig
// prints them, and bare). scrubText matches them in any case. The tests pass
// their own sources; left out, each is read from this machine.
export function privateStrings({
  hostname = os.hostname(),
  username = os.userInfo().username,
  networks = readJoinedNetworks(),
  interfaces = os.networkInterfaces(),
} = {}) {
  const out = new Set([hostname, username, ...networks]);
  for (const addrs of Object.values(interfaces)) {
    for (const a of addrs ?? []) {
      if (a.internal) continue;
      out.add(a.address.replace(/%.*$/, ''));
      if (a.mac && a.mac !== '00:00:00:00:00:00') {
        out.add(a.mac);
        out.add(a.mac.replace(/:/g, '-'));
        out.add(a.mac.replace(/:/g, ''));
      }
    }
  }
  // Two characters or fewer would be found all over the page.
  return [...out].filter(x => x && x.length > 2);
}

// Replace with [redacted], and count, what must not reach an image: each private
// string in any case, unless it is part of a longer English word or number (a
// computer called RIG is found in "rig.lan" and "RIG", not in "right"; a Thai
// name is found inside Thai text, which has no spaces between words), and with
// `addresses`, every IPv4 and IPv6 address or range and every MAC address, with
// colons, hyphens, dots or none.
// Self-contained, because it runs in the page too: scrubScript sends its source.
export function scrubText(text, secrets, addresses) {
  let out = String(text);
  let names = 0;
  let found = 0;
  const word = /[A-Za-z0-9]/;
  const escape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Longest first, so a name inside a longer one does not split it.
  for (const s of [...secrets].sort((a, b) => b.length - a.length)) {
    const before = word.test(s[0]) ? '(?<![A-Za-z0-9])' : '';
    const after = word.test(s[s.length - 1]) ? '(?![A-Za-z0-9])' : '';
    const re = new RegExp(`${before}${escape(s)}${after}`, 'giu');
    out = out.replace(re, () => { names++; return '[redacted]'; });
  }
  if (!addresses) return { text: out, names, addresses: found };

  const octet = '(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)';
  const ipv4 = new RegExp(`^${octet}(?:\\.${octet}){3}$`);
  const isIpv6 = s => {
    let head = s;
    const tail = s.match(/:([\d.]+)$/);
    if (tail && tail[1].includes('.')) {
      if (!ipv4.test(tail[1])) return false;
      head = `${s.slice(0, -tail[1].length)}0:0`;
    }
    const halves = head.split('::');
    if (halves.length > 2) return false;
    const groups = halves.flatMap(h => (h ? h.split(':') : []));
    if (!groups.every(g => /^[0-9a-f]{1,4}$/i.test(g))) return false;
    return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
  };
  const hit = () => { found++; return '[redacted]'; };
  // IPv6 first: it can end in an IPv4 address, and its groups can look like a
  // MAC's. A time such as 00:07:58 has the shape of neither and is left alone.
  out = out.replace(
    /(?<![\w:.%])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:(?<=:)(?:\d{1,3}\.){3}\d{1,3})?(?:%[\w-]+)?(?:\/\d{1,3})?(?![\w:%/]|\.\w)/gi,
    m => (isIpv6(m.replace(/[%/].*$/, '')) ? hit() : m));
  for (const re of [
    /\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b/gi,   // MAC with colons or hyphens
    /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/gi, // MAC in dotted groups of four
    /\b[0-9a-f]{12}\b/gi,                          // MAC with no separator
    new RegExp(`\\b${octet}(?:\\.${octet}){3}(?:\\/\\d{1,2})?\\b`, 'g'), // IPv4 or a range
  ]) {
    out = out.replace(re, hit);
  }
  return { text: out, names, addresses: found };
}

// Page-side script: replace every private string, and with `addresses` every
// address, with [redacted] (mode 'redact'), or count what is still shown (mode
// 'find'). With `afterRender` it first lets the page render, so text a render
// puts back is counted. Placeholders are left alone: the range box's example is
// not an address of anything, and they are not part of any value the page shows.
export function scrubScript(secrets, mode, addresses = true, { afterRender = false } = {}) {
  return `(async () => {
    const scrubText = ${scrubText.toString()};
    const secrets = ${JSON.stringify(secrets)};
    const addresses = ${JSON.stringify(Boolean(addresses))};
    const write = ${JSON.stringify(mode === 'redact')};
    if (${JSON.stringify(Boolean(afterRender))}) {
      // Two frames, or a quarter of a second if the window is hidden and draws none.
      await new Promise(done => {
        requestAnimationFrame(() => requestAnimationFrame(done));
        setTimeout(done, 250);
      });
    }
    const counts = { names: 0, addresses: 0 };
    const scrub = (s, set) => {
      const r = scrubText(s, secrets, addresses);
      counts.names += r.names;
      counts.addresses += r.addresses;
      if (write && r.text !== s) set(r.text);
    };
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let t = walk.nextNode(); t; t = walk.nextNode()) {
      scrub(t.textContent, v => { t.textContent = v; });
    }
    for (const el of document.querySelectorAll('input,textarea,[title],[aria-label]')) {
      if (typeof el.value === 'string' && el.value) scrub(el.value, v => { el.value = v; });
      for (const a of ['title', 'aria-label']) {
        const cur = el.getAttribute(a);
        if (cur) scrub(cur, v => el.setAttribute(a, v));
      }
    }
    return counts;
  })()`;
}

const counted = n => `${n.names} name(s) and ${n.addresses} address(es)`;

// A PNG of the page with nothing private on it, or an Error. A page can render
// between a redact step and the capture and put the real text back, so this
// redacts just before the capture, lets the page render and looks again, and
// looks once more after the capture. `session` is a cdp.mjs Session.
export async function checkedCapture(session, secrets, addresses = true) {
  const redacted = await session.evaluate(scrubScript(secrets, 'redact', addresses));
  const before = await session.evaluate(scrubScript(secrets, 'find', addresses, { afterRender: true }));
  if (before.names || before.addresses) {
    throw new Error(`${counted(before)} came back after the redact, so nothing was captured.`);
  }
  const { data } = await session.send('Page.captureScreenshot', { format: 'png' });
  const after = await session.evaluate(scrubScript(secrets, 'find', addresses));
  if (after.names || after.addresses) {
    throw new Error(`${counted(after)} were on the page as it was captured.`);
  }
  return { data, redacted };
}
