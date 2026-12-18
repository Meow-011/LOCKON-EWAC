// What drive.mjs and serve-town-tiles.mjs share: the check that the app on the
// debugging port is the preview copy, and what counts as private on this machine.
import { execSync } from 'node:child_process';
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

// An IPv4 address or range, and a MAC address, anywhere in the page.
const IPV4 = String.raw`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:\/\d{1,2})?\b`;
const MAC = String.raw`\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b`;

// The joined Wi-Fi network's name, this computer's name, the user's name, and
// this machine's own addresses and MACs, in the forms Windows prints them.
export function privateStrings() {
  const out = new Set([os.hostname(), os.userInfo().username]);
  try {
    const netsh = execSync('netsh wlan show interfaces', { encoding: 'utf8' });
    for (const m of netsh.matchAll(/^\s+SSID\s+:\s(.+)$/gm)) out.add(m[1].trim());
  } catch { /* no Wi-Fi service: nothing joined to hide */ }
  for (const addrs of Object.values(os.networkInterfaces())) {
    for (const a of addrs ?? []) {
      if (a.internal) continue;
      out.add(a.address.replace(/%.*$/, ''));
      if (a.mac && a.mac !== '00:00:00:00:00:00') {
        for (const mac of [a.mac, a.mac.replace(/:/g, '-')]) {
          out.add(mac.toLowerCase());
          out.add(mac.toUpperCase());
        }
      }
    }
  }
  return [...out].filter(x => x && x.length > 2);
}

// Page-side script: replace every private string and every address with
// [redacted] (mode 'redact'), or count what is still shown (mode 'find').
// Placeholders are left alone: the range box's example is not an address of
// anything, and they are not part of any value the page shows.
export function scrubScript(secrets, mode) {
  return `(() => {
    const secrets = ${JSON.stringify(secrets)};
    const patterns = [${JSON.stringify(IPV4)}, ${JSON.stringify(MAC)}];
    const counts = { names: 0, addresses: 0 };
    const scrub = (s, write) => {
      let out = s;
      for (const x of secrets) if (out.includes(x)) { counts.names++; out = out.split(x).join('[redacted]'); }
      for (const p of patterns) {
        const re = new RegExp(p, 'g');
        const hits = out.match(re);
        if (hits) { counts.addresses += hits.length; out = out.replace(re, '[redacted]'); }
      }
      if (write && out !== s) write(out);
    };
    const redact = ${JSON.stringify(mode === 'redact')};
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let t = walk.nextNode(); t; t = walk.nextNode()) {
      scrub(t.textContent, redact && (v => { t.textContent = v; }));
    }
    for (const el of document.querySelectorAll('input,textarea,[title],[aria-label]')) {
      if (typeof el.value === 'string' && el.value) scrub(el.value, redact && (v => { el.value = v; }));
      for (const a of ['title', 'aria-label']) {
        const cur = el.getAttribute(a);
        if (cur) scrub(cur, redact && (v => el.setAttribute(a, v)));
      }
    }
    return counts;
  })()`;
}
