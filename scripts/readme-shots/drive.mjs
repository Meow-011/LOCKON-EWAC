// Drive the running preview copy of LOCKON over CDP, one batch of steps per run.
//
//     node scripts/readme-shots/drive.mjs '<json array of steps>'
//
// The window is emulated at 1600x1000 (W and H in the environment change it).
// Steps:
//   {"click": regex, "tag": "button", "nth": 0}  click the first element whose text,
//                                                aria-label or title matches
//   {"drag": [x1, y1, x2, y2]}                   drag the map with the mouse
//   {"wheel": [x, y, dy]}                        scroll; prefer the Zoom buttons,
//                                                -260 is about three zoom levels
//   {"eval": js} | {"sleep": ms}
//   {"text": true}    print the page's text, redacted as {"redact": true} would
//   {"redact": true}  replace with [redacted], wherever shown: the joined Wi-Fi
//                     networks' names, this computer's name, the user's name (in
//                     any case), this machine's own addresses and MACs, and every
//                     IPv4 and IPv6 address, range and MAC address on the page
//   {"find": true}    count how many of those are still on the page
//   {"shot": path, "settle": ms, "addresses": "keep"}
//                     write a PNG of the window. Just before the capture it
//                     redacts as {"redact": true} does, lets the page render and
//                     looks again, and it looks once more after the capture. If
//                     anything is found it writes no file and stops (exit 4).
//                     "addresses": "keep" leaves addresses that are not this
//                     machine's, for shots of Port Kestrel, whose made-up BSSIDs
//                     are part of the picture.
//
// It refuses to run unless the app on the port is the preview copy.
import { writeFileSync } from 'node:fs';
import { assertPreviewApp, checkedCapture, privateStrings, scrubScript, scrubText } from './preview.mjs';

const { waitForDebugger, connect, Session } = await import('../cdp.mjs');

const PORT = 9224;
const W = Number(process.env.W || 1600);
const H = Number(process.env.H || 1000);
const steps = JSON.parse(process.argv[2] || '[]');
const sleep = ms => new Promise(r => setTimeout(r, ms));

const page = await waitForDebugger(PORT, 30000);
const s = await connect(page, Session);
await assertPreviewApp(s);
await s.send('Runtime.enable');
await s.send('Page.enable');
await s.send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: 1, mobile: false });
await sleep(800);

const stop = message => {
  console.error(message);
  s.ws.close();
  process.exit(4);
};

// Read once per run: the PowerShell call that reads the joined network takes a moment.
let secrets;
const mine = () => {
  if (!secrets) {
    try {
      secrets = privateStrings();
    } catch (e) {
      stop(e.message);
    }
  }
  return secrets;
};

for (const step of steps) {
  if (step.eval) {
    console.log('eval ->', JSON.stringify(await s.evaluate(step.eval)));
  } else if (step.click) {
    const tag = step.tag || 'button,a,[role=button],label';
    const ok = await s.evaluate(`(() => {
      const re = new RegExp(${JSON.stringify(step.click)}, 'i');
      const els = [...document.querySelectorAll(${JSON.stringify(tag)})].filter(e => re.test((e.textContent || '').trim()) || re.test(e.getAttribute('aria-label') || '') || re.test(e.getAttribute('title') || ''));
      const el = els[${Number(step.nth || 0)}];
      if (!el) return 'not found (' + els.length + ')';
      el.click(); return 'clicked: ' + (el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 60);
    })()`);
    console.log('click', step.click, '->', ok);
    await sleep(step.wait ?? 700);
  } else if (step.drag) {
    const [x1, y1, x2, y2] = step.drag;
    await s.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: x1, y: y1 });
    await s.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: x1, y: y1, button: 'left', clickCount: 1 });
    for (let i = 1; i <= 12; i++) {
      await s.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: x1 + (x2 - x1) * i / 12, y: y1 + (y2 - y1) * i / 12, button: 'left', buttons: 1 });
      await sleep(25);
    }
    await s.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: x2, y: y2, button: 'left', clickCount: 1 });
    await sleep(step.wait ?? 1200);
    console.log('dragged', step.drag.join(','));
  } else if (step.wheel) {
    const [x, y, dy] = step.wheel;
    await s.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x, y, deltaX: 0, deltaY: dy });
    await sleep(step.wait ?? 1500);
    console.log('wheel', step.wheel.join(','));
  } else if (step.sleep) {
    await sleep(step.sleep);
  } else if (step.shot) {
    if (step.addresses !== undefined && step.addresses !== 'keep') {
      stop(`"addresses" can only be "keep", not ${JSON.stringify(step.addresses)}.`);
    }
    await sleep(step.settle ?? 1200);
    let shot;
    try {
      shot = await checkedCapture(s, mine(), step.addresses !== 'keep');
    } catch (e) {
      stop(`${step.shot} not written: ${e.message}`);
    }
    const png = Buffer.from(shot.data, 'base64');
    writeFileSync(step.shot, png);
    console.log('shot ->', step.shot, Math.round(png.length / 1024), 'KB,',
      `${shot.redacted.names} name(s) and ${shot.redacted.addresses} address(es) redacted first`);
  } else if (step.redact) {
    const n = await s.evaluate(scrubScript(mine(), 'redact'));
    console.log(`redacted ${n.names} name(s) and ${n.addresses} address(es)`);
  } else if (step.find) {
    // Is anything private still on the page? Prints only counts, never the values.
    const n = await s.evaluate(scrubScript(mine(), 'find'));
    console.log(`still on the page: ${n.names} name(s), ${n.addresses} address(es)`);
  } else if (step.text) {
    const text = await s.evaluate('document.body.innerText');
    console.log(scrubText(text, mine(), true).text.slice(0, step.max || 3000));
  }
}
s.ws.close();
process.exit(0);
