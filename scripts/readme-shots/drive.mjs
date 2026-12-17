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
//   {"eval": js} | {"sleep": ms} | {"text": true}
//   {"redact": true}  replace the joined Wi-Fi network's name, this computer's
//                     name and the user's name with [redacted], wherever shown
//   {"find": true}    count how many of those are still on the page; must be 0
//                     before a shot
//   {"shot": path, "settle": ms}                 write a PNG of the window
import { writeFileSync } from 'node:fs';

const { waitForDebugger, connect, Session } = await import('../cdp.mjs');

const PORT = 9224;
const W = Number(process.env.W || 1600);
const H = Number(process.env.H || 1000);
const steps = JSON.parse(process.argv[2] || '[]');
const sleep = ms => new Promise(r => setTimeout(r, ms));

const page = await waitForDebugger(PORT, 30000);
const s = await connect(page, Session);
await s.send('Runtime.enable');
await s.send('Page.enable');
await s.send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: 1, mobile: false });
await sleep(800);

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
    await sleep(step.settle ?? 1200);
    const { data } = await s.send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(step.shot, Buffer.from(data, 'base64'));
    console.log('shot ->', step.shot, Math.round(Buffer.from(data, 'base64').length / 1024), 'KB');
  } else if (step.redact) {
    // The joined network's name, this computer's name and the user's name, wherever they show.
    const { execSync } = await import('node:child_process');
    const os = await import('node:os');
    const out = execSync('netsh wlan show interfaces', { encoding: 'utf8' });
    const secrets = [...out.matchAll(/^\s+SSID\s+:\s(.+)$/gm)].map(m => m[1].trim()).filter(Boolean);
    secrets.push(os.hostname(), os.userInfo().username);
    const n = await s.evaluate(`(() => {
      const secrets = ${JSON.stringify(secrets)}.filter(x => x && x.length > 2);
      let n = 0;
      const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let t = walk.nextNode(); t; t = walk.nextNode()) {
        for (const x of secrets) if (t.textContent.includes(x)) { t.textContent = t.textContent.split(x).join('[redacted]'); n++; }
      }
      for (const el of document.querySelectorAll('input,option,[title]')) {
        for (const x of secrets) {
          if (el.value && el.value.includes?.(x)) { el.value = el.value.split(x).join('[redacted]'); n++; }
          if (el.title && el.title.includes(x)) { el.title = el.title.split(x).join('[redacted]'); n++; }
        }
      }
      return n;
    })()`);
    console.log('redacted', n, 'place(s)');
  } else if (step.find) {
    // Does any secret still appear on the page? Prints only a count.
    const { execSync } = await import('node:child_process');
    const os = await import('node:os');
    const out = execSync('netsh wlan show interfaces', { encoding: 'utf8' });
    const secrets = [...out.matchAll(/^\s+SSID\s+:\s(.+)$/gm)].map(m => m[1].trim()).filter(Boolean);
    secrets.push(os.hostname(), os.userInfo().username);
    const n = await s.evaluate(`(() => { const t = document.body.innerText + ' ' + [...document.querySelectorAll('input,[title]')].map(e => (e.value||'') + ' ' + (e.title||'')).join(' '); return ${JSON.stringify(secrets)}.filter(x => x && x.length > 2 && t.includes(x)).length; })()`);
    console.log('secrets still on the page:', n);
  } else if (step.text) {
    console.log((await s.evaluate('document.body.innerText')).slice(0, step.max || 3000));
  }
}
s.ws.close();
process.exit(0);
