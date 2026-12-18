/**
 * SAVE VIDEO on the replay bar: the replay played once at the chosen speed and
 * recorded, with the vehicle, the counted circles and a caption drawn over
 * the map's canvas.
 *
 *     npm run test:components
 *
 * jsdom has no MediaRecorder, no canvas drawing and no stream capture, so those
 * are stood in for here; what is checked is that the replay is run to its end,
 * recorded, and handed to the download handler under the archive's name.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { ReportMap } from '../../src/components/reports/ReportMap';
import {
  captionLines, drawMarkerElements, h264Codec, pickVideoType, recordingPixelRatio, resetVideoFailures, videoFrameSize,
} from '../../src/lib/report/replayVideo';
import { spreadGroupElement } from '../../src/lib/map/unresolvedGroups';
import { useUIStore } from '../../src/stores/uiStore';
import { instances, resetMapStub } from './stubs/maplibre-gl';
import { whenSql } from './stubs/plugin-sql';

const T0 = Date.parse('2026-12-10T10:00:00Z');
const at = (s: number) => new Date(T0 + s * 1000).toISOString().replace('T', ' ').slice(0, 19);
const AP1 = { bssid: 'aa:bb:cc:00:00:01', ssid: 'FIRST', encryption: 'WPA2', rssi: -60, latitude: 13.751, longitude: 100.5, location_resolved: true };
const AP2 = { bssid: 'AA:BB:CC:00:00:02', ssid: 'LATER', encryption: 'OPEN', rssi: -70, latitude: 13.759, longitude: 100.5, location_resolved: true };
const report = {
  id: 'WIFI-V', type: 'WIFI_WARDRIVE', targetName: 'Drive 12/10', timestamp: T0, simulated: false,
  rawData: { missionId: 'M-V', accessPoints: [AP1, AP2], pathCoords: [[100.5, 13.75], [100.5, 13.76]] },
} as any;

function scriptMission() {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'PRAGMA', rows: [] });
  whenSql({ match: 'FROM gps_logs', rows: [
    { latitude: 13.75, longitude: 100.5, timestamp: at(0) },
    { latitude: 13.755, longitude: 100.5, timestamp: at(20) },
    { latitude: 13.76, longitude: 100.5, timestamp: at(40) },
  ] });
  whenSql({ match: 'FROM scan_logs', rows: [{ bssid: 'AA:BB:CC:00:00:01', first: at(5) }, { bssid: 'AA:BB:CC:00:00:02', first: at(30) }] });
}

/** Stand-ins for what jsdom lacks, and what they were asked to do. */
let recorded: {
  started: number; stopped: number; mimeType: string | null;
  bitsPerSecond: number | null; frame: [number, number] | null;
};
/** What the stand-in recorder does: work, fail mid-way, hand back nothing, or refuse to start. */
let behaviour: 'ok' | 'error' | 'empty' | 'throw-on-start';
let supported: (t: string) => boolean;
let tracksStopped: number;
let downloads: string[];
/** What the bar told the operator, through the app's toast. */
let toasts: { message: string; type: string }[];
/** Every line of text drawn into the video's frames. */
let drawnText: string[];
const saved: Record<string, any> = {};

function installMedia() {
  recorded = { started: 0, stopped: 0, mimeType: null, bitsPerSecond: null, frame: null };
  downloads = [];
  drawnText = [];
  behaviour = 'ok';
  supported = t => t === 'video/webm;codecs=vp9';
  tracksStopped = 0;
  resetVideoFailures();
  class FakeRecorder {
    static isTypeSupported(t: string) { return supported(t); }
    state = 'inactive';
    ondataavailable: ((e: any) => void) | null = null;
    onstop: (() => void) | null = null;
    onerror: ((e: any) => void) | null = null;
    private mime: string | null;
    constructor(_stream: any, opts: any) {
      this.mime = opts?.mimeType ?? null;
      recorded.mimeType = this.mime;
      recorded.bitsPerSecond = opts?.videoBitsPerSecond ?? null;
    }
    start() {
      if (behaviour === 'throw-on-start') throw new Error('NotSupportedError');
      this.state = 'recording';
      recorded.started++;
      // Like Chromium's encoder refusing a frame: `error`, then the recorder stops.
      if (behaviour === 'error' && this.mime?.startsWith('video/mp4')) {
        setTimeout(() => { this.onerror?.({ error: new Error('EncodingError') }); this.halt(false); }, 50);
      }
    }
    stop() { recorded.stopped++; this.halt(behaviour !== 'empty'); }
    private halt(withData: boolean) {
      if (this.state === 'inactive') return;
      this.state = 'inactive';
      if (withData) this.ondataavailable?.({ data: new Blob(['frames'], { type: 'video/webm' }) });
      this.onstop?.();
    }
  }
  const ctx = new Proxy({}, {
    get: (_t, prop) => prop === 'measureText' ? () => ({ width: 10 })
      : prop === 'fillText' ? (text: string) => { drawnText.push(text); }
        : () => {},
    set: () => true,
  });
  saved.MediaRecorder = (globalThis as any).MediaRecorder;
  saved.captureStream = (HTMLCanvasElement.prototype as any).captureStream;
  saved.getContext = HTMLCanvasElement.prototype.getContext;
  saved.createObjectURL = URL.createObjectURL;
  saved.click = HTMLAnchorElement.prototype.click;
  (globalThis as any).MediaRecorder = FakeRecorder;
  // Called on the canvas the frames are drawn into, so its size is the video's.
  (HTMLCanvasElement.prototype as any).captureStream = function (this: HTMLCanvasElement) {
    recorded.frame = [this.width, this.height];
    return { getTracks: () => [{ stop() { tracksStopped++; } }] };
  };
  (HTMLCanvasElement.prototype as any).getContext = () => ctx;
  URL.createObjectURL = vi.fn(() => 'blob:video');
  HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) { downloads.push(this.download); };
}

const onToast = (e: Event) => { toasts.push((e as CustomEvent).detail); };
/** The last toast, which is what the operator is looking at. */
const lastToast = () => toasts.at(-1)?.message ?? '';

beforeEach(() => {
  resetMapStub();
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
  installMedia();
  useUIStore.setState({ videoQuality: 'high' });
  toasts = [];
  window.addEventListener('lockon:toast', onToast);
});

afterEach(() => {
  window.removeEventListener('lockon:toast', onToast);
  (globalThis as any).MediaRecorder = saved.MediaRecorder;
  (HTMLCanvasElement.prototype as any).captureStream = saved.captureStream;
  HTMLCanvasElement.prototype.getContext = saved.getContext;
  URL.createObjectURL = saved.createObjectURL;
  HTMLAnchorElement.prototype.click = saved.click;
});

async function openReplay() {
  scriptMission();
  render(<ReportMap report={report} focusBssid={null} />);
  act(() => { instances[0].emit('load'); });
  fireEvent.click(screen.getByRole('button', { name: 'REPLAY' }));
  await screen.findByRole('slider', { name: 'Replay position' });
}

describe('saving the replay as a video', () => {
  test('plays it to the end at the chosen speed and hands the file to the download handler', async () => {
    await openReplay();
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    // Recording: the controls that would fight it are off, and it can be cancelled.
    expect(screen.getByTestId('replay-recording').textContent).toMatch(/REC/);
    expect((screen.getByRole('slider', { name: 'Replay position' }) as HTMLInputElement).disabled).toBe(true);

    await waitFor(() => expect(downloads).toHaveLength(1), { timeout: 6000 });
    expect(downloads[0]).toBe('Drive_12_10_WIFI-V_replay.webm');
    expect(recorded).toMatchObject({ started: 1, stopped: 1, mimeType: 'video/webm;codecs=vp9' });
    // The whole route was played: both access points heard by the end.
    expect(screen.getByTestId('replay-heard').textContent).toMatch(/^2 \/ 2/);
    // Told once as it starts, and once with the file: toasts, not lines under the bar.
    expect(toasts[0]).toEqual({ type: 'info', message: 'Recording at 60×: keep this window open and in front until it finishes.' });
    expect(toasts.at(-1)?.type).toBe('success');
    expect(lastToast()).toMatch(/Saved Drive_12_10_WIFI-V_replay\.webm/);
    expect(screen.queryByTestId('replay-recording')).toBeNull();
    // Nothing of it is left as text in the bar.
    expect(screen.getByTestId('replay-panel').textContent).not.toMatch(/Saved|Recording at|Video:/);
    expect(drawnText).toContain('2 / 2 APs heard  ·  60×');
  }, 10000);

  test('under MAP FILTER the bar and the video count only what the map shows, and say which', async () => {
    await openReplay();
    // AP2 is the open one: OPEN keeps it alone.
    fireEvent.click(screen.getByRole('button', { name: 'OPEN' }));
    expect(screen.getByTestId('replay-heard').textContent).toBe('0 / 1OPEN APS HEARD');
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    fireEvent.click(screen.getByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(downloads).toHaveLength(1), { timeout: 6000 });
    expect(screen.getByTestId('replay-heard').textContent).toBe('1 / 1OPEN APS HEARD');
    expect(drawnText).toContain('1 / 1 OPEN APs heard  ·  60×');
    expect(drawnText.some(t => /\/ 2 /.test(t))).toBe(false);
    // Back to ALL: every access point again.
    // The rings have an ALL too; MAP FILTER's is the last one.
    fireEvent.click(screen.getAllByRole('button', { name: 'ALL' }).at(-1)!);
    expect(screen.getByTestId('replay-heard').textContent).toBe('2 / 2APS HEARD');
  }, 10000);

  test('a failed recording is an error toast', async () => {
    behaviour = 'throw-on-start';
    await openReplay();
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(toasts.at(-1)?.type).toBe('error'));
  });

  test('cancel stops the recording and saves nothing', async () => {
    await openReplay();
    fireEvent.click(screen.getByRole('button', { name: '1×' }));
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    fireEvent.click(screen.getByTestId('replay-recording'));
    await waitFor(() => expect(lastToast()).toMatch(/cancelled; nothing was saved/));
    expect(downloads).toEqual([]);
    expect(recorded.stopped).toBe(1);
  });

  test('no button where this WebView cannot record', async () => {
    (globalThis as any).MediaRecorder = undefined;
    await openReplay();
    expect(screen.queryByRole('button', { name: 'SAVE VIDEO' })).toBeNull();
  });
});

describe('the video quality', () => {
  /** The map as a 1080p screen at 100 % shows it fullscreen. */
  const fullHdMap = () => {
    Object.assign(instances[0].getCanvas(), { width: 1920, height: 1080, clientWidth: 1920, clientHeight: 1080 });
  };
  const chooseQuality = (label: string) => {
    const select = screen.getByRole('combobox', { name: 'Video quality' }) as HTMLSelectElement;
    const option = Array.from(select.options).find(o => o.text.startsWith(`${label} · `))!;
    fireEvent.change(select, { target: { value: option.value } });
  };

  test('High is the default and records the map as on screen, as SAVE VIDEO always did', async () => {
    await openReplay();
    fullHdMap();
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    expect((screen.getByRole('combobox', { name: 'Video quality' }) as HTMLSelectElement).value).toBe('high');
    // What each costs is in the choice itself, and what this window records in its tooltip.
    const select = screen.getByTestId('replay-video-quality') as HTMLSelectElement;
    expect(Array.from(select.options).map(o => o.text)).toEqual([
      'Standard · up to 720p · ~30 MB/min',
      'High · as on screen · ~60 MB/min',
      'Sharpest · up to 4K · ~150 MB/min',
    ]);
    expect(select.title).toMatch(/This window records 1920×1080\.$/);
    fireEvent.click(screen.getByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(downloads).toHaveLength(1), { timeout: 6000 });
    expect(recorded).toMatchObject({ frame: [1920, 1080], bitsPerSecond: 8_000_000 });
    expect((instances[0] as any).pixelRatios).toEqual([]);
    expect(lastToast()).toMatch(/\(1920×1080, /);
  }, 10000);

  test('Standard scales the frame down to 720p at half the bitrate', async () => {
    supported = t => t.startsWith('video/mp4') || t === 'video/webm;codecs=vp9';
    await openReplay();
    fullHdMap();
    chooseQuality('Standard');
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    expect(screen.getByTestId('replay-video-quality').title).toMatch(/This window records 1280×720\.$/);
    fireEvent.click(screen.getByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(downloads).toHaveLength(1), { timeout: 6000 });
    expect(recorded).toMatchObject({ frame: [1280, 720], bitsPerSecond: 4_000_000, mimeType: 'video/mp4;codecs=avc1.42E01F' });
    // The map itself is not touched: only the copy that is recorded is smaller.
    expect((instances[0] as any).pixelRatios).toEqual([]);
  }, 10000);

  test('Sharpest draws the map at twice the pixel ratio while it records, and puts it back', async () => {
    supported = t => t.startsWith('video/mp4') || t === 'video/webm;codecs=vp9';
    await openReplay();
    fullHdMap();
    chooseQuality('Sharpest');
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    expect(screen.getByTestId('replay-video-quality').title).toMatch(/This window records 3840×2160\.$/);
    fireEvent.click(screen.getByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(downloads).toHaveLength(1), { timeout: 6000 });
    // 3840x2160 is over level 5.0, so the codec names 5.1.
    expect(recorded).toMatchObject({ frame: [3840, 2160], bitsPerSecond: 20_000_000, mimeType: 'video/mp4;codecs=avc1.42E033' });
    const map = instances[0] as any;
    // Back to no override, so the map follows the screen again, not pinned at 1.
    expect(map.pixelRatios).toEqual([2, null]);
    expect(map.getCanvas().width).toBe(1920);
    expect(lastToast()).toMatch(/\(3840×2160, /);
  }, 10000);

  test('the pixel ratio is put back when the recording fails too', async () => {
    behaviour = 'throw-on-start';
    await openReplay();
    chooseQuality('Sharpest');
    fireEvent.click(screen.getByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(lastToast()).toMatch(/recording failed/));
    expect((instances[0] as any).pixelRatios).toEqual([2, null]);
    expect(downloads).toEqual([]);
  });

  test('the choice is kept for next time, and a stored value that is not a quality reads as High', async () => {
    await openReplay();
    chooseQuality('Sharpest');
    expect(useUIStore.getState().videoQuality).toBe('sharpest');
    act(() => { useUIStore.setState({ videoQuality: 'ultra' as any }); });
    expect((screen.getByRole('combobox', { name: 'Video quality' }) as HTMLSelectElement).value).toBe('high');
  });

  test('every frame stays within H.264 level 5.1 and MapLibre\'s canvas limit, and is never scaled up', () => {
    const blocks = (f: { width: number; height: number }) => Math.ceil(f.width / 16) * Math.ceil(f.height / 16);
    expect(videoFrameSize(800, 600, 1280 * 720)).toEqual({ width: 800, height: 600 });
    expect(videoFrameSize(1366, 768, 1280 * 720)).toEqual({ width: 1280, height: 720 });
    // A canvas over the level is scaled into it rather than refused mid-recording.
    const big = videoFrameSize(4096, 3072, 36_864 * 256);
    expect(blocks(big)).toBeLessThanOrEqual(36_864);
    // Never below the screen's ratio; up to twice it where it fits.
    expect(recordingPixelRatio('sharpest', 1280, 720, 1)).toBe(2);
    expect(recordingPixelRatio('high', 1280, 720, 1.25)).toBe(1.25);
    expect(recordingPixelRatio('sharpest', 3000, 1800, 2)).toBe(2);
    for (const [w, h, dpr] of [[2560, 1440, 1.5], [1536, 864, 1.25], [1000, 4000, 1], [1920, 1080, 1]] as const) {
      const r = recordingPixelRatio('sharpest', w, h, dpr);
      const canvas = { width: Math.round(w * r), height: Math.round(h * r) };
      expect(r).toBeGreaterThanOrEqual(dpr);
      expect(Math.max(canvas.width, canvas.height)).toBeLessThanOrEqual(4096);
      expect(blocks(canvas)).toBeLessThanOrEqual(36_864);
      // The canvas fits as drawn, so it is recorded without a rescale.
      expect(videoFrameSize(canvas.width, canvas.height, 36_864 * 256)).toEqual({
        width: Math.floor(canvas.width / 2) * 2, height: Math.floor(canvas.height / 2) * 2,
      });
    }
  });
});

describe('a recording that fails', () => {
  test('an encoder error mid-recording saves nothing, says so, and the next try records WebM', async () => {
    supported = t => t.startsWith('video/mp4') || t === 'video/webm;codecs=vp9';
    behaviour = 'error';
    await openReplay();
    fireEvent.click(screen.getByRole('button', { name: '1×' }));
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(lastToast())
      .toMatch(/The MP4 recording failed \(EncodingError\); nothing was saved\. Press SAVE VIDEO again to record it as WEBM\./));
    expect(downloads).toEqual([]);
    expect(recorded.mimeType).toMatch(/^video\/mp4;codecs=avc1\./);

    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    fireEvent.click(screen.getByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(downloads).toHaveLength(1), { timeout: 6000 });
    expect(downloads[0]).toMatch(/_replay\.webm$/);
    expect(recorded.mimeType).toBe('video/webm;codecs=vp9');
  }, 10000);

  test('a recording that comes out empty is not saved as though it worked', async () => {
    behaviour = 'empty';
    await openReplay();
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(lastToast())
      .toMatch(/recording failed \(the recording came out empty\); nothing was saved/), { timeout: 6000 });
    expect(downloads).toEqual([]);
  }, 10000);

  test('a recorder that will not start leaves nothing drawing on the map and no capture running', async () => {
    behaviour = 'throw-on-start';
    await openReplay();
    const renders = () => ((instances[0] as any).handlers.get('render') ?? []).length;
    const before = renders();
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    await waitFor(() => expect(lastToast()).toMatch(/recording failed \(NotSupportedError\)/));
    expect(renders()).toBe(before);
    expect(tracksStopped).toBe(1);
    expect(downloads).toEqual([]);
  });
});

describe('what is drawn over the map', () => {
  test('a SPREAD ring is drawn with its spokes, the dots heard so far and its count', () => {
    const group = {
      n: 3, worst: 'INFO',
      aps: [
        { bssid: 'AA:00:00:00:00:01', ssid: 'A', severity: 'HIGH' },
        { bssid: 'AA:00:00:00:00:02', ssid: 'B', severity: 'INFO' },
        { bssid: 'AA:00:00:00:00:03', ssid: 'C', severity: 'INFO' },
      ],
    } as any;
    const ring = spreadGroupElement(group, () => {});
    ring.classList.add('maplibregl-marker');
    // One not heard yet in the replay: hidden, as paintGroups leaves it.
    (ring.querySelectorAll<HTMLElement>('[data-bssid]')[2]).style.visibility = 'hidden';
    const container = document.createElement('div');
    container.appendChild(ring);
    document.body.appendChild(container);
    const rect = HTMLElement.prototype.getBoundingClientRect;
    const svgRect = SVGElement.prototype.getBoundingClientRect;
    const box = function (this: Element) {
      const w = Number.parseFloat((this as HTMLElement).style?.width || '') || Number(this.getAttribute('width')) || 0;
      return { left: 0, top: 0, width: w, height: w, right: w, bottom: w, x: 0, y: 0, toJSON() {} } as DOMRect;
    };
    HTMLElement.prototype.getBoundingClientRect = box;
    SVGElement.prototype.getBoundingClientRect = box;
    const calls: string[] = [];
    const ctx = new Proxy({} as any, {
      get: (_t, prop) => (...args: any[]) => { calls.push(String(prop)); if (prop === 'fillText') calls.push(`text:${args[0]}`); },
      set: () => true,
    });
    try {
      drawMarkerElements(ctx, container, { left: 0, top: 0 }, () => false);
    } finally {
      HTMLElement.prototype.getBoundingClientRect = rect;
      SVGElement.prototype.getBoundingClientRect = svgRect;
      container.remove();
    }
    expect(calls.filter(c => c === 'lineTo')).toHaveLength(3); // a spoke to every dot
    expect(calls.filter(c => c === 'arc')).toHaveLength(3); // two heard dots and the centre
    expect(calls).toContain('text:3');
  });
});

describe('the video format and caption', () => {
  test('MP4 when it can be written, WebM otherwise, nothing when neither', () => {
    expect(pickVideoType(t => t.startsWith('video/mp4'))).toEqual({ mimeType: 'video/mp4;codecs=avc1.42E01F', ext: 'mp4' });
    expect(pickVideoType(t => t === 'video/webm')).toEqual({ mimeType: 'video/webm', ext: 'webm' });
    expect(pickVideoType(() => false)).toBeNull();
  });

  test('the H.264 level is chosen for the frame, so a fullscreen 1080p map is not over its ceiling', () => {
    expect(h264Codec(1280, 720)).toBe('avc1.42E01F');
    expect(h264Codec(1366, 768)).toBe('avc1.42E020');
    expect(h264Codec(1920, 1080)).toBe('avc1.42E028');
    expect(h264Codec(2560, 1440)).toBe('avc1.42E032');
    expect(h264Codec(3840, 2160)).toBe('avc1.42E033');
    expect(pickVideoType(t => t.startsWith('video/mp4'), { width: 1920, height: 1080 }))
      .toEqual({ mimeType: 'video/mp4;codecs=avc1.42E028', ext: 'mp4' });
  });

  test('the level holds the frame rate and the bitrate too, not only the frame', () => {
    // Within 5.0's frame size, over its 589,824 macroblocks a second at 30 fps:
    // a 1200x700 report map at 250 % (Sharpest on a 125 % screen).
    expect(h264Codec(3000, 1750)).toBe('avc1.42E033');
    // Within 5.1's frame size, over its 983,040 a second: 5.2.
    expect(h264Codec(4034, 2269)).toBe('avc1.42E034');
    // 720p at Sharpest's 20 Mbps is over 3.1's 14 Mbps.
    expect(h264Codec(1280, 720, 20_000_000)).toBe('avc1.42E020');
    expect(h264Codec(1280, 720, 4_000_000)).toBe('avc1.42E01F');
    expect(pickVideoType(t => t.startsWith('video/mp4'), { width: 1280, height: 720 }, 20_000_000))
      .toEqual({ mimeType: 'video/mp4;codecs=avc1.42E020', ext: 'mp4' });
    // Every Sharpest frame the pixel ratio allows gets a level that holds it at 30 fps.
    const levels: Record<string, [frame: number, rate: number, kbps: number]> = {
      '1F': [3_600, 108_000, 14_000], '20': [5_120, 216_000, 20_000], '28': [8_192, 245_760, 20_000],
      '29': [8_192, 245_760, 50_000], '2A': [8_704, 522_240, 50_000], '32': [22_080, 589_824, 135_000],
      '33': [36_864, 983_040, 240_000], '34': [36_864, 2_073_600, 240_000],
    };
    for (const [w, h, dpr] of [[2560, 1440, 1.5], [1200, 700, 1.25], [1536, 864, 1.25], [1920, 1080, 1], [640, 360, 1]] as const) {
      const r = recordingPixelRatio('sharpest', w, h, dpr);
      const frame = videoFrameSize(Math.round(w * r), Math.round(h * r), 36_864 * 256);
      const blocks = Math.ceil(frame.width / 16) * Math.ceil(frame.height / 16);
      const [maxFrame, maxRate, maxKbps] = levels[h264Codec(frame.width, frame.height, 20_000_000).slice(-2)];
      expect(blocks).toBeLessThanOrEqual(maxFrame);
      expect(blocks * 30).toBeLessThanOrEqual(maxRate);
      expect(20_000).toBeLessThanOrEqual(maxKbps);
    }
  });

  test('the caption names the survey, the moment and what had been heard', () => {
    expect(captionLines({ title: 'Drive', clock: '10:00:05', elapsed: '0:05 / 0:40', heard: '1 / 2', speed: 10 }))
      .toEqual(['Drive', '10:00:05  ·  0:05 / 0:40', '1 / 2 APs heard  ·  10×']);
    expect(captionLines({ title: 'Drive', clock: null, elapsed: '0:05 / 0:40', heard: '2 / 2', speed: 60 })[1]).toBe('0:05 / 0:40');
    // Under a filter the count is of what the map shows, and the caption names the filter.
    expect(captionLines({ title: 'Drive', clock: null, elapsed: '0:05', heard: '3 / 12', speed: 60, filter: 'RISK' })[2])
      .toBe('3 / 12 RISK APs heard  ·  60×');
  });
});
