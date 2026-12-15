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
import { captionLines, pickVideoType } from '../../src/lib/report/replayVideo';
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
let recorded: { started: number; stopped: number; mimeType: string | null };
let downloads: string[];
const saved: Record<string, any> = {};

function installMedia() {
  recorded = { started: 0, stopped: 0, mimeType: null };
  downloads = [];
  class FakeRecorder {
    static isTypeSupported(t: string) { return t === 'video/webm;codecs=vp9'; }
    state = 'inactive';
    ondataavailable: ((e: any) => void) | null = null;
    onstop: (() => void) | null = null;
    constructor(_stream: any, opts: any) { recorded.mimeType = opts?.mimeType ?? null; }
    start() { this.state = 'recording'; recorded.started++; }
    stop() {
      this.state = 'inactive';
      recorded.stopped++;
      this.ondataavailable?.({ data: new Blob(['frames'], { type: 'video/webm' }) });
      this.onstop?.();
    }
  }
  const ctx = new Proxy({}, {
    get: (_t, prop) => prop === 'measureText' ? () => ({ width: 10 }) : () => {},
    set: () => true,
  });
  saved.MediaRecorder = (globalThis as any).MediaRecorder;
  saved.captureStream = (HTMLCanvasElement.prototype as any).captureStream;
  saved.getContext = HTMLCanvasElement.prototype.getContext;
  saved.createObjectURL = URL.createObjectURL;
  saved.click = HTMLAnchorElement.prototype.click;
  (globalThis as any).MediaRecorder = FakeRecorder;
  (HTMLCanvasElement.prototype as any).captureStream = () => ({ getTracks: () => [{ stop() {} }] });
  (HTMLCanvasElement.prototype as any).getContext = () => ctx;
  URL.createObjectURL = vi.fn(() => 'blob:video');
  HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) { downloads.push(this.download); };
}

beforeEach(() => {
  resetMapStub();
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
  installMedia();
});

afterEach(() => {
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
    expect(screen.getByTestId('replay-video-note').textContent).toMatch(/Saved Drive_12_10_WIFI-V_replay\.webm/);
    expect(screen.queryByTestId('replay-recording')).toBeNull();
  }, 10000);

  test('cancel stops the recording and saves nothing', async () => {
    await openReplay();
    fireEvent.click(screen.getByRole('button', { name: '1×' }));
    fireEvent.click(await screen.findByRole('button', { name: 'SAVE VIDEO' }));
    fireEvent.click(screen.getByTestId('replay-recording'));
    await waitFor(() => expect(screen.getByTestId('replay-video-note').textContent).toMatch(/cancelled; nothing was saved/));
    expect(downloads).toEqual([]);
    expect(recorded.stopped).toBe(1);
  });

  test('no button where this WebView cannot record', async () => {
    (globalThis as any).MediaRecorder = undefined;
    await openReplay();
    expect(screen.queryByRole('button', { name: 'SAVE VIDEO' })).toBeNull();
  });
});

describe('the video format and caption', () => {
  test('MP4 when it can be written, WebM otherwise, nothing when neither', () => {
    expect(pickVideoType(t => t.startsWith('video/mp4'))).toEqual({ mimeType: 'video/mp4;codecs=avc1.42E01F', ext: 'mp4' });
    expect(pickVideoType(t => t === 'video/webm')).toEqual({ mimeType: 'video/webm', ext: 'webm' });
    expect(pickVideoType(() => false)).toBeNull();
  });

  test('the caption names the survey, the moment and what had been heard', () => {
    expect(captionLines({ title: 'Drive', clock: '10:00:05', elapsed: '0:05 / 0:40', heard: '1 / 2', speed: 10 }))
      .toEqual(['Drive', '10:00:05  ·  0:05 / 0:40', '1 / 2 APs heard  ·  10×']);
    expect(captionLines({ title: 'Drive', clock: null, elapsed: '0:05 / 0:40', heard: '2 / 2', speed: 60 })[1]).toBe('0:05 / 0:40');
  });
});
