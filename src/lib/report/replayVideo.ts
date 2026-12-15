/**
 * A survey replay saved as a video file.
 *
 * The replay is played once from start to end at the speed the operator chose
 * and recorded as it plays: the map's own canvas, with what MapLibre does not
 * draw into it painted on top -- the vehicle, the counted circles of unplaced
 * access points and the S/E dots are DOM markers floating over the canvas, and
 * a recording of the canvas alone would show none of them -- and a caption
 * saying what the video is, when, and how much had been heard.
 *
 * Recorded in real time with MediaRecorder rather than rendered frame by
 * frame. The replay does not move the camera, so the tiles are those already
 * on screen and nothing has to load mid-recording; real time keeps this free
 * of an encoder and a muxer to ship. It also means the window has to stay
 * open: a minimised window stops animation frames, and the recording with it.
 *
 * MP4 when this WebView can write it (H.264 plays everywhere a report goes),
 * WebM otherwise.
 */
import type { Map as MapLibreMap } from 'maplibre-gl';

export const VIDEO_FPS = 30;
/** Enough for satellite imagery at 1080p without visible blocking. */
const VIDEO_BITS_PER_SECOND = 8_000_000;
/** The last frame is held this long, so the video does not stop on a blink. */
const END_HOLD_MS = 1500;

export interface VideoType { mimeType: string; ext: 'mp4' | 'webm' }

const CANDIDATES: VideoType[] = [
  { mimeType: 'video/mp4;codecs=avc1.42E01F', ext: 'mp4' },
  { mimeType: 'video/mp4', ext: 'mp4' },
  { mimeType: 'video/webm;codecs=vp9', ext: 'webm' },
  { mimeType: 'video/webm;codecs=vp8', ext: 'webm' },
  { mimeType: 'video/webm', ext: 'webm' },
];

/** The first container this WebView can record, or null when it can record none. */
export function pickVideoType(
  isSupported: (type: string) => boolean = t => typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported(t),
): VideoType | null {
  return CANDIDATES.find(c => isSupported(c.mimeType)) ?? null;
}

/** Whether a replay can be saved as video here at all. */
export function canRecordVideo(): boolean {
  return typeof MediaRecorder !== 'undefined'
    && typeof HTMLCanvasElement !== 'undefined'
    && typeof HTMLCanvasElement.prototype.captureStream === 'function'
    && pickVideoType() !== null;
}

/** What the caption says at one moment. */
export interface Caption {
  title: string;
  /** Wall-clock time of the moment, when the archive has times. */
  clock: string | null;
  elapsed: string;
  heard: string;
  speed: number;
}

/** Where the vehicle is and which way it points, for the frame being recorded. */
export interface VideoFrame extends Caption {
  at: readonly [number, number] | null;
  bearing: number;
}

/** The caption's lines, top to bottom. */
export function captionLines(c: Caption): string[] {
  return [
    c.title,
    [c.clock, c.elapsed].filter(Boolean).join('  ·  '),
    `${c.heard} APs heard  ·  ${c.speed}×`,
  ];
}

const even = (n: number) => Math.max(2, Math.floor(n / 2) * 2);

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

/**
 * The round DOM markers over the map -- the counted circles and the S/E dots --
 * drawn as they look: their size, fill, border, dash, opacity and label, read
 * from the computed style so this cannot drift from the elements themselves.
 */
export function drawMarkerElements(
  ctx: CanvasRenderingContext2D,
  container: HTMLElement,
  origin: { left: number; top: number },
  skip: (el: HTMLElement) => boolean,
): void {
  for (const el of Array.from(container.querySelectorAll<HTMLElement>('.maplibregl-marker'))) {
    if (skip(el)) continue;
    const cs = getComputedStyle(el);
    const opacity = Number.parseFloat(cs.opacity || '1');
    if (!(opacity > 0) || cs.display === 'none' || cs.visibility === 'hidden') continue;
    const r = el.getBoundingClientRect();
    if (r.width <= 0) continue;
    const x = r.left - origin.left + r.width / 2;
    const y = r.top - origin.top + r.height / 2;
    const radius = r.width / 2;
    const border = Number.parseFloat(cs.borderTopWidth || '0') || 0;
    ctx.save();
    ctx.globalAlpha = opacity;
    ctx.beginPath();
    ctx.arc(x, y, Math.max(0, radius - border / 2), 0, Math.PI * 2);
    if (cs.backgroundColor && cs.backgroundColor !== 'transparent') {
      ctx.fillStyle = cs.backgroundColor;
      ctx.fill();
    }
    if (border > 0) {
      ctx.lineWidth = border;
      ctx.strokeStyle = cs.borderTopColor || '#94a3b8';
      ctx.setLineDash(cs.borderTopStyle === 'dashed' ? [border * 2, border * 1.5] : []);
      ctx.stroke();
    }
    const label = (el.textContent ?? '').trim();
    if (label) {
      ctx.setLineDash([]);
      ctx.fillStyle = cs.color || '#f8fafc';
      ctx.font = `${cs.fontWeight || 'bold'} ${cs.fontSize || '10px'} ${cs.fontFamily || 'sans-serif'}`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(label, x, y + 0.5);
    }
    ctx.restore();
  }
}

/** The replay's vehicle, as `vehicleElement` draws it: a ring and an arrow along `angle`. */
export function drawVehicle(ctx: CanvasRenderingContext2D, x: number, y: number, angle: number): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.shadowColor = 'rgba(0,0,0,0.7)';
  ctx.shadowBlur = 4;
  ctx.shadowOffsetY = 2;
  ctx.beginPath();
  ctx.arc(0, 0, 11, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(2,6,23,0.85)';
  ctx.fill();
  ctx.shadowColor = 'transparent';
  ctx.lineWidth = 2;
  ctx.strokeStyle = '#38bdf8';
  ctx.stroke();
  ctx.rotate((angle * Math.PI) / 180);
  ctx.beginPath();
  ctx.moveTo(0, -8);
  ctx.lineTo(5.5, 5);
  ctx.lineTo(0, 2);
  ctx.lineTo(-5.5, 5);
  ctx.closePath();
  ctx.fillStyle = '#7dd3fc';
  ctx.fill();
  ctx.restore();
}

/** The caption, bottom left, and a line saying what the marks are. */
export function drawCaption(ctx: CanvasRenderingContext2D, width: number, height: number, c: Caption): void {
  const lines = captionLines(c);
  const pad = 12;
  const lineH = [22, 18, 18];
  const fonts = ['600 17px Rajdhani, Inter, sans-serif', '14px "JetBrains Mono", monospace', '14px "JetBrains Mono", monospace'];
  ctx.save();
  let w = 0;
  lines.forEach((l, i) => { ctx.font = fonts[i]; w = Math.max(w, ctx.measureText(l).width); });
  const boxW = w + pad * 2;
  const boxH = lineH.reduce((a, b) => a + b, 0) + pad * 1.5;
  const x = 16;
  const y = height - boxH - 30;
  roundRect(ctx, x, y, boxW, boxH, 8);
  ctx.fillStyle = 'rgba(2,6,23,0.82)';
  ctx.fill();
  ctx.lineWidth = 1;
  ctx.strokeStyle = 'rgba(56,189,248,0.45)';
  ctx.stroke();
  ctx.textAlign = 'left';
  ctx.textBaseline = 'top';
  let ty = y + pad * 0.75;
  lines.forEach((l, i) => {
    ctx.font = fonts[i];
    ctx.fillStyle = i === 0 ? '#f8fafc' : '#cbd5e1';
    ctx.fillText(l, x + pad, ty);
    ty += lineH[i];
  });
  ctx.font = '12px Inter, sans-serif';
  ctx.fillStyle = 'rgba(203,213,225,0.85)';
  ctx.textBaseline = 'bottom';
  ctx.fillText('LOCKON EWAC replay · positions are the final estimates, not what was known at each moment', 16, height - 10);
  void width;
  ctx.restore();
}

export class RecordingCancelled extends Error {
  constructor() { super('Recording cancelled.'); this.name = 'RecordingCancelled'; }
}

/**
 * Play the replay once at `speed` and record it. `seek(t)` moves the replay to
 * `t` ms from its start (drawing it on the map) and says what to caption.
 */
export async function recordReplay(opts: {
  map: MapLibreMap;
  durationMs: number;
  speed: number;
  seek: (t: number) => VideoFrame;
  onProgress?: (fraction: number) => void;
  signal?: AbortSignal;
}): Promise<{ blob: Blob; type: VideoType }> {
  const { map, durationMs, speed, seek, onProgress, signal } = opts;
  const type = pickVideoType();
  if (!type) throw new Error('This computer cannot record video here (no MediaRecorder format available).');

  const source = map.getCanvas();
  const container = map.getContainer();
  const width = even(source.width);
  const height = even(source.height);
  const scale = source.clientWidth > 0 ? source.width / source.clientWidth : 1;

  const out = document.createElement('canvas');
  out.width = width;
  out.height = height;
  const ctx = out.getContext('2d');
  if (!ctx) throw new Error('Could not draw the video frames (no 2D canvas).');

  let current = seek(0);
  /*
    In MapLibre's `render` event, while the frame it just drew is still in the
    WebGL buffer: read any later and it may already have been cleared.
  */
  const compose = () => {
    ctx.clearRect(0, 0, width, height);
    ctx.drawImage(source, 0, 0, width, height);
    ctx.save();
    ctx.scale(width / (source.clientWidth || width), height / (source.clientHeight || height));
    const origin = source.getBoundingClientRect();
    drawMarkerElements(ctx, container, origin, el => el.dataset.testid === 'replay-vehicle'
      || !!el.querySelector('[data-testid="replay-vehicle"]'));
    if (current.at) {
      const p = map.project([current.at[0], current.at[1]]);
      drawVehicle(ctx, p.x, p.y, current.bearing - map.getBearing());
    }
    drawCaption(ctx, source.clientWidth || width / scale, source.clientHeight || height / scale, current);
    ctx.restore();
  };

  const stream = out.captureStream(VIDEO_FPS);
  const recorder = new MediaRecorder(stream, { mimeType: type.mimeType, videoBitsPerSecond: VIDEO_BITS_PER_SECOND });
  const chunks: Blob[] = [];
  recorder.ondataavailable = e => { if (e.data && e.data.size > 0) chunks.push(e.data); };
  const stopped = new Promise<void>(resolve => { recorder.onstop = () => resolve(); });

  map.on('render', compose);
  map.triggerRepaint();
  recorder.start(1000);
  try {
    await new Promise<void>((resolve, reject) => {
      const startedAt = performance.now();
      let endedAt: number | null = null;
      const tick = () => {
        if (signal?.aborted) { reject(new RecordingCancelled()); return; }
        const now = performance.now();
        const t = Math.min(durationMs, (now - startedAt) * speed);
        current = seek(t);
        map.triggerRepaint();
        onProgress?.(durationMs > 0 ? t / durationMs : 1);
        if (t >= durationMs) {
          endedAt ??= now;
          if (now - endedAt >= END_HOLD_MS) { resolve(); return; }
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  } finally {
    map.off('render', compose);
    if (recorder.state !== 'inactive') recorder.stop();
    await stopped;
    stream.getTracks().forEach(t => t.stop());
  }
  return { blob: new Blob(chunks, { type: type.mimeType.split(';')[0] }), type };
}
