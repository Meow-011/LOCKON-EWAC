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
 * WebM otherwise. A container whose recording failed here is not tried first
 * again in this session: SAVE VIDEO pressed again records the next one.
 *
 * Three qualities, chosen beside the button (`VIDEO_QUALITIES`). The frame is
 * the map's canvas, so a sharper video cannot come from bitrate alone: the
 * sharpest draws the map at twice the screen's pixel ratio while it records,
 * and the smallest scales the frame down to 720p.
 */
import type { Map as MapLibreMap } from 'maplibre-gl';

export const VIDEO_FPS = 30;
/** The last frame is held this long, so the video does not stop on a blink. */
const END_HOLD_MS = 1500;
/** How long to wait for a recorder that was stopped to hand over its last data. */
const STOP_WAIT_MS = 3000;

export interface VideoType { mimeType: string; ext: 'mp4' | 'webm' }

/**
 * H.264 Baseline levels (H.264 Table A-1): the frame size each allows in 16x16
 * macroblocks, the macroblocks a second, and the bitrate in kbit/s. Baseline
 * 3.1, the usual `avc1.42E01F`, stops at 1280x720, and the map's canvas in
 * fullscreen on a 1080p screen, or at 125 % scaling, is larger. An encoder
 * given a stream over its level may refuse it mid-recording, so the level is
 * chosen for the stream. By the frame alone it was not enough: at 30 fps a
 * 3000x1750 frame is within 5.0's frame size and over its macroblock rate, and
 * Sharpest's 20 Mbps is over 3.1's bitrate.
 */
interface H264Level { hex: string; maxFrame: number; maxRate: number; maxKbps: number }
const H264_LEVELS: ReadonlyArray<H264Level> = [
  { hex: '1F', maxFrame: 3_600, maxRate: 108_000, maxKbps: 14_000 }, // 3.1
  { hex: '20', maxFrame: 5_120, maxRate: 216_000, maxKbps: 20_000 }, // 3.2
  { hex: '28', maxFrame: 8_192, maxRate: 245_760, maxKbps: 20_000 }, // 4.0
  { hex: '29', maxFrame: 8_192, maxRate: 245_760, maxKbps: 50_000 }, // 4.1
  { hex: '2A', maxFrame: 8_704, maxRate: 522_240, maxKbps: 50_000 }, // 4.2
  { hex: '32', maxFrame: 22_080, maxRate: 589_824, maxKbps: 135_000 }, // 5.0
  { hex: '33', maxFrame: 36_864, maxRate: 983_040, maxKbps: 240_000 }, // 5.1
  { hex: '34', maxFrame: 36_864, maxRate: 2_073_600, maxKbps: 240_000 }, // 5.2
];

/**
 * The H.264 codec string for a frame of this size recorded at `fps` and
 * `bitsPerSecond`: the lowest level that holds all three.
 */
export function h264Codec(width: number, height: number, bitsPerSecond = 0, fps = VIDEO_FPS): string {
  const blocks = Math.ceil(width / 16) * Math.ceil(height / 16);
  const level = H264_LEVELS.find(l => blocks <= l.maxFrame && blocks * fps <= l.maxRate
      && bitsPerSecond <= l.maxKbps * 1000)
    ?? H264_LEVELS[H264_LEVELS.length - 1];
  return `avc1.42E0${level.hex}`;
}

/** The largest frame any level above allows (5.1 and 5.2): 4096x2304 or its area in another shape. */
const MAX_MACROBLOCKS = Math.max(...H264_LEVELS.map(l => l.maxFrame));
const MAX_FRAME_PIXELS = MAX_MACROBLOCKS * 256;
/**
 * MapLibre's default `maxCanvasSize`, which the report's map keeps. Asked for
 * a larger canvas it lowers the pixel ratio itself, and warns.
 */
const MAX_CANVAS_SIDE = 4096;

export type VideoQuality = 'standard' | 'high' | 'sharpest';

export interface VideoPreset {
  label: string;
  /** A few words on the frame, shown in the choice itself beside the label and the size. */
  hint: string;
  bitsPerSecond: number;
  /** The frame's ceiling in pixels: a larger canvas is scaled down to it. */
  maxPixels: number;
  /** The map is drawn at up to this many times the screen's pixel ratio while recording. */
  renderScale: number;
}

/**
 * Bitrates for what each frame size needs to show satellite imagery without
 * visible blocking: 8 Mbps was found enough at 1080p, so half that at 720p,
 * and 20 for up to four times the pixels, where a still map compresses well.
 */
export const VIDEO_QUALITIES: Readonly<Record<VideoQuality, VideoPreset>> = {
  standard: { label: 'Standard', hint: 'up to 720p', bitsPerSecond: 4_000_000, maxPixels: 1280 * 720, renderScale: 1 },
  high: { label: 'High', hint: 'as on screen', bitsPerSecond: 8_000_000, maxPixels: MAX_FRAME_PIXELS, renderScale: 1 },
  sharpest: {
    label: 'Sharpest',
    // Twice the screen's pixel ratio, up to level 5.1's frame: about 4K on a 1080p map.
    hint: 'up to 4K',
    bitsPerSecond: 20_000_000,
    maxPixels: MAX_FRAME_PIXELS,
    renderScale: 2,
  },
};

/** What SAVE VIDEO recorded before there was a choice. */
export const DEFAULT_VIDEO_QUALITY: VideoQuality = 'high';

export function isVideoQuality(v: unknown): v is VideoQuality {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(VIDEO_QUALITIES, v);
}

/**
 * Megabytes a minute of video comes to at most: the bitrate is the encoder's
 * target, and a map that barely changes often comes in under it.
 */
export function megabytesPerMinute(q: VideoQuality): number {
  return Math.round((VIDEO_QUALITIES[q].bitsPerSecond * 60) / 8 / 1_000_000);
}

/**
 * The frame for a canvas of this size: scaled down, never up, to at most
 * `maxPixels`, with even sides, and within level 5.1's frame. A frame over the level
 * may be refused by the encoder mid-recording.
 */
export function videoFrameSize(width: number, height: number, maxPixels: number): { width: number; height: number } {
  let s = width > 0 && height > 0 ? Math.min(1, Math.sqrt(maxPixels / (width * height))) : 1;
  // Scaled sides are rounded to the nearer even number, so 1366x768 comes out 1280x720, not 1280x718.
  const side = (n: number) => (s < 1 ? Math.max(2, 2 * Math.round((n * s) / 2)) : even(n));
  for (;;) {
    const w = side(width);
    const h = side(height);
    if (Math.ceil(w / 16) * Math.ceil(h / 16) <= MAX_MACROBLOCKS || s < 0.05) return { width: w, height: h };
    s *= 0.99;
  }
}

/**
 * The pixel ratio to draw the map at while recording, for a map of this size
 * in CSS pixels on a screen of `screenRatio`. Never below the screen's, so a
 * recording cannot make the map blurrier than it is. The sharpest stops where
 * the canvas would be over MapLibre's limit or the frame over level 5.1's, with a
 * little room for the sides rounding up to whole macroblocks, so the frame is
 * the canvas as drawn and not a rescaled copy of it.
 */
export function recordingPixelRatio(q: VideoQuality, cssWidth: number, cssHeight: number, screenRatio: number): number {
  const preset = VIDEO_QUALITIES[q];
  if (preset.renderScale <= 1 || !(cssWidth > 0) || !(cssHeight > 0)) return screenRatio;
  const fits = Math.min(
    MAX_CANVAS_SIDE / cssWidth,
    MAX_CANVAS_SIDE / cssHeight,
    Math.sqrt((preset.maxPixels * 0.97) / (cssWidth * cssHeight)),
  );
  return Math.max(screenRatio, Math.min(screenRatio * preset.renderScale, fits));
}

/**
 * The frame a recording at `q` would make of this map as it is now, for
 * saying so before it starts; null while the map has no size.
 */
export function plannedVideoFrame(q: VideoQuality, map: MapLibreMap): { width: number; height: number } | null {
  const canvas = map.getCanvas();
  const cssW = canvas.clientWidth;
  const cssH = canvas.clientHeight;
  if (!(cssW > 0) || !(cssH > 0)) return null;
  const screen = map.getPixelRatio();
  const ratio = recordingPixelRatio(q, cssW, cssH, screen);
  // MapLibre's own rounding, when the ratio is changed for the recording.
  const w = ratio > screen ? Math.round(cssW * ratio) : canvas.width;
  const h = ratio > screen ? Math.round(cssH * ratio) : canvas.height;
  return videoFrameSize(w, h, VIDEO_QUALITIES[q].maxPixels);
}

/**
 * Draw the map at the pixel ratio `q` records at, and return what puts it
 * back. Put back to the override the map had, which on the report's map is
 * none: `null` lets it follow the screen again, as when the window moves to
 * another monitor; pinning today's ratio would stop that.
 */
function drawMapFor(q: VideoQuality, map: MapLibreMap): () => void {
  const canvas = map.getCanvas();
  const screen = map.getPixelRatio();
  const ratio = recordingPixelRatio(q, canvas.clientWidth, canvas.clientHeight, screen);
  if (!(ratio > screen)) return () => {};
  const override = map._overridePixelRatio ?? null;
  map.setPixelRatio(ratio);
  return () => {
    // `null` is what MapLibre documents for "no override"; its type leaves it out.
    try { map.setPixelRatio(override as number); } catch { /* the map was removed meanwhile */ }
  };
}

function candidates(size?: { width: number; height: number }, bitsPerSecond?: number): VideoType[] {
  return [
    { mimeType: `video/mp4;codecs=${size ? h264Codec(size.width, size.height, bitsPerSecond) : 'avc1.42E01F'}`, ext: 'mp4' },
    { mimeType: 'video/mp4', ext: 'mp4' },
    { mimeType: 'video/webm;codecs=vp9', ext: 'webm' },
    { mimeType: 'video/webm;codecs=vp8', ext: 'webm' },
    { mimeType: 'video/webm', ext: 'webm' },
  ];
}

/** Containers whose recording failed in this session, tried last from then on. */
const failedExts = new Set<VideoType['ext']>();

/** Forget the failures above; for tests. */
export function resetVideoFailures(): void { failedExts.clear(); }

/**
 * The first container this WebView can record, for a frame of `size` at
 * `bitsPerSecond` when given, or null when it can record none. One that
 * already failed here comes after every other that is supported.
 */
export function pickVideoType(
  isSupported: (type: string) => boolean = t => typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported(t),
  size?: { width: number; height: number },
  bitsPerSecond?: number,
): VideoType | null {
  const supported = candidates(size, bitsPerSecond).filter(c => isSupported(c.mimeType));
  return supported.find(c => !failedExts.has(c.ext)) ?? supported[0] ?? null;
}

/** Whether a replay can be saved as video here at all. */
export function canRecordVideo(): boolean {
  return typeof MediaRecorder !== 'undefined'
    && typeof HTMLCanvasElement !== 'undefined'
    && typeof HTMLCanvasElement.prototype.captureStream === 'function'
    && pickVideoType() !== null;
}

/** One quality as the choice beside SAVE VIDEO names it: what it is and what it costs. */
export function videoQualityOption(q: VideoQuality): string {
  const p = VIDEO_QUALITIES[q];
  return `${p.label} · ${p.hint} · ~${megabytesPerMinute(q)} MB/min`;
}

/** What the caption says at one moment. */
export interface Caption {
  title: string;
  /** Wall-clock time of the moment, when the archive has times. */
  clock: string | null;
  elapsed: string;
  heard: string;
  speed: number;
  /**
   * The map's filter when it is not ALL ('RISK', 'OPEN'): the video shows only
   * those access points, so its count and its caption say so.
   */
  filter?: string | null;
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
    `${c.heard} ${c.filter ? `${c.filter} ` : ''}APs heard  ·  ${c.speed}×`,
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

/** One round element drawn as it looks; `alpha` is what its ancestors' opacity leaves. */
function drawRound(
  ctx: CanvasRenderingContext2D,
  el: HTMLElement,
  origin: { left: number; top: number },
  alpha: number,
  label: string,
): void {
  const cs = getComputedStyle(el);
  const opacity = alpha * Number.parseFloat(cs.opacity || '1');
  if (!(opacity > 0) || cs.display === 'none' || cs.visibility === 'hidden') return;
  const r = el.getBoundingClientRect();
  if (r.width <= 0) return;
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

/**
 * A SPREAD ring (`spreadGroupElement`): its spokes, then the dots heard so far
 * and the counted centre over them. Drawn as one circle, the ring's transparent
 * root came out as its count alone.
 */
function drawSpreadRing(
  ctx: CanvasRenderingContext2D,
  el: HTMLElement,
  origin: { left: number; top: number },
): void {
  const cs = getComputedStyle(el);
  const alpha = Number.parseFloat(cs.opacity || '1');
  if (!(alpha > 0) || cs.display === 'none' || cs.visibility === 'hidden') return;
  const svg = el.querySelector('svg');
  if (svg) {
    const box = svg.getBoundingClientRect();
    ctx.save();
    ctx.globalAlpha = alpha;
    for (const line of Array.from(svg.querySelectorAll('line'))) {
      const at = (name: string) => Number.parseFloat(line.getAttribute(name) ?? '0') || 0;
      ctx.beginPath();
      ctx.moveTo(box.left - origin.left + at('x1'), box.top - origin.top + at('y1'));
      ctx.lineTo(box.left - origin.left + at('x2'), box.top - origin.top + at('y2'));
      ctx.lineWidth = at('stroke-width') || 1;
      ctx.strokeStyle = line.getAttribute('stroke') ?? 'rgba(148,163,184,0.35)';
      ctx.stroke();
    }
    ctx.restore();
  }
  for (const dot of Array.from(el.querySelectorAll<HTMLElement>('[data-bssid]'))) drawRound(ctx, dot, origin, alpha, '');
  const count = el.querySelector<HTMLElement>('[data-part="count"]');
  if (count) drawRound(ctx, count, origin, alpha, (count.textContent ?? '').trim());
}

/**
 * The round DOM markers over the map -- the counted circles, the SPREAD rings
 * and the S/E dots -- drawn as they look: their size, fill, border, dash,
 * opacity and label, read from the computed style so this cannot drift from
 * the elements themselves.
 */
export function drawMarkerElements(
  ctx: CanvasRenderingContext2D,
  container: HTMLElement,
  origin: { left: number; top: number },
  skip: (el: HTMLElement) => boolean,
): void {
  for (const el of Array.from(container.querySelectorAll<HTMLElement>('.maplibregl-marker'))) {
    if (skip(el)) continue;
    if (el.querySelector('[data-part="count"]')) drawSpreadRing(ctx, el, origin);
    else drawRound(ctx, el, origin, 1, (el.textContent ?? '').trim());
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

interface RecordOptions {
  map: MapLibreMap;
  durationMs: number;
  speed: number;
  seek: (t: number) => VideoFrame;
  onProgress?: (fraction: number) => void;
  signal?: AbortSignal;
  /** How sharp, and so how big; what SAVE VIDEO always recorded when left out. */
  quality?: VideoQuality;
}

interface Recorded { blob: Blob; type: VideoType; width: number; height: number }

/**
 * Play the replay once at `speed` and record it. `seek(t)` moves the replay to
 * `t` ms from its start (drawing it on the map) and says what to caption.
 *
 * The map's pixel ratio, when the quality raises it, is put back whatever
 * happens: left raised, the map would go on drawing four times the pixels on
 * every frame after the video was saved.
 */
export async function recordReplay(opts: RecordOptions): Promise<Recorded> {
  const restore = drawMapFor(opts.quality ?? DEFAULT_VIDEO_QUALITY, opts.map);
  try {
    return await record(opts);
  } finally {
    restore();
  }
}

async function record(opts: RecordOptions): Promise<Recorded> {
  const { map, durationMs, speed, seek, onProgress, signal } = opts;
  const preset = VIDEO_QUALITIES[opts.quality ?? DEFAULT_VIDEO_QUALITY];
  // Read after the pixel ratio is set: the canvas has been resized to it.
  const source = map.getCanvas();
  const container = map.getContainer();
  const { width, height } = videoFrameSize(source.width, source.height, preset.maxPixels);
  /*
    Markers, the vehicle and the caption are placed in CSS pixels, as the page
    lays them out, and scaled to the frame: at any pixel ratio or scaled-down
    size they land where they are on screen and keep their size against the map.
  */
  const cssW = source.clientWidth || width;
  const cssH = source.clientHeight || height;

  const type = pickVideoType(undefined, { width, height }, preset.bitsPerSecond);
  if (!type) throw new Error('This computer cannot record video here (no MediaRecorder format available).');

  const out = document.createElement('canvas');
  out.width = width;
  out.height = height;
  const ctx = out.getContext('2d');
  if (!ctx) throw new Error('Could not draw the video frames (no 2D canvas).');
  // Scaled down to 720p, the default smoothing leaves roads and labels jagged.
  ctx.imageSmoothingQuality = 'high';

  let current = seek(0);
  /*
    In MapLibre's `render` event, while the frame it just drew is still in the
    WebGL buffer: read any later and it may already have been cleared.
  */
  const compose = () => {
    ctx.clearRect(0, 0, width, height);
    ctx.drawImage(source, 0, 0, width, height);
    ctx.save();
    ctx.scale(width / cssW, height / cssH);
    const origin = source.getBoundingClientRect();
    drawMarkerElements(ctx, container, origin, el => el.dataset.testid === 'replay-vehicle'
      || !!el.querySelector('[data-testid="replay-vehicle"]'));
    if (current.at) {
      const p = map.project([current.at[0], current.at[1]]);
      drawVehicle(ctx, p.x, p.y, current.bearing - map.getBearing());
    }
    drawCaption(ctx, cssW, cssH, current);
    ctx.restore();
  };

  /*
    Everything from the stream on is undone in `finally`, whichever step
    throws: a recorder that could not be made or started left `compose` drawing
    on every render of this map, and the capture track running, for good.
  */
  const chunks: Blob[] = [];
  let stream: MediaStream | null = null;
  let recorder: MediaRecorder | null = null;
  let stopped: Promise<void> = Promise.resolve();
  try {
    stream = out.captureStream(VIDEO_FPS);
    const rec = new MediaRecorder(stream, { mimeType: type.mimeType, videoBitsPerSecond: preset.bitsPerSecond });
    recorder = rec;
    rec.ondataavailable = e => { if (e.data && e.data.size > 0) chunks.push(e.data); };
    stopped = new Promise<void>(resolve => { rec.onstop = () => resolve(); });
    map.on('render', compose);
    map.triggerRepaint();

    /*
      An encoder that fails mid-recording says so with `error` and stops; the
      replay used to play on to its end and the empty or cut file was saved
      as though it had worked.
    */
    await new Promise<void>((resolve, reject) => {
      let over = false;
      const end = (err?: Error) => {
        if (over) return;
        over = true;
        if (err) reject(err); else resolve();
      };
      rec.onerror = (e: Event) => end(new RecordingFailed(type, describeError(e)));
      rec.start(1000);
      const startedAt = performance.now();
      let endedAt: number | null = null;
      const tick = () => {
        if (over) return;
        if (signal?.aborted) { end(new RecordingCancelled()); return; }
        if (rec.state === 'inactive') { end(new RecordingFailed(type, 'the recorder stopped by itself')); return; }
        const now = performance.now();
        const t = Math.min(durationMs, (now - startedAt) * speed);
        current = seek(t);
        map.triggerRepaint();
        onProgress?.(durationMs > 0 ? t / durationMs : 1);
        if (t >= durationMs) {
          endedAt ??= now;
          if (now - endedAt >= END_HOLD_MS) { end(); return; }
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  } catch (err) {
    if (err instanceof RecordingCancelled || err instanceof RecordingFailed) throw err;
    throw new RecordingFailed(type, err instanceof Error ? err.message : String(err));
  } finally {
    map.off('render', compose);
    // Waited on only when stopped here: a recorder that never started, or that
    // an error already stopped, may never say `stop` again.
    if (recorder && recorder.state !== 'inactive') {
      recorder.stop();
      await Promise.race([stopped, new Promise<void>(r => setTimeout(r, STOP_WAIT_MS))]);
    }
    stream?.getTracks().forEach(t => t.stop());
  }
  const blob = new Blob(chunks, { type: type.mimeType.split(';')[0] });
  if (blob.size === 0) throw new RecordingFailed(type, 'the recording came out empty');
  return { blob, type, width, height };
}

function describeError(e: Event): string {
  const err = (e as Event & { error?: unknown }).error;
  if (err instanceof Error && err.message) return err.message;
  if (err && typeof err === 'object' && 'name' in err) return String((err as { name: unknown }).name);
  return 'the encoder stopped';
}

/**
 * A recording that did not produce a video. The container is remembered as
 * failed, so the next try records the next one, and the message says which.
 */
export class RecordingFailed extends Error {
  constructor(type: VideoType, why: string) {
    failedExts.add(type.ext);
    const next = pickVideoType();
    const again = next && next.ext !== type.ext
      ? ` Press SAVE VIDEO again to record it as ${next.ext.toUpperCase()}.`
      : '';
    super(`The ${type.ext.toUpperCase()} recording failed (${why}); nothing was saved.${again}`);
    this.name = 'RecordingFailed';
  }
}
